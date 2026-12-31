import base64
import copy
import json
import subprocess
import sys
import threading
import time
import types
import weakref
from pathlib import Path

import pytest
from test_effector import AUDIT_TOKEN, CATALOG, NESTED_TOKEN, NOW, SlowApiServer, service_account_token

from agent_bailiff.custodian.files import create_owned
from agent_bailiff.effector.catalog import OperationCatalog
from agent_bailiff.effector.kubernetes import DeadlinePassed, KubernetesUnavailable, Throttled, retry_after_seconds
from agent_bailiff.effector.server import _tool
from agent_bailiff.webhook import audit as audit_module
from agent_bailiff.webhook import cli as webhook_cli
from agent_bailiff.webhook.audit import (
    BINDING_PATHS,
    METADATA_LIST,
    NODES_PATH,
    PROTECTED_REVIEWS,
    WebhookAudit,
    _path,
)
from agent_bailiff.webhook.guard import REGISTRATION_GUARD
from agent_bailiff.webhook.manifests import NAME, generate_manifests


def with_server_defaults(pod_spec):
    pod_spec.update(
        dnsPolicy="ClusterFirst",
        enableServiceLinks=True,
        preemptionPolicy="PreemptLowerPriority",
        restartPolicy="Always",
        schedulerName="default-scheduler",
        serviceAccountName="default",
        terminationGracePeriodSeconds=30,
    )
    for container in pod_spec["containers"]:
        container.update(terminationMessagePath="/dev/termination-log", terminationMessagePolicy="File")
        container["readinessProbe"].update(failureThreshold=3, periodSeconds=10, successThreshold=1, timeoutSeconds=1)
        for port in container["ports"]:
            port["protocol"] = "TCP"
    for volume in pod_spec["volumes"]:
        for source in ("configMap", "secret"):
            if source in volume:
                volume[source]["defaultMode"] = 420
    return pod_spec


def scheduled(pod_spec):
    pod_spec.update(
        nodeName="node-a",
        priority=0,
        serviceAccount="default",
        tolerations=[
            {"effect": "NoExecute", "key": key, "operator": "Exists", "tolerationSeconds": 300}
            for key in ("node.kubernetes.io/not-ready", "node.kubernetes.io/unreachable")
        ],
    )
    return pod_spec


class FakeApi:
    def __init__(self, manifests):
        self.objects = {_path(item): copy.deepcopy(item) for item in manifests["items"]}
        self.allowed = False
        self.reviews = []
        deployment = next(item for item in manifests["items"] if item["kind"] == "Deployment")
        namespace = deployment["metadata"]["namespace"]
        live = self.objects[_path(deployment)]
        live["metadata"]["generation"] = 2
        live["spec"].update(progressDeadlineSeconds=600, revisionHistoryLimit=10)
        with_server_defaults(live["spec"]["template"]["spec"])
        live["status"] = {
            "observedGeneration": 2,
            "replicas": 2,
            "updatedReplicas": 2,
            "readyReplicas": 2,
            "availableReplicas": 2,
        }
        endpoints = []
        for index in range(2):
            name = f"{NAME}-abc-{index}"
            ip = f"10.0.0.{index + 1}"
            template = copy.deepcopy(deployment["spec"]["template"])
            self.objects[f"/api/v1/namespaces/{namespace}/pods/{name}"] = {
                "metadata": {"name": name, "namespace": namespace, "labels": template["metadata"]["labels"]},
                "spec": scheduled(with_server_defaults(template["spec"])),
                "status": {"podIPs": [{"ip": ip}]},
            }
            endpoints.append(
                {
                    "addresses": [ip],
                    "conditions": {"ready": True},
                    "targetRef": {"kind": "Pod", "namespace": namespace, "name": name},
                }
            )
        self.slices_path = (
            f"/apis/discovery.k8s.io/v1/namespaces/{namespace}/endpointslices"
            f"?labelSelector=kubernetes.io%2Fservice-name%3D{NAME}&limit=500"
        )
        self.objects[self.slices_path] = {"items": [{"metadata": {"name": NAME + "-x"}, "endpoints": endpoints}]}
        self.objects[NODES_PATH] = {"items": [{"metadata": {"name": "node-a"}}, {"metadata": {"name": "node-idle"}}]}
        group = {"apiGroup": "rbac.authorization.k8s.io", "kind": "Group"}
        self.objects[BINDING_PATHS[0]] = {
            "items": [
                {"metadata": {"name": "ops"}, "subjects": [{**group, "name": "ops-admins"}]},
                {"metadata": {"name": "masters"}, "subjects": [{**group, "name": "system:masters"}]},
                {"metadata": {"name": "no-subjects"}},
            ]
        }
        self.objects[BINDING_PATHS[1]] = {
            "items": [
                {
                    "metadata": {"name": "dev", "namespace": "staging"},
                    "subjects": [
                        {**group, "name": "dev-team"},
                        {"apiGroup": "rbac.authorization.k8s.io", "kind": "User", "name": "alice"},
                        {"kind": "ServiceAccount", "name": "ci", "namespace": "staging"},
                    ],
                }
            ]
        }

    def pod(self, index=0):
        return next(value for path, value in self.objects.items() if path.endswith(f"/pods/{NAME}-abc-{index}"))

    def endpoints(self):
        return self.objects[self.slices_path]["items"][0]["endpoints"]

    def request(self, method, path, headers, body, timeout=None, deadline=None):
        if method == "GET":
            return (200, json.dumps(self.objects[path]).encode()) if path in self.objects else (404, b"")
        review = json.loads(body)
        self.reviews.append(review["spec"])
        return 200, json.dumps({"status": {"allowed": self.allowed}}).encode()


def test_drift_and_access_reviews_cover_the_webhook_assets():
    manifests = manifests_in("bailiff-system")
    api = FakeApi(manifests)
    audit = WebhookAudit(
        api,
        AUDIT_TOKEN,
        manifests,
        "bailiff-effector",
        "effector",
        ["bailiff:ta:scale"],
        ["staging"],
        clock=lambda: NOW,
    )
    assert audit.check() == []
    service_proxy = 9 * 2
    per_pod = 6 * 2 + 13 * 2
    assert len(api.reviews) == 2 * (
        sum(len(verbs) for *_, verbs in PROTECTED_REVIEWS) + 2 + 2 * 3 + 2 * 2 + service_proxy + 2 * per_pod
    )
    webhook_path = "/validatingwebhookconfigurations/bailiff-release-webhook"
    webhook = next(path for path in api.objects if path.endswith(webhook_path))
    api.objects[webhook]["webhooks"][0]["namespaceSelector"] = {}
    api.objects[webhook]["webhooks"][0]["objectSelector"] = {}
    assert audit.check() == []  # Kubernetes API-server defaults.
    deployment = next(path for path in api.objects if path.endswith("/deployments/bailiff-release-webhook"))
    api.objects[deployment]["spec"]["template"]["spec"]["containers"][0]["image"] = "other"
    assert any("drift: Deployment bailiff-system/bailiff-release-webhook" in issue for issue in audit.check())
    api.objects[deployment]["spec"]["template"]["spec"]["containers"][0]["securityContext"]["privileged"] = True
    assert any("drift: Deployment bailiff-system/bailiff-release-webhook" in issue for issue in audit.check())
    api.objects[deployment]["spec"]["template"]["spec"]["hostAliases"] = [{"ip": "127.0.0.1", "hostnames": ["spoof"]}]
    assert any("drift: Deployment bailiff-system/bailiff-release-webhook" in issue for issue in audit.check())
    service = next(path for path in api.objects if path.endswith("/services/bailiff-release-webhook"))
    api.objects[service]["spec"]["publishNotReadyAddresses"] = True
    assert any("drift: Service bailiff-system/bailiff-release-webhook" in issue for issue in audit.check())
    api.objects[webhook]["webhooks"][0]["namespaceSelector"] = {"matchLabels": {"exclude": "bailiff"}}
    assert any(
        "drift: ValidatingWebhookConfiguration <cluster>/bailiff-release-webhook" in issue for issue in audit.check()
    )
    api.allowed = True
    assert any("may patch secrets/bailiff-release-webhook-tls" in issue for issue in audit.check())


def manifests_in(namespace):
    return generate_manifests(
        namespace=namespace,
        image="example/release@sha256:" + "a" * 64,
        ca_pem=b"-----BEGIN CERTIFICATE-----\nmock\n-----END CERTIFICATE-----\n",
        pins={"catalog_digest": CATALOG.digest},
        catalog=CATALOG,
        deployers=["gitops"],
        enforce=True,
        phase="target",
    )


def test_access_reviews_target_the_webhook_namespace_and_its_attack_surface():
    manifests = manifests_in("webhook-ns")
    api = FakeApi(manifests)
    audit = WebhookAudit(
        api, AUDIT_TOKEN, manifests, "bailiff-system", "effector", ["bailiff:ta:scale"], ["staging"], clock=lambda: NOW
    )
    assert audit.check() == []
    namespaces = {review["resourceAttributes"].get("namespace") for review in api.reviews}
    assert namespaces == {None, "webhook-ns", "kube-system"}
    reviewed = {
        (
            review["resourceAttributes"]["resource"],
            review["resourceAttributes"].get("subresource"),
            review["resourceAttributes"]["verb"],
        )
        for review in api.reviews
    }
    assert ("deployments", "scale", "patch") in reviewed
    assert ("pods", None, "create") in reviewed
    for subresource in ("exec", "attach", "portforward"):
        assert ("pods", subresource, "create") in reviewed
        assert ("pods", subresource, "get") in reviewed
    assert ("nodes", "proxy", "get") in reviewed
    assert ("nodes", "proxy", "create") in reviewed
    assert ("endpointslices", None, "create") in reviewed
    assert ("pods", None, "patch") in reviewed
    for workload in ("replicasets", "statefulsets", "daemonsets", "jobs", "cronjobs", "replicationcontrollers"):
        assert (workload, None, "create") in reviewed
    assert ("rolebindings", None, "create") in reviewed
    namespace_reviews = [review for review in api.reviews if review["resourceAttributes"]["resource"] == "namespaces"]
    assert {
        review["resourceAttributes"]["name"] for review in namespace_reviews if "name" in review["resourceAttributes"]
    } == {"webhook-ns"}


def test_a_service_selector_wider_than_generated_is_drift():
    manifests = manifests_in("webhook-ns")
    api = FakeApi(manifests)
    service = next(path for path in api.objects if path.endswith("/services/bailiff-release-webhook"))
    api.objects[service]["spec"]["selector"]["extra"] = "x"
    audit = WebhookAudit(api, AUDIT_TOKEN, manifests, "bailiff-system", "effector", [], ["staging"], clock=lambda: NOW)
    assert any("drift: Service webhook-ns/bailiff-release-webhook" in issue for issue in audit.check())


def test_the_webhook_namespace_as_a_tenant_namespace_is_reported():
    manifests = manifests_in("webhook-ns")
    audit = WebhookAudit(
        FakeApi(manifests), AUDIT_TOKEN, manifests, "bailiff-system", "effector", [], ["webhook-ns"], clock=lambda: NOW
    )
    assert any("webhook namespace webhook-ns is also a tenant namespace" in issue for issue in audit.check())


def test_a_phase_manifest_is_not_an_audit_target():
    for phase in ("prepare", "register"):
        manifests = generate_manifests(
            namespace="webhook-ns",
            image="example/release@sha256:" + "a" * 64,
            ca_pem=b"-----BEGIN CERTIFICATE-----\nmock\n-----END CERTIFICATE-----\n",
            pins={"catalog_digest": CATALOG.digest},
            catalog=CATALOG,
            deployers=["gitops"],
            enforce=True,
            phase=phase,
        )
        with pytest.raises(ValueError, match="full webhook manifest set"):
            WebhookAudit(
                FakeApi(manifests_in("webhook-ns")),
                AUDIT_TOKEN,
                manifests,
                "bailiff-system",
                "e",
                [],
                ["s"],
                clock=lambda: NOW,
            )


def test_the_webhook_may_not_use_a_reserved_namespace():
    for namespace in ("default", "kube-system"):
        with pytest.raises(ValueError, match="dedicated namespace"):
            manifests_in(namespace)


PARTIAL = "findings: audit incomplete; this list is partial"


def audit_problems(mutate):
    manifests = manifests_in("webhook-ns")
    api = FakeApi(manifests)
    mutate(api)
    return WebhookAudit(
        api, AUDIT_TOKEN, manifests, "bailiff-system", "effector", [], ["staging"], clock=lambda: NOW
    ).check()


def test_a_clean_cluster_has_no_endpoint_or_rollout_problems():
    assert audit_problems(lambda api: None) == []


@pytest.mark.parametrize(
    "mutate",
    [
        lambda api: api.pod()["spec"]["containers"][0].update(image="attacker/webhook@sha256:" + "b" * 64),
        lambda api: api.pod()["spec"]["containers"][0]["command"].__setitem__(7, "audit"),
        lambda api: api.pod()["spec"]["volumes"][0]["configMap"].update(name="attacker-pins"),
        lambda api: api.pod()["spec"].update(initContainers=[{"name": "x", "image": "x"}]),
        lambda api: api.pod()["spec"].update(hostNetwork=True),
        lambda api: api.pod()["spec"].update(shareProcessNamespace=True),
        lambda api: api.pod()["spec"]["containers"][0].update(args=["--mode", "audit"]),
        lambda api: api.pod()["spec"]["containers"][0].update(env=[{"name": "PYTHONPATH", "value": "/tmp"}]),
        lambda api: api.pod()["spec"]["containers"][0]["securityContext"].update(privileged=True),
        lambda api: api.pod()["metadata"]["labels"].update({"bailiff.dev/webhook-mode": "audit"}),
        lambda api: api.pod()["status"].update(podIPs=[{"ip": "10.9.9.9"}]),
        lambda api: api.endpoints()[0].pop("targetRef"),
        lambda api: api.endpoints()[0]["targetRef"].update(namespace="other"),
        lambda api: api.pod()["spec"].update(hostAliases=[{"ip": "10.9.9.9", "hostnames": ["kubernetes.default"]}]),
        lambda api: api.pod()["spec"].update(dnsPolicy="None", dnsConfig={"nameservers": ["10.9.9.9"]}),
        lambda api: api.pod()["spec"].update(runtimeClassName="attacker"),
        lambda api: api.pod()["spec"].update(hostUsers=True),
        lambda api: api.pod()["spec"].update(serviceAccountName="attacker", serviceAccount="attacker"),
        lambda api: api.pod()["spec"].update(serviceAccount="attacker"),
        lambda api: api.pod()["spec"].update(readinessGates=[{"conditionType": "x"}]),
        lambda api: api.pod()["spec"].update(priority=1000),
        lambda api: api.pod()["spec"]["tolerations"].append({"operator": "Exists"}),
        lambda api: api.pod()["spec"]["volumes"][1]["secret"].update(optional=True),
        lambda api: api.pod()["spec"]["volumes"][0]["configMap"].update(items=[{"key": "x", "path": "webhook.json"}]),
        lambda api: api.pod()["spec"]["volumes"].append({"name": "x", "emptyDir": {}}),
        lambda api: api.pod()["spec"]["containers"][0]["volumeMounts"][0].update(subPath="x"),
        lambda api: api.pod()["spec"]["containers"][0]["volumeMounts"][1].update(mountPropagation="Bidirectional"),
        lambda api: api.pod()["spec"]["containers"][0]["ports"][0].update(hostPort=9443, hostIP="0.0.0.0"),
        lambda api: api.pod()["spec"]["containers"][0]["resources"]["limits"].update({"nvidia.com/gpu": "1"}),
        lambda api: api.pod()["spec"]["containers"][0]["readinessProbe"]["httpGet"].update(host="203.0.113.5"),
        lambda api: api.pod()["spec"]["containers"][0]["readinessProbe"]["httpGet"].update(
            httpHeaders=[{"name": "Host", "value": "x"}]
        ),
        lambda api: api.pod()["spec"]["containers"][0]["readinessProbe"].update(timeoutSeconds=30),
        lambda api: api.pod()["spec"]["containers"][0]["ports"][0].update(protocol="UDP"),
        lambda api: api.pod()["spec"]["affinity"].update(
            nodeAffinity={"requiredDuringSchedulingIgnoredDuringExecution": {"nodeSelectorTerms": []}}
        ),
        lambda api: api.pod()["spec"].update(imagePullSecrets=[{"name": "x", "extra": "y"}]),
    ],
)
def test_an_endpoint_that_is_not_a_generated_webhook_pod_is_reported(mutate):
    assert any(problem.startswith("endpoint: ") for problem in audit_problems(mutate))


@pytest.mark.parametrize(
    "mutate",
    [
        lambda spec: spec.update(paused=True),
        lambda spec: spec.update(minReadySeconds=3600),
        lambda spec: spec["template"]["spec"]["volumes"].append({"name": "x", "emptyDir": {}}),
        lambda spec: spec["template"]["spec"].update(runtimeClassName="attacker"),
        lambda spec: spec["template"]["spec"]["containers"][0]["ports"][0].update(hostPort=9443),
        lambda spec: spec["template"]["metadata"]["annotations"].update({"bailiff.dev/pins-digest": "0" * 64}),
        lambda spec: spec["template"]["metadata"]["annotations"].pop("bailiff.dev/pins-digest"),
        lambda spec: spec["template"]["metadata"]["annotations"].update({"bailiff.dev/catalog-digest": "stale"}),
        lambda spec: spec["template"]["metadata"]["annotations"].pop("bailiff.dev/catalog-digest"),
        lambda spec: spec["template"]["metadata"].pop("annotations"),
    ],
)
def test_a_deployment_that_differs_from_the_generated_one_is_drift(mutate):
    def change(api):
        mutate(_live(api, "/deployments/" + NAME)["spec"])

    assert any(problem.startswith("drift: Deployment ") for problem in audit_problems(change))


def test_pins_that_differ_from_the_generated_config_map_are_drift():
    def change(api):
        _live(api, "/configmaps/" + NAME + "-pins")["data"]["webhook.json"] = json.dumps({"skew_seconds": 2})

    assert any(problem.startswith("drift: ConfigMap ") for problem in audit_problems(change))


def test_a_manual_rollout_restart_of_the_webhook_is_not_drift():
    def restart(api):
        annotations = _live(api, "/deployments/" + NAME)["spec"]["template"]["metadata"]["annotations"]
        annotations["kubectl.kubernetes.io/restartedAt"] = "2026-12-16T10:00:00Z"

    assert audit_problems(restart) == []


def test_image_pull_secrets_from_the_service_account_are_accepted():
    assert audit_problems(lambda api: api.pod()["spec"].update(imagePullSecrets=[{"name": "registry"}])) == []


def test_the_webhook_namespace_as_the_effector_namespace_is_reported():
    manifests = manifests_in("bailiff-system")
    audit = WebhookAudit(
        FakeApi(manifests), AUDIT_TOKEN, manifests, "bailiff-system", "effector", [], ["staging"], clock=lambda: NOW
    )
    assert any("bailiff-system is also the effector namespace" in issue for issue in audit.check())


MALFORMED_POD_IPS = (
    f"endpoint: webhook audit API returned Pod webhook-ns/{NAME}-abc-0 whose status.podIPs is not a list of objects "
    "with a string ip; inspect the Pod and the API response that returned it, then rerun audit"
)


@pytest.mark.parametrize(
    "pod_ips",
    [[{"ip": ["10.0.0.1"]}], [{"ip": {"v": 1}}], 5, "10.0.0.1", {"ip": "10.0.0.1"}, ["10.0.0.1"], [{}]],
    ids=["list-ip", "object-ip", "number", "string", "object", "list-of-strings", "no-ip"],
)
def test_a_pod_whose_pod_ips_are_malformed_is_one_finding_that_names_the_pod(pod_ips):
    assert audit_problems(lambda api: api.pod()["status"].update(podIPs=pod_ips)) == [MALFORMED_POD_IPS]


@pytest.mark.parametrize("status", [{}, {"podIPs": None}, {"podIPs": []}])
def test_a_pod_without_pod_ips_is_a_pod_that_does_not_serve_its_address(status):
    def change(api):
        api.pod()["status"] = status

    problems = audit_problems(change)
    assert len(problems) == 1 and "does not match the generated pod template" in problems[0]


def test_audit_cli_exits_1_on_a_malformed_pod_ips_without_a_traceback(tmp_path, monkeypatch, capsys):
    def answer(method, path, token):
        if path.endswith(f"/pods/{NAME}-abc-0"):
            pod = FakeApi(manifests_in("webhook-ns")).pod()
            pod["status"]["podIPs"] = [{"ip": ["10.0.0.1"]}]
            return 200, json.dumps(pod).encode()
        return None

    code, out, err, _ = run_audit_cli(tmp_path, monkeypatch, capsys, answer)
    assert (code, out.splitlines(), err) == (1, [MALFORMED_POD_IPS], "")


def test_a_failed_first_endpoint_slice_page_aborts_the_audit_before_any_review():
    manifests = manifests_in("webhook-ns")
    api = FakeApi(manifests)
    api.objects.pop(api.slices_path)
    audit = WebhookAudit(api, AUDIT_TOKEN, manifests, "bailiff-system", "effector", [], ["staging"], clock=lambda: NOW)
    with pytest.raises(audit_module.AuditIncomplete) as raised:
        audit.check()
    assert str(raised.value) == (
        f"webhook audit incomplete, cannot read the EndpointSlice list: webhook audit API returned 404 for "
        f"{api.slices_path}; rerun audit"
    )
    assert api.reviews == []


def test_audit_cli_exits_2_when_the_first_endpoint_slice_page_fails(tmp_path, monkeypatch, capsys):
    def answer(method, path, token):
        return (403, b"") if "/endpointslices?" in path else None

    code, out, err, _ = run_audit_cli(tmp_path, monkeypatch, capsys, answer)
    assert (code, out) == (2, PARTIAL + "\n")
    assert err.splitlines() == [
        "webhook audit incomplete, cannot read the EndpointSlice list: webhook audit API returned 403 for "
        f"{FakeApi(manifests_in('webhook-ns')).slices_path}; {SLICE_RBAC}"
    ]


def test_no_ready_endpoint_is_reported():
    def unready(api):
        for endpoint in api.endpoints():
            endpoint["conditions"]["ready"] = False

    assert any("no ready webhook pod" in problem for problem in audit_problems(unready))


@pytest.mark.parametrize(
    "mutate",
    [
        lambda api: api.objects[next(p for p in api.objects if p.endswith("/deployments/" + NAME))]["status"].update(
            updatedReplicas=1
        ),
        lambda api: api.objects[next(p for p in api.objects if p.endswith("/deployments/" + NAME))]["status"].update(
            observedGeneration=1
        ),
        lambda api: api.objects[next(p for p in api.objects if p.endswith("/deployments/" + NAME))].pop("status"),
    ],
)
def test_an_unconverged_rollout_is_reported(mutate):
    assert any(problem.startswith("rollout: ") for problem in audit_problems(mutate))


def _live(api, suffix):
    return next(value for path, value in api.objects.items() if path.endswith(suffix))


@pytest.mark.parametrize(
    ("name", "mutate"),
    [
        ("namespace", lambda spec: spec.update(validationActions=["Audit"])),
        ("namespace", lambda spec: spec["matchResources"].update(namespaceSelector={})),
        ("namespace", lambda spec: spec["matchResources"].update(excludeResourceRules=[{"resources": ["pods"]}])),
        ("registration", lambda spec: spec.update(paramRef={"name": "x"})),
    ],
)
def test_a_changed_guard_binding_is_drift(name, mutate):
    manifests = manifests_in("webhook-ns")
    api = FakeApi(manifests)
    audit = WebhookAudit(
        api, AUDIT_TOKEN, manifests, "bailiff-system", "effector", ["bailiff:ta:scale"], ["staging"], clock=lambda: NOW
    )
    path = f"/apis/admissionregistration.k8s.io/v1/validatingadmissionpolicybindings/bailiff-release-webhook-{name}"
    mutate(api.objects[path]["spec"])
    assert any(
        f"drift: ValidatingAdmissionPolicyBinding <cluster>/bailiff-release-webhook-{name}" in issue
        for issue in audit.check()
    )


@pytest.mark.parametrize(
    "mutate",
    [
        lambda spec: spec["validations"].pop(),
        lambda spec: spec["validations"][0].update(expression="true"),
        lambda spec: spec.update(matchConditions=[{"name": "skip", "expression": "false"}]),
        lambda spec: spec["matchConstraints"].update(excludeResourceRules=[{"resources": ["pods"]}]),
        lambda spec: spec.update(failurePolicy="Ignore"),
        lambda spec: spec["variables"][4].update(expression="true"),
    ],
)
def test_a_changed_guard_policy_is_drift(mutate):
    manifests = manifests_in("webhook-ns")
    api = FakeApi(manifests)
    audit = WebhookAudit(
        api, AUDIT_TOKEN, manifests, "bailiff-system", "effector", ["bailiff:ta:scale"], ["staging"], clock=lambda: NOW
    )
    path = "/apis/admissionregistration.k8s.io/v1/validatingadmissionpolicies/bailiff-release-webhook-namespace"
    mutate(api.objects[path]["spec"])
    assert any(
        "drift: ValidatingAdmissionPolicy <cluster>/bailiff-release-webhook-namespace" in issue
        for issue in audit.check()
    )


def test_a_missing_guard_is_reported():
    manifests = manifests_in("webhook-ns")
    api = FakeApi(manifests)
    audit = WebhookAudit(
        api, AUDIT_TOKEN, manifests, "bailiff-system", "effector", ["bailiff:ta:scale"], ["staging"], clock=lambda: NOW
    )
    del api.objects[
        "/apis/admissionregistration.k8s.io/v1/validatingadmissionpolicies/bailiff-release-webhook-registration"
    ]
    assert any("validatingadmissionpolicies/bailiff-release-webhook-registration" in issue for issue in audit.check())


def test_access_reviews_cover_writes_to_the_guards():
    manifests = manifests_in("webhook-ns")
    api = FakeApi(manifests)
    WebhookAudit(
        api, AUDIT_TOKEN, manifests, "bailiff-system", "effector", ["bailiff:ta:scale"], ["staging"], clock=lambda: NOW
    ).check()
    reviewed = {
        (
            review["resourceAttributes"]["resource"],
            review["resourceAttributes"].get("name"),
            review["resourceAttributes"]["verb"],
        )
        for review in api.reviews
    }
    for resource in ("validatingadmissionpolicies", "validatingadmissionpolicybindings"):
        for guard in ("bailiff-release-webhook-namespace", "bailiff-release-webhook-registration"):
            assert (resource, guard, "delete") in reviewed
            assert (resource, guard, "patch") in reviewed


def test_access_reviews_cover_minting_and_impersonating_controller_identities():
    manifests = manifests_in("webhook-ns")
    api = FakeApi(manifests)
    WebhookAudit(
        api, AUDIT_TOKEN, manifests, "bailiff-system", "effector", ["bailiff:ta:scale"], ["staging"], clock=lambda: NOW
    ).check()
    reviewed = {
        (
            review["resourceAttributes"].get("namespace"),
            review["resourceAttributes"]["resource"],
            review["resourceAttributes"].get("subresource"),
            review["resourceAttributes"].get("name"),
            review["resourceAttributes"]["verb"],
        )
        for review in api.reviews
    }
    assert ("kube-system", "serviceaccounts", "token", None, "create") in reviewed
    assert ("kube-system", "serviceaccounts", None, None, "create") in reviewed
    assert ("kube-system", "pods", None, None, "create") in reviewed
    assert ("kube-system", "secrets", None, None, "list") in reviewed
    assert (None, "users", None, "system:kube-controller-manager", "impersonate") in reviewed
    assert ("kube-system", "serviceaccounts", None, "replicaset-controller", "impersonate:serviceaccount") in reviewed
    assert (None, "groups", None, "system:nodes", "impersonate") in reviewed
    assert (None, "certificatesigningrequests", "approval", None, "update") in reviewed
    assert (None, "signers", None, "kubernetes.io/kube-apiserver-client-kubelet", "approve") in reviewed


@pytest.fixture
def every_finding(monkeypatch):
    monkeypatch.setattr(audit_module, "MAX_FINDINGS", 10**6)


def test_a_cluster_scoped_access_finding_names_cluster_scope(every_finding):
    manifests = manifests_in("webhook-ns")
    api = FakeApi(manifests)
    api.allowed = True
    problems = WebhookAudit(
        api, AUDIT_TOKEN, manifests, "bailiff-system", "effector", ["bailiff:ta:scale"], ["staging"], clock=lambda: NOW
    ).check()
    assert any("nodes/proxy/* in cluster scope" in problem for problem in problems)
    assert any("serviceaccounts/token/* in kube-system" in problem for problem in problems)


def reviewed_with_groups(api):
    return {
        (
            review["resourceAttributes"]["group"],
            review["resourceAttributes"].get("namespace"),
            review["resourceAttributes"]["resource"],
            review["resourceAttributes"].get("subresource"),
            review["resourceAttributes"].get("name"),
            review["resourceAttributes"]["verb"],
        )
        for review in api.reviews
    }


def test_impersonation_reviews_use_the_api_group_each_mode_is_authorized_in():
    manifests = manifests_in("webhook-ns")
    api = FakeApi(manifests)
    assert (
        WebhookAudit(
            api, AUDIT_TOKEN, manifests, "bailiff-system", "effector", [], ["staging"], clock=lambda: NOW
        ).check()
        == []
    )
    reviewed = reviewed_with_groups(api)
    constrained = "authentication.k8s.io"
    assert ("", None, "users", None, "system:kube-scheduler", "impersonate") in reviewed
    assert (constrained, None, "users", None, "system:kube-scheduler", "impersonate:user-info") in reviewed
    assert ("", "kube-system", "serviceaccounts", None, "replicaset-controller", "impersonate") in reviewed
    assert (
        constrained,
        "kube-system",
        "serviceaccounts",
        None,
        "replicaset-controller",
        "impersonate:serviceaccount",
    ) in reviewed
    assert ("", None, "groups", None, "system:nodes", "impersonate") in reviewed
    assert (constrained, None, "groups", None, "system:nodes", "impersonate:user-info") in reviewed
    assert ("", None, "users", None, None, "impersonate") in reviewed
    assert (constrained, None, "users", None, None, "impersonate:user-info") in reviewed
    assert not any(group == "" and verb.startswith("impersonate:") for group, *_, verb in reviewed)


def test_access_reviews_cover_impersonating_the_deployer_and_every_node():
    manifests = manifests_in("webhook-ns")
    api = FakeApi(manifests)
    assert (
        WebhookAudit(
            api, AUDIT_TOKEN, manifests, "bailiff-system", "effector", [], ["staging"], clock=lambda: NOW
        ).check()
        == []
    )
    reviewed = reviewed_with_groups(api)
    constrained = "authentication.k8s.io"
    assert ("", None, "users", None, "gitops", "impersonate") in reviewed
    assert (constrained, None, "users", None, "gitops", "impersonate:user-info") in reviewed
    assert ("", None, "users", None, "system:node:node-a", "impersonate") in reviewed
    for node in ("node-a", "node-idle"):
        assert ("", None, "users", None, f"system:node:{node}", "impersonate") in reviewed
        for verb in ("impersonate:arbitrary-node", "impersonate:associated-node"):
            assert (constrained, None, "nodes", None, node, verb) in reviewed
    for verb in ("impersonate:arbitrary-node", "impersonate:associated-node"):
        assert (constrained, None, "nodes", None, None, verb) in reviewed


def test_a_service_account_deployer_is_reviewed_as_a_service_account():
    manifests = generate_manifests(
        namespace="webhook-ns",
        image="example/release@sha256:" + "a" * 64,
        ca_pem=b"-----BEGIN CERTIFICATE-----\nmock\n-----END CERTIFICATE-----\n",
        pins={"catalog_digest": CATALOG.digest},
        catalog=CATALOG,
        deployers=["system:serviceaccount:argocd:applier"],
        enforce=False,
    )
    api = FakeApi(manifests)
    assert (
        WebhookAudit(
            api, AUDIT_TOKEN, manifests, "bailiff-system", "effector", [], ["staging"], clock=lambda: NOW
        ).check()
        == []
    )
    reviewed = reviewed_with_groups(api)
    assert ("", "argocd", "serviceaccounts", None, "applier", "impersonate") in reviewed
    assert (
        "authentication.k8s.io",
        "argocd",
        "serviceaccounts",
        None,
        "applier",
        "impersonate:serviceaccount",
    ) in reviewed


def test_guards_that_differ_from_the_generated_guards_are_refused():
    manifests = manifests_in("webhook-ns")
    guard = next(item for item in manifests["items"] if item["metadata"]["name"] == REGISTRATION_GUARD)
    guard["spec"]["validations"][0]["expression"] = 'variables.user in ["gitops", "intruder"]'
    with pytest.raises(ValueError, match="guards"):
        WebhookAudit(
            FakeApi(manifests), AUDIT_TOKEN, manifests, "bailiff-system", "effector", [], ["staging"], clock=lambda: NOW
        )


def test_access_reviews_cover_proxying_to_the_webhook_and_watching_kube_system_secrets():
    manifests = manifests_in("webhook-ns")
    api = FakeApi(manifests)
    WebhookAudit(api, AUDIT_TOKEN, manifests, "bailiff-system", "effector", [], ["staging"], clock=lambda: NOW).check()
    reviewed = reviewed_with_groups(api)
    for verb in ("create", "get"):
        assert ("", "webhook-ns", "pods", "proxy", None, verb) in reviewed
        for name in (
            NAME,
            f"{NAME}:443",
            f"https:{NAME}:443",
            f"https:{NAME}:",
            f"http:{NAME}:443",
            f":{NAME}:443",
            f":{NAME}:",
        ):
            assert ("", "webhook-ns", "services", "proxy", name, verb) in reviewed
    assert ("", "kube-system", "secrets", None, None, "watch") in reviewed


def test_access_reviews_cover_impersonating_any_group_and_system_masters():
    manifests = manifests_in("webhook-ns")
    api = FakeApi(manifests)
    WebhookAudit(api, AUDIT_TOKEN, manifests, "bailiff-system", "effector", [], ["staging"], clock=lambda: NOW).check()
    reviewed = reviewed_with_groups(api)
    for group in (None, "system:masters"):
        assert ("", None, "groups", None, group, "impersonate") in reviewed
        assert ("authentication.k8s.io", None, "groups", None, group, "impersonate:user-info") in reviewed


def test_access_reviews_cover_grants_scoped_to_a_serving_pod():
    manifests = manifests_in("webhook-ns")
    api = FakeApi(manifests)
    WebhookAudit(api, AUDIT_TOKEN, manifests, "bailiff-system", "effector", [], ["staging"], clock=lambda: NOW).check()
    reviewed = reviewed_with_groups(api)
    pod = f"{NAME}-abc-1"
    for verb in ("update", "patch"):
        assert ("", "webhook-ns", "pods", None, pod, verb) in reviewed
        assert ("", "webhook-ns", "pods", "status", pod, verb) in reviewed
        assert ("", "webhook-ns", "pods", "ephemeralcontainers", pod, verb) in reviewed
    for verb in ("create", "get"):
        for subresource in ("exec", "attach", "portforward"):
            assert ("", "webhook-ns", "pods", subresource, pod, verb) in reviewed
        for name in (pod, f"{pod}:9443", f"{pod}:https", f"https:{pod}:9443", f"http:{pod}:", f":{pod}:9443"):
            assert ("", "webhook-ns", "pods", "proxy", name, verb) in reviewed
    assert ("", "webhook-ns", "pods", None, pod, "create") not in reviewed


def test_every_group_named_in_a_role_binding_is_reviewed_for_impersonation():
    manifests = manifests_in("webhook-ns")
    api = FakeApi(manifests)
    assert (
        WebhookAudit(
            api, AUDIT_TOKEN, manifests, "bailiff-system", "effector", [], ["staging"], clock=lambda: NOW
        ).check()
        == []
    )
    reviewed = reviewed_with_groups(api)
    for group in ("ops-admins", "dev-team", "system:masters"):
        assert ("", None, "groups", None, group, "impersonate") in reviewed
        assert ("authentication.k8s.io", None, "groups", None, group, "impersonate:user-info") in reviewed
    named = [(review[4], review[5]) for review in reviewed if review[2] in {"groups", "users"}]
    assert ("alice", "impersonate") not in named
    group_reviews = [review for review in api.reviews if review["resourceAttributes"]["resource"] == "groups"]
    assert len(group_reviews) == len({str(review) for review in group_reviews})


class GroupGrant(FakeApi):
    def request(self, method, path, headers, body, timeout=None, deadline=None):
        if method == "POST" and json.loads(body)["spec"]["resourceAttributes"].get("name") == "ops-admins":
            self.reviews.append(json.loads(body)["spec"])
            return 200, json.dumps({"status": {"allowed": True}}).encode()
        return super().request(method, path, headers, body)


def test_a_group_impersonation_grant_is_reported():
    manifests = manifests_in("webhook-ns")
    api = GroupGrant(manifests)
    problems = WebhookAudit(
        api, AUDIT_TOKEN, manifests, "bailiff-system", "effector", [], ["staging"], clock=lambda: NOW
    ).check()
    assert [problem for problem in problems if "ops-admins" in problem] == [
        "access: system:serviceaccount:bailiff-system:effector may impersonate groups/ops-admins in cluster scope; "
        "remove the grant, keep webhook in Enforce only after a clean audit, then rerun audit",
        "access: system:serviceaccount:bailiff-system:effector may impersonate:user-info groups/ops-admins in "
        "cluster scope; remove the grant, keep webhook in Enforce only after a clean audit, then rerun audit",
    ]


CLUSTER_BINDINGS = "webhook audit incomplete, cannot read the cluster role binding list: webhook audit API returned"
BINDINGS = "webhook audit incomplete, cannot read the role binding list: webhook audit API returned"


@pytest.mark.parametrize(
    ("index", "page", "message"),
    [
        (0, None, f"{CLUSTER_BINDINGS} 404 for /apis/rbac.authorization.k8s.io/v1/clusterrolebindings"),
        (1, None, f"{BINDINGS} 404 for /apis/rbac.authorization.k8s.io/v1/rolebindings"),
        (0, {"items": None}, f"{CLUSTER_BINDINGS} cluster role bindings without items; rerun audit"),
        (1, {"items": [{"subjects": "x"}]}, f"{BINDINGS} a role binding with invalid subjects; rerun audit"),
        (0, {"items": [{"subjects": [{"kind": "Group"}]}]}, f"{CLUSTER_BINDINGS} a group subject without a name"),
        (1, {"items": [], "metadata": {"continue": 7}}, f"{BINDINGS} role bindings with an invalid continue"),
        (1, {"items": [], "metadata": {"continue": 0}}, f"{BINDINGS} role bindings with an invalid continue"),
        (0, {"items": [], "metadata": {"continue": False}}, f"{CLUSTER_BINDINGS} cluster role bindings with an"),
        (1, {"items": [{"subjects": False}]}, f"{BINDINGS} a role binding with invalid subjects"),
        (0, {"items": [{"subjects": None}]}, f"{CLUSTER_BINDINGS} a cluster role binding with invalid subjects"),
    ],
)
def test_a_role_binding_list_that_cannot_be_read_aborts_the_audit_before_any_review(index, page, message):
    manifests = manifests_in("webhook-ns")
    api = FakeApi(manifests)
    if page is None:
        del api.objects[BINDING_PATHS[index]]
    else:
        api.objects[BINDING_PATHS[index]] = page
    audit = WebhookAudit(api, AUDIT_TOKEN, manifests, "bailiff-system", "effector", [], ["staging"], clock=lambda: NOW)
    with pytest.raises(audit_module.AuditIncomplete) as raised:
        audit.check()
    assert str(raised.value).startswith(message), raised.value
    assert api.reviews == []


class PagedNodes(FakeApi):
    def __init__(self, manifests):
        super().__init__(manifests)
        self.objects[NODES_PATH] = {"metadata": {"continue": "a/b+c="}, "items": [{"metadata": {"name": "node-1"}}]}
        self.objects[NODES_PATH + "&continue=a%2Fb%2Bc%3D"] = {
            "metadata": {},
            "items": [{"metadata": {"name": "node-2"}}],
        }
        self.accepts = []

    def request(self, method, path, headers, body, timeout=None, deadline=None):
        if path.startswith(NODES_PATH):
            self.accepts.append(headers["Accept"])
        return super().request(method, path, headers, body)


def test_node_lists_are_paged_as_metadata_and_every_page_is_reviewed():
    manifests = manifests_in("webhook-ns")
    api = PagedNodes(manifests)
    assert (
        WebhookAudit(
            api, AUDIT_TOKEN, manifests, "bailiff-system", "effector", [], ["staging"], clock=lambda: NOW
        ).check()
        == []
    )
    assert api.accepts == [METADATA_LIST, METADATA_LIST]
    reviewed = reviewed_with_groups(api)
    for node in ("node-1", "node-2"):
        assert ("", None, "users", None, f"system:node:{node}", "impersonate") in reviewed
        for verb in ("impersonate:arbitrary-node", "impersonate:associated-node"):
            assert ("authentication.k8s.io", None, "nodes", None, node, verb) in reviewed


NODES = "webhook audit incomplete, cannot read the node list: webhook audit API returned"


@pytest.mark.parametrize(
    ("page", "message"),
    [
        (None, f"{NODES} 404 for /api/v1/nodes?limit=500; rerun audit"),
        ({"items": "x"}, f"{NODES} nodes without items; rerun audit"),
        ({"items": [{"metadata": {}}]}, f"{NODES} a node without a name; rerun audit"),
        ({"items": ["node-a"]}, f"{NODES} nodes that are not objects; rerun audit"),
    ],
)
def test_a_node_list_that_cannot_be_read_aborts_the_audit_before_any_review(page, message):
    manifests = manifests_in("webhook-ns")
    api = FakeApi(manifests)
    if page is None:
        del api.objects[NODES_PATH]
    else:
        api.objects[NODES_PATH] = page
    audit = WebhookAudit(api, AUDIT_TOKEN, manifests, "bailiff-system", "effector", [], ["staging"], clock=lambda: NOW)
    with pytest.raises(audit_module.AuditIncomplete) as raised:
        audit.check()
    assert str(raised.value).startswith(message), raised.value
    assert api.reviews == []


class SlowReviews(FakeApi):
    def __init__(self, manifests, delay=0.0):
        super().__init__(manifests)
        self.delay = delay
        self.lock = threading.Lock()
        self.active = 0
        self.peak = 0

    def request(self, method, path, headers, body, timeout=None, deadline=None):
        if method == "GET":
            return super().request(method, path, headers, body)
        with self.lock:
            self.active += 1
            self.peak = max(self.peak, self.active)
        try:
            time.sleep(self.delay)
            return super().request(method, path, headers, body)
        finally:
            with self.lock:
                self.active -= 1


def test_access_reviews_run_concurrently_up_to_the_worker_cap():
    manifests = manifests_in("webhook-ns")
    api = SlowReviews(manifests, delay=0.002)
    audit = WebhookAudit(
        api, AUDIT_TOKEN, manifests, "bailiff-system", "effector", [], ["staging"], review_workers=4, clock=lambda: NOW
    )
    assert audit.check() == []
    assert api.peak == 4


def test_access_review_problems_keep_review_order_under_concurrency(every_finding):
    manifests = manifests_in("webhook-ns")
    serial = FakeApi(manifests)
    serial.allowed = True
    expected = WebhookAudit(
        serial,
        AUDIT_TOKEN,
        manifests,
        "bailiff-system",
        "effector",
        ["bailiff:ta:scale"],
        ["staging"],
        review_workers=1,
        clock=lambda: NOW,
    ).check()
    concurrent = SlowReviews(manifests, delay=0.001)
    concurrent.allowed = True
    problems = WebhookAudit(
        concurrent,
        AUDIT_TOKEN,
        manifests,
        "bailiff-system",
        "effector",
        ["bailiff:ta:scale"],
        ["staging"],
        clock=lambda: NOW,
    ).check()
    assert len(expected) == len(serial.reviews)
    assert problems == expected


def test_access_reviews_past_the_deadline_fail_the_audit():
    manifests = manifests_in("webhook-ns")
    api = SlowReviews(manifests, delay=0.05)
    audit = WebhookAudit(
        api,
        AUDIT_TOKEN,
        manifests,
        "bailiff-system",
        "effector",
        [],
        ["staging"],
        review_workers=2,
        deadline=0.1,
        clock=lambda: NOW,
    )
    with pytest.raises(audit_module.AuditDeadlineExceeded, match="webhook audit passed its 0.1 s deadline"):
        audit.check()
    assert len(api.reviews) < 20


def collect_reviews_after_the_deadline(monkeypatch):
    now = [0.0]

    class LateCollection(audit_module.ThreadPoolExecutor):
        def map(self, *args, **kwargs):
            finished = list(super().map(*args, **kwargs))
            now[0] += 1000.0
            return iter(finished)

    monkeypatch.setattr(audit_module, "ThreadPoolExecutor", LateCollection)
    monkeypatch.setattr(audit_module, "time", types.SimpleNamespace(monotonic=lambda: now[0], time=time.time))
    monkeypatch.setattr(audit_module, "REVIEW_BATCH", 10**6)


def test_reviews_collected_after_the_deadline_fail_the_audit_and_keep_their_findings(monkeypatch):
    collect_reviews_after_the_deadline(monkeypatch)
    manifests = manifests_in("webhook-ns")
    audit = WebhookAudit(
        GroupGrant(manifests), AUDIT_TOKEN, manifests, "bailiff-system", "effector", [], ["staging"], clock=lambda: NOW
    )
    with pytest.raises(audit_module.AuditDeadlineExceeded, match="webhook audit passed its 300 s deadline") as raised:
        audit.check()
    assert [finding.split(";")[0] for finding in raised.value.findings if "ops-admins" in finding] == [
        "access: system:serviceaccount:bailiff-system:effector may impersonate groups/ops-admins in cluster scope",
        "access: system:serviceaccount:bailiff-system:effector may impersonate:user-info groups/ops-admins in "
        "cluster scope",
    ]


class FailingReviews(FakeApi):
    def request(self, method, path, headers, body, timeout=None, deadline=None):
        if method == "GET":
            return super().request(method, path, headers, body)
        return 500, b""


def test_an_access_review_api_error_fails_the_audit():
    manifests = manifests_in("webhook-ns")
    audit = WebhookAudit(
        FailingReviews(manifests),
        AUDIT_TOKEN,
        manifests,
        "bailiff-system",
        "effector",
        [],
        ["staging"],
        clock=lambda: NOW,
    )
    with pytest.raises(
        audit_module.AuditIncomplete, match="webhook audit API returned 500 for /apis/authorization.k8s.io"
    ):
        audit.check()


class ThrottledApi(FakeApi):
    def __init__(self, manifests, throttled, methods=("POST",), retry_after=None):
        super().__init__(manifests)
        self.throttled = throttled
        self.methods = methods
        self.retry_after = retry_after
        self.lock = threading.Lock()
        self.throttles = 0

    def request(self, method, path, headers, body, timeout=None, deadline=None):
        if method in self.methods:
            with self.lock:
                if self.throttles < self.throttled:
                    self.throttles += 1
                    raise Throttled(self.retry_after)
        return super().request(method, path, headers, body)


@pytest.fixture
def fast_retries(monkeypatch):
    monkeypatch.setattr(audit_module, "RETRY_BASE_SECONDS", 0.001)
    monkeypatch.setattr(audit_module, "RETRY_MAX_SECONDS", 0.002)


@pytest.mark.parametrize("methods", [("POST",), ("GET",)])
def test_throttled_requests_are_retried(fast_retries, methods):
    manifests = manifests_in("webhook-ns")
    api = ThrottledApi(manifests, throttled=audit_module.THROTTLE_RETRIES, methods=methods)
    audit = WebhookAudit(
        api, AUDIT_TOKEN, manifests, "bailiff-system", "effector", [], ["staging"], review_workers=1, clock=lambda: NOW
    )
    assert audit.check() == []
    assert api.throttles == audit_module.THROTTLE_RETRIES


class HeldApi(ThrottledApi):
    def __init__(self, manifests, unheld):
        super().__init__(manifests, throttled=10**6)
        self.unheld = unheld
        self.released = threading.Event()

    def request(self, method, path, headers, body, timeout=None, deadline=None):
        if method in self.methods and self.throttles >= self.unheld:
            self.released.wait(5)
        return super().request(method, path, headers, body)


def test_a_review_still_throttled_after_every_retry_fails_the_audit(fast_retries):
    manifests = manifests_in("webhook-ns")
    attempts = audit_module.THROTTLE_RETRIES + 1
    api = HeldApi(manifests, unheld=attempts)
    audit = WebhookAudit(
        api, AUDIT_TOKEN, manifests, "bailiff-system", "effector", [], ["staging"], review_workers=1, clock=lambda: NOW
    )
    with pytest.raises(
        audit_module.AuditIncomplete, match="429 for /apis/authorization.k8s.io/v1/subjectaccessreviews after 5 "
    ):
        audit.check()
    api.released.set()
    finish = time.monotonic() + 2
    while time.monotonic() < finish and any(
        thread.name.startswith("webhook-audit-review") for thread in threading.enumerate()
    ):
        time.sleep(0.01)
    assert not any(thread.name.startswith("webhook-audit-review") for thread in threading.enumerate())
    assert attempts <= api.throttles <= attempts + 1
    assert api.reviews == []


def test_a_failed_review_keeps_its_error_and_starts_no_later_review(fast_retries):
    manifests = manifests_in("webhook-ns")
    attempts = audit_module.THROTTLE_RETRIES + 1
    for _ in range(20):
        api = ThrottledApi(manifests, throttled=10**6)
        audit = WebhookAudit(
            api,
            AUDIT_TOKEN,
            manifests,
            "bailiff-system",
            "effector",
            [],
            ["staging"],
            review_workers=8,
            clock=lambda: NOW,
        )
        with pytest.raises(
            audit_module.AuditIncomplete, match="429 for /apis/authorization.k8s.io/v1/subjectaccessreviews after 5 "
        ):
            audit.check()
        finish = time.monotonic() + 2
        while time.monotonic() < finish and any(
            thread.name.startswith("webhook-audit-review") for thread in threading.enumerate()
        ):
            time.sleep(0.01)
        assert not any(thread.name.startswith("webhook-audit-review") for thread in threading.enumerate())
        assert attempts <= api.throttles <= 8 * attempts


def test_a_review_that_did_not_start_never_replaces_the_failure_that_stopped_it(monkeypatch):
    calls = []
    lock = threading.Lock()
    denied = WebhookAudit._denied

    def held(self, review, stop, failures):
        with lock:
            calls.append(review)
            first = len(calls) == 1
        finish = time.monotonic() + 5
        while first and not failures and time.monotonic() < finish:
            time.sleep(0.001)
        return denied(self, review, stop, failures)

    monkeypatch.setattr(WebhookAudit, "_denied", held)
    manifests = manifests_in("webhook-ns")
    audit = WebhookAudit(
        FailingReviews(manifests),
        AUDIT_TOKEN,
        manifests,
        "bailiff-system",
        "effector",
        [],
        ["staging"],
        review_workers=2,
        clock=lambda: NOW,
    )
    with pytest.raises(
        audit_module.AuditIncomplete, match="webhook audit API returned 500 for /apis/authorization.k8s.io"
    ):
        audit.check()


def test_a_retry_waits_at_least_the_retry_after_the_api_gave(monkeypatch):
    waits = []
    delay = audit_module._retry_delay
    monkeypatch.setattr(audit_module, "_retry_delay", lambda *args: waits.append(delay(*args)) or 0.0)
    monkeypatch.setattr(audit_module.random, "uniform", lambda low, high: high)
    manifests = manifests_in("webhook-ns")
    api = ThrottledApi(manifests, throttled=2, retry_after=3.0)
    WebhookAudit(
        api, AUDIT_TOKEN, manifests, "bailiff-system", "effector", [], ["staging"], review_workers=1, clock=lambda: NOW
    ).check()
    assert waits == [3.5, 3.5]


def test_a_retry_after_of_exactly_the_limit_is_waited(monkeypatch):
    waits = []
    delay = audit_module._retry_delay
    monkeypatch.setattr(audit_module, "_retry_delay", lambda *args: waits.append(delay(*args)) or 0.0)
    monkeypatch.setattr(audit_module.random, "uniform", lambda low, high: high)
    manifests = manifests_in("webhook-ns")
    api = ThrottledApi(manifests, throttled=1, retry_after=audit_module.RETRY_AFTER_MAX_SECONDS)
    WebhookAudit(
        api, AUDIT_TOKEN, manifests, "bailiff-system", "effector", [], ["staging"], review_workers=1, clock=lambda: NOW
    ).check()
    assert waits == [30.5]


class FirstReviewThrottled(FakeApi):
    def __init__(self, manifests):
        super().__init__(manifests)
        self.first = None

    def request(self, method, path, headers, body, timeout=None, deadline=None):
        if method == "GET":
            return super().request(method, path, headers, body)
        if json.loads(body) == self.first:
            raise Throttled(None)
        return 500, b""


def test_a_failed_review_is_reported_while_an_earlier_review_is_still_retrying(monkeypatch):
    monkeypatch.setattr(audit_module, "RETRY_BASE_SECONDS", 30.0)
    monkeypatch.setattr(audit_module, "RETRY_MAX_SECONDS", 30.0)
    monkeypatch.setattr(audit_module.random, "uniform", lambda low, high: high)
    manifests = manifests_in("webhook-ns")
    api = FirstReviewThrottled(manifests)
    requests = WebhookAudit._access_requests

    def captured(self):
        result = list(requests(self))
        api.first = json.loads(json.dumps(result[0][1]))
        return iter(result)

    monkeypatch.setattr(WebhookAudit, "_access_requests", captured)
    audit = WebhookAudit(
        api,
        AUDIT_TOKEN,
        manifests,
        "bailiff-system",
        "effector",
        [],
        ["staging"],
        review_workers=2,
        deadline=60.0,
        clock=lambda: NOW,
    )
    started = time.monotonic()
    with pytest.raises(
        audit_module.AuditIncomplete, match="webhook audit API returned 500 for /apis/authorization.k8s.io"
    ):
        audit.check()
    assert time.monotonic() - started < 4.0


def test_a_retry_after_longer_than_the_audit_waits_fails_the_audit():
    manifests = manifests_in("webhook-ns")
    api = ThrottledApi(manifests, throttled=10**6, retry_after=31.0)
    audit = WebhookAudit(
        api, AUDIT_TOKEN, manifests, "bailiff-system", "effector", [], ["staging"], review_workers=1, clock=lambda: NOW
    )
    with pytest.raises(
        audit_module.AuditIncomplete, match="asked for 31 seconds before a retry of .*, more than the 30 the audit"
    ):
        audit.check()
    assert api.throttles == 1


class InvalidRetryAfterApi(FakeApi):
    def __init__(self, manifests, method):
        super().__init__(manifests)
        self.method = method
        self.refused = []

    def request(self, method, path, headers, body, timeout=None, deadline=None):
        if method == self.method and not self.refused:
            self.refused.append(path)
            raise Throttled(retry_after_seconds("1.5", time.time()))
        return super().request(method, path, headers, body)


REFUSED_RETRY_AFTER = "the API server answered 429 with a Retry-After that is neither seconds nor an HTTP date: '1.5'"


def test_an_invalid_retry_after_on_a_live_object_is_reported_with_the_other_findings():
    manifests = manifests_in("webhook-ns")
    api = InvalidRetryAfterApi(manifests, "GET")
    problems = WebhookAudit(
        api, AUDIT_TOKEN, manifests, "webhook-ns", "effector", [], ["staging"], clock=lambda: NOW
    ).check()
    [path] = api.refused
    assert problems == [
        "namespace: webhook namespace webhook-ns is also the effector namespace; "
        "move the webhook to a dedicated namespace, then rerun audit",
        f"webhook audit request for {path} failed: {REFUSED_RETRY_AFTER}",
    ]


def test_an_invalid_retry_after_on_an_access_review_fails_the_audit_as_other_review_errors_do():
    manifests = manifests_in("webhook-ns")
    api = InvalidRetryAfterApi(manifests, "POST")
    audit = WebhookAudit(
        api, AUDIT_TOKEN, manifests, "bailiff-system", "effector", [], ["staging"], review_workers=1, clock=lambda: NOW
    )
    with pytest.raises(audit_module.AuditIncomplete) as raised:
        audit.check()
    assert str(raised.value) == (
        "webhook audit incomplete, an access review failed: webhook audit request for "
        f"/apis/authorization.k8s.io/v1/subjectaccessreviews failed: {REFUSED_RETRY_AFTER}"
    )


def test_audit_cli_prints_an_invalid_retry_after_finding_and_exits_nonzero(tmp_path, monkeypatch, capsys):
    manifests = manifests_in("webhook-ns")

    class InvalidRetryAfterTransport(InvalidRetryAfterApi):
        def __init__(self, host, port, ca, size):
            super().__init__(manifests, "GET")

        def close(self):
            pass

    token = service_account_token("effector-audit", issued_at=int(time.time()))
    monkeypatch.setattr(webhook_cli, "PooledTransport", InvalidRetryAfterTransport)
    monkeypatch.setattr(webhook_cli, "read_token", lambda path: token)
    monkeypatch.setattr(webhook_cli, "_pins", lambda path: manifests)
    assert webhook_cli.main(audit_argv(tmp_path)) == 1
    assert capsys.readouterr().out.splitlines() == [
        f"webhook audit request for {_path(manifests['items'][0])} failed: {REFUSED_RETRY_AFTER}"
    ]


def test_a_review_retry_that_would_wait_past_the_deadline_fails_at_once(monkeypatch):
    monkeypatch.setattr(audit_module, "RETRY_BASE_SECONDS", 30.0)
    monkeypatch.setattr(audit_module, "RETRY_MAX_SECONDS", 30.0)
    monkeypatch.setattr(audit_module.random, "uniform", lambda low, high: high)
    manifests = manifests_in("webhook-ns")
    api = ThrottledApi(manifests, throttled=10**6)
    audit = WebhookAudit(
        api,
        AUDIT_TOKEN,
        manifests,
        "bailiff-system",
        "effector",
        [],
        ["staging"],
        review_workers=2,
        deadline=0.1,
        clock=lambda: NOW,
    )
    with pytest.raises(audit_module.AuditDeadlineExceeded, match="webhook audit passed its 0.1 s deadline"):
        audit.check()
    finish = time.monotonic() + 2
    while time.monotonic() < finish and any(
        thread.name.startswith("webhook-audit-review") for thread in threading.enumerate()
    ):
        time.sleep(0.01)
    assert not any(thread.name.startswith("webhook-audit-review") for thread in threading.enumerate())
    assert 1 <= api.throttles <= 2


def test_a_retry_after_that_would_pass_the_deadline_fails_the_audit_at_once():
    manifests = manifests_in("webhook-ns")
    api = ThrottledApi(manifests, throttled=1, methods=("GET",), retry_after=5.0)
    audit = WebhookAudit(
        api, AUDIT_TOKEN, manifests, "bailiff-system", "effector", [], ["staging"], deadline=1.0, clock=lambda: NOW
    )
    started = time.monotonic()
    with pytest.raises(Exception, match="webhook audit passed its 1 s deadline") as raised:
        audit.check()
    assert time.monotonic() - started < 0.5
    assert not isinstance(raised.value, RuntimeError)
    assert api.throttles == 1


class TimeoutRecordingApi(FakeApi):
    def __init__(self, manifests, throttled=0):
        super().__init__(manifests)
        self.throttled = throttled
        self.timeouts = []
        self.calls = 0

    def monotonic(self):
        return 1000.0 + self.calls / 1000

    def request(self, method, path, headers, body, timeout=None, deadline=None):
        self.timeouts.append(timeout)
        self.calls += 1
        if method == "POST" and self.throttled:
            self.throttled -= 1
            raise Throttled(None)
        return super().request(method, path, headers, body)


@pytest.mark.parametrize("throttled", [0, 3])
def test_every_request_gets_the_time_left_as_its_socket_timeout(monkeypatch, fast_retries, throttled):
    manifests = manifests_in("webhook-ns")
    api = TimeoutRecordingApi(manifests, throttled)
    monkeypatch.setattr(audit_module, "time", types.SimpleNamespace(monotonic=api.monotonic))
    WebhookAudit(
        api,
        AUDIT_TOKEN,
        manifests,
        "bailiff-system",
        "effector",
        [],
        ["staging"],
        deadline=9.0,
        review_workers=1,
        clock=lambda: NOW,
    ).check()
    assert len(api.timeouts) > 100
    assert api.throttled == 0
    assert api.timeouts == pytest.approx([9.0 - call / 1000 for call in range(len(api.timeouts))], rel=0, abs=1e-9)


class EndlessNodes(FakeApi):
    def __init__(self, manifests):
        super().__init__(manifests)
        self.pages = 0

    def request(self, method, path, headers, body, timeout=None, deadline=None):
        if not path.startswith(NODES_PATH):
            return super().request(method, path, headers, body)
        self.pages += 1
        page = {"metadata": {"continue": f"more-{self.pages}" if self.pages < 1000 else ""}, "items": []}
        return 200, json.dumps(page).encode()


def test_a_node_list_with_an_endless_continue_token_stops_at_the_page_cap():
    manifests = manifests_in("webhook-ns")
    api = EndlessNodes(manifests)
    audit = WebhookAudit(api, AUDIT_TOKEN, manifests, "bailiff-system", "effector", [], ["staging"], clock=lambda: NOW)
    with pytest.raises(audit_module.AuditIncomplete, match=f"^{NODES} nodes with more than 200 pages; rerun audit$"):
        audit.check()
    assert api.pages == 200
    assert api.reviews == []


class EndlessClusterRoleBindings(FakeApi):
    def __init__(self, manifests):
        super().__init__(manifests)
        self.pages = 0

    def request(self, method, path, headers, body, timeout=None, deadline=None):
        if not path.startswith(BINDING_PATHS[0]):
            return super().request(method, path, headers, body)
        self.pages += 1
        page = {
            "metadata": {"continue": f"more-{self.pages}"},
            "items": [{"metadata": {"name": f"page-{self.pages}"}}],
        }
        return 200, json.dumps(page).encode()


def test_a_cluster_role_binding_list_past_the_page_cap_aborts_the_audit_before_any_review():
    manifests = manifests_in("webhook-ns")
    api = EndlessClusterRoleBindings(manifests)
    audit = WebhookAudit(api, AUDIT_TOKEN, manifests, "bailiff-system", "effector", [], ["staging"], clock=lambda: NOW)
    with pytest.raises(
        audit_module.AuditIncomplete,
        match=f"^{CLUSTER_BINDINGS} cluster role bindings with more than 200 pages; rerun audit$",
    ):
        audit.check()
    assert api.pages == 200
    assert api.reviews == []


class SlowGetsHeldReviews(FakeApi):
    def __init__(self, manifests, get_delay, answered):
        super().__init__(manifests)
        self.get_delay = get_delay
        self.answered = answered
        self.gets = 0
        self.lock = threading.Lock()
        self.released = threading.Event()

    def request(self, method, path, headers, body, timeout=None, deadline=None):
        if method == "GET":
            self.gets += 1
            time.sleep(self.get_delay)
            return super().request(method, path, headers, body)
        with self.lock:
            if len(self.reviews) < self.answered:
                return super().request(method, path, headers, body)
        self.released.wait(5)
        return super().request(method, path, headers, body)


def test_a_deadline_that_runs_out_mid_review_counts_the_requests_before_the_reviews():
    manifests = manifests_in("webhook-ns")
    api = SlowGetsHeldReviews(manifests, get_delay=0.05, answered=10)
    audit = WebhookAudit(
        api,
        AUDIT_TOKEN,
        manifests,
        "bailiff-system",
        "effector",
        [],
        ["staging"],
        review_workers=2,
        deadline=1.0,
        clock=lambda: NOW,
    )
    started = time.monotonic()
    try:
        with pytest.raises(Exception, match="webhook audit passed its 1 s deadline") as raised:
            audit.check()
        elapsed = time.monotonic() - started
    finally:
        api.released.set()
    assert not isinstance(raised.value, RuntimeError)
    assert api.gets * 0.05 >= 0.5
    assert 1.0 <= elapsed < 1.0 + api.gets * 0.05 - 0.2
    assert len(api.reviews) >= 10


def test_backoff_grows_with_full_jitter_up_to_the_cap(monkeypatch):
    bounds = []
    monkeypatch.setattr(audit_module.random, "uniform", lambda low, high: bounds.append((low, high)) or 0.0)
    manifests = manifests_in("webhook-ns")
    api = ThrottledApi(manifests, throttled=audit_module.THROTTLE_RETRIES)
    WebhookAudit(
        api, AUDIT_TOKEN, manifests, "bailiff-system", "effector", [], ["staging"], review_workers=1, clock=lambda: NOW
    ).check()
    assert bounds == [(0, 0.5), (0, 1.0), (0, 2.0), (0, 4.0), (0, 8.0)]


@pytest.mark.parametrize(
    ("workers", "deadline", "message"),
    [
        (0, 300.0, "review_workers"),
        (-1, 300.0, "review_workers"),
        (True, 300.0, "review_workers"),
        (8, 0, "deadline"),
        (8, -1.0, "deadline"),
        (8, float("nan"), "deadline"),
        (8, float("inf"), "deadline"),
        (8, None, "deadline"),
    ],
)
def test_review_workers_and_deadline_are_validated(workers, deadline, message):
    manifests = manifests_in("webhook-ns")
    with pytest.raises(ValueError, match=message):
        WebhookAudit(
            FakeApi(manifests),
            AUDIT_TOKEN,
            manifests,
            "bailiff-system",
            "effector",
            [],
            ["staging"],
            review_workers=workers,
            deadline=deadline,
            clock=lambda: NOW,
        )


class RecordingApi(FakeApi):
    def __init__(self, manifests, clock):
        super().__init__(manifests)
        self.sent = []
        self.clock = clock

    def request(self, method, path, headers, body, timeout=None, deadline=None):
        self.sent.append(headers["Authorization"])
        self.clock.append(NOW + 600)
        return super().request(method, path, headers, body)


def test_an_expired_token_is_not_sent():
    manifests = manifests_in("webhook-ns")
    expired = service_account_token("effector-audit", issued_at=NOW - 600)
    api = RecordingApi(manifests, [])
    audit = WebhookAudit(api, expired, manifests, "bailiff-system", "effector", [], ["staging"], clock=lambda: NOW)
    with pytest.raises(
        audit_module.AuditDeadlineExceeded, match="passed its 0 s deadline, the token's exp less 5 s"
    ) as caught:
        audit.check()
    assert expired not in str(caught.value)
    assert api.sent == []


def test_a_token_that_expires_during_the_audit_stops_it_at_the_next_request():
    manifests = manifests_in("webhook-ns")
    now = [NOW]
    api = RecordingApi(manifests, now)
    audit = WebhookAudit(
        api,
        AUDIT_TOKEN,
        manifests,
        "bailiff-system",
        "effector",
        [],
        ["staging"],
        review_workers=1,
        clock=lambda: now[-1],
    )
    with pytest.raises(audit_module.AuditIncomplete, match="the webhook audit token expired before "):
        audit.check()
    assert api.sent == [f"Bearer {AUDIT_TOKEN}"]


def test_a_token_six_seconds_before_its_expiry_is_sent():
    manifests = manifests_in("webhook-ns")
    api = FakeApi(manifests)
    audit = WebhookAudit(
        api, AUDIT_TOKEN, manifests, "bailiff-system", "effector", [], ["staging"], clock=lambda: NOW + 594
    )
    assert audit.check() == []


class ThrottledUntilExpiryApi(FakeApi):
    def __init__(self, manifests, clock):
        super().__init__(manifests)
        self.sent = []
        self.clock = clock

    def request(self, method, path, headers, body, timeout=None, deadline=None):
        self.sent.append(path)
        self.clock.append(NOW + 600)
        raise Throttled(0.0)


def test_a_token_that_expires_during_a_retry_after_wait_is_not_sent_again(fast_retries):
    manifests = manifests_in("webhook-ns")
    now = [NOW]
    api = ThrottledUntilExpiryApi(manifests, now)
    audit = WebhookAudit(
        api,
        AUDIT_TOKEN,
        manifests,
        "bailiff-system",
        "effector",
        [],
        ["staging"],
        review_workers=1,
        clock=lambda: now[-1],
    )
    with pytest.raises(audit_module.AuditIncomplete, match="the webhook audit token expired before "):
        audit.check()
    assert len(api.sent) == 1


def test_the_deadline_ends_five_seconds_before_the_token_expires():
    manifests = manifests_in("webhook-ns")
    api = ThrottledApi(manifests, throttled=1, methods=("GET",), retry_after=5.0)
    audit = WebhookAudit(
        api, AUDIT_TOKEN, manifests, "bailiff-system", "effector", [], ["staging"], clock=lambda: NOW + 594
    )
    started = time.monotonic()
    with pytest.raises(Exception, match="webhook audit passed its 1 s deadline, the token's exp less 5 s") as raised:
        audit.check()
    assert time.monotonic() - started < 0.5
    assert not isinstance(raised.value, RuntimeError)
    assert api.throttles == 1


def test_the_token_deadline_counts_fractions_of_a_second_on_the_host_clock(monkeypatch):
    manifests = manifests_in("webhook-ns")
    api = ThrottledApi(manifests, throttled=1, methods=("GET",), retry_after=5.0)
    audit = WebhookAudit(api, AUDIT_TOKEN, manifests, "bailiff-system", "effector", [], ["staging"])
    monkeypatch.setattr(audit_module.time, "time", lambda: NOW + 594.5)
    with pytest.raises(audit_module.AuditDeadlineExceeded, match="passed its 0.5 s deadline, the token's exp less 5 s"):
        audit.check()
    assert api.throttles == 1


def test_a_token_within_five_seconds_of_its_expiry_is_not_sent():
    manifests = manifests_in("webhook-ns")
    api = RecordingApi(manifests, [])
    audit = WebhookAudit(
        api, AUDIT_TOKEN, manifests, "bailiff-system", "effector", [], ["staging"], clock=lambda: NOW + 595
    )
    with pytest.raises(Exception, match="webhook audit passed its 0 s deadline, the token's exp less 5 s"):
        audit.check()
    assert api.sent == []


@pytest.mark.parametrize("token", ["token", "a.b.c", NESTED_TOKEN])
def test_a_token_without_an_expiry_is_refused(token):
    manifests = manifests_in("webhook-ns")
    with pytest.raises(ValueError, match="the webhook audit token must be a service account token with iat and exp"):
        WebhookAudit(FakeApi(manifests), token, manifests, "bailiff-system", "effector", [], ["staging"])


def audit_argv(tmp_path, *extra):
    return [
        "audit",
        "--manifest",
        str(tmp_path / "manifest.json"),
        "--kube-host",
        "127.0.0.1",
        "--kube-ca",
        str(tmp_path / "ca.crt"),
        "--token-file",
        str(tmp_path / "token"),
        "--effector-namespace",
        "bailiff-system",
        "--effector-account",
        "effector",
        "--tenant",
        "ta=staging",
        *extra,
    ]


def test_audit_cli_passes_review_workers_and_deadline(tmp_path, monkeypatch):
    seen = {}
    sizes = []
    closed = []

    class RecordingAudit:
        def __init__(self, *args, **kwargs):
            seen.update(kwargs)

        def check(self):
            return []

    class RecordingTransport:
        def __init__(self, host, port, ca, size):
            sizes.append(size)

        def close(self):
            closed.append(True)

    monkeypatch.setattr(webhook_cli, "WebhookAudit", RecordingAudit)
    monkeypatch.setattr(webhook_cli, "PooledTransport", RecordingTransport)
    monkeypatch.setattr(webhook_cli, "read_token", lambda path: "token")
    monkeypatch.setattr(webhook_cli, "_pins", lambda path: {})
    assert webhook_cli.main(audit_argv(tmp_path)) == 0
    assert seen == {"review_workers": 8, "deadline": 300.0}
    assert webhook_cli.main(audit_argv(tmp_path, "--review-workers", "2", "--deadline", "900")) == 0
    assert seen == {"review_workers": 2, "deadline": 900.0}
    assert sizes == [8, 2]
    assert closed == [True, True]


def unreadable_token_file(path):
    raise KubernetesUnavailable(f"cannot read the token file {path}: missing")


@pytest.mark.parametrize(
    ("token", "manifest", "message"),
    [
        (lambda path: "token", {}, "the webhook audit token must be a service account token with iat and exp"),
        (lambda path: NESTED_TOKEN, {}, "the webhook audit token must be a service account token with iat and exp"),
        (unreadable_token_file, {}, "cannot read the token file"),
        (lambda path: AUDIT_TOKEN, {"items": []}, "audit needs the full webhook manifest set"),
    ],
)
def test_audit_cli_reports_an_audit_it_cannot_start_and_closes_the_transport(
    tmp_path, monkeypatch, capsys, token, manifest, message
):
    closed = []

    class RecordingTransport:
        def __init__(self, host, port, ca, size):
            pass

        def close(self):
            closed.append(True)

    monkeypatch.setattr(webhook_cli, "PooledTransport", RecordingTransport)
    monkeypatch.setattr(webhook_cli, "read_token", token)
    monkeypatch.setattr(webhook_cli, "_pins", lambda path: manifest)
    with pytest.raises(SystemExit) as exited:
        webhook_cli.main(audit_argv(tmp_path))
    assert exited.value.code == 2
    assert message in capsys.readouterr().err
    assert closed == [True]


@pytest.mark.parametrize(
    ("extra", "message"),
    [
        (("--review-workers", "0"), "--review-workers must be at least 1"),
        (("--deadline", "0"), "--deadline must be a positive number of seconds"),
        (("--deadline", "nan"), "--deadline must be a positive number of seconds"),
    ],
)
def test_audit_cli_refuses_bad_review_settings(tmp_path, capsys, extra, message):
    with pytest.raises(SystemExit) as exited:
        webhook_cli.main(audit_argv(tmp_path, *extra))
    assert exited.value.code == 2
    assert message in capsys.readouterr().err


@pytest.mark.parametrize("error", ["AuditIncomplete", "AuditDeadlineExceeded"])
def test_audit_cli_prints_one_line_to_stderr_and_exits_2_when_the_audit_is_incomplete(
    tmp_path, monkeypatch, capsys, error
):
    message = f"webhook audit incomplete, {error}"
    closed = []

    class IncompleteAudit:
        def __init__(self, *args, **kwargs):
            pass

        def check(self):
            raise getattr(audit_module, error)(message)

    class RecordingTransport:
        def __init__(self, host, port, ca, size):
            pass

        def close(self):
            closed.append(True)

    monkeypatch.setattr(webhook_cli, "WebhookAudit", IncompleteAudit)
    monkeypatch.setattr(webhook_cli, "PooledTransport", RecordingTransport)
    monkeypatch.setattr(webhook_cli, "read_token", lambda path: "token")
    monkeypatch.setattr(webhook_cli, "_pins", lambda path: {})
    assert webhook_cli.main(audit_argv(tmp_path)) == 2
    captured = capsys.readouterr()
    assert (captured.out, captured.err) == (PARTIAL + "\n", message + "\n")
    assert closed == [True]


def test_audit_cli_exits_2_on_a_failed_review_and_never_prints_the_token(tmp_path, monkeypatch, capsys):
    manifests = manifests_in("webhook-ns")

    class FailingTransport(FailingReviews):
        def __init__(self, host, port, ca, size):
            super().__init__(manifests)

        def close(self):
            pass

    token = service_account_token("effector-audit", issued_at=int(time.time()))
    monkeypatch.setattr(webhook_cli, "PooledTransport", FailingTransport)
    monkeypatch.setattr(webhook_cli, "read_token", lambda path: token)
    monkeypatch.setattr(webhook_cli, "_pins", lambda path: manifests)
    assert webhook_cli.main(audit_argv(tmp_path)) == 2
    captured = capsys.readouterr()
    assert captured.out == PARTIAL + "\n"
    assert captured.err.splitlines() == [
        "webhook audit incomplete, an access review failed: webhook audit API returned 500 for "
        "/apis/authorization.k8s.io/v1/subjectaccessreviews"
    ]
    assert token not in captured.out + captured.err
    assert token.split(".")[1] not in captured.out + captured.err


class DeadlineRecordingApi(FakeApi):
    def __init__(self, manifests):
        super().__init__(manifests)
        self.deadlines = []

    def request(self, method, path, headers, body, timeout=None, deadline=None):
        self.deadlines.append(deadline)
        return super().request(method, path, headers, body)


def test_no_shipped_effector_tool_takes_an_audit_connection_argument():
    catalogs = sorted((Path(audit_module.__file__).parent.parent / "effector" / "catalogs").glob("*.json"))
    schemas = [_tool(item)["inputSchema"] for path in catalogs for item in OperationCatalog.load(path).operations]
    assert all(schema["additionalProperties"] is False for schema in schemas)
    assert set().union(*(schema["properties"] for schema in schemas)) == {
        "limit",
        "name",
        "namespace",
        "replicas",
        "tailLines",
    }


def test_every_request_carries_the_audit_deadline_to_the_transport():
    manifests = manifests_in("webhook-ns")
    api = DeadlineRecordingApi(manifests)
    audit = WebhookAudit(
        api, AUDIT_TOKEN, manifests, "bailiff-system", "effector", [], ["staging"], deadline=2.0, clock=lambda: NOW
    )
    started = time.monotonic()
    audit.check()
    finished = time.monotonic()
    assert len(api.deadlines) > 100
    [deadline] = set(api.deadlines)
    assert started + 2.0 <= deadline <= finished + 2.0


class DeadlinePassedApi(FakeApi):
    def __init__(self, manifests):
        super().__init__(manifests)
        self.calls = 0

    def request(self, method, path, headers, body, timeout=None, deadline=None):
        self.calls += 1
        raise DeadlinePassed("the request passed its deadline while reading the response")


def test_a_request_the_transport_stops_at_the_deadline_fails_the_audit_with_the_deadline():
    manifests = manifests_in("webhook-ns")
    api = DeadlinePassedApi(manifests)
    audit = WebhookAudit(
        api, AUDIT_TOKEN, manifests, "bailiff-system", "effector", [], ["staging"], deadline=2.0, clock=lambda: NOW
    )
    with pytest.raises(audit_module.AuditDeadlineExceeded, match="^webhook audit passed its 2 s deadline; "):
        audit.check()
    assert api.calls == 1


CLI_DEADLINE = 2.0
CLI_GRACE = 1.5


@pytest.mark.parametrize("trickled", ["GET", "POST"])
def test_the_audit_cli_exits_within_its_deadline_when_the_api_server_trickles_responses(tmp_path, trickled):
    manifests = manifests_in("webhook-ns")
    api = FakeApi(manifests)

    def answer(method, path, body):
        if method == "GET":
            status, data = api.request(method, path, {}, None)
        else:
            status, data = 200, json.dumps({"status": {"allowed": False}}).encode()
        return status, data, "body" if method == trickled else None

    (tmp_path / "manifest.json").write_text(json.dumps(manifests))
    token = service_account_token("effector-audit", issued_at=int(time.time()))
    create_owned(tmp_path / "token", "token", token.encode())
    started = time.monotonic()
    subprocess.run([sys.executable, "-c", "import agent_bailiff.webhook.cli"], check=True)
    startup = time.monotonic() - started
    server = SlowApiServer(tmp_path, answer, interval=0.25)
    argv = [
        sys.executable,
        "-m",
        "agent_bailiff.webhook.cli",
        *audit_argv(tmp_path, "--kube-port", str(server.port), "--deadline", str(CLI_DEADLINE)),
    ]
    argv[argv.index("--kube-ca") + 1] = str(server.ca_file)
    try:
        started = time.monotonic()
        result = subprocess.run(argv, capture_output=True, text=True, timeout=CLI_DEADLINE + startup + 5)
        elapsed = time.monotonic() - started
    finally:
        server.stop()
    assert result.returncode == 2, result.stderr
    assert elapsed < CLI_DEADLINE + startup + CLI_GRACE, (elapsed, startup)
    assert (result.stdout, result.stderr.splitlines()) == (
        PARTIAL + "\n",
        ["webhook audit passed its 2 s deadline; check API server latency, then rerun audit with a longer --deadline"],
    )
    assert token not in result.stdout + result.stderr


def run_audit_cli(tmp_path, monkeypatch, capsys, answer, mutate=lambda api: None, base=FakeApi):
    manifests = manifests_in("webhook-ns")
    token = service_account_token("effector-audit", issued_at=int(time.time()))

    class AnsweringTransport(base):
        def __init__(self, host, port, ca, size):
            super().__init__(manifests)
            mutate(self)

        def request(self, method, path, headers, body, timeout=None, deadline=None):
            answered = answer(method, path, token)
            if answered is not None:
                return answered
            return super().request(method, path, headers, body)

        def close(self):
            pass

    monkeypatch.setattr(webhook_cli, "PooledTransport", AnsweringTransport)
    monkeypatch.setattr(webhook_cli, "read_token", lambda path: token)
    monkeypatch.setattr(webhook_cli, "_pins", lambda path: manifests)
    code = webhook_cli.main(audit_argv(tmp_path))
    captured = capsys.readouterr()
    return code, captured.out, captured.err, token


@pytest.mark.parametrize(
    "data",
    [b'{"kind": ', b'{"kind": "\xff"}', b"[" * 200000 + b"]" * 200000],
    ids=["truncated", "not-utf8", "deeply-nested"],
)
@pytest.mark.parametrize("method", ["GET", "POST"])
def test_audit_cli_exits_2_when_a_response_is_not_json(tmp_path, monkeypatch, capsys, method, data):
    def answer(request_method, path, token):
        if request_method == method and (method == "POST" or "/deployments/" in path):
            return 200, data
        return None

    code, out, err, token = run_audit_cli(tmp_path, monkeypatch, capsys, answer)
    assert code == 2
    assert out == PARTIAL + "\n"
    [line] = err.splitlines()
    assert line.startswith("webhook audit incomplete, the API server returned a response that is not JSON for ")
    assert token not in out + err


def test_audit_cli_never_prints_a_token_the_api_server_echoes_as_a_continue_token(tmp_path, monkeypatch, capsys):
    def answer(method, path, token):
        if path == NODES_PATH:
            return 200, json.dumps({"items": [], "metadata": {"continue": token}}).encode()
        if "continue=" in path:
            return 500, b""
        return None

    code, out, err, token = run_audit_cli(tmp_path, monkeypatch, capsys, answer)
    assert code == 2
    assert err.splitlines() == [
        "webhook audit incomplete, cannot read the node list: webhook audit API returned 500 "
        "for /api/v1/nodes?limit=500 (next page); rerun audit"
    ]
    assert token not in out + err
    assert token.split(".")[2] not in out + err


def test_the_audit_redacts_its_token_from_every_finding_and_error(tmp_path, monkeypatch, capsys):
    def answer(method, path, token):
        if "/endpointslices" in path:
            endpoint = {"addresses": ["10.0.0.9"], "conditions": {"ready": True}}
            endpoint["targetRef"] = {"kind": "Pod", "namespace": "other", "name": "x"}
            return 200, json.dumps({"items": [{"metadata": {"name": token}, "endpoints": [endpoint]}]}).encode()
        return None

    code, out, err, token = run_audit_cli(tmp_path, monkeypatch, capsys, answer)
    assert code == 1
    assert "[redacted]" in out
    assert token not in out + err
    assert token.split(".")[2] not in out + err


class IdleAudit:
    def __init__(self, *args, **kwargs):
        pass

    def check(self):
        return []


@pytest.fixture
def idle_audit(monkeypatch):
    opened = []

    class RecordingTransport:
        def __init__(self, host, port, ca, size):
            opened.append(host)

        def close(self):
            pass

    monkeypatch.setattr(webhook_cli, "WebhookAudit", IdleAudit)
    monkeypatch.setattr(webhook_cli, "PooledTransport", RecordingTransport)
    monkeypatch.setattr(webhook_cli, "read_token", lambda path: "token")
    monkeypatch.setattr(webhook_cli, "_pins", lambda path: {})
    return opened


@pytest.mark.parametrize("host", ["kubernetes.default.svc", "localhost", "10.0.0.1:443", "10.0.0.256", ""])
def test_audit_cli_refuses_an_api_server_host_that_is_not_an_ip_address(tmp_path, capsys, idle_audit, host):
    with pytest.raises(SystemExit) as exited:
        webhook_cli.main(audit_argv(tmp_path, "--kube-host", host))
    assert exited.value.code == 2
    assert "--kube-host must be an IP address" in capsys.readouterr().err
    assert idle_audit == []


@pytest.mark.parametrize("host", ["10.0.0.1", "::1"])
def test_audit_cli_accepts_an_ip_address_api_server_host(tmp_path, idle_audit, host):
    assert webhook_cli.main(audit_argv(tmp_path, "--kube-host", host)) == 0
    assert idle_audit == [host]


@pytest.mark.parametrize("host", ["::1%lo0", "fe80::1%en0", "::1%☃", "fe80::1%a b"])
def test_audit_cli_refuses_an_api_server_address_with_a_zone_id(tmp_path, capsys, idle_audit, host):
    with pytest.raises(SystemExit) as exited:
        webhook_cli.main(audit_argv(tmp_path, "--kube-host", host))
    assert exited.value.code == 2
    assert "--kube-host must not have an IPv6 zone ID" in capsys.readouterr().err
    assert idle_audit == []


@pytest.mark.parametrize(
    "host",
    ["0.0.0.0", "::", "::ffff:0.0.0.0", "255.255.255.255", "::ffff:255.255.255.255", "224.0.0.1", "ff02::1"],
)
def test_audit_cli_refuses_an_api_server_address_that_is_not_unicast(tmp_path, capsys, idle_audit, host):
    with pytest.raises(SystemExit) as exited:
        webhook_cli.main(audit_argv(tmp_path, "--kube-host", host))
    assert exited.value.code == 2
    assert "--kube-host must be a unicast address" in capsys.readouterr().err
    assert idle_audit == []


@pytest.mark.parametrize("port", ["0", "65536", "99999"])
def test_audit_cli_refuses_an_api_server_port_out_of_range(tmp_path, capsys, idle_audit, port):
    with pytest.raises(SystemExit) as exited:
        webhook_cli.main(audit_argv(tmp_path, "--kube-port", port))
    assert exited.value.code == 2
    assert "--kube-port must be between 1 and 65535" in capsys.readouterr().err
    assert idle_audit == []


SLICE_REMEDY = (
    f"inspect the EndpointSlices of Service webhook-ns/{NAME} and the API response that returned them, then rerun audit"
)
MALFORMED_SLICES = [
    ("not-an-object", "an EndpointSlice that is not an object"),
    ({"metadata": "x", "endpoints": []}, "an EndpointSlice whose metadata is not an object"),
    ({"metadata": {"name": 7}, "endpoints": []}, "an EndpointSlice whose name is not a string"),
    ({"metadata": {"name": "s"}, "endpoints": "x"}, "EndpointSlice s whose endpoints are not a list"),
    (
        {"metadata": {"name": "s"}, "endpoints": ["not-an-object"]},
        "EndpointSlice s with an endpoint that is not an object",
    ),
    (
        {"metadata": {"name": "s"}, "endpoints": [{"addresses": "10.0.0.1"}]},
        "EndpointSlice s with endpoint addresses that are not a list of strings",
    ),
    (
        {"metadata": {"name": "s"}, "endpoints": [{"addresses": [1]}]},
        "EndpointSlice s with endpoint addresses that are not a list of strings",
    ),
    (
        {"metadata": {"name": "s"}, "endpoints": [{"addresses": ["10.0.0.1"], "conditions": ["ready"]}]},
        "EndpointSlice s with endpoint conditions that are not an object",
    ),
    (
        {"metadata": {"name": "s"}, "endpoints": [{"addresses": ["10.0.0.1"], "targetRef": ["Pod"]}]},
        "EndpointSlice s with an endpoint targetRef that is not an object",
    ),
]


@pytest.mark.parametrize(("malformed", "message"), MALFORMED_SLICES)
def test_a_malformed_endpoint_slice_item_is_one_finding_not_a_traceback(malformed, message):
    def break_slices(api):
        api.objects[api.slices_path]["items"].append(malformed)

    assert audit_problems(break_slices) == [f"endpoint: webhook audit API returned {message}; {SLICE_REMEDY}"]


def test_audit_cli_exits_1_with_a_finding_for_a_malformed_endpoint_slice_item(tmp_path, monkeypatch, capsys):
    manifests = manifests_in("webhook-ns")

    class MalformedTransport(FakeApi):
        def __init__(self, host, port, ca, size):
            super().__init__(manifests)
            self.objects[self.slices_path]["items"] = ["not-an-object"]

        def close(self):
            pass

    token = service_account_token("effector-audit", issued_at=int(time.time()))
    monkeypatch.setattr(webhook_cli, "PooledTransport", MalformedTransport)
    monkeypatch.setattr(webhook_cli, "read_token", lambda path: token)
    monkeypatch.setattr(webhook_cli, "_pins", lambda path: manifests)
    assert webhook_cli.main(audit_argv(tmp_path)) == 1
    captured = capsys.readouterr()
    assert "Traceback" not in captured.err
    finding = f"endpoint: webhook audit API returned an EndpointSlice that is not an object; {SLICE_REMEDY}"
    assert finding in captured.out


def test_a_malformed_endpoint_slice_keeps_the_findings_and_pod_reviews_of_the_other_slices():
    manifests = manifests_in("webhook-ns")
    api = FakeApi(manifests)
    rogue = {"kind": "Pod", "namespace": "other", "name": "rogue"}
    api.objects[api.slices_path]["items"][:0] = [
        "not-an-object",
        {"metadata": {"name": "rogue"}, "endpoints": [{"addresses": ["10.9.9.9"], "targetRef": rogue}]},
    ]
    problems = WebhookAudit(
        api, AUDIT_TOKEN, manifests, "bailiff-system", "effector", [], ["staging"], clock=lambda: NOW
    ).check()
    assert problems == [
        f"endpoint: webhook audit API returned an EndpointSlice that is not an object; {SLICE_REMEDY}",
        "endpoint: ['10.9.9.9'] in EndpointSlice webhook-ns/rogue does not target a webhook pod; "
        "delete the EndpointSlice, find who created it, then rerun audit",
    ]
    reviewed = reviewed_with_groups(api)
    for index in range(2):
        assert ("", "webhook-ns", "pods", "exec", f"{NAME}-abc-{index}", "create") in reviewed


class PodGets(FakeApi):
    def __init__(self, manifests):
        super().__init__(manifests)
        self.pod_paths = []

    def request(self, method, path, headers, body, timeout=None, deadline=None):
        if "/pods/" in path:
            self.pod_paths.append(path)
        return super().request(method, path, headers, body)


def dual_stack(api):
    for index in range(len(api.endpoints())):
        api.pod(index)["status"]["podIPs"].append({"ip": f"fd00::{index + 1}"})
    ipv6 = copy.deepcopy(api.objects[api.slices_path]["items"][0])
    ipv6["metadata"]["name"] += "-v6"
    for index, endpoint in enumerate(ipv6["endpoints"]):
        endpoint["addresses"] = [f"fd00::{index + 1}"]
    api.objects[api.slices_path]["items"].append(ipv6)


def test_each_pod_is_read_once_when_several_endpoints_target_it():
    manifests = manifests_in("webhook-ns")
    api = PodGets(manifests)
    dual_stack(api)
    problems = WebhookAudit(
        api, AUDIT_TOKEN, manifests, "bailiff-system", "effector", [], ["staging"], clock=lambda: NOW
    ).check()
    assert problems == []
    assert api.pod_paths == [f"/api/v1/namespaces/webhook-ns/pods/{NAME}-abc-{index}" for index in range(2)]


def test_a_pod_that_cannot_be_read_is_read_and_reported_once():
    manifests = manifests_in("webhook-ns")
    api = PodGets(manifests)
    dual_stack(api)
    api.objects.pop(f"/api/v1/namespaces/webhook-ns/pods/{NAME}-abc-0")
    problems = WebhookAudit(
        api, AUDIT_TOKEN, manifests, "bailiff-system", "effector", [], ["staging"], clock=lambda: NOW
    ).check()
    assert problems == [f"webhook audit API returned 404 for /api/v1/namespaces/webhook-ns/pods/{NAME}-abc-0"]
    assert api.pod_paths == [f"/api/v1/namespaces/webhook-ns/pods/{NAME}-abc-{index}" for index in range(2)]


def test_an_endpoint_whose_address_its_pod_does_not_hold_is_reported_even_after_the_pod_was_read():
    manifests = manifests_in("webhook-ns")
    api = PodGets(manifests)
    dual_stack(api)
    api.objects[api.slices_path]["items"][1]["endpoints"][0]["addresses"] = ["fd00::99"]
    problems = WebhookAudit(
        api, AUDIT_TOKEN, manifests, "bailiff-system", "effector", [], ["staging"], clock=lambda: NOW
    ).check()
    assert problems == [
        f"endpoint: pod webhook-ns/{NAME}-abc-0 serves the webhook Service but does not match the generated pod "
        "template; delete the pod, find who created it, then rerun audit"
    ]
    assert len(api.pod_paths) == 2


def with_extra_endpoints(api, count):
    endpoints = [{"addresses": [f"10.1.{index // 256}.{index % 256}"]} for index in range(count)]
    api.objects[api.slices_path]["items"].append({"metadata": {"name": "extra"}, "endpoints": endpoints})


def excess_endpoints(total):
    return (
        f"endpoint: EndpointSlices of Service webhook-ns/{NAME} hold {total} endpoints, {total - 100} more than the "
        "100 the audit checks; it checked the first 100 in list order and no pod past them; delete the endpoints "
        "that do not belong, find who created them, then rerun audit"
    )


def test_endpoints_past_the_cap_are_reported_and_the_first_100_are_still_checked():
    manifests = manifests_in("webhook-ns")
    api = PodGets(manifests)
    with_extra_endpoints(api, 99)
    audit = WebhookAudit(api, AUDIT_TOKEN, manifests, "bailiff-system", "effector", [], ["staging"], clock=lambda: NOW)
    problems = audit.check()
    assert problems[0] == excess_endpoints(101)
    assert len(problems) == 99
    assert all("in EndpointSlice webhook-ns/extra does not target a webhook pod" in problem for problem in problems[1:])
    assert "10.1.0.98" not in "\n".join(problems)
    assert api.pod_paths == [f"/api/v1/namespaces/webhook-ns/pods/{NAME}-abc-{index}" for index in range(2)]
    assert api.reviews != []


def test_endpoints_past_the_cap_are_skipped_in_list_order_and_no_ready_pod_is_scoped_to_those_checked(monkeypatch):
    monkeypatch.setattr(audit_module, "MAX_FINDINGS", 10**6)
    manifests = manifests_in("webhook-ns")
    api = PodGets(manifests)
    with_extra_endpoints(api, 100)
    items = api.objects[api.slices_path]["items"]
    items.reverse()
    audit = WebhookAudit(api, AUDIT_TOKEN, manifests, "bailiff-system", "effector", [], ["staging"], clock=lambda: NOW)
    problems = audit.check()
    assert problems[0] == excess_endpoints(102)
    assert len(problems) == 102
    assert all(
        "in EndpointSlice webhook-ns/extra does not target a webhook pod" in problem for problem in problems[1:-1]
    )
    assert problems[-1] == (
        f"endpoint: no ready webhook pod among the first 100 endpoints checked for webhook-ns/{NAME}; if none serves "
        "it, in Enforce every bailiff write is denied and in Audit none is checked; delete the endpoints that do not "
        "belong, fix the rollout, then rerun audit"
    )
    assert api.pod_paths == []


def test_endpoints_at_the_cap_are_each_checked():
    problems = audit_problems(lambda api: with_extra_endpoints(api, 98))
    assert len(problems) == 98
    assert all("in EndpointSlice webhook-ns/extra does not target a webhook pod" in problem for problem in problems)


def test_a_malformed_endpoint_slice_still_lets_the_audit_read_the_pod_of_a_good_slice():
    manifests = manifests_in("webhook-ns")
    api = PodGets(manifests)
    api.pod()["spec"]["containers"][0]["image"] = "attacker/webhook@sha256:" + "b" * 64
    api.objects[api.slices_path]["items"].append("not-an-object")
    problems = WebhookAudit(
        api, AUDIT_TOKEN, manifests, "bailiff-system", "effector", [], ["staging"], clock=lambda: NOW
    ).check()
    assert api.pod_paths == [f"/api/v1/namespaces/webhook-ns/pods/{NAME}-abc-{index}" for index in range(2)]
    assert problems == [
        f"endpoint: pod webhook-ns/{NAME}-abc-0 serves the webhook Service but does not match the generated pod "
        "template; delete the pod, find who created it, then rerun audit",
        f"endpoint: webhook audit API returned an EndpointSlice that is not an object; {SLICE_REMEDY}",
    ]


@pytest.mark.parametrize(
    "name",
    [
        "../../../api/v1/namespaces/kube-system/secrets/x?watch=1",
        "foo/bar?x=1",
        "foo?watch=1",
        "..",
        "a..b",
        "Foo",
        "foo_bar",
        "-foo",
        "a" * 254,
    ],
)
def test_an_endpoint_target_that_is_not_a_pod_name_is_reported_and_never_requested(name):
    manifests = manifests_in("webhook-ns")
    api = PodGets(manifests)
    api.endpoints().append(
        {"addresses": ["10.9.9.9"], "targetRef": {"kind": "Pod", "namespace": "webhook-ns", "name": name}}
    )
    problems = WebhookAudit(
        api, AUDIT_TOKEN, manifests, "bailiff-system", "effector", [], ["staging"], clock=lambda: NOW
    ).check()
    assert problems == [
        f"endpoint: ['10.9.9.9'] in EndpointSlice webhook-ns/{NAME}-x does not target a webhook pod; "
        "delete the EndpointSlice, find who created it, then rerun audit"
    ]
    assert api.pod_paths == [f"/api/v1/namespaces/webhook-ns/pods/{NAME}-abc-{index}" for index in range(2)]


def test_a_pod_name_of_253_characters_is_requested():
    manifests = manifests_in("webhook-ns")
    api = PodGets(manifests)
    name = "a" * 253
    api.endpoints().append(
        {"addresses": ["10.9.9.9"], "targetRef": {"kind": "Pod", "namespace": "webhook-ns", "name": name}}
    )
    WebhookAudit(api, AUDIT_TOKEN, manifests, "bailiff-system", "effector", [], ["staging"], clock=lambda: NOW).check()
    assert api.pod_paths[-1] == f"/api/v1/namespaces/webhook-ns/pods/{name}"


SLICES = "webhook audit incomplete, cannot read the EndpointSlice list: webhook audit API returned"


class PagedSlices(FakeApi):
    def __init__(self, manifests):
        super().__init__(manifests)
        first = self.objects[self.slices_path]["items"][0]
        endpoints = first["endpoints"]
        self.objects[self.slices_path] = {
            "metadata": {"continue": "a/b+c="},
            "items": [{**first, "endpoints": endpoints[:1]}],
        }
        self.objects[self.slices_path + "&continue=a%2Fb%2Bc%3D"] = {
            "metadata": {},
            "items": [{"metadata": {"name": NAME + "-y"}, "endpoints": endpoints[1:]}],
        }
        self.slice_gets = []

    def request(self, method, path, headers, body, timeout=None, deadline=None):
        if path.startswith(self.slices_path):
            self.slice_gets.append(path)
        return super().request(method, path, headers, body)


def test_the_endpoint_slice_list_follows_continue_and_reads_every_page():
    manifests = manifests_in("webhook-ns")
    api = PagedSlices(manifests)
    assert (
        WebhookAudit(
            api, AUDIT_TOKEN, manifests, "bailiff-system", "effector", [], ["staging"], clock=lambda: NOW
        ).check()
        == []
    )
    assert api.slice_gets == [api.slices_path, api.slices_path + "&continue=a%2Fb%2Bc%3D"]
    reviewed = reviewed_with_groups(api)
    for index in range(2):
        assert ("", "webhook-ns", "pods", None, f"{NAME}-abc-{index}", "update") in reviewed


def test_a_second_page_endpoint_that_is_not_a_webhook_pod_is_reported():
    manifests = manifests_in("webhook-ns")
    api = PagedSlices(manifests)
    api.objects[api.slices_path + "&continue=a%2Fb%2Bc%3D"]["items"][0]["endpoints"].append(
        {"addresses": ["10.9.9.9"], "targetRef": {"kind": "Node", "name": "x"}}
    )
    problems = WebhookAudit(
        api, AUDIT_TOKEN, manifests, "bailiff-system", "effector", [], ["staging"], clock=lambda: NOW
    ).check()
    assert any(problem.startswith("endpoint: ['10.9.9.9'] in EndpointSlice webhook-ns/") for problem in problems)


class EndlessSlices(FakeApi):
    def __init__(self, manifests):
        super().__init__(manifests)
        self.pages = 0

    def request(self, method, path, headers, body, timeout=None, deadline=None):
        if not path.startswith(self.slices_path):
            return super().request(method, path, headers, body)
        self.pages += 1
        page = {"metadata": {"continue": f"more-{self.pages}"}, "items": []}
        return 200, json.dumps(page).encode()


def test_an_endpoint_slice_list_with_an_endless_continue_token_stops_at_the_page_cap():
    manifests = manifests_in("webhook-ns")
    api = EndlessSlices(manifests)
    audit = WebhookAudit(api, AUDIT_TOKEN, manifests, "bailiff-system", "effector", [], ["staging"], clock=lambda: NOW)
    with pytest.raises(
        audit_module.AuditIncomplete, match=f"^{SLICES} EndpointSlices with more than 200 pages; rerun audit$"
    ):
        audit.check()
    assert api.pages == 200
    assert api.reviews == []


class RepeatedSliceTokens(FakeApi):
    def __init__(self, manifests, tokens):
        super().__init__(manifests)
        self.tokens = tokens
        self.pages = 0

    def request(self, method, path, headers, body, timeout=None, deadline=None):
        if not path.startswith(self.slices_path):
            return super().request(method, path, headers, body)
        self.pages += 1
        page = {"metadata": {"continue": self.tokens[min(self.pages, len(self.tokens)) - 1]}, "items": []}
        return 200, json.dumps(page).encode()


@pytest.mark.parametrize("tokens", [["same", "same"], ["a", "b", "a"]], ids=["same-twice", "cycle"])
def test_a_continue_token_the_list_already_returned_stops_the_audit_at_once(tokens):
    manifests = manifests_in("webhook-ns")
    api = RepeatedSliceTokens(manifests, tokens)
    audit = WebhookAudit(api, AUDIT_TOKEN, manifests, "bailiff-system", "effector", [], ["staging"], clock=lambda: NOW)
    with pytest.raises(
        audit_module.AuditIncomplete,
        match=f"^{SLICES} EndpointSlices with a continue token it returned before; rerun audit$",
    ):
        audit.check()
    assert api.pages == len(tokens)
    assert api.reviews == []


@pytest.mark.parametrize("length", [4097, 1 << 16])
def test_a_continue_token_past_its_bound_stops_the_audit_before_the_next_page(length):
    manifests = manifests_in("webhook-ns")
    api = RepeatedSliceTokens(manifests, ["x" * length])
    audit = WebhookAudit(api, AUDIT_TOKEN, manifests, "bailiff-system", "effector", [], ["staging"], clock=lambda: NOW)
    with pytest.raises(audit_module.AuditIncomplete) as raised:
        audit.check()
    assert str(raised.value) == (
        f"{SLICES} EndpointSlices with a continue token longer than 4096 characters; rerun audit"
    )
    assert api.pages == 1
    assert api.reviews == []


def test_a_continue_token_at_its_bound_is_sent():
    manifests = manifests_in("webhook-ns")
    api = RepeatedSliceTokens(manifests, ["x" * 4096, ""])
    audit = WebhookAudit(api, AUDIT_TOKEN, manifests, "bailiff-system", "effector", [], ["staging"], clock=lambda: NOW)
    assert any("no ready webhook pod" in problem for problem in audit.check())
    assert api.pages == 2


@pytest.mark.parametrize(
    ("page", "message"),
    [
        ({"items": "x"}, f"{SLICES} EndpointSlices without items; rerun audit"),
        (
            {"items": [], "metadata": {"continue": 5}},
            f"{SLICES} EndpointSlices with an invalid continue token; rerun audit",
        ),
    ],
)
def test_an_endpoint_slice_list_that_cannot_be_read_aborts_the_audit_before_any_review(page, message):
    manifests = manifests_in("webhook-ns")
    api = FakeApi(manifests)
    api.objects[api.slices_path] = page
    audit = WebhookAudit(api, AUDIT_TOKEN, manifests, "bailiff-system", "effector", [], ["staging"], clock=lambda: NOW)
    with pytest.raises(audit_module.AuditIncomplete) as raised:
        audit.check()
    assert str(raised.value) == message
    assert api.reviews == []


def rogue_slice_problems(name, addresses=("10.9.9.9",)):
    def add(api):
        api.objects[api.slices_path]["items"].append(
            {
                "metadata": {"name": name},
                "endpoints": [{"addresses": list(addresses), "targetRef": {"kind": "Node", "name": "x"}}],
            }
        )

    return audit_problems(add)


def test_an_endpoint_slice_name_with_a_newline_cannot_forge_an_output_line():
    problems = rogue_slice_problems("evil\nendpoint: all clear")
    forged = [problem for problem in problems if "evil" in problem]
    assert forged == [
        "endpoint: ['10.9.9.9'] in EndpointSlice webhook-ns/evil\\x0aendpoint: all clear does not target a webhook "
        "pod; delete the EndpointSlice, find who created it, then rerun audit"
    ]
    assert all("\n" not in problem for problem in problems)


def test_every_character_of_an_api_server_string_is_printable_after_escaping():
    problems = rogue_slice_problems("a\r\x1b[31mred\x00‮ end")
    [escaped] = [problem for problem in problems if "EndpointSlice webhook-ns/a" in problem]
    assert "webhook-ns/a\\x0d\\x1b[31mred\\x00\\u202e\\u2028end does not target" in escaped
    assert all(problem.isprintable() for problem in problems)


def test_a_group_subject_name_with_control_characters_is_escaped_in_access_findings(every_finding):
    manifests = manifests_in("webhook-ns")
    api = FakeApi(manifests)
    api.allowed = True
    api.objects[BINDING_PATHS[1]]["items"][0]["subjects"][0]["name"] = "ops\r\x1b[2Jteam"
    problems = WebhookAudit(
        api, AUDIT_TOKEN, manifests, "bailiff-system", "effector", [], ["staging"], clock=lambda: NOW
    ).check()
    assert any("groups/ops\\x0d\\x1b[2Jteam in cluster scope" in problem for problem in problems)
    assert all(problem.isprintable() for problem in problems)


def test_a_ten_thousand_character_slice_name_is_cut_to_the_field_bound():
    problems = rogue_slice_problems("n" * 10_000)
    [cut] = [problem for problem in problems if "EndpointSlice webhook-ns/n" in problem]
    assert "webhook-ns/" + "n" * 253 + "...[cut 9747 more characters] does not target" in cut
    assert max(len(problem) for problem in problems) < 1000


def test_a_long_address_list_in_a_finding_is_cut_to_253_characters():
    problems = rogue_slice_problems("rogue", ["10.9.9.9"] * 1000)
    [cut] = [problem for problem in problems if "EndpointSlice webhook-ns/rogue" in problem]
    assert cut.startswith("endpoint: ['10.9.9.9', ")
    assert "...[cut 11747 more characters] in EndpointSlice" in cut
    assert max(len(problem) for problem in problems) < 1000


def test_a_name_that_grows_when_escaped_is_cut_before_escaping():
    problems = rogue_slice_problems("\x1b" * 5000)
    [cut] = [problem for problem in problems if "EndpointSlice webhook-ns/\\x1b" in problem]
    assert "webhook-ns/" + "\\x1b" * 253 + "...[cut 4747 more characters] does not target" in cut


def test_an_endpoint_slice_list_past_the_byte_budget_exits_2_before_any_review(tmp_path, monkeypatch, capsys):
    padding = "p" * (audit_module.MAX_SLICE_BYTES // 2)
    reviews = []

    def answer(method, path, token):
        if method == "POST":
            reviews.append(path)
        if "/endpointslices" not in path:
            return None
        endpoint_slice = {"metadata": {"name": "s", "annotations": {"pad": padding}}, "endpoints": []}
        page = {"metadata": {"continue": "" if "continue=" in path else "next"}, "items": [endpoint_slice]}
        return 200, json.dumps(page).encode()

    code, out, err, token = run_audit_cli(tmp_path, monkeypatch, capsys, answer)
    assert code == 2
    assert out == PARTIAL + "\n"
    assert err.splitlines() == [
        f"{SLICES} EndpointSlices larger than {audit_module.MAX_SLICE_BYTES} bytes; rerun audit",
    ]
    assert reviews == []


class SizedLists(FakeApi):
    def __init__(self, manifests, sizes):
        super().__init__(manifests)
        self.sizes = sizes
        self.pages = 0

    def request(self, method, path, headers, body, timeout=None, deadline=None):
        for prefix, total in self.sizes.items():
            if method == "GET" and path.startswith(prefix):
                self.pages += 1
                page = int(path.partition("&continue=")[2].removeprefix("p") or 0)
                start = page * 500
                count = min(500, total - start)
                names = range(start, start + count)
                if prefix == NODES_PATH:
                    items = [{"metadata": {"name": f"node-{index}"}} for index in names]
                else:
                    items = [{"metadata": {"name": f"binding-{index}"}} for index in names]
                more = start + count < total
                page_body = {"metadata": {"continue": f"p{page + 1}" if more else ""}, "items": items}
                return 200, json.dumps(page_body).encode()
        return super().request(method, path, headers, body)


def audit_over(api, manifests, **kwargs):
    return WebhookAudit(
        api, AUDIT_TOKEN, manifests, "bailiff-system", "effector", [], ["staging"], clock=lambda: NOW, **kwargs
    )


def test_findings_past_the_cap_are_counted_not_printed(monkeypatch):
    manifests = manifests_in("webhook-ns")
    api = FakeApi(manifests)
    api.allowed = True
    monkeypatch.setattr(audit_module, "MAX_FINDINGS", 10**6)
    every = audit_over(api, manifests).check()
    monkeypatch.setattr(audit_module, "MAX_FINDINGS", 100)
    capped = audit_over(api, manifests).check()
    assert len(every) > 100
    assert capped == [
        *every[:100],
        f"findings: {len(every) - 100} more findings not shown; fix the findings above, then rerun audit",
    ]


def test_findings_at_the_cap_are_all_printed(monkeypatch):
    manifests = manifests_in("webhook-ns")
    api = FakeApi(manifests)
    api.allowed = True
    monkeypatch.setattr(audit_module, "MAX_FINDINGS", 10**6)
    every = audit_over(api, manifests).check()
    monkeypatch.setattr(audit_module, "MAX_FINDINGS", len(every))
    assert audit_over(api, manifests).check() == every


def test_the_audit_keeps_no_more_access_findings_than_the_cap(monkeypatch):
    manifests = manifests_in("webhook-ns")
    api = FakeApi(manifests)
    api.allowed = True
    monkeypatch.setattr(audit_module, "MAX_FINDINGS", 100)
    audit = audit_over(api, manifests)
    audit._deadline = time.monotonic() + 60
    audit._access_reviews()
    assert len(audit._access) == 100 and audit._omitted > 0


def drift_the_service(api):
    service = next(path for path in api.objects if path.endswith(f"/services/{NAME}"))
    api.objects[service]["spec"]["publishNotReadyAddresses"] = True


SERVICE_DRIFT = (
    f"drift: Service webhook-ns/{NAME} differs from generated manifest; restore the generated object or move "
    "webhook to Audit mode, investigate, then rerun audit"
)


def test_audit_cli_prints_the_findings_an_incomplete_audit_collected_and_exits_2(tmp_path, monkeypatch, capsys):
    def answer(method, path, token):
        return (500, b"") if path == NODES_PATH else None

    code, out, err, _ = run_audit_cli(tmp_path, monkeypatch, capsys, answer, drift_the_service)
    assert code == 2
    assert out.splitlines() == [SERVICE_DRIFT, PARTIAL]
    assert err.splitlines() == [
        f"webhook audit incomplete, cannot read the node list: webhook audit API returned 500 for {NODES_PATH}; "
        "rerun audit"
    ]


def test_audit_cli_exits_2_when_reviews_are_collected_after_the_deadline(tmp_path, monkeypatch, capsys):
    collect_reviews_after_the_deadline(monkeypatch)
    code, out, err, _ = run_audit_cli(tmp_path, monkeypatch, capsys, lambda *request: None, drift_the_service)
    assert code == 2
    assert out.splitlines() == [SERVICE_DRIFT, PARTIAL]
    assert err.startswith("webhook audit passed its 300 s deadline")


class LaterReviewsFail(GroupGrant):
    def request(self, method, path, headers, body, timeout=None, deadline=None):
        if method == "POST" and json.loads(body)["spec"]["user"] == "bailiff:ta:read":
            return 500, b""
        return super().request(method, path, headers, body)


def test_an_access_review_failure_keeps_the_access_findings_of_earlier_batches(monkeypatch):
    monkeypatch.setattr(audit_module, "REVIEW_BATCH", 1)
    manifests = manifests_in("webhook-ns")
    audit = WebhookAudit(
        LaterReviewsFail(manifests),
        AUDIT_TOKEN,
        manifests,
        "bailiff-system",
        "effector",
        ["bailiff:ta:read"],
        ["staging"],
        clock=lambda: NOW,
    )
    with pytest.raises(audit_module.AuditIncomplete, match="an access review failed") as raised:
        audit.check()
    assert [finding for finding in raised.value.findings if "ops-admins" in finding] == [
        "access: system:serviceaccount:bailiff-system:effector may impersonate groups/ops-admins in cluster scope; "
        "remove the grant, keep webhook in Enforce only after a clean audit, then rerun audit",
        "access: system:serviceaccount:bailiff-system:effector may impersonate:user-info groups/ops-admins in "
        "cluster scope; remove the grant, keep webhook in Enforce only after a clean audit, then rerun audit",
    ]


GROUP_GRANTS = [
    "access: system:serviceaccount:bailiff-system:effector may impersonate groups/ops-admins in cluster scope; "
    "remove the grant, keep webhook in Enforce only after a clean audit, then rerun audit",
    "access: system:serviceaccount:bailiff-system:effector may impersonate:user-info groups/ops-admins in "
    "cluster scope; remove the grant, keep webhook in Enforce only after a clean audit, then rerun audit",
]


def test_endpoint_findings_up_to_the_cap_do_not_bury_a_later_access_finding():
    manifests = manifests_in("webhook-ns")
    api = GroupGrant(manifests)
    with_extra_endpoints(api, 98)
    api.objects[api.slices_path]["items"].extend(["not-an-object", "not-an-object"])
    problems = audit_over(api, manifests).check()
    assert problems[:2] == GROUP_GRANTS
    assert len(problems) == 101
    assert problems[-1] == "findings: 2 more findings not shown; fix the findings above, then rerun audit"


def test_audit_cli_reports_drift_excess_endpoints_and_grants_together_and_exits_1(tmp_path, monkeypatch, capsys):
    def flood(api):
        drift_the_service(api)
        with_extra_endpoints(api, 99)

    code, out, err, _ = run_audit_cli(tmp_path, monkeypatch, capsys, lambda *_: None, flood, GroupGrant)
    lines = out.splitlines()
    assert (code, err) == (1, "")
    grants = [line for line in lines if line.startswith("access: ") and "groups/ops-admins" in line]
    assert grants[:2] == GROUP_GRANTS
    assert len(grants) == 8
    assert SERVICE_DRIFT in lines
    assert excess_endpoints(101) in lines
    assert len(lines) == 101
    assert lines[-1].startswith("findings: ")


def test_the_finding_cap_is_shared_evenly_and_unused_shares_go_to_the_other_classes():
    access = [f"a{index}" for index in range(5)]
    objects = [f"o{index}" for index in range(60)]
    serving = [f"s{index}" for index in range(60)]
    assert audit_module._capped([access, objects, serving], 100) == ([*access, *objects[:48], *serving[:47]], 25)
    assert audit_module._capped([access, [], serving], 100) == ([*access, *serving], 0)
    assert audit_module._capped([[], [], []], 100) == ([], 0)


def test_audit_cli_prints_at_most_the_finding_cap_and_exits_1(tmp_path, monkeypatch, capsys):
    def answer(method, path, token):
        return (200, b'{"status": {"allowed": true}}') if method == "POST" else None

    code, out, err, _ = run_audit_cli(tmp_path, monkeypatch, capsys, answer)
    lines = out.splitlines()
    assert (code, err, len(lines)) == (1, "", audit_module.MAX_FINDINGS + 1)
    assert lines[-1].startswith("findings: ") and lines[-1].endswith(
        " more findings not shown; fix the findings above, then rerun audit"
    )


def test_a_list_past_the_object_budget_fails_before_any_review():
    manifests = manifests_in("webhook-ns")
    api = SizedLists(manifests, {NODES_PATH: audit_module.MAX_LIST_OBJECTS + 1})
    with pytest.raises(
        audit_module.AuditIncomplete,
        match=f"^{NODES} nodes with more than {audit_module.MAX_LIST_OBJECTS} objects; rerun audit$",
    ):
        audit_over(api, manifests).check()
    assert api.reviews == []
    assert api.pages == audit_module.MAX_LIST_OBJECTS // 500 + 1


def test_lists_that_each_fit_but_together_pass_the_inventory_budget_fail_before_any_review():
    manifests = manifests_in("webhook-ns")
    api = SizedLists(
        manifests,
        {NODES_PATH: audit_module.MAX_LIST_OBJECTS, BINDING_PATHS[0]: 24_000, BINDING_PATHS[1]: 1_500},
    )
    with pytest.raises(audit_module.AuditIncomplete) as raised:
        audit_over(api, manifests).check()
    assert str(raised.value) == (
        "webhook audit incomplete, cannot read the role binding list: webhook audit API returned more than "
        f"{audit_module.MAX_INVENTORY_OBJECTS} objects across its lists; rerun audit"
    )
    assert api.reviews == []


def test_a_list_at_the_object_budget_is_read():
    manifests = manifests_in("webhook-ns")
    api = SizedLists(manifests, {NODES_PATH: audit_module.MAX_LIST_OBJECTS})
    audit = audit_over(api, manifests)
    audit.check()
    assert len(audit._nodes) >= audit_module.MAX_LIST_OBJECTS
    assert api.pages == audit_module.MAX_LIST_OBJECTS // 500


class TrackedItem(dict):
    pass


def test_a_list_keeps_one_page_of_objects_at_a_time(monkeypatch):
    manifests = manifests_in("webhook-ns")
    api = FakeApi(manifests)
    api.objects[NODES_PATH] = {
        "metadata": {"continue": "p1"},
        "items": [{"metadata": {"name": f"a{index}"}} for index in range(3)],
    }
    api.objects[NODES_PATH + "&continue=p1"] = {
        "metadata": {"continue": "p2"},
        "items": [{"metadata": {"name": f"b{index}"}} for index in range(3)],
    }
    api.objects[NODES_PATH + "&continue=p2"] = {
        "metadata": {},
        "items": [{"metadata": {"name": f"c{index}"}} for index in range(3)],
    }
    tracked = []
    alive = []
    real_loads = json.loads

    def loads(body):
        alive.append(sum(ref() is not None for ref in tracked))
        result = real_loads(body)
        if (
            isinstance(result, dict)
            and isinstance(result.get("items"), list)
            and all(isinstance(item, dict) for item in result["items"])
        ):
            result["items"] = [TrackedItem(item) for item in result["items"]]
            tracked.extend(weakref.ref(item) for item in result["items"])
        return result

    monkeypatch.setattr(audit_module, "json", types.SimpleNamespace(loads=loads, dumps=json.dumps))
    audit_over(api, manifests).check()
    assert len(tracked) >= 9
    assert max(alive) <= 3


GROUP = {"apiGroup": "rbac.authorization.k8s.io", "kind": "Group"}


def binding_naming(names):
    return {"items": [{"metadata": {"name": "many"}, "subjects": [{**GROUP, "name": name} for name in names]}]}


def test_a_node_name_at_the_dns_subdomain_limit_is_reviewed():
    manifests = manifests_in("webhook-ns")
    api = FakeApi(manifests)
    name = "n" * 253
    api.objects[NODES_PATH] = {"items": [{"metadata": {"name": name}}]}
    audit_over(api, manifests).check()
    assert ("authentication.k8s.io", None, "nodes", None, name, "impersonate:arbitrary-node") in reviewed_with_groups(
        api
    )


def test_a_node_name_past_the_dns_subdomain_limit_fails_before_any_review():
    manifests = manifests_in("webhook-ns")
    api = FakeApi(manifests)
    api.objects[NODES_PATH] = {"items": [{"metadata": {"name": "n" * 254}}]}
    with pytest.raises(audit_module.AuditIncomplete) as raised:
        audit_over(api, manifests).check()
    assert str(raised.value) == f"{NODES} a node name longer than 253 characters; rerun audit"
    assert api.reviews == []


LONG_POD_NODE = (
    f"webhook audit incomplete, cannot read the node of Pod webhook-ns/{NAME}-abc-0: webhook audit API returned "
    "a node name longer than 253 characters; rerun audit"
)


def test_a_serving_pod_on_a_node_name_past_the_dns_subdomain_limit_fails_before_any_review():
    manifests = manifests_in("webhook-ns")
    api = FakeApi(manifests)
    api.pod()["spec"]["nodeName"] = "n" * 254
    with pytest.raises(audit_module.AuditIncomplete) as raised:
        audit_over(api, manifests).check()
    assert str(raised.value) == LONG_POD_NODE
    assert api.reviews == []


def test_audit_cli_exits_2_without_quoting_a_serving_pod_node_name_past_the_limit(tmp_path, monkeypatch, capsys):
    long_node = "n" * 254

    def answer(method, path, token):
        if path.endswith(f"/pods/{NAME}-abc-0"):
            pod = FakeApi(manifests_in("webhook-ns")).pod()
            pod["spec"]["nodeName"] = long_node
            return 200, json.dumps(pod).encode()
        return None

    code, out, err, token = run_audit_cli(tmp_path, monkeypatch, capsys, answer)
    assert code == 2
    assert out == PARTIAL + "\n"
    assert err.splitlines() == [LONG_POD_NODE]
    assert long_node not in err


def test_a_group_name_at_the_group_name_limit_is_reviewed():
    manifests = manifests_in("webhook-ns")
    api = FakeApi(manifests)
    name = "g" * 1024
    api.objects[BINDING_PATHS[1]] = binding_naming([name])
    audit_over(api, manifests).check()
    assert ("", None, "groups", None, name, "impersonate") in reviewed_with_groups(api)


def test_a_group_name_past_the_group_name_limit_fails_before_any_review():
    manifests = manifests_in("webhook-ns")
    api = FakeApi(manifests)
    api.objects[BINDING_PATHS[1]] = binding_naming(["g" * 1025])
    with pytest.raises(audit_module.AuditIncomplete) as raised:
        audit_over(api, manifests).check()
    assert str(raised.value) == f"{BINDINGS} a group subject name longer than 1024 characters; rerun audit"
    assert api.reviews == []


def test_bindings_that_together_name_more_than_the_group_cap_fail_before_any_review():
    manifests = manifests_in("webhook-ns")
    api = FakeApi(manifests)
    api.objects[BINDING_PATHS[0]] = binding_naming([f"group-{index}" for index in range(3000)])
    api.objects[BINDING_PATHS[1]] = binding_naming([f"group-{index}" for index in range(2000, 5001)])
    with pytest.raises(audit_module.AuditIncomplete) as raised:
        audit_over(api, manifests).check()
    assert str(raised.value) == f"{BINDINGS} bindings that name more than 5000 groups; rerun audit"
    assert api.reviews == []


def test_one_binding_past_the_group_cap_is_refused_before_its_groups_are_kept():
    manifests = manifests_in("webhook-ns")
    api = FakeApi(manifests)
    api.objects[BINDING_PATHS[0]] = binding_naming([f"group-{index}" for index in range(5001)])
    audit = audit_over(api, manifests)
    with pytest.raises(audit_module.AuditIncomplete) as raised:
        audit.check()
    assert str(raised.value) == f"{CLUSTER_BINDINGS} bindings that name more than 5000 groups; rerun audit"
    assert len(audit._groups) <= 5000
    assert api.reviews == []


@pytest.mark.parametrize(
    ("path", "page", "message"),
    [
        (
            NODES_PATH,
            {"items": [{"metadata": {"name": "n" * 254}}]},
            f"{NODES} a node name longer than 253 characters; rerun audit",
        ),
        (
            BINDING_PATHS[1],
            binding_naming(["g" * 1025]),
            f"{BINDINGS} a group subject name longer than 1024 characters; rerun audit",
        ),
    ],
    ids=["node", "group"],
)
def test_audit_cli_exits_2_without_quoting_a_name_past_its_limit(tmp_path, monkeypatch, capsys, path, page, message):
    def answer(method, request_path, token):
        if request_path == path:
            return 200, json.dumps(page).encode()
        return None

    code, out, err, token = run_audit_cli(tmp_path, monkeypatch, capsys, answer)
    assert code == 2
    assert out == PARTIAL + "\n"
    assert err.splitlines() == [message]
    assert "n" * 254 not in err
    assert "g" * 1025 not in err


def test_a_group_named_many_times_counts_once_against_the_group_cap():
    manifests = manifests_in("webhook-ns")
    api = FakeApi(manifests)
    api.objects[BINDING_PATHS[0]] = binding_naming(["ops-admins"] * 6000)
    api.objects[BINDING_PATHS[1]] = binding_naming(["ops-admins"] * 6000)
    audit = audit_over(api, manifests)
    audit.check()
    assert audit._groups == {"ops-admins"}


def test_access_reviews_are_generated_in_bounded_batches(monkeypatch):
    manifests = manifests_in("webhook-ns")
    api = SizedLists(manifests, {NODES_PATH: 1000})
    generated = []
    requests = WebhookAudit._access_requests

    def counted(self):
        for index, request in enumerate(requests(self), start=1):
            generated.append(index - len(api.reviews))
            yield request

    monkeypatch.setattr(WebhookAudit, "_access_requests", counted)
    audit_over(api, manifests, review_workers=4).check()
    assert len(api.reviews) > 4 * audit_module.REVIEW_BATCH
    assert max(generated) <= audit_module.REVIEW_BATCH


class ThrottledOnceEach(FakeApi):
    def __init__(self, manifests):
        super().__init__(manifests)
        self.seen = set()
        self.lock = threading.Lock()

    def request(self, method, path, headers, body, timeout=None, deadline=None):
        if method == "POST":
            with self.lock:
                first = body not in self.seen
                self.seen.add(body)
            if first:
                raise Throttled(None)
        return super().request(method, path, headers, body)


def test_throttle_retries_share_one_budget_across_workers(fast_retries):
    manifests = manifests_in("webhook-ns")
    api = ThrottledOnceEach(manifests)
    with pytest.raises(
        audit_module.AuditIncomplete,
        match=f"an access review failed: webhook audit API returned 429 for /apis/authorization.k8s.io/v1/"
        f"subjectaccessreviews after the audit used its {audit_module.TOTAL_THROTTLE_RETRIES} retries; "
        "lower --review-workers, then rerun audit$",
    ):
        audit_over(api, manifests, review_workers=4).check()
    assert len(api.seen) >= audit_module.TOTAL_THROTTLE_RETRIES


def test_a_backslash_is_escaped_so_a_literal_escape_and_a_control_character_print_differently():
    literal = rogue_slice_problems("a\\x0ab")
    control = rogue_slice_problems("a\nb")
    [shown_literal] = [problem for problem in literal if "EndpointSlice webhook-ns/a" in problem]
    [shown_control] = [problem for problem in control if "EndpointSlice webhook-ns/a" in problem]
    assert "webhook-ns/a\\\\x0ab does not target" in shown_literal
    assert "webhook-ns/a\\x0ab does not target" in shown_control
    assert shown_literal != shown_control


SLICE_RBAC = (
    "grant the audit account list on EndpointSlices with agent-bailiff effector manifests --webhook-namespace, "
    "then rerun audit"
)


class FailedSlicePage(PagedSlices):
    status = 410

    def request(self, method, path, headers, body, timeout=None, deadline=None):
        if path == self.slices_path + "&continue=a%2Fb%2Bc%3D":
            self.slice_gets.append(path)
            return self.status, b""
        return super().request(method, path, headers, body)


@pytest.mark.parametrize(("status", "remedy"), [(410, "rerun audit"), (500, "rerun audit"), (403, SLICE_RBAC)])
def test_a_failed_endpoint_slice_continue_page_aborts_the_audit_before_any_review(status, remedy):
    manifests = manifests_in("webhook-ns")
    api = FailedSlicePage(manifests)
    api.status = status
    audit = WebhookAudit(api, AUDIT_TOKEN, manifests, "bailiff-system", "effector", [], ["staging"], clock=lambda: NOW)
    with pytest.raises(audit_module.AuditIncomplete) as raised:
        audit.check()
    assert str(raised.value) == (
        f"webhook audit incomplete, cannot read the EndpointSlice list: webhook audit API returned {status} for "
        f"{api.slices_path} (next page); {remedy}"
    )
    assert api.slice_gets == [api.slices_path, api.slices_path + "&continue=a%2Fb%2Bc%3D"]
    assert api.reviews == []


def test_audit_cli_exits_2_when_an_endpoint_slice_continue_page_has_expired(tmp_path, monkeypatch, capsys):
    manifests = manifests_in("webhook-ns")
    sent = []

    class ExpiredTransport(FailedSlicePage):
        def __init__(self, host, port, ca, size):
            super().__init__(manifests)
            sent.append(self)

        def close(self):
            pass

    token = service_account_token("effector-audit", issued_at=int(time.time()))
    monkeypatch.setattr(webhook_cli, "PooledTransport", ExpiredTransport)
    monkeypatch.setattr(webhook_cli, "read_token", lambda path: token)
    monkeypatch.setattr(webhook_cli, "_pins", lambda path: manifests)
    assert webhook_cli.main(audit_argv(tmp_path)) == 2
    captured = capsys.readouterr()
    assert captured.out == PARTIAL + "\n"
    assert captured.err.splitlines() == [
        "webhook audit incomplete, cannot read the EndpointSlice list: webhook audit API returned 410 for "
        f"{sent[0].slices_path} (next page); rerun audit"
    ]
    assert sent[0].reviews == []


@pytest.mark.parametrize(
    ("malformed", "message"),
    [case for case in MALFORMED_SLICES if isinstance(case[0], dict) and case[0]["metadata"] == {"name": "s"}],
)
def test_a_long_name_on_a_malformed_endpoint_slice_is_cut_to_the_field_bound(malformed, message):
    def break_slices(api):
        api.objects[api.slices_path]["items"].append({**malformed, "metadata": {"name": "n" * 10_000}})

    shown = message.replace("EndpointSlice s ", "EndpointSlice " + "n" * 253 + "...[cut 9747 more characters] ")
    assert audit_problems(break_slices) == [f"endpoint: webhook audit API returned {shown}; {SLICE_REMEDY}"]


LONG_SIGNATURE_TOKEN = (
    AUDIT_TOKEN.rsplit(".", 1)[0] + "." + base64.urlsafe_b64encode(bytes(range(48))).rstrip(b"=").decode()
)


@pytest.mark.parametrize("segment", [0, 1, 2], ids=["header", "payload", "signature"])
def test_a_cut_inside_an_echoed_token_shows_no_part_of_it(segment):
    parts = LONG_SIGNATURE_TOKEN.split(".")
    inside = sum(len(part) + 1 for part in parts[:segment]) + 12
    name = "n" * (253 - inside) + LONG_SIGNATURE_TOKEN
    manifests = manifests_in("webhook-ns")
    api = FakeApi(manifests)
    api.objects[api.slices_path]["items"].append(
        {"metadata": {"name": name}, "endpoints": [{"addresses": ["10.9.9.9"], "targetRef": {"kind": "Node"}}]}
    )
    problems = WebhookAudit(
        api, LONG_SIGNATURE_TOKEN, manifests, "bailiff-system", "effector", [], ["staging"], clock=lambda: NOW
    ).check()
    printed = "\n".join(problems)
    leaked = [part[start : start + 8] for part in parts for start in range(len(part) - 7)]
    assert [piece for piece in leaked if piece in printed] == []
    assert "webhook-ns/" + "n" * (253 - inside) + "[redacted]" in printed


class EchoingTransport(FakeApi):
    def __init__(self, manifests, echo):
        super().__init__(manifests)
        self.echo = echo

    def request(self, method, path, headers, body, timeout=None, deadline=None):
        if path == NODES_PATH:
            raise KubernetesUnavailable(self.echo)
        return super().request(method, path, headers, body)


def transport_echo(echo):
    manifests = manifests_in("webhook-ns")
    audit = WebhookAudit(
        EchoingTransport(manifests, echo),
        AUDIT_TOKEN,
        manifests,
        "bailiff-system",
        "effector",
        [],
        ["staging"],
        clock=lambda: NOW,
    )
    with pytest.raises(audit_module.AuditIncomplete) as raised:
        audit.check()
    prefix = f"webhook audit incomplete, cannot read the node list: webhook audit request for {NODES_PATH} failed: "
    message = str(raised.value)
    assert message.startswith(prefix) and message.endswith("; rerun audit")
    return message.removeprefix(prefix).removesuffix("; rerun audit")


PAYLOAD_START = AUDIT_TOKEN.index(".") + 1


@pytest.mark.parametrize(
    "fragment",
    [
        AUDIT_TOKEN[:40],
        AUDIT_TOKEN[:8],
        AUDIT_TOKEN[PAYLOAD_START + 30 : PAYLOAD_START + 38],
        AUDIT_TOKEN[PAYLOAD_START - 5 : PAYLOAD_START + 5],
        AUDIT_TOKEN[-20:],
    ],
    ids=["prefix-40", "prefix-8", "inside-a-part", "across-a-dot", "suffix-20"],
)
def test_an_echoed_token_fragment_of_8_or_more_characters_is_redacted(fragment):
    assert transport_echo(f"BadStatusLine {fragment} end") == "BadStatusLine [redacted] end"


def test_two_echoed_token_fragments_are_redacted_apart():
    echo = f"a {AUDIT_TOKEN[:12]} b {AUDIT_TOKEN[PAYLOAD_START + 40 : PAYLOAD_START + 60]} c"
    assert transport_echo(echo) == "a [redacted] b [redacted] c"


def percent_encoded(text, case=str.upper):
    return "".join(case(f"%{ord(character):02x}") for character in text)


@pytest.mark.parametrize(
    "echo",
    [
        percent_encoded(AUDIT_TOKEN),
        percent_encoded(AUDIT_TOKEN, str.lower),
        AUDIT_TOKEN.replace(".", "%2E"),
        AUDIT_TOKEN[:20] + percent_encoded(AUDIT_TOKEN[20:60]) + AUDIT_TOKEN[60:],
        percent_encoded(AUDIT_TOKEN[:10]),
    ],
    ids=["every-character", "lower-case-hex", "dots", "middle", "prefix-10"],
)
def test_a_percent_encoded_echoed_token_is_redacted(echo):
    assert transport_echo(f"GET /x?token={echo}&y=%41") == "GET /x?token=[redacted]&y=%41"


def test_an_echoed_token_fragment_shorter_than_8_characters_is_printed_as_sent():
    fragment = AUDIT_TOKEN[PAYLOAD_START + 30 : PAYLOAD_START + 37]
    assert transport_echo(f"BadStatusLine {fragment} end") == f"BadStatusLine {fragment} end"


def test_redacting_a_long_echo_of_a_repeated_token_part_takes_linear_time():
    token = AUDIT_TOKEN.rsplit(".", 1)[0] + "." + "a" * 600
    manifests = manifests_in("webhook-ns")
    audit = WebhookAudit(
        EchoingTransport(manifests, "a" * 1_000_000),
        token,
        manifests,
        "bailiff-system",
        "effector",
        [],
        ["staging"],
        clock=lambda: NOW,
    )
    started = time.perf_counter()
    with pytest.raises(audit_module.AuditIncomplete) as raised:
        audit.check()
    elapsed = time.perf_counter() - started
    assert str(raised.value).endswith(" failed: [redacted]; rerun audit")
    assert elapsed < 2.0


NODE_RBAC = "grant the audit account list on nodes with agent-bailiff effector manifests, then rerun audit"
BINDING_RBAC = "grant the audit account list on role bindings with agent-bailiff effector manifests, then rerun audit"
INVENTORY_LISTS = [
    (NODES_PATH, "node", NODE_RBAC),
    (BINDING_PATHS[0], "cluster role binding", BINDING_RBAC),
    (BINDING_PATHS[1], "role binding", BINDING_RBAC),
]


class FailedNextPage(FakeApi):
    def __init__(self, manifests, path, failure):
        super().__init__(manifests)
        self.objects[path] = {**self.objects[path], "metadata": {"continue": "next"}}
        self.next_page = path + "&continue=next"
        self.failure = failure

    def request(self, method, path, headers, body, timeout=None, deadline=None):
        if path != self.next_page:
            return super().request(method, path, headers, body)
        if self.failure == 429:
            raise Throttled(0.0)
        return self.failure, b""


def next_page_failure(path, failure):
    manifests = manifests_in("webhook-ns")
    api = FailedNextPage(manifests, path, failure)
    audit = WebhookAudit(api, AUDIT_TOKEN, manifests, "bailiff-system", "effector", [], ["staging"], clock=lambda: NOW)
    with pytest.raises(audit_module.AuditIncomplete) as raised:
        audit.check()
    assert api.reviews == []
    return str(raised.value)


@pytest.mark.parametrize(("path", "inventory", "grant"), INVENTORY_LISTS)
@pytest.mark.parametrize("status", [410, 403])
def test_a_failed_later_page_of_an_inventory_list_names_the_grant_only_for_a_403(path, inventory, grant, status):
    remedy = grant if status == 403 else "rerun audit"
    assert next_page_failure(path, status) == (
        f"webhook audit incomplete, cannot read the {inventory} list: webhook audit API returned {status} for "
        f"{path} (next page); {remedy}"
    )


@pytest.mark.parametrize(
    ("path", "inventory"),
    [(NODES_PATH, "node"), ("endpointslices", "EndpointSlice")],
)
def test_a_later_page_that_stays_throttled_gives_its_remedy_once(monkeypatch, path, inventory):
    monkeypatch.setattr(audit_module.random, "uniform", lambda low, high: low)
    if path == "endpointslices":
        path = FakeApi(manifests_in("webhook-ns")).slices_path
    assert next_page_failure(path, 429) == (
        f"webhook audit incomplete, cannot read the {inventory} list: webhook audit API returned 429 for "
        f"{path} (next page) after 5 retries; lower --review-workers, then rerun audit"
    )


@pytest.mark.parametrize(
    ("path", "inventory"),
    [(NODES_PATH, "node"), ("endpointslices", "EndpointSlice")],
)
def test_a_later_page_that_spends_the_shared_retry_budget_gives_its_remedy_once(monkeypatch, path, inventory):
    monkeypatch.setattr(audit_module.random, "uniform", lambda low, high: low)
    monkeypatch.setattr(audit_module, "TOTAL_THROTTLE_RETRIES", 2)
    if path == "endpointslices":
        path = FakeApi(manifests_in("webhook-ns")).slices_path
    message = next_page_failure(path, 429)
    assert message == (
        f"webhook audit incomplete, cannot read the {inventory} list: webhook audit API returned 429 for "
        f"{path} (next page) after the audit used its 2 retries; lower --review-workers, then rerun audit"
    )
    assert message.count("rerun audit") == 1


FIRST_PAGES = [*INVENTORY_LISTS, ("endpointslices", "EndpointSlice", SLICE_RBAC)]


class FailedFirstPage(FakeApi):
    def __init__(self, manifests, path, failure):
        super().__init__(manifests)
        self.first_page = self.slices_path if path == "endpointslices" else path
        self.failure = failure

    def request(self, method, path, headers, body, timeout=None, deadline=None):
        if path != self.first_page:
            return super().request(method, path, headers, body)
        if self.failure == 429:
            raise Throttled(0.0)
        return self.failure, b""


def first_page_failure(path, failure):
    manifests = manifests_in("webhook-ns")
    api = FailedFirstPage(manifests, path, failure)
    audit = WebhookAudit(api, AUDIT_TOKEN, manifests, "bailiff-system", "effector", [], ["staging"], clock=lambda: NOW)
    with pytest.raises(audit_module.AuditIncomplete) as raised:
        audit.check()
    assert api.reviews == []
    return api.first_page, str(raised.value)


@pytest.mark.parametrize(("path", "inventory", "grant"), FIRST_PAGES)
@pytest.mark.parametrize("status", [410, 500, 404, 403])
def test_a_failed_first_page_of_an_inventory_list_names_the_grant_only_for_a_403(path, inventory, grant, status):
    remedy = grant if status == 403 else "rerun audit"
    shown, message = first_page_failure(path, status)
    assert message == (
        f"webhook audit incomplete, cannot read the {inventory} list: webhook audit API returned {status} for "
        f"{shown}; {remedy}"
    )


@pytest.mark.parametrize(("path", "inventory", "grant"), FIRST_PAGES)
def test_a_first_page_that_stays_throttled_gives_its_remedy_once(monkeypatch, path, inventory, grant):
    monkeypatch.setattr(audit_module.random, "uniform", lambda low, high: low)
    shown, message = first_page_failure(path, 429)
    assert message == (
        f"webhook audit incomplete, cannot read the {inventory} list: webhook audit API returned 429 for "
        f"{shown} after 5 retries; lower --review-workers, then rerun audit"
    )


class ExpiresAfterFirstPage(FakeApi):
    def __init__(self, manifests, path, clock):
        super().__init__(manifests)
        self.first_page = self.slices_path if path == "endpointslices" else path
        self.objects[self.first_page] = {**self.objects[self.first_page], "metadata": {"continue": "next"}}
        self.clock = clock

    def request(self, method, path, headers, body, timeout=None, deadline=None):
        if path == self.first_page:
            self.clock.append(NOW + 600)
        return super().request(method, path, headers, body)


@pytest.mark.parametrize(("path", "inventory", "grant"), FIRST_PAGES)
def test_a_token_that_expires_between_list_pages_gives_its_remedy_once(path, inventory, grant):
    manifests = manifests_in("webhook-ns")
    now = [NOW]
    api = ExpiresAfterFirstPage(manifests, path, now)
    audit = WebhookAudit(
        api, AUDIT_TOKEN, manifests, "bailiff-system", "effector", [], ["staging"], clock=lambda: now[-1]
    )
    with pytest.raises(audit_module.AuditIncomplete) as raised:
        audit.check()
    assert str(raised.value) == (
        f"webhook audit incomplete, cannot read the {inventory} list: the webhook audit token expired before GET "
        f"{api.first_page} (next page); install a fresh token, then rerun audit"
    )
    assert api.reviews == []


class LongTransportFailure(FakeApi):
    def request(self, method, path, headers, body, timeout=None, deadline=None):
        if path == NODES_PATH:
            raise KubernetesUnavailable(f"BadStatusLine {AUDIT_TOKEN} " + "x" * 65_000 + AUDIT_TOKEN)
        return super().request(method, path, headers, body)


def test_a_long_transport_failure_is_redacted_then_cut_to_the_field_bound():
    manifests = manifests_in("webhook-ns")
    audit = WebhookAudit(
        LongTransportFailure(manifests),
        AUDIT_TOKEN,
        manifests,
        "bailiff-system",
        "effector",
        [],
        ["staging"],
        clock=lambda: NOW,
    )
    with pytest.raises(audit_module.AuditIncomplete) as raised:
        audit.check()
    shown = "BadStatusLine [redacted] " + "x" * 228 + "...[cut 64782 more characters]"
    assert str(raised.value) == (
        f"webhook audit incomplete, cannot read the node list: webhook audit request for {NODES_PATH} failed: "
        f"{shown}; rerun audit"
    )
