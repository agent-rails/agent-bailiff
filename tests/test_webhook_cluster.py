import http.client
import json
import os
import secrets
import subprocess
import time
from dataclasses import replace
from pathlib import Path

import pytest
from agent_warrant.identity import encode_public_key
from test_effector import CATALOG, CUSTODIAN_KEY, DECIDE_KEY, clearance_for
from test_effector_cluster import apply, kubectl, whoami

from agent_bailiff.custodian.release import ReleaseSigner
from agent_bailiff.decide.clearance import encode_clearance
from agent_bailiff.decide.identity import snapshot_args
from agent_bailiff.keys import key_id
from agent_bailiff.webhook.audit import WebhookAudit
from agent_bailiff.webhook.certs import issue_serving_certificate
from agent_bailiff.webhook.manifests import NAME, generate_manifests

IMAGE = os.environ.get("AGENT_BAILIFF_TEST_WEBHOOK_IMAGE")
LOCAL_IMAGE = os.environ.get("AGENT_BAILIFF_TEST_WEBHOOK_LOCAL_TAG")
pytest_plugins = ["test_effector_cluster"]
pytestmark = pytest.mark.skipif(
    not os.environ.get("AGENT_BAILIFF_TEST_KUBE_CONTEXT") or not IMAGE,
    reason="set disposable cluster context and a locally available pinned webhook image",
)


def _release(name, arguments, op_id, now=None):
    now = int(time.time()) if now is None else now
    clearance = replace(
        clearance_for(name, arguments, op_id=op_id),
        iat=now,
        exp=now + 60,
        tenant="ta",
        op_id=op_id,
        args_digest=snapshot_args(arguments).digest,
    )
    decide_kid = key_id("decide.example", DECIDE_KEY.public_key())
    custodian_kid = key_id("custodian.example", CUSTODIAN_KEY.public_key())
    encoded = encode_clearance(clearance, DECIDE_KEY, decide_kid)
    return ReleaseSigner("custodian.example", CUSTODIAN_KEY, custodian_kid).sign(
        clearance, encoded, "effector.homelab", CATALOG.digest, "f" * 32, now
    )


def _pins():
    return {
        "effector_id": "effector.homelab",
        "custodian_id": "custodian.example",
        "decider_id": "decide.example",
        "custodian_keys": {
            key_id("custodian.example", CUSTODIAN_KEY.public_key()): encode_public_key(CUSTODIAN_KEY.public_key())
        },
        "decide_keys": {key_id("decide.example", DECIDE_KEY.public_key()): encode_public_key(DECIDE_KEY.public_key())},
        "catalog_digest": CATALOG.digest,
        "skew_seconds": 2,
        "max_clearance_lifetime": 60,
        "restart_min_interval_seconds": 12,
    }


def _patch(cluster, release=None):
    namespace = cluster["names"]["stg"]
    token = (cluster["directory"] / "effector").read_text()
    headers = {
        "Authorization": "Bearer " + token,
        "Content-Type": "application/merge-patch+json",
        "Impersonate-User": "bailiff:ta:scale",
        "Impersonate-Extra-bailiff.dev%2Fop-id": "A" * 43,
    }
    if release:
        headers["Impersonate-Extra-bailiff.dev%2Frelease"] = release
    transport = cluster["transport"]
    connection = http.client.HTTPSConnection(transport._host, transport._port, context=transport._context, timeout=10)
    try:
        connection.request(
            "PATCH",
            f"/apis/apps/v1/namespaces/{namespace}/deployments/api/scale",
            b'{"spec":{"replicas":3}}',
            headers,
        )
        response = connection.getresponse()
        return response.status, response.read().decode("utf-8", "replace")
    finally:
        connection.close()


def _patch_restart(cluster):
    namespace = cluster["names"]["stg"]
    token = (cluster["directory"] / "effector").read_text()
    op_id = "B" * 43
    now = int(time.time())
    release = _release("restart_deployment", {"namespace": namespace, "name": "api"}, op_id, now)
    operation = CATALOG.operation("restart_deployment")
    body = json.dumps(operation.call.body({"namespace": namespace, "name": "api"}, now, op_id)).encode()
    headers = {
        "Authorization": "Bearer " + token,
        "Content-Type": "application/apply-patch+yaml",
        "Impersonate-User": "bailiff:ta:restart",
        "Impersonate-Extra-bailiff.dev%2Fop-id": op_id,
        "Impersonate-Extra-bailiff.dev%2Frelease": release,
    }
    transport = cluster["transport"]
    connection = http.client.HTTPSConnection(transport._host, transport._port, context=transport._context, timeout=10)
    try:
        connection.request(
            "PATCH",
            f"/apis/apps/v1/namespaces/{namespace}/deployments/api?fieldManager=bailiff-effector&force=true",
            body,
            headers,
        )
        response = connection.getresponse()
        return response.status, response.read().decode("utf-8", "replace")
    finally:
        connection.close()


def test_release_reaches_real_https_admission_and_enforce_blocks_token_only(cluster):
    namespace = cluster["names"]["hook"]
    if kubectl("get", "validatingwebhookconfiguration", NAME, "--ignore-not-found", "-o", "name").stdout.strip():
        pytest.fail("webhook registration already exists; use a disposable cluster")
    directory = Path(cluster["directory"]) / "webhook-certs"
    issue_serving_certificate(directory, NAME, namespace)
    kubectl(
        "-n",
        namespace,
        "create",
        "secret",
        "tls",
        NAME + "-tls",
        "--cert=" + str(directory / "tls.crt"),
        "--key=" + str(directory / "tls.key"),
    )
    manifests = generate_manifests(
        namespace=namespace,
        image=IMAGE,
        ca_pem=(directory / "ca.crt").read_bytes(),
        pins=_pins(),
        catalog=CATALOG,
        deployers=[whoami()],
        enforce=False,
    )
    if LOCAL_IMAGE:
        inspected = subprocess.run(
            ["docker", "image", "inspect", LOCAL_IMAGE, "--format", "{{.Id}}"],
            capture_output=True,
            text=True,
            check=True,
        ).stdout.strip()
        if inspected != IMAGE.rsplit("@", 1)[-1]:
            pytest.fail("the local webhook tag does not identify the requested pinned image digest")
        # OrbStack Kubernetes resolves local images by tag with IfNotPresent;
        # the digest is checked above and remains required by the generator.
        deployment = next(item for item in manifests["items"] if item["kind"] == "Deployment")
        deployment["spec"]["template"]["spec"]["containers"][0]["image"] = LOCAL_IMAGE
    path = Path(cluster["directory"]) / "webhook.json"
    path.write_text(json.dumps(manifests))
    try:
        apply(path.read_text())
        rollout = kubectl("-n", namespace, "rollout", "status", "deployment/" + NAME, "--timeout=45s", check=False)
        if rollout.returncode:
            pods = kubectl("-n", namespace, "get", "pods", "-o", "wide").stdout
            events = kubectl("-n", namespace, "get", "events", "--sort-by=.lastTimestamp").stdout
            pytest.fail(f"webhook rollout failed:\n{rollout.stdout}\nPods:\n{pods}\nEvents:\n{events}")
        users = [f"bailiff:{tenant}:{identity}" for tenant in ("ta", "tb") for identity in ("read", "scale", "restart")]
        audit = WebhookAudit(
            cluster["review_transport"],
            (cluster["directory"] / "audit").read_text(),
            manifests,
            cluster["names"]["sys"],
            "effector",
            users,
            sorted({item for namespaces in cluster["tenants"].values() for item in namespaces}),
        )
        audit_problems = audit.check()
        assert audit_problems == [], audit_problems
        effector_problems = cluster["audit"].check()
        assert effector_problems == [], effector_problems
        time.sleep(3)
        assert _patch(cluster)[0] == 200  # Audit mode: the VAP still checks op-id and range.
        enforce_prepare = generate_manifests(
            namespace=namespace,
            image=IMAGE,
            ca_pem=(directory / "ca.crt").read_bytes(),
            pins=_pins(),
            catalog=CATALOG,
            deployers=[whoami()],
            enforce=True,
            phase="prepare",
        )
        if LOCAL_IMAGE:
            deployment = next(item for item in enforce_prepare["items"] if item["kind"] == "Deployment")
            deployment["spec"]["template"]["spec"]["containers"][0]["image"] = LOCAL_IMAGE
        apply(json.dumps(enforce_prepare))
        kubectl("-n", namespace, "rollout", "status", "deployment/" + NAME, "--timeout=90s")
        time.sleep(3)
        denied = _patch(cluster)
        assert denied[0] == 403, (
            json.loads(denied[1]).get("message"),
            kubectl("-n", namespace, "get", "service", NAME, "-o", "yaml", check=False).stdout,
            kubectl("-n", namespace, "get", "endpoints", NAME, "-o", "yaml", check=False).stdout,
            kubectl(
                "-n",
                namespace,
                "get",
                "pods",
                "-l",
                "app.kubernetes.io/name=" + NAME,
                "-o",
                "wide",
                check=False,
            ).stdout,
            kubectl("-n", namespace, "logs", "deployment/" + NAME, "--all-pods=true", "--tail=100", check=False).stdout,
            kubectl("get", "validatingwebhookconfiguration", NAME, "-o", "yaml", check=False).stdout,
        )
        enforce_registration = generate_manifests(
            namespace=namespace,
            image=IMAGE,
            ca_pem=(directory / "ca.crt").read_bytes(),
            pins=_pins(),
            catalog=CATALOG,
            deployers=[whoami()],
            enforce=True,
            phase="register",
        )
        apply(json.dumps(enforce_registration))
        time.sleep(3)
        assert _patch(cluster)[0] == 403
        enforce_target = generate_manifests(
            namespace=namespace,
            image=IMAGE,
            ca_pem=(directory / "ca.crt").read_bytes(),
            pins=_pins(),
            catalog=CATALOG,
            deployers=[whoami()],
            enforce=True,
            phase="target",
        )
        if LOCAL_IMAGE:
            deployment = next(item for item in enforce_target["items"] if item["kind"] == "Deployment")
            deployment["spec"]["template"]["spec"]["containers"][0]["image"] = LOCAL_IMAGE
        target_audit = WebhookAudit(
            cluster["review_transport"],
            (cluster["directory"] / "audit").read_text(),
            enforce_target,
            cluster["names"]["sys"],
            "effector",
            users,
            sorted({item for namespaces in cluster["tenants"].values() for item in namespaces}),
        )
        target_problems = target_audit.check()
        assert target_problems == [], target_problems
        probe_name = NAME + "-extra-probe-" + secrets.token_hex(3)
        size_policy = {
            "apiVersion": "admissionregistration.k8s.io/v1",
            "kind": "ValidatingAdmissionPolicy",
            "metadata": {"name": probe_name},
            "spec": {
                "failurePolicy": "Fail",
                "matchConstraints": {
                    "resourceRules": [
                        {
                            "apiGroups": ["apps"],
                            "apiVersions": ["v1"],
                            "operations": ["UPDATE"],
                            "resources": ["deployments/scale"],
                            "scope": "Namespaced",
                        }
                    ]
                },
                "validations": [
                    {
                        "expression": (
                            "size(request.userInfo.extra['bailiff.dev/release']) == 1 && "
                            "size(request.userInfo.extra['bailiff.dev/release'][0]) == 16384"
                        ),
                        "message": "release extra was not exactly 16 KiB",
                    }
                ],
            },
        }
        size_binding_name = probe_name + "-binding"
        size_binding = {
            "apiVersion": "admissionregistration.k8s.io/v1",
            "kind": "ValidatingAdmissionPolicyBinding",
            "metadata": {"name": size_binding_name},
            "spec": {"policyName": probe_name, "validationActions": ["Deny"]},
        }
        try:
            apply(size_policy)
            apply(size_binding)
            max_extra = _patch(cluster, "x" * (16 << 10))
            assert max_extra[0] == 403 and "released operation required" in max_extra[1], (
                "16 KiB release extra did not reach the webhook unchanged",
                max_extra,
            )
        finally:
            kubectl("delete", "validatingadmissionpolicybinding", size_binding_name, "--ignore-not-found", check=False)
            kubectl("delete", "validatingadmissionpolicy", probe_name, "--ignore-not-found", check=False)
        namespace = cluster["names"]["stg"]
        scale_args = {"namespace": namespace, "name": "api", "replicas": 3}
        allowed = _patch(cluster, _release("scale_deployment", scale_args, "A" * 43))
        assert allowed[0] == 200, (
            allowed[1],
            kubectl("-n", namespace, "logs", "deployment/" + NAME, "--all-pods=true", "--tail=100", check=False).stdout,
        )
        restarted = _patch_restart(cluster)
        assert restarted[0] == 200, restarted[1]
    finally:
        kubectl("delete", "-f", str(path), "--ignore-not-found", "--wait=false", check=False)
        kubectl("-n", namespace, "delete", "secret", NAME + "-tls", "--ignore-not-found", check=False)
