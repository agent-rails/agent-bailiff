import contextlib
import http.client
import json
import os
import secrets
import socket
import subprocess
import threading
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
from agent_bailiff.effector import kubernetes
from agent_bailiff.effector.catalog import RESTART_OP, RESTARTED_AT, restarted_at
from agent_bailiff.effector.kubernetes import HttpsTransport, KubernetesClient, KubernetesUnavailable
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


@pytest.fixture(scope="module")
def enforced(cluster):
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
        yield namespace
    finally:
        kubectl("delete", "-f", str(path), "--ignore-not-found", "--wait=false", check=False)
        kubectl("-n", namespace, "delete", "secret", NAME + "-tls", "--ignore-not-found", check=False)


def test_release_reaches_real_https_admission_and_enforce_blocks_token_only(cluster, enforced):
    namespace = cluster["names"]["stg"]
    scale_args = {"namespace": namespace, "name": "api", "replicas": 3}
    allowed = _patch(cluster, _release("scale_deployment", scale_args, "A" * 43))
    assert allowed[0] == 200, (
        allowed[1],
        kubectl("-n", enforced, "logs", "deployment/" + NAME, "--all-pods=true", "--tail=100", check=False).stdout,
    )
    restarted = _patch_restart(cluster)
    assert restarted[0] == 200, restarted[1]


@pytest.fixture
def target(cluster, enforced):
    namespace = cluster["names"]["stg"]
    created = []

    def create(**spec):
        name = "r-" + secrets.token_hex(3)
        created.append(name)
        labels = {"app": name}
        apply(
            {
                "apiVersion": "apps/v1",
                "kind": "Deployment",
                "metadata": {"name": name, "namespace": namespace},
                "spec": {
                    "replicas": 1,
                    "selector": {"matchLabels": labels},
                    "template": {
                        "metadata": {"labels": labels},
                        "spec": {"containers": [{"name": "pause", "image": "registry.k8s.io/pause:3.10"}]},
                    },
                    **spec,
                },
            }
        )
        kubectl("-n", namespace, "rollout", "status", "deployment/" + name, "--timeout=90s")
        return name

    yield create
    for name in created:
        kubectl("-n", namespace, "delete", "deployment", name, "--ignore-not-found", "--wait=false", check=False)


def _restart(cluster, name, *, op_id=None, now=None, transport=None):
    arguments = {"namespace": cluster["names"]["stg"], "name": name}
    op_id = secrets.token_urlsafe(32) if op_id is None else op_id
    now = int(time.time()) if now is None else now
    release = _release("restart_deployment", arguments, op_id, now)
    client = cluster["client"] if transport is None else KubernetesClient(transport, cluster["directory"] / "effector")
    operation = CATALOG.operation("restart_deployment")
    return client.call(operation, arguments, "ta", op_id, "t" * 32, now, release).status


def _live(cluster, name):
    namespace = cluster["names"]["stg"]
    return json.loads(kubectl("-n", namespace, "get", "deployment", name, "-o", "json").stdout)


def _annotations(cluster, name):
    return _live(cluster, name)["spec"]["template"]["metadata"].get("annotations", {})


def _set_restarted_at(cluster, name, value):
    patch = {"spec": {"template": {"metadata": {"annotations": {RESTARTED_AT: value}}}}}
    kubectl("-n", cluster["names"]["stg"], "patch", "deployment", name, "--type=merge", "-p", json.dumps(patch))


def _reopen(cluster, name):
    _set_restarted_at(cluster, name, "2020-01-01T00:00:00Z")


def _logged(cluster, enforced, event, name):
    for _ in range(20):
        logs = kubectl(
            "-n", enforced, "logs", "-l", "app.kubernetes.io/name=" + NAME, "--tail=-1", "--max-log-requests=10"
        ).stdout
        events = [json.loads(line[line.index("{") :]) for line in logs.splitlines() if '"event": "bailiff_' in line]
        if any(item["event"] == event and item["name"] == name for item in events):
            return True
        time.sleep(0.5)
    return False


class DryRun:
    def __init__(self, transport):
        self.transport = transport

    def request(self, method, path, headers, body):
        return self.transport.request(method, path + "&dryRun=All", headers, body)


class CutProxy:
    REQUEST_BYTES = 2000

    def __init__(self, upstream):
        self.upstream = upstream
        self.listener = socket.create_server(("127.0.0.1", 0))
        self.port = self.listener.getsockname()[1]
        self.sockets = [self.listener]
        threading.Thread(target=self._accept, daemon=True).start()

    def close(self):
        for item in self.sockets:
            item.close()

    def _accept(self):
        while True:
            try:
                client, _ = self.listener.accept()
            except OSError:
                return
            server = socket.create_connection(self.upstream)
            self.sockets += [client, server]
            sent = [0]
            threading.Thread(target=self._forward_request, args=(client, server, sent), daemon=True).start()
            threading.Thread(target=self._drop_response, args=(client, server, sent), daemon=True).start()

    @staticmethod
    def _forward_request(client, server, sent):
        with contextlib.suppress(OSError):
            while data := client.recv(65536):
                server.sendall(data)
                sent[0] += len(data)

    def _drop_response(self, client, server, sent):
        with contextlib.suppress(OSError):
            while data := server.recv(65536):
                if sent[0] <= self.REQUEST_BYTES:
                    client.sendall(data)


def test_a_fresh_release_cannot_repeat_a_landed_restart(cluster, enforced, target):
    name = target()
    before = _live(cluster, name)["metadata"]["generation"]
    assert _restart(cluster, name) == 200
    status = _restart(cluster, name, transport=DryRun(cluster["transport"]))
    assert status == 403
    assert _restart(cluster, name) == 403
    assert _live(cluster, name)["metadata"]["generation"] == before + 1
    assert _logged(cluster, enforced, "bailiff_restart_too_recent", name)


def test_the_exact_same_restart_again_changes_nothing(cluster, target):
    name = target()
    op_id, now = secrets.token_urlsafe(32), int(time.time())
    assert _restart(cluster, name, op_id=op_id, now=now) == 200
    landed = _live(cluster, name)["metadata"]
    assert _restart(cluster, name, op_id=op_id, now=now) == 200
    again = _live(cluster, name)["metadata"]
    assert (again["generation"], again["resourceVersion"]) == (landed["generation"], landed["resourceVersion"])


def test_the_same_restart_after_another_writer_backdated_it_is_refused(cluster, enforced, target):
    name = target()
    op_id, now = secrets.token_urlsafe(32), int(time.time())
    assert _restart(cluster, name, op_id=op_id, now=now) == 200
    _set_restarted_at(cluster, name, restarted_at(now - 100))
    before = _live(cluster, name)["metadata"]["generation"]
    assert _restart(cluster, name, op_id=op_id, now=now) == 403
    assert _live(cluster, name)["metadata"]["generation"] == before
    assert _logged(cluster, enforced, "bailiff_restart_annotation_invalid", name)


def test_concurrent_restarts_with_distinct_releases_land_once(cluster, target):
    name = target()
    for _ in range(20):
        _reopen(cluster, name)
        before = _live(cluster, name)["metadata"]["generation"]
        start = threading.Barrier(4)
        statuses = []

        def run(start, statuses):
            start.wait()
            statuses.append(_restart(cluster, name))

        threads = [threading.Thread(target=run, args=(start, statuses)) for _ in range(4)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        assert sorted(statuses) == [200, 403, 403, 403]
        assert _live(cluster, name)["metadata"]["generation"] == before + 1


def test_a_restart_whose_response_was_cut_after_the_commit_is_not_repeated(cluster, target, monkeypatch):
    name = target()
    before = _live(cluster, name)["metadata"]["generation"]
    transport = cluster["transport"]
    proxy = CutProxy((transport._host, transport._port))
    op_id = secrets.token_urlsafe(32)
    monkeypatch.setattr(kubernetes, "TIMEOUT_SECONDS", 3)
    try:
        cut = HttpsTransport(transport._host, proxy.port, cluster["directory"] / "ca.crt")
        with pytest.raises(KubernetesUnavailable):
            _restart(cluster, name, op_id=op_id, transport=cut)
    finally:
        proxy.close()
        monkeypatch.undo()
    for _ in range(20):
        if _annotations(cluster, name).get(RESTART_OP) == op_id:
            break
        time.sleep(0.5)
    assert _annotations(cluster, name).get(RESTART_OP) == op_id
    assert _restart(cluster, name) == 403
    assert _restart(cluster, name) == 403
    assert _live(cluster, name)["metadata"]["generation"] == before + 1


def test_a_dry_run_outside_the_window_writes_nothing(cluster, target):
    name = target()
    before = _live(cluster, name)["metadata"]["generation"]
    assert _restart(cluster, name, transport=DryRun(cluster["transport"])) == 200
    assert _live(cluster, name)["metadata"]["generation"] == before
    assert _restart(cluster, name) == 200
    assert _live(cluster, name)["metadata"]["generation"] == before + 1


def test_a_restart_soon_after_a_kubectl_rollout_restart_is_refused(cluster, target):
    name = target()
    kubectl("-n", cluster["names"]["stg"], "rollout", "restart", "deployment/" + name)
    assert _restart(cluster, name) == 403


def test_an_unreadable_restarted_at_refuses_restarts_until_it_is_corrected(cluster, enforced, target):
    name = target()
    _set_restarted_at(cluster, name, "yesterday")
    assert _restart(cluster, name) == 403
    assert _logged(cluster, enforced, "bailiff_restart_annotation_invalid", name)
    _reopen(cluster, name)
    assert _restart(cluster, name) == 200


def test_an_old_restarted_at_with_nanoseconds_is_read_and_ten_digits_are_refused(cluster, target):
    nanoseconds, ten_digits = target(), target()
    _set_restarted_at(cluster, nanoseconds, "2020-01-01T00:00:00.123456789Z")
    before = _live(cluster, nanoseconds)["metadata"]["generation"]
    assert _restart(cluster, nanoseconds) == 200
    assert _live(cluster, nanoseconds)["metadata"]["generation"] == before + 1
    _set_restarted_at(cluster, ten_digits, "2020-01-01T00:00:00.1234567890Z")
    before = _live(cluster, ten_digits)["metadata"]["generation"]
    assert _restart(cluster, ten_digits) == 403
    assert _live(cluster, ten_digits)["metadata"]["generation"] == before


def test_another_writer_with_patch_rights_can_reset_the_interval(cluster, target):
    name = target()
    assert _restart(cluster, name) == 200
    assert _restart(cluster, name) == 403
    _reopen(cluster, name)
    assert _restart(cluster, name) == 200
    kubectl(
        "-n",
        cluster["names"]["stg"],
        "patch",
        "deployment",
        name,
        "--type=json",
        "-p",
        json.dumps(
            [{"op": "remove", "path": "/spec/template/metadata/annotations/kubectl.kubernetes.io~1restartedAt"}]
        ),
    )
    assert _restart(cluster, name) == 200


def test_a_restart_after_the_window_rolls_over_a_rollout_still_in_progress(cluster, target):
    name = target(minReadySeconds=30)
    assert _restart(cluster, name) == 200
    time.sleep(_pins()["restart_min_interval_seconds"] + 1)
    status = _live(cluster, name)["status"]
    assert status.get("unavailableReplicas", 0) > 0 or status.get("updatedReplicas", 0) < status.get("replicas", 0)
    assert _restart(cluster, name) == 200
    assert _restart(cluster, name) == 403
