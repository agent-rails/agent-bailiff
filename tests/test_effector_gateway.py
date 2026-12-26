import contextlib
import copy
import json
import os
import threading
import time
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest
import test_agentgateway_e2e
import test_custodian
from agentgateway_expectations import expectations_for
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from test_agentgateway_config import gateway_config
from test_agentgateway_e2e import TRACE, Agent, Gateway, free_ports, refused
from test_custodian import docket_entries
from test_decide import CUSTODIAN_ID, DECIDE_KEY, NOW, TENANT, make_request, make_root
from test_effector import EFFECTOR_TOKEN, FakeTransport, RecordingDocket, Suspended, Verified

from agent_bailiff.adapters.agentgateway.config_check import validate_gateway_config
from agent_bailiff.adapters.agentgateway.processors import CustodianProcessor, DecideProcessor, RedactorProcessor
from agent_bailiff.adapters.agentgateway.server import ProcessorServer, request_handlers, response_server
from agent_bailiff.client.client import Result, _Exchange, classify, effector_error_action
from agent_bailiff.custodian.bindings import EffectorBinding
from agent_bailiff.custodian.release import RELEASE_HEADER, ReleaseSigner
from agent_bailiff.decide.config import TargetBinding
from agent_bailiff.decide.costs import CostTable
from agent_bailiff.effector.catalog import RESTART_OP, OperationCatalog
from agent_bailiff.effector.kubernetes import KubernetesClient, KubernetesUnavailable
from agent_bailiff.effector.release import ReleaseCheck, ReleaseCheckConfig
from agent_bailiff.effector.server import Effector, EffectorConfig, EffectorServer, _Handler
from agent_bailiff.routes import routes_from_catalog
from agent_bailiff.service.init import DEFAULT_CATALOG
from agent_bailiff.webhook.admission import Admission

pytestmark = test_agentgateway_e2e.pytestmark
binary = test_agentgateway_e2e.binary
ledger_path = test_custodian.ledger_path
make_custodian = test_custodian.make_custodian
make_decider = test_custodian.make_decider
open_docket = test_custodian.open_docket
private = test_custodian.private
reader = test_custodian.reader
sink = test_custodian.sink
state = test_custodian.state
workdir = test_custodian.workdir
writer = test_custodian.writer

SERVICE = "k8s"
EFFECTOR_ID = "effector.homelab"
TARGET = "cluster.homelab"
CATALOG = OperationCatalog.load(DEFAULT_CATALOG)
ROUTES = routes_from_catalog(SERVICE, CATALOG)
RELEASE_KEY = Ed25519PrivateKey.from_private_bytes(bytes(range(9, 41)))
TOOLS = sorted({operation.tool for operation in CATALOG.operations})
DECIDE_BINDINGS = tuple(
    TargetBinding(TENANT, tool, "k8s/staging/*", EFFECTOR_ID, TARGET, CUSTODIAN_ID) for tool in TOOLS
)
EFFECTOR_BINDINGS = tuple(
    EffectorBinding(TENANT, tool, "k8s/staging/*", EFFECTOR_ID, TARGET, CATALOG.digest) for tool in TOOLS
)
COSTS = CostTable(1, dict.fromkeys(TOOLS, 1))
SCOPE = {"permissions": [{"tools": ["k8s.*"], "resources": ["k8s/staging/*"], "max_cost_per_call": 5}]}
SCALE = {"namespace": "staging", "name": "api", "replicas": 3}
RESTART = {"namespace": "staging", "name": "api"}
RETRY_WINDOW_SECONDS = 3


class RecordingHandler(_Handler):
    def do_POST(self):
        self.server.releases.append(self.headers.get_all(RELEASE_HEADER) or [])
        super().do_POST()


def effector_server(transport, docket, suspension, rbac):
    check = ReleaseCheck(
        ReleaseCheckConfig(
            effector_id=EFFECTOR_ID,
            custodian_id=CUSTODIAN_ID,
            decider_id=test_custodian.DECIDER_ID,
            custodian_keys={"release-1": RELEASE_KEY.public_key()},
            decide_keys={"decide-1": DECIDE_KEY.public_key()},
            skew_seconds=5,
            max_clearance_lifetime=test_custodian.MAX_PROOF_AGE,
        ),
        CATALOG,
        NOW,
    )
    effector = Effector(
        EffectorConfig(EFFECTOR_ID, EFFECTOR_ID),
        CATALOG,
        check,
        KubernetesClient(transport, transport.token_file),
        suspension,
        docket,
        rbac,
        lambda: NOW + 2,
    )
    server = EffectorServer(effector, 0, clock=lambda: NOW + 2)
    server.RequestHandlerClass = RecordingHandler
    server.releases = []
    server.start()
    return server


class FailingUpstream(ThreadingHTTPServer):
    def __init__(self):
        super().__init__(("127.0.0.1", 0), FailingHandler)
        self.calls = 0
        self.lock = threading.Lock()
        threading.Thread(target=self.serve_forever, daemon=True).start()


class FailingHandler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["content-length"])))
        if body.get("method") != "tools/call":
            result = {
                "protocolVersion": "2025-06-18",
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "failing", "version": "1"},
            }
            data = json.dumps({"jsonrpc": "2.0", "id": body.get("id"), "result": result}).encode()
            self.send_response(200 if "id" in body else 202)
            self.send_header("content-type", "application/json")
            self.send_header("content-length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
            return
        with self.server.lock:
            self.server.calls += 1
        self.send_response(503)
        self.send_header("content-length", "0")
        self.end_headers()


def build_stack(binary, workdir, private, make_decider, make_custodian, upstream_url):
    sockets = {
        "decide": workdir / "d" / "decide.sock",
        "custodian": workdir / "c" / "custodian.sock",
        "redactor": workdir / "c" / "redactor.sock",
    }
    custodian = make_custodian(
        bindings=EFFECTOR_BINDINGS, release_signer=ReleaseSigner(CUSTODIAN_ID, RELEASE_KEY, "release-1")
    )
    servers = {
        "decide": ProcessorServer(
            request_handlers(DecideProcessor(make_decider(DECIDE_BINDINGS, costs=COSTS), ROUTES, clock=lambda: NOW)),
            sockets["decide"],
            private("decide-grpc"),
            gateway_uid=os.geteuid(),
        ),
        "custodian": ProcessorServer(
            request_handlers(CustodianProcessor(custodian, ROUTES, frozenset(), clock=lambda: NOW + 1)),
            sockets["custodian"],
            private("custodian-grpc"),
            gateway_uid=os.geteuid(),
        ),
        "redactor": response_server(
            RedactorProcessor(custodian, clock=lambda: NOW + 2),
            sockets["redactor"],
            private("redactor-grpc"),
            gateway_uid=os.geteuid(),
        ),
    }
    for server in servers.values():
        server.start()
    config = gateway_config(
        sockets["decide"], sockets["custodian"], upstream_url, [RELEASE_HEADER], sockets["redactor"]
    )
    config["mcp"]["targets"][0]["name"] = SERVICE
    admin, stats, readiness, config["mcp"]["port"] = free_ports(4)
    config["config"] = {
        "adminAddr": f"127.0.0.1:{admin}",
        "statsAddr": f"127.0.0.1:{stats}",
        "readinessAddr": f"127.0.0.1:{readiness}",
    }
    expected = expectations_for(
        upstream_url,
        sockets["decide"],
        sockets["custodian"],
        sockets["redactor"],
        ROUTES.services,
        frozenset(),
    )
    assert validate_gateway_config(config, expected) == ()
    return servers, Gateway(binary, config, workdir)


@pytest.fixture
def token_file(tmp_path):
    path = tmp_path / "token"
    path.write_text(EFFECTOR_TOKEN + "\n")
    os.chmod(path, 0o600)
    return path


@contextlib.contextmanager
def running_stack(transport, binary, workdir, private, make_decider, make_custodian):
    effector_docket = RecordingDocket()
    suspension, rbac = Suspended(False), Verified(True)
    effector = effector_server(transport, effector_docket, suspension, rbac)
    url = f"http://127.0.0.1:{effector.server_address[1]}/mcp"
    servers, gateway = build_stack(binary, workdir, private, make_decider, make_custodian, url)
    try:
        yield {
            "agent": Agent(gateway.port),
            "effector": effector,
            "transport": transport,
            "docket": effector_docket,
            "suspension": suspension,
            "rbac": rbac,
            "gateway": gateway,
        }
    finally:
        gateway.stop()
        for server in servers.values():
            server.close()
        effector.close()


@pytest.fixture
def stack(binary, workdir, private, make_decider, make_custodian, token_file):
    transport = FakeTransport()
    transport.token_file = token_file
    with running_stack(transport, binary, workdir, private, make_decider, make_custodian) as running:
        yield running


class WebhookCluster:
    def __init__(self, token_file):
        self.token_file = token_file
        self.admission = Admission(
            ReleaseCheckConfig(
                effector_id=EFFECTOR_ID,
                custodian_id=CUSTODIAN_ID,
                decider_id=test_custodian.DECIDER_ID,
                custodian_keys={"release-1": RELEASE_KEY.public_key()},
                decide_keys={"decide-1": DECIDE_KEY.public_key()},
                skew_seconds=2,
                max_clearance_lifetime=test_custodian.MAX_PROOF_AGE,
            ),
            CATALOG,
            enforce=True,
            restart_min_interval=300,
        )
        self.deployment = {
            "apiVersion": "apps/v1",
            "kind": "Deployment",
            "metadata": {"namespace": "staging", "name": "api", "resourceVersion": "1", "generation": 1},
            "spec": {
                "replicas": 1,
                "selector": {"matchLabels": {"app": "api"}},
                "template": {
                    "metadata": {"labels": {"app": "api"}},
                    "spec": {"containers": [{"name": "api", "image": "api:v1"}]},
                },
            },
        }
        self.reach = "committed"
        self.admitted = []

    def request(self, method, path, headers, body):
        if self.reach == "unreachable":
            raise KubernetesUnavailable("the PATCH never reached the API server")
        extra = {
            urllib.parse.unquote(name.removeprefix("Impersonate-Extra-")): [value]
            for name, value in headers.items()
            if name.startswith("Impersonate-Extra-")
        }
        old = self.deployment
        new = copy.deepcopy(old)
        template = new["spec"]["template"]["metadata"]
        template["annotations"] = {
            **template.get("annotations", {}),
            **json.loads(body)["spec"]["template"]["metadata"]["annotations"],
        }
        new["metadata"]["resourceVersion"] = str(int(old["metadata"]["resourceVersion"]) + 1)
        new["metadata"]["generation"] = old["metadata"]["generation"] + 1
        review = {
            "apiVersion": "admission.k8s.io/v1",
            "kind": "AdmissionReview",
            "request": {
                "uid": f"uid-{len(self.admitted)}",
                "kind": {"group": "apps", "version": "v1", "kind": "Deployment"},
                "resource": {"group": "apps", "version": "v1", "resource": "deployments"},
                "operation": "UPDATE",
                "namespace": "staging",
                "name": "api",
                "userInfo": {"username": headers["Impersonate-User"], "extra": extra},
                "object": new,
                "oldObject": old,
            },
        }
        allowed = self.admission.review(json.dumps(review).encode(), NOW + 2)["response"]["allowed"]
        self.admitted.append(allowed)
        if not allowed:
            return 403, b""
        self.deployment = new
        if self.reach == "cut":
            raise KubernetesUnavailable("the response was cut after the API server committed the PATCH")
        return 200, json.dumps({**new, "status": {"observedGeneration": old["metadata"]["generation"]}}).encode()

    def restart_op(self):
        return self.deployment["spec"]["template"]["metadata"].get("annotations", {}).get(RESTART_OP)


@pytest.fixture
def webhook_stack(binary, workdir, private, make_decider, make_custodian, token_file):
    with running_stack(WebhookCluster(token_file), binary, workdir, private, make_decider, make_custodian) as running:
        yield running


def restart(stack, nonce):
    request = request_for("restart_deployment", RESTART, nonce=nonce)
    status, body = stack["agent"].call("restart_deployment", RESTART, headers_for(request))
    outcome = classify(_Exchange(status, {}, body))
    assert isinstance(outcome, Result), body
    return outcome.effector_error


def request_for(name, arguments, nonce="n-1"):
    operation = CATALOG.operation(name)
    resource = operation.resource.format(**{key: arguments[key] for key in ("namespace", "name") if key in arguments})
    return make_request(make_root(scope=SCOPE), tool=operation.tool, resource=resource, args=arguments, nonce=nonce)


def headers_for(request, **extra):
    headers = {
        "x-bailiff-task-root": request.task_root,
        "x-bailiff-leaf-proof": request.leaf_proof,
        "x-bailiff-nonce": request.nonce,
        "traceparent": f"00-{TRACE}-00f067aa0ba902b7-01",
    }
    return headers | extra


def test_a_released_scale_reaches_kubernetes_once_with_only_the_custodian_release(stack, workdir):
    request = request_for("scale_deployment", SCALE)
    forged = {RELEASE_HEADER: "forged-by-the-agent"}
    status, body = stack["agent"].call("scale_deployment", SCALE, headers_for(request, **forged))
    assert body.get("result", {}).get("isError") is False, body
    assert json.loads(body["result"]["content"][0]["text"])["spec.replicas"] == 3
    [(method, path, headers, _)] = stack["transport"].requests
    assert (method, path) == ("PATCH", "/apis/apps/v1/namespaces/staging/deployments/api/scale")
    assert headers["Impersonate-User"] == f"bailiff:{TENANT}:scale"
    calls = [release for release in stack["effector"].releases if release]
    assert len(calls) == 1 and len(calls[0]) == 1 and calls[0][0] != "forged-by-the-agent"
    [release] = [entry for entry in docket_entries(workdir) if entry.hop == "custodian" and entry.decision == "release"]
    assert release.credential_tier == "effector"
    attempt, outcome = stack["docket"].entries
    assert (attempt.op_id, attempt.parent_entry) == (release.op_id, release.entry_id)
    assert (outcome.outcome, outcome.trace_id) == ("done", TRACE)


def test_session_methods_list_the_catalog_through_the_gateway(stack):
    status, body = stack["agent"].post({"method": "tools/list"})
    assert sorted(tool["name"] for tool in body["result"]["tools"]) == sorted(item.name for item in CATALOG.operations)
    assert stack["transport"].requests == []


def test_another_namespace_is_refused_before_the_effector(stack):
    arguments = {**SCALE, "namespace": "prod"}
    request = request_for("scale_deployment", arguments)
    status, body = stack["agent"].call("scale_deployment", arguments, headers_for(request))
    assert refused(body, "out_of_scope"), body
    assert stack["transport"].requests == [] and not any(stack["effector"].releases)


def test_replicas_outside_the_catalog_range_are_refused_before_decide(stack, workdir):
    arguments = {**SCALE, "replicas": 11}
    request = request_for("scale_deployment", arguments)
    status, body = stack["agent"].call("scale_deployment", arguments, headers_for(request))
    assert refused(body, "malformed_request"), body
    assert stack["transport"].requests == []
    assert [entry for entry in docket_entries(workdir) if entry.decision in ("allow", "release")] == []


def test_a_replayed_call_is_refused_and_kubernetes_is_called_once(stack):
    request = request_for("scale_deployment", SCALE)
    first = stack["agent"].call("scale_deployment", SCALE, headers_for(request))
    second = stack["agent"].call("scale_deployment", SCALE, headers_for(request))
    assert first[1]["result"]["isError"] is False, first
    assert refused(second[1], "already_issued"), second
    assert len(stack["transport"].requests) == 1


def test_a_release_replayed_directly_at_the_effector_is_refused(stack, monkeypatch):
    captured = []
    original = RecordingHandler.do_POST

    def capture(self):
        captured.extend(self.headers.get_all(RELEASE_HEADER) or [])
        original(self)

    monkeypatch.setattr(RecordingHandler, "do_POST", capture)
    request = request_for("scale_deployment", SCALE)
    stack["agent"].call("scale_deployment", SCALE, headers_for(request))
    [release] = captured
    message = {
        "jsonrpc": "2.0",
        "id": 9,
        "method": "tools/call",
        "params": {"name": "scale_deployment", "arguments": SCALE},
    }
    direct = urllib.request.Request(
        f"http://127.0.0.1:{stack['effector'].server_address[1]}/mcp",
        json.dumps(message).encode(),
        {"content-type": "application/json", RELEASE_HEADER: release},
        method="POST",
    )
    with urllib.request.urlopen(direct, timeout=5) as response:
        body = json.loads(response.read())
    assert body["result"]["content"][0]["text"] == "effector_release_replayed"
    assert len(stack["transport"].requests) == 1


def break_effector(stack, reason):
    if reason == "effector_suspended":
        stack["suspension"].suspended = True
    elif reason == "effector_docket_unavailable":
        stack["docket"].fail_on = ("attempt",)
    elif reason == "effector_rbac_unverified":
        stack["rbac"].value = False
    elif reason.startswith("effector_kubernetes_"):
        stack["transport"].status = int(reason.rsplit("_", 1)[1])
    elif reason == "effector_outcome_unknown":
        stack["transport"].status = 503


@pytest.mark.parametrize(
    ("reason", "action"),
    [
        ("effector_suspended", "ask_user"),
        ("effector_docket_unavailable", "retry_later"),
        ("effector_rbac_unverified", "retry_later"),
        ("effector_kubernetes_429", "retry_later"),
        ("effector_kubernetes_403", "stop"),
        ("effector_outcome_unknown", "stop"),
    ],
)
def test_an_effector_error_reaches_the_client_as_a_result_with_its_action(stack, reason, action):
    break_effector(stack, reason)
    request = request_for("scale_deployment", SCALE)
    status, body = stack["agent"].call("scale_deployment", SCALE, headers_for(request))
    outcome = classify(_Exchange(status, {}, body))
    assert isinstance(outcome, Result) and outcome.effector_error == reason, body
    assert effector_error_action(reason) == action


def test_the_gateway_does_not_retry_a_failed_effector_call(binary, workdir, private, make_decider, make_custodian):
    upstream = FailingUpstream()
    servers, gateway = build_stack(
        binary, workdir, private, make_decider, make_custodian, f"http://127.0.0.1:{upstream.server_address[1]}/mcp"
    )
    try:
        agent = Agent(gateway.port)
        request = request_for("scale_deployment", SCALE)
        status, body = agent.call("scale_deployment", SCALE, headers_for(request))
        assert "error" in body or body.get("result", {}).get("isError") is True or status >= 500, (status, body)
        time.sleep(RETRY_WINDOW_SECONDS)
        assert upstream.calls == 1
    finally:
        gateway.stop()
        for server in servers.values():
            server.close()
        upstream.shutdown()
        upstream.server_close()


def test_a_fresh_clearance_cannot_repeat_a_restart_that_landed(webhook_stack):
    cluster = webhook_stack["transport"]
    cluster.reach = "cut"
    assert restart(webhook_stack, "n-first") == "effector_outcome_unknown"
    landed = cluster.restart_op()
    assert landed is not None and cluster.deployment["metadata"]["generation"] == 2
    cluster.reach = "committed"
    assert restart(webhook_stack, "n-second") == "effector_kubernetes_403"
    assert restart(webhook_stack, "n-third") == "effector_kubernetes_403"
    assert effector_error_action("effector_kubernetes_403") == "stop"
    assert cluster.admitted == [True, False, False]
    assert cluster.deployment["metadata"]["generation"] == 2 and cluster.restart_op() == landed
    outcomes = [entry.outcome for entry in webhook_stack["docket"].entries if entry.decision == "outcome"]
    assert outcomes == ["outcome_unknown", "refused", "refused"]


def test_a_fresh_clearance_restarts_when_the_first_restart_never_landed(webhook_stack):
    cluster = webhook_stack["transport"]
    cluster.reach = "unreachable"
    assert restart(webhook_stack, "n-first") == "effector_outcome_unknown"
    assert cluster.admitted == [] and cluster.deployment["metadata"]["generation"] == 1
    cluster.reach = "committed"
    assert restart(webhook_stack, "n-second") is None
    assert cluster.admitted == [True] and cluster.deployment["metadata"]["generation"] == 2
    outcomes = [entry.outcome for entry in webhook_stack["docket"].entries if entry.decision == "outcome"]
    assert outcomes == ["outcome_unknown", "done"]


def test_the_effector_token_reaches_neither_the_agent_nor_the_gateway_log(stack):
    request = request_for("list_pods", {"namespace": "staging", "limit": 5})
    status, body = stack["agent"].call("list_pods", {"namespace": "staging", "limit": 5}, headers_for(request))
    assert body["result"]["isError"] is False, body
    assert EFFECTOR_TOKEN not in json.dumps(body) and EFFECTOR_TOKEN not in stack["gateway"].log()
