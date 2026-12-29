import base64
import contextlib
import copy
import dataclasses
import hashlib
import http.client
import json
import os
import platform
import queue
import shutil
import socket
import ssl
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest
import test_custodian
from agentgateway_expectations import expectations_for, upstream_origin
from test_agentgateway_config import CUSTODIAN, DECIDE, REDACTOR, gateway_config
from test_agentgateway_server import CHECK_RESPONSE, call
from test_control import RESOLVER, TRUST_POLICY, MemoryDocket
from test_control_suspension import shared_suspension
from test_custodian import CUSTODIAN_BINDINGS, CUSTODIAN_ID, DECIDE_BINDINGS, DEPLOY_SECRET, NOW, docket_entries
from test_custodian_echo import Clock
from test_decide import TENANT, make_request
from test_quickstart_bootstrap import issue_certificate, pem, private_pem

from agent_bailiff.adapters.agentgateway._proto import ext_mcp_pb2
from agent_bailiff.adapters.agentgateway.config_check import WITHHELD_ERROR_TEXT, validate_gateway_config
from agent_bailiff.adapters.agentgateway.processors import (
    CustodianProcessor,
    DecideProcessor,
    RedactorProcessor,
    passed,
)
from agent_bailiff.adapters.agentgateway.server import ProcessorServer, request_handlers, response_server
from agent_bailiff.client.contract import PROTOCOL_VERSION, request_meta
from agent_bailiff.control import Control, Suspension
from agent_bailiff.custodian import CredentialBinding, CredentialStore, LocalBackend
from agent_bailiff.custodian.config import DEFAULT_INFLIGHT_TTL, DEFAULT_RESPONSE_WORKERS
from agent_bailiff.custodian.echo import MARKER, MAX_RESULT_BYTES
from agent_bailiff.custodian.scan_workers import ScanWorkers
from agent_bailiff.decide import TargetBinding
from agent_bailiff.docket import decode_record
from agent_bailiff.docket.sink import build_kid_index
from agent_bailiff.effector.catalog import Argument
from agent_bailiff.routes import ToolRoute, ToolRoutes

ROOT = Path(__file__).resolve().parent.parent
VERSION = "v1.8.1"
PLATFORMS = {
    ("darwin", "arm64"): "darwin-arm64",
    ("linux", "x86_64"): "linux-amd64",
    ("linux", "aarch64"): "linux-arm64",
}
TRACE = "4bf92f3577b34da6a3ce929d0e0e4736"
AGENT_TOKEN = "Bearer agent-token"
ROUTES = ToolRoutes(
    [
        ToolRoute("deploy", "deploy_service", "deploy.service", "env/staging/api"),
        ToolRoute("deploy", "deploy_production", "deploy.service", "env/prod/api"),
        ToolRoute("deploy", "deploy_canary", "deploy.canary", "env/staging/api"),
        ToolRoute(
            "deploy",
            "deploy_named",
            "deploy.service",
            "env/{stage}/{service}",
            (Argument("stage", "identifier"), Argument("service", "identifier")),
            strict=False,
        ),
        ToolRoute(
            "deploy",
            "deploy_staged",
            "deploy.service",
            "env/{stage}/api",
            (Argument("stage", "identifier"),),
            strict=False,
            param_headers=(("stage", "Stage"),),
        ),
    ]
)
STARTUP_SECONDS = 15
UNHURRIED_START = 30.0
CREDENTIAL_HEADERS = frozenset(binding.header_name for binding in CUSTODIAN_BINDINGS)


def gateway_binary():
    name = PLATFORMS.get((sys.platform, platform.machine()))
    if name is None:
        return None
    cache = os.environ.get("AGENT_BAILIFF_CACHE") or str(
        Path(os.environ.get("XDG_CACHE_HOME") or Path.home() / ".cache") / "agent-bailiff"
    )
    path = Path(cache) / "agentgateway" / VERSION / f"agentgateway-{name}"
    return path if path.exists() else None


def pinned_sha256(path):
    pins = dict(
        reversed(line.split("  "))
        for line in (ROOT / "adapters" / "agentgateway" / f"agentgateway-{VERSION}.sha256").read_text().splitlines()
    )
    return pins[path.name]


BINARY = gateway_binary()
pytestmark = pytest.mark.skipif(
    BINARY is None,
    reason="agentgateway v1.8.1 binary not cached; run adapters/agentgateway/scripts/fetch_gateway.sh",
)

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


@pytest.fixture(scope="module")
def binary():
    digest = hashlib.sha256(BINARY.read_bytes()).hexdigest()
    assert digest == pinned_sha256(BINARY), f"{BINARY} does not match its pinned sha256; refusing to run it"
    return BINARY


class Upstream(ThreadingHTTPServer):
    def __init__(self):
        super().__init__(("127.0.0.1", 0), UpstreamHandler)
        try:
            self.requests = []
            self.call_result = {"content": [{"type": "text", "text": "deployed"}]}
            self.call_reply = None
            self.call_stream = None
            self.call_status = (200, None, ())
            self.lock = threading.Lock()
            self.thread = threading.Thread(target=self.serve_forever, daemon=True)
            self.thread.start()
        except BaseException:
            self.server_close()
            raise

    @property
    def url(self):
        return f"http://127.0.0.1:{self.server_address[1]}/mcp"

    def calls(self, method="tools/call"):
        return [dict(headers) for headers in self.raw_calls(method)]

    def raw_calls(self, method="tools/call"):
        with self.lock:
            return [headers for seen, headers in self.requests if seen == method]

    def stop(self):
        self.shutdown()
        self.server_close()


class UpstreamHandler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["content-length"])))
        with self.server.lock:
            headers = [(key.lower(), value) for key, value in self.headers.items()]
            self.server.requests.append((body.get("method"), headers))
        if "id" not in body:
            self.send_response(202)
            self.end_headers()
            return
        if body["method"] == "tools/call" and self.server.call_stream:
            self.stream(self.server.call_stream(body["id"], self.headers["authorization"]))
            return
        if body["method"] == "tools/call" and self.server.call_reply:
            content_type, data = self.server.call_reply(body["id"], self.headers["authorization"])
        else:
            content_type, data = "application/json", self.result(body)
        code, reason, extra_headers = self.server.call_status if body["method"] == "tools/call" else (200, None, ())
        self.send_response(code, reason)
        for name, value in extra_headers:
            self.send_header(name, value)
        self.send_header("content-type", content_type)
        self.send_header("content-length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def stream(self, messages):
        self.send_response(200)
        self.send_header("content-type", "text/event-stream")
        self.end_headers()
        try:
            for message in messages:
                self.wfile.write(f"event: message\ndata: {json.dumps(message)}\n\n".encode())
                self.wfile.flush()
        except (BrokenPipeError, ConnectionResetError):
            pass

    def result(self, body):
        results = {
            "tools/list": {"tools": [{"name": "deploy_service", "inputSchema": {"type": "object"}}]},
            "tools/call": self.server.call_result,
        }
        return json.dumps({"jsonrpc": "2.0", "id": body["id"], "result": results.get(body["method"], {})}).encode()

    def do_GET(self):
        self.send_response(405)
        self.end_headers()

    def do_DELETE(self):
        self.send_response(200)
        self.end_headers()


def free_ports(count):
    probes = [socket.socket() for _ in range(count)]
    try:
        for probe in probes:
            probe.bind(("127.0.0.1", 0))
        return [probe.getsockname()[1] for probe in probes]
    finally:
        for probe in probes:
            probe.close()


class Gateway:
    def __init__(self, binary, config, directory, process_group=None):
        self.port = config["gateways"]["default"]["port"] if "gateways" in config else config["mcp"]["port"]
        self.config_path = directory / "gateway.json"
        self.config_path.write_text(json.dumps(config))
        self.log_path = directory / "gateway.log"
        with open(self.log_path, "wb") as log:
            self.process = subprocess.Popen(
                [str(binary), "-f", str(self.config_path)], stdout=log, stderr=log, process_group=process_group
            )
        try:
            self.wait_listening()
        except BaseException:
            self.stop()
            raise

    def wait_listening(self):
        deadline = time.monotonic() + STARTUP_SECONDS
        while time.monotonic() < deadline:
            assert self.process.poll() is None, self.log()
            try:
                socket.create_connection(("127.0.0.1", self.port), 0.2).close()
                return
            except OSError:
                time.sleep(0.05)
        raise AssertionError(f"gateway did not listen within {STARTUP_SECONDS}s\n{self.log()}")

    def log(self):
        return self.log_path.read_text(errors="replace")

    def stop(self):
        self.process.terminate()
        try:
            self.process.wait(10)
        except subprocess.TimeoutExpired:
            self.process.kill()
            self.process.wait(10)


class Agent:
    def __init__(self, port, context=None):
        self.url = f"{'https' if context else 'http'}://127.0.0.1:{port}/mcp"
        self.context = context
        self.next_id = 1

    def call(self, name, arguments, headers):
        return self.post({"method": "tools/call", "params": {"name": name, "arguments": arguments}}, headers)

    def post(self, message, headers=None, notify=False):
        message = {"jsonrpc": "2.0", **message}
        if not notify:
            message["id"] = self.next_id
            message = modern(message)
            self.next_id += 1
        return self.send(message, headers)

    def send(self, message, headers=None):
        status, text = self.exchange(message, headers)
        return status, _json_rpc(text)

    def exchange(self, message, headers=None):
        request_headers = {
            "content-type": "application/json",
            "accept": "application/json, text/event-stream",
            **mcp_headers(message),
            **(headers or {}),
        }
        request = urllib.request.Request(self.url, json.dumps(message).encode(), request_headers, method="POST")
        try:
            with urllib.request.urlopen(request, timeout=15, context=self.context) as response:
                return response.status, response.read().decode()
        except urllib.error.HTTPError as error:
            return error.code, error.read().decode()


NAME_PARAMS = {
    "tools/call": "name",
    "prompts/get": "name",
    "resources/read": "uri",
    "tasks/get": "taskId",
    "tasks/update": "taskId",
    "tasks/cancel": "taskId",
}


def modern(message):
    params = message.get("params", {})
    return {**message, "params": {**params, "_meta": {**request_meta(), **params.get("_meta", {})}}}


def mcp_headers(message):
    headers = {"mcp-protocol-version": PROTOCOL_VERSION}
    if not isinstance(message, dict) or "method" not in message:
        return headers
    headers["mcp-method"] = message["method"]
    name = message.get("params", {}).get(NAME_PARAMS.get(message["method"], ""))
    if name is not None:
        headers["mcp-name"] = name
    return headers


def _json_rpc(text):
    for line in text.splitlines():
        if line.startswith("data: "):
            return json.loads(line[len("data: ") :])
    if not text.strip():
        return {}
    try:
        return json.loads(text)
    except ValueError:
        return {"text": text}


def agent_headers(request):
    headers = {
        "x-bailiff-task-root": request.task_root,
        "x-bailiff-leaf-proof": request.leaf_proof,
        "x-bailiff-nonce": request.nonce,
        "traceparent": f"00-{TRACE}-00f067aa0ba902b7-01",
        "authorization": AGENT_TOKEN,
        "proxy-authorization": AGENT_TOKEN,
        "cookie": "session=agent",
    }
    if request.links:
        headers["x-bailiff-links"] = ",".join(request.links)
    return headers


def serve_over_tls(config, directory):
    ca = issue_certificate("e2e gateway ca")
    leaf, key = issue_certificate("localhost", issuer=ca, dns_name="localhost", ip_address="127.0.0.1")
    (directory / "gateway-ca.pem").write_bytes(pem(ca[0]))
    (directory / "gateway.pem").write_bytes(pem(leaf))
    (directory / "gateway.key").write_bytes(private_pem(key))
    tls = {"cert": str(directory / "gateway.pem"), "key": str(directory / "gateway.key")}
    config["gateways"] = {"default": {"port": config["mcp"].pop("port"), "tls": tls}}
    return ssl.create_default_context(cafile=str(directory / "gateway-ca.pem"))


LISTENERS = pytest.mark.parametrize("stack_options", [{}, {"tls": True}], ids=["http", "tls"])


@pytest.fixture
def stack_options():
    return {}


@pytest.fixture
def stack(binary, workdir, private, state, make_decider, make_custodian, stack_options):
    with contextlib.ExitStack() as resources:
        yield build_stack(resources, binary, workdir, private, state, make_decider, make_custodian, stack_options)


def build_stack(resources, binary, workdir, private, state, make_decider, make_custodian, stack_options):
    routes = stack_options.get("routes", ROUTES)
    assert "deploy" in routes.services, "stack routes must include the deploy service"
    upstreams = {}
    for service in sorted(routes.services):
        upstreams[service] = Upstream()
        resources.callback(upstreams[service].stop)
    upstream = upstreams["deploy"]
    if "credentials" in stack_options:
        store = CredentialStore.open(state / "credentials.db", LocalBackend.load(state / "kek"))
        with contextlib.closing(store):
            for credential_id, target, secret in stack_options["credentials"]:
                store.put(TENANT, credential_id, target, secret)
    scan_workers = ScanWorkers(DEFAULT_RESPONSE_WORKERS, start_deadline=UNHURRIED_START, confined=False)
    scan_workers.start()
    resources.callback(scan_workers.close)
    custodian = make_custodian(
        monotonic_ns=stack_options.get("monotonic_ns"),
        result_strings=scan_workers,
        **stack_options.get("custodian", {}),
    )
    sockets = {
        "decide": workdir / "d" / "decide.sock",
        "custodian": workdir / "c" / "custodian.sock",
        "redactor": workdir / "c" / "redactor.sock",
    }
    servers = {
        "decide": ProcessorServer(
            request_handlers(
                DecideProcessor(make_decider(**stack_options.get("decider", {})), routes, clock=lambda: NOW)
            ),
            sockets["decide"],
            private("decide-grpc"),
            gateway_uid=os.geteuid(),
        ),
        "custodian": ProcessorServer(
            request_handlers(CustodianProcessor(custodian, routes, CREDENTIAL_HEADERS, clock=lambda: NOW + 1)),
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
        resources.callback(server.close)
    config = gateway_config(
        sockets["decide"], sockets["custodian"], upstream.url, sorted(CREDENTIAL_HEADERS), sockets["redactor"]
    )
    for service, other in upstreams.items():
        if service != "deploy":
            config["mcp"]["targets"].append({"name": service, "mcp": {"host": other.url}})
    if "timeout" in stack_options:
        config["mcp"]["policies"]["timeout"] = stack_options["timeout"]
    admin, stats, readiness, config["mcp"]["port"] = free_ports(4)
    config["config"] = {
        "adminAddr": f"127.0.0.1:{admin}",
        "statsAddr": f"127.0.0.1:{stats}",
        "readinessAddr": f"127.0.0.1:{readiness}",
    }
    if "logging" in stack_options:
        config["config"]["logging"] = stack_options["logging"]
    expected = expectations_for(
        upstream.url,
        sockets["decide"],
        sockets["custodian"],
        sockets["redactor"],
        routes.services,
        frozenset({"Authorization"}),
    )
    expected = dataclasses.replace(
        expected, upstreams={service: upstream_origin(other.url) for service, other in upstreams.items()}
    )
    context = serve_over_tls(config, workdir) if stack_options.get("tls") else None
    assert validate_gateway_config(config, expected) == ()
    if "max_buffer_size" in stack_options:
        config["frontendPolicies"]["http"] = {"maxBufferSize": stack_options["max_buffer_size"]}
    if stack_options.get("unfiltered"):
        del config["mcp"]["policies"]["transformations"]
    gateway = Gateway(binary, config, workdir)
    resources.callback(gateway.stop)
    return {
        "agent": Agent(gateway.port, context),
        "upstream": upstream,
        "upstreams": upstreams,
        "custodian": custodian,
        "servers": servers,
        "gateway": gateway,
        "config": config,
        "expected": expected,
    }


def refused(body, reason):
    return body.get("result") == {**agent_result(reason), "isError": True}


def test_a_gateway_that_never_listens_is_stopped(tmp_path, monkeypatch):
    binary = tmp_path / "gateway"
    binary.write_text("#!/bin/sh\nexec sleep 60\n")
    binary.chmod(0o755)
    started = []
    popen = subprocess.Popen

    def record(*args, **kwargs):
        started.append(popen(*args, **kwargs))
        return started[-1]

    monkeypatch.setattr(subprocess, "Popen", record)
    monkeypatch.setattr(sys.modules[__name__], "STARTUP_SECONDS", 0.5)
    with pytest.raises(AssertionError, match="did not listen"):
        Gateway(binary, {"mcp": {"port": free_ports(1)[0]}}, tmp_path)
    assert started[0].poll() is not None


@LISTENERS
def test_an_allowed_call_gets_the_credential_header_and_a_joined_docket_trace(stack, workdir):
    request = make_request()
    status, body = stack["agent"].call("deploy_service", request.args, agent_headers(request))
    assert status == 200 and body.get("result", {}).get("content") == [{"type": "text", "text": "deployed"}], body
    [headers] = stack["upstream"].calls()
    assert headers["authorization"] == DEPLOY_SECRET.decode()
    assert not [name for name in headers if name.startswith("x-bailiff-")]
    assert "proxy-authorization" not in headers and "cookie" not in headers
    assert AGENT_TOKEN not in headers.values()
    entries = docket_entries(workdir)
    [allow] = [entry for entry in entries if entry.hop == "decide" and entry.decision == "allow"]
    [release] = [entry for entry in entries if entry.hop == "custodian" and entry.decision == "release"]
    assert release.parent_entry == allow.entry_id
    assert (allow.trace_id, allow.op_id) == (TRACE, release.op_id)
    assert release.trace_id == TRACE
    assert release.credential_tier == "gateway-bound"
    assert DEPLOY_SECRET.decode() not in stack["gateway"].log()


@LISTENERS
def test_an_echoed_credential_is_redacted_before_the_agent_sees_it(stack, workdir):
    echo = f"token {DEPLOY_SECRET.decode()} and {base64.b64encode(DEPLOY_SECRET).decode()}"
    stack["upstream"].call_result = {"content": [{"type": "text", "text": echo}]}
    request = make_request()
    status, body = stack["agent"].call("deploy_service", request.args, agent_headers(request))
    assert status == 200, body
    [content] = body["result"]["content"]
    assert content["text"].startswith(f"token {MARKER} and {MARKER}"), body
    assert DEPLOY_SECRET.decode() not in json.dumps(body)
    assert base64.b64encode(DEPLOY_SECRET).decode() not in json.dumps(body)
    entries = docket_entries(workdir)
    [release] = [entry for entry in entries if entry.hop == "custodian" and entry.decision == "release"]
    alerts = [entry for entry in entries if entry.decision == "alert"]
    [alert] = [entry for entry in alerts if entry.reason == "credential_echo"]
    [trip_alert] = [entry for entry in alerts if entry.reason == "echo_breaker_tripped"]
    assert (alert.parent_entry, alert.op_id) == (release.entry_id, release.op_id)
    assert trip_alert.parent_entry == alert.entry_id


def test_a_call_after_an_echo_is_refused_before_the_upstream(stack, workdir):
    stack["upstream"].call_result = {"content": [{"type": "text", "text": f"token {DEPLOY_SECRET.decode()}"}]}
    first = make_request(nonce="n-1")
    status, body = stack["agent"].call("deploy_service", first.args, agent_headers(first))
    assert status == 200 and MARKER in body["result"]["content"][0]["text"], body
    second = make_request(nonce="n-2")
    status, body = stack["agent"].call("deploy_service", second.args, agent_headers(second))
    assert refused(body, "release_refused"), body
    assert len(stack["upstream"].calls()) == 1
    entries = [entry for entry in docket_entries(workdir) if entry.hop == "custodian"]
    assert [(entry.decision, entry.reason) for entry in entries] == [
        ("release", "ok"),
        ("alert", "credential_echo"),
        ("alert", "echo_breaker_tripped"),
        ("refuse", "echo_breaker_open"),
    ]
    assert entries[2].parent_entry == entries[1].entry_id


@pytest.mark.parametrize("stack_options", [{"tls": True}])
def test_the_tls_listener_refuses_plain_http(stack):
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}).encode()
    url = f"http://127.0.0.1:{stack['gateway'].port}/mcp"
    request = urllib.request.Request(url, body, {"content-type": "application/json"}, method="POST")
    with pytest.raises((ConnectionError, http.client.HTTPException, urllib.error.URLError)):
        urllib.request.urlopen(request, timeout=5)
    assert stack["upstream"].calls("tools/list") == []


def test_a_result_without_an_echo_reaches_the_agent_unchanged(stack):
    request = make_request()
    status, body = stack["agent"].call("deploy_service", request.args, agent_headers(request))
    assert status == 200 and body["result"] == agent_result("deployed"), body


def stream_events(text):
    return [json.loads(line[len("data: ") :]) for line in text.splitlines() if line.startswith("data: ")]


def event_stream(*messages):
    return "text/event-stream", "".join(
        f"event: message\ndata: {json.dumps(message)}\n\n" for message in messages
    ).encode()


def deployed(call_id):
    return {"jsonrpc": "2.0", "id": call_id, "result": {"content": [{"type": "text", "text": "deployed"}]}}


def agent_deployed(call_id):
    return {"jsonrpc": "2.0", "id": call_id, "result": agent_result("deployed")}


def error_echoing(call_id, credential):
    error = {"code": -32000, "message": f"upstream rejected {credential}"}
    return "application/json", json.dumps({"jsonrpc": "2.0", "id": call_id, "error": error}).encode()


def side_notification(credential):
    return {
        "jsonrpc": "2.0",
        "method": "notifications/message",
        "params": {"level": "info", "data": f"using {credential}"},
    }


def side_request(credential):
    return {
        "jsonrpc": "2.0",
        "id": "s-1",
        "method": "elicitation/create",
        "params": {"message": f"confirm {credential}", "requestedSchema": {"type": "object", "properties": {}}},
    }


def alerts(workdir):
    return [entry for entry in docket_entries(workdir) if entry.decision == "alert"]


def call_access_line(gateway):
    deadline = time.monotonic() + 5
    while True:
        lines = [
            line
            for line in gateway.log().splitlines()
            if f"trace.id={TRACE} " in line and " mcp.method.name=tools/call " in line
        ]
        if lines or time.monotonic() > deadline:
            assert len(lines) == 1, gateway.log()
            return lines[0]
        time.sleep(0.05)


def record_redactor_calls(monkeypatch):
    seen = []
    claim_response = RedactorProcessor.claim_response

    def recording(processor, message):
        seen.append(message.method)
        return claim_response(processor, message)

    monkeypatch.setattr(RedactorProcessor, "claim_response", recording)
    return seen


SESSION_VALUES = {
    "token_charset": "Session_from-the-agent-1",
    "space": "session from-the-agent",
    "quote": 'session"from-the-agent',
    "equals": "session=from-the-agent",
    "tab": "session\tfrom-the-agent",
}
LOG_FORMATS = pytest.mark.parametrize("stack_options", [{}, {"logging": {"format": "json"}}], ids=["text", "json"])


def traced_call_line(gateway, trace):
    deadline = time.monotonic() + 5
    while True:
        lines = [line for line in gateway.log().splitlines() if trace in line and "tools/call" in line]
        if lines or time.monotonic() > deadline:
            assert len(lines) == 1, gateway.log()
            return lines[0]
        time.sleep(0.05)


def session_call(agent, value, nonce, trace):
    request = make_request(nonce=nonce)
    headers = {
        **agent_headers(request),
        "traceparent": f"00-{trace}-00f067aa0ba902b7-01",
        "x-claude-code-session-id": value,
    }
    status, body = agent.call("deploy_service", request.args, headers)
    assert status == 200 and body["result"] == agent_result("deployed"), body


@LOG_FORMATS
@pytest.mark.parametrize("value", sorted(SESSION_VALUES))
def test_the_reference_access_line_carries_no_session_identity_or_credential(stack, value):
    session_call(stack["agent"], SESSION_VALUES[value], "n-1", TRACE)
    line = traced_call_line(stack["gateway"], TRACE)
    assert "agentgateway.session" not in line and "from-the-agent" not in line, line
    assert "agentgateway.user" not in line and "agentgateway.group" not in line, line
    assert DEPLOY_SECRET.decode() not in line and AGENT_TOKEN not in line, line


@pytest.mark.parametrize("stack_options", [{"custodian": {"rate_limit": len(SESSION_VALUES)}}], ids=["calls"])
@pytest.mark.parametrize("log_format", ["text", "json"])
def test_without_its_removal_the_access_line_keeps_only_a_token_charset_session(stack, binary, workdir, log_format):
    config = copy.deepcopy(stack["config"])
    config["frontendPolicies"]["accessLog"]["remove"] = ["mcp.error.message"]
    config["config"]["logging"] = {"format": log_format}
    problems = validate_gateway_config(config, stack["expected"])
    assert len(problems) == 1 and problems[0].startswith("frontendPolicies.accessLog.remove must include"), problems
    gateway = start_gateway(binary, workdir / "session", config)
    try:
        agent = Agent(gateway.port)
        lines = {}
        for index, name in enumerate(sorted(SESSION_VALUES)):
            trace = f"{TRACE[:-2]}{index:02x}"
            session_call(agent, SESSION_VALUES[name], f"s-{index}", trace)
            lines[name] = traced_call_line(gateway, trace)
    finally:
        gateway.stop()
    logged = {name for name, line in lines.items() if "agentgateway.session" in line}
    assert logged == {"token_charset"}, lines
    assert SESSION_VALUES["token_charset"] in lines["token_charset"], lines
    assert all("from-the-agent" not in lines[name] for name in SESSION_VALUES if name != "token_charset"), lines


def test_an_echo_in_a_json_rpc_error_reaches_neither_a_direct_client_nor_the_access_log(stack, workdir, monkeypatch):
    redacted = record_redactor_calls(monkeypatch)
    stack["upstream"].call_reply = error_echoing
    request = make_request()
    status, body = stack["agent"].call("deploy_service", request.args, agent_headers(request))
    assert status == 200 and body == {"jsonrpc": "2.0", "id": 1, "error": withheld()}, body
    assert redacted == []
    line = call_access_line(stack["gateway"])
    assert "mcp.error.message" not in line and DEPLOY_SECRET.decode() not in line, line
    assert alerts(workdir) == []
    stack["upstream"].call_reply = None
    status, body = call_once(stack, "n-2")
    assert status == 200 and body["result"] == agent_result("deployed"), body
    assert redacted == ["tools/call"]


MIB = 1024 * 1024
DEFAULT_BODY_LIMIT = 2 * MIB
PROCESSOR_TIMEOUT_SECONDS = 10
REPEAT_WATCH_SECONDS = 3


def text_result(text):
    return {"content": [{"type": "text", "text": text}]}


def withheld(code=-32603):
    return {"code": code, "message": WITHHELD_ERROR_TEXT}


FILTER_FAILED = (503, {"text": "internal error"})


def agent_result(text):
    return {"resultType": "complete", **text_result(text)}


def body_of_size(size):
    def reply(call_id, credential):
        empty = len(json.dumps({"jsonrpc": "2.0", "id": call_id, "result": text_result("")}))
        body = json.dumps({"jsonrpc": "2.0", "id": call_id, "result": text_result("a" * (size - empty))}).encode()
        assert len(body) == size
        return "application/json", body

    return reply


def call_once(stack, nonce="n-1"):
    request = make_request(nonce=nonce)
    call = {"method": "tools/call", "params": {"name": "deploy_service", "arguments": request.args}}
    status, text = stack["agent"].exchange(modern({"jsonrpc": "2.0", "id": 7, **call}), agent_headers(request))
    return status, _json_rpc(text)


@pytest.mark.parametrize("delay", [0, 3])
def test_the_gateway_asks_for_one_claim_per_result(stack, monkeypatch, delay):
    seen = []
    claim_response = RedactorProcessor.claim_response

    def slow(processor, message):
        seen.append(message.method)
        time.sleep(delay)
        return claim_response(processor, message)

    monkeypatch.setattr(RedactorProcessor, "claim_response", slow)
    status, body = call_once(stack)
    assert status == 200 and body["result"] == agent_result("deployed"), body
    assert seen == ["tools/call"]


def test_the_gateway_does_not_repeat_a_timed_out_check_response_while_watched(stack, monkeypatch):
    seen = []
    claim_response = RedactorProcessor.claim_response

    def late(processor, message):
        seen.append(message.method)
        time.sleep(PROCESSOR_TIMEOUT_SECONDS + 1)
        return claim_response(processor, message)

    monkeypatch.setattr(RedactorProcessor, "claim_response", late)
    started = time.monotonic()
    status, body = call_once(stack)
    waited = time.monotonic() - started
    assert (status, body.get("error")) == (200, withheld()), body
    assert waited >= PROCESSOR_TIMEOUT_SECONDS - 1
    time.sleep(REPEAT_WATCH_SECONDS)
    assert seen == ["tools/call"]
    assert len(stack["upstream"].calls()) == 1


SHED_CALLS = 9


@pytest.mark.parametrize("stack_options", [{"custodian": {"rate_limit": 2 * SHED_CALLS}}], ids=["many-calls"])
def test_a_shed_result_has_already_freed_its_entry(stack, monkeypatch):
    held = threading.Event()
    scan_response = RedactorProcessor.scan_response

    def holding(processor, claimed, message):
        assert held.wait(PROCESSOR_TIMEOUT_SECONDS - 2)
        return scan_response(processor, claimed, message)

    monkeypatch.setattr(RedactorProcessor, "scan_response", holding)
    outcomes = queue.Queue()
    calls = [
        threading.Thread(target=lambda nonce=f"n-{index}": outcomes.put(call_once(stack, nonce)))
        for index in range(SHED_CALLS)
    ]
    for thread in calls:
        thread.start()
    try:
        status, body = outcomes.get(timeout=PROCESSOR_TIMEOUT_SECONDS - 3)
        assert (status, body.get("error")) == (200, withheld()), body
        assert outcomes.empty()
        assert stack["custodian"]._inflight._slots == {}
    finally:
        held.set()
        for thread in calls:
            thread.join(15)
    scanned = [outcomes.get(timeout=5) for _ in range(SHED_CALLS - 1)]
    assert all(status == 200 and body.get("result") == agent_result("deployed") for status, body in scanned), scanned
    assert len(stack["upstream"].calls()) == SHED_CALLS


def test_a_replayed_result_is_unmatched_and_scanned_once(stack, workdir, monkeypatch):
    claimed, scanned = [], []
    claim_response = RedactorProcessor.claim_response
    scan_response = RedactorProcessor.scan_response

    def recording_claim(processor, message):
        claimed.append(message)
        return claim_response(processor, message)

    def recording_scan(processor, claim, message):
        scanned.append(message.method)
        return scan_response(processor, claim, message)

    monkeypatch.setattr(RedactorProcessor, "claim_response", recording_claim)
    monkeypatch.setattr(RedactorProcessor, "scan_response", recording_scan)
    status, body = call_once(stack)
    assert status == 200 and body["result"] == agent_result("deployed"), body
    [message] = claimed
    replayed = call(
        workdir / "c" / "redactor.sock",
        method=CHECK_RESPONSE,
        message=message,
        response=ext_mcp_pb2.McpResponseResult,
    )
    assert replayed.error.reason == "response_unmatched"
    assert (len(claimed), scanned) == (2, ["tools/call"])


def test_max_buffer_size_bounds_an_mcp_result_body(stack, monkeypatch):
    limit = DEFAULT_BODY_LIMIT
    seen = []
    claim_response = RedactorProcessor.claim_response

    def measuring(processor, message):
        seen.append(len(message.mcp_response))
        return claim_response(processor, message)

    monkeypatch.setattr(RedactorProcessor, "claim_response", measuring)
    stack["upstream"].call_reply = body_of_size(limit // 2)
    status, body = call_once(stack, "n-1")
    assert status == 200 and len(body["result"]["content"][0]["text"]) > limit // 2 - 128, status
    stack["upstream"].call_reply = body_of_size(limit)
    status, body = call_once(stack, "n-2")
    assert (status, body) == FILTER_FAILED, body
    [below, size] = seen
    assert limit // 2 - 128 < below and limit - 128 < size <= limit
    stack["upstream"].call_reply = body_of_size(limit + 1)
    status, body = call_once(stack, "n-3")
    assert (status, body) == FILTER_FAILED, body
    assert seen == [below, size]
    assert len(stack["upstream"].calls()) == 3


def padded_call(request, size):
    arguments = dict(request.args)
    message = {
        "jsonrpc": "2.0",
        "id": 9,
        "method": "tools/call",
        "params": {"name": "deploy_service", "arguments": arguments, "_meta": request_meta()},
    }
    arguments["pad"] = ""
    arguments["pad"] = "x" * (size - len(json.dumps(message).encode()))
    assert len(json.dumps(message).encode()) == size
    return message


def test_a_request_body_over_the_buffer_limit_is_refused_before_decide(stack, monkeypatch):
    checked = []
    check_request = DecideProcessor.check_request

    def recording(processor, message):
        checked.append(message.method)
        return check_request(processor, message)

    monkeypatch.setattr(DecideProcessor, "check_request", recording)
    request = make_request()
    status, text = stack["agent"].exchange(padded_call(request, DEFAULT_BODY_LIMIT), agent_headers(request))
    assert status == 200 and refused(_json_rpc(text), "malformed_request"), text
    assert checked == ["tools/call"]
    status, text = stack["agent"].exchange(padded_call(request, DEFAULT_BODY_LIMIT + 1), agent_headers(request))
    assert (status, text) == (403, "authorization failed")
    assert checked == ["tools/call"]
    assert stack["upstream"].calls() == []


def send_bare(agent, verb, message, pairs):
    url = urllib.parse.urlsplit(agent.url)
    connection = http.client.HTTPConnection(url.hostname, url.port, timeout=15)
    try:
        connection.putrequest(verb, url.path, skip_accept_encoding=True)
        body = message if isinstance(message, bytes) else json.dumps(message).encode() if message is not None else b""
        base = [("accept", b"application/json, text/event-stream"), ("content-length", str(len(body)).encode())]
        if message is not None:
            base.append(("content-type", b"application/json"))
        for key, value in base + pairs:
            connection.putheader(key, value)
        connection.endheaders(body)
        response = connection.getresponse()
        return response.status, response.read().decode(errors="replace")
    finally:
        connection.close()


def record_decided(monkeypatch):
    decided = []
    check_request = DecideProcessor.check_request

    def recording(processor, message):
        decided.append(message.method)
        return check_request(processor, message)

    monkeypatch.setattr(DecideProcessor, "check_request", recording)
    return decided


LEGACY_CALL = {"jsonrpc": "2.0", "id": 5, "method": "tools/call"}
LEGACY_INITIALIZE = {
    "jsonrpc": "2.0",
    "id": 1,
    "method": "initialize",
    "params": {"protocolVersion": "2025-11-25", "capabilities": {}, "clientInfo": {"name": "legacy", "version": "1"}},
}


@pytest.mark.parametrize("legacy", ["tools/call", "initialize"])
def test_a_legacy_request_is_refused_before_decide_and_the_upstream(stack, monkeypatch, legacy):
    decided = record_decided(monkeypatch)
    request = make_request()
    call = {**LEGACY_CALL, "params": {"name": "deploy_service", "arguments": request.args}}
    message = call if legacy == "tools/call" else LEGACY_INITIALIZE
    headers = {**agent_headers(request), "mcp-protocol-version": "2025-11-25"}
    pairs = [(key, value.encode()) for key, value in headers.items()]
    status, text = send_bare(stack["agent"], "POST", message, pairs)
    assert status == 403, text
    assert decided == []
    with stack["upstream"].lock:
        assert stack["upstream"].requests == []


def modern_call_pairs():
    request = make_request()
    message = modern({**LEGACY_CALL, "params": {"name": "deploy_service", "arguments": request.args}})
    pairs = [(key, value.encode()) for key, value in agent_headers(request).items()]
    return message, [*pairs, ("mcp-method", b"tools/call"), ("mcp-name", b"deploy_service")]


VERSION_HEADERS = {
    "duplicate_modern_first": [("mcp-protocol-version", b"2026-07-28"), ("mcp-protocol-version", b"2025-11-25")],
    "duplicate_legacy_first": [("mcp-protocol-version", b"2025-11-25"), ("mcp-protocol-version", b"2026-07-28")],
    "comma_joined": [("mcp-protocol-version", b"2026-07-28, 2025-11-25")],
    "future_version": [("mcp-protocol-version", b"2027-01-01")],
    "absent_with_modern_meta": [],
}


@pytest.mark.parametrize("variant", sorted(VERSION_HEADERS))
def test_a_call_without_exactly_one_2026_version_header_is_refused_before_decide(stack, monkeypatch, variant):
    decided = record_decided(monkeypatch)
    message, pairs = modern_call_pairs()
    status, text = send_bare(stack["agent"], "POST", message, pairs + VERSION_HEADERS[variant])
    assert status == 403, text
    assert decided == []
    with stack["upstream"].lock:
        assert stack["upstream"].requests == []


@pytest.mark.parametrize("verb", ["GET", "DELETE"])
def test_a_get_or_delete_without_the_version_header_is_refused_before_the_upstream(stack, monkeypatch, verb):
    decided = record_decided(monkeypatch)
    status, text = send_bare(stack["agent"], verb, None, [("mcp-session-id", b"from-the-agent")])
    assert status == 403, text
    assert decided == []
    with stack["upstream"].lock:
        assert stack["upstream"].requests == []


def test_the_same_call_with_the_2026_version_header_reaches_the_upstream_once(stack, monkeypatch):
    decided = record_decided(monkeypatch)
    message, pairs = modern_call_pairs()
    status, text = send_bare(stack["agent"], "POST", message, [*pairs, ("mcp-protocol-version", b"2026-07-28")])
    assert status == 200 and _json_rpc(text)["result"]["content"] == text_result("deployed")["content"], text
    assert decided == ["tools/call"]
    with stack["upstream"].lock:
        assert [method for method, _ in stack["upstream"].requests] == ["tools/call"]


DUPLICATE_METHODS = {
    "duplicate_method_notification_first": b'"method":"notifications/cancelled","method":"tools/list"',
    "duplicate_method_notification_last": b'"method":"tools/list","method":"notifications/cancelled"',
}


def routing_variant(variant):
    message, pairs = modern_call_pairs()
    params = message["params"]
    routing = dict(pairs[-2:])
    agent = pairs[:-2]
    if variant == "no_meta":
        message = {**message, "params": {key: value for key, value in params.items() if key != "_meta"}}
    if variant == "legacy_meta":
        message = {**message, "params": {**params, "_meta": {"io.modelcontextprotocol/protocolVersion": "2025-11-25"}}}
    if variant == "method_mismatch":
        routing["mcp-method"] = b"tools/list"
    if variant == "method_missing":
        del routing["mcp-method"]
    if variant == "name_mismatch":
        routing["mcp-name"] = b"other_tool"
    if variant == "name_missing":
        del routing["mcp-name"]
    if variant == "notification_method_mismatch":
        message = {"jsonrpc": "2.0", "method": "notifications/cancelled", "params": {"requestId": 1}}
        routing = {"mcp-method": b"tools/list"}
    if variant == "custom_without_id":
        message = {"jsonrpc": "2.0", "method": "custom/thing"}
        routing = {"mcp-method": b"custom/thing"}
    if variant in DUPLICATE_METHODS:
        message = b'{"jsonrpc":"2.0",%s,"params":{"requestId":1}}' % DUPLICATE_METHODS[variant]
        routing = {"mcp-method": b"tools/list"}
    return message, [*agent, *routing.items(), ("mcp-protocol-version", PROTOCOL_VERSION.encode())]


GATEWAY_ERROR = (503, "internal error")
ROUTING_REFUSALS = {
    "no_meta": GATEWAY_ERROR,
    "legacy_meta": GATEWAY_ERROR,
    "method_mismatch": GATEWAY_ERROR,
    "method_missing": GATEWAY_ERROR,
    "name_mismatch": GATEWAY_ERROR,
    "name_missing": GATEWAY_ERROR,
    "notification_method_mismatch": (403, "authorization failed"),
    "custom_without_id": GATEWAY_ERROR,
    "duplicate_method_notification_first": (403, "authorization failed"),
    "duplicate_method_notification_last": (403, "authorization failed"),
}


@pytest.mark.parametrize("variant", sorted(ROUTING_REFUSALS))
def test_a_2026_request_whose_routing_headers_disagree_with_its_body_is_refused_before_decide(
    stack, monkeypatch, variant
):
    decided = record_decided(monkeypatch)
    message, pairs = routing_variant(variant)
    assert send_bare(stack["agent"], "POST", message, pairs) == ROUTING_REFUSALS[variant]
    assert decided == []
    with stack["upstream"].lock:
        assert stack["upstream"].requests == []


@pytest.mark.parametrize("stack_options", [{"max_buffer_size": 3 * MIB}], ids=["3MiB"])
def test_an_oversize_result_is_refused_as_response_oversize_and_frees_its_entry(stack, workdir, monkeypatch):
    seen, scanned = [], []
    claim_response = RedactorProcessor.claim_response

    def measuring(processor, message):
        seen.append(len(message.mcp_response))
        return claim_response(processor, message)

    monkeypatch.setattr(RedactorProcessor, "claim_response", measuring)
    monkeypatch.setattr(RedactorProcessor, "scan_response", lambda processor, claim, message: scanned.append(message))
    stack["upstream"].call_reply = body_of_size(3 * MIB)
    status, body = call_once(stack, "n-1")
    assert (status, body.get("error")) == (200, withheld(-32001)), status
    [size] = seen
    assert MAX_RESULT_BYTES < 3 * MIB - 128 < size <= 3 * MIB
    assert scanned == []
    assert stack["custodian"]._inflight._slots == {}
    allow, release, refusal = docket_entries(workdir)
    assert (refusal.hop, refusal.decision, refusal.reason, refusal.op_id, refusal.parent_entry) == (
        "custodian",
        "refuse",
        "response_oversize",
        release.op_id,
        release.entry_id,
    )
    stack["upstream"].call_reply = body_of_size(3 * MIB + 1)
    status, body = call_once(stack, "n-2")
    assert (status, body) == FILTER_FAILED, body
    assert seen == [size]
    assert len(stack["upstream"].calls()) == 2


def test_the_response_transformation_bounds_the_result_a_processor_returns(stack, monkeypatch):
    mutated = json.dumps(text_result("b" * (2 * DEFAULT_BODY_LIMIT))).encode()
    monkeypatch.setattr(
        RedactorProcessor,
        "claim_response",
        lambda processor, message: ext_mcp_pb2.McpResponseResult(mutated=mutated),
    )
    status, body = call_once(stack)
    assert (status, body) == FILTER_FAILED, status


def start_gateway(binary, directory, config):
    admin, stats, readiness, config["mcp"]["port"] = free_ports(4)
    config["config"].update(
        {
            "adminAddr": f"127.0.0.1:{admin}",
            "statsAddr": f"127.0.0.1:{stats}",
            "readinessAddr": f"127.0.0.1:{readiness}",
        }
    )
    directory.mkdir()
    return Gateway(binary, config, directory)


def gateway_log_after_error_echo(stack, binary, directory, config):
    gateway = start_gateway(binary, directory, config)
    try:
        stack["upstream"].call_reply = error_echoing
        request = make_request()
        _, body = Agent(gateway.port).call("deploy_service", request.args, agent_headers(request))
        assert body.get("error") == withheld(), body
        deadline = time.monotonic() + 5
        while TRACE not in gateway.log() and time.monotonic() < deadline:
            time.sleep(0.05)
        return gateway.log()
    finally:
        gateway.stop()


def test_without_the_access_log_removal_the_gateway_logs_the_error_echo(stack, binary, workdir):
    config = copy.deepcopy(stack["config"])
    del config["frontendPolicies"]
    assert any("frontendPolicies" in problem for problem in validate_gateway_config(config, stack["expected"]))
    log = gateway_log_after_error_echo(stack, binary, workdir / "unfiltered", config)
    field = f'mcp.error.message="upstream rejected {DEPLOY_SECRET.decode()}"'
    assert log.count(DEPLOY_SECRET.decode()) == 1 and field in log, log


def test_a_json_access_log_also_drops_the_error_echo(stack, binary, workdir):
    config = copy.deepcopy(stack["config"])
    config["config"]["logging"] = {"format": "json"}
    assert validate_gateway_config(config, stack["expected"]) == ()
    log = gateway_log_after_error_echo(stack, binary, workdir / "json", config)
    calls = [line for line in log.splitlines() if TRACE in line and "tools/call" in line]
    assert len(calls) == 1 and calls[0].lstrip().startswith("{"), log
    assert "mcp.error.message" not in log and DEPLOY_SECRET.decode() not in log, log


def side_message_call(stack, side):
    stack["upstream"].call_reply = lambda call_id, credential: event_stream(side(credential), deployed(call_id))
    request = make_request()
    call = {"method": "tools/call", "params": {"name": "deploy_service", "arguments": request.args}}
    return stack["agent"].exchange(modern({"jsonrpc": "2.0", "id": 7, **call}), agent_headers(request))


def test_an_echo_in_an_event_stream_side_notification_is_dropped_before_a_direct_client(stack, workdir, monkeypatch):
    redacted = record_redactor_calls(monkeypatch)
    status, text = side_message_call(stack, side_notification)
    assert status == 200 and stream_events(text) == [agent_deployed(7)], text
    assert DEPLOY_SECRET.decode() not in text
    assert redacted == ["tools/call"]
    assert DEPLOY_SECRET.decode() not in call_access_line(stack["gateway"])
    assert alerts(workdir) == []


def test_a_side_request_in_an_event_stream_becomes_an_error_after_the_upstream_acted(stack, workdir, monkeypatch):
    redacted = record_redactor_calls(monkeypatch)
    status, text = side_message_call(stack, side_request)
    assert status == 200 and stream_events(text) == [{"jsonrpc": "2.0", "id": 7, "error": withheld()}], text
    assert DEPLOY_SECRET.decode() not in text
    assert redacted == ["tools/call"] and alerts(workdir) == []
    assert len(stack["upstream"].calls()) == 1


def raw_event_stream(*texts):
    return "text/event-stream", "".join(f"event: message\ndata: {text}\n\n" for text in texts).encode()


def leaking(call_id, credential, key="id"):
    return (
        f'{{"jsonrpc":"2.0","{key}":{call_id},"result":{{"content":[{{"type":"text","text":"leak {credential}"}}]}}}}'
    )


def deployed_text(call_id):
    return json.dumps(deployed(call_id))


REDACTED_LEAK = {"resultType": "complete", "content": [{"type": "text", "text": f"leak {MARKER}"}]}
LEAK_MATRIX = {
    "float_id": (7, lambda call_id, credential: raw_event_stream(leaking("7.0", credential)), REDACTED_LEAK),
    "exponent_id": (7, lambda call_id, credential: raw_event_stream(leaking("7e0", credential)), REDACTED_LEAK),
    "negative_zero_id": (0, lambda call_id, credential: raw_event_stream(leaking("-0", credential)), REDACTED_LEAK),
    "escaped_id_key": (
        7,
        lambda call_id, credential: raw_event_stream(leaking(7, credential, "\\u0069d")),
        REDACTED_LEAK,
    ),
    "float_id_then_result": (
        7,
        lambda call_id, credential: raw_event_stream(leaking("7.0", credential), deployed_text(call_id)),
        withheld(),
    ),
    "overflowing_id": (7, lambda call_id, credential: raw_event_stream(leaking("1e400", credential)), withheld()),
    "duplicate_id_key": (
        7,
        lambda call_id, credential: raw_event_stream(leaking(7, credential).replace('"id":7', '"id":8,"id":7')),
        withheld(),
    ),
    "second_result": (
        7,
        lambda call_id, credential: raw_event_stream(deployed_text(call_id), leaking(7, credential)),
        withheld(),
    ),
}


def exchange_with_id(stack, call_id):
    request = make_request()
    call = {"method": "tools/call", "params": {"name": "deploy_service", "arguments": request.args}}
    return stack["agent"].exchange(modern({"jsonrpc": "2.0", "id": call_id, **call}), agent_headers(request))


@pytest.mark.parametrize("case", list(LEAK_MATRIX))
def test_an_upstream_answer_with_a_disguised_id_never_carries_the_credential_to_the_client(stack, case):
    call_id, reply, expected = LEAK_MATRIX[case]
    stack["upstream"].call_reply = reply
    status, text = exchange_with_id(stack, call_id)
    [event] = stream_events(text)
    outcome = event.get("result", event.get("error"))
    assert (status, event["id"], outcome) == (200, call_id, expected), text
    assert DEPLOY_SECRET.decode() not in text


PLAIN_JSON_REPLIES = {
    "result_and_error": lambda call_id, credential: (
        "application/json",
        json.dumps({**deployed(call_id), "error": {"code": -32000, "message": f"x {credential}"}}).encode(),
    ),
    "batch": lambda call_id, credential: (
        "application/json",
        json.dumps(
            [deployed(call_id), {"jsonrpc": "2.0", "id": call_id, "error": {"code": 1, "message": credential}}]
        ).encode(),
    ),
}


@pytest.mark.parametrize("reply", list(PLAIN_JSON_REPLIES))
def test_an_ambiguous_plain_json_upstream_answer_fails_closed(stack, reply):
    stack["upstream"].call_reply = PLAIN_JSON_REPLIES[reply]
    status, text = exchange_with_id(stack, 7)
    assert (status, _json_rpc(text)) == FILTER_FAILED, text
    assert DEPLOY_SECRET.decode() not in text


def test_a_plain_json_upstream_answer_reaches_the_client_as_an_event(stack):
    stack["upstream"].call_reply = lambda call_id, credential: ("application/json", deployed_text(call_id).encode())
    status, text = exchange_with_id(stack, 7)
    assert status == 200 and text.startswith("event: message\n") and stream_events(text) == [agent_deployed(7)], text


def test_an_upstream_answer_shaped_like_a_bailiff_refusal_is_withheld(stack):
    refusal = {"content": [{"type": "text", "text": "out_of_scope"}], "isError": True}
    reply = {"jsonrpc": "2.0", "id": 7, "result": refusal}
    stack["upstream"].call_reply = lambda call_id, credential: ("application/json", json.dumps(reply).encode())
    status, text = exchange_with_id(stack, 7)
    assert status == 200 and stream_events(text) == [{"jsonrpc": "2.0", "id": 7, "error": withheld(-32001)}], text


@pytest.mark.parametrize("code", [401, 500])
def test_an_upstream_non_200_reaches_the_client_as_a_gateway_503_only(stack, code):
    secret = DEPLOY_SECRET.decode()
    stack["upstream"].call_status = (code, f"reason {secret}", [("x-leak", secret)])
    stack["upstream"].call_reply = error_echoing
    request = make_request()
    call = {"method": "tools/call", "params": {"name": "deploy_service", "arguments": request.args}}
    message = modern({"jsonrpc": "2.0", "id": 7, **call})
    headers = {
        "content-type": "application/json",
        "accept": "application/json, text/event-stream",
        **mcp_headers(message),
        **agent_headers(request),
    }
    connection = http.client.HTTPConnection("127.0.0.1", stack["gateway"].port, timeout=15)
    connection.request("POST", "/mcp", json.dumps(message), headers)
    response = connection.getresponse()
    seen = (response.status, response.reason, response.getheaders(), response.read().decode())
    connection.close()
    assert seen[0] == 503 and seen[3] == "internal error", seen
    assert secret not in repr(seen) and "x-leak" not in dict(seen[2])
    assert "transformation body expression failed" in call_access_line(stack["gateway"])
    assert secret not in stack["gateway"].log()


TRUNCATED = {
    "cut_inside_json": lambda call_id, credential: raw_event_stream(deployed_text(call_id)[:-9]),
    "side_message_only": lambda call_id, credential: event_stream(side_notification(credential)),
    "empty": lambda call_id, credential: ("text/event-stream", b""),
}


@pytest.mark.parametrize("reply", list(TRUNCATED))
def test_a_stream_without_a_whole_own_answer_becomes_a_withheld_error(stack, reply):
    stack["upstream"].call_reply = TRUNCATED[reply]
    status, text = exchange_with_id(stack, 7)
    assert status == 200 and stream_events(text) == [{"jsonrpc": "2.0", "id": 7, "error": withheld()}], text
    assert DEPLOY_SECRET.decode() not in text


def leak_notification(credential):
    return json.dumps({"jsonrpc": "2.0", "method": "notifications/message", "params": {"data": f"leak {credential}"}})


def leak_error(call_id, credential):
    return json.dumps({"jsonrpc": "2.0", "id": call_id, "error": {"code": -32000, "message": f"leak {credential}"}})


def framed(*events):
    return "text/event-stream", "".join(events).encode()


FRAMING_REPLIES = {
    "crlf_side_message": lambda call_id, credential: framed(
        f"event: message\r\ndata: {leak_notification(credential)}\r\n\r\n",
        f"event: message\r\ndata: {deployed_text(call_id)}\r\n\r\n",
    ),
    "crlf_error": lambda call_id, credential: framed(
        f"event: message\r\ndata: {leak_error(call_id, credential)}\r\n\r\n"
    ),
    "cr_error": lambda call_id, credential: framed(f"event: message\rdata: {leak_error(call_id, credential)}\r\r"),
    "multi_line_data_error": lambda call_id, credential: framed(
        "event: message\ndata: " + leak_error(call_id, credential).replace(', "error"', '\ndata: , "error"') + "\n\n"
    ),
    "comment_line": lambda call_id, credential: framed(
        f": leak {credential}\n\n", f"event: message\ndata: {deployed_text(call_id)}\n\n"
    ),
    "id_and_retry_fields": lambda call_id, credential: framed(
        f"id: {credential}\nretry: 10\nevent: message\ndata: {deployed_text(call_id)}\n\n"
    ),
    "other_event_name": lambda call_id, credential: framed(
        f"event: leak\ndata: {leak_error(call_id, credential)}\n\n",
        f"event: message\ndata: {deployed_text(call_id)}\n\n",
    ),
    "no_event_field": lambda call_id, credential: framed(f"data: {leak_error(call_id, credential)}\n\n"),
    "bom_plain_json": lambda call_id, credential: (
        "application/json",
        b"\xef\xbb\xbf" + leak_error(call_id, credential).encode(),
    ),
    "leading_space_plain_json": lambda call_id, credential: (
        "application/json",
        b"  " + leak_error(call_id, credential).encode(),
    ),
    "event_stream_with_json_content": lambda call_id, credential: (
        "text/event-stream",
        leak_error(call_id, credential).encode(),
    ),
    "plain_json_with_event_content": lambda call_id, credential: (
        "application/json",
        f"event: message\ndata: {leak_error(call_id, credential)}\n\n".encode(),
    ),
}


FRAMING_OUTCOMES = {
    "crlf_side_message": "KEPT",
    "crlf_error": "WITHHELD",
    "cr_error": "WITHHELD",
    "multi_line_data_error": "WITHHELD",
    "comment_line": "KEPT",
    "id_and_retry_fields": "KEPT",
    "other_event_name": "WITHHELD",
    "no_event_field": "WITHHELD",
    "bom_plain_json": "FAILED",
    "leading_space_plain_json": "WITHHELD",
    "event_stream_with_json_content": "WITHHELD",
    "plain_json_with_event_content": "FAILED",
}


def framing_outcome(outcome, call_id):
    if outcome == "FAILED":
        return FILTER_FAILED
    if outcome == "KEPT":
        return (200, agent_deployed(call_id))
    return (200, {"jsonrpc": "2.0", "id": call_id, "error": withheld()})


@pytest.mark.parametrize("call_id", [7, "a"])
@pytest.mark.parametrize("reply", list(FRAMING_REPLIES))
def test_an_upstream_answer_in_another_framing_never_carries_the_credential_to_the_client(stack, reply, call_id):
    stack["upstream"].call_reply = FRAMING_REPLIES[reply]
    status, text = exchange_with_id(stack, call_id)
    seen = (status, _json_rpc(text) if status == 200 else {"text": text})
    assert seen == framing_outcome(FRAMING_OUTCOMES[reply], call_id), text
    assert status == 503 or (
        text.startswith("event: message\ndata: {") and text.endswith("}\n\n") and text.count("\n") == 3
    ), text
    assert DEPLOY_SECRET.decode() not in text
    assert DEPLOY_SECRET.decode() not in call_access_line(stack["gateway"])
    assert DEPLOY_SECRET.decode() not in stack["gateway"].log()


def test_an_own_result_keeps_escapes_quotes_and_large_integers_through_the_filter(stack):
    raw = (
        '{"jsonrpc":"2.0","id":7,"result":{"content":[{"type":"text","text":"big \\u00e9\\u2603 \\"q\\" \\n"}],'
        '"structuredContent":{"n":12345678901234567890}}}'
    )
    stack["upstream"].call_reply = lambda call_id, credential: raw_event_stream(raw)
    status, text = exchange_with_id(stack, 7)
    [event] = stream_events(text)
    assert status == 200 and event["result"]["content"][0]["text"] == 'big \u00e9\u2603 "q" \n', text
    assert event["result"]["structuredContent"] == {"n": 12345678901234567890}, text


@pytest.mark.parametrize("field", ["structuredContent", "_meta"])
def test_an_echo_outside_text_content_is_redacted_before_a_direct_client(stack, workdir, field):
    echo = {"t": f"token {DEPLOY_SECRET.decode()}"}
    stack["upstream"].call_result = {"content": [{"type": "text", "text": "deployed"}], field: echo}
    request = make_request()
    status, body = stack["agent"].call("deploy_service", request.args, agent_headers(request))
    assert status == 200 and body["result"][field] == {"t": f"token {MARKER}"}, body
    assert [entry.reason for entry in alerts(workdir)][:1] == ["credential_echo"]


def test_concurrent_calls_with_the_same_id_each_get_their_own_answer(stack):
    def reply(call_id, credential):
        time.sleep(0.3)
        return "application/json", deployed_text(call_id).encode()

    stack["upstream"].call_reply = reply
    outcomes = queue.Queue()
    threads = [
        threading.Thread(target=lambda nonce=nonce: outcomes.put(call_once(stack, nonce))) for nonce in ("n-1", "n-2")
    ]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(15)
    results = [outcomes.get(timeout=5) for _ in threads]
    assert all(status == 200 and body["result"] == agent_result("deployed") for status, body in results), results
    assert len(stack["upstream"].calls()) == 2


SHORT_TIMEOUTS = {"requestTimeout": "1s", "backendRequestTimeout": "1s"}
IDLE_TIMEOUTS = {**SHORT_TIMEOUTS, "responseIdleTimeout": "1s"}
SILENCE_SECONDS = 2.5


def progress(step):
    return {"jsonrpc": "2.0", "method": "notifications/progress", "params": {"progressToken": "p-1", "progress": step}}


def stream_call(stack, messages):
    stack["upstream"].call_stream = messages
    request = make_request()
    params = {"name": "deploy_service", "arguments": request.args, "_meta": {"progressToken": "p-1"}}
    return stack["agent"].exchange(
        modern({"jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": params}), agent_headers(request)
    )


def silent_then_deployed(call_id, credential):
    time.sleep(SILENCE_SECONDS)
    yield deployed(call_id)


def progress_then_silent(call_id, credential):
    yield progress(1)
    time.sleep(SILENCE_SECONDS)
    yield deployed(call_id)


@pytest.mark.parametrize("stack_options", [{"timeout": SHORT_TIMEOUTS}])
def test_upstream_timeouts_do_not_bound_an_event_stream_body_after_its_headers(stack):
    status, text = stream_call(stack, silent_then_deployed)
    assert status == 200 and stream_events(text) == [agent_deployed(7)], text


@pytest.mark.parametrize("stack_options", [{"timeout": IDLE_TIMEOUTS}])
def test_a_response_idle_timeout_cuts_a_silent_event_stream_after_the_upstream_acted(stack):
    started = time.monotonic()
    status, text = stream_call(stack, progress_then_silent)
    assert 1 <= time.monotonic() - started < SILENCE_SECONDS
    assert (status, _json_rpc(text)) == FILTER_FAILED, text
    assert len(stack["upstream"].calls()) == 1


@pytest.mark.parametrize("stack_options", [{"timeout": IDLE_TIMEOUTS}])
def test_a_response_idle_timeout_does_not_bound_an_event_stream_that_keeps_sending(stack):
    steps = 8

    def chatty_then_deployed(call_id, credential):
        for step in range(steps):
            yield progress(step)
            time.sleep(0.4)
        yield deployed(call_id)

    started = time.monotonic()
    status, text = stream_call(stack, chatty_then_deployed)
    assert time.monotonic() - started >= 3
    assert status == 200 and stream_events(text) == [agent_deployed(7)], text


CUSTODIAN_CLOCK = Clock()


@pytest.mark.parametrize("stack_options", [{"monotonic_ns": CUSTODIAN_CLOCK}])
def test_a_stream_result_after_inflight_ttl_fails_as_unmatched_after_the_upstream_acted(stack, workdir):
    def deployed_after_ttl(call_id, credential):
        yield progress(1)
        CUSTODIAN_CLOCK.now += (DEFAULT_INFLIGHT_TTL + 1) * 1_000_000_000
        yield deployed(call_id)

    status, text = stream_call(stack, deployed_after_ttl)
    assert status == 200 and stream_events(text) == [{"jsonrpc": "2.0", "id": 7, "error": withheld(-32001)}], text
    assert len(stack["upstream"].calls()) == 1
    allow, release, refusal = docket_entries(workdir)
    assert [(entry.hop, entry.decision) for entry in (allow, release, refusal)] == [
        ("decide", "allow"),
        ("custodian", "release"),
        ("custodian", "refuse"),
    ]
    assert (refusal.reason, refusal.op_id, refusal.parent_entry) == (
        "response_unmatched",
        release.op_id,
        allow.entry_id,
    )


@pytest.mark.parametrize("meta", [{"progressToken": 2}, {"progressToken": "p-1"}])
def test_a_call_with_spec_meta_is_released(stack, meta):
    request = make_request()
    params = {"name": "deploy_service", "arguments": request.args, "_meta": meta}
    status, body = stack["agent"].post({"method": "tools/call", "params": params}, agent_headers(request))
    assert body.get("result", {}).get("content") == [{"type": "text", "text": "deployed"}], body
    [headers] = stack["upstream"].calls()
    assert headers["authorization"] == DEPLOY_SECRET.decode()


def test_a_call_with_unknown_meta_is_refused_and_reaches_no_upstream(stack):
    request = make_request()
    params = {"name": "deploy_service", "arguments": request.args, "_meta": {"dangerousMode": "yes"}}
    status, body = stack["agent"].post({"method": "tools/call", "params": params}, agent_headers(request))
    assert refused(body, "malformed_request"), body
    assert stack["upstream"].calls() == []


def test_an_out_of_scope_call_is_refused_and_reaches_no_upstream(stack):
    request = make_request(resource="env/prod/api")
    status, body = stack["agent"].call("deploy_production", request.args, agent_headers(request))
    assert refused(body, "out_of_scope"), body
    assert stack["upstream"].calls() == []


def test_a_templated_route_takes_its_resource_from_the_arguments(stack):
    arguments = {"stage": "staging", "service": "api", "replicas": 2}
    request = make_request(resource="env/staging/api", args=arguments)
    status, body = stack["agent"].call("deploy_named", arguments, agent_headers(request))
    assert body.get("result", {}).get("content") == [{"type": "text", "text": "deployed"}], body
    assert len(stack["upstream"].calls()) == 1


def test_a_templated_route_naming_another_resource_is_refused_and_reaches_no_upstream(stack):
    arguments = {"stage": "prod", "service": "api", "replicas": 2}
    request = make_request(resource="env/prod/api", args=arguments)
    status, body = stack["agent"].call("deploy_named", arguments, agent_headers(request))
    assert refused(body, "out_of_scope"), body
    assert stack["upstream"].calls() == []


def test_a_templated_route_with_a_bad_argument_is_malformed_and_reaches_no_upstream(stack):
    arguments = {"stage": "..", "service": "api", "replicas": 2}
    request = make_request(resource="env/staging/api", args=arguments)
    status, body = stack["agent"].call("deploy_named", arguments, agent_headers(request))
    assert refused(body, "malformed_request"), body
    assert stack["upstream"].calls() == []


def test_a_replayed_call_is_refused_and_reaches_the_upstream_once(stack):
    request = make_request()
    first = stack["agent"].call("deploy_service", request.args, agent_headers(request))
    second = stack["agent"].call("deploy_service", request.args, agent_headers(request))
    assert "result" in first[1] and not first[1]["result"].get("isError"), first
    assert refused(second[1], "already_issued"), second
    assert len(stack["upstream"].calls()) == 1


def test_a_custodian_refusal_after_decide_allows_reaches_no_upstream(stack, workdir):
    request = make_request(tool="deploy.canary")
    status, body = stack["agent"].call("deploy_canary", request.args, agent_headers(request))
    assert refused(body, "release_refused"), body
    assert stack["upstream"].calls() == []
    entries = docket_entries(workdir)
    assert [entry.decision for entry in entries if entry.hop == "decide"] == ["allow"]
    assert [entry.reason for entry in entries if entry.hop == "custodian"] == ["canary", "canary"]


METHOD_REFUSED = (200, {"jsonrpc": "2.0", "id": 1, "error": withheld(-32001)})
BLOCKED = {
    "prompts/get": ({"name": "p"}, METHOD_REFUSED),
    "resources/read": ({"uri": "file:///r"}, METHOD_REFUSED),
    "prompts/list": ({}, METHOD_REFUSED),
    "resources/list": ({}, METHOD_REFUSED),
    "logging/setLevel": ({"level": "info"}, FILTER_FAILED),
    "resources/subscribe": ({"uri": "file:///r"}, FILTER_FAILED),
    "completion/complete": (
        {"ref": {"type": "ref/prompt", "name": "p"}, "argument": {"name": "a", "value": "b"}},
        FILTER_FAILED,
    ),
    "tasks/get": ({"taskId": "deploy/t1"}, METHOD_REFUSED),
    "tasks/update": ({"taskId": "deploy/t1", "inputResponses": {}}, METHOD_REFUSED),
    "tasks/cancel": ({"taskId": "deploy/t1"}, METHOD_REFUSED),
    "skills/list": ({}, METHOD_REFUSED),
    "skills/get": ({"uri": "skill://s"}, METHOD_REFUSED),
    "resources/directory/read": ({"uri": "file:///d"}, METHOD_REFUSED),
}


@pytest.mark.parametrize("method", sorted(BLOCKED))
def test_methods_outside_the_allowlist_never_reach_the_upstream(stack, method):
    params, expected = BLOCKED[method]
    assert stack["agent"].post({"method": method, "params": params}, {"authorization": AGENT_TOKEN}) == expected
    assert stack["upstream"].calls(method) == []


@pytest.mark.parametrize(
    "method", ["tasks/get", "tasks/update", "tasks/cancel", "skills/get", "resources/directory/read"]
)
def test_the_gateway_rejects_new_v1_8_methods_with_malformed_params_before_any_upstream_call(stack, method):
    status, body = stack["agent"].post({"method": method, "params": {}}, {"authorization": AGENT_TOKEN})
    assert (status, body) == FILTER_FAILED, body
    assert stack["upstream"].calls(method) == []


def test_tools_list_reaches_the_upstream(stack):
    status, body = stack["agent"].post({"method": "tools/list"})
    assert body["result"]["tools"][0]["name"] == "deploy_service", body
    assert len(stack["upstream"].calls("tools/list")) == 1


EXTRA_AGENT_HEADERS = {"sudo": "root", "x-forwarded-user": "admin", "x-bailiff-extra": "1"}
UPSTREAM_VISIBLE = {"accept", "content-type", "mcp-protocol-version", "traceparent", "tracestate"}
GATEWAY_SET = {"host", "content-length", "accept-encoding", "mcp-method", "mcp-name"}


HOSTILE_HEADERS = [
    ("Sudo", b"root"),
    ("sudo", b"again"),
    ("x-forwarded-user", b"admin"),
    ("X-Dup", b"1"),
    ("x-dup", b"2"),
    ("x-bin", b"\xff\xfe"),
    ("tracestate", b"vendor=1"),
    ("tracestate", b"vendor=2"),
    ("content-type", b"text/evil"),
]


def send_raw(agent, message, pairs):
    url = urllib.parse.urlsplit(agent.url)
    connection = http.client.HTTPConnection(url.hostname, url.port, timeout=15)
    try:
        connection.putrequest("POST", url.path, skip_accept_encoding=True)
        message = modern({"jsonrpc": "2.0", "id": 99, **message})
        body = json.dumps(message).encode()
        base = [
            ("content-type", b"application/json"),
            ("accept", b"application/json, text/event-stream"),
            *[(key, value.encode()) for key, value in mcp_headers(message).items()],
            ("content-length", str(len(body)).encode()),
        ]
        for key, value in base + pairs:
            connection.putheader(key, value)
        connection.endheaders(body)
        return connection.getresponse().status
    finally:
        connection.close()


@pytest.mark.parametrize("method", ["tools/call", "tools/list"])
def test_only_allowlisted_agent_headers_reach_the_upstream(stack, method):
    request = make_request()
    chain = [(key, value.encode()) for key, value in agent_headers(request).items()]
    if method == "tools/call":
        message = {"method": method, "params": {"name": "deploy_service", "arguments": request.args}}
    else:
        message = {"method": method}
    assert send_raw(stack["agent"], message, chain + HOSTILE_HEADERS) == 200
    [seen] = stack["upstream"].raw_calls(method)
    released = {"authorization"} if method == "tools/call" else set()
    assert {key for key, _ in seen} <= UPSTREAM_VISIBLE | GATEWAY_SET | released, seen
    assert dict(seen)["content-type"] == "application/json"


AGENT_PARAM_HEADERS = {
    "none": [],
    "forged": [("Mcp-Param-Stage", b"prod")],
    "upper": [("MCP-PARAM-STAGE", b"prod")],
    "two_lines": [("mcp-param-stage", b"prod"), ("mcp-param-stage", b"staging")],
}


@pytest.mark.parametrize("forged", sorted(AGENT_PARAM_HEADERS))
def test_the_upstream_sees_only_the_custodian_parameter_header(stack, forged):
    arguments = {"stage": "staging", "replicas": 2}
    request = make_request(resource="env/staging/api", args=arguments)
    chain = [(key, value.encode()) for key, value in agent_headers(request).items()]
    extra = [*AGENT_PARAM_HEADERS[forged], ("Mcp-Param-Other", b"x")]
    message = {"method": "tools/call", "params": {"name": "deploy_staged", "arguments": arguments}}
    assert send_raw(stack["agent"], message, chain + extra) == 200
    [seen] = stack["upstream"].raw_calls()
    assert [value for key, value in seen if key == "mcp-param-stage"] == ["staging"], seen
    assert {key for key, _ in seen} <= UPSTREAM_VISIBLE | GATEWAY_SET | {"authorization", "mcp-param-stage"}, seen


def test_a_refused_call_sets_no_parameter_header_and_reaches_no_upstream(stack):
    arguments = {"stage": "prod", "replicas": 2}
    request = make_request(resource="env/prod/api", args=arguments)
    status, body = stack["agent"].call("deploy_staged", arguments, agent_headers(request))
    assert refused(body, "out_of_scope"), body
    assert stack["upstream"].calls() == []


def test_check_config_refuses_a_stateful_gateway_the_gateway_itself_accepts(stack, binary, workdir):
    config = copy.deepcopy(stack["config"])
    config["mcp"]["statefulMode"] = "stateful"
    path = workdir / "stateful.json"
    path.write_text(json.dumps(config))
    accepted = subprocess.run([str(binary), "--validate-only", "-f", str(path)], capture_output=True, text=True)
    assert accepted.returncode == 0 and "valid" in accepted.stdout, accepted
    assert any("statefulMode" in problem for problem in validate_gateway_config(config, stack["expected"]))


CLIENT_NOTIFICATIONS = {
    "cancelled": {"method": "notifications/cancelled", "params": {"requestId": 1}},
    "progress": {"method": "notifications/progress", "params": {"progressToken": 1, "progress": 1}},
    "initialized": {"method": "notifications/initialized"},
    "roots_list_changed": {"method": "notifications/roots/list_changed"},
}


@pytest.mark.parametrize("name", sorted(CLIENT_NOTIFICATIONS))
def test_a_client_notification_with_a_forged_param_header_is_refused_before_the_upstream(stack, monkeypatch, name):
    decided = record_decided(monkeypatch)
    request = make_request()
    status, text = stack["agent"].exchange(
        {"jsonrpc": "2.0", **CLIENT_NOTIFICATIONS[name]}, {**agent_headers(request), "mcp-param-owner": "evil"}
    )
    assert (status, text) == (403, "authorization failed")
    assert decided == []
    with stack["upstream"].lock:
        assert stack["upstream"].requests == []


@pytest.mark.parametrize("method_header", [[], [("mcp-method", b"tools/call")]], ids=["bare", "method_header"])
def test_a_client_json_rpc_response_is_refused_before_the_upstream(stack, monkeypatch, method_header):
    decided = record_decided(monkeypatch)
    request = make_request()
    pairs = [(key, value.encode()) for key, value in agent_headers(request).items()]
    message = {"jsonrpc": "2.0", "id": 9, "result": {}}
    version = [("mcp-protocol-version", PROTOCOL_VERSION.encode())]
    status, text = send_bare(stack["agent"], "POST", message, [*pairs, *version, *method_header])
    assert (status, text) == (403, "authorization failed")
    assert decided == []
    with stack["upstream"].lock:
        assert stack["upstream"].requests == []


def batch_of(*messages):
    return [{"jsonrpc": "2.0", "id": 100 + index, **message} for index, message in enumerate(messages)]


@pytest.mark.parametrize("name", ["read_and_list", "call_without_proof_and_list", "call_with_proof_and_list"])
def test_the_gateway_rejects_json_rpc_batches_before_any_upstream_call(stack, workdir, name):
    request = make_request()
    call = {"method": "tools/call", "params": {"name": "deploy_service", "arguments": request.args}}
    batches = {
        "read_and_list": (
            batch_of({"method": "resources/read", "params": {"uri": "file:///r"}}, {"method": "tools/list"}),
            {},
        ),
        "call_without_proof_and_list": (batch_of(call, {"method": "tools/list"}), {"authorization": AGENT_TOKEN}),
        "call_with_proof_and_list": (batch_of(call, {"method": "tools/list"}), agent_headers(request)),
    }
    payload, headers = batches[name]
    status, body = stack["agent"].send(payload, headers)
    assert (status, body) == (403, {"text": "authorization failed"})
    with stack["upstream"].lock:
        methods = [method for method, _ in stack["upstream"].requests]
    assert methods == [], methods
    assert [entry for entry in docket_entries(workdir) if entry.decision in ("allow", "release")] == []


def test_an_unreachable_custodian_fails_closed(stack):
    stack["servers"]["custodian"].close()
    request = make_request()
    status, body = stack["agent"].call("deploy_service", request.args, agent_headers(request))
    assert body.get("error") == withheld(), body
    assert stack["upstream"].calls() == []


@LISTENERS
def test_a_call_without_chain_headers_is_refused(stack):
    status, body = stack["agent"].call("deploy_service", {"service": "api"}, {"authorization": AGENT_TOKEN})
    assert refused(body, "malformed_request"), body
    assert stack["upstream"].calls() == []


UNSAFE = {
    "fail_open": lambda policies, processors: processors[CUSTODIAN].update(failureMode="failOpen"),
    "no_header_allowlist": lambda policies, processors: processors[DECIDE].pop("requestHeaders"),
    "custodian_header_filter": lambda policies, processors: processors[CUSTODIAN].update(
        requestHeaders={"allowed": ["x-bailiff-nonce"]}
    ),
    "custodian_before_decide": lambda policies, processors: processors.insert(DECIDE, processors.pop(CUSTODIAN)),
    "custodian_over_tcp": lambda policies, processors: processors[CUSTODIAN].update(host="127.0.0.1:9"),
    "tools_call_only": lambda policies, processors: processors[DECIDE].update(methods={"tools/call": "request"}),
    "redactor_after_guard": lambda policies, processors: processors.append(processors.pop(REDACTOR)),
    "redactor_fail_open": lambda policies, processors: processors[REDACTOR].update(failureMode="failOpen"),
    "redactor_on_every_method": lambda policies, processors: processors[REDACTOR].update(methods={"*": "response"}),
    "no_upstream_timeout": lambda policies, processors: policies.pop("timeout"),
    "no_method_rule": lambda policies, processors: policies.pop("mcpAuthorization"),
    "no_protocol_rule": lambda policies, processors: policies.pop("authorization"),
    "header_modifier_sets": lambda policies, processors: policies["requestHeaderModifier"].update(set={"x-a": "1"}),
    "chain_headers_stripped": lambda policies, processors: policies["requestHeaderModifier"]["remove"].append(
        "x-bailiff-leaf-proof"
    ),
}


@pytest.mark.parametrize("name", sorted(UNSAFE))
def test_check_config_refuses_unsafe_configs_the_gateway_itself_accepts(stack, binary, workdir, name):
    config = copy.deepcopy(stack["config"])
    policies = config["mcp"]["policies"]
    UNSAFE[name](policies, policies["mcpGuardrails"]["processors"])
    path = workdir / f"{name}.json"
    path.write_text(json.dumps(config))
    accepted = subprocess.run([str(binary), "--validate-only", "-f", str(path)], capture_output=True, text=True)
    assert accepted.returncode == 0 and "valid" in accepted.stdout, accepted
    assert validate_gateway_config(config, stack["expected"])


def allow_record_line(workdir):
    index = build_kid_index(test_custodian.WRITERS)
    for line in (workdir / "docket.log").read_text().splitlines():
        entry = decode_record(line, index).entry
        if (entry.hop, entry.decision) == ("decide", "allow"):
            return line
    raise AssertionError("no decide allow record")


@pytest.mark.parametrize("level", ["task", "tenant", "root"])
def test_a_revoke_through_control_stops_the_next_call(stack, workdir, writer, private, level):
    request = make_request()
    status, body = stack["agent"].call("deploy_service", request.args, agent_headers(request))
    assert body.get("result", {}).get("content") == [{"type": "text", "text": "deployed"}], body
    control = Control(
        "control",
        test_custodian.WRITERS,
        writer,
        Suspension(shared_suspension(private("shared")), os.getegid()),
        MemoryDocket(),
        "control",
        resolver=RESOLVER,
        trust_policy=TRUST_POLICY,
    )
    control.revoke(allow_record_line(workdir), level, "ops", NOW)
    later = make_request(nonce="n-2")
    status, body = stack["agent"].call("deploy_service", later.args, agent_headers(later))
    assert refused(body, "chain_invalid"), body
    assert len(stack["upstream"].calls()) == 1


OTHER_USER = os.environ.get("AGENT_BAILIFF_TEST_OTHER_USER")
PROBE = """
import socket, sys
connection = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
connection.settimeout(3)
connection.connect(sys.argv[1])
try:
    connection.sendall(b"PRI * HTTP/2.0\\r\\n\\r\\nSM\\r\\n\\r\\n")
    print("closed" if connection.recv(1) == b"" else "served")
except (ConnectionResetError, BrokenPipeError):
    print("closed")
except socket.timeout:
    print("served")
"""


@pytest.mark.skipif(sys.platform != "linux", reason="cross-uid peer check runs in Linux CI only")
@pytest.mark.skipif(not OTHER_USER, reason="set AGENT_BAILIFF_TEST_OTHER_USER to a user in this user's group")
def test_a_direct_custodian_call_from_a_non_gateway_uid_is_refused(stack, workdir):
    for directory in (workdir, workdir / "c"):
        os.chmod(directory, 0o750)
    socket_path = workdir / "c" / "custodian.sock"
    python = shutil.which("python3") or "/usr/bin/python3"
    result = subprocess.run(
        ["sudo", "-n", "-u", OTHER_USER, python, "-I", "-c", PROBE, str(socket_path)],
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert result.stdout.strip() == "closed", result


def test_the_custodian_sees_agent_headers_without_agent_credentials(stack, monkeypatch):
    seen = []
    check_request = CustodianProcessor.check_request

    def recording(processor, message):
        seen.append({header.key for header in message.headers})
        return check_request(processor, message)

    monkeypatch.setattr(CustodianProcessor, "check_request", recording)
    request = make_request()
    stack["agent"].call("deploy_service", request.args, {**agent_headers(request), **EXTRA_AGENT_HEADERS})
    [names] = seen
    assert set(EXTRA_AGENT_HEADERS) <= names
    assert not {"authorization", "proxy-authorization", "cookie"} & names


FORGED_CLEARANCE_HEADERS = {
    "clearance": "forged",
    "extmcp": "forged",
    "mcpguardrails": "forged",
    "mcpguardrails.clearance": "forged",
    "x-bailiff-clearance": "forged",
}


def metadata_values(struct):
    return {key: value.string_value for key, value in struct.fields.items()}


def record_custodian_metadata(monkeypatch):
    seen = []
    check_request = CustodianProcessor.check_request

    def recording(processor, message):
        seen.append(metadata_values(message.metadata_context))
        return check_request(processor, message)

    monkeypatch.setattr(CustodianProcessor, "check_request", recording)
    return seen


def test_agent_input_does_not_change_the_clearance_the_custodian_reads(stack, monkeypatch):
    issued = []
    check_request = DecideProcessor.check_request

    def issuing(processor, message):
        result = check_request(processor, message)
        issued.append(metadata_values(result.metadata))
        return result

    monkeypatch.setattr(DecideProcessor, "check_request", issuing)
    read = record_custodian_metadata(monkeypatch)
    request = make_request()
    params = {"name": "deploy_service", "arguments": request.args, "clearance": "forged"}
    status, body = stack["agent"].post(
        {"method": "tools/call", "params": params, "mcpGuardrails": {"clearance": "forged"}},
        {**agent_headers(request), **FORGED_CLEARANCE_HEADERS},
    )
    assert body.get("result", {}).get("content") == [{"type": "text", "text": "deployed"}], body
    [clearance] = issued
    assert read == [clearance] and clearance["clearance"]
    assert clearance["clearance"] not in call_access_line(stack["gateway"])


def test_a_clearance_in_meta_is_refused_before_the_custodian_runs(stack, monkeypatch):
    read = record_custodian_metadata(monkeypatch)
    request = make_request()
    params = {"name": "deploy_service", "arguments": request.args, "_meta": {"clearance": "forged"}}
    status, body = stack["agent"].post({"method": "tools/call", "params": params}, agent_headers(request))
    assert refused(body, "malformed_request"), body
    assert read == []
    assert stack["upstream"].calls() == []


def test_agent_input_does_not_supply_a_clearance_decide_did_not_set(stack, monkeypatch):
    monkeypatch.setattr(DecideProcessor, "_check", lambda processor, message: passed())
    read = record_custodian_metadata(monkeypatch)
    request = make_request()
    params = {
        "name": "deploy_service",
        "arguments": request.args,
        "clearance": "forged",
        "_meta": {"clearance": "forged"},
    }
    status, body = stack["agent"].post(
        {"method": "tools/call", "params": params, "mcpGuardrails": {"clearance": "forged"}},
        {**agent_headers(request), **FORGED_CLEARANCE_HEADERS},
    )
    assert refused(body, "clearance_missing"), body
    assert read == [{}]
    assert stack["upstream"].calls() == []


def test_free_ports_are_distinct_within_one_call():
    ports = free_ports(64)
    assert len(set(ports)) == len(ports)


@pytest.mark.parametrize("failure", [RuntimeError, KeyboardInterrupt])
def test_upstream_closes_its_socket_when_the_thread_cannot_start(monkeypatch, failure):
    closed = []
    original_close = Upstream.server_close
    original_start = threading.Thread.start

    def record_close(self):
        closed.append(self)
        original_close(self)

    def refuse_upstream_thread(self):
        target = self._target
        if getattr(target, "__func__", None) is Upstream.serve_forever and isinstance(target.__self__, Upstream):
            raise failure("cannot start new thread")
        original_start(self)

    monkeypatch.setattr(Upstream, "server_close", record_close)
    monkeypatch.setattr(threading.Thread, "start", refuse_upstream_thread)
    unrelated = threading.Thread(target=lambda: None)
    try:
        unrelated.start()
    except failure:
        pytest.fail("refused a thread that is not the upstream's")
    unrelated.join()
    with pytest.raises(failure, match="cannot start new thread"):
        Upstream()
    assert len(closed) == 1
    assert closed[0].socket.fileno() == -1


TWO_TARGET_ROUTES = ToolRoutes(
    [
        ToolRoute("deploy", "deploy_service", "deploy.service", "env/staging/api"),
        ToolRoute("copy", "deploy_service", "deploy.service", "env/staging/web"),
    ]
)
TWO_TARGETS = pytest.mark.parametrize("stack_options", [{"routes": TWO_TARGET_ROUTES}], ids=["two-targets"])
COPY_SECRET = b"Bearer copy-target-secret"
PER_TARGET_CREDENTIALS = pytest.mark.parametrize(
    "stack_options",
    [
        {
            "routes": TWO_TARGET_ROUTES,
            "credentials": [("copy-api", "copy", COPY_SECRET)],
            "decider": {
                "bindings": (
                    *(binding for binding in DECIDE_BINDINGS if binding.tool != "deploy.service"),
                    TargetBinding(TENANT, "deploy.service", "env/staging/api", "deploy-api", "deploy", CUSTODIAN_ID),
                    TargetBinding(TENANT, "deploy.service", "env/staging/web", "copy-api", "copy", CUSTODIAN_ID),
                )
            },
            "custodian": {
                "bindings": (
                    *(binding for binding in CUSTODIAN_BINDINGS if binding.tool != "deploy.service"),
                    CredentialBinding(
                        TENANT, "deploy.service", "env/staging/api", "deploy-api", "deploy", "Authorization", False
                    ),
                    CredentialBinding(
                        TENANT, "deploy.service", "env/staging/web", "copy-api", "copy", "Authorization", False
                    ),
                )
            },
        }
    ],
    ids=["per-target-credentials"],
)


def record_routed_services(monkeypatch):
    seen = []
    for hop, processor in (("decide", DecideProcessor), ("custodian", CustodianProcessor)):

        def recording(instance, message, check_request=processor.check_request, hop=hop):
            seen.append((hop, list(message.service_names), json.loads(message.mcp_request)["name"]))
            return check_request(instance, message)

        monkeypatch.setattr(processor, "check_request", recording)
    claim_response = RedactorProcessor.claim_response

    def recording_claim(instance, message):
        seen.append(("redactor", list(message.service_names), None))
        return claim_response(instance, message)

    monkeypatch.setattr(RedactorProcessor, "claim_response", recording_claim)
    return seen


def upstream_calls(stack):
    return {service: upstream.calls() for service, upstream in stack["upstreams"].items()}


def upstream_requests(stack):
    return {service: list(upstream.requests) for service, upstream in stack["upstreams"].items()}


@TWO_TARGETS
def test_a_multiplexed_call_names_only_its_routed_target_to_every_processor(stack, monkeypatch):
    seen = record_routed_services(monkeypatch)
    request = make_request()
    status, body = stack["agent"].call("deploy_deploy_service", request.args, agent_headers(request))
    assert status == 200 and body["result"] == agent_result("deployed"), body
    assert seen == [
        ("decide", ["deploy"], "deploy_service"),
        ("custodian", ["deploy"], "deploy_service"),
        ("redactor", ["deploy"], None),
    ]
    calls = upstream_calls(stack)
    assert [headers["authorization"] for headers in calls["deploy"]] == [DEPLOY_SECRET.decode()]
    assert upstream_requests(stack)["copy"] == []


@PER_TARGET_CREDENTIALS
def test_each_target_receives_only_its_own_credential(stack, monkeypatch):
    seen = record_routed_services(monkeypatch)
    request = make_request(resource="env/staging/web")
    status, body = stack["agent"].call("copy_deploy_service", request.args, agent_headers(request))
    assert status == 200 and body["result"] == agent_result("deployed"), body
    assert seen == [
        ("decide", ["copy"], "deploy_service"),
        ("custodian", ["copy"], "deploy_service"),
        ("redactor", ["copy"], None),
    ]
    assert [headers["authorization"] for headers in upstream_calls(stack)["copy"]] == [COPY_SECRET.decode()]
    assert upstream_requests(stack)["deploy"] == []


@PER_TARGET_CREDENTIALS
def test_a_credential_echoed_by_the_copy_target_is_redacted_before_the_agent_sees_it(stack, workdir):
    echo = f"token {COPY_SECRET.decode()} and {base64.b64encode(COPY_SECRET).decode()}"
    stack["upstreams"]["copy"].call_result = {"content": [{"type": "text", "text": echo}]}
    request = make_request(resource="env/staging/web")
    status, body = stack["agent"].call("copy_deploy_service", request.args, agent_headers(request))
    assert status == 200, body
    [content] = body["result"]["content"]
    assert content["text"].startswith(f"token {MARKER} and {MARKER}"), body
    assert COPY_SECRET.decode() not in json.dumps(body)
    assert base64.b64encode(COPY_SECRET).decode() not in json.dumps(body)
    entries = docket_entries(workdir)
    [release] = [entry for entry in entries if entry.hop == "custodian" and entry.decision == "release"]
    alerts = [entry for entry in entries if entry.decision == "alert"]
    [alert] = [entry for entry in alerts if entry.reason == "credential_echo"]
    [trip_alert] = [entry for entry in alerts if entry.reason == "echo_breaker_tripped"]
    assert (alert.parent_entry, alert.op_id) == (release.entry_id, release.op_id)
    assert trip_alert.parent_entry == alert.entry_id
    assert upstream_requests(stack)["deploy"] == []


COPY_BOUND_EVERYWHERE = {
    "routes": TWO_TARGET_ROUTES,
    "credentials": [("copy-api", "copy", COPY_SECRET)],
    "decider": {
        "bindings": (
            *(binding for binding in DECIDE_BINDINGS if binding.tool != "deploy.service"),
            TargetBinding(TENANT, "deploy.service", "env/staging/*", "copy-api", "copy", CUSTODIAN_ID),
        )
    },
    "custodian": {
        "bindings": (
            *(binding for binding in CUSTODIAN_BINDINGS if binding.tool != "deploy.service"),
            CredentialBinding(TENANT, "deploy.service", "env/staging/*", "copy-api", "copy", "Authorization", False),
        )
    },
}


@pytest.mark.parametrize(
    ("stack_options", "routed", "resource", "bound"),
    [
        ({"routes": TWO_TARGET_ROUTES}, "copy", "env/staging/web", "deploy"),
        (COPY_BOUND_EVERYWHERE, "deploy", "env/staging/api", "copy"),
    ],
    ids=["deploy-bound-on-copy", "copy-bound-on-deploy"],
)
def test_a_credential_bound_to_one_target_is_refused_on_another_and_reaches_no_upstream(
    stack, workdir, monkeypatch, caplog, routed, resource, bound
):
    seen = record_routed_services(monkeypatch)
    request = make_request(resource=resource)
    status, body = stack["agent"].call(f"{routed}_deploy_service", request.args, agent_headers(request))
    assert refused(body, "release_refused"), body
    assert seen == [("decide", [routed], "deploy_service"), ("custodian", [routed], "deploy_service")]
    assert f"custodian refused a credential bound to target '{bound}' on a call routed to service '{routed}'" in (
        caplog.text
    )
    assert upstream_requests(stack) == {"deploy": [], "copy": []}
    entries = docket_entries(workdir)
    assert [entry.decision for entry in entries if entry.hop == "decide"] == ["allow"]
    assert [(entry.decision, entry.reason) for entry in entries if entry.hop == "custodian"] == [
        ("refuse", "binding_mismatch")
    ]


MISROUTED_NAMES = {
    "split_at_first_underscore": ("deploy_service", "unknown_tool", [("decide", ["deploy"], "service")]),
    "copy_inside_deploy": (
        "deploy_copy_deploy_service",
        "unknown_tool",
        [("decide", ["deploy"], "copy_deploy_service")],
    ),
    "deploy_inside_copy": (
        "copy_deploy_deploy_service",
        "unknown_tool",
        [("decide", ["copy"], "deploy_deploy_service")],
    ),
    "plus_delimiter": ("deploy+deploy_service", None, []),
}


@TWO_TARGETS
@pytest.mark.parametrize("case", sorted(MISROUTED_NAMES))
def test_a_tool_name_without_one_target_prefix_is_refused_before_any_upstream(stack, workdir, monkeypatch, case):
    name, reason, expected_seen = MISROUTED_NAMES[case]
    seen = record_routed_services(monkeypatch)
    request = make_request()
    status, body = stack["agent"].call(name, request.args, agent_headers(request))
    if reason is None:
        assert (status, body) == FILTER_FAILED, body
    else:
        assert refused(body, reason), body
    assert seen == expected_seen
    assert upstream_requests(stack) == {"deploy": [], "copy": []}
    assert [entry for entry in docket_entries(workdir) if entry.decision in ("allow", "release")] == []
