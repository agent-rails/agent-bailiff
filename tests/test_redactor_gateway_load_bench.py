import json
import os
import subprocess
import threading
import time
from collections import Counter
from datetime import UTC, datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest
import test_agentgateway_e2e
import test_custodian
from agent_warrant.trust import IssuerAllowance, IssuerTrustPolicy, TenantAllowance
from test_agentgateway_config import gateway_config
from test_agentgateway_e2e import CREDENTIAL_HEADERS, Gateway, free_ports
from test_custodian import CUSTODIAN_BINDINGS, DECIDE_BINDINGS, DEPLOY_SECRET, NOW
from test_decide import AGENT_KEY, CUSTODIAN_ID, DECIDER_ID, ISSUER_ID, PRINCIPAL, TENANT, make_root
from test_redactor_load_bench import (
    BENCHMARKS,
    SECRET,
    CountingRedactor,
    calls_per_client,
    host,
    peak_rss_mib,
    percentile,
    receive,
    start_driver,
    stop_driver,
    wait_drained,
)
from test_redactor_load_bench import make_result as make_document

from agent_bailiff.adapters.agentgateway import server as server_module
from agent_bailiff.adapters.agentgateway.calls import TOOLS_CALL
from agent_bailiff.adapters.agentgateway.config_check import GatewayExpectations, validate_gateway_config
from agent_bailiff.adapters.agentgateway.processors import (
    CLEARANCE_KEY,
    CustodianProcessor,
    DecideProcessor,
    RedactorProcessor,
)
from agent_bailiff.adapters.agentgateway.server import (
    RESPONSE_GRPC_SOCKET_NAME,
    RESPONSE_GRPC_THREADS,
    RESPONSE_MAX_CONCURRENT_RPCS,
    ProcessorServer,
    ResponseAdmission,
    request_handlers,
    response_server,
)
from agent_bailiff.client import BailiffClient, GatewayError, Holder, NeedsApproval, OutcomeUnknown, Refused, Result
from agent_bailiff.custodian import CredentialBinding, CredentialStore, LocalBackend
from agent_bailiff.custodian.config import DEFAULT_INFLIGHT_TTL
from agent_bailiff.custodian.echo import MARKER
from agent_bailiff.decide import TargetBinding
from agent_bailiff.routes import ToolRoute, ToolRoutes
from agent_bailiff.signing import token_hash

binary = test_agentgateway_e2e.binary
ledger_path = test_agentgateway_e2e.ledger_path
make_custodian = test_agentgateway_e2e.make_custodian
make_decider = test_agentgateway_e2e.make_decider
open_docket = test_agentgateway_e2e.open_docket
private = test_agentgateway_e2e.private
reader = test_agentgateway_e2e.reader
sink = test_agentgateway_e2e.sink
state = test_agentgateway_e2e.state
workdir = test_agentgateway_e2e.workdir
writer = test_agentgateway_e2e.writer

bench = pytest.mark.skipif(
    os.environ.get("AGENT_BAILIFF_TEST_REDACTOR_BENCH") != "1" or test_agentgateway_e2e.BINARY is None,
    reason="set AGENT_BAILIFF_TEST_REDACTOR_BENCH=1 and cache agentgateway v1.7.0 to load the redactor through it",
)

ROUTES = ToolRoutes([ToolRoute("deploy", "create_ticket", "deploy.service", "env/staging/api")])
GATEWAY_BODY_HEADROOM = 4096
GATEWAY_BODY_LIMIT = 2 * 1024 * 1024
SIZES = {
    "64KiB": 64 * 1024,
    "1MiB": 1024 * 1024,
    "2MiB": GATEWAY_BODY_LIMIT - GATEWAY_BODY_HEADROOM,
    "4MiB": 4 * 1024 * 1024 - 1024,
}
SHAPES = ("text", "records")
CONCURRENCY = (1, 4, 16, 32, 64)
CLIENT_TIMEOUT_SECONDS = 60
BUDGET = 100
DRIVER_REPLY_SECONDS = 300
DRIVER_EXIT_SECONDS = 30
UPSTREAM_BACKLOG = 256
QUIESCE_SECONDS = 70
TTL_NS = (DEFAULT_INFLIGHT_TTL + 1) * 1_000_000_000
NOISY_TENANT = "tenant-b"
TENANT_BUDGET = 100_000
SOLO_SECONDS = 15
CONTENDED_SECONDS = 45
VICTIM_PAUSE_SECONDS = 0.05
VICTIM = {"name": "victim", "tenant": TENANT, "clients": 2, "shape": "text", "size": 64 * 1024}
NOISY = {
    "name": "noisy",
    "tenant": NOISY_TENANT,
    "clients": 64,
    "shape": "records",
    "size": GATEWAY_BODY_LIMIT - GATEWAY_BODY_HEADROOM,
}
STAGES = (
    ("client_to_decide", "client_sent", "decide_in"),
    ("decide", "decide_in", "decide_out"),
    ("decide_to_custodian", "decide_out", "custodian_in"),
    ("custodian", "custodian_in", "custodian_out"),
    ("custodian_to_upstream", "custodian_out", "upstream_received"),
    ("upstream", "upstream_received", "upstream_written"),
    ("upstream_to_handler", "upstream_written", "handler_in"),
    ("claim", "handler_in", "admitted"),
    ("scan_queue", "admitted", "scan_in"),
    ("scan", "scan_in", "handler_out"),
    ("handler_to_client", "handler_out", "client_done"),
    ("whole_call", "client_sent", "client_done"),
)
MARKS = (
    "client_sent",
    "decide_in",
    "decide_out",
    "custodian_in",
    "custodian_out",
    "upstream_received",
    "upstream_written",
    "handler_in",
    "admitted",
    "scan_in",
    "handler_out",
)


class TicketUpstream(ThreadingHTTPServer):
    daemon_threads = True
    request_queue_size = UPSTREAM_BACKLOG

    def __init__(self):
        super().__init__(("127.0.0.1", 0), TicketHandler)
        self.lock = threading.Lock()
        self.executions = Counter()
        self.active = 0
        self.result = b"{}"
        self.results = {}
        self.times = {}
        self.thread = threading.Thread(target=self.serve_forever, daemon=True)
        self.thread.start()

    @property
    def url(self):
        return f"http://127.0.0.1:{self.server_address[1]}/mcp"

    def reset(self, result):
        with self.lock:
            self.executions = Counter()
            self.result = result
            self.results = {}

    def reset_groups(self, results):
        with self.lock:
            self.executions = Counter()
            self.results = results
            self.times = {}

    def take(self):
        deadline = time.monotonic() + QUIESCE_SECONDS
        while time.monotonic() < deadline:
            with self.lock:
                if not self.active:
                    return dict(self.executions)
            time.sleep(0.05)
        raise AssertionError(f"upstream still handling calls after {QUIESCE_SECONDS}s")

    def take_times(self):
        with self.lock:
            return dict(self.times)

    def stop(self):
        self.shutdown()
        self.server_close()


class TicketHandler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_POST(self):
        with self.server.lock:
            self.server.active += 1
        try:
            self.answer()
        finally:
            with self.server.lock:
                self.server.active -= 1

    def answer(self):
        body = json.loads(self.rfile.read(int(self.headers["content-length"])))
        if "id" not in body:
            self.send_response(202)
            self.end_headers()
            return
        envelope = b'{"jsonrpc":"2.0","id":' + json.dumps(body["id"]).encode() + b',"result":'
        ticket = None
        if body["method"] == "tools/call":
            received = time.time_ns()
            ticket = body["params"]["arguments"]["ticket"]
            with self.server.lock:
                self.server.executions[ticket] += 1
                result = self.server.results.get(ticket.partition("-")[0], self.server.result)
        else:
            result = json.dumps(self.session_result(body)).encode()
        data = envelope + result + b"}"
        self.send_response(200)
        self.send_header("content-type", "application/json")
        self.send_header("content-length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)
        if ticket is not None:
            written = time.time_ns()
            with self.server.lock:
                self.server.times[ticket] = (received, written)

    def session_result(self, body):
        if body["method"] == "initialize":
            return {
                "protocolVersion": body.get("params", {}).get("protocolVersion", "2025-06-18"),
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "tickets", "version": "1"},
            }
        if body["method"] == "tools/list":
            return {"tools": [{"name": "create_ticket", "inputSchema": {"type": "object"}}]}
        return {}

    def do_GET(self):
        self.send_response(405)
        self.end_headers()

    def do_DELETE(self):
        self.send_response(200)
        self.end_headers()


def drive(connection):
    upstream = TicketUpstream()
    connection.send(upstream.url)
    try:
        while (setting := connection.recv()) is not None:
            connection.send(_drive(upstream, setting))
    finally:
        upstream.stop()


def _drive(upstream, setting):
    upstream.reset(make_document(setting["shape"], setting["size"], setting["match"]))
    concurrency = setting["concurrency"]
    per_client = setting["calls_per_client"]
    started = []
    ready = threading.Barrier(concurrency + 1, action=lambda: started.append(time.perf_counter()))
    outcomes = [None] * concurrency

    def client(index):
        root = make_root(budget=BUDGET, task_id=f"{setting['tag']}-{index}")
        instance = BailiffClient(
            setting["url"],
            Holder(root.encode(), (), AGENT_KEY, DECIDER_ID),
            ROUTES,
            timeout=CLIENT_TIMEOUT_SECONDS,
            clock=lambda: NOW,
        )
        try:
            try:
                instance.list_tools()
            except BaseException:
                ready.abort()
                raise
            ready.wait()
            outcomes[index] = [
                _call(instance, setting, f"{setting['tag']}-{index}-{number}") for number in range(per_client)
            ]
        finally:
            instance.close()

    threads = [threading.Thread(target=client, args=(index,)) for index in range(concurrency)]
    for thread in threads:
        thread.start()
    ready.wait()
    for thread in threads:
        thread.join()
    wall = time.perf_counter() - started[0]
    return {"wall_s": wall, "calls": [item for batch in outcomes for item in batch], "executions": upstream.take()}


def drive_tenants(connection):
    upstream = TicketUpstream()
    connection.send(upstream.url)
    try:
        while (setting := connection.recv()) is not None:
            connection.send(_drive_tenants(upstream, setting))
    finally:
        upstream.stop()


def _drive_tenants(upstream, setting):
    groups = setting["groups"]
    upstream.reset_groups({group["name"]: make_document(group["shape"], group["size"], False) for group in groups})
    deadline = []
    ready = threading.Barrier(
        sum(group["clients"] for group in groups) + 1,
        action=lambda: deadline.append(time.monotonic() + setting["seconds"]),
    )
    calls = {group["name"]: [] for group in groups}
    sent = {}
    failures = []
    lock = threading.Lock()

    def client(group, index):
        name = f"{group['name']}-{setting['tag']}-{index}"
        root = make_root(budget=TENANT_BUDGET, task_id=name, tenant_id=group["tenant"])
        instance = BailiffClient(
            setting["url"],
            Holder(root.encode(), (), AGENT_KEY, DECIDER_ID),
            ROUTES,
            timeout=CLIENT_TIMEOUT_SECONDS,
            clock=lambda: NOW,
        )
        try:
            try:
                instance.list_tools()
            except BaseException:
                ready.abort()
                raise
            ready.wait()
            number = 0
            while time.monotonic() < deadline[0]:
                began = time.time_ns()
                outcome = _call(instance, setting, f"{name}-{number}")
                ended = time.time_ns()
                with lock:
                    calls[group["name"]].append(outcome)
                    sent[outcome[0]] = (began, ended)
                number += 1
                time.sleep(group["pause"])
        except BaseException as error:
            with lock:
                failures.append(repr(error))
        finally:
            instance.close()

    threads = [
        threading.Thread(target=client, args=(group, index)) for group in groups for index in range(group["clients"])
    ]
    for thread in threads:
        thread.start()
    ready.wait()
    for thread in threads:
        thread.join()
    assert not failures, failures
    executions = upstream.take()
    return {"calls": calls, "executions": executions, "client": sent, "upstream": upstream.take_times()}


def _call(instance, setting, ticket):
    began = time.perf_counter_ns()
    try:
        outcome = instance.call("deploy", "create_ticket", {"ticket": ticket})
    except GatewayError:
        return ticket, "gateway_error", (time.perf_counter_ns() - began) / 1e6
    elapsed = (time.perf_counter_ns() - began) / 1e6
    return ticket, _label(outcome, setting["match"]), elapsed


def _label(outcome, match):
    if isinstance(outcome, Result):
        text = json.dumps(outcome.result)
        if SECRET in text or (match and MARKER not in text):
            return "result_wrong"
        return "result"
    if isinstance(outcome, Refused):
        return f"refused:{outcome.reason}"
    if isinstance(outcome, NeedsApproval):
        return "needs_approval"
    if isinstance(outcome, OutcomeUnknown):
        return f"unknown:{outcome.detail}"
    raise AssertionError(f"unexpected outcome {outcome!r}")


class TimedProcessor:
    def __init__(self, inner):
        self.inner = inner
        self.samples = []
        self.lock = threading.Lock()

    def check_request(self, message):
        if message.method != TOOLS_CALL:
            return self.inner.check_request(message)
        began = time.perf_counter_ns()
        try:
            return self.inner.check_request(message)
        finally:
            with self.lock:
                self.samples.append((time.perf_counter_ns() - began) / 1e6)

    def take(self):
        with self.lock:
            samples, self.samples = self.samples, []
        return samples


class Timeline:
    def __init__(self):
        self.lock = threading.Lock()
        self.marks = {}
        self.tickets = {}

    def mark(self, ticket, stage):
        if ticket is None:
            return
        at = time.time_ns()
        with self.lock:
            self.marks.setdefault(ticket, {})[stage] = at

    def bind(self, clearance, ticket):
        with self.lock:
            self.tickets[clearance] = ticket

    def ticket_of(self, message):
        value = message.metadata_context.fields.get(CLEARANCE_KEY)
        with self.lock:
            return None if value is None else self.tickets.get(value.string_value)

    def take(self):
        with self.lock:
            marks, self.marks, self.tickets = self.marks, {}, {}
        return marks


class StagedProcessor:
    def __init__(self, inner, timeline, stage):
        self.inner = inner
        self.timeline = timeline
        self.stage = stage

    def check_request(self, message):
        if message.method != TOOLS_CALL:
            return self.inner.check_request(message)
        ticket = json.loads(message.mcp_request)["arguments"]["ticket"]
        self.timeline.mark(ticket, f"{self.stage}_in")
        result = self.inner.check_request(message)
        self.timeline.mark(ticket, f"{self.stage}_out")
        clearance = result.metadata.fields.get(CLEARANCE_KEY)
        if clearance is not None:
            self.timeline.bind(clearance.string_value, ticket)
        return result


class AbortRecorder:
    def __init__(self, context, record):
        self.context = context
        self.record = record

    def __getattr__(self, name):
        return getattr(self.context, name)

    def abort(self, code, details):
        self.record(f"{code.name}: {details}")
        self.context.abort(code, details)


class TenantAdmission(ResponseAdmission):
    def __init__(self, processor, workers, limit, tenant_of, timeline):
        super().__init__(processor, workers, limit)
        self.tenant_of = tenant_of
        self.timeline = timeline
        self.calling = threading.local()
        self.lock = threading.Lock()
        self.reset()

    def reset(self):
        with self.lock:
            self.reached = Counter()
            self.aborted = {}
            self.inside = Counter()
            self.peak_inside = Counter()

    def take(self):
        with self.lock:
            taken = {
                "reached": dict(self.reached),
                "aborted": {tenant: dict(counts) for tenant, counts in self.aborted.items()},
                "peak_inside": dict(self.peak_inside),
            }
        self.reset()
        return taken

    def check_response(self, message, context):
        tenant = self.tenant_of(message)
        if tenant is None:
            return super().check_response(message, context)
        ticket = self.timeline.ticket_of(message)
        self.calling.ticket = ticket
        self.timeline.mark(ticket, "handler_in")
        with self.lock:
            self.reached[tenant] += 1
            self.inside[tenant] += 1
            self.peak_inside[tenant] = max(self.peak_inside[tenant], self.inside[tenant])
        try:
            return super().check_response(message, AbortRecorder(context, lambda label: self.abort(tenant, label)))
        finally:
            self.timeline.mark(ticket, "handler_out")
            with self.lock:
                self.inside[tenant] -= 1

    def _wait_to_scan(self, context):
        self.timeline.mark(self.calling.ticket, "admitted")
        scanning = super()._wait_to_scan(context)
        if scanning:
            self.timeline.mark(self.calling.ticket, "scan_in")
        return scanning

    def abort(self, tenant, label):
        with self.lock:
            self.aborted.setdefault(tenant, Counter())[label] += 1


def stage_times(calls, marks):
    answered = [marks.get(ticket, {}) for ticket, label, _elapsed in calls if label == "result"]
    stages = {}
    for name, start, end in STAGES:
        spans = [(seen[end] - seen[start]) / 1e6 for seen in answered if start in seen and end in seen]
        stages[name] = {
            "calls": len(spans),
            "p50_ms": percentile(spans, 50),
            "p99_ms": percentile(spans, 99),
            "max_ms": round(max(spans), 2) if spans else None,
        }
    return stages


def last_marks(calls, marks):
    reached = Counter()
    for ticket, label, _elapsed in calls:
        if label == "result":
            continue
        seen = marks.get(ticket, {})
        reached[next((mark for mark in reversed(MARKS) if mark in seen), "none")] += 1
    return dict(reached)


def summarize_tenant(group, calls, executions, admission, marks):
    tenant = group["tenant"]
    labels = Counter(label for _ticket, label, _elapsed in calls)
    latencies = [elapsed for _ticket, label, elapsed in calls if label == "result"]
    failed = [elapsed for _ticket, label, elapsed in calls if label != "result"]
    executed = sum(count for ticket, count in executions.items() if ticket.startswith(group["name"] + "-"))
    reached = admission["reached"].get(tenant, 0)
    return {
        "tenant": tenant,
        "clients": group["clients"],
        "shape": group["shape"],
        "result_bytes": group["size"],
        "calls": len(calls),
        "outcomes": dict(sorted(labels.items())),
        "p50_ms": percentile(latencies, 50),
        "p99_ms": percentile(latencies, 99),
        "max_ms": round(max(latencies), 2) if latencies else None,
        "failed_max_ms": round(max(failed), 2) if failed else None,
        "upstream_executions": executed,
        "reached_handler": reached,
        "not_reached_handler": executed - reached,
        "handler_aborts": admission["aborted"].get(tenant, {}),
        "peak_inside_handler": admission["peak_inside"].get(tenant, 0),
        "stages": stage_times(calls, marks),
        "failed_last_mark": last_marks(calls, marks),
    }


def summarize(setting, measured, releases, inflight_left, gateway_rss_mib):
    calls = measured["calls"]
    executions = measured["executions"]
    labels = Counter(label for _ticket, label, _elapsed in calls)
    latencies = [elapsed for _ticket, label, elapsed in calls if label == "result"]
    refused_after_acting = [
        ticket for ticket, label, _elapsed in calls if label.startswith("refused:") and ticket in executions
    ]
    unknown = [(ticket, label) for ticket, label, _elapsed in calls if label.startswith("unknown:")]
    return {
        "shape": setting["shape"],
        "size": setting["label"],
        "result_bytes": setting["size"],
        "match": setting["match"],
        "concurrency": setting["concurrency"],
        "calls": len(calls),
        "outcomes": dict(sorted(labels.items())),
        "upstream_executions": sum(executions.values()),
        "duplicate_executions": sum(count - 1 for count in executions.values()),
        "refused_after_acting": len(refused_after_acting),
        "unknown_after_acting": sum(1 for ticket, _label in unknown if ticket in executions),
        "unknown_without_acting": sum(1 for ticket, _label in unknown if ticket not in executions),
        "wall_s": round(measured["wall_s"], 2),
        "throughput_per_s": round(len(latencies) / measured["wall_s"], 1),
        "p50_ms": percentile(latencies, 50),
        "p99_ms": percentile(latencies, 99),
        "release_p50_ms": percentile(releases, 50),
        "release_p99_ms": percentile(releases, 99),
        "inflight_left": inflight_left,
        "peak_rss_mib": peak_rss_mib(),
        "gateway_rss_mib": gateway_rss_mib,
    }


def rss_mib(pid):
    kib = subprocess.run(["ps", "-o", "rss=", "-p", str(pid)], capture_output=True, text=True, check=True).stdout
    return round(int(kib.strip()) / 1024, 1)


def grid(url):
    index = 0
    for shape in SHAPES:
        for label, size in SIZES.items():
            for match in (False, True):
                for concurrency in CONCURRENCY:
                    yield {
                        "shape": shape,
                        "label": label,
                        "size": size,
                        "match": match,
                        "concurrency": concurrency,
                        "calls_per_client": calls_per_client(concurrency),
                        "url": url,
                        "tag": f"bench-{index}",
                    }
                    index += 1


@bench
@pytest.mark.parametrize("workers", [1, 2])
def test_redactor_load_through_agentgateway(binary, workdir, private, make_decider, make_custodian, workers):
    offset = [0]
    custodian = make_custodian(rate_limit=100_000, monotonic_ns=lambda: time.monotonic_ns() + offset[0])
    decide = DecideProcessor(make_decider(), ROUTES, clock=lambda: NOW)
    releases = TimedProcessor(CustodianProcessor(custodian, ROUTES, CREDENTIAL_HEADERS, clock=lambda: NOW + 1))
    redactor = CountingRedactor(RedactorProcessor(custodian, clock=lambda: NOW + 2))
    sockets = {name: workdir / name[0] / f"{name}.sock" for name in ("decide", "custodian", "redactor")}
    servers = [
        ProcessorServer(request_handlers(decide), sockets["decide"], private("decide-grpc"), gateway_uid=os.geteuid()),
        ProcessorServer(
            request_handlers(releases), sockets["custodian"], private("custodian-grpc"), gateway_uid=os.geteuid()
        ),
        response_server(
            redactor, sockets["redactor"], private("redactor-grpc"), gateway_uid=os.geteuid(), workers=workers
        ),
    ]
    connection = driver = gateway = None
    settings = []
    try:
        for server in servers:
            server.start()
        recorded = host()
        connection, driver = start_driver(drive)
        upstream_url = receive(connection, driver, DRIVER_REPLY_SECONDS)
        config = gateway_config(
            sockets["decide"], sockets["custodian"], upstream_url, sorted(CREDENTIAL_HEADERS), sockets["redactor"]
        )
        admin, stats, readiness, config["mcp"]["port"] = free_ports(4)
        config["config"] = {
            "adminAddr": f"127.0.0.1:{admin}",
            "statsAddr": f"127.0.0.1:{stats}",
            "readinessAddr": f"127.0.0.1:{readiness}",
        }
        expected = GatewayExpectations(
            sockets["decide"], sockets["custodian"], sockets["redactor"], ROUTES.services, frozenset({"Authorization"})
        )
        assert validate_gateway_config(config, expected) == ()
        gateway = Gateway(binary, config, workdir)
        url = f"http://127.0.0.1:{gateway.port}/mcp"
        for setting in grid(url):
            releases.take()
            connection.send(setting)
            measured = receive(connection, driver, DRIVER_REPLY_SECONDS)
            wait_drained(redactor)
            inflight_left = len(custodian._inflight._slots)
            offset[0] += TTL_NS
            custodian._inflight.sweep()
            settings.append(summarize(setting, measured, releases.take(), inflight_left, rss_mib(gateway.process.pid)))
        connection.send(None)
        driver.join(DRIVER_EXIT_SECONDS)
        assert driver.exitcode == 0
    finally:
        if driver is not None:
            stop_driver(connection, driver)
        if gateway is not None:
            gateway.stop()
        for server in servers:
            server.close()
    now = datetime.now(UTC)
    baseline = {
        "recorded_at": now.isoformat(timespec="seconds"),
        "host": recorded,
        "measured_at": (
            "BailiffClient threads in a separate process calling a non-idempotent create_ticket tool through "
            "agentgateway v1.7.0 with decide, custodian and redactor processors; the upstream runs in the client "
            "process and counts each execution by ticket; decide, custodian, redactor and the docket sink share "
            "the test process"
        ),
        "workers": workers,
        "admission_limit": RESPONSE_MAX_CONCURRENT_RPCS,
        "grpc_threads": RESPONSE_GRPC_THREADS,
        "client_timeout_s": CLIENT_TIMEOUT_SECONDS,
        "calls_per_client": {str(concurrency): calls_per_client(concurrency) for concurrency in CONCURRENCY},
        "release": "custodian request processor time per tools/call release (check_request)",
        "inflight_left": "in-flight entries left after the setting drained, swept before the next one",
        "peak_rss": "the processor process's high-water resident set size after the setting (ru_maxrss)",
        "gateway_rss": "agentgateway resident set size after the setting drained (ps rss), not its peak",
        "settings": settings,
    }
    assert not [
        item
        for item in settings
        if item["duplicate_executions"] or item["refused_after_acting"] or item["unknown_without_acting"]
    ]
    assert not [item for item in settings if "result_wrong" in item["outcomes"]]
    BENCHMARKS.mkdir(exist_ok=True)
    path = BENCHMARKS / f"redactor-gateway-load-{workers}-worker-{now:%Y-%m-%d}.local.json"
    path.write_text(json.dumps(baseline, indent=2) + "\n")


@bench
@pytest.mark.parametrize("run", [1, 2, 3])
@pytest.mark.parametrize("redactor_path", ["relay", "direct"])
def test_a_noisy_tenant_beside_a_victim_through_agentgateway(
    binary, workdir, private, state, make_decider, make_custodian, monkeypatch, run, redactor_path
):
    allowance = IssuerAllowance(
        tenants={tenant: TenantAllowance(principals={PRINCIPAL}) for tenant in (TENANT, NOISY_TENANT)},
        max_budget=TENANT_BUDGET,
        max_depth=4,
    )
    monkeypatch.setattr(test_custodian, "trust_policy", lambda: IssuerTrustPolicy({ISSUER_ID: allowance}))
    store = CredentialStore.open(state / "credentials.db", LocalBackend.load(state / "kek"))
    store.put(NOISY_TENANT, "deploy-api", "deploy.example", DEPLOY_SECRET)
    store.close()
    custodian = make_custodian(
        rate_limit=TENANT_BUDGET,
        bindings=(
            *CUSTODIAN_BINDINGS,
            CredentialBinding(
                NOISY_TENANT, "deploy.service", "env/staging/*", "deploy-api", "deploy.example", "Authorization", False
            ),
        ),
    )
    decider = make_decider(
        bindings=(
            *DECIDE_BINDINGS,
            TargetBinding(
                NOISY_TENANT, "deploy.service", "env/staging/*", "deploy-api", "deploy.example", CUSTODIAN_ID
            ),
        )
    )

    def tenant_of(message):
        if message.method != TOOLS_CALL:
            return None
        value = message.metadata_context.fields.get(CLEARANCE_KEY)
        slot = custodian._inflight._slots.get(token_hash(value.string_value)) if value is not None else None
        return "unmatched" if slot is None else slot.reservation.tenant

    admissions = []

    def admit(processor, workers, limit):
        admissions.append(TenantAdmission(processor, workers, limit, tenant_of, timeline))
        return admissions[0]

    timeline = Timeline()
    monkeypatch.setattr(server_module, "ResponseAdmission", admit)
    decide = StagedProcessor(DecideProcessor(decider, ROUTES, clock=lambda: NOW), timeline, "decide")
    releases = TimedProcessor(
        StagedProcessor(
            CustodianProcessor(custodian, ROUTES, CREDENTIAL_HEADERS, clock=lambda: NOW + 1), timeline, "custodian"
        )
    )
    redactor = CountingRedactor(RedactorProcessor(custodian, clock=lambda: NOW + 2))
    sockets = {name: workdir / name[0] / f"{name}.sock" for name in ("decide", "custodian", "redactor")}
    redactor_grpc = private("redactor-grpc")
    servers = [
        ProcessorServer(request_handlers(decide), sockets["decide"], private("decide-grpc"), gateway_uid=os.geteuid()),
        ProcessorServer(
            request_handlers(releases), sockets["custodian"], private("custodian-grpc"), gateway_uid=os.geteuid()
        ),
        response_server(redactor, sockets["redactor"], redactor_grpc, gateway_uid=os.geteuid(), workers=1),
    ]
    (admission,) = admissions
    connection = driver = gateway = None
    phases = {}
    try:
        for server in servers:
            server.start()
        recorded = host()
        connection, driver = start_driver(drive_tenants)
        upstream_url = receive(connection, driver, DRIVER_REPLY_SECONDS)
        redactor_socket = sockets["redactor"] if redactor_path == "relay" else redactor_grpc / RESPONSE_GRPC_SOCKET_NAME
        config = gateway_config(
            sockets["decide"], sockets["custodian"], upstream_url, sorted(CREDENTIAL_HEADERS), redactor_socket
        )
        admin, stats, readiness, config["mcp"]["port"] = free_ports(4)
        config["config"] = {
            "adminAddr": f"127.0.0.1:{admin}",
            "statsAddr": f"127.0.0.1:{stats}",
            "readinessAddr": f"127.0.0.1:{readiness}",
        }
        expected = GatewayExpectations(
            sockets["decide"], sockets["custodian"], redactor_socket, ROUTES.services, frozenset({"Authorization"})
        )
        assert validate_gateway_config(config, expected) == ()
        gateway = Gateway(binary, config, workdir)
        url = f"http://127.0.0.1:{gateway.port}/mcp"
        victim = dict(VICTIM, pause=VICTIM_PAUSE_SECONDS)
        noisy = dict(NOISY, pause=0)
        for phase, seconds, groups in (
            ("solo", SOLO_SECONDS, [victim]),
            ("contended", CONTENDED_SECONDS, [victim, noisy]),
        ):
            releases.take()
            admission.take()
            timeline.take()
            connection.send({"url": url, "tag": f"{phase}{run}", "match": False, "seconds": seconds, "groups": groups})
            measured = receive(connection, driver, DRIVER_REPLY_SECONDS)
            wait_drained(redactor)
            counted = admission.take()
            timed = releases.take()
            marks = timeline.take()
            for ticket, (began, ended) in measured["client"].items():
                marks.setdefault(ticket, {}).update(client_sent=began, client_done=ended)
            for ticket, (received, written) in measured["upstream"].items():
                marks.setdefault(ticket, {}).update(upstream_received=received, upstream_written=written)
            phases[phase] = {
                "seconds": seconds,
                "duplicate_executions": sum(count - 1 for count in measured["executions"].values()),
                "release_p50_ms": percentile(timed, 50),
                "release_p99_ms": percentile(timed, 99),
                "inflight_left": len(custodian._inflight._slots),
                "unmatched_reached_handler": counted["reached"].get("unmatched", 0),
                "redactor_relay_connections": len(servers[2]._relays),
                "tenants": {
                    group["name"]: summarize_tenant(
                        group, measured["calls"][group["name"]], measured["executions"], counted, marks
                    )
                    for group in groups
                },
            }
        connection.send(None)
        driver.join(DRIVER_EXIT_SECONDS)
        assert driver.exitcode == 0
    finally:
        if driver is not None:
            stop_driver(connection, driver)
        if gateway is not None:
            gateway.stop()
        for server in servers:
            server.close()
    now = datetime.now(UTC)
    baseline = {
        "recorded_at": now.isoformat(timespec="seconds"),
        "host": recorded,
        "measured_at": (
            "two tenants calling a non-idempotent create_ticket tool through agentgateway v1.7.0 at the same time; "
            "decide, custodian, redactor and the docket sink share the test process; the upstream runs in the client "
            "process and picks the result by tenant"
        ),
        "run": run,
        "redactor_path": redactor_path,
        "redactor_paths": (
            "relay: the gateway calls the redactor's socket and the processor's relay threads copy each connection "
            "to the gRPC server, as deployed; direct: the gateway calls the gRPC server's own socket, which skips "
            "the relay and its peer uid check and is not a supported deployment"
        ),
        "redactor_relay_connections": "connections the redactor's relay held when the phase had drained",
        "workers": 1,
        "admission_limit": RESPONSE_MAX_CONCURRENT_RPCS,
        "grpc_threads": RESPONSE_GRPC_THREADS,
        "client_timeout_s": CLIENT_TIMEOUT_SECONDS,
        "victim_pause_s": VICTIM_PAUSE_SECONDS,
        "reached_handler": "CheckResponse calls for the tenant that entered the redactor's admission handler",
        "not_reached_handler": (
            "upstream executions minus reached_handler: results refused or lost before the handler ran, "
            "by the gRPC server's concurrent call limit or by the gateway; the two are not told apart"
        ),
        "handler_aborts": "calls the admission handler aborted, by status and detail; the shed is RESOURCE_EXHAUSTED",
        "peak_inside_handler": "most calls of the tenant inside the admission handler at once, queued or scanning",
        "stages": (
            "for calls that returned a result, the time between two marks of the same call, taken with the wall "
            "clock in the client process (client_sent, client_done, upstream_received, upstream_written) and in "
            "the processor process (the rest): client_to_decide covers the client's signing and the gateway; "
            "upstream_to_handler covers the gateway reading the result, the relay, and gRPC's queue and "
            "deserialization before the handler; claim ends when the call holds an admission slot; scan_queue is "
            "the wait for a scan worker; scan ends when the handler returns; handler_to_client covers the "
            "gateway and the client's parse of the result"
        ),
        "failed_last_mark": "for calls that returned no result, the last mark before client_done that was recorded",
        "phases": phases,
    }
    BENCHMARKS.mkdir(exist_ok=True)
    path = BENCHMARKS / f"redactor-gateway-two-tenant-{redactor_path}-run-{run}-{now:%Y-%m-%d}.local.json"
    path.write_text(json.dumps(baseline, indent=2) + "\n")
    assert not [phase for phase in phases.values() if phase["duplicate_executions"]]
    assert not [
        tenant
        for phase in phases.values()
        for tenant in phase["tenants"].values()
        if "result_wrong" in tenant["outcomes"]
    ]
