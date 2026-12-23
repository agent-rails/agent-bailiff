import json
import os
import re
import resource
import statistics
import subprocess
import sys
import threading
import time
from collections import Counter
from datetime import UTC, datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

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
from agent_bailiff.custodian import scan_workers as scan_workers_module
from agent_bailiff.custodian.config import DEFAULT_INFLIGHT_TTL
from agent_bailiff.custodian.echo import MARKER, needles, redact
from agent_bailiff.custodian.scan_workers import ADDRESS_SPACE_BYTES, SCAN_DEADLINE, ScanWorker, ScanWorkers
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
    reason="set AGENT_BAILIFF_TEST_REDACTOR_BENCH=1 and cache agentgateway v1.8.1 to load the redactor through it",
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
VICTIM = {"name": "victim", "tenant": TENANT, "clients": 2, "shape": "text", "size": 64 * 1024, "match": False}
NOISY = {
    "name": "noisy",
    "tenant": NOISY_TENANT,
    "clients": 64,
    "shape": "records",
    "size": GATEWAY_BODY_LIMIT - GATEWAY_BODY_HEADROOM,
    "match": False,
}
ARMS = (
    ("relay", "real"),
    ("direct", "real"),
    ("relay", "idle"),
    ("relay", "idle_wide"),
    ("direct", "idle_wide"),
    ("relay", "short_switch"),
    ("relay", "workers_4"),
    ("relay", "workers_16"),
    ("relay", "echo_4"),
)
WORKER_ARMS = {"workers_4": 4, "workers_16": 16, "echo_4": 4}
FAILING_WORKER = str(Path(__file__).with_name("scan_worker_failing.py"))
FAILING_TRIGGERS = {"steady": b"", "crash": b"scan-worker-bench-crash", "stall": b"scan-worker-bench-stall"}
FAILING_RATES = {"1x": 1, "10x": 10}
NOISY_TENANT_COUNTS = (2, 3, 8)
STALLING_CLIENTS = 20
TENANT_RESULT_BYTES = 64 * 1024
OTHER_TENANTS = tuple(f"tenant-{letter}" for letter in "bcdefghi")
NORMAL_LOADS = ((8, 2), (4, 4))
SINGLE_WORKERS = (4, 8, 16)
SINGLE_CLIENTS = (1, 4, 8, 16, 32)
ADVERSARIAL_WORKERS = (4, 8)
SHORT_SWITCH_SECONDS = 0.0005
SOLO_SCAN_REPEATS = 5
WAKE_SECONDS = 0.001
GATEWAY_LOG_KINDS = 15
GATEWAY_LOG_LINE_CHARACTERS = 1200
VARYING = re.compile(r"(http\.status=|error\.code=-?)?(?:[0-9a-fA-F-]{8,}|\d+)")
VICTIM_P50_BAR = 10
RELEASE_P99_BAR = 10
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


def tenant_group(name, tenant, clients, kind=None):
    return {
        "name": name,
        "tenant": tenant,
        "clients": clients,
        "shape": "text",
        "size": TENANT_RESULT_BYTES,
        "match": False,
        "pause": VICTIM_PAUSE_SECONDS,
        "trigger": FAILING_TRIGGERS[kind] if kind else b"",
    }


def tenant_arm(workers, groups, failing):
    return {"workers": workers, "groups": groups, "failing": failing, "solo": failing}


def tenant_arms():
    victim = tenant_group("victim", TENANT, VICTIM["clients"])
    arms = {}
    for kind in FAILING_TRIGGERS:
        for rate, times in FAILING_RATES.items():
            noisy = tenant_group("noisy", NOISY_TENANT, VICTIM["clients"] * times, kind)
            arms[f"{kind}_{rate}"] = tenant_arm(4, [victim, noisy], True)
    for count in NOISY_TENANT_COUNTS:
        noisy = [
            tenant_group(f"noisy{index}", OTHER_TENANTS[index], STALLING_CLIENTS, "stall") for index in range(count)
        ]
        arms[f"stall_10x_noisy_{count}"] = tenant_arm(4, [victim, *noisy], True)
    for tenants, clients in NORMAL_LOADS:
        others = [tenant_group(f"t{index}", OTHER_TENANTS[index], clients) for index in range(tenants - 1)]
        arms[f"normal_{tenants}x{clients}"] = tenant_arm(4, [tenant_group("victim", TENANT, clients), *others], False)
    for workers in SINGLE_WORKERS:
        for clients in SINGLE_CLIENTS:
            arms[f"single_w{workers}_c{clients}"] = tenant_arm(
                workers, [tenant_group("victim", TENANT, clients)], False
            )
    for workers in ADVERSARIAL_WORKERS:
        share = RESPONSE_MAX_CONCURRENT_RPCS // workers
        borrower = tenant_group("a", OTHER_TENANTS[0], STALLING_CLIENTS, "stall")
        within = [tenant_group(name, OTHER_TENANTS[index], share, "stall") for index, name in enumerate("bc", 1)]
        arms[f"adversarial_w{workers}_ab"] = tenant_arm(workers, [victim, borrower, within[0]], True)
        arms[f"adversarial_w{workers}_abc"] = tenant_arm(workers, [victim, borrower, *within], True)
    return arms


TENANT_ARMS = tenant_arms()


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
    upstream.reset_groups({group["name"]: tenant_document(group) for group in groups})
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
                outcome = _call(instance, group, f"{name}-{number}")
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


def tenant_document(group):
    document = make_document(group["shape"], group["size"], group["match"])
    trigger = group.get("trigger", b"")
    if not trigger:
        return document
    assert group["shape"] == "text"
    return document.replace(b"x" * len(trigger), trigger, 1)


def failing_worker_command():
    package_root = os.path.dirname(os.path.dirname(os.path.dirname(scan_workers_module.__file__)))
    return (sys.executable, "-I", FAILING_WORKER, package_root, str(ADDRESS_SPACE_BYTES), str(SCAN_DEADLINE))


class WorkerStarts:
    def __init__(self):
        self.count = 0
        self.lock = threading.Lock()
        self.began = time.monotonic()
        self.usage = self.usages()

    def worker(self):
        starts = self

        class CountedWorker(ScanWorker):
            def __init__(self, command):
                with starts.lock:
                    starts.count += 1
                super().__init__(command)

        return CountedWorker

    @staticmethod
    def usages():
        return {
            who: resource.getrusage(scope)
            for who, scope in (("processor", resource.RUSAGE_SELF), ("reaped", resource.RUSAGE_CHILDREN))
        }

    def take(self):
        now = time.monotonic()
        usage = self.usages()
        with self.lock:
            count, self.count = self.count, 0
        seconds = now - self.began
        cpu = {
            who: round(
                (usage[who].ru_utime + usage[who].ru_stime - self.usage[who].ru_utime - self.usage[who].ru_stime)
                / seconds,
                2,
            )
            for who in usage
        }
        self.began, self.usage = now, usage
        return {
            "worker_starts": count,
            "worker_starts_per_s": round(count / seconds, 1),
            "processor_cpu_cores": cpu["processor"],
            "reaped_children_cpu_cores": cpu["reaped"],
            "processor_rss_mib": rss_mib(os.getpid()),
        }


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


class Gate:
    def __init__(self, inner, taken, given, refused):
        self.inner = inner
        self.taken = taken
        self.given = given
        self.refused = refused

    def acquire(self, *args, **kwargs):
        if self.inner.acquire(*args, **kwargs):
            self.taken()
            return True
        self.refused()
        return False

    def release(self, *args):
        self.given()
        self.inner.release(*args)


class CountedPlaces:
    def __init__(self, inner, taken, given, refused):
        self.inner = inner
        self.taken = taken
        self.given = given
        self.refused = refused

    def take(self, tenant):
        refusal = self.inner.take(tenant)
        if refusal is None:
            self.taken()
        else:
            self.refused()
        return refusal

    def give(self, tenant):
        self.given()
        self.inner.give(tenant)


class TenantAdmission(ResponseAdmission):
    def __init__(self, processor, workers, limit, tenant_of, timeline):
        super().__init__(processor, workers, limit)
        self.tenant_of = tenant_of
        self.timeline = timeline
        self.calling = threading.local()
        self.lock = threading.Lock()
        self.held = Counter()
        self._places = CountedPlaces(self._places, self.took_place, self.gave_place, self.refused_place)
        self._slots = Gate(self._slots, self.took_slot, lambda: None, lambda: None)
        self.reset()

    def reset(self):
        with self.lock:
            self.reached = Counter()
            self.aborted = {}
            self.sheds = {}
            self.inside = Counter()
            self.peak_inside = Counter()
            self.peak_held = Counter()

    def take(self):
        with self.lock:
            taken = {
                "reached": dict(self.reached),
                "aborted": {tenant: dict(counts) for tenant, counts in self.aborted.items()},
                "sheds": {
                    tenant: [
                        {"abort": label, "tenant_held": mine, "total_held": total, "count": count}
                        for (label, mine, total), count in sorted(counts.items())
                    ]
                    for tenant, counts in self.sheds.items()
                },
                "peak_inside": dict(self.peak_inside),
                "peak_held": dict(self.peak_held),
            }
        self.reset()
        return taken

    def took_place(self):
        self.timeline.mark(self.calling.ticket, "admitted")
        with self.lock:
            self.held[self.calling.tenant] += 1
            self.peak_held[self.calling.tenant] = max(
                self.peak_held[self.calling.tenant], self.held[self.calling.tenant]
            )

    def gave_place(self):
        with self.lock:
            self.held[self.calling.tenant] -= 1

    def refused_place(self):
        with self.lock:
            self.calling.holding = (self.held[self.calling.tenant], self.held.total())

    def took_slot(self):
        self.timeline.mark(self.calling.ticket, "scan_in")

    def check_response(self, message, context):
        tenant = self.tenant_of(message)
        if tenant is None:
            return super().check_response(message, context)
        ticket = self.timeline.ticket_of(message)
        self.calling.ticket = ticket
        self.calling.tenant = tenant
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

    def abort(self, tenant, label):
        with self.lock:
            self.aborted.setdefault(tenant, Counter())[label] += 1
            if label.startswith("RESOURCE_EXHAUSTED"):
                self.sheds.setdefault(tenant, Counter())[(label, *self.calling.holding)] += 1


class RelayCounts:
    def __init__(self):
        self.lock = threading.Lock()
        self.sizes = []

    def add(self, size):
        with self.lock:
            self.sizes.append(size)

    def take(self):
        with self.lock:
            sizes, self.sizes = self.sizes, []
        return sizes


class CountingSocket:
    def __init__(self, connection, counts):
        self.connection = connection
        self.counts = counts

    def __getattr__(self, name):
        return getattr(self.connection, name)

    def recv(self, size):
        chunk = self.connection.recv(size)
        if chunk:
            self.counts.add(len(chunk))
        return chunk


class CountingRelayServer(ProcessorServer):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.received = RelayCounts()

    def _relay(self, downstream, upstream):
        super()._relay(CountingSocket(downstream, self.received), upstream)


class WakeProbe:
    def __init__(self, relays):
        self.relays = relays
        self.lock = threading.Lock()
        self.late = []
        self.peak_relays = 0
        self.stopping = threading.Event()
        self.thread = threading.Thread(target=self.run, daemon=True)
        self.thread.start()

    def run(self):
        while not self.stopping.is_set():
            began = time.perf_counter()
            time.sleep(WAKE_SECONDS)
            late = (time.perf_counter() - began - WAKE_SECONDS) * 1000
            relays = self.relays()
            with self.lock:
                self.late.append(late)
                self.peak_relays = max(self.peak_relays, relays)

    def take(self):
        with self.lock:
            late, self.late = self.late, []
            peak, self.peak_relays = self.peak_relays, 0
        return {
            "wake_late_p50_ms": percentile(late, 50),
            "wake_late_p99_ms": percentile(late, 99),
            "wake_late_max_ms": round(max(late), 2) if late else None,
            "redactor_relay_peak_connections": peak,
        }

    def stop(self):
        self.stopping.set()
        self.thread.join()


def kept_or_hash(found):
    return found.group(0) if found.group(1) else "#"


class GatewayLog:
    def __init__(self, path):
        self.path = path
        self.offset = 0

    def take(self):
        with open(self.path, "rb") as log:
            log.seek(self.offset)
            added = log.read()
        whole = added[: added.rfind(b"\n") + 1]
        self.offset += len(whole)
        text = whole.decode(errors="replace")
        assert not [form for form in needles(SECRET) if form in text]
        lines = text.splitlines()
        kinds = Counter(VARYING.sub(kept_or_hash, line)[:GATEWAY_LOG_LINE_CHARACTERS] for line in lines)
        return {"lines": len(lines), "most_common": kinds.most_common(GATEWAY_LOG_KINDS)}


def solo_scan_seconds(groups):
    found = needles(SECRET)
    solo = {}
    for group in groups:
        document = make_document(group["shape"], group["size"], False)
        spans = []
        for _repeat in range(SOLO_SCAN_REPEATS):
            began = time.perf_counter()
            redact(document, found)
            spans.append(time.perf_counter() - began)
        solo[len(document)] = statistics.median(spans)
    return solo


class IdleStrings:
    def __init__(self, solo):
        self.solo = solo

    def scan(self, result, wanted):
        time.sleep(self.solo[min(self.solo, key=lambda size: abs(size - len(result)))])
        return b"", None


@pytest.fixture
def started_scan_workers():
    started = []

    def start(count, command=None):
        workers = ScanWorkers(count, command=command)
        started.append(workers)
        workers.start()
        return workers

    yield start
    for workers in started:
        workers.close()


def relay_received(sizes):
    return {
        "recv_calls": len(sizes),
        "bytes": sum(sizes),
        "chunk_p50_bytes": percentile(sizes, 50),
        "chunk_max_bytes": max(sizes) if sizes else None,
    }


def ratio(contended, solo):
    return None if contended is None or not solo else round(contended / solo, 1)


def bar(phases):
    solo = phases["solo"]
    contended = phases["contended"]
    victim = contended["tenants"]["victim"]
    victim_p50 = ratio(victim["p50_ms"], solo["tenants"]["victim"]["p50_ms"])
    release_p99 = ratio(contended["release_p99_ms"], solo["release_p99_ms"])
    without_result = victim["calls"] - victim["outcomes"].get("result", 0)
    return {
        "victim_p50_times_solo": victim_p50,
        "victim_calls_without_result": without_result,
        "release_p99_times_solo": release_p99,
        "met": (
            victim_p50 is not None
            and release_p99 is not None
            and victim_p50 <= VICTIM_P50_BAR
            and release_p99 <= RELEASE_P99_BAR
            and without_result == 0
        ),
    }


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
        "executed_without_handler_mark": sum(
            1
            for ticket in executions
            if ticket.startswith(group["name"] + "-") and "handler_in" not in marks.get(ticket, {})
        ),
        "handler_aborts": admission["aborted"].get(tenant, {}),
        "peak_inside_handler": admission["peak_inside"].get(tenant, 0),
        "peak_places_held": admission["peak_held"].get(tenant, 0),
        "shed_holdings": admission["sheds"].get(tenant, []),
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
            sockets["decide"],
            sockets["custodian"],
            sockets["redactor"],
            ROUTES.services,
            frozenset({"Authorization"}),
            upstream_hosts=frozenset({"127.0.0.1"}),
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
            "agentgateway v1.8.1 with decide, custodian and redactor processors; the upstream runs in the client "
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
@pytest.mark.parametrize(("redactor_path", "scan"), ARMS)
def test_a_noisy_tenant_beside_a_victim_through_agentgateway(
    binary,
    workdir,
    private,
    state,
    make_decider,
    make_custodian,
    started_scan_workers,
    monkeypatch,
    run,
    redactor_path,
    scan,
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
    solo_scan = solo_scan_seconds((VICTIM, NOISY))
    worker_count = WORKER_ARMS.get(scan, 1)
    result_strings = None
    if scan in ("idle", "idle_wide"):
        result_strings = IdleStrings(solo_scan)
    if scan in WORKER_ARMS:
        result_strings = started_scan_workers(worker_count)
    custodian = make_custodian(
        result_strings=result_strings,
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
    scan_workers = RESPONSE_MAX_CONCURRENT_RPCS if scan == "idle_wide" else None

    def admit(processor, workers, limit):
        admissions.append(TenantAdmission(processor, scan_workers or workers, limit, tenant_of, timeline))
        return admissions[0]

    timeline = Timeline()
    monkeypatch.setattr(server_module, "ResponseAdmission", admit)
    monkeypatch.setattr(server_module, "ProcessorServer", CountingRelayServer)
    switch_interval = sys.getswitchinterval()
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
        response_server(redactor, sockets["redactor"], redactor_grpc, gateway_uid=os.geteuid(), workers=worker_count),
    ]
    (admission,) = admissions
    connection = driver = gateway = probe = None
    phases = {}
    try:
        if scan == "short_switch":
            sys.setswitchinterval(SHORT_SWITCH_SECONDS)
        for server in servers:
            server.start()
        probe = WakeProbe(lambda: len(servers[2]._relays))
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
            sockets["decide"],
            sockets["custodian"],
            redactor_socket,
            ROUTES.services,
            frozenset({"Authorization"}),
            upstream_hosts=frozenset({"127.0.0.1"}),
        )
        assert validate_gateway_config(config, expected) == ()
        gateway = Gateway(binary, config, workdir)
        url = f"http://127.0.0.1:{gateway.port}/mcp"
        gateway_log = GatewayLog(gateway.log_path)
        victim = dict(VICTIM, pause=VICTIM_PAUSE_SECONDS)
        noisy = dict(NOISY, pause=0, match=scan.startswith("echo_"))
        for phase, seconds, groups in (
            ("solo", SOLO_SECONDS, [victim]),
            ("contended", CONTENDED_SECONDS, [victim, noisy]),
        ):
            releases.take()
            admission.take()
            timeline.take()
            probe.take()
            servers[2].received.take()
            gateway_log.take()
            connection.send({"url": url, "tag": f"{phase}{run}", "seconds": seconds, "groups": groups})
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
                **probe.take(),
                "redactor_relay_received": relay_received(servers[2].received.take()),
                "gateway_log": gateway_log.take(),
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
        sys.setswitchinterval(switch_interval)
        if probe is not None:
            probe.stop()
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
            "two tenants calling a non-idempotent create_ticket tool through agentgateway v1.8.1 at the same time; "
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
        "scan": scan,
        "scans": (
            "real: the strings of each result collected in the processor process, then on an echo the strings "
            "located and spliced there too; idle: the collection replaced by a sleep of the median time of redact "
            "alone for the nearest result size, which releases the GIL and checks nothing, while the protobuf "
            "decode, the claim and, on the relay path, the relay's copy still run; idle_wide: idle with as many "
            "scan workers as admission slots; short_switch: the real scan with the interpreter's switch interval "
            "set to switch_interval_s for the processor process; workers_N: the strings collected by N scan worker "
            "processes, as deployed, with N scan slots; echo_N: workers_N with the credential echoed in every noisy "
            "result, so each noisy result is also located by its scan worker and spliced in the processor process"
        ),
        "switch_interval_s": SHORT_SWITCH_SECONDS if scan == "short_switch" else switch_interval,
        "solo_scan_ms": {str(size): round(seconds * 1000, 2) for size, seconds in solo_scan.items()},
        "instrumented": (
            "every arm runs a thread that wakes each millisecond and counts each recv of the redactor's relay, in "
            "the processor process; their cost is not measured, so compare these records with each other and not "
            "with records taken without them"
        ),
        "wake_late": (
            "how much later than asked a thread in the processor process woke from a 1 ms sleep, taken through "
            "the phase"
        ),
        "redactor_relay_peak_connections": "most connections the redactor's relay held at once, sampled each wake",
        "redactor_relay_received": "recv calls of the redactor's relay on the gateway's side, and their bytes",
        "gateway_log": (
            "whole agentgateway log lines written in the phase, with digits and identifiers replaced by #, most common "
            "first; a last line with no newline when the phase ends is not counted"
        ),
        "bar": bar(phases),
        "bar_is": (
            f"victim p50 at most {VICTIM_P50_BAR} times its solo p50, no victim call without a result, release p99 "
            f"at most {RELEASE_P99_BAR} times its solo p99"
        ),
        "workers": scan_workers or worker_count,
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
    recorded_text = json.dumps(baseline, indent=2) + "\n"
    assert not [form for form in needles(SECRET) if form in recorded_text]
    BENCHMARKS.mkdir(exist_ok=True)
    path = BENCHMARKS / f"redactor-gateway-two-tenant-{redactor_path}-{scan}-run-{run}-{now:%Y-%m-%d}.local.json"
    path.write_text(recorded_text)
    assert not [phase for phase in phases.values() if phase["duplicate_executions"]]
    assert not [
        tenant
        for phase in phases.values()
        for tenant in phase["tenants"].values()
        if "result_wrong" in tenant["outcomes"]
    ]


class TenantProcessors:
    def __init__(
        self, setting, workdir, private, state, make_decider, make_custodian, started_scan_workers, monkeypatch
    ):
        groups = setting["groups"]
        others = sorted({group["tenant"] for group in groups} - {TENANT})
        allowance = IssuerAllowance(
            tenants={tenant: TenantAllowance(principals={PRINCIPAL}) for tenant in (TENANT, *others)},
            max_budget=TENANT_BUDGET,
            max_depth=4,
        )
        monkeypatch.setattr(test_custodian, "trust_policy", lambda: IssuerTrustPolicy({ISSUER_ID: allowance}))
        store = CredentialStore.open(state / "credentials.db", LocalBackend.load(state / "kek"))
        for tenant in others:
            store.put(tenant, "deploy-api", "deploy.example", DEPLOY_SECRET)
        store.close()
        self.starts = WorkerStarts()
        monkeypatch.setattr(scan_workers_module, "ScanWorker", self.starts.worker())
        result_strings = started_scan_workers(
            setting["workers"], failing_worker_command() if setting["failing"] else None
        )
        self.custodian = make_custodian(
            result_strings=result_strings,
            rate_limit=TENANT_BUDGET,
            bindings=(
                *CUSTODIAN_BINDINGS,
                *(
                    CredentialBinding(
                        tenant,
                        "deploy.service",
                        "env/staging/*",
                        "deploy-api",
                        "deploy.example",
                        "Authorization",
                        False,
                    )
                    for tenant in others
                ),
            ),
        )
        decider = make_decider(
            bindings=(
                *DECIDE_BINDINGS,
                *(
                    TargetBinding(
                        tenant, "deploy.service", "env/staging/*", "deploy-api", "deploy.example", CUSTODIAN_ID
                    )
                    for tenant in others
                ),
            )
        )
        self.timeline = Timeline()
        admissions = []

        def admit(processor, workers, limit):
            admissions.append(TenantAdmission(processor, workers, limit, self.tenant_of, self.timeline))
            return admissions[0]

        monkeypatch.setattr(server_module, "ResponseAdmission", admit)
        decide = StagedProcessor(DecideProcessor(decider, ROUTES, clock=lambda: NOW), self.timeline, "decide")
        self.releases = TimedProcessor(
            StagedProcessor(
                CustodianProcessor(self.custodian, ROUTES, CREDENTIAL_HEADERS, clock=lambda: NOW + 1),
                self.timeline,
                "custodian",
            )
        )
        self.redactor = CountingRedactor(RedactorProcessor(self.custodian, clock=lambda: NOW + 2))
        self.sockets = {name: workdir / name[0] / f"{name}.sock" for name in ("decide", "custodian", "redactor")}
        uid = os.geteuid()
        self.servers = [
            ProcessorServer(request_handlers(decide), self.sockets["decide"], private("decide-grpc"), gateway_uid=uid),
            ProcessorServer(
                request_handlers(self.releases), self.sockets["custodian"], private("custodian-grpc"), gateway_uid=uid
            ),
            response_server(
                self.redactor,
                self.sockets["redactor"],
                private("redactor-grpc"),
                gateway_uid=uid,
                workers=setting["workers"],
            ),
        ]
        (self.admission,) = admissions

    def tenant_of(self, message):
        if message.method != TOOLS_CALL:
            return None
        value = message.metadata_context.fields.get(CLEARANCE_KEY)
        slot = self.custodian._inflight._slots.get(token_hash(value.string_value)) if value is not None else None
        return "unmatched" if slot is None else slot.reservation.tenant

    def start(self):
        for server in self.servers:
            server.start()

    def close(self):
        for server in self.servers:
            server.close()

    def begin(self):
        self.releases.take()
        self.admission.take()
        self.timeline.take()
        self.starts.take()

    def finish(self):
        wait_drained(self.redactor)
        return {
            "counted": self.admission.take(),
            "timed": self.releases.take(),
            "marks": self.timeline.take(),
            "inflight_left": len(self.custodian._inflight._slots),
        }


def start_tenant_gateway(binary, sockets, upstream_url, workdir):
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
        sockets["decide"],
        sockets["custodian"],
        sockets["redactor"],
        ROUTES.services,
        frozenset({"Authorization"}),
        upstream_hosts=frozenset({"127.0.0.1"}),
    )
    assert validate_gateway_config(config, expected) == ()
    return Gateway(binary, config, workdir)


def summarize_tenant_phase(seconds, groups, measured, processed):
    marks = processed["marks"]
    for ticket, (began, ended) in measured["client"].items():
        marks.setdefault(ticket, {}).update(client_sent=began, client_done=ended)
    for ticket, (received, written) in measured["upstream"].items():
        marks.setdefault(ticket, {}).update(upstream_received=received, upstream_written=written)
    counted = processed["counted"]
    return {
        "seconds": seconds,
        "duplicate_executions": sum(count - 1 for count in measured["executions"].values()),
        "release_p50_ms": percentile(processed["timed"], 50),
        "release_p99_ms": percentile(processed["timed"], 99),
        "inflight_left": processed["inflight_left"],
        "unmatched_reached_handler": counted["reached"].get("unmatched", 0),
        "tenants": {
            group["name"]: summarize_tenant(
                group, measured["calls"][group["name"]], measured["executions"], counted, marks
            )
            for group in groups
        },
    }


TENANT_FIELDS = {
    "reached_handler": "CheckResponse calls for the tenant that entered the redactor's admission handler",
    "not_reached_handler": (
        "upstream executions minus reached_handler: results refused or lost before the handler ran, "
        "by the gRPC server's concurrent call limit or by the gateway; the two are not told apart"
    ),
    "executed_without_handler_mark": (
        "tickets the upstream executed whose CheckResponse never entered the admission handler; with the gateway "
        "body limit far above the result size, these are calls the gRPC server refused at its concurrent call limit "
        "or the gateway dropped before the redactor"
    ),
    "handler_aborts": "calls the admission handler aborted, by status and detail; the shed is RESOURCE_EXHAUSTED",
    "peak_inside_handler": "most calls of the tenant inside the admission handler at once, queued or scanning",
    "peak_places_held": "most admission places the tenant held at once",
    "shed_holdings": (
        "each shed by its abort and by the places the tenant and all tenants held when it was refused, "
        "with how many sheds saw that holding; the held counts include places of calls still leaving"
    ),
    "stages": (
        "for calls that returned a result, the time between two marks of the same call; claim ends when the call "
        "holds an admission place; scan_queue is the wait for a scan slot; scan ends when the handler returns"
    ),
    "failed_last_mark": "for calls that returned no result, the last mark before client_done that was recorded",
}


def record_tenants(name, fields, phases):
    now = datetime.now(UTC)
    baseline = {"recorded_at": now.isoformat(timespec="seconds"), **fields, **TENANT_FIELDS, "phases": phases}
    recorded_text = json.dumps(baseline, indent=2) + "\n"
    assert not [form for form in needles(SECRET) if form in recorded_text]
    BENCHMARKS.mkdir(exist_ok=True)
    (BENCHMARKS / f"{name}-{now:%Y-%m-%d}.local.json").write_text(recorded_text)
    assert not [phase for phase in phases.values() if phase["duplicate_executions"]]
    assert not [
        tenant
        for phase in phases.values()
        for tenant in phase["tenants"].values()
        if "result_wrong" in tenant["outcomes"]
    ]


def described_groups(groups):
    return {
        "groups": [{key: value for key, value in group.items() if key != "trigger"} for group in groups],
        "stalling_or_crashing": {group["name"]: group["trigger"].decode() for group in groups if group["trigger"]},
    }


def scan_worker_text(setting):
    if setting["failing"]:
        return (
            "the production scan worker with a hook that kills the worker on the crash marker and sleeps past the "
            "scan deadline on the stall marker"
        )
    return "the production scan worker"


@bench
@pytest.mark.parametrize("run", [1, 2, 3])
@pytest.mark.parametrize("arm", sorted(TENANT_ARMS))
def test_tenants_through_agentgateway(
    binary,
    workdir,
    private,
    state,
    make_decider,
    make_custodian,
    started_scan_workers,
    monkeypatch,
    run,
    arm,
):
    setting = TENANT_ARMS[arm]
    groups = setting["groups"]
    processors = TenantProcessors(
        setting, workdir, private, state, make_decider, make_custodian, started_scan_workers, monkeypatch
    )
    connection = driver = gateway = None
    phases = {}
    try:
        processors.start()
        recorded = host()
        connection, driver = start_driver(drive_tenants)
        upstream_url = receive(connection, driver, DRIVER_REPLY_SECONDS)
        gateway = start_tenant_gateway(binary, processors.sockets, upstream_url, workdir)
        url = f"http://127.0.0.1:{gateway.port}/mcp"
        gateway_log = GatewayLog(gateway.log_path)
        schedule = [("solo", SOLO_SECONDS, groups[:1])] if setting["solo"] else []
        for phase, seconds, phase_groups in (*schedule, ("contended", CONTENDED_SECONDS, groups)):
            processors.begin()
            gateway_log.take()
            connection.send({"url": url, "tag": f"{phase}{run}", "seconds": seconds, "groups": phase_groups})
            measured = receive(connection, driver, DRIVER_REPLY_SECONDS)
            summary = summarize_tenant_phase(seconds, phase_groups, measured, processors.finish())
            phases[phase] = {**summary, **processors.starts.take(), "gateway_log": gateway_log.take()}
        connection.send(None)
        driver.join(DRIVER_EXIT_SECONDS)
        assert driver.exitcode == 0
    finally:
        if driver is not None:
            stop_driver(connection, driver)
        if gateway is not None:
            gateway.stop()
        processors.close()
    fields = {
        "host": recorded,
        "measured_at": (
            "tenants calling a non-idempotent create_ticket tool through agentgateway v1.8.1 at the same time; "
            "decide, custodian, redactor and the docket sink share the test process; the upstream runs in the client "
            "process and picks the result by group; every group sends 64 KiB text results with a pause between calls"
        ),
        "arm": arm,
        "run": run,
        **described_groups(groups),
        "scan_workers": scan_worker_text(setting),
        "workers": setting["workers"],
        "admission_limit": RESPONSE_MAX_CONCURRENT_RPCS,
        "grpc_threads": RESPONSE_GRPC_THREADS,
        "client_timeout_s": CLIENT_TIMEOUT_SECONDS,
        "worker_starts": (
            "scan worker processes started from the start of the phase until it drained, pool starts excluded; "
            "processor_cpu_cores is the CPU time of the process that runs decide, the custodian and the redactor "
            "over the same span, divided by the span; reaped_children_cpu_cores is the same for child processes "
            "reaped in the span; processor_rss_mib is that process's resident set when the phase drained"
        ),
    }
    record_tenants(f"redactor-gateway-tenants-{arm}-run-{run}", fields, phases)


CORE_LIMIT_IMAGE = os.environ.get("AGENT_BAILIFF_TEST_CORE_LIMIT_IMAGE")
CORE_LIMIT_ROLE = os.environ.get("AGENT_BAILIFF_TEST_CORE_LIMIT_ROLE")
CORE_LIMIT_THREADS = (32, 64, 128)
CORE_LIMIT_VICTIM = tenant_group("victim", TENANT, VICTIM["clients"])
CORE_LIMIT_LOADS = {
    "noisy64": tenant_arm(4, [CORE_LIMIT_VICTIM, {**NOISY, "pause": 0, "trigger": b""}], False),
    "stall20": tenant_arm(4, [CORE_LIMIT_VICTIM, tenant_group("noisy", NOISY_TENANT, STALLING_CLIENTS, "stall")], True),
}
CORE_LIMIT_PIDS = 128
CORE_LIMIT_MEMORY = "768m"
CORE_LIMIT_UID = "65532:65532"
CORE_LIMIT_EXCHANGE = Path("/exchange")
CORE_LIMIT_WAIT_SECONDS = 600
CGROUP = Path("/sys/fs/cgroup")
MIB = 1024 * 1024
ROOT = Path(__file__).resolve().parent.parent

core_limit = pytest.mark.skipif(
    CORE_LIMIT_IMAGE is None or CORE_LIMIT_ROLE is not None or test_agentgateway_e2e.BINARY is None,
    reason=(
        "set AGENT_BAILIFF_TEST_CORE_LIMIT_IMAGE to an image with the runtime dependencies and pytest, and cache "
        "agentgateway v1.8.1 for the container's linux platform beside the host binary"
    ),
)


def core_limit_role(role):
    return pytest.mark.skipif(CORE_LIMIT_ROLE != role, reason=f"runs inside the {role} container of the core arm")


def write_exchange(name, value):
    path = CORE_LIMIT_EXCHANGE / name
    written = path.with_name(f".{name}")
    written.write_text(json.dumps(value))
    written.rename(path)


def read_exchange(name):
    path = CORE_LIMIT_EXCHANGE / name
    deadline = time.monotonic() + CORE_LIMIT_WAIT_SECONDS
    while not path.exists():
        assert time.monotonic() < deadline, f"no {name} within {CORE_LIMIT_WAIT_SECONDS} s"
        time.sleep(0.1)
    return json.loads(path.read_text())


def cgroup_peaks():
    return {
        "pids_peak": int((CGROUP / "pids.peak").read_text()),
        "pids_max": (CGROUP / "pids.max").read_text().strip(),
        "memory_peak_mib": round(int((CGROUP / "memory.peak").read_text()) / MIB, 1),
        "memory_max_mib": round(int((CGROUP / "memory.max").read_text()) / MIB, 1),
    }


def docker(*args, timeout=CORE_LIMIT_WAIT_SECONDS):
    return subprocess.run(["docker", *args], capture_output=True, text=True, check=True, timeout=timeout).stdout


@core_limit_role("processors")
def test_core_limit_processors(
    workdir, private, state, make_decider, make_custodian, started_scan_workers, monkeypatch
):
    setting = CORE_LIMIT_LOADS[os.environ["AGENT_BAILIFF_TEST_CORE_LIMIT_LOAD"]]
    monkeypatch.setattr(
        server_module, "RESPONSE_GRPC_THREADS", int(os.environ["AGENT_BAILIFF_TEST_CORE_LIMIT_THREADS"])
    )
    processors = TenantProcessors(
        setting, workdir, private, state, make_decider, make_custodian, started_scan_workers, monkeypatch
    )
    try:
        processors.start()
        write_exchange("processors.json", {name: str(path) for name, path in processors.sockets.items()})
        read_exchange("measured.json")
        write_exchange("processed.json", {**processors.finish(), "container": cgroup_peaks()})
    finally:
        processors.close()


@core_limit_role("driver")
def test_core_limit_driver(binary, workdir):
    groups = CORE_LIMIT_LOADS[os.environ["AGENT_BAILIFF_TEST_CORE_LIMIT_LOAD"]]["groups"]
    sockets = {name: Path(path) for name, path in read_exchange("processors.json").items()}
    connection = driver = gateway = None
    try:
        connection, driver = start_driver(drive_tenants)
        upstream_url = receive(connection, driver, DRIVER_REPLY_SECONDS)
        gateway = start_tenant_gateway(binary, sockets, upstream_url, workdir)
        gateway_log = GatewayLog(gateway.log_path)
        url = f"http://127.0.0.1:{gateway.port}/mcp"
        connection.send({"url": url, "tag": "core", "seconds": CONTENDED_SECONDS, "groups": groups})
        measured = receive(connection, driver, DRIVER_REPLY_SECONDS)
        write_exchange("measured.json", True)
        processed = read_exchange("processed.json")
        summary = summarize_tenant_phase(CONTENDED_SECONDS, groups, measured, processed)
        write_exchange(
            "phase.json", {**summary, "processor_container": processed["container"], "gateway_log": gateway_log.take()}
        )
        connection.send(None)
        driver.join(DRIVER_EXIT_SECONDS)
        assert driver.exitcode == 0
    finally:
        if driver is not None:
            stop_driver(connection, driver)
        if gateway is not None:
            gateway.stop()


def core_limit_container(name, exchange, volume, role, load, threads, *options):
    test = f"tests/{Path(__file__).name}::test_core_limit_{role}"
    docker(
        "run",
        "-d",
        "--name",
        name,
        "--user",
        CORE_LIMIT_UID,
        "--network",
        "none",
        "-v",
        f"{volume}:/tmp",
        "-v",
        f"{ROOT}:/src:ro",
        "-v",
        f"{exchange}:{CORE_LIMIT_EXCHANGE}",
        "-w",
        "/src",
        "-e",
        "PYTHONPATH=/src",
        "-e",
        f"AGENT_BAILIFF_TEST_CORE_LIMIT_ROLE={role}",
        "-e",
        f"AGENT_BAILIFF_TEST_CORE_LIMIT_LOAD={load}",
        "-e",
        f"AGENT_BAILIFF_TEST_CORE_LIMIT_THREADS={threads}",
        *options,
        "--entrypoint",
        "python",
        CORE_LIMIT_IMAGE,
        "-m",
        "pytest",
        "-q",
        "-p",
        "no:cacheprovider",
        test,
    )


def finished_container(name):
    code = int(docker("wait", name).strip())
    assert code == 0, f"{name} exited {code}\n{docker('logs', '--tail', '80', name)}"


@core_limit
@pytest.mark.parametrize("run", [1, 2])
@pytest.mark.parametrize("threads", CORE_LIMIT_THREADS)
@pytest.mark.parametrize("load", sorted(CORE_LIMIT_LOADS))
def test_redactor_grpc_core_limit_apart_from_admission(tmp_path, load, threads, run):
    setting = CORE_LIMIT_LOADS[load]
    name = f"bailiff-core-limit-{os.getpid()}-{load}-{threads}-{run}"
    exchange = tmp_path / "exchange"
    exchange.mkdir()
    exchange.chmod(0o777)
    volume = f"{name}-tmp"
    containers = (f"{name}-processors", f"{name}-driver")
    recorded = host()
    try:
        docker("volume", "create", volume)
        docker(
            "run",
            "--rm",
            "--user",
            "0",
            "--entrypoint",
            "chmod",
            "-v",
            f"{volume}:/tmp",
            CORE_LIMIT_IMAGE,
            "1777",
            "/tmp",
        )
        core_limit_container(
            containers[0],
            exchange,
            volume,
            "processors",
            load,
            threads,
            "--pids-limit",
            str(CORE_LIMIT_PIDS),
            "--memory",
            CORE_LIMIT_MEMORY,
            "--memory-swap",
            CORE_LIMIT_MEMORY,
        )
        core_limit_container(
            containers[1],
            exchange,
            volume,
            "driver",
            load,
            threads,
            "-v",
            f"{test_agentgateway_e2e.BINARY.parents[2]}:/cache:ro",
            "-e",
            "AGENT_BAILIFF_CACHE=/cache",
            "-e",
            "AGENT_BAILIFF_TEST_REDACTOR_BENCH=1",
        )
        for container in containers:
            finished_container(container)
        phase = json.loads((exchange / "phase.json").read_text())
    finally:
        subprocess.run(["docker", "rm", "-f", *containers], capture_output=True, check=False)
        subprocess.run(["docker", "volume", "rm", "-f", volume], capture_output=True, check=False)
    fields = {
        "host": recorded,
        "image": docker("image", "inspect", "--format", "{{.Id}}", CORE_LIMIT_IMAGE).strip(),
        "measured_at": (
            "two tenants calling a non-idempotent create_ticket tool through agentgateway v1.8.1; decide, custodian, "
            "redactor and the docket sink share one process in a fresh container per run, limited to "
            f"{CORE_LIMIT_PIDS} pids and {CORE_LIMIT_MEMORY} of memory like the quickstart custodian; the gateway, "
            "the upstream and the clients run in a second container"
        ),
        "load": load,
        "run": run,
        **described_groups(setting["groups"]),
        "scan_workers": scan_worker_text(setting),
        "workers": setting["workers"],
        "admission_limit": RESPONSE_MAX_CONCURRENT_RPCS,
        "grpc_threads": threads,
        "client_timeout_s": CLIENT_TIMEOUT_SECONDS,
        "processor_container": (
            "cgroup v2 pids.peak and memory.peak of the processor container read when the load drained; they count "
            "the test process, its scan workers and the container's start, and are never reset"
        ),
    }
    record_tenants(f"redactor-grpc-core-limit-{load}-threads-{threads}-run-{run}", fields, {"contended": phase})
