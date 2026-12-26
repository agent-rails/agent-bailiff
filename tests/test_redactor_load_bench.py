import json
import math
import multiprocessing
import os
import platform
import resource
import statistics
import subprocess
import threading
import time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path

import grpc
import pytest
import test_custodian
from google.protobuf import __version__ as protobuf_version
from test_custodian import CUSTODIAN_KEY, DEPLOY_SECRET, NOW, Released, clearance_for, sign_clearance
from test_decide import make_request, make_root

from agent_bailiff.adapters.agentgateway import server as server_module
from agent_bailiff.adapters.agentgateway._proto import ext_mcp_pb2
from agent_bailiff.adapters.agentgateway.processors import CLEARANCE_KEY, RedactorProcessor
from agent_bailiff.adapters.agentgateway.server import (
    RESPONSE_GRPC_THREADS,
    RESPONSE_MAX_CONCURRENT_RPCS,
    ResponseAdmission,
    response_server,
)
from agent_bailiff.custodian import ResponseRefused
from agent_bailiff.custodian import custodian as custodian_module
from agent_bailiff.custodian.echo import MARKER
from agent_bailiff.signing import token_hash

make_custodian = test_custodian.make_custodian
make_decider = test_custodian.make_decider
issue = test_custodian.issue
open_docket = test_custodian.open_docket
private = test_custodian.private
reader = test_custodian.reader
sink = test_custodian.sink
state = test_custodian.state
workdir = test_custodian.workdir
writer = test_custodian.writer
ledger_path = test_custodian.ledger_path

bench = pytest.mark.skipif(
    os.environ.get("AGENT_BAILIFF_TEST_REDACTOR_BENCH") != "1",
    reason="set AGENT_BAILIFF_TEST_REDACTOR_BENCH=1 to load the response redactor to failure",
)

BENCHMARKS = Path(__file__).resolve().parents[1] / "benchmarks"
CHECK_RESPONSE = "/agentgateway.dev.ext_mcp.ExtMcp/CheckResponse"
SECRET = DEPLOY_SECRET.decode()
GATEWAY_TIMEOUT_SECONDS = 10
MIB = 1024 * 1024
SIZES = {"64KiB": 64 * 1024, "1MiB": MIB, "2MiB": 2 * MIB}
SHAPES = ("text", "records")
CONCURRENCY = (1, 4, 16, 32, 64, 128)
CALLS_PER_SETTING = 32
MIN_CALLS_PER_CLIENT = 2
PROBE_INTERVAL_SECONDS = 0.01
DRAIN_SECONDS = 30
DRIVER_REPLY_SECONDS = 120
DRIVER_POLL_SECONDS = 0.5
DRIVER_EXIT_SECONDS = 30
CLAIMERS = (0, 8, RESPONSE_GRPC_THREADS)
RELEASES_PER_SETTING = 100
CLAIM_PAUSE_SECONDS = 0.001
CLAIMERS_START_SECONDS = 5
UNMATCHED_CLIENTS = 8
UNMATCHED_POOL_SECONDS = 30
FLOOD_ALONE_SECONDS = 10
FLOODS = [(0, "in_process", "together", True)] + [
    (rate, transport, arrival, releases)
    for rate in (115, 1150)
    for transport in ("in_process", "socket")
    for arrival in ("together", "spread")
    for releases in (True, False)
]
FLOOD_TASKS = 10
UNMATCHED_RESULT_BYTES = 64 * 1024
RESPONSE_SHED_DETAIL = "response check limit reached"
INFLIGHT_LIMIT = 4096
GRPC_CONCURRENCY_DETAIL = "Concurrent RPC limit exceeded!"
RESOURCE_EXHAUSTED_LABELS = {
    RESPONSE_SHED_DETAIL: "shed_by_handler",
    GRPC_CONCURRENCY_DETAIL: "refused_before_handler",
}
SOLO_SECONDS = 15
CONTENDED_SECONDS = 45
VICTIM_PAUSE_SECONDS = 0.05
VICTIM_TENANT = "tenant-a"
NOISY_TENANT = "tenant-b"
VICTIM = {
    "name": "victim",
    "tenant": VICTIM_TENANT,
    "clients": 2,
    "shape": "text",
    "size": 64 * 1024,
    "pause": VICTIM_PAUSE_SECONDS,
}
NOISY = {"name": "noisy", "tenant": NOISY_TENANT, "clients": 64, "shape": "records", "size": 2 * MIB - 4096, "pause": 0}


def calls_per_client(concurrency):
    return max(MIN_CALLS_PER_CLIENT, math.ceil(CALLS_PER_SETTING / concurrency))


def make_result(shape, size, match):
    if shape == "text":
        document = {"content": [{"type": "text", "text": ""}]}
        filler = size - len(json.dumps(document, separators=(",", ":")))
        text = "x" * filler
        if match:
            middle = filler // 2
            text = text[:middle] + SECRET + text[middle + len(SECRET) :]
        document["content"][0]["text"] = text
    else:
        record = {"id": 0, "title": "issue title", "state": "open", "labels": ["bug", "p2"], "body": "y" * 40}
        count = size // (len(json.dumps(record, separators=(",", ":"))) + 8)
        items = [dict(record, id=number) for number in range(count)]
        if match:
            items[count // 2]["body"] = SECRET + "y" * 20
        document = {"content": [{"type": "text", "text": "items"}], "structuredContent": {"items": items}, "pad": ""}
        document["pad"] = "z" * (size - len(json.dumps(document, separators=(",", ":"))))
    raw = json.dumps(document, separators=(",", ":")).encode()
    assert len(raw) == size
    return raw


def drive(connection):
    while (setting := connection.recv()) is not None:
        connection.send(_drive(setting))


def _drive(setting):
    result = make_result(setting["shape"], setting["size"], setting["match"])
    per_client = setting["calls_per_client"]
    options = [("grpc.max_receive_message_length", -1), ("grpc.max_send_message_length", -1)]
    with grpc.insecure_channel(f"unix:{setting['socket']}", options=options) as channel:
        stub = channel.unary_unary(
            CHECK_RESPONSE,
            request_serializer=ext_mcp_pb2.McpResponse.SerializeToString,
            response_deserializer=ext_mcp_pb2.McpResponseResult.FromString,
        )

        def client(index):
            outcomes = []
            for number in range(per_client):
                message = ext_mcp_pb2.McpResponse(method="tools/call", mcp_response=result)
                message.metadata_context.update({CLEARANCE_KEY: setting["clearances"][index * per_client + number]})
                started = time.perf_counter_ns()
                try:
                    answer = stub(message, timeout=GATEWAY_TIMEOUT_SECONDS)
                except grpc.RpcError as error:
                    outcomes.append((error.code().name, (time.perf_counter_ns() - started) / 1e6))
                    continue
                elapsed = (time.perf_counter_ns() - started) / 1e6
                outcomes.append((_verdict(answer, setting["match"]), elapsed))
            return outcomes

        started = time.perf_counter()
        with ThreadPoolExecutor(max_workers=setting["concurrency"]) as pool:
            outcomes = [item for batch in pool.map(client, range(setting["concurrency"])) for item in batch]
        return {"wall_s": time.perf_counter() - started, "outcomes": outcomes}


def _verdict(answer, match):
    kind = answer.WhichOneof("result")
    if match:
        good = kind == "mutated" and MARKER.encode() in answer.mutated and DEPLOY_SECRET not in answer.mutated
    else:
        good = kind == "pass"
    return "OK" if good else f"WRONG_{kind}"


def drive_tenants(connection):
    while (setting := connection.recv()) is not None:
        connection.send(_drive_tenants(setting))


def _drive_tenants(setting):
    groups = setting["groups"]
    results = {group["name"]: make_result(group["shape"], group["size"], False) for group in groups}
    options = [("grpc.max_receive_message_length", -1), ("grpc.max_send_message_length", -1)]
    calls = {group["name"]: [] for group in groups}
    details = {group["name"]: Counter() for group in groups}
    failures = []
    lock = threading.Lock()
    deadline = []
    ready = threading.Barrier(
        sum(group["clients"] for group in groups) + 1,
        action=lambda: deadline.append(time.monotonic() + setting["seconds"]),
    )
    with grpc.insecure_channel(f"unix:{setting['socket']}", options=options) as channel:
        stub = channel.unary_unary(
            CHECK_RESPONSE,
            request_serializer=ext_mcp_pb2.McpResponse.SerializeToString,
            response_deserializer=ext_mcp_pb2.McpResponseResult.FromString,
        )

        def client(group, index):
            name = group["name"]
            try:
                ready.wait()
                number = 0
                while time.monotonic() < deadline[0]:
                    message = ext_mcp_pb2.McpResponse(method="tools/call", mcp_response=results[name])
                    clearance = f"{group['tenant']}/{name}-{setting['tag']}-{index}-{number}"
                    message.metadata_context.update({CLEARANCE_KEY: clearance})
                    started = time.perf_counter_ns()
                    detail = None
                    try:
                        label = _verdict(stub(message, timeout=GATEWAY_TIMEOUT_SECONDS), False)
                    except grpc.RpcError as error:
                        label, detail = _refusal(error)
                    elapsed = (time.perf_counter_ns() - started) / 1e6
                    with lock:
                        calls[name].append((label, elapsed))
                        if detail is not None:
                            details[name][detail] += 1
                    number += 1
                    time.sleep(group["pause"])
            except BaseException as error:
                with lock:
                    failures.append(repr(error))

        threads = [
            threading.Thread(target=client, args=(group, index))
            for group in groups
            for index in range(group["clients"])
        ]
        for thread in threads:
            thread.start()
        ready.wait()
        for thread in threads:
            thread.join()
    assert not failures, failures
    return {"calls": calls, "details": {name: dict(counts) for name, counts in details.items()}}


def _refusal(error):
    code = error.code()
    if code != grpc.StatusCode.RESOURCE_EXHAUSTED:
        return code.name, None
    detail = error.details()
    return RESOURCE_EXHAUSTED_LABELS.get(detail, "other_resource_exhausted"), detail


class CountingRedactor:
    def __init__(self, inner):
        self.inner = inner
        self.active = 0
        self.lock = threading.Lock()

    def claim_response(self, message):
        return self.inner.claim_response(message)

    def scan_response(self, claimed, message):
        with self.lock:
            self.active += 1
        try:
            return self.inner.scan_response(claimed, message)
        finally:
            with self.lock:
                self.active -= 1


def clearance_tenant(message):
    value = message.metadata_context.fields.get(CLEARANCE_KEY)
    return "none" if value is None else value.string_value.partition("/")[0]


class SeedingRedactor(CountingRedactor):
    def __init__(self, inner, custodian, held):
        super().__init__(inner)
        self.custodian = custodian
        self.held = held

    def claim_response(self, message):
        name = message.metadata_context.fields[CLEARANCE_KEY].string_value
        reservation = self.custodian._inflight.reserve(
            token_hash(name), clearance_tenant(message), self.held.header_value
        )
        self.custodian._inflight.commit(reservation, self.held.release_entry_id, self.held.entry, self.held.credential)
        return super().claim_response(message)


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
    def __init__(self, processor, workers, limit):
        super().__init__(processor, workers, limit)
        self.lock = threading.Lock()
        self.inside = Counter()
        self.reset()

    def reset(self):
        with self.lock:
            self.reached = Counter()
            self.aborted = {}
            self.peak_inside = Counter()

    def take(self):
        with self.lock:
            taken = {
                "reached": dict(self.reached),
                "aborted": {tenant: dict(counts) for tenant, counts in self.aborted.items()},
                "peak_inside": dict(self.peak_inside),
            }
            self.reached = Counter()
            self.aborted = {}
            self.peak_inside = Counter()
        return taken

    def busy(self):
        with self.lock:
            return sum(self.inside.values())

    def wait_idle(self):
        deadline = time.monotonic() + DRAIN_SECONDS
        while self.busy() and time.monotonic() < deadline:
            time.sleep(0.05)
        assert not self.busy()

    def check_response(self, message, context):
        tenant = clearance_tenant(message)
        with self.lock:
            self.reached[tenant] += 1
            self.inside[tenant] += 1
            self.peak_inside[tenant] = max(self.peak_inside[tenant], self.inside[tenant])
        try:
            return super().check_response(message, AbortRecorder(context, lambda label: self.abort(tenant, label)))
        finally:
            with self.lock:
                self.inside[tenant] -= 1

    def abort(self, tenant, label):
        with self.lock:
            self.aborted.setdefault(tenant, Counter())[label] += 1


def summarize_group(group, calls, details, admission):
    tenant = group["tenant"]
    labels = Counter(label for label, _elapsed in calls)
    latencies = [elapsed for label, elapsed in calls if label == "OK"]
    aborts = admission["aborted"].get(tenant, {})
    reached = admission["reached"].get(tenant, 0)
    return {
        "tenant": tenant,
        "clients": group["clients"],
        "shape": group["shape"],
        "result_bytes": group["size"],
        "sent": len(calls),
        "answered": labels["OK"],
        "refused_before_handler": labels["refused_before_handler"],
        "shed_by_handler": labels["shed_by_handler"],
        "other_resource_exhausted": labels["other_resource_exhausted"],
        "abandoned": sum(count for label, count in aborts.items() if label.startswith("CANCELLED")),
        "outcomes": dict(sorted(labels.items())),
        "resource_exhausted_details": details,
        "reached_handler": reached,
        "not_reached_handler": len(calls) - reached,
        "handler_aborts": aborts,
        "peak_inside_handler": admission["peak_inside"].get(tenant, 0),
        "p50_ms": percentile(latencies, 50),
        "p99_ms": percentile(latencies, 99),
        "max_ms": round(max(latencies), 2) if latencies else None,
    }


class Probe:
    def __init__(self):
        self.samples = []
        self.stopping = threading.Event()
        self.thread = threading.Thread(target=self.run, daemon=True)

    def run(self):
        while True:
            started = time.perf_counter_ns()
            if self.stopping.wait(PROBE_INTERVAL_SECONDS):
                return
            self.samples.append((time.perf_counter_ns() - started) / 1e6 - PROBE_INTERVAL_SECONDS * 1000)

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *exc):
        self.stopping.set()
        self.thread.join()


def percentile(values, rank):
    if not values:
        return None
    if len(values) == 1:
        return round(values[0], 2)
    return round(statistics.quantiles(values, n=100, method="inclusive")[rank - 1], 2)


def peak_rss_mib():
    peak = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    return round(peak / (1024 * 1024 if platform.system() == "Darwin" else 1024), 1)


def summarize(setting, measured, probe):
    latencies = [elapsed for verdict, elapsed in measured["outcomes"] if verdict == "OK"]
    counts = {}
    for verdict, _elapsed in measured["outcomes"]:
        counts[verdict] = counts.get(verdict, 0) + 1
    calls = len(measured["outcomes"])
    return {
        "shape": setting["shape"],
        "size": setting["label"],
        "result_bytes": setting["size"],
        "match": setting["match"],
        "concurrency": setting["concurrency"],
        "calls": calls,
        "outcomes": dict(sorted(counts.items())),
        "wall_s": round(measured["wall_s"], 2),
        "throughput_per_s": round(len(latencies) / measured["wall_s"], 1),
        "p50_ms": percentile(latencies, 50),
        "p99_ms": percentile(latencies, 99),
        "shed_rate": round(counts.get("RESOURCE_EXHAUSTED", 0) / calls, 3),
        "probe_lag_p50_ms": percentile(probe.samples, 50),
        "probe_lag_p99_ms": percentile(probe.samples, 99),
        "peak_rss_mib": peak_rss_mib(),
    }


def host():
    def sysctl(name):
        return subprocess.run(["sysctl", "-n", name], capture_output=True, text=True).stdout.strip() or None

    return {
        "machine": platform.machine(),
        "system": platform.system(),
        "release": platform.release(),
        "cpu": sysctl("machdep.cpu.brand_string"),
        "cpus": os.cpu_count(),
        "python": platform.python_version(),
        "grpcio": grpc.__version__,
        "protobuf": protobuf_version,
        "load_average_at_start": [round(value, 2) for value in os.getloadavg()],
    }


def seed(custodian, held, names):
    for name in names:
        reservation = custodian._inflight.reserve(token_hash(name), held.tenant, held.header_value)
        custodian._inflight.commit(reservation, held.release_entry_id, held.entry, held.credential)


def unseed(custodian, names):
    for name in names:
        custodian._inflight.take(token_hash(name))


def wait_drained(redactor):
    deadline = time.monotonic() + DRAIN_SECONDS
    while redactor.active and time.monotonic() < deadline:
        time.sleep(0.05)
    assert redactor.active == 0


def start_driver(target):
    context = multiprocessing.get_context("spawn")
    parent, child = context.Pipe()
    driver = context.Process(target=target, args=(child,), daemon=True)
    try:
        driver.start()
    except BaseException:
        parent.close()
        raise
    finally:
        child.close()
    return parent, driver


def receive(connection, driver, timeout):
    deadline = time.monotonic() + timeout
    while not connection.poll(DRIVER_POLL_SECONDS):
        if not driver.is_alive():
            raise AssertionError(f"the load driver exited with code {driver.exitcode} before it replied")
        if time.monotonic() > deadline:
            raise AssertionError(f"the load driver sent no result within {timeout} s")
    try:
        return connection.recv()
    except EOFError:
        driver.join(DRIVER_EXIT_SECONDS)
        raise AssertionError(f"the load driver exited with code {driver.exitcode} before it replied") from None


def stop_driver(connection, driver):
    if driver.is_alive():
        driver.kill()
    driver.join()
    connection.close()


def grid(socket_path):
    index = 0
    for shape in SHAPES:
        for label, size in SIZES.items():
            for match in (False, True):
                for concurrency in CONCURRENCY:
                    per_client = calls_per_client(concurrency)
                    yield {
                        "shape": shape,
                        "label": label,
                        "size": size,
                        "match": match,
                        "concurrency": concurrency,
                        "calls_per_client": per_client,
                        "socket": str(socket_path),
                        "clearances": [f"bench-{index}-{number}" for number in range(concurrency * per_client)],
                    }
                    index += 1


def fail_before_replying(connection):
    connection.recv()
    raise RuntimeError("the load driver failed before it replied")


def test_a_load_driver_that_dies_before_replying_fails_the_run():
    parent, driver = start_driver(fail_before_replying)
    try:
        parent.send({})
        started = time.monotonic()
        with pytest.raises(AssertionError, match="exited with code 1 before it replied"):
            receive(parent, driver, DRIVER_REPLY_SECONDS)
        assert time.monotonic() - started < DRIVER_REPLY_SECONDS
    finally:
        stop_driver(parent, driver)


@bench
@pytest.mark.parametrize("workers", [1, 2])
def test_redactor_load(make_custodian, issue, workdir, private, workers):
    custodian = make_custodian(inflight_max=4096, inflight_per_tenant=4096)
    request, token = issue()
    assert isinstance(custodian.release(token, request, "deploy", NOW + 1), Released)
    held = custodian._inflight.take(token_hash(token))
    redactor = CountingRedactor(RedactorProcessor(custodian, clock=lambda: NOW + 2))
    socket_path = workdir / "s" / "redactor.sock"
    server = response_server(redactor, socket_path, private("redactor-grpc"), gateway_uid=os.geteuid(), workers=workers)
    connection = driver = None
    settings = []
    try:
        server.start()
        recorded = host()
        started_rss = peak_rss_mib()
        with Probe() as idle:
            time.sleep(1)
        connection, driver = start_driver(drive)
        for setting in grid(socket_path):
            seed(custodian, held, setting["clearances"])
            with Probe() as probe:
                connection.send(setting)
                measured = receive(connection, driver, DRIVER_REPLY_SECONDS)
                wait_drained(redactor)
            unseed(custodian, setting["clearances"])
            settings.append(summarize(setting, measured, probe))
        connection.send(None)
        driver.join(DRIVER_EXIT_SECONDS)
        assert driver.exitcode == 0
    finally:
        if driver is not None:
            stop_driver(connection, driver)
        server.close()
    now = datetime.now(UTC)
    baseline = {
        "recorded_at": now.isoformat(timespec="seconds"),
        "host": recorded,
        "measured_at": (
            "a gRPC client in a separate process calling CheckResponse on the redactor socket through the relay, "
            "without agentgateway; RedactorProcessor over a real Custodian, in-flight map and docket sink thread"
        ),
        "workers": workers,
        "admission_limit": RESPONSE_MAX_CONCURRENT_RPCS,
        "grpc_threads": RESPONSE_GRPC_THREADS,
        "deadline_s": GATEWAY_TIMEOUT_SECONDS,
        "calls_per_client": {str(concurrency): calls_per_client(concurrency) for concurrency in CONCURRENCY},
        "probe": (
            f"wake lag past a {PROBE_INTERVAL_SECONDS * 1000:.0f} ms sleep by another thread in the redactor process, "
            "a proxy for how long the scan holds the GIL from the request processor that shares the process"
        ),
        "peak_rss": "the redactor process's high-water resident set size after the setting (ru_maxrss)",
        "peak_rss_before_grid_mib": started_rss,
        "idle_probe_lag_p50_ms": percentile(idle.samples, 50),
        "idle_probe_lag_p99_ms": percentile(idle.samples, 99),
        "settings": settings,
    }
    assert not [item for item in settings if any(key.startswith("WRONG") for key in item["outcomes"])]
    BENCHMARKS.mkdir(exist_ok=True)
    path = BENCHMARKS / f"redactor-load-{workers}-worker-{now:%Y-%m-%d}.local.json"
    path.write_text(json.dumps(baseline, indent=2) + "\n")


@bench
def test_a_noisy_tenant_beside_a_victim_over_grpc(make_custodian, issue, workdir, private, monkeypatch):
    custodian = make_custodian(inflight_max=INFLIGHT_LIMIT, inflight_per_tenant=INFLIGHT_LIMIT)
    request, token = issue()
    assert isinstance(custodian.release(token, request, "deploy", NOW + 1), Released)
    held = custodian._inflight.take(token_hash(token))
    admissions = []

    def admit(processor, workers, limit):
        admissions.append(TenantAdmission(processor, workers, limit))
        return admissions[0]

    monkeypatch.setattr(server_module, "ResponseAdmission", admit)
    redactor = SeedingRedactor(RedactorProcessor(custodian, clock=lambda: NOW + 2), custodian, held)
    socket_path = workdir / "s" / "redactor.sock"
    server = response_server(redactor, socket_path, private("redactor-grpc"), gateway_uid=os.geteuid(), workers=1)
    (admission,) = admissions
    connection = driver = None
    phases = {}
    try:
        server.start()
        recorded = host()
        connection, driver = start_driver(drive_tenants)
        for phase, seconds, groups in (
            ("solo", SOLO_SECONDS, [VICTIM]),
            ("contended", CONTENDED_SECONDS, [VICTIM, NOISY]),
        ):
            admission.take()
            connection.send({"socket": str(socket_path), "tag": phase, "seconds": seconds, "groups": groups})
            measured = receive(connection, driver, DRIVER_REPLY_SECONDS)
            wait_drained(redactor)
            admission.wait_idle()
            counted = admission.take()
            phases[phase] = {
                "seconds": seconds,
                "inflight_left": len(custodian._inflight._slots),
                "tenants": {
                    group["name"]: summarize_group(
                        group, measured["calls"][group["name"]], measured["details"][group["name"]], counted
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
        server.close()
    now = datetime.now(UTC)
    baseline = {
        "recorded_at": now.isoformat(timespec="seconds"),
        "host": recorded,
        "measured_at": (
            "two tenants calling CheckResponse on the redactor socket through the relay from one gRPC channel in a "
            "separate process, without agentgateway; RedactorProcessor over a real Custodian and docket sink thread; "
            "each call reserves and commits its in-flight entry inside the handler before the claim, work a real "
            "release does outside it, and every entry is a copy of one held release under the calling tenant's name; "
            f"both in-flight limits are raised to {INFLIGHT_LIMIT}, so the per-tenant in-flight bound never applies"
        ),
        "workers": 1,
        "admission_limit": RESPONSE_MAX_CONCURRENT_RPCS,
        "grpc_threads": RESPONSE_GRPC_THREADS,
        "deadline_s": GATEWAY_TIMEOUT_SECONDS,
        "victim_pause_s": VICTIM_PAUSE_SECONDS,
        "sent": "calls the client started in the phase",
        "answered": "calls that returned a pass or a mutated result",
        "refused_before_handler": (
            f"calls refused RESOURCE_EXHAUSTED with the detail {GRPC_CONCURRENCY_DETAIL!r}: the gRPC server's "
            "concurrent call limit, before the handler ran"
        ),
        "other_resource_exhausted": "calls refused RESOURCE_EXHAUSTED with any other detail",
        "shed_by_handler": f"calls refused RESOURCE_EXHAUSTED with the detail {RESPONSE_SHED_DETAIL!r}",
        "abandoned": "calls the handler aborted as CANCELLED because the caller had left while the call was queued",
        "not_reached_handler": "sent minus reached_handler",
        "handler_aborts": "calls the admission handler aborted, by status and detail",
        "peak_inside_handler": "most calls of the tenant inside the admission handler at once, queued or scanning",
        "phases": phases,
    }
    BENCHMARKS.mkdir(exist_ok=True)
    path = BENCHMARKS / f"redactor-two-tenant-grpc-{now:%Y-%m-%d}.local.json"
    path.write_text(json.dumps(baseline, indent=2) + "\n")
    assert not [
        tenant
        for phase in phases.values()
        for tenant in phase["tenants"].values()
        if any(key.startswith("WRONG") for key in tenant["outcomes"])
    ]
    assert not [
        tenant["tenant"]
        for phase in phases.values()
        for tenant in phase["tenants"].values()
        if tenant["other_resource_exhausted"] or tenant["not_reached_handler"] < tenant["refused_before_handler"]
    ]
    assert phases["contended"]["tenants"]["victim"]["refused_before_handler"] == 0


class Claimers:
    def __init__(self, custodian, held, count):
        self.custodian = custodian
        self.held = held
        self.claims = [0] * count
        self.errors = []
        self.stopping = threading.Event()
        self.threads = [threading.Thread(target=self.run, args=(index,), daemon=True) for index in range(count)]

    def run(self, index):
        name = f"claimer-{index}"
        try:
            while not self.stopping.wait(CLAIM_PAUSE_SECONDS):
                seed(self.custodian, self.held, [name])
                if self.custodian._inflight.take(token_hash(name)) is None:
                    raise AssertionError(f"{name} did not take its own entry")
                self.claims[index] += 1
        except BaseException as error:
            self.errors.append(error)

    def __enter__(self):
        for thread in self.threads:
            thread.start()
        deadline = time.monotonic() + CLAIMERS_START_SECONDS
        while not all(self.claims) and not self.errors:
            assert time.monotonic() < deadline, "claimers did not all claim before the deadline"
            time.sleep(CLAIM_PAUSE_SECONDS)
        self.warmup = sum(self.claims)
        return self

    def __exit__(self, *exc):
        self.measured = sum(self.claims) - self.warmup
        self.stopping.set()
        for thread in self.threads:
            thread.join()
        if self.errors:
            raise self.errors[0]


@bench
def test_release_latency_under_claim_contention(make_custodian, issue):
    custodian = make_custodian(rate_limit=RELEASES_PER_SETTING, inflight_max=4096, inflight_per_tenant=4096)
    request, token = issue()
    assert isinstance(custodian.release(token, request, "deploy", NOW + 1), Released)
    held = custodian._inflight.take(token_hash(token))
    recorded = host()
    settings = []
    for count in CLAIMERS:
        root = make_root(budget=RELEASES_PER_SETTING, task_id=f"claim-contention-{count}")
        issued = [issue(root, nonce=f"n-{number}") for number in range(RELEASES_PER_SETTING)]
        latencies = []
        with Claimers(custodian, held, count) as claimers:
            started = time.perf_counter()
            for request, token in issued:
                began = time.perf_counter_ns()
                released = custodian.release(token, request, "deploy", NOW + 1)
                latencies.append((time.perf_counter_ns() - began) / 1e6)
                assert isinstance(released, Released), released
                assert custodian._inflight.take(token_hash(token)) is not None
            wall = time.perf_counter() - started
        assert count == 0 or claimers.measured > 0
        settings.append(
            {
                "claimers": count,
                "releases": len(latencies),
                "release_p50_ms": percentile(latencies, 50),
                "release_p99_ms": percentile(latencies, 99),
                "release_max_ms": round(max(latencies), 2),
                "claims_per_s": round(claimers.measured / wall, 1),
            }
        )
    now = datetime.now(UTC)
    baseline = {
        "recorded_at": now.isoformat(timespec="seconds"),
        "host": recorded,
        "measured_at": (
            "Custodian.release called in process by one thread, without gRPC or agentgateway, over a real credential "
            "store, in-flight map and docket sink thread, while claimer threads each commit and take one in-flight "
            f"entry, then pause {CLAIM_PAUSE_SECONDS * 1000:.0f} ms; the redactor server runs at most "
            f"{RESPONSE_GRPC_THREADS} response checks at once"
        ),
        "release": "wall time of one Custodian.release that returned a credential",
        "claims_per_s": "in-flight entries committed and taken by all claimer threads per second of the setting",
        "settings": settings,
    }
    BENCHMARKS.mkdir(exist_ok=True)
    path = BENCHMARKS / f"release-under-claims-{now:%Y-%m-%d}.local.json"
    path.write_text(json.dumps(baseline, indent=2) + "\n")


class CountingDocket:
    def __init__(self, inner):
        self.inner = inner
        self.lock = threading.Lock()
        self.entries = Counter()

    def append(self, entry):
        record = self.inner.append(entry)
        with self.lock:
            self.entries[f"{entry.decision}:{entry.reason}"] += 1
        return record

    def count(self, label):
        with self.lock:
            return self.entries[label]


def unmatched_tokens(request, root, label, count):
    return [sign_clearance(clearance_for(request, root, op_id=f"{label}-{number}")) for number in range(count)]


class UnmatchedFlood:
    def __init__(self, send, tokens, clients, rate, arrival):
        self.send = send
        self.pools = [iter(tokens[index::clients]) for index in range(clients)]
        self.interval = clients / rate if rate else 0
        self.offset = self.interval / clients if arrival == "spread" else 0
        self.calls = [0] * clients
        self.errors = []
        self.stopping = threading.Event()
        self.threads = [threading.Thread(target=self.run, args=(index,), daemon=True) for index in range(clients)]

    def run(self, index):
        due = self.started + index * self.offset
        try:
            while not self.stopping.wait(max(0, due - time.perf_counter())):
                token = next(self.pools[index], None)
                if token is None:
                    raise AssertionError("the unmatched token pool ran out")
                self.send(token)
                self.calls[index] += 1
                due = max(due + self.interval, time.perf_counter())
        except BaseException as error:
            self.errors.append(error)

    def __enter__(self):
        self.started = time.perf_counter()
        for thread in self.threads:
            thread.start()
        try:
            deadline = time.monotonic() + CLAIMERS_START_SECONDS
            while self.threads and not all(self.calls) and not self.errors:
                assert time.monotonic() < deadline, "unmatched clients did not all call before the deadline"
                time.sleep(CLAIM_PAUSE_SECONDS)
        except BaseException:
            self.stop()
            raise
        return self

    def stop(self):
        self.stopping.set()
        for thread in self.threads:
            thread.join()
        self.wall = time.perf_counter() - self.started
        self.sent = sum(self.calls)

    def __exit__(self, *exc):
        self.stop()
        if self.errors:
            raise self.errors[0]


def claim_unmatched(custodian):
    def send(token):
        outcome = custodian.claim_response(token, UNMATCHED_RESULT_BYTES, NOW + 2)
        if not (isinstance(outcome, ResponseRefused) and outcome.reason == "response_unmatched"):
            raise AssertionError(f"unmatched call got {outcome!r}")

    return send


def check_unmatched(stub):
    result = make_result("text", UNMATCHED_RESULT_BYTES, False)

    def send(token):
        message = ext_mcp_pb2.McpResponse(method="tools/call", mcp_response=result)
        message.metadata_context.update({CLEARANCE_KEY: token})
        answer = stub(message, timeout=GATEWAY_TIMEOUT_SECONDS)
        if answer.WhichOneof("result") != "error" or answer.error.reason != "response_unmatched":
            raise AssertionError(f"unmatched call got {answer!r}")

    return send


def drive_unmatched(connection):
    while (setting := connection.recv()) is not None:
        with grpc.insecure_channel(f"unix:{setting['socket']}") as channel:
            stub = channel.unary_unary(
                CHECK_RESPONSE,
                request_serializer=ext_mcp_pb2.McpResponse.SerializeToString,
                response_deserializer=ext_mcp_pb2.McpResponseResult.FromString,
            )
            flood = UnmatchedFlood(
                check_unmatched(stub), setting["tokens"], setting["clients"], setting["rate"], setting["arrival"]
            )
            with flood:
                connection.send("started")
                connection.recv()
        connection.send({"sent": flood.sent, "wall": flood.wall})


@contextmanager
def in_process_flood(custodian, tokens, clients, rate, arrival):
    flood = UnmatchedFlood(claim_unmatched(custodian), tokens, clients, rate, arrival)
    measured = {}
    with flood:
        yield measured
    measured.update(sent=flood.sent, wall=flood.wall)


@contextmanager
def socket_flood(connection, driver, socket_path, tokens, clients, rate, arrival):
    connection.send(
        {"socket": str(socket_path), "tokens": tokens, "clients": clients, "rate": rate, "arrival": arrival}
    )
    assert receive(connection, driver, DRIVER_REPLY_SECONDS) == "started"
    measured = {}
    yield measured
    connection.send("stop")
    measured.update(receive(connection, driver, DRIVER_REPLY_SECONDS))


@bench
def test_release_latency_under_an_unmatched_flood(make_custodian, issue, open_docket, workdir, private):
    docket = CountingDocket(open_docket("custodian", "custodian-1", CUSTODIAN_KEY))
    custodian = make_custodian(
        docket=docket, rate_limit=RELEASES_PER_SETTING, inflight_max=INFLIGHT_LIMIT, inflight_per_tenant=INFLIGHT_LIMIT
    )
    flood_root = make_root(task_id="unmatched-flood")
    flood_request = make_request(flood_root)
    socket_path = workdir / "s" / "redactor.sock"
    server = response_server(
        RedactorProcessor(custodian, clock=lambda: NOW + 2),
        socket_path,
        private("redactor-grpc"),
        gateway_uid=os.geteuid(),
        workers=1,
    )
    connection = driver = None
    settings = []
    try:
        server.start()
        recorded = host()
        connection, driver = start_driver(drive_unmatched)
        for rate, transport, arrival, releases in FLOODS:
            clients = UNMATCHED_CLIENTS if rate else 0
            label = f"{rate}-{transport}-{arrival}-{'releases' if releases else 'alone'}"
            roots = [
                make_root(budget=RELEASES_PER_SETTING, task_id=f"unmatched-flood-{label}-{task}")
                for task in range(FLOOD_TASKS if releases else 0)
            ]
            issued = [issue(root, nonce=f"n-{number}") for root in roots for number in range(RELEASES_PER_SETTING)]
            tokens = unmatched_tokens(flood_request, flood_root, f"flood-{label}", rate * UNMATCHED_POOL_SECONDS)
            latencies = []
            recorded_before = docket.count("refuse:response_unmatched")
            flood = (
                socket_flood(connection, driver, socket_path, tokens, clients, rate, arrival)
                if transport == "socket"
                else in_process_flood(custodian, tokens, clients, rate, arrival)
            )
            with flood as measured:
                started = time.perf_counter()
                for request, token in issued:
                    began = time.perf_counter_ns()
                    released = custodian.release(token, request, "deploy", NOW + 1)
                    latencies.append((time.perf_counter_ns() - began) / 1e6)
                    assert isinstance(released, Released), released
                    assert custodian._inflight.take(token_hash(token)) is not None
                if not releases:
                    time.sleep(FLOOD_ALONE_SECONDS)
                wall = time.perf_counter() - started
            unmatched_recorded = docket.count("refuse:response_unmatched") - recorded_before
            sent = measured["sent"]
            assert rate == 0 or sent > 0
            settings.append(
                {
                    "unmatched_clients": clients,
                    "unmatched_rate_per_s": rate,
                    "transport": transport,
                    "arrival": arrival,
                    "releases": len(latencies),
                    "release_p50_ms": percentile(latencies, 50),
                    "release_p99_ms": percentile(latencies, 99),
                    "release_max_ms": round(max(latencies), 2) if latencies else None,
                    "wall_s": round(wall, 2),
                    "flood_s": round(measured["wall"], 2),
                    "unmatched_sent": sent,
                    "unmatched_recorded": unmatched_recorded,
                    "unmatched_sent_per_s": round(sent / measured["wall"], 1),
                    "unmatched_unrecorded_share": round(1 - unmatched_recorded / sent, 4) if sent else None,
                }
            )
        connection.send(None)
        driver.join(DRIVER_EXIT_SECONDS)
        assert driver.exitcode == 0
    finally:
        if driver is not None:
            stop_driver(connection, driver)
        server.close()
    now = datetime.now(UTC)
    baseline = {
        "recorded_at": now.isoformat(timespec="seconds"),
        "host": recorded,
        "measured_at": (
            "Custodian.release called in process by one thread, without agentgateway, over a real credential store, "
            "in-flight map and docket sink thread, while unmatched-result threads send distinct validly signed "
            "clearances that match no in-flight entry; the custodian records at most 4 of them at once and releases "
            "share its docket client"
        ),
        "transport": (
            "in_process: the unmatched threads call Custodian.claim_response in the custodian's process; socket: "
            "they call CheckResponse from a separate process on the redactor socket, through the relay and the "
            f"gRPC server, with a {UNMATCHED_RESULT_BYTES} byte result"
        ),
        "arrival": (
            "each unmatched thread sends one call per interval of unmatched_clients over the rate; together: all "
            "threads are scheduled to send at the same moment; spread: the threads are scheduled one after "
            "another, evenly across the interval; arrival times are not recorded"
        ),
        "releases": (
            f"{FLOOD_TASKS * RELEASES_PER_SETTING} back-to-back releases during the flood, or 0 where the flood ran "
            f"alone for {FLOOD_ALONE_SECONDS} s"
        ),
        "release": "wall time of one Custodian.release that returned a credential",
        "flood_s": "from the start of the unmatched threads until all had stopped; it covers the release loop",
        "unmatched_sent": "unmatched calls refused as response_unmatched, by all unmatched threads, in flood_s",
        "unmatched_recorded": "response_unmatched docket entries acknowledged by the time the flood had stopped",
        "unmatched_sent_per_s": "unmatched_sent over flood_s: the rate reached, where unmatched_rate_per_s is the aim",
        "unmatched_unrecorded_share": "one minus unmatched_recorded over unmatched_sent",
        "unmatched_record_limit": custodian_module.UNMATCHED_RECORD_LIMIT,
        "settings": settings,
    }
    BENCHMARKS.mkdir(exist_ok=True)
    path = BENCHMARKS / f"release-under-unmatched-flood-{now:%Y-%m-%d}.local.json"
    path.write_text(json.dumps(baseline, indent=2) + "\n")
