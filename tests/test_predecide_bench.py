import json
import logging
import math
import os
import re
import resource
import select
import shutil
import signal
import subprocess
import sys
import threading
import time
import urllib.request
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
from pathlib import Path

import pytest
import test_agentgateway_e2e
from agent_warrant.ledger import TaskLedger
from agent_warrant.resolver import PinnedResolver
from agent_warrant.trust import IssuerAllowance, IssuerTrustPolicy, TenantAllowance
from predecide_bench_janitor import started_at
from test_agentgateway_config import gateway_config
from test_agentgateway_e2e import CREDENTIAL_HEADERS, Gateway, free_ports
from test_custodian import (
    COSTS,
    CUSTODIAN_BINDINGS,
    CUSTODIAN_KEY,
    DECIDE_BINDINGS,
    DEPLOY_SECRET,
    GID,
    NOW,
    UID,
    WRITERS,
)
from test_decide import (
    AGENT_KEY,
    CUSTODIAN_ID,
    DECIDE_KEY,
    DECIDER_ID,
    ISSUER_ID,
    ISSUER_KEY,
    MAX_PROOF_AGE,
    POLICY,
    PRINCIPAL,
    SIGNER_CUSTODIAN_ID,
    TENANT,
    Suspension,
    make_root,
)
from test_docket import RunningSink
from test_redactor_gateway_load_bench import (
    NOISY,
    NOISY_TENANT,
    ROUTES,
    TENANT_BUDGET,
    VICTIM,
    VICTIM_P50_BAR,
    VICTIM_PAUSE_SECONDS,
    binary,
    ledger_path,
    private,
    state,
    workdir,
)
from test_redactor_load_bench import BENCHMARKS, CountingRedactor, host, percentile, receive, start_driver, stop_driver
from test_redactor_load_bench import make_result as make_document

from agent_bailiff.adapters.agentgateway import server as server_module
from agent_bailiff.adapters.agentgateway.calls import TOOLS_CALL
from agent_bailiff.adapters.agentgateway.config_check import GatewayExpectations, validate_gateway_config
from agent_bailiff.adapters.agentgateway.processors import (
    CustodianProcessor,
    DecideProcessor,
    RedactorProcessor,
    _clearance,
)
from agent_bailiff.adapters.agentgateway.server import (
    ProcessorServer,
    ResponseAdmission,
    request_handlers,
    response_server,
)
from agent_bailiff.client import Holder
from agent_bailiff.client.contract import prepare_call
from agent_bailiff.custodian import (
    BindingTable,
    ClaimsStore,
    CredentialBinding,
    CredentialStore,
    Custodian,
    CustodianConfig,
    LocalBackend,
)
from agent_bailiff.custodian import scan_workers as scan_workers_module
from agent_bailiff.custodian.config import DEFAULT_RESPONSE_WORKERS
from agent_bailiff.custodian.scan_workers import ScanWorker, ScanWorkers
from agent_bailiff.decide import Decider, DeciderConfig, PolicyRef, TargetBinding
from agent_bailiff.docket import DocketClient, DocketSink

FIXTURES = (binary, ledger_path, private, state, workdir)
GO_DIRECTORY = Path(__file__).resolve().parents[1] / "benchmarks" / "nativeload"
SESSION = datetime.now(UTC).strftime("%Y%m%dT%H%M%S")
RUNS = int(os.environ.get("AGENT_BAILIFF_PREDECIDE_RUNS", "10"))
SOLO_SECONDS = float(os.environ.get("AGENT_BAILIFF_PREDECIDE_SOLO_SECONDS", "15"))
CONTENDED_SECONDS = float(os.environ.get("AGENT_BAILIFF_PREDECIDE_CONTENDED_SECONDS", "45"))
DECIDE_WORKERS = int(os.environ.get("AGENT_BAILIFF_DIAG_DECIDE_WORKERS", str(server_module.DEFAULT_WORKERS)))
NOISY_CLIENTS = int(os.environ.get("AGENT_BAILIFF_PREDECIDE_NOISY_CLIENTS", str(NOISY["clients"])))
MIN_CALL_SECONDS = 0.05
MIN_VICTIM_RESULTS = 20
MIN_VICTIM_SUCCESS_RATE = 0.5
CHILD_REPLY_SECONDS = 300
GO_BUILD_SECONDS = 300
UPSTREAM_START_SECONDS = 30
PORT_LINE_BYTES = 64
LOAD_GRACE_SECONDS = 300
GATEWAY_START_ATTEMPTS = 5
GROUP_EXIT_SECONDS = 30
CHILD_STOP_SECONDS = 10
JANITOR = Path(__file__).resolve().parent / "predecide_bench_janitor.py"
MAX_PLAN_BYTES = 1024**3
DISK_RESERVE_BYTES = 1024**3
PLAN_BYTES_MARGIN = 1.1
FD_RESERVE = 64
FDS_PER_CLIENT = 2

bench = pytest.mark.skipif(
    os.environ.get("AGENT_BAILIFF_TEST_PREDECIDE_BENCH") != "1"
    or test_agentgateway_e2e.BINARY is None
    or shutil.which("go") is None,
    reason=(
        f"set AGENT_BAILIFF_TEST_PREDECIDE_BENCH=1, cache agentgateway {test_agentgateway_e2e.VERSION}"
        " and install Go to run this bench"
    ),
)


def trust():
    allowance = IssuerAllowance(
        tenants={tenant: TenantAllowance(principals={PRINCIPAL}) for tenant in (TENANT, NOISY_TENANT)},
        max_budget=TENANT_BUDGET,
        max_depth=4,
    )
    return IssuerTrustPolicy({ISSUER_ID: allowance})


DECIDER_BINDINGS = (
    *DECIDE_BINDINGS,
    TargetBinding(NOISY_TENANT, "deploy.service", "env/staging/*", "deploy-api", "deploy.example", CUSTODIAN_ID),
)
BINDINGS_FOR_CUSTODIAN = (
    *CUSTODIAN_BINDINGS,
    CredentialBinding(
        NOISY_TENANT, "deploy.service", "env/staging/*", "deploy-api", "deploy.example", "Authorization", False
    ),
)


def ticket_of(message):
    return json.loads(message.mcp_request)["arguments"]["ticket"]


class SubmitClock:
    local = threading.local()


class SubmitStampingExecutor(ThreadPoolExecutor):
    def submit(self, fn, /, *args, **kwargs):
        submitted = time.time_ns()

        depth = self._work_queue.qsize()

        def run():
            SubmitClock.local.submitted = submitted
            SubmitClock.local.depth = depth
            try:
                return fn(*args, **kwargs)
            finally:
                SubmitClock.local.submitted = None

        return super().submit(run)


class StampingDecide:
    def __init__(self, inner):
        self.inner = inner
        self.lock = threading.Lock()
        self.marks = {}

    def check_request(self, message):
        if message.method == TOOLS_CALL:
            entered = time.time_ns()
            with self.lock:
                mark = {
                    "decide_submit": getattr(SubmitClock.local, "submitted", None),
                    "decide_depth": getattr(SubmitClock.local, "depth", None),
                    "decide_in": entered,
                }
                self.marks[ticket_of(message)] = mark
            result = self.inner.check_request(message)
            mark["decide_out"] = time.time_ns()
            return result
        return self.inner.check_request(message)

    def take(self):
        with self.lock:
            marks, self.marks = self.marks, {}
        return marks


class ProcessGroup:
    def __init__(self, workdir):
        self.workdir = workdir
        self.children = []
        self.closed = False
        self.terminating = False
        self.janitor = subprocess.Popen(
            [sys.executable, "-I", str(JANITOR), str(workdir)],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            process_group=0,
        )
        try:
            self.pgid = self.read_group()
        except BaseException:
            self.janitor.kill()
            self.janitor.wait()
            raise
        self.previous = signal.signal(signal.SIGTERM, self.terminated) or signal.SIG_DFL

    def read_group(self):
        stdout = self.janitor.stdout.fileno()
        readable, _, _ = select.select([stdout], [], [], GROUP_EXIT_SECONDS)
        assert readable, f"the group janitor printed no group id within {GROUP_EXIT_SECONDS} s"
        return int(self.janitor.stdout.readline())

    def track(self, process):
        self.children.append(process)

    def record_workers(self, workers):
        self.janitor.stdin.write("".join(f"worker {pid} {started}\n" for pid, started in workers).encode())
        self.janitor.stdin.flush()

    def terminated(self, signum, frame):
        if self.terminating:
            return
        self.terminating = True
        try:
            self.stop_children()
            shutil.rmtree(self.workdir)
            self.close()
        finally:
            self.chain(signum, frame)

    def stop_children(self):
        alive = [child for child in self.children if child.is_alive()]
        for child in alive:
            child.terminate()
        deadline = time.monotonic() + CHILD_STOP_SECONDS
        for child in alive:
            child.join(max(deadline - time.monotonic(), 0))
            if child.is_alive():
                child.kill()
                child.join()

    def chain(self, signum, frame):
        try:
            if callable(self.previous):
                self.previous(signum, frame)
        finally:
            signal.signal(signum, signal.SIG_DFL)
            os.kill(os.getpid(), signum)

    def close(self):
        if self.closed:
            return
        self.closed = True
        signal.signal(signal.SIGTERM, self.previous)
        self.janitor.stdin.write(b"done\n")
        self.janitor.stdin.close()
        self.janitor.wait(GROUP_EXIT_SECONDS)
        self.janitor.stdout.close()


def terminate_child(signum, frame):
    sys.exit(128 + signum)


class RecordedScanWorker(ScanWorker):
    def __init__(self, command):
        super().__init__(command)
        try:
            self.started = started_at(self._process.pid)
            if not self.started:
                raise AssertionError(f"no start time for scan worker {self._process.pid}")
        except BaseException:
            self.discard()
            raise


class Stamps:
    def __init__(self):
        self.lock = threading.Lock()
        self.by_clearance = {}
        self.entered = 0
        self.shed = 0
        self.abandoned = 0
        self.inside = 0
        self.peak_inside = 0
        self.codes = Counter()

    def mark(self, clearance, **fields):
        if clearance is None:
            return
        with self.lock:
            self.by_clearance.setdefault(clearance, {}).update(fields)

    def take(self):
        with self.lock:
            stamps, self.by_clearance = self.by_clearance, {}
            counters = {
                "entered": self.entered,
                "shed": self.shed,
                "abandoned": self.abandoned,
                "peak_inside": self.peak_inside,
                "codes": dict(self.codes),
            }
            self.entered = self.shed = self.abandoned = self.peak_inside = 0
            self.codes = Counter()
        marks = {}
        for stamp in stamps.values():
            ticket = stamp.pop("ticket", None)
            if ticket is not None:
                marks[ticket] = stamp
        return marks, counters


STAMPS = Stamps()


class CountingHandler(logging.Handler):
    def __init__(self):
        super().__init__(logging.WARNING)
        self.counts = Counter()
        self.examples = {}

    def emit(self, record):
        try:
            text = record.getMessage()
        except Exception:
            text = str(record.msg)
        key = f"{record.levelname} {record.name}: {record.msg}"
        if "refused a release" in str(record.msg) and record.args:
            key += f" [{record.args[0]}]"
        self.counts[key] += 1
        self.examples.setdefault(key, text[:200])

    def take(self):
        counts, examples = dict(self.counts), dict(self.examples)
        self.counts = Counter()
        return {"counts": counts, "examples": examples}


LOG_COUNTS = CountingHandler()


class StampingCustodianRequests:
    def __init__(self, inner):
        self.inner = inner

    def check_request(self, message):
        if message.method != TOOLS_CALL:
            return self.inner.check_request(message)
        clearance = _clearance(message)
        STAMPS.mark(clearance, ticket=ticket_of(message), cust_in=time.time_ns())
        result = self.inner.check_request(message)
        STAMPS.mark(clearance, cust_out=time.time_ns())
        return result


class StampingAdmission(ResponseAdmission):
    def check_response(self, message, context):
        clearance = _clearance(message)
        STAMPS.mark(clearance, resp_in=time.time_ns())
        with STAMPS.lock:
            STAMPS.entered += 1
            STAMPS.inside += 1
            STAMPS.peak_inside = max(STAMPS.peak_inside, STAMPS.inside)
        try:
            result = super().check_response(message, context)
            STAMPS.mark(clearance, resp_status="ok")
            return result
        except BaseException as error:
            code = getattr(context, "code", lambda: None)()
            STAMPS.mark(clearance, resp_status=f"{type(error).__name__}:{code}")
            with STAMPS.lock:
                STAMPS.codes[str(code)] += 1
                if code == server_module.grpc.StatusCode.RESOURCE_EXHAUSTED:
                    STAMPS.shed += 1
                elif code == server_module.grpc.StatusCode.CANCELLED:
                    STAMPS.abandoned += 1
            raise
        finally:
            STAMPS.mark(clearance, resp_out=time.time_ns())
            with STAMPS.lock:
                STAMPS.inside -= 1


class StampingRedactor(CountingRedactor):
    def claim_response(self, message):
        claim = self.inner.claim_response(message)
        STAMPS.mark(_clearance(message), claim_out=time.time_ns())
        return claim

    def scan_response(self, claimed, message):
        clearance = _clearance(message)
        STAMPS.mark(clearance, scan_in=time.time_ns())
        try:
            return super().scan_response(claimed, message)
        finally:
            STAMPS.mark(clearance, scan_out=time.time_ns())


def scan_worker_records(scan_workers):
    with scan_workers._lock:
        return sorted((worker._process.pid, worker.started) for worker in scan_workers._tracked)


def serve_sink(connection):
    setup = connection.recv()
    os.setpgid(0, setup["pgid"])
    running = RunningSink(
        DocketSink(setup["workdir"] / "docket.log", setup["workdir"] / "s" / "docket.sock", WRITERS, {UID})
    )
    connection.send("ready")
    try:
        connection.recv()
    finally:
        running.stop()


def serve_decide(connection):
    setup = connection.recv()
    os.setpgid(0, setup["pgid"])
    server_module.ThreadPoolExecutor = SubmitStampingExecutor
    ledger = TaskLedger.open(setup["ledger"], shared_group=GID)
    state_dir = setup["workdir"] / "decide-child-state"
    state_dir.mkdir(mode=0o700)
    docket = DocketClient(
        setup["workdir"] / "s" / "docket.sock", "decide", "decide-1", DECIDE_KEY, sink_uid=UID, state_dir=state_dir
    )
    decider = Decider(
        config=DeciderConfig(
            DECIDER_ID,
            "decide-1",
            frozenset({CUSTODIAN_ID, SIGNER_CUSTODIAN_ID}),
            MAX_PROOF_AGE,
            DECIDER_BINDINGS,
            "decide",
            scope_v1_cutoff=0,
        ),
        ledger=ledger,
        resolver=PinnedResolver({ISSUER_ID: ISSUER_KEY.public_key()}),
        trust_policy=trust(),
        policy=PolicyRef.from_dict("default", "1", POLICY),
        suspension=Suspension(),
        docket=docket,
        signing_key=DECIDE_KEY,
        costs=COSTS,
    )
    stamping = StampingDecide(DecideProcessor(decider, ROUTES, clock=lambda: NOW))
    server = ProcessorServer(
        request_handlers(stamping),
        setup["socket"],
        setup["grpc"],
        gateway_uid=os.geteuid(),
        workers=setup["decide_workers"],
    )
    server.start()
    connection.send("ready")
    try:
        while connection.recv() is not None:
            connection.send({"marks": stamping.take(), "rss_kib": resource.getrusage(resource.RUSAGE_SELF).ru_maxrss})
    finally:
        server.close()
        docket.close()
        ledger.close()


def serve_custodian(connection):
    signal.signal(signal.SIGTERM, terminate_child)
    setup = connection.recv()
    os.setpgid(0, setup["pgid"])
    logging.getLogger().addHandler(LOG_COUNTS)
    logging.getLogger().setLevel(logging.WARNING)
    server_module.ResponseAdmission = StampingAdmission
    response_limit = os.environ.get("AGENT_BAILIFF_DIAG_RESPONSE_LIMIT")
    if response_limit:
        server_module.RESPONSE_MAX_CONCURRENT_RPCS = int(response_limit)
        server_module.RESPONSE_GRPC_THREADS = 2 * int(response_limit)
    scan_workers_module.ScanWorker = RecordedScanWorker
    state_dir = setup["state"]
    docket_state = setup["workdir"] / "custodian-child-state"
    docket_state.mkdir(mode=0o700)
    store = CredentialStore.open(state_dir / "credentials.db", LocalBackend.load(state_dir / "kek"))
    claims = ClaimsStore.open(state_dir / "claims.db")
    ledger = TaskLedger.open_read_only(setup["ledger"], UID, GID)
    docket = DocketClient(
        setup["workdir"] / "s" / "docket.sock",
        "custodian",
        "custodian-1",
        CUSTODIAN_KEY,
        sink_uid=UID,
        state_dir=docket_state,
    )
    scan_workers = ScanWorkers(setup["response_workers"])
    scan_workers.start()
    custodian = Custodian(
        config=CustodianConfig(
            custodian_id=CUSTODIAN_ID,
            decider_id=DECIDER_ID,
            decide_keys={"decide-1": DECIDE_KEY.public_key()},
            docket_writer="custodian",
            max_proof_age=MAX_PROOF_AGE,
            max_clearance_lifetime=MAX_PROOF_AGE,
            skew_seconds=5,
            rate_limit=TENANT_BUDGET,
            rate_window=60,
        ),
        bindings=BindingTable(BINDINGS_FOR_CUSTODIAN),
        store=store,
        claims=claims,
        ledger=ledger,
        resolver=PinnedResolver({ISSUER_ID: ISSUER_KEY.public_key()}),
        trust_policy=trust(),
        docket=docket,
        suspension=Suspension(),
        result_strings=scan_workers,
    )
    redactor = StampingRedactor(RedactorProcessor(custodian, clock=lambda: NOW + 2))
    servers = [
        ProcessorServer(
            request_handlers(
                StampingCustodianRequests(
                    CustodianProcessor(custodian, ROUTES, CREDENTIAL_HEADERS, clock=lambda: NOW + 1)
                )
            ),
            setup["custodian_socket"],
            setup["custodian_grpc"],
            gateway_uid=os.geteuid(),
        ),
        response_server(
            redactor,
            setup["redactor_socket"],
            setup["redactor_grpc"],
            gateway_uid=os.geteuid(),
            workers=setup["response_workers"],
        ),
    ]
    try:
        for server in servers:
            server.start()
        connection.send({"scan_workers": scan_worker_records(scan_workers)})
        while connection.recv() is not None:
            deadline = time.monotonic() + setup["drain_seconds"]
            while redactor.active and time.monotonic() < deadline:
                time.sleep(0.05)
            cust_marks, handler = STAMPS.take()
            connection.send(
                {
                    "marks": cust_marks,
                    "handler": handler,
                    "log": LOG_COUNTS.take(),
                    "rss_kib": resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,
                    "scans_active": redactor.active,
                    "inflight": len(custodian._inflight._slots),
                    "scan_workers": scan_worker_records(scan_workers),
                }
            )
    finally:
        for server in servers:
            server.close()
        scan_workers.close()
        docket.close()
        ledger.close()
        claims.close()
        store.close()


def build_native(directory):
    target = directory / "nativeload"
    subprocess.run(
        ["go", "build", "-o", str(target), "."],
        cwd=GO_DIRECTORY,
        env={**os.environ, "GOTOOLCHAIN": "local", "GOFLAGS": "-mod=readonly"},
        check=True,
        timeout=GO_BUILD_SECONDS,
    )
    return target


def go_version():
    return subprocess.run(["go", "version"], capture_output=True, text=True, check=True).stdout.strip()


class NativeUpstream:
    def __init__(self, native, directory, pgid):
        paths = {}
        for group in (VICTIM, NOISY):
            paths[group["name"]] = directory / f"{group['name']}.json"
            paths[group["name"]].write_bytes(make_document(group["shape"], group["size"], False))
        self.process = subprocess.Popen(
            [native, "upstream", "-victim", paths["victim"], "-noisy", paths["noisy"]],
            stdout=subprocess.PIPE,
            process_group=pgid,
        )
        try:
            self.port = self.read_port()
        except BaseException:
            self.stop()
            raise
        self.url = f"http://127.0.0.1:{self.port}/mcp"

    def read_port(self):
        deadline = time.monotonic() + UPSTREAM_START_SECONDS
        stdout = self.process.stdout.fileno()
        line = b""
        while b"\n" not in line:
            assert len(line) < PORT_LINE_BYTES, f"the native upstream printed no port line: {line[:80]!r}"
            readable, _, _ = select.select([stdout], [], [], max(deadline - time.monotonic(), 0))
            assert readable, f"the native upstream printed no port line within {UPSTREAM_START_SECONDS} s: {line!r}"
            chunk = os.read(stdout, PORT_LINE_BYTES - len(line))
            assert chunk, f"the native upstream exited with no port line: {line!r}"
            line += chunk
        first = line.split(b"\n", 1)[0]
        assert first.startswith(b"PORT "), first
        return int(first.split()[1])

    def take(self):
        with urllib.request.urlopen(f"http://127.0.0.1:{self.port}/_take", timeout=UPSTREAM_START_SECONDS) as response:
            return json.loads(response.read())["executions"]

    def stop(self):
        self.process.kill()
        self.process.wait()
        self.process.stdout.close()


def bench_gateway(sockets, upstream_url):
    config = gateway_config(
        sockets["decide"], sockets["custodian"], upstream_url, sorted(CREDENTIAL_HEADERS), sockets["redactor"]
    )
    expected = GatewayExpectations(
        sockets["decide"], sockets["custodian"], sockets["redactor"], ROUTES.services, frozenset({"Authorization"})
    )
    return config, expected


def start_gateway(binary, config, expected, directory, pgid):
    for attempt in range(1, GATEWAY_START_ATTEMPTS + 1):
        admin, stats, readiness, config["mcp"]["port"] = free_ports(4)
        config["config"] = {
            "adminAddr": f"127.0.0.1:{admin}",
            "statsAddr": f"127.0.0.1:{stats}",
            "readinessAddr": f"127.0.0.1:{readiness}",
        }
        assert validate_gateway_config(config, expected) == ()
        try:
            return Gateway(binary, config, directory, process_group=pgid)
        except AssertionError as error:
            if "Address already in use" not in str(error) or attempt == GATEWAY_START_ATTEMPTS:
                raise


def requests_per_client(group, seconds):
    shortest_call = group["pause"] if group["pause"] > 0 else MIN_CALL_SECONDS
    return math.ceil(seconds / shortest_call) + 1


def client_holder(group, name):
    root = make_root(budget=TENANT_BUDGET, task_id=name, tenant_id=group["tenant"])
    return Holder(root.encode(), (), AGENT_KEY, DECIDER_ID)


def request_line(holder, name, number):
    ticket = f"{name}-{number}"
    prepared = prepare_call(
        holder,
        ROUTES,
        "deploy",
        "create_ticket",
        {"ticket": ticket},
        request_id=number + 1,
        now=NOW,
        token_bytes=os.urandom,
    )
    request = {"ticket": ticket, "headers": dict(prepared.headers), "body": prepared.body.decode()}
    return json.dumps(request) + "\n"


def write_client_requests(path, group, name, count):
    holder = client_holder(group, name)
    with path.open("w") as requests:
        for number in range(count):
            requests.write(request_line(holder, name, number))


def free_disk(directory):
    return shutil.disk_usage(directory).free


def descriptor_limit():
    return resource.getrlimit(resource.RLIMIT_NOFILE)[1]


def check_plan_fits(directory, seconds, groups):
    line_bytes = len(request_line(client_holder(groups[0], "sample"), "sample", 0).encode())
    clients = sum(group["clients"] for group in groups)
    requests = sum(group["clients"] * requests_per_client(group, seconds) for group in groups)
    plan_bytes = math.ceil(requests * line_bytes * PLAN_BYTES_MARGIN)
    assert plan_bytes <= MAX_PLAN_BYTES, (
        f"the request plans would take {plan_bytes} bytes for {clients} clients over {seconds} s,"
        f" over the {MAX_PLAN_BYTES} byte cap: lower the clients or the seconds"
    )
    free = free_disk(directory)
    assert plan_bytes + DISK_RESERVE_BYTES <= free, (
        f"the request plans need {plan_bytes} bytes and {DISK_RESERVE_BYTES} must stay free, but {free} are free"
    )
    limit = descriptor_limit()
    needed = FDS_PER_CLIENT * clients + FD_RESERVE
    assert limit == resource.RLIM_INFINITY or needed <= limit, (
        f"{clients} clients need {needed} descriptors but the hard limit is {limit}"
    )


def write_plan(directory, url, tag, seconds, groups):
    check_plan_fits(directory, seconds, groups)
    plan = {"url": url, "seconds": seconds, "groups": []}
    for group in groups:
        count = requests_per_client(group, seconds)
        paths = []
        for index in range(group["clients"]):
            name = f"{group['name']}-{tag}-{index}"
            path = directory / f"{name}.jsonl"
            write_client_requests(path, group, name, count)
            paths.append(str(path))
        plan["groups"].append({"name": group["name"], "pause_s": group["pause"], "clients": paths})
    plan_path = directory / "plan.json"
    plan_path.write_text(json.dumps(plan))
    return plan_path


def run_native(native, directory, url, tag, seconds, groups, pgid):
    plan_directory = directory / f"plan-{tag}"
    plan_directory.mkdir(mode=0o700)
    out_path = directory / f"out-{tag}.json"
    plan_path = write_plan(plan_directory, url, tag, seconds, groups)
    subprocess.run(
        [native, "load", "-plan", plan_path, "-out", out_path],
        check=True,
        timeout=seconds + LOAD_GRACE_SECONDS,
        process_group=pgid,
    )
    out = json.loads(out_path.read_text())
    shutil.rmtree(plan_directory)
    out_path.unlink()
    assert not out["failures"], out["failures"]
    return out


STAGE_SPANS = (
    ("client_write_to_decide_in", "client_write", "decide_in"),
    ("decide_queue", "decide_submit", "decide_in"),
    ("decide", "decide_in", "decide_out"),
    ("decide_out_to_custodian_in", "decide_out", "cust_in"),
    ("custodian_request", "cust_in", "cust_out"),
    ("custodian_out_to_response_in", "cust_out", "resp_in"),
    ("claim", "resp_in", "claim_out"),
    ("scan_slot_wait", "claim_out", "scan_in"),
    ("scan", "scan_in", "scan_out"),
    ("scan_out_to_handler_out", "scan_out", "resp_out"),
    ("handler_out_to_client_end", "resp_out", "client_end"),
    ("decide_out_to_client_end", "decide_out", "client_end"),
    ("client_write_to_client_end", "client_write", "client_end"),
)


def span_ms(start, end):
    return None if start is None or end is None else (end - start) / 1e6


def summarize_group(group, out, marks):
    calls = out["calls"][group["name"]]
    answered = [ticket for ticket, label, _elapsed in calls if label == "result"]
    end_to_end = [elapsed for _ticket, label, elapsed in calls if label == "result"]
    every_attempt = [elapsed for _ticket, _label, elapsed in calls]
    to_submit = [
        value
        for value in (
            span_ms(out["client"][ticket][1], marks.get(ticket, {}).get("decide_submit")) for ticket in answered
        )
        if value is not None
    ]
    to_handler = [
        value
        for value in (span_ms(out["client"][ticket][1], marks.get(ticket, {}).get("decide_in")) for ticket in answered)
        if value is not None
    ]
    outcomes = Counter(label for _ticket, label, _elapsed in calls)
    stages = {}
    for name, first, last in STAGE_SPANS:
        values = []
        for ticket in answered:
            stamp = dict(marks.get(ticket, {}))
            stamp["client_write"] = out["client"][ticket][1]
            stamp["client_end"] = out["client"][ticket][2]
            value = span_ms(stamp.get(first), stamp.get(last))
            if value is not None:
                values.append(value)
        stages[name] = {"n": len(values), "p50": percentile(values, 50), "p99": percentile(values, 99)}
    depths = [
        marks[ticket]["decide_depth"]
        for ticket in marks
        if ticket.startswith(group["name"]) and marks[ticket].get("decide_depth") is not None
    ]
    by_label = {}
    for _ticket, label, elapsed in calls:
        by_label.setdefault(label, []).append(elapsed)
    label_elapsed = {
        label: {"n": len(values), "p50": percentile(values, 50), "p99": percentile(values, 99)}
        for label, values in by_label.items()
    }
    attribution = Counter()
    for ticket, label, _elapsed in calls:
        if label == "result":
            continue
        stamp = marks.get(ticket, {})
        if "decide_in" not in stamp:
            where = "never_reached_decide"
        elif "cust_in" not in stamp:
            where = "decide_refused_or_not_reached_custodian"
        elif "resp_in" not in stamp:
            where = "reached_custodian_not_response_handler"
        else:
            where = (
                "response_handler:"
                + str(stamp.get("resp_status"))
                + (":scanned" if "scan_in" in stamp else ":not_scanned")
            )
        attribution[f"{label} | {where}"] += 1
    return {
        "stages_ms": stages,
        "label_elapsed_ms": label_elapsed,
        "decide_queue_depth_at_submit_p50": percentile(depths, 50),
        "decide_queue_depth_at_submit_p99": percentile(depths, 99),
        "non_result_attribution": dict(sorted(attribution.items())),
        "calls": len(calls),
        "results": len(answered),
        "success_rate": round(len(answered) / len(calls), 4) if calls else None,
        "outcomes": dict(sorted(outcomes.items())),
        "end_to_end_p50_ms": percentile(end_to_end, 50),
        "end_to_end_p99_ms": percentile(end_to_end, 99),
        "all_attempts_p50_ms": percentile(every_attempt, 50),
        "all_attempts_p99_ms": percentile(every_attempt, 99),
        "write_to_decide_submit_p50_ms": percentile(to_submit, 50),
        "write_to_decide_submit_p99_ms": percentile(to_submit, 99),
        "write_to_decide_submit_calls": len(to_submit),
        "write_to_decide_handler_p50_ms": percentile(to_handler, 50),
        "write_to_decide_handler_p99_ms": percentile(to_handler, 99),
        "clients_out_of_requests": out["exhausted"].get(group["name"], 0),
    }


def unmet_gates(phases):
    unmet = []
    for name, phase in phases.items():
        if phase["duplicate_executions"]:
            unmet.append(f"{name}: {phase['duplicate_executions']} duplicate upstream executions")
        for tenant, summary in sorted(phase["tenants"].items()):
            if summary["clients_out_of_requests"]:
                unmet.append(f"{name}: {tenant}: {summary['clients_out_of_requests']} clients ran out of requests")
        victim = phase["tenants"]["victim"]
        if victim["results"] < MIN_VICTIM_RESULTS:
            unmet.append(f"{name}: victim: {victim['results']} results, fewer than {MIN_VICTIM_RESULTS}")
        if victim["success_rate"] is None or victim["success_rate"] < MIN_VICTIM_SUCCESS_RATE:
            unmet.append(f"{name}: victim: success rate {victim['success_rate']} below {MIN_VICTIM_SUCCESS_RATE}")
    return unmet


def ratio(contended, solo):
    return None if contended is None or not solo else round(contended / solo, 1)


def pooled(records, phase, field):
    values = [record["phases"][phase]["tenants"]["victim"][field] for record in records]
    return [value for value in values if value is not None]


def summarize_session(records):
    table = {}
    for phase in ("solo", "contended"):
        table[phase] = {}
        for field in (
            "success_rate",
            "end_to_end_p50_ms",
            "end_to_end_p99_ms",
            "all_attempts_p50_ms",
            "all_attempts_p99_ms",
            "write_to_decide_submit_p50_ms",
            "write_to_decide_submit_p99_ms",
        ):
            values = pooled(records, phase, field)
            table[phase][field] = {
                "runs": len(values),
                "median": percentile(values, 50) if len(values) > 1 else (values[0] if values else None),
                "min": min(values) if values else None,
                "max": max(values) if values else None,
            }
    solo_p50 = table["solo"]["end_to_end_p50_ms"]["median"]
    noisy_p50 = table["contended"]["end_to_end_p50_ms"]["median"]
    table["victim_p50_times_solo"] = ratio(noisy_p50, solo_p50)
    table["victim_p50_bar_times_solo"] = VICTIM_P50_BAR
    table["victim_p50_within_bar"] = (
        None if table["victim_p50_times_solo"] is None else (table["victim_p50_times_solo"] <= VICTIM_P50_BAR)
    )
    table["victim_calls_without_result_per_run"] = [
        record["phases"]["contended"]["tenants"]["victim"]["calls"]
        - record["phases"]["contended"]["tenants"]["victim"]["results"]
        for record in records
    ]
    return table


def write_session_summary():
    records = [
        json.loads(path.read_text()) for path in sorted(BENCHMARKS.glob(f"predecide-bench-{SESSION}-run-*.local.json"))
    ]
    summary = {"session": SESSION, "runs": len(records), "table": summarize_session(records)}
    (BENCHMARKS / f"predecide-bench-{SESSION}-summary.local.json").write_text(json.dumps(summary, indent=2) + "\n")


@pytest.fixture(scope="session")
def native(tmp_path_factory):
    return build_native(tmp_path_factory.mktemp("nativeload"))


@pytest.fixture
def group(workdir):
    running = ProcessGroup(workdir)
    yield running
    running.close()


@bench
@pytest.mark.parametrize("run", range(1, RUNS + 1))
def test_a_victim_beside_a_noisy_tenant_with_decide_and_custodian_in_their_own_processes(
    binary, native, workdir, private, state, ledger_path, group, run
):
    TaskLedger.create(ledger_path, shared_group=GID).close()
    store = CredentialStore.open(state / "credentials.db", LocalBackend.load(state / "kek"))
    store.put(NOISY_TENANT, "deploy-api", "deploy.example", DEPLOY_SECRET)
    store.close()
    sockets = {name: workdir / name[0] / f"{name}.sock" for name in ("decide", "custodian", "redactor")}
    grpc_directories = {name: private(f"{name}-grpc") for name in ("decide", "custodian", "redactor")}
    sink = sink_process = decide = custodian = decide_process = custodian_process = upstream = gateway = None
    phases = {}
    try:
        sink, sink_process = start_driver(serve_sink)
        group.track(sink_process)
        sink.send({"workdir": workdir, "pgid": group.pgid})
        assert receive(sink, sink_process, CHILD_REPLY_SECONDS) == "ready"
        decide, decide_process = start_driver(serve_decide)
        group.track(decide_process)
        decide.send(
            {
                "ledger": ledger_path,
                "workdir": workdir,
                "socket": sockets["decide"],
                "grpc": grpc_directories["decide"],
                "decide_workers": DECIDE_WORKERS,
                "pgid": group.pgid,
            }
        )
        assert receive(decide, decide_process, CHILD_REPLY_SECONDS) == "ready"
        custodian, custodian_process = start_driver(serve_custodian)
        group.track(custodian_process)
        custodian.send(
            {
                "ledger": ledger_path,
                "workdir": workdir,
                "pgid": group.pgid,
                "state": state,
                "custodian_socket": sockets["custodian"],
                "custodian_grpc": grpc_directories["custodian"],
                "redactor_socket": sockets["redactor"],
                "redactor_grpc": grpc_directories["redactor"],
                "response_workers": DEFAULT_RESPONSE_WORKERS,
                "drain_seconds": 60,
            }
        )
        group.record_workers(receive(custodian, custodian_process, CHILD_REPLY_SECONDS)["scan_workers"])
        recorded = host()
        upstream = NativeUpstream(native, workdir, group.pgid)
        config, expected = bench_gateway(sockets, upstream.url)
        gateway = start_gateway(binary, config, expected, workdir, group.pgid)
        url = f"http://127.0.0.1:{gateway.port}/mcp"
        victim = dict(VICTIM, pause=VICTIM_PAUSE_SECONDS)
        noisy = dict(NOISY, pause=0, clients=NOISY_CLIENTS)
        for phase, seconds, groups in (
            ("solo", SOLO_SECONDS, [victim]),
            ("contended", CONTENDED_SECONDS, [victim, noisy]),
        ):
            decide.send("take")
            receive(decide, decide_process, CHILD_REPLY_SECONDS)
            custodian.send("drain")
            receive(custodian, custodian_process, CHILD_REPLY_SECONDS)
            load_before = os.getloadavg()
            out = run_native(native, workdir, url, f"{phase}{run}", seconds, groups, group.pgid)
            executions = upstream.take()
            custodian.send("drain")
            drained = receive(custodian, custodian_process, CHILD_REPLY_SECONDS)
            group.record_workers(drained.pop("scan_workers"))
            custodian_marks = drained.pop("marks")
            gateway_log = gateway.log_path.read_text(errors="replace").splitlines()
            gateway_counts = Counter(re.sub(r"[0-9]+", "N", line)[:240] for line in gateway_log)
            gateway_tail = gateway_log[-5:]
            decide.send("take")
            decided = receive(decide, decide_process, CHILD_REPLY_SECONDS)
            marks = decided["marks"]
            for ticket, stamp in custodian_marks.items():
                marks.setdefault(ticket, {}).update(stamp)
            phases[phase] = {
                "seconds": seconds,
                "load_average_before": [round(value, 2) for value in load_before],
                "load_average_after": [round(value, 2) for value in os.getloadavg()],
                "duplicate_executions": sum(count - 1 for count in executions.values()),
                "custodian_after_drain": drained,
                "decide_rss_kib": decided["rss_kib"],
                "gateway_log_lines": len(gateway_log),
                "gateway_log_top": gateway_counts.most_common(12),
                "gateway_log_tail": gateway_tail,
                "tenants": {group["name"]: summarize_group(group, out, marks) for group in groups},
            }
        assert decide_process.is_alive()
        assert custodian_process.is_alive()
        assert sink_process.is_alive()
    finally:
        if gateway is not None:
            gateway.stop()
        if upstream is not None:
            upstream.stop()
        for connection, process in ((decide, decide_process), (custodian, custodian_process), (sink, sink_process)):
            if connection is not None and process is not None:
                if process.is_alive():
                    connection.send(None)
                    process.join(30)
                stop_driver(connection, process)
    now = datetime.now(UTC)
    record = {
        "recorded_at": now.isoformat(timespec="seconds"),
        "host": recorded,
        "go": go_version(),
        "agentgateway": test_agentgateway_e2e.VERSION,
        "run": run,
        "decide_workers": server_module.DEFAULT_WORKERS,
        "response_workers": DEFAULT_RESPONSE_WORKERS,
        "noisy_clients": NOISY_CLIENTS,
        "victim_clients": VICTIM["clients"],
        "processes": (
            "bench (pytest), docket sink, decide, custodian with redactor and scan workers, agentgateway, native "
            "upstream and native load client, each in its own process; the ledger file is created by the bench "
            "before any child starts and is not written by it during the phases"
        ),
        "docket_on_call_path": (
            "synchronous: decide appends the allow entry and custodian appends the release entry, each waiting for "
            "the sink's fsync and ack before the call continues"
        ),
        "measured_at": (
            "write_to_decide_submit: the native client's socket write finished to decide's gRPC server handing the "
            "call to its thread pool; end_to_end: client request start to response read, calls that returned a "
            "result; all_attempts: the same span over every call whatever its outcome; wall clock ns on one host"
        ),
        "gates": {
            "min_victim_results": MIN_VICTIM_RESULTS,
            "min_victim_success_rate": MIN_VICTIM_SUCCESS_RATE,
            "clients_out_of_requests": 0,
            "duplicate_executions": 0,
        },
        "phases": phases,
    }
    BENCHMARKS.mkdir(exist_ok=True)
    path = BENCHMARKS / f"predecide-bench-{SESSION}-run-{run:02d}.local.json"
    path.write_text(json.dumps(record, indent=2) + "\n")
    write_session_summary()
    assert unmet_gates(phases) == []
