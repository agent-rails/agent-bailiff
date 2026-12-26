import json
import os
import platform
import subprocess
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
from pathlib import Path

import pytest
import test_agentgateway_e2e
from test_agentgateway_e2e import agent_headers, binary, body_of_size, modern, stack, stack_options
from test_decide import make_request

pytestmark = pytest.mark.skipif(
    os.environ.get("AGENT_BAILIFF_TEST_RESPONSE_FILTER_BENCH") != "1" or test_agentgateway_e2e.BINARY is None,
    reason="set AGENT_BAILIFF_TEST_RESPONSE_FILTER_BENCH=1 and cache agentgateway v1.8.1 to measure the filter",
)
__all__ = ["binary", "stack", "stack_options"]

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

BENCHMARKS = Path(__file__).resolve().parents[1] / "benchmarks"
RESULT_BYTES = 2_097_000
CONCURRENCY = (16, 32, 64)
ROUNDS = 3
SAMPLE_SECONDS = 0.01
ARMS = {"filtered": {}, "unfiltered": {"unfiltered": True}}


class PeakRss:
    def __init__(self, pid):
        self.pid = pid
        self.peak_kib = 0
        self.done = threading.Event()
        self.thread = threading.Thread(target=self.sample, daemon=True)

    def resident_kib(self):
        if sys.platform == "linux":
            status = Path(f"/proc/{self.pid}/status").read_text()
            return int(next(line for line in status.splitlines() if line.startswith("VmHWM:")).split()[1])
        return int(subprocess.run(["ps", "-o", "rss=", "-p", str(self.pid)], capture_output=True, text=True).stdout)

    def sample(self):
        while not self.done.is_set():
            self.peak_kib = max(self.peak_kib, self.resident_kib())
            time.sleep(SAMPLE_SECONDS)

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *exc):
        self.done.set()
        self.thread.join(5)
        self.peak_kib = max(self.peak_kib, self.resident_kib())


def timed_call(stack, nonce):
    request = make_request(nonce=nonce)
    call = {"method": "tools/call", "params": {"name": "deploy_service", "arguments": request.args}}
    started = time.monotonic()
    status, text = stack["agent"].exchange(modern({"jsonrpc": "2.0", "id": 7, **call}), agent_headers(request))
    elapsed_ms = (time.monotonic() - started) * 1000
    outcome = "result" if status == 200 and '"result"' in text[:200] else f"{status} {text[:80]}"
    return elapsed_ms, outcome


def percentile(values, fraction):
    ordered = sorted(values)
    return round(ordered[min(len(ordered) - 1, int(fraction * len(ordered)))], 1)


def measure(stack, clients):
    stack["upstream"].call_reply = body_of_size(RESULT_BYTES)
    latencies, outcomes = [], {}
    with PeakRss(stack["gateway"].process.pid) as rss, ThreadPoolExecutor(clients) as pool:
        for round_index in range(ROUNDS):
            nonces = [f"r{round_index}-c{client}" for client in range(clients)]
            for elapsed_ms, outcome in pool.map(lambda nonce: timed_call(stack, nonce), nonces):
                latencies.append(elapsed_ms)
                outcomes[outcome] = outcomes.get(outcome, 0) + 1
    return {
        "clients": clients,
        "calls": len(latencies),
        "outcomes": outcomes,
        "p50_ms": percentile(latencies, 0.5),
        "p95_ms": percentile(latencies, 0.95),
        "gateway_peak_rss_mib": round(rss.peak_kib / 1024, 1),
    }


@pytest.mark.parametrize("clients", CONCURRENCY)
@pytest.mark.parametrize("stack_options", list(ARMS.values()), ids=list(ARMS))
def test_response_filter_cost(stack, stack_options, clients):
    arm = "unfiltered" if stack_options.get("unfiltered") else "filtered"
    level = measure(stack, clients)
    now = datetime.now(UTC)
    record = {
        "recorded_at": now.isoformat(timespec="seconds"),
        "host": {"machine": platform.machine(), "system": platform.system()},
        "arm": arm,
        "result_bytes": RESULT_BYTES,
        "rounds": ROUNDS,
        "peak_rss_source": "VmHWM" if sys.platform == "linux" else f"ps rss sampled every {SAMPLE_SECONDS} s",
        **level,
    }
    BENCHMARKS.mkdir(exist_ok=True)
    name = f"response-filter-{platform.system().lower()}-{arm}-{clients}-{now:%Y-%m-%d}.local.json"
    (BENCHMARKS / name).write_text(json.dumps(record, indent=2) + "\n")
    print(f"\nBENCH {json.dumps(record)}")
    assert level["outcomes"] == {"result": clients * ROUNDS}
