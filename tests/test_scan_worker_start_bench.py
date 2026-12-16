import json
import os
import platform
import re
import statistics
import subprocess
import sys
import time
from datetime import UTC, datetime
from pathlib import Path

import pytest

from agent_bailiff.custodian.scan_workers import ADDRESS_SPACE_BYTES, SCAN_DEADLINE, START_DEADLINE, ScanWorker
from agent_bailiff.custodian.scan_workers import worker_command as production_command

BENCHMARKS = Path(__file__).resolve().parents[1] / "benchmarks"
MAX_STARTS = 10_000
MAX_BUSY_PROCESSES = 64
LABEL_PATTERN = re.compile(r"[A-Za-z0-9_-]{1,64}")
UNBOUNDED = 60.0
BUSY_LOOP = "while True: pass"

bench = pytest.mark.skipif(
    os.environ.get("AGENT_BAILIFF_TEST_SCAN_START_BENCH") != "1",
    reason="set AGENT_BAILIFF_TEST_SCAN_START_BENCH=1 to time scan worker starts",
)


def bounded_setting(name, default, low, high):
    value = int(os.environ.get(name, str(default)))
    if not low <= value <= high:
        raise ValueError(f"{name} must be from {low} to {high}, got {value}")
    return value


def label_setting():
    label = os.environ.get("AGENT_BAILIFF_SCAN_START_BENCH_LABEL", "native")
    if not LABEL_PATTERN.fullmatch(label):
        raise ValueError("AGENT_BAILIFF_SCAN_START_BENCH_LABEL must be 1 to 64 of A-Z, a-z, 0-9, _ and -")
    return label


def percentile(values, rank):
    return round(statistics.quantiles(values, n=100, method="inclusive")[rank - 1], 1)


def timed_start(command):
    began = time.monotonic()
    worker = ScanWorker(command)
    try:
        worker.await_ready(began + UNBOUNDED, None)
        return (time.monotonic() - began) * 1000
    finally:
        worker.discard()


def host():
    return {
        "machine": platform.machine(),
        "system": platform.system(),
        "release": platform.release(),
        "cpus": os.cpu_count(),
        "python": platform.python_version(),
        "load_average_at_start": [round(value, 2) for value in os.getloadavg()],
    }


@bench
def test_time_scan_worker_starts():
    starts_wanted = bounded_setting("AGENT_BAILIFF_SCAN_START_BENCH_STARTS", 200, 2, MAX_STARTS)
    busy_processes = bounded_setting("AGENT_BAILIFF_SCAN_START_BENCH_BUSY", 0, 0, MAX_BUSY_PROCESSES)
    address_space = bounded_setting(
        "AGENT_BAILIFF_SCAN_START_BENCH_ADDRESS_SPACE", ADDRESS_SPACE_BYTES, ADDRESS_SPACE_BYTES, 4 * 1024**3
    )
    label = label_setting()
    command = production_command(SCAN_DEADLINE, confine=False, address_space_bytes=address_space)
    busy = []
    try:
        for _ in range(busy_processes):
            busy.append(subprocess.Popen([sys.executable, "-c", BUSY_LOOP]))
        recorded_host = host()
        timed_start(command)
        starts = [timed_start(command) for _ in range(starts_wanted)]
        recorded_host["load_average_at_end"] = [round(value, 2) for value in os.getloadavg()]
    finally:
        for process in busy:
            process.kill()
            process.wait()
    report = {
        "recorded_at": datetime.now(UTC).isoformat(timespec="seconds"),
        "label": label,
        "host": recorded_host,
        "measured": "one ScanWorker at a time: Popen of the production worker command to await_ready returning "
        "(ready frame, then the start probe answered); one warm-up start not counted",
        "busy_processes": busy_processes,
        "address_space_bytes": address_space,
        "start_deadline_ms": START_DEADLINE * 1000,
        "starts": starts_wanted,
        "start_ms": {
            "min": round(min(starts), 1),
            "p50": percentile(starts, 50),
            "p90": percentile(starts, 90),
            "p99": percentile(starts, 99),
            "max": round(max(starts), 1),
        },
        "over_start_deadline": sum(start > START_DEADLINE * 1000 for start in starts),
    }
    BENCHMARKS.mkdir(exist_ok=True)
    path = BENCHMARKS / f"scan-worker-start-{label}-{datetime.now(UTC):%Y-%m-%d}.local.json"
    path.write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps(report["start_ms"]), report["over_start_deadline"])
    assert len(starts) == starts_wanted
