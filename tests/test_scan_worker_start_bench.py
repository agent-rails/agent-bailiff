import json
import os
import platform
import re
import resource
import statistics
import subprocess
import sys
import threading
import time
from datetime import UTC, datetime
from pathlib import Path

import pytest

from agent_bailiff.custodian import scan_workers
from agent_bailiff.custodian.config import DEFAULT_RESPONSE_WORKERS
from agent_bailiff.custodian.scan_workers import (
    ADDRESS_SPACE_BYTES,
    SCAN_DEADLINE,
    START_DEADLINE,
    ScanWorker,
    ScanWorkers,
    SpawnLauncher,
)
from agent_bailiff.custodian.scan_workers import worker_command as production_command

BENCHMARKS = Path(__file__).resolve().parents[1] / "benchmarks"
MAX_STARTS = 10_000
MAX_BUSY_PROCESSES = 64
MAX_CLIENTS = 64
MAX_RESULTS = 100_000
MAX_ROUNDS = 20
ARMS = ("spawned", "zygote")
MAX_ZYGOTE_CPU_RATIO = 0.3
REUSE_ARMS = {
    "single_use_one_tenant": (1, 1),
    "one_tenant": (scan_workers.REUSE_RESULTS, 1),
    "single_use_sixteen_tenants": (1, 16),
    "sixteen_tenants": (scan_workers.REUSE_RESULTS, 16),
}
REUSE_CLIENTS = 16
MAX_ONE_TENANT_CPU_RATIO = 0.3
MAX_SIXTEEN_TENANT_CPU_RATIO = 1.0
MAX_SIXTEEN_TENANT_P99_RATIO = 2.0
TENANT = "tenant-a"
RESULT = b'{"content": [{"type": "text", "text": "deployed say twelve chars to staging"}]}'
RESULT_STRINGS = b"content\0type\0text\0text\0deployed say twelve chars to staging"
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
    worker = ScanWorker(*SpawnLauncher(command).launch(began + UNBOUNDED))
    try:
        worker.await_ready(began + UNBOUNDED, None)
        return (time.monotonic() - began) * 1000
    finally:
        worker.discard()


def cpu_seconds():
    used = resource.getrusage(resource.RUSAGE_SELF), resource.getrusage(resource.RUSAGE_CHILDREN)
    return sum(usage.ru_utime + usage.ru_stime for usage in used)


def scanned(workers, count, failures):
    try:
        for _ in range(count):
            if workers.strings(RESULT, TENANT) != RESULT_STRINGS:
                failures.append("wrong strings")
    except Exception as error:
        failures.append(repr(error))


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


def single_use_launcher(arm):
    if arm == "spawned":
        return SpawnLauncher(production_command(SCAN_DEADLINE, confine=True))
    from agent_bailiff.custodian.zygote import ZygoteLauncher, zygote_command

    return ZygoteLauncher(zygote_command(SCAN_DEADLINE))


def single_use_round(arm, clients, per_client):
    workers = ScanWorkers(DEFAULT_RESPONSE_WORKERS, confined=True, launcher=single_use_launcher(arm))
    workers.start()
    failures = []
    try:
        cpu_before = cpu_seconds()
        began = time.monotonic()
        threads = [threading.Thread(target=scanned, args=(workers, per_client, failures)) for _ in range(clients)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        elapsed = time.monotonic() - began
    finally:
        workers.close()
    cpu = cpu_seconds() - cpu_before
    results = clients * per_client
    return {
        "failures": failures,
        "seconds": round(elapsed, 2),
        "results_per_second": round(results / elapsed, 1),
        "cpu_ms_per_result": round(cpu * 1000 / results, 2),
        "cores_busy": round(cpu / elapsed, 2),
    }


def arm_summary(rounds):
    return {
        "failures": sum(len(measured["failures"]) for measured in rounds),
        "rounds": [{key: value for key, value in measured.items() if key != "failures"} for measured in rounds],
        "median_results_per_second": round(statistics.median(m["results_per_second"] for m in rounds), 1),
        "median_cpu_ms_per_result": round(statistics.median(m["cpu_ms_per_result"] for m in rounds), 2),
        "median_cores_busy": round(statistics.median(m["cores_busy"] for m in rounds), 2),
    }


@bench
@pytest.mark.skipif(sys.platform != "linux", reason="seccomp filters install only on Linux")
def test_time_filtered_single_use_results(monkeypatch):
    monkeypatch.setattr(scan_workers, "REUSE_RESULTS", 1)
    clients = bounded_setting("AGENT_BAILIFF_SCAN_START_BENCH_CLIENTS", DEFAULT_RESPONSE_WORKERS, 1, MAX_CLIENTS)
    per_client = bounded_setting("AGENT_BAILIFF_SCAN_START_BENCH_RESULTS", 100, 1, MAX_RESULTS // MAX_CLIENTS)
    rounds = bounded_setting("AGENT_BAILIFF_SCAN_START_BENCH_ROUNDS", 3, 1, MAX_ROUNDS)
    label = label_setting()
    recorded_host = host()
    measured = {arm: [] for arm in ARMS}
    for _ in range(rounds):
        for arm in ARMS:
            measured[arm].append(single_use_round(arm, clients, per_client))
    recorded_host["load_average_at_end"] = [round(value, 2) for value in os.getloadavg()]
    arms = {arm: arm_summary(measured[arm]) for arm in ARMS}
    ratio = round(arms["zygote"]["median_cpu_ms_per_result"] / arms["spawned"]["median_cpu_ms_per_result"], 3)
    report = {
        "recorded_at": datetime.now(UTC).isoformat(timespec="seconds"),
        "label": label,
        "host": recorded_host,
        "measured": "a confined ScanWorkers pool of response_workers single-use workers per arm, spawned workers "
        "or workers forked from the zygote, rounds interleaved; each client thread scans one small result after "
        "another; cpu is this process plus every reaped worker, intermediate and zygote, user and system, from the "
        "first result to after close, which reaps the zygote, so it also counts the starts of the workers still "
        "idle at close and every zygote start",
        "response_workers": DEFAULT_RESPONSE_WORKERS,
        "clients": clients,
        "results_per_round": clients * per_client,
        "arms": arms,
        "zygote_to_spawned_cpu_ratio": ratio,
        "max_zygote_to_spawned_cpu_ratio": MAX_ZYGOTE_CPU_RATIO,
    }
    BENCHMARKS.mkdir(exist_ok=True)
    path = BENCHMARKS / f"scan-worker-single-use-{label}-{datetime.now(UTC):%Y-%m-%d}.local.json"
    path.write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps(report))
    assert [arms[arm]["failures"] for arm in ARMS] == [0, 0]
    assert ratio <= MAX_ZYGOTE_CPU_RATIO


def timed_scans(workers, tenant, count, failures, latencies):
    try:
        for _ in range(count):
            began = time.monotonic()
            if workers.strings(RESULT, tenant) != RESULT_STRINGS:
                failures.append("wrong strings")
            latencies.append((time.monotonic() - began) * 1000)
    except Exception as error:
        failures.append(repr(error))


def reuse_round(tenants, per_client):
    from agent_bailiff.custodian.zygote import ZygoteLauncher, zygote_command

    workers = ScanWorkers(
        DEFAULT_RESPONSE_WORKERS, confined=True, launcher=ZygoteLauncher(zygote_command(SCAN_DEADLINE))
    )
    workers.start()
    failures = []
    latencies = []
    try:
        cpu_before = cpu_seconds()
        began = time.monotonic()
        threads = [
            threading.Thread(
                target=timed_scans, args=(workers, f"tenant-{index % tenants}", per_client, failures, latencies)
            )
            for index in range(REUSE_CLIENTS)
        ]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        elapsed = time.monotonic() - began
    finally:
        workers.close()
    cpu = cpu_seconds() - cpu_before
    results = REUSE_CLIENTS * per_client
    return {
        "failures": failures,
        "seconds": round(elapsed, 2),
        "results_per_second": round(results / elapsed, 1),
        "cpu_ms_per_result": round(cpu * 1000 / results, 2),
        "cores_busy": round(cpu / elapsed, 2),
        "p99_ms": percentile(latencies, 99),
    }


@bench
@pytest.mark.skipif(sys.platform != "linux", reason="seccomp filters install only on Linux")
def test_time_filtered_tenant_reuse(monkeypatch):
    per_client = bounded_setting("AGENT_BAILIFF_SCAN_START_BENCH_RESULTS", 100, 1, MAX_RESULTS // MAX_CLIENTS)
    rounds = bounded_setting("AGENT_BAILIFF_SCAN_START_BENCH_ROUNDS", 3, 1, MAX_ROUNDS)
    label = label_setting()
    recorded_host = host()
    measured = {arm: [] for arm in REUSE_ARMS}
    for _ in range(rounds):
        for arm, (cap, tenants) in REUSE_ARMS.items():
            monkeypatch.setattr(scan_workers, "REUSE_RESULTS", cap)
            measured[arm].append(reuse_round(tenants, per_client))
    recorded_host["load_average_at_end"] = [round(value, 2) for value in os.getloadavg()]
    arms = {
        arm: arm_summary(rounds_measured)
        | {"median_p99_ms": round(statistics.median(m["p99_ms"] for m in rounds_measured), 1)}
        for arm, rounds_measured in measured.items()
    }
    one, sixteen = arms["single_use_one_tenant"], arms["single_use_sixteen_tenants"]
    one_tenant_cpu = round(arms["one_tenant"]["median_cpu_ms_per_result"] / one["median_cpu_ms_per_result"], 3)
    sixteen_cpu = round(arms["sixteen_tenants"]["median_cpu_ms_per_result"] / sixteen["median_cpu_ms_per_result"], 3)
    sixteen_p99 = round(arms["sixteen_tenants"]["median_p99_ms"] / sixteen["median_p99_ms"], 3)
    report = {
        "recorded_at": datetime.now(UTC).isoformat(timespec="seconds"),
        "label": label,
        "host": recorded_host,
        "measured": "a confined ScanWorkers pool of response_workers workers forked from the zygote per arm, rounds "
        "interleaved: single use (result cap 1) and reuse, each with every client on one tenant and with the clients "
        "spread over sixteen tenants; each reuse arm is compared with the single-use arm of the same tenant count, "
        "since one tenant has at most as many scans in flight as its failure budget; each client thread scans one "
        "small result after another; cpu is this process plus every reaped worker, intermediate and zygote, from "
        "the first result to after close; p99 is the 99th percentile of per-result latency in a round",
        "response_workers": DEFAULT_RESPONSE_WORKERS,
        "clients": REUSE_CLIENTS,
        "reuse_results": scan_workers.REUSE_RESULTS,
        "reuse_age_seconds": scan_workers.REUSE_AGE,
        "results_per_round": REUSE_CLIENTS * per_client,
        "arms": arms,
        "one_tenant_to_single_use_cpu_ratio": one_tenant_cpu,
        "sixteen_tenants_to_single_use_cpu_ratio": sixteen_cpu,
        "sixteen_tenants_to_single_use_p99_ratio": sixteen_p99,
        "max_one_tenant_cpu_ratio": MAX_ONE_TENANT_CPU_RATIO,
        "max_sixteen_tenants_cpu_ratio": MAX_SIXTEEN_TENANT_CPU_RATIO,
        "max_sixteen_tenants_p99_ratio": MAX_SIXTEEN_TENANT_P99_RATIO,
    }
    BENCHMARKS.mkdir(exist_ok=True)
    path = BENCHMARKS / f"scan-worker-tenant-reuse-{label}-{datetime.now(UTC):%Y-%m-%d}.local.json"
    path.write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps(report))
    assert [arms[arm]["failures"] for arm in REUSE_ARMS] == [0, 0, 0, 0]
    assert one_tenant_cpu <= MAX_ONE_TENANT_CPU_RATIO
    assert sixteen_cpu <= MAX_SIXTEEN_TENANT_CPU_RATIO
    assert sixteen_p99 <= MAX_SIXTEEN_TENANT_P99_RATIO
