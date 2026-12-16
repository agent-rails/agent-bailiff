import json
import os
import resource
import statistics
import subprocess
import sys
import time
from collections.abc import Callable

from agent_bailiff.custodian.scan_workers import ScanWorker, worker_command

SAMPLES = 30


def worker_start() -> float:
    began = time.monotonic()
    worker = ScanWorker(worker_command(5.0))
    try:
        worker.await_ready(time.monotonic() + 5.0)
        return time.monotonic() - began
    finally:
        worker.discard()


def bare_start() -> float:
    began = time.monotonic()
    subprocess.run([sys.executable, "-I", "-c", "pass"], check=True, stdin=subprocess.DEVNULL)
    return time.monotonic() - began


def child_cpu() -> float:
    used = resource.getrusage(resource.RUSAGE_CHILDREN)
    return used.ru_utime + used.ru_stime


def measured(start: Callable[[], float]) -> dict[str, float]:
    walls = []
    cpus = []
    for _ in range(SAMPLES):
        cpu = child_cpu()
        walls.append(start())
        cpus.append(child_cpu() - cpu)
    return {
        "samples": SAMPLES,
        "wall_p50_ms": round(statistics.median(walls) * 1000, 1),
        "wall_max_ms": round(max(walls) * 1000, 1),
        "cpu_p50_ms": round(statistics.median(cpus) * 1000, 1),
        "cpu_max_ms": round(max(cpus) * 1000, 1),
        "cpu_mean_ms": round(statistics.fmean(cpus) * 1000, 1),
    }


print(
    json.dumps(
        {"machine": os.uname().machine, "worker_start": measured(worker_start), "bare_python": measured(bare_start)}
    )
)
