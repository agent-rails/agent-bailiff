from __future__ import annotations

import json
import logging
import os
import threading
import time
from collections import Counter

ENABLED = os.environ.get("AGENT_BAILIFF_DIAG") == "1"
DUMP_INTERVAL = 1.0

logger = logging.getLogger(__name__)
_lock = threading.Lock()
_counts: Counter[str] = Counter()
_samples: dict[str, list[float]] = {}
_dumping: list[threading.Thread] = []


def count(name: str) -> None:
    if not ENABLED:
        return
    with _lock:
        _counts[name] += 1
        _ensure_dumping()


def sample(name: str, value: float) -> None:
    if not ENABLED:
        return
    with _lock:
        _samples.setdefault(name, []).append(round(value, 6))
        _ensure_dumping()


def child_cpu_seconds(pid: int) -> float | None:
    try:
        with open(f"/proc/{pid}/schedstat", encoding="ascii") as stat:
            return int(stat.read().split()[0]) / 1e9
    except OSError:
        count("cpu_read_error")
        return None


def _ensure_dumping() -> None:
    if _dumping:
        return
    thread = threading.Thread(target=_dump_forever, name="diag-dump", daemon=True)
    _dumping.append(thread)
    thread.start()


def _dump_forever() -> None:
    last: dict[str, int] = {}
    while True:
        time.sleep(DUMP_INTERVAL)
        with _lock:
            counts = dict(_counts)
            samples = {name: values for name, values in _samples.items() if values}
            _samples.clear()
        if counts == last and not samples:
            continue
        last = counts
        logger.info("DIAG %s", json.dumps({"t": time.time(), "counts": counts, "samples": samples}))
