from __future__ import annotations

import threading
from collections.abc import Callable


class ReportedCount:
    def __init__(self, clock: Callable[[], float], interval: float) -> None:
        self._clock = clock
        self._interval = interval
        self._lock = threading.Lock()
        self._total = 0
        self._unreported = 0
        self._reported_at: float | None = None

    def add(self) -> tuple[int, int] | None:
        with self._lock:
            now = self._clock()
            self._total += 1
            self._unreported += 1
            if self._reported_at is not None and now - self._reported_at < self._interval:
                return None
            due = self._unreported, self._total
            self._unreported = 0
            self._reported_at = now
        return due
