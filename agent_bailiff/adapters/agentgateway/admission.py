from __future__ import annotations

import threading
from collections import Counter
from collections.abc import Callable
from typing import Literal

Refusal = Literal["limit", "tenant"]


class TenantPlaces:
    def __init__(self, limit: int, share: int, reserve: int) -> None:
        if not 1 <= share <= limit:
            raise ValueError(f"share must be 1 to {limit}, got {share}")
        if not 0 <= reserve <= limit:
            raise ValueError(f"reserve must be 0 to {limit}, got {reserve}")
        self.limit = limit
        self.share = share
        self.reserve = reserve
        self._lock = threading.Lock()
        self._total = 0
        self._held: dict[str, int] = {}

    def take(self, tenant: str) -> Refusal | None:
        with self._lock:
            if self._total >= self.limit:
                return "limit"
            held = self._held.get(tenant, 0)
            if held >= self.share and self.limit - self._total - 1 < self.reserve:
                return "tenant"
            self._total += 1
            self._held[tenant] = held + 1
        return None

    def give(self, tenant: str) -> None:
        with self._lock:
            held = self._held[tenant] - 1
            self._total -= 1
            if held:
                self._held[tenant] = held
            else:
                del self._held[tenant]


class TenantCounts:
    def __init__(self, clock: Callable[[], float], interval: float) -> None:
        self._clock = clock
        self._interval = interval
        self._lock = threading.Lock()
        self._total = 0
        self._unreported: Counter[str] = Counter()
        self._reported_at: float | None = None

    def add(self, tenant: str) -> tuple[Counter[str], int] | None:
        with self._lock:
            now = self._clock()
            self._total += 1
            self._unreported[tenant] += 1
            if self._reported_at is not None and now - self._reported_at < self._interval:
                return None
            due = self._unreported, self._total
            self._unreported = Counter()
            self._reported_at = now
        return due
