from __future__ import annotations

import itertools
import threading
import time
from collections import Counter
from collections.abc import Callable
from typing import Literal

Refusal = Literal["limit", "tenant"]

AGED_WAIT_SECONDS = 1.0
GRANT_MEMORY_SECONDS = 10.0
GRANT_MEMORY_TENANTS = 1024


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
    def __init__(self, clock: Callable[[], float], interval: float, names: int) -> None:
        if names < 1:
            raise ValueError(f"names must be at least 1, got {names}")
        self._clock = clock
        self._interval = interval
        self._names = names
        self._lock = threading.Lock()
        self._total = 0
        self._unreported: Counter[str] = Counter()
        self._others = 0
        self._reported_at: float | None = None

    def add(self, tenant: str) -> tuple[Counter[str], int, int] | None:
        with self._lock:
            now = self._clock()
            self._total += 1
            if tenant in self._unreported or len(self._unreported) < self._names:
                self._unreported[tenant] += 1
            else:
                self._others += 1
            if self._reported_at is not None and now - self._reported_at < self._interval:
                return None
            due = self._unreported, self._others, self._total
            self._unreported = Counter()
            self._others = 0
            self._reported_at = now
        return due


class FairSlots:
    def __init__(
        self,
        slots: int,
        poll: float,
        aged: float = AGED_WAIT_SECONDS,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        if slots < 1:
            raise ValueError(f"slots must be at least 1, got {slots}")
        self._condition = threading.Condition()
        self._poll = poll
        self._aged = aged
        self._clock = clock
        self._free = slots
        self._held: dict[str, int] = {}
        self._waiting: dict[int, str] = {}
        self._queued_at: dict[int, float] = {}
        self._arrivals = itertools.count()
        self._grants = itertools.count(1)
        self._last_grant: dict[str, int] = {}
        self._idle_since: dict[str, float] = {}

    def acquire(self, tenant: str, wanted: Callable[[], bool]) -> bool:
        with self._condition:
            queued_at = self._clock()
            seq = next(self._arrivals)
            self._waiting[seq] = tenant
            self._queued_at[seq] = queued_at
            self._idle_since.pop(tenant, None)
            granted = False
            try:
                while wanted():
                    if self._free and self._next() == seq:
                        del self._waiting[seq]
                        del self._queued_at[seq]
                        self._grant(tenant)
                        granted = True
                        if wanted():
                            return True
                        break
                    self._condition.wait(self._poll)
            except BaseException:
                self._leave(seq, tenant, granted)
                raise
            self._leave(seq, tenant, granted)
            return False

    def release(self, tenant: str) -> None:
        with self._condition:
            self._return(tenant)
            self._condition.notify_all()

    def _next(self) -> int:
        aged_before = self._clock() - self._aged
        return min(self._waiting, key=lambda seq: self._order(seq, aged_before))

    def _order(self, seq: int, aged_before: float) -> tuple[int, int, int, int]:
        tenant = self._waiting[seq]
        newer = 0 if self._queued_at[seq] <= aged_before else 1
        return (newer, self._held.get(tenant, 0), self._last_grant.get(tenant, 0), seq)

    def _grant(self, tenant: str) -> None:
        self._free -= 1
        self._held[tenant] = self._held.get(tenant, 0) + 1
        self._last_grant[tenant] = next(self._grants)
        if self._free and self._waiting:
            self._condition.notify_all()

    def _return(self, tenant: str) -> None:
        held = self._held[tenant] - 1
        self._free += 1
        if held:
            self._held[tenant] = held
        else:
            del self._held[tenant]
        self._prune(tenant)

    def _leave(self, seq: int, tenant: str, granted: bool) -> None:
        self._waiting.pop(seq, None)
        self._queued_at.pop(seq, None)
        if granted:
            self._return(tenant)
        else:
            self._prune(tenant)
        self._condition.notify_all()

    def _prune(self, tenant: str) -> None:
        now = self._clock()
        if tenant in self._last_grant and tenant not in self._held and tenant not in self._waiting.values():
            self._idle_since.pop(tenant, None)
            self._idle_since[tenant] = now
        self._forget(now)

    def _forget(self, now: float) -> None:
        while self._idle_since:
            tenant, since = next(iter(self._idle_since.items()))
            if now - since < GRANT_MEMORY_SECONDS and len(self._idle_since) <= GRANT_MEMORY_TENANTS:
                return
            del self._idle_since[tenant]
            del self._last_grant[tenant]
