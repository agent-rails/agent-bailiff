import random
import threading
import time

import pytest

from agent_bailiff.adapters.agentgateway.admission import (
    AGED_WAIT_SECONDS,
    GRANT_MEMORY_SECONDS,
    GRANT_MEMORY_TENANTS,
    FairSlots,
    TenantCounts,
    TenantPlaces,
)
from agent_bailiff.adapters.agentgateway.server import RESPONSE_MAX_CONCURRENT_RPCS, ResponseAdmission

LIMIT = 16


def took(places, tenant, times):
    return [places.take(tenant) for _ in range(times)]


def test_lone_tenant_borrows_until_reserve():
    places = TenantPlaces(LIMIT, 4, 8)
    assert took(places, "a", 8) == [None] * 8
    assert places.take("a") == "tenant"


def test_tenant_below_share_takes_reserve():
    places = TenantPlaces(LIMIT, 4, 8)
    took(places, "a", 8)
    assert took(places, "b", 4) == [None] * 4
    assert took(places, "victim", 4) == [None] * 4
    assert places.take("victim") == "limit"
    assert places.take("c") == "limit"


def test_victim_keeps_share_against_borrower_and_one_within_share():
    places = TenantPlaces(LIMIT, 4, 8)
    took(places, "a", 8)
    took(places, "b", 4)
    assert places.take("a") == "tenant"
    assert places.take("b") == "tenant"
    assert took(places, "victim", 4) == [None] * 4


def test_borrower_blocked_when_free_minus_one_below_reserve():
    places = TenantPlaces(LIMIT, 4, 8)
    took(places, "b", 3)
    took(places, "a", 4)
    assert places.take("a") is None
    assert places.take("a") == "tenant"


def test_share_16_no_borrow_needed():
    places = TenantPlaces(LIMIT, 16, 16)
    assert took(places, "a", 16) == [None] * 16
    assert places.take("a") == "limit"


def test_share_8_reserve_16_never_borrows():
    places = TenantPlaces(LIMIT, 8, 16)
    assert took(places, "a", 8) == [None] * 8
    assert places.take("a") == "tenant"
    assert took(places, "b", 8) == [None] * 8
    assert places.take("c") == "limit"


def test_share_1_reserve_2_lone_tenant_14():
    places = TenantPlaces(LIMIT, 1, 2)
    assert took(places, "a", 14) == [None] * 14
    assert places.take("a") == "tenant"
    assert took(places, "b", 2) == [None, "tenant"]
    assert places.take("c") is None
    assert places.take("d") == "limit"


@pytest.mark.parametrize(("share", "reserve"), [(0, 0), (17, 0), (4, -1), (4, 17)])
def test_share_and_reserve_are_bounded_by_the_limit(share, reserve):
    with pytest.raises(ValueError):
        TenantPlaces(LIMIT, share, reserve)


def test_a_tenant_giving_its_last_place_leaves_no_key():
    places = TenantPlaces(LIMIT, 4, 8)
    took(places, "a", 2)
    places.give("a")
    assert places._held == {"a": 1}
    places.give("a")
    assert (places._total, places._held) == (0, {})


def test_giving_a_place_no_tenant_holds_raises():
    places = TenantPlaces(LIMIT, 4, 8)
    with pytest.raises(KeyError):
        places.give("a")


@pytest.mark.parametrize(("share", "reserve"), [(16, 16), (4, 8), (2, 4), (1, 2)])
def test_places_stay_bounded_under_concurrent_callers(share, reserve):
    places = TenantPlaces(LIMIT, share, reserve)
    most = max(share, LIMIT - reserve)
    start = threading.Barrier(32)
    breaches = []

    def call(seed):
        rng = random.Random(seed)
        start.wait()
        for _ in range(500):
            tenant = rng.choice("abcde")
            if places.take(tenant) is not None:
                continue
            if places._total > LIMIT or places._held.get(tenant, 0) > most:
                breaches.append((places._total, dict(places._held)))
            places.give(tenant)

    threads = [threading.Thread(target=call, args=(seed,)) for seed in range(32)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(30)
    assert breaches == []
    assert (places._total, places._held) == (0, {})


@pytest.mark.parametrize(
    ("workers", "share", "reserve"),
    [(1, 16, 16), (2, 8, 16), (4, 4, 8), (5, 3, 6), (8, 2, 4), (16, 1, 2)],
)
def test_admission_derives_share_and_reserve_from_workers(workers, share, reserve):
    admission = ResponseAdmission(object(), workers=workers, limit=RESPONSE_MAX_CONCURRENT_RPCS)
    assert (admission._places.share, admission._places.reserve) == (share, reserve)


def test_tenant_counts_report_per_tenant_counts_since_the_last_report():
    now = [100.0]
    counts = TenantCounts(lambda: now[0], 10.0, 16)
    assert counts.add("a") == ({"a": 1}, 0, 1)
    now[0] = 101.0
    assert [counts.add(tenant) for tenant in "aba"] == [None, None, None]
    now[0] = 110.0
    assert counts.add("c") == ({"a": 2, "b": 1, "c": 1}, 0, 5)
    now[0] = 120.0
    assert counts.add("b") == ({"b": 1}, 0, 6)


def test_tenant_counts_name_at_least_one_tenant():
    with pytest.raises(ValueError):
        TenantCounts(lambda: 0.0, 10.0, 0)


def test_tenant_counts_name_at_most_the_first_tenants_and_count_the_rest():
    now = [100.0]
    counts = TenantCounts(lambda: now[0], 10.0, 16)
    counts.add("first")
    now[0] = 101.0
    for number in range(10000):
        assert counts.add(f"tenant-{number}") is None
        assert len(counts._unreported) <= 16
    assert counts.add("tenant-3") is None
    now[0] = 111.0
    named, others, total = counts.add("tenant-9999")
    assert named == {f"tenant-{number}": 2 if number == 3 else 1 for number in range(16)}
    assert (others, total) == (10000 - 16 + 1, 10003)
    now[0] = 121.0
    assert counts.add("late") == ({"late": 1}, 0, 10004)


POLL = 0.05
WAITER_SECONDS = 5
started_waiters = []


@pytest.fixture(autouse=True)
def waiters_exit():
    started_waiters.clear()
    yield
    for waiter in started_waiters:
        waiter.thread.join(WAITER_SECONDS + 1)
    stuck = [waiter.tenant for waiter in started_waiters if waiter.thread.is_alive()]
    started_waiters.clear()
    assert stuck == []


class Waiter:
    def __init__(self, slots, tenant, wanted=None):
        self.slots = slots
        self.tenant = tenant
        deadline = time.monotonic() + WAITER_SECONDS
        chosen = wanted or (lambda: True)
        self.wanted = lambda: time.monotonic() < deadline and chosen()
        self.result = None
        self.error = None
        self.done = threading.Event()
        self.thread = threading.Thread(target=self._run, daemon=True)
        started_waiters.append(self)
        self.thread.start()

    def _run(self):
        try:
            self.result = self.slots.acquire(self.tenant, self.wanted)
        except BaseException as error:
            self.error = error
        finally:
            self.done.set()


def waiting(slots, count):
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        with slots._condition:
            if len(slots._waiting) == count:
                return True
        time.sleep(0.005)
    return False


def granted(waiter):
    assert waiter.done.wait(5)
    return waiter.result


def assert_settled(slots, free):
    assert (slots._free, slots._held, slots._waiting, slots._queued_at) == (free, {}, {}, {})
    assert slots._last_grant.keys() == slots._idle_since.keys()


def test_lone_tenant_uses_all_slots():
    slots = FairSlots(4, POLL)
    assert [slots.acquire("a", lambda: True) for _ in range(4)] == [True] * 4
    assert (slots._free, slots._held) == (0, {"a": 4})


def test_freed_slot_goes_to_the_tenant_holding_fewest():
    slots = FairSlots(2, POLL)
    slots.acquire("a", lambda: True)
    slots.acquire("b", lambda: True)
    heavy = Waiter(slots, "a")
    assert waiting(slots, 1)
    light = Waiter(slots, "c")
    assert waiting(slots, 2)
    slots.release("b")
    assert granted(light)
    assert not heavy.done.is_set()
    slots.release("a")
    assert granted(heavy)


def test_tie_goes_to_tenant_granted_least_recently():
    slots = FairSlots(3, POLL)
    slots.acquire("a", lambda: True)
    slots.acquire("b", lambda: True)
    slots.acquire("x", lambda: True)
    late = Waiter(slots, "b")
    assert waiting(slots, 1)
    early = Waiter(slots, "a")
    assert waiting(slots, 2)
    slots.release("x")
    assert granted(early)
    assert not late.done.is_set()
    slots.release("a")
    assert granted(late)


def test_never_granted_tenant_goes_before_equally_held_tenants():
    slots = FairSlots(1, POLL)
    slots.acquire("x", lambda: True)
    first = Waiter(slots, "a")
    assert waiting(slots, 1)
    slots.release("x")
    assert granted(first)
    again = Waiter(slots, "a")
    assert waiting(slots, 1)
    fresh = Waiter(slots, "c")
    assert waiting(slots, 2)
    slots.release("a")
    assert granted(fresh)
    slots.release("c")
    assert granted(again)


def test_waiter_not_wanted_before_wait_returns_false():
    slots = FairSlots(1, POLL)
    assert slots.acquire("a", lambda: False) is False
    assert (slots._free, slots._held, slots._waiting, slots._last_grant) == (1, {}, {}, {})


def test_waiter_that_stops_being_wanted_while_queued_returns_false():
    slots = FairSlots(1, POLL)
    slots.acquire("x", lambda: True)
    gone = threading.Event()
    waiter = Waiter(slots, "a", lambda: not gone.is_set())
    assert waiting(slots, 1)
    gone.set()
    assert granted(waiter) is False
    assert slots._waiting == {}
    slots.release("x")
    assert_settled(slots, 1)


def test_selected_waiter_cancelled_at_grant_returns_slot():
    slots = FairSlots(1, POLL)
    slots.acquire("x", lambda: True)
    cancelled = threading.Event()

    def wanted():
        if slots._held.get("a"):
            cancelled.set()
            return False
        return True

    chosen = Waiter(slots, "a", wanted)
    assert waiting(slots, 1)
    next_in_line = Waiter(slots, "b")
    assert waiting(slots, 2)
    slots.release("x")
    assert granted(chosen) is False
    assert cancelled.is_set()
    began = time.monotonic()
    assert granted(next_in_line)
    assert time.monotonic() - began < POLL * 4
    assert (slots._free, slots._held) == (0, {"b": 1})


def test_an_exception_while_queued_removes_the_waiter_and_wakes_the_others():
    slots = FairSlots(1, POLL)
    slots.acquire("x", lambda: True)
    raised = threading.Event()

    def wanted():
        if raised.is_set():
            raise KeyboardInterrupt
        return True

    broken = Waiter(slots, "a", wanted)
    assert waiting(slots, 1)
    raised.set()
    assert broken.done.wait(5)
    assert isinstance(broken.error, KeyboardInterrupt)
    assert (slots._waiting, slots._free, slots._held) == ({}, 0, {"x": 1})
    slots.release("x")
    assert_settled(slots, 1)


def test_an_exception_at_grant_returns_the_slot():
    slots = FairSlots(1, POLL)
    slots.acquire("x", lambda: True)

    def wanted():
        if slots._held.get("a"):
            raise KeyboardInterrupt
        return True

    broken = Waiter(slots, "a", wanted)
    assert waiting(slots, 1)
    slots.release("x")
    assert broken.done.wait(5)
    assert isinstance(broken.error, KeyboardInterrupt)
    assert_settled(slots, 1)


def test_a_clock_fault_at_queueing_leaves_no_waiter():
    def broken_clock():
        raise OSError("clock unavailable")

    slots = FairSlots(1, POLL, clock=broken_clock)
    with pytest.raises(OSError):
        slots.acquire("a", lambda: True)
    assert (slots._free, slots._held, slots._waiting, slots._queued_at) == (1, {}, {}, {})


@pytest.mark.parametrize(("step", "most"), [(0.001, GRANT_MEMORY_TENANTS), (0.125, 80)])
def test_last_grant_map_bounded(step, most):
    now = [0.0]
    slots = FairSlots(2, POLL, clock=lambda: now[0])
    for number in range(10000):
        tenant = f"tenant-{number}"
        assert slots.acquire(tenant, lambda: True)
        slots.release(tenant)
        assert len(slots._last_grant) <= most
        now[0] += step
    assert len(slots._last_grant) == most
    assert_settled(slots, 2)
    now[0] += GRANT_MEMORY_SECONDS
    assert slots.acquire("late", lambda: True)
    slots.release("late")
    assert list(slots._last_grant) == ["late"]
    assert_settled(slots, 2)


def test_a_released_tenant_keeps_its_grant_record_within_the_memory_bound():
    slots = FairSlots(1, POLL)
    for tenant in ("victim", "one-call"):
        assert slots.acquire(tenant, lambda: True)
        slots.release(tenant)
    assert slots.acquire("x", lambda: True)
    one_call = Waiter(slots, "one-call")
    assert waiting(slots, 1)
    victim = Waiter(slots, "victim")
    assert waiting(slots, 2)
    slots.release("x")
    assert granted(victim)
    assert not one_call.done.is_set()
    slots.release("victim")
    assert granted(one_call)
    slots.release("one-call")
    assert_settled(slots, 1)


class OneCallTenants:
    def __init__(self, slots, count):
        self.slots = slots
        self.stop = threading.Event()
        self.threads = [threading.Thread(target=self._loop, args=(f"one-call-{number}",)) for number in range(count)]
        for thread in self.threads:
            thread.start()

    def _loop(self, tenant):
        while not self.stop.is_set():
            if self.slots.acquire(tenant, lambda: not self.stop.is_set()):
                time.sleep(0.01)
                self.slots.release(tenant)

    def end(self):
        self.stop.set()
        for thread in self.threads:
            thread.join(5)
        assert not any(thread.is_alive() for thread in self.threads)


@pytest.mark.parametrize("frees_other_slot", [True, False])
def test_one_call_tenants_cannot_keep_an_aged_waiter_waiting(frees_other_slot):
    slots = FairSlots(4, POLL)
    assert slots.acquire("victim", lambda: True)
    crowd = OneCallTenants(slots, 4)
    try:
        time.sleep(0.2)
        began = time.monotonic()
        second = Waiter(slots, "victim")
        if frees_other_slot:
            time.sleep(0.5)
            slots.release("victim")
        assert second.done.wait(AGED_WAIT_SECONDS + 1)
        assert second.result
        assert time.monotonic() - began < AGED_WAIT_SECONDS + 1
    finally:
        crowd.end()
    slots.release("victim")
    if not frees_other_slot:
        slots.release("victim")
    assert_settled(slots, 4)


def test_aged_waiters_of_a_stalled_tenant_still_yield_to_a_victim_holding_none():
    slots = FairSlots(2, POLL, aged=0.2)
    for _ in range(2):
        slots.acquire("noisy", lambda: True)
    more_noisy = [Waiter(slots, "noisy") for _ in range(2)]
    assert waiting(slots, 2)
    time.sleep(0.3)
    victim = Waiter(slots, "victim")
    assert waiting(slots, 3)
    time.sleep(0.3)
    slots.release("noisy")
    assert granted(victim)
    assert not any(waiter.done.is_set() for waiter in more_noisy)
    slots.release("noisy")
    slots.release("victim")
    for waiter in more_noisy:
        assert granted(waiter)
        slots.release("noisy")
    assert_settled(slots, 2)


def test_aged_waiters_of_tenants_granted_before_do_not_pass_a_victim_holding_none():
    slots = FairSlots(4, POLL, aged=0.2)
    stall = 1.0
    tenants = [f"stalling-{number}" for number in range(4)]
    for tenant in tenants:
        assert slots.acquire(tenant, lambda: True)

    def stalled_call(tenant):
        if slots.acquire(tenant, lambda: True):
            time.sleep(stall)
            slots.release(tenant)

    callers = [threading.Thread(target=stalled_call, args=(tenant,)) for tenant in tenants for _ in range(2)]
    for caller in callers:
        caller.start()
    assert waiting(slots, 8)
    time.sleep(0.3)
    victim = Waiter(slots, "victim")
    assert waiting(slots, 9)
    time.sleep(0.3)
    for tenant in tenants:
        slots.release(tenant)
    assert victim.done.wait(stall / 2)
    assert victim.result
    slots.release("victim")
    for caller in callers:
        caller.join(stall * 3 + 2)
    assert not any(caller.is_alive() for caller in callers)
    assert_settled(slots, 4)


class CountingCondition(threading.Condition):
    def __init__(self):
        super().__init__()
        self.wakeups = 0

    def wait(self, timeout=None):
        woken = super().wait(timeout)
        self.wakeups += 1
        return woken


def test_wakeups_per_grant_bounded():
    slots = FairSlots(4, 30)
    slots._condition = CountingCondition()
    for tenant in "abcd":
        slots.acquire(tenant, lambda: True)
    stop = threading.Event()
    waiters = [Waiter(slots, f"w{number}", lambda: not stop.is_set()) for number in range(16)]
    assert waiting(slots, 16)
    before = slots._condition.wakeups
    slots.release("a")
    assert waiting(slots, 15)
    time.sleep(0.2)
    with slots._condition:
        assert slots._condition.wakeups - before <= 16
    stop.set()
    with slots._condition:
        slots._condition.notify_all()
    for waiter in waiters:
        assert waiter.done.wait(5)
        if waiter.result:
            slots.release(waiter.tenant)
    for tenant in "bcd":
        slots.release(tenant)
    assert sum(bool(waiter.result) for waiter in waiters) == 1
    assert_settled(slots, 4)


def test_a_stalled_tenant_gives_the_first_freed_slot_to_the_victim():
    slots = FairSlots(4, POLL)
    for _ in range(4):
        slots.acquire("noisy", lambda: True)
    more_noisy = [Waiter(slots, "noisy") for _ in range(4)]
    assert waiting(slots, 4)
    victim = Waiter(slots, "victim")
    assert waiting(slots, 5)
    slots.release("noisy")
    assert granted(victim)
    assert not any(waiter.done.is_set() for waiter in more_noisy)
    for _ in range(3):
        slots.release("noisy")
    slots.release("victim")
    for waiter in more_noisy:
        assert granted(waiter)
        slots.release("noisy")
    assert_settled(slots, 4)


def test_slots_are_conserved_under_random_acquire_release_and_cancel():
    slots = FairSlots(4, 0.01)
    start = threading.Barrier(24)
    failures = []

    def call(seed):
        rng = random.Random(seed)
        start.wait()
        for _ in range(100):
            tenant = rng.choice("abcdef")
            cancel_after = time.monotonic() + rng.choice((0.0, 0.005, 1.0))
            if slots.acquire(tenant, lambda until=cancel_after: time.monotonic() < until):
                if slots._free < 0:
                    failures.append(slots._free)
                slots.release(tenant)

    threads = [threading.Thread(target=call, args=(seed,)) for seed in range(24)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(60)
    assert failures == []
    assert_settled(slots, 4)
