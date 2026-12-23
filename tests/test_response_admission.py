import random
import threading

import pytest

from agent_bailiff.adapters.agentgateway.admission import TenantCounts, TenantPlaces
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
    counts = TenantCounts(lambda: now[0], 10.0)
    assert counts.add("a") == ({"a": 1}, 1)
    now[0] = 101.0
    assert [counts.add(tenant) for tenant in "aba"] == [None, None, None]
    now[0] = 110.0
    assert counts.add("c") == ({"a": 2, "b": 1, "c": 1}, 5)
    now[0] = 120.0
    assert counts.add("b") == ({"b": 1}, 6)
