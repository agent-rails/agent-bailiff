import logging

import pytest

from agent_bailiff.custodian.config import DEFAULT_INFLIGHT_MAX, DEFAULT_INFLIGHT_MAX_BYTES, DEFAULT_INFLIGHT_PER_TENANT
from agent_bailiff.custodian.inflight import (
    CredentialKey,
    InflightFull,
    InflightRelease,
    InflightReleases,
    tenant_byte_share,
)

TTL = 60_000_000_000
ENTRY = object()
CREDENTIAL = CredentialKey("tenant-a", "deploy-api", "deploy.example", b"g" * 12)


class Clock:
    def __init__(self):
        self.now = 1_000

    def __call__(self):
        return self.now


@pytest.fixture
def clock():
    return Clock()


def make(clock, max_entries=4, max_bytes=1024, per_tenant=4, ttl_ns=TTL):
    return InflightReleases(
        max_entries=max_entries, max_bytes=max_bytes, per_tenant=per_tenant, ttl_ns=ttl_ns, monotonic_ns=clock
    )


def committed(
    inflight, key, tenant="tenant-a", value="Bearer secret-value-1", entry_id="release-1", credential=CREDENTIAL
):
    reservation = inflight.reserve(key, tenant, value)
    inflight.commit(reservation, entry_id, ENTRY, credential)
    return reservation


@pytest.mark.parametrize("name", ["max_entries", "max_bytes", "per_tenant", "ttl_ns"])
@pytest.mark.parametrize("value", [0, -1, True, 1.5])
def test_bounds_must_be_positive_integers(clock, name, value):
    with pytest.raises(ValueError):
        make(clock, **{name: value})


def test_a_committed_release_is_taken_once(clock):
    inflight = make(clock)
    committed(inflight, "k1")
    release = inflight.take("k1")
    assert release == InflightRelease("Bearer secret-value-1", "tenant-a", "release-1", ENTRY, CREDENTIAL, 1_000 + TTL)
    assert inflight.take("k1") is None


def test_commit_carries_the_credential_key(clock):
    inflight = make(clock)
    committed(inflight, "k1")
    credential = inflight.take("k1").credential
    assert credential == CREDENTIAL
    assert credential.store_key == ("tenant-a", "deploy-api", "deploy.example")
    assert "ggg" not in repr(credential)


def test_an_effector_commit_carries_no_credential_key(clock):
    inflight = make(clock)
    committed(inflight, "k1", credential=None)
    assert inflight.take("k1").credential is None


def test_the_header_value_is_not_in_the_repr(clock):
    inflight = make(clock)
    reservation = inflight.reserve("k1", "tenant-a", "Bearer secret-value-1")
    assert "secret-value" not in repr(reservation)
    inflight.commit(reservation, "release-1", ENTRY, CREDENTIAL)
    assert "secret-value" not in repr(inflight.take("k1"))


def test_a_wrong_key_leaves_the_entry(clock):
    inflight = make(clock)
    committed(inflight, "k1")
    assert inflight.take("k2") is None
    assert inflight.take("k1") is not None


def test_a_pending_reservation_is_not_takeable(clock):
    inflight = make(clock)
    reservation = inflight.reserve("k1", "tenant-a", "Bearer secret-value-1")
    assert inflight.take("k1") is None
    inflight.commit(reservation, "release-1", ENTRY, CREDENTIAL)
    assert inflight.take("k1") is not None


def test_a_duplicate_key_is_refused(clock):
    inflight = make(clock)
    inflight.reserve("k1", "tenant-a", "Bearer secret-value-1")
    with pytest.raises(ValueError):
        inflight.reserve("k1", "tenant-a", "Bearer secret-value-1")
    committed(inflight, "k2")
    with pytest.raises(ValueError):
        inflight.reserve("k2", "tenant-a", "Bearer secret-value-1")


def test_the_entry_count_is_bounded(clock):
    inflight = make(clock, max_entries=2)
    committed(inflight, "k1")
    inflight.reserve("k2", "tenant-b", "Bearer secret-value-1")
    with pytest.raises(InflightFull):
        inflight.reserve("k3", "tenant-c", "Bearer secret-value-1")
    inflight.take("k1")
    inflight.reserve("k3", "tenant-c", "Bearer secret-value-1")


def test_the_byte_total_is_bounded(clock):
    inflight = make(clock, max_bytes=40)
    first = inflight.reserve("k1", "tenant-a", "x" * 30)
    with pytest.raises(InflightFull):
        inflight.reserve("k2", "tenant-b", "y" * 11)
    inflight.reserve("k2", "tenant-b", "y" * 10)
    inflight.discard(first)
    inflight.reserve("k3", "tenant-c", "z" * 30)


def test_a_full_tenant_does_not_block_another_tenant(clock):
    inflight = make(clock, per_tenant=2)
    committed(inflight, "k1", tenant="tenant-a")
    inflight.reserve("k2", "tenant-a", "Bearer secret-value-1")
    with pytest.raises(InflightFull):
        inflight.reserve("k3", "tenant-a", "Bearer secret-value-1")
    inflight.reserve("k3", "tenant-b", "Bearer secret-value-1")
    inflight.take("k1")
    inflight.reserve("k4", "tenant-a", "Bearer secret-value-1")


def defaults(clock):
    return make(
        clock,
        max_entries=DEFAULT_INFLIGHT_MAX,
        max_bytes=DEFAULT_INFLIGHT_MAX_BYTES,
        per_tenant=DEFAULT_INFLIGHT_PER_TENANT,
    )


HEADER_16_KIB = "Bearer " + "a" * (16384 - len("Bearer "))


def test_the_tenant_byte_share_at_defaults_is_one_mib():
    assert tenant_byte_share(DEFAULT_INFLIGHT_MAX_BYTES, DEFAULT_INFLIGHT_PER_TENANT, DEFAULT_INFLIGHT_MAX) == 1048576
    assert tenant_byte_share(1024, 4, 4) == 1024
    assert tenant_byte_share(7, 1, 8) == 0


def test_a_tenant_with_16_kib_headers_cannot_fill_another_tenants_room_at_defaults(clock):
    inflight = defaults(clock)
    admitted = 0
    for index in range(DEFAULT_INFLIGHT_PER_TENANT):
        try:
            inflight.reserve(f"a{index}", "tenant-a", HEADER_16_KIB)
        except InflightFull as refused:
            assert str(refused) == "in-flight release byte share for the tenant is full"
        else:
            admitted += 1
    assert admitted == 64
    for index in range(64):
        inflight.reserve(f"b{index}", "tenant-b", HEADER_16_KIB)
    inflight.reserve("c0", "tenant-c", "Bearer secret-value-1")


def test_the_entry_quota_still_binds_below_the_byte_share(clock):
    inflight = make(clock, max_entries=8, max_bytes=8192, per_tenant=2)
    inflight.reserve("k1", "tenant-a", "x")
    inflight.reserve("k2", "tenant-a", "x")
    with pytest.raises(InflightFull, match="quota for the tenant is full"):
        inflight.reserve("k3", "tenant-a", "x")


def test_secret_at_share_allows_one_in_flight(clock):
    inflight = make(clock, max_entries=4, max_bytes=1024, per_tenant=2)
    inflight.reserve("k1", "tenant-a", "x" * 512)
    with pytest.raises(InflightFull, match="byte share for the tenant is full"):
        inflight.reserve("k2", "tenant-a", "y")
    inflight.reserve("k2", "tenant-b", "y" * 512)


def free_by_take(inflight, clock, reservation):
    inflight.commit(reservation, "release-1", ENTRY, CREDENTIAL)
    assert inflight.take(reservation.key) is not None


def free_by_discard(inflight, clock, reservation):
    inflight.discard(reservation)


def free_by_sweep(inflight, clock, reservation):
    inflight.commit(reservation, "release-1", ENTRY, CREDENTIAL)
    clock.now += TTL
    assert inflight.sweep() == 1


@pytest.mark.parametrize("free", [free_by_take, free_by_discard, free_by_sweep])
def test_freeing_a_release_returns_its_bytes_to_the_tenant_share(clock, free):
    inflight = make(clock, max_entries=8, max_bytes=2048, per_tenant=4)
    first = inflight.reserve("k1", "tenant-a", "x" * 600)
    inflight.reserve("k2", "tenant-a", "x" * 400)
    with pytest.raises(InflightFull, match="byte share"):
        inflight.reserve("k3", "tenant-a", "z" * 25)
    free(inflight, clock, first)
    inflight.reserve("k3", "tenant-a", "z" * 624)


@pytest.mark.parametrize("free", [free_by_take, free_by_discard, free_by_sweep])
def test_a_tenant_leaves_the_byte_accounting_with_its_last_credential_release(clock, free):
    inflight = make(clock, max_entries=8, max_bytes=2048, per_tenant=4)
    free(inflight, clock, inflight.reserve("k1", "tenant-a", "x" * 600))
    assert inflight._tenants == {} and inflight._bytes == 0


def test_discard_frees_a_pending_reservation(clock):
    inflight = make(clock, max_entries=1)
    reservation = inflight.reserve("k1", "tenant-a", "Bearer secret-value-1")
    inflight.discard(reservation)
    assert inflight.take("k1") is None
    inflight.reserve("k1", "tenant-a", "Bearer secret-value-1")


def test_a_reservation_is_committed_or_discarded_once(clock):
    inflight = make(clock)
    reservation = committed(inflight, "k1")
    with pytest.raises(ValueError):
        inflight.commit(reservation, "release-2", ENTRY, CREDENTIAL)
    with pytest.raises(ValueError):
        inflight.discard(reservation)
    assert inflight.take("k1").release_entry_id == "release-1"


def test_a_stale_reservation_never_touches_a_newer_one(clock):
    inflight = make(clock)
    stale = inflight.reserve("k1", "tenant-a", "Bearer secret-value-1")
    inflight.discard(stale)
    committed(inflight, "k1", entry_id="release-2")
    with pytest.raises(ValueError):
        inflight.discard(stale)
    assert inflight.take("k1").release_entry_id == "release-2"


def test_an_expired_release_is_not_taken(clock):
    inflight = make(clock)
    committed(inflight, "k1")
    clock.now += TTL
    assert inflight.take("k1") is None


def test_the_sweep_removes_expired_releases_and_returns_the_count(clock):
    inflight = make(clock, max_entries=3)
    committed(inflight, "k1")
    committed(inflight, "k2")
    clock.now += 5
    committed(inflight, "k3")
    clock.now += TTL - 4
    assert inflight.sweep() == 2
    assert inflight.sweep() == 0
    assert inflight.take("k3") is not None


def test_pending_reservations_are_never_swept(clock):
    inflight = make(clock)
    reservation = inflight.reserve("k1", "tenant-a", "Bearer secret-value-1")
    clock.now += 10 * TTL
    assert inflight.sweep() == 0
    inflight.commit(reservation, "release-1", ENTRY, CREDENTIAL)
    assert inflight.take("k1").expires_at == clock.now + TTL


def test_a_reserve_sweeps_and_warns_with_the_count(clock, caplog):
    inflight = make(clock, max_entries=2)
    committed(inflight, "k1")
    committed(inflight, "k2")
    clock.now += TTL
    with caplog.at_level(logging.WARNING, logger="agent_bailiff.custodian.inflight"):
        inflight.reserve("k3", "tenant-a", "Bearer secret-value-1")
    assert "2 in-flight releases expired unmatched" in caplog.text
    assert "secret-value" not in caplog.text


def test_a_take_sweeps_expired_releases_and_warns_with_the_count(clock, caplog):
    inflight = make(clock, max_entries=3)
    committed(inflight, "k1")
    clock.now += 5
    committed(inflight, "k2")
    clock.now += TTL - 5
    with caplog.at_level(logging.WARNING, logger="agent_bailiff.custodian.inflight"):
        assert inflight.take("k2") is not None
    assert "1 in-flight releases expired unmatched" in caplog.text
    assert inflight.sweep() == 0
    committed(inflight, "k1", entry_id="release-2")
    assert inflight.take("k1").release_entry_id == "release-2"
