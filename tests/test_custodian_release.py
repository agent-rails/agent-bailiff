import base64
import hashlib
import json
import logging
import os
import sqlite3
import threading
from dataclasses import asdict

import pytest
import test_custodian
import test_custodian_echo
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from test_custodian import CUSTODIAN_BINDINGS, DEPLOY_SECRET, Refused, Released, custodian_entries
from test_decide import CUSTODIAN_ID, DECIDE_KEY, MAX_PROOF_AGE, NOW, TENANT, Suspension, make_request, make_root

from agent_bailiff.custodian import ClaimsStore, ClaimsUnavailable, LocalBackend
from agent_bailiff.custodian import custodian as custodian_module
from agent_bailiff.custodian.backend import BackendError
from agent_bailiff.custodian.bindings import BindingTable, BindingTableError, CredentialBinding, EffectorBinding
from agent_bailiff.custodian.claims import EchoedSecretRecord, EchoTrip
from agent_bailiff.custodian.custodian import ResponseRefused
from agent_bailiff.custodian.release import (
    RELEASE_FIELDS,
    RELEASE_HEADER,
    RELEASE_LIFETIME,
    RELEASE_TYP,
    Release,
    ReleaseSigner,
    verify_release,
)
from agent_bailiff.custodian.store import trip_context
from agent_bailiff.decide import CostTable, TargetBinding
from agent_bailiff.decide.clearance import CLEARANCE_TYP, decode_clearance
from agent_bailiff.docket.entry import ENTRY_TYP
from agent_bailiff.signing import Refused as SigningRefused
from agent_bailiff.signing import sign

make_custodian = test_custodian.make_custodian
make_decider = test_custodian.make_decider
open_docket = test_custodian.open_docket
issue = test_custodian.issue
private = test_custodian.private
reader = test_custodian.reader
sink = test_custodian.sink
state = test_custodian.state
workdir = test_custodian.workdir
writer = test_custodian.writer
ledger_path = test_custodian.ledger_path

CATALOG = "c" * 43
RELEASE_KEY = Ed25519PrivateKey.from_private_bytes(bytes(range(9, 41)))
RELEASE_KID = "custodian-release-1"
PINNED = {RELEASE_KID: RELEASE_KEY.public_key()}
EFFECTOR_BINDINGS = (
    EffectorBinding(TENANT, "deploy.service", "env/staging/*", "deploy-api", "deploy", CATALOG),
    *CUSTODIAN_BINDINGS[1:],
)


def signer():
    return ReleaseSigner(CUSTODIAN_ID, RELEASE_KEY, RELEASE_KID)


def verified(token, now=NOW + 1, aud="deploy-api"):
    return verify_release(token, PINNED, now=now, expected_aud=aud, expected_iss=CUSTODIAN_ID, skew_seconds=5)


def test_an_effector_binding_releases_a_signed_release_instead_of_a_credential(make_custodian, issue, workdir):
    request, token = issue()
    custodian = make_custodian(bindings=EFFECTOR_BINDINGS, release_signer=signer())
    result = custodian.release(token, request, "deploy", NOW + 1)
    assert isinstance(result, Released)
    assert (result.header_name, result.tier) == (RELEASE_HEADER, "effector")
    release = verified(result.header_value)
    clearance = decode_clearance(token, {"decide-1": DECIDE_KEY.public_key()}, max_lifetime=MAX_PROOF_AGE)
    assert (release.op_id, release.tool, release.resource) == (clearance.op_id, clearance.tool, clearance.resource)
    assert (release.args_digest, release.tenant, release.task) == (clearance.args_digest, TENANT, clearance.task)
    assert (release.aud, release.iss, release.catalog, release.clearance) == (
        "deploy-api",
        CUSTODIAN_ID,
        CATALOG,
        token,
    )
    assert release.exp == min(clearance.exp, NOW + 1 + RELEASE_LIFETIME)
    [entry] = [item for item in custodian_entries(workdir) if item.decision == "release"]
    assert (entry.credential_tier, entry.entry_id) == ("effector", release.entry_id)


def test_an_effector_release_does_not_compare_its_cluster_target_with_the_service(make_custodian, issue):
    request, token = issue()
    custodian = make_custodian(bindings=EFFECTOR_BINDINGS, release_signer=signer())
    result = custodian.release(token, request, "effector", NOW + 1)
    assert isinstance(result, Released)
    assert result.tier == "effector"


def test_an_effector_release_never_reads_the_credential_store(make_custodian, issue, monkeypatch):
    request, token = issue()
    custodian = make_custodian(bindings=EFFECTOR_BINDINGS, release_signer=signer())

    def no_decrypt(*args):
        raise AssertionError("the credential store must not be read")

    monkeypatch.setattr(custodian, "_decrypt", no_decrypt)
    assert isinstance(custodian.release(token, request, "deploy", NOW + 1), Released)


def test_without_a_signer_the_release_is_refused_and_the_operation_is_not_spent(make_custodian, issue):
    request, token = issue()
    assert make_custodian(bindings=EFFECTOR_BINDINGS).release(token, request, "deploy", NOW + 1) == Refused(
        "release_unavailable"
    )
    assert isinstance(
        make_custodian(bindings=EFFECTOR_BINDINGS, release_signer=signer()).release(token, request, "deploy", NOW + 2),
        Released,
    )


def test_a_suspended_custodian_refuses_an_effector_release_without_spending_it(make_custodian, issue):
    request, token = issue()
    suspended = make_custodian(bindings=EFFECTOR_BINDINGS, release_signer=signer(), suspension=Suspension(True))
    assert suspended.release(token, request, "deploy", NOW + 1) == Refused("suspended")
    assert isinstance(
        make_custodian(bindings=EFFECTOR_BINDINGS, release_signer=signer()).release(token, request, "deploy", NOW + 2),
        Released,
    )


def test_an_effector_release_is_claimed_once(make_custodian, issue):
    request, token = issue()
    custodian = make_custodian(bindings=EFFECTOR_BINDINGS, release_signer=signer())
    assert isinstance(custodian.release(token, request, "deploy", NOW + 1), Released)
    assert custodian.release(token, request, "deploy", NOW + 2) == Refused("already_issued")


def release_body(**overrides):
    body = {
        "iss": CUSTODIAN_ID,
        "aud": "deploy-api",
        "iat": NOW,
        "exp": NOW + RELEASE_LIFETIME,
        "op_id": "op-1",
        "tenant": TENANT,
        "task": "task-1",
        "tool": "deploy.service",
        "resource": "env/staging/api",
        "args_digest": "d" * 43,
        "catalog": CATALOG,
        "clearance": "clearance-token",
        "entry_id": "e" * 32,
    }
    body.update(overrides)
    return body


def signed(body, key=RELEASE_KEY, kid=RELEASE_KID):
    return sign(key, kid, RELEASE_TYP, body)


def test_a_valid_release_verifies():
    assert verified(signed(release_body())) == Release(**release_body())


@pytest.mark.parametrize(
    ("token", "now", "aud", "reason"),
    [
        (signed(release_body(aud="other")), NOW + 1, "deploy-api", "wrong_audience"),
        (signed(release_body(iss="other")), NOW + 1, "deploy-api", "wrong_issuer"),
        (signed(release_body()), NOW + RELEASE_LIFETIME, "deploy-api", "expired"),
        (signed(release_body(iat=NOW + 10, exp=NOW + 20)), NOW, "deploy-api", "not_yet_valid"),
        (signed(release_body(exp=NOW + RELEASE_LIFETIME + 1)), NOW + 1, "deploy-api", "lifetime_exceeded"),
        (signed(release_body(exp=NOW)), NOW, "deploy-api", "invalid_field"),
        (signed(release_body(tool="")), NOW + 1, "deploy-api", "invalid_field"),
        (signed(release_body(), key=Ed25519PrivateKey.generate(), kid="other"), NOW + 1, "deploy-api", "unknown_kid"),
        (signed(release_body(), key=Ed25519PrivateKey.generate()), NOW + 1, "deploy-api", "bad_signature"),
        ("x" * 20000, NOW + 1, "deploy-api", "oversized"),
        (None, NOW + 1, "deploy-api", "malformed"),
    ],
)
def test_invalid_releases_are_refused(token, now, aud, reason):
    result = verified(token, now=now, aud=aud)
    assert isinstance(result, SigningRefused) and result.reason == reason, result


@pytest.mark.parametrize("typ", [ENTRY_TYP, CLEARANCE_TYP])
def test_a_release_body_signed_by_the_release_key_as_another_record_type_is_refused(typ):
    result = verified(sign(RELEASE_KEY, RELEASE_KID, typ, release_body()))
    assert isinstance(result, SigningRefused) and result.reason == "wrong_typ", result


def test_a_release_with_an_extra_or_missing_field_is_refused():
    extra = signed({**release_body(), "credential": "x"})
    missing_body = release_body()
    del missing_body["catalog"]
    for token in (extra, signed(missing_body)):
        result = verified(token)
        assert isinstance(result, SigningRefused), result


def test_the_release_fields_are_fixed():
    assert set(asdict(Release(**release_body()))) == RELEASE_FIELDS


def test_the_binding_table_loads_effector_bindings(tmp_path):
    path = tmp_path / "bindings.json"
    effector = {
        "tenant": TENANT,
        "tool": "k8s.deployments.scale",
        "resource": "k8s/staging/deployments/*",
        "credential_id": "effector.homelab",
        "target": "cluster.homelab",
        "catalog": CATALOG,
    }
    path.write_text(json.dumps({"bindings": [effector]}))
    os.chmod(path, 0o600)
    table = BindingTable.load(path)
    assert table.bindings == (EffectorBinding(**effector),)
    assert table.credential_bindings == ()
    path.write_text(json.dumps({"bindings": [{**effector, "catalog": "short"}]}))
    with pytest.raises(BindingTableError, match="catalog"):
        BindingTable.load(path)


def test_a_mixed_table_lists_only_credential_bindings_as_credentials():
    table = BindingTable(EFFECTOR_BINDINGS)
    assert table.credential_bindings == CUSTODIAN_BINDINGS[1:]


def test_an_oversized_release_is_refused_before_the_operation_is_claimed(make_custodian, issue, monkeypatch):
    from agent_bailiff.custodian import release as release_module

    request, token = issue()
    monkeypatch.setattr(release_module, "MAX_RELEASE_BYTES", 10)
    custodian = make_custodian(bindings=EFFECTOR_BINDINGS, release_signer=signer())
    assert custodian.release(token, request, "deploy", NOW + 1) == Refused("release_too_large")
    monkeypatch.undo()
    assert isinstance(custodian.release(token, request, "deploy", NOW + 2), Released)


DEPLOY_KEY = (TENANT, "deploy-api", "deploy")
ROTATED_SECRET = b"Bearer rotated-secret-value"
RESTORED = "re-stored the echoed secret"


def tripped_custodian(make_custodian, issue, **options):
    custodian, token, _ = test_custodian_echo.released(make_custodian, issue, **options)
    test_custodian_echo.echo(custodian, token)
    return custodian


def release_next(custodian, issue, nonce, now=NOW + 3, task_id="task-1"):
    request, token = issue(make_root(task_id=task_id), nonce=nonce)
    return custodian.release(token, request, "deploy", now)


def custodian_reasons(workdir):
    return [entry.reason for entry in custodian_entries(workdir)]


def trip_row(state, key):
    store = test_custodian_echo.open_store(state)
    try:
        seal = store.seal_trip(*key, DEPLOY_SECRET.decode())
    finally:
        store.close()
    claims = ClaimsStore.open(state / "claims.db")
    try:
        claims.trip_echoes((EchoTrip(*key, b"g" * 12, seal, NOW, "alert-1"),))
    finally:
        claims.close()


def set_wrapped_key(state, wrapped_key):
    connection = sqlite3.connect(state / "claims.db")
    try:
        connection.execute("UPDATE echo_trips SET wrapped_key = ?", (wrapped_key,))
        connection.commit()
    finally:
        connection.close()


class FailingTripWrites:
    def __init__(self, connection, code, name):
        self.connection = connection
        self.code = code
        self.name = name

    @property
    def in_transaction(self):
        return self.connection.in_transaction

    def execute(self, sql, parameters=()):
        if sql.startswith("INSERT INTO echo_trips"):
            error = sqlite3.OperationalError(self.name)
            error.sqlite_errorcode = self.code
            error.sqlite_errorname = self.name
            raise error
        return self.connection.execute(sql, parameters)

    def close(self):
        self.connection.close()


def test_a_tripped_credential_is_refused_before_it_is_claimed_and_recorded_once(make_custodian, issue, state, workdir):
    custodian = tripped_custodian(make_custodian, issue)
    request, token = issue(nonce="n-2")
    assert custodian.release(token, request, "deploy", NOW + 3) == Refused("echo_breaker_open")
    assert custodian.release(token, request, "deploy", NOW + 4) == Refused("echo_breaker_open")
    assert custodian_reasons(workdir) == ["ok", "credential_echo", "echo_breaker_tripped", "echo_breaker_open"]
    assert custodian_entries(workdir)[-1].decision == "refuse"
    test_custodian_echo.put(state, DEPLOY_KEY, ROTATED_SECRET)
    result = custodian.release(token, request, "deploy", NOW + 5)
    assert isinstance(result, Released) and result.header_value == ROTATED_SECRET.decode()


@pytest.mark.parametrize(
    ("key", "expected"),
    [
        (DEPLOY_KEY, Refused("echo_breaker_open")),
        (("tenant-b", "deploy-api", "deploy"), None),
        ((TENANT, "signer", "deploy"), None),
        ((TENANT, "deploy-api", "other.example"), None),
    ],
)
def test_only_the_tripped_store_key_is_refused(make_custodian, issue, state, key, expected):
    trip_row(state, key)
    request, token = issue()
    result = make_custodian().release(token, request, "deploy", NOW + 1)
    if expected is None:
        assert isinstance(result, Released)
    else:
        assert result == expected


@pytest.mark.parametrize(
    "restored",
    [DEPLOY_SECRET, b"Basic " + base64.b64encode(b"other-user:" + DEPLOY_SECRET.split(b" ", 1)[1])],
    ids=["same-header", "same-password-in-basic"],
)
def test_storing_the_same_secret_again_keeps_the_trip_and_logs_once(
    make_custodian, issue, state, workdir, caplog, restored
):
    custodian = tripped_custodian(make_custodian, issue)
    test_custodian_echo.put(state, DEPLOY_KEY, restored)
    with caplog.at_level(logging.ERROR, logger=custodian_module.__name__):
        for nonce in ("n-2", "n-3"):
            assert release_next(custodian, issue, nonce) == Refused("echo_breaker_open")
    trip = test_custodian_echo.tripped(state)[DEPLOY_KEY]
    assert trip.generation == test_custodian_echo.stored_generation(state, DEPLOY_KEY)
    assert [message for message in test_custodian_echo.custodian_messages(caplog) if RESTORED in message] == [
        f"tenant {TENANT!r} credential 'deploy-api' target 'deploy' {RESTORED}; its releases stay refused"
    ]
    assert custodian_reasons(workdir).count("echo_breaker_open") == 2


def test_storing_a_different_secret_clears_the_trip_and_records_the_reset(
    make_custodian, issue, state, workdir, caplog
):
    custodian = tripped_custodian(make_custodian, issue)
    test_custodian_echo.put(state, DEPLOY_KEY, ROTATED_SECRET)
    with caplog.at_level(logging.WARNING, logger=custodian_module.__name__):
        result = release_next(custodian, issue, "n-2")
    assert isinstance(result, Released) and result.header_value == ROTATED_SECRET.decode()
    assert test_custodian_echo.tripped(state) == {}
    entries = custodian_entries(workdir)
    assert [entry.reason for entry in entries] == [
        "ok",
        "credential_echo",
        "echo_breaker_tripped",
        "echo_breaker_reset",
        "ok",
    ]
    reset = entries[3]
    assert (reset.decision, reset.op_id, reset.tenant) == ("reset", result.op_id, TENANT)
    assert (
        f"echo breaker reset for tenant {TENANT!r} credential 'deploy-api' target 'deploy': a different "
        "secret is stored"
    ) in test_custodian_echo.custodian_messages(caplog)
    assert isinstance(release_next(custodian, issue, "n-3"), Released)
    assert custodian_reasons(workdir).count("echo_breaker_reset") == 1


def test_concurrent_clears_write_one_reset(make_custodian, issue, state, workdir):
    custodian = tripped_custodian(make_custodian, issue)
    test_custodian_echo.put(state, DEPLOY_KEY, ROTATED_SECRET)
    threads = 8
    issued = [issue(make_root(task_id=f"task-{index}"), nonce=f"n-{index}") for index in range(2, 2 + threads)]
    start = threading.Barrier(threads)
    results = [None] * threads

    def release(index):
        request, token = issued[index]
        start.wait(5)
        results[index] = custodian.release(token, request, "deploy", NOW + 3)

    workers = [threading.Thread(target=release, args=(index,)) for index in range(threads)]
    for worker in workers:
        worker.start()
    for worker in workers:
        worker.join(10)
        assert not worker.is_alive()
    assert all(isinstance(result, Released) for result in results), results
    assert custodian_reasons(workdir).count("echo_breaker_reset") == 1
    assert test_custodian_echo.tripped(state) == {}


@pytest.mark.parametrize("damage", ["corrupted", "other_kek"])
def test_a_trip_that_cannot_be_verified_keeps_refusing_after_a_new_secret(
    make_custodian, issue, state, workdir, tmp_path, caplog, damage
):
    custodian = tripped_custodian(make_custodian, issue)
    trip = test_custodian_echo.tripped(state)[DEPLOY_KEY]
    if damage == "corrupted":
        wrapped_key = bytes([trip.seal.wrapped_key[0] ^ 1]) + trip.seal.wrapped_key[1:]
    else:
        context = trip_context(*DEPLOY_KEY, trip.seal.version, hashlib.sha256(trip.seal.macs).digest())
        wrapped_key = LocalBackend.generate(tmp_path / "other-kek").wrap(os.urandom(32), context)
    set_wrapped_key(state, wrapped_key)
    test_custodian_echo.put(state, DEPLOY_KEY, ROTATED_SECRET)
    with caplog.at_level(logging.ERROR, logger=custodian_module.__name__):
        assert release_next(custodian, issue, "n-2") == Refused("echo_breaker_open")
    assert (
        f"echo trip for tenant {TENANT!r} credential 'deploy-api' target 'deploy' cannot be verified"
    ) in test_custodian_echo.custodian_messages(caplog)
    assert DEPLOY_KEY in test_custodian_echo.tripped(state)
    assert "echo_breaker_reset" not in custodian_reasons(workdir)


@pytest.mark.parametrize(
    ("code", "name"),
    [(sqlite3.SQLITE_FULL, "SQLITE_FULL"), (sqlite3.SQLITE_CANTOPEN, "SQLITE_CANTOPEN")],
)
def test_a_pending_trip_refuses_credential_releases_until_it_is_written(make_custodian, issue, state, code, name):
    custodian, token, _ = test_custodian_echo.released(make_custodian, issue)
    claims = custodian._claims
    real = claims._connection
    claims._connection = FailingTripWrites(real, code, name)
    test_custodian_echo.echo(custodian, token)
    assert test_custodian_echo.tripped(state) == {}
    assert release_next(custodian, issue, "n-2") == Refused("claims_unavailable")
    claims._connection = real
    assert release_next(custodian, issue, "n-3") == Refused("echo_breaker_open")
    assert list(test_custodian_echo.tripped(state)) == [DEPLOY_KEY]


def test_a_restart_before_a_pending_trip_is_written_loses_it(make_custodian, issue, state):
    custodian, token, _ = test_custodian_echo.released(make_custodian, issue)
    claims = custodian._claims
    claims._connection = FailingTripWrites(claims._connection, sqlite3.SQLITE_FULL, "SQLITE_FULL")
    test_custodian_echo.echo(custodian, token)
    assert release_next(custodian, issue, "n-2") == Refused("claims_unavailable")
    assert isinstance(release_next(make_custodian(), issue, "n-3"), Released)


def test_a_restart_keeps_a_written_trip(make_custodian, issue):
    tripped_custodian(make_custodian, issue)
    assert release_next(make_custodian(), issue, "n-2") == Refused("echo_breaker_open")


def echo_rotated(custodian, issue, nonce):
    request, token = issue(nonce=nonce)
    result = custodian.release(token, request, "deploy", NOW + 3)
    assert isinstance(result, Released) and result.header_value == ROTATED_SECRET.decode()
    checked = test_custodian_echo.check_response(
        custodian, token, test_custodian_echo.call_result(f"got {ROTATED_SECRET.decode()}"), NOW + 4
    )
    assert checked.result is not None


def trip_generations(state, key):
    claims = ClaimsStore.open(state / "claims.db")
    try:
        return {trip.generation for trip in claims.echo_trips() if trip.store_key == key}
    finally:
        claims.close()


def test_a_late_trip_of_an_older_generation_keeps_the_newer_generation_tripped(make_custodian, issue, state, workdir):
    custodian, token, _ = test_custodian_echo.released(make_custodian, issue)
    older = test_custodian_echo.stored_generation(state, DEPLOY_KEY)
    held = custodian.claim_response(token, 0, NOW + 2)
    late = custodian._own_echo_trip(held.credential, held.header_value, "alert-late", NOW + 2)
    test_custodian_echo.put(state, DEPLOY_KEY, ROTATED_SECRET)
    newer = test_custodian_echo.stored_generation(state, DEPLOY_KEY)
    echo_rotated(custodian, issue, "n-2")
    custodian._claims.trip_echoes(late)
    assert trip_generations(state, DEPLOY_KEY) == {older, newer}
    assert release_next(custodian, issue, "n-3", now=NOW + 5) == Refused("echo_breaker_open")
    assert trip_generations(state, DEPLOY_KEY) == {older, newer}
    assert "echo_breaker_reset" not in custodian_reasons(workdir)


def test_an_echo_after_a_rotation_waits_for_an_older_echo_and_both_trips_are_kept(make_custodian, issue, state):
    custodian, token, _ = test_custodian_echo.released(make_custodian, issue)
    claims = custodian._claims
    real = claims.trip_echoes
    entered = threading.Event()
    resume = threading.Event()
    calls = []

    def paused(trips, secret=None):
        calls.append(trips)
        if len(calls) == 1:
            entered.set()
            assert resume.wait(10)
        return real(trips, secret)

    claims.trip_echoes = paused
    late = threading.Thread(target=test_custodian_echo.echo, args=(custodian, token))
    late.start()
    assert entered.wait(10)
    test_custodian_echo.put(state, DEPLOY_KEY, ROTATED_SECRET)
    request, rotated_token = issue(nonce="n-2")
    result = custodian.release(rotated_token, request, "deploy", NOW + 3)
    assert isinstance(result, Released) and result.header_value == ROTATED_SECRET.decode()
    rotated_echo = test_custodian_echo.call_result(f"got {ROTATED_SECRET.decode()}")
    newer = threading.Thread(
        target=test_custodian_echo.check_response, args=(custodian, rotated_token, rotated_echo, NOW + 4)
    )
    newer.start()
    resume.set()
    for thread in (late, newer):
        thread.join(10)
        assert not thread.is_alive()
    assert len(calls) == 2
    assert len(trip_generations(state, DEPLOY_KEY)) == 2
    assert len(test_custodian_echo.echoed_secrets(state)) == 2
    assert release_next(custodian, issue, "n-3", now=NOW + 5) == Refused("echo_breaker_open")
    test_custodian_echo.put(state, DEPLOY_KEY, b"Bearer third-secret-value")
    assert isinstance(release_next(custodian, issue, "n-4", now=NOW + 6), Released)
    assert trip_generations(state, DEPLOY_KEY) == set()


class FailingWraps:
    def __init__(self, wrap, failures):
        self.real = wrap
        self.failures = failures
        self.calls = 0

    def wrap(self, key, context):
        self.calls += 1
        if self.calls <= self.failures:
            raise BackendError("kek backend down")
        return self.real(key, context)


def failing_wraps(monkeypatch, custodian, failures):
    wraps = FailingWraps(custodian._store._backend.wrap, failures)
    monkeypatch.setattr(custodian._store._backend, "wrap", wraps.wrap)
    return wraps


def test_an_echo_whose_trip_was_not_sealed_refuses_releases_until_it_is_written(
    make_custodian, issue, state, monkeypatch
):
    custodian, token, _ = test_custodian_echo.released(make_custodian, issue)
    failing_wraps(monkeypatch, custodian, 1)
    test_custodian_echo.echo(custodian, token)
    assert test_custodian_echo.tripped(state) == {}
    assert release_next(custodian, issue, "n-2") == Refused("echo_breaker_open")
    assert set(test_custodian_echo.tripped(state)) == {DEPLOY_KEY}
    assert release_next(custodian, issue, "n-3", now=NOW + 5) == Refused("echo_breaker_open")


def test_an_echo_whose_trip_cannot_be_sealed_keeps_refusing(make_custodian, issue, state, monkeypatch):
    custodian, token, _ = test_custodian_echo.released(make_custodian, issue)
    failing_wraps(monkeypatch, custodian, 3)
    test_custodian_echo.echo(custodian, token)
    assert release_next(custodian, issue, "n-2") == Refused("echo_breaker_open")
    assert release_next(custodian, issue, "n-3", now=NOW + 5) == Refused("echo_breaker_open")
    assert test_custodian_echo.tripped(state) == {}
    assert release_next(custodian, issue, "n-4", now=NOW + 6) == Refused("echo_breaker_open")
    assert set(test_custodian_echo.tripped(state)) == {DEPLOY_KEY}


def test_an_unsealed_echo_holds_its_secret_after_a_rotation_until_the_secret_is_burned(
    make_custodian, issue, state, monkeypatch
):
    custodian, token, _ = test_custodian_echo.released(make_custodian, issue)
    wraps = failing_wraps(monkeypatch, custodian, 100)
    test_custodian_echo.echo(custodian, token)
    test_custodian_echo.put(state, DEPLOY_KEY, ROTATED_SECRET)
    result = release_next(custodian, issue, "n-2")
    assert isinstance(result, Released) and result.header_value == ROTATED_SECRET.decode()
    test_custodian_echo.put(state, DEPLOY_KEY, DEPLOY_SECRET)
    assert release_next(custodian, issue, "n-3", now=NOW + 5) == Refused("echo_breaker_open")
    assert test_custodian_echo.echoed_secrets(state) == ()
    wraps.failures = 0
    assert release_next(custodian, issue, "n-4", now=NOW + 6) == Refused("echo_breaker_open")
    assert len(test_custodian_echo.echoed_secrets(state)) == 1
    test_custodian_echo.put(state, DEPLOY_KEY, ROTATED_SECRET)
    result = release_next(custodian, issue, "n-5", now=NOW + 7, task_id="task-2")
    assert isinstance(result, Released) and result.header_value == ROTATED_SECRET.decode()
    test_custodian_echo.put(state, DEPLOY_KEY, DEPLOY_SECRET)
    assert release_next(custodian, issue, "n-6", now=NOW + 8, task_id="task-2") == Refused("echoed_secret_retired")


SIBLING_DECIDE_BINDING = TargetBinding(
    TENANT, "deploy.scale", "env/staging/*", "deploy-copy", "copy.example", CUSTODIAN_ID
)
SIBLING_BINDING = CredentialBinding(
    TENANT, "deploy.scale", "env/staging/*", "deploy-copy", "copy.example", "Authorization", False
)


class WrapsAfter:
    def __init__(self, wrap, successes):
        self.real = wrap
        self.successes = successes
        self.failing = True

    def wrap(self, key, context):
        if self.failing and self.successes <= 0:
            raise BackendError("kek backend down")
        self.successes -= 1
        return self.real(key, context)


def sibling_issuer(make_decider, state):
    test_custodian_echo.put(state, test_custodian_echo.SIBLING_KEY, DEPLOY_SECRET)
    decider = make_decider(
        bindings=(*test_custodian.DECIDE_BINDINGS, SIBLING_DECIDE_BINDING),
        costs=CostTable(1, {"deploy.service": 1, "deploy.scale": 1}),
    )

    def issue(tool="deploy.service", nonce="n-1", task_id="task-1"):
        request = make_request(make_root(task_id=task_id), tool=tool, nonce=nonce)
        decision = decider.check(request, NOW)
        assert decision.allowed, decision.reason
        return request, decision.clearance

    return issue


def released_with_sibling(make_custodian, issue):
    return test_custodian_echo.released(make_custodian, issue, bindings=(*CUSTODIAN_BINDINGS, SIBLING_BINDING))


def test_a_sibling_whose_trip_was_not_sealed_is_refused_while_its_secret_is_held(
    make_custodian, make_decider, state, monkeypatch
):
    issue = sibling_issuer(make_decider, state)
    custodian, token, _ = released_with_sibling(make_custodian, issue)
    wraps = WrapsAfter(custodian._store._backend.wrap, 1)
    monkeypatch.setattr(custodian._store._backend, "wrap", wraps.wrap)
    test_custodian_echo.echo(custodian, token)
    assert test_custodian_echo.tripped(state) == {}
    request, sibling = issue(tool="deploy.scale", nonce="n-2")
    assert custodian.release(sibling, request, "copy.example", NOW + 3) == Refused("echo_breaker_open")
    wraps.failing = False
    request, sibling = issue(tool="deploy.scale", nonce="n-3")
    assert custodian.release(sibling, request, "copy.example", NOW + 4) == Refused("echoed_secret_retired")
    assert set(test_custodian_echo.tripped(state)) == {DEPLOY_KEY}


def test_a_secret_echoed_before_a_reset_stays_refused_when_it_is_stored_again(
    make_custodian, issue, state, workdir, caplog
):
    custodian = tripped_custodian(make_custodian, issue)
    test_custodian_echo.put(state, DEPLOY_KEY, ROTATED_SECRET)
    assert isinstance(release_next(custodian, issue, "n-2"), Released)
    assert test_custodian_echo.tripped(state) == {}
    test_custodian_echo.put(state, DEPLOY_KEY, DEPLOY_SECRET)
    with caplog.at_level(logging.ERROR, logger=custodian_module.__name__):
        assert release_next(custodian, issue, "n-3", now=NOW + 5) == Refused("echoed_secret_retired")
        assert release_next(custodian, issue, "n-4", now=NOW + 6) == Refused("echoed_secret_retired")
    assert (
        f"tenant {TENANT!r} credential 'deploy-api' target 'deploy' holds a secret an upstream echoed; "
        "rotate it at the provider and store a new secret"
    ) in test_custodian_echo.custodian_messages(caplog)
    assert custodian_reasons(workdir).count("echoed_secret_retired") == 2
    assert release_next(make_custodian(), issue, "n-5", now=NOW + 7) == Refused("echoed_secret_retired")


def test_an_echoed_secret_stored_again_under_another_scheme_is_refused(make_custodian, issue, state):
    custodian = tripped_custodian(make_custodian, issue)
    test_custodian_echo.put(state, DEPLOY_KEY, ROTATED_SECRET)
    assert isinstance(release_next(custodian, issue, "n-2"), Released)
    test_custodian_echo.put(state, DEPLOY_KEY, b"Token deploy-secret")
    assert release_next(custodian, issue, "n-3", now=NOW + 5) == Refused("echoed_secret_retired")


def test_an_echoed_secret_record_that_cannot_be_verified_refuses_the_tenant(
    make_custodian, issue, state, workdir, caplog
):
    custodian = tripped_custodian(make_custodian, issue)
    test_custodian_echo.put(state, DEPLOY_KEY, ROTATED_SECRET)
    assert isinstance(release_next(custodian, issue, "n-2"), Released)
    connection = sqlite3.connect(state / "claims.db")
    connection.execute("UPDATE echoed_secrets SET wrapped_key = ?", (b"x" * 60,))
    connection.commit()
    connection.close()
    fresh = make_custodian()
    with caplog.at_level(logging.ERROR, logger=custodian_module.__name__):
        assert release_next(fresh, issue, "n-3", now=NOW + 5) == Refused("echo_breaker_open")
    assert (
        f"echoed-secret record 1 of tenant {TENANT!r} cannot be verified; the tenant's releases are refused"
    ) in test_custodian_echo.custodian_messages(caplog)


def rotated_releases(custodian, issue, count):
    tokens = []
    for index in range(2, 2 + count):
        request, token = issue(make_root(task_id=f"task-{index}"), nonce=f"n-{index}")
        result = custodian.release(token, request, "deploy", NOW + 3)
        assert isinstance(result, Released) and result.header_value == ROTATED_SECRET.decode()
        tokens.append(token)
    return tokens


def echo_rotated_token(custodian, token):
    rotated = test_custodian_echo.call_result(f"got {ROTATED_SECRET.decode()}")
    checked = test_custodian_echo.check_response(custodian, token, rotated, NOW + 4)
    assert checked.result is not None


def burn(custodian, value, tenant=TENANT, alert_entry="alert-burned"):
    seal = custodian._store.seal_secret(tenant, value)
    custodian._claims.trip_echoes((), EchoedSecretRecord(tenant, seal, NOW, alert_entry))


def failing_unwraps(monkeypatch, custodian):
    real = custodian._store._backend.unwrap

    def unwrap(wrapped, context):
        if b"echoed-secret" in context:
            raise BackendError("kek backend down")
        return real(wrapped, context)

    monkeypatch.setattr(custodian._store._backend, "unwrap", unwrap)


def test_an_echo_while_a_record_cannot_be_verified_adds_no_record_and_keeps_its_secret_refused(
    make_custodian, issue, state, monkeypatch
):
    custodian = tripped_custodian(make_custodian, issue)
    test_custodian_echo.put(state, DEPLOY_KEY, ROTATED_SECRET)
    tokens = rotated_releases(custodian, issue, 4)
    burn(custodian, "Bearer another-burned-secret")
    with monkeypatch.context() as patched:
        failing_unwraps(patched, custodian)
        rows = []
        for token in tokens:
            echo_rotated_token(custodian, token)
            rows.append(len(test_custodian_echo.echoed_secrets(state)))
        assert rows == [2, 2, 2, 2]
        assert release_next(custodian, issue, "n-9", now=NOW + 5, task_id="task-9") == Refused("echo_breaker_open")
    assert release_next(custodian, issue, "n-10", now=NOW + 6, task_id="task-10") == Refused("echo_breaker_open")
    assert len(test_custodian_echo.echoed_secrets(state)) == 3
    assert set(test_custodian_echo.tripped(state)) == {DEPLOY_KEY}


class CountingSecretUnwraps:
    def __init__(self, unwrap):
        self.real = unwrap
        self.calls = 0

    def unwrap(self, wrapped, context):
        if b"echoed-secret" in context:
            self.calls += 1
        return self.real(wrapped, context)


def counting_secret_unwraps(monkeypatch, custodian):
    unwraps = CountingSecretUnwraps(custodian._store._backend.unwrap)
    monkeypatch.setattr(custodian._store._backend, "unwrap", unwraps.unwrap)
    return unwraps


def check_secret(custodian, key, value):
    try:
        custodian._check_echoed_secrets(key, value, b"g" * 12)
    except custodian_module._Refusal as refusal:
        return refusal.reason
    return None


def test_the_first_checks_of_many_credentials_unwrap_each_echoed_secret_record_once(make_custodian, monkeypatch):
    custodian = make_custodian()
    records, credentials = 20, 50
    for index in range(records):
        burn(custodian, f"Bearer burned-secret-{index:04d}")
    burn(custodian, "Bearer other-tenant-secret", tenant="tenant-b")
    unwraps = counting_secret_unwraps(monkeypatch, custodian)
    for index in range(credentials):
        key = (TENANT, f"credential-{index}", "deploy")
        assert check_secret(custodian, key, f"Bearer fresh-secret-{index:04d}") is None
    assert unwraps.calls == records
    assert check_secret(custodian, (TENANT, "late", "deploy"), "Bearer other-tenant-secret") is None
    retired = check_secret(custodian, (TENANT, "burned", "deploy"), "Bearer burned-secret-0007")
    assert retired == "echoed_secret_retired"
    burn(custodian, "Bearer burned-after-the-index")
    later = check_secret(custodian, (TENANT, "credential-0", "deploy"), "Bearer burned-after-the-index")
    assert later == "echoed_secret_retired"
    assert unwraps.calls == records + 1


def test_an_echoed_secret_record_moved_to_another_tenant_cannot_be_verified(make_custodian, state):
    custodian = make_custodian()
    burn(custodian, "Bearer burned-secret-value")
    connection = sqlite3.connect(state / "claims.db")
    connection.execute("UPDATE echoed_secrets SET tenant = 'tenant-b'")
    connection.commit()
    connection.close()
    key = ("tenant-b", "deploy-api", "deploy")
    assert check_secret(custodian, key, "Bearer burned-secret-value") == "echo_breaker_open"
    assert check_secret(custodian, key, "Bearer fresh-secret-value") == "echo_breaker_open"
    assert check_secret(custodian, DEPLOY_KEY, "Bearer burned-secret-value") is None


def test_an_echo_past_the_tenant_record_cap_is_held_and_logged(make_custodian, issue, state, monkeypatch, caplog):
    monkeypatch.setattr(custodian_module, "MAX_ECHOED_SECRETS_PER_TENANT", 1)
    custodian = tripped_custodian(make_custodian, issue)
    test_custodian_echo.put(state, DEPLOY_KEY, ROTATED_SECRET)
    [token] = rotated_releases(custodian, issue, 1)
    with caplog.at_level(logging.ERROR, logger=custodian_module.__name__):
        echo_rotated_token(custodian, token)
        assert release_next(custodian, issue, "n-9", now=NOW + 5, task_id="task-9") == Refused("echo_breaker_open")
    assert len(test_custodian_echo.echoed_secrets(state)) == 1
    assert (
        f"tenant {TENANT!r} has 1 echoed-secret records; a new echoed secret was not recorded, so it stays held and "
        "its releases are refused"
    ) in test_custodian_echo.custodian_messages(caplog)


def test_a_reset_the_docket_did_not_take_keeps_the_trip_and_refuses(make_custodian, issue, state, workdir, monkeypatch):
    custodian = tripped_custodian(make_custodian, issue)
    test_custodian_echo.put(state, DEPLOY_KEY, ROTATED_SECRET)
    real = custodian._docket.append
    refused = []

    def append(entry):
        if entry.reason == "echo_breaker_reset" and not refused:
            refused.append(entry)
            raise OSError("docket disk full")
        return real(entry)

    monkeypatch.setattr(custodian._docket, "append", append)
    assert release_next(custodian, issue, "n-2") == Refused("docket_unavailable")
    assert set(test_custodian_echo.tripped(state)) == {DEPLOY_KEY}
    assert "echo_breaker_reset" not in custodian_reasons(workdir)
    result = release_next(custodian, issue, "n-3", now=NOW + 5)
    assert isinstance(result, Released) and result.header_value == ROTATED_SECRET.decode()
    assert test_custodian_echo.tripped(state) == {}
    assert custodian_reasons(workdir)[-2:] == ["echo_breaker_reset", "ok"]


def test_siblings_are_not_tripped_before_the_echoed_secret_is_written_and_the_record_refuses_them(
    make_custodian, make_decider, state
):
    issue = sibling_issuer(make_decider, state)
    custodian, token, _ = released_with_sibling(make_custodian, issue)
    claims = custodian._claims
    real = claims._connection
    claims._connection = FailingTripWrites(real, sqlite3.SQLITE_FULL, "SQLITE_FULL")
    test_custodian_echo.echo(custodian, token)
    assert DEPLOY_KEY in {key for key, _ in claims._pending}
    assert test_custodian_echo.SIBLING_KEY not in {key for key, _ in claims._pending}
    request, sibling = issue(tool="deploy.scale", nonce="n-2")
    assert custodian.release(sibling, request, "copy.example", NOW + 3) == Refused("claims_unavailable")
    claims._connection = real
    request, sibling = issue(tool="deploy.scale", nonce="n-3")
    assert custodian.release(sibling, request, "copy.example", NOW + 4) == Refused("echoed_secret_retired")
    assert set(test_custodian_echo.tripped(state)) == {DEPLOY_KEY}


def test_an_echo_past_the_tenant_hold_cap_refuses_the_tenant_until_a_restart(
    make_custodian, issue, state, monkeypatch, caplog
):
    monkeypatch.setattr(custodian_module, "MAX_HOLDS_PER_TENANT", 1)
    custodian, token, _ = test_custodian_echo.released(make_custodian, issue)
    wraps = failing_wraps(monkeypatch, custodian, 100)
    test_custodian_echo.echo(custodian, token)
    test_custodian_echo.put(state, DEPLOY_KEY, ROTATED_SECRET)
    with caplog.at_level(logging.ERROR, logger=custodian_module.__name__):
        echo_rotated(custodian, issue, "n-2")
        test_custodian_echo.put(state, DEPLOY_KEY, b"Bearer third-secret-value")
        assert release_next(custodian, issue, "n-3", task_id="task-2") == Refused("claims_unavailable")
        wraps.failures = 0
        assert release_next(custodian, issue, "n-4", now=NOW + 5, task_id="task-2") == Refused("claims_unavailable")
    assert [
        message for message in test_custodian_echo.custodian_messages(caplog) if "not held or written" in message
    ] == [
        f"tenant {TENANT!r} has 1 unsealed echoes held; an echo past them was not held or written, so the tenant's "
        "credential releases are refused until the custodian restarts"
    ]
    restarted = release_next(make_custodian(), issue, "n-5", now=NOW + 6, task_id="task-3")
    assert isinstance(restarted, Released)


def test_a_reset_held_on_the_docket_does_not_hold_another_credential_reset(
    make_custodian, make_decider, state, workdir, monkeypatch
):
    issue = sibling_issuer(make_decider, state)
    custodian, token, _ = released_with_sibling(make_custodian, issue)
    test_custodian_echo.echo(custodian, token)
    assert set(test_custodian_echo.tripped(state)) == {DEPLOY_KEY, test_custodian_echo.SIBLING_KEY}
    test_custodian_echo.put(state, DEPLOY_KEY, ROTATED_SECRET)
    test_custodian_echo.put(state, test_custodian_echo.SIBLING_KEY, b"Bearer copy-secret-value")
    real = custodian._docket.append
    entered = threading.Event()
    resume = threading.Event()

    def append(entry):
        if entry.reason == "echo_breaker_reset" and entry.tool == "deploy.service":
            entered.set()
            assert resume.wait(10)
        return real(entry)

    monkeypatch.setattr(custodian._docket, "append", append)
    deploy_request, deploy_token = issue(nonce="n-2", task_id="task-2")
    held = threading.Thread(target=custodian.release, args=(deploy_token, deploy_request, "deploy", NOW + 3))
    held.start()
    assert entered.wait(10)
    request, sibling = issue(tool="deploy.scale", nonce="n-3", task_id="task-3")
    results = []
    other = threading.Thread(
        target=lambda: results.append(custodian.release(sibling, request, "copy.example", NOW + 3))
    )
    other.start()
    other.join(5)
    done = not other.is_alive()
    resume.set()
    for thread in (held, other):
        thread.join(10)
        assert not thread.is_alive()
    assert done
    assert isinstance(results[0], Released) and results[0].header_value == "Bearer copy-secret-value"
    assert test_custodian_echo.tripped(state) == {}


def test_a_reset_whose_trips_cannot_be_cleared_is_docketed_once(make_custodian, issue, state, workdir, monkeypatch):
    custodian = tripped_custodian(make_custodian, issue)
    test_custodian_echo.put(state, DEPLOY_KEY, ROTATED_SECRET)
    real = custodian._claims.clear_echo_trips

    def clear(*args):
        raise ClaimsUnavailable("claims database is unavailable")

    monkeypatch.setattr(custodian._claims, "clear_echo_trips", clear)
    for index in range(2, 6):
        result = release_next(custodian, issue, f"n-{index}", now=NOW + index, task_id=f"task-{index}")
        assert result == Refused("claims_unavailable")
    assert custodian_reasons(workdir).count("echo_breaker_reset") == 1
    monkeypatch.setattr(custodian._claims, "clear_echo_trips", real)
    result = release_next(custodian, issue, "n-6", now=NOW + 6, task_id="task-6")
    assert isinstance(result, Released) and result.header_value == ROTATED_SECRET.decode()
    assert test_custodian_echo.tripped(state) == {}
    assert custodian_reasons(workdir).count("echo_breaker_reset") == 1


SHARE_SIZED_SECRET = b"Bearer " + b"r" * (len(DEPLOY_SECRET) - len(b"Bearer "))


@pytest.mark.parametrize("reason", ["echo_breaker_open", "echoed_secret_retired"])
def test_a_breaker_refusal_takes_no_tenant_byte_share_and_leaves_no_result_to_admit(
    make_custodian, issue, state, reason
):
    custodian = make_custodian(monotonic_ns=test_custodian_echo.Clock(), **test_custodian_echo.ONE_SECRET_SHARE)
    if reason == "echo_breaker_open":
        trip_row(state, DEPLOY_KEY)
    else:
        burn(custodian, DEPLOY_SECRET.decode())
    for index in (1, 2):
        request, token = issue(nonce=f"n-{index}")
        assert custodian.release(token, request, "deploy", NOW + index) == Refused(reason)
        assert custodian.claim_response(token, 10, NOW + index) == ResponseRefused("response_unmatched")
    test_custodian_echo.put(state, DEPLOY_KEY, SHARE_SIZED_SECRET)
    result = release_next(custodian, issue, "n-3", task_id="task-3")
    assert isinstance(result, Released) and result.header_value == SHARE_SIZED_SECRET.decode()


@pytest.mark.parametrize("reason", ["echo_breaker_open", "echoed_secret_retired"])
def test_the_echo_breaker_runs_its_trip_work_before_the_release_holds_any_in_flight_share(
    make_custodian, issue, state, monkeypatch, reason
):
    custodian = make_custodian(monotonic_ns=test_custodian_echo.Clock(), **test_custodian_echo.ONE_SECRET_SHARE)
    if reason == "echo_breaker_open":
        trip_row(state, DEPLOY_KEY)
    else:
        burn(custodian, DEPLOY_SECRET.decode())
    inflight = custodian._inflight
    held = []
    check = custodian._check_echo_breaker

    def observed(*args):
        held.append((len(inflight._slots), inflight._bytes, dict(inflight._tenants)))
        return check(*args)

    monkeypatch.setattr(custodian, "_check_echo_breaker", observed)
    request, token = issue(nonce="n-1")
    assert custodian.release(token, request, "deploy", NOW + 1) == Refused(reason)
    assert held == [(0, 0, {})]
    assert (len(inflight._slots), inflight._bytes, inflight._tenants) == (0, 0, {})
    assert custodian.claim_response(token, 10, NOW + 1) == ResponseRefused("response_unmatched")


def test_a_tenant_byte_share_refusal_neither_trips_nor_resets_the_echo_breaker(make_custodian, issue, state, workdir):
    custodian, token, _ = test_custodian_echo.released(make_custodian, issue, **test_custodian_echo.ONE_SECRET_SHARE)
    assert release_next(custodian, issue, "n-2", now=NOW + 1) == Refused("inflight_full")
    assert test_custodian_echo.tripped(state) == {}
    test_custodian_echo.echo(custodian, token)
    tripped = test_custodian_echo.tripped(state)
    assert set(tripped) == {DEPLOY_KEY}
    assert release_next(custodian, issue, "n-3", task_id="task-3") == Refused("echo_breaker_open")
    assert test_custodian_echo.tripped(state) == tripped
    assert custodian_reasons(workdir) == [
        "ok",
        "inflight_full",
        "credential_echo",
        "echo_breaker_tripped",
        "echo_breaker_open",
    ]


def test_a_tripped_credential_is_refused_by_its_breaker_while_the_tenant_byte_share_is_full(
    make_custodian, issue, state
):
    custodian, token, _ = test_custodian_echo.released(make_custodian, issue, **test_custodian_echo.ONE_SECRET_SHARE)
    trip_row(state, DEPLOY_KEY)
    assert release_next(custodian, issue, "n-2", now=NOW + 1) == Refused("echo_breaker_open")
    checked = test_custodian_echo.check_response(custodian, token, test_custodian_echo.call_result("deployed"), NOW + 2)
    assert checked == test_custodian_echo.ResponseChecked(None)
