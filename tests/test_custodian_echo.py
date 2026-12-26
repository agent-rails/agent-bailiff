import base64
import json
import logging
import os
import queue
import sqlite3
import subprocess
import sys
import threading
from dataclasses import replace
from pathlib import Path

import pytest
import test_custodian
import test_custodian_release
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from test_custodian import (
    DEPLOY_SECRET,
    FORGER_KEY,
    SIGNER_CUSTODIAN_ID,
    Refused,
    Released,
    clearance_for,
    custodian_entries,
    sign_clearance,
)
from test_decide import NOW, TENANT, make_request, make_root

import agent_bailiff
from agent_bailiff.client.client import REFUSAL_REASONS
from agent_bailiff.custodian import ClaimsStore, CredentialStore, CustodianConfig, LocalBackend, credential_context
from agent_bailiff.custodian import custodian as custodian_module
from agent_bailiff.custodian import store as store_module
from agent_bailiff.custodian.backend import BackendError
from agent_bailiff.custodian.config import (
    DEFAULT_INFLIGHT_MAX,
    DEFAULT_INFLIGHT_MAX_BYTES,
    DEFAULT_INFLIGHT_PER_TENANT,
    DEFAULT_INFLIGHT_TTL,
    MAX_UPSTREAM_TIMEOUT,
)
from agent_bailiff.custodian.custodian import (
    RESPONSE_REASONS,
    UNMATCHED_LOG_INTERVAL_NS,
    UNMATCHED_RECORD_LIMIT,
    ResponseChecked,
    ResponseRefused,
)
from agent_bailiff.custodian.echo import MARKER, MAX_REDACTED_BYTES, MAX_RESULT_BYTES
from agent_bailiff.custodian.inflight import CredentialKey, InflightRelease
from agent_bailiff.custodian.scan_workers import ResultUnreadable, ScanWorkerFailed
from agent_bailiff.custodian.store import CredentialStoreBusy
from agent_bailiff.scan_worker import LOCATED_OFFSET, locate_strings
from agent_bailiff.signing import token_hash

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

TTL_NS = DEFAULT_INFLIGHT_TTL * 1_000_000_000


class Clock:
    def __init__(self):
        self.now = 0

    def __call__(self):
        return self.now


class FailOnceDocket:
    def __init__(self, inner):
        self.inner = inner
        self.failed = False

    def append(self, entry):
        if not self.failed and entry.decision == "release":
            self.failed = True
            raise OSError("docket sink is down")
        return self.inner.append(entry)


def config_options(**overrides):
    options = {
        "custodian_id": "c",
        "decider_id": "d",
        "decide_keys": {"k": test_custodian.DECIDE_KEY.public_key()},
        "docket_writer": "c",
        "max_proof_age": 60,
        "max_clearance_lifetime": 60,
        "skew_seconds": 5,
        "rate_limit": 3,
        "rate_window": 60,
    }
    options.update(overrides)
    return options


def test_the_in_flight_defaults_hold_a_client_deadline_with_margin():
    config = CustodianConfig(**config_options())
    assert (config.inflight_ttl, config.inflight_max) == (DEFAULT_INFLIGHT_TTL, DEFAULT_INFLIGHT_MAX)
    assert (config.inflight_max_bytes, config.inflight_per_tenant) == (
        DEFAULT_INFLIGHT_MAX_BYTES,
        DEFAULT_INFLIGHT_PER_TENANT,
    )
    assert DEFAULT_INFLIGHT_TTL == 180
    assert (DEFAULT_INFLIGHT_MAX, DEFAULT_INFLIGHT_PER_TENANT) == (4096, 512)


def test_the_in_flight_ttl_outlasts_the_upstream_timeout_cap_by_thirty_seconds():
    assert MAX_UPSTREAM_TIMEOUT == 120
    with pytest.raises(ValueError, match="inflight_ttl"):
        CustodianConfig(**config_options(inflight_ttl=149))
    assert CustodianConfig(**config_options(inflight_ttl=150)).inflight_ttl == 150


@pytest.mark.parametrize("name", ["inflight_ttl", "inflight_max", "inflight_max_bytes", "inflight_per_tenant"])
@pytest.mark.parametrize("value", [0, -1, True, "1"])
def test_in_flight_bounds_must_be_positive_integers(name, value):
    with pytest.raises(ValueError):
        CustodianConfig(**config_options(**{name: value}))


def test_a_full_in_flight_map_refuses_without_claiming_or_spending_the_rate_budget(
    make_custodian, issue, state, workdir
):
    clock = Clock()
    root = make_root()
    first_request, first_token = issue(root, nonce="n-1")
    second_request, second_token = issue(root, nonce="n-2")
    custodian = make_custodian(monotonic_ns=clock, inflight_max=1, rate_limit=2)
    assert isinstance(custodian.release(first_token, first_request, "deploy", NOW + 1), Released)
    assert custodian.release(second_token, second_request, "deploy", NOW + 1) == Refused("inflight_full")
    claims = ClaimsStore.open(state / "claims.db")
    try:
        second_op = [entry for entry in custodian_entries(workdir) if entry.reason == "inflight_full"][0].op_id
        assert claims.is_claimed(second_op) is False
    finally:
        claims.close()
    clock.now += TTL_NS
    assert isinstance(custodian.release(second_token, second_request, "deploy", NOW + 2), Released)


def test_a_full_tenant_quota_refuses_the_release(make_custodian, issue):
    root = make_root()
    first_request, first_token = issue(root, nonce="n-1")
    second_request, second_token = issue(root, nonce="n-2")
    custodian = make_custodian(monotonic_ns=Clock(), inflight_per_tenant=1)
    assert isinstance(custodian.release(first_token, first_request, "deploy", NOW + 1), Released)
    assert custodian.release(second_token, second_request, "deploy", NOW + 1) == Refused("inflight_full")


ONE_SECRET_SHARE = {"inflight_max": 8, "inflight_per_tenant": 2, "inflight_max_bytes": 4 * len(DEPLOY_SECRET)}


def test_a_full_tenant_byte_share_refuses_the_release(make_custodian, issue):
    root = make_root()
    first_request, first_token = issue(root, nonce="n-1")
    second_request, second_token = issue(root, nonce="n-2")
    custodian = make_custodian(monotonic_ns=Clock(), **ONE_SECRET_SHARE)
    assert isinstance(custodian.release(first_token, first_request, "deploy", NOW + 1), Released)
    assert custodian.release(second_token, second_request, "deploy", NOW + 1) == Refused("inflight_full")


def test_an_unacknowledged_release_frees_its_byte_share(make_custodian, issue, open_docket):
    root = make_root()
    first_request, first_token = issue(root, nonce="n-1")
    second_request, second_token = issue(root, nonce="n-2")
    docket = FailOnceDocket(open_docket("custodian", "custodian-1", test_custodian.CUSTODIAN_KEY))
    custodian = make_custodian(docket=docket, monotonic_ns=Clock(), **ONE_SECRET_SHARE)
    assert custodian.release(first_token, first_request, "deploy", NOW + 1) == Refused("docket_unavailable")
    assert isinstance(custodian.release(second_token, second_request, "deploy", NOW + 1), Released)


def test_an_unacknowledged_release_frees_its_reservation(make_custodian, issue, open_docket):
    root = make_root()
    first_request, first_token = issue(root, nonce="n-1")
    second_request, second_token = issue(root, nonce="n-2")
    docket = FailOnceDocket(open_docket("custodian", "custodian-1", test_custodian.CUSTODIAN_KEY))
    custodian = make_custodian(docket=docket, monotonic_ns=Clock(), inflight_max=1)
    assert custodian.release(first_token, first_request, "deploy", NOW + 1) == Refused("docket_unavailable")
    assert isinstance(custodian.release(second_token, second_request, "deploy", NOW + 1), Released)


def test_a_clearance_already_in_flight_is_refused_as_already_issued(make_custodian, issue):
    request, token = issue()
    custodian = make_custodian(monotonic_ns=Clock())
    custodian._inflight.reserve(token_hash(token), TENANT, "Bearer another-value")
    assert custodian.release(token, request, "deploy", NOW + 1) == Refused("already_issued")


def test_a_release_holds_the_released_value_under_the_clearance_hash(make_custodian, issue):
    request, token = issue()
    custodian = make_custodian(monotonic_ns=Clock())
    result = custodian.release(token, request, "deploy", NOW + 1)
    held = custodian._inflight.take(token_hash(token))
    assert (held.header_value, held.tenant, held.release_entry_id) == (DEPLOY_SECRET.decode(), TENANT, result.entry_id)
    assert held.entry.clearance_digest == token_hash(token)


def test_a_release_holds_the_released_credential_key_at_its_stored_generation(make_custodian, issue, state):
    request, token = issue()
    custodian = make_custodian(monotonic_ns=Clock())
    custodian.release(token, request, "deploy", NOW + 1)
    store = CredentialStore.open(state / "credentials.db", LocalBackend.load(state / "kek"))
    try:
        stored = store.get(TENANT, "deploy-api", "deploy")
    finally:
        store.close()
    credential = custodian._inflight.take(token_hash(token)).credential
    assert credential.store_key == (TENANT, "deploy-api", "deploy")
    assert credential.generation == stored.generation


def test_an_effector_release_holds_no_credential_key(make_custodian, issue):
    request, token = issue()
    custodian = make_custodian(
        bindings=test_custodian_release.EFFECTOR_BINDINGS,
        release_signer=test_custodian_release.signer(),
        monotonic_ns=Clock(),
    )
    assert custodian.release(token, request, "deploy", NOW + 1).tier == "effector"
    assert custodian._inflight.take(token_hash(token)).credential is None


def store_unchecked(state, secret):
    backend = LocalBackend.load(state / "kek")
    binding = (TENANT, "deploy-api", "deploy")
    context = credential_context(*binding)
    dek = os.urandom(32)
    nonce = os.urandom(12)
    ciphertext = AESGCM(dek).encrypt(nonce, secret, context)
    connection = sqlite3.connect(state / "credentials.db")
    connection.execute(
        "INSERT OR REPLACE INTO credentials (tenant, credential_id, target, wrapped_dek, nonce, ciphertext) "
        "VALUES (?, ?, ?, ?, ?, ?)",
        (*binding, backend.wrap(dek, context), nonce, ciphertext),
    )
    connection.commit()
    connection.close()


@pytest.mark.parametrize(
    ("secret", "problem", "hidden"),
    [
        (b"Bearer short-key", "shorter than 12 characters", ["short-key"]),
        (b"Basic dXNlcjpzaG9ydHB3", "shorter than 12 characters", ["dXNlcjpzaG9ydHB3", "shortpw"]),
        (
            b"Basic " + base64.b64encode(b"deploy-user:\xff\xfepw"),
            "not base64 of a UTF-8 user:password",
            [base64.b64encode(b"deploy-user:\xff\xfepw").decode()],
        ),
    ],
)
def test_a_stored_credential_echo_redaction_cannot_cover_is_refused(
    make_custodian, issue, state, workdir, caplog, secret, problem, hidden
):
    store_unchecked(state, secret)
    request, token = issue()
    with caplog.at_level(logging.WARNING, logger="agent_bailiff.custodian.custodian"):
        assert make_custodian(monotonic_ns=Clock()).release(token, request, "deploy", NOW + 1) == Refused(
            "credential_unredactable"
        )
    assert "no accepted exception" in caplog.text and problem in caplog.text
    assert "'deploy-api'" in caplog.text
    assert not any(value in caplog.text for value in hidden)
    assert [entry.reason for entry in custodian_entries(workdir)] == ["credential_unredactable"]


@pytest.mark.parametrize(
    "secret",
    [
        b"Bearer short-key",
        b"Basic dXNlcjpzaG9ydHB3",
        b"Basic " + base64.b64encode(b"deploy-user:\xff\xfepw"),
        b"Bearer caf\xc3\xa9-secret-value",
        DEPLOY_SECRET,
    ],
)
def test_the_store_check_reports_exactly_the_credentials_release_refuses(make_custodian, issue, state, secret):
    store_unchecked(state, secret)
    store = CredentialStore.open(state / "credentials.db", LocalBackend.load(state / "kek"))
    try:
        check = store.check()
    finally:
        store.close()
    request, token = issue()
    released = make_custodian(monotonic_ns=Clock()).release(token, request, "deploy", NOW + 1)
    assert bool(check.problems) == isinstance(released, Refused)


def test_a_refused_unredactable_credential_leaves_the_op_id_releasable(make_custodian, issue, state):
    store_unchecked(state, b"Bearer short-key")
    request, token = issue()
    custodian = make_custodian(monotonic_ns=Clock())
    assert custodian.release(token, request, "deploy", NOW + 1) == Refused("credential_unredactable")
    store_unchecked(state, DEPLOY_SECRET)
    assert isinstance(custodian.release(token, request, "deploy", NOW + 1), Released)


def test_a_credential_with_an_accepted_exception_is_released_with_a_warning(make_custodian, issue, state, caplog):
    store = CredentialStore.open(state / "credentials.db", LocalBackend.load(state / "kek"))
    store.put(TENANT, "deploy-api", "deploy", b"Basic dXNlcjpzaG9ydHB3", accept_unredactable=True)
    store.close()
    request, token = issue()
    with caplog.at_level(logging.WARNING, logger="agent_bailiff.custodian.custodian"):
        assert isinstance(make_custodian(monotonic_ns=Clock()).release(token, request, "deploy", NOW + 1), Released)
    assert "accepted exception and cannot be redacted" in caplog.text
    assert "dXNlcjpzaG9ydHB3" not in caplog.text
    assert "shortpw" not in caplog.text


def test_a_long_credential_is_released_without_a_warning(make_custodian, issue, caplog):
    request, token = issue()
    with caplog.at_level(logging.WARNING, logger="agent_bailiff.custodian.custodian"):
        assert isinstance(make_custodian(monotonic_ns=Clock()).release(token, request, "deploy", NOW + 1), Released)
    assert "cannot be redacted" not in caplog.text


class FailAlertDocket:
    def __init__(self, inner):
        self.inner = inner

    def append(self, entry):
        if entry.decision == "alert":
            raise OSError("docket sink is down")
        return self.inner.append(entry)


SECRET = DEPLOY_SECRET.decode()


class FixedStrings:
    def __init__(self, answer, located=None):
        self.answer = answer
        self.located = located
        self.results = []
        self.tenants = []

    def scan(self, result, wanted, tenant):
        self.results.append(result)
        self.tenants.append(tenant)
        if isinstance(self.answer, Exception):
            raise self.answer
        if not wanted(self.answer):
            return self.answer, None
        if isinstance(self.located, Exception):
            raise self.located
        return self.answer, locate_strings(result) if self.located is None else self.located


def call_result(text, **extra):
    return json.dumps({"content": [{"type": "text", "text": text}], **extra}).encode()


def check_response(custodian, token, result, now):
    claim = custodian.claim_response(token, len(result), now)
    if isinstance(claim, ResponseRefused):
        return claim
    return custodian.scan_response(claim, result, now)


def released(make_custodian, issue, **options):
    request, token = issue()
    custodian = make_custodian(monotonic_ns=Clock(), **options)
    result = custodian.release(token, request, "deploy", NOW + 1)
    assert isinstance(result, Released)
    return custodian, token, result


def test_a_result_without_an_echo_passes_unchanged(make_custodian, issue, workdir):
    custodian, token, _ = released(make_custodian, issue)
    assert check_response(custodian, token, call_result("deployed"), NOW + 2) == ResponseChecked(None)
    assert [entry.decision for entry in custodian_entries(workdir)] == ["release"]


def test_an_echoed_credential_is_redacted_and_alerted(make_custodian, issue, workdir):
    custodian, token, result = released(make_custodian, issue)
    raw = base64.b64encode(f"Authorization: {SECRET}".encode()).decode()
    checked = check_response(custodian, token, call_result(f"got {SECRET}", structuredContent={"b": raw}), NOW + 2)
    assert isinstance(checked, ResponseChecked)
    document = json.loads(checked.result)
    assert document["content"][0]["text"] == f"got {MARKER}"
    assert MARKER in document["structuredContent"]["b"]
    assert b"deploy-secret" not in checked.result
    release_entry, alert, trip_alert = custodian_entries(workdir)
    assert (alert.decision, alert.reason, alert.parent_entry) == ("alert", "credential_echo", result.entry_id)
    assert (alert.op_id, alert.trace_id, alert.at) == (release_entry.op_id, release_entry.trace_id, NOW + 2)
    assert alert.entry_id not in (release_entry.entry_id, "custodian")
    assert alert.clearance_digest == token_hash(token)
    assert (trip_alert.decision, trip_alert.reason, trip_alert.parent_entry) == (
        "alert",
        "echo_breaker_tripped",
        alert.entry_id,
    )
    assert (trip_alert.op_id, trip_alert.at) == (release_entry.op_id, NOW + 2)
    assert b"deploy-secret" not in (workdir / "docket.log").read_bytes()


def test_the_echo_alert_takes_the_entry_id_its_caller_chose(make_custodian, issue, workdir):
    custodian, token, result = released(make_custodian, issue)
    claim = custodian.claim_response(token, 0, NOW + 2)
    custodian._alert_echo(claim, "alert-chosen", NOW + 2)
    _, alert = custodian_entries(workdir)
    assert (alert.entry_id, alert.reason, alert.parent_entry) == ("alert-chosen", "credential_echo", result.entry_id)


def test_claim_response_returns_the_entry_with_its_tenant(make_custodian, issue):
    custodian, token, result = released(make_custodian, issue)
    claim = custodian.claim_response(token, 0, NOW + 2)
    assert isinstance(claim, InflightRelease)
    assert (claim.tenant, claim.header_value) == (TENANT, result.header_value)
    assert SECRET not in repr(claim)


@pytest.mark.parametrize("token", [None, "", 7])
def test_claim_response_refuses_a_missing_clearance(make_custodian, issue, token):
    custodian, _, _ = released(make_custodian, issue)
    assert custodian.claim_response(token, 0, NOW + 2) == ResponseRefused("response_clearance_missing")


def test_claim_response_refuses_an_unmatched_token(make_custodian, issue):
    custodian, _, _ = released(make_custodian, issue)
    _, other_token = issue(nonce="n-2")
    assert custodian.claim_response(other_token, 0, NOW + 2) == ResponseRefused("response_unmatched")


def test_a_second_claim_of_the_same_token_is_unmatched(make_custodian, issue):
    custodian, token, _ = released(make_custodian, issue)
    assert isinstance(custodian.claim_response(token, 0, NOW + 2), InflightRelease)
    assert custodian.claim_response(token, 0, NOW + 2) == ResponseRefused("response_unmatched")


def test_concurrent_claims_of_one_token_yield_one_entry(make_custodian, issue):
    custodian, token, _ = released(make_custodian, issue)
    claimers = 16
    start = threading.Barrier(claimers)
    claims = queue.Queue()

    def claim():
        start.wait(5)
        claims.put(custodian.claim_response(token, 0, NOW + 2))

    threads = [threading.Thread(target=claim) for _ in range(claimers)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(10)
        assert not thread.is_alive()
    results = [claims.get_nowait() for _ in range(claimers)]
    assert sum(isinstance(result, InflightRelease) for result in results) == 1
    assert results.count(ResponseRefused("response_unmatched")) == claimers - 1


def test_claim_response_maps_an_internal_error_to_a_refusal(make_custodian, issue, caplog):
    custodian, token, _ = released(make_custodian, issue)
    with caplog.at_level(logging.ERROR):
        assert custodian.claim_response(token, 0, -1) == ResponseRefused("response_internal_error")
    assert isinstance(custodian.claim_response(token, 0, NOW + 2), InflightRelease)


def test_a_result_over_the_input_cap_is_refused_at_the_claim_under_its_release(make_custodian, issue, workdir, caplog):
    custodian, token, result = released(make_custodian, issue)
    with caplog.at_level(logging.WARNING, logger="agent_bailiff.custodian.custodian"):
        refused = custodian.claim_response(token, MAX_RESULT_BYTES + 1, NOW + 2)
    assert refused == ResponseRefused("response_oversize")
    assert f"call result for op {result.op_id} is over the input size cap" in caplog.text
    release, refusal = custodian_entries(workdir)
    assert (refusal.decision, refusal.reason, refusal.parent_entry, refusal.at) == (
        "refuse",
        "response_oversize",
        release.entry_id,
        NOW + 2,
    )
    assert custodian._inflight._slots == {}
    assert custodian.claim_response(token, 0, NOW + 2) == ResponseRefused("response_unmatched")


@pytest.mark.parametrize("size", [None, "1", -1, True, 1.5])
def test_a_claim_with_an_invalid_result_size_keeps_the_entry(make_custodian, issue, workdir, caplog, size):
    custodian, token, _ = released(make_custodian, issue)
    with caplog.at_level(logging.ERROR):
        assert custodian.claim_response(token, size, NOW + 2) == ResponseRefused("response_internal_error")
    assert isinstance(custodian.claim_response(token, 0, NOW + 2), InflightRelease)
    assert [entry.decision for entry in custodian_entries(workdir)] == ["release"]


def test_a_scan_of_more_bytes_than_the_input_cap_is_refused_unparsed(make_custodian, issue, workdir, monkeypatch):
    strings = FixedStrings(b"")
    custodian, token, _ = released(make_custodian, issue, result_strings=strings)
    claim = custodian.claim_response(token, 0, NOW + 2)
    assert isinstance(claim, InflightRelease)
    parsed = []
    monkeypatch.setattr(custodian_module, "splice", lambda *arguments: parsed.append(len(arguments[0])))
    oversize = b"[" + b" " * MAX_RESULT_BYTES
    assert custodian.scan_response(claim, oversize, NOW + 2) == ResponseRefused("response_oversize")
    assert parsed == [] and strings.results == []
    release, refusal = custodian_entries(workdir)
    assert (refusal.reason, refusal.parent_entry) == ("response_oversize", release.entry_id)


def test_a_result_at_the_input_cap_is_claimed(make_custodian, issue, workdir):
    custodian, token, _ = released(make_custodian, issue)
    assert isinstance(custodian.claim_response(token, MAX_RESULT_BYTES, NOW + 2), InflightRelease)
    assert [entry.decision for entry in custodian_entries(workdir)] == ["release"]


def test_the_input_cap_is_2_mib_and_the_output_cap_is_4_mib(make_custodian, issue):
    assert (MAX_RESULT_BYTES, MAX_REDACTED_BYTES) == (2 * 1024 * 1024, 4 * 1024 * 1024)
    custodian, token, _ = released(make_custodian, issue)
    raw = json.dumps({"text": "é" * 500_000 + SECRET}, ensure_ascii=False).encode()
    assert len(raw) <= MAX_RESULT_BYTES
    checked = check_response(custodian, token, raw, NOW + 2)
    assert isinstance(checked, ResponseChecked)
    assert MAX_RESULT_BYTES < len(checked.result) <= MAX_REDACTED_BYTES
    assert json.loads(checked.result) == {"text": "é" * 500_000 + MARKER}


def test_scan_response_redacts_an_echo(make_custodian, issue, workdir):
    custodian, token, _ = released(make_custodian, issue)
    claim = custodian.claim_response(token, 0, NOW + 2)
    checked = custodian.scan_response(claim, call_result(f"got {SECRET}"), NOW + 2)
    assert isinstance(checked, ResponseChecked)
    assert json.loads(checked.result)["content"][0]["text"] == f"got {MARKER}"
    assert [entry.reason for entry in custodian_entries(workdir)] == ["ok", "credential_echo", "echo_breaker_tripped"]


def test_scan_response_passes_a_clean_result(make_custodian, issue, workdir):
    custodian, token, _ = released(make_custodian, issue)
    claim = custodian.claim_response(token, 0, NOW + 2)
    assert custodian.scan_response(claim, call_result("deployed"), NOW + 2) == ResponseChecked(None)
    assert [entry.decision for entry in custodian_entries(workdir)] == ["release"]


def test_scan_response_records_a_refusal_under_the_claimed_release(make_custodian, issue, workdir):
    custodian, token, _ = released(make_custodian, issue)
    claim = custodian.claim_response(token, 0, NOW + 2)
    assert custodian.scan_response(claim, b'{"a": NaN}', NOW + 2) == ResponseRefused("response_unreadable")
    release, refusal = custodian_entries(workdir)
    assert (refusal.decision, refusal.reason, refusal.parent_entry) == (
        "refuse",
        "response_unreadable",
        release.entry_id,
    )


def test_an_error_result_is_redacted(make_custodian, issue):
    custodian, token, _ = released(make_custodian, issue)
    checked = check_response(custodian, token, call_result(f"401 for {SECRET}", isError=True), NOW + 2)
    assert json.loads(checked.result) == {"content": [{"type": "text", "text": f"401 for {MARKER}"}], "isError": True}


def test_a_failed_alert_still_returns_the_redacted_result(make_custodian, issue, open_docket, caplog):
    docket = FailAlertDocket(open_docket("custodian", "custodian-1", test_custodian.CUSTODIAN_KEY))
    custodian, token, result = released(make_custodian, issue, docket=docket)
    with caplog.at_level(logging.ERROR, logger="agent_bailiff.custodian.custodian"):
        checked = check_response(custodian, token, call_result(SECRET), NOW + 2)
    assert json.loads(checked.result)["content"][0]["text"] == MARKER
    assert "credential echo alert" in caplog.text and result.op_id in caplog.text
    assert "deploy-secret" not in caplog.text


def test_logs_never_carry_the_credential(make_custodian, issue, caplog):
    custodian, token, _ = released(make_custodian, issue)
    with caplog.at_level(logging.DEBUG):
        check_response(custodian, token, call_result(f"x {SECRET} y"), NOW + 2)
        check_response(custodian, token, call_result(SECRET), NOW + 2)
    assert "deploy-secret" not in caplog.text
    assert "ZGVwbG95LXNlY3JldA" not in caplog.text


def test_a_result_is_checked_once(make_custodian, issue, caplog):
    custodian, token, _ = released(make_custodian, issue)
    assert check_response(custodian, token, call_result("ok"), NOW + 2) == ResponseChecked(None)
    with caplog.at_level(logging.WARNING, logger="agent_bailiff.custodian.custodian"):
        assert check_response(custodian, token, call_result(SECRET), NOW + 2) == ResponseRefused("response_unmatched")
    assert "no in-flight release" in caplog.text


def test_an_unknown_clearance_is_unmatched(make_custodian, issue):
    custodian, token, _ = released(make_custodian, issue)
    other_request, other_token = issue(nonce="n-2")
    assert check_response(custodian, other_token, call_result(SECRET), NOW + 2) == ResponseRefused("response_unmatched")
    assert check_response(custodian, token, call_result(SECRET), NOW + 2) != ResponseRefused("response_unmatched")


@pytest.mark.parametrize("token", [None, "", 7])
def test_a_missing_clearance_is_refused(make_custodian, issue, workdir, token):
    custodian, _, _ = released(make_custodian, issue)
    assert check_response(custodian, token, call_result(SECRET), NOW + 2) == ResponseRefused(
        "response_clearance_missing"
    )
    assert [entry.decision for entry in custodian_entries(workdir)] == ["release"]


def test_a_non_ascii_clearance_is_unmatched(make_custodian, issue):
    custodian, _, _ = released(make_custodian, issue)
    assert check_response(custodian, "clé", call_result(SECRET), NOW + 2) == ResponseRefused("response_unmatched")


def test_an_unreadable_result_is_refused(make_custodian, issue):
    custodian, token, _ = released(make_custodian, issue)
    assert check_response(custodian, token, b'{"a": NaN}', NOW + 2) == ResponseRefused("response_unreadable")


def test_an_echo_of_a_non_bmp_password_split_into_raw_and_escaped_surrogates_is_refused(make_custodian, issue, state):
    store_unchecked(state, b"Basic " + base64.b64encode("deploy:pass-\U0001f600-secret-value".encode()))
    request, token = issue()
    custodian = make_custodian(monotonic_ns=Clock())
    assert isinstance(custodian.release(token, request, "deploy", NOW + 1), Released)
    raw = b'{"text": "echo pass-\xed\xa0\xbd\\ude00-secret-value"}'
    assert check_response(custodian, token, raw, NOW + 2) == ResponseRefused("response_unreadable")


def test_an_oversize_redacted_result_is_refused(make_custodian, issue):
    custodian, token, _ = released(make_custodian, issue)
    raw = json.dumps({"text": "é" * 1_000_000 + SECRET}, ensure_ascii=False).encode()
    assert check_response(custodian, token, raw, NOW + 2) == ResponseRefused("response_oversize")


def test_an_internal_error_is_refused(make_custodian, issue, workdir, monkeypatch, caplog):
    custodian, token, result = released(make_custodian, issue)

    def explode(result, strings, located, needles):
        raise RuntimeError("boom")

    monkeypatch.setattr(custodian_module, "splice", explode)
    with caplog.at_level(logging.ERROR, logger="agent_bailiff.custodian.custodian"):
        assert check_response(custodian, token, call_result(SECRET), NOW + 2) == ResponseRefused(
            "response_internal_error"
        )
    assert "deploy-secret" not in caplog.text
    assert result.op_id in caplog.text
    assert [entry.reason for entry in custodian_entries(workdir)] == ["ok", "response_internal_error"]


def test_a_result_without_an_echo_passes_without_the_in_process_scan(make_custodian, issue, workdir, monkeypatch):
    strings = FixedStrings(b"content\0type\0text\0deployed")
    custodian, token, _ = released(make_custodian, issue, result_strings=strings)
    monkeypatch.setattr(custodian_module, "splice", lambda *arguments: 1 / 0)
    result = call_result("deployed")
    assert check_response(custodian, token, result, NOW + 2) == ResponseChecked(None)
    assert strings.results == [result]
    assert strings.tenants == [TENANT]
    assert [entry.decision for entry in custodian_entries(workdir)] == ["release"]


def test_an_echo_in_the_strings_splices_the_located_strings_of_the_result(make_custodian, issue, workdir):
    custodian, token, _ = released(make_custodian, issue, result_strings=FixedStrings(SECRET.encode()))
    checked = check_response(custodian, token, call_result(f"got {SECRET}"), NOW + 2)
    assert json.loads(checked.result)["content"][0]["text"] == f"got {MARKER}"
    assert [entry.reason for entry in custodian_entries(workdir)] == ["ok", "credential_echo", "echo_breaker_tripped"]


def test_a_result_the_scan_workers_cannot_read_is_refused(make_custodian, issue, workdir, monkeypatch):
    strings = FixedStrings(ResultUnreadable("result is not a readable JSON object"))
    custodian, token, _ = released(make_custodian, issue, result_strings=strings)
    monkeypatch.setattr(custodian_module, "splice", lambda *arguments: 1 / 0)
    assert check_response(custodian, token, call_result(SECRET), NOW + 2) == ResponseRefused("response_unreadable")
    assert [entry.reason for entry in custodian_entries(workdir)] == ["ok", "response_unreadable"]


def test_a_failed_scan_worker_refuses_the_result_without_an_in_process_scan(
    make_custodian, issue, workdir, monkeypatch, caplog
):
    strings = FixedStrings(ScanWorkerFailed("scan worker closed its output; the child was killed by signal 9"))
    custodian, token, result = released(make_custodian, issue, result_strings=strings)
    monkeypatch.setattr(custodian_module, "splice", lambda *arguments: 1 / 0)
    with caplog.at_level(logging.ERROR, logger="agent_bailiff.custodian.custodian"):
        assert check_response(custodian, token, call_result(SECRET), NOW + 2) == ResponseRefused(
            "response_internal_error"
        )
    assert f"call result for op {result.op_id} was not scanned: scan worker closed its output" in caplog.text
    assert "deploy-secret" not in caplog.text
    assert len(strings.results) == 1
    assert [entry.reason for entry in custodian_entries(workdir)] == ["ok", "response_internal_error"]
    assert check_response(custodian, token, call_result("ok"), NOW + 2) == ResponseRefused("response_unmatched")


def test_an_expired_release_is_unmatched(make_custodian, issue):
    clock = Clock()
    request, token = issue()
    custodian = make_custodian(monotonic_ns=clock)
    assert isinstance(custodian.release(token, request, "deploy", NOW + 1), Released)
    clock.now += TTL_NS
    assert check_response(custodian, token, call_result(SECRET), NOW + 2) == ResponseRefused("response_unmatched")


def test_every_response_reason_is_outside_the_client_refusal_reasons():
    reasons = {
        "response_unmatched",
        "response_unreadable",
        "response_oversize",
        "response_clearance_missing",
        "response_internal_error",
    }
    assert reasons == set(RESPONSE_REASONS)
    assert not reasons & REFUSAL_REASONS


def test_an_echoed_effector_release_token_is_redacted_without_a_trip(make_custodian, issue, state, workdir):
    request, token = issue()
    custodian = make_custodian(
        bindings=test_custodian_release.EFFECTOR_BINDINGS,
        release_signer=test_custodian_release.signer(),
        monotonic_ns=Clock(),
    )
    result = custodian.release(token, request, "deploy", NOW + 1)
    assert result.tier == "effector"
    checked = check_response(custodian, token, call_result(f"release was {result.header_value}"), NOW + 2)
    assert json.loads(checked.result)["content"][0]["text"] == f"release was {MARKER}"
    assert [entry.reason for entry in custodian_entries(workdir)] == ["ok", "credential_echo"]
    assert tripped(state) == {}


def test_each_release_of_an_unredactable_credential_is_refused_recorded_and_logged(
    make_custodian, issue, state, workdir, caplog
):
    store_unchecked(state, b"Bearer short-key")
    request, token = issue()
    custodian = make_custodian(monotonic_ns=Clock())
    with caplog.at_level(logging.WARNING, logger="agent_bailiff.custodian.custodian"):
        for _ in range(3):
            assert custodian.release(token, request, "deploy", NOW + 1) == Refused("credential_unredactable")
    assert [entry.reason for entry in custodian_entries(workdir)] == ["credential_unredactable"] * 3
    assert caplog.text.count("no accepted exception") == 3


class FailRefusalOnceDocket:
    def __init__(self, inner):
        self.inner = inner
        self.failed = False

    def append(self, entry):
        if not self.failed and entry.decision == "refuse":
            self.failed = True
            raise OSError("docket sink is down")
        return self.inner.append(entry)


OVERSIZE = json.dumps({"text": "é" * 1_000_000 + SECRET}, ensure_ascii=False).encode()


@pytest.mark.parametrize(("raw", "reason"), [(b'{"a": NaN}', "response_unreadable"), (OVERSIZE, "response_oversize")])
def test_a_refused_result_is_recorded_under_its_release(make_custodian, issue, workdir, raw, reason):
    custodian, token, result = released(make_custodian, issue)
    assert check_response(custodian, token, raw, NOW + 2) == ResponseRefused(reason)
    release_entry, refusal = custodian_entries(workdir)
    assert (refusal.decision, refusal.reason, refusal.parent_entry, refusal.at) == (
        "refuse",
        reason,
        result.entry_id,
        NOW + 2,
    )
    assert (refusal.op_id, refusal.trace_id, refusal.handles) == (
        release_entry.op_id,
        release_entry.trace_id,
        release_entry.handles,
    )
    assert refusal.clearance_digest == token_hash(token)
    assert (refusal.performed, refusal.credential_tier, refusal.latency_ms) == (False, None, None)


def test_a_result_after_its_release_expired_is_recorded_once_under_the_decide_entry(
    make_custodian, issue, workdir, caplog
):
    clock = Clock()
    request, token = issue()
    custodian = make_custodian(monotonic_ns=clock)
    assert isinstance(custodian.release(token, request, "deploy", NOW + 1), Released)
    clock.now += TTL_NS
    later = NOW + DEFAULT_INFLIGHT_TTL + 1
    with caplog.at_level(logging.WARNING, logger="agent_bailiff.custodian.custodian"):
        for _ in range(2):
            assert check_response(custodian, token, call_result("ok"), later) == ResponseRefused("response_unmatched")
    release_entry, refusal = custodian_entries(workdir)
    assert (refusal.decision, refusal.reason, refusal.at, refusal.parent_entry) == (
        "refuse",
        "response_unmatched",
        later,
        release_entry.parent_entry,
    )
    assert (refusal.op_id, refusal.trace_id, refusal.tenant, refusal.task_root) == (
        release_entry.op_id,
        release_entry.trace_id,
        release_entry.tenant,
        release_entry.task_root,
    )
    assert refusal.handles == {name: release_entry.handles[name] for name in ("task", "tenant", "root")}
    assert refusal.clearance_digest == token_hash(token)
    assert refusal.latency_ms is None
    assert caplog.text.count(f"call result for op {release_entry.op_id}") == 2


def test_an_unmatched_result_after_a_restart_is_recorded(make_custodian, issue, workdir):
    request, token = issue()
    assert isinstance(make_custodian(monotonic_ns=Clock()).release(token, request, "deploy", NOW + 1), Released)
    restarted = make_custodian(monotonic_ns=Clock())
    assert check_response(restarted, token, call_result("ok"), NOW + 2) == ResponseRefused("response_unmatched")
    assert [entry.reason for entry in custodian_entries(workdir)] == ["ok", "response_unmatched"]


@pytest.mark.parametrize("variant", ["forged", "other_custodian", "garbage", "non_ascii"])
def test_an_unmatched_result_with_an_unverified_clearance_is_only_logged(
    make_custodian, workdir, caplog, issue, variant
):
    root = make_root()
    issue(root)
    clearance = clearance_for(make_request(root), root)
    tokens = {
        "forged": sign_clearance(clearance, FORGER_KEY),
        "other_custodian": sign_clearance(replace(clearance, aud=SIGNER_CUSTODIAN_ID)),
        "garbage": "not.a-clearance",
        "non_ascii": "clé",
    }
    custodian = make_custodian(monotonic_ns=Clock())
    with caplog.at_level(logging.WARNING, logger="agent_bailiff.custodian.custodian"):
        assert check_response(custodian, tokens[variant], call_result("ok"), NOW + 2) == ResponseRefused(
            "response_unmatched"
        )
    assert "clearance does not verify" in caplog.text
    assert custodian_entries(workdir) == []


def test_an_unmatched_refusal_the_docket_did_not_take_is_recorded_on_the_next_result(
    make_custodian, issue, open_docket, workdir, caplog
):
    root = make_root()
    issue(root)
    token = sign_clearance(clearance_for(make_request(root), root))
    docket = FailRefusalOnceDocket(open_docket("custodian", "custodian-1", test_custodian.CUSTODIAN_KEY))
    custodian = make_custodian(docket=docket, monotonic_ns=Clock())
    with caplog.at_level(logging.WARNING, logger="agent_bailiff.custodian.custodian"):
        for _ in range(3):
            assert check_response(custodian, token, call_result("ok"), NOW + 2) == ResponseRefused("response_unmatched")
    assert "response_unmatched) was not written" in caplog.text
    assert [entry.reason for entry in custodian_entries(workdir)] == ["response_unmatched"]


class HeldDocket:
    def __init__(self, inner):
        self.inner = inner
        self.entered = threading.Semaphore(0)
        self.free = threading.Event()

    def append(self, entry):
        self.entered.release()
        assert self.free.wait(10)
        return self.inner.append(entry)


def unmatched_token(task_id):
    root = make_root(task_id=task_id)
    return sign_clearance(clearance_for(make_request(root), root))


SKIPPED = "did not record %d unmatched call results (%d since start)"


def test_the_unmatched_gate_writes_up_to_four_records_at_once(make_custodian, open_docket, workdir, caplog):
    assert UNMATCHED_RECORD_LIMIT == 4
    docket = HeldDocket(open_docket("custodian", "custodian-1", test_custodian.CUSTODIAN_KEY))
    custodian = make_custodian(docket=docket, monotonic_ns=Clock())
    writers = [
        threading.Thread(target=custodian.claim_response, args=(unmatched_token(f"task-{index}"), 0, NOW + 2))
        for index in range(UNMATCHED_RECORD_LIMIT)
    ]
    for writer in writers:
        writer.start()
    try:
        for _ in writers:
            assert docket.entered.acquire(timeout=10)
        with caplog.at_level(logging.WARNING, logger="agent_bailiff.custodian.custodian"):
            fifth = custodian.claim_response(unmatched_token("task-fifth"), 0, NOW + 2)
        assert fifth == ResponseRefused("response_unmatched")
        assert not docket.entered.acquire(blocking=False)
        assert SKIPPED % (1, 1) in caplog.text
    finally:
        docket.free.set()
        for writer in writers:
            writer.join(10)
            assert not writer.is_alive()
    assert [entry.reason for entry in custodian_entries(workdir)] == ["response_unmatched"] * UNMATCHED_RECORD_LIMIT


def test_the_unmatched_count_line_names_no_tenant(make_custodian, workdir, caplog):
    clock = Clock()
    custodian = make_custodian(monotonic_ns=clock)
    for _ in range(UNMATCHED_RECORD_LIMIT):
        assert custodian._unmatched_gate.acquire(blocking=False)
    root = make_root()
    clearance = clearance_for(make_request(root), root)
    token = sign_clearance(clearance)
    with caplog.at_level(logging.WARNING, logger="agent_bailiff.custodian.custodian"):
        for at in (0, 1, UNMATCHED_LOG_INTERVAL_NS):
            clock.now = at
            assert custodian.claim_response(token, 0, NOW + 2) == ResponseRefused("response_unmatched")
    lines = [record.getMessage() for record in caplog.records]
    assert [line.split(":")[0] for line in lines] == [SKIPPED % (1, 1), SKIPPED % (2, 3)]
    assert not any(name in line for line in lines for name in (TENANT, clearance.task, clearance.op_id))
    assert custodian_entries(workdir) == []


def test_the_unmatched_gate_is_released_when_the_write_raises(make_custodian, workdir, monkeypatch):
    custodian = make_custodian(monotonic_ns=Clock())
    token = unmatched_token("task-1")

    def fail(clearance_token, now):
        raise RuntimeError("record failed")

    with monkeypatch.context() as patched:
        patched.setattr(custodian, "_record_unmatched", fail)
        for _ in range(UNMATCHED_RECORD_LIMIT + 1):
            assert custodian.claim_response(token, 0, NOW + 2) == ResponseRefused("response_internal_error")
    assert custodian.claim_response(token, 0, NOW + 2) == ResponseRefused("response_unmatched")
    assert [entry.reason for entry in custodian_entries(workdir)] == ["response_unmatched"]


@pytest.mark.parametrize(
    "located",
    [b"", LOCATED_OFFSET.pack(1), LOCATED_OFFSET.pack(2**32 - 1), b"\0"],
    ids=["missing entry", "offset off a quote", "offset out of bounds", "cut entry"],
)
def test_a_bad_locate_table_is_refused_recorded_and_logged(make_custodian, issue, workdir, caplog, located):
    strings = FixedStrings(SECRET.encode(), located)
    custodian, token, result = released(make_custodian, issue, result_strings=strings)
    with caplog.at_level(logging.ERROR, logger="agent_bailiff.custodian.custodian"):
        assert check_response(custodian, token, call_result(f"got {SECRET}"), NOW + 2) == ResponseRefused(
            "response_internal_error"
        )
    assert f"call result for op {result.op_id} has a bad locate table: " in caplog.text
    assert "deploy-secret" not in caplog.text
    assert [entry.reason for entry in custodian_entries(workdir)] == ["ok", "response_internal_error"]


def test_a_scan_worker_failed_at_the_locate_refuses_the_result(make_custodian, issue, workdir, caplog):
    failure = ScanWorkerFailed("scan worker closed its output; the child exited with status 7")
    custodian, token, result = released(make_custodian, issue, result_strings=FixedStrings(SECRET.encode(), failure))
    with caplog.at_level(logging.ERROR, logger="agent_bailiff.custodian.custodian"):
        assert check_response(custodian, token, call_result(SECRET), NOW + 2) == ResponseRefused(
            "response_internal_error"
        )
    assert f"call result for op {result.op_id} was not scanned: scan worker closed its output" in caplog.text
    assert [entry.reason for entry in custodian_entries(workdir)] == ["ok", "response_internal_error"]


def test_a_redacted_result_keeps_the_upstream_bytes_outside_the_echoed_string(make_custodian, issue):
    custodian, token, _ = released(make_custodian, issue)
    raw = '{ "content" : [ {"type":"text", "text": "got SECRET"} ],\n "note": "café" }'
    checked = check_response(custodian, token, raw.replace("SECRET", SECRET).encode(), NOW + 2)
    assert checked == ResponseChecked(raw.replace('"got SECRET"', f'"got {MARKER}"').encode())


DEPLOY_KEY = (TENANT, "deploy-api", "deploy")
SIBLING_KEY = (TENANT, "deploy-copy", "copy.example")
OTHER_TENANT_KEY = ("tenant-b", "deploy-api", "deploy")
ROTATED_SECRET = b"Bearer rotated-secret-value"
PACKAGE_ROOT = str(Path(agent_bailiff.__file__).resolve().parent.parent)


def open_store(state):
    return CredentialStore.open(state / "credentials.db", LocalBackend.load(state / "kek"))


def put(state, key, secret):
    store = open_store(state)
    try:
        store.put(*key, secret)
    finally:
        store.close()


def stored_generation(state, key):
    store = open_store(state)
    try:
        return store.get(*key).generation
    finally:
        store.close()


def delete_stored(state, key):
    connection = sqlite3.connect(state / "credentials.db")
    try:
        connection.execute("DELETE FROM credentials WHERE tenant = ? AND credential_id = ? AND target = ?", key)
        connection.commit()
    finally:
        connection.close()


def tripped(state):
    claims = ClaimsStore.open(state / "claims.db")
    try:
        return {trip.store_key: trip for trip in claims.echo_trips()}
    finally:
        claims.close()


def echoed_secrets(state, tenant=TENANT):
    claims = ClaimsStore.open(state / "claims.db")
    try:
        return claims.echoed_secrets(tenant)
    finally:
        claims.close()


def echo(custodian, token):
    checked = check_response(custodian, token, call_result(f"got {SECRET}"), NOW + 2)
    assert isinstance(checked, ResponseChecked) and checked.result is not None


def echo_reasons(workdir):
    return [entry.reason for entry in custodian_entries(workdir)]


def custodian_messages(caplog):
    return [record.getMessage() for record in caplog.records if record.name == custodian_module.__name__]


class FailingTripWrites:
    def __init__(self, connection):
        self.connection = connection

    @property
    def in_transaction(self):
        return self.connection.in_transaction

    def execute(self, sql, parameters=()):
        if sql.startswith("INSERT INTO echo_trips"):
            error = sqlite3.OperationalError("database or disk is full")
            error.sqlite_errorcode = sqlite3.SQLITE_FULL
            error.sqlite_errorname = "SQLITE_FULL"
            raise error
        return self.connection.execute(sql, parameters)

    def close(self):
        self.connection.close()


class CountingScans:
    def __init__(self, store, failures=0):
        self.store = store
        self.calls = 0
        self.failures = failures

    def __call__(self, tenant, value, skip, after=None):
        self.calls += 1
        if self.failures:
            self.failures -= 1
            raise CredentialStoreBusy("credential store is busy; retry")
        return CredentialStore.same_secret_trips(self.store, tenant, value, skip, after)


def test_an_echo_trips_the_released_credential_under_the_echo_alert(make_custodian, issue, state, workdir, caplog):
    custodian, token, result = released(make_custodian, issue)
    with caplog.at_level(logging.ERROR, logger=custodian_module.__name__):
        echo(custodian, token)
    _, alert, trip_alert = custodian_entries(workdir)
    [trip] = tripped(state).values()
    assert trip.store_key == DEPLOY_KEY
    assert trip.generation == stored_generation(state, DEPLOY_KEY)
    assert (trip.tripped_at, trip.alert_entry) == (NOW + 2, alert.entry_id)
    assert trip_alert.parent_entry == alert.entry_id
    assert (
        f"echo breaker of tenant {TENANT!r} tripped after an echo in op {result.op_id} for credential 'deploy-api' "
        "for target 'deploy'"
    ) in custodian_messages(caplog)
    assert "deploy-secret" not in caplog.text


def test_the_own_trip_and_the_same_secret_rows_commit_apart_before_the_alerts(
    make_custodian, issue, open_docket, state
):
    put(state, SIBLING_KEY, DEPLOY_SECRET)
    events = []
    inner = open_docket("custodian", "custodian-1", test_custodian.CUSTODIAN_KEY)

    class Recording:
        def append(self, entry):
            events.append(entry.reason)
            return inner.append(entry)

    custodian, token, _ = released(make_custodian, issue, docket=Recording())
    claims = custodian._claims
    trip_echoes = claims.trip_echoes

    def recorded_trip(trips, secret=None):
        flags = trip_echoes(trips, secret)
        events.append("committed")
        return flags

    claims.trip_echoes = recorded_trip
    echo(custodian, token)
    assert events == ["ok", "committed", "committed", "credential_echo", "echo_breaker_tripped"]


def test_an_echo_trips_same_secret_rows_in_bounded_batches_under_one_trip_alert(
    make_custodian, issue, state, workdir, monkeypatch, caplog
):
    copies = [(TENANT, f"copy-{index}", "copy.example") for index in range(5)]
    for key in copies:
        put(state, key, DEPLOY_SECRET)
    monkeypatch.setattr(store_module, "SCAN_BATCH", 2)
    monkeypatch.setattr(custodian_module, "TRIP_LOG_IDS", 3)
    custodian, token, result = released(make_custodian, issue)
    claims = custodian._claims
    real = claims.trip_echoes
    batches = []
    secrets = set()

    def recorded(trips, secret=None):
        batches.append([trip.credential_id for trip in trips])
        secrets.add(secret.seal.wrapped_key)
        return real(trips, secret)

    claims.trip_echoes = recorded
    with caplog.at_level(logging.ERROR, logger=custodian_module.__name__):
        echo(custodian, token)
    assert batches == [["deploy-api"], ["copy-0"], ["copy-1", "copy-2"], ["copy-3", "copy-4"]]
    assert len(secrets) == 1
    assert len(echoed_secrets(state)) == 1
    assert sorted(tripped(state)) == sorted([DEPLOY_KEY, *copies])
    assert echo_reasons(workdir) == ["ok", "credential_echo", "echo_breaker_tripped"]
    assert (
        f"echo breaker of tenant {TENANT!r} tripped after an echo in op {result.op_id} for credential 'deploy-api' "
        "for target 'deploy', credential 'copy-0' for target 'copy.example', credential 'copy-1' for "
        "target 'copy.example' and 3 more"
    ) in custodian_messages(caplog)


def test_a_clean_result_trips_nothing(make_custodian, issue, state, workdir):
    custodian, token, _ = released(make_custodian, issue)
    assert check_response(custodian, token, call_result("deployed"), NOW + 2) == ResponseChecked(None)
    assert tripped(state) == {}
    assert echo_reasons(workdir) == ["ok"]


def echo_alert_pairs(workdir):
    entries = custodian_entries(workdir)
    echoes = sorted(entry.entry_id for entry in entries if entry.reason == "credential_echo")
    trips = sorted(entry.parent_entry for entry in entries if entry.reason == "echo_breaker_tripped")
    return echoes, trips


def test_concurrent_echoes_of_one_release_write_one_trip_row_and_a_trip_alert_per_echo(
    make_custodian, issue, state, workdir
):
    custodian, token, _ = released(make_custodian, issue)
    held = custodian.claim_response(token, 0, NOW + 2)
    threads = 8
    start = threading.Barrier(threads)

    def trip(index):
        start.wait(5)
        custodian._trip_echo_breaker(held, f"alert-{index}", NOW + 2)

    workers = [threading.Thread(target=trip, args=(index,)) for index in range(threads)]
    for worker in workers:
        worker.start()
    for worker in workers:
        worker.join(10)
        assert not worker.is_alive()
    assert list(tripped(state)) == [DEPLOY_KEY]
    echoes, trips = echo_alert_pairs(workdir)
    assert len(echoes) == threads
    assert trips == echoes


def test_every_repeat_echo_of_a_held_or_written_trip_writes_its_own_trip_alert(
    make_custodian, issue, workdir, monkeypatch
):
    custodian, token, _ = released(make_custodian, issue)
    held = custodian.claim_response(token, 0, NOW + 2)
    real = custodian._commit_echo

    def failing_commit(*args):
        raise BackendError("kek backend down")

    monkeypatch.setattr(custodian, "_commit_echo", failing_commit)
    custodian._trip_echo_breaker(held, "alert-held", NOW + 2)
    monkeypatch.setattr(custodian, "_commit_echo", real)
    custodian._trip_echo_breaker(held, "alert-first", NOW + 2)
    custodian._trip_echo_breaker(held, "alert-repeat", NOW + 3)
    echoes, trips = echo_alert_pairs(workdir)
    assert echoes == ["alert-first", "alert-held", "alert-repeat"]
    assert trips == echoes


def test_an_echo_trips_every_row_of_the_tenant_holding_the_same_secret(make_custodian, issue, state):
    put(state, SIBLING_KEY, DEPLOY_SECRET)
    put(state, OTHER_TENANT_KEY, DEPLOY_SECRET)
    custodian, token, _ = released(make_custodian, issue)
    echo(custodian, token)
    trips = tripped(state)
    assert sorted(trips) == sorted([DEPLOY_KEY, SIBLING_KEY])
    assert trips[SIBLING_KEY].generation == stored_generation(state, SIBLING_KEY)
    assert trips[SIBLING_KEY].alert_entry == trips[DEPLOY_KEY].alert_entry


def test_an_echo_trips_a_basic_row_holding_the_token_as_its_password(make_custodian, issue, state):
    password = DEPLOY_SECRET.split(b" ", 1)[1]
    put(state, SIBLING_KEY, b"Basic " + base64.b64encode(b"deploy-user:" + password))
    custodian, token, _ = released(make_custodian, issue)
    echo(custodian, token)
    assert SIBLING_KEY in tripped(state)


def test_repeat_echoes_of_one_generation_scan_the_tenant_once(make_custodian, issue):
    custodian, token, _ = released(make_custodian, issue, inflight_max=2)
    held = custodian.claim_response(token, 0, NOW + 2)
    scans = CountingScans(custodian._store)
    custodian._store.same_secret_trips = scans
    for index in range(16):
        custodian._trip_echo_breaker(held, f"alert-{index}", NOW + 2)
    assert scans.calls == 1
    for generation in (b"a" * 12, b"b" * 12):
        rotated = replace(held, credential=replace(held.credential, generation=generation))
        custodian._trip_echo_breaker(rotated, "alert-rotated", NOW + 2)
    assert scans.calls == 3
    assert len(custodian._echo_scanned) == 2
    custodian._trip_echo_breaker(held, "alert-again", NOW + 2)
    assert scans.calls == 4


def test_a_store_busy_during_the_scan_is_retried_on_the_next_echo(make_custodian, issue, state, workdir, caplog):
    put(state, SIBLING_KEY, DEPLOY_SECRET)
    root = make_root()
    first_request, first_token = issue(root, nonce="n-1")
    second_request, second_token = issue(root, nonce="n-2")
    custodian = make_custodian(monotonic_ns=Clock())
    assert isinstance(custodian.release(first_token, first_request, "deploy", NOW + 1), Released)
    assert isinstance(custodian.release(second_token, second_request, "deploy", NOW + 1), Released)
    scans = CountingScans(custodian._store, failures=1)
    custodian._store.same_secret_trips = scans
    with caplog.at_level(logging.ERROR, logger=custodian_module.__name__):
        echo(custodian, first_token)
    assert f"same-secret rows of tenant {TENANT!r} were not checked" in caplog.text
    assert list(tripped(state)) == [DEPLOY_KEY]
    echo(custodian, second_token)
    assert scans.calls == 2
    assert sorted(tripped(state)) == sorted([DEPLOY_KEY, SIBLING_KEY])
    assert echo_reasons(workdir).count("credential_echo") == 2


def test_a_sibling_rotated_before_the_commit_is_not_tripped(make_custodian, issue, state, caplog):
    put(state, SIBLING_KEY, DEPLOY_SECRET)
    custodian, token, _ = released(make_custodian, issue)
    store = custodian._store
    generations = store.generations

    def rotated(keys):
        return {**generations(keys), SIBLING_KEY: b"r" * 12}

    store.generations = rotated
    with caplog.at_level(logging.WARNING, logger=custodian_module.__name__):
        echo(custodian, token)
    assert list(tripped(state)) == [DEPLOY_KEY]
    assert (
        "credential 'deploy-copy' for target 'copy.example' of tenant 'tenant-a' changed after it was found holding "
        "the echoed secret; it was not tripped"
    ) in custodian_messages(caplog)


def test_a_late_echo_of_a_rotated_secret_alerts_without_an_own_trip(make_custodian, issue, state, workdir, caplog):
    custodian, token, _ = released(make_custodian, issue)
    put(state, DEPLOY_KEY, ROTATED_SECRET)
    with caplog.at_level(logging.WARNING, logger=custodian_module.__name__):
        echo(custodian, token)
    assert tripped(state) == {}
    assert echo_reasons(workdir) == ["ok", "credential_echo"]
    assert "echo of a rotated credential 'deploy-api' for target 'deploy'" in caplog.text


def test_a_late_echo_of_a_rotated_secret_trips_siblings_still_holding_it(make_custodian, issue, state, workdir):
    put(state, SIBLING_KEY, DEPLOY_SECRET)
    custodian, token, _ = released(make_custodian, issue)
    put(state, DEPLOY_KEY, ROTATED_SECRET)
    echo(custodian, token)
    assert list(tripped(state)) == [SIBLING_KEY]
    assert echo_reasons(workdir) == ["ok", "credential_echo", "echo_breaker_tripped"]


def test_a_late_echo_after_the_same_secret_was_stored_again_trips_the_current_generation(make_custodian, issue, state):
    custodian, token, _ = released(make_custodian, issue)
    released_generation = stored_generation(state, DEPLOY_KEY)
    put(state, DEPLOY_KEY, DEPLOY_SECRET)
    echo(custodian, token)
    current = stored_generation(state, DEPLOY_KEY)
    assert current != released_generation
    assert tripped(state)[DEPLOY_KEY].generation == current


def test_an_echo_of_a_deleted_credential_alerts_without_an_own_trip(make_custodian, issue, state, workdir, caplog):
    custodian, token, _ = released(make_custodian, issue)
    delete_stored(state, DEPLOY_KEY)
    with caplog.at_level(logging.WARNING, logger=custodian_module.__name__):
        echo(custodian, token)
    assert tripped(state) == {}
    assert echo_reasons(workdir) == ["ok", "credential_echo"]
    assert "echoed credential 'deploy-api' for target 'deploy'" in caplog.text


def test_an_echo_with_the_store_busy_trips_the_released_generation(make_custodian, issue, state, monkeypatch, caplog):
    custodian, token, _ = released(make_custodian, issue)
    released_generation = stored_generation(state, DEPLOY_KEY)
    put(state, DEPLOY_KEY, ROTATED_SECRET)

    def busy(*key):
        raise CredentialStoreBusy("credential store is busy; retry")

    monkeypatch.setattr(custodian._store, "current", busy)
    with caplog.at_level(logging.WARNING, logger=custodian_module.__name__):
        echo(custodian, token)
    assert tripped(state)[DEPLOY_KEY].generation == released_generation
    assert "could not be read after an echo; tripping the released secret" in caplog.text


def test_a_trip_the_claims_database_did_not_take_is_held_pending(make_custodian, issue, state, workdir, caplog):
    custodian, token, result = released(make_custodian, issue)
    claims = custodian._claims
    real = claims._connection
    claims._connection = FailingTripWrites(real)
    with caplog.at_level(logging.ERROR, logger=custodian_module.__name__):
        echo(custodian, token)
    assert (
        f"echo trip for op {result.op_id} held pending; credential releases are refused until the claims database "
        "is written"
    ) in custodian_messages(caplog)
    assert tripped(state) == {}
    [held] = claims.echo_trips_of(*DEPLOY_KEY)
    assert held.generation == stored_generation(state, DEPLOY_KEY)
    assert echo_reasons(workdir) == ["ok", "credential_echo", "echo_breaker_tripped"]
    claims._connection = real
    claims.flush_pending()
    assert list(tripped(state)) == [DEPLOY_KEY]


def test_an_echo_alert_the_docket_did_not_take_leaves_the_trip_and_a_dangling_parent(
    make_custodian, issue, open_docket, state, workdir
):
    inner = open_docket("custodian", "custodian-1", test_custodian.CUSTODIAN_KEY)

    class FailEchoAlert:
        def append(self, entry):
            if entry.reason == "credential_echo":
                raise OSError("docket sink is down")
            return inner.append(entry)

    custodian, token, _ = released(make_custodian, issue, docket=FailEchoAlert())
    echo(custodian, token)
    entries = custodian_entries(workdir)
    trip = tripped(state)[DEPLOY_KEY]
    assert [entry.reason for entry in entries] == ["ok", "echo_breaker_tripped"]
    assert entries[1].parent_entry == trip.alert_entry
    assert trip.alert_entry not in {entry.entry_id for entry in entries}


def test_a_trip_log_escapes_its_identifiers(make_custodian, issue, state, caplog):
    key = ("tenant\n\x1b[31mx", "deploy\napi", "deploy\x1b.example")
    put(state, key, DEPLOY_SECRET)
    custodian, token, _ = released(make_custodian, issue)
    held = custodian.claim_response(token, 0, NOW + 2)
    odd = replace(held, tenant=key[0], credential=CredentialKey(*key, stored_generation(state, key)))
    with caplog.at_level(logging.DEBUG, logger=custodian_module.__name__):
        custodian._trip_echo_breaker(odd, "alert-1", NOW + 2)
    assert key in tripped(state)
    messages = custodian_messages(caplog)
    assert any(all(repr(part) in message for part in key) for message in messages)
    assert not any("\n" in message or "\x1b" in message for message in messages)


CRASH_CHILD = """
import os
import sys
from pathlib import Path

sys.path.insert(0, sys.argv[1])
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from agent_bailiff.custodian import BindingTable, ClaimsStore, CredentialStore, Custodian, CustodianConfig
from agent_bailiff.custodian import LocalBackend
from agent_bailiff.custodian.inflight import CredentialKey, InflightRelease
from agent_bailiff.docket.entry import Entry

state, crash, log = Path(sys.argv[2]), sys.argv[3], Path(sys.argv[4])
key = ("tenant-a", "deploy-api", "deploy")


class CrashAtCommit:
    def __init__(self, connection):
        self.connection = connection

    @property
    def in_transaction(self):
        return self.connection.in_transaction

    def execute(self, sql, parameters=()):
        if crash == "before_commit" and sql == "COMMIT":
            os._exit(9)
        return self.connection.execute(sql, parameters)


class CrashAtAppend:
    def append(self, entry):
        if crash == "after_commit":
            os._exit(9)
        with log.open("a") as written:
            written.write(entry.reason + "\\n")


store = CredentialStore.open(state / "credentials.db", LocalBackend.load(state / "kek"))
claims = ClaimsStore.open(state / "claims.db")
claims._connection = CrashAtCommit(claims._connection)
config = CustodianConfig(
    custodian_id="c",
    decider_id="d",
    decide_keys={"k": Ed25519PrivateKey.generate().public_key()},
    docket_writer="c",
    max_proof_age=60,
    max_clearance_lifetime=60,
    skew_seconds=5,
    rate_limit=3,
    rate_window=60,
)
custodian = Custodian(config, BindingTable([]), store, claims, None, None, None, CrashAtAppend(), None, None)
generation, value = store.current(*key)
entry = Entry(entry_id="release-1", trace_id="t", hop="custodian", component="c", decision="release", at=1, op_id="op")
release = InflightRelease(value, key[0], "release-1", entry, CredentialKey(*key, generation), 0)
custodian._trip_echo_breaker(release, "alert-1", 1)
os._exit(0)
"""


def crash_echo(state, tmp_path, crash):
    log = tmp_path / "docket.txt"
    log.touch()
    finished = subprocess.run(
        [sys.executable, "-I", "-c", CRASH_CHILD, PACKAGE_ROOT, str(state), crash, str(log)],
        capture_output=True,
        cwd="/",
        timeout=60,
    )
    assert finished.returncode == 9, finished.stderr.decode()
    return log.read_text().splitlines()


def test_a_crash_before_the_trip_batch_commits_trips_nothing(state, tmp_path):
    put(state, SIBLING_KEY, DEPLOY_SECRET)
    assert crash_echo(state, tmp_path, "before_commit") == []
    assert tripped(state) == {}
    connection = sqlite3.connect(state / "claims.db")
    try:
        assert connection.execute("PRAGMA integrity_check").fetchone() == ("ok",)
    finally:
        connection.close()


def test_a_crash_after_the_commit_before_the_alerts_keeps_every_trip(state, tmp_path):
    put(state, SIBLING_KEY, DEPLOY_SECRET)
    assert crash_echo(state, tmp_path, "after_commit") == []
    trips = tripped(state)
    assert sorted(trips) == sorted([DEPLOY_KEY, SIBLING_KEY])
    assert {trip.alert_entry for trip in trips.values()} == {"alert-1"}
