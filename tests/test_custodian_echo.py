import base64
import json
import logging
import os
import queue
import sqlite3
import threading
from dataclasses import replace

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

from agent_bailiff.client.client import REFUSAL_REASONS
from agent_bailiff.custodian import ClaimsStore, CredentialStore, CustodianConfig, LocalBackend, credential_context
from agent_bailiff.custodian import custodian as custodian_module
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
from agent_bailiff.custodian.inflight import InflightRelease
from agent_bailiff.custodian.scan_workers import ResultUnreadable, ScanWorkerFailed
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
    assert isinstance(custodian.release(first_token, first_request, NOW + 1), Released)
    assert custodian.release(second_token, second_request, NOW + 1) == Refused("inflight_full")
    claims = ClaimsStore.open(state / "claims.db")
    try:
        second_op = [entry for entry in custodian_entries(workdir) if entry.reason == "inflight_full"][0].op_id
        assert claims.is_claimed(second_op) is False
    finally:
        claims.close()
    clock.now += TTL_NS
    assert isinstance(custodian.release(second_token, second_request, NOW + 2), Released)


def test_a_full_tenant_quota_refuses_the_release(make_custodian, issue):
    root = make_root()
    first_request, first_token = issue(root, nonce="n-1")
    second_request, second_token = issue(root, nonce="n-2")
    custodian = make_custodian(monotonic_ns=Clock(), inflight_per_tenant=1)
    assert isinstance(custodian.release(first_token, first_request, NOW + 1), Released)
    assert custodian.release(second_token, second_request, NOW + 1) == Refused("inflight_full")


def test_an_unacknowledged_release_frees_its_reservation(make_custodian, issue, open_docket):
    root = make_root()
    first_request, first_token = issue(root, nonce="n-1")
    second_request, second_token = issue(root, nonce="n-2")
    docket = FailOnceDocket(open_docket("custodian", "custodian-1", test_custodian.CUSTODIAN_KEY))
    custodian = make_custodian(docket=docket, monotonic_ns=Clock(), inflight_max=1)
    assert custodian.release(first_token, first_request, NOW + 1) == Refused("docket_unavailable")
    assert isinstance(custodian.release(second_token, second_request, NOW + 1), Released)


def test_a_clearance_already_in_flight_is_refused_as_already_issued(make_custodian, issue):
    request, token = issue()
    custodian = make_custodian(monotonic_ns=Clock())
    custodian._inflight.reserve(token_hash(token), TENANT, "Bearer another-value")
    assert custodian.release(token, request, NOW + 1) == Refused("already_issued")


def test_a_release_holds_the_released_value_under_the_clearance_hash(make_custodian, issue):
    request, token = issue()
    custodian = make_custodian(monotonic_ns=Clock())
    result = custodian.release(token, request, NOW + 1)
    held = custodian._inflight.take(token_hash(token))
    assert (held.header_value, held.tenant, held.release_entry_id) == (DEPLOY_SECRET.decode(), TENANT, result.entry_id)
    assert held.entry.clearance_digest == token_hash(token)


def test_a_release_holds_the_released_credential_key_at_its_stored_generation(make_custodian, issue, state):
    request, token = issue()
    custodian = make_custodian(monotonic_ns=Clock())
    custodian.release(token, request, NOW + 1)
    store = CredentialStore.open(state / "credentials.db", LocalBackend.load(state / "kek"))
    try:
        stored = store.get(TENANT, "deploy-api", "deploy.example")
    finally:
        store.close()
    credential = custodian._inflight.take(token_hash(token)).credential
    assert credential.store_key == (TENANT, "deploy-api", "deploy.example")
    assert credential.generation == stored.generation


def test_an_effector_release_holds_no_credential_key(make_custodian, issue):
    request, token = issue()
    custodian = make_custodian(
        bindings=test_custodian_release.EFFECTOR_BINDINGS,
        release_signer=test_custodian_release.signer(),
        monotonic_ns=Clock(),
    )
    assert custodian.release(token, request, NOW + 1).tier == "effector"
    assert custodian._inflight.take(token_hash(token)).credential is None


def store_unchecked(state, secret):
    backend = LocalBackend.load(state / "kek")
    binding = (TENANT, "deploy-api", "deploy.example")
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
        assert make_custodian(monotonic_ns=Clock()).release(token, request, NOW + 1) == Refused(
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
    released = make_custodian(monotonic_ns=Clock()).release(token, request, NOW + 1)
    assert bool(check.problems) == isinstance(released, Refused)


def test_a_refused_unredactable_credential_leaves_the_op_id_releasable(make_custodian, issue, state):
    store_unchecked(state, b"Bearer short-key")
    request, token = issue()
    custodian = make_custodian(monotonic_ns=Clock())
    assert custodian.release(token, request, NOW + 1) == Refused("credential_unredactable")
    store_unchecked(state, DEPLOY_SECRET)
    assert isinstance(custodian.release(token, request, NOW + 1), Released)


def test_a_credential_with_an_accepted_exception_is_released_with_a_warning(make_custodian, issue, state, caplog):
    store = CredentialStore.open(state / "credentials.db", LocalBackend.load(state / "kek"))
    store.put(TENANT, "deploy-api", "deploy.example", b"Basic dXNlcjpzaG9ydHB3", accept_unredactable=True)
    store.close()
    request, token = issue()
    with caplog.at_level(logging.WARNING, logger="agent_bailiff.custodian.custodian"):
        assert isinstance(make_custodian(monotonic_ns=Clock()).release(token, request, NOW + 1), Released)
    assert "accepted exception and cannot be redacted" in caplog.text
    assert "dXNlcjpzaG9ydHB3" not in caplog.text
    assert "shortpw" not in caplog.text


def test_a_long_credential_is_released_without_a_warning(make_custodian, issue, caplog):
    request, token = issue()
    with caplog.at_level(logging.WARNING, logger="agent_bailiff.custodian.custodian"):
        assert isinstance(make_custodian(monotonic_ns=Clock()).release(token, request, NOW + 1), Released)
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

    def scan(self, result, wanted):
        self.results.append(result)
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
    result = custodian.release(token, request, NOW + 1)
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
    release_entry, alert = custodian_entries(workdir)
    assert (alert.decision, alert.reason, alert.parent_entry) == ("alert", "credential_echo", result.entry_id)
    assert (alert.op_id, alert.trace_id, alert.at) == (release_entry.op_id, release_entry.trace_id, NOW + 2)
    assert alert.entry_id not in (release_entry.entry_id, "custodian")
    assert alert.clearance_digest == token_hash(token)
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
    assert [entry.decision for entry in custodian_entries(workdir)] == ["release", "alert"]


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
    assert isinstance(custodian.release(token, request, NOW + 1), Released)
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
    assert [entry.decision for entry in custodian_entries(workdir)] == ["release"]


def test_an_echo_in_the_strings_splices_the_located_strings_of_the_result(make_custodian, issue, workdir):
    custodian, token, _ = released(make_custodian, issue, result_strings=FixedStrings(SECRET.encode()))
    checked = check_response(custodian, token, call_result(f"got {SECRET}"), NOW + 2)
    assert json.loads(checked.result)["content"][0]["text"] == f"got {MARKER}"
    assert [entry.decision for entry in custodian_entries(workdir)] == ["release", "alert"]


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
    assert isinstance(custodian.release(token, request, NOW + 1), Released)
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


def test_an_echoed_effector_release_token_is_redacted(make_custodian, issue, workdir):
    request, token = issue()
    custodian = make_custodian(
        bindings=test_custodian_release.EFFECTOR_BINDINGS,
        release_signer=test_custodian_release.signer(),
        monotonic_ns=Clock(),
    )
    result = custodian.release(token, request, NOW + 1)
    assert result.tier == "effector"
    checked = check_response(custodian, token, call_result(f"release was {result.header_value}"), NOW + 2)
    assert json.loads(checked.result)["content"][0]["text"] == f"release was {MARKER}"
    assert [entry.reason for entry in custodian_entries(workdir)] == ["ok", "credential_echo"]


def test_each_release_of_an_unredactable_credential_is_refused_recorded_and_logged(
    make_custodian, issue, state, workdir, caplog
):
    store_unchecked(state, b"Bearer short-key")
    request, token = issue()
    custodian = make_custodian(monotonic_ns=Clock())
    with caplog.at_level(logging.WARNING, logger="agent_bailiff.custodian.custodian"):
        for _ in range(3):
            assert custodian.release(token, request, NOW + 1) == Refused("credential_unredactable")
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
    assert isinstance(custodian.release(token, request, NOW + 1), Released)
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
    assert isinstance(make_custodian(monotonic_ns=Clock()).release(token, request, NOW + 1), Released)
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
