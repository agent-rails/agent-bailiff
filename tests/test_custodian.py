import json
import logging
import os
import shutil
import sqlite3
import tempfile
from dataclasses import replace
from pathlib import Path

import pytest
from agent_warrant.chain import delegate
from agent_warrant.encoding import b64u_decode
from agent_warrant.identity import encode_public_key
from agent_warrant.ledger import LedgerUnavailable, TaskLedger
from agent_warrant.resolver import PinnedResolver
from agent_warrant.trust import IssuerAllowance, IssuerTrustPolicy, TenantAllowance
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from test_decide import (
    AGENT_KEY,
    BINDINGS,
    CHILD_KEY,
    CUSTODIAN_ID,
    DECIDE_KEY,
    DECIDER_ID,
    ISSUER_ID,
    ISSUER_KEY,
    MAX_PROOF_AGE,
    NOW,
    POLICY,
    PRINCIPAL,
    SIGNER_CUSTODIAN_ID,
    TENANT,
    BackwardsClock,
    ExplodingSuspension,
    RunningSink,
    SteppingClock,
    Suspension,
    make_request,
    make_root,
    make_v1_root,
)

from agent_bailiff.custodian import (
    BindingTable,
    ClaimsStore,
    CredentialBinding,
    CredentialStore,
    Custodian,
    CustodianConfig,
    LocalBackend,
    Refused,
    Released,
    credential_context,
)
from agent_bailiff.custodian import custodian as custodian_module
from agent_bailiff.custodian import store as credential_store
from agent_bailiff.custodian.bindings import EffectorBinding
from agent_bailiff.custodian.release import ReleaseSigner
from agent_bailiff.custodian.scan_workers import ResultUnreadable
from agent_bailiff.decide import (
    Clearance,
    CostTable,
    Decider,
    DeciderConfig,
    PolicyRef,
    TargetBinding,
    args_digest,
    decode_clearance,
    derive_op_id,
    encode_clearance,
)
from agent_bailiff.docket import DocketClient, DocketSink, decode_record
from agent_bailiff.docket.client import DocketError
from agent_bailiff.docket.sink import build_kid_index
from agent_bailiff.scan_worker import Unreadable, collect_strings, locate_strings
from agent_bailiff.signing import Refused as SigningRefused
from agent_bailiff.signing import token_hash

UID = os.geteuid()
GID = os.getegid()
CUSTODIAN_KEY = Ed25519PrivateKey.from_private_bytes(bytes(range(4, 36)))
FORGER_KEY = Ed25519PrivateKey.from_private_bytes(bytes(range(5, 37)))
WRITERS = {
    "decide": {"decide-1": DECIDE_KEY.public_key()},
    "custodian": {"custodian-1": CUSTODIAN_KEY.public_key()},
}
DEPLOY_SECRET = b"Bearer deploy-secret"
SIGNER_SECRET = b"Bearer signer-secret"
CANARY_SECRET = b"Bearer canary-secret"
COSTS = CostTable(1, {"deploy.service": 1, "deploy.canary": 1})
DECIDE_BINDINGS = (
    *BINDINGS,
    TargetBinding(TENANT, "deploy.canary", "env/staging/*", "canary-key", "deploy", CUSTODIAN_ID),
)
CUSTODIAN_BINDINGS = (
    CredentialBinding(TENANT, "deploy.service", "env/staging/*", "deploy-api", "deploy", "Authorization", False),
    CredentialBinding(TENANT, "deploy.canary", "env/staging/*", "canary-key", "deploy", "Authorization", True),
)
RATE_LIMIT = 3


class AckDocket:
    def __init__(self, inner, ack):
        self.inner = inner
        self.ack = ack

    def append(self, entry):
        return self.ack(self.inner.append(entry))


class FailingDocket:
    def __init__(self):
        self.entries = []

    def append(self, entry):
        self.entries.append(entry)
        raise OSError("docket sink is down")


class ShiftedExpiryReader:
    def __init__(self, inner, shift):
        self.inner = inner
        self.shift = shift

    def is_revoked(self, context):
        return self.inner.is_revoked(context)

    def reservation_readonly(self, tenant_id, task_id, op_id):
        reservation = self.inner.reservation_readonly(tenant_id, task_id, op_id)
        return replace(reservation, expires_at=reservation.expires_at - self.shift)


class UnavailableReservationReader:
    def __init__(self, inner, message="ledger error: attempt to write a readonly database"):
        self.inner = inner
        self.message = message

    def is_revoked(self, context):
        return self.inner.is_revoked(context)

    def reservation_readonly(self, tenant_id, task_id, op_id):
        raise LedgerUnavailable(self.message)


@pytest.fixture
def workdir():
    path = Path(tempfile.mkdtemp(prefix="bc-", dir="/tmp"))
    os.chmod(path, 0o700)
    yield path
    shutil.rmtree(path)


@pytest.fixture
def private(workdir):
    def make(name):
        directory = workdir / name
        directory.mkdir(mode=0o700)
        os.chmod(directory, 0o700)
        return directory

    return make


@pytest.fixture
def sink(workdir):
    running = RunningSink(DocketSink(workdir / "docket.log", workdir / "s" / "docket.sock", WRITERS, {UID}))
    yield running
    if running.thread.is_alive():
        running.stop()


@pytest.fixture
def ledger_path(workdir):
    directory = workdir / "ledger"
    directory.mkdir(mode=0o750)
    os.chown(directory, -1, GID)
    os.chmod(directory, 0o750)
    return directory / "ledger.db"


@pytest.fixture
def writer(ledger_path):
    ledger = TaskLedger.create(ledger_path, shared_group=GID)
    yield ledger
    ledger.close()


@pytest.fixture
def reader(writer, ledger_path):
    ledger = TaskLedger.open_read_only(ledger_path, UID, GID)
    yield ledger
    ledger.close()


@pytest.fixture
def state(private):
    directory = private("custodian")
    backend = LocalBackend.generate(directory / "kek")
    store = CredentialStore.create(directory / "credentials.db", backend)
    store.put(TENANT, "deploy-api", "deploy", DEPLOY_SECRET)
    store.put(TENANT, "signer", "signer.example", SIGNER_SECRET)
    store.put(TENANT, "signer", "deploy", SIGNER_SECRET)
    store.put(TENANT, "canary-key", "deploy", CANARY_SECRET)
    ClaimsStore.create(directory / "claims.db").close()
    store.close()
    return directory


def docket_client(workdir, private, writer_name, kid, key):
    state_dir = workdir / f"{writer_name}-state"
    if not state_dir.exists():
        state_dir = private(f"{writer_name}-state")
    return DocketClient(workdir / "s" / "docket.sock", writer_name, kid, key, sink_uid=UID, state_dir=state_dir)


@pytest.fixture
def open_docket(workdir, private):
    opened = {}

    def open_client(writer_name, kid, key):
        previous = opened.pop(writer_name, None)
        if previous is not None:
            previous.close()
        opened[writer_name] = docket_client(workdir, private, writer_name, kid, key)
        return opened[writer_name]

    yield open_client
    for client in opened.values():
        client.close()


def trust_policy():
    return IssuerTrustPolicy(
        {
            ISSUER_ID: IssuerAllowance(
                tenants={TENANT: TenantAllowance(principals={PRINCIPAL})}, max_budget=100, max_depth=4
            )
        }
    )


@pytest.fixture
def make_decider(open_docket, sink, writer):
    def make(bindings=DECIDE_BINDINGS, costs=COSTS, refusal_budget=None, scope_v1_cutoff=0):
        return Decider(
            config=DeciderConfig(
                DECIDER_ID,
                "decide-1",
                frozenset({CUSTODIAN_ID, SIGNER_CUSTODIAN_ID}),
                MAX_PROOF_AGE,
                bindings,
                "decide",
                scope_v1_cutoff=scope_v1_cutoff,
            ),
            ledger=writer,
            resolver=PinnedResolver({ISSUER_ID: ISSUER_KEY.public_key()}),
            trust_policy=trust_policy(),
            policy=PolicyRef.from_dict("default", "1", POLICY),
            suspension=Suspension(),
            docket=open_docket("decide", "decide-1", DECIDE_KEY),
            signing_key=DECIDE_KEY,
            costs=costs,
            refusal_budget=refusal_budget,
        )

    return make


class InProcessStrings:
    def scan(self, result, wanted, tenant):
        try:
            strings = collect_strings(result)
        except Unreadable as error:
            raise ResultUnreadable("result is not a readable JSON object") from error
        return strings, locate_strings(result) if wanted(strings) else None


@pytest.fixture
def make_custodian(open_docket, sink, reader, state):
    opened = []

    def make(
        docket=None,
        ledger=None,
        claims=None,
        suspension=None,
        bindings=None,
        release_signer=None,
        monotonic_ns=None,
        result_strings=None,
        **config,
    ):
        options = {
            "custodian_id": CUSTODIAN_ID,
            "decider_id": DECIDER_ID,
            "decide_keys": {"decide-1": DECIDE_KEY.public_key()},
            "docket_writer": "custodian",
            "max_proof_age": MAX_PROOF_AGE,
            "max_clearance_lifetime": MAX_PROOF_AGE,
            "skew_seconds": 5,
            "rate_limit": RATE_LIMIT,
            "rate_window": 60,
        }
        options.update(config)
        store = CredentialStore.open(state / "credentials.db", LocalBackend.load(state / "kek"))
        claims = claims or ClaimsStore.open(state / "claims.db")
        opened.extend((store, claims))
        return Custodian(
            config=CustodianConfig(**options),
            bindings=BindingTable(bindings or CUSTODIAN_BINDINGS),
            store=store,
            claims=claims,
            ledger=ledger or reader,
            resolver=PinnedResolver({ISSUER_ID: ISSUER_KEY.public_key()}),
            trust_policy=trust_policy(),
            docket=docket or open_docket("custodian", "custodian-1", CUSTODIAN_KEY),
            suspension=suspension or Suspension(),
            result_strings=result_strings or InProcessStrings(),
            release_signer=release_signer,
            **({} if monotonic_ns is None else {"monotonic_ns": monotonic_ns}),
        )

    yield make
    for item in opened:
        item.close()


@pytest.fixture
def issue(make_decider):
    decider = make_decider()

    def run(root=None, **options):
        request = make_request(root or make_root(), **options)
        decision = decider.check(request, NOW)
        assert decision.allowed, decision.reason
        return request, decision.clearance

    return run


def docket_entries(workdir):
    index = build_kid_index(WRITERS)
    records = [decode_record(line, index) for line in (workdir / "docket.log").read_text().splitlines()]
    assert all(not isinstance(record, SigningRefused) for record in records)
    return [record.entry for record in records]


def custodian_entries(workdir):
    return [entry for entry in docket_entries(workdir) if entry.hop == "custodian"]


def clearance_for(request, root, **overrides):
    fields = {
        "iss": DECIDER_ID,
        "aud": CUSTODIAN_ID,
        "iat": NOW,
        "exp": NOW + MAX_PROOF_AGE,
        "op_id": derive_op_id(TENANT, root.task_id, root.binding(), request.digest()),
        "tenant": TENANT,
        "task": root.task_id,
        "root_binding": root.binding(),
        "leaf_binding": root.binding(),
        "request_digest": request.digest(),
        "tool": request.tool,
        "resource": request.resource,
        "args_digest": args_digest(request.args),
        "cost": 1,
        "credential_id": "deploy-api",
        "target": "deploy",
        "trace_id": "trace-1",
        "entry_id": "entry-1",
    }
    fields.update(overrides)
    return Clearance(**fields)


def sign_clearance(clearance, key=DECIDE_KEY):
    return encode_clearance(clearance, key, "decide-1")


def test_valid_release_returns_the_secret_and_records_a_release_entry(make_custodian, issue, workdir):
    request, token = issue()
    result = make_custodian().release(token, request, "deploy", NOW + 1)
    assert isinstance(result, Released)
    assert (result.header_name, result.header_value, result.tier) == (
        "Authorization",
        DEPLOY_SECRET.decode(),
        "gateway-bound",
    )
    assert DEPLOY_SECRET.decode() not in repr(result)
    clearance = decode_clearance(token, WRITERS["decide"], max_lifetime=MAX_PROOF_AGE)
    [entry] = custodian_entries(workdir)
    assert (entry.entry_id, entry.decision, entry.reason, entry.performed) == (result.entry_id, "release", "ok", True)
    assert (entry.credential_tier, entry.clearance_digest) == ("gateway-bound", token_hash(token))
    assert (entry.op_id, entry.trace_id, entry.parent_entry) == (clearance.op_id, "trace-1", clearance.entry_id)
    assert (entry.component, entry.tenant, entry.principal) == (CUSTODIAN_ID, TENANT, PRINCIPAL)
    assert result.op_id == clearance.op_id
    assert DEPLOY_SECRET not in (workdir / "docket.log").read_bytes()


def test_a_release_without_an_accepted_exception_dockets_none(make_custodian, issue, workdir):
    request, token = issue()
    assert isinstance(make_custodian().release(token, request, "deploy", NOW + 1), Released)
    [entry] = custodian_entries(workdir)
    assert entry.credential_exceptions == ()
    token = (workdir / "docket.log").read_text().splitlines()[-1]
    assert "credential_exceptions" not in json.loads(b64u_decode(token.split(".")[0]))


def test_a_release_dockets_the_accepted_unredactable_exception(make_custodian, issue, workdir, state):
    store = CredentialStore.open(state / "credentials.db", LocalBackend.load(state / "kek"))
    store.put(TENANT, "deploy-api", "deploy", b"Bearer short-key", accept_unredactable=True)
    store.close()
    request, token = issue()
    custodian = make_custodian()
    assert isinstance(custodian.release(token, request, "deploy", NOW + 1), Released)
    assert custodian.release(token, request, "deploy", NOW + 2) == Refused("already_issued")
    entries = custodian_entries(workdir)
    assert [(entry.decision, entry.credential_exceptions) for entry in entries] == [
        ("release", ("unredactable",)),
        ("refuse", ()),
    ]


@pytest.mark.parametrize(
    ("secret", "options", "exceptions"),
    [
        (DEPLOY_SECRET, {"accept_broader": True}, ("broader",)),
        (b"Bearer short-key", {"accept_broader": True, "accept_unredactable": True}, ("broader", "unredactable")),
    ],
)
def test_a_release_dockets_the_accepted_broader_exception(
    make_custodian, issue, workdir, state, secret, options, exceptions
):
    store = CredentialStore.open(state / "credentials.db", LocalBackend.load(state / "kek"))
    store.put(TENANT, "deploy-api", "deploy", secret, **options)
    store.close()
    request, token = issue()
    assert isinstance(make_custodian().release(token, request, "deploy", NOW + 1), Released)
    [entry] = custodian_entries(workdir)
    assert entry.credential_exceptions == exceptions
    line = (workdir / "docket.log").read_text().splitlines()[-1]
    assert json.loads(b64u_decode(line.split(".")[0]))["credential_exceptions"] == list(exceptions)


def test_a_broader_exception_alone_does_not_release_an_unredactable_credential(make_custodian, issue, state):
    custodian = make_custodian()
    binding = (TENANT, "deploy-api", "deploy")
    context = credential_context(*binding, frozenset({"broader"}))
    dek = os.urandom(32)
    nonce = os.urandom(12)
    wrapped = LocalBackend.load(state / "kek").wrap(dek, context)
    ciphertext = AESGCM(dek).encrypt(nonce, b"Bearer short-key", context)
    connection = sqlite3.connect(state / "credentials.db")
    connection.execute(
        "INSERT OR REPLACE INTO credentials VALUES (?, ?, ?, ?, ?, ?, ?)",
        (*binding, wrapped, nonce, ciphertext, "broader"),
    )
    connection.commit()
    connection.close()
    request, token = issue()
    assert custodian.release(token, request, "deploy", NOW + 1) == Refused("credential_unredactable")


@pytest.mark.parametrize("value", ["unredactable,unredactable", "unknown", ""])
def test_a_stored_exception_that_is_not_canonical_is_unavailable(make_custodian, issue, state, value):
    custodian = make_custodian()
    connection = sqlite3.connect(state / "credentials.db")
    connection.execute("UPDATE credentials SET exception = ?", (value,))
    connection.commit()
    connection.close()
    request, token = issue()
    assert custodian.release(token, request, "deploy", NOW + 1) == Refused("credential_unavailable")


@pytest.mark.parametrize("token", [None, ""])
def test_missing_clearance_is_refused(make_custodian, issue, token):
    request, _ = issue()
    assert make_custodian().release(token, request, "deploy", NOW + 1) == Refused("clearance_missing")


@pytest.mark.parametrize(("token", "request_value"), [(123, None), ("x.y", object()), ("a" * 70000, 5)])
def test_garbage_input_is_refused_without_raising(make_custodian, issue, token, request_value):
    request, _ = issue()
    result = make_custodian().release(token, request_value if request_value is not None else request, "deploy", NOW + 1)
    assert isinstance(result, Refused)
    assert result.reason in {"clearance_invalid", "malformed_request"}


def test_clearance_with_a_valid_token_but_garbage_request_is_refused(make_custodian, issue):
    _, token = issue()
    assert make_custodian().release(token, object(), "deploy", NOW + 1) == Refused("malformed_request")


def test_forged_clearance_is_refused(make_custodian, issue):
    root = make_root()
    request, token = issue(root)
    clearance = decode_clearance(token, WRITERS["decide"], max_lifetime=MAX_PROOF_AGE)
    forged = sign_clearance(clearance, FORGER_KEY)
    assert make_custodian().release(forged, request, "deploy", NOW + 1) == Refused("clearance_invalid")


def test_tampered_clearance_is_refused(make_custodian, issue):
    request, token = issue()
    body, _, signature = token.partition(".")
    tampered = f"{body[:-2]}{'A' if body[-2] != 'A' else 'B'}{body[-1]}.{signature}"
    assert make_custodian().release(tampered, request, "deploy", NOW + 1) == Refused("clearance_invalid")


def test_expired_clearance_is_refused(make_custodian, issue):
    request, token = issue()
    assert make_custodian().release(token, request, "deploy", NOW + MAX_PROOF_AGE) == Refused("clearance_expired")


def test_clearance_for_another_custodian_is_refused(make_custodian, issue):
    request, token = issue()
    custodian = make_custodian(custodian_id=SIGNER_CUSTODIAN_ID)
    assert custodian.release(token, request, "deploy", NOW + 1) == Refused("clearance_wrong_audience")


def test_clearance_from_another_decider_is_refused(make_custodian, issue):
    request, token = issue()
    custodian = make_custodian(decider_id="other-decide.example")
    assert custodian.release(token, request, "deploy", NOW + 1) == Refused("clearance_wrong_issuer")


def test_clearance_naming_another_credential_of_the_tenant_is_refused(make_custodian, make_decider, state):
    bindings = (TargetBinding(TENANT, "deploy.service", "env/staging/*", "signer", "deploy", CUSTODIAN_ID),)
    request = make_request(make_root())
    decision = make_decider(bindings).check(request, NOW)
    assert decision.allowed
    result = make_custodian().release(decision.clearance, request, "deploy", NOW + 1)
    assert result == Refused("binding_mismatch")


def test_mutated_args_do_not_match_the_clearance(make_custodian, issue, workdir):
    request, token = issue()
    mutated = replace(request, args={"service": "api", "replicas": 99})
    assert make_custodian().release(token, mutated, "deploy", NOW + 1) == Refused("clearance_mismatch")
    assert custodian_entries(workdir) == []


def test_clearance_for_another_request_of_the_same_task_is_refused(make_custodian, issue):
    root = make_root()
    _, first_token = issue(root, nonce="n-1")
    second_request, _ = issue(root, nonce="n-2")
    assert make_custodian().release(first_token, second_request, "deploy", NOW + 1) == Refused("clearance_mismatch")


def test_request_outside_the_chain_scope_is_refused_and_recorded(make_custodian, workdir):
    root = make_root(
        scope={"permissions": [{"tools": ["deploy.service"], "resources": ["env/staging/web"], "max_cost_per_call": 5}]}
    )
    request = make_request(root)
    token = sign_clearance(clearance_for(request, root))
    assert make_custodian().release(token, request, "deploy", NOW + 1) == Refused("out_of_scope")
    assert [(entry.decision, entry.reason) for entry in custodian_entries(workdir)] == [("refuse", "out_of_scope")]


@pytest.mark.parametrize(
    "binding",
    [
        CredentialBinding(TENANT, "deploy.service", "env/*", "deploy-api", "deploy", "Authorization", False),
        EffectorBinding(TENANT, "deploy.service", "env/*", "deploy-api", "deploy", "c" * 43),
    ],
)
def test_an_unbounded_leaf_grant_is_refused_and_recorded_even_with_a_clearance(make_custodian, workdir, binding):
    root = make_root(
        scope={"permissions": [{"tools": ["deploy.service"], "resources": ["env/staging-*"], "max_cost_per_call": 5}]}
    )
    request = make_request(root, resource="env/staging-x/api")
    token = sign_clearance(clearance_for(request, root))
    custodian = make_custodian(
        bindings=(binding,), release_signer=ReleaseSigner(CUSTODIAN_ID, Ed25519PrivateKey.generate(), "r-1")
    )
    assert custodian.release(token, request, "deploy", NOW + 1) == Refused("unbounded_scope")
    assert [(entry.decision, entry.reason) for entry in custodian_entries(workdir)] == [("refuse", "unbounded_scope")]


@pytest.mark.parametrize(
    ("tools", "tool"),
    [
        (["gitea.issues_*"], "gitea.issues_delete"),
        (["gitea.issues-*"], "gitea.issues-delete"),
        (["gitea:*"], "gitea:delete"),
        (["gitea/*"], "gitea/delete"),
        (["deploy.service", "gitea.issues_*"], "deploy.service"),
    ],
)
def test_an_unbounded_leaf_tool_grant_is_refused_and_recorded_even_with_a_clearance(
    make_custodian, workdir, tools, tool
):
    root = make_root(scope={"permissions": [{"tools": tools, "resources": ["env/staging/*"], "max_cost_per_call": 5}]})
    request = make_request(root, tool=tool)
    token = sign_clearance(clearance_for(request, root))
    binding = CredentialBinding(TENANT, tool, "env/*", "deploy-api", "deploy", "Authorization", False)
    custodian = make_custodian(bindings=(binding,))
    assert custodian.release(token, request, "deploy", NOW + 1) == Refused("unbounded_scope")
    assert [(entry.decision, entry.reason) for entry in custodian_entries(workdir)] == [("refuse", "unbounded_scope")]


def test_an_unbounded_root_tool_grant_above_an_exact_leaf_is_refused_and_recorded(make_custodian, workdir):
    tool = "gitea.issues_delete"
    root = make_root(
        scope={"permissions": [{"tools": ["gitea.issues_*"], "resources": ["env/staging/*"], "max_cost_per_call": 5}]}
    )
    link = delegate(
        root,
        root,
        AGENT_KEY,
        child_subject=encode_public_key(CHILD_KEY.public_key()),
        scope={"permissions": [{"tools": [tool], "resources": ["env/staging/*"], "max_cost_per_call": 2}]},
        budget=10,
        ttl=600,
        now=NOW,
    )
    request = make_request(root, (link,), CHILD_KEY, tool=tool)
    leaf_binding = link.binding()
    token = sign_clearance(
        clearance_for(
            request,
            root,
            op_id=derive_op_id(TENANT, root.task_id, leaf_binding, request.digest()),
            leaf_binding=leaf_binding,
        )
    )
    binding = CredentialBinding(TENANT, tool, "env/*", "deploy-api", "deploy", "Authorization", False)
    custodian = make_custodian(bindings=(binding,))
    assert custodian.release(token, request, "deploy", NOW + 1) == Refused("unbounded_scope")
    assert [(entry.decision, entry.reason) for entry in custodian_entries(workdir)] == [("refuse", "unbounded_scope")]


def test_revoked_chain_is_refused(make_custodian, issue, writer, workdir):
    request, token = issue()
    writer.revoke_task(TENANT, "task-1", NOW)
    assert make_custodian().release(token, request, "deploy", NOW + 1) == Refused("chain_invalid")
    assert [entry.reason for entry in custodian_entries(workdir)] == ["chain_refused"]


def test_a_chain_refused_after_a_verified_clearance_is_recorded_from_the_clearance(make_custodian, workdir):
    root = make_v1_root()
    request = make_request(root)
    clearance = clearance_for(request, root)
    token = sign_clearance(clearance)
    assert make_custodian(scope_v1_cutoff=NOW).release(token, request, "deploy", NOW + 1) == Refused("chain_invalid")
    [entry] = custodian_entries(workdir)
    assert (entry.decision, entry.reason, entry.op_id, entry.parent_entry) == (
        "refuse",
        "chain_refused",
        clearance.op_id,
        clearance.entry_id,
    )
    assert (entry.tenant, entry.task_root, entry.tool, entry.resource, entry.cost) == (
        TENANT,
        root.binding(),
        request.tool,
        request.resource,
        clearance.cost,
    )
    assert (entry.principal, entry.agent_key, entry.links) == (None, None, ())
    assert entry.clearance_digest == token_hash(token)
    assert dict(entry.handles) == {"task": root.task_id, "tenant": TENANT, "root": root.binding()}


def test_a_v1_root_before_the_custodian_cutoff_passes_the_chain(make_custodian, workdir):
    root = make_v1_root()
    request = make_request(root)
    token = sign_clearance(clearance_for(request, root))
    assert make_custodian(scope_v1_cutoff=NOW + 1).release(token, request, "deploy", NOW + 1) == Refused(
        "reservation_missing"
    )
    assert [entry.reason for entry in custodian_entries(workdir)] == ["reservation_missing"]


def test_a_repeated_chain_refusal_is_recorded_once(make_custodian, workdir):
    root = make_v1_root()
    request = make_request(root)
    token = sign_clearance(clearance_for(request, root))
    custodian = make_custodian(scope_v1_cutoff=NOW)
    for _ in range(3):
        assert custodian.release(token, request, "deploy", NOW + 1) == Refused("chain_invalid")
    assert [entry.reason for entry in custodian_entries(workdir)] == ["chain_refused"]


def test_a_chain_refusal_acknowledged_but_not_saved_is_not_recorded_again(make_custodian, workdir, caplog):
    root = make_v1_root()
    request = make_request(root)
    token = sign_clearance(clearance_for(request, root))
    custodian = make_custodian(scope_v1_cutoff=NOW)
    state_dir = workdir / "custodian-state"
    os.chmod(state_dir, 0o770)
    try:
        for _ in range(3):
            assert custodian.release(token, request, "deploy", NOW + 1) == Refused("chain_invalid")
    finally:
        os.chmod(state_dir, 0o700)
    assert [entry.reason for entry in custodian_entries(workdir)] == ["chain_refused"]
    assert not (state_dir / "custodian.head").exists()
    assert "recorded but its head was not saved" in caplog.text
    assert "was not written" not in caplog.text


class FailOnceDocket:
    def __init__(self, inner, error):
        self.inner = inner
        self.error = error

    def append(self, entry):
        if self.error is not None:
            error, self.error = self.error, None
            raise error
        return self.inner.append(entry)


@pytest.mark.parametrize(
    "error, logged",
    [
        (DocketError("no_ack", "head fetch timed out"), "may be recorded"),
        (DocketError("bad_ack", "head response is malformed"), "may be recorded"),
        (DocketError("write_failed"), "may be recorded"),
        (DocketError("docket_full"), "was not written"),
        (OSError("docket sink is down"), "was not written"),
    ],
)
def test_a_chain_refusal_not_known_to_be_recorded_is_tried_again(
    make_custodian, open_docket, workdir, caplog, error, logged
):
    root = make_v1_root()
    request = make_request(root)
    token = sign_clearance(clearance_for(request, root))
    inner = open_docket("custodian", "custodian-1", CUSTODIAN_KEY)
    custodian = make_custodian(scope_v1_cutoff=NOW, docket=FailOnceDocket(inner, error))
    for _ in range(3):
        assert custodian.release(token, request, "deploy", NOW + 1) == Refused("chain_invalid")
    assert [entry.reason for entry in custodian_entries(workdir)] == ["chain_refused"]
    assert logged in caplog.text


@pytest.mark.parametrize(
    "error, outcome",
    [
        (DocketError("state_write_failed"), "was recorded but its head was not saved"),
        (DocketError("no_ack", "head fetch timed out"), "was not acknowledged and may be recorded"),
        (DocketError("overloaded"), "was not written"),
        (OSError("docket sink is down"), "was not written"),
    ],
)
def test_a_refusal_docket_warning_names_its_operation(make_custodian, open_docket, caplog, error, outcome):
    root = make_v1_root()
    request = make_request(root)
    token = sign_clearance(clearance_for(request, root))
    clearance = decode_clearance(token, WRITERS["decide"], max_lifetime=MAX_PROOF_AGE)
    inner = open_docket("custodian", "custodian-1", CUSTODIAN_KEY)
    custodian = make_custodian(scope_v1_cutoff=NOW, docket=FailOnceDocket(inner, error))
    with caplog.at_level(logging.WARNING, logger="agent_bailiff.custodian.custodian"):
        assert custodian.release(token, request, "deploy", NOW + 1) == Refused("chain_invalid")
    assert (
        f"docket entry for custodian refusal (tenant {clearance.tenant!r}, task {clearance.task!r}, "
        f"op {clearance.op_id!r}, reason chain_refused) {outcome}" in caplog.text
    )


def test_a_chain_refused_under_a_forged_clearance_is_not_recorded(make_custodian, workdir):
    root = make_v1_root()
    request = make_request(root)
    token = sign_clearance(clearance_for(request, root), key=FORGER_KEY)
    assert make_custodian(scope_v1_cutoff=NOW).release(token, request, "deploy", NOW + 1) == Refused(
        "clearance_invalid"
    )
    assert custodian_entries(workdir) == []


def test_a_broken_chain_on_another_request_is_not_recorded_under_the_clearance(make_custodian, workdir):
    root = make_v1_root()
    token = sign_clearance(clearance_for(make_request(root), root))
    other = make_request(root, tool="deploy.servicex")
    assert make_custodian(scope_v1_cutoff=NOW).release(token, other, "deploy", NOW + 1) == Refused("clearance_mismatch")
    assert custodian_entries(workdir) == []


def test_a_broken_chain_under_another_root_is_not_recorded_under_the_clearance(make_custodian, workdir):
    root = make_v1_root()
    token = sign_clearance(clearance_for(make_request(root), root))
    other = make_request(make_v1_root(task_id="task-2"))
    assert make_custodian(scope_v1_cutoff=NOW).release(token, other, "deploy", NOW + 1) == Refused("clearance_mismatch")
    assert custodian_entries(workdir) == []


def test_clearance_without_a_reservation_is_refused(make_custodian):
    root = make_root()
    request = make_request(root)
    token = sign_clearance(clearance_for(request, root))
    assert make_custodian().release(token, request, "deploy", NOW + 1) == Refused("reservation_missing")


def test_reservation_that_is_no_longer_issued_is_refused(make_custodian, issue, writer):
    request, token = issue()
    clearance = decode_clearance(token, WRITERS["decide"], max_lifetime=MAX_PROOF_AGE)
    writer.mark_done(TENANT, "task-1", clearance.op_id, NOW)
    assert make_custodian().release(token, request, "deploy", NOW + 1) == Refused("reservation_not_issued")


def test_clearance_that_disagrees_with_the_reservation_is_refused(make_custodian, issue):
    request, token = issue()
    clearance = decode_clearance(token, WRITERS["decide"], max_lifetime=MAX_PROOF_AGE)
    resigned = sign_clearance(replace(clearance, cost=2))
    assert make_custodian().release(resigned, request, "deploy", NOW + 1) == Refused("reservation_mismatch")


def test_expired_reservation_is_refused(make_custodian, issue, reader):
    request, token = issue()
    custodian = make_custodian(ledger=ShiftedExpiryReader(reader, MAX_PROOF_AGE - 1))
    assert custodian.release(token, request, "deploy", NOW + 1) == Refused("reservation_expired")


def test_an_unreadable_reservation_is_refused_and_logs_the_ledger_error(make_custodian, issue, reader, caplog):
    request, token = issue()
    custodian = make_custodian(ledger=UnavailableReservationReader(reader))
    with caplog.at_level(logging.WARNING, logger="agent_bailiff.custodian.custodian"):
        assert custodian.release(token, request, "deploy", NOW + 1) == Refused("ledger_unavailable")
    clearance = decode_clearance(token, WRITERS["decide"], max_lifetime=MAX_PROOF_AGE)
    assert (
        f"reservation for op {clearance.op_id} could not be read: "
        "'ledger error: attempt to write a readonly database'" in caplog.text
    )


def test_a_ledger_error_is_logged_on_one_line(make_custodian, issue, reader, caplog):
    request, token = issue()
    custodian = make_custodian(ledger=UnavailableReservationReader(reader, "bad\nforged release line"))
    with caplog.at_level(logging.WARNING, logger="agent_bailiff.custodian.custodian"):
        assert custodian.release(token, request, "deploy", NOW + 1) == Refused("ledger_unavailable")
    assert "could not be read: 'bad\\nforged release line'" in caplog.text
    assert "\nforged" not in caplog.text


def test_second_release_of_an_op_id_is_refused_also_after_a_restart(make_custodian, issue):
    request, token = issue()
    assert isinstance(make_custodian().release(token, request, "deploy", NOW + 1), Released)
    custodian = make_custodian()
    assert custodian.release(token, request, "deploy", NOW + 2) == Refused("already_issued")
    assert custodian.release(token, request, "deploy", NOW + 3) == Refused("already_issued")


def test_releases_per_task_are_rate_limited(make_custodian, issue):
    root = make_root()
    custodian = make_custodian()
    issued = [issue(root, nonce=f"n-{index}") for index in range(RATE_LIMIT + 1)]
    results = [custodian.release(token, request, "deploy", NOW + 1) for request, token in issued]
    assert all(isinstance(result, Released) for result in results[:RATE_LIMIT])
    assert results[RATE_LIMIT] == Refused("rate_limited")


def test_canary_release_records_a_deny_and_an_alert_and_later_calls_are_refused(make_custodian, issue, workdir, state):
    root = make_root()
    canary_request, canary_token = issue(root, tool="deploy.canary")
    later_request, later_token = issue(root, nonce="n-2")
    custodian = make_custodian()
    assert custodian.release(canary_token, canary_request, "deploy", NOW + 1) == Refused("canary")
    alert, refusal = custodian_entries(workdir)
    assert (refusal.decision, refusal.reason, refusal.op_id) == ("refuse", "canary", alert.op_id)
    assert (alert.decision, alert.reason, alert.performed, alert.credential_tier) == ("alert", "canary", False, None)
    assert dict(alert.handles)["task"] == "task-1"
    claims = ClaimsStore.open(state / "claims.db")
    try:
        assert claims.is_denied(TENANT, "task-1")
    finally:
        claims.close()
    assert custodian.release(later_token, later_request, "deploy", NOW + 1) == Refused("task_denied")
    assert make_custodian().release(later_token, later_request, "deploy", NOW + 2) == Refused("task_denied")
    assert CANARY_SECRET not in (workdir / "docket.log").read_bytes()


def test_ciphertext_moved_onto_the_binding_does_not_decrypt(make_custodian, issue, state):
    request, token = issue()
    connection = sqlite3.connect(state / "credentials.db")
    connection.execute(
        "UPDATE credentials SET (wrapped_dek, nonce, ciphertext) = "
        "(SELECT wrapped_dek, nonce, ciphertext FROM credentials WHERE credential_id = 'signer' "
        "AND target = 'deploy') WHERE credential_id = 'deploy-api'"
    )
    connection.commit()
    connection.close()
    assert make_custodian().release(token, request, "deploy", NOW + 1) == Refused("credential_unavailable")


def test_no_secret_without_a_docket_acknowledgement_and_the_claim_stays(make_custodian, issue, sink, workdir):
    request, token = issue()
    custodian = make_custodian()
    sink.stop()
    assert custodian.release(token, request, "deploy", NOW + 1) == Refused("docket_unavailable")
    restarted = RunningSink(DocketSink(workdir / "docket.log", workdir / "s" / "docket.sock", WRITERS, {UID}))
    try:
        assert make_custodian().release(token, request, "deploy", NOW + 2) == Refused("already_issued")
    finally:
        restarted.stop()


@pytest.mark.parametrize(
    "ack",
    [
        lambda record: None,
        lambda record: replace(record, entry=replace(record.entry, op_id="other-op")),
        lambda record: replace(record, writer="decide"),
        lambda record: replace(record, token=""),
    ],
)
def test_mismatched_docket_acknowledgement_returns_no_secret(make_custodian, issue, open_docket, ack):
    request, token = issue()
    inner = open_docket("custodian", "custodian-1", CUSTODIAN_KEY)
    custodian = make_custodian(docket=AckDocket(inner, ack))
    assert custodian.release(token, request, "deploy", NOW + 1) == Refused("docket_unavailable")


def test_refusal_reasons_carry_no_secret_or_path(make_custodian, issue, state):
    request, token = issue()
    custodian = make_custodian()
    custodian.release(token, request, "deploy", NOW + 1)
    result = custodian.release(token, request, "deploy", NOW + 2)
    assert isinstance(result, Refused)
    assert str(state) not in repr(result)
    assert "secret" not in repr(result)


def test_agent_key_holder_is_recorded(make_custodian, issue, workdir):
    request, token = issue()
    make_custodian().release(token, request, "deploy", NOW + 1)
    [entry] = custodian_entries(workdir)
    assert entry.agent_key == encode_public_key(AGENT_KEY.public_key())


def claims_with_a_deny_landing_before_the_claim(path):
    class DenyLandsBeforeClaim(ClaimsStore):
        def claim(self, *args):
            other = ClaimsStore.open(path)
            try:
                other.deny(TENANT, "task-1", NOW)
            finally:
                other.close()
            return super().claim(*args)

    return DenyLandsBeforeClaim.open(path)


def test_deny_committed_before_the_claim_stops_the_release(make_custodian, issue, state):
    request, token = issue()
    custodian = make_custodian(claims=claims_with_a_deny_landing_before_the_claim(state / "claims.db"))
    assert custodian.release(token, request, "deploy", NOW + 1) == Refused("task_denied")


def test_canary_deny_that_fails_to_persist_still_stops_later_releases(make_custodian, issue, state):
    root = make_root()
    canary_request, canary_token = issue(root, tool="deploy.canary")
    later_request, later_token = issue(root, nonce="n-2")
    connection = sqlite3.connect(state / "claims.db")
    connection.execute("CREATE TRIGGER fail_deny BEFORE INSERT ON denies BEGIN SELECT RAISE(ABORT, 'disk'); END")
    connection.commit()
    custodian = make_custodian()
    assert custodian.release(canary_token, canary_request, "deploy", NOW + 1) == Refused("canary")
    connection.execute("DROP TRIGGER fail_deny")
    connection.commit()
    connection.close()
    assert custodian.release(later_token, later_request, "deploy", NOW + 2) == Refused("task_denied")


def test_canary_hit_by_a_rate_limited_task_still_denies_and_alerts(make_custodian, issue, workdir, state):
    root = make_root()
    custodian = make_custodian()
    for index in range(RATE_LIMIT):
        request, token = issue(root, nonce=f"n-{index}")
        assert isinstance(custodian.release(token, request, "deploy", NOW + 1), Released)
    canary_request, canary_token = issue(root, tool="deploy.canary")
    assert custodian.release(canary_token, canary_request, "deploy", NOW + 1) == Refused("canary")
    assert [entry.reason for entry in custodian_entries(workdir) if entry.decision == "alert"] == ["canary"]
    claims = ClaimsStore.open(state / "claims.db")
    try:
        assert claims.is_denied(TENANT, "task-1")
    finally:
        claims.close()


def test_credential_failure_before_the_claim_leaves_the_op_id_releasable(make_custodian, issue, state):
    request, token = issue()
    connection = sqlite3.connect(state / "credentials.db")
    connection.execute("DELETE FROM credentials WHERE credential_id = 'deploy-api'")
    connection.commit()
    connection.close()
    custodian = make_custodian()
    assert custodian.release(token, request, "deploy", NOW + 1) == Refused("credential_unavailable")
    store = CredentialStore.open(state / "credentials.db", LocalBackend.load(state / "kek"))
    try:
        store.put(TENANT, "deploy-api", "deploy", DEPLOY_SECRET)
    finally:
        store.close()
    result = custodian.release(token, request, "deploy", NOW + 2)
    assert isinstance(result, Released)
    assert result.header_value == DEPLOY_SECRET.decode()


def test_a_busy_store_is_refused_as_store_busy_and_leaves_the_op_id_releasable(
    make_custodian, issue, state, workdir, monkeypatch
):
    request, token = issue()
    monkeypatch.setattr(credential_store, "READ_WAIT_SECONDS", 0)
    custodian = make_custodian()
    holder = sqlite3.connect(state / "credentials.db", isolation_level=None)
    holder.execute("BEGIN EXCLUSIVE")
    try:
        assert custodian.release(token, request, "deploy", NOW + 1) == Refused("store_busy")
    finally:
        holder.execute("ROLLBACK")
        holder.close()
    result = custodian.release(token, request, "deploy", NOW + 2)
    assert isinstance(result, Released)
    assert result.header_value == DEPLOY_SECRET.decode()
    assert [(entry.decision, entry.reason) for entry in custodian_entries(workdir)] == [
        ("refuse", "store_busy"),
        ("release", "ok"),
    ]


def test_refused_attempts_do_not_spend_the_task_rate_budget(make_custodian, issue):
    root = make_root()
    custodian = make_custodian()
    first_request, first_token = issue(root, nonce="n-0")
    assert isinstance(custodian.release(first_token, first_request, "deploy", NOW + 1), Released)
    for _ in range(RATE_LIMIT):
        assert custodian.release(first_token, first_request, "deploy", NOW + 1) == Refused("already_issued")
    issued = [issue(root, nonce=f"n-{index}") for index in range(1, RATE_LIMIT + 1)]
    results = [custodian.release(token, request, "deploy", NOW + 1) for request, token in issued]
    assert all(isinstance(result, Released) for result in results[: RATE_LIMIT - 1])
    assert results[RATE_LIMIT - 1] == Refused("rate_limited")


def test_refusals_after_verification_are_recorded_in_the_docket(make_custodian, issue, workdir):
    request, token = issue()
    custodian = make_custodian()
    assert isinstance(custodian.release(token, request, "deploy", NOW + 1), Released)
    assert custodian.release(token, request, "deploy", NOW + 2) == Refused("already_issued")
    release, refusal = custodian_entries(workdir)
    assert (refusal.decision, refusal.reason, refusal.performed, refusal.credential_tier) == (
        "refuse",
        "already_issued",
        False,
        None,
    )
    assert (refusal.op_id, refusal.trace_id, refusal.parent_entry) == (release.op_id, "trace-1", release.parent_entry)
    assert refusal.clearance_digest == token_hash(token)
    assert refusal.entry_id != release.entry_id


def test_a_credential_is_not_released_on_a_call_routed_to_another_service(make_custodian, issue, workdir):
    request, token = issue()
    custodian = make_custodian()
    assert custodian.release(token, request, "other.example", NOW + 1) == Refused("binding_mismatch")
    assert [(entry.decision, entry.reason) for entry in custodian_entries(workdir)] == [("refuse", "binding_mismatch")]
    assert isinstance(custodian.release(token, request, "deploy", NOW + 2), Released)


def test_a_service_refusal_logs_the_target_and_service_names_only(make_custodian, issue, caplog):
    request, token = issue()
    with caplog.at_level("WARNING", logger="agent_bailiff.custodian.custodian"):
        make_custodian().release(token, request, "other.example", NOW + 1)
    [message] = [record.getMessage() for record in caplog.records if "routed to service" in record.getMessage()]
    assert message == (
        "custodian refused a credential bound to target 'deploy' on a call routed to service 'other.example'"
    )
    assert DEPLOY_SECRET.decode() not in caplog.text
    assert token not in caplog.text


def test_binding_refusal_is_recorded_in_the_docket(make_custodian, make_decider, workdir):
    bindings = (TargetBinding(TENANT, "deploy.service", "env/staging/*", "signer", "deploy", CUSTODIAN_ID),)
    request = make_request(make_root())
    decision = make_decider(bindings).check(request, NOW)
    assert make_custodian().release(decision.clearance, request, "deploy", NOW + 1) == Refused("binding_mismatch")
    assert [(entry.decision, entry.reason) for entry in custodian_entries(workdir)] == [("refuse", "binding_mismatch")]


def test_refusal_stands_when_its_docket_entry_fails_and_unverified_calls_are_not_recorded(make_custodian, issue):
    root = make_root()
    request = make_request(root)
    token = sign_clearance(clearance_for(request, root))
    docket = FailingDocket()
    custodian = make_custodian(docket=docket)
    assert custodian.release(None, request, "deploy", NOW + 1) == Refused("clearance_missing")
    assert docket.entries == []
    assert custodian.release(token, request, "deploy", NOW + 1) == Refused("reservation_missing")
    assert [(entry.decision, entry.reason) for entry in docket.entries] == [("refuse", "reservation_missing")]


def count_decrypts(monkeypatch):
    calls = []
    original = CredentialStore.get

    def counted(self, *args):
        calls.append(args)
        return original(self, *args)

    monkeypatch.setattr(CredentialStore, "get", counted)
    return calls


def test_replayed_clearance_is_refused_without_decrypting(make_custodian, issue, monkeypatch):
    decrypts = count_decrypts(monkeypatch)
    request, token = issue()
    custodian = make_custodian()
    assert isinstance(custodian.release(token, request, "deploy", NOW + 1), Released)
    assert [custodian.release(token, request, "deploy", NOW + 2) for _ in range(50)] == [Refused("already_issued")] * 50
    assert make_custodian().release(token, request, "deploy", NOW + 3) == Refused("already_issued")
    assert len(decrypts) == 1


def test_clearance_for_a_denied_task_is_refused_without_decrypting(make_custodian, issue, state, monkeypatch):
    decrypts = count_decrypts(monkeypatch)
    request, token = issue()
    claims = ClaimsStore.open(state / "claims.db")
    try:
        claims.deny(TENANT, "task-1", NOW)
    finally:
        claims.close()
    assert make_custodian().release(token, request, "deploy", NOW + 1) == Refused("task_denied")
    assert decrypts == []


def test_rate_limited_task_is_refused_without_decrypting(make_custodian, issue, monkeypatch):
    root = make_root()
    custodian = make_custodian()
    issued = [issue(root, nonce=f"n-{index}") for index in range(RATE_LIMIT + 1)]
    for request, token in issued[:RATE_LIMIT]:
        assert isinstance(custodian.release(token, request, "deploy", NOW + 1), Released)
    decrypts = count_decrypts(monkeypatch)
    request, token = issued[RATE_LIMIT]
    assert custodian.release(token, request, "deploy", NOW + 1) == Refused("rate_limited")
    assert decrypts == []


def refusals(workdir):
    return [(entry.op_id, entry.reason) for entry in custodian_entries(workdir) if entry.decision == "refuse"]


def test_replays_write_one_refuse_entry_per_op_id_until_a_restart(make_custodian, issue, workdir):
    request, token = issue()
    custodian = make_custodian()
    release = custodian.release(token, request, "deploy", NOW + 1)
    for _ in range(50):
        custodian.release(token, request, "deploy", NOW + 2)
    assert refusals(workdir) == [(release.op_id, "already_issued")]
    make_custodian().release(token, request, "deploy", NOW + 3)
    assert refusals(workdir) == [(release.op_id, "already_issued")] * 2


def test_calls_for_a_denied_task_write_one_refuse_entry_per_op_id(make_custodian, issue, workdir, state):
    root = make_root()
    first_request, first_token = issue(root, nonce="n-1")
    second_request, second_token = issue(root, nonce="n-2")
    claims = ClaimsStore.open(state / "claims.db")
    try:
        claims.deny(TENANT, "task-1", NOW)
    finally:
        claims.close()
    custodian = make_custodian()
    for _ in range(5):
        assert custodian.release(first_token, first_request, "deploy", NOW + 1) == Refused("task_denied")
        assert custodian.release(second_token, second_request, "deploy", NOW + 1) == Refused("task_denied")
    first, second = (
        decode_clearance(token, WRITERS["decide"], max_lifetime=MAX_PROOF_AGE).op_id
        for token in (first_token, second_token)
    )
    assert refusals(workdir) == [(first, "task_denied"), (second, "task_denied")]


def test_recorded_refusals_are_bounded_and_evict_the_oldest(make_custodian, issue, workdir, monkeypatch):
    monkeypatch.setattr(custodian_module, "MAX_RECORDED_REFUSALS", 1, raising=False)
    root = make_root()
    custodian = make_custodian()
    first_request, first_token = issue(root, nonce="n-1")
    second_request, second_token = issue(root, nonce="n-2")
    first = custodian.release(first_token, first_request, "deploy", NOW + 1).op_id
    second = custodian.release(second_token, second_request, "deploy", NOW + 1).op_id
    for request, token in ((first_request, first_token),) * 2 + ((second_request, second_token),) * 2:
        custodian.release(token, request, "deploy", NOW + 2)
    custodian.release(first_token, first_request, "deploy", NOW + 2)
    assert refusals(workdir) == [(first, "already_issued"), (second, "already_issued"), (first, "already_issued")]


def test_lost_release_acknowledgement_leaves_only_the_release_entry(make_custodian, issue, open_docket, workdir):
    request, token = issue()
    inner = open_docket("custodian", "custodian-1", CUSTODIAN_KEY)
    custodian = make_custodian(docket=AckDocket(inner, lambda record: None))
    assert custodian.release(token, request, "deploy", NOW + 1) == Refused("docket_unavailable")
    entries = [(entry.decision, entry.reason, entry.performed) for entry in custodian_entries(workdir)]
    assert entries == [("release", "ok", True)]
    assert make_custodian().release(token, request, "deploy", NOW + 2) == Refused("already_issued")


def test_a_suspended_custodian_refuses_without_spending_the_clearance(make_custodian, issue, workdir):
    request, token = issue()
    assert make_custodian(suspension=Suspension(True)).release(token, request, "deploy", NOW + 1) == Refused(
        "suspended"
    )
    assert [(entry.decision, entry.reason) for entry in custodian_entries(workdir)] == [("refuse", "suspended")]
    assert isinstance(make_custodian().release(token, request, "deploy", NOW + 2), Released)


def test_an_unreadable_suspension_state_refuses_the_release(make_custodian, issue, workdir):
    request, token = issue()
    result = make_custodian(suspension=ExplodingSuspension()).release(token, request, "deploy", NOW + 1)
    assert not result.ok
    assert [entry for entry in custodian_entries(workdir) if entry.decision == "release"] == []


def test_the_release_entry_records_the_time_the_release_took_in_whole_milliseconds(make_custodian, issue, workdir):
    request, token = issue()
    make_custodian(monotonic_ns=SteppingClock(6)).release(token, request, "deploy", NOW + 1)
    [entry] = custodian_entries(workdir)
    assert (entry.decision, entry.latency_ms) == ("release", 6)


def test_a_recorded_refusal_entry_records_the_time_the_refusal_took(make_custodian, workdir):
    root = make_root(
        scope={"permissions": [{"tools": ["deploy.service"], "resources": ["env/staging/web"], "max_cost_per_call": 5}]}
    )
    request = make_request(root)
    token = sign_clearance(clearance_for(request, root))
    make_custodian(monotonic_ns=SteppingClock(9)).release(token, request, "deploy", NOW + 1)
    [entry] = custodian_entries(workdir)
    assert (entry.decision, entry.reason, entry.latency_ms) == ("refuse", "out_of_scope", 9)


def test_a_clock_that_steps_back_still_records_the_refusal(make_custodian, workdir):
    root = make_root(
        scope={"permissions": [{"tools": ["deploy.service"], "resources": ["env/staging/web"], "max_cost_per_call": 5}]}
    )
    request = make_request(root)
    token = sign_clearance(clearance_for(request, root))
    make_custodian(monotonic_ns=BackwardsClock()).release(token, request, "deploy", NOW + 1)
    [entry] = custodian_entries(workdir)
    assert (entry.decision, entry.reason, entry.latency_ms) == ("refuse", "out_of_scope", 0)


def test_the_default_clock_records_a_non_negative_integer_on_release(make_custodian, issue, workdir):
    request, token = issue()
    make_custodian().release(token, request, "deploy", NOW + 1)
    [entry] = custodian_entries(workdir)
    assert isinstance(entry.latency_ms, int) and entry.latency_ms >= 0


def test_the_custodian_logs_its_effective_cutoff_at_startup(make_custodian, caplog):
    with caplog.at_level(logging.INFO, logger="agent_bailiff.custodian.custodian"):
        make_custodian(scope_v1_cutoff=NOW + 7)
    assert f"custodian {CUSTODIAN_ID} effective scope_v1_cutoff={NOW + 7}" in caplog.text


def test_a_custodian_chain_refusal_logs_the_library_reason(make_custodian, caplog):
    root = make_v1_root()
    request = make_request(root)
    token = sign_clearance(clearance_for(request, root))
    with caplog.at_level(logging.WARNING, logger="agent_bailiff.custodian.custodian"):
        assert make_custodian(scope_v1_cutoff=NOW).release(token, request, "deploy", NOW + 1) == Refused(
            "chain_invalid"
        )
    assert "custodian refused the chain of a verified clearance: task root: scope_v1_expired" in caplog.text
