import hashlib
import logging
import os
import shutil
import tempfile
from dataclasses import replace
from pathlib import Path

import pytest
from agent_warrant.chain import delegate, prove_leaf
from agent_warrant.encoding import b64u, b64u_decode
from agent_warrant.identity import encode_public_key
from agent_warrant.ledger import LedgerUnavailable, Operation, TaskLedger
from agent_warrant.ledger import Refused as LedgerRefused
from agent_warrant.resolver import PinnedResolver
from agent_warrant.task_root import TaskRoot, issue_task_root
from agent_warrant.trust import IssuerAllowance, IssuerTrustPolicy, TenantAllowance
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from test_docket import RunningSink

from agent_bailiff.decide import (
    CostTable,
    Decider,
    DeciderConfig,
    OperationRequest,
    PolicyRef,
    TargetBinding,
    args_digest,
    decode_clearance,
    derive_op_id,
    request_digest,
    snapshot_args,
)
from agent_bailiff.decide.refusals import RefusalBudget
from agent_bailiff.docket import DocketClient, DocketSink, decode_record
from agent_bailiff.docket.client import DocketError
from agent_bailiff.docket.sink import build_kid_index
from agent_bailiff.signing import Refused, token_hash

NOW = 1_800_000_000
DECIDER_ID = "decide.example"
CUSTODIAN_ID = "custodian.example"
SIGNER_CUSTODIAN_ID = "signer-custodian.example"
ISSUER_ID = "issuer.example"
TENANT = "tenant-a"
PRINCIPAL = "user:alice"
MAX_PROOF_AGE = 60
DECIDE_KEY = Ed25519PrivateKey.from_private_bytes(bytes(range(32)))
ISSUER_KEY = Ed25519PrivateKey.from_private_bytes(bytes(range(1, 33)))
AGENT_KEY = Ed25519PrivateKey.from_private_bytes(bytes(range(2, 34)))
CHILD_KEY = Ed25519PrivateKey.from_private_bytes(bytes(range(3, 35)))
WRITERS = {"decide": {"decide-1": DECIDE_KEY.public_key()}, "decide-b": {"decide-b-1": DECIDE_KEY.public_key()}}
PINNED = {"decide-1": DECIDE_KEY.public_key()}
PERMISSION = {
    "tools": ["deploy.*", "signer.withdraw"],
    "resources": ["env/staging/*", "wallet/*"],
    "max_cost_per_call": 5,
}
SCOPE = {"permissions": [PERMISSION]}
POLICY = {
    "default": "allow",
    "rules": [
        {"id": "no-delete", "decision": "deny", "tools": ["deploy.delete"]},
        {"id": "withdraw-needs-human", "decision": "require_human", "tools": ["signer.withdraw"]},
    ],
}
COSTS = CostTable(
    1,
    {
        "deploy.service": 1,
        "deploy.delete": 1,
        "deploy.rollback": 50,
        "deploy.scale": 1,
        "signer.withdraw": "amount",
    },
)
BINDINGS = (
    TargetBinding(TENANT, "deploy.service", "env/staging/*", "deploy-api", "deploy.example", CUSTODIAN_ID),
    TargetBinding(TENANT, "deploy.delete", "env/staging/*", "deploy-api", "deploy.example", CUSTODIAN_ID),
    TargetBinding(TENANT, "deploy.rollback", "env/staging/*", "deploy-api", "deploy.example", CUSTODIAN_ID),
    TargetBinding(TENANT, "signer.withdraw", "wallet/*", "signer", "signer.example", SIGNER_CUSTODIAN_ID),
)
ARGS = {"service": "api", "replicas": 2}


class Suspension:
    def __init__(self, suspended=False):
        self.suspended = suspended


class ExplodingSuspension:
    @property
    def suspended(self):
        raise RuntimeError("suspension state unreadable")


class MutatingSuspension:
    def __init__(self, args):
        self.args = args

    @property
    def suspended(self):
        self.args["replicas"] = 99
        return False


def mutating_costs(args):
    class MutatingCosts(CostTable):
        def cost(self, tool, call_args):
            args["replicas"] = 99
            return super().cost(tool, call_args)

    return MutatingCosts(COSTS.version, COSTS.tools)


class AckLostDocket:
    def __init__(self, inner):
        self.inner = inner

    def append(self, entry):
        record = self.inner.append(entry)
        if entry.decision == "allow":
            raise ConnectionError("acknowledgement lost")
        return record


class FailFirstDocket:
    def __init__(self, inner, reason="sink_unreachable"):
        self.inner = inner
        self.reason = reason
        self.failed = False

    def append(self, entry):
        if not self.failed:
            self.failed = True
            raise DocketError(self.reason)
        return self.inner.append(entry)


class FakeClock:
    def __init__(self, now=1000.0):
        self.now = now

    def __call__(self):
        return self.now


class SteppingClock:
    def __init__(self, step_ms):
        self.step_ns = step_ms * 1_000_000 + 999_999
        self.now = 0

    def __call__(self):
        reading = self.now
        self.now += self.step_ns
        return reading


class BackwardsClock:
    def __init__(self):
        self.now = 10_000_000

    def __call__(self):
        reading = self.now
        self.now -= 1_000_000
        return reading


class AckDocket:
    def __init__(self, inner, ack):
        self.inner = inner
        self.ack = ack

    def append(self, entry):
        record = self.inner.append(entry)
        return self.ack(record) if entry.decision == "allow" else record


class UnavailableLedger(TaskLedger):
    def open_task(self, result, now):
        raise LedgerUnavailable("disk gone")


@pytest.fixture
def workdir():
    path = Path(tempfile.mkdtemp(prefix="bd-", dir="/tmp"))
    os.chmod(path, 0o700)
    yield path
    shutil.rmtree(path)


@pytest.fixture
def docket_paths(workdir):
    return workdir / "docket.log", workdir / "s" / "docket.sock"


@pytest.fixture
def sink(docket_paths):
    running = RunningSink(DocketSink(docket_paths[0], docket_paths[1], WRITERS, {os.getuid()}))
    yield running
    if running.thread.is_alive():
        running.stop()


@pytest.fixture
def ledger(workdir):
    ledger = TaskLedger.create(workdir / "ledger.db")
    yield ledger
    ledger.close()


@pytest.fixture
def client_options(workdir):
    state = workdir / "writer-state"
    state.mkdir(mode=0o700)
    return {"sink_uid": os.getuid(), "state_dir": state}


@pytest.fixture
def make_decider(workdir, docket_paths, sink, ledger, client_options):
    opened = {}

    def open_docket(writer):
        previous = opened.pop(writer, None)
        if previous is not None:
            previous.close()
        opened[writer] = DocketClient(docket_paths[1], writer, f"{writer}-1", DECIDE_KEY, **client_options)
        return opened[writer]

    def make(writer="decide", **overrides):
        options = {
            "config": DeciderConfig(
                DECIDER_ID,
                "decide-1",
                frozenset({CUSTODIAN_ID, SIGNER_CUSTODIAN_ID}),
                MAX_PROOF_AGE,
                BINDINGS,
                writer,
            ),
            "ledger": ledger,
            "resolver": PinnedResolver({ISSUER_ID: ISSUER_KEY.public_key()}),
            "trust_policy": IssuerTrustPolicy(
                {
                    ISSUER_ID: IssuerAllowance(
                        tenants={TENANT: TenantAllowance(principals={PRINCIPAL})}, max_budget=100, max_depth=4
                    )
                }
            ),
            "policy": PolicyRef.from_dict("default", "1", POLICY),
            "suspension": Suspension(),
            "signing_key": DECIDE_KEY,
            "costs": COSTS,
        }
        options.update(overrides)
        if "docket" not in options:
            options["docket"] = open_docket(writer)
        return Decider(**options)

    yield make
    for client in opened.values():
        client.close()


def make_root(*, budget=100, ttl=3600, scope=None, task_id="task-1", tenant_id=TENANT):
    return issue_task_root(
        ISSUER_KEY,
        issuer=ISSUER_ID,
        task_id=task_id,
        tenant_id=tenant_id,
        principal=PRINCIPAL,
        purpose="release-bot",
        budget=budget,
        max_depth=4,
        issued_at=NOW,
        expires_at=NOW + ttl,
        scope=scope or SCOPE,
        subject=encode_public_key(AGENT_KEY.public_key()),
    )


def make_v1_root(*, issued_at=NOW, task_id="task-1"):
    unsigned = TaskRoot(
        task_id=task_id,
        tenant_id=TENANT,
        principal=PRINCIPAL,
        purpose="release-bot",
        budget=100,
        max_depth=4,
        issued_at=issued_at,
        expires_at=issued_at + 3600,
        scope=PERMISSION,
        subject=encode_public_key(AGENT_KEY.public_key()),
        issuer=ISSUER_ID,
        proof="",
    )
    return replace(unsigned, proof=b64u(ISSUER_KEY.sign(unsigned.signing_bytes())))


def make_request(
    root=None,
    links=(),
    holder=AGENT_KEY,
    *,
    tool="deploy.service",
    resource="env/staging/api",
    args=ARGS,
    nonce="n-1",
    proof_audience=DECIDER_ID,
    proof_args=None,
    at=NOW,
    trace_id="trace-1",
):
    root = root or make_root()
    leaf = links[-1] if links else root
    digest = request_digest(tool, resource, proof_args if proof_args is not None else args, nonce)
    proof = prove_leaf(leaf, holder, at, audience=proof_audience, request_digest=digest)
    return OperationRequest(
        tool=tool,
        resource=resource,
        args=args,
        nonce=nonce,
        task_root=root.encode(),
        links=tuple(link.encode() for link in links),
        leaf_proof=proof.encode(),
        trace_id=trace_id,
    )


def docket_entries(docket_paths):
    index = build_kid_index(WRITERS)
    records = [decode_record(line, index) for line in docket_paths[0].read_text().splitlines()]
    assert all(not isinstance(record, Refused) for record in records)
    return [record.entry for record in records]


def op_id_for(request, root, leaf_binding=None):
    return derive_op_id(TENANT, root.task_id, leaf_binding or root.binding(), request.digest())


def test_allowed_request_gets_a_clearance_that_decodes_to_the_operation(make_decider, ledger, docket_paths):
    root = make_root()
    request = make_request(root)
    decision = make_decider().check(request, NOW)
    assert (decision.allowed, decision.reason) == (True, "ok")
    clearance = decode_clearance(decision.clearance, PINNED, max_lifetime=MAX_PROOF_AGE)
    assert not isinstance(clearance, Refused)
    op_id = op_id_for(request, root)
    assert decision.op_id == op_id
    assert clearance.iss == DECIDER_ID
    assert clearance.aud == CUSTODIAN_ID
    assert clearance.iat == NOW
    assert clearance.exp == NOW + MAX_PROOF_AGE
    assert clearance.op_id == op_id
    assert (clearance.tenant, clearance.task) == (TENANT, "task-1")
    assert clearance.root_binding == root.binding()
    assert clearance.leaf_binding == root.binding()
    assert clearance.request_digest == request.digest()
    assert (clearance.tool, clearance.resource) == ("deploy.service", "env/staging/api")
    assert clearance.args_digest == args_digest(ARGS)
    assert clearance.cost == 1
    assert (clearance.credential_id, clearance.target) == ("deploy-api", "deploy.example")
    assert clearance.trace_id == "trace-1"
    assert clearance.entry_id == decision.entry_id
    assert ledger.reservation(TENANT, "task-1", op_id, NOW).state == "issued"


def test_allow_entry_records_who_what_policy_and_how(make_decider, docket_paths):
    root = make_root()
    decision = make_decider().check(make_request(root), NOW)
    [entry] = docket_entries(docket_paths)
    assert entry.entry_id == decision.entry_id
    assert (entry.decision, entry.reason, entry.hop, entry.component) == ("allow", "ok", "decide", DECIDER_ID)
    assert (entry.op_id, entry.trace_id, entry.at) == (decision.op_id, "trace-1", NOW)
    assert (entry.principal, entry.tenant, entry.task_root) == (PRINCIPAL, TENANT, root.binding())
    assert entry.agent_key == encode_public_key(AGENT_KEY.public_key())
    assert entry.links == ()
    assert (entry.tool, entry.resource, entry.args_digest, entry.cost) == (
        "deploy.service",
        "env/staging/api",
        args_digest(ARGS),
        1,
    )
    assert (entry.policy_id, entry.policy_version) == ("default", "1")
    assert entry.policy_digest == PolicyRef.from_dict("default", "1", POLICY).digest
    assert entry.verdict == "allow"
    assert entry.performed is False
    assert dict(entry.handles) == {
        "agent_key": entry.agent_key,
        "task": "task-1",
        "tenant": TENANT,
        "root": root.binding(),
    }


def test_delegated_request_binds_the_leaf_link(make_decider, docket_paths):
    root = make_root()
    link = delegate(
        root,
        root,
        AGENT_KEY,
        child_subject=encode_public_key(CHILD_KEY.public_key()),
        scope={"permissions": [{"tools": ["deploy.service"], "resources": ["env/staging/*"], "max_cost_per_call": 2}]},
        budget=10,
        ttl=600,
        now=NOW,
    )
    request = make_request(root, (link,), CHILD_KEY)
    decision = make_decider().check(request, NOW)
    assert decision.allowed
    clearance = decode_clearance(decision.clearance, PINNED, max_lifetime=MAX_PROOF_AGE)
    assert clearance.leaf_binding == link.binding()
    assert clearance.op_id == op_id_for(request, root, link.binding())
    [entry] = docket_entries(docket_paths)
    assert entry.links == (link.binding(),)
    assert entry.agent_key == encode_public_key(CHILD_KEY.public_key())
    assert entry.handles["link"] == link.binding()


@pytest.mark.parametrize(
    ("reason", "request_options"),
    [
        ("out_of_scope", {"resource": "env/prod/api"}),
        ("unknown_cost", {"tool": "deploy.restart"}),
        ("unknown_cost", {"tool": "signer.withdraw", "resource": "wallet/w1", "args": {"amount": "1"}}),
        ("unknown_cost", {"tool": "signer.withdraw", "resource": "wallet/w1", "args": {"amount": 0}}),
        ("cost_over_call_cap", {"tool": "deploy.rollback"}),
        ("no_binding", {"tool": "deploy.scale"}),
        ("policy_denied", {"tool": "deploy.delete"}),
        ("needs_approval", {"tool": "signer.withdraw", "resource": "wallet/w1", "args": {"amount": 2}}),
    ],
)
def test_refusals_return_no_clearance_reserve_nothing_and_write_an_entry(
    make_decider, ledger, docket_paths, reason, request_options
):
    root = make_root()
    request = make_request(root, **request_options)
    decision = make_decider().check(request, NOW)
    assert (decision.allowed, decision.reason, decision.clearance) == (False, reason, None)
    [entry] = docket_entries(docket_paths)
    assert (entry.entry_id, entry.decision, entry.reason) == (decision.entry_id, "refuse", reason)
    with pytest.raises(LedgerRefused, match="unknown task"):
        ledger.task_budget(TENANT, "task-1", NOW)


@pytest.mark.parametrize(
    ("resources", "resource"),
    [
        (["env/staging-*"], "env/staging-api"),
        (["env/staging/*", "wallet-*"], "env/staging/api"),
        (["env/staging/a.*"], "env/staging/a.b"),
    ],
)
def test_a_resource_grant_that_stops_inside_a_segment_is_refused_even_when_it_covers(
    make_decider, ledger, docket_paths, resources, resource
):
    root = make_root(scope={"permissions": [{**PERMISSION, "resources": resources}]})
    decision = make_decider().check(make_request(root, resource=resource), NOW)
    assert (decision.allowed, decision.reason, decision.clearance) == (False, "unbounded_scope", None)
    [entry] = docket_entries(docket_paths)
    assert (entry.decision, entry.reason, entry.resource) == ("refuse", "unbounded_scope", resource)
    with pytest.raises(LedgerRefused, match="unknown task"):
        ledger.task_budget(TENANT, "task-1", NOW)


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
def test_a_tool_grant_that_stops_inside_a_name_is_refused_even_when_it_covers(
    make_decider, ledger, docket_paths, tools, tool
):
    root = make_root(scope={"permissions": [{**PERMISSION, "tools": tools}]})
    decision = make_decider().check(make_request(root, tool=tool), NOW)
    assert (decision.allowed, decision.reason, decision.clearance) == (False, "unbounded_scope", None)
    [entry] = docket_entries(docket_paths)
    assert (entry.decision, entry.reason, entry.tool) == ("refuse", "unbounded_scope", tool)
    with pytest.raises(LedgerRefused, match="unknown task"):
        ledger.task_budget(TENANT, "task-1", NOW)


@pytest.mark.parametrize("tools", [["deploy.service"], ["deploy.*"]])
def test_an_exact_or_dot_tool_grant_is_allowed(make_decider, tools):
    root = make_root(scope={"permissions": [{**PERMISSION, "tools": tools}]})
    decision = make_decider().check(make_request(root), NOW)
    assert (decision.allowed, decision.reason) == (True, "ok")


def test_an_unbounded_tool_grant_in_a_delegated_leaf_is_refused(make_decider):
    root = make_root(scope={"permissions": [{**PERMISSION, "tools": ["deploy.*"]}]})
    link = delegate(
        root,
        root,
        AGENT_KEY,
        child_subject=encode_public_key(CHILD_KEY.public_key()),
        scope={"permissions": [{"tools": ["deploy.serv_*"], "resources": ["env/staging/*"], "max_cost_per_call": 2}]},
        budget=10,
        ttl=600,
        now=NOW,
    )
    decision = make_decider().check(make_request(root, (link,), CHILD_KEY, tool="deploy.serv_api"), NOW)
    assert decision.reason == "unbounded_scope"


def test_an_unbounded_grant_in_a_delegated_leaf_is_refused(make_decider):
    root = make_root(scope={"permissions": [{**PERMISSION, "resources": ["env/*"]}]})
    link = delegate(
        root,
        root,
        AGENT_KEY,
        child_subject=encode_public_key(CHILD_KEY.public_key()),
        scope={"permissions": [{"tools": ["deploy.service"], "resources": ["env/staging-*"], "max_cost_per_call": 2}]},
        budget=10,
        ttl=600,
        now=NOW,
    )
    decision = make_decider().check(make_request(root, (link,), CHILD_KEY, resource="env/staging-api"), NOW)
    assert decision.reason == "unbounded_scope"


def test_an_unbounded_resource_grant_above_a_bounded_leaf_is_refused(make_decider):
    root = make_root(scope={"permissions": [{**PERMISSION, "resources": ["env/staging-*"]}]})
    link = delegate(
        root,
        root,
        AGENT_KEY,
        child_subject=encode_public_key(CHILD_KEY.public_key()),
        scope={
            "permissions": [{"tools": ["deploy.service"], "resources": ["env/staging-x/*"], "max_cost_per_call": 2}]
        },
        budget=10,
        ttl=600,
        now=NOW,
    )
    decision = make_decider().check(make_request(root, (link,), CHILD_KEY, resource="env/staging-x/api"), NOW)
    assert decision.reason == "unbounded_scope"


def test_an_unbounded_root_tool_grant_above_an_exact_leaf_is_refused(make_decider, ledger, docket_paths):
    root = make_root(scope={"permissions": [{**PERMISSION, "tools": ["gitea.issues_*"]}]})
    link = delegate(
        root,
        root,
        AGENT_KEY,
        child_subject=encode_public_key(CHILD_KEY.public_key()),
        scope={
            "permissions": [{"tools": ["gitea.issues_delete"], "resources": ["env/staging/*"], "max_cost_per_call": 2}]
        },
        budget=10,
        ttl=600,
        now=NOW,
    )
    request = make_request(root, (link,), CHILD_KEY, tool="gitea.issues_delete")
    decision = make_decider().check(request, NOW)
    assert (decision.allowed, decision.reason, decision.clearance) == (False, "unbounded_scope", None)
    [entry] = docket_entries(docket_paths)
    assert (entry.decision, entry.reason, entry.tool) == ("refuse", "unbounded_scope", "gitea.issues_delete")
    with pytest.raises(LedgerRefused, match="unknown task"):
        ledger.task_budget(TENANT, "task-1", NOW)


def test_an_unbounded_tool_grant_in_a_middle_link_is_refused(make_decider):
    root = make_root(scope={"permissions": [{**PERMISSION, "tools": ["deploy.*"]}]})
    middle = delegate(
        root,
        root,
        AGENT_KEY,
        child_subject=encode_public_key(CHILD_KEY.public_key()),
        scope={"permissions": [{"tools": ["deploy.serv_*"], "resources": ["env/staging/*"], "max_cost_per_call": 2}]},
        budget=10,
        ttl=600,
        now=NOW,
    )
    leaf_key = Ed25519PrivateKey.from_private_bytes(bytes(range(6, 38)))
    leaf = delegate(
        root,
        middle,
        CHILD_KEY,
        child_subject=encode_public_key(leaf_key.public_key()),
        scope={"permissions": [{"tools": ["deploy.serv_api"], "resources": ["env/staging/*"], "max_cost_per_call": 2}]},
        budget=5,
        ttl=600,
        now=NOW,
    )
    decision = make_decider().check(make_request(root, (middle, leaf), leaf_key, tool="deploy.serv_api"), NOW)
    assert decision.reason == "unbounded_scope"


@pytest.mark.parametrize(
    ("reason", "request_options"),
    [
        ("malformed_request", {"nonce": "has space"}),
        ("malformed_request", {"tool": "deploy.*"}),
        ("malformed_request", {"args": {"replicas": 1.5}, "proof_args": ARGS}),
        ("malformed_request", {"args": {"replicas": 2**53}, "proof_args": ARGS}),
        ("chain_invalid", {"proof_audience": "other-decider.example"}),
        ("chain_invalid", {"proof_args": {"service": "web", "replicas": 2}}),
        ("chain_invalid", {"at": NOW - MAX_PROOF_AGE - 1}),
    ],
)
def test_unverified_refusals_return_no_clearance_and_write_no_entry(
    make_decider, ledger, docket_paths, reason, request_options
):
    decision = make_decider().check(make_request(**request_options), NOW)
    assert (decision.allowed, decision.reason, decision.clearance, decision.entry_id) == (False, reason, None, None)
    assert docket_entries(docket_paths) == []
    with pytest.raises(LedgerRefused, match="unknown task"):
        ledger.task_budget(TENANT, "task-1", NOW)


def test_a_flood_of_unverified_requests_writes_nothing_to_the_docket(make_decider, docket_paths):
    decider = make_decider()
    garbage = replace(make_request(), task_root="garbage", links=(), leaf_proof="garbage")
    reasons = {decider.check(replace(garbage, nonce=f"n-{n}"), NOW).reason for n in range(200)}
    assert reasons == {"chain_invalid"}
    assert docket_entries(docket_paths) == []


def test_verified_refusals_past_the_task_budget_are_not_recorded(make_decider, docket_paths):
    clock = FakeClock()
    decider = make_decider(refusal_budget=RefusalBudget(limit=2, window_seconds=60, clock=clock))
    decisions = [decider.check(make_request(resource="env/prod/api", nonce=f"n-{n}"), NOW + n) for n in range(4)]
    assert [decision.reason for decision in decisions] == ["out_of_scope"] * 4
    assert [decision.entry_id is None for decision in decisions] == [False, False, False, True]
    assert [entry.reason for entry in docket_entries(docket_paths)] == ["out_of_scope"] * 2 + ["refusals_capped"]
    clock.now += 60
    later = decider.check(make_request(resource="env/prod/api", nonce="n-later"), NOW + 60)
    assert later.entry_id is not None
    assert len(docket_entries(docket_paths)) == 4


def test_padding_refusals_record_a_capped_marker_before_a_probe_is_hidden(make_decider, docket_paths):
    decider = make_decider(refusal_budget=RefusalBudget(limit=2, window_seconds=60, clock=FakeClock()))
    padding = [decider.check(make_request(tool="deploy.delete", nonce=f"pad-{n}"), NOW) for n in range(5)]
    assert "out_of_scope" not in {decision.reason for decision in padding}
    probe = decider.check(make_request(resource="env/prod/api", nonce="probe"), NOW)
    assert (probe.reason, probe.entry_id) == ("out_of_scope", None)
    [*_, marker] = docket_entries(docket_paths)
    assert (marker.decision, marker.reason, marker.handles["task"]) == ("refuse", "refusals_capped", "task-1")


def test_other_tasks_filling_the_tenant_share_record_a_tenant_capped_marker(make_decider, docket_paths):
    budget = RefusalBudget(limit=2, window_seconds=60, max_windows_per_tenant=2, clock=FakeClock())
    decider = make_decider(refusal_budget=budget)
    for n in range(3):
        root = make_root(task_id=f"filler-{n}")
        decider.check(make_request(root, tool="deploy.delete", nonce=f"fill-{n}"), NOW)
    probe = decider.check(make_request(resource="env/prod/api", nonce="probe"), NOW)
    assert (probe.reason, probe.entry_id) == ("out_of_scope", None)
    reasons = [entry.reason for entry in docket_entries(docket_paths)]
    assert reasons.count("tenant_refusals_capped") == 1
    assert "out_of_scope" not in reasons


@pytest.mark.parametrize("reason", ["sink_unreachable", "docket_full", "space_check_failed"])
def test_a_refusal_whose_entry_was_not_written_does_not_use_the_budget(
    make_decider, docket_paths, client_options, reason
):
    docket = FailFirstDocket(DocketClient(docket_paths[1], "decide", "decide-1", DECIDE_KEY, **client_options), reason)
    decider = make_decider(docket=docket, refusal_budget=RefusalBudget(limit=1, window_seconds=60, clock=FakeClock()))
    first = decider.check(make_request(resource="env/prod/api", nonce="n-1"), NOW)
    second = decider.check(make_request(resource="env/prod/api", nonce="n-2"), NOW)
    assert (first.entry_id, second.entry_id is not None) == (None, True)
    assert [entry.reason for entry in docket_entries(docket_paths)] == ["out_of_scope"]


@pytest.mark.parametrize("reason", ["no_ack", "bad_ack", "state_write_failed", "write_failed"])
def test_a_refusal_whose_entry_may_have_been_written_uses_the_budget(
    make_decider, docket_paths, client_options, reason
):
    docket = FailFirstDocket(DocketClient(docket_paths[1], "decide", "decide-1", DECIDE_KEY, **client_options), reason)
    decider = make_decider(docket=docket, refusal_budget=RefusalBudget(limit=1, window_seconds=60, clock=FakeClock()))
    first = decider.check(make_request(resource="env/prod/api", nonce="n-1"), NOW)
    second = decider.check(make_request(resource="env/prod/api", nonce="n-2"), NOW)
    assert (first.entry_id, second.entry_id is not None) == (None, True)
    assert [entry.reason for entry in docket_entries(docket_paths)] == ["refusals_capped"]


def test_operational_refusals_record_their_own_marker_and_do_not_hide_an_agent_refusal(make_decider, docket_paths):
    budget = RefusalBudget(limit=2, window_seconds=60, clock=FakeClock())
    decider = make_decider(suspension=Suspension(True), refusal_budget=budget)
    suspended = [decider.check(make_request(nonce=f"s-{n}"), NOW).reason for n in range(4)]
    assert suspended == ["suspended"] * 4
    probe = decider.check(make_request(resource="env/prod/api", nonce="probe"), NOW)
    assert (probe.reason, probe.entry_id is not None) == ("out_of_scope", True)
    reasons = [entry.reason for entry in docket_entries(docket_paths)]
    assert reasons == ["suspended", "suspended", "operational_refusals_capped", "out_of_scope"]


def test_policy_refusal_entry_names_the_rule(make_decider, docket_paths):
    make_decider().check(make_request(tool="deploy.delete"), NOW)
    [entry] = docket_entries(docket_paths)
    assert (entry.rule, entry.verdict, entry.policy_id) == ("no-delete", "deny", "default")


def test_suspended_decider_refuses(make_decider, docket_paths):
    decision = make_decider(suspension=Suspension(True)).check(make_request(), NOW)
    assert (decision.allowed, decision.reason, decision.clearance) == (False, "suspended", None)


def test_revoked_task_is_refused_as_chain_invalid(make_decider, ledger):
    ledger.revoke_task(TENANT, "task-1", NOW)
    decision = make_decider().check(make_request(), NOW)
    assert (decision.reason, decision.clearance) == ("chain_invalid", None)


def test_exhausted_budget_is_refused_by_the_ledger(make_decider):
    root = make_root(budget=1)
    decider = make_decider()
    assert decider.check(make_request(root, nonce="n-1"), NOW).allowed
    decision = decider.check(make_request(root, nonce="n-2"), NOW)
    assert (decision.allowed, decision.reason, decision.clearance) == (False, "reservation_refused", None)


def test_unavailable_ledger_is_refused(make_decider, workdir):
    path = workdir / "other.db"
    TaskLedger.create(path).close()
    unavailable = UnavailableLedger(path)
    decision = make_decider(ledger=unavailable).check(make_request(), NOW)
    unavailable.close()
    assert (decision.allowed, decision.reason, decision.clearance) == (False, "ledger_unavailable", None)


def test_unexpected_error_is_refused_as_internal_error(make_decider, docket_paths):
    decision = make_decider(suspension=ExplodingSuspension()).check(make_request(), NOW)
    assert (decision.allowed, decision.reason, decision.clearance) == (False, "internal_error", None)
    [entry] = docket_entries(docket_paths)
    assert (entry.reason, entry.handles["tenant"], entry.handles["task"]) == ("internal_error", TENANT, "task-1")


def test_signing_failure_writes_no_allow_entry_and_leaves_the_reservation_issued(make_decider, ledger, docket_paths):
    root = make_root()
    request = make_request(root)
    decider = make_decider(signing_key=object())
    decision = decider.check(request, NOW)
    assert (decision.allowed, decision.reason, decision.clearance) == (False, "internal_error", None)
    [entry] = docket_entries(docket_paths)
    assert (entry.decision, entry.reason, entry.parent_entry) == ("refuse", "internal_error", None)
    op_id = op_id_for(request, root)
    assert ledger.reservation(TENANT, "task-1", op_id, NOW).state == "issued"
    assert decider.reconcile(NOW + MAX_PROOF_AGE) == (op_id,)
    assert ledger.reservation(TENANT, "task-1", op_id, NOW + MAX_PROOF_AGE).state == "outcome_unknown"


def test_no_clearance_when_the_docket_does_not_acknowledge(make_decider, ledger, sink, docket_paths):
    root = make_root()
    request = make_request(root)
    decider = make_decider()
    sink.stop()
    decision = decider.check(request, NOW)
    assert (decision.allowed, decision.reason, decision.clearance, decision.entry_id) == (
        False,
        "docket_unavailable",
        None,
        None,
    )
    op_id = op_id_for(request, root)
    assert decision.op_id == op_id
    assert ledger.reservation(TENANT, "task-1", op_id, NOW).state == "issued"
    assert decider.check(request, NOW).reason == "already_issued"


def test_refusal_stands_when_its_entry_cannot_be_written(make_decider, sink):
    sink.stop()
    decision = make_decider().check(make_request(resource="env/prod/api"), NOW)
    assert (decision.allowed, decision.reason, decision.clearance, decision.entry_id) == (
        False,
        "out_of_scope",
        None,
        None,
    )


def test_docket_failure_is_reconciled_to_outcome_unknown(make_decider, ledger, sink, docket_paths, workdir):
    root = make_root()
    request = make_request(root)
    decider = make_decider()
    sink.stop()
    decider.check(request, NOW)
    restarted = RunningSink(DocketSink(docket_paths[0], docket_paths[1], WRITERS, {os.getuid()}))
    try:
        op_id = op_id_for(request, root)
        assert decider.reconcile(NOW + MAX_PROOF_AGE) == (op_id,)
        assert ledger.reservation(TENANT, "task-1", op_id, NOW + MAX_PROOF_AGE).state == "outcome_unknown"
        entry = docket_entries(docket_paths)[-1]
        assert (entry.decision, entry.outcome, entry.op_id) == ("reconcile", "outcome_unknown", op_id)
    finally:
        restarted.stop()


def test_reconcile_waits_for_clearance_expiry(make_decider, ledger, docket_paths):
    root = make_root()
    request = make_request(root)
    decider = make_decider()
    decision = decider.check(request, NOW)
    assert decider.reconcile(NOW + MAX_PROOF_AGE - 1) == ()
    assert ledger.reservation(TENANT, "task-1", decision.op_id, NOW).state == "issued"
    assert decider.reconcile(NOW + MAX_PROOF_AGE) == (decision.op_id,)
    assert ledger.reservation(TENANT, "task-1", decision.op_id, NOW + MAX_PROOF_AGE).state == "outcome_unknown"
    entries = docket_entries(docket_paths)
    assert [entry.decision for entry in entries] == ["allow", "reconcile"]
    assert entries[1].parent_entry == decision.entry_id
    assert entries[1].reason == "clearance_expired"
    assert decider.reconcile(NOW + MAX_PROOF_AGE + 1) == ()


def test_reconcile_after_a_restart_recovers_expired_issued_operations_from_the_ledger(
    make_decider, ledger, docket_paths
):
    decision = make_decider().check(make_request(), NOW)
    restarted = make_decider()
    assert restarted.reconcile(NOW + MAX_PROOF_AGE - 1) == ()
    assert restarted.reconcile(NOW + MAX_PROOF_AGE) == (decision.op_id,)
    assert ledger.reservation(TENANT, "task-1", decision.op_id, NOW + MAX_PROOF_AGE).state == "outcome_unknown"
    entry = docket_entries(docket_paths)[-1]
    assert (entry.decision, entry.outcome, entry.op_id, entry.reason) == (
        "reconcile",
        "outcome_unknown",
        decision.op_id,
        "untracked_issued_expired",
    )
    assert dict(entry.handles) == {"tenant": TENANT, "task": "task-1"}
    assert restarted.reconcile(NOW + MAX_PROOF_AGE + 1) == ()


def test_record_outcome_marks_done_and_writes_an_entry(make_decider, ledger, docket_paths):
    decider = make_decider()
    decision = decider.check(make_request(), NOW)
    entry_id = decider.record_outcome(decision.op_id, "done", "receipt-1", now=NOW + 1)
    assert ledger.reservation(TENANT, "task-1", decision.op_id, NOW + 1).state == "done"
    entry = docket_entries(docket_paths)[-1]
    assert (entry.entry_id, entry.decision, entry.outcome, entry.performed) == (entry_id, "outcome", "done", True)
    assert (entry.receipt_digest, entry.parent_entry, entry.op_id) == ("receipt-1", decision.entry_id, decision.op_id)
    assert decider.reconcile(NOW + MAX_PROOF_AGE) == ()


def test_record_outcome_refuses_an_unknown_op_id_or_outcome(make_decider):
    decider = make_decider()
    decision = decider.check(make_request(), NOW)
    with pytest.raises(ValueError, match="no issued clearance"):
        decider.record_outcome("unknown-op", "done", now=NOW)
    with pytest.raises(ValueError, match="outcome must be one of"):
        decider.record_outcome(decision.op_id, "released", now=NOW)


@pytest.mark.parametrize(
    ("finish", "state"),
    [
        (lambda decider, op_id: None, "issued"),
        (lambda decider, op_id: decider.record_outcome(op_id, "done", now=NOW + 1), "done"),
        (lambda decider, op_id: decider.record_outcome(op_id, "outcome_unknown", now=NOW + 1), "outcome_unknown"),
    ],
)
def test_identical_request_replay_is_refused_with_the_stored_state(make_decider, docket_paths, finish, state):
    root = make_root()
    request = make_request(root)
    decider = make_decider()
    first = decider.check(request, NOW)
    finish(decider, first.op_id)
    replay = decider.check(request, NOW + 2)
    assert (replay.allowed, replay.reason, replay.clearance, replay.op_id) == (
        False,
        f"already_{state}",
        None,
        first.op_id,
    )
    entry = docket_entries(docket_paths)[-1]
    assert (entry.decision, entry.reason, entry.op_id) == ("refuse", f"already_{state}", first.op_id)


def test_replay_after_restart_is_refused_from_the_ledger(make_decider):
    request = make_request()
    first = make_decider().check(request, NOW)
    replay = make_decider().check(request, NOW + 1)
    assert first.allowed
    assert (replay.reason, replay.clearance) == ("already_issued", None)


def test_clearance_expiry_is_bounded_by_the_proof_age(make_decider):
    decision = make_decider().check(make_request(make_root(ttl=3600)), NOW)
    clearance = decode_clearance(decision.clearance, PINNED, max_lifetime=MAX_PROOF_AGE)
    assert clearance.exp - clearance.iat == MAX_PROOF_AGE


def test_clearance_expiry_is_clamped_to_the_chain(make_decider):
    decision = make_decider().check(make_request(make_root(ttl=20)), NOW)
    clearance = decode_clearance(decision.clearance, PINNED, max_lifetime=MAX_PROOF_AGE)
    assert clearance.exp == NOW + 20


def test_tampered_clearance_is_detected(make_decider):
    decision = make_decider().check(make_request(), NOW)
    body, _, signature = decision.clearance.partition(".")
    raw = b64u_decode(body).replace(b'"deploy-api"', b'"signer-key"')
    result = decode_clearance(f"{b64u(raw)}.{signature}", PINNED, max_lifetime=MAX_PROOF_AGE)
    assert isinstance(result, Refused)
    assert result.reason == "bad_signature"


def test_invalid_trace_id_is_replaced(make_decider, docket_paths):
    decision = make_decider().check(replace(make_request(), trace_id="bad trace"), NOW)
    clearance = decode_clearance(decision.clearance, PINNED, max_lifetime=MAX_PROOF_AGE)
    assert clearance.trace_id != "bad trace"
    assert len(clearance.trace_id) == 32


@pytest.mark.parametrize("hook", ["suspension", "costs"])
def test_args_mutated_during_check_change_no_digest(make_decider, ledger, docket_paths, hook):
    args = dict(ARGS)
    root = make_root()
    request = make_request(root, args=args)
    expected_request = request.digest()
    expected_args = args_digest(args)
    override = {"suspension": MutatingSuspension(args)} if hook == "suspension" else {"costs": mutating_costs(args)}
    decision = make_decider(**override).check(request, NOW)
    assert args["replicas"] == 99
    assert decision.allowed
    clearance = decode_clearance(decision.clearance, PINNED, max_lifetime=MAX_PROOF_AGE)
    op_id = derive_op_id(TENANT, "task-1", root.binding(), expected_request)
    assert (clearance.request_digest, clearance.args_digest) == (expected_request, expected_args)
    assert decision.op_id == clearance.op_id == op_id
    [entry] = docket_entries(docket_paths)
    assert (entry.args_digest, entry.op_id) == (expected_args, op_id)
    operation = Operation(
        op_id=op_id,
        tenant_id=TENANT,
        task_id="task-1",
        leaf_binding=root.binding(),
        tool="deploy.service",
        resource="env/staging/api",
        args_digest=expected_args,
        cost=1,
        verdict_allowed=True,
        expires_at=clearance.exp,
    )
    assert ledger.reservation(TENANT, "task-1", op_id, NOW).digest == operation.digest()


def test_args_snapshot_is_deeply_frozen():
    snapshot = snapshot_args({"a": {"b": [1, {"c": 2}]}})
    with pytest.raises(TypeError):
        snapshot.value["a"]["x"] = 1
    with pytest.raises(TypeError):
        snapshot.value["a"]["b"][1]["c"] = 3
    assert isinstance(snapshot.value["a"]["b"], tuple)
    thawed = snapshot.thaw()
    thawed["a"]["b"].append(3)
    assert snapshot.thaw() == {"a": {"b": [1, {"c": 2}]}}


def test_clearance_audience_comes_from_the_target_binding(make_decider):
    bindings = (
        TargetBinding(TENANT, "deploy.service", "env/staging/*", "deploy-api", "deploy.example", SIGNER_CUSTODIAN_ID),
    )
    config = DeciderConfig(
        DECIDER_ID, "decide-1", frozenset({CUSTODIAN_ID, SIGNER_CUSTODIAN_ID}), MAX_PROOF_AGE, bindings, "decide"
    )
    decision = make_decider(config=config).check(make_request(), NOW)
    clearance = decode_clearance(decision.clearance, PINNED, max_lifetime=MAX_PROOF_AGE)
    assert clearance.aud == SIGNER_CUSTODIAN_ID


def test_request_cannot_name_a_custodian():
    request = make_request()
    with pytest.raises(TypeError):
        replace(request, audience=SIGNER_CUSTODIAN_ID)
    assert not hasattr(request, "audience")


def test_binding_custodian_must_be_a_known_custodian():
    with pytest.raises(ValueError, match="custodian"):
        DeciderConfig(DECIDER_ID, "decide-1", frozenset({CUSTODIAN_ID}), MAX_PROOF_AGE, BINDINGS, "decide")
    with pytest.raises(ValueError, match="custodian"):
        TargetBinding(TENANT, "deploy.service", "env/staging/*", "deploy-api", "deploy.example", "")


def test_failure_after_the_allow_entry_appends_a_linked_refusal(make_decider, ledger, docket_paths, client_options):
    root = make_root()
    request = make_request(root)
    inner = DocketClient(docket_paths[1], "decide", "decide-1", DECIDE_KEY, **client_options)
    decider = make_decider(docket=AckLostDocket(inner))
    decision = decider.check(request, NOW)
    assert (decision.allowed, decision.reason, decision.clearance) == (False, "docket_unavailable", None)
    allow, refuse = docket_entries(docket_paths)
    assert (allow.decision, refuse.decision, refuse.reason) == ("allow", "refuse", "docket_unavailable")
    assert refuse.parent_entry == allow.entry_id
    assert decision.entry_id == refuse.entry_id
    assert decider.reconcile(NOW + MAX_PROOF_AGE) == (decision.op_id,)
    assert docket_entries(docket_paths)[-1].parent_entry == allow.entry_id


@pytest.mark.parametrize(
    "ack",
    [
        lambda record: None,
        lambda record: replace(record, entry=replace(record.entry, entry_id="other-entry")),
        lambda record: replace(record, entry=replace(record.entry, args_digest="other-digest")),
        lambda record: replace(record, writer="custodian"),
        lambda record: replace(record, token=""),
    ],
)
def test_mismatched_docket_acknowledgement_is_refused(make_decider, docket_paths, ack, client_options):
    inner = DocketClient(docket_paths[1], "decide", "decide-1", DECIDE_KEY, **client_options)
    decision = make_decider(docket=AckDocket(inner, ack)).check(make_request(), NOW)
    assert (decision.allowed, decision.reason, decision.clearance) == (False, "docket_unavailable", None)
    allow, refuse = docket_entries(docket_paths)
    assert (allow.decision, refuse.decision, refuse.parent_entry) == ("allow", "refuse", allow.entry_id)


def test_docket_writer_must_be_named():
    with pytest.raises(ValueError, match="docket_writer"):
        DeciderConfig(
            DECIDER_ID, "decide-1", frozenset({CUSTODIAN_ID, SIGNER_CUSTODIAN_ID}), MAX_PROOF_AGE, BINDINGS, ""
        )


def test_allow_entry_records_the_hash_of_the_clearance_it_released(make_decider, docket_paths):
    decision = make_decider().check(make_request(make_root()), NOW)
    [entry] = docket_entries(docket_paths)
    assert entry.decision == "allow"
    assert entry.clearance_digest == token_hash(decision.clearance)


def test_reconcile_skips_an_operation_still_being_issued(make_decider, ledger, docket_paths):
    decider = make_decider()
    original = ledger.mark_issued
    seen = {}

    def reconcile_during_issue(tenant, task, op_id, now):
        result = original(tenant, task, op_id, now)
        seen.setdefault("reconciled", decider.reconcile(result.expires_at))
        return result

    ledger.mark_issued = reconcile_during_issue
    first = decider.check(make_request(nonce="n-1"), NOW)
    ledger.mark_issued = original
    second = decider.check(make_request(nonce="n-2"), NOW)
    assert first.allowed and seen["reconciled"] == ()
    expires_at = ledger.reservation(TENANT, "task-1", second.op_id, NOW).expires_at
    assert sorted(decider.reconcile(expires_at)) == sorted((first.op_id, second.op_id))
    assert decider.reconcile(expires_at + 1) == ()


def test_reconcile_survives_another_decider_reconciling_the_same_ledger(make_decider, ledger, docket_paths):
    one = make_decider()
    two = make_decider(writer="decide-b")
    first = one.check(make_request(nonce="n-1"), NOW)
    second = one.check(make_request(nonce="n-2"), NOW)
    expires_at = ledger.reservation(TENANT, "task-1", first.op_id, NOW).expires_at
    assert sorted(two.reconcile(expires_at)) == sorted((first.op_id, second.op_id))
    assert one.reconcile(expires_at) == ()
    assert one.reconcile(expires_at + 1) == ()


def test_a_docket_failure_leaves_the_operation_for_the_next_reconcile(make_decider, ledger, docket_paths):
    first = make_decider().check(make_request(nonce="n-1"), NOW)
    restarted = make_decider()
    real = restarted._docket

    class FailingReconcile:
        def append(self, entry):
            if entry.decision == "reconcile":
                raise ConnectionError("docket down")
            return real.append(entry)

    restarted._docket = FailingReconcile()
    expires_at = ledger.reservation(TENANT, "task-1", first.op_id, NOW).expires_at
    with pytest.raises(ConnectionError):
        restarted.reconcile(expires_at)
    assert ledger.reservation(TENANT, "task-1", first.op_id, expires_at).state == "issued"
    restarted._docket = real
    assert restarted.reconcile(expires_at + 1) == (first.op_id,)
    reasons = [entry.reason for entry in docket_entries(docket_paths) if entry.decision == "reconcile"]
    assert reasons == ["untracked_issued_expired"]
    traces = {entry.trace_id for entry in docket_entries(docket_paths) if entry.decision == "reconcile"}
    assert traces == {hashlib.sha256(f"reconcile:{first.op_id}".encode()).hexdigest()[:32]}


def test_the_allow_entry_records_the_time_the_decision_took_in_whole_milliseconds(make_decider, docket_paths):
    make_decider(monotonic_ns=SteppingClock(3)).check(make_request(), NOW)
    [entry] = docket_entries(docket_paths)
    assert (entry.decision, entry.latency_ms) == ("allow", 3)


def test_a_verified_refusal_entry_records_the_time_the_decision_took(make_decider, docket_paths):
    make_decider(monotonic_ns=SteppingClock(7)).check(make_request(resource="env/prod/api"), NOW)
    [entry] = docket_entries(docket_paths)
    assert (entry.decision, entry.reason, entry.latency_ms) == ("refuse", "out_of_scope", 7)


def test_a_refusal_after_the_allow_entry_is_timed_from_the_start_of_the_check(
    make_decider, docket_paths, client_options
):
    inner = DocketClient(docket_paths[1], "decide", "decide-1", DECIDE_KEY, **client_options)
    decider = make_decider(docket=AckLostDocket(inner), monotonic_ns=SteppingClock(5))
    assert decider.check(make_request(), NOW).reason == "docket_unavailable"
    assert {entry.decision: entry.latency_ms for entry in docket_entries(docket_paths)} == {"allow": 5, "refuse": 11}


def test_a_clock_that_steps_back_records_zero_and_still_allows(make_decider, docket_paths):
    decision = make_decider(monotonic_ns=BackwardsClock()).check(make_request(), NOW)
    assert decision.allowed
    [entry] = docket_entries(docket_paths)
    assert (entry.decision, entry.latency_ms) == ("allow", 0)


def test_each_check_is_timed_from_its_own_start(make_decider, docket_paths):
    decider = make_decider(monotonic_ns=SteppingClock(2))
    decider.check(make_request(make_root(task_id="task-1"), nonce="n-1"), NOW)
    decider.check(make_request(make_root(task_id="task-2"), nonce="n-2"), NOW)
    assert [entry.latency_ms for entry in docket_entries(docket_paths)] == [2, 2]


def test_the_default_clock_records_a_non_negative_integer(make_decider, docket_paths):
    make_decider().check(make_request(), NOW)
    [entry] = docket_entries(docket_paths)
    assert isinstance(entry.latency_ms, int) and entry.latency_ms >= 0


def test_outcome_and_reconcile_entries_carry_no_latency(make_decider, docket_paths):
    decider = make_decider(monotonic_ns=SteppingClock(4))
    first = decider.check(make_request(make_root(task_id="task-1"), nonce="n-1"), NOW)
    decider.check(make_request(make_root(task_id="task-2"), nonce="n-2"), NOW)
    decider.record_outcome(first.op_id, "done", now=NOW + 1)
    decider.reconcile(NOW + MAX_PROOF_AGE)
    assert {entry.decision: entry.latency_ms for entry in docket_entries(docket_paths)} == {
        "allow": 4,
        "outcome": None,
        "reconcile": None,
    }


def cutoff_config(cutoff):
    return DeciderConfig(
        DECIDER_ID,
        "decide-1",
        frozenset({CUSTODIAN_ID, SIGNER_CUSTODIAN_ID}),
        MAX_PROOF_AGE,
        BINDINGS,
        "decide",
        scope_v1_cutoff=cutoff,
    )


def test_the_decider_logs_its_effective_cutoff_at_startup(make_decider, caplog):
    with caplog.at_level(logging.INFO, logger="agent_bailiff.decide.decider"):
        make_decider(config=cutoff_config(NOW + 7))
    assert f"decide {DECIDER_ID} effective scope_v1_cutoff={NOW + 7}" in caplog.text


def test_a_v1_root_before_the_cutoff_is_allowed_and_logged(make_decider, caplog):
    root = make_v1_root()
    decider = make_decider(config=cutoff_config(NOW + 1))
    with caplog.at_level(logging.WARNING, logger="agent_bailiff.decide.decider"):
        decision = decider.check(make_request(root), NOW)
    assert (decision.allowed, decision.reason) == (True, "ok")
    expected = (
        f"scope_v1_accepted tenant={TENANT} task={root.task_id} root_binding={root.binding()} "
        f"issued_at={NOW} cutoff={NOW + 1}"
    )
    assert [record.getMessage() for record in caplog.records if "scope_v1_accepted" in record.getMessage()] == [
        expected
    ]


def test_a_v1_root_at_the_cutoff_is_refused_with_the_library_reason(make_decider, caplog):
    decider = make_decider(config=cutoff_config(NOW))
    with caplog.at_level(logging.INFO, logger="agent_bailiff.decide.decider"):
        decision = decider.check(make_request(make_v1_root()), NOW)
    assert (decision.allowed, decision.reason) == (False, "chain_invalid")
    assert "scope_v1_accepted" not in caplog.text
    assert "unverified refusal chain_invalid (task root: scope_v1_expired) not docketed" in caplog.text


def test_a_v2_root_is_not_logged_as_v1(make_decider, caplog):
    decider = make_decider(config=cutoff_config(NOW + 1))
    with caplog.at_level(logging.WARNING, logger="agent_bailiff.decide.decider"):
        assert decider.check(make_request(make_root()), NOW).allowed
    assert "scope_v1_accepted" not in caplog.text
