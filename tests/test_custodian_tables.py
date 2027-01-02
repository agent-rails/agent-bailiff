import base64
import dataclasses
import json
import os
import re
import sqlite3
import threading
from concurrent.futures import ThreadPoolExecutor

import pytest

from agent_bailiff.custodian import (
    BindingTable,
    BindingTableError,
    ClaimsStore,
    ClaimsUnavailable,
    CredentialBinding,
    CredentialStore,
    LocalBackend,
    OwnedFileError,
    TaskRateLimiter,
    files,
)
from agent_bailiff.custodian import claims as claims_module
from agent_bailiff.custodian.bindings import EffectorBinding
from agent_bailiff.custodian.claims import ECHO_TRIPS, MAX_TRIP_GENERATIONS, EchoedSecretRecord, EchoTrip
from agent_bailiff.custodian.files import create_owned
from agent_bailiff.custodian.store import TripSeal

NOW = 1_800_000_000
DEPLOY = {
    "tenant": "tenant-a",
    "tool": "deploy.service",
    "resource": "env/staging/*",
    "credential_id": "deploy-api",
    "target": "deploy.example",
    "header_name": "Authorization",
    "canary": False,
}


@pytest.fixture
def state(tmp_path):
    directory = tmp_path / "custodian"
    directory.mkdir(mode=0o700)
    os.chmod(directory, 0o700)
    return directory


def write_table(path, document, mode=0o600):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
    os.write(fd, json.dumps(document).encode())
    os.close(fd)
    os.chmod(path, mode)
    return path


def test_binding_table_loads_and_resolves_one_match(state):
    table = BindingTable.load(write_table(state / "bindings.json", {"bindings": [DEPLOY]}))
    binding = table.resolve("tenant-a", "deploy.service", "env/staging/api")
    assert binding == CredentialBinding(**DEPLOY)


@pytest.mark.parametrize(
    ("tenant", "tool", "resource"),
    [
        ("tenant-b", "deploy.service", "env/staging/api"),
        ("tenant-a", "deploy.delete", "env/staging/api"),
        ("tenant-a", "deploy.service", "env/prod/api"),
        ("tenant-a", "deploy.service", "ENV/staging/api"),
    ],
)
def test_no_match_resolves_to_none(tenant, tool, resource):
    assert BindingTable([CredentialBinding(**DEPLOY)]).resolve(tenant, tool, resource) is None


def test_two_matches_resolve_to_none():
    other = CredentialBinding(**{**DEPLOY, "resource": "env/*", "credential_id": "admin"})
    table = BindingTable([CredentialBinding(**DEPLOY), other])
    assert table.resolve("tenant-a", "deploy.service", "env/staging/api") is None
    assert table.resolve("tenant-a", "deploy.service", "env/prod/api") == other


@pytest.mark.parametrize(
    "document",
    [
        [DEPLOY],
        {"bindings": [DEPLOY], "extra": 1},
        {"bindings": [{**DEPLOY, "extra": 1}]},
        {"bindings": [{key: value for key, value in DEPLOY.items() if key != "canary"}]},
        {"bindings": [{**DEPLOY, "canary": 1}]},
        {"bindings": [{**DEPLOY, "header_name": "X Bad"}]},
        {"bindings": [{**DEPLOY, "credential_id": ""}]},
    ],
)
def test_malformed_binding_table_is_refused(state, document):
    with pytest.raises(BindingTableError):
        BindingTable.load(write_table(state / "bindings.json", document))


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("resource", "env/*/api"),
        ("resource", "env/staging*"),
        ("resource", "env/../prod/*"),
        ("resource", "env/staging-*"),
        ("tool", "deploy.*"),
    ],
)
def test_binding_outside_the_scope_grammar_is_refused(field, value):
    with pytest.raises(BindingTableError):
        CredentialBinding(**{**DEPLOY, field: value})


@pytest.mark.parametrize("resource", ["gitea/repos/acme-*", "gitea/repos/acme.*", "gitea/repos/acme_*"])
def test_binding_pattern_that_stops_inside_a_segment_is_refused_at_load(state, resource):
    with pytest.raises(BindingTableError, match="exact or end at /\\*"):
        BindingTable.load(write_table(state / "bindings.json", {"bindings": [{**DEPLOY, "resource": resource}]}))


@pytest.mark.parametrize("resource", ["gitea/repos/acme-*", "gitea/repos/acme.*"])
def test_effector_binding_pattern_that_stops_inside_a_segment_is_refused(resource):
    with pytest.raises(BindingTableError, match="exact or end at /\\*"):
        EffectorBinding(
            tenant="tenant-a",
            tool="k8s.scale",
            resource=resource,
            credential_id="effector",
            target="k8s.example",
            catalog="A" * 43,
        )


def test_binding_pattern_that_ends_at_a_segment_loads(state):
    table = BindingTable.load(
        write_table(state / "bindings.json", {"bindings": [{**DEPLOY, "resource": "gitea/repos/acme/*"}]})
    )
    assert table.resolve("tenant-a", "deploy.service", "gitea/repos/acme/issues") is not None
    assert table.resolve("tenant-a", "deploy.service", "gitea/repos/acme-evil/issues") is None


@pytest.mark.parametrize(
    ("pattern", "resource"), [("env/staging/?", "env/staging/x"), ("env/staging/[ab]", "env/staging/a")]
)
def test_glob_characters_in_a_binding_are_literal(pattern, resource):
    binding = CredentialBinding(**{**DEPLOY, "resource": pattern})
    table = BindingTable([binding])
    assert table.resolve("tenant-a", "deploy.service", resource) is None
    assert table.resolve("tenant-a", "deploy.service", pattern) == binding


@pytest.mark.parametrize("resource", ["env/staging/../prod/api", "env/staging/./api", "env/staging//api"])
def test_binding_does_not_match_a_resource_the_scope_grammar_refuses(resource):
    assert BindingTable([CredentialBinding(**DEPLOY)]).resolve("tenant-a", "deploy.service", resource) is None


def test_a_deeply_nested_binding_table_is_refused(state):
    path = write_table(state / "bindings.json", {"bindings": []})
    path.write_text("[" * 100_000 + "]" * 100_000)
    with pytest.raises(BindingTableError, match="the binding table is nested too deeply to parse"):
        BindingTable.load(path)


def test_duplicate_keys_are_refused(state):
    path = state / "bindings.json"
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    os.write(fd, b'{"bindings": [], "bindings": []}')
    os.close(fd)
    with pytest.raises(BindingTableError, match="duplicate"):
        BindingTable.load(path)


def test_binding_table_with_a_loose_mode_is_refused(state):
    with pytest.raises(OwnedFileError, match="mode"):
        BindingTable.load(write_table(state / "bindings.json", {"bindings": [DEPLOY]}, mode=0o644))


def test_claim_is_once_per_op_id_and_survives_a_restart(state):
    claims = ClaimsStore.create(state / "claims.db")
    assert claims.claim("op-1", "tenant-a", "task-1", NOW) == "claimed"
    assert claims.claim("op-1", "tenant-a", "task-1", NOW + 1) == "already_issued"
    claims.close()
    reopened = ClaimsStore.open(state / "claims.db")
    try:
        assert reopened.claim("op-1", "tenant-a", "task-1", NOW + 2) == "already_issued"
        assert reopened.claim("op-2", "tenant-a", "task-1", NOW + 2) == "claimed"
    finally:
        reopened.close()


def test_claimed_op_id_is_seen_after_a_restart(state):
    claims = ClaimsStore.create(state / "claims.db")
    assert not claims.is_claimed("op-1")
    claims.claim("op-1", "tenant-a", "task-1", NOW)
    claims.close()
    reopened = ClaimsStore.open(state / "claims.db")
    try:
        assert reopened.is_claimed("op-1")
        assert not reopened.is_claimed("op-2")
    finally:
        reopened.close()


def test_deny_is_per_task_and_survives_a_restart(state):
    claims = ClaimsStore.create(state / "claims.db")
    claims.deny("tenant-a", "task-1", NOW)
    claims.deny("tenant-a", "task-1", NOW + 1)
    claims.close()
    reopened = ClaimsStore.open(state / "claims.db")
    try:
        assert reopened.is_denied("tenant-a", "task-1")
        assert not reopened.is_denied("tenant-a", "task-2")
        assert not reopened.is_denied("tenant-b", "task-1")
    finally:
        reopened.close()


def test_claim_is_refused_for_a_denied_task_only(state):
    claims = ClaimsStore.create(state / "claims.db")
    try:
        claims.deny("tenant-a", "task-1", NOW)
        assert claims.claim("op-1", "tenant-a", "task-1", NOW) == "task_denied"
        assert claims.claim("op-2", "tenant-a", "task-2", NOW) == "claimed"
        assert claims.claim("op-3", "tenant-b", "task-1", NOW) == "claimed"
    finally:
        claims.close()


def test_deny_holds_in_memory_when_it_cannot_be_written(state):
    claims = ClaimsStore.create(state / "claims.db")
    connection = sqlite3.connect(state / "claims.db")
    try:
        connection.execute("CREATE TRIGGER fail_deny BEFORE INSERT ON denies BEGIN SELECT RAISE(ABORT, 'disk'); END")
        connection.commit()
        with pytest.raises(ClaimsUnavailable):
            claims.deny("tenant-a", "task-1", NOW)
        connection.execute("DROP TRIGGER fail_deny")
        connection.commit()
        assert claims.is_denied("tenant-a", "task-1")
        assert claims.claim("op-1", "tenant-a", "task-1", NOW) == "task_denied"
        assert claims.claim("op-2", "tenant-a", "task-2", NOW) == "claimed"
    finally:
        connection.close()
        claims.close()


def test_claims_database_with_a_loose_mode_is_refused(state):
    ClaimsStore.create(state / "claims.db").close()
    os.chmod(state / "claims.db", 0o640)
    with pytest.raises(OwnedFileError, match="mode"):
        ClaimsStore.open(state / "claims.db")


def test_rate_limit_is_per_task_and_slides():
    limiter = TaskRateLimiter(2, 10)
    assert not limiter.exhausted("tenant-a", "task-1", NOW)
    limiter.record("tenant-a", "task-1", NOW)
    limiter.record("tenant-a", "task-1", NOW + 1)
    assert limiter.exhausted("tenant-a", "task-1", NOW + 2)
    assert not limiter.exhausted("tenant-a", "task-2", NOW + 2)
    assert not limiter.exhausted("tenant-a", "task-1", NOW + 10)
    limiter.record("tenant-a", "task-1", NOW + 10)
    assert limiter.exhausted("tenant-a", "task-1", NOW + 10)


def test_checking_the_rate_limit_spends_no_budget():
    limiter = TaskRateLimiter(1, 10)
    for _ in range(5):
        assert not limiter.exhausted("tenant-a", "task-1", NOW)
    limiter.record("tenant-a", "task-1", NOW)
    assert limiter.exhausted("tenant-a", "task-1", NOW)


@pytest.mark.parametrize(("limit", "window"), [(0, 10), (1, 0), (True, 10)])
def test_rate_limit_refuses_bad_configuration(limit, window):
    with pytest.raises(ValueError):
        TaskRateLimiter(limit, window)


def test_a_new_task_is_refused_while_the_tracked_tasks_are_all_live():
    limiter = TaskRateLimiter(5, 10, max_tasks=2)
    limiter.record("tenant-a", "task-1", NOW)
    limiter.record("tenant-a", "task-2", NOW)
    assert limiter.exhausted("tenant-a", "task-3", NOW + 1)
    assert not limiter.exhausted("tenant-a", "task-1", NOW + 1)
    with pytest.raises(OverflowError):
        limiter.record("tenant-a", "task-3", NOW + 1)
    assert not limiter.exhausted("tenant-a", "task-3", NOW + 10)
    limiter.record("tenant-a", "task-3", NOW + 10)
    limiter.record("tenant-a", "task-4", NOW + 10)
    assert limiter.exhausted("tenant-a", "task-5", NOW + 10)


def replace_with_another_database(path):
    ClaimsStore.create(path.parent / "other.db").close()
    os.replace(path.parent / "other.db", path)


@pytest.mark.parametrize(
    "tamper",
    [
        lambda path: os.chmod(path, 0o644),
        lambda path: os.link(path, path.parent / "claims-copy.db"),
        replace_with_another_database,
    ],
)
def test_claims_database_changed_after_open_is_refused(state, tamper):
    claims = ClaimsStore.create(state / "claims.db")
    try:
        tamper(state / "claims.db")
        with pytest.raises(ClaimsUnavailable):
            claims.claim("op-1", "tenant-a", "task-1", NOW)
        with pytest.raises(ClaimsUnavailable):
            claims.is_denied("tenant-a", "task-1")
        with pytest.raises(ClaimsUnavailable):
            claims.echo_trips_of(*KEY)
        with pytest.raises(ClaimsUnavailable):
            claims.trip_echoes((trip(),))
        assert claims._pending == {(KEY, trip().generation): trip()}
    finally:
        claims.close()


def test_resolve_checks_only_bindings_for_the_same_tenant_and_tool(monkeypatch):
    target = CredentialBinding(**DEPLOY)
    others = [CredentialBinding(**{**DEPLOY, "tool": f"deploy.t{index}"}) for index in range(500)]
    others += [CredentialBinding(**{**DEPLOY, "tenant": f"tenant-{index}"}) for index in range(500)]
    table = BindingTable([*others, target])
    checked = []
    matches = CredentialBinding.matches
    monkeypatch.setattr(CredentialBinding, "matches", lambda self, *args: checked.append(self) or matches(self, *args))
    assert table.resolve("tenant-a", "deploy.service", "env/staging/api") == target
    assert checked == [target]


@pytest.mark.parametrize(("tenant", "tool"), [("tenant-a", []), ({}, "deploy.service"), (None, None)])
def test_resolve_with_a_non_string_tenant_or_tool_resolves_to_none(tenant, tool):
    assert BindingTable([CredentialBinding(**DEPLOY)]).resolve(tenant, tool, "env/staging/api") is None


KEY = ("tenant-a", "deploy-api", "deploy.example")
SIBLING = ("tenant-a", "sibling-api", "other.example")
OTHER = ("tenant-b", "deploy-api", "deploy.example")
PRE_259_SCHEMA = """
CREATE TABLE claims (op_id TEXT PRIMARY KEY, claimed_at INTEGER NOT NULL);
CREATE TABLE denies (
    tenant TEXT NOT NULL,
    task TEXT NOT NULL,
    denied_at INTEGER NOT NULL,
    PRIMARY KEY (tenant, task)
);
"""


def trip(key=KEY, generation=b"g" * 12, alert_entry="alert-1", seal=None):
    return EchoTrip(*key, generation, seal or TripSeal(1, b"k" * 60, b"m" * 32), NOW, alert_entry)


def echoed(tenant="tenant-a", wrapped_key=b"k" * 60, alert_entry="alert-1", seal=None):
    return EchoedSecretRecord(tenant, seal or TripSeal(1, wrapped_key, b"m" * 32), NOW, alert_entry)


def stored_secrets(path):
    connection = sqlite3.connect(path)
    try:
        return connection.execute(
            "SELECT id, tenant, wrapped_key, alert_entry FROM echoed_secrets ORDER BY id"
        ).fetchall()
    finally:
        connection.close()


def stored_trips(path):
    connection = sqlite3.connect(path)
    try:
        return connection.execute(
            "SELECT tenant, credential_id, target, generation, alert_entry FROM echo_trips "
            "ORDER BY tenant, credential_id, target, generation"
        ).fetchall()
    finally:
        connection.close()


def pre_259_database(path):
    create_owned(path, "claims database", b"")
    connection = sqlite3.connect(path)
    connection.executescript(PRE_259_SCHEMA)
    connection.execute("INSERT INTO claims VALUES ('op-1', ?)", (NOW,))
    connection.execute("INSERT INTO denies VALUES ('tenant-a', 'task-1', ?)", (NOW,))
    connection.commit()
    connection.close()


def table_names(path):
    connection = sqlite3.connect(path)
    try:
        return [row[0] for row in connection.execute("SELECT name FROM sqlite_master WHERE type = 'table'")]
    finally:
        connection.close()


def sqlite_error(code, name):
    error = sqlite3.OperationalError("raw sqlite text")
    error.sqlite_errorcode = code
    error.sqlite_errorname = name
    return error


class FailingTripWrites:
    def __init__(self, connection, error, after=0):
        self.connection = connection
        self.error = error
        self.after = after

    @property
    def in_transaction(self):
        return self.connection.in_transaction

    def execute(self, sql, parameters=()):
        if sql.startswith("INSERT INTO echo_trips"):
            if self.after == 0:
                raise self.error
            self.after -= 1
        return self.connection.execute(sql, parameters)

    def close(self):
        self.connection.close()


@pytest.fixture
def claims(state):
    store = ClaimsStore.create(state / "claims.db")
    yield store
    store.close()


def failing(claims, code, name, after=0):
    real = claims._connection
    claims._connection = FailingTripWrites(real, sqlite_error(code, name), after)
    return real


WRITE_FAULTS = pytest.mark.parametrize(
    ("code", "name"), [(sqlite3.SQLITE_FULL, "SQLITE_FULL"), (sqlite3.SQLITE_CANTOPEN, "SQLITE_CANTOPEN")]
)


def test_create_has_echo_trips_and_echoed_secrets(state, claims):
    assert table_names(state / "claims.db") == ["claims", "denies", "echo_trips", "echoed_secrets"]


def test_open_adds_the_echo_tables_to_a_pre_259_database_and_keeps_claims_and_denies(state):
    pre_259_database(state / "claims.db")
    claims = ClaimsStore.open(state / "claims.db")
    try:
        assert claims.claim("op-1", "tenant-a", "task-2", NOW) == "already_issued"
        assert claims.is_denied("tenant-a", "task-1")
        assert claims.echo_trips_of(*KEY) == ()
        assert claims.trip_echoes((trip(),), echoed()) == (True,)
        assert claims.echoed_secrets("tenant-a") == (dataclasses.replace(echoed(), id=1),)
    finally:
        claims.close()
    assert table_names(state / "claims.db") == ["claims", "denies", "echo_trips", "echoed_secrets"]
    ClaimsStore.open(state / "claims.db").close()


def test_open_adds_echoed_secrets_to_a_database_that_has_echo_trips(state):
    path = state / "claims.db"
    pre_259_database(path)
    connection = sqlite3.connect(path)
    connection.execute(ECHO_TRIPS)
    connection.commit()
    connection.close()
    ClaimsStore.open(path).close()
    assert table_names(path) == ["claims", "denies", "echo_trips", "echoed_secrets"]
    connection = sqlite3.connect(path)
    try:
        indexes = connection.execute(
            "SELECT name FROM sqlite_master WHERE type = 'index' AND tbl_name = ?", ("echoed_secrets",)
        )
        assert "echoed_secrets_by_tenant" in [row[0] for row in indexes]
    finally:
        connection.close()


def echoed_secrets_indexes(path):
    connection = sqlite3.connect(path)
    try:
        rows = connection.execute(
            "SELECT name FROM sqlite_master WHERE type = 'index' AND tbl_name = 'echoed_secrets' AND sql IS NOT NULL"
        )
        return [row[0] for row in rows]
    finally:
        connection.close()


def test_open_repairs_a_missing_echoed_secrets_index(state):
    path = state / "claims.db"
    ClaimsStore.create(path).close()
    connection = sqlite3.connect(path)
    connection.execute("DROP INDEX echoed_secrets_by_tenant")
    connection.commit()
    connection.close()
    assert echoed_secrets_indexes(path) == []
    ClaimsStore.open(path).close()
    assert echoed_secrets_indexes(path) == ["echoed_secrets_by_tenant"]


def test_open_on_a_read_only_pre_259_database_names_the_claims_database(state):
    path = state / "claims.db"
    pre_259_database(path)
    os.chmod(state, 0o555)
    try:
        with pytest.raises(OwnedFileError) as raised:
            ClaimsStore.open(path)
    finally:
        os.chmod(state, 0o700)
    prefix, _, problem = str(raised.value).partition(": ")
    assert prefix == f"cannot open the claims database at {path}"
    assert re.fullmatch(
        r"it is not writable \(SQLITE_READONLY\w*\)|its storage could not be opened \(SQLITE_CANTOPEN\)", problem
    )
    assert "echo_trips" not in table_names(path)


def test_open_of_a_pre_259_database_held_by_a_writer_is_refused_as_busy(state, monkeypatch):
    path = state / "claims.db"
    pre_259_database(path)
    monkeypatch.setattr(files, "BUSY_TIMEOUT_SECONDS", 0)
    writer = sqlite3.connect(path, isolation_level=None)
    writer.execute("BEGIN IMMEDIATE")
    try:
        with pytest.raises(OwnedFileError) as raised:
            ClaimsStore.open(path)
    finally:
        writer.execute("ROLLBACK")
        writer.close()
    assert str(raised.value) == f"cannot open the claims database at {path}: it is busy (SQLITE_BUSY)"


def test_concurrent_opens_create_echo_trips_once(state):
    path = state / "claims.db"
    pre_259_database(path)
    barrier = threading.Barrier(8)

    def open_claims():
        barrier.wait()
        ClaimsStore.open(path).close()

    with ThreadPoolExecutor(8) as pool:
        for future in [pool.submit(open_claims) for _ in range(8)]:
            future.result()
    assert table_names(path).count("echo_trips") == 1
    assert table_names(path).count("echoed_secrets") == 1


def test_a_trip_batch_is_one_transaction(state, claims):
    statements = []
    claims._connection.set_trace_callback(statements.append)
    batch = (trip(), trip(SIBLING), trip(OTHER))
    assert claims.trip_echoes(batch) == (True, True, True)
    assert [statement.split(" ")[0] for statement in statements] == [
        "BEGIN",
        *(["INSERT", "DELETE"] * 3),
        "COMMIT",
    ]
    assert claims.echo_trips() == tuple(sorted(batch, key=lambda item: item.store_key))


def test_an_echoed_secret_commits_in_the_transaction_of_its_trips(state, claims):
    statements = []
    claims._connection.set_trace_callback(statements.append)
    assert claims.trip_echoes((trip(), trip(SIBLING)), echoed()) == (True, True)
    assert [statement.split(" ")[0] for statement in statements] == [
        "BEGIN",
        "INSERT",
        *(["INSERT", "DELETE"] * 2),
        "COMMIT",
    ]
    assert stored_secrets(state / "claims.db") == [(1, "tenant-a", b"k" * 60, "alert-1")]


def test_a_key_keeps_only_its_newest_trip_generations(state, claims):
    generations = [bytes([index]) * 12 for index in range(MAX_TRIP_GENERATIONS + 3)]
    for generation in generations:
        claims.trip_echoes((trip(generation=generation), trip(SIBLING, generation=generation)))
    kept = sorted(generations[-MAX_TRIP_GENERATIONS:])
    assert [held.generation for held in claims.echo_trips_of(*KEY)] == kept
    assert [held.generation for held in claims.echo_trips_of(*SIBLING)] == kept
    assert claims.trip_echoes((trip(generation=generations[-1], alert_entry="alert-2"),)) == (False,)
    assert [held.generation for held in claims.echo_trips_of(*KEY)] == kept


def test_echo_trips_of_one_tenant_are_filtered_in_the_query(state, claims):
    claims.trip_echoes((trip(), trip(SIBLING), trip(OTHER)))
    statements = []
    claims._connection.set_trace_callback(statements.append)
    assert claims.echo_trips("tenant-b") == (trip(OTHER),)
    assert any("WHERE tenant = 'tenant-b'" in statement for statement in statements)
    assert len(claims.echo_trips()) == 3


def test_a_full_pending_map_refuses_the_overflowed_tenant_until_a_flush(state, claims, monkeypatch, caplog):
    monkeypatch.setattr(claims_module, "MAX_PENDING", 2)
    real = failing(claims, sqlite3.SQLITE_FULL, "SQLITE_FULL")
    with pytest.raises(ClaimsUnavailable):
        claims.trip_echoes((trip(), trip(SIBLING)))
    for _ in range(2):
        with pytest.raises(ClaimsUnavailable):
            claims.trip_echoes((trip(OTHER),), echoed("tenant-b"))
    assert len(claims._pending) + len(claims._pending_secrets) == 2
    assert claims.echo_trips_of(*KEY) == (trip(),)
    with pytest.raises(ClaimsUnavailable):
        claims.echo_trips_of(*OTHER)
    assert [record.getMessage() for record in caplog.records].count(
        "echo state held for the claims database is full; tenant 'tenant-b' releases are refused until it is written"
    ) == 1
    claims._connection = real
    claims.flush_pending()
    assert claims.echo_trips_of(*OTHER) == ()
    assert len(stored_trips(state / "claims.db")) == 2


def test_an_echoed_secret_written_again_with_another_batch_is_stored_once(state, claims):
    claims.trip_echoes((trip(),), echoed())
    claims.trip_echoes((trip(SIBLING),), echoed())
    claims.trip_echoes((), echoed())
    assert stored_secrets(state / "claims.db") == [(1, "tenant-a", b"k" * 60, "alert-1")]


def test_echoed_secrets_are_read_per_tenant_after_an_id(state, claims):
    claims.trip_echoes((), echoed())
    claims.trip_echoes((), echoed("tenant-b", b"b" * 60))
    claims.trip_echoes((), echoed(wrapped_key=b"c" * 60, alert_entry="alert-2"))
    assert [record.id for record in claims.echoed_secrets("tenant-a")] == [1, 3]
    assert claims.echoed_secrets("tenant-a", 1) == (
        dataclasses.replace(echoed(wrapped_key=b"c" * 60, alert_entry="alert-2"), id=3),
    )
    assert claims.echoed_secrets("tenant-a", 3) == ()
    assert [record.id for record in claims.echoed_secrets("tenant-b")] == [2]
    assert claims.echoed_secrets("tenant-c") == ()


@WRITE_FAULTS
def test_a_failed_batch_holds_its_echoed_secret_pending_until_flushed(state, claims, code, name):
    real = failing(claims, code, name)
    with pytest.raises(ClaimsUnavailable):
        claims.trip_echoes((trip(),), echoed())
    assert stored_secrets(state / "claims.db") == []
    claims._connection = real
    claims.flush_pending()
    assert stored_secrets(state / "claims.db") == [(1, "tenant-a", b"k" * 60, "alert-1")]
    assert stored_trips(state / "claims.db") == [(*KEY, b"g" * 12, "alert-1")]


def test_the_claims_file_holds_no_form_of_an_echoed_secret(state, claims, credentials):
    claims.trip_echoes((), echoed(seal=credentials.seal_secret("tenant-a", SECRET_VALUE)))
    content = (state / "claims.db").read_bytes()
    assert b"correct-horse" not in content
    for form in secret_forms():
        assert form not in content


@pytest.mark.parametrize(
    ("column", "value"), [("seal_version", "x"), ("wrapped_key", "text"), ("alert_entry", b"7"), ("echoed_at", "x")]
)
def test_a_malformed_echoed_secret_row_is_refused(state, claims, column, value):
    claims.trip_echoes((), echoed())
    connection = sqlite3.connect(state / "claims.db")
    connection.execute(f"UPDATE echoed_secrets SET {column} = ?", (value,))
    connection.commit()
    connection.close()
    with pytest.raises(ClaimsUnavailable, match="malformed echoed-secret record"):
        claims.echoed_secrets("tenant-a")


@pytest.mark.parametrize(
    "seal", [TripSeal(0, b"k", b"m"), TripSeal(1, b"", b"m"), TripSeal(1, b"k", b"m" * 1025)], ids=repr
)
def test_the_echoed_secrets_table_refuses_an_out_of_range_seal_and_its_trips(state, claims, seal):
    with pytest.raises(ClaimsUnavailable):
        claims.trip_echoes((trip(),), echoed(seal=seal))
    assert stored_secrets(state / "claims.db") == []
    assert stored_trips(state / "claims.db") == []


def test_a_trip_of_the_same_generation_keeps_the_first_alert_entry(state, claims):
    assert claims.trip_echoes((trip(),)) == (True,)
    assert claims.trip_echoes((trip(alert_entry="alert-2"),)) == (False,)
    assert claims.echo_trips_of(*KEY) == (trip(),)
    assert claims.trip_echoes((trip(generation=b"h" * 12, alert_entry="alert-3"),)) == (True,)
    assert stored_trips(state / "claims.db") == [(*KEY, b"g" * 12, "alert-1"), (*KEY, b"h" * 12, "alert-3")]


def test_a_late_trip_of_an_older_generation_does_not_replace_a_newer_one(state, claims):
    newer = trip(generation=b"h" * 12, alert_entry="alert-2")
    assert claims.trip_echoes((newer,)) == (True,)
    assert claims.trip_echoes((trip(),)) == (True,)
    assert claims.echo_trips_of(*KEY) == (trip(), newer)
    assert claims.echo_trips_of(*SIBLING) == ()


@WRITE_FAULTS
def test_a_failed_batch_holds_every_trip_pending_and_writes_nothing(state, claims, code, name):
    failing(claims, code, name, after=1)
    batch = (trip(), trip(SIBLING))
    with pytest.raises(ClaimsUnavailable):
        claims.trip_echoes(batch)
    assert stored_trips(state / "claims.db") == []
    assert claims.echo_trips_of(*KEY) == batch[:1]
    assert claims.echo_trips_of(*SIBLING) == batch[1:]
    assert claims.echo_trips() == batch


def test_a_real_journal_create_failure_holds_the_batch_pending_until_flushed(state, claims):
    batch = (trip(), trip(SIBLING))
    os.chmod(state, 0o555)
    try:
        with pytest.raises(ClaimsUnavailable):
            claims.trip_echoes(batch)
        with pytest.raises(ClaimsUnavailable):
            claims.flush_pending()
    finally:
        os.chmod(state, 0o700)
    assert stored_trips(state / "claims.db") == []
    assert claims.echo_trips_of(*KEY) == batch[:1]
    claims.flush_pending()
    assert claims._pending == {}
    assert stored_trips(state / "claims.db") == [(*KEY, b"g" * 12, "alert-1"), (*SIBLING, b"g" * 12, "alert-1")]


@WRITE_FAULTS
def test_flush_pending_is_all_or_nothing(state, claims, code, name):
    real = failing(claims, code, name)
    with pytest.raises(ClaimsUnavailable):
        claims.trip_echoes((trip(), trip(SIBLING)))
    claims._connection.after = 1
    with pytest.raises(ClaimsUnavailable):
        claims.flush_pending()
    assert stored_trips(state / "claims.db") == []
    assert len(claims._pending) == 2
    claims._connection = real
    claims.flush_pending()
    assert claims._pending == {}
    assert len(stored_trips(state / "claims.db")) == 2
    claims.flush_pending()


def test_flush_pending_with_nothing_pending_does_not_touch_the_database(state, claims):
    statements = []
    claims._connection.set_trace_callback(statements.append)
    claims.flush_pending()
    assert statements == []


def test_a_written_trip_drops_its_pending_entry(state, claims):
    real = failing(claims, sqlite3.SQLITE_FULL, "SQLITE_FULL")
    with pytest.raises(ClaimsUnavailable):
        claims.trip_echoes((trip(),))
    claims._connection = real
    assert claims.trip_echoes((trip(generation=b"h" * 12),)) == (True,)
    assert claims._pending == {(KEY, b"g" * 12): trip()}
    assert claims.trip_echoes((trip(alert_entry="alert-2"),)) == (True,)
    assert claims._pending == {}
    assert stored_trips(state / "claims.db") == [(*KEY, b"g" * 12, "alert-2"), (*KEY, b"h" * 12, "alert-1")]


def test_pending_keeps_every_generation_and_the_first_alert_of_each(state, claims):
    real = failing(claims, sqlite3.SQLITE_FULL, "SQLITE_FULL")
    for generation, alert_entry in ((b"h" * 12, "alert-1"), (b"g" * 12, "alert-2"), (b"h" * 12, "alert-3")):
        with pytest.raises(ClaimsUnavailable):
            claims.trip_echoes((trip(generation=generation, alert_entry=alert_entry),))
    held = (trip(alert_entry="alert-2"), trip(generation=b"h" * 12))
    assert claims.echo_trips_of(*KEY) == held
    claims._connection = real
    claims.flush_pending()
    assert stored_trips(state / "claims.db") == [(*KEY, b"g" * 12, "alert-2"), (*KEY, b"h" * 12, "alert-1")]


def test_retag_and_clear_change_only_a_matching_generation(state, claims):
    claims.trip_echoes((trip(),))
    assert not claims.retag_echo_trip(*KEY, b"x" * 12, b"h" * 12)
    assert claims.retag_echo_trip(*KEY, b"g" * 12, b"h" * 12)
    assert [held.generation for held in claims.echo_trips_of(*KEY)] == [b"h" * 12]
    assert not claims.clear_echo_trips(*KEY, [b"g" * 12])
    assert claims.clear_echo_trips(*KEY, [b"h" * 12])
    assert not claims.clear_echo_trips(*KEY, [b"h" * 12])
    assert claims.echo_trips_of(*KEY) == ()


def test_a_retag_onto_a_tripped_generation_keeps_both_rows(state, claims):
    claims.trip_echoes((trip(), trip(generation=b"h" * 12)))
    assert not claims.retag_echo_trip(*KEY, b"g" * 12, b"h" * 12)
    assert len(claims.echo_trips_of(*KEY)) == 2


def test_a_clear_removes_only_the_named_generations_in_one_transaction(state, claims):
    claims.trip_echoes((trip(), trip(generation=b"h" * 12), trip(generation=b"i" * 12), trip(SIBLING)))
    statements = []
    claims._connection.set_trace_callback(statements.append)
    assert claims.clear_echo_trips(*KEY, [b"g" * 12, b"h" * 12])
    assert [statement.split(" ")[0] for statement in statements] == ["BEGIN", "DELETE", "DELETE", "COMMIT"]
    assert stored_trips(state / "claims.db") == [(*KEY, b"i" * 12, "alert-1"), (*SIBLING, b"g" * 12, "alert-1")]


def test_retag_and_clear_change_a_matching_pending_trip(state, claims):
    real = failing(claims, sqlite3.SQLITE_FULL, "SQLITE_FULL")
    with pytest.raises(ClaimsUnavailable):
        claims.trip_echoes((trip(), trip(SIBLING)))
    claims._connection = real
    assert not claims.retag_echo_trip(*KEY, b"x" * 12, b"h" * 12)
    assert claims.retag_echo_trip(*KEY, b"g" * 12, b"h" * 12)
    assert [held.generation for held in claims.echo_trips_of(*KEY)] == [b"h" * 12]
    assert not claims.clear_echo_trips(*SIBLING, [b"x" * 12])
    assert claims.clear_echo_trips(*SIBLING, [b"g" * 12])
    assert claims.echo_trips_of(*SIBLING) == ()
    claims.flush_pending()
    assert stored_trips(state / "claims.db") == [(*KEY, b"h" * 12, "alert-1")]


@pytest.fixture
def credentials(state):
    store = CredentialStore.create(state / "credentials.db", LocalBackend.generate(state / "kek"))
    yield store
    store.close()


SECRET_VALUE = "Basic " + base64.b64encode(b"deploy-user:correct-horse-battery").decode()


def secret_forms():
    token = SECRET_VALUE.split(" ", 1)[1]
    forms = [SECRET_VALUE, token, "deploy-user:correct-horse-battery", "correct-horse-battery"]
    encoded = [form.encode() for form in forms]
    return encoded + [base64.b64encode(form) for form in encoded]


def test_a_pending_trip_holds_no_plaintext(state, claims, credentials):
    failing(claims, sqlite3.SQLITE_FULL, "SQLITE_FULL")
    with pytest.raises(ClaimsUnavailable):
        claims.trip_echoes((trip(seal=credentials.seal_trip(*KEY, SECRET_VALUE)),))
    [held] = claims._pending.values()
    held_bytes = b"".join(
        value if isinstance(value, bytes) else repr(value).encode()
        for value in (*dataclasses.astuple(held), held.seal.wrapped_key, held.seal.macs)
    )
    for form in secret_forms():
        assert form not in held_bytes


def test_the_claims_file_holds_no_form_of_a_tripped_secret(state, claims, credentials):
    claims.trip_echoes((trip(seal=credentials.seal_trip(*KEY, SECRET_VALUE)),))
    content = (state / "claims.db").read_bytes()
    assert b"correct-horse" not in content
    for form in secret_forms():
        assert form not in content


def test_a_delete_by_another_process_is_seen_without_reopening(state, claims):
    claims.trip_echoes((trip(),))
    connection = sqlite3.connect(state / "claims.db")
    connection.execute("DELETE FROM echo_trips")
    connection.commit()
    connection.close()
    assert claims.echo_trips_of(*KEY) == ()
    assert claims.echo_trips() == ()


@pytest.mark.parametrize(
    ("column", "value"), [("generation", "text"), ("seal_version", "x"), ("alert_entry", b"7"), ("tripped_at", "x")]
)
def test_a_malformed_trip_row_is_refused(state, claims, column, value):
    claims.trip_echoes((trip(),))
    connection = sqlite3.connect(state / "claims.db")
    connection.execute(f"UPDATE echo_trips SET {column} = ?", (value,))
    connection.commit()
    connection.close()
    with pytest.raises(ClaimsUnavailable, match="malformed echo trip"):
        claims.echo_trips_of(*KEY)
    with pytest.raises(ClaimsUnavailable, match="malformed echo trip"):
        claims.echo_trips()


@pytest.mark.parametrize(
    "seal", [TripSeal(0, b"k", b"m"), TripSeal(1, b"", b"m"), TripSeal(1, b"k", b"m" * 1025)], ids=repr
)
def test_the_echo_trips_table_refuses_an_out_of_range_seal(state, claims, seal):
    with pytest.raises(ClaimsUnavailable):
        claims.trip_echoes((trip(seal=seal),))
    assert stored_trips(state / "claims.db") == []
