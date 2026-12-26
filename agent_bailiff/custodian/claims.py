from __future__ import annotations

import logging
import sqlite3
import threading
from collections.abc import Callable, Iterable
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Literal

from agent_bailiff.custodian.files import (
    OwnedFileError,
    PinnedFile,
    connect_owned,
    database_error_name,
    raise_database_error,
)
from agent_bailiff.custodian.store import TripSeal

CLAIMS_LABEL = "claims database"
MAX_TRIP_GENERATIONS = 4
MAX_PENDING = 4096
CLAIMS_UNAVAILABLE = "claims database is unavailable"
ECHO_TRIPS = """
CREATE TABLE echo_trips (
    tenant TEXT NOT NULL,
    credential_id TEXT NOT NULL,
    target TEXT NOT NULL,
    generation BLOB NOT NULL,
    seal_version INTEGER NOT NULL CHECK (seal_version > 0),
    wrapped_key BLOB NOT NULL CHECK (length(wrapped_key) BETWEEN 1 AND 1024),
    macs BLOB NOT NULL CHECK (length(macs) BETWEEN 1 AND 1024),
    tripped_at INTEGER NOT NULL,
    alert_entry TEXT NOT NULL,
    PRIMARY KEY (tenant, credential_id, target, generation)
)
"""
ECHOED_SECRETS = """
CREATE TABLE echoed_secrets (
    id INTEGER PRIMARY KEY,
    tenant TEXT NOT NULL,
    seal_version INTEGER NOT NULL CHECK (seal_version > 0),
    wrapped_key BLOB NOT NULL UNIQUE CHECK (length(wrapped_key) BETWEEN 1 AND 1024),
    macs BLOB NOT NULL CHECK (length(macs) BETWEEN 1 AND 1024),
    echoed_at INTEGER NOT NULL,
    alert_entry TEXT NOT NULL
)
"""
ECHOED_SECRETS_INDEX = "CREATE INDEX echoed_secrets_by_tenant ON echoed_secrets (tenant, id)"
SCHEMA = f"""
CREATE TABLE claims (op_id TEXT PRIMARY KEY, claimed_at INTEGER NOT NULL);
CREATE TABLE denies (
    tenant TEXT NOT NULL,
    task TEXT NOT NULL,
    denied_at INTEGER NOT NULL,
    PRIMARY KEY (tenant, task)
);
{ECHO_TRIPS};
{ECHOED_SECRETS};
{ECHOED_SECRETS_INDEX};
"""
TRIP_COLUMNS = "generation, seal_version, wrapped_key, macs, tripped_at, alert_entry"
UPSERT_TRIP = (
    f"INSERT INTO echo_trips (tenant, credential_id, target, {TRIP_COLUMNS}) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?) "
    "ON CONFLICT (tenant, credential_id, target, generation) DO NOTHING"
)
TRIP_WHERE = "WHERE tenant = ? AND credential_id = ? AND target = ?"
PRUNE_TRIPS = (
    f"DELETE FROM echo_trips {TRIP_WHERE} AND rowid NOT IN "
    f"(SELECT rowid FROM echo_trips {TRIP_WHERE} ORDER BY rowid DESC LIMIT {MAX_TRIP_GENERATIONS})"
)
SECRET_COLUMNS = "id, tenant, seal_version, wrapped_key, macs, echoed_at, alert_entry"
INSERT_SECRET = (
    "INSERT INTO echoed_secrets (tenant, seal_version, wrapped_key, macs, echoed_at, alert_entry) "
    "VALUES (?, ?, ?, ?, ?, ?) ON CONFLICT (wrapped_key) DO NOTHING"
)


logger = logging.getLogger(__name__)

ClaimResult = Literal["claimed", "already_issued", "task_denied"]
StoreKey = tuple[str, str, str]
TripKey = tuple[StoreKey, bytes]


class ClaimsUnavailable(Exception):
    pass


@dataclass(frozen=True)
class EchoTrip:
    tenant: str
    credential_id: str
    target: str
    generation: bytes
    seal: TripSeal
    tripped_at: int
    alert_entry: str

    @property
    def store_key(self) -> StoreKey:
        return self.tenant, self.credential_id, self.target

    @property
    def trip_key(self) -> TripKey:
        return self.store_key, self.generation


@dataclass(frozen=True)
class EchoedSecretRecord:
    tenant: str
    seal: TripSeal
    echoed_at: int
    alert_entry: str
    id: int = 0


class ClaimsStore:
    def __init__(self, connection: sqlite3.Connection, pinned: PinnedFile) -> None:
        self._connection = connection
        self._pinned = pinned
        self._latched: set[tuple[str, str]] = set()
        self._pending: dict[TripKey, EchoTrip] = {}
        self._pending_secrets: dict[bytes, EchoedSecretRecord] = {}
        self._overflowed: set[str] = set()
        self._lock = threading.Lock()

    @classmethod
    def create(cls, path: Path) -> ClaimsStore:
        return cls(*connect_owned(path, CLAIMS_LABEL, SCHEMA))

    @classmethod
    def open(cls, path: Path) -> ClaimsStore:
        connection, pinned = connect_owned(path, CLAIMS_LABEL, None)
        try:
            _create_echo_tables(connection)
        except sqlite3.Error as exc:
            connection.close()
            raise_database_error(f"cannot open the {CLAIMS_LABEL} at {path}", exc)
        return cls(connection, pinned)

    def claim(self, op_id: str, tenant: str, task: str, now: int) -> ClaimResult:
        try:
            with self._lock:
                if (tenant, task) in self._latched:
                    return "task_denied"
                self._pinned.check()
                cursor = self._connection.execute(
                    "INSERT INTO claims (op_id, claimed_at) SELECT ?, ? "
                    "WHERE NOT EXISTS (SELECT 1 FROM denies WHERE tenant = ? AND task = ?)",
                    (op_id, now, tenant, task),
                )
        except sqlite3.IntegrityError:
            return "already_issued"
        except (sqlite3.Error, OwnedFileError):
            raise ClaimsUnavailable(CLAIMS_UNAVAILABLE) from None
        return "claimed" if cursor.rowcount == 1 else "task_denied"

    def deny(self, tenant: str, task: str, now: int) -> None:
        try:
            with self._lock:
                self._latched.add((tenant, task))
                self._pinned.check()
                self._connection.execute(
                    "INSERT OR IGNORE INTO denies (tenant, task, denied_at) VALUES (?, ?, ?)", (tenant, task, now)
                )
        except (sqlite3.Error, OwnedFileError):
            raise ClaimsUnavailable(CLAIMS_UNAVAILABLE) from None

    def is_denied(self, tenant: str, task: str) -> bool:
        try:
            with self._lock:
                if (tenant, task) in self._latched:
                    return True
                self._pinned.check()
                row = self._connection.execute(
                    "SELECT 1 FROM denies WHERE tenant = ? AND task = ?", (tenant, task)
                ).fetchone()
        except (sqlite3.Error, OwnedFileError):
            raise ClaimsUnavailable(CLAIMS_UNAVAILABLE) from None
        return row is not None

    def is_claimed(self, op_id: str) -> bool:
        try:
            with self._lock:
                self._pinned.check()
                row = self._connection.execute("SELECT 1 FROM claims WHERE op_id = ?", (op_id,)).fetchone()
        except (sqlite3.Error, OwnedFileError):
            raise ClaimsUnavailable(CLAIMS_UNAVAILABLE) from None
        return row is not None

    def trip_echoes(self, trips: tuple[EchoTrip, ...], secret: EchoedSecretRecord | None = None) -> tuple[bool, ...]:
        secrets = () if secret is None else (secret,)
        with self._lock:
            try:
                self._pinned.check()
                flags = self._write_trips(trips, secrets)
            except (sqlite3.Error, OwnedFileError):
                self._hold_pending(trips, secrets)
                raise ClaimsUnavailable(CLAIMS_UNAVAILABLE) from None
            for trip in trips:
                self._pending.pop(trip.trip_key, None)
            for record in secrets:
                self._pending_secrets.pop(record.seal.wrapped_key, None)
            return flags

    def flush_pending(self) -> None:
        with self._lock:
            if not self._pending and not self._pending_secrets:
                self._overflowed.clear()
                return
            try:
                self._pinned.check()
                self._write_trips(tuple(self._pending.values()), tuple(self._pending_secrets.values()))
            except (sqlite3.Error, OwnedFileError):
                raise ClaimsUnavailable(CLAIMS_UNAVAILABLE) from None
            self._pending.clear()
            self._pending_secrets.clear()
            self._overflowed.clear()

    def _hold_pending(self, trips: tuple[EchoTrip, ...], secrets: tuple[EchoedSecretRecord, ...]) -> None:
        for trip in trips:
            if trip.trip_key in self._pending or self._has_room(trip.tenant):
                self._pending.setdefault(trip.trip_key, trip)
        for record in secrets:
            if record.seal.wrapped_key in self._pending_secrets or self._has_room(record.tenant):
                self._pending_secrets.setdefault(record.seal.wrapped_key, record)

    def _has_room(self, tenant: str) -> bool:
        if len(self._pending) + len(self._pending_secrets) < MAX_PENDING:
            return True
        if tenant not in self._overflowed:
            self._overflowed.add(tenant)
            logger.error(
                "echo state held for the claims database is full; tenant %r releases are refused until it is written",
                tenant,
            )
        return False

    def echoed_secrets(self, tenant: str, after: int = 0) -> tuple[EchoedSecretRecord, ...]:
        try:
            with self._lock:
                self._pinned.check()
                rows = self._connection.execute(
                    f"SELECT {SECRET_COLUMNS} FROM echoed_secrets WHERE tenant = ? AND id > ? ORDER BY id",
                    (tenant, after),
                ).fetchall()
        except (sqlite3.Error, OwnedFileError):
            raise ClaimsUnavailable(CLAIMS_UNAVAILABLE) from None
        return tuple(map(_secret_from_row, rows))

    def echo_trips_of(self, tenant: str, credential_id: str, target: str) -> tuple[EchoTrip, ...]:
        key = (tenant, credential_id, target)
        try:
            with self._lock:
                if tenant in self._overflowed:
                    raise ClaimsUnavailable(CLAIMS_UNAVAILABLE)
                self._pinned.check()
                rows = self._connection.execute(
                    f"SELECT tenant, credential_id, target, {TRIP_COLUMNS} FROM echo_trips {TRIP_WHERE}", key
                ).fetchall()
                pending = {trip_key: trip for trip_key, trip in self._pending.items() if trip_key[0] == key}
        except (sqlite3.Error, OwnedFileError):
            raise ClaimsUnavailable(CLAIMS_UNAVAILABLE) from None
        return _merged(rows, pending)

    def echo_trips(self, tenant: str | None = None) -> tuple[EchoTrip, ...]:
        where, parameters = ("", ()) if tenant is None else ("WHERE tenant = ?", (tenant,))
        try:
            with self._lock:
                self._pinned.check()
                rows = self._connection.execute(
                    f"SELECT tenant, credential_id, target, {TRIP_COLUMNS} FROM echo_trips {where}", parameters
                ).fetchall()
                pending = {key: trip for key, trip in self._pending.items() if tenant in (None, trip.tenant)}
        except (sqlite3.Error, OwnedFileError):
            raise ClaimsUnavailable(CLAIMS_UNAVAILABLE) from None
        return _merged(rows, pending)

    def retag_echo_trip(self, tenant: str, credential_id: str, target: str, old: bytes, new: bytes) -> bool:
        key = (tenant, credential_id, target)
        try:
            with self._lock:
                self._pinned.check()
                cursor = self._connection.execute(
                    f"UPDATE OR IGNORE echo_trips SET generation = ? {TRIP_WHERE} AND generation = ?", (new, *key, old)
                )
                held = self._pending.pop((key, old), None)
                if held is not None:
                    self._pending.setdefault((key, new), replace(held, generation=new))
                    return True
        except (sqlite3.Error, OwnedFileError):
            raise ClaimsUnavailable(CLAIMS_UNAVAILABLE) from None
        return cursor.rowcount == 1

    def clear_echo_trips(self, tenant: str, credential_id: str, target: str, generations: Iterable[bytes]) -> bool:
        key = (tenant, credential_id, target)
        cleared = tuple(generations)

        def delete() -> int:
            return sum(
                self._connection.execute(
                    f"DELETE FROM echo_trips {TRIP_WHERE} AND generation = ?", (*key, generation)
                ).rowcount
                for generation in cleared
            )

        try:
            with self._lock:
                self._pinned.check()
                deleted = _in_transaction(self._connection, delete)
                held = [self._pending.pop((key, generation), None) for generation in cleared]
        except (sqlite3.Error, OwnedFileError):
            raise ClaimsUnavailable(CLAIMS_UNAVAILABLE) from None
        return deleted > 0 or any(trip is not None for trip in held)

    def close(self) -> None:
        with self._lock:
            self._connection.close()

    def _write_trips(self, trips: Iterable[EchoTrip], secrets: Iterable[EchoedSecretRecord] = ()) -> tuple[bool, ...]:
        def write() -> tuple[bool, ...]:
            for record in secrets:
                self._connection.execute(INSERT_SECRET, _secret_row(record))
            return tuple(self._write_trip(trip) for trip in trips)

        return _in_transaction(self._connection, write)

    def _write_trip(self, trip: EchoTrip) -> bool:
        written = self._connection.execute(UPSERT_TRIP, _trip_row(trip)).rowcount == 1
        if written:
            self._connection.execute(PRUNE_TRIPS, (*trip.store_key, *trip.store_key))
        return written


def _in_transaction[T](connection: sqlite3.Connection, work: Callable[[], T]) -> T:
    connection.execute("BEGIN IMMEDIATE")
    try:
        done = work()
        connection.execute("COMMIT")
    except BaseException as exc:
        if connection.in_transaction:
            try:
                connection.execute("ROLLBACK")
            except sqlite3.Error as rollback:
                exc.add_note(f"the rollback also failed ({database_error_name(rollback)})")
        raise
    return done


def _merged(rows: Iterable[tuple[object, ...]], pending: dict[TripKey, EchoTrip]) -> tuple[EchoTrip, ...]:
    trips = {trip.trip_key: trip for trip in map(_trip_from_row, rows)} | pending
    return tuple(trips[key] for key in sorted(trips))


def _create_echo_tables(connection: sqlite3.Connection) -> None:
    if (
        _has_table(connection, "echo_trips")
        and _has_table(connection, "echoed_secrets")
        and _has_index(connection, "echoed_secrets_by_tenant")
    ):
        return

    def create() -> None:
        if not _has_table(connection, "echo_trips"):
            connection.execute(ECHO_TRIPS)
        if not _has_table(connection, "echoed_secrets"):
            connection.execute(ECHOED_SECRETS)
        if not _has_index(connection, "echoed_secrets_by_tenant"):
            connection.execute(ECHOED_SECRETS_INDEX)

    _in_transaction(connection, create)


def _has_table(connection: sqlite3.Connection, name: str) -> bool:
    return _has_schema_object(connection, "table", name)


def _has_index(connection: sqlite3.Connection, name: str) -> bool:
    return _has_schema_object(connection, "index", name)


def _has_schema_object(connection: sqlite3.Connection, kind: str, name: str) -> bool:
    found = connection.execute("SELECT 1 FROM sqlite_master WHERE type = ? AND name = ?", (kind, name)).fetchone()
    return found is not None


def _secret_row(record: EchoedSecretRecord) -> tuple[object, ...]:
    seal = record.seal
    return record.tenant, seal.version, seal.wrapped_key, seal.macs, record.echoed_at, record.alert_entry


def _secret_from_row(row: tuple[object, ...]) -> EchoedSecretRecord:
    record_id, tenant, version, wrapped_key, macs, echoed_at, alert_entry = row
    if not (
        isinstance(record_id, int)
        and isinstance(tenant, str)
        and isinstance(version, int)
        and isinstance(wrapped_key, bytes)
        and isinstance(macs, bytes)
        and isinstance(echoed_at, int)
        and isinstance(alert_entry, str)
    ):
        raise ClaimsUnavailable("claims database holds a malformed echoed-secret record")
    return EchoedSecretRecord(tenant, TripSeal(version, wrapped_key, macs), echoed_at, alert_entry, record_id)


def _trip_row(trip: EchoTrip) -> tuple[object, ...]:
    seal = trip.seal
    return (
        *trip.store_key,
        trip.generation,
        seal.version,
        seal.wrapped_key,
        seal.macs,
        trip.tripped_at,
        trip.alert_entry,
    )


def _trip_from_row(row: tuple[object, ...]) -> EchoTrip:
    tenant, credential_id, target, generation, version, wrapped_key, macs, tripped_at, alert_entry = row
    if not (
        isinstance(tenant, str)
        and isinstance(credential_id, str)
        and isinstance(target, str)
        and isinstance(generation, bytes)
        and isinstance(version, int)
        and isinstance(wrapped_key, bytes)
        and isinstance(macs, bytes)
        and isinstance(tripped_at, int)
        and isinstance(alert_entry, str)
    ):
        raise ClaimsUnavailable("claims database holds a malformed echo trip")
    return EchoTrip(
        tenant, credential_id, target, generation, TripSeal(version, wrapped_key, macs), tripped_at, alert_entry
    )
