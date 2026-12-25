from __future__ import annotations

import hashlib
import hmac
import logging
import os
import sqlite3
import threading
from collections.abc import Iterable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path

from agent_warrant.canonical import canonicalize
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from agent_bailiff.custodian.backend import BackendError, KeyBackend
from agent_bailiff.custodian.echo import credential_forms, forms_intersect, redaction_problem
from agent_bailiff.custodian.files import (
    BUSY_TIMEOUT_SECONDS,
    OwnedFileError,
    PinnedFile,
    connect_owned,
    database_error_name,
    database_is_busy,
    raise_database_error,
)

DEK_BYTES = 32
NONCE_BYTES = 12
STORE_LABEL = "credential store"
STORE_BUSY = "credential store is busy; retry"
READ_WAIT_SECONDS = 1
MAX_SECRET_BYTES = 65536
SCAN_BATCH = 1000
UNREDACTABLE = "unredactable"
BROADER = "broader"
EXCEPTIONS = frozenset({UNREDACTABLE, BROADER})
SCHEMA = """
CREATE TABLE credentials (
    tenant TEXT NOT NULL,
    credential_id TEXT NOT NULL,
    target TEXT NOT NULL,
    wrapped_dek BLOB NOT NULL,
    nonce BLOB NOT NULL,
    ciphertext BLOB NOT NULL,
    exception TEXT,
    PRIMARY KEY (tenant, credential_id, target)
);
"""
ADD_EXCEPTION = "ALTER TABLE credentials ADD COLUMN exception TEXT"
SEAL_VERSION = 1
TRIP_KEY_BYTES = 32
TRIP_MAC_BYTES = 32
MAX_TRIP_MACS = 4
TRIP_MAC_TAG = b"agent-bailiff/echo-trip-mac/v1\x00"
TRIP_PURPOSE = "echo-trip"
SECRET_PURPOSE = "echoed-secret"

logger = logging.getLogger(__name__)


class CredentialUnavailable(Exception):
    pass


class CredentialStoreBusy(CredentialUnavailable):
    pass


class UnredactableCredential(ValueError):
    pass


class TripSealInvalid(Exception):
    pass


@dataclass(frozen=True)
class TripSeal:
    version: int
    wrapped_key: bytes = field(repr=False)
    macs: bytes = field(repr=False)


@dataclass(frozen=True)
class OpenedSecret:
    key: bytes = field(repr=False)
    macs: bytes = field(repr=False)

    def matches(self, value: str) -> bool:
        stored, current = _mac_blocks(self.macs), _mac_blocks(_trip_macs(self.key, value))
        return any(hmac.compare_digest(mac, other) for mac in stored for other in current)

    def covers(self, value: str) -> bool:
        stored, current = _mac_blocks(self.macs), _mac_blocks(_trip_macs(self.key, value))
        return all(any(hmac.compare_digest(mac, other) for mac in stored) for other in current)


@dataclass(frozen=True)
class StoredCredential:
    secret: bytes = field(repr=False)
    exceptions: frozenset[str]
    generation: bytes = field(repr=False)


@dataclass(frozen=True)
class CredentialProblem:
    tenant: str
    credential_id: str
    target: str
    problem: str


@dataclass(frozen=True)
class CredentialCheck:
    checked: int
    problems: tuple[CredentialProblem, ...]
    tripped: int = 0
    retired: int = 0


def encode_exceptions(exceptions: frozenset[str]) -> str | None:
    if not isinstance(exceptions, frozenset):
        raise ValueError("credential exceptions must be a frozenset")
    for name in exceptions:
        if name not in EXCEPTIONS:
            raise ValueError(f"unknown credential exception {name!r}")
    return ",".join(sorted(exceptions)) if exceptions else None


def decode_exceptions(value: str | None) -> frozenset[str]:
    if value is None:
        return frozenset()
    if not isinstance(value, str):
        raise ValueError("credential exceptions must be a str")
    names = value.split(",")
    exceptions = frozenset(name for name in names if name in EXCEPTIONS)
    if len(exceptions) != len(names) or encode_exceptions(exceptions) != value:
        raise ValueError("credential exceptions are not a canonical set of known names")
    return exceptions


def credential_context(tenant: str, credential_id: str, target: str, exceptions: frozenset[str] = frozenset()) -> bytes:
    _require_identifiers(tenant, credential_id, target)
    fields = {"tenant": tenant, "credential_id": credential_id, "target": target}
    encoded = encode_exceptions(exceptions)
    if encoded is not None:
        fields["exception"] = encoded
    context: bytes = canonicalize(fields)
    return context


def trip_context(tenant: str, credential_id: str, target: str, version: int, macs_sha256: bytes) -> bytes:
    _require_identifiers(tenant, credential_id, target)
    fields = {
        "purpose": TRIP_PURPOSE,
        "seal_version": version,
        "macs_sha256": macs_sha256.hex(),
        "tenant": tenant,
        "credential_id": credential_id,
        "target": target,
    }
    context: bytes = canonicalize(fields)
    return context


def secret_context(tenant: str, version: int, macs_sha256: bytes) -> bytes:
    if not isinstance(tenant, str) or not tenant:
        raise ValueError("tenant must be a non-empty str")
    fields = {
        "purpose": SECRET_PURPOSE,
        "seal_version": version,
        "macs_sha256": macs_sha256.hex(),
        "tenant": tenant,
    }
    context: bytes = canonicalize(fields)
    return context


def _check_seal(seal: TripSeal) -> None:
    if seal.version != SEAL_VERSION:
        raise TripSealInvalid(f"seal version {seal.version!r} is not known")
    if len(seal.macs) % TRIP_MAC_BYTES or not 1 <= len(seal.macs) // TRIP_MAC_BYTES <= MAX_TRIP_MACS:
        raise TripSealInvalid("seal does not hold 1 to 4 MACs")


def _trip_macs(key: bytes, value: str) -> bytes:
    forms = {form.encode("utf-8") for form in credential_forms(value) if form}
    inputs = (TRIP_MAC_TAG + len(form).to_bytes(4, "big") + form for form in forms)
    return b"".join(sorted(hmac.new(key, data, hashlib.sha256).digest() for data in inputs))


def _require_identifiers(tenant: str, credential_id: str, target: str) -> None:
    for name, value in (("tenant", tenant), ("credential_id", credential_id), ("target", target)):
        if not isinstance(value, str) or not value:
            raise ValueError(f"{name} must be a non-empty str")


def _mac_blocks(macs: bytes) -> list[bytes]:
    return [macs[start : start + TRIP_MAC_BYTES] for start in range(0, len(macs), TRIP_MAC_BYTES)]


def header_value(secret: bytes) -> str | None:
    try:
        value = secret.decode("ascii")
    except UnicodeDecodeError:
        return None
    if not value or value != value.strip(" \t"):
        return None
    if not all(character in " \t" or "!" <= character <= "~" for character in value):
        return None
    return value


class CredentialStore:
    def __init__(self, connection: sqlite3.Connection, pinned: PinnedFile, backend: KeyBackend) -> None:
        self._connection = connection
        self._pinned = pinned
        self._backend = backend
        self._lock = threading.Lock()

    @classmethod
    def create(cls, path: Path, backend: KeyBackend) -> CredentialStore:
        return cls(*connect_owned(path, STORE_LABEL, SCHEMA), backend)

    @classmethod
    def open(cls, path: Path, backend: KeyBackend) -> CredentialStore:
        connection, pinned = connect_owned(path, STORE_LABEL, None)
        try:
            _add_exception_column(connection)
        except sqlite3.Error as exc:
            connection.close()
            raise_database_error(f"cannot open the {STORE_LABEL} at {path}", exc)
        return cls(connection, pinned, backend)

    def put(
        self,
        tenant: str,
        credential_id: str,
        target: str,
        secret: bytes,
        *,
        accept_unredactable: bool = False,
        accept_broader: bool = False,
    ) -> bytes:
        if not isinstance(secret, bytes) or not secret:
            raise ValueError("secret must be non-empty bytes")
        if len(secret) > MAX_SECRET_BYTES:
            raise ValueError(f"secret is longer than {MAX_SECRET_BYTES} bytes")
        value = header_value(secret)
        if value is None:
            raise ValueError("secret must be printable ASCII with no leading or trailing space or tab")
        problem = redaction_problem(value)
        if problem is not None and not accept_unredactable:
            raise UnredactableCredential(f"credential cannot be redacted from results: {problem}")
        if problem is None and accept_unredactable:
            raise ValueError("an unredactable exception was requested for a credential that can be redacted")
        exceptions = frozenset(
            name for name, accepted in ((UNREDACTABLE, problem is not None), (BROADER, accept_broader)) if accepted
        )
        context = credential_context(tenant, credential_id, target, exceptions)
        dek = os.urandom(DEK_BYTES)
        nonce = os.urandom(NONCE_BYTES)
        ciphertext = AESGCM(dek).encrypt(nonce, secret, context)
        wrapped = self._backend.wrap(dek, context)
        with self._lock:
            self._pinned.check()
            try:
                self._connection.execute(
                    "INSERT INTO credentials (tenant, credential_id, target, wrapped_dek, nonce, ciphertext, "
                    "exception) VALUES (?, ?, ?, ?, ?, ?, ?) ON CONFLICT (tenant, credential_id, target) DO UPDATE SET "
                    "wrapped_dek = excluded.wrapped_dek, nonce = excluded.nonce, ciphertext = excluded.ciphertext, "
                    "exception = excluded.exception",
                    (tenant, credential_id, target, wrapped, nonce, ciphertext, encode_exceptions(exceptions)),
                )
            except sqlite3.Error as exc:
                raise_database_error(f"cannot write the {STORE_LABEL} at {self._pinned.path}", exc)
        if problem is not None:
            logger.warning(
                "stored credential %r for target %r with an accepted %s exception: %s",
                credential_id,
                target,
                UNREDACTABLE,
                problem,
            )
        if accept_broader:
            logger.warning(
                "stored credential %r for target %r with an accepted %s exception: "
                "its provider privilege may exceed the binding",
                credential_id,
                target,
                BROADER,
            )
        return nonce

    def delete_generation(self, tenant: str, credential_id: str, target: str, generation: bytes) -> bool:
        with self._lock:
            self._pinned.check()
            try:
                deleted = self._connection.execute(
                    "DELETE FROM credentials WHERE tenant = ? AND credential_id = ? AND target = ? AND nonce = ?",
                    (tenant, credential_id, target, generation),
                ).rowcount
            except sqlite3.Error as exc:
                raise_database_error(f"cannot write the {STORE_LABEL} at {self._pinned.path}", exc)
        return deleted == 1

    def get(self, tenant: str, credential_id: str, target: str) -> StoredCredential:
        stored = self._read_one(tenant, credential_id, target)
        if stored is None:
            raise CredentialUnavailable("no credential is stored for this binding")
        return stored

    def current(self, tenant: str, credential_id: str, target: str) -> tuple[bytes, str] | None:
        stored = self._read_one(tenant, credential_id, target)
        if stored is None:
            return None
        value = header_value(stored.secret)
        if value is None:
            raise CredentialUnavailable("credential is not printable ASCII with no leading or trailing space or tab")
        return stored.generation, value

    def generations(self, keys: Iterable[tuple[str, str, str]]) -> dict[tuple[str, str, str], bytes]:
        wanted = sorted(set(keys))
        found: dict[tuple[str, str, str], bytes] = {}
        for start in range(0, len(wanted), SCAN_BATCH):
            batch = wanted[start : start + SCAN_BATCH]
            try:
                with self._read_lock():
                    self._pinned.check()
                    rows = self._connection.execute(
                        "SELECT tenant, credential_id, target, nonce FROM credentials "
                        f"WHERE (tenant, credential_id, target) IN (VALUES {', '.join(['(?, ?, ?)'] * len(batch))})",
                        [part for key in batch for part in key],
                    ).fetchall()
            except (sqlite3.Error, OwnedFileError) as exc:
                raise _read_refusal(exc) from None
            found.update(((tenant, credential_id, target), nonce) for tenant, credential_id, target, nonce in rows)
        return found

    def seal_trip(self, tenant: str, credential_id: str, target: str, value: str) -> TripSeal:
        key = os.urandom(TRIP_KEY_BYTES)
        macs = _trip_macs(key, value)
        context = trip_context(tenant, credential_id, target, SEAL_VERSION, hashlib.sha256(macs).digest())
        return TripSeal(SEAL_VERSION, self._backend.wrap(key, context), macs)

    def matches_trip(self, tenant: str, credential_id: str, target: str, value: str, seal: TripSeal) -> bool:
        _check_seal(seal)
        context = trip_context(tenant, credential_id, target, seal.version, hashlib.sha256(seal.macs).digest())
        stored, current = self._macs_of(seal, context, value)
        return any(hmac.compare_digest(mac, other) for mac in stored for other in current)

    def seal_secret(self, tenant: str, value: str) -> TripSeal:
        key = os.urandom(TRIP_KEY_BYTES)
        macs = _trip_macs(key, value)
        context = secret_context(tenant, SEAL_VERSION, hashlib.sha256(macs).digest())
        return TripSeal(SEAL_VERSION, self._backend.wrap(key, context), macs)

    def matches_secret(self, tenant: str, value: str, seal: TripSeal) -> bool:
        return self.open_secret(tenant, seal).matches(value)

    def covers_secret(self, tenant: str, value: str, seal: TripSeal) -> bool:
        return self.open_secret(tenant, seal).covers(value)

    def open_secret(self, tenant: str, seal: TripSeal) -> OpenedSecret:
        _check_seal(seal)
        context = secret_context(tenant, seal.version, hashlib.sha256(seal.macs).digest())
        return OpenedSecret(self._backend.unwrap(seal.wrapped_key, context), seal.macs)

    def _macs_of(self, seal: TripSeal, context: bytes, value: str) -> tuple[list[bytes], list[bytes]]:
        key = self._backend.unwrap(seal.wrapped_key, context)
        return _mac_blocks(seal.macs), _mac_blocks(_trip_macs(key, value))

    def same_secret_trips(
        self, tenant: str, value: str, skip: tuple[str, str, str], after: tuple[str, str] | None = None
    ) -> tuple[tuple[tuple[tuple[str, str, str], bytes, TripSeal], ...], tuple[str, str] | None]:
        cursor = "" if after is None else "AND (credential_id, target) > (?, ?) "
        try:
            with self._read_lock():
                self._pinned.check()
                rows = self._connection.execute(
                    "SELECT credential_id, target, wrapped_dek, nonce, ciphertext, exception FROM credentials "
                    f"WHERE tenant = ? {cursor}ORDER BY credential_id, target LIMIT ?",
                    (tenant, *(after or ()), SCAN_BATCH),
                ).fetchall()
        except (sqlite3.Error, OwnedFileError) as exc:
            raise _read_refusal(exc) from None
        last = (rows[-1][0], rows[-1][1]) if len(rows) == SCAN_BATCH else None
        trips = []
        for credential_id, target, wrapped, nonce, ciphertext, exception in rows:
            key = (tenant, credential_id, target)
            if key == skip or not _well_typed(credential_id, target, wrapped, nonce, ciphertext, exception):
                continue
            try:
                stored = self._decrypt(tenant, credential_id, target, wrapped, nonce, ciphertext, exception)
            except CredentialUnavailable:
                continue
            stored_value = header_value(stored.secret)
            if stored_value is None or not forms_intersect(stored_value, value):
                continue
            trips.append((key, stored.generation, self.seal_trip(tenant, credential_id, target, stored_value)))
        return tuple(trips), last

    def stored_keys(self) -> tuple[tuple[str, str, str], ...]:
        try:
            with self._read_lock():
                self._pinned.check()
                rows = self._connection.execute(
                    "SELECT tenant, credential_id, target FROM credentials ORDER BY tenant, credential_id, target"
                ).fetchall()
        except (sqlite3.Error, OwnedFileError) as exc:
            raise _read_refusal(exc) from None
        return tuple((tenant, credential_id, target) for tenant, credential_id, target in rows)

    def _read_one(self, tenant: str, credential_id: str, target: str) -> StoredCredential | None:
        try:
            with self._read_lock():
                self._pinned.check()
                row = self._connection.execute(
                    "SELECT wrapped_dek, nonce, ciphertext, exception FROM credentials "
                    "WHERE tenant = ? AND credential_id = ? AND target = ?",
                    (tenant, credential_id, target),
                ).fetchone()
        except (sqlite3.Error, OwnedFileError) as exc:
            raise _read_refusal(exc) from None
        if row is None:
            return None
        return self._decrypt(tenant, credential_id, target, *row)

    def check(self, required: Iterable[tuple[str, str, str]] = (), byte_share: int | None = None) -> CredentialCheck:
        try:
            with self._read_lock():
                self._pinned.check()
                rows = self._connection.execute(
                    "SELECT tenant, credential_id, target, wrapped_dek, nonce, ciphertext, exception "
                    "FROM credentials ORDER BY tenant, credential_id, target"
                ).fetchall()
        except (sqlite3.Error, OwnedFileError) as exc:
            raise _read_refusal(exc) from None
        problems = []
        for row in rows:
            problem = self._row_problem(*row, byte_share=byte_share)
            if problem is not None:
                problems.append(problem)
        stored = {tuple(row[:3]) for row in rows}
        for key in sorted(set(required) - stored):
            problems.append(CredentialProblem(*key, "no credential is stored for this binding"))
        return CredentialCheck(len(rows), tuple(problems))

    @contextmanager
    def _read_lock(self) -> Iterator[None]:
        if not self._lock.acquire(timeout=READ_WAIT_SECONDS):
            raise CredentialStoreBusy(STORE_BUSY)
        try:
            try:
                self._wait_for_the_file(READ_WAIT_SECONDS)
                yield
            finally:
                self._wait_for_the_file(BUSY_TIMEOUT_SECONDS)
        finally:
            self._lock.release()

    def _wait_for_the_file(self, seconds: float) -> None:
        self._connection.execute(f"PRAGMA busy_timeout = {int(seconds * 1000)}")

    def _row_problem(
        self,
        tenant: object,
        credential_id: object,
        target: object,
        wrapped: object,
        nonce: object,
        ciphertext: object,
        exception: object,
        *,
        byte_share: int | None,
    ) -> CredentialProblem | None:
        if not (
            isinstance(tenant, str)
            and isinstance(credential_id, str)
            and isinstance(target, str)
            and isinstance(wrapped, bytes)
            and isinstance(nonce, bytes)
            and isinstance(ciphertext, bytes)
            and (exception is None or isinstance(exception, str))
        ):
            return CredentialProblem(
                _shown(tenant), _shown(credential_id), _shown(target), "credential row is malformed"
            )
        problem = self._release_problem(
            tenant, credential_id, target, wrapped, nonce, ciphertext, exception, byte_share
        )
        return None if problem is None else CredentialProblem(tenant, credential_id, target, problem)

    def _release_problem(
        self,
        tenant: str,
        credential_id: str,
        target: str,
        wrapped: bytes,
        nonce: bytes,
        ciphertext: bytes,
        exception: str | None,
        byte_share: int | None,
    ) -> str | None:
        try:
            stored = self._decrypt(tenant, credential_id, target, wrapped, nonce, ciphertext, exception)
        except CredentialUnavailable as exc:
            return str(exc)
        value = header_value(stored.secret)
        if value is None:
            return "credential is not printable ASCII with no leading or trailing space or tab"
        if len(stored.secret) > MAX_SECRET_BYTES:
            return f"secret is longer than {MAX_SECRET_BYTES} bytes"
        if byte_share is not None and len(stored.secret) > byte_share:
            return f"secret exceeds per-tenant in-flight share ({byte_share} bytes)"
        problem = redaction_problem(value)
        if problem is not None and UNREDACTABLE not in stored.exceptions:
            return f"credential cannot be redacted from results and has no accepted exception: {problem}"
        return None

    def _decrypt(
        self,
        tenant: str,
        credential_id: str,
        target: str,
        wrapped: bytes,
        nonce: bytes,
        ciphertext: bytes,
        exception: str | None,
    ) -> StoredCredential:
        try:
            exceptions = decode_exceptions(exception)
            context = credential_context(tenant, credential_id, target, exceptions)
            dek = self._backend.unwrap(wrapped, context)
            plaintext: bytes = AESGCM(dek).decrypt(nonce, ciphertext, context)
        except (BackendError, InvalidTag, ValueError):
            raise CredentialUnavailable("credential does not decrypt under its binding") from None
        return StoredCredential(plaintext, exceptions, nonce)

    def close(self) -> None:
        with self._lock:
            self._connection.close()


def _add_exception_column(connection: sqlite3.Connection) -> None:
    if _has_exception_column(connection):
        return
    connection.execute("BEGIN IMMEDIATE")
    try:
        if not _has_exception_column(connection):
            connection.execute(ADD_EXCEPTION)
        connection.execute("COMMIT")
    except BaseException as exc:
        if connection.in_transaction:
            try:
                connection.execute("ROLLBACK")
            except sqlite3.Error as rollback:
                exc.add_note(f"the rollback also failed ({database_error_name(rollback)})")
        raise


def _read_refusal(exc: sqlite3.Error | OwnedFileError) -> CredentialUnavailable:
    if isinstance(exc, sqlite3.Error) and database_is_busy(exc):
        return CredentialStoreBusy(STORE_BUSY)
    return CredentialUnavailable("credential store is unreadable")


def _has_exception_column(connection: sqlite3.Connection) -> bool:
    return "exception" in {row[1] for row in connection.execute("PRAGMA table_info(credentials)")}


def _well_typed(
    credential_id: object, target: object, wrapped: object, nonce: object, ciphertext: object, exception: object
) -> bool:
    texts = isinstance(credential_id, str) and isinstance(target, str)
    blobs = isinstance(wrapped, bytes) and isinstance(nonce, bytes) and isinstance(ciphertext, bytes)
    return texts and blobs and (exception is None or isinstance(exception, str))


def _shown(value: object) -> str:
    return value if isinstance(value, str) else repr(value)
