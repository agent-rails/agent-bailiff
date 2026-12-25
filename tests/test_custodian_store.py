import base64
import dataclasses
import hashlib
import hmac
import logging
import os
import sqlite3
import stat
import subprocess
import sys
import threading
import time
import unicodedata
from concurrent.futures import ThreadPoolExecutor

import pytest
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from agent_bailiff.custodian import (
    BackendError,
    CredentialStore,
    CredentialUnavailable,
    LocalBackend,
    OwnedFileError,
    credential_context,
    files,
)
from agent_bailiff.custodian import store as credential_store
from agent_bailiff.custodian.files import create_owned
from agent_bailiff.custodian.store import (
    ADD_EXCEPTION,
    SEAL_VERSION,
    CredentialCheck,
    CredentialProblem,
    CredentialStoreBusy,
    StoredCredential,
    TripSeal,
    TripSealInvalid,
    UnredactableCredential,
    _add_exception_column,
    decode_exceptions,
    encode_exceptions,
    secret_context,
    trip_context,
)

SECRET = b"Bearer deploy-secret-value"
SHORT = b"Bearer short-key"
BINDING = ("tenant-a", "deploy-api", "deploy.example")
OLD_SCHEMA = """
CREATE TABLE credentials (
    tenant TEXT NOT NULL,
    credential_id TEXT NOT NULL,
    target TEXT NOT NULL,
    wrapped_dek BLOB NOT NULL,
    nonce BLOB NOT NULL,
    ciphertext BLOB NOT NULL,
    PRIMARY KEY (tenant, credential_id, target)
);
"""


def contents(stored):
    return stored.secret, stored.exceptions


@pytest.fixture
def state(tmp_path):
    directory = tmp_path / "custodian"
    directory.mkdir(mode=0o700)
    os.chmod(directory, 0o700)
    return directory


@pytest.fixture
def backend(state):
    return LocalBackend.generate(state / "kek")


@pytest.fixture
def store(state, backend):
    store = CredentialStore.create(state / "credentials.db", backend)
    yield store
    store.close()


def test_generated_kek_is_32_bytes_mode_0600_and_loads(state):
    path = state / "kek"
    generated = LocalBackend.generate(path)
    info = os.lstat(path)
    assert stat.S_IMODE(info.st_mode) == 0o600
    assert info.st_size == 32
    context = credential_context("t", "c", "x")
    assert LocalBackend.load(path).unwrap(generated.wrap(b"k" * 32, context), context) == b"k" * 32


def test_generate_never_replaces_an_existing_kek(state):
    LocalBackend.generate(state / "kek")
    with pytest.raises(OwnedFileError, match="cannot create"):
        LocalBackend.generate(state / "kek")


def test_kek_with_a_loose_mode_is_refused(state):
    LocalBackend.generate(state / "kek")
    os.chmod(state / "kek", 0o640)
    with pytest.raises(OwnedFileError, match="mode"):
        LocalBackend.load(state / "kek")


def test_kek_symlink_is_not_followed(state):
    LocalBackend.generate(state / "real")
    os.symlink(state / "real", state / "kek")
    with pytest.raises(OwnedFileError, match="cannot open"):
        LocalBackend.load(state / "kek")


def test_kek_owned_by_another_uid_is_refused(state, monkeypatch):
    LocalBackend.generate(state / "kek")
    real = os.geteuid()
    monkeypatch.setattr(os, "geteuid", lambda: real + 1)
    with pytest.raises(OwnedFileError, match="owned by uid"):
        LocalBackend.load(state / "kek")


def test_kek_of_the_wrong_length_is_refused(state):
    fd = os.open(state / "kek", os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    os.write(fd, b"x" * 31)
    os.close(fd)
    with pytest.raises(BackendError, match="exactly 32 bytes"):
        LocalBackend.load(state / "kek")


def test_kek_with_a_hard_link_is_refused(state):
    LocalBackend.generate(state / "kek")
    os.link(state / "kek", state / "kek-copy")
    with pytest.raises(OwnedFileError, match="hard links"):
        LocalBackend.load(state / "kek")


def test_kek_in_a_group_writable_directory_is_refused(state):
    LocalBackend.generate(state / "kek")
    os.chmod(state, 0o770)
    with pytest.raises(OwnedFileError, match="directory"):
        LocalBackend.load(state / "kek")


def test_unwrap_under_another_context_fails(backend):
    wrapped = backend.wrap(b"k" * 32, credential_context("tenant-a", "deploy-api", "deploy.example"))
    with pytest.raises(BackendError):
        backend.unwrap(wrapped, credential_context("tenant-a", "signer", "deploy.example"))


def test_stored_credential_round_trips_and_is_not_stored_in_plaintext(state, store):
    store.put("tenant-a", "deploy-api", "deploy.example", SECRET)
    assert contents(store.get("tenant-a", "deploy-api", "deploy.example")) == (SECRET, frozenset())
    assert SECRET not in (state / "credentials.db").read_bytes()
    assert stat.S_IMODE(os.lstat(state / "credentials.db").st_mode) == 0o600


def test_put_replaces_a_credential(store):
    store.put("tenant-a", "deploy-api", "deploy.example", SECRET)
    store.put("tenant-a", "deploy-api", "deploy.example", b"Bearer rotated-secret")
    assert store.get("tenant-a", "deploy-api", "deploy.example").secret == b"Bearer rotated-secret"


def test_reopened_store_decrypts_with_the_loaded_kek(state, store):
    store.put("tenant-a", "deploy-api", "deploy.example", SECRET)
    reopened = CredentialStore.open(state / "credentials.db", LocalBackend.load(state / "kek"))
    try:
        assert reopened.get("tenant-a", "deploy-api", "deploy.example").secret == SECRET
    finally:
        reopened.close()


def test_store_under_another_kek_does_not_decrypt(state, store):
    store.put("tenant-a", "deploy-api", "deploy.example", SECRET)
    other = CredentialStore.open(state / "credentials.db", LocalBackend(os.urandom(32)))
    try:
        with pytest.raises(CredentialUnavailable):
            other.get("tenant-a", "deploy-api", "deploy.example")
    finally:
        other.close()


def test_missing_credential_is_unavailable(store):
    with pytest.raises(CredentialUnavailable):
        store.get("tenant-a", "deploy-api", "deploy.example")


@pytest.mark.parametrize(
    "moved",
    [
        ("tenant-b", "deploy-api", "deploy.example"),
        ("tenant-a", "signer", "deploy.example"),
        ("tenant-a", "deploy-api", "other.example"),
    ],
)
def test_row_moved_to_another_binding_fails_its_aad(state, store, moved):
    store.put("tenant-a", "deploy-api", "deploy.example", SECRET)
    connection = sqlite3.connect(state / "credentials.db")
    connection.execute(
        "INSERT INTO credentials SELECT ?, ?, ?, wrapped_dek, nonce, ciphertext, exception FROM credentials", moved
    )
    connection.commit()
    connection.close()
    with pytest.raises(CredentialUnavailable, match="does not decrypt"):
        store.get(*moved)


def test_store_with_a_loose_mode_is_refused(state, store, backend):
    os.chmod(state / "credentials.db", 0o644)
    with pytest.raises(OwnedFileError, match="mode"):
        CredentialStore.open(state / "credentials.db", backend)


def test_create_never_replaces_a_store(state, store, backend):
    with pytest.raises(OwnedFileError, match="cannot create"):
        CredentialStore.create(state / "credentials.db", backend)


def test_context_refuses_empty_fields():
    with pytest.raises(ValueError, match="target"):
        credential_context("tenant-a", "deploy-api", "")


def replace_with_another_store(path, backend):
    CredentialStore.create(path.parent / "other.db", backend).close()
    os.replace(path.parent / "other.db", path)


@pytest.mark.parametrize(
    "tamper",
    [
        lambda path, backend: os.chmod(path, 0o644),
        lambda path, backend: os.link(path, path.parent / "credentials-copy.db"),
        replace_with_another_store,
    ],
)
def test_store_changed_after_open_is_refused(state, store, backend, tamper):
    store.put("tenant-a", "deploy-api", "deploy.example", SECRET)
    tamper(state / "credentials.db", backend)
    with pytest.raises(CredentialUnavailable, match="unreadable"):
        store.get("tenant-a", "deploy-api", "deploy.example")


def test_a_short_write_under_a_file_size_limit_leaves_no_kek(state):
    script = (
        "import resource, signal, sys\n"
        "from pathlib import Path\n"
        "from agent_bailiff.custodian.files import OwnedFileError, create_owned\n"
        "signal.signal(signal.SIGXFSZ, signal.SIG_IGN)\n"
        "resource.setrlimit(resource.RLIMIT_FSIZE, (10, 10))\n"
        "try:\n"
        "    create_owned(Path(sys.argv[1]), 'kek', b'k' * 32)\n"
        "except OwnedFileError as exc:\n"
        "    print(exc)\n"
        "    sys.exit(3)\n"
    )
    done = subprocess.run([sys.executable, "-c", script, str(state / "kek")], capture_output=True, text=True)
    assert done.returncode == 3, done.stdout + done.stderr
    assert "cannot write the kek" in done.stdout
    assert not (state / "kek").exists()


FILE_SIZE_LIMIT = (
    "import os, resource, signal, sys\n"
    "from pathlib import Path\n"
    "from agent_bailiff.custodian import CredentialStore, LocalBackend, OwnedFileError\n"
    "path = Path(sys.argv[1])\n"
    "backend = LocalBackend.load(path.parent / 'kek')\n"
    "signal.signal(signal.SIGXFSZ, signal.SIG_IGN)\n"
    "limit = int(sys.argv[2]) if len(sys.argv) > 2 else os.path.getsize(path)\n"
    "resource.setrlimit(resource.RLIMIT_FSIZE, (limit, resource.RLIM_INFINITY))\n"
)


def test_a_put_the_disk_cannot_hold_names_the_store_and_keeps_what_was_stored(state, store):
    store.put(*BINDING, SECRET)
    script = FILE_SIZE_LIMIT + (
        "store = CredentialStore.open(path, backend)\n"
        "refused = 0\n"
        "for credential_id in ('deploy-api', 'other-api'):\n"
        "    try:\n"
        "        store.put('tenant-a', credential_id, 'deploy.example', b'Bearer grown-' + b'g' * 20000)\n"
        "    except OwnedFileError as exc:\n"
        "        print(exc)\n"
        "        refused += 1\n"
        "sys.exit(3 if refused == 2 else 4)\n"
    )
    path = state / "credentials.db"
    done = subprocess.run(
        [sys.executable, "-c", script, str(path)], capture_output=True, text=True, timeout=30, check=False
    )
    output = done.stdout + done.stderr
    assert done.returncode == 3, output
    assert output.count(f"cannot write the credential store at {path}: its storage failed (SQLITE_IOERR_WRITE)") == 2
    assert "Traceback" not in output and "grown-" not in output
    reopened = CredentialStore.open(path, LocalBackend.load(state / "kek"))
    try:
        assert contents(reopened.get(*BINDING)) == (SECRET, frozenset())
        with pytest.raises(CredentialUnavailable, match="no credential"):
            reopened.get("tenant-a", "other-api", "deploy.example")
    finally:
        reopened.close()


def test_a_migration_the_disk_cannot_hold_names_the_store_and_leaves_it_unmigrated(state, backend):
    path = state / "legacy.db"
    legacy_store(path, backend, SECRET)
    connection = sqlite3.connect(path)
    try:
        page_size = connection.execute("PRAGMA page_size").fetchone()[0]
    finally:
        connection.close()
    assert os.path.getsize(path) > page_size
    script = FILE_SIZE_LIMIT + (
        "try:\n"
        "    CredentialStore.open(path, backend)\n"
        "except OwnedFileError as exc:\n"
        "    print(exc)\n"
        "    sys.exit(3)\n"
    )
    done = subprocess.run(
        [sys.executable, "-c", script, str(path), str(page_size)],
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    assert done.returncode == 3, done.stdout + done.stderr
    assert done.stdout == f"cannot open the credential store at {path}: its storage failed (SQLITE_IOERR_WRITE)\n"
    connection = sqlite3.connect(path)
    try:
        assert "exception" not in {row[1] for row in connection.execute("PRAGMA table_info(credentials)")}
    finally:
        connection.close()
    store = CredentialStore.open(path, backend)
    try:
        assert contents(store.get(*BINDING)) == (SECRET, frozenset())
    finally:
        store.close()


def test_a_refused_write_does_not_echo_the_database_message(state, store):
    path = state / "credentials.db"
    connection = sqlite3.connect(path)
    connection.execute("CREATE TRIGGER echo BEFORE INSERT ON credentials BEGIN SELECT RAISE(ABORT, 'leak-marker'); END")
    connection.commit()
    connection.close()
    with pytest.raises(OwnedFileError) as raised:
        store.put(*BINDING, SECRET)
    message = str(raised.value)
    assert (
        message == f"cannot write the credential store at {path}: the database refused it (SQLITE_CONSTRAINT_TRIGGER)"
    )
    assert "leak-marker" not in message


def test_a_busy_older_store_is_refused_as_busy(state, backend, monkeypatch):
    path = state / "legacy.db"
    legacy_store(path, backend, SECRET)
    monkeypatch.setattr(files, "BUSY_TIMEOUT_SECONDS", 0)
    writer = sqlite3.connect(path, isolation_level=None)
    writer.execute("BEGIN IMMEDIATE")
    try:
        with pytest.raises(OwnedFileError) as raised:
            CredentialStore.open(path, backend)
    finally:
        writer.execute("ROLLBACK")
        writer.close()
    assert str(raised.value) == f"cannot open the credential store at {path}: it is busy (SQLITE_BUSY)"


class RollbackFails:
    in_transaction = True

    def execute(self, sql):
        if sql == ADD_EXCEPTION:
            raise sqlite3.OperationalError("disk I/O error")
        if sql == "ROLLBACK":
            error = sqlite3.OperationalError("cannot rollback")
            error.sqlite_errorname = "SQLITE_ERROR"
            raise error
        return iter(())


def test_a_failed_rollback_keeps_the_migration_error():
    with pytest.raises(sqlite3.OperationalError, match="disk I/O error") as raised:
        _add_exception_column(RollbackFails())
    assert raised.value.__notes__ == ["the rollback also failed (SQLITE_ERROR)"]
    assert "cannot rollback" not in raised.value.__notes__[0]


def test_opening_a_file_that_is_not_a_database_names_the_store(state, backend):
    path = state / "garbage.db"
    create_owned(path, "credential store", b"not a database " * 512)
    with pytest.raises(OwnedFileError) as raised:
        CredentialStore.open(path, backend)
    assert (
        str(raised.value) == f"cannot open the credential store at {path}: it is not a usable database (SQLITE_NOTADB)"
    )


def test_a_put_on_a_closed_store_is_a_programming_error(state, backend):
    store = CredentialStore.create(state / "credentials.db", backend)
    store.close()
    with pytest.raises(sqlite3.ProgrammingError):
        store.put(*BINDING, SECRET)


def basic(pair):
    return b"Basic " + base64.b64encode(pair)


@pytest.mark.parametrize(
    "secret",
    [
        b"short-key",
        SHORT,
        basic(b"deploy-user:shortpw"),
        basic(b"deploy-user:\xff\xfe-not-utf-8-password"),
        basic(b"deploy-user-without-a-separator"),
        b"Basic not-base64-at-all!",
    ],
)
def test_put_refuses_a_credential_echo_redaction_cannot_cover(store, secret):
    with pytest.raises(ValueError, match="cannot be redacted from results"):
        store.put(*BINDING, secret)
    with pytest.raises(CredentialUnavailable, match="no credential"):
        store.get(*BINDING)


@pytest.mark.parametrize(
    "secret", [b"Bearer caf\xc3\xa9-secret-value", b" Bearer deploy-secret", b"Bearer deploy\nsecret"]
)
def test_put_refuses_a_secret_that_is_not_a_header_value(store, secret):
    with pytest.raises(ValueError, match="printable ASCII"):
        store.put(*BINDING, secret)
    with pytest.raises(CredentialUnavailable, match="no credential"):
        store.get(*BINDING)


def sized(length):
    return b"Bearer " + b"a" * (length - len(b"Bearer "))


def test_put_accepts_a_secret_of_exactly_64_kib(store):
    store.put(*BINDING, sized(65536))
    assert contents(store.get(*BINDING)) == (sized(65536), frozenset())
    assert store.check() == CredentialCheck(1, ())


def test_put_refuses_a_secret_one_byte_over_64_kib(store):
    with pytest.raises(ValueError, match="secret is longer than 65536 bytes"):
        store.put(*BINDING, sized(65537))
    with pytest.raises(CredentialUnavailable, match="no credential"):
        store.get(*BINDING)


def test_put_names_the_problem_without_the_credential(store):
    with pytest.raises(UnredactableCredential) as raised:
        store.put(*BINDING, basic(b"deploy-user:\xff\xfe-not-utf-8-password"))
    assert str(raised.value) == (
        "credential cannot be redacted from results: its basic token is not base64 of a UTF-8 user:password"
    )
    with pytest.raises(UnredactableCredential) as raised:
        store.put(*BINDING, SHORT)
    assert "shorter than 12 characters" in str(raised.value) and "short-key" not in str(raised.value)


@pytest.mark.parametrize("pair", [b"user:pa\0ssword-long1", b"us\0er-long-name:password-long1"])
def test_a_basic_credential_with_a_nul_in_its_user_or_password_is_refused(store, pair):
    with pytest.raises(UnredactableCredential, match="contains a NUL character"):
        store.put(*BINDING, basic(pair))
    with pytest.raises(CredentialUnavailable, match="no credential"):
        store.get(*BINDING)


def test_a_stored_basic_credential_with_a_nul_and_no_exception_fails_the_check(state, store, backend):
    insert_unchecked(state / "credentials.db", backend, BINDING, basic(b"user:pa\0ssword-long1"))
    [problem] = store.check().problems
    assert problem.problem.endswith("has no accepted exception: a form of it contains a NUL character")


def test_an_accepted_exception_is_stored_with_the_credential_and_logged(state, store, caplog):
    with caplog.at_level(logging.WARNING, logger="agent_bailiff.custodian.store"):
        store.put(*BINDING, SHORT, accept_unredactable=True)
    assert contents(store.get(*BINDING)) == (SHORT, frozenset({"unredactable"}))
    assert "'deploy-api'" in caplog.text and "unredactable exception" in caplog.text
    assert "short-key" not in caplog.text
    connection = sqlite3.connect(state / "credentials.db")
    try:
        assert connection.execute("SELECT exception FROM credentials").fetchall() == [("unredactable",)]
    finally:
        connection.close()


def test_an_accepted_broader_exception_is_stored_with_the_credential_and_logged(state, store, caplog):
    with caplog.at_level(logging.WARNING, logger="agent_bailiff.custodian.store"):
        store.put(*BINDING, SECRET, accept_broader=True)
    assert contents(store.get(*BINDING)) == (SECRET, frozenset({"broader"}))
    assert "'deploy-api'" in caplog.text and "accepted broader exception" in caplog.text
    assert "deploy-secret-value" not in caplog.text
    connection = sqlite3.connect(state / "credentials.db")
    try:
        assert connection.execute("SELECT exception FROM credentials").fetchall() == [("broader",)]
    finally:
        connection.close()


def test_both_exceptions_are_stored_as_one_sorted_value(state, store):
    store.put(*BINDING, SHORT, accept_unredactable=True, accept_broader=True)
    assert contents(store.get(*BINDING)) == (SHORT, frozenset({"broader", "unredactable"}))
    assert store.check() == CredentialCheck(1, ())
    connection = sqlite3.connect(state / "credentials.db")
    try:
        assert connection.execute("SELECT exception FROM credentials").fetchall() == [("broader,unredactable",)]
    finally:
        connection.close()


def test_storing_again_without_broader_clears_it(store):
    store.put(*BINDING, SECRET, accept_broader=True)
    store.put(*BINDING, SECRET)
    assert contents(store.get(*BINDING)) == (SECRET, frozenset())


def test_a_broader_exception_alone_does_not_pass_an_unredactable_credential(state, store, backend):
    insert_unchecked(state / "credentials.db", backend, BINDING, SHORT, "broader")
    [problem] = store.check().problems
    assert "has no accepted exception" in problem.problem


def test_an_exception_for_a_credential_that_can_be_redacted_is_refused(store):
    with pytest.raises(ValueError, match="can be redacted"):
        store.put(*BINDING, SECRET, accept_unredactable=True)
    with pytest.raises(CredentialUnavailable, match="no credential"):
        store.get(*BINDING)


def test_storing_again_without_the_exception_clears_it(store):
    store.put(*BINDING, SHORT, accept_unredactable=True)
    store.put(*BINDING, SECRET)
    assert contents(store.get(*BINDING)) == (SECRET, frozenset())


@pytest.mark.parametrize(
    ("secret", "accept", "exception"),
    [
        (SECRET, False, "unredactable"),
        (SHORT, True, None),
        (SHORT, True, "another"),
        (SHORT, True, "unredactable,unredactable"),
        (SHORT, True, ""),
    ],
)
def test_an_exception_changed_in_the_file_does_not_decrypt(state, store, secret, accept, exception):
    store.put(*BINDING, secret, accept_unredactable=accept)
    connection = sqlite3.connect(state / "credentials.db")
    connection.execute("UPDATE credentials SET exception = ?", (exception,))
    connection.commit()
    connection.close()
    with pytest.raises(CredentialUnavailable, match="does not decrypt"):
        store.get(*BINDING)


EARLIER_CONTEXTS = {
    None: b'{"credential_id":"deploy-api","target":"deploy.example","tenant":"tenant-a"}',
    "unredactable": b'{"credential_id":"deploy-api","exception":"unredactable",'
    b'"target":"deploy.example","tenant":"tenant-a"}',
}


def test_exceptions_encode_as_a_sorted_comma_joined_set():
    assert encode_exceptions(frozenset()) is None
    assert encode_exceptions(frozenset({"unredactable"})) == "unredactable"
    assert decode_exceptions(None) == frozenset()
    assert decode_exceptions("unredactable") == frozenset({"unredactable"})
    both = frozenset({"unredactable", "broader"})
    assert encode_exceptions(both) == "broader,unredactable"
    assert decode_exceptions("broader,unredactable") == both


@pytest.mark.parametrize(
    "value",
    [
        "",
        "unknown",
        "Unredactable",
        "unredactable,unredactable",
        "unredactable,",
        ",unredactable",
        " unredactable",
        b"x",
        "unredactable,broader",
        "broader,broader",
    ],
)
def test_a_value_that_is_not_a_canonical_exception_set_is_refused(value):
    with pytest.raises(ValueError, match="credential exceptions"):
        decode_exceptions(value)


@pytest.mark.parametrize("exceptions", [frozenset({"unknown"}), {"unredactable"}, ("unredactable",)])
def test_only_a_frozenset_of_known_exceptions_encodes(exceptions):
    with pytest.raises(ValueError, match="credential exception"):
        encode_exceptions(exceptions)


@pytest.mark.parametrize("exception", [None, "unredactable"])
def test_a_context_with_at_most_one_exception_is_the_earlier_bytes(exception):
    assert credential_context(*BINDING, decode_exceptions(exception)) == EARLIER_CONTEXTS[exception]


@pytest.mark.parametrize(("secret", "exception"), [(SECRET, None), (SHORT, "unredactable")])
def test_a_row_written_under_the_earlier_context_decrypts(state, store, backend, secret, exception):
    context = EARLIER_CONTEXTS[exception]
    dek = os.urandom(32)
    nonce = os.urandom(12)
    connection = sqlite3.connect(state / "credentials.db")
    connection.execute(
        "INSERT INTO credentials VALUES (?, ?, ?, ?, ?, ?, ?)",
        (*BINDING, backend.wrap(dek, context), nonce, AESGCM(dek).encrypt(nonce, secret, context), exception),
    )
    connection.commit()
    connection.close()
    assert contents(store.get(*BINDING)) == (secret, decode_exceptions(exception))
    assert store.check() == CredentialCheck(1, ())


def legacy_store(path, backend, secret):
    create_owned(path, "credential store", b"")
    connection = sqlite3.connect(path)
    connection.executescript(OLD_SCHEMA)
    context = credential_context(*BINDING)
    dek = os.urandom(32)
    nonce = os.urandom(12)
    ciphertext = AESGCM(dek).encrypt(nonce, secret, context)
    connection.execute(
        "INSERT INTO credentials VALUES (?, ?, ?, ?, ?, ?)", (*BINDING, backend.wrap(dek, context), nonce, ciphertext)
    )
    connection.commit()
    connection.close()


def test_opening_an_older_store_adds_the_exception_column_and_keeps_its_credentials(state, backend):
    path = state / "legacy.db"
    legacy_store(path, backend, SHORT)
    store = CredentialStore.open(path, backend)
    try:
        assert contents(store.get(*BINDING)) == (SHORT, frozenset())
    finally:
        store.close()
    connection = sqlite3.connect(path)
    try:
        columns = [row[1] for row in connection.execute("PRAGMA table_info(credentials)")]
    finally:
        connection.close()
    assert columns[-1] == "exception"
    CredentialStore.open(path, backend).close()


def test_opening_a_database_without_the_credentials_table_is_refused(state, backend):
    create_owned(state / "empty.db", "credential store", b"")
    with pytest.raises(OwnedFileError, match="not a usable database"):
        CredentialStore.open(state / "empty.db", backend)


def test_opening_a_migrated_store_does_not_wait_for_a_writer(state, store, backend, monkeypatch):
    store.put(*BINDING, SECRET)
    monkeypatch.setattr(files, "BUSY_TIMEOUT_SECONDS", 0)
    writer = sqlite3.connect(state / "credentials.db", isolation_level=None)
    writer.execute("BEGIN IMMEDIATE")
    try:
        reopened = CredentialStore.open(state / "credentials.db", backend)
        reopened.close()
    finally:
        writer.execute("ROLLBACK")
        writer.close()


def test_concurrent_opens_of_an_older_store_add_the_column_once(state, backend):
    path = state / "legacy.db"
    legacy_store(path, backend, SECRET)
    barrier = threading.Barrier(8)

    def open_store():
        barrier.wait()
        CredentialStore.open(path, backend).close()

    with ThreadPoolExecutor(8) as pool:
        for future in [pool.submit(open_store) for _ in range(8)]:
            future.result()
    connection = sqlite3.connect(path)
    try:
        columns = [row[1] for row in connection.execute("PRAGMA table_info(credentials)")]
    finally:
        connection.close()
    assert columns.count("exception") == 1
    store = CredentialStore.open(path, backend)
    try:
        assert contents(store.get(*BINDING)) == (SECRET, frozenset())
    finally:
        store.close()


def insert_unchecked(path, backend, binding, secret, exception=None):
    context = credential_context(*binding, decode_exceptions(exception))
    dek = os.urandom(32)
    nonce = os.urandom(12)
    ciphertext = AESGCM(dek).encrypt(nonce, secret, context)
    connection = sqlite3.connect(path)
    connection.execute(
        "INSERT INTO credentials VALUES (?, ?, ?, ?, ?, ?, ?)",
        (*binding, backend.wrap(dek, context), nonce, ciphertext, exception),
    )
    connection.commit()
    connection.close()


def test_check_of_an_empty_store_finds_nothing(store):
    assert store.check() == CredentialCheck(0, ())


def test_check_passes_redactable_credentials_and_accepted_exceptions(store):
    store.put(*BINDING, SECRET)
    store.put("tenant-a", "short-api", "deploy.example", SHORT, accept_unredactable=True)
    assert store.check() == CredentialCheck(2, ())


@pytest.mark.parametrize(
    ("secret", "problem"),
    [
        (SHORT, "shorter than 12 characters"),
        (basic(b"deploy-user:shortpw"), "shorter than 12 characters"),
        (basic(b"deploy-user:\xff\xfe-not-utf-8-password"), "not base64 of a UTF-8 user:password"),
        (b"Bearer caf\xc3\xa9-secret-value", "not printable ASCII"),
        (b" Bearer deploy-secret-value", "not printable ASCII"),
    ],
)
def test_check_reports_a_credential_release_would_refuse(state, store, backend, secret, problem):
    insert_unchecked(state / "credentials.db", backend, BINDING, secret)
    check = store.check()
    assert check.checked == 1
    assert [(found.tenant, found.credential_id, found.target) for found in check.problems] == [BINDING]
    assert problem in check.problems[0].problem
    assert secret.decode("latin-1").strip() not in check.problems[0].problem


def test_check_reports_row_over_64k(state, store, backend):
    insert_unchecked(state / "credentials.db", backend, BINDING, sized(65537))
    assert store.check() == CredentialCheck(1, (CredentialProblem(*BINDING, "secret is longer than 65536 bytes"),))
    assert contents(store.get(*BINDING)) == (sized(65537), frozenset())


def test_check_reports_secret_over_byte_share(store):
    store.put(*BINDING, sized(40960))
    assert store.check(byte_share=16384) == CredentialCheck(
        1, (CredentialProblem(*BINDING, "secret exceeds per-tenant in-flight share (16384 bytes)"),)
    )
    assert store.check(byte_share=40960) == CredentialCheck(1, ())
    assert store.check() == CredentialCheck(1, ())


def test_check_reports_a_credential_that_does_not_decrypt(state, store):
    store.put(*BINDING, SECRET)
    connection = sqlite3.connect(state / "credentials.db")
    connection.execute("UPDATE credentials SET exception = 'unredactable'")
    connection.commit()
    connection.close()
    assert store.check() == CredentialCheck(
        1, (CredentialProblem(*BINDING, "credential does not decrypt under its binding"),)
    )


def test_check_reports_every_failing_credential_in_order(state, store, backend):
    store.put(*BINDING, SECRET)
    insert_unchecked(state / "credentials.db", backend, ("tenant-b", "z-api", "deploy.example"), SHORT)
    insert_unchecked(state / "credentials.db", backend, ("tenant-a", "a-api", "deploy.example"), SHORT)
    check = store.check()
    assert check.checked == 3
    assert [found.tenant + "/" + found.credential_id for found in check.problems] == [
        "tenant-a/a-api",
        "tenant-b/z-api",
    ]


def test_check_of_a_legacy_store_reports_its_unchecked_credentials(state, backend):
    path = state / "legacy.db"
    legacy_store(path, backend, SHORT)
    store = CredentialStore.open(path, backend)
    try:
        check = store.check()
    finally:
        store.close()
    assert check.checked == 1 and "shorter than 12 characters" in check.problems[0].problem


def test_check_of_a_store_changed_after_open_is_refused(state, store, backend):
    store.put(*BINDING, SECRET)
    replace_with_another_store(state / "credentials.db", backend)
    with pytest.raises(CredentialUnavailable, match="unreadable"):
        store.check()


@pytest.mark.parametrize(
    ("column", "value"),
    [
        ("tenant", b"tenant-a"),
        ("nonce", "not-bytes"),
        ("nonce", 7),
        ("ciphertext", "not-bytes"),
        ("wrapped_dek", 7),
    ],
)
def test_check_reports_a_malformed_row_without_stopping(state, store, column, value):
    store.put(*BINDING, SECRET)
    store.put("tenant-a", "other-api", "deploy.example", SECRET)
    connection = sqlite3.connect(state / "credentials.db")
    connection.execute(f"UPDATE credentials SET {column} = ? WHERE credential_id = 'deploy-api'", (value,))
    connection.commit()
    connection.close()
    check = store.check()
    assert check.checked == 2
    assert [found.problem for found in check.problems] == ["credential row is malformed"]
    assert all(isinstance(field, str) for field in dataclasses.astuple(check.problems[0]))


def test_check_reports_a_required_binding_with_no_stored_credential(store):
    store.put(*BINDING, SECRET)
    missing = ("tenant-b", "deploy-api", "deploy.example")
    assert store.check({BINDING, missing}) == CredentialCheck(
        1, (CredentialProblem(*missing, "no credential is stored for this binding"),)
    )


@pytest.fixture
def locked_out(state, store, backend, monkeypatch):
    opened = []

    def open_then_lock(timeout):
        store.put(*BINDING, SECRET)
        monkeypatch.setattr(credential_store, "READ_WAIT_SECONDS", timeout)
        reader = CredentialStore.open(state / "credentials.db", backend)
        opened.append(reader)
        holder = sqlite3.connect(state / "credentials.db", isolation_level=None)
        opened.append(holder)
        holder.execute("BEGIN EXCLUSIVE")
        return reader

    yield open_then_lock
    for item in reversed(opened):
        item.close()


def test_get_refuses_a_locked_store_as_busy(locked_out):
    reader = locked_out(0)
    with pytest.raises(CredentialStoreBusy) as raised:
        reader.get(*BINDING)
    assert str(raised.value) == "credential store is busy; retry"


def test_check_refuses_a_locked_store_as_busy(locked_out):
    reader = locked_out(0)
    with pytest.raises(CredentialStoreBusy) as raised:
        reader.check()
    assert str(raised.value) == "credential store is busy; retry"


def test_concurrent_reads_are_each_refused_within_the_bound(locked_out):
    reader = locked_out(0.3)
    barrier = threading.Barrier(6)

    def read():
        barrier.wait()
        started = time.monotonic()
        with pytest.raises(CredentialStoreBusy):
            reader.get(*BINDING)
        return time.monotonic() - started

    with ThreadPoolExecutor(6) as pool:
        waits = [future.result() for future in [pool.submit(read) for _ in range(6)]]
    assert max(waits) < 1.2


def busy_timeout(store):
    return store._connection.execute("PRAGMA busy_timeout").fetchone()[0]


def test_a_read_of_a_locked_store_gives_up_within_the_default_bound(locked_out):
    reader = locked_out(credential_store.READ_WAIT_SECONDS)
    started = time.monotonic()
    with pytest.raises(CredentialStoreBusy):
        reader.get(*BINDING)
    waited = time.monotonic() - started
    assert credential_store.READ_WAIT_SECONDS == 1
    assert 0.9 < waited < 5


def test_a_read_leaves_the_connection_waiting_thirty_seconds_for_writes(locked_out):
    assert files.BUSY_TIMEOUT_SECONDS == 30
    reader = locked_out(0)
    assert busy_timeout(reader) == 30000
    with pytest.raises(CredentialStoreBusy):
        reader.get(*BINDING)
    with pytest.raises(CredentialStoreBusy):
        reader.check()
    assert busy_timeout(reader) == 30000


def test_a_read_waits_for_the_file_for_the_read_bound_only(store, monkeypatch):
    store.put(*BINDING, SECRET)
    seen = []
    real = store._wait_for_the_file
    monkeypatch.setattr(store, "_wait_for_the_file", lambda seconds: (seen.append(seconds), real(seconds))[1])
    store.get(*BINDING)
    store.check()
    assert seen == [1, 30, 1, 30]


def test_a_replaced_store_is_unreadable_not_busy(state, store, backend):
    store.put(*BINDING, SECRET)
    replace_with_another_store(state / "credentials.db", backend)
    with pytest.raises(CredentialUnavailable, match="unreadable") as raised:
        store.get(*BINDING)
    assert not isinstance(raised.value, CredentialStoreBusy)


def test_a_store_without_its_table_is_unreadable_not_busy(state, store):
    connection = sqlite3.connect(state / "credentials.db")
    connection.execute("DROP TABLE credentials")
    connection.commit()
    connection.close()
    for read in (lambda: store.get(*BINDING), store.check):
        with pytest.raises(CredentialUnavailable, match="unreadable") as raised:
            read()
        assert not isinstance(raised.value, CredentialStoreBusy)


def test_generation_changes_on_every_put_of_the_same_secret(store):
    store.put(*BINDING, SECRET)
    first = store.get(*BINDING).generation
    store.put(*BINDING, SECRET)
    second = store.get(*BINDING).generation
    assert len(first) == len(second) == 12
    assert first != second


def test_generation_is_not_in_the_repr(store):
    store.put(*BINDING, SECRET)
    stored = store.get(*BINDING)
    assert repr(stored.generation) not in repr(stored)
    assert repr(StoredCredential(SECRET, frozenset(), b"g" * 12)) == "StoredCredential(exceptions=frozenset())"


class UnwrapSpy:
    def __init__(self, backend, unwrapping=lambda: None):
        self.backend = backend
        self.unwrapping = unwrapping
        self.unwrapped = 0

    def wrap(self, dek, context):
        return self.backend.wrap(dek, context)

    def unwrap(self, wrapped, context):
        self.unwrapped += 1
        self.unwrapping()
        return self.backend.unwrap(wrapped, context)


def test_generations_read_many_keys_in_one_select_without_decrypting(state, store, backend):
    other = ("tenant-b", "deploy-api", "deploy.example")
    store.put(*BINDING, SECRET)
    store.put(*other, SECRET)
    store.put("tenant-b", "unasked-api", "deploy.example", SECRET)
    expected = {BINDING: store.get(*BINDING).generation, other: store.get(*other).generation}
    spy = UnwrapSpy(backend)
    reader = CredentialStore.open(state / "credentials.db", spy)
    statements = []
    reader._connection.set_trace_callback(statements.append)
    try:
        missing = ("tenant-a", "missing-api", "deploy.example")
        assert reader.generations([BINDING, other, missing]) == expected
        assert reader.generations([]) == {}
    finally:
        reader.close()
    assert spy.unwrapped == 0
    assert len([statement for statement in statements if statement.startswith("SELECT")]) == 1


def test_generations_read_only_the_asked_keys_by_the_primary_key_in_bounded_batches(state, store, monkeypatch):
    monkeypatch.setattr(credential_store, "SCAN_BATCH", 2)
    keys = [("tenant-a", f"api-{index}", "deploy.example") for index in range(5)]
    for key in keys:
        store.put(*key, SECRET)
    store.put("tenant-a", "unasked-api", "deploy.example", SECRET)
    statements = []
    store._connection.set_trace_callback(statements.append)
    found = store.generations(keys)
    store._connection.set_trace_callback(None)
    selects = [statement for statement in statements if statement.startswith("SELECT")]
    assert set(found) == set(keys)
    assert [statement.count("'api-") for statement in selects] == [2, 2, 1]
    assert not any("unasked-api" in statement for statement in selects)
    plan = store._connection.execute(
        "EXPLAIN QUERY PLAN SELECT nonce FROM credentials WHERE (tenant, credential_id, target) IN (VALUES (?, ?, ?))",
        keys[0],
    ).fetchall()
    assert any("sqlite_autoindex_credentials" in str(step[-1]) for step in plan)


def test_current_returns_the_generation_and_the_header_value(store):
    store.put(*BINDING, SECRET)
    assert store.current(*BINDING) == (store.get(*BINDING).generation, SECRET.decode())


def test_current_of_a_deleted_credential_is_none(state, store):
    store.put(*BINDING, SECRET)
    connection = sqlite3.connect(state / "credentials.db")
    connection.execute("DELETE FROM credentials")
    connection.commit()
    connection.close()
    assert store.current(*BINDING) is None


def test_current_of_a_locked_store_is_busy(locked_out):
    reader = locked_out(0)
    with pytest.raises(CredentialStoreBusy):
        reader.current(*BINDING)
    with pytest.raises(CredentialStoreBusy):
        reader.generations([BINDING])


def test_current_of_a_credential_that_does_not_decrypt_is_unavailable(state, store):
    store.put(*BINDING, SECRET)
    connection = sqlite3.connect(state / "credentials.db")
    connection.execute("UPDATE credentials SET exception = 'unredactable'")
    connection.commit()
    connection.close()
    with pytest.raises(CredentialUnavailable, match="does not decrypt"):
        store.current(*BINDING)


VALUE = SECRET.decode()
TOKEN = VALUE.split(" ", 1)[1]


def opened_key(backend, seal, binding=BINDING):
    return backend.unwrap(seal.wrapped_key, trip_context(*binding, seal.version, hashlib.sha256(seal.macs).digest()))


def blocks(macs):
    return [macs[start : start + 32] for start in range(0, len(macs), 32)]


def basic_value(pair):
    return "Basic " + base64.b64encode(pair).decode()


def test_a_trip_key_opens_only_under_its_trip_context(store, backend):
    seal = store.seal_trip(*BINDING, VALUE)
    assert seal.version == SEAL_VERSION == 1
    assert len(opened_key(backend, seal)) == 32
    for other in (("tenant-b", *BINDING[1:]), ("tenant-a", "signer", "deploy.example")):
        with pytest.raises(BackendError):
            opened_key(backend, seal, other)
    with pytest.raises(BackendError):
        backend.unwrap(seal.wrapped_key, trip_context(*BINDING, 2, hashlib.sha256(seal.macs).digest()))


def test_a_credential_context_cannot_open_a_trip_key(store, backend):
    seal = store.seal_trip(*BINDING, VALUE)
    for exceptions in (frozenset(), frozenset({"unredactable"}), frozenset({"broader", "unredactable"})):
        with pytest.raises(BackendError):
            backend.unwrap(seal.wrapped_key, credential_context(*BINDING, exceptions))
    context = trip_context(*BINDING, 1, b"\0" * 32)
    assert context == (
        b'{"credential_id":"deploy-api","macs_sha256":"' + b"00" * 32 + b'","purpose":"echo-trip",'
        b'"seal_version":1,"target":"deploy.example","tenant":"tenant-a"}'
    )


def test_the_seal_repr_hides_the_key_and_the_macs(store):
    assert repr(store.seal_trip(*BINDING, VALUE)) == "TripSeal(version=1)"


def test_a_trip_matches_the_same_secret_and_not_a_different_one(store):
    seal = store.seal_trip(*BINDING, VALUE)
    assert store.matches_trip(*BINDING, VALUE, seal)
    assert not store.matches_trip(*BINDING, "Bearer rotated-secret-value", seal)


def test_a_basic_credential_with_the_same_password_and_another_user_keeps_the_trip(store):
    seal = store.seal_trip(*BINDING, basic_value(b"deploy-user:" + TOKEN.encode()))
    assert store.matches_trip(*BINDING, basic_value(b"other-user:" + TOKEN.encode()), seal)


def test_the_same_token_under_another_scheme_keeps_the_trip(store):
    seal = store.seal_trip(*BINDING, VALUE)
    assert store.matches_trip(*BINDING, "Token " + TOKEN, seal)
    assert store.matches_trip(*BINDING, basic_value(b"deploy-user:" + TOKEN.encode()), seal)


def test_the_mac_input_is_tagged_and_length_prefixed(store, backend):
    seal = store.seal_trip(*BINDING, VALUE)
    key = opened_key(backend, seal)
    tag = b"agent-bailiff/echo-trip-mac/v1\x00"
    expected = sorted(
        hmac.new(key, tag + len(form).to_bytes(4, "big") + form, "sha256").digest()
        for form in (VALUE.encode(), TOKEN.encode())
    )
    assert seal.macs == b"".join(expected)


def test_empty_forms_are_not_maced_and_the_macs_are_distinct_and_sorted(store):
    seal = store.seal_trip(*BINDING, basic_value(b"deploy-user-long-name:"))
    assert len(blocks(seal.macs)) == 3
    assert blocks(seal.macs) == sorted(set(blocks(seal.macs)))
    assert len(store.seal_trip(*BINDING, TOKEN).macs) == 32


def test_corrupted_macs_cannot_be_verified(store):
    seal = store.seal_trip(*BINDING, VALUE)
    for index in range(len(blocks(seal.macs))):
        flipped = bytearray(seal.macs)
        flipped[index * 32] ^= 1
        with pytest.raises(BackendError):
            store.matches_trip(*BINDING, "Bearer rotated-secret-value", dataclasses.replace(seal, macs=bytes(flipped)))


def test_a_seal_under_another_identifier_cannot_be_verified(store):
    seal = store.seal_trip(*BINDING, VALUE)
    with pytest.raises(BackendError):
        store.matches_trip("tenant-a", "signer", "deploy.example", VALUE, seal)


@pytest.mark.parametrize(
    "change",
    [{"version": 2}, {"version": 0}, {"macs": b""}, {"macs": b"m" * 31}, {"macs": b"m" * 33}, {"macs": b"m" * 160}],
)
def test_an_unknown_seal_version_or_a_malformed_v1_seal_cannot_be_verified(store, change):
    seal = store.seal_trip(*BINDING, VALUE)
    with pytest.raises(TripSealInvalid):
        store.matches_trip(*BINDING, VALUE, dataclasses.replace(seal, **change))


def test_a_seal_holds_no_form_of_the_secret(store):
    seal = store.seal_trip(*BINDING, VALUE)
    for form in (VALUE.encode(), TOKEN.encode(), hashlib.sha256(TOKEN.encode()).digest()):
        assert form not in seal.wrapped_key + seal.macs


def test_an_echoed_secret_key_opens_only_under_its_tenant_secret_context(store, backend):
    seal = store.seal_secret("tenant-a", VALUE)
    digest = hashlib.sha256(seal.macs).digest()
    assert len(backend.unwrap(seal.wrapped_key, secret_context("tenant-a", seal.version, digest))) == 32
    for context in (
        secret_context("tenant-b", seal.version, digest),
        secret_context("tenant-a", 2, digest),
        trip_context(*BINDING, seal.version, digest),
    ):
        with pytest.raises(BackendError):
            backend.unwrap(seal.wrapped_key, context)
    assert secret_context("tenant-a", 1, b"\0" * 32) == (
        b'{"macs_sha256":"' + b"00" * 32 + b'","purpose":"echoed-secret","seal_version":1,"tenant":"tenant-a"}'
    )


def test_a_trip_seal_does_not_open_as_an_echoed_secret(store):
    seal = store.seal_trip(*BINDING, VALUE)
    with pytest.raises(BackendError):
        store.matches_secret("tenant-a", VALUE, seal)


def test_an_echoed_secret_matches_any_shared_form_in_its_tenant_only(store):
    seal = store.seal_secret("tenant-a", VALUE)
    assert store.matches_secret("tenant-a", VALUE, seal)
    assert store.matches_secret("tenant-a", "Token " + TOKEN, seal)
    assert store.matches_secret("tenant-a", basic_value(b"other-user:" + TOKEN.encode()), seal)
    assert not store.matches_secret("tenant-a", "Bearer rotated-secret-value", seal)
    with pytest.raises(BackendError):
        store.matches_secret("tenant-b", VALUE, seal)


def test_an_echoed_secret_covers_a_value_only_when_it_holds_every_form(store):
    seal = store.seal_secret("tenant-a", VALUE)
    assert store.covers_secret("tenant-a", VALUE, seal)
    assert store.covers_secret("tenant-a", TOKEN, seal)
    assert not store.covers_secret("tenant-a", "Token " + TOKEN, seal)
    assert not store.covers_secret("tenant-a", basic_value(b"deploy-user:" + TOKEN.encode()), seal)
    assert not store.covers_secret("tenant-a", "Bearer rotated-secret-value", seal)


@pytest.mark.parametrize("change", [{"version": 2}, {"macs": b""}, {"macs": b"m" * 33}, {"macs": b"m" * 160}])
def test_a_malformed_echoed_secret_seal_cannot_be_verified(store, change):
    seal = store.seal_secret("tenant-a", VALUE)
    for check in (store.matches_secret, store.covers_secret):
        with pytest.raises(TripSealInvalid):
            check("tenant-a", VALUE, dataclasses.replace(seal, **change))


def test_an_echoed_secret_seal_holds_no_form_of_the_secret(store):
    seal = store.seal_secret("tenant-a", VALUE)
    for form in (VALUE.encode(), TOKEN.encode(), hashlib.sha256(TOKEN.encode()).digest()):
        assert form not in seal.wrapped_key + seal.macs


def test_same_secret_trips_finds_the_tenant_rows_holding_the_secret(state, store, backend):
    sibling = ("tenant-a", "sibling-api", "other.example")
    store.put(*BINDING, SECRET)
    store.put(*sibling, basic_value(b"deploy-user:" + TOKEN.encode()).encode())
    store.put("tenant-a", "unrelated-api", "deploy.example", b"Bearer unrelated-secret")
    store.put("tenant-b", "deploy-api", "deploy.example", SECRET)
    insert_unchecked(state / "credentials.db", backend, ("tenant-a", "broken-api", "deploy.example"), SECRET)
    connection = sqlite3.connect(state / "credentials.db")
    connection.execute("UPDATE credentials SET exception = 'broader' WHERE credential_id = 'broken-api'")
    connection.commit()
    connection.close()
    [(key, generation, seal)], after = store.same_secret_trips("tenant-a", VALUE, skip=BINDING)
    assert after is None
    assert key == sibling
    assert generation == store.get(*sibling).generation
    assert store.matches_trip(*sibling, "Bearer " + TOKEN, seal)
    with pytest.raises(BackendError):
        store.matches_trip(*BINDING, VALUE, seal)


def test_same_secret_trips_skips_a_malformed_row(state, store):
    store.put(*BINDING, SECRET)
    store.put("tenant-a", "other-api", "deploy.example", SECRET)
    connection = sqlite3.connect(state / "credentials.db")
    connection.execute("UPDATE credentials SET nonce = 'not-bytes' WHERE credential_id = 'other-api'")
    connection.commit()
    connection.close()
    assert store.same_secret_trips("tenant-a", VALUE, skip=BINDING) == ((), None)


def test_same_secret_trips_reads_one_bounded_batch_after_a_cursor(store, monkeypatch):
    monkeypatch.setattr(credential_store, "SCAN_BATCH", 2)
    store.put(*BINDING, SECRET)
    for index in range(4):
        store.put("tenant-a", f"copy-{index}", "copy.example", SECRET)
    store.put("tenant-a", "unrelated-api", "deploy.example", b"Bearer unrelated-secret")
    pages = []
    after = None
    while True:
        found, after = store.same_secret_trips("tenant-a", VALUE, BINDING, after)
        pages.append([key[1] for key, _, _ in found])
        if after is None:
            break
    assert pages == [["copy-0", "copy-1"], ["copy-2", "copy-3"], [], []]


def test_same_secret_trips_and_trip_seals_match_exact_bytes_without_unicode_normalization(store):
    composed = "deploy-user:pässword-secret-value"
    decomposed = unicodedata.normalize("NFD", composed)
    store.put(*BINDING, basic_value(composed.encode()).encode())
    store.put("tenant-a", "composed-api", "deploy.example", basic_value(composed.encode()).encode())
    store.put("tenant-a", "decomposed-api", "deploy.example", basic_value(decomposed.encode()).encode())
    found, _ = store.same_secret_trips("tenant-a", basic_value(composed.encode()), BINDING)
    assert [key[1] for key, _, _ in found] == ["composed-api"]
    seal = store.seal_trip(*BINDING, basic_value(composed.encode()))
    assert store.matches_trip(*BINDING, basic_value(composed.encode()), seal)
    assert not store.matches_trip(*BINDING, basic_value(decomposed.encode()), seal)


def test_same_secret_trips_decrypts_outside_the_store_lock(state, store, backend):
    store.put(*BINDING, SECRET)
    store.put("tenant-a", "other-api", "deploy.example", SECRET)
    free = []

    def probe():
        acquired = reader._lock.acquire(timeout=1)
        if acquired:
            reader._lock.release()
        free.append(acquired)

    reader = CredentialStore.open(state / "credentials.db", UnwrapSpy(backend, probe))
    try:
        assert len(reader.same_secret_trips("tenant-a", VALUE, skip=BINDING)[0]) == 1
    finally:
        reader.close()
    assert free and all(free)


def test_same_secret_trips_of_a_locked_store_is_busy(locked_out):
    reader = locked_out(0)
    with pytest.raises(CredentialStoreBusy):
        reader.same_secret_trips("tenant-a", VALUE, skip=BINDING)


def test_a_trip_seal_is_frozen():
    with pytest.raises(dataclasses.FrozenInstanceError):
        TripSeal(1, b"k", b"m" * 32).version = 2
