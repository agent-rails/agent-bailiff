from __future__ import annotations

import asyncio
import hashlib
import logging
import os
import stat
import time
from collections.abc import Callable, Iterable, Iterator, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, BinaryIO, Protocol

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from agent_bailiff.docket.entry import ENTRY_TYP, Head, Record, WriterPin, decode_record
from agent_bailiff.docket.grant import GRANT_TYP
from agent_bailiff.docket.manifest import (
    Manifest,
    ManifestInvalid,
    SegmentEntry,
    manifest_path,
    read_manifest,
    segment_path,
    unknown_segment_files,
    write_manifest,
)
from agent_bailiff.docket.peer import PeerCredentialsUnavailable, peer_uid
from agent_bailiff.docket.private_dir import open_private_dir
from agent_bailiff.docket.protocol import LENGTH, MAX_FRAME_BYTES, OP_APPEND, OP_HEAD, encode_response
from agent_bailiff.docket.receipt import ReceiptDir, ReceiptInvalid
from agent_bailiff.docket.retention import Retention, removable
from agent_bailiff.docket.snapshot import (
    Anchor,
    Snapshot,
    SnapshotInvalid,
    SnapshotLegacy,
    read_snapshot,
    snapshot_path,
    write_snapshot,
)
from agent_bailiff.docket.socket_dir import (
    SOCKET_MODE,
    open_lock_file,
    prepare_socket_dir,
    remove_stale_socket,
    try_lock,
    unlink_if_same,
)
from agent_bailiff.docket.state_file import DirectorySyncFailed
from agent_bailiff.signing import MAX_TOKEN_CHARS, Refused

DOCKET_MODE = 0o600
READER_DOCKET_MODE = 0o640
DEFAULT_FRAME_TIMEOUT = 5.0
DEFAULT_IDLE_TIMEOUT = 5.0
DEFAULT_MAX_LIFETIME = 60.0
DEFAULT_MAX_CONNECTIONS = 16
DEFAULT_SNAPSHOT_EVERY = 10_000
DEFAULT_FREE_SPACE_FLOOR = 256 << 20
MIN_FREE_SPACE_FLOOR = 2 * MAX_FRAME_BYTES
DEFAULT_SEGMENT_BYTES = 256 << 20
MIN_SEGMENT_BYTES = 64 << 20
FLOOR_LOG_INTERVAL = 60.0
CUT_RETRY_INTERVAL = 30.0
REMOVAL_INTERVAL = 60.0
MAX_REMOVALS = 64
PREFIX_READ_BYTES = 1 << 20
SNAPSHOT_MISMATCH = "snapshot_mismatch"
SEGMENT_MISMATCH = "segment_mismatch"

Writers = Mapping[str, Mapping[str, Ed25519PublicKey]]
KidIndex = dict[str, WriterPin]

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class VerifyReport:
    ok: bool
    entries: int
    heads: dict[str, Head] = field(default_factory=dict)
    line: int | None = None
    reason: str = ""
    detail: str = ""
    valid_bytes: int = 0


class DocketLocked(Exception):
    pass


class DocketCorrupt(Exception):
    def __init__(self, report: VerifyReport) -> None:
        where = "" if report.line is None else f" at line {report.line}"
        super().__init__(f"docket fails verification{where}: {report.reason} {report.detail}".strip())
        self.report = report


def build_kid_index(writers: Writers, grant_writers: Iterable[str] = ()) -> KidIndex:
    grants = frozenset(grant_writers)
    unpinned = sorted(grants - writers.keys())
    if unpinned:
        raise ValueError(f"grant writers are not pinned writers: {', '.join(unpinned)}")
    index: KidIndex = {}
    for writer, keys in writers.items():
        if not isinstance(writer, str) or not writer:
            raise ValueError("writer names must be non-empty str")
        for kid, key in keys.items():
            if not isinstance(kid, str) or not kid:
                raise ValueError(f"key ids for writer {writer!r} must be non-empty str")
            if not isinstance(key, Ed25519PublicKey):
                raise TypeError(f"key {kid!r} for writer {writer!r} must be an Ed25519PublicKey")
            if kid in index:
                raise ValueError(f"key id {kid!r} is pinned for more than one writer")
            index[kid] = WriterPin(writer, key, GRANT_TYP if writer in grants else ENTRY_TYP)
    return index


def check_chain(heads: Mapping[str, Head], record: Record) -> Refused | None:
    head = heads.get(record.writer, Head(seq=0, hash=None))
    if record.seq != head.seq + 1:
        return Refused("wrong_seq", f"expected seq {head.seq + 1} for writer {record.writer}, got {record.seq}")
    if record.prev != head.hash:
        return Refused("broken_prev", f"prev does not match the last entry of writer {record.writer}")
    return None


def _verify_chain(fd: int, index: KidIndex, manifest: Manifest) -> tuple[ChainState, VerifyReport]:
    chain = ChainState(segment=manifest.active_segment, entries=manifest.entries)
    with os.fdopen(os.dup(fd), "rb") as docket:
        docket.seek(0)
        verification = Verification(docket, index, heads=manifest.seeds, entries=manifest.entries)
        for verified in verification:
            chain.add(verified.start, verified.record)
    return chain, verification.report


@dataclass(frozen=True)
class VerifiedLine:
    line: int
    record: Record
    start: int
    end: int


class LineSource(Protocol):
    def readline(self, size: int = -1, /) -> bytes: ...

    def read(self, size: int = -1, /) -> bytes: ...


class Verification:
    def __init__(
        self,
        docket: LineSource,
        index: KidIndex,
        *,
        heads: Mapping[str, Head] | None = None,
        entries: int = 0,
        offset: int = 0,
    ) -> None:
        self._docket = docket
        self._index = index
        self._heads = dict(heads or {})
        self._entries = entries
        self._offset = offset
        self._started = False
        self._report: VerifyReport | None = None

    @property
    def report(self) -> VerifyReport:
        if self._report is None:
            raise RuntimeError("the verification has not read the docket to its end")
        return self._report

    def __iter__(self) -> Iterator[VerifiedLine]:
        if self._started:
            raise RuntimeError("a verification can be iterated only once")
        self._started = True
        return self._lines()

    def _lines(self) -> Iterator[VerifiedLine]:
        heads = self._heads
        count = self._entries
        offset = self._offset
        while raw := self._docket.readline(MAX_TOKEN_CHARS + 2):
            line_number = count + 1
            if not raw.endswith(b"\n"):
                if self._docket.read(1):
                    self._report = VerifyReport(
                        False, count, heads, line_number, "malformed", "line exceeds the limit", offset
                    )
                else:
                    self._report = VerifyReport(
                        False, count, heads, line_number, "torn_tail", "last line is incomplete", offset
                    )
                return
            record = _verify_line(raw[:-1], self._index, heads)
            if isinstance(record, Refused):
                self._report = VerifyReport(False, count, heads, line_number, record.reason, record.detail, offset)
                return
            heads[record.writer] = Head(seq=record.seq, hash=record.hash)
            count = line_number
            start = offset
            offset += len(raw)
            yield VerifiedLine(line_number, record, start, offset)
        self._report = VerifyReport(True, count, heads, valid_bytes=offset)


class ChainState:
    def __init__(
        self,
        digest: hashlib._Hash | None = None,
        *,
        segment: int = 1,
        offset: int = 0,
        entries: int = 0,
        anchors: Mapping[str, Anchor] | None = None,
        kids: Iterable[str] = (),
    ) -> None:
        self._digest = hashlib.sha256() if digest is None else digest
        self.segment = segment
        self.offset = offset
        self.entries = entries
        self.anchors = dict(anchors or {})
        self.kids = set(kids)

    @classmethod
    def seeded(cls, digest: hashlib._Hash, snapshot: Snapshot) -> ChainState:
        return cls(
            digest,
            segment=snapshot.segment,
            offset=snapshot.offset,
            entries=snapshot.entries,
            anchors=snapshot.anchors,
            kids=snapshot.kids,
        )

    def add(self, start: int, record: Record) -> None:
        line = f"{record.token}\n".encode("ascii")
        self._digest.update(line)
        self.anchors[record.writer] = Anchor(start, record.seq, record.hash)
        self.kids.add(record.kid)
        self.entries += 1
        self.offset = start + len(line)

    def snapshot(self) -> Snapshot:
        return Snapshot(
            self.segment, self.offset, self.entries, self._digest.hexdigest(), dict(self.anchors), frozenset(self.kids)
        )


def repair(
    docket_path: Path,
    side_path: Path,
    writers: Writers,
    *,
    grant_writers: Iterable[str] = (),
    reader_gid: int | None = None,
) -> VerifyReport:
    index = build_kid_index(writers, grant_writers)
    directory_fd = open_private_dir(docket_path.parent)
    lock_fd: int | None = None
    try:
        lock_fd = _lock_docket(docket_path, directory_fd)
        manifest = _read_manifest(docket_path, directory_fd, reader_gid)
        _reconcile(docket_path, directory_fd, manifest, reader_gid, os.fsync, None)
        fd = os.open(docket_path.name, os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=directory_fd)
        try:
            _check_docket_file(fd, docket_path, reader_gid)
            chain, report = _verify_chain(fd, index, manifest)
            if report.ok:
                return report
            if report.reason != "torn_tail":
                raise DocketCorrupt(report)
            tail = os.pread(fd, os.fstat(fd).st_size - report.valid_bytes, report.valid_bytes)
            _write_side_file(side_path, tail)
            write_snapshot(snapshot_path(docket_path), chain.snapshot(), reader_gid=reader_gid)
            os.ftruncate(fd, report.valid_bytes)
            os.fsync(fd)
            os.fsync(directory_fd)
            repaired = _verify_chain(fd, index, manifest)[1]
            if not repaired.ok:
                raise DocketCorrupt(repaired)
            return repaired
        finally:
            os.close(fd)
    finally:
        if lock_fd is not None:
            os.close(lock_fd)
        os.close(directory_fd)


def _read_manifest(docket_path: Path, directory_fd: int, reader_gid: int | None) -> Manifest:
    try:
        manifest = read_manifest(
            manifest_path(docket_path), uid=os.geteuid(), reader_gid=reader_gid, dir_fd=directory_fd
        )
    except ManifestInvalid as exc:
        raise DocketCorrupt(_segment_mismatch(str(exc))) from None
    return Manifest.new() if manifest is None else manifest


def _reconcile(
    docket_path: Path,
    directory_fd: int,
    manifest: Manifest,
    reader_gid: int | None,
    fsync: Callable[[int], None],
    receipts: ReceiptDir | None,
) -> None:
    name = docket_path.name
    for leftover in (f"{name}.new", f"{manifest_path(docket_path).name}.tmp", f"{snapshot_path(docket_path).name}.tmp"):
        _unlink_if_present(leftover, directory_fd)
    present = set(os.listdir(directory_fd))
    unknown = unknown_segment_files(docket_path, manifest, present)
    if unknown:
        raise DocketCorrupt(_segment_mismatch(f"segment files not in the manifest: {', '.join(unknown)}"))
    if manifest.base is not None and segment_path(docket_path, manifest.base.segment).name in present:
        _finish_removal(
            docket_path, directory_fd, manifest.docket_id, manifest.base.segment, reader_gid, fsync, receipts
        )
    if not manifest.segments:
        return
    *earlier, last = manifest.segments
    for entry in earlier:
        _check_segment(docket_path, directory_fd, entry.segment, entry.size, reader_gid)
    last_name = segment_path(docket_path, last.segment).name
    if last_name in present:
        _check_segment(docket_path, directory_fd, last.segment, last.size, reader_gid)
        return
    if not _sealed_by(docket_path, directory_fd, last.size, last.sha256, reader_gid):
        raise DocketCorrupt(_segment_mismatch(f"segment {last.segment} is missing and the docket is not it"))
    logger.warning("finishing the cut of docket segment %d", last.segment)
    os.rename(name, last_name, src_dir_fd=directory_fd, dst_dir_fd=directory_fd)
    fsync(directory_fd)


def _finish_removal(
    docket_path: Path,
    directory_fd: int,
    docket_id: str,
    segment: int,
    reader_gid: int | None,
    fsync: Callable[[int], None],
    receipts: ReceiptDir | None,
) -> None:
    path = segment_path(docket_path, segment)
    info = os.stat(path.name, dir_fd=directory_fd, follow_symlinks=False)
    _check_docket_stat(info, path, reader_gid)
    try:
        tombstone = None if receipts is None else receipts.read(segment)
    except ReceiptInvalid as exc:
        raise DocketCorrupt(_segment_mismatch(f"segment {segment} left the manifest but its receipt: {exc}")) from None
    if tombstone is None or tombstone.docket_id != docket_id or tombstone.size != info.st_size:
        raise DocketCorrupt(
            _segment_mismatch(f"segment {segment} left the manifest but its file does not match its receipt")
        )
    logger.warning("finishing the removal of docket segment %d", segment)
    os.unlink(path.name, dir_fd=directory_fd)
    fsync(directory_fd)


def _check_segment(docket_path: Path, directory_fd: int, segment: int, size: int, reader_gid: int | None) -> None:
    path = segment_path(docket_path, segment)
    try:
        info = os.stat(path.name, dir_fd=directory_fd, follow_symlinks=False)
    except FileNotFoundError:
        raise DocketCorrupt(_segment_mismatch(f"segment {segment} is missing")) from None
    _check_docket_stat(info, path, reader_gid)
    if info.st_size != size:
        raise DocketCorrupt(_segment_mismatch(f"segment {segment} is {info.st_size} bytes, not {size}"))


def _sealed_by(docket_path: Path, directory_fd: int, size: int, sha256: str, reader_gid: int | None) -> bool:
    try:
        fd = os.open(docket_path.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK, dir_fd=directory_fd)
    except FileNotFoundError:
        return False
    try:
        _check_docket_file(fd, docket_path, reader_gid)
        os.set_blocking(fd, True)
        if os.fstat(fd).st_size != size:
            return False
        return _prefix_digest(fd, size).hexdigest() == sha256
    finally:
        os.close(fd)


def _unlink_if_present(name: str, directory_fd: int) -> None:
    try:
        os.unlink(name, dir_fd=directory_fd)
    except FileNotFoundError:
        pass


def _write_side_file(path: Path, content: bytes) -> None:
    directory_fd = open_private_dir(path.parent)
    try:
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC
        fd = os.open(path.name, flags, DOCKET_MODE, dir_fd=directory_fd)
        with os.fdopen(fd, "wb") as side:
            side.write(content)
            side.flush()
            os.fsync(side.fileno())
        os.fsync(directory_fd)
    finally:
        os.close(directory_fd)


def _verify_line(raw: bytes, index: KidIndex, heads: Mapping[str, Head]) -> Record | Refused:
    try:
        token = raw.decode("ascii")
    except UnicodeDecodeError:
        return Refused("malformed", "line is not ASCII")
    record = decode_record(token, index)
    if isinstance(record, Refused):
        return record
    return check_chain(heads, record) or record


class DocketSink:
    def __init__(
        self,
        docket_path: Path,
        socket_path: Path,
        writers: Writers,
        allowed_uids: Iterable[int],
        *,
        grant_writers: Iterable[str] = (),
        socket_gid: int | None = None,
        reader_gid: int | None = None,
        max_frame_bytes: int = MAX_FRAME_BYTES,
        frame_timeout: float = DEFAULT_FRAME_TIMEOUT,
        idle_timeout: float = DEFAULT_IDLE_TIMEOUT,
        max_lifetime: float = DEFAULT_MAX_LIFETIME,
        max_connections: int = DEFAULT_MAX_CONNECTIONS,
        snapshot_every: int = DEFAULT_SNAPSHOT_EVERY,
        free_space_floor: int = DEFAULT_FREE_SPACE_FLOOR,
        segment_bytes: int = DEFAULT_SEGMENT_BYTES,
        retention: Retention | None = None,
        fsync: Callable[[int], None] = os.fsync,
        statvfs: Callable[[int], os.statvfs_result] = os.fstatvfs,
        clock: Callable[[], float] = time.monotonic,
        wall_clock: Callable[[], float] = time.time,
    ) -> None:
        if type(snapshot_every) is not int or snapshot_every < 1:
            raise ValueError("snapshot_every must be an integer of at least 1")
        if type(free_space_floor) is not int or free_space_floor < MIN_FREE_SPACE_FLOOR:
            raise ValueError(f"free_space_floor must be an integer of at least {MIN_FREE_SPACE_FLOOR}")
        if type(segment_bytes) is not int or segment_bytes < 1:
            raise ValueError("segment_bytes must be an integer of at least 1")
        if retention is not None and reader_gid is None:
            raise ValueError("retention needs a reader_gid for its receipt directory")
        if retention is not None and retention.retained_bytes < 2 * segment_bytes:
            raise ValueError("retained_bytes must be at least twice segment_bytes")
        self._docket_path = docket_path
        self._socket_path = socket_path
        self._writers = writers
        self._index = build_kid_index(writers, grant_writers)
        self._allowed_uids = frozenset(allowed_uids)
        self._socket_gid = os.getegid() if socket_gid is None else socket_gid
        self._reader_gid = reader_gid
        self._max_frame_bytes = max_frame_bytes
        self._frame_timeout = frame_timeout
        self._idle_timeout = idle_timeout
        self._max_lifetime = max_lifetime
        self._max_connections = max_connections
        self._fsync = fsync
        self._statvfs = statvfs
        self._clock = clock
        self._free_space_floor = free_space_floor
        self._segment_bytes = segment_bytes
        self._retention = retention
        self._wall_clock = wall_clock
        self._receipts: ReceiptDir | None = None
        self._removal_timer: asyncio.TimerHandle | None = None
        self._removal: asyncio.Task[None] | None = None
        self._unremoved: int | None = None
        self._removals_stopped = False
        self._cut_pending = False
        self._cut_retry_at: float | None = None
        self._floor_logged_at: float | None = None
        self._snapshot_path = snapshot_path(docket_path)
        self._snapshot_every = snapshot_every
        self._since_snapshot = 0
        self._heads: dict[str, Head] = {}
        self._manifest = Manifest.new()
        self._chain = ChainState()
        self._snapshots_enabled = True
        self._started = False
        self._fd: int | None = None
        self._docket_lock_fd: int | None = None
        self._socket_lock_fd: int | None = None
        self._socket_identity: tuple[int, int] | None = None
        self._server: asyncio.Server | None = None
        self._active = 0
        self._failed = False

    @property
    def heads(self) -> dict[str, Head]:
        return dict(self._heads)

    async def start(self) -> None:
        try:
            await self._start()
        except BaseException:
            await self.close()
            raise

    async def _start(self) -> None:
        directory_fd = open_private_dir(self._docket_path.parent)
        try:
            self._docket_lock_fd = _lock_docket(self._docket_path, directory_fd)
            self._manifest = _read_manifest(self._docket_path, directory_fd, self._reader_gid)
            if self._retention is not None and self._reader_gid is not None:
                self._receipts = ReceiptDir.open(
                    self._retention.receipt_dir, archiver_uid=self._retention.archiver_uid, reader_gid=self._reader_gid
                )
            _reconcile(self._docket_path, directory_fd, self._manifest, self._reader_gid, self._fsync, self._receipts)
        finally:
            os.close(directory_fd)
        self._fd = self._open_docket()
        _check_docket_file(self._fd, self._docket_path, self._reader_gid)
        self._check_capacity(self._fd)
        self._load_heads(self._fd)
        prepare_socket_dir(self._socket_path.parent, self._socket_gid)
        lock_path = self._socket_path.with_name(f"{self._socket_path.name}.lock")
        self._socket_lock_fd = open_lock_file(lock_path)
        _lock(self._socket_lock_fd, lock_path)
        remove_stale_socket(self._socket_path)
        self._server = await asyncio.start_unix_server(self._handle, path=str(self._socket_path), cleanup_socket=False)
        info = os.lstat(self._socket_path)
        self._socket_identity = (info.st_dev, info.st_ino)
        os.chown(self._socket_path, -1, self._socket_gid)
        os.chmod(self._socket_path, SOCKET_MODE)
        self._started = True
        if self._receipts is not None:
            self._start_removal()
            self._arm_removal()

    def _load_heads(self, fd: int) -> None:
        try:
            snapshot = self._read_snapshot()
        except SnapshotLegacy as exc:
            logger.warning("%s; verifying the whole docket and writing a new snapshot", exc)
            snapshot = None
        except SnapshotInvalid as exc:
            raise DocketCorrupt(_mismatch(str(exc))) from None
        if snapshot is not None and snapshot.offset == 0 and snapshot.segment == self._manifest.active_segment + 1:
            logger.warning("snapshot of segment %d is from a cut that did not commit", snapshot.segment)
            snapshot = None
        if snapshot is None:
            self._full_verify(fd)
            self._write_snapshot()
            return
        self._verify_from(fd, snapshot)

    def _read_snapshot(self) -> Snapshot | None:
        directory_fd = open_private_dir(self._snapshot_path.parent)
        try:
            return read_snapshot(
                self._snapshot_path, uid=os.geteuid(), reader_gid=self._reader_gid, dir_fd=directory_fd
            )
        finally:
            os.close(directory_fd)

    def _full_verify(self, fd: int) -> None:
        manifest = self._manifest
        chain = ChainState(segment=manifest.active_segment, entries=manifest.entries)
        with _reader(fd, 0) as docket:
            verification = Verification(docket, self._index, heads=manifest.seeds, entries=manifest.entries)
            self._verify_tail(chain, verification)

    def _verify_from(self, fd: int, snapshot: Snapshot) -> None:
        manifest = self._manifest
        if snapshot.segment != manifest.active_segment:
            raise DocketCorrupt(
                _mismatch(f"segment {snapshot.segment} is not the active segment {manifest.active_segment}")
            )
        if snapshot.entries < manifest.entries or (snapshot.offset == 0 and snapshot.entries != manifest.entries):
            raise DocketCorrupt(_mismatch(f"entries {snapshot.entries} do not follow the {manifest.entries} sealed"))
        seeds = manifest.seeds
        for writer, anchor in snapshot.anchors.items():
            if writer in seeds and anchor.seq <= seeds[writer].seq:
                raise DocketCorrupt(_mismatch(f"anchor of writer {writer} is not after its sealed head"))
        if snapshot.offset > os.fstat(fd).st_size:
            raise DocketCorrupt(_mismatch(f"offset {snapshot.offset} is past the end of the docket"))
        unpinned = sorted(snapshot.kids - self._index.keys())
        if unpinned:
            raise DocketCorrupt(_mismatch(f"key ids seen before the offset are not pinned: {', '.join(unpinned)}"))
        digest = _prefix_digest(fd, snapshot.offset)
        if digest.hexdigest() != snapshot.prefix_sha256:
            raise DocketCorrupt(_mismatch(f"SHA-256 of the {snapshot.offset} bytes before the offset differs"))
        for writer, anchor in snapshot.anchors.items():
            self._check_anchor(fd, writer, anchor, snapshot.offset)
        heads = {**seeds, **{writer: Head(anchor.seq, anchor.hash) for writer, anchor in snapshot.anchors.items()}}
        with _reader(fd, snapshot.offset) as docket:
            verification = Verification(
                docket, self._index, heads=heads, entries=snapshot.entries, offset=snapshot.offset
            )
            self._verify_tail(ChainState.seeded(digest, snapshot), verification)

    def _check_anchor(self, fd: int, writer: str, anchor: Anchor, limit: int) -> None:
        raw = os.pread(fd, MAX_TOKEN_CHARS + 2, anchor.offset)
        end = raw.find(b"\n")
        if end < 0 or anchor.offset + end + 1 > limit:
            raise DocketCorrupt(_mismatch(f"anchor of writer {writer} is not a whole line before the offset"))
        try:
            record = decode_record(raw[:end].decode("ascii"), self._index)
        except UnicodeDecodeError:
            raise DocketCorrupt(_mismatch(f"anchor of writer {writer} is not ASCII")) from None
        if isinstance(record, Refused):
            raise DocketCorrupt(_mismatch(f"anchor of writer {writer}: {record.reason} {record.detail}"))
        if (record.writer, record.seq, record.hash) != (writer, anchor.seq, anchor.hash):
            raise DocketCorrupt(_mismatch(f"anchor of writer {writer} is not its record at seq {anchor.seq}"))

    def _verify_tail(self, chain: ChainState, verification: Verification) -> None:
        for verified in verification:
            chain.add(verified.start, verified.record)
        report = verification.report
        if not report.ok:
            raise DocketCorrupt(report)
        self._heads = dict(report.heads)
        self._chain = chain

    def _write_snapshot(self) -> None:
        if self._failed or self._fd is None or not self._snapshots_enabled:
            return
        try:
            self._fsync(self._fd)
        except OSError:
            logger.exception("docket fsync before the snapshot failed; the old snapshot is kept")
            return
        try:
            write_snapshot(self._snapshot_path, self._chain.snapshot(), reader_gid=self._reader_gid, fsync=self._fsync)
        except OSError:
            logger.exception("docket snapshot write failed; the snapshot on disk is the old or the new one")
        except Exception:
            self._snapshots_enabled = False
            logger.exception("docket snapshot write failed unexpectedly; snapshots are off until restart")

    def _open_docket(self) -> int:
        directory_fd = open_private_dir(self._docket_path.parent)
        try:
            flags = os.O_RDWR | os.O_APPEND | os.O_NOFOLLOW | os.O_CLOEXEC
            try:
                fd = os.open(self._docket_path.name, flags | os.O_CREAT | os.O_EXCL, DOCKET_MODE, dir_fd=directory_fd)
            except FileExistsError:
                fd = os.open(self._docket_path.name, flags, dir_fd=directory_fd)
            else:
                self._share_with_readers(fd)
            try:
                self._fsync(directory_fd)
            except OSError:
                self._failed = True
            return fd
        finally:
            os.close(directory_fd)

    def _share_with_readers(self, fd: int) -> None:
        if self._reader_gid is None:
            return
        try:
            os.fchown(fd, -1, self._reader_gid)
            os.fchmod(fd, READER_DOCKET_MODE)
        except OSError:
            os.close(fd)
            raise

    async def close(self) -> None:
        if self._server is not None:
            self._server.close()
            await self._server.wait_closed()
            self._server = None
        if self._removal_timer is not None:
            self._removal_timer.cancel()
            self._removal_timer = None
        if self._removal is not None:
            await self._removal
            self._removal = None
        if self._receipts is not None:
            self._receipts.close()
            self._receipts = None
        if self._started:
            self._started = False
            self._write_snapshot()
        if self._socket_identity is not None:
            unlink_if_same(self._socket_path, self._socket_identity)
            self._socket_identity = None
        if self._socket_lock_fd is not None:
            os.close(self._socket_lock_fd)
            self._socket_lock_fd = None
        if self._fd is not None:
            os.close(self._fd)
            self._fd = None
        if self._docket_lock_fd is not None:
            os.close(self._docket_lock_fd)
            self._docket_lock_fd = None

    async def _handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            if not await self._admit(writer):
                return
            self._active += 1
            try:
                async with asyncio.timeout(self._max_lifetime):
                    await self._serve(reader, writer)
            except TimeoutError:
                return
            finally:
                self._active -= 1
        finally:
            writer.close()

    async def _admit(self, writer: asyncio.StreamWriter) -> bool:
        try:
            uid = peer_uid(writer.get_extra_info("socket"))
        except (OSError, PeerCredentialsUnavailable):
            return False
        if uid not in self._allowed_uids:
            await self._reply(writer, _refusal("peer_not_allowed"))
            return False
        if self._active >= self._max_connections:
            await self._reply(writer, _refusal("overloaded"))
            return False
        return True

    async def _serve(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        while True:
            try:
                async with asyncio.timeout(self._idle_timeout):
                    header = await reader.readexactly(LENGTH.size)
                async with asyncio.timeout(self._frame_timeout):
                    (length,) = LENGTH.unpack(header)
                    if length > self._max_frame_bytes:
                        await self._reply(writer, _refusal("frame_too_large"))
                        return
                    payload = await reader.readexactly(length)
            except (TimeoutError, asyncio.IncompleteReadError, ConnectionError):
                return
            if not await self._reply(writer, self._dispatch(payload)):
                return

    async def _reply(self, writer: asyncio.StreamWriter, response: dict[str, Any]) -> bool:
        try:
            async with asyncio.timeout(self._frame_timeout):
                writer.write(encode_response(response))
                await writer.drain()
        except (TimeoutError, ConnectionError):
            return False
        return True

    def _dispatch(self, payload: bytes) -> dict[str, Any]:
        operation, body = payload[:1], payload[1:]
        if operation == OP_APPEND:
            return self._append(body)
        if operation == OP_HEAD:
            return self._head(body)
        return _refusal("malformed")

    def _head(self, body: bytes) -> dict[str, Any]:
        try:
            writer = body.decode("utf-8")
        except UnicodeDecodeError:
            return _refusal("malformed")
        if writer not in self._writers:
            return _refusal("unknown_writer")
        head = self._heads.get(writer, Head(seq=0, hash=None))
        return {"ok": True, "seq": head.seq, "hash": head.hash}

    def _append(self, body: bytes) -> dict[str, Any]:
        if self._failed or self._fd is None:
            return _refusal("sink_failed")
        try:
            token = body.decode("ascii")
        except UnicodeDecodeError:
            return _refusal("malformed")
        record = decode_record(token, self._index)
        if isinstance(record, Refused):
            return _refusal(record.reason)
        refusal = check_chain(self._heads, record)
        if refusal is not None:
            return _refusal(refusal.reason)
        line = f"{token}\n".encode("ascii")
        refusal_reason = self._check_floor(self._fd, len(line))
        if refusal_reason is not None:
            return _refusal(refusal_reason)
        self._failed = True
        try:
            if os.write(self._fd, line) != len(line):
                return _refusal("write_failed")
            self._fsync(self._fd)
        except OSError:
            return _refusal("write_failed")
        self._failed = False
        self._heads[record.writer] = Head(seq=record.seq, hash=record.hash)
        self._chain.add(self._chain.offset, record)
        self._count_toward_snapshot()
        self._schedule_cut()
        return {"ok": True, "seq": record.seq, "hash": record.hash}

    def _check_capacity(self, fd: int) -> None:
        usage = self._statvfs(fd)
        capacity = usage.f_blocks * usage.f_frsize
        if capacity <= self._free_space_floor + self._max_frame_bytes:
            raise ValueError(
                f"free_space_floor {self._free_space_floor} leaves no room for a record "
                f"on a file system of {capacity} bytes"
            )

    def _check_floor(self, fd: int, length: int) -> str | None:
        try:
            usage = self._statvfs(fd)
        except OSError as exc:
            self._log_refusal("docket free-space check failed: %s", exc)
            return "space_check_failed"
        free = usage.f_bavail * usage.f_frsize
        if free - length < self._free_space_floor:
            self._log_refusal("docket refusing appends: %d bytes free, floor is %d bytes", free, self._free_space_floor)
            return "docket_full"
        if self._floor_logged_at is not None:
            self._floor_logged_at = None
            logger.warning("docket appends resumed: %d bytes free", free)
        return None

    def _log_refusal(self, message: str, *args: object) -> None:
        now = self._clock()
        if self._floor_logged_at is not None and now - self._floor_logged_at < FLOOR_LOG_INTERVAL:
            return
        self._floor_logged_at = now
        logger.error(message, *args)

    def _count_toward_snapshot(self) -> None:
        self._since_snapshot += 1
        if self._since_snapshot < self._snapshot_every:
            return
        self._since_snapshot = 0
        asyncio.get_running_loop().call_soon(self._write_snapshot)

    def _schedule_cut(self) -> None:
        if self._cut_pending or self._chain.offset < self._segment_bytes:
            return
        if self._cut_retry_at is not None and self._clock() < self._cut_retry_at:
            return
        self._cut_pending = True
        asyncio.get_running_loop().call_soon(self._cut)

    def _cut(self) -> None:
        self._cut_pending = False
        if self._failed or self._fd is None or self._chain.offset < self._segment_bytes:
            return
        sealed = self._chain.snapshot()
        size = os.fstat(self._fd).st_size
        if size != sealed.offset:
            self._failed = True
            logger.error("docket is %d bytes, not the %d the sink wrote; appends stop", size, sealed.offset)
            return
        first_entry = self._manifest.entries + 1
        entry = SegmentEntry(
            sealed.segment,
            sealed.prefix_sha256,
            sealed.offset,
            first_entry,
            sealed.entries - first_entry + 1,
            dict(self._heads),
            sealed.kids,
        )
        self._failed = True
        manifest = self._manifest.sealed(entry)
        following = ChainState(segment=entry.segment + 1, entries=sealed.entries)
        try:
            self._fsync(self._fd)
            write_snapshot(self._snapshot_path, following.snapshot(), reader_gid=self._reader_gid, fsync=self._fsync)
        except (OSError, SnapshotInvalid):
            self._abort_cut(entry.segment)
            return
        try:
            write_manifest(manifest_path(self._docket_path), manifest, reader_gid=self._reader_gid, fsync=self._fsync)
        except DirectorySyncFailed:
            logger.exception("docket cut of segment %d may have committed; appends stop until restart", entry.segment)
            return
        except (OSError, ManifestInvalid):
            self._abort_cut(entry.segment)
            return
        self._manifest = manifest
        try:
            fd = self._replace_active(entry.segment)
        except OSError:
            logger.exception("docket cut of segment %d committed but did not finish; appends stop", entry.segment)
            return
        os.close(self._fd)
        self._fd = fd
        self._chain = following
        self._since_snapshot = 0
        self._failed = False
        self._cut_retry_at = None
        logger.info("docket segment %d sealed at %d bytes", entry.segment, entry.size)
        self._start_removal()

    def _abort_cut(self, segment: int) -> None:
        self._failed = False
        self._cut_retry_at = self._clock() + CUT_RETRY_INTERVAL
        logger.exception(
            "docket cut of segment %d aborted; the first append after %d s retries it", segment, CUT_RETRY_INTERVAL
        )

    def _arm_removal(self) -> None:
        self._removal_timer = asyncio.get_running_loop().call_later(REMOVAL_INTERVAL, self._on_removal_timer)

    def _on_removal_timer(self) -> None:
        self._start_removal()
        self._arm_removal()

    def _start_removal(self) -> None:
        if self._receipts is None or (self._removal is not None and not self._removal.done()):
            return
        self._removal = asyncio.get_running_loop().create_task(self._remove_due())

    async def _remove_due(self) -> None:
        if self._receipts is None or self._retention is None or self._removals_stopped:
            return
        for _ in range(MAX_REMOVALS):
            if not await self._remove_oldest(self._receipts, self._retention):
                break
        self._report_retention(self._retention)

    async def _remove_oldest(self, receipts: ReceiptDir, retention: Retention) -> bool:
        if self._unremoved is not None and not await self._unlink_removed(self._unremoved):
            return False
        oldest = self._manifest.segments[0] if self._manifest.segments else None
        if oldest is None or self._retained_bytes() <= retention.retained_bytes:
            return False
        try:
            receipt = await asyncio.to_thread(receipts.read, oldest.segment)
        except (OSError, ReceiptInvalid) as exc:
            logger.error("receipt for docket segment %d cannot be read (%s); the segment is kept", oldest.segment, exc)
            return False
        if self._failed or self._fd is None:
            return False
        entry = removable(
            self._manifest,
            receipt,
            retained_bytes=self._retained_bytes(),
            cap=retention.retained_bytes,
            now=int(self._wall_clock()),
            max_age=retention.max_receipt_age,
        )
        if entry is None:
            return False
        manifest = self._manifest.removed_oldest()
        try:
            write_manifest(manifest_path(self._docket_path), manifest, reader_gid=self._reader_gid, fsync=self._fsync)
        except DirectorySyncFailed:
            self._manifest = manifest
            self._removals_stopped = True
            logger.exception(
                "docket removal of segment %d may not be durable; removals stop until restart", entry.segment
            )
            return False
        except (OSError, ManifestInvalid):
            logger.exception(
                "docket removal of segment %d failed; it is retried in %d s", entry.segment, REMOVAL_INTERVAL
            )
            return False
        self._manifest = manifest
        self._unremoved = entry.segment
        return await self._unlink_removed(entry.segment)

    async def _unlink_removed(self, segment: int) -> bool:
        try:
            await asyncio.to_thread(self._unlink_segment, segment)
        except OSError:
            logger.exception(
                "docket segment %d left the manifest but its file was not removed; it is retried in %d s",
                segment,
                REMOVAL_INTERVAL,
            )
            return False
        self._unremoved = None
        logger.info("docket segment %d removed", segment)
        return True

    def _unlink_segment(self, segment: int) -> None:
        directory_fd = open_private_dir(self._docket_path.parent)
        try:
            _unlink_if_present(segment_path(self._docket_path, segment).name, directory_fd)
            self._fsync(directory_fd)
        finally:
            os.close(directory_fd)

    def _retained_bytes(self) -> int:
        return self._manifest.sealed_bytes + self._chain.offset

    def _report_retention(self, retention: Retention) -> None:
        retained = self._retained_bytes()
        if retained > retention.retained_bytes:
            logger.error(
                "docket retains %d bytes, over its %d byte cap; the oldest segment waits for a fresh archive receipt",
                retained,
                retention.retained_bytes,
            )
            return
        if self._fd is None:
            return
        try:
            usage = self._statvfs(self._fd)
        except OSError:
            logger.exception("docket free-space check after removal failed")
            return
        free = usage.f_bavail * usage.f_frsize
        if free < self._free_space_floor:
            logger.error(
                "docket file system has %d bytes free, under the %d byte floor, while the docket retains %d bytes "
                "within its cap; an open reader or another file holds the space",
                free,
                self._free_space_floor,
                retained,
            )

    def _replace_active(self, segment: int) -> int:
        name = self._docket_path.name
        new = f"{name}.new"
        directory_fd = open_private_dir(self._docket_path.parent)
        try:
            os.rename(
                name, segment_path(self._docket_path, segment).name, src_dir_fd=directory_fd, dst_dir_fd=directory_fd
            )
            self._fsync(directory_fd)
            flags = os.O_RDWR | os.O_APPEND | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC
            fd = os.open(new, flags, DOCKET_MODE, dir_fd=directory_fd)
            self._share_with_readers(fd)
            try:
                self._fsync(fd)
                os.rename(new, name, src_dir_fd=directory_fd, dst_dir_fd=directory_fd)
                self._fsync(directory_fd)
            except BaseException:
                os.close(fd)
                raise
            return fd
        finally:
            os.close(directory_fd)


def _mismatch(detail: str) -> VerifyReport:
    return VerifyReport(False, 0, reason=SNAPSHOT_MISMATCH, detail=detail)


def _segment_mismatch(detail: str) -> VerifyReport:
    return VerifyReport(False, 0, reason=SEGMENT_MISMATCH, detail=detail)


def _reader(fd: int, offset: int) -> BinaryIO:
    docket = os.fdopen(os.dup(fd), "rb")
    docket.seek(offset)
    return docket


def _prefix_digest(fd: int, length: int) -> hashlib._Hash:
    digest = hashlib.sha256()
    position = 0
    while position < length:
        chunk = os.pread(fd, min(PREFIX_READ_BYTES, length - position), position)
        if not chunk:
            raise DocketCorrupt(_mismatch(f"docket ends at {position}, before the offset {length}"))
        digest.update(chunk)
        position += len(chunk)
    return digest


def _refusal(reason: str) -> dict[str, Any]:
    return {"ok": False, "reason": reason}


def _check_docket_file(fd: int, path: Path, reader_gid: int | None) -> None:
    _check_docket_stat(os.fstat(fd), path, reader_gid)


def _check_docket_stat(info: os.stat_result, path: Path, reader_gid: int | None) -> None:
    owned = stat.S_ISREG(info.st_mode) and info.st_uid == os.geteuid()
    if reader_gid is None:
        if not owned or stat.S_IMODE(info.st_mode) != DOCKET_MODE:
            raise PermissionError(f"{path} must be a regular file owned by uid {os.geteuid()} with mode 0600")
        return
    if not owned or stat.S_IMODE(info.st_mode) != READER_DOCKET_MODE or info.st_gid != reader_gid:
        raise PermissionError(
            f"{path} must be a regular file owned by uid {os.geteuid()}, group {reader_gid}, with mode 0640"
        )


def docket_lock_path(docket_path: Path) -> Path:
    return docket_path.with_name(f"{docket_path.name}.lock")


def _lock_docket(docket_path: Path, directory_fd: int) -> int:
    path = docket_lock_path(docket_path)
    fd = open_lock_file(path, dir_fd=directory_fd)
    try:
        _lock(fd, path)
    except DocketLocked:
        os.close(fd)
        raise
    return fd


def _lock(fd: int, path: Path) -> None:
    if not try_lock(fd):
        raise DocketLocked(f"{path} is held by another sink")
