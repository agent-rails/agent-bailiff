from __future__ import annotations

import os
import stat
from dataclasses import dataclass
from pathlib import Path
from typing import BinaryIO

from agent_bailiff.docket.manifest import (
    Manifest,
    SegmentEntry,
    read_docket_manifest,
    segment_path,
    unknown_segment_files,
)

MAX_OPEN_ATTEMPTS = 3


class SegmentRemoved(Exception):
    pass


class SegmentMismatch(Exception):
    pass


@dataclass
class OpenedSegment:
    stream: BinaryIO
    path: Path
    end: int
    sealed: SegmentEntry | None


class BoundedReader:
    def __init__(self, stream: BinaryIO, end: int) -> None:
        self._stream = stream
        self._end = end

    def readline(self, size: int = -1, /) -> bytes:
        return self._stream.readline(self._remaining(size))

    def read(self, size: int = -1, /) -> bytes:
        return self._stream.read(self._remaining(size))

    def _remaining(self, size: int) -> int:
        left = max(self._end - self._stream.tell(), 0)
        return left if size < 0 else min(size, left)


def read_listed_manifest(docket_path: Path) -> Manifest:
    for _ in range(MAX_OPEN_ATTEMPTS):
        manifest = read_docket_manifest(docket_path)
        names = os.listdir(docket_path.parent)
        if read_docket_manifest(docket_path).generation != manifest.generation:
            continue
        unknown = unknown_segment_files(docket_path, manifest, names)
        if unknown:
            raise SegmentMismatch(f"segment files not in the manifest of {docket_path}: {', '.join(unknown)}")
        return manifest
    raise SegmentMismatch(f"the manifest of {docket_path} changed on every directory listing; run again")


def open_segment(docket_path: Path, segment: int) -> OpenedSegment | None:
    for _ in range(MAX_OPEN_ATTEMPTS):
        manifest = read_docket_manifest(docket_path)
        if segment < manifest.first_segment:
            raise SegmentRemoved(f"segment {segment} of {docket_path} was removed; see docs/DOCKET.md")
        if segment > manifest.active_segment:
            raise SegmentMismatch(f"segment {segment} is after the active segment {manifest.active_segment}")
        sealed = manifest.sealed_entry(segment)
        path = docket_path if sealed is None else segment_path(docket_path, segment)
        try:
            stream = _open_regular(path)
        except FileNotFoundError:
            if read_docket_manifest(docket_path).generation != manifest.generation:
                continue
            if sealed is None or _renaming(docket_path, manifest.active_segment, sealed):
                return None
            if path.exists():
                continue
            raise SegmentMismatch(f"{path} is listed in its manifest but missing") from None
        if read_docket_manifest(docket_path).generation != manifest.generation:
            stream.close()
            continue
        size = os.fstat(stream.fileno()).st_size
        if sealed is not None and size != sealed.size:
            stream.close()
            raise SegmentMismatch(f"{path} is {size} bytes, not the {sealed.size} its manifest entry says")
        return OpenedSegment(stream, path, size, sealed)
    return None


def _open_regular(path: Path) -> BinaryIO:
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise SegmentMismatch(f"{path} is not a regular file")
        os.set_blocking(fd, True)
    except BaseException:
        os.close(fd)
        raise
    return os.fdopen(fd, "rb")


def _renaming(docket_path: Path, active_segment: int, sealed: SegmentEntry) -> bool:
    if sealed.segment != active_segment - 1:
        return False
    try:
        return os.stat(docket_path).st_size == sealed.size
    except FileNotFoundError:
        return True
