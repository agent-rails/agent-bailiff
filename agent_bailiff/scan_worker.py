from __future__ import annotations

import json
import math
import os
import re
import resource
import signal
import struct
import sys
from collections.abc import Iterable, Sequence
from types import TracebackType
from typing import Any, BinaryIO, NoReturn

from agent_bailiff.core_dumps import turn_off_dumping
from agent_bailiff.scan_filter import FilterUnavailable, install_filter
from agent_bailiff.strict_json import parse_strict_json

MAX_RESULT_BYTES = 2 * 1024 * 1024
MIN_LOCATED_LENGTH = 12
SCAN = b"S"
LOCATE = b"L"
READY = b"R"
TEXT = b"T"
LOCATED = b"P"
UNREADABLE = b"U"
LENGTH = struct.Struct(">I")
LOCATED_OFFSET = struct.Struct(">I")
MAX_LOCATED_BYTES = LOCATED_OFFSET.size * (MAX_RESULT_BYTES // (MIN_LOCATED_LENGTH + 3))
HEAD_BYTES = 1 + LENGTH.size
DECODER = json.JSONDecoder()
JSON_STRING = re.compile(r'"[^"\\]*(?:\\.[^"\\]*)*"')
OOM_SCORE_ADJ = "/proc/self/oom_score_adj"
OOM_SCORE_FIRST_TO_DIE = "1000"
UNCAUGHT_EXIT = 70
CONFINEMENT = {"confined": True, "unconfined": False}
JSON_ENCODINGS = ("utf-8", "utf-8-sig", "utf-16", "utf-16-be", "utf-16-le", "utf-32", "utf-32-be", "utf-32-le")


class Unreadable(Exception):
    pass


class BadFrame(Exception):
    pass


def collect_strings(result: bytes) -> bytes:
    document = _parsed(result)
    strings: list[str] = []
    pending: list[dict[str, Any] | list[Any]] = [document]
    while pending:
        container = pending.pop()
        values: Iterable[Any] = container
        if isinstance(container, dict):
            strings.extend(container)
            values = container.values()
        for value in values:
            if isinstance(value, str):
                strings.append(value)
            elif isinstance(value, dict | list):
                pending.append(value)
            elif isinstance(value, float) and math.isinf(value):
                raise Unreadable("result has an infinite number")
    return "\0".join(strings).encode("utf-8", "surrogatepass")


def locate_strings(result: bytes) -> bytes:
    try:
        text = result.decode(json.detect_encoding(result))
    except UnicodeDecodeError as error:
        raise Unreadable("result is not strict JSON") from error
    _parsed(text)
    offsets = bytearray()
    for match in JSON_STRING.finditer(text):
        start, end = match.span()
        if end - start - 2 >= MIN_LOCATED_LENGTH and len(DECODER.raw_decode(text, start)[0]) >= MIN_LOCATED_LENGTH:
            offsets += LOCATED_OFFSET.pack(start)
    return bytes(offsets)


def _parsed(result: bytes | str) -> dict[str, Any]:
    try:
        document = parse_strict_json(result)
    except (ValueError, RecursionError) as error:
        raise Unreadable("result is not strict JSON") from error
    if not isinstance(document, dict):
        raise Unreadable("result is not a JSON object")
    return document


def read_frame(stream: BinaryIO, limit: int) -> tuple[bytes, bytes] | None:
    head = stream.read(HEAD_BYTES)
    if not head:
        return None
    if len(head) != HEAD_BYTES:
        raise BadFrame("frame head cut short")
    kind = head[:1]
    if kind not in (SCAN, LOCATE):
        raise BadFrame("frame of an unknown kind")
    (length,) = LENGTH.unpack(head[1:])
    if length > limit:
        raise BadFrame("frame exceeds the size cap")
    body = stream.read(length)
    if len(body) != length:
        raise BadFrame("frame body cut short")
    return kind, body


def write_frame(stream: BinaryIO, status: bytes, body: bytes) -> None:
    stream.write(status + LENGTH.pack(len(body)))
    stream.write(body)
    stream.flush()


def parse_limits() -> dict[str, Any]:
    return {
        "module": __file__,
        "int_max_str_digits": sys.get_int_max_str_digits(),
        "recursion_limit": sys.getrecursionlimit(),
    }


def serve(requests: BinaryIO, replies: BinaryIO, deadline: float, pid: int) -> int:
    write_frame(replies, READY, json.dumps(parse_limits() | {"pid": pid}).encode("utf-8"))
    while True:
        try:
            request = read_frame(requests, MAX_RESULT_BYTES)
        except BadFrame:
            return 1
        if request is None:
            return 0
        kind, result = request
        signal.setitimer(signal.ITIMER_REAL, deadline + 1)
        try:
            answer = (TEXT, collect_strings(result)) if kind == SCAN else (LOCATED, locate_strings(result))
        except Unreadable:
            answer = (UNREADABLE, b"")
        write_frame(replies, *answer)
        signal.setitimer(signal.ITIMER_REAL, 0)


def limit_process(address_space_bytes: int) -> None:
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    if sys.platform == "linux":
        resource.setrlimit(resource.RLIMIT_AS, (address_space_bytes, address_space_bytes))
        with open(OOM_SCORE_ADJ, "w", encoding="ascii") as score:
            score.write(OOM_SCORE_FIRST_TO_DIE)
    turn_off_dumping()
    for encoding in JSON_ENCODINGS:
        "{}".encode(encoding).decode(encoding)


def main(argv: Sequence[str]) -> int:
    sys.excepthook = _exit_uncaught
    address_space_bytes, deadline, confine = int(argv[0]), float(argv[1]), CONFINEMENT[argv[2]]
    limit_process(address_space_bytes)
    pid = os.getpid()
    if confine:
        try:
            install_filter()
        except FilterUnavailable:
            return 1
    return serve(sys.stdin.buffer, sys.stdout.buffer, deadline, pid)


def _exit_uncaught(kind: type[BaseException], error: BaseException, traceback: TracebackType | None) -> NoReturn:
    os._exit(UNCAUGHT_EXIT)
