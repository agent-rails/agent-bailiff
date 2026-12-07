from __future__ import annotations

import ctypes
import json
import math
import os
import resource
import signal
import struct
import sys
from collections.abc import Iterable, Sequence
from typing import Any, BinaryIO

from agent_bailiff.strict_json import parse_strict_json

MAX_RESULT_BYTES = 2 * 1024 * 1024
READY = b"R"
TEXT = b"T"
UNREADABLE = b"U"
LENGTH = struct.Struct(">I")
REPLY_HEAD_BYTES = 1 + LENGTH.size
OOM_SCORE_ADJ = "/proc/self/oom_score_adj"
OOM_SCORE_FIRST_TO_DIE = "1000"
PR_SET_DUMPABLE = 4


class Unreadable(Exception):
    pass


class BadFrame(Exception):
    pass


def collect_strings(result: bytes) -> bytes:
    try:
        document = parse_strict_json(result)
    except (ValueError, RecursionError) as error:
        raise Unreadable("result is not strict JSON") from error
    if not isinstance(document, dict):
        raise Unreadable("result is not a JSON object")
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


def read_frame(stream: BinaryIO, limit: int) -> bytes | None:
    head = stream.read(LENGTH.size)
    if not head:
        return None
    if len(head) != LENGTH.size:
        raise BadFrame("frame length cut short")
    (length,) = LENGTH.unpack(head)
    if length > limit:
        raise BadFrame("frame exceeds the size cap")
    body = stream.read(length)
    if len(body) != length:
        raise BadFrame("frame body cut short")
    return body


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


def serve(requests: BinaryIO, replies: BinaryIO, deadline: float) -> int:
    write_frame(replies, READY, json.dumps(parse_limits()).encode("utf-8"))
    while True:
        try:
            result = read_frame(requests, MAX_RESULT_BYTES)
        except BadFrame:
            return 1
        if result is None:
            return 0
        signal.setitimer(signal.ITIMER_REAL, deadline + 1)
        try:
            strings = collect_strings(result)
        except Unreadable:
            write_frame(replies, UNREADABLE, b"")
        else:
            write_frame(replies, TEXT, strings)
        signal.setitimer(signal.ITIMER_REAL, 0)


def turn_off_dumping() -> None:
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.prctl(PR_SET_DUMPABLE, 0, 0, 0, 0) != 0:
        error = ctypes.get_errno()
        raise OSError(error, f"prctl(PR_SET_DUMPABLE, 0): {os.strerror(error)}")


def main(argv: Sequence[str]) -> int:
    address_space_bytes, deadline = int(argv[0]), float(argv[1])
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    if sys.platform == "linux":
        resource.setrlimit(resource.RLIMIT_AS, (address_space_bytes, address_space_bytes))
        with open(OOM_SCORE_ADJ, "w", encoding="ascii") as score:
            score.write(OOM_SCORE_FIRST_TO_DIE)
        turn_off_dumping()
    return serve(sys.stdin.buffer, sys.stdout.buffer, deadline)
