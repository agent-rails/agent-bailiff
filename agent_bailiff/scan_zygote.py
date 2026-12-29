from __future__ import annotations

import array
import json
import os
import resource
import socket
import stat
import struct
import sys
from collections.abc import Sequence
from typing import NoReturn

from agent_bailiff.scan_filter import FilterUnavailable, install_filter, status_count
from agent_bailiff.scan_worker import LENGTH, READY, UNCAUGHT_EXIT, exit_uncaught, limit_process, parse_limits, serve

FORK = b"F"
PID = struct.Struct(">i")
PASSED_FDS = 2
FD_BYTES = array.array("i").itemsize


class RefusedRequest(Exception):
    pass


def main(argv: Sequence[str]) -> int:
    sys.excepthook = exit_uncaught
    address_space_bytes, deadline, control_fd = int(argv[0]), float(argv[1]), int(argv[2])
    control = socket.socket(fileno=control_fd)
    limit_process(address_space_bytes)
    if status_count("self", "Threads") != 1:
        return 1
    body = json.dumps(parse_limits()).encode("utf-8")
    control.send(READY + LENGTH.pack(len(body)) + body)
    while True:
        try:
            fds = _received(control)
        except RefusedRequest:
            return UNCAUGHT_EXIT
        if fds is None:
            return 0
        try:
            if status_count("self", "Threads") != 1:
                return UNCAUGHT_EXIT
            pid = _forked(control, fds, deadline)
        finally:
            for fd in fds:
                os.close(fd)
        control.send(PID.pack(pid))


def _received(control: socket.socket) -> tuple[int, int] | None:
    message, ancillary, flags, _address = control.recvmsg(1, socket.CMSG_SPACE(PASSED_FDS * FD_BYTES))
    fds = array.array("i")
    foreign = False
    for level, kind, data in ancillary:
        if level == socket.SOL_SOCKET and kind == socket.SCM_RIGHTS:
            fds.frombytes(data[: len(data) - len(data) % FD_BYTES])
        else:
            foreign = True
    if not message and not ancillary:
        return None
    try:
        if (
            message != FORK
            or foreign
            or flags & (socket.MSG_CTRUNC | socket.MSG_TRUNC)
            or len(fds) != PASSED_FDS
            or not all(stat.S_ISFIFO(os.fstat(fd).st_mode) for fd in fds)
        ):
            raise RefusedRequest("request is not one fork byte with two pipe ends")
    except BaseException:
        for fd in fds:
            os.close(fd)
        raise
    return fds[0], fds[1]


def _forked(control: socket.socket, fds: tuple[int, int], deadline: float) -> int:
    try:
        read_end, write_end = os.pipe()
    except OSError:
        return 0
    try:
        intermediate = os.fork()
    except OSError:
        os.close(read_end)
        os.close(write_end)
        return 0
    if intermediate == 0:
        _run_intermediate(control, fds, read_end, write_end, deadline)
    os.close(write_end)
    try:
        reported = os.read(read_end, PID.size)
    finally:
        os.close(read_end)
        os.waitpid(intermediate, 0)
    if len(reported) != PID.size:
        return 0
    return int(PID.unpack(reported)[0])


def _run_intermediate(
    control: socket.socket, fds: tuple[int, int], read_end: int, write_end: int, deadline: float
) -> NoReturn:
    code = UNCAUGHT_EXIT
    try:
        control.close()
        os.close(read_end)
        worker = os.fork()
        if worker == 0:
            os.close(write_end)
            try:
                code = _run_child(fds, deadline)
            finally:
                os._exit(code)
        os.write(write_end, PID.pack(worker))
        code = 0
    finally:
        os._exit(code)


def _run_child(fds: tuple[int, int], deadline: float) -> int:
    request, reply = fds
    os.dup2(request, 0)
    os.dup2(reply, 1)
    os.closerange(3, resource.getrlimit(resource.RLIMIT_NOFILE)[1])
    requests = open(0, "rb", closefd=False)
    replies = open(1, "wb", closefd=False)
    pid = os.getpid()
    try:
        install_filter()
    except FilterUnavailable:
        return 1
    return serve(requests, replies, deadline, pid)
