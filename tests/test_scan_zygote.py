import array
import ctypes
import json
import os
import signal
import socket
import subprocess
import sys
import time
from pathlib import Path

import pytest

from agent_bailiff import scan_worker
from agent_bailiff.custodian.scan_workers import ADDRESS_SPACE_BYTES, worker_command
from agent_bailiff.scan_filter import status_count
from agent_bailiff.scan_worker import HEAD_BYTES, LENGTH, READY, SCAN, TEXT, UNCAUGHT_EXIT
from agent_bailiff.scan_zygote import PID

pytestmark = pytest.mark.skipif(sys.platform != "linux", reason="the scan zygote runs only on Linux")

PACKAGE_ROOT = worker_command(5.0, confine=True)[4]
HOOKS = str(Path(__file__).with_name("scan_zygote_hooks.py"))
PR_SET_CHILD_SUBREAPER = 36
WAIT = 10.0
SMALL = b'{"a": "b"}'


def parent_of(pid):
    try:
        stat = Path(f"/proc/{pid}/stat").read_text()
    except (FileNotFoundError, ProcessLookupError):
        return None
    return int(stat.rsplit(")", 1)[1].split()[1])


def child_pids():
    return {pid for pid in map(int, filter(str.isdigit, os.listdir("/proc"))) if parent_of(pid) == os.getpid()}


def set_subreaper(on):
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.prctl(PR_SET_CHILD_SUBREAPER, int(on), 0, 0, 0) != 0:
        raise OSError(ctypes.get_errno(), "PR_SET_CHILD_SUBREAPER failed")


def reap(pid):
    os.waitid(os.P_PID, pid, os.WEXITED)


def reap_orphans(before):
    limit = time.monotonic() + WAIT
    while child_pids() - before and time.monotonic() < limit:
        for pid in child_pids() - before:
            try:
                os.waitid(os.P_PID, pid, os.WEXITED | os.WNOHANG)
            except ChildProcessError:
                pass
        time.sleep(0.01)
    assert child_pids() <= before


@pytest.fixture(autouse=True)
def subreaper():
    set_subreaper(True)
    before = child_pids()
    try:
        yield
        reap_orphans(before)
    finally:
        set_subreaper(False)


class Zygote:
    def __init__(self, *hooks, address_space=ADDRESS_SPACE_BYTES):
        self.control, theirs = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        try:
            self.process = subprocess.Popen(
                [
                    sys.executable,
                    "-I",
                    HOOKS,
                    PACKAGE_ROOT,
                    ",".join(hooks),
                    str(address_space),
                    "5.0",
                    str(theirs.fileno()),
                ],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                env={},
                cwd="/",
                pass_fds=(theirs.fileno(),),
                start_new_session=True,
            )
        finally:
            theirs.close()
        self.control.settimeout(WAIT)
        self.ready = self.control.recv(4096)

    def send(self, message, fds):
        rights = [(socket.SOL_SOCKET, socket.SCM_RIGHTS, array.array("i", fds).tobytes())] if fds else []
        self.control.sendmsg([message], rights)

    def fork(self):
        request_read, request_write = os.pipe()
        reply_read, reply_write = os.pipe()
        try:
            self.send(b"F", (request_read, reply_write))
        finally:
            os.close(request_read)
            os.close(reply_write)
        return Forked(self.control.recv(PID.size), request_write, reply_read)

    def close(self):
        self.control.close()
        return self.process.wait(WAIT)


class Forked:
    def __init__(self, reply, requests, replies):
        self.pid = PID.unpack(reply)[0]
        self.requests = os.fdopen(requests, "wb", buffering=0)
        self.replies = os.fdopen(replies, "rb", buffering=0)

    def line(self):
        data = bytearray()
        while not data.endswith(b"\n"):
            chunk = self.replies.read(1)
            assert chunk
            data += chunk
        return json.loads(data)

    def frame(self):
        head = self.replies.read(HEAD_BYTES)
        (length,) = LENGTH.unpack(head[1:])
        return head[:1], self.replies.read(length)

    def scan(self, result):
        self.requests.write(SCAN + LENGTH.pack(len(result)) + result)
        return self.frame()

    def close(self):
        self.requests.close()
        self.replies.close()
        reap(self.pid)


@pytest.fixture
def zygotes():
    opened = []

    def start(*hooks, **settings):
        zygote = Zygote(*hooks, **settings)
        opened.append(zygote)
        return zygote

    yield start
    for zygote in opened:
        zygote.close()


def test_the_zygote_reports_the_parse_limits_when_ready(zygotes):
    zygote = zygotes()
    head, body = zygote.ready[:HEAD_BYTES], zygote.ready[HEAD_BYTES:]
    assert head[:1] == READY
    assert LENGTH.unpack(head[1:])[0] == len(body)
    assert json.loads(body) == scan_worker.parse_limits()


def test_a_forked_worker_serves_one_result_under_one_filter_more_than_the_custodian(zygotes):
    zygote = zygotes()
    worker = zygote.fork()
    try:
        status, body = worker.frame()
        assert status == READY
        assert json.loads(body) == scan_worker.parse_limits() | {"pid": worker.pid}
        assert status_count(str(worker.pid), "Seccomp_filters") == status_count("self", "Seccomp_filters") + 1
        assert worker.scan(SMALL) == (TEXT, b"a\0b")
    finally:
        worker.close()


def test_forked_child_reports_its_inherited_state(zygotes):
    zygote = zygotes("report")
    worker = zygote.fork()
    try:
        report = worker.line()
        assert worker.frame()[0] == READY
    finally:
        worker.close()
    assert report["pid"] == worker.pid
    assert report["fds"] == [0, 1, 2]
    assert report["shared_writable"] == []
    assert report["dumpable"] == 0
    assert report["address_space"] == [ADDRESS_SPACE_BYTES, ADDRESS_SPACE_BYTES]
    assert report["core"] == [0, 0]
    assert report["oom_score_adj"] == "1000"
    assert not [name for name in report["modules"] if name.startswith("agent_bailiff.custodian")]
    assert set(report["environ"]) <= {"LC_CTYPE"}


def test_forked_child_closes_fd_below_nofile_soft(zygotes):
    zygote = zygotes("report", "high_fd")
    worker = zygote.fork()
    try:
        report = worker.line()
    finally:
        worker.close()
    assert report["fds"] == [0, 1, 2]


def test_zygote_exits_when_threads_not_one(zygotes):
    zygote = zygotes("thread")
    request_read, request_write = os.pipe()
    try:
        zygote.send(b"F", (request_read, request_write))
        assert zygote.control.recv(PID.size) == b""
    finally:
        os.close(request_read)
        os.close(request_write)
    assert zygote.process.wait(WAIT) == UNCAUGHT_EXIT


def zygote_children(zygote):
    return [pid for pid in map(int, filter(str.isdigit, os.listdir("/proc"))) if parent_of(pid) == zygote.process.pid]


def test_dead_zygote_eof_with_intermediate_alive(zygotes):
    zygote = zygotes("slow_intermediate")
    request_read, request_write = os.pipe()
    reply_read, reply_write = os.pipe()
    try:
        zygote.send(b"F", (request_read, reply_write))
        os.close(request_read)
        os.close(reply_write)
        limit = time.monotonic() + WAIT
        while not zygote_children(zygote):
            assert time.monotonic() < limit
            time.sleep(0.01)
        time.sleep(0.2)
        os.kill(zygote.process.pid, signal.SIGKILL)
        killed = time.monotonic()
        assert zygote.control.recv(PID.size) == b""
        assert time.monotonic() - killed < 0.1
    finally:
        os.close(request_write)
        os.close(reply_read)
    assert zygote.process.wait(WAIT) == -signal.SIGKILL


def fifo_ends():
    return list(os.pipe())


def one_fifo_end():
    read_end, write_end = os.pipe()
    os.close(write_end)
    return [read_end]


def three_fifo_ends():
    return fifo_ends() + one_fifo_end()


def fifo_and_device():
    return one_fifo_end() + [os.open("/dev/null", os.O_RDONLY)]


def fifo_and_socket():
    first, second = socket.socketpair()
    second.close()
    return one_fifo_end() + [first.detach()]


@pytest.mark.parametrize(
    ("message", "make_fds"),
    [
        (b"X", fifo_ends),
        (b"FF", fifo_ends),
        (b"F", one_fifo_end),
        (b"F", three_fifo_ends),
        (b"F", list),
        (b"F", fifo_and_device),
        (b"F", fifo_and_socket),
    ],
    ids=["other-byte", "two-bytes", "one-fd", "three-fds", "no-fds", "device", "socket"],
)
def test_a_request_other_than_one_fork_byte_with_two_pipe_ends_stops_the_zygote(zygotes, message, make_fds):
    zygote = zygotes()
    fds = make_fds()
    try:
        zygote.send(message, fds)
        assert zygote.control.recv(PID.size) == b""
    finally:
        for fd in fds:
            os.close(fd)
    assert zygote.process.wait(WAIT) == UNCAUGHT_EXIT


def test_the_zygote_exits_cleanly_when_the_custodian_closes_its_end(zygotes):
    zygote = zygotes()
    assert zygote.close() == 0
