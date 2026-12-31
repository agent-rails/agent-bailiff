from __future__ import annotations

import array
import ctypes
import logging
import math
import os
import select
import signal
import socket
import subprocess
import sys
import threading
import time
from collections import deque
from collections.abc import Callable, Sequence
from typing import IO

from agent_bailiff import scan_worker
from agent_bailiff.custodian.scan_workers import (
    ADDRESS_SPACE_BYTES,
    EXIT_WAIT,
    FAILURE_LOG_INTERVAL,
    MAX_READY_BYTES,
    MAX_REPLACE_DOUBLINGS,
    REPLACE_BACKOFF,
    START_DEADLINE,
    WAIT_SAMPLES,
    ScanOverloaded,
    ScanWorkerFailed,
    p99_ms,
)
from agent_bailiff.reported_count import ReportedCount
from agent_bailiff.scan_worker import HEAD_BYTES, LENGTH, READY
from agent_bailiff.scan_zygote import FORK, PID
from agent_bailiff.strict_json import parse_strict_json

if sys.platform != "linux":
    raise ImportError("the scan zygote runs only on Linux")

PR_SET_CHILD_SUBREAPER = 36
ROTATE_FORKS = 128
ROTATE_AGE = 60.0
FORK_LIMIT = 256
SWEEP_PASSES = 3
AGE_LIMIT = 120.0
FAILURE_ROTATION_INTERVAL = 1.0
STABLE_FORKS = 8
BOOTSTRAP = (
    "import sys; sys.path.insert(0, sys.argv.pop(1)); from agent_bailiff import scan_zygote; "
    "sys.exit(scan_zygote.main(sys.argv[1:]))"
)

logger = logging.getLogger(__name__)


class ZygoteDied(Exception):
    pass


def zygote_command(deadline: float, address_space_bytes: int = ADDRESS_SPACE_BYTES) -> tuple[str, ...]:
    package_root = os.path.dirname(os.path.dirname(scan_worker.__file__))
    return (sys.executable, "-I", "-c", BOOTSTRAP, package_root, str(address_space_bytes), str(deadline))


def set_subreaper() -> None:
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.prctl(PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0) != 0:
        error = ctypes.get_errno()
        raise OSError(error, f"PR_SET_CHILD_SUBREAPER failed: {os.strerror(error)}")


def custodian_children() -> list[int]:
    own = os.getpid()
    children = []
    for name in os.listdir("/proc"):
        if not name.isdigit():
            continue
        try:
            with open(f"/proc/{name}/stat", "rb") as stat:
                fields = stat.read()
        except (FileNotFoundError, ProcessLookupError):
            continue
        if int(fields[fields.rindex(b")") + 2 :].split()[1]) == own:
            children.append(int(name))
    return children


class Children:
    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.pids: set[int] = set()


class ForkedProcess:
    def __init__(self, pid: int, pidfd: int, stdin: IO[bytes], stdout: IO[bytes], children: Children) -> None:
        self.pid = pid
        self.stdin: IO[bytes] | None = stdin
        self.stdout: IO[bytes] | None = stdout
        self.returncode: int | None = None
        self._pidfd = pidfd
        self._children = children
        with children.lock:
            children.pids.add(pid)

    def poll(self) -> int | None:
        with self._children.lock:
            return self._reaped()

    def wait(self, timeout: float | None = None) -> int:
        if self.returncode is None:
            exited = select.poll()
            exited.register(self._pidfd, select.POLLIN)
            if not exited.poll(-1 if timeout is None else math.ceil(timeout * 1000)):
                raise subprocess.TimeoutExpired(str(self.pid), timeout or 0.0)
        with self._children.lock:
            code = self._reaped()
        if code is None:
            raise ChildProcessError(f"scan worker {self.pid} signalled its exit but had none to collect")
        return code

    def kill(self) -> None:
        with self._children.lock:
            if self.returncode is not None:
                return
            try:
                signal.pidfd_send_signal(self._pidfd, signal.SIGKILL)
            except ProcessLookupError:
                pass

    def _reaped(self) -> int | None:
        if self.returncode is not None:
            return self.returncode
        try:
            result = os.waitid(os.P_PIDFD, self._pidfd, os.WEXITED | os.WNOHANG)
        except ChildProcessError as error:
            raise ChildProcessError(
                f"scan worker {self.pid} was reaped by another wait; the custodian must be its only reaper"
            ) from error
        if result is None:
            return None
        self.returncode = result.si_status if result.si_code == os.CLD_EXITED else -result.si_status
        os.close(self._pidfd)
        self._children.pids.discard(self.pid)
        return self.returncode


class Zygote:
    def __init__(self, process: subprocess.Popen[bytes], control: socket.socket, generation: int) -> None:
        self.process = process
        self.control = control
        self.generation = generation
        self.forks = 0
        self.started = 0.0
        self.owed: float | None = None
        self.pidfd = os.pidfd_open(process.pid)

    def request(self, fds: tuple[int, int]) -> None:
        try:
            self.control.sendmsg([FORK], [(socket.SOL_SOCKET, socket.SCM_RIGHTS, array.array("i", fds).tobytes())])
        except OSError as error:
            raise ZygoteDied(f"refused the fork request: {error.strerror}") from error
        self.owed = time.monotonic()

    def reply(self, deadline: float) -> int | None:
        if self.owed is None:
            raise ValueError("scan zygote reply awaited without a fork request")
        stalled = self.owed + START_DEADLINE
        if not self._readable(max(0.0, min(deadline, stalled) - time.monotonic())):
            if deadline < stalled:
                return None
            raise ZygoteDied(f"sent no fork reply within {START_DEADLINE * 1000:.0f} ms")
        self.owed = None
        try:
            reply = self.control.recv(PID.size + 1)
        except OSError as error:
            raise ZygoteDied(f"reset its control socket: {error.strerror}") from error
        if not reply:
            raise ZygoteDied("closed its control socket")
        if len(reply) != PID.size:
            raise ZygoteDied("sent a fork reply of the wrong size")
        (pid,) = PID.unpack(reply)
        if pid < 0:
            raise ZygoteDied("sent a negative pid")
        return int(pid)

    def await_ready(self, deadline: float) -> None:
        if not self._readable(max(0.0, deadline - time.monotonic())):
            raise ZygoteDied("sent no ready frame before the deadline")
        frame = self.control.recv(MAX_READY_BYTES + HEAD_BYTES + 1)
        if len(frame) < HEAD_BYTES or frame[:1] != READY:
            raise ZygoteDied("did not start with a ready frame")
        (length,) = LENGTH.unpack(frame[1:HEAD_BYTES])
        if length != len(frame) - HEAD_BYTES or length > MAX_READY_BYTES:
            raise ZygoteDied("sent a ready frame of the wrong length")
        try:
            limits = parse_strict_json(frame[HEAD_BYTES:])
        except ValueError as error:
            raise ZygoteDied("sent an unreadable ready frame") from error
        if limits != scan_worker.parse_limits():
            raise ZygoteDied("resolved different code or parse limits than the custodian")

    def _readable(self, timeout: float) -> bool:
        watched = select.poll()
        watched.register(self.control.fileno(), select.POLLIN)
        watched.register(self.pidfd, select.POLLIN)
        events = dict(watched.poll(math.ceil(timeout * 1000)))
        if self.control.fileno() in events:
            return True
        if self.pidfd in events:
            raise ZygoteDied("exited")
        return False

    def kill(self) -> None:
        self.process.kill()
        self.reap()

    def close(self) -> None:
        self.control.close()
        try:
            self.process.wait(EXIT_WAIT)
        except subprocess.TimeoutExpired:
            self.process.kill()
        self.reap()

    def reap(self) -> None:
        self.control.close()
        self.process.wait()
        if self.pidfd >= 0:
            os.close(self.pidfd)
            self.pidfd = -1


class ZygoteLauncher:
    def __init__(self, command: Sequence[str], clock: Callable[[], float] = time.monotonic) -> None:
        self._command = tuple(command)
        self._clock = clock
        self._on_rotated: Callable[[int], None] = _unrotated
        self._fork_lock = threading.Lock()
        self._swapped = threading.Condition(self._fork_lock)
        self._children = Children()
        self._zygote_pids: set[int] = set()
        self._current: Zygote | None = None
        self._generation = 0
        self._troubles = 0
        self._stable_forks = 0
        self._building: threading.Thread | None = None
        self._failed_generation = -1
        self._last_failure_rotation = -math.inf
        self._failure_rotations = 0
        self._builds_refused = ReportedCount(time.monotonic, FAILURE_LOG_INTERVAL)
        self._closing = threading.Event()
        self._closed = False
        self._waits: deque[float] = deque(maxlen=WAIT_SAMPLES)
        self._forks = 0
        self._refused_past_limit = 0
        self._sweeps = 0
        self._sweeps_failed = 0
        self._strays = 0
        self._sweep_max = 0.0
        self._zygote_starts = 0

    def start(self, deadline: float, on_rotated: Callable[[int], None]) -> None:
        if signal.getsignal(signal.SIGCHLD) != signal.SIG_DFL:
            raise ValueError(
                "scan zygote needs SIGCHLD at its default disposition so that only the custodian's own "
                "waits reap scan workers"
            )
        self._on_rotated = on_rotated
        set_subreaper()
        zygote = self._started_zygote(deadline, self._generation)
        with self._fork_lock:
            self._current = zygote

    def launch(self, deadline: float) -> tuple[ForkedProcess, int]:
        theirs, ours = _worker_pipes()
        handed = False
        try:
            try:
                process, generation = self._forked(theirs, ours, deadline)
            finally:
                for fd in theirs:
                    os.close(fd)
            handed = True
        finally:
            if not handed:
                for stream in ours:
                    stream.close()
        if time.monotonic() >= deadline:
            process.kill()
            process.wait()
            for stream in ours:
                stream.close()
            raise ScanOverloaded("scan worker fork outlasted the caller deadline; the worker was retired")
        return process, generation

    def failed(self, generation: int) -> None:
        with self._fork_lock:
            self._failed_generation = max(self._failed_generation, generation)
            self._rotate_for_failure()

    def close(self) -> None:
        with self._fork_lock:
            self._closed = True
            self._closing.set()
            self._swapped.notify_all()
            builder = self._building
        if builder is not None:
            builder.join()
        with self._fork_lock:
            zygote, self._current = self._current, None
        if zygote is not None:
            zygote.close()
        with self._fork_lock:
            if zygote is not None:
                self._zygote_pids.discard(zygote.process.pid)
            if self._zygote_starts:
                self._sweep()

    def stats(self) -> dict[str, int | float]:
        with self._fork_lock:
            return {
                "zygote_starts": self._zygote_starts,
                "failure_rotations": self._failure_rotations,
                "forks": self._forks,
                "forks_refused_past_limit": self._refused_past_limit,
                "fork_lock_wait_p99_ms": p99_ms(self._waits),
                "fork_lock_wait_samples": len(self._waits),
                "sweeps": self._sweeps,
                "sweeps_failed": self._sweeps_failed,
                "strays_reaped": self._strays,
                "sweep_max_ms": round(self._sweep_max * 1000, 3),
            }

    def _forked(
        self, theirs: tuple[int, int], ours: tuple[IO[bytes], IO[bytes]], deadline: float
    ) -> tuple[ForkedProcess, int]:
        began = time.monotonic()
        if not self._fork_lock.acquire(timeout=max(0.0, deadline - began)):
            raise ScanOverloaded("scan worker fork lock wait passed the deadline")
        try:
            self._record_wait(time.monotonic() - began)
            zygote = self._current_zygote(deadline)
            self._rotate_if_due(zygote)
            if zygote.forks >= FORK_LIMIT or self._clock() - zygote.started >= AGE_LIMIT:
                self._refused_past_limit += 1
                raise ScanOverloaded(
                    f"scan zygote passed {FORK_LIMIT} forks or {AGE_LIMIT:.0f} s before its replacement was ready"
                )
            try:
                if zygote.owed is not None:
                    self._retire_late(zygote, deadline)
                zygote.request(theirs)
                pid = zygote.reply(deadline)
                if pid is None:
                    raise ScanOverloaded(
                        "scan zygote sent no fork reply before the caller deadline; "
                        "the worker will be retired when the reply comes"
                    )
                if pid == 0:
                    self._sweep()
                    raise ScanWorkerFailed("scan zygote could not fork a worker")
                process = self._registered(pid, ours)
            except ZygoteDied as error:
                self._bury(zygote)
                raise ScanWorkerFailed(f"scan zygote {error}; a new zygote is being started") from error
            zygote.forks += 1
            self._forks += 1
            self._stable_forks += 1
            if self._stable_forks >= STABLE_FORKS:
                self._troubles = 0
            return process, zygote.generation
        finally:
            self._fork_lock.release()

    def _retire_late(self, zygote: Zygote, deadline: float) -> None:
        late = zygote.reply(deadline)
        if late is None:
            raise ScanOverloaded("scan zygote still owed an earlier fork reply at the caller deadline")
        if late:
            zygote.forks += 1
            self._forks += 1
        self._sweep()

    def _current_zygote(self, deadline: float) -> Zygote:
        while self._current is None:
            if self._closed:
                raise ScanWorkerFailed("scan workers are closed")
            self._request_build(after_death=True)
            if not self._swapped.wait(max(0.0, deadline - time.monotonic())) and self._current is None:
                raise ScanOverloaded("no scan zygote was running before the deadline")
        return self._current

    def _rotate_if_due(self, zygote: Zygote) -> None:
        self._rotate_for_failure()
        if zygote.forks >= ROTATE_FORKS or self._clock() - zygote.started >= ROTATE_AGE:
            self._request_build()

    def _rotate_for_failure(self) -> None:
        if self._failed_generation < self._generation or self._building is not None:
            return
        if self._clock() - self._last_failure_rotation < FAILURE_ROTATION_INTERVAL:
            return
        if self._request_build():
            self._last_failure_rotation = self._clock()
            self._failure_rotations += 1

    def _registered(self, pid: int, ours: tuple[IO[bytes], IO[bytes]]) -> ForkedProcess:
        with self._children.lock:
            if pid in self._children.pids or pid in self._zygote_pids:
                raise ZygoteDied(f"reported pid {pid}, which is already in use")
        try:
            os.waitid(os.P_PID, pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
        except ChildProcessError as error:
            raise ZygoteDied(f"reported pid {pid}, which is not a child of the custodian") from error
        try:
            pidfd = os.pidfd_open(pid)
            try:
                return ForkedProcess(pid, pidfd, ours[0], ours[1], self._children)
            except BaseException:
                os.close(pidfd)
                raise
        except Exception as error:
            os.kill(pid, signal.SIGKILL)
            self._sweep()
            raise ScanWorkerFailed(f"scan worker {pid} could not be registered: {error}") from error

    def _bury(self, zygote: Zygote) -> None:
        if self._current is zygote:
            self._current = None
        zygote.kill()
        self._zygote_pids.discard(zygote.process.pid)
        try:
            self._sweep()
        finally:
            self._troubles += 1
            self._stable_forks = 0
            self._request_build(after_death=True)

    def _request_build(self, after_death: bool = False) -> bool:
        if self._closed:
            return False
        if self._building is not None:
            return True
        builder = threading.Thread(target=self._build, args=(self._troubles if after_death else 0,), daemon=True)
        try:
            builder.start()
        except RuntimeError as error:
            due = self._builds_refused.add()
            if due is not None:
                logger.warning("%d scan zygote builds not started (%d since start), the last: %s", *due, error)
            return False
        self._building = builder
        return True

    def _build(self, troubles: int) -> None:
        try:
            while True:
                if troubles and self._closing.wait(_backoff(troubles)):
                    return
                with self._fork_lock:
                    generation = self._generation + 1
                try:
                    zygote = self._started_zygote(time.monotonic() + START_DEADLINE, generation)
                except ScanWorkerFailed as error:
                    if self._closing.is_set():
                        return
                    logger.warning("%s", error)
                    troubles += 1
                    continue
                closed = False
                old = None
                try:
                    with self._fork_lock:
                        closed = self._closed
                        if not closed:
                            self._generation = generation
                            old, self._current = self._current, zygote
                            self._swapped.notify_all()
                            try:
                                self._sweep()
                            except ScanWorkerFailed as error:
                                logger.warning("%s", error)
                finally:
                    if closed:
                        zygote.close()
                        self._forget(zygote.process.pid)
                    else:
                        try:
                            self._on_rotated(generation)
                        finally:
                            if old is not None:
                                try:
                                    old.close()
                                finally:
                                    self._forget(old.process.pid)
                return
        finally:
            with self._fork_lock:
                self._building = None
                self._rotate_for_failure()

    def _started_zygote(self, deadline: float, generation: int) -> Zygote:
        try:
            control, theirs = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        except OSError as error:
            raise ScanWorkerFailed(f"scan zygote control socket could not be made: {error.strerror}") from error
        try:
            with self._fork_lock:
                if self._closed:
                    raise ScanWorkerFailed("scan workers are closed")
                try:
                    process = subprocess.Popen(
                        (*self._command, str(theirs.fileno())),
                        stdin=subprocess.DEVNULL,
                        stdout=subprocess.DEVNULL,
                        stderr=subprocess.DEVNULL,
                        env={},
                        cwd="/",
                        pass_fds=(theirs.fileno(),),
                        start_new_session=True,
                    )
                except OSError as error:
                    raise ScanWorkerFailed(f"scan zygote could not be started: {error.strerror}") from error
                self._zygote_pids.add(process.pid)
                self._zygote_starts += 1
        except BaseException:
            control.close()
            raise
        finally:
            theirs.close()
        try:
            zygote = Zygote(process, control, generation)
        except BaseException as error:
            process.kill()
            process.wait()
            control.close()
            self._forget(process.pid)
            if isinstance(error, OSError):
                raise ScanWorkerFailed(f"scan zygote could not be tracked: {error.strerror}") from error
            raise
        try:
            zygote.await_ready(deadline)
            zygote.started = self._clock()
        except ZygoteDied as error:
            zygote.kill()
            self._forget(process.pid)
            raise ScanWorkerFailed(f"scan zygote {error}") from error
        except BaseException:
            zygote.kill()
            self._forget(process.pid)
            raise
        return zygote

    def _forget(self, pid: int) -> None:
        with self._fork_lock:
            self._zygote_pids.discard(pid)

    def _sweep(self) -> None:
        began = time.monotonic()
        try:
            for _ in range(SWEEP_PASSES):
                reaped = self._strays
                with self._children.lock:
                    known = self._children.pids | self._zygote_pids
                try:
                    children = custodian_children()
                except OSError as error:
                    raise ScanWorkerFailed(
                        f"scan sweep could not list the custodian's children: {error.strerror}"
                    ) from error
                for pid in children:
                    if pid not in known:
                        self._kill_stray(pid)
                if self._strays == reaped:
                    break
        except BaseException:
            self._sweeps_failed += 1
            raise
        finally:
            self._sweep_max = max(self._sweep_max, time.monotonic() - began)
        self._sweeps += 1

    def _kill_stray(self, pid: int) -> None:
        try:
            pidfd = os.pidfd_open(pid)
        except ProcessLookupError:
            logger.warning("stray child %d of the custodian vanished before it could be reaped", pid)
            return
        except OSError as error:
            raise ScanWorkerFailed(f"scan sweep could not open stray child {pid}: {error.strerror}") from error
        try:
            signal.pidfd_send_signal(pidfd, signal.SIGKILL)
            exited = select.poll()
            exited.register(pidfd, select.POLLIN)
            if not exited.poll(math.ceil(EXIT_WAIT * 1000)):
                logger.warning(
                    "stray child %d of the custodian did not exit after SIGKILL; left for the next sweep", pid
                )
                return
            os.waitid(os.P_PIDFD, pidfd, os.WEXITED)
            self._strays += 1
        except OSError as error:
            raise ScanWorkerFailed(f"scan sweep could not reap stray child {pid}: {error.strerror}") from error
        finally:
            os.close(pidfd)

    def _record_wait(self, seconds: float) -> None:
        self._waits.append(seconds)


def _worker_pipes() -> tuple[tuple[int, int], tuple[IO[bytes], IO[bytes]]]:
    try:
        request_read, request_write = os.pipe()
    except OSError as error:
        raise ScanWorkerFailed(f"scan worker pipes could not be made: {error.strerror}") from error
    try:
        reply_read, reply_write = os.pipe()
    except OSError as error:
        os.close(request_read)
        os.close(request_write)
        raise ScanWorkerFailed(f"scan worker pipes could not be made: {error.strerror}") from error
    request_stream: IO[bytes] | None = None
    try:
        request_stream = os.fdopen(request_write, "wb", buffering=0)
        reply_stream = os.fdopen(reply_read, "rb", buffering=0)
    except OSError as error:
        if request_stream is None:
            os.close(request_write)
        else:
            request_stream.close()
        for descriptor in (request_read, reply_read, reply_write):
            os.close(descriptor)
        raise ScanWorkerFailed(f"scan worker pipes could not be made: {error.strerror}") from error
    return (request_read, reply_write), (request_stream, reply_stream)


def _unrotated(generation: int) -> None:
    raise AssertionError("scan zygote rotated before its launcher started")


def _backoff(troubles: int) -> float:
    return REPLACE_BACKOFF * 2.0 ** min(troubles - 1, MAX_REPLACE_DOUBLINGS)
