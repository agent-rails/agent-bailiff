import ctypes
import errno
import json
import logging
import os
import signal
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest

if sys.platform != "linux":
    pytest.skip("the scan zygote runs only on Linux", allow_module_level=True)

from agent_bailiff.custodian import scan_workers, zygote
from agent_bailiff.custodian.scan_workers import (
    ADDRESS_SPACE_BYTES,
    REPLACE_BACKOFF,
    ScanWorker,
    ScanWorkerFailed,
    ScanWorkers,
    worker_command,
)
from agent_bailiff.custodian.zygote import Zygote, ZygoteDied, ZygoteLauncher
from agent_bailiff.scan_filter import status_count

PACKAGE_ROOT = worker_command(5.0, confine=True)[4]
HOOKS = str(Path(__file__).with_name("scan_zygote_hooks.py"))
PR_SET_CHILD_SUBREAPER = 36
PR_GET_CHILD_SUBREAPER = 37
WAIT = 10.0
TENANT = "tenant-a"
SMALL = b'{"a": "b"}'
ECHO = b'{"a": "twelve chars", "b": ["x", "say twelve chars"]}'
NEW_ZYGOTE = r"; a new zygote is being started$"
HOSTILE = b'{"a": "hostile"}'
SIGSYS_AT_SCAN = "scan worker closed its output; the child hit the scan filter (unlisted syscall)"
OVER_BUDGET = "scan worker not used: the tenant is over its scan failure budget"
SLOW_READY = 0.5
DEADLINE_SLACK = 0.1
LATE_REPLY = (
    "scan zygote sent no fork reply before the caller deadline; the worker will be retired when the reply comes"
)
STATS = {
    "evicted_bound",
    "failure_rotations",
    "forks",
    "forks_refused_past_limit",
    "fork_lock_wait_p99_ms",
    "fork_lock_wait_samples",
    "idle_wait_p99_ms",
    "idle_wait_samples",
    "on_demand_starts",
    "overloaded_scans",
    "retire_p99_ms",
    "retired_at_cap",
    "retired_for_spares",
    "start_failures",
    "retired_on_echo_or_unreadable",
    "reuse_hit_rate",
    "reused_scans",
    "scans",
    "strays_reaped",
    "sweep_max_ms",
    "sweeps",
    "sweeps_failed",
    "zygote_starts",
}


class Clock:
    def __init__(self):
        self.now = 1000.0

    def __call__(self):
        return self.now


def unrotated(generation):
    raise AssertionError(f"rotated to generation {generation}")


def wanted(strings):
    return b"twelve chars" in strings


def prctl(option, argument=0):
    libc = ctypes.CDLL(None, use_errno=True)
    value = ctypes.c_int(argument)
    pointer = ctypes.byref(value) if option == PR_GET_CHILD_SUBREAPER else argument
    if libc.prctl(option, pointer, 0, 0, 0) != 0:
        raise OSError(ctypes.get_errno(), "prctl failed")
    return value.value


def parent_and_state(pid):
    try:
        stat = Path(f"/proc/{pid}/stat").read_text()
    except (FileNotFoundError, ProcessLookupError):
        return None, None
    fields = stat.rsplit(")", 1)[1].split()
    return int(fields[1]), fields[0]


def child_pids():
    return {
        pid for pid in map(int, filter(str.isdigit, os.listdir("/proc"))) if parent_and_state(pid)[0] == os.getpid()
    }


def zombies():
    return sorted(pid for pid in child_pids() if parent_and_state(pid)[1] == "Z")


def eventually(condition):
    limit = time.monotonic() + WAIT
    while not condition():
        assert time.monotonic() < limit
        time.sleep(0.01)


@pytest.fixture(autouse=True)
def no_child_left():
    was = prctl(PR_GET_CHILD_SUBREAPER)
    before = child_pids()
    try:
        yield before
        limit = time.monotonic() + WAIT
        while child_pids() - before and time.monotonic() < limit:
            time.sleep(0.01)
        left = {pid: parent_and_state(pid)[1] for pid in child_pids() - before}
        for pid in left:
            os.kill(pid, signal.SIGKILL)
            os.waitid(os.P_PID, pid, os.WEXITED)
        assert left == {}
    finally:
        prctl(PR_SET_CHILD_SUBREAPER, was)


def hooked(*hooks):
    return (sys.executable, "-I", HOOKS, PACKAGE_ROOT, ",".join(hooks), str(ADDRESS_SPACE_BYTES), "5.0")


@pytest.fixture
def launchers():
    opened = []

    def start(*hooks, clock=time.monotonic):
        launcher = ZygoteLauncher(hooked(*hooks), clock)
        opened.append(launcher)
        launcher.start(time.monotonic() + WAIT, lambda generation: None)
        return launcher

    yield start
    for launcher in opened:
        launcher.close()


@pytest.fixture
def pools():
    opened = []

    def start(count, launcher=None):
        workers = ScanWorkers(count, start_deadline=WAIT, confined=True, launcher=launcher)
        opened.append(workers)
        workers.start()
        return workers

    yield start
    for workers in opened:
        workers.close()


def launched(launcher, budget=WAIT):
    process, _generation = launcher.launch(time.monotonic() + budget)
    return process


def ended(process):
    process.stdin.close()
    try:
        return process.wait(WAIT)
    finally:
        process.stdout.close()


def line_of(process):
    data = bytearray()
    while not data.endswith(b"\n"):
        chunk = process.stdout.read(1)
        assert chunk
        data += chunk
    return json.loads(data)


def current(launcher):
    with launcher._fork_lock:
        return launcher._current


def zygote_pid(launcher):
    return current(launcher).process.pid


def building(launcher):
    with launcher._fork_lock:
        return launcher._building


def rotated_to(launcher, generation):
    def done():
        with launcher._fork_lock:
            built = launcher._current
            return built is not None and built.generation == generation and launcher._building is None

    eventually(done)


def report_of(process):
    report = line_of(process)
    assert ended(process) == 0
    return report


def settled(workers):
    with workers._lock:
        assert workers._replaced.wait_for(lambda: workers._replacing == 0, timeout=WAIT)
        return workers._idle.slots()


def test_confined_linux_pools_fork_from_the_zygote():
    assert isinstance(ScanWorkers(1, confined=True)._launcher, ZygoteLauncher)


@pytest.mark.parametrize("handler", [signal.SIG_IGN, lambda number, frame: None], ids=["ignored", "handled"])
def test_start_refuses_when_sigchld_not_default(handler):
    previous = signal.signal(signal.SIGCHLD, handler)
    try:
        with pytest.raises(ValueError, match="^scan zygote needs SIGCHLD at its default disposition"):
            ZygoteLauncher(hooked()).start(time.monotonic() + WAIT, unrotated)
    finally:
        signal.signal(signal.SIGCHLD, previous)


def test_start_makes_the_custodian_a_subreaper(launchers):
    prctl(PR_SET_CHILD_SUBREAPER, 0)
    launchers()
    assert prctl(PR_GET_CHILD_SUBREAPER) == 1


def test_forked_child_parent_is_custodian(launchers):
    process = launched(launchers())
    assert parent_and_state(process.pid)[0] == os.getpid()
    assert ended(process) == 0


def test_forked_child_stderr_is_dev_null(launchers):
    process = launched(launchers("report"))
    report = line_of(process)
    ended(process)
    assert report["stderr"] == "/dev/null"


def test_forked_process_kill_after_reap_ignores_esrch(launchers):
    process = launched(launchers())
    process.stdin.close()
    os.waitid(os.P_PID, process.pid, os.WEXITED | os.WNOWAIT)
    process.kill()
    assert process.wait(WAIT) == 0
    process.kill()
    process.stdout.close()


def test_forked_process_wait_after_reap_returns_code(launchers):
    process = launched(launchers())
    process.kill()
    assert process.wait(WAIT) == -signal.SIGKILL
    assert process.wait(WAIT) == -signal.SIGKILL
    assert process.poll() == -signal.SIGKILL
    process.stdin.close()
    process.stdout.close()


def test_forked_process_wait_times_out_while_running(launchers):
    process = launched(launchers())
    with pytest.raises(subprocess.TimeoutExpired):
        process.wait(0.05)
    assert process.poll() is None
    assert ended(process) == 0


def test_forked_process_echild_without_own_reap_raises(launchers):
    process = launched(launchers())
    process.stdin.close()
    os.waitid(os.P_PID, process.pid, os.WEXITED)
    try:
        with pytest.raises(
            ChildProcessError,
            match=rf"^scan worker {process.pid} was reaped by another wait; the custodian must be its only reaper$",
        ):
            process.wait(WAIT)
    finally:
        os.close(process._pidfd)
        process.stdout.close()


def test_forked_worker_sigsys_reported(pools):
    workers = pools(1, ZygoteLauncher(hooked("opening")))
    with pytest.raises(
        ScanWorkerFailed, match=r"^scan worker closed its output; the child hit the scan filter \(unlisted syscall\)$"
    ):
        workers.scan(ECHO, wanted, TENANT)


def test_zygote_killed_mid_pool(pools):
    workers = pools(4)
    first = zygote_pid(workers._launcher)
    outcomes = []
    lock = threading.Lock()

    def client():
        for _ in range(30):
            try:
                outcome = workers.strings(SMALL, TENANT)
            except ScanWorkerFailed as error:
                outcome = error
            with lock:
                outcomes.append(outcome)

    clients = [threading.Thread(target=client) for _ in range(4)]
    for thread in clients:
        thread.start()
    eventually(lambda: len(outcomes) >= 20)
    os.kill(first, signal.SIGKILL)
    for thread in clients:
        thread.join()
    assert len(outcomes) == 120
    assert all(outcome == b"a\0b" or isinstance(outcome, ScanWorkerFailed) for outcome in outcomes)
    for index in range(8):
        try:
            workers.strings(SMALL, f"other-{index}")
        except ScanWorkerFailed:
            pass
    eventually(lambda: workers._launcher.stats()["zygote_starts"] == 2)
    assert zygote_pid(workers._launcher) != first
    assert workers.strings(SMALL, "other-final") == b"a\0b"
    slots = settled(workers)
    assert len(slots) == 4
    assert all(slot.reusable() for slot in slots if slot is not None)
    workers.close()
    assert zombies() == []


def test_slots_equal_count_after_zygote_death(pools):
    workers = pools(2)
    old = zygote_pid(workers._launcher)
    os.kill(old, signal.SIGKILL)
    for index in range(4):
        assert workers.strings(SMALL, f"tenant-{index}") == b"a\0b"
    eventually(lambda: workers._launcher.stats()["zygote_starts"] == 2)
    slots = settled(workers)
    assert len(slots) == 2
    assert all(isinstance(slot, ScanWorker) for slot in slots)
    assert zygote_pid(workers._launcher) != old


def test_failed_fork_after_zygote_death_starts_a_replacement_without_another_launch(launchers):
    launcher = launchers()
    first = zygote_pid(launcher)
    os.kill(first, signal.SIGKILL)
    with pytest.raises(ScanWorkerFailed, match=NEW_ZYGOTE):
        launched(launcher)
    eventually(lambda: launcher.stats()["zygote_starts"] == 2)
    rotated_to(launcher, 1)
    assert zygote_pid(launcher) != first


def test_sweep_skips_known_pids(launchers, no_child_left):
    launcher = launchers()
    process = launched(launcher)
    stray = os.posix_spawn("/bin/sleep", ["sleep", "30"], {})
    with launcher._fork_lock:
        launcher._sweep()
    with pytest.raises(ChildProcessError):
        os.waitid(os.P_PID, stray, os.WEXITED | os.WNOHANG)
    assert process.poll() is None
    assert child_pids() - no_child_left == {zygote_pid(launcher), process.pid}
    assert launcher.stats()["strays_reaped"] == 1
    assert ended(process) == 0


@pytest.mark.parametrize(
    ("refused", "message"),
    [
        ("open", r"^scan sweep could not list the custodian's children: Too many open files$"),
        ("pidfd_open", r"^scan sweep could not open stray child \d+: Too many open files$"),
    ],
)
def test_sweep_emfile_raises_scan_worker_failed_and_the_next_sweep_reaps(
    launchers, no_child_left, monkeypatch, refused, message
):
    launcher = launchers()
    stray = os.posix_spawn("/bin/sleep", ["sleep", "30"], {})

    def emfile(*args, **kwargs):
        raise OSError(errno.EMFILE, os.strerror(errno.EMFILE))

    with monkeypatch.context() as patched:
        if refused == "open":
            patched.setattr(zygote, "open", emfile, raising=False)
        else:
            patched.setattr(zygote.os, "pidfd_open", emfile)
        with launcher._fork_lock:
            with pytest.raises(ScanWorkerFailed, match=message):
                launcher._sweep()
    assert launcher.stats()["strays_reaped"] == 0
    assert launcher.stats()["sweeps_failed"] == 1
    assert launcher.stats()["sweep_max_ms"] > 0
    assert parent_and_state(stray)[0] == os.getpid()
    with launcher._fork_lock:
        launcher._sweep()
    with pytest.raises(ChildProcessError):
        os.waitid(os.P_PID, stray, os.WEXITED | os.WNOHANG)
    assert launcher.stats()["strays_reaped"] == 1
    assert child_pids() - no_child_left == {zygote_pid(launcher)}


def emfile_in_builder(launcher, monkeypatch):
    listed = zygote.custodian_children

    def children():
        if threading.current_thread() is launcher._building:
            raise OSError(errno.EMFILE, os.strerror(errno.EMFILE))
        return listed()

    monkeypatch.setattr(zygote, "custodian_children", children)


def test_swap_sweep_emfile_still_notifies_rotates_and_closes_the_old_zygote(launchers, no_child_left, monkeypatch):
    launcher = launchers()
    rotations = []
    launcher._on_rotated = rotations.append
    old = current(launcher)
    descriptors = len(os.listdir("/proc/self/fd"))
    notified = []
    notify_all = launcher._swapped.notify_all
    monkeypatch.setattr(launcher._swapped, "notify_all", lambda: (notified.append(None), notify_all())[1])
    emfile_in_builder(launcher, monkeypatch)
    launcher.failed(0)
    eventually(lambda: building(launcher) is None)
    monkeypatch.undo()
    assert notified
    assert rotations == [1]
    assert current(launcher) is not old
    assert current(launcher).generation == 1
    assert old.process.returncode is not None
    assert old.pidfd == -1
    assert old.process.pid not in launcher._zygote_pids
    assert len(os.listdir("/proc/self/fd")) == descriptors
    assert child_pids() - no_child_left == {zygote_pid(launcher)}
    assert ended(launched(launcher)) == 0


def test_swap_sweep_kill_failure_still_rotates_and_closes_the_old_zygote(launchers, no_child_left, monkeypatch):
    launcher = launchers()
    rotations = []
    launcher._on_rotated = rotations.append
    old = current(launcher)
    stray = os.posix_spawn("/bin/sleep", ["sleep", "60"], {})
    signalled = zygote.signal.pidfd_send_signal

    def refuse(pidfd, number):
        if threading.current_thread() is launcher._building:
            raise PermissionError(errno.EPERM, os.strerror(errno.EPERM))
        return signalled(pidfd, number)

    monkeypatch.setattr(zygote.signal, "pidfd_send_signal", refuse)
    try:
        launcher.failed(0)
        eventually(lambda: building(launcher) is None)
    finally:
        monkeypatch.undo()
        os.kill(stray, signal.SIGKILL)
        os.waitpid(stray, 0)
    assert rotations == [1]
    assert current(launcher) is not old
    assert old.process.returncode is not None
    assert old.pidfd == -1
    assert old.process.pid not in launcher._zygote_pids
    assert launcher.stats()["sweeps_failed"] == 1


def test_swap_sweep_unexpected_error_still_rotates_and_closes_the_old_zygote(launchers, no_child_left, monkeypatch):
    launcher = launchers()
    rotations = []
    launcher._on_rotated = rotations.append
    old = current(launcher)
    raised = []
    monkeypatch.setattr(threading, "excepthook", lambda args: raised.append(args.exc_value))
    listed = zygote.custodian_children

    def children():
        if threading.current_thread() is launcher._building:
            raise ValueError("unexpected")
        return listed()

    monkeypatch.setattr(zygote, "custodian_children", children)
    launcher.failed(0)
    eventually(lambda: building(launcher) is None)
    monkeypatch.undo()
    assert [str(error) for error in raised] == ["unexpected"]
    assert rotations == [1]
    assert current(launcher) is not old
    assert old.process.returncode is not None
    assert old.pidfd == -1
    assert old.process.pid not in launcher._zygote_pids


def test_bury_sweep_emfile_still_counts_the_death_and_requests_a_build(launchers, no_child_left, monkeypatch):
    launcher = launchers()
    os.kill(zygote_pid(launcher), signal.SIGKILL)
    listed = zygote.custodian_children
    refusals = []

    def children():
        if not refusals:
            refusals.append(None)
            raise OSError(errno.EMFILE, os.strerror(errno.EMFILE))
        return listed()

    monkeypatch.setattr(zygote, "custodian_children", children)
    with pytest.raises(ScanWorkerFailed, match="^scan sweep could not list the custodian's children"):
        launched(launcher)
    monkeypatch.undo()
    assert launcher._troubles == 1
    assert launcher._stable_forks == 0
    eventually(lambda: current(launcher) is not None)
    assert current(launcher).generation == 1
    assert child_pids() - no_child_left == {zygote_pid(launcher)}


@pytest.mark.parametrize(
    ("refused", "message"),
    [
        ("socketpair", "^scan zygote control socket could not be made: Too many open files$"),
        ("pidfd_open", "^scan zygote could not be tracked: Too many open files$"),
    ],
)
def test_zygote_start_emfile_raises_scan_worker_failed_and_leaks_nothing(
    launchers, no_child_left, monkeypatch, refused, message
):
    launcher = launchers()
    descriptors = set(os.listdir("/proc/self/fd"))
    pids = set(launcher._zygote_pids)

    def emfile(*args, **kwargs):
        raise OSError(errno.EMFILE, os.strerror(errno.EMFILE))

    target = zygote.socket if refused == "socketpair" else zygote.os
    monkeypatch.setattr(target, refused, emfile)
    with pytest.raises(ScanWorkerFailed, match=message):
        launcher._started_zygote(time.monotonic() + WAIT, 1)
    monkeypatch.undo()
    assert set(os.listdir("/proc/self/fd")) == descriptors
    assert launcher._zygote_pids == pids
    assert child_pids() - no_child_left == {zygote_pid(launcher)}


def test_builder_survives_emfile_at_zygote_start_and_retries(launchers, monkeypatch):
    launcher = launchers()
    made = socket.socketpair
    refusals = []

    def socketpair(*args, **kwargs):
        if not refusals:
            refusals.append(None)
            raise OSError(errno.EMFILE, os.strerror(errno.EMFILE))
        return made(*args, **kwargs)

    monkeypatch.setattr(zygote.socket, "socketpair", socketpair)
    launcher.failed(0)
    rotated_to(launcher, 1)
    monkeypatch.undo()
    assert refusals
    assert launcher.stats()["zygote_starts"] == 2


def test_a_waiter_on_the_swap_returns_the_zygote_set_without_a_notify(launchers, monkeypatch):
    launcher = launchers()
    kept = current(launcher)
    monkeypatch.setattr(launcher, "_request_build", lambda after_death=False: True)

    def swap_without_notify():
        time.sleep(0.1)
        with launcher._fork_lock:
            launcher._current = kept

    with launcher._fork_lock:
        launcher._current = None
    swapper = threading.Thread(target=swap_without_notify)
    swapper.start()
    with launcher._fork_lock:
        assert launcher._current_zygote(time.monotonic() + 0.3) is kept
    swapper.join()


def test_sweep_zero_zombies_after_intermediate_sigkill(launchers, no_child_left):
    launcher = launchers("kill_intermediate=1")
    kept = zygote_pid(launcher)
    with pytest.raises(ScanWorkerFailed, match="^scan zygote could not fork a worker$"):
        launched(launcher)
    assert child_pids() - no_child_left == {kept}
    assert zombies() == []
    assert launcher.stats()["sweeps"] == 1
    assert launcher.stats()["strays_reaped"] == 1
    assert ended(launched(launcher)) == 0
    assert zygote_pid(launcher) == kept


def test_sweep_kills_live_stray_after_zygote_sigkill(launchers, no_child_left):
    launcher = launchers("kill_at_reply")
    with pytest.raises(ScanWorkerFailed, match=r"^scan zygote (exited|closed its control socket)" + NEW_ZYGOTE):
        launched(launcher)
    stats = launcher.stats()
    assert stats["strays_reaped"] == 1
    assert stats["sweeps"] >= 1
    eventually(lambda: current(launcher) is not None)
    assert child_pids() - no_child_left == {zygote_pid(launcher)}
    assert zombies() == []


def children_of(parent):
    return [pid for pid in map(int, filter(str.isdigit, os.listdir("/proc"))) if parent_and_state(pid)[0] == parent]


def test_worker_adopted_after_the_sweep_lists_children_is_reaped(launchers, no_child_left):
    launcher = launchers("slow_intermediate")
    old = zygote_pid(launcher)

    def kill_zygote_once_its_worker_exists():
        eventually(lambda: any(children_of(intermediate) for intermediate in children_of(old)))
        os.kill(old, signal.SIGKILL)

    killer = threading.Thread(target=kill_zygote_once_its_worker_exists)
    killer.start()
    with pytest.raises(ScanWorkerFailed, match=r"^scan zygote (exited|closed its control socket)" + NEW_ZYGOTE):
        launched(launcher)
    killer.join()
    assert launcher.stats()["strays_reaped"] == 2
    eventually(lambda: current(launcher) is not None)
    assert child_pids() - no_child_left == {zygote_pid(launcher)}
    assert zombies() == []


def test_fork_after_50_intermediate_kills_under_pids_limit_24(launchers, no_child_left):
    limit = os.environ.get("AGENT_BAILIFF_TEST_PIDS_LIMIT")
    if limit is not None:
        assert Path("/sys/fs/cgroup/pids.max").read_text().strip() == limit
    launcher = launchers("kill_intermediate=50")
    for _ in range(50):
        with pytest.raises(ScanWorkerFailed, match="^scan zygote could not fork a worker$"):
            launched(launcher)
    assert ended(launched(launcher)) == 0
    assert zombies() == []
    assert launcher.stats()["strays_reaped"] == 50


def test_post_reply_emfile_leaves_no_child(launchers, no_child_left, monkeypatch):
    launcher = launchers()
    kept = zygote_pid(launcher)
    opened = os.pidfd_open
    refused = []

    def first_refused(pid, flags=0):
        if not refused:
            refused.append(pid)
            raise OSError(errno.EMFILE, os.strerror(errno.EMFILE))
        return opened(pid, flags)

    monkeypatch.setattr(zygote.os, "pidfd_open", first_refused)
    with pytest.raises(ScanWorkerFailed, match=r"^scan worker \d+ could not be registered: \[Errno 24\] "):
        launched(launcher)
    monkeypatch.undo()
    assert child_pids() - no_child_left == {kept}
    assert zombies() == []
    assert launcher.stats()["strays_reaped"] == 1
    assert launcher.stats()["sweeps"] == 1


@pytest.mark.parametrize("failing", [0, 1], ids=["first-pipe", "second-pipe"])
def test_pipe_oserror_raises_scan_worker_failed(launchers, monkeypatch, failing):
    launcher = launchers()
    descriptors = set(os.listdir("/proc/self/fd"))
    made = os.pipe
    calls = []

    def pipe():
        calls.append(None)
        if len(calls) - 1 == failing:
            raise OSError(errno.EMFILE, os.strerror(errno.EMFILE))
        return made()

    monkeypatch.setattr(zygote.os, "pipe", pipe)
    with pytest.raises(ScanWorkerFailed, match="^scan worker pipes could not be made: Too many open files$"):
        launched(launcher)
    monkeypatch.undo()
    assert set(os.listdir("/proc/self/fd")) == descriptors
    assert launcher.stats()["forks"] == 0


@pytest.mark.parametrize("failing", [0, 1], ids=["first-stream", "second-stream"])
def test_fdopen_oserror_closes_every_pipe_end(launchers, monkeypatch, failing):
    launcher = launchers()
    descriptors = set(os.listdir("/proc/self/fd"))
    opened = os.fdopen
    calls = []

    def fdopen(*args, **kwargs):
        calls.append(None)
        if len(calls) - 1 == failing:
            raise OSError(errno.EBADF, os.strerror(errno.EBADF))
        return opened(*args, **kwargs)

    monkeypatch.setattr(zygote.os, "fdopen", fdopen)
    with pytest.raises(ScanWorkerFailed, match="^scan worker pipes could not be made: Bad file descriptor$"):
        launched(launcher)
    monkeypatch.undo()
    assert set(os.listdir("/proc/self/fd")) == descriptors
    assert launcher.stats()["forks"] == 0


def test_slow_zygote_short_caller_deadline_keeps_zygote(launchers):
    launcher = launchers("slow_reply")
    kept = current(launcher)
    began = time.monotonic()
    with pytest.raises(ScanWorkerFailed, match=f"^{LATE_REPLY}$"):
        launched(launcher, budget=0.3)
    assert time.monotonic() - began < 0.3 + DEADLINE_SLACK
    assert current(launcher) is kept
    assert kept.process.poll() is None
    assert kept.generation == 0
    began = time.monotonic()
    assert ended(launched(launcher)) == 0
    assert time.monotonic() - began < 0.4 + REPLACE_BACKOFF
    stats = launcher.stats()
    assert stats["zygote_starts"] == 1
    assert stats["forks"] == 2
    assert stats["strays_reaped"] == 1


def test_stopped_zygote_returns_each_caller_by_its_deadline(launchers, no_child_left):
    launcher = launchers()
    kept = current(launcher)
    outcomes = []
    lock = threading.Lock()

    def caller():
        began = time.monotonic()
        try:
            launched(launcher, budget=0.5)
        except ScanWorkerFailed as error:
            outcome = str(error)
        else:
            outcome = "launched"
        with lock:
            outcomes.append((time.monotonic() - began, outcome))

    callers = [threading.Thread(target=caller) for _ in range(4)]
    os.kill(kept.process.pid, signal.SIGSTOP)
    try:
        for thread in callers:
            thread.start()
        for thread in callers:
            thread.join()
    finally:
        os.kill(kept.process.pid, signal.SIGCONT)
    assert len(outcomes) == 4
    assert all(elapsed < 0.5 + DEADLINE_SLACK for elapsed, _ in outcomes), outcomes
    refusals = [outcome for _, outcome in outcomes]
    assert refusals.count(LATE_REPLY) == 1
    assert "launched" not in refusals
    assert ended(launched(launcher)) == 0
    assert current(launcher) is kept
    stats = launcher.stats()
    assert stats["zygote_starts"] == 1
    assert stats["forks"] == 2
    assert stats["strays_reaped"] == 1
    assert child_pids() - no_child_left == {kept.process.pid}


@pytest.mark.parametrize(("wait", "above"), [(0.049, False), (0.051, True)], ids=["49ms", "51ms"])
def test_fork_lock_wait_p99_tells_the_sides_of_50_ms(wait, above):
    launcher = ZygoteLauncher(hooked())
    for _ in range(100):
        launcher._record_wait(wait)
    stats = launcher.stats()
    assert (stats["fork_lock_wait_p99_ms"] > 50) is above
    assert stats["fork_lock_wait_samples"] == 100


def test_fork_lock_wait_p99_is_exact_over_the_last_samples():
    launcher = ZygoteLauncher(hooked())
    for wait in [1.0] * 100 + [0.001 * (index + 1) for index in range(zygote.WAIT_SAMPLES)]:
        launcher._record_wait(wait)
    stats = launcher.stats()
    assert stats["fork_lock_wait_samples"] == zygote.WAIT_SAMPLES
    assert stats["fork_lock_wait_p99_ms"] == 8111.0


@pytest.mark.parametrize("past", ["forks", "age"])
def test_old_zygote_refuses_forks_past_its_hard_limit_until_the_new_one_is_ready(launchers, past):
    clock = Clock()
    launcher = launchers("slow_ready", clock=clock)
    if past == "forks":
        current(launcher).forks = 256
    else:
        clock.now += 120.0
    with pytest.raises(
        ScanWorkerFailed, match="^scan zygote passed 256 forks or 120 s before its replacement was ready$"
    ):
        launched(launcher)
    assert building(launcher) is not None
    assert launcher.stats()["forks_refused_past_limit"] == 1
    rotated_to(launcher, 1)
    assert ended(launched(launcher)) == 0
    assert launcher.stats()["forks_refused_past_limit"] == 1


def test_fork_lock_wait_timeout_keeps_zygote(launchers):
    launcher = launchers()
    kept = current(launcher)
    with launcher._fork_lock:
        with pytest.raises(ScanWorkerFailed, match="^scan worker fork lock wait passed the deadline$"):
            launched(launcher, budget=0.1)
    assert current(launcher) is kept
    assert ended(launched(launcher)) == 0
    assert launcher.stats()["zygote_starts"] == 1


def test_fork_reply_fixed_timeout_kills_zygote(launchers, no_child_left):
    launcher = launchers("stalled_reply")
    old = current(launcher)
    began = time.monotonic()
    with pytest.raises(ScanWorkerFailed, match="^scan zygote sent no fork reply within 2000 ms" + NEW_ZYGOTE):
        launched(launcher)
    assert 2.0 <= time.monotonic() - began < 3.0
    assert old.process.returncode == -signal.SIGKILL
    assert launcher.stats()["strays_reaped"] == 1
    eventually(lambda: current(launcher) is not None)
    assert current(launcher).generation == 1
    assert child_pids() - no_child_left == {zygote_pid(launcher)}


def test_zygote_pidfd_readable_is_death():
    control, theirs = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    process = subprocess.Popen([sys.executable, "-I", "-c", ""], stdin=subprocess.DEVNULL)
    dead = Zygote(process, control, 0)
    request_read, request_write = os.pipe()
    try:
        os.waitid(os.P_PID, process.pid, os.WEXITED | os.WNOWAIT)
        dead.request((request_read, request_write))
        with pytest.raises(ZygoteDied, match="^exited$"):
            dead.reply(time.monotonic() + WAIT)
    finally:
        os.close(request_read)
        os.close(request_write)
        dead.reap()
        theirs.close()


def test_zygote_that_exits_without_reading_the_request_is_death():
    control, theirs = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    process = subprocess.Popen([sys.executable, "-I", "-c", ""], stdin=subprocess.DEVNULL)
    dead = Zygote(process, control, 0)
    request_read, request_write = os.pipe()
    try:
        dead.request((request_read, request_write))
        theirs.close()
        with pytest.raises(ZygoteDied, match="^reset its control socket: Connection reset by peer$"):
            dead.reply(time.monotonic() + WAIT)
    finally:
        os.close(request_read)
        os.close(request_write)
        dead.reap()


def test_zygote_deaths_between_single_forks_grow_the_backoff_to_its_cap(launchers):
    launcher = launchers()
    for _ in range(5):
        assert ended(launched(launcher)) == 0
        os.kill(zygote_pid(launcher), signal.SIGKILL)
        with pytest.raises(ScanWorkerFailed, match=NEW_ZYGOTE):
            launched(launcher)
    assert launcher._troubles == 5
    assert zygote._backoff(launcher._troubles) == REPLACE_BACKOFF * 2**4
    eventually(lambda: current(launcher) is not None)
    for _ in range(zygote.STABLE_FORKS - 1):
        assert ended(launched(launcher)) == 0
    assert launcher._troubles == 5
    assert ended(launched(launcher)) == 0
    assert launcher._troubles == 0


def test_fork_failed_reply_keeps_zygote(launchers):
    launcher = launchers("pid_zero")
    kept = current(launcher)
    with pytest.raises(ScanWorkerFailed, match="^scan zygote could not fork a worker$"):
        launched(launcher)
    assert current(launcher) is kept
    assert launcher.stats()["sweeps"] == 1
    assert launcher._troubles == 0


@pytest.mark.parametrize(
    ("hook", "refusal"),
    [("own_pid", "which is already in use"), ("pid_one", "which is not a child of the custodian")],
)
def test_duplicate_pid_refused(launchers, hook, refusal):
    launcher = launchers(hook)
    old = current(launcher)
    with pytest.raises(ScanWorkerFailed, match=rf"^scan zygote reported pid \d+, {refusal}" + NEW_ZYGOTE):
        launched(launcher)
    assert old.process.returncode == -signal.SIGKILL
    assert launcher.stats()["sweeps"] == 1
    eventually(lambda: current(launcher) is not None)
    assert current(launcher).generation == 1


def test_zygote_eof_restarts_after_backoff(launchers):
    launcher = launchers()
    old = zygote_pid(launcher)
    os.kill(old, signal.SIGKILL)
    os.waitid(os.P_PID, old, os.WEXITED | os.WNOWAIT)
    with pytest.raises(ScanWorkerFailed, match=NEW_ZYGOTE):
        launched(launcher)
    failed = time.monotonic()
    process, generation = launcher.launch(time.monotonic() + WAIT)
    assert time.monotonic() - failed >= REPLACE_BACKOFF
    assert generation == 1
    assert ended(process) == 0
    assert zygote_pid(launcher) != old
    assert launcher.stats()["zygote_starts"] == 2


def test_stats_line_at_close(pools, caplog):
    workers = pools(1)
    assert workers.strings(SMALL, TENANT) == b"a\0b"
    assert len(settled(workers)) == 1
    with caplog.at_level(logging.INFO, logger="agent_bailiff.custodian.scan_workers"):
        workers.close()
    (line,) = [
        record.getMessage() for record in caplog.records if record.getMessage().startswith("scan worker stats: ")
    ]
    stats = json.loads(line.removeprefix("scan worker stats: "))
    assert set(stats) == STATS
    assert stats["zygote_starts"] == 1
    assert stats["forks"] == 1
    assert stats["on_demand_starts"] == 0
    assert stats["sweeps"] == 1
    assert stats["sweep_max_ms"] > 0


def test_unconfined_linux_uses_spawn_launcher():
    assert isinstance(ScanWorkers(1, confined=False)._launcher, scan_workers.SpawnLauncher)


def test_rotation_builds_outside_fork_lock(launchers):
    launcher = launchers("slow_ready")
    launcher.failed(0)
    began = time.monotonic()
    for _ in range(3):
        forked = time.monotonic()
        process, generation = launcher.launch(time.monotonic() + WAIT)
        assert time.monotonic() - forked < SLOW_READY / 2
        assert generation == 0
        assert ended(process) == 0
    assert time.monotonic() - began < SLOW_READY
    assert building(launcher) is not None
    rotated_to(launcher, 1)
    assert launcher.stats()["zygote_starts"] == 2
    assert launcher.stats()["forks"] == 3


def test_failure_rotation_capped_per_second(launchers):
    clock = Clock()
    launcher = launchers(clock=clock)
    for _ in range(10):
        launcher.failed(0)
        clock.now += 0.09
    rotated_to(launcher, 1)
    assert launcher.stats()["failure_rotations"] == 1
    launcher.failed(1)
    assert building(launcher) is None
    assert ended(launched(launcher)) == 0
    assert building(launcher) is None
    assert launcher.stats()["failure_rotations"] == 1
    clock.now = 1001.0
    process, generation = launcher.launch(time.monotonic() + WAIT)
    assert generation == 1
    assert ended(process) == 0
    assert launcher.stats()["failure_rotations"] == 2
    rotated_to(launcher, 2)
    assert launcher.stats()["zygote_starts"] == 3
    assert launcher._failed_generation < launcher._generation


def test_failure_in_the_swap_window_rotates_again(launchers):
    clock = Clock()
    launcher = launchers(clock=clock)

    def failed_at_swap(generation):
        if generation == 1:
            clock.now += 2.0
            launcher.failed(1)

    launcher._on_rotated = failed_at_swap
    launcher.failed(0)
    rotated_to(launcher, 2)
    stats = launcher.stats()
    assert stats["failure_rotations"] == 2
    assert stats["zygote_starts"] == stats["failure_rotations"] + 1


def test_rotation_requests_coalesce_while_building(launchers):
    clock = Clock()
    launcher = launchers("slow_ready", clock=clock)
    launcher.failed(0)
    first = building(launcher)
    assert first is not None
    clock.now += 2.0
    launcher.failed(0)
    clock.now += zygote.ROTATE_AGE
    process, generation = launcher.launch(time.monotonic() + WAIT)
    assert generation == 0
    assert ended(process) == 0
    assert building(launcher) is first
    assert launcher.stats()["failure_rotations"] == 1
    rotated_to(launcher, 1)
    assert launcher.stats()["zygote_starts"] == 2
    assert launcher.stats()["failure_rotations"] == 1


def test_builder_thread_start_failure_marks_pending(launchers, monkeypatch, caplog):
    launcher = launchers()

    def refuse(thread):
        raise RuntimeError("can't start new thread")

    with monkeypatch.context() as patched:
        patched.setattr(threading.Thread, "start", refuse)
        with caplog.at_level(logging.WARNING, logger="agent_bailiff.custodian.zygote"):
            launcher.failed(0)
    assert building(launcher) is None
    assert launcher._failed_generation == 0
    assert launcher.stats()["failure_rotations"] == 0
    assert "1 scan zygote builds not started (1 since start), the last: can't start new thread" in caplog.messages
    assert ended(launched(launcher)) == 0
    assert launcher.stats()["failure_rotations"] == 1
    rotated_to(launcher, 1)


def test_rotation_after_128_forks(launchers):
    assert zygote.ROTATE_FORKS == 128
    launcher = launchers()
    for _ in range(128):
        assert ended(launched(launcher)) == 0
    assert building(launcher) is None
    process, generation = launcher.launch(time.monotonic() + WAIT)
    assert generation == 0
    assert ended(process) == 0
    rotated_to(launcher, 1)
    assert launcher.stats()["zygote_starts"] == 2
    assert launcher.stats()["failure_rotations"] == 0


def test_rotation_after_60_seconds(launchers):
    assert zygote.ROTATE_AGE == 60.0
    clock = Clock()
    launcher = launchers(clock=clock)
    clock.now += 59.9
    assert ended(launched(launcher)) == 0
    assert building(launcher) is None
    clock.now += 0.1
    process, generation = launcher.launch(time.monotonic() + WAIT)
    assert generation == 0
    assert ended(process) == 0
    rotated_to(launcher, 1)
    assert launcher.stats()["zygote_starts"] == 2


def test_rotation_closes_the_old_zygote(launchers, no_child_left):
    launcher = launchers()
    old = current(launcher)
    launcher.failed(0)
    rotated_to(launcher, 1)
    assert old.process.returncode == 0
    assert child_pids() - no_child_left == {zygote_pid(launcher)}


def test_rotation_changes_hash_secret_and_libc_address(launchers):
    launcher = launchers("report")
    first = report_of(launched(launcher))
    second = report_of(launched(launcher))
    launcher.failed(0)
    rotated_to(launcher, 1)
    third = report_of(launched(launcher))
    assert (first["hash"], first["libc"]) == (second["hash"], second["libc"])
    assert first["hash"] != third["hash"]
    assert first["libc"] != third["libc"]


def test_sweep_runs_on_death_pid0_post_reply_error_and_rotation(launchers, monkeypatch):
    died = launchers()
    old = zygote_pid(died)
    os.kill(old, signal.SIGKILL)
    os.waitid(os.P_PID, old, os.WEXITED | os.WNOWAIT)
    with pytest.raises(ScanWorkerFailed, match=NEW_ZYGOTE):
        launched(died)
    assert died.stats()["sweeps"] == 1
    rotated_to(died, 1)
    assert died.stats()["sweeps"] == 2

    refused = launchers("pid_zero")
    with pytest.raises(ScanWorkerFailed, match="^scan zygote could not fork a worker$"):
        launched(refused)
    assert refused.stats()["sweeps"] == 1

    unregistered = launchers()
    opened = os.pidfd_open
    calls = []

    def first_refused(pid, flags=0):
        calls.append(pid)
        if len(calls) == 1:
            raise OSError(errno.EMFILE, os.strerror(errno.EMFILE))
        return opened(pid, flags)

    with monkeypatch.context() as patched:
        patched.setattr(zygote.os, "pidfd_open", first_refused)
        with pytest.raises(ScanWorkerFailed, match="could not be registered"):
            launched(unregistered)
    assert unregistered.stats()["sweeps"] == 1

    rotated = launchers()
    rotated.failed(0)
    rotated_to(rotated, 1)
    assert rotated.stats()["sweeps"] == 1


def test_zygote_rotation_discards_older_idle_workers(pools):
    workers = pools(2)
    assert [slot.generation for slot in settled(workers)] == [0, 0]
    workers._launcher.failed(0)
    rotated_to(workers._launcher, 1)
    eventually(lambda: [slot.generation for slot in settled(workers)] == [1, 1])


def test_hostile_mix_load(pools):
    workers = pools(4, ZygoteLauncher(hooked("marker")))
    tenants = ("hostile", "clean-1", "clean-2", "clean-3")
    outcomes = {tenant: [] for tenant in tenants}

    def client(tenant):
        result = HOSTILE if tenant == "hostile" else SMALL
        for _ in range(150):
            try:
                outcome = workers.strings(result, tenant)
            except ScanWorkerFailed as error:
                outcome = str(error)
            outcomes[tenant].append(outcome)

    clients = [threading.Thread(target=client, args=(tenant,)) for tenant in tenants]
    for thread in clients:
        thread.start()
    for thread in clients:
        thread.join()
    assert sum(len(outcome) for outcome in outcomes.values()) == 600
    for tenant in tenants[1:]:
        assert set(outcomes[tenant]) == {b"a\0b"}
    assert outcomes["hostile"][:3] == [SIGSYS_AT_SCAN] * 3
    assert set(outcomes["hostile"][3:]) == {OVER_BUDGET}
    assert 1 <= workers._launcher.stats()["failure_rotations"] <= 3
    slots = settled(workers)
    assert len(slots) == 4
    assert all(isinstance(slot, ScanWorker) for slot in slots)
    workers.close()
    assert zombies() == []


def pid_of(slot):
    return slot._process.pid


def test_a_zygote_worker_serves_one_tenant_up_to_its_result_cap_from_one_filtered_process(pools):
    workers = pools(1)
    (worker,) = settled(workers)
    own = status_count("self", "Seccomp_filters")
    for _ in range(scan_workers.REUSE_RESULTS - 1):
        assert workers.strings(SMALL, TENANT) == b"a\0b"
        assert settled(workers) == [worker]
        assert status_count(str(pid_of(worker)), "Seccomp_filters") == own + 1
    assert workers.strings(SMALL, TENANT) == b"a\0b"
    (fresh,) = settled(workers)
    assert fresh is not worker
    assert fresh.tenant is None
    assert pid_of(fresh) != pid_of(worker)


def test_zygote_rotation_retires_workers_bound_to_a_tenant(pools):
    workers = pools(2)
    assert workers.strings(SMALL, TENANT) == b"a\0b"
    assert sorted(slot.tenant or "" for slot in settled(workers)) == ["", TENANT]
    workers._launcher.failed(0)
    rotated_to(workers._launcher, 1)
    eventually(lambda: [(slot.generation, slot.tenant) for slot in settled(workers)] == [(1, None), (1, None)])


def test_a_bound_worker_past_its_age_after_a_quiet_period_is_replaced_without_refusing_the_next_result(
    pools, monkeypatch
):
    monkeypatch.setattr(scan_workers, "REUSE_AGE", 0.3)
    workers = pools(1)
    assert workers.strings(SMALL, TENANT) == b"a\0b"
    (bound,) = settled(workers)
    time.sleep(0.4)
    assert workers.strings(SMALL, TENANT) == b"a\0b"
    (current,) = settled(workers)
    assert pid_of(current) != pid_of(bound)
    assert current.uses == 1
