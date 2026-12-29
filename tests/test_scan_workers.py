import errno
import inspect
import json
import logging
import os
import random
import re
import signal
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest

from agent_bailiff import scan_worker
from agent_bailiff.custodian import scan_workers
from agent_bailiff.custodian.scan_workers import (
    ADDRESS_SPACE_BYTES,
    START_DEADLINE,
    IdleWorkers,
    ResultUnreadable,
    ScanOverloaded,
    ScanWorker,
    ScanWorkerFailed,
    ScanWorkers,
    SpawnLauncher,
    TenantFailures,
    worker_command,
)
from agent_bailiff.scan_filter import FilterUnavailable, status_count
from agent_bailiff.scan_worker import MAX_RESULT_BYTES

PACKAGE_ROOT = worker_command(5.0, confine=False)[4]
linux = pytest.mark.skipif(sys.platform != "linux", reason="seccomp filters install only on Linux")
STUB = str(Path(__file__).with_name("scan_worker_stub.py"))
STUCK_DEADLINE = 0.5
UNHURRIED_START = 30.0
SLACK = 2.5
TENANT = "tenant-a"
SMALL = b'{"a": "b"}'
NEARLY_FULL = json.dumps({"text": "x" * (MAX_RESULT_BYTES - 100)}).encode()
DIFFERENT_LIMITS = "resolved different code or parse limits than the custodian"
OVER_BUDGET = "scan worker not used: the tenant is over its scan failure budget"
IN_FLIGHT = "scan worker not used: the tenant's scans in flight held the rest of its failure budget until the deadline"
SIGSYS_AT_SCAN = "scan worker closed its output; the child hit the scan filter (unlisted syscall)"


class Clock:
    def __init__(self):
        self.now = 0.0

    def __call__(self):
        return self.now


def stub_command(runs, behaviours):
    return (sys.executable, "-I", STUB, PACKAGE_ROOT, str(runs), *behaviours)


def spawned(command):
    return ScanWorker(*SpawnLauncher(command).launch(time.monotonic() + UNHURRIED_START))


def child_pids():
    if sys.platform == "linux":
        return {pid for pid in map(int, filter(str.isdigit, os.listdir("/proc"))) if parent_of(pid) == os.getpid()}
    with subprocess.Popen(["ps", "-A", "-o", "pid=,ppid="], stdout=subprocess.PIPE, text=True) as listing:
        pairs = [line.split() for line in listing.stdout]
    return {int(child) for child, parent in pairs if int(parent) == os.getpid()} - {listing.pid}


def parent_of(pid):
    try:
        stat = Path(f"/proc/{pid}/stat").read_text()
    except (FileNotFoundError, ProcessLookupError):
        return None
    return int(stat.rsplit(")", 1)[1].split()[1])


@pytest.fixture(autouse=True)
def assert_no_child_is_left():
    before = child_pids()

    def check():
        assert child_pids() <= before

    yield check
    check()


@pytest.fixture
def runs(tmp_path):
    directory = tmp_path / "runs"
    directory.mkdir()
    return directory


@pytest.fixture
def stubbed(runs):
    opened = []

    def start(*behaviours, count=1, deadline=5.0):
        workers = ScanWorkers(
            count,
            deadline,
            start_deadline=UNHURRIED_START,
            confined=False,
            launcher=SpawnLauncher(stub_command(runs, behaviours)),
        )
        opened.append(workers)
        workers.start()
        return workers

    yield start
    for workers in opened:
        workers.close()


class RotatingLauncher(SpawnLauncher):
    def __init__(self, command):
        super().__init__(command)
        self.generation = 0
        self.failures = 0
        self.failed_generations = []
        self.on_rotated = None

    def start(self, deadline, on_rotated):
        self.on_rotated = on_rotated

    def failed(self, generation):
        self.failures += 1
        self.failed_generations.append(generation)

    def launch(self, deadline):
        process, _generation = super().launch(deadline)
        return process, self.generation

    def rotate(self):
        self.generation += 1
        self.on_rotated(self.generation)


@pytest.fixture
def single_use(monkeypatch):
    monkeypatch.setattr(scan_workers, "REUSE_RESULTS", 1)


@pytest.fixture
def rotating(runs):
    opened = []

    def start(*behaviours, count=1):
        launcher = RotatingLauncher(stub_command(runs, behaviours))
        workers = ScanWorkers(count, start_deadline=UNHURRIED_START, confined=False, launcher=launcher)
        opened.append(workers)
        workers.start()
        return workers, launcher

    yield start
    for workers in opened:
        workers.close()


def started(runs):
    return len(os.listdir(runs))


def notes(runs, run):
    return (runs / str(run)).read_text().split()


def pid(runs, run):
    return int(notes(runs, run)[0])


def wait_until_busy(runs, run):
    while "busy" not in notes(runs, run):
        time.sleep(0.01)


def eventually(condition):
    limit = time.monotonic() + 10
    while not condition():
        assert time.monotonic() < limit
        time.sleep(0.01)


def settled(workers):
    with workers._lock:
        assert workers._replaced.wait_for(lambda: workers._replacing == 0, timeout=10)
        return workers._idle.slots()


def kinds(slots):
    return [type(slot) for slot in slots]


def gone(runs, run):
    try:
        os.kill(pid(runs, run), 0)
    except ProcessLookupError:
        return True
    return False


def failures_of(workers, result):
    failures = []

    def scan():
        try:
            workers.strings(result, TENANT)
        except ScanWorkerFailed as error:
            failures.append(str(error))

    thread = threading.Thread(target=scan)
    thread.start()
    return thread, failures


@pytest.mark.parametrize(("confine", "confinement"), [(True, "confined"), (False, "unconfined")])
def test_the_worker_command_runs_this_package_in_isolated_mode(confine, confinement):
    executable, isolated, _flag, _bootstrap, package_root, address_space, deadline, asked = worker_command(5.0, confine)
    assert (executable, isolated, address_space, deadline) == (sys.executable, "-I", str(ADDRESS_SPACE_BYTES), "5.0")
    assert asked == confinement
    assert os.path.samefile(os.path.join(package_root, "agent_bailiff", "scan_worker.py"), scan_worker.__file__)


def test_workers_off_linux_start_from_a_spawn_launcher(monkeypatch):
    monkeypatch.setattr(scan_workers.sys, "platform", "darwin")
    launcher = ScanWorkers(1, confined=False)._launcher
    assert isinstance(launcher, SpawnLauncher)
    assert launcher._command == worker_command(scan_workers.SCAN_DEADLINE, confine=False)


def test_closing_spawned_workers_logs_their_stats(stubbed, caplog):
    workers = stubbed()
    with caplog.at_level(logging.INFO, logger="agent_bailiff.custodian.scan_workers"):
        workers.close()
    assert (
        'scan worker stats: {"evicted_bound": 0, "idle_wait_p99_ms": 0.0, '
        '"idle_wait_samples": 0, "on_demand_starts": 0, "overloaded_scans": 0, "retire_p99_ms": 0.0, '
        '"retired_at_cap": 0, "retired_for_spares": 0, "retired_on_echo_or_unreadable": 0, '
        '"reuse_hit_rate": 0.0, "reused_scans": 0, "scans": 0, "start_failures": 0}'
    ) in caplog.messages


def test_closing_workers_logs_how_long_scans_waited_for_an_idle_worker_and_retired_it(single_use, stubbed, caplog):
    workers = stubbed()
    for _ in range(3):
        assert workers.strings(SMALL, TENANT) == b"a\0b"
    with caplog.at_level(logging.INFO, logger="agent_bailiff.custodian.scan_workers"):
        workers.close()
    (line,) = [message for message in caplog.messages if message.startswith("scan worker stats: ")]
    stats = json.loads(line.removeprefix("scan worker stats: "))
    assert stats["idle_wait_samples"] == 3
    assert stats["idle_wait_p99_ms"] >= 0.0
    assert stats["retire_p99_ms"] > 0.0


def failed_at(failures, clock, tenant, second):
    clock.now = second
    failures.admit(tenant, second)
    failures.settle(tenant, failed=True)


def test_tenant_budget_window_rolls():
    clock = Clock()
    failures = TenantFailures(clock=clock)
    for second in (0.0, 10.0, 20.0):
        failed_at(failures, clock, TENANT, second)
    clock.now = 59.9
    with pytest.raises(ScanWorkerFailed, match=f"^{OVER_BUDGET}$"):
        failures.admit(TENANT, 59.9)
    failures.admit("tenant-b", 59.9)
    failures.settle("tenant-b", failed=False)
    clock.now = 60.0
    failures.admit(TENANT, 60.0)
    with pytest.raises(ScanWorkerFailed, match=f"^{IN_FLIGHT}$"):
        failures.admit(TENANT, 60.0)
    failures.settle(TENANT, failed=False)
    assert failures._in_flight == {}


def test_tenant_failures_stay_within_the_budget_across_a_window_edge():
    clock = Clock()
    failures = TenantFailures(clock=clock)
    accepted = []
    for second in (0.0, 58.0, 59.0, 60.0, 61.0, 62.0):
        try:
            failed_at(failures, clock, TENANT, second)
        except ScanWorkerFailed:
            continue
        accepted.append(second)
    assert accepted == [0.0, 58.0, 59.0, 60.0]
    assert max(sum(began <= second < began + 60.0 for second in accepted) for began in accepted) == 3


def test_tenant_scans_in_flight_hold_the_rest_of_the_budget_until_they_settle():
    failures = TenantFailures()
    for _ in range(3):
        failures.admit(TENANT, time.monotonic() + 1.0)
    with pytest.raises(ScanWorkerFailed, match=f"^{IN_FLIGHT}$"):
        failures.admit(TENANT, time.monotonic() + 0.1)
    failures.admit("tenant-b", time.monotonic())
    settler = threading.Timer(0.1, failures.settle, args=(TENANT, False))
    settler.start()
    began = time.monotonic()
    failures.admit(TENANT, time.monotonic() + 5.0)
    settler.join()
    assert 0.05 < time.monotonic() - began < 1.0
    assert failures._in_flight == {TENANT: 3, "tenant-b": 1}


def test_tenant_budget_prunes_ended_failures_on_each_failure():
    clock = Clock()
    failures = TenantFailures(clock=clock)
    failed_at(failures, clock, TENANT, 0.0)
    failed_at(failures, clock, "tenant-b", 30.0)
    failed_at(failures, clock, "tenant-c", 61.0)
    assert set(failures._failures) == {"tenant-b", "tenant-c"}
    assert failures._in_flight == {}


def test_concurrent_scans_of_one_tenant_fail_at_most_its_budget(rotating):
    workers, launcher = rotating(*["sigsys_when_all_busy"] * 8, count=8)
    together = threading.Barrier(8)
    outcomes = []

    def scan():
        together.wait()
        try:
            outcomes.append(workers.strings(SMALL, TENANT))
        except ScanWorkerFailed as error:
            outcomes.append(str(error))

    clients = [threading.Thread(target=scan) for _ in range(8)]
    for client in clients:
        client.start()
    for client in clients:
        client.join()
    assert sorted(outcomes) == sorted([SIGSYS_AT_SCAN] * 3 + [OVER_BUDGET] * 5)
    assert launcher.failures == 3


def test_tenant_over_budget_refused_without_rotation(rotating, runs):
    workers, launcher = rotating(*["sigsys_at_scan"] * 3)
    for _ in range(3):
        with pytest.raises(ScanWorkerFailed, match=r"the child hit the scan filter \(unlisted syscall\)$"):
            workers.strings(SMALL, TENANT)
    assert launcher.failures == 3
    assert kinds(settled(workers)) == [ScanWorker]
    with pytest.raises(ScanWorkerFailed, match="^scan worker not used: the tenant is over its scan failure budget$"):
        workers.strings(SMALL, TENANT)
    assert launcher.failures == 3
    assert started(runs) == 4
    assert workers.strings(SMALL, "tenant-b") == b"a\0b"


def test_a_deadline_overrun_charges_no_tenant_and_requests_no_rotation(runs):
    launcher = RotatingLauncher(stub_command(runs, ["never_replies"] * 5))
    workers = ScanWorkers(1, STUCK_DEADLINE, UNHURRIED_START, confined=False, launcher=launcher)
    workers.start()
    try:
        for _ in range(4):
            began = time.monotonic()
            with pytest.raises(
                ScanWorkerFailed, match="^scan worker reply passed the deadline; the child was still running$"
            ):
                workers.strings(SMALL, TENANT)
            assert time.monotonic() - began < STUCK_DEADLINE + SLACK
        assert launcher.failures == 0
        assert workers._tenant_failures._failures == {}
        assert workers._overloaded == 4
    finally:
        workers.close()


def test_unreadable_results_charge_no_tenant_and_request_no_rotation(rotating):
    workers, launcher = rotating()
    for _ in range(4):
        with pytest.raises(ResultUnreadable):
            workers.strings(b"[1]", TENANT)
    assert launcher.failures == 0
    assert workers.strings(SMALL, TENANT) == b"a\0b"


def test_start_failure_charges_no_tenant(single_use, rotating):
    workers, launcher = rotating("serve", "dies_at_probe", "dies_at_probe")
    assert workers.strings(SMALL, TENANT) == b"a\0b"
    assert settled(workers) == [None]
    with pytest.raises(ScanWorkerFailed):
        workers.strings(SMALL, TENANT)
    assert launcher.failures == 2
    assert workers._tenant_failures._failures == {}
    assert workers._tenant_failures._in_flight == {}


def test_a_failure_names_the_generation_of_its_worker(rotating):
    workers, launcher = rotating("serve", "sigsys_at_scan", "dies_at_probe", "dies_at_probe")
    launcher.rotate()
    assert [slot.generation for slot in settled(workers)] == [1]
    with pytest.raises(ScanWorkerFailed, match=f"^{re.escape(SIGSYS_AT_SCAN)}$"):
        workers.strings(SMALL, TENANT)
    assert settled(workers) == [None]
    launcher.generation = 2
    with pytest.raises(ScanWorkerFailed):
        workers.strings(SMALL, "tenant-b")
    assert launcher.failed_generations == [1, 1, 2]


def test_the_zygote_module_refuses_to_load_off_linux_even_with_asserts_off():
    package_root = os.path.dirname(os.path.dirname(os.path.dirname(scan_workers.__file__)))
    loaded = subprocess.run(
        [
            sys.executable,
            "-I",
            "-O",
            "-c",
            f"import sys; sys.path.insert(0, {package_root!r}); "
            "import agent_bailiff.custodian.scan_workers, agent_bailiff.reported_count, agent_bailiff.scan_zygote, "
            "agent_bailiff.strict_json, array, ctypes, socket; "
            "sys.platform = 'darwin'; import agent_bailiff.custodian.zygote",
        ],
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert loaded.returncode == 1
    assert loaded.stderr.strip().endswith("ImportError: the scan zygote runs only on Linux")


def test_rotation_discards_older_idle_at_swap(rotating, runs):
    workers, launcher = rotating(count=2)
    assert [slot.generation for slot in settled(workers)] == [0, 0]
    launcher.rotate()
    assert [slot.generation for slot in settled(workers)] == [1, 1]
    assert gone(runs, 0)
    assert gone(runs, 1)


def test_borrow_discards_late_older_generation(rotating, runs):
    workers, launcher = rotating()
    with workers._lock:
        late = workers._idle.take_fresh()
    launcher.rotate()
    with workers._lock:
        workers._idle.put_fresh(late)
    assert workers.strings(SMALL, TENANT) == b"a\0b"
    assert gone(runs, 0)
    assert workers._on_demand == 1
    assert [slot.generation for slot in settled(workers)] == [1]


def test_real_workers_return_the_strings_of_a_result(assert_no_child_is_left):
    workers = ScanWorkers(2, start_deadline=UNHURRIED_START, confined=False)
    workers.start()
    try:
        answers = [
            workers.strings(b'{"a": "b"}', TENANT),
            workers.strings(b'{"c": ["d"]}', TENANT),
            workers.strings(b"{}", TENANT),
        ]
        assert answers == [b"a\0b", b"c\0d", b""]
        assert len(workers.strings(NEARLY_FULL, TENANT)) == len("text") + 1 + MAX_RESULT_BYTES - 100
    finally:
        workers.close()
    assert_no_child_is_left()


@pytest.mark.parametrize("count", [0, -1, True, 1.5])
def test_a_worker_count_below_one_is_refused(count):
    with pytest.raises(ValueError):
        ScanWorkers(count, confined=False)


@pytest.mark.parametrize("argument", ["deadline", "start_deadline"])
@pytest.mark.parametrize("seconds", [0, -1.0, True, float("nan"), float("inf"), "2"])
def test_a_deadline_that_is_not_a_finite_positive_number_is_refused(argument, seconds):
    with pytest.raises(ValueError, match=f"^{argument} must be a finite number of seconds above 0$"):
        ScanWorkers(1, confined=False, **{argument: seconds})


def test_a_worker_at_its_result_cap_retires_and_a_replacement_refills_the_slot(single_use, stubbed, runs):
    workers = stubbed()
    assert workers.strings(SMALL, TENANT) == b"a\0b"
    assert kinds(settled(workers)) == [ScanWorker]
    assert gone(runs, 0)
    assert started(runs) == 2
    assert workers.strings(SMALL, TENANT) == b"a\0b"
    settled(workers)
    assert gone(runs, 1)


def test_a_worker_at_its_result_cap_is_killed_before_its_result_returns_and_reaped_off_the_scan_path(
    single_use, stubbed, monkeypatch
):
    workers = stubbed()
    events = []
    terminate = ScanWorker.terminate
    discard = ScanWorker.discard
    monkeypatch.setattr(ScanWorker, "terminate", lambda self: (events.append("killed"), terminate(self))[1])
    monkeypatch.setattr(
        ScanWorker,
        "discard",
        lambda self: (events.append(("reaped", threading.current_thread() is threading.main_thread())), discard(self))[
            1
        ],
    )
    assert workers.strings(SMALL, TENANT) == b"a\0b"
    events.append("returned")
    settled(workers)
    assert events[0] == "killed"
    assert "returned" in events
    assert ("reaped", False) in events
    assert ("reaped", True) not in events


def test_an_unreadable_result_retires_its_worker_and_a_replacement_refills_the_slot(stubbed, runs):
    workers = stubbed()
    with pytest.raises(ResultUnreadable):
        workers.strings(b"[1]", TENANT)
    assert kinds(settled(workers)) == [ScanWorker]
    assert gone(runs, 0)
    assert started(runs) == 2


def test_a_replacement_thread_that_cannot_start_gives_its_slot_back_empty(
    single_use, stubbed, runs, monkeypatch, caplog
):
    workers = stubbed()

    def refuse(thread):
        raise RuntimeError("can't start new thread")

    with monkeypatch.context() as patched:
        patched.setattr(threading.Thread, "start", refuse)
        assert workers.strings(SMALL, TENANT) == b"a\0b"
    assert settled(workers) == [None]
    assert "the last: scan worker replacement not started: can't start new thread" in caplog.text
    assert workers.strings(SMALL, TENANT) == b"a\0b"
    assert kinds(settled(workers)) == [ScanWorker]
    assert started(runs) == 3


def test_a_replacement_whose_child_cannot_start_gives_its_slot_back_empty(
    single_use, stubbed, runs, monkeypatch, caplog
):
    workers = stubbed()

    def refuse(*args, **kwargs):
        raise OSError(errno.EAGAIN, os.strerror(errno.EAGAIN))

    with monkeypatch.context() as patched:
        patched.setattr(subprocess, "Popen", refuse)
        assert workers.strings(SMALL, TENANT) == b"a\0b"
        assert settled(workers) == [None]
    assert f"the last: scan worker could not be started: {os.strerror(errno.EAGAIN)}" in caplog.text
    assert workers.strings(SMALL, TENANT) == b"a\0b"
    assert kinds(settled(workers)) == [ScanWorker]
    assert started(runs) == 3


def test_an_unexpected_error_in_a_replacement_gives_its_slot_back_empty_and_reaches_the_thread_hook(
    single_use, stubbed, runs, monkeypatch, assert_no_child_is_left
):
    workers = stubbed()
    hooked = threading.Event()
    raised = []

    def exhausted(self, deadline, filters):
        raise MemoryError

    def hook(failure):
        raised.append(failure.exc_type)
        hooked.set()

    with monkeypatch.context() as patched:
        patched.setattr(ScanWorker, "await_ready", exhausted)
        patched.setattr(threading, "excepthook", hook)
        assert workers.strings(SMALL, TENANT) == b"a\0b"
        assert settled(workers) == [None]
        assert hooked.wait(10)
    assert raised == [MemoryError]
    assert workers.strings(SMALL, TENANT) == b"a\0b"
    assert kinds(settled(workers)) == [ScanWorker]


def test_closing_while_a_replacement_starts_returns_once_it_ends_without_a_warning(
    single_use, stubbed, runs, caplog, assert_no_child_is_left
):
    workers = stubbed("serve", "hang")
    assert workers.strings(SMALL, TENANT) == b"a\0b"
    eventually(lambda: started(runs) == 2 and notes(runs, 1))
    began = time.monotonic()
    workers.close()
    assert time.monotonic() - began < SLACK
    assert workers._replacing == 0
    assert gone(runs, 1)
    assert "scan worker failures" not in caplog.text
    assert_no_child_is_left()


def test_replacements_back_off_after_consecutive_failures_and_reset_after_a_start(
    single_use, stubbed, runs, monkeypatch
):
    workers = stubbed(*["serve", "exits_before_ready"] * 6)
    waits = []

    class Recording:
        def wait(self, timeout):
            waits.append(timeout)
            return False

        def set(self):
            pass

    monkeypatch.setattr(workers, "_closing", Recording())
    for _ in range(8):
        assert workers.strings(SMALL, TENANT) == b"a\0b"
    assert kinds(settled(workers)) == [ScanWorker]
    assert waits == [0.125, 0.25, 0.5, 1.0, 2.0, 2.0]
    assert started(runs) == 15


def test_closing_during_a_replacement_backoff_does_not_wait_it_out(
    single_use, stubbed, runs, monkeypatch, assert_no_child_is_left
):
    monkeypatch.setattr(scan_workers, "REPLACE_BACKOFF", 30.0)
    workers = stubbed("serve", "exits_before_ready")
    assert workers.strings(SMALL, TENANT) == b"a\0b"
    assert settled(workers) == [None]
    assert workers.strings(SMALL, TENANT) == b"a\0b"
    began = time.monotonic()
    workers.close()
    assert time.monotonic() - began < SLACK
    assert workers._replacing == 0
    assert started(runs) == 3
    assert_no_child_is_left()


@pytest.mark.parametrize(
    ("behaviour", "problem"),
    [
        ("never_replies", "reply passed the deadline; the child was still running"),
        ("trailing_byte", "sent bytes after its reply; the child was still running"),
        ("unknown_status", "sent an unknown status; the child was still running"),
        ("second_ready", "answered a result with a ready frame; the child was still running"),
        ("oversize_text", "sent a reply over the size cap; the child was still running"),
        ("unreadable_with_a_body", "sent a reply over the size cap; the child was still running"),
        ("exits_mid_reply", "closed its output; the child exited with status 7"),
    ],
)
def test_a_worker_that_breaks_the_exchange_fails_the_scan_and_the_next_result_replaces_it(
    single_use, stubbed, runs, behaviour, problem
):
    workers = stubbed(behaviour, deadline=STUCK_DEADLINE)
    began = time.monotonic()
    with pytest.raises(ScanWorkerFailed, match=f"^scan worker {problem}$"):
        workers.strings(SMALL, TENANT)
    assert time.monotonic() - began < STUCK_DEADLINE + SLACK
    settled(workers)
    assert gone(runs, 0)
    assert workers.strings(SMALL, TENANT) == b"a\0b"
    assert workers.strings(SMALL, TENANT) == b"a\0b"
    settled(workers)
    assert started(runs) == 4


def test_a_worker_that_does_not_read_fails_the_scan_at_the_deadline(stubbed, runs):
    workers = stubbed("idle", deadline=STUCK_DEADLINE)
    began = time.monotonic()
    with pytest.raises(ScanWorkerFailed, match="write passed the deadline; the child was still running"):
        workers.strings(NEARLY_FULL, TENANT)
    assert STUCK_DEADLINE <= time.monotonic() - began < STUCK_DEADLINE + SLACK
    settled(workers)
    assert started(runs) == 2


def test_a_failing_worker_returns_its_refusal_at_the_deadline_without_waiting_for_its_replacement(stubbed, runs):
    workers = stubbed("never_replies", "hang", deadline=STUCK_DEADLINE)
    began = time.monotonic()
    with pytest.raises(ScanWorkerFailed, match="^scan worker reply passed the deadline"):
        workers.strings(SMALL, TENANT)
    assert time.monotonic() - began < STUCK_DEADLINE + 0.3


def test_a_setup_error_after_the_child_starts_leaves_no_child_or_descriptor(runs, monkeypatch, assert_no_child_is_left):
    before = len(os.listdir("/dev/fd"))

    def refuse(fd, blocking):
        raise OSError("setup refused")

    monkeypatch.setattr(os, "set_blocking", refuse)
    with pytest.raises(OSError, match="setup refused"):
        spawned(stub_command(runs, ()))
    monkeypatch.undo()
    assert len(os.listdir("/dev/fd")) == before
    assert_no_child_is_left()


def test_an_interrupt_right_after_a_worker_is_borrowed_gives_its_slot_back(stubbed, runs, monkeypatch):
    workers = stubbed(deadline=STUCK_DEADLINE)

    def interrupt(self):
        raise KeyboardInterrupt

    with monkeypatch.context() as patched:
        patched.setattr(ScanWorker, "reusable", interrupt)
        with pytest.raises(KeyboardInterrupt):
            workers.strings(SMALL, TENANT)
    assert kinds(settled(workers)) == [ScanWorker]
    assert started(runs) == 1
    assert workers.strings(SMALL, TENANT) == b"a\0b"


def test_an_interrupt_right_after_a_worker_is_taken_from_the_queue_gives_its_slot_back(stubbed, runs, monkeypatch):
    workers = stubbed(deadline=STUCK_DEADLINE)
    clock = time.monotonic
    take = IdleWorkers.take_fresh

    def interrupt():
        raise KeyboardInterrupt

    def interrupting(self):
        monkeypatch.setattr(IdleWorkers, "take_fresh", take)
        slot = take(self)
        monkeypatch.setattr(time, "monotonic", interrupt)
        return slot

    monkeypatch.setattr(IdleWorkers, "take_fresh", interrupting)
    with pytest.raises(KeyboardInterrupt):
        workers.strings(SMALL, TENANT)
    monkeypatch.setattr(time, "monotonic", clock)
    assert kinds(settled(workers)) == [ScanWorker]
    assert started(runs) == 1
    assert workers.strings(SMALL, TENANT) == b"a\0b"


def test_a_result_that_waited_for_a_worker_scans_within_the_rest_of_its_deadline(
    single_use, stubbed, runs, monkeypatch
):
    budget, wait = 2.0, 1.0
    workers = stubbed(deadline=budget)
    scan = ScanWorker.strings
    held = threading.Event()
    budgets = []

    def hold_first(self, result, deadline):
        budgets.append(deadline - time.monotonic())
        if not held.is_set():
            held.set()
            time.sleep(wait)
        return scan(self, result, deadline)

    monkeypatch.setattr(ScanWorker, "strings", hold_first)
    holder, failures = failures_of(workers, SMALL)
    assert held.wait(10)
    assert workers.strings(SMALL, TENANT) == b"a\0b"
    holder.join(timeout=10)
    assert failures == []
    assert budgets[0] > budget - wait / 2
    assert 0 < budgets[1] < budget - wait / 2
    settled(workers)
    assert started(runs) == 3


def test_a_worker_started_for_a_result_that_waited_starts_within_the_rest_of_its_deadline(stubbed, runs, monkeypatch):
    budget, wait = 2.0, 1.0
    workers = stubbed("exits_mid_reply", "exits_before_ready", "hang", deadline=budget)
    scan = ScanWorker.strings
    ready = ScanWorker.await_ready
    held = threading.Event()
    start_deadlines = []

    def hold_first(self, result, deadline):
        if not held.is_set():
            held.set()
            time.sleep(wait)
        return scan(self, result, deadline)

    def recorded(self, deadline, filters):
        start_deadlines.append(deadline)
        return ready(self, deadline, filters)

    monkeypatch.setattr(ScanWorker, "strings", hold_first)
    monkeypatch.setattr(ScanWorker, "await_ready", recorded)
    holder, failures = failures_of(workers, SMALL)
    assert held.wait(10)
    began = time.monotonic()
    with pytest.raises(ScanWorkerFailed, match="^scan worker ready frame passed the deadline"):
        workers.strings(SMALL, TENANT)
    elapsed = time.monotonic() - began
    holder.join(timeout=10)
    assert failures == ["scan worker closed its output; the child exited with status 7"]
    assert len(start_deadlines) == 2
    assert start_deadlines[1] - began < budget + wait / 2
    assert budget <= elapsed < budget + wait / 2
    assert started(runs) == 3


def test_a_result_that_finds_no_idle_worker_before_the_deadline_takes_none(stubbed, runs, monkeypatch):
    workers = stubbed(deadline=STUCK_DEADLINE)
    available = IdleWorkers.has_fresh
    monkeypatch.setattr(IdleWorkers, "has_fresh", lambda self: False)
    began = time.monotonic()
    with pytest.raises(ScanWorkerFailed, match="^no scan worker became idle before the deadline$"):
        workers.strings(SMALL, TENANT)
    assert STUCK_DEADLINE <= time.monotonic() - began < STUCK_DEADLINE + SLACK
    monkeypatch.setattr(IdleWorkers, "has_fresh", available)
    assert kinds(settled(workers)) == [ScanWorker]
    assert started(runs) == 1
    assert workers.strings(SMALL, TENANT) == b"a\0b"


def test_a_result_with_too_little_of_its_deadline_left_starts_no_worker_and_gives_the_slot_back(
    single_use, stubbed, runs, monkeypatch
):
    left = 0.2
    workers = stubbed("exits_mid_reply", "exits_before_ready", deadline=1.0)
    with pytest.raises(ScanWorkerFailed, match="closed its output"):
        workers.strings(SMALL, TENANT)
    assert settled(workers) == [None]
    take = IdleWorkers.take_fresh

    def late(self):
        monkeypatch.setattr(IdleWorkers, "take_fresh", take)
        slot = take(self)
        time.sleep(1.0 - left)
        return slot

    monkeypatch.setattr(IdleWorkers, "take_fresh", late)
    refusal = r"^scan worker not started: \d+ ms of the deadline left, under the 300 ms a start needs$"
    with pytest.raises(ScanWorkerFailed, match=refusal):
        workers.strings(SMALL, TENANT)
    assert settled(workers) == [None]
    assert started(runs) == 2
    assert workers.strings(SMALL, TENANT) == b"a\0b"
    settled(workers)
    assert started(runs) == 4


def test_a_worker_killed_while_idle_is_replaced_before_the_next_result(single_use, stubbed, runs, caplog):
    workers = stubbed()
    os.kill(pid(runs, 0), signal.SIGKILL)
    os.waitid(os.P_PID, pid(runs, 0), os.WEXITED | os.WNOWAIT)
    assert workers.strings(SMALL, TENANT) == b"a\0b"
    settled(workers)
    assert started(runs) == 3
    assert "idle scan worker was replaced before use; the child was killed by signal 9" in caplog.text


def test_the_failure_warning_names_how_the_child_ended(stubbed, caplog):
    workers = stubbed("exits_mid_reply")
    with pytest.raises(ScanWorkerFailed):
        workers.strings(SMALL, TENANT)
    warning = "1 scan worker failures (1 since start), the last: scan worker closed its output; the child exited"
    assert warning in caplog.text


def test_failure_warnings_are_rate_limited(stubbed, caplog):
    workers = stubbed("exits_mid_reply", "exits_mid_reply", "exits_mid_reply")
    for _ in range(3):
        with pytest.raises(ScanWorkerFailed):
            workers.strings(SMALL, TENANT)
    assert caplog.text.count("scan worker failures") == 1


def test_a_command_that_cannot_run_fails_the_start(assert_no_child_is_left):
    workers = ScanWorkers(2, launcher=SpawnLauncher(("/nonexistent/python",)), confined=False)
    with pytest.raises(ScanWorkerFailed, match="could not be started: No such file or directory"):
        workers.start()
    assert_no_child_is_left()


@pytest.mark.parametrize("behaviour", ["other_pid", "no_pid"])
def test_ready_frame_wrong_pid_refused(runs, behaviour, assert_no_child_is_left):
    workers = ScanWorkers(
        1, start_deadline=UNHURRIED_START, confined=False, launcher=SpawnLauncher(stub_command(runs, (behaviour,)))
    )
    with pytest.raises(
        ScanWorkerFailed, match="^scan worker reported a pid other than its own; the child was still running$"
    ):
        workers.start()
    assert started(runs) == 1
    assert_no_child_is_left()


@pytest.mark.parametrize(
    ("behaviour", "problem"),
    [
        ("exits_before_ready", "closed its output; the child exited with status 3"),
        ("other_module", DIFFERENT_LIMITS),
        ("other_digit_limit", DIFFERENT_LIMITS),
        ("other_recursion_limit", DIFFERENT_LIMITS),
        ("unreadable_ready", "sent an unreadable ready frame"),
        ("text_at_start", "did not start with a ready frame"),
        ("dies_at_probe", "closed its output; the child was killed by signal 15"),
        ("wrong_probe_answer", "answered the start probe wrongly; the child was still running"),
        ("unreadable_probe", "answered the start probe wrongly; the child was still running"),
    ],
)
def test_a_worker_that_does_not_report_ready_fails_the_start_and_leaves_no_child(
    runs, behaviour, problem, assert_no_child_is_left
):
    workers = ScanWorkers(
        3,
        launcher=SpawnLauncher(stub_command(runs, ("idle", behaviour))),
        start_deadline=UNHURRIED_START,
        confined=False,
    )
    with pytest.raises(ScanWorkerFailed, match=problem):
        workers.start()
    assert started(runs) == 2
    assert_no_child_is_left()


@pytest.mark.parametrize(
    ("behaviour", "step"),
    [("hang", "ready frame"), ("silent_at_probe", "probe reply")],
)
def test_a_worker_silent_at_start_fails_the_start_at_its_deadline_and_names_the_step(
    runs, behaviour, step, assert_no_child_is_left
):
    worker = spawned(stub_command(runs, (behaviour,)))
    try:
        with pytest.raises(ScanWorkerFailed, match=f"^scan worker {step} passed the deadline; the child was still"):
            worker.await_ready(time.monotonic() + STUCK_DEADLINE, None)
    finally:
        worker.discard()
    assert_no_child_is_left()


def test_starting_the_workers_fails_at_the_start_deadline(runs, assert_no_child_is_left):
    workers = ScanWorkers(
        1, launcher=SpawnLauncher(stub_command(runs, ("hang",))), start_deadline=STUCK_DEADLINE, confined=False
    )
    began = time.monotonic()
    with pytest.raises(ScanWorkerFailed, match="^scan worker ready frame passed the deadline"):
        workers.start()
    assert STUCK_DEADLINE <= time.monotonic() - began < STUCK_DEADLINE + 1.0
    assert_no_child_is_left()


def test_the_production_start_deadline_is_two_seconds_and_fails_a_silent_start(runs, assert_no_child_is_left):
    workers = ScanWorkers(1, launcher=SpawnLauncher(stub_command(runs, ("hang",))), confined=False)
    began = time.monotonic()
    with pytest.raises(ScanWorkerFailed, match="^scan worker ready frame passed the deadline"):
        workers.start()
    assert START_DEADLINE == 2.0
    assert inspect.signature(ScanWorkers).parameters["start_deadline"].default == START_DEADLINE
    assert START_DEADLINE <= time.monotonic() - began < START_DEADLINE + 1.0
    assert_no_child_is_left()


def test_a_replacement_that_fails_to_start_leaves_an_empty_slot_the_next_result_fills(single_use, stubbed, runs):
    workers = stubbed("exits_mid_reply", "exits_before_ready")
    with pytest.raises(ScanWorkerFailed, match="closed its output; the child exited with status 7"):
        workers.strings(SMALL, TENANT)
    assert settled(workers) == [None]
    assert workers._failures._total == 2
    assert workers.strings(SMALL, TENANT) == b"a\0b"
    assert kinds(settled(workers)) == [ScanWorker]
    assert started(runs) == 4


def test_an_unexpected_error_in_a_scan_does_not_leak_the_worker(single_use, stubbed, runs, monkeypatch):
    workers = stubbed()
    with monkeypatch.context() as patched:
        patched.setattr(ScanWorker, "strings", lambda self, result, deadline: 1 / 0)
        with pytest.raises(ZeroDivisionError):
            workers.strings(SMALL, TENANT)
    settled(workers)
    assert gone(runs, 0)
    assert workers.strings(SMALL, TENANT) == b"a\0b"
    settled(workers)
    assert started(runs) == 3


def test_a_result_with_every_worker_busy_fails_at_the_deadline(stubbed, runs, monkeypatch):
    workers = stubbed(deadline=STUCK_DEADLINE)
    scan = ScanWorker.strings
    held = threading.Event()
    release = threading.Event()

    def hold_first(self, result, deadline):
        if not held.is_set():
            held.set()
            release.wait()
        return scan(self, result, deadline)

    monkeypatch.setattr(ScanWorker, "strings", hold_first)
    holder, failures = failures_of(workers, SMALL)
    held.wait()
    began = time.monotonic()
    with pytest.raises(ScanWorkerFailed, match="no scan worker became idle before the deadline"):
        workers.strings(SMALL, TENANT)
    assert STUCK_DEADLINE <= time.monotonic() - began < STUCK_DEADLINE + SLACK
    release.set()
    holder.join(timeout=10)
    assert failures == ["scan worker write passed the deadline; the child was still running"]


def test_closing_during_a_scan_fails_it_and_starts_no_replacement(stubbed, runs, assert_no_child_is_left):
    workers = stubbed("never_replies", count=2)
    scanning, failures = failures_of(workers, SMALL)
    wait_until_busy(runs, 0)
    workers.close()
    scanning.join(timeout=10)
    assert failures == ["scan worker closed its output; the child was killed by signal 9"]
    assert started(runs) == 2
    assert_no_child_is_left()
    with pytest.raises(ScanWorkerFailed, match="scan workers are closed"):
        workers.strings(SMALL, TENANT)


def test_closing_while_a_worker_is_being_started_returns_after_that_child_is_reaped(
    runs, monkeypatch, assert_no_child_is_left
):
    workers = ScanWorkers(1, 5.0, confined=False, launcher=SpawnLauncher(stub_command(runs, ())))
    spawned = threading.Event()
    release = threading.Event()
    children = []
    spawn = ScanWorker.__init__

    def held(worker, process, generation):
        spawn(worker, process, generation)
        children.append(worker)
        spawned.set()
        release.wait(10)

    monkeypatch.setattr(ScanWorker, "__init__", held)
    starting = threading.Thread(target=lambda: pytest.raises(ScanWorkerFailed, workers.start))
    starting.start()
    assert spawned.wait(10)
    closing = threading.Thread(target=workers.close)
    closing.start()
    closing.join(0.3)
    assert closing.is_alive()
    release.set()
    closing.join(10)
    assert not closing.is_alive()
    assert children[0].exit() == "was killed by signal 9"
    starting.join(10)
    assert_no_child_is_left()


def test_killing_and_replacing_workers_leaks_no_descriptor(single_use, stubbed, runs):
    cycles = 200
    workers = stubbed(*["exits_mid_reply"] * cycles)
    before = len(os.listdir("/dev/fd"))
    for cycle in range(cycles):
        with pytest.raises(ScanWorkerFailed):
            workers.strings(SMALL, f"tenant-{cycle}")
    assert workers.strings(SMALL, TENANT) == b"a\0b"
    settled(workers)
    assert len(os.listdir("/dev/fd")) == before
    assert started(runs) == cycles + 2


@pytest.mark.skipif(sys.platform != "linux", reason="only Linux enforces the address-space cap")
def test_a_result_that_needs_more_than_the_address_space_cap_fails_and_the_worker_is_replaced(assert_no_child_is_left):
    workers = ScanWorkers(
        1,
        launcher=SpawnLauncher(worker_command(5.0, confine=False, address_space_bytes=40 * 1024 * 1024)),
        start_deadline=UNHURRIED_START,
        confined=False,
    )
    workers.start()
    try:
        with pytest.raises(ScanWorkerFailed, match="closed its output; the child exited with status 70"):
            workers.strings(b'{"a":[' + b",".join([b"{}"] * 600_000) + b"]}", TENANT)
        assert workers.strings(SMALL, TENANT) == b"a\0b"
    finally:
        workers.close()
    assert_no_child_is_left()


ECHO = b'{"a": "twelve chars", "b": ["x", "say twelve chars"]}'
ECHO_LOCATED = scan_worker.LOCATED_OFFSET.pack(6) + scan_worker.LOCATED_OFFSET.pack(33)


def wanted(strings):
    return b"twelve chars" in strings


def test_real_workers_locate_the_strings_of_a_result_only_when_its_strings_are_wanted(assert_no_child_is_left):
    workers = ScanWorkers(1, start_deadline=UNHURRIED_START, confined=False)
    workers.start()
    try:
        strings = b"a\0b\0twelve chars\0x\0say twelve chars"
        assert workers.scan(ECHO, wanted, TENANT) == (strings, ECHO_LOCATED)
        assert workers.scan(SMALL, wanted, TENANT) == (b"a\0b", None)
        with pytest.raises(ResultUnreadable):
            workers.scan(b"[]", wanted, TENANT)
    finally:
        workers.close()
    assert_no_child_is_left()


@pytest.mark.parametrize(
    ("behaviour", "problem"),
    [
        ("exits_at_locate", "closed its output; the child exited with status 7"),
        ("oversize_located", "sent a reply over the size cap; the child was still running"),
        ("unreadable_at_locate", "found a readable result unreadable; the child was still running"),
        ("text_at_locate", "answered a locate request with a text frame; the child was still running"),
        ("silent_at_locate", "located reply passed the deadline; the child was still running"),
    ],
)
def test_a_worker_that_fails_the_locate_fails_the_scan_and_the_next_result_replaces_it(
    stubbed, runs, behaviour, problem
):
    workers = stubbed(behaviour, deadline=STUCK_DEADLINE)
    began = time.monotonic()
    with pytest.raises(ScanWorkerFailed, match=f"^scan worker {problem}$"):
        workers.scan(ECHO, wanted, TENANT)
    assert time.monotonic() - began < STUCK_DEADLINE + SLACK
    settled(workers)
    assert gone(runs, 0)
    assert workers.scan(ECHO, wanted, TENANT) == (b"a\0b\0twelve chars\0x\0say twelve chars", ECHO_LOCATED)
    settled(workers)
    assert started(runs) == 3


def test_a_wanted_check_that_raises_retires_the_worker(stubbed, runs):
    workers = stubbed()

    def explode(strings):
        raise RuntimeError("boom")

    with pytest.raises(RuntimeError):
        workers.scan(ECHO, explode, TENANT)
    settled(workers)
    assert gone(runs, 0)
    assert workers.scan(SMALL, wanted, TENANT) == (b"a\0b", None)


ECHO_STRINGS = b"a\0b\0twelve chars\0x\0say twelve chars"
OPENING_BOOTSTRAP = (
    "import sys; sys.path.insert(0, sys.argv.pop(1)); from agent_bailiff import scan_worker; "
    "scan_worker.locate_strings = lambda result: open(scan_worker.__file__, 'rb').read(); "
    "sys.exit(scan_worker.main(sys.argv[1:]))"
)


def test_confined_workers_off_linux_are_refused_naming_the_setting(monkeypatch):
    monkeypatch.setattr(scan_workers.sys, "platform", "darwin")
    with pytest.raises(
        ValueError, match="^scan workers need Linux for the scan filter and scan_workers_unconfined is not set$"
    ):
        ScanWorkers(1, confined=True)


def test_a_worker_killed_by_sigsys_is_reported_as_hitting_the_scan_filter(stubbed, runs):
    workers = stubbed("sigsys_at_scan")
    with pytest.raises(
        ScanWorkerFailed, match=r"^scan worker closed its output; the child hit the scan filter \(unlisted syscall\)$"
    ):
        workers.strings(SMALL, TENANT)
    assert workers.strings(SMALL, TENANT) == b"a\0b"


@linux
def test_confined_real_workers_carry_one_filter_more_than_the_custodian(assert_no_child_is_left):
    workers = ScanWorkers(1, start_deadline=UNHURRIED_START, confined=True)
    workers.start()
    try:
        (worker,) = settled(workers)
        filters = status_count(str(worker._process.pid), "Seccomp_filters")
        assert filters == status_count("self", "Seccomp_filters") + 1
        assert workers.scan(ECHO, wanted, TENANT) == (ECHO_STRINGS, ECHO_LOCATED)
        assert workers.strings(b"{}", TENANT) == b""
    finally:
        workers.close()
    assert_no_child_is_left()


@linux
def test_a_confined_pool_refuses_an_unfiltered_worker(assert_no_child_is_left):
    own = status_count("self", "Seccomp_filters")
    workers = ScanWorkers(
        1, launcher=SpawnLauncher(worker_command(5.0, confine=False)), start_deadline=UNHURRIED_START, confined=True
    )
    with pytest.raises(
        ScanWorkerFailed,
        match=f"^scan worker is not filtered: {own} seccomp filters, not {own + 1}; the child was still running$",
    ):
        workers.start()
    assert_no_child_is_left()


@linux
def test_a_confined_pool_that_cannot_read_its_own_filter_count_fails_closed_naming_the_setting(monkeypatch):
    def missing(pid, field):
        raise FilterUnavailable(f"/proc/{pid}/status has no {field} field")

    monkeypatch.setattr(scan_workers, "status_count", missing)
    with pytest.raises(
        ScanWorkerFailed,
        match=r"^scan workers cannot read the custodian's seccomp filter count \(/proc/self/status has no "
        r"Seccomp_filters field\) and scan_workers_unconfined is not set$",
    ):
        ScanWorkers(1, confined=True)


@linux
def test_a_worker_without_a_readable_filter_count_fails_closed_naming_the_setting(monkeypatch, assert_no_child_is_left):
    counted = scan_workers.status_count

    def only_own(pid, field):
        if pid == "self":
            return counted(pid, field)
        raise FilterUnavailable(f"/proc/{pid}/status has no {field} field")

    monkeypatch.setattr(scan_workers, "status_count", only_own)
    workers = ScanWorkers(1, start_deadline=UNHURRIED_START, confined=True)
    with pytest.raises(
        ScanWorkerFailed,
        match=r"^scan worker has no readable seccomp filter count \(/proc/\d+/status has no Seccomp_filters field\) "
        r"and scan_workers_unconfined is not set; the child was still running$",
    ):
        workers.start()
    assert_no_child_is_left()


@linux
def test_a_confined_worker_that_makes_an_unlisted_syscall_is_reported_as_hitting_the_scan_filter(
    assert_no_child_is_left,
):
    command = worker_command(5.0, confine=True)
    opening = (*command[:3], OPENING_BOOTSTRAP, *command[4:])
    workers = ScanWorkers(1, launcher=SpawnLauncher(opening), start_deadline=UNHURRIED_START, confined=True)
    workers.start()
    try:
        with pytest.raises(
            ScanWorkerFailed,
            match=r"^scan worker closed its output; the child hit the scan filter \(unlisted syscall\)$",
        ):
            workers.scan(ECHO, wanted, TENANT)
    finally:
        workers.close()
    assert_no_child_is_left()


def test_closing_wakes_every_result_waiting_for_an_idle_worker(stubbed, monkeypatch):
    workers = stubbed(deadline=UNHURRIED_START)
    monkeypatch.setattr(IdleWorkers, "has_fresh", lambda self: False)
    failures = []

    def scan(tenant):
        try:
            workers.strings(SMALL, tenant)
        except ScanWorkerFailed as error:
            failures.append(str(error))

    waiting = [threading.Thread(target=scan, args=(f"tenant-{index}",)) for index in range(16)]
    for thread in waiting:
        thread.start()
    eventually(lambda: len(workers._changed._waiters) == 16)
    began = time.monotonic()
    workers.close()
    for thread in waiting:
        thread.join(timeout=10)
    assert time.monotonic() - began < 0.5
    assert failures == ["scan workers are closed"] * 16


def test_every_slot_returns_to_the_pool_after_seeded_churn_with_failed_starts(stubbed, runs, monkeypatch):
    monkeypatch.setattr(scan_workers, "REPLACE_BACKOFF", 0.001)
    seeded = random.Random(260)
    behaviours = [seeded.choice(["serve", "serve", "exits_before_ready", "exits_mid_reply"]) for _ in range(200)]
    workers = stubbed(*behaviours, count=4)
    outcomes = []

    def churn(index):
        results = random.Random(index)
        for scan in range(12):
            try:
                workers.strings(results.choice([SMALL, b"[1]"]), f"tenant-{index}-{scan}")
                outcomes.append("read")
            except (ScanWorkerFailed, ResultUnreadable) as error:
                outcomes.append(type(error).__name__)

    threads = [threading.Thread(target=churn, args=(index,)) for index in range(8)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=60)
    assert len(outcomes) == 96
    assert {"read", "ResultUnreadable", "PayloadFailed"} <= set(outcomes)
    assert len(settled(workers)) == 4
    assert workers._replacing == 0


def bound(workers):
    return [(slot.tenant, slot.uses) for slot in settled(workers) if slot is not None]


def test_a_worker_serves_one_tenant_up_to_its_result_cap_then_retires(stubbed, runs):
    workers = stubbed()
    for _ in range(scan_workers.REUSE_RESULTS - 1):
        assert workers.strings(SMALL, TENANT) == b"a\0b"
    assert bound(workers) == [(TENANT, scan_workers.REUSE_RESULTS - 1)]
    assert started(runs) == 1
    assert workers.strings(SMALL, TENANT) == b"a\0b"
    assert bound(workers) == [(None, 0)]
    assert gone(runs, 0)
    assert workers.strings(SMALL, TENANT) == b"a\0b"
    assert bound(workers) == [(TENANT, 1)]
    assert started(runs) == 2
    assert workers._on_demand == 0


def test_another_tenant_never_reaches_a_worker_bound_to_the_first(stubbed, runs):
    workers = stubbed()
    assert workers.strings(SMALL, TENANT) == b"a\0b"
    assert workers.strings(SMALL, "tenant-b") == b"a\0b"
    assert gone(runs, 0)
    assert bound(workers) == [("tenant-b", 1)]
    assert started(runs) == 2


def test_an_unbound_spare_does_not_age_out_before_its_first_result(stubbed, runs, monkeypatch):
    monkeypatch.setattr(scan_workers, "REUSE_AGE", 0.2)
    workers = stubbed()
    time.sleep(0.3)
    assert workers.strings(SMALL, TENANT) == b"a\0b"
    assert bound(workers) == [(TENANT, 1)]
    assert started(runs) == 1
    assert workers._on_demand == 0


def test_a_bound_worker_past_its_age_is_retired_and_replaced_off_the_scan_path(stubbed, runs, monkeypatch):
    monkeypatch.setattr(scan_workers, "REUSE_AGE", 0.3)
    workers = stubbed()
    assert workers.strings(SMALL, TENANT) == b"a\0b"
    time.sleep(0.4)
    assert workers.strings(SMALL, TENANT) == b"a\0b"
    assert gone(runs, 0)
    assert bound(workers) == [(TENANT, 1)]
    assert started(runs) == 2
    assert workers._on_demand == 0
    assert workers._retired_at_cap == 1


def test_a_bound_worker_that_ages_while_it_is_taken_serves_no_result(stubbed, runs, monkeypatch):
    monkeypatch.setattr(scan_workers, "REUSE_AGE", 0.3)
    workers = stubbed()
    assert workers.strings(SMALL, TENANT) == b"a\0b"
    time.sleep(0.1)
    reusable = ScanWorker.reusable
    delayed = []

    def slow_once(self):
        if not delayed:
            delayed.append(self)
            time.sleep(0.3)
        return reusable(self)

    monkeypatch.setattr(ScanWorker, "reusable", slow_once)
    assert workers.strings(SMALL, TENANT) == b"a\0b"
    monkeypatch.undo()
    assert gone(runs, 0)
    assert workers._retired_at_cap == 1
    assert workers._on_demand == 1
    assert [uses for _, uses in bound(workers) if uses] == [1]


def test_an_on_demand_start_turns_the_spares_rule_back_on(stubbed, runs):
    workers = stubbed("serve", "exits_before_ready", count=1)
    assert workers.strings(SMALL, "tenant-a") == b"a\0b"
    settled(workers)
    assert workers.strings(SMALL, "tenant-b") == b"a\0b"
    settled(workers)
    assert workers._replace_failures == 1
    assert not workers._starts_failing
    assert workers._on_demand == 1
    assert bound(workers) == [("tenant-b", 1)]


def test_an_error_before_a_bound_worker_is_used_retires_it_instead_of_returning_it_as_fresh(stubbed, runs, monkeypatch):
    workers = stubbed()
    assert workers.strings(SMALL, TENANT) == b"a\0b"
    calls = []
    reusable = ScanWorker.reusable

    def refuse_second(self):
        calls.append(self)
        if len(calls) == 2:
            raise OSError("refused")
        return reusable(self)

    monkeypatch.setattr(ScanWorker, "reusable", refuse_second)
    with pytest.raises(OSError, match="^refused$"):
        workers.strings(SMALL, TENANT)
    monkeypatch.undo()
    assert bound(workers) == [(None, 0)]
    assert gone(runs, 0)
    assert workers.strings(SMALL, "tenant-b") == b"a\0b"


def test_a_bound_worker_cannot_go_back_as_fresh(stubbed):
    workers = stubbed()
    assert workers.strings(SMALL, TENANT) == b"a\0b"
    (worker,) = settled(workers)
    with pytest.raises(RuntimeError, match="^a scan worker bound to a tenant cannot go back as fresh$"):
        IdleWorkers().put_fresh(worker)


def test_an_unreadable_result_retires_a_worker_that_could_still_be_reused(stubbed, runs):
    workers = stubbed()
    assert workers.strings(SMALL, TENANT) == b"a\0b"
    with pytest.raises(ResultUnreadable):
        workers.strings(b"[1]", TENANT)
    assert bound(workers) == [(None, 0)]
    assert gone(runs, 0)


def test_a_detected_echo_retires_a_worker_that_could_still_be_reused(stubbed, runs):
    workers = stubbed()
    strings, located = workers.scan(SMALL, lambda found: True, TENANT)
    assert strings == b"a\0b"
    assert located is not None
    assert bound(workers) == [(None, 0)]
    assert gone(runs, 0)


def test_a_worker_that_passed_the_deadline_mid_exchange_is_never_reused(stubbed, runs):
    workers = stubbed("never_replies", deadline=STUCK_DEADLINE)
    with pytest.raises(ScanOverloaded, match="^scan worker reply passed the deadline"):
        workers.strings(SMALL, TENANT)
    assert bound(workers) == [(None, 0)]
    assert gone(runs, 0)


@pytest.mark.parametrize("failing", ["wanted", "locate"])
def test_any_error_after_a_worker_is_borrowed_retires_it(stubbed, runs, monkeypatch, failing):
    workers = stubbed()

    def refuse(*args):
        raise RuntimeError("refused")

    wanted = refuse if failing == "wanted" else (lambda found: True)
    if failing == "locate":
        monkeypatch.setattr(ScanWorker, "locate", refuse)
    with pytest.raises(RuntimeError, match="^refused$"):
        workers.scan(SMALL, wanted, TENANT)
    monkeypatch.undo()
    assert bound(workers) == [(None, 0)]
    assert gone(runs, 0)


def test_a_worker_borrowed_across_a_rotation_is_not_returned_to_the_pool(rotating, runs, monkeypatch):
    workers, launcher = rotating()
    scan = ScanWorker.strings

    def rotate_mid_scan(self, result, deadline):
        launcher.rotate()
        return scan(self, result, deadline)

    monkeypatch.setattr(ScanWorker, "strings", rotate_mid_scan)
    assert workers.strings(SMALL, TENANT) == b"a\0b"
    monkeypatch.undo()
    assert [(slot.generation, slot.tenant) for slot in settled(workers)] == [(1, None)]
    assert gone(runs, 0)


def test_a_bound_worker_killed_while_idle_is_caught_before_the_next_result_is_written(stubbed, runs, caplog):
    workers = stubbed()
    assert workers.strings(SMALL, TENANT) == b"a\0b"
    os.kill(pid(runs, 0), signal.SIGKILL)
    os.waitid(os.P_PID, pid(runs, 0), os.WEXITED | os.WNOWAIT)
    assert workers.strings(SMALL, TENANT) == b"a\0b"
    assert bound(workers) == [(TENANT, 1)]
    assert started(runs) == 2
    assert workers._on_demand == 0
    assert "idle scan worker was replaced before use; the child was killed by signal 9" in caplog.text


def test_spares_running_low_retire_the_least_recently_used_bound_worker_of_another_tenant(stubbed):
    workers = stubbed(count=4)
    for tenant in ("tenant-a", "tenant-b", "tenant-c"):
        assert workers.strings(SMALL, tenant) == b"a\0b"
    assert sorted(bound(workers), key=repr) == sorted(
        [(None, 0), (None, 0), ("tenant-b", 1), ("tenant-c", 1)], key=repr
    )
    assert workers._retired_for_spares == 1
    assert workers._evicted == 0


def test_spares_running_low_retire_no_bound_worker_while_replacements_fail(stubbed, runs):
    workers = stubbed("serve", "serve", "serve", "serve", "exits_before_ready", count=4)
    for tenant in ("tenant-a", "tenant-b", "tenant-c"):
        assert workers.strings(SMALL, tenant) == b"a\0b"
    settled(workers)
    assert workers._starts_failing
    assert workers.strings(SMALL, "tenant-c") == b"a\0b"
    assert sorted(bound(workers), key=repr) == sorted([(None, 0), ("tenant-b", 1), ("tenant-c", 2)], key=repr)
    assert workers._retired_for_spares == 1
    assert not gone(runs, 1)


def test_a_result_waits_for_a_pending_replacement_before_evicting_a_bound_worker(stubbed):
    workers = stubbed("serve", "serve", "late_ready", count=2)
    assert workers.strings(SMALL, "tenant-a") == b"a\0b"
    assert workers.strings(SMALL, "tenant-b") == b"a\0b"
    assert workers.strings(SMALL, "tenant-c") == b"a\0b"
    assert workers._evicted == 0
    assert ("tenant-c", 1) in bound(workers)


def test_a_result_with_no_spare_and_no_pending_replacement_evicts_the_least_recently_used_bound_worker(stubbed, runs):
    workers = stubbed()
    assert workers.strings(SMALL, "tenant-a") == b"a\0b"
    assert workers.strings(SMALL, "tenant-b") == b"a\0b"
    assert workers._evicted == 1
    assert gone(runs, 0)


def stats_lines(caplog):
    return [
        json.loads(message.removeprefix("scan worker stats: "))
        for message in caplog.messages
        if message.startswith("scan worker stats: ")
    ]


def test_scan_worker_stats_are_logged_while_running_with_the_reuse_hit_rate(monkeypatch, stubbed, caplog):
    monkeypatch.setattr(scan_workers, "STATS_LOG_INTERVAL", 0.0)
    workers = stubbed()
    with caplog.at_level(logging.INFO, logger="agent_bailiff.custodian.scan_workers"):
        for _ in range(3):
            assert workers.strings(SMALL, TENANT) == b"a\0b"
        running = stats_lines(caplog)
        workers.close()
    assert [line["scans"] for line in running] == [1, 2, 3]
    assert [line["reused_scans"] for line in running] == [0, 1, 2]
    assert running[-1]["reuse_hit_rate"] == 0.667
    assert stats_lines(caplog)[-1]["scans"] == 3


def test_launcher_stats_are_read_without_holding_the_pool_lock(monkeypatch, stubbed):
    monkeypatch.setattr(scan_workers, "STATS_LOG_INTERVAL", 0.0)
    workers = stubbed()
    held = []
    stats = SpawnLauncher.stats

    def recorded(self):
        held.append(workers._lock.locked())
        return stats(self)

    monkeypatch.setattr(SpawnLauncher, "stats", recorded)
    assert workers.strings(SMALL, TENANT) == b"a\0b"
    workers.close()
    assert held == [False, False]


def test_scan_worker_stats_are_not_logged_before_the_interval_passes(monkeypatch, stubbed, caplog):
    monkeypatch.setattr(scan_workers, "STATS_LOG_INTERVAL", 3600.0)
    workers = stubbed()
    with caplog.at_level(logging.INFO, logger="agent_bailiff.custodian.scan_workers"):
        for _ in range(3):
            workers.strings(SMALL, TENANT)
        assert stats_lines(caplog) == []
        workers.close()
    assert len(stats_lines(caplog)) == 1


def test_scan_worker_stats_count_workers_retired_at_their_result_cap(monkeypatch, stubbed, caplog):
    monkeypatch.setattr(scan_workers, "REUSE_RESULTS", 2)
    workers = stubbed()
    for _ in range(4):
        workers.strings(SMALL, TENANT)
    with caplog.at_level(logging.INFO, logger="agent_bailiff.custodian.scan_workers"):
        workers.close()
    (line,) = stats_lines(caplog)
    assert line["retired_at_cap"] == 2
    assert line["reused_scans"] == 2


def test_scan_worker_stats_count_workers_that_failed_to_start(single_use, stubbed, caplog):
    workers = stubbed("serve", "exits_before_ready", "serve", "serve")
    for _ in range(3):
        try:
            workers.strings(SMALL, TENANT)
        except ScanWorkerFailed:
            pass
    with caplog.at_level(logging.INFO, logger="agent_bailiff.custodian.scan_workers"):
        workers.close()
    (line,) = stats_lines(caplog)
    assert line["start_failures"] == 1


def test_scan_worker_stats_count_workers_retired_on_an_echo_or_an_unreadable_result(stubbed, caplog):
    workers = stubbed()
    workers.scan(SMALL, lambda found: True, TENANT)
    with pytest.raises(ResultUnreadable):
        workers.strings(b"[1]", TENANT)
    workers.strings(SMALL, TENANT)
    with caplog.at_level(logging.INFO, logger="agent_bailiff.custodian.scan_workers"):
        workers.close()
    (line,) = stats_lines(caplog)
    assert line["retired_on_echo_or_unreadable"] == 2
