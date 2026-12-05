import json
import os
import signal
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest

from agent_bailiff import scan_worker
from agent_bailiff.custodian.scan_workers import (
    ADDRESS_SPACE_BYTES,
    ResultUnreadable,
    ScanWorker,
    ScanWorkerFailed,
    ScanWorkers,
    worker_command,
)
from agent_bailiff.scan_worker import MAX_RESULT_BYTES

PACKAGE_ROOT = worker_command(5.0)[4]
STUB = str(Path(__file__).with_name("scan_worker_stub.py"))
STUCK_DEADLINE = 0.5
SLACK = 2.5
SMALL = b'{"a": "b"}'
NEARLY_FULL = json.dumps({"text": "x" * (MAX_RESULT_BYTES - 100)}).encode()
DIFFERENT_LIMITS = "resolved different code or parse limits than the custodian"


def stub_command(runs, behaviours):
    return (sys.executable, "-I", STUB, PACKAGE_ROOT, str(runs), *behaviours)


def child_pids():
    with subprocess.Popen(["ps", "-A", "-o", "pid=,ppid="], stdout=subprocess.PIPE, text=True) as listing:
        pairs = [line.split() for line in listing.stdout]
    return {int(child) for child, parent in pairs if int(parent) == os.getpid()} - {listing.pid}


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
        workers = ScanWorkers(count, deadline, stub_command(runs, behaviours))
        opened.append(workers)
        workers.start()
        return workers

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


def failures_of(workers, result):
    failures = []

    def scan():
        try:
            workers.strings(result)
        except ScanWorkerFailed as error:
            failures.append(str(error))

    thread = threading.Thread(target=scan)
    thread.start()
    return thread, failures


def test_the_worker_command_runs_this_package_in_isolated_mode():
    executable, isolated, _flag, _bootstrap, package_root, address_space, deadline = worker_command(5.0)
    assert (executable, isolated, address_space, deadline) == (sys.executable, "-I", str(ADDRESS_SPACE_BYTES), "5.0")
    assert os.path.samefile(os.path.join(package_root, "agent_bailiff", "scan_worker.py"), scan_worker.__file__)


def test_real_workers_return_the_strings_of_a_result(assert_no_child_is_left):
    workers = ScanWorkers(2)
    workers.start()
    try:
        answers = [workers.strings(b'{"a": "b"}'), workers.strings(b'{"c": ["d"]}'), workers.strings(b"{}")]
        assert answers == [b"a\0b", b"c\0d", b""]
        assert len(workers.strings(NEARLY_FULL)) == len("text") + 1 + MAX_RESULT_BYTES - 100
    finally:
        workers.close()
    assert_no_child_is_left()


@pytest.mark.parametrize("count", [0, -1, True, 1.5])
def test_a_worker_count_below_one_is_refused(count):
    with pytest.raises(ValueError):
        ScanWorkers(count)


def test_an_unreadable_result_keeps_its_worker(stubbed, runs):
    workers = stubbed()
    with pytest.raises(ResultUnreadable):
        workers.strings(b"[1]")
    assert workers.strings(SMALL) == b"a\0b"
    assert started(runs) == 1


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
def test_a_worker_that_breaks_the_exchange_fails_the_scan_and_is_replaced(stubbed, runs, behaviour, problem):
    workers = stubbed(behaviour, deadline=STUCK_DEADLINE)
    began = time.monotonic()
    with pytest.raises(ScanWorkerFailed, match=f"^scan worker {problem}$"):
        workers.strings(SMALL)
    assert time.monotonic() - began < STUCK_DEADLINE + SLACK
    with pytest.raises(ProcessLookupError):
        os.kill(pid(runs, 0), 0)
    assert started(runs) == 2
    assert workers.strings(SMALL) == b"a\0b"
    assert started(runs) == 2


def test_a_worker_that_does_not_read_fails_the_scan_at_the_deadline(stubbed, runs):
    workers = stubbed("idle", deadline=STUCK_DEADLINE)
    began = time.monotonic()
    with pytest.raises(ScanWorkerFailed, match="write passed the deadline; the child was still running"):
        workers.strings(NEARLY_FULL)
    assert STUCK_DEADLINE <= time.monotonic() - began < STUCK_DEADLINE + SLACK
    assert started(runs) == 2


def test_a_worker_killed_while_idle_is_replaced_before_the_next_result(stubbed, runs, caplog):
    workers = stubbed()
    os.kill(pid(runs, 0), signal.SIGKILL)
    os.waitid(os.P_PID, pid(runs, 0), os.WEXITED | os.WNOWAIT)
    assert workers.strings(SMALL) == b"a\0b"
    assert started(runs) == 2
    assert "idle scan worker was replaced before use; the child was killed by signal 9" in caplog.text


def test_the_failure_warning_names_how_the_child_ended(stubbed, caplog):
    workers = stubbed("exits_mid_reply")
    with pytest.raises(ScanWorkerFailed):
        workers.strings(SMALL)
    warning = "1 scan worker failures (1 since start), the last: scan worker closed its output; the child exited"
    assert warning in caplog.text


def test_failure_warnings_are_rate_limited(stubbed, caplog):
    workers = stubbed("exits_mid_reply", "exits_mid_reply", "exits_mid_reply")
    for _ in range(3):
        with pytest.raises(ScanWorkerFailed):
            workers.strings(SMALL)
    assert caplog.text.count("scan worker failures") == 1


def test_a_command_that_cannot_run_fails_the_start(assert_no_child_is_left):
    workers = ScanWorkers(2, command=("/nonexistent/python",))
    with pytest.raises(ScanWorkerFailed, match="could not be started: No such file or directory"):
        workers.start()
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
        ("dies_at_probe", "closed its output; the child was killed by signal 5"),
        ("wrong_probe_answer", "answered the start probe wrongly; the child was still running"),
        ("unreadable_probe", "answered the start probe wrongly; the child was still running"),
    ],
)
def test_a_worker_that_does_not_report_ready_fails_the_start_and_leaves_no_child(
    runs, behaviour, problem, assert_no_child_is_left
):
    workers = ScanWorkers(3, command=stub_command(runs, ("idle", behaviour)))
    with pytest.raises(ScanWorkerFailed, match=problem):
        workers.start()
    assert started(runs) == 2
    assert_no_child_is_left()


def test_a_worker_silent_at_start_fails_the_start_at_its_deadline(runs, assert_no_child_is_left):
    worker = ScanWorker(stub_command(runs, ("hang",)))
    try:
        with pytest.raises(ScanWorkerFailed, match="reply passed the deadline; the child was still running"):
            worker.await_ready(time.monotonic() + STUCK_DEADLINE)
    finally:
        worker.discard()
    assert_no_child_is_left()


def test_a_failed_replacement_leaves_the_slot_for_the_next_result_to_fill(stubbed, runs, caplog):
    workers = stubbed("exits_mid_reply", "exits_before_ready", "exits_before_ready")
    with pytest.raises(ScanWorkerFailed, match="closed its output; the child exited with status 7"):
        workers.strings(SMALL)
    assert "a failed scan worker was not replaced" in caplog.text
    with pytest.raises(ScanWorkerFailed, match="closed its output; the child exited with status 3"):
        workers.strings(SMALL)
    assert workers.strings(SMALL) == b"a\0b"
    assert started(runs) == 4


def test_an_unexpected_error_in_a_scan_does_not_leak_the_worker(stubbed, runs, monkeypatch):
    workers = stubbed()
    with monkeypatch.context() as patched:
        patched.setattr(ScanWorker, "strings", lambda self, result, deadline: 1 / 0)
        with pytest.raises(ZeroDivisionError):
            workers.strings(SMALL)
    with pytest.raises(ProcessLookupError):
        os.kill(pid(runs, 0), 0)
    assert workers.strings(SMALL) == b"a\0b"
    assert started(runs) == 2


def test_a_result_with_every_worker_busy_fails_at_the_deadline(stubbed, runs):
    workers = stubbed("never_replies", "late_ready", deadline=STUCK_DEADLINE)
    holder, failures = failures_of(workers, SMALL)
    wait_until_busy(runs, 0)
    began = time.monotonic()
    with pytest.raises(ScanWorkerFailed, match="no scan worker became idle before the deadline"):
        workers.strings(SMALL)
    assert STUCK_DEADLINE <= time.monotonic() - began < STUCK_DEADLINE + SLACK
    holder.join(timeout=10)
    assert failures == ["scan worker reply passed the deadline; the child was still running"]


def test_closing_during_a_scan_fails_it_and_starts_no_replacement(stubbed, runs, caplog, assert_no_child_is_left):
    workers = stubbed("never_replies", count=2)
    scanning, failures = failures_of(workers, SMALL)
    wait_until_busy(runs, 0)
    workers.close()
    scanning.join(timeout=10)
    assert failures == ["scan worker closed its output; the child was killed by signal 9"]
    assert started(runs) == 2
    assert "was not replaced" not in caplog.text
    assert_no_child_is_left()
    with pytest.raises(ScanWorkerFailed, match="scan workers are closed"):
        workers.strings(SMALL)


def test_killing_and_replacing_workers_leaks_no_descriptor(stubbed, runs):
    cycles = 200
    workers = stubbed(*["exits_mid_reply"] * cycles)
    before = len(os.listdir("/dev/fd"))
    for _ in range(cycles):
        with pytest.raises(ScanWorkerFailed):
            workers.strings(SMALL)
    assert len(os.listdir("/dev/fd")) == before
    assert workers.strings(SMALL) == b"a\0b"
    assert started(runs) == cycles + 1


@pytest.mark.skipif(sys.platform != "linux", reason="only Linux enforces the address-space cap")
def test_a_result_that_needs_more_than_the_address_space_cap_fails_and_the_worker_is_replaced(assert_no_child_is_left):
    workers = ScanWorkers(1, command=worker_command(5.0, address_space_bytes=40 * 1024 * 1024))
    workers.start()
    try:
        with pytest.raises(ScanWorkerFailed, match="closed its output; the child exited with status 1"):
            workers.strings(b'{"a":[' + b",".join([b"{}"] * 600_000) + b"]}")
        assert workers.strings(SMALL) == b"a\0b"
    finally:
        workers.close()
    assert_no_child_is_left()
