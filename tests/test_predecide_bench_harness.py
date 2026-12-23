import ctypes
import errno
import io
import json
import os
import re
import select
import shutil
import signal
import socket
import subprocess
import sys
import threading
import time
import types
from collections import namedtuple
from pathlib import Path

import predecide_bench_janitor
import pytest
import test_predecide_bench
from test_predecide_bench import (
    GO_DIRECTORY,
    MAX_PLAN_BYTES,
    MIN_CALL_SECONDS,
    MIN_VICTIM_RESULTS,
    MIN_VICTIM_SUCCESS_RATE,
    NativeUpstream,
    RecordedScanWorker,
    bench_gateway,
    build_native,
    check_plan_fits,
    requests_per_client,
    scan_worker_records,
    start_gateway,
    summarize_group,
    unmet_gates,
    write_plan,
)
from test_redactor_gateway_load_bench import NOISY, VICTIM

from agent_bailiff.adapters.agentgateway.config_check import validate_gateway_config
from agent_bailiff.custodian import scan_workers as scan_workers_module
from agent_bailiff.custodian.scan_workers import ScanWorkers

TESTS = Path(__file__).resolve().parent
EXIT_SECONDS = 10
PS = "/bin/ps"
PREAMBLE = """
import multiprocessing, os, shutil, signal, subprocess, sys, time
from pathlib import Path
from predecide_bench_janitor import started_at
from test_predecide_bench import ProcessGroup

workdir = Path(sys.argv[1])
pipe = int(sys.argv[2])
mode = sys.argv[3]
fork = multiprocessing.get_context("fork")
QUIET = dict(stdin=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def quiet():
    devnull = os.open(os.devnull, os.O_RDWR)
    os.dup2(devnull, 1)
    os.dup2(devnull, 2)
"""
GROUP_SCRIPT = (
    PREAMBLE
    + """
group = ProcessGroup(workdir)
child = subprocess.Popen(["sleep", "60"], stdout=pipe, process_group=group.pgid, **QUIET)
print(child.pid, group.pgid, flush=True)
if mode == "gone":
    shutil.rmtree(workdir)
if mode == "refused":
    shutil.rmtree = lambda path: os.rmdir(path)
os.kill(os.getpid(), int(sys.argv[4]))
signal.pause()
"""
)
LEADER_SCRIPT = (
    PREAMBLE
    + """
group = ProcessGroup(workdir)
child = subprocess.Popen(["sleep", "60"], stdout=pipe, process_group=group.pgid, **QUIET)
os.close(pipe)
print(child.pid, group.pgid, flush=True)
os.kill(group.pgid, signal.SIGKILL)
time.sleep(60)
"""
)
CHILDREN_SCRIPT = (
    PREAMBLE
    + """
marker = sys.argv[4]


def bystander():
    quiet()
    time.sleep(30)


def own():
    quiet()
    signal.signal(signal.SIGTERM, lambda *_: (Path(marker).write_text("terminated"), os._exit(0)))
    Path(marker + ".ready").touch()
    time.sleep(30)


group = ProcessGroup(workdir)
mine, other = fork.Process(target=own), fork.Process(target=bystander)
mine.start()
other.start()
group.track(mine)
while not Path(marker + ".ready").exists():
    time.sleep(0.01)
print(mine.pid, other.pid, flush=True)
os.kill(os.getpid(), signal.SIGTERM)
signal.pause()
"""
)
CHAIN_SCRIPT = (
    PREAMBLE
    + """
mark = Path(sys.argv[4])


def earlier(*_):
    with mark.open("a") as file:
        file.write("earlier handler\\n")


def resignalling():
    quiet()
    signal.signal(signal.SIGTERM, lambda *_: (os.kill(os.getppid(), signal.SIGTERM), time.sleep(0.5), os._exit(0)))
    Path(f"{mark}.ready").touch()
    time.sleep(30)


signal.signal(signal.SIGTERM, signal.SIG_IGN if mode == "ignored" else earlier)
group = ProcessGroup(workdir)
if mode == "reentered":
    child = fork.Process(target=resignalling)
    child.start()
    group.track(child)
    while not Path(f"{mark}.ready").exists():
        time.sleep(0.01)
print(group.pgid, flush=True)
os.kill(os.getpid(), signal.SIGTERM)
time.sleep(1)
print("survived", flush=True)
"""
)
WORKER_SCRIPT = (
    PREAMBLE
    + """
group = ProcessGroup(workdir)
worker = subprocess.Popen(["sleep", "60"], stdout=pipe, start_new_session=True, **QUIET)
group.record_workers([(worker.pid, started_at(worker.pid))])
print(worker.pid, group.pgid, flush=True)
os.kill(os.getpid(), signal.SIGKILL)
"""
)
LEADER_THEN_BENCH_SCRIPT = (
    PREAMBLE
    + """
group = ProcessGroup(workdir)
member = subprocess.Popen(["sleep", "60"], process_group=group.pgid, **QUIET)
worker = subprocess.Popen(["sleep", "60"], stdout=pipe, start_new_session=True, **QUIET)
group.record_workers([(worker.pid, started_at(worker.pid))])
print(worker.pid, group.pgid, flush=True)
os.kill(group.pgid, signal.SIGKILL)
member.wait()
os.kill(os.getpid(), signal.SIGKILL)
"""
)
UNRELATED_SCRIPT = (
    PREAMBLE
    + """
group = ProcessGroup(workdir)
unrelated = subprocess.Popen(["sleep", "60"], stdout=pipe, start_new_session=True, **QUIET)
group.record_workers([(unrelated.pid, "0")])
print(unrelated.pid, group.pgid, flush=True)
os.kill(os.getpid(), signal.SIGKILL)
"""
)
JANITOR_SCRIPT = (
    PREAMBLE
    + """
group = ProcessGroup(workdir)
print(group.janitor.pid, group.pgid, flush=True)
time.sleep(60)
"""
)
FORKED_SCRIPT = (
    PREAMBLE
    + """
def holder():
    quiet()
    time.sleep(30)


group = ProcessGroup(workdir)
member = subprocess.Popen(["sleep", "60"], stdout=pipe, process_group=group.pgid, **QUIET)
os.close(pipe)
forked = fork.Process(target=holder)
forked.start()
print(forked.pid, group.pgid, flush=True)
os.kill(os.getpid(), signal.SIGKILL)
"""
)
EARLY_FORK_SCRIPT = (
    PREAMBLE
    + """
def holder():
    quiet()
    os.close(pipe)
    time.sleep(30)


holders = []
read_group = ProcessGroup.read_group


def forking_read_group(self):
    holders.append(fork.Process(target=holder))
    holders[-1].start()
    return read_group(self)


ProcessGroup.read_group = forking_read_group
group = ProcessGroup(workdir)
member = subprocess.Popen(["sleep", "60"], stdout=pipe, process_group=group.pgid, **QUIET)
os.close(pipe)
print(holders[0].pid, group.pgid, flush=True)
os.kill(os.getpid(), signal.SIGKILL)
"""
)
REUSED_SCRIPT = (
    PREAMBLE
    + """
group = ProcessGroup(workdir)
stale = group.janitor.stdin.fileno()
group.janitor.stdin.close()
os.dup2(pipe, stale)
child = os.fork()
if child == 0:
    os.write(stale, b"kept")
    os._exit(0)
os.waitpid(child, 0)
group.janitor.wait()
"""
)
HUNG_JANITOR = """
import os, sys, time
from pathlib import Path

Path(sys.argv[1]).with_name("hung.pid").write_text(str(os.getpid()))
print(os.getpid(), flush=True)
time.sleep(60)
"""
MIB = 1024 * 1024
Usage = namedtuple("Usage", "total used free")


def exited(descriptor):
    deadline = time.monotonic() + EXIT_SECONDS
    while True:
        readable, _, _ = select.select([descriptor], [], [], max(deadline - time.monotonic(), 0))
        if not readable:
            return False
        if not os.read(descriptor, 1):
            return True


def removed(path):
    deadline = time.monotonic() + EXIT_SECONDS
    while path.exists() and time.monotonic() < deadline:
        time.sleep(0.05)
    return not path.exists()


def ended(pid):
    deadline = time.monotonic() + EXIT_SECONDS
    while time.monotonic() < deadline:
        try:
            state = subprocess.run(
                [PS, "-o", "stat=", "-p", str(pid)],
                capture_output=True,
                text=True,
                timeout=max(deadline - time.monotonic(), 0.1),
            ).stdout.strip()
        except subprocess.TimeoutExpired:
            continue
        if not state or state.startswith("Z"):
            return True
        time.sleep(0.05)
    return False


def phase(results=MIN_VICTIM_RESULTS, success_rate=1.0, exhausted=0, duplicates=0):
    victim = {"results": results, "success_rate": success_rate, "clients_out_of_requests": 0}
    noisy = {"results": results, "success_rate": success_rate, "clients_out_of_requests": exhausted}
    return {"duplicate_executions": duplicates, "tenants": {"victim": victim, "noisy": noisy}}


def test_the_summary_reports_success_rate_and_latency_over_every_attempt():
    calls = [
        ["victim-a-0-0", "result", 10.0],
        ["victim-a-0-1", "unknown:jsonrpc_error_-32603", 1000.0],
        ["victim-a-0-2", "result", 20.0],
        ["victim-a-0-3", "unknown:transport", 60000.0],
    ]
    out = {"calls": {"victim": calls}, "client": {ticket: [1, 2, 3] for ticket, _, _ in calls}, "exhausted": {}}

    summary = summarize_group(VICTIM, out, {})

    assert summary["calls"] == 4
    assert summary["results"] == 2
    assert summary["success_rate"] == 0.5
    assert summary["end_to_end_p50_ms"] == 15.0
    assert summary["all_attempts_p50_ms"] == 510.0


def test_a_phase_that_meets_every_gate_has_none_unmet():
    assert unmet_gates({"solo": phase(), "contended": phase()}) == []


def test_each_unmet_gate_is_named():
    unmet = unmet_gates(
        {
            "contended": phase(
                results=MIN_VICTIM_RESULTS - 1, success_rate=MIN_VICTIM_SUCCESS_RATE / 2, exhausted=1, duplicates=2
            )
        }
    )

    assert unmet == [
        "contended: 2 duplicate upstream executions",
        "contended: noisy: 1 clients ran out of requests",
        f"contended: victim: {MIN_VICTIM_RESULTS - 1} results, fewer than {MIN_VICTIM_RESULTS}",
        f"contended: victim: success rate {MIN_VICTIM_SUCCESS_RATE / 2} below {MIN_VICTIM_SUCCESS_RATE}",
    ]


@pytest.mark.parametrize("seconds", [15, 45, 450])
def test_each_client_gets_more_requests_than_it_can_send_in_the_phase(seconds):
    assert requests_per_client(dict(VICTIM, pause=0.05), seconds) * 0.05 > seconds
    assert requests_per_client(dict(NOISY, pause=0), seconds) * MIN_CALL_SECONDS > seconds


def test_the_plan_streams_each_client_s_requests_one_per_line(tmp_path):
    victim = dict(VICTIM, pause=0.05)

    plan = json.loads(write_plan(tmp_path, "http://127.0.0.1:1/mcp", "t", 0.2, [victim]).read_text())

    assert plan["seconds"] == 0.2
    [group] = plan["groups"]
    assert len(group["clients"]) == victim["clients"]
    tickets = []
    for path in group["clients"]:
        lines = Path(path).read_text().splitlines()
        assert len(lines) == requests_per_client(victim, 0.2)
        requests = [json.loads(line) for line in lines]
        assert all(set(request) == {"ticket", "headers", "body"} for request in requests)
        tickets += [request["ticket"] for request in requests]
    assert len(set(tickets)) == len(tickets)


@pytest.mark.parametrize("output", ["", "PORT 12", "PORT " + "9" * 200])
def test_an_upstream_that_prints_no_port_line_is_killed(tmp_path, monkeypatch, output):
    started = []

    class RecordingPopen(subprocess.Popen):
        def __init__(self, *args, **kwargs):
            super().__init__(*args, **kwargs)
            started.append(self)

    upstream = tmp_path / "upstream"
    upstream.write_text(f"#!/bin/sh\nprintf '%s' '{output}'\nexec sleep 60\n")
    upstream.chmod(0o700)
    monkeypatch.setattr(test_predecide_bench.subprocess, "Popen", RecordingPopen)
    monkeypatch.setattr(test_predecide_bench, "UPSTREAM_START_SECONDS", 0.5)

    with pytest.raises(AssertionError, match="no port line"):
        NativeUpstream(upstream, tmp_path, None)

    [process] = started
    assert process.returncode == -signal.SIGKILL


@pytest.mark.parametrize("output", ["PORT 12\\nready\\n", "PORT 12\\nextra", "PORT 12\\n\\n\\n"])
def test_an_upstream_that_prints_more_after_the_port_line_is_accepted(tmp_path, output):
    upstream = tmp_path / "upstream"
    upstream.write_text(f"#!/bin/sh\nprintf '{output}'\nexec sleep 60\n")
    upstream.chmod(0o700)

    running = NativeUpstream(upstream, tmp_path, None)
    try:
        assert running.port == 12
    finally:
        running.stop()


def test_the_gateway_config_the_bench_starts_passes_check_config(tmp_path, monkeypatch):
    started = []
    monkeypatch.setattr(
        test_predecide_bench, "Gateway", lambda binary, config, directory, process_group: started.append(config)
    )
    sockets = {name: tmp_path / f"{name}.sock" for name in ("decide", "custodian", "redactor")}
    config, expected = bench_gateway(sockets, "http://127.0.0.1:8080/mcp")
    start_gateway(tmp_path / "agentgateway", config, expected, tmp_path, 0)
    [config] = started
    assert validate_gateway_config(config, expected) == ()
    assert "agentgateway.session" in config["frontendPolicies"]["accessLog"]["remove"]
    assert not {"tracing", "metrics"} & set(config["config"])


def start_bench(script, workdir, *arguments):
    read, write = os.pipe()
    try:
        process = subprocess.Popen(
            [sys.executable, "-c", script, str(workdir), str(write), *map(str, arguments)],
            cwd=TESTS,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            pass_fds=(write,),
        )
    except BaseException:
        os.close(read)
        raise
    finally:
        os.close(write)
    return process, read


def printed_pids(process, count=2):
    line = process.stdout.readline()
    fields = line.split()
    if len(fields) == count and all(field.isdigit() for field in fields):
        return [int(field) for field in fields]
    process.kill()
    _, errors = process.communicate()
    raise AssertionError(f"the bench printed {line!r}, not {count} pids, and exited {process.returncode}: {errors}")


def finish(process, read, pids):
    for pid in pids:
        try:
            os.killpg(pid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError):
            pass
    process.kill()
    process.communicate()
    os.close(read)


def test_a_bench_that_dies_before_printing_its_pids_is_reported_with_its_output(tmp_path, monkeypatch):
    monkeypatch.setattr(sys.modules[__name__], "GROUP_SCRIPT", "import sys\nsys.exit('bench died early')\n")

    with pytest.raises(AssertionError, match="exited 1.*bench died early"):
        test_the_bench_s_grouped_children_die_with_it(tmp_path, signal.SIGTERM)


@pytest.mark.parametrize("signum", [signal.SIGTERM, signal.SIGKILL])
def test_the_bench_s_grouped_children_die_with_it(tmp_path, signum):
    workdir = tmp_path / "work"
    workdir.mkdir()
    process, read = start_bench(GROUP_SCRIPT, workdir, "kept", int(signum))
    pgid = None
    try:
        _child, pgid = printed_pids(process)
        process.wait(EXIT_SECONDS)

        assert process.returncode == -signum, process.stderr.read()
        assert exited(read)
    finally:
        finish(process, read, [] if pgid is None else [pgid])


@pytest.mark.parametrize("signum", [signal.SIGTERM, signal.SIGKILL])
def test_the_bench_s_workdir_is_removed_whichever_signal_ends_it(tmp_path, signum):
    workdir = tmp_path / "work"
    workdir.mkdir()
    (workdir / "kept").touch()
    process, read = start_bench(GROUP_SCRIPT, workdir, "kept", int(signum))
    pgid = None
    try:
        _child, pgid = printed_pids(process)
        process.wait(EXIT_SECONDS)

        assert removed(workdir)
    finally:
        finish(process, read, [] if pgid is None else [pgid])


def test_the_bench_still_dies_by_sigterm_when_its_cleanup_fails(tmp_path):
    workdir = tmp_path / "work"
    workdir.mkdir()
    process, read = start_bench(GROUP_SCRIPT, workdir, "gone", int(signal.SIGTERM))
    pgid = None
    try:
        _child, pgid = printed_pids(process)
        process.wait(EXIT_SECONDS)

        assert process.returncode == -signal.SIGTERM, process.stderr.read()
        assert exited(read)
    finally:
        finish(process, read, [] if pgid is None else [pgid])


def test_the_group_dies_when_its_leader_dies_before_the_bench(tmp_path):
    workdir = tmp_path / "work"
    workdir.mkdir()
    process, read = start_bench(LEADER_SCRIPT, workdir, "kept")
    pgid = None
    try:
        _child, pgid = printed_pids(process)

        assert exited(read)
        assert process.poll() is None
    finally:
        finish(process, read, [] if pgid is None else [pgid])


def test_the_janitor_still_cleans_up_when_the_leader_dies_before_the_bench(tmp_path):
    workdir = tmp_path / "work"
    workdir.mkdir()
    process, read = start_bench(LEADER_THEN_BENCH_SCRIPT, workdir, "kept")
    pgid = worker = None
    try:
        worker, pgid = printed_pids(process)
        process.wait(EXIT_SECONDS)

        assert process.returncode == -signal.SIGKILL, process.stderr.read()
        assert removed(workdir)
        assert exited(read)
    finally:
        finish(process, read, [] if pgid is None else [pgid, worker])


def test_the_watcher_never_signals_the_group_after_the_janitor_reaps_its_leader(monkeypatch):
    waited, released = threading.Event(), threading.Event()
    real_waitid, real_killpg = os.waitid, os.killpg
    signalled = []

    def paused_waitid(*arguments):
        result = real_waitid(*arguments)
        waited.set()
        released.wait(EXIT_SECONDS)
        return result

    def recording_killpg(pgid, signum):
        signalled.append(leader.reaped)
        real_killpg(pgid, signum)

    monkeypatch.setattr(predecide_bench_janitor.os, "waitid", paused_waitid)
    monkeypatch.setattr(predecide_bench_janitor.os, "killpg", recording_killpg)
    leader = predecide_bench_janitor.Leader()
    watcher = threading.Thread(target=leader.watch)
    watcher.start()
    try:
        os.kill(leader.pgid, signal.SIGKILL)
        assert waited.wait(EXIT_SECONDS)
        leader.stop()
    finally:
        released.set()
        watcher.join(EXIT_SECONDS)

    assert not watcher.is_alive()
    assert signalled == [False]


def test_the_group_leader_exits_when_the_janitor_is_killed(tmp_path):
    workdir = tmp_path / "work"
    workdir.mkdir()
    process, read = start_bench(JANITOR_SCRIPT, workdir, "kept")
    leader_ended = False
    pgid = None
    try:
        janitor, pgid = printed_pids(process)
        os.kill(janitor, signal.SIGKILL)
        leader_ended = ended(pgid)

        assert leader_ended
    finally:
        finish(process, read, [] if leader_ended or pgid is None else [pgid])


def test_a_ps_that_times_out_is_asked_again_until_the_process_has_ended(monkeypatch):
    answers = iter([subprocess.TimeoutExpired(PS, 5), subprocess.CompletedProcess(PS, 0, stdout="")])

    def answering_run(*arguments, **keywords):
        answer = next(answers)
        if isinstance(answer, Exception):
            raise answer
        return answer

    monkeypatch.setattr(subprocess, "run", answering_run)

    assert ended(os.getpid())


def test_a_child_forked_from_the_bench_does_not_hold_off_the_janitor_s_cleanup(tmp_path):
    workdir = tmp_path / "work"
    workdir.mkdir()
    process, read = start_bench(FORKED_SCRIPT, workdir, "kept")
    forked = None
    try:
        forked, pgid = printed_pids(process)
        process.wait(EXIT_SECONDS)

        assert process.returncode == -signal.SIGKILL, process.stderr.read()
        assert exited(read)
        assert removed(workdir)
    finally:
        if forked is not None:
            try:
                os.kill(forked, signal.SIGKILL)
            except ProcessLookupError:
                pass
        finish(process, read, [] if forked is None else [pgid])


def test_a_child_forked_while_the_group_starts_does_not_hold_off_the_janitor_s_cleanup(tmp_path):
    workdir = tmp_path / "work"
    workdir.mkdir()
    process, read = start_bench(EARLY_FORK_SCRIPT, workdir, "kept")
    forked = None
    try:
        forked, pgid = printed_pids(process)
        process.wait(EXIT_SECONDS)

        assert process.returncode == -signal.SIGKILL, process.stderr.read()
        assert exited(read)
        assert removed(workdir)
    finally:
        if forked is not None:
            try:
                os.kill(forked, signal.SIGKILL)
            except ProcessLookupError:
                pass
        finish(process, read, [] if forked is None else [pgid])


def test_a_fork_child_keeps_a_descriptor_that_reused_a_closed_janitor_pipe_number(tmp_path):
    workdir = tmp_path / "work"
    workdir.mkdir()
    process, read = start_bench(REUSED_SCRIPT, workdir, "kept")
    try:
        process.wait(EXIT_SECONDS)
        readable, _, _ = select.select([read], [], [], EXIT_SECONDS)

        assert process.returncode == 0, process.stderr.read()
        assert readable and os.read(read, 4) == b"kept"
    finally:
        finish(process, read, [])


def test_a_scan_worker_the_bench_recorded_is_killed_with_it(tmp_path):
    workdir = tmp_path / "work"
    workdir.mkdir()
    process, read = start_bench(WORKER_SCRIPT, workdir, "kept")
    pgid = worker = None
    try:
        worker, pgid = printed_pids(process)
        process.wait(EXIT_SECONDS)

        assert exited(read)
    finally:
        finish(process, read, [] if pgid is None else [pgid, worker])


def test_a_recorded_pid_that_started_at_another_time_is_not_killed(tmp_path):
    workdir = tmp_path / "work"
    workdir.mkdir()
    process, read = start_bench(UNRELATED_SCRIPT, workdir, "kept")
    unrelated = None
    try:
        unrelated, pgid = printed_pids(process)
        process.wait(EXIT_SECONDS)

        assert removed(workdir)
        readable, _, _ = select.select([read], [], [], 1)
        assert not readable
    finally:
        if unrelated is not None:
            try:
                os.kill(unrelated, signal.SIGKILL)
            except ProcessLookupError:
                pass
        finish(process, read, [])


def test_a_worker_whose_start_time_cannot_be_read_still_lets_the_next_worker_be_killed(monkeypatch):
    first = subprocess.Popen(["sleep", "60"])
    second = subprocess.Popen(["sleep", "60"])
    try:
        workers = {process.pid: predecide_bench_janitor.started_at(process.pid) for process in (first, second)}
        real_started_at = predecide_bench_janitor.started_at

        def failing_for_first(pid):
            if pid == first.pid:
                raise OSError("start time unreadable")
            return real_started_at(pid)

        monkeypatch.setattr(predecide_bench_janitor, "started_at", failing_for_first)

        with pytest.raises(ExceptionGroup) as failed:
            predecide_bench_janitor.kill_workers(workers)

        assert [type(error) for error in failed.value.exceptions] == [OSError]
        assert second.wait(EXIT_SECONDS) == -signal.SIGKILL
        assert first.poll() is None
    finally:
        for process in (first, second):
            process.kill()
            process.wait()


@pytest.mark.skipif(sys.platform != "linux", reason="pidfd is Linux only")
def test_a_worker_reaped_after_its_start_time_matched_is_not_signalled_by_pid(monkeypatch):
    worker = subprocess.Popen(["sleep", "60"])
    started = predecide_bench_janitor.started_at(worker.pid)
    real_started_at, real_kill = predecide_bench_janitor.started_at, os.kill
    signalled = []

    def reaped_after_the_check(pid):
        value = real_started_at(pid)
        real_kill(pid, signal.SIGKILL)
        worker.wait()
        return value

    monkeypatch.setattr(predecide_bench_janitor, "started_at", reaped_after_the_check)
    monkeypatch.setattr(predecide_bench_janitor.os, "kill", lambda pid, signum: signalled.append(pid))
    try:
        predecide_bench_janitor.kill_worker(worker.pid, started)
    finally:
        monkeypatch.undo()
        worker.kill()
        worker.wait()

    assert signalled == []


@pytest.mark.skipif(sys.platform != "darwin" or os.geteuid() == 0, reason="needs macOS and a non-root user")
def test_a_worker_macos_will_not_describe_is_reported_not_skipped():
    with pytest.raises(PermissionError):
        predecide_bench_janitor.started_at(1)
    with pytest.raises(ExceptionGroup) as failed:
        predecide_bench_janitor.kill_workers({1: "1.000000"})

    assert [type(error) for error in failed.value.exceptions] == [PermissionError]


@pytest.mark.skipif(sys.platform != "darwin", reason="proc_pidinfo is macOS only")
@pytest.mark.parametrize("returned", [0, 10])
def test_a_proc_pidinfo_failure_is_not_read_as_a_stale_errno(monkeypatch, returned):
    class FailingLibproc:
        @staticmethod
        def proc_pidinfo(*arguments):
            return returned

    monkeypatch.setattr(predecide_bench_janitor, "LIBPROC", FailingLibproc)
    ctypes.set_errno(errno.ESRCH)

    with pytest.raises(OSError):
        predecide_bench_janitor.started_at(os.getpid())


def janitor_exit_given(tmp_path, records):
    workdir = tmp_path / "work"
    workdir.mkdir()
    with (tmp_path / "janitor.err").open("wb") as errors:
        janitor = subprocess.Popen(
            [sys.executable, "-I", str(test_predecide_bench.JANITOR), str(workdir)],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=errors,
        )
    try:
        janitor.stdout.readline()
        janitor.stdin.write(records)
        janitor.stdin.flush()
        try:
            return janitor.wait(EXIT_SECONDS), workdir.exists(), (tmp_path / "janitor.err").read_bytes()
        except subprocess.TimeoutExpired:
            janitor.kill()
            return None, workdir.exists(), b""
    finally:
        janitor.stdin.close()
        janitor.wait(EXIT_SECONDS)
        janitor.stdout.close()


def test_a_janitor_that_never_exits_is_killed_instead_of_hanging_the_test(tmp_path, monkeypatch):
    hung = tmp_path / "hung.py"
    hung.write_text(HUNG_JANITOR)
    monkeypatch.setattr(test_predecide_bench, "JANITOR", hung)
    monkeypatch.setattr(sys.modules[__name__], "EXIT_SECONDS", 1)
    results = []
    caller = threading.Thread(target=lambda: results.append(janitor_exit_given(tmp_path, b"")), daemon=True)
    caller.start()
    caller.join(5)
    try:
        assert not caller.is_alive()
        assert results[0][0] is None
    finally:
        if caller.is_alive():
            os.kill(int((tmp_path / "hung.pid").read_text()), signal.SIGKILL)


@pytest.mark.parametrize(
    "record",
    [
        b"worker 0 1\n",
        b"worker -1 1\n",
        b"worker 12 1\x1b[2J\n",
        b"worker 12 \n",
        b"worker 12\n",
        b"worker 12 1 2\n",
        b"hello\n",
        b"worker 12 " + b"9" * 100 + b"\n",
    ],
)
def test_the_janitor_refuses_a_malformed_worker_record_and_cleans_up(tmp_path, record):
    returncode, workdir_left, errors = janitor_exit_given(tmp_path, record)

    assert returncode not in (None, 0)
    assert not workdir_left
    assert b"worker record" in errors


def test_the_janitor_refuses_more_distinct_workers_than_its_cap(tmp_path):
    cap = predecide_bench_janitor.MAX_WORKER_RECORDS
    records = b"".join(b"worker %d 0.000001\n" % pid for pid in range(1, cap + 2))

    returncode, workdir_left, errors = janitor_exit_given(tmp_path, records)

    assert returncode not in (None, 0)
    assert not workdir_left
    assert b"more than" in errors


@pytest.mark.parametrize("workers", [[(0, "1")], [(-1, "1")], [(12, "1\x1b[2J")], [(12, "")], [(12, "1 2")]])
def test_the_bench_refuses_to_record_a_malformed_worker(workers):
    janitor = types.SimpleNamespace(stdin=io.BytesIO())

    with pytest.raises(AssertionError, match="worker record"):
        test_predecide_bench.ProcessGroup.record_workers(types.SimpleNamespace(janitor=janitor), workers)

    assert janitor.stdin.getvalue() == b""


def started_in_one_second(gap):
    time.sleep(1 - time.time() % 1 + 0.1)
    first = subprocess.Popen(["sleep", "60"])
    time.sleep(gap)
    second = subprocess.Popen(["sleep", "60"])
    return first, second


def test_two_processes_started_within_one_second_have_different_start_times():
    first, second = started_in_one_second(0.1)
    try:
        firsts = {predecide_bench_janitor.started_at(first.pid) for _ in range(3)}
        seconds = {predecide_bench_janitor.started_at(second.pid) for _ in range(3)}

        assert len(firsts) == len(seconds) == 1
        assert None not in firsts | seconds
        assert firsts != seconds
    finally:
        for process in (first, second):
            process.kill()
            process.wait()


def test_a_reaped_process_has_no_start_time():
    process = subprocess.Popen(["true"])
    process.wait()

    assert predecide_bench_janitor.started_at(process.pid) is None


def test_the_janitor_kills_forty_recorded_workers_without_starting_a_process(monkeypatch):
    workers = [subprocess.Popen(["sleep", "60"]) for _ in range(40)]
    try:
        recorded = {worker.pid: predecide_bench_janitor.started_at(worker.pid) for worker in workers}

        def refused(*arguments, **keywords):
            raise AssertionError("the janitor started a process")

        with monkeypatch.context() as patched:
            patched.setattr(subprocess.Popen, "__init__", refused)
            predecide_bench_janitor.kill_workers(recorded)

        assert [worker.wait(EXIT_SECONDS) for worker in workers] == [-signal.SIGKILL] * len(workers)
    finally:
        for worker in workers:
            worker.kill()
            worker.wait()


def spawned_scan_workers(monkeypatch):
    spawned = []

    class RecordingPopen(subprocess.Popen):
        def __init__(self, *args, **kwargs):
            super().__init__(*args, **kwargs)
            spawned.append(self)

    monkeypatch.setattr(scan_workers_module.subprocess, "Popen", RecordingPopen)
    return spawned


def unreadable(pid):
    raise OSError("start time unreadable")


@pytest.mark.parametrize(("lookup", "failure"), [(unreadable, OSError), (lambda pid: None, AssertionError)])
def test_a_scan_worker_whose_start_time_cannot_be_read_is_killed_and_reaped(monkeypatch, lookup, failure):
    spawned = spawned_scan_workers(monkeypatch)
    monkeypatch.setattr(test_predecide_bench, "started_at", lookup)

    with pytest.raises(failure):
        RecordedScanWorker(["sleep", "60"])

    [process] = spawned
    assert process.returncode == -signal.SIGKILL
    assert process.stdin.closed and process.stdout.closed


def test_the_bench_records_each_scan_worker_with_the_start_time_it_had_when_spawned(monkeypatch):
    monkeypatch.setattr(scan_workers_module, "ScanWorker", RecordedScanWorker)
    workers = ScanWorkers(2)
    workers.start()
    try:
        records = scan_worker_records(workers)

        assert len(records) == 2
        for pid, started in records:
            assert started
            assert started == predecide_bench_janitor.started_at(pid)
    finally:
        workers.close()


def test_a_sigterm_stops_only_the_children_the_bench_tracks_and_lets_them_clean_up(tmp_path):
    workdir = tmp_path / "work"
    workdir.mkdir()
    marker = tmp_path / "marker"
    process, read = start_bench(CHILDREN_SCRIPT, workdir, "kept", marker)
    bystander = None
    try:
        mine, bystander = printed_pids(process)
        process.wait(EXIT_SECONDS)

        assert process.returncode == -signal.SIGTERM, process.stderr.read()
        assert marker.read_text() == "terminated"
        os.kill(bystander, 0)
    finally:
        if bystander is not None:
            try:
                os.kill(bystander, signal.SIGKILL)
            except ProcessLookupError:
                pass
        finish(process, read, [])


@pytest.mark.parametrize(
    ("mode", "earlier_runs"), [("returned", ["earlier handler"]), ("ignored", []), ("reentered", ["earlier handler"])]
)
def test_a_sigterm_runs_the_earlier_handler_once_and_still_ends_the_bench(tmp_path, mode, earlier_runs):
    workdir = tmp_path / "work"
    workdir.mkdir()
    marker = tmp_path / "marker"
    marker.touch()
    process, read = start_bench(CHAIN_SCRIPT, workdir, mode, marker)
    pgid = None
    try:
        [pgid] = printed_pids(process, 1)
        process.wait(EXIT_SECONDS)

        assert process.returncode == -signal.SIGTERM, process.stderr.read()
        assert marker.read_text().splitlines() == earlier_runs
        assert not workdir.exists()
    finally:
        finish(process, read, [] if pgid is None else [pgid])


def test_the_janitor_removes_the_workdir_when_the_bench_cannot(tmp_path):
    workdir = tmp_path / "work"
    workdir.mkdir()
    (workdir / "kept").touch()
    process, read = start_bench(GROUP_SCRIPT, workdir, "refused", int(signal.SIGTERM))
    pgid = None
    try:
        _child, pgid = printed_pids(process)
        process.wait(EXIT_SECONDS)

        assert process.returncode == -signal.SIGTERM, process.stderr.read()
        assert removed(workdir)
    finally:
        finish(process, read, [] if pgid is None else [pgid])


def test_a_pipe_reports_a_child_exit_that_kill_zero_misses():
    read, write = os.pipe()
    child = subprocess.Popen(["true"], stdout=write)
    os.close(write)
    try:
        assert exited(read)
        os.kill(child.pid, 0)
    finally:
        child.wait()
        os.close(read)


def test_a_plan_over_the_byte_cap_is_refused_before_any_file_is_written(tmp_path, monkeypatch):
    monkeypatch.setattr(test_predecide_bench, "MAX_PLAN_BYTES", 1024)

    with pytest.raises(AssertionError, match="byte cap"):
        write_plan(tmp_path, "http://127.0.0.1:1/mcp", "t", 0.2, [dict(VICTIM, pause=0.05)])

    assert list(tmp_path.iterdir()) == []


def test_a_plan_the_disk_cannot_hold_is_refused_before_any_file_is_written(tmp_path, monkeypatch):
    monkeypatch.setattr(test_predecide_bench, "free_disk", lambda directory: 1)

    with pytest.raises(AssertionError, match="must stay free"):
        write_plan(tmp_path, "http://127.0.0.1:1/mcp", "t", 0.2, [dict(VICTIM, pause=0.05)])

    assert list(tmp_path.iterdir()) == []


def test_a_plan_with_more_clients_than_descriptors_is_refused_before_any_file_is_written(tmp_path, monkeypatch):
    monkeypatch.setattr(test_predecide_bench, "descriptor_limit", lambda: 100)
    noisy = dict(NOISY, pause=0, clients=64)

    with pytest.raises(AssertionError, match="descriptors"):
        write_plan(tmp_path, "http://127.0.0.1:1/mcp", "t", 0.2, [noisy])

    assert list(tmp_path.iterdir()) == []


def test_the_bench_s_own_load_fits_and_ten_times_the_clients_and_seconds_does_not(tmp_path, monkeypatch):
    monkeypatch.setattr(test_predecide_bench, "free_disk", lambda directory: 1 << 40)
    monkeypatch.setattr(test_predecide_bench, "descriptor_limit", lambda: 1 << 20)
    victim = dict(VICTIM, pause=0.05)
    noisy = dict(NOISY, pause=0)

    check_plan_fits(tmp_path, 45, [victim, noisy])
    with pytest.raises(AssertionError, match="byte cap"):
        check_plan_fits(tmp_path, 450, [dict(victim, clients=20), dict(noisy, clients=640)])

    assert MAX_PLAN_BYTES == 1024**3


def go_satisfies_the_module():
    if shutil.which("go") is None:
        return False
    needed = re.search(r"^go (\S+)$", (GO_DIRECTORY / "go.mod").read_text(), re.MULTILINE).group(1)
    have = subprocess.run(["go", "env", "GOVERSION"], capture_output=True, text=True, check=True).stdout.strip()

    def numbers(version):
        return tuple(int(part) for part in re.findall(r"\d+", version))

    return numbers(have.removeprefix("go")) >= numbers(needed)


@pytest.fixture(scope="module")
def native(tmp_path_factory):
    return build_native(tmp_path_factory.mktemp("nativeload"))


@pytest.mark.skipif(
    os.environ.get("AGENT_BAILIFF_TEST_GO") != "1" and not go_satisfies_the_module(),
    reason="needs a Go toolchain that satisfies benchmarks/nativeload/go.mod, or AGENT_BAILIFF_TEST_GO=1 to require it",
)
def test_the_upstream_drops_a_client_that_stops_reading_its_response(native, tmp_path):
    size = 32 * MIB
    (tmp_path / "victim.json").write_text(json.dumps({"x": "a" * size}))
    (tmp_path / "noisy.json").write_text("{}")
    upstream = subprocess.Popen(
        [
            native,
            "upstream",
            "-victim",
            tmp_path / "victim.json",
            "-noisy",
            tmp_path / "noisy.json",
            "-write-timeout",
            "500ms",
        ],
        stdout=subprocess.PIPE,
    )
    try:
        port = int(upstream.stdout.readline().split()[1])
        body = json.dumps(
            {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"arguments": {"ticket": "victim-1"}}}
        )
        client = socket.socket()
        client.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
        client.connect(("127.0.0.1", port))
        head = f"POST /mcp HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\nContent-Length: {len(body)}"
        request = f"{head}\r\n\r\n{body}"
        client.sendall(request.encode())
        time.sleep(2)
        client.settimeout(EXIT_SECONDS)
        received = 0
        try:
            while chunk := client.recv(MIB):
                received += len(chunk)
        except (ConnectionResetError, TimeoutError):
            pass
        client.close()

        assert received < size
    finally:
        upstream.kill()
        upstream.wait()
        upstream.stdout.close()
