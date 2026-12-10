import json
import os
import signal
import subprocess
import sys
import time
from pathlib import Path

import pytest
import test_predecide_bench
from test_predecide_bench import (
    MIN_CALL_SECONDS,
    MIN_VICTIM_RESULTS,
    MIN_VICTIM_SUCCESS_RATE,
    NativeUpstream,
    bench_gateway,
    requests_per_client,
    start_gateway,
    summarize_group,
    unmet_gates,
    write_plan,
)
from test_redactor_gateway_load_bench import NOISY, VICTIM

from agent_bailiff.adapters.agentgateway.config_check import validate_gateway_config

TESTS = Path(__file__).resolve().parent
EXIT_SECONDS = 10
GROUP_SCRIPT = """
import os, shutil, signal, subprocess, sys
from pathlib import Path
from test_predecide_bench import ProcessGroup

group = ProcessGroup(Path(sys.argv[1]))
child = subprocess.Popen(["sleep", "60"], process_group=group.pgid)
print(child.pid, flush=True)
if sys.argv[3] == "gone":
    shutil.rmtree(sys.argv[1])
os.kill(os.getpid(), int(sys.argv[2]))
signal.pause()
"""


def gone(pid):
    deadline = time.monotonic() + EXIT_SECONDS
    while time.monotonic() < deadline:
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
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


def run_grouped_bench(workdir, signum, workdir_state):
    return subprocess.run(
        [sys.executable, "-c", GROUP_SCRIPT, str(workdir), str(int(signum)), workdir_state],
        cwd=TESTS,
        capture_output=True,
        text=True,
        timeout=60,
    )


@pytest.mark.parametrize("signum", [signal.SIGTERM, signal.SIGKILL])
def test_the_bench_s_grouped_children_die_with_it(tmp_path, signum):
    workdir = tmp_path / "work"
    workdir.mkdir()

    bench = run_grouped_bench(workdir, signum, "kept")

    assert bench.returncode == -signum, bench.stderr
    assert gone(int(bench.stdout))
    assert workdir.exists() == (signum == signal.SIGKILL)


def test_the_bench_still_dies_by_sigterm_when_its_cleanup_fails(tmp_path):
    workdir = tmp_path / "work"
    workdir.mkdir()

    bench = run_grouped_bench(workdir, signal.SIGTERM, "gone")

    assert bench.returncode == -signal.SIGTERM, bench.stderr
    assert gone(int(bench.stdout))
