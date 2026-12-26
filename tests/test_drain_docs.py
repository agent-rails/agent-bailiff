import re
import shlex
import subprocess
import sys
from pathlib import Path

import pytest
from test_docket_report import docket, grant_pin_file, granted, pin_files, workdir  # noqa: F401

from agent_bailiff import cli
from agent_bailiff.custodian.release import RELEASE_LIFETIME
from agent_bailiff.webhook.admission import MAX_SKEW_SECONDS
from agent_bailiff.webhook.manifests import TIMEOUT_SECONDS

ROOT = Path(__file__).resolve().parent.parent
DRAIN_DOCS = ["docs/UPGRADE.md", "docs/MANAGED_CLUSTERS.md"]
DRAIN = re.compile(r"\b(?:wait|sleep) (\d+)(?: ?(?:seconds|sec|s))?\b", re.IGNORECASE)
DRAIN_SECONDS = RELEASE_LIFETIME + MAX_SKEW_SECONDS + TIMEOUT_SECONDS


SCANNED = sorted(
    path.relative_to(ROOT).as_posix()
    for pattern in ("docs/**/*", "README*", "examples/**/*")
    for path in ROOT.glob(pattern)
    if path.is_file() and "__pycache__" not in path.parts
)


def drains(text):
    return [int(seconds) for seconds in DRAIN.findall(text)]


def short_drains(text):
    return [seconds for seconds in drains(text) if seconds < DRAIN_SECONDS]


@pytest.mark.parametrize("name", DRAIN_DOCS)
def test_the_drain_docs_give_a_drain(name):
    assert drains((ROOT / name).read_text()), name


@pytest.mark.parametrize("name", SCANNED)
def test_every_documented_drain_outlasts_a_release_issued_before_the_suspension(name):
    assert short_drains((ROOT / name).read_text()) == [], name


@pytest.mark.parametrize(
    "text",
    ["wait 10 s", "wait 10s", "wait 10 sec", "wait 10 seconds", "sleep 10", "sleep 10s", "Wait 10 seconds"],
)
def test_a_short_drain_is_found_in_any_spelling(text):
    assert short_drains(f"then {text} and apply") == [10]


def test_the_upgrade_guide_derives_the_drain_from_the_release_constants():
    text = (ROOT / "docs/UPGRADE.md").read_text()
    assert f"wait {DRAIN_SECONDS} s, {RELEASE_LIFETIME} + {MAX_SKEW_SECONDS} + {TIMEOUT_SECONDS}," in text
    assert f"until {RELEASE_LIFETIME} s after its `iat` (`RELEASE_LIFETIME`)" in text
    assert f"up to {MAX_SKEW_SECONDS} s (`MAX_SKEW_SECONDS`)" in text
    assert f"the webhook's {TIMEOUT_SECONDS} s timeout" in text


def drain_blocks():
    text = (ROOT / "docs/UPGRADE.md").read_text()
    start = text.index("### Suspend and drain")
    section = text[start : text.index("\n## ", start)]
    return re.findall(r"```\n(.*?)```", section, re.DOTALL)


def drain_commands():
    return [line.strip() for block in drain_blocks() for line in block.replace("\\\n", " ").splitlines()]


@pytest.mark.parametrize("action", ["suspend", "resume"])
def test_the_documented_control_command_parses(action, tmp_path, monkeypatch, capsys):
    [command] = [line for line in drain_commands() if line.startswith(f"agent-bailiff control {action} ")]
    monkeypatch.chdir(tmp_path)
    assert cli.main(shlex.split(command)[1:]) == cli.EXIT_REFUSED
    assert "agent-bailiff control refused:" in capsys.readouterr().err


def test_each_control_command_is_followed_by_a_read_back():
    commands = drain_commands()
    suspend = next(index for index, line in enumerate(commands) if line.startswith("agent-bailiff control suspend "))
    resume = next(index for index, line in enumerate(commands) if line.startswith("agent-bailiff control resume "))
    assert commands[:2] == ["(", "set -eo pipefail"]
    assert commands[suspend - 1] == "test -s record"
    assert commands[suspend + 1 : suspend + 4] == ["cat LEDGER.suspension/suspended", "sleep 15", ")"]
    assert commands[resume + 1] == "test ! -e LEDGER.suspension/suspended"


def test_the_upgrade_guide_does_not_bound_the_mixed_version_overlap():
    text = (ROOT / "docs/UPGRADE.md").read_text()
    assert "The overlap lasts until the rollout completes; neither the interval nor any other Bailiff setting" in text
    assert "that is one observation, not a bound" in text


def test_the_documented_selection_reads_a_docket_with_grants(docket, pin_files, grant_pin_file, tmp_path):  # noqa: F811
    granted(docket)
    [selection] = [line for line in drain_commands() if line.startswith("agent-bailiff docket verify ")]
    places = {
        "DOCKET": docket.path,
        "DECIDE_PIN": pin_files["decide"],
        "CUSTODIAN_PIN": pin_files["custodian"],
        "CONTROL_PIN": pin_files["control"],
        "ISSUER_PIN": grant_pin_file,
        "DECIDE_NAME": "decide",
    }
    for placeholder, value in places.items():
        selection = re.sub(rf"\b{placeholder}\b", str(value), selection)
    script = f'agent-bailiff() {{ "{sys.executable}" -m agent_bailiff.cli "$@"; }}\nset -o pipefail\n{selection}\n'
    result = subprocess.run(["bash", "-c", script], cwd=tmp_path, capture_output=True, text=True, check=False)
    assert result.returncode == 0, result.stderr
    expected = [record.token for record in docket.records if record.writer == "decide"][-1]
    assert (tmp_path / "record").read_text() == expected + "\n"


def test_the_upgrade_guide_does_not_call_the_drain_a_completion_of_admitted_writes():
    text = (ROOT / "docs/UPGRADE.md").read_text()
    assert "every release issued before the suspension fails webhook verification at any pod" in text
    assert "The 15 s does not mean that Kubernetes writes already admitted have finished" in text
    assert "confirm that no Bailiff write is still in flight" in text


def test_the_upgrade_guide_gives_each_control_exit_code_its_effect():
    section = (ROOT / "docs/UPGRADE.md").read_text().split("### Suspend and drain")[1]
    assert section.count("this command changed nothing; read the state back") == 2
    uncertain = "state change applied, acknowledgement uncertain; read back and rerun for a recorded outcome"
    assert section.count(uncertain) == 2
    assert "the docket holds no entry" not in section
    assert ": nothing was suspended." not in section


STUBS = """
agent-bailiff() {
  echo "$*" >> calls
  if [ "$1" = docket ]; then printf '%s\\n' "$DOCKET_JSON"; fi
  if [ "$2" = suspend ]; then mkdir -p LEDGER.suspension && echo '{"actor": "NAME"}' > LEDGER.suspension/suspended; fi
}
sleep() { echo "sleep $*" >> calls; }
"""


def run_suspend_block(tmp_path, docket_json):
    [block, _] = drain_blocks()
    script = f"{STUBS}\n{block}echo exit=$?\necho shell-survived\n"
    env = {"PATH": "/usr/bin:/bin", "DOCKET_JSON": docket_json}
    result = subprocess.run(["bash", "-c", script], cwd=tmp_path, env=env, capture_output=True, text=True, check=False)
    calls = (tmp_path / "calls").read_text().splitlines()
    return result, [call.split(" ")[:2] for call in calls]


def test_the_suspend_block_sleeps_the_drain_after_the_read_back(tmp_path):
    result, calls = run_suspend_block(tmp_path, '{"writer": "DECIDE_NAME", "token": "line"}')
    assert result.stdout.endswith("exit=0\nshell-survived\n"), result
    assert calls == [["docket", "verify"], ["control", "suspend"], ["sleep", "15"]]
    assert (tmp_path / "record").read_text() == "line\n"


def test_the_suspend_block_stops_before_suspending_on_an_empty_record_and_keeps_the_shell(tmp_path):
    result, calls = run_suspend_block(tmp_path, '{"writer": "CUSTODIAN_NAME", "token": "line"}')
    assert result.stdout.endswith("exit=1\nshell-survived\n"), result
    assert calls == [["docket", "verify"]]
