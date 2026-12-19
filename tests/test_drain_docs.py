import re
import shlex
from pathlib import Path

import pytest

from agent_bailiff import cli
from agent_bailiff.custodian.release import RELEASE_LIFETIME
from agent_bailiff.webhook.admission import MAX_SKEW_SECONDS
from agent_bailiff.webhook.manifests import TIMEOUT_SECONDS

ROOT = Path(__file__).resolve().parent.parent
DRAIN_DOCS = ["docs/UPGRADE.md", "docs/MANAGED_CLUSTERS.md"]
DRAIN = re.compile(r"\bwait (\d+) s\b")
DRAIN_SECONDS = RELEASE_LIFETIME + MAX_SKEW_SECONDS + TIMEOUT_SECONDS


def drains(name):
    return [int(seconds) for seconds in DRAIN.findall((ROOT / name).read_text())]


@pytest.mark.parametrize("name", DRAIN_DOCS)
def test_every_documented_drain_outlasts_a_release_issued_before_the_suspension(name):
    waits = drains(name)
    assert waits, name
    assert min(waits) >= RELEASE_LIFETIME + MAX_SKEW_SECONDS, (name, waits)
    assert min(waits) >= DRAIN_SECONDS, (name, waits)


def test_the_upgrade_guide_derives_the_drain_from_the_release_constants():
    text = (ROOT / "docs/UPGRADE.md").read_text()
    assert f"wait {DRAIN_SECONDS} s, {RELEASE_LIFETIME} + {MAX_SKEW_SECONDS} + {TIMEOUT_SECONDS}," in text
    assert f"until {RELEASE_LIFETIME} s after its `iat` (`RELEASE_LIFETIME`)" in text
    assert f"up to {MAX_SKEW_SECONDS} s (`MAX_SKEW_SECONDS`)" in text
    assert f"the webhook's {TIMEOUT_SECONDS} s timeout" in text


def drain_commands():
    text = (ROOT / "docs/UPGRADE.md").read_text()
    section = text[text.index("### Suspend and drain") :]
    blocks = re.findall(r"```\n(.*?)```", section, re.DOTALL)
    return [line for block in blocks for line in block.replace("\\\n", " ").splitlines()]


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
    assert commands[0] == "set -eo pipefail"
    assert commands[suspend + 1] == "cat LEDGER.suspension/suspended"
    assert commands[resume + 1] == "test ! -e LEDGER.suspension/suspended"


def test_the_upgrade_guide_does_not_bound_the_mixed_version_overlap():
    text = (ROOT / "docs/UPGRADE.md").read_text()
    assert "The overlap lasts until the rollout completes; neither the interval nor any other Bailiff setting" in text
    assert "that is one observation, not a bound" in text
