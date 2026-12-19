import re
from pathlib import Path

import pytest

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
