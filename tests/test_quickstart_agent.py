import importlib.util
import sys
from pathlib import Path

from agent_bailiff.client import OutcomeUnknown, Refused, Result

AGENT = Path(__file__).resolve().parents[1] / "examples" / "quickstart" / "agent.py"
_spec = importlib.util.spec_from_file_location("quickstart_agent", AGENT)
assert _spec is not None and _spec.loader is not None
agent = importlib.util.module_from_spec(_spec)
sys.modules[_spec.name] = agent
_spec.loader.exec_module(agent)


def test_an_unknown_outcome_is_described_with_its_detail():
    assert agent.describe(OutcomeUnknown("http_503")) == "OutcomeUnknown: http_503"


def test_results_and_refusals_keep_their_descriptions():
    assert agent.describe(Result({"content": []})) == "result"
    assert agent.describe(Result({"content": [], "isError": True})) == "error result"
    assert agent.describe(Refused("docket_unavailable")) == "refused: docket_unavailable"
