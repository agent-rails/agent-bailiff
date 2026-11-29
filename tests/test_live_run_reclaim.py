import json
import os
import stat
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "examples" / "live-run"))
import launch  # noqa: E402

NOW = 1_800_000_000
HOUR = 3600
OLD = NOW - 3 * HOUR
FRESH = NOW - HOUR

FAKE = """#!{python}
import json, os, sys, time
state = json.load(open(os.environ["FAKE_STATE"]))
tool = os.path.basename(sys.argv[0])
args = sys.argv[1:]
with open(os.environ["FAKE_LOG"], "a") as log:
    log.write(json.dumps([tool, *args]) + "\\n")
if state["fail"] == tool:
    sys.exit(3)
if args[:2] != ["--context", state[tool]]:
    sys.exit(97)
if tool == "kubectl":
    if args[2:] != ["get", "namespace", "agent-bailiff-lock", "--ignore-not-found", "-o", "json"]:
        sys.exit(98)
    print(state["lock"])
    sys.exit(0)
words = args[2:]
if state["slow"] == words[0]:
    time.sleep(30)
if words[:2] == ["image", "ls"]:
    if state["fail"] == "ls":
        sys.exit(3)
    filters = ["--filter", "reference=agent-bailiff-live-run", "--filter", "reference=agent-bailiff-webhook"]
    if words[2:] != ["--format", "{{{{.Repository}}}}:{{{{.Tag}}}}", *filters]:
        sys.exit(98)
    print("\\n".join(state["listing"]))
elif words[0] == "ps":
    if state["fail"] == "ps":
        sys.exit(3)
    if words[1:] != ["-a", "--filter", "name=^bl-", "--format", "{{{{.Names}}}}"]:
        sys.exit(98)
    print("\\n".join(state["containers"]))
elif words[:2] == ["image", "inspect"]:
    if state["fail"] == "inspect":
        sys.exit(3)
    if words[-2:] != ["--format", "{{{{json .Config.Labels}}}}"]:
        sys.exit(98)
    lines = [state["images"][tag] for tag in words[2:-2]]
    print("\\n".join(lines[: len(lines) - state["short"]]))
elif words[0] == "rmi":
    sys.exit(1 if words[1] in state["rmi_fails"] else 0)
else:
    sys.exit(99)
"""


@pytest.fixture(scope="session")
def fake_bin(tmp_path_factory):
    directory = tmp_path_factory.mktemp("bin")
    for tool in ("docker", "kubectl"):
        script = directory / tool
        script.write_text(FAKE.format(python=sys.executable))
        script.chmod(script.stat().st_mode | stat.S_IXUSR)
    return directory


class World:
    def __init__(self, monkeypatch, tmp_path, bin):
        self.bin = bin
        self.state_path = tmp_path / "state.json"
        self.log_path = tmp_path / "log"
        self.log_path.write_text("")
        self.images = {}
        self.listing = []
        self.containers = []
        self.lock = ""
        self.fail = ""
        self.slow = ""
        self.short = 0
        self.rmi_fails = []
        monkeypatch.setenv("PATH", f"{self.bin}{os.pathsep}{os.environ['PATH']}")
        monkeypatch.setenv("FAKE_STATE", str(self.state_path))
        monkeypatch.setenv("FAKE_LOG", str(self.log_path))
        monkeypatch.setattr(launch.time, "time", lambda: NOW)

    def image(self, tag, built=FRESH, labels=None, context="orbstack"):
        made = {launch.BUILT_LABEL: str(built), launch.CONTEXT_LABEL: context}
        self.images[tag] = labels if labels is not None else json.dumps(made)
        self.listing.append(tag)

    def own(self, run_id):
        self.lock = json.dumps({"metadata": {"name": "agent-bailiff-lock", "annotations": {OWNER: run_id}}})

    def run(self, *arguments, docker="orbstack", kubectl="orbstack"):
        self.state_path.write_text(
            json.dumps(
                {
                    "docker": docker,
                    "kubectl": kubectl,
                    "images": self.images,
                    "listing": self.listing,
                    "containers": self.containers,
                    "lock": self.lock,
                    "fail": self.fail,
                    "slow": self.slow,
                    "short": self.short,
                    "rmi_fails": self.rmi_fails,
                }
            )
        )
        return launch.reclaim(list(arguments))

    def calls(self, word):
        lines = [json.loads(line) for line in self.log_path.read_text().splitlines()]
        return [line for line in lines if word in line]

    def removed(self):
        return [call[-1] for call in self.calls("rmi")]


@pytest.fixture
def world(monkeypatch, tmp_path, fake_bin):
    return World(monkeypatch, tmp_path, fake_bin)


LIVE = "agent-bailiff-live-run"
HOOK = "agent-bailiff-webhook"
OWNER = "agent-bailiff/owner"
A, B, C, D = ("a" * 16, "b" * 16, "c" * 16, "d" * 16)


def test_a_dry_run_is_the_default_and_removes_nothing(world, capsys):
    world.image(f"{LIVE}:{A}", built=OLD)
    assert world.run("--context", "orbstack") == 0
    assert world.removed() == []
    assert f"would remove {LIVE}:{A}" in capsys.readouterr().out


def test_apply_removes_only_the_old_unowned_tags(world, capsys):
    world.image(f"{LIVE}:{A}", built=OLD)
    world.image(f"{HOOK}:{B}", built=OLD)
    world.image(f"{LIVE}:{C}", built=FRESH)
    assert world.run("--context", "orbstack", "--apply") == 0
    assert world.removed() == [f"{LIVE}:{A}", f"{HOOK}:{B}"]
    assert f"keep {LIVE}:{C}: built" in capsys.readouterr().out


def test_removals_use_the_docker_context_given(world):
    world.image(f"{LIVE}:{A}", built=OLD)
    world.run("--context", "orbstack", "--docker-context", "other", "--apply", docker="other")
    [rmi] = world.calls("rmi")
    assert rmi == ["docker", "--context", "other", "rmi", f"{LIVE}:{A}"]
    assert {call[2] for call in world.calls("docker")} == {"other"}
    assert {call[2] for call in world.calls("kubectl")} == {"orbstack"}


def test_a_tag_held_by_a_container_or_the_lock_is_not_inspected(world):
    world.image(f"{LIVE}:{A}", built=OLD)
    world.image(f"{HOOK}:{B}", built=OLD)
    world.image(f"{LIVE}:{C}", built=OLD)
    world.containers = [f"bl-{A}"]
    world.own(B)
    world.run("--context", "orbstack", "--apply")
    [inspect] = world.calls("inspect")
    assert inspect[5:-2] == [f"{LIVE}:{C}"]
    assert world.removed() == [f"{LIVE}:{C}"]


def test_a_label_holding_a_unicode_line_break_does_not_split_the_inspect_output(world):
    world.image(f"{LIVE}:{A}", labels=json.dumps({launch.BUILT_LABEL: str(OLD), "note": "a\x85b"}, ensure_ascii=False))
    world.run("--context", "orbstack", "--apply")
    assert world.removed() == [f"{LIVE}:{A}"]


def test_an_empty_context_is_refused_before_any_command(world):
    world.image(f"{LIVE}:{A}", built=OLD)
    with pytest.raises(SystemExit) as refused:
        world.run("--context", "", "--apply")
    assert refused.value.code == 2
    assert world.log_path.read_text() == ""


def test_a_tag_built_under_two_hours_ago_is_kept(world, capsys):
    world.image(f"{LIVE}:{A}", built=NOW - 2 * HOUR + 1)
    world.image(f"{LIVE}:{B}", built=NOW - 2 * HOUR)
    world.run("--context", "orbstack", "--apply")
    assert world.removed() == [f"{LIVE}:{B}"]
    assert f"keep {LIVE}:{A}" in capsys.readouterr().out


def test_a_fresh_tag_is_kept_and_the_creation_time_is_never_queried(world, capsys):
    world.image(f"{LIVE}:{A}", built=NOW - 5)
    world.run("--context", "orbstack", "--apply")
    assert world.removed() == []
    assert not any("Created" in " ".join(call) for call in world.calls("inspect"))
    assert f"keep {LIVE}:{A}: built 5 s ago" in capsys.readouterr().out


@pytest.mark.parametrize(
    "labels",
    [
        "null",
        "{}",
        json.dumps({"other": "1"}),
        json.dumps({launch.BUILT_LABEL: "soon"}),
        json.dumps({launch.BUILT_LABEL: "-5"}),
        json.dumps({launch.BUILT_LABEL: "1" * 40}),
        json.dumps({launch.BUILT_LABEL: 1_700_000_000}),
    ],
)
def test_a_tag_without_a_usable_build_time_is_kept(world, capsys, labels):
    world.image(f"{LIVE}:{A}", labels=labels)
    world.run("--context", "orbstack", "--apply")
    assert world.removed() == []
    assert f"keep {LIVE}:{A}: no valid" in capsys.readouterr().out


def test_a_build_time_in_the_future_is_kept(world):
    world.image(f"{LIVE}:{A}", built=NOW + 10 * HOUR)
    world.run("--context", "orbstack", "--apply")
    assert world.removed() == []


def test_a_tag_whose_container_exists_is_kept_whatever_its_state(world, capsys):
    world.image(f"{LIVE}:{A}", built=OLD)
    world.image(f"{LIVE}:{B}", built=OLD)
    world.image(f"{LIVE}:{C}", built=OLD)
    world.containers = [f"bl-{A}", f"bl-{C},linked/alias"]
    world.run("--context", "orbstack", "--apply")
    assert world.removed() == [f"{LIVE}:{B}"]
    assert f"keep {LIVE}:{A}: container bl-{A} exists" in capsys.readouterr().out
    [ps] = world.calls("ps")
    assert "-a" in ps


def test_the_webhook_tag_of_the_lock_owner_is_kept(world, capsys):
    world.image(f"{HOOK}:{A}", built=OLD, context="gke-x")
    world.image(f"{HOOK}:{B}", built=OLD, context="gke-x")
    world.own(A)
    world.run("--context", "gke-x", "--apply", kubectl="gke-x")
    assert world.removed() == [f"{HOOK}:{B}"]
    assert f"keep {HOOK}:{A}: run {A} owns the lock in gke-x" in capsys.readouterr().out
    [kubectl] = world.calls("kubectl")
    assert kubectl[:3] == ["kubectl", "--context", "gke-x"]


def test_the_live_run_tag_of_the_lock_owner_is_not_held_by_the_lock(world):
    world.image(f"{LIVE}:{A}", built=OLD)
    world.own(A)
    world.run("--context", "orbstack", "--apply")
    assert world.removed() == [f"{LIVE}:{A}"]


@pytest.mark.parametrize(
    "labels",
    [
        json.dumps({launch.BUILT_LABEL: str(OLD)}),
        json.dumps({launch.BUILT_LABEL: str(OLD), launch.CONTEXT_LABEL: "gke-x"}),
        json.dumps({launch.BUILT_LABEL: str(OLD), launch.CONTEXT_LABEL: "orbstack2"}),
        json.dumps({launch.BUILT_LABEL: str(OLD), launch.CONTEXT_LABEL: ""}),
        json.dumps({launch.BUILT_LABEL: str(OLD), launch.CONTEXT_LABEL: ["orbstack"]}),
    ],
)
def test_a_webhook_tag_built_for_another_or_no_context_is_kept(world, capsys, labels):
    world.image(f"{HOOK}:{A}", labels=labels)
    world.image(f"{LIVE}:{A}", labels=labels)
    world.image(f"{HOOK}:{B}", built=OLD)
    world.run("--context", "orbstack", "--apply")
    assert world.removed() == [f"{LIVE}:{A}", f"{HOOK}:{B}"]
    assert f"keep {HOOK}:{A}: its {launch.CONTEXT_LABEL} label does not name orbstack" in capsys.readouterr().out


@pytest.mark.parametrize(
    "lock",
    [
        "not json",
        "[]",
        json.dumps({"metadata": {"name": "agent-bailiff-lock"}}),
        json.dumps({"metadata": {"annotations": {OWNER: ""}}}),
        json.dumps({"metadata": {"annotations": {OWNER: "A" * 16}}}),
        json.dumps({"metadata": {"annotations": {OWNER: 7}}}),
    ],
)
def test_a_lock_namespace_without_a_valid_owner_removes_nothing(world, lock):
    world.image(f"{HOOK}:{A}", built=OLD)
    world.lock = lock
    with pytest.raises(SystemExit) as refused:
        world.run("--context", "orbstack", "--apply")
    assert "without a valid owner" in str(refused.value.code)
    assert world.removed() == []


@pytest.mark.parametrize(
    "tag",
    [
        f"{LIVE}:{'a' * 15}",
        f"{LIVE}:{'a' * 17}",
        f"{LIVE}:{'A' * 16}",
        f"{LIVE}:local",
        f"{HOOK}:live",
        f"{LIVE}:{'g' * 16}",
        f"other/{LIVE}:{A}",
        f"agent-bailiff-other:{A}",
        f"unrelated:{A}",
        "<none>:<none>",
    ],
)
def test_a_tag_that_is_not_a_per_run_tag_is_never_listed_or_removed(world, capsys, tag):
    world.listing.append(tag)
    world.images[tag] = json.dumps({launch.BUILT_LABEL: str(OLD)})
    world.run("--context", "orbstack", "--apply")
    assert world.removed() == []
    assert world.calls("inspect") == []
    assert tag not in capsys.readouterr().out


@pytest.mark.parametrize("failing", ["ls", "ps", "inspect", "kubectl"])
def test_a_failed_lookup_removes_nothing_and_exits_non_zero(world, failing):
    world.image(f"{LIVE}:{A}", built=OLD)
    world.image(f"{HOOK}:{B}", built=OLD)
    world.fail = failing
    with pytest.raises(SystemExit) as refused:
        world.run("--context", "orbstack", "--apply")
    assert refused.value.code not in (0, None)
    assert world.removed() == []


@pytest.mark.parametrize("slow", ["image", "ps"])
def test_a_lookup_that_times_out_removes_nothing_and_exits_non_zero(world, monkeypatch, slow):
    world.image(f"{LIVE}:{A}", built=OLD)
    world.slow = slow
    monkeypatch.setattr(launch, "LOOKUP_SECONDS", 0.5)
    with pytest.raises(SystemExit) as refused:
        world.run("--context", "orbstack", "--apply")
    assert "nothing was removed" in str(refused.value.code)
    assert world.removed() == []


def test_a_tool_that_cannot_start_removes_nothing_and_exits_non_zero(world, monkeypatch, tmp_path):
    world.image(f"{LIVE}:{A}", built=OLD)
    monkeypatch.setenv("PATH", str(tmp_path / "empty"))
    with pytest.raises(SystemExit) as refused:
        world.run("--context", "orbstack", "--apply")
    assert "nothing was removed" in str(refused.value.code)
    assert world.removed() == []


@pytest.mark.parametrize("labels", ["not json", '"text"', "[]"])
def test_labels_that_are_not_a_json_object_remove_nothing(world, labels):
    world.image(f"{LIVE}:{A}", built=OLD)
    world.image(f"{LIVE}:{B}", labels=labels)
    with pytest.raises(SystemExit) as refused:
        world.run("--context", "orbstack", "--apply")
    assert "nothing was removed" in str(refused.value.code)
    assert world.removed() == []


def test_an_inspect_that_prints_fewer_lines_than_tags_removes_nothing(world):
    world.image(f"{LIVE}:{A}", built=OLD)
    world.image(f"{LIVE}:{B}", built=OLD)
    world.short = 1
    with pytest.raises(SystemExit) as refused:
        world.run("--context", "orbstack", "--apply")
    assert "1 lines for 2 tags" in str(refused.value.code)
    assert world.removed() == []


def test_a_missing_context_is_refused_before_any_command(world):
    world.image(f"{LIVE}:{A}", built=OLD)
    with pytest.raises(SystemExit) as refused:
        world.run("--apply")
    assert refused.value.code == 2
    assert world.log_path.read_text() == ""


def test_a_failed_removal_is_reported_exits_non_zero_and_does_not_stop_the_rest(world, capsys):
    world.image(f"{LIVE}:{A}", built=OLD)
    world.image(f"{LIVE}:{B}", built=OLD)
    world.rmi_fails = [f"{LIVE}:{A}"]
    assert world.run("--context", "orbstack", "--apply") == 1
    assert world.removed() == [f"{LIVE}:{A}", f"{LIVE}:{B}"]
    assert f"could not remove image tag {LIVE}:{A}" in capsys.readouterr().err


def test_many_tags_make_one_listing_one_container_check_and_one_lock_lookup(world):
    for index in range(300):
        world.image(f"{LIVE}:{index:016x}", built=OLD)
    assert world.run("--context", "orbstack") == 0
    assert len(world.calls("ls")) == 1
    assert len(world.calls("ps")) == 1
    assert len(world.calls("kubectl")) == 1
    inspects = world.calls("inspect")
    assert [len(call) - 7 for call in inspects] == [launch.INSPECT_BATCH, 300 - launch.INSPECT_BATCH]
    assert world.removed() == []


def test_the_reclaim_subcommand_is_dispatched_and_other_arguments_still_launch(monkeypatch):
    seen = []
    monkeypatch.setattr(launch, "reclaim", lambda argv: seen.append(argv) or 0)
    monkeypatch.setattr(sys, "argv", ["launch.py", "reclaim", "--context", "orbstack"])
    with pytest.raises(SystemExit) as done:
        launch.main()
    assert done.value.code == 0
    assert seen == [["--context", "orbstack"]]
    monkeypatch.setattr(launch, "launch", lambda: seen.append("launch"))
    monkeypatch.setattr(sys, "argv", ["launch.py", "--script", "run", "--out", "x"])
    launch.main()
    assert seen[-1] == "launch"
