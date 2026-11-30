import fcntl
import importlib.util
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from agent_bailiff.task.issue import TaskRequest, issue_task

QUICKSTART = Path(__file__).resolve().parents[1] / "examples" / "quickstart"
_spec = importlib.util.spec_from_file_location("quickstart_github_task", QUICKSTART / "github_task.py")
assert _spec is not None and _spec.loader is not None
g = importlib.util.module_from_spec(_spec)
sys.modules[_spec.name] = g
_spec.loader.exec_module(g)

NOW = 1_800_000_000
ISSUER_KEY = Ed25519PrivateKey.generate()
DOCKER = "/usr/local/bin/docker"


@pytest.fixture
def settings(tmp_path):
    for name, mode in (("keys", 0o700), ("tasks", 0o755)):
        (tmp_path / name).mkdir()
        (tmp_path / name).chmod(mode)
    return make_settings(tmp_path)


def make_settings(tmp_path, **changes):
    values = {
        "agent": "main",
        "owner": "agent-rails",
        "repository": "agent-bailiff",
        "key_root": tmp_path / "keys",
        "task_root": tmp_path / "tasks",
        "compose_file": tmp_path / "compose.yaml",
        "docker": Path(DOCKER),
        "docker_context": "orbstack",
    }
    return g.Settings(**{**values, **changes})


def task_bytes(settings, subject, issued_at=NOW):
    request = TaskRequest(
        purpose=f"github-read-{settings.agent}",
        scope=g.scope(settings),
        budget=g.BUDGET,
        subject=subject,
        ttl=g.TTL_SECONDS,
    )
    return issue_task(ISSUER_KEY, "issuer.quickstart", "decide.quickstart", request, issued_at).encode()


class Docker:
    def __init__(self, settings, own_exit=0, issue_exit=0, writes=True, timeout=False):
        self.settings = settings
        self.own_exit = own_exit
        self.issue_exit = issue_exit
        self.writes = writes
        self.timeout = timeout
        self.calls = []

    def __call__(self, command, **options):
        self.calls.append((list(command), options))
        if "chown" in command:
            return subprocess.CompletedProcess(command, self.own_exit, b"")
        if self.timeout:
            raise subprocess.TimeoutExpired(command, options["timeout"])
        if self.issue_exit == 0 and self.writes:
            subject = command[-1].removeprefix("--subject=")
            self.settings.task_file.write_bytes(task_bytes(self.settings, subject))
        return subprocess.CompletedProcess(command, self.issue_exit, b"task-0\n")

    def subjects(self):
        return [command[-1].removeprefix("--subject=") for command, _ in self.calls if "chown" not in command]


def issue(settings, docker, now=NOW, replace=False):
    return g.issue(settings, replace, lambda: now, {"HOME": "/home/operator"}, docker)


def key_subjects(settings):
    return sorted(path.stem for path in settings.key_dir.glob("*.key"))


def marker(settings):
    path = settings.key_dir / g.NEXT_SUBJECT_FILE
    return path.read_text().strip() if path.exists() else None


@pytest.mark.parametrize("agent", ["", "Main", "-main", "a" * 33, "a_b", "a/b", "..", "a b", "a\n"])
def test_refuses_an_agent_name_outside_the_pattern(tmp_path, agent):
    with pytest.raises(g.TaskError, match="the agent name must be 1 to 32"):
        make_settings(tmp_path, agent=agent)


@pytest.mark.parametrize("agent", ["a", "main", "sub-1", "0", "a" * 32])
def test_accepts_an_agent_name_in_the_pattern(tmp_path, agent):
    assert make_settings(tmp_path, agent=agent).key_dir == tmp_path / "keys" / agent


@pytest.mark.parametrize(
    ("changes", "message"),
    [
        ({"owner": "-agent"}, "owner has characters"),
        ({"owner": "a/b"}, "owner has characters"),
        ({"repository": ".."}, "repository has characters"),
        ({"repository": "a/b"}, "repository has characters"),
        ({"repository": "a*"}, "repository has characters"),
        ({"docker_context": "--host=tcp://x"}, "docker_context has characters"),
        ({"key_root": Path("keys")}, "must be absolute paths"),
        ({"task_root": Path("tasks")}, "must be absolute paths"),
        ({"compose_file": Path("compose.yaml")}, "must be absolute paths"),
        ({"docker": Path("docker")}, "must be absolute paths"),
    ],
)
def test_refuses_settings_outside_their_patterns(tmp_path, changes, message):
    with pytest.raises(g.TaskError, match=message):
        make_settings(tmp_path, **changes)


def test_scope_grants_the_routed_tools_on_the_bound_repository(settings):
    routes = json.loads((QUICKSTART / "upstreams" / "github-routes.json").read_text())["routes"]
    upstream = json.loads((QUICKSTART / "upstreams" / "github.json").read_text())
    assert sorted(g.TOOLS) == sorted(route["tool"] for route in routes)
    assert g.scope(settings) == {
        "permissions": [{"tools": list(g.TOOLS), "resources": [upstream["binding_resource"]], "max_cost_per_call": 1}]
    }


def test_issues_a_task_to_a_new_key(settings):
    docker = Docker(settings)
    issued = issue(settings, docker)
    (subject,) = key_subjects(settings)
    assert (issued.root.subject, issued.root.budget, issued.root.expires_at) == (subject, 100, NOW + 8 * 3600)
    assert (settings.key_dir.stat().st_mode & 0o777, settings.task_dir.stat().st_mode & 0o777) == (0o700, 0o755)
    assert marker(settings) is None
    compose = [DOCKER, "--context", "orbstack", "compose", "--file", str(settings.compose_file)]
    run = [*compose, "--profile", "operator", "run", "--rm", "--no-deps", "-T"]
    (own, own_options), (task, task_options) = docker.calls
    assert own == [
        *run, "--user", "0:0", "--cap-add", "CHOWN", "--entrypoint", "chown", "task-issuer", "10007:10007", "/out",
    ]  # fmt: skip
    assert task == [
        *run, "task-issuer", "--purpose", "github-read-main", "--scope", json.dumps(g.scope(settings)),
        "--budget", "100", "--ttl", "28800", f"--subject={subject}",
    ]  # fmt: skip
    for options, timeout in ((own_options, 60), (task_options, 120)):
        assert options == {
            "stdin": subprocess.DEVNULL,
            "stdout": subprocess.PIPE,
            "env": {"HOME": "/home/operator", "BAILIFF_TASK_DIR": str(settings.task_dir)},
            "timeout": timeout,
            "check": False,
        }


def test_refuses_while_the_agent_has_a_live_task(settings):
    issue(settings, Docker(settings))
    before = key_subjects(settings)
    docker = Docker(settings)
    with pytest.raises(g.TaskError, match=r"the agent main has a live task until 2027-01-15T16:00:00Z: task-"):
        issue(settings, docker, NOW + 8 * 3600 - 1)
    assert (docker.calls, key_subjects(settings)) == ([], before)


def test_replaces_a_live_task_only_when_told_to(settings):
    first = issue(settings, Docker(settings))
    second = issue(settings, Docker(settings), NOW + 60, replace=True)
    assert second.root.subject != first.root.subject
    assert sorted({first.root.subject, second.root.subject}) == key_subjects(settings)


def test_main_passes_replace(settings, tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(g.subprocess, "run", Docker(settings))
    monkeypatch.setattr(g.time, "time", lambda: NOW)
    assert (g.main(arguments(tmp_path)), g.main(arguments(tmp_path))) == (0, 1)
    assert "pass --replace to issue another" in capsys.readouterr().err
    assert g.main([*arguments(tmp_path), "--replace"]) == 0


def test_replaces_an_expired_task_with_a_task_for_a_new_key(settings):
    first = issue(settings, Docker(settings))
    second = issue(settings, Docker(settings), NOW + 8 * 3600)
    assert second.root.subject != first.root.subject
    assert sorted({first.root.subject, second.root.subject}) == key_subjects(settings)


def test_agents_have_their_own_key_and_task_directories(settings, tmp_path):
    other = make_settings(tmp_path, agent="sub-1")
    first, second = issue(settings, Docker(settings)), issue(other, Docker(other))
    assert first.root.subject != second.root.subject
    assert (key_subjects(settings), key_subjects(other)) == ([first.root.subject], [second.root.subject])
    assert other.task_file == tmp_path / "tasks" / "sub-1" / "task.json"


@pytest.mark.parametrize("failure", [{"issue_exit": 1}, {"timeout": True}, {"writes": False}])
def test_a_failed_issue_is_retried_with_the_same_key(settings, failure):
    failed = Docker(settings, **failure)
    with pytest.raises(g.TaskError):
        issue(settings, failed)
    (subject,) = key_subjects(settings)
    assert (failed.subjects(), marker(settings)) == ([subject], subject)
    docker = Docker(settings)
    assert issue(settings, docker).root.subject == subject
    assert (docker.subjects(), key_subjects(settings), marker(settings)) == ([subject], [subject], None)


@pytest.mark.parametrize(
    ("failure", "message"),
    [
        ({"issue_exit": 3}, r"task issue failed \(exit 3\); run this command again to retry with the same key"),
        ({"timeout": True}, "task issue did not finish in 120 s; whether it took effect is unknown"),
        ({"writes": False}, "task issue reported success but .*task.json does not hold a task for the new key"),
        ({"own_exit": 1}, r"the task directory could not be given to uid 10007 \(exit 1\)"),
    ],
)
def test_reports_a_failed_step(settings, failure, message):
    with pytest.raises(g.TaskError, match=message):
        issue(settings, Docker(settings, **failure))


def test_does_not_issue_when_the_task_directory_cannot_be_given_to_the_issuer(settings):
    docker = Docker(settings, own_exit=1)
    with pytest.raises(g.TaskError):
        issue(settings, docker)
    assert docker.subjects() == []


def test_reports_a_docker_cli_that_cannot_start(settings):
    def missing(command, **options):
        raise FileNotFoundError(2, "No such file or directory")

    with pytest.raises(g.TaskError, match="giving the task directory to the issuer could not start: No such file"):
        issue(settings, missing)


def test_a_success_whose_marker_was_left_behind_is_not_issued_twice(settings):
    first = issue(settings, Docker(settings))
    (settings.key_dir / g.NEXT_SUBJECT_FILE).write_text(first.root.subject + "\n")
    docker = Docker(settings)
    assert issue(settings, docker).root.task_id == first.root.task_id
    assert (docker.calls, marker(settings)) == ([], None)
    with pytest.raises(g.TaskError, match="has a live task"):
        issue(settings, Docker(settings))


def test_a_task_written_after_a_timeout_is_returned_by_the_next_run(settings):
    with pytest.raises(g.TaskError, match="did not finish"):
        issue(settings, Docker(settings, timeout=True))
    (subject,) = key_subjects(settings)
    settings.task_file.write_bytes(task_bytes(settings, subject))
    docker = Docker(settings)
    assert issue(settings, docker).root.subject == subject
    assert (docker.calls, marker(settings)) == ([], None)


def test_a_marker_that_is_not_a_regular_file_is_replaced_by_a_new_key(settings):
    settings.key_dir.mkdir(mode=0o700)
    os.mkfifo(settings.key_dir / g.NEXT_SUBJECT_FILE)
    descriptor = os.open(settings.key_dir, os.O_RDONLY)
    try:
        assert g.read_next_subject(descriptor) is None
    finally:
        os.close(descriptor)


@pytest.mark.parametrize("kind", ["symlink", "file", "writable"])
def test_refuses_a_task_directory_that_is_not_a_private_directory(settings, tmp_path, kind):
    if kind == "symlink":
        (tmp_path / "elsewhere").mkdir()
        settings.task_dir.symlink_to(tmp_path / "elsewhere")
    elif kind == "file":
        settings.task_dir.write_bytes(b"")
    else:
        settings.task_dir.mkdir()
        settings.task_dir.chmod(0o775)
    docker = Docker(settings)
    with pytest.raises(g.TaskError, match="the task directory .* (cannot be opened|must be owned)"):
        issue(settings, docker)
    assert (docker.calls, list(settings.key_dir.glob("*.key"))) == ([], [])


@pytest.mark.parametrize(("key_root", "task_root"), [("keys", "keys"), ("keys/inner", "keys"), ("keys", "keys/inner")])
def test_refuses_key_and_task_roots_that_overlap(settings, tmp_path, key_root, task_root):
    (tmp_path / "keys" / "inner").mkdir(mode=0o700)
    overlapping = make_settings(tmp_path, key_root=tmp_path / key_root, task_root=tmp_path / task_root)
    docker = Docker(overlapping)
    with pytest.raises(g.TaskError, match="must not be the same directory or inside one another"):
        issue(overlapping, docker)
    assert (docker.calls, list((tmp_path / "keys").rglob("*.key"))) == ([], [])


def test_refuses_a_second_run_for_the_same_task_directory_from_another_key_root(settings, tmp_path):
    (tmp_path / "other-keys").mkdir(mode=0o700)
    other = make_settings(tmp_path, key_root=tmp_path / "other-keys")
    holder = os.open(tmp_path / "tasks" / "main.lock", os.O_RDWR | os.O_CREAT, 0o600)
    fcntl.flock(holder, fcntl.LOCK_EX)
    try:
        docker = Docker(other)
        with pytest.raises(g.TaskError, match="another task issue is running for the agent main"):
            issue(other, docker)
        assert docker.calls == []
    finally:
        os.close(holder)


def test_a_marker_for_the_expired_task_key_is_not_reused(settings):
    first = issue(settings, Docker(settings))
    (settings.key_dir / g.NEXT_SUBJECT_FILE).write_text(first.root.subject + "\n")
    assert issue(settings, Docker(settings), NOW + 8 * 3600).root.subject != first.root.subject


@pytest.mark.parametrize("content", ["", "not-a-key\n", "A" * 200, "\xff\xfe"])
def test_an_unusable_marker_is_replaced_by_a_new_key(settings, content):
    settings.key_dir.mkdir(mode=0o700)
    (settings.key_dir / g.NEXT_SUBJECT_FILE).write_bytes(content.encode("latin-1"))
    issued = issue(settings, Docker(settings))
    assert (key_subjects(settings), marker(settings)) == ([issued.root.subject], None)


def test_a_marker_whose_key_is_gone_is_replaced_by_a_new_key(settings):
    with pytest.raises(g.TaskError):
        issue(settings, Docker(settings, issue_exit=1))
    (gone,) = key_subjects(settings)
    (settings.key_dir / f"{gone}.key").unlink()
    assert issue(settings, Docker(settings)).root.subject != gone


def test_refuses_a_second_run_for_the_same_agent(settings):
    settings.key_dir.mkdir(mode=0o700)
    holder = os.open(settings.key_dir, os.O_RDONLY)
    fcntl.flock(holder, fcntl.LOCK_EX)
    try:
        docker = Docker(settings)
        with pytest.raises(g.TaskError, match="another task issue is running for the agent main"):
            issue(settings, docker)
        assert docker.calls == []
    finally:
        os.close(holder)


@pytest.mark.parametrize(("name", "label"), [("keys", "key root"), ("tasks", "task root")])
def test_refuses_a_root_others_can_write(settings, tmp_path, name, label):
    (tmp_path / name).chmod(0o775)
    with pytest.raises(g.TaskError, match=f"{label} .* must be a directory owned by this user"):
        issue(settings, Docker(settings))


def test_refuses_a_root_that_is_missing_or_a_symlink(settings, tmp_path):
    with pytest.raises(g.TaskError, match="key root .* cannot be read: No such file"):
        issue(make_settings(tmp_path, key_root=tmp_path / "absent"), Docker(settings))
    (tmp_path / "link").symlink_to(tmp_path / "tasks")
    with pytest.raises(g.TaskError, match="task root .* must be a directory"):
        issue(make_settings(tmp_path, task_root=tmp_path / "link"), Docker(settings))


def test_refuses_a_key_directory_with_a_wider_mode(settings):
    settings.key_dir.mkdir()
    settings.key_dir.chmod(0o750)
    with pytest.raises(g.TaskError, match="the key directory .* must be owned by uid .* with mode 0o700"):
        issue(settings, Docker(settings))


@pytest.mark.parametrize("content", [b"", b"{}", b"x" * 5000])
def test_refuses_a_task_file_it_cannot_read_as_a_task(settings, content):
    settings.task_dir.mkdir()
    settings.task_file.write_bytes(content)
    docker = Docker(settings)
    with pytest.raises(g.TaskError, match=r"task.json is not a task file \("):
        issue(settings, docker)
    assert docker.calls == []


def test_refuses_a_task_file_that_is_a_symlink_or_a_directory(settings, tmp_path):
    settings.task_dir.mkdir()
    settings.task_file.symlink_to(tmp_path / "elsewhere")
    with pytest.raises(g.TaskError, match="task.json cannot be opened"):
        issue(settings, Docker(settings))
    settings.task_file.unlink()
    settings.task_file.mkdir()
    with pytest.raises(g.TaskError, match="task.json is not a regular file"):
        issue(settings, Docker(settings))


def arguments(tmp_path, **changes):
    values = {
        "--agent": "main",
        "--owner": "agent-rails",
        "--repository": "agent-bailiff",
        "--key-root": str(tmp_path / "keys"),
        "--task-root": str(tmp_path / "tasks"),
        "--docker": DOCKER,
        "--docker-context": "orbstack",
        **changes,
    }
    return [item for pair in values.items() for item in pair]


def test_main_prints_the_task_and_the_proxy_arguments(settings, tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(g.subprocess, "run", Docker(settings))
    monkeypatch.setattr(g.time, "time", lambda: NOW)
    assert g.main(arguments(tmp_path)) == 0
    first, second = capsys.readouterr().out.splitlines()
    assert first.startswith("task task-") and first.endswith(" for main, expires at 2027-01-15T16:00:00Z")
    assert second == f"--task-file {settings.task_file} --key-dir {settings.key_dir}"


def test_main_uses_the_compose_file_beside_the_script(settings, tmp_path, monkeypatch):
    docker = Docker(settings)
    monkeypatch.setattr(g.subprocess, "run", docker)
    assert g.main(arguments(tmp_path)) == 0
    assert docker.calls[0][0][4:6] == ["--file", str(QUICKSTART / "compose.yaml")]


@pytest.mark.parametrize(
    ("changes", "message"),
    [({"--agent": "Main"}, "the agent name must be"), ({"--key-root": "/nonexistent/keys"}, "key root")],
)
def test_main_refuses_with_one_line_and_exit_1(settings, tmp_path, monkeypatch, capsys, changes, message):
    docker = Docker(settings)
    monkeypatch.setattr(g.subprocess, "run", docker)
    assert g.main(arguments(tmp_path, **changes)) == 1
    captured = capsys.readouterr()
    assert captured.out == "" and captured.err.startswith(f"github_task refused: {message}")
    assert captured.err.count("\n") == 1 and docker.calls == []
