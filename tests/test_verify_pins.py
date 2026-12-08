import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
FIXTURES = Path(__file__).resolve().parent / "fixtures" / "pins"
sys.path.insert(0, str(ROOT / "scripts"))
import verify_pins  # noqa: E402
from verify_pins import Pin  # noqa: E402

NODE = "0266f6c9d930c7e62881a56f737231ea23fc02b0e96703da0784a09032f71389"
ARBITRARY = "5d41402abc4b2a76b9719d911017c592ae2b6fd5f6e7c0b5a1f3e9d8c7b6a594"
CHECKOUT = "3d3c42e5aac5ba805825da76410c181273ba90b1"
REPOSITORY_IMAGES = {
    "python",
    "node",
    "docker.gitea.com/gitea-mcp-server",
    "gitea/gitea",
    "ghcr.io/agentgateway/agentgateway",
    "ghcr.io/github/github-mcp-server",
    "jaegertracing/jaeger",
    "docker.io/library/busybox",
    "registry.k8s.io/pause",
}
REPOSITORY_ACTIONS = {
    "actions/checkout",
    "actions/setup-python",
    "actions/cache",
    "actions/upload-artifact",
    "actions/download-artifact",
    "astral-sh/setup-uv",
    "pypa/gh-action-pypi-publish",
}


def upstream(digests):
    calls = []

    def resolve(name, tag):
        calls.append((name, tag))
        return digests[name, tag]

    return resolve, calls


def test_every_pin_in_the_repository_names_its_tag():
    pins, errors = verify_pins.pins_at(ROOT)
    assert errors == []
    assert {pin.name for pin in pins if pin.kind == "image"} == REPOSITORY_IMAGES
    assert {pin.name for pin in pins if pin.kind == "action"} == REPOSITORY_ACTIONS
    assert all(pin.tag for pin in pins)


def test_an_arbitrary_digest_does_not_match_its_tag():
    pins, errors = verify_pins.image_pins(
        [f"FROM --platform=linux/amd64 node:26.14.0-slim@sha256:{ARBITRARY} AS claude"]
    )
    assert errors == []
    resolve, calls = upstream({("node", "26.14.0-slim"): NODE})
    assert verify_pins.mismatches(pins, {"image": resolve}) == [
        f"node:26.14.0-slim@sha256:{ARBITRARY}: 26.14.0-slim resolves to sha256:{NODE}"
    ]
    assert calls == [("node", "26.14.0-slim")]


def test_an_arbitrary_sha_does_not_match_its_tag():
    pins, errors = verify_pins.action_pins([f"      - uses: actions/checkout@{'f' * 40} # v7.0.1"])
    assert errors == []
    resolve, _ = upstream({("actions/checkout", "v7.0.1"): CHECKOUT})
    assert verify_pins.mismatches(pins, {"action": resolve}) == [
        f"actions/checkout@{'f' * 40} # v7.0.1: v7.0.1 resolves to {CHECKOUT}"
    ]


def test_pins_that_match_their_tags_pass():
    images, _ = verify_pins.image_pins(
        [
            f"FROM python:3.13.18-slim@sha256:{NODE}",
            f"    image: ghcr.io/agentgateway/agentgateway:v1.7.0@sha256:{ARBITRARY}",
            f'BUSYBOX = "docker.io/library/busybox:1.37.0@sha256:{NODE}"',
        ]
    )
    actions, _ = verify_pins.action_pins(
        [
            f"      - uses: actions/checkout@{CHECKOUT} # v7.0.1",
            f"        uses: actions/cache@{'a' * 40} # v6.1.0",
            f"      - uses: {'a' * 39}/{'r' * 100}@{CHECKOUT} # v1",
            f"      - uses: astral-sh/setup_uv.next@{CHECKOUT} # v10.4.2",
        ]
    )
    assert images == {
        Pin("image", "python", "3.13.18-slim", NODE),
        Pin("image", "ghcr.io/agentgateway/agentgateway", "v1.7.0", ARBITRARY),
        Pin("image", "docker.io/library/busybox", "1.37.0", NODE),
    }
    assert actions == {
        Pin("action", "actions/checkout", "v7.0.1", CHECKOUT),
        Pin("action", "actions/cache", "v6.1.0", "a" * 40),
        Pin("action", f"{'a' * 39}/{'r' * 100}", "v1", CHECKOUT),
        Pin("action", "astral-sh/setup_uv.next", "v10.4.2", CHECKOUT),
    }
    resolve, calls = upstream({(pin.name, pin.tag): pin.digest for pin in images | actions})
    assert verify_pins.mismatches(images | actions, {"image": resolve, "action": resolve}) == []
    assert len(calls) == 7


@pytest.mark.parametrize(
    "line",
    [
        f'BUSYBOX = "docker.io/library/busybox@sha256:{NODE}"',
        f"FROM node@sha256:{NODE}",
        f"    image: localhost:5000/node:26@sha256:{NODE}",
        f"FROM --help:26@sha256:{NODE}",
    ],
)
def test_a_digest_without_a_name_and_tag_is_refused(line):
    pins, errors = verify_pins.image_pins([line])
    assert pins == set()
    assert errors == [f"cannot check a digest without a name:tag: {line.strip()}"]


@pytest.mark.parametrize(
    "line",
    [
        "      - uses: actions/checkout@v7.0.1",
        f"      - uses: actions/checkout@{CHECKOUT}",
        f"      - uses: actions/checkout@{CHECKOUT} #v7.0.1",
        f"      - uses: actions/checkout/sub@{CHECKOUT} # v7.0.1",
        "      - uses: ./.github/actions/local",
        f"      - uses: actions/checkout@{CHECKOUT} # ../../../users/octocat",
        "      -  uses: evil-org/two-space@main",
        "      - {uses: evil-org/flow@main}",
        '      - "uses": evil-org/quoted@main',
        "      - 'uses': evil-org/single-quoted@main",
        f"        uses : actions/checkout@{CHECKOUT} # v7.0.1",
        '      - "u\\x73es": evil-org/escaped@main',
        "      - !!str uses: evil-org/tagged@main",
        "        run: echo uses: nothing",
        f"      - uses: ../checkout@{CHECKOUT} # v7.0.1",
        f"      - uses: ./checkout@{CHECKOUT} # v7.0.1",
        f"      - uses: actions/..@{CHECKOUT} # v7.0.1",
        f"      - uses: actions/.@{CHECKOUT} # v7.0.1",
        f"      - uses: -actions/checkout@{CHECKOUT} # v7.0.1",
        f"      - uses: actions-/checkout@{CHECKOUT} # v7.0.1",
        f"      - uses: act_ions/checkout@{CHECKOUT} # v7.0.1",
        f"      - uses: act.ions/checkout@{CHECKOUT} # v7.0.1",
        f"      - uses: {'a' * 40}/checkout@{CHECKOUT} # v7.0.1",
        f"      - uses: actions/{'c' * 101}@{CHECKOUT} # v7.0.1",
    ],
)
def test_a_uses_without_a_sha_and_tag_comment_is_refused(line):
    pins, errors = verify_pins.action_pins([line])
    assert pins == set()
    assert errors == [f"cannot check a uses: without owner/repo@<sha> # <tag>: {line.strip()}"]


def test_comment_lines_are_not_actions():
    assert verify_pins.action_pins(["# uses: nothing", "      # - uses: evil-org/commented@main"]) == (set(), [])


def recorded(responses, monkeypatch):
    commands = []

    def run(command, **kwargs):
        commands.append(command)
        assert kwargs["check"] is True
        assert kwargs["timeout"] == verify_pins.TIMEOUT_SECONDS
        return subprocess.CompletedProcess(command, 0, stdout=responses[tuple(command)])

    monkeypatch.setattr(verify_pins.subprocess, "run", run)
    return commands


def fixture(name):
    return (FIXTURES / name).read_text()


def test_the_image_digest_is_the_index_digest_for_the_tag(monkeypatch):
    command = (
        "docker",
        "buildx",
        "imagetools",
        "inspect",
        "--format",
        "{{json .Manifest}}",
        "ghcr.io/agentgateway/agentgateway:v1.7.0",
    )
    commands = recorded({command: fixture("agentgateway-v1.7.0-index.json")}, monkeypatch)
    digest = verify_pins.image_digest("ghcr.io/agentgateway/agentgateway", "v1.7.0")
    assert digest == "60216aafb03d37f94e952ff3d51d2f630a65b10ecaebdc0a864882f92610c45b"
    children = json.loads(fixture("agentgateway-v1.7.0-index.json"))["manifests"]
    assert f"sha256:{digest}" not in {child["digest"] for child in children}
    assert commands == [list(command)]


def test_an_annotated_tag_resolves_to_the_commit_it_tags(monkeypatch):
    repository = "repos/pypa/gh-action-pypi-publish/git"
    commands = recorded(
        {
            ("gh", "api", f"{repository}/ref/tags/v1.14.3"): fixture("gh-action-pypi-publish-v1.14.3-ref.json"),
            ("gh", "api", f"{repository}/tags/aef6c9b6e301dc803e1bc9133e9ce67ae9b0906b"): fixture(
                "gh-action-pypi-publish-v1.14.3-tag.json"
            ),
        },
        monkeypatch,
    )
    commit = verify_pins.tag_commit("pypa/gh-action-pypi-publish", "v1.14.3")
    assert commit == "7245906fb61fa33a13554f9d5fb856fe61758086"
    assert len(commands) == 2


def test_a_lightweight_tag_resolves_to_its_commit(monkeypatch):
    commands = recorded(
        {("gh", "api", "repos/actions/checkout/git/ref/tags/v7.0.1"): fixture("checkout-v7.0.1-ref.json")},
        monkeypatch,
    )
    assert verify_pins.tag_commit("actions/checkout", "v7.0.1") == CHECKOUT
    assert len(commands) == 1


def test_a_tag_that_does_not_point_to_a_commit_is_refused(monkeypatch):
    ref = json.loads(fixture("checkout-v7.0.1-ref.json"))
    ref["object"]["type"] = "tree"
    recorded({("gh", "api", "repos/actions/checkout/git/ref/tags/v7.0.1"): json.dumps(ref)}, monkeypatch)
    with pytest.raises(ValueError, match="actions/checkout v7.0.1 points to a tree"):
        verify_pins.tag_commit("actions/checkout", "v7.0.1")


def git(repo, *args):
    subprocess.run(
        ["git", "-C", str(repo), "-c", "user.name=test", "-c", "user.email=test@example.com", *args],
        env={"PATH": os.environ["PATH"], "HOME": str(repo), "GIT_CONFIG_NOSYSTEM": "1"},
        capture_output=True,
        check=True,
        timeout=30,
    )


def commit(repo, files):
    for path, text in files.items():
        (repo / path).parent.mkdir(parents=True, exist_ok=True)
        (repo / path).write_text(text)
    git(repo, "add", "--all")
    git(repo, "commit", "--quiet", "--no-gpg-sign", "--message", "change")


@pytest.fixture
def repository(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    git(repo, "init", "--quiet", "--initial-branch", "main")
    commit(
        repo,
        {
            "Dockerfile": f"FROM python:3.13.18-slim@sha256:{NODE}\n",
            "kubernetes.py": f'BUSYBOX = "docker.io/library/busybox@sha256:{NODE}"\n',
            ".github/workflows/ci.yml": f"steps:\n  - uses: actions/checkout@{CHECKOUT} # v7.0.1\n",
            "tests/test_fake.py": f'IMAGE = "registry.example/bailiff@sha256:{"a" * 64}"\n',
        },
    )
    return repo


def test_a_pull_request_resolves_only_the_pins_it_adds_or_changes(repository):
    commit(
        repository,
        {
            "Dockerfile": f"FROM python:3.13.18-slim@sha256:{ARBITRARY}\n",
            "kubernetes.py": f'BUSYBOX = "docker.io/library/busybox:1.37.0@sha256:{NODE}"\n',
            "compose.yaml": f"    image: jaegertracing/jaeger:2.23.0@sha256:{NODE}\n",
            ".github/workflows/ci.yml": f"steps:\n  - uses: actions/checkout@{CHECKOUT} # v7.0.1\n",
        },
    )
    resolve, calls = upstream(
        {
            ("python", "3.13.18-slim"): NODE,
            ("docker.io/library/busybox", "1.37.0"): NODE,
            ("jaegertracing/jaeger", "2.23.0"): NODE,
        }
    )
    problems = verify_pins.verify(repository, "HEAD^1", {"image": resolve, "action": resolve})
    assert problems == [f"python:3.13.18-slim@sha256:{ARBITRARY}: 3.13.18-slim resolves to sha256:{NODE}"]
    assert sorted(calls) == [
        ("docker.io/library/busybox", "1.37.0"),
        ("jaegertracing/jaeger", "2.23.0"),
        ("python", "3.13.18-slim"),
    ]


def test_every_pin_is_resolved_without_a_base(repository):
    commit(repository, {"kubernetes.py": f'BUSYBOX = "docker.io/library/busybox:1.37.0@sha256:{NODE}"\n'})
    resolve, calls = upstream(
        {
            ("python", "3.13.18-slim"): NODE,
            ("docker.io/library/busybox", "1.37.0"): NODE,
            ("actions/checkout", "v7.0.1"): CHECKOUT,
        }
    )
    assert verify_pins.verify(repository, None, {"image": resolve, "action": resolve}) == []
    assert len(calls) == 3


def test_a_pin_without_a_tag_fails_before_anything_is_resolved(repository):
    resolve, calls = upstream({})
    problems = verify_pins.verify(repository, "HEAD", {"image": resolve, "action": resolve})
    assert problems == [
        f'cannot check a digest without a name:tag: BUSYBOX = "docker.io/library/busybox@sha256:{NODE}"'
    ]
    assert calls == []


def test_every_workflow_line_with_a_uses_key_is_checked(repository):
    hostile = [
        "  -  uses: evil-org/two-space@main",
        "  - {uses: evil-org/flow@main}",
        '  - "uses": evil-org/quoted@main',
        "  - uses : evil-org/spaced@main",
        '  - "u\\x73es": evil-org/escaped@main',
    ]
    commit(
        repository,
        {
            "kubernetes.py": f'BUSYBOX = "docker.io/library/busybox:1.37.0@sha256:{NODE}"\n',
            ".github/workflows/evil.yml": "steps:\n" + "\n".join(hostile) + "\n",
        },
    )
    resolve, calls = upstream({})
    problems = verify_pins.verify(repository, "HEAD^1", {"image": resolve, "action": resolve})
    assert sorted(problems) == sorted(
        f"cannot check a uses: without owner/repo@<sha> # <tag>: {line.strip()}" for line in hostile
    )


def test_a_checkout_without_pins_fails(tmp_path):
    repo = tmp_path / "empty"
    repo.mkdir()
    git(repo, "init", "--quiet", "--initial-branch", "main")
    commit(repo, {"README.md": "nothing pinned\n"})
    resolve, calls = upstream({})
    assert verify_pins.verify(repo, None, {"image": resolve, "action": resolve}) == ["found no pins"]
    assert calls == []


def test_the_command_line_exits_non_zero_on_a_mismatch(repository, monkeypatch, capsys):
    commit(repository, {"kubernetes.py": f'BUSYBOX = "docker.io/library/busybox:1.37.0@sha256:{ARBITRARY}"\n'})
    resolve, _ = upstream({("docker.io/library/busybox", "1.37.0"): NODE})
    monkeypatch.setattr(verify_pins, "RESOLVERS", {"image": resolve, "action": resolve})
    assert verify_pins.main(["--root", str(repository), "--base", "HEAD^1"]) == 1
    assert capsys.readouterr().err == (
        f"docker.io/library/busybox:1.37.0@sha256:{ARBITRARY}: 1.37.0 resolves to sha256:{NODE}\n"
    )
