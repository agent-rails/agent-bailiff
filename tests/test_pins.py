import hashlib
import json
import os
import re
import subprocess
import sys
import textwrap
import tomllib
from pathlib import Path

import pytest
import test_install_smoke
from packaging.requirements import Requirement
from packaging.utils import canonicalize_name

ROOT = Path(__file__).resolve().parent.parent
PINS = {
    "agent-warrant==0.4.1",
    "toolcall-authz==0.3.0",
    "cryptography==51.0.1",
    "grpcio==1.86.0",
    "protobuf==7.37.0",
}
PINNED_NAMES = ("agent-warrant", "toolcall-authz", "cryptography", "grpcio", "protobuf")
WORKFLOW = ROOT / ".github" / "workflows" / "ci.yml"
RELEASE = ROOT / ".github" / "workflows" / "release.yml"
PIN_CHECK = ROOT / ".github" / "workflows" / "pins.yml"
SETUP_UV_STEPS = {"ci.yml": 3, "release.yml": 1}
WORKFLOWS = sorted(path for path in (ROOT / ".github" / "workflows").iterdir() if path.suffix in {".yml", ".yaml"})
EXPORTS = (
    "requirements-ci.txt",
    "deploy/kubernetes/webhook-requirements.txt",
    "examples/quickstart/trace-requirements.txt",
)
UNEXPORTED = ("requirements-aw030.txt",)
SETUP_UV = "astral-sh/setup-uv@36300bab3f61b84e19f32b6bd26b7897f3c7e951"


def test_runtime_dependencies_are_exactly_the_pins():
    project = tomllib.loads((ROOT / "pyproject.toml").read_text())["project"]
    assert sorted(project["dependencies"]) == sorted(PINS)


def test_installed_versions_match_the_pins():
    from importlib.metadata import version

    assert {f"{name}=={version(name)}" for name in PINNED_NAMES} == PINS


def test_every_workflow_is_checked():
    assert [path.name for path in WORKFLOWS] == ["ci.yml", "image-scan.yml", "pins.yml", "release.yml"]


def unpinned_uses(text):
    keyed = [
        line
        for line in text.splitlines()
        if re.search(r"""\buses["']?\s*:|"[^"]*\\[^"]*"\s*:""", line) and not re.fullmatch(r"\s*#.*", line)
    ]
    return [
        line for line in keyed if not re.fullmatch(r"\s*(?:- )?uses: [\w.-]+/[\w.-]+@[0-9a-f]{40} # v[\w.-]+", line)
    ]


@pytest.mark.parametrize("workflow", WORKFLOWS, ids=lambda path: path.name)
def test_workflow_actions_are_pinned_to_commit_shas(workflow):
    text = workflow.read_text()
    assert "uses: " in text
    assert unpinned_uses(text) == []


@pytest.mark.parametrize(
    "line",
    [
        "      -  uses: evil-org/two-space@main",
        "      - {uses: evil-org/flow@main}",
        '      - "uses": evil-org/quoted@main',
        "      - uses : evil-org/spaced@main",
        '      - "u\\x73es": evil-org/escaped@main',
        "      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1",
    ],
)
def test_an_action_in_any_yaml_form_must_be_pinned(line):
    assert unpinned_uses(f"    steps:\n{line}\n") == [line]


READ_ONLY = {"contents": "read"}
JOB_GRANTS = {
    ("release.yml", "attest"): {"contents": "read", "id-token": "write", "attestations": "write"},
    ("release.yml", "verify"): {"contents": "read", "attestations": "read"},
    ("release.yml", "publish"): {"id-token": "write"},
}
YAML_KEY_LINE = re.compile(r"(?P<indent> *)(?P<items>(?:- )*)(?P<key>[A-Za-z_][A-Za-z0-9_-]*):(?P<rest>(?: .*)?)")
YAML_ITEM_LINE = re.compile(r"(?P<indent> *)(?P<items>(?:- )+)(?P<rest>\S.*)")
YAML_SCALAR = re.compile(
    r"""(?P<value>"(?:[^"\\]|\\.)*"|'(?:[^']|'')*'"""
    r"""|\[(?:"[^"\\]*"|[\w.-]+)(?:, (?:"[^"\\]*"|[\w.-]+))*\]"""
    r"""|(?P<block>[|>][+-]?)"""
    r"""|(?:[^\s\[\]{}&*!|>'"%@`?#,-]|-(?=\S))(?:[^#]|(?<=\S)#)*?)(?: +#.*)?"""
)


def yaml_entries(text):
    """Read each mapping key's path and value from the YAML subset the workflows use.

    Any line outside that subset (flow mappings, quoted or explicit keys, anchors, aliases,
    tags, a space before a key's colon, tabs, documents) fails, as does a key repeated in any case, so
    no YAML form can set a key this reader does not see.
    """
    assert text.isascii()
    entries = []
    stack = []
    seen = {}
    items = 0
    block = None
    for line in text.splitlines():
        indent = len(line) - len(line.lstrip(" "))
        if block is not None and (not line.strip() or indent > block):
            continue
        block = None
        if not line.strip() or line.lstrip(" ").startswith("#"):
            continue
        found = YAML_KEY_LINE.fullmatch(line) or YAML_ITEM_LINE.fullmatch(line)
        assert found, line
        column = len(found["indent"])
        while stack and stack[-1][0] >= column:
            stack.pop()
        for _ in range(len(found["items"]) // 2):
            items += 1
            stack.append((column, f"- {items}"))
            column += 2
        path = tuple(label for _, label in stack)
        rest = found["rest"].strip()
        key = found.groupdict().get("key")
        if key is not None:
            assert key.lower() not in seen.setdefault(path, set()), f"repeated key: {line}"
            seen[path].add(key.lower())
        if key is not None and (not rest or rest.startswith("#")):
            entries.append((path, key, None))
            stack.append((column, key))
            continue
        scalar = YAML_SCALAR.fullmatch(rest)
        assert scalar, line
        if scalar["block"]:
            block = column
        if key is not None:
            entries.append((path, key, scalar["value"]))
    return entries


def token_grants(text):
    entries = yaml_entries(text)
    grants = {}
    for path, key, value in entries:
        if key.lower() != "permissions":
            continue
        assert path == () or (len(path) == 2 and path[0] == "jobs"), f"permissions under {path}"
        scope = (*path, key)
        below = [(inner, name, setting) for inner, name, setting in entries if inner[: len(scope)] == scope]
        assert value is None or not below, scope
        assert all(inner == scope and setting is not None for inner, _, setting in below), below
        grants[path[1] if path else None] = {name: setting for _, name, setting in below} if value is None else value
    return grants


@pytest.mark.parametrize("workflow", WORKFLOWS, ids=lambda path: path.name)
def test_workflow_token_is_read_only_and_credentials_are_not_persisted(workflow):
    text = workflow.read_text()
    assert token_grants(text).get(None) == READ_ONLY
    assert text.count("persist-credentials: false") == text.count("actions/checkout@")


def test_only_the_release_attest_verify_and_publish_jobs_widen_the_token():
    grants = {
        (path.name, job): grant
        for path in WORKFLOWS
        for job, grant in token_grants(path.read_text()).items()
        if job is not None
    }
    assert grants == JOB_GRANTS


READ_ONLY_WORKFLOW = """name: x
on:
  push:
    tags: ["v*"]
permissions:
  contents: read # the top level
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - run: |
          echo "permissions: write-all"
        env:
          A: "{b: c}"
"""
BUILD_JOB = "  build:\n    runs-on: ubuntu-latest\n"
TOP_GRANT = "permissions:\n  contents: read # the top level\n"


def test_the_token_reader_reads_a_read_only_workflow():
    assert token_grants(READ_ONLY_WORKFLOW) == {None: READ_ONLY}


@pytest.mark.parametrize(
    ("old", "new", "grants"),
    [
        (TOP_GRANT, "permissions:\n  contents: read\n  id-token: write\n", {None: {**READ_ONLY, "id-token": "write"}}),
        (TOP_GRANT, "permissions: write-all\n", {None: "write-all"}),
        (
            BUILD_JOB,
            f"{BUILD_JOB}    permissions:\n      id-token: write\n",
            {None: READ_ONLY, "build": {"id-token": "write"}},
        ),
        (BUILD_JOB, f"{BUILD_JOB}    permissions: write-all\n", {None: READ_ONLY, "build": "write-all"}),
        (
            BUILD_JOB,
            f"{BUILD_JOB}    permissions:   # widen\n      id-token: write\n",
            {None: READ_ONLY, "build": {"id-token": "write"}},
        ),
        (BUILD_JOB, f"{BUILD_JOB}    Permissions: write-all\n", {None: READ_ONLY, "build": "write-all"}),
        (
            BUILD_JOB,
            f"{BUILD_JOB}  Evil_Job:\n    permissions: write-all\n    runs-on: x\n",
            {None: READ_ONLY, "Evil_Job": "write-all"},
        ),
        (
            BUILD_JOB,
            f"{BUILD_JOB}  call:\n    permissions:\n      id-token: write\n    uses: o/r/.github/workflows/p.yml@v1\n",
            {None: READ_ONLY, "call": {"id-token": "write"}},
        ),
    ],
    ids=[
        "top-level-extra-scope",
        "top-level-write-all",
        "job-block",
        "job-write-all",
        "job-key-with-comment",
        "capitalised-key",
        "capitalised-job-id",
        "reusable-workflow-call",
    ],
)
def test_a_widened_token_is_read(old, new, grants):
    assert token_grants(READ_ONLY_WORKFLOW.replace(old, new, 1)) == grants


@pytest.mark.parametrize(
    ("old", "new", "line"),
    [
        (
            BUILD_JOB,
            "  evil: {runs-on: ubuntu-latest, permissions: {id-token: write}, steps: [{run: echo}]}\n" + BUILD_JOB,
            "  evil: {",
        ),
        (BUILD_JOB, f"{BUILD_JOB}    permissions: {{id-token: write}}\n", "    permissions: {id-token: write}"),
        (BUILD_JOB, f'{BUILD_JOB}    "permissions": write-all\n', '    "permissions": write-all'),
        (BUILD_JOB, f"{BUILD_JOB}    'permissions': write-all\n", "    'permissions': write-all"),
        (BUILD_JOB, f"{BUILD_JOB}    permissions : write-all\n", "    permissions : write-all"),
        (BUILD_JOB, f"{BUILD_JOB}    ? permissions\n    : write-all\n", "    ? permissions"),
        (BUILD_JOB, f"{BUILD_JOB}    env: &grant\n      id-token: write\n    permissions: *grant\n", "    env: &grant"),
        (BUILD_JOB, f"{BUILD_JOB}    <<: *grant\n", "    <<: *grant"),
        (BUILD_JOB, f"{BUILD_JOB}    permissions: !!str write-all\n", "    permissions: !!str write-all"),
        (BUILD_JOB, f"{BUILD_JOB}    permissions:\n      {{id-token: write}}\n", "      {id-token: write}"),
        (BUILD_JOB, f"{BUILD_JOB}    permissions:\n      write-all\n", "      write-all"),
        (BUILD_JOB, f"{BUILD_JOB}\tpermissions: write-all\n", "\tpermissions: write-all"),
        (BUILD_JOB, f"{BUILD_JOB}    steps: [{{run: echo}}]\n", "    steps: [{run: echo}]"),
        (BUILD_JOB, f"{BUILD_JOB}    run: |2\n      x\n", "    run: |2"),
        (TOP_GRANT, f"{TOP_GRANT}---\n", "---"),
        (TOP_GRANT, f"{TOP_GRANT}permissions: write-all\n", "repeated key: permissions: write-all"),
        (TOP_GRANT, f"{TOP_GRANT}Permissions: write-all\n", "repeated key: Permissions: write-all"),
        (TOP_GRANT, f"Permissions: write-all\n{TOP_GRANT}", "repeated key: permissions:"),
        (
            BUILD_JOB,
            f"{BUILD_JOB}    Permissions: write-all\n    permissions:\n      contents: read\n",
            "repeated key:     permissions:",
        ),
        (BUILD_JOB, f"{BUILD_JOB}  build:\n    permissions: write-all\n", "repeated key:   build:"),
        (
            BUILD_JOB,
            f"{BUILD_JOB}    env:\n      permissions: write-all\n",
            "permissions under ('jobs', 'build', 'env')",
        ),
    ],
    ids=[
        "flow-style-job",
        "flow-style-permissions",
        "double-quoted-key",
        "single-quoted-key",
        "space-before-colon",
        "explicit-key",
        "anchor",
        "merge-key",
        "tag",
        "flow-mapping-on-next-line",
        "scalar-on-next-line",
        "tab-indent",
        "flow-sequence-of-mappings",
        "block-indentation-indicator",
        "second-document",
        "repeated-top-level-permissions",
        "case-variant-permissions-after",
        "case-variant-permissions-before",
        "case-variant-job-permissions",
        "repeated-job-id",
        "permissions-under-another-key",
    ],
)
def test_a_token_grant_the_reader_cannot_read_is_refused(old, new, line):
    text = READ_ONLY_WORKFLOW.replace(old, new, 1)
    assert text != READ_ONLY_WORKFLOW
    with pytest.raises(AssertionError, match=re.escape(line)):
        token_grants(text)


RELEASE_PATH = RELEASE.relative_to(ROOT).as_posix()


SIGN_OR_PUBLISH_ACTIONS = re.compile(
    r"pypa/gh-action-pypi-publish|actions/attest|gh\s+attestation\s+attest|(?:cosign|sigstore)\s+(?:sign|attest)"
)
PUBLISH_COMMANDS = re.compile(r"\b(?:uv|hatch|poetry|flit|pdm) publish\b|\btwine\b")


def sign_or_publish_files(root):
    found = []
    for path in sorted((root / ".github").rglob("*")):
        if not path.is_file():
            continue
        name = path.relative_to(root).as_posix()
        text = path.read_text().lower()
        if PUBLISH_COMMANDS.search(text) or (SIGN_OR_PUBLISH_ACTIONS.search(text) and name != RELEASE_PATH):
            found.append(name)
    return found


def test_only_the_release_workflow_signs_or_publishes():
    """A tripwire for a sign or publish step outside release.yml, not the boundary that stops one.

    The boundaries are the token scopes checked above, which leave every other job without
    id-token or attestations write, and the PyPI trusted publisher, which accepts only
    release.yml running in the pypi environment.
    """
    assert sign_or_publish_files(ROOT) == []


RELEASE_STEPS = "      - uses: actions/attest@x\n      - uses: pypa/gh-action-pypi-publish@x\n"


@pytest.mark.parametrize(
    ("path", "text"),
    [
        (".github/actions/pub/action.yml", "runs:\n  steps:\n    - uses: pypa/gh-action-pypi-publish@x\n"),
        (".github/actions/sign/action.yaml", "runs:\n  steps:\n    - uses: Actions/Attest@x\n"),
        (".github/workflows/x.yaml", "    steps:\n      - uses: ACTIONS/ATTEST-BUILD-PROVENANCE@x\n"),
        (".github/workflows/ci.yml", "    steps:\n      - uses: PyPA/gh-action-pypi-publish@x\n"),
        (".github/workflows/ci.yml", "    steps:\n      - run: hatch publish\n"),
        (".github/workflows/ci.yml", "    steps:\n      - run: gh attestation attest dist/x.whl\n"),
        (".github/actions/sign/action.yml", "runs:\n  steps:\n    - run: COSIGN sign-blob dist/x.whl\n"),
        (".github/workflows/ci.yml", "    steps:\n      - run: gh attestation  attest dist/x.whl\n"),
        (".github/workflows/ci.yml", "    steps:\n      - run: cosign attest-blob dist/x.whl\n"),
        (".github/workflows/ci.yml", "    steps:\n      - run: python -m sigstore sign dist/x.whl\n"),
        (".github/workflows/release.yml", f"{RELEASE_STEPS}      - run: Twine upload dist/*\n"),
    ],
)
def test_a_sign_or_publish_step_outside_the_release_workflow_is_found(tmp_path, path, text):
    (tmp_path / RELEASE_PATH).parent.mkdir(parents=True)
    (tmp_path / RELEASE_PATH).write_text(RELEASE_STEPS)
    assert sign_or_publish_files(tmp_path) == []
    (tmp_path / path).parent.mkdir(parents=True, exist_ok=True)
    (tmp_path / path).write_text(text)
    assert sign_or_publish_files(tmp_path) == [path]


@pytest.mark.parametrize("workflow", WORKFLOWS, ids=lambda path: path.name)
def test_every_setup_uv_requires_a_checksum(workflow):
    text = workflow.read_text()
    steps = re.findall(rf"- uses: {re.escape(SETUP_UV)} # v[\d.]+\n        with:\n((?:          .*\n)+)", text)
    assert len(steps) == text.count("astral-sh/setup-uv") == SETUP_UV_STEPS.get(workflow.name, 0)
    for step in steps:
        assert 'version: "0.12.3"' in step
        assert "require-checksums: true" in step


PLAIN_RUN = re.compile(r"^ *(?:- )?run: (?![|>\"'])(\S.*)$", re.MULTILINE)


def test_no_plain_run_command_holds_a_yaml_mapping_or_comment_indicator():
    commands = [command for workflow in WORKFLOWS for command in PLAIN_RUN.findall(workflow.read_text())]
    assert "mypy" in commands
    for command in commands:
        assert ": " not in command and " #" not in command and not command.endswith(":"), command


def test_ci_fails_when_an_export_disagrees_with_the_uv_lock():
    job = WORKFLOW.read_text().split("\n  lock-exports:\n", 1)[1].split("\n\n", 1)[0]
    assert job.endswith("- run: sh scripts/export-requirements.sh\n      - run: git diff --exit-code")
    script = (ROOT / "scripts" / "export-requirements.sh").read_text()
    assert "uv export --locked " in script
    calls = re.findall(r"^export_lock (\S+)(?: |$)", script, re.MULTILINE)
    assert sorted(calls) == sorted(EXPORTS)
    assert script.count("export_lock") == len(EXPORTS) + 1


def test_every_tracked_requirements_file_is_exported_from_the_uv_lock():
    tracked = subprocess.run(
        ["git", "ls-files", "*requirements*.txt"], cwd=ROOT, check=True, capture_output=True, text=True
    ).stdout.split()
    assert sorted(tracked) == sorted((*EXPORTS, *UNEXPORTED))


@pytest.mark.parametrize("path", EXPORTS)
def test_each_export_records_its_uv_export_command(path):
    header = (ROOT / path).read_text().splitlines()[:2]
    assert header[0] == "# This file was autogenerated by uv via the following command:"
    assert header[1].startswith("#    uv export --locked --no-dev --no-emit-project --no-emit-workspace ")
    assert header[1].endswith(f" -o {path}")


def test_type_check_is_strict_and_runs_in_ci():
    config = tomllib.loads((ROOT / "pyproject.toml").read_text())["tool"]["mypy"]
    assert config["strict"] is True
    assert "agent_bailiff" in config["files"]
    assert "- run: mypy" in WORKFLOW.read_text()


def locked_versions():
    versions = {}
    for line in (ROOT / "requirements-ci.txt").read_text().splitlines():
        if not line or line[0] in " #-":
            continue
        name, version = line.split(";")[0].split()[0].split("==")
        versions[canonicalize_name(name)] = version
    return versions


def test_lock_pins_every_requirement_with_hashes():
    text = (ROOT / "requirements-ci.txt").read_text()
    entries = [entry for entry in re.split(r"\n(?=\S)", text.strip()) if not entry.startswith("#")]
    assert entries
    for entry in entries:
        assert re.match(r"[\w.-]+==[\w.]+", entry), entry
        hash_lines = [line for line in entry.splitlines()[1:] if not line.lstrip().startswith("#")]
        assert any(re.fullmatch(r"\s+--hash=sha256:[0-9a-f]{64}( \\)?", line) for line in hash_lines), entry


def test_lock_satisfies_pyproject_and_build_requirements():
    data = tomllib.loads((ROOT / "pyproject.toml").read_text())
    required = [
        *data["project"]["dependencies"],
        *data["project"]["optional-dependencies"]["dev"],
        *data["build-system"]["requires"],
    ]
    versions = locked_versions()
    for text in required:
        requirement = Requirement(text)
        name = canonicalize_name(requirement.name)
        assert name in versions, text
        assert requirement.specifier.contains(versions[name], prereleases=True), (text, versions[name])
    assert {f"{name}=={versions[name]}" for name in PINNED_NAMES} == PINS


def setuptools_specifiers(requirements):
    parsed = [Requirement(text) for text in requirements]
    found = [requirement for requirement in parsed if canonicalize_name(requirement.name) == "setuptools"]
    for requirement in found:
        assert (requirement.marker, requirement.extras, requirement.url) == (None, set(), None), str(requirement)
    return [str(requirement.specifier) for requirement in found]


def test_the_dev_extra_requires_setuptools_exactly_as_the_build_does():
    data = tomllib.loads((ROOT / "pyproject.toml").read_text())
    build = setuptools_specifiers(data["build-system"]["requires"])
    assert len(build) == 1
    assert setuptools_specifiers(data["project"]["optional-dependencies"]["dev"]) == build


INSTALLER = re.compile(r"\b(pip3?|uv|pipx|poetry|conda|easy_install)\b")
RELEASE_BUILD = "uv build --no-python-downloads --build-constraints requirements-ci.txt --require-hashes --out-dir dist"
RELEASE_BUILD_JOB = r"""  release-build:
    runs-on: ubuntu-latest
    timeout-minutes: 10
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          persist-credentials: false
      - uses: actions/setup-python@6d4fd22b20465ccc0f7354476588e8df7c9ca0e0 # v7.1.0
        with:
          python-version: "3.13"
      - uses: astral-sh/setup-uv@36300bab3f61b84e19f32b6bd26b7897f3c7e951 # v10.4.2
        with:
          version: "0.12.3"
          enable-cache: false
          require-checksums: true
      - run: uv build --no-python-downloads --build-constraints requirements-ci.txt --require-hashes --out-dir dist
      - name: Check dist holds exactly this version's wheel and sdist
        run: |
          version=$(python -c 'import tomllib; print(tomllib.load(open("pyproject.toml", "rb"))["project"]["version"])')
          name=agent_bailiff-$version
          test "$(ls dist | sort)" = "$(printf '%s\n' "$name-py3-none-any.whl" "$name.tar.gz")"
      - run: |
          python -m venv "$RUNNER_TEMP/release"
          "$RUNNER_TEMP/release/bin/python" -m pip install --require-hashes --only-binary=:all: -r requirements-ci.txt
          "$RUNNER_TEMP/release/bin/python" -m pip install --no-deps --no-index dist/*.whl
          "$RUNNER_TEMP/release/bin/python" -m pip check
          "$RUNNER_TEMP/release/bin/agent-bailiff" --help
          "$RUNNER_TEMP/release/bin/agent-bailiff-webhook" --help
"""


JOB = re.compile(r"^  [a-z][a-z0-9-]*:$")


def test_every_ci_job_installs_from_the_hash_lock_and_the_smoke_job_only_adds_uv():
    jobs: dict[str, list[str]] = {}
    current = None
    for line in WORKFLOW.read_text().split("\njobs:\n", 1)[1].splitlines():
        if JOB.match(line):
            current = jobs.setdefault(line.strip().removesuffix(":"), [])
        elif INSTALLER.search(line):
            assert current is not None, line
            current.append(line.strip().removeprefix("- run:").strip())
    assert set(jobs) == {
        "test",
        "lock-exports",
        "install-smoke",
        "release-build",
        "quickstart-integration",
        "scan-filter",
        "live-run-image",
    }
    assert jobs.pop("lock-exports") == [f"- uses: {SETUP_UV} # v10.4.2"]
    assert jobs.pop("scan-filter") == [
        '"python -m pip install --require-hashes --only-binary=:all: --target \\"$RUNNER_TEMP/pytest\\"'
        ' -r requirements-ci.txt"'
    ]
    assert jobs.pop("install-smoke") == [
        f"- uses: {SETUP_UV} # v10.4.2",
        '"python -m pip install --require-hashes --only-binary=:all: -r requirements-ci.txt"',
    ]
    assert jobs.pop("release-build") == [
        f"- uses: {SETUP_UV} # v10.4.2",
        RELEASE_BUILD,
        '"$RUNNER_TEMP/release/bin/python" -m pip install --require-hashes --only-binary=:all: -r requirements-ci.txt',
        '"$RUNNER_TEMP/release/bin/python" -m pip install --no-deps --no-index dist/*.whl',
        '"$RUNNER_TEMP/release/bin/python" -m pip check',
    ]
    locked = [
        '"python -m pip install --require-hashes --only-binary=:all: -r requirements-ci.txt"',
        "python -m pip install --no-deps --no-build-isolation -e .",
        "python -m pip check",
    ]
    assert jobs.pop("quickstart-integration") == [
        *locked,
        "/opt/bailiff-agent/bin/python -m pip install --require-hashes --only-binary=:all: -r requirements-ci.txt",
        "/opt/bailiff-agent/bin/python -m pip install --no-deps --no-build-isolation .",
        "/opt/bailiff-agent/bin/python -m pip check",
    ]
    assert jobs.pop("test") == [
        *locked,
        '"$RUNNER_TEMP/aw030/bin/python" -m pip install --require-hashes --only-binary=:all: -r requirements-aw030.txt',
    ]
    for name, installs in jobs.items():
        assert installs == locked, name


RELEASE_YML = r"""name: release

on:
  push:
    tags: ["v*"]

permissions:
  contents: read

concurrency:
  group: release
  cancel-in-progress: false
  queue: max

jobs:
  build:
    runs-on: ubuntu-latest
    timeout-minutes: 10
    outputs:
      artifact-id: ${{ steps.upload.outputs.artifact-id }}
      sha256sums: ${{ steps.hash.outputs.sha256sums }}
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          fetch-depth: 0
          persist-credentials: false
      - uses: actions/setup-python@6d4fd22b20465ccc0f7354476588e8df7c9ca0e0 # v7.1.0
        with:
          python-version: "3.13"
      - uses: astral-sh/setup-uv@36300bab3f61b84e19f32b6bd26b7897f3c7e951 # v10.4.2
        with:
          version: "0.12.3"
          enable-cache: false
          require-checksums: true
      - name: Check tag is on main, matches the package version and has a dated changelog entry
        env:
          TAG: ${{ github.ref_name }}
        run: |
          git merge-base --is-ancestor "$GITHUB_SHA" origin/main
          version=$(python -c 'import tomllib; print(tomllib.load(open("pyproject.toml", "rb"))["project"]["version"])')
          test "$TAG" = "v$version"
          grep -Eq "^## \[${version//./\\.}\] - [0-9]{4}-[0-9]{2}-[0-9]{2}$" CHANGELOG.md
      - run: uv build --no-python-downloads --build-constraints requirements-ci.txt --require-hashes --out-dir dist
      - id: hash
        working-directory: dist
        run: |
          {
            echo "sha256sums<<SHA256SUMS"
            sha256sum -- *
            echo SHA256SUMS
          } >> "$GITHUB_OUTPUT"
      - id: upload
        uses: actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9 # v7.0.2
        with:
          name: dist
          path: dist/
          if-no-files-found: error

  attest:
    needs: build
    runs-on: ubuntu-latest
    timeout-minutes: 10
    permissions:
      contents: read
      id-token: write
      attestations: write
    steps:
      - uses: actions/download-artifact@9000827ccba6bdab643e8b6fd33ac0654aef8333 # v8.0.2
        with:
          artifact-ids: ${{ needs.build.outputs.artifact-id }}
          path: dist/
      - uses: actions/attest@1e69f48acb82d1966a394da916b4c1698aa569d6 # v4.2.2
        with:
          subject-path: dist/*

  verify:
    needs: [build, attest]
    runs-on: ubuntu-latest
    timeout-minutes: 10
    permissions:
      contents: read
      attestations: read
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          persist-credentials: false
      - uses: actions/setup-python@6d4fd22b20465ccc0f7354476588e8df7c9ca0e0 # v7.1.0
        with:
          python-version: "3.13"
      - uses: actions/download-artifact@9000827ccba6bdab643e8b6fd33ac0654aef8333 # v8.0.2
        with:
          artifact-ids: ${{ needs.build.outputs.artifact-id }}
          path: dist/
      - name: Check dist holds exactly the files the build job hashed, with the same bytes
        env:
          SHA256SUMS: ${{ needs.build.outputs.sha256sums }}
        working-directory: dist
        run: |
          test "$(ls -A | sort)" = "$(printf '%s\n' "$SHA256SUMS" | awk '{print $2}' | sort)"
          printf '%s\n' "$SHA256SUMS" | sha256sum --check --strict
      - name: Check dist holds exactly this version's wheel and sdist
        env:
          TAG: ${{ github.ref_name }}
        run: |
          name=agent_bailiff-${TAG#v}
          test "$(ls dist | sort)" = "$(printf '%s\n' "$name-py3-none-any.whl" "$name.tar.gz")"
      - name: Check each file has provenance signed by release.yml at this tag and commit
        env:
          GH_TOKEN: ${{ github.token }}
        run: |
          for file in dist/*; do
            gh attestation verify "$file" --repo "$GITHUB_REPOSITORY" \
              --signer-workflow "$GITHUB_REPOSITORY/.github/workflows/release.yml" \
              --source-ref "$GITHUB_REF" --source-digest "$GITHUB_SHA" --deny-self-hosted-runners
          done
      - run: |
          python -m venv "$RUNNER_TEMP/release"
          "$RUNNER_TEMP/release/bin/python" -m pip install --require-hashes --only-binary=:all: -r requirements-ci.txt
          "$RUNNER_TEMP/release/bin/python" -m pip install --no-deps --no-index dist/*.whl
          "$RUNNER_TEMP/release/bin/python" -m pip check
          "$RUNNER_TEMP/release/bin/agent-bailiff" --help
          "$RUNNER_TEMP/release/bin/agent-bailiff-webhook" --help

  publish:
    needs: [build, verify]
    runs-on: ubuntu-latest
    timeout-minutes: 10
    environment:
      name: pypi
      url: https://pypi.org/p/agent-bailiff
    permissions:
      id-token: write
    steps:
      - uses: actions/download-artifact@9000827ccba6bdab643e8b6fd33ac0654aef8333 # v8.0.2
        with:
          artifact-ids: ${{ needs.build.outputs.artifact-id }}
          path: dist/
      - name: Check dist holds exactly the files the build job hashed, with the same bytes
        env:
          SHA256SUMS: ${{ needs.build.outputs.sha256sums }}
        working-directory: dist
        run: |
          test "$(ls -A | sort)" = "$(printf '%s\n' "$SHA256SUMS" | awk '{print $2}' | sort)"
          printf '%s\n' "$SHA256SUMS" | sha256sum --check --strict
      - uses: pypa/gh-action-pypi-publish@7245906fb61fa33a13554f9d5fb856fe61758086 # v1.14.3
        with:
          attestations: true
"""


PIN_CHECK_YML = r"""name: pins

on:
  pull_request:
    types: [opened, synchronize, reopened, edited]
    branches: [main]
  schedule:
    - cron: "17 6 * * 1"
  workflow_dispatch:

permissions:
  contents: read

concurrency:
  group: pins-${{ github.event_name }}-${{ github.ref }}
  cancel-in-progress: ${{ github.event_name == 'pull_request' }}

env:
  COSIGN_VERSION: 3.1.6
  COSIGN_SHA256: 318a99ade4156a0c4113aa983b46c0a0830fa7896a096c63121ee47b610a94c6

jobs:
  upstream-tags:
    runs-on: ubuntu-latest
    timeout-minutes: 25
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          path: pr
          persist-credentials: false
          fetch-depth: 2
      - uses: actions/setup-python@6d4fd22b20465ccc0f7354476588e8df7c9ca0e0 # v7.1.0
        with:
          python-version: "3.13"
      - name: Install cosign
        run: |
          mkdir -p "$RUNNER_TEMP/cosign"
          cosign="$RUNNER_TEMP/cosign/cosign"
          curl -fsSL -o "$cosign" "https://github.com/sigstore/cosign/releases/download/v${COSIGN_VERSION}/cosign-linux-amd64"
          echo "${COSIGN_SHA256}  $cosign" | sha256sum -c -
          chmod 0755 "$cosign"
      - run: |
          if [ "$EVENT" = pull_request ]; then
            set -- $(git -C pr rev-list --parents -n 1 HEAD)
            if [ "$#" -ne 3 ]; then
              echo "pull request HEAD $1 is not a merge commit with two parents" >&2
              exit 1
            fi
            trusted=$2
            status=$(gh api "repos/$GITHUB_REPOSITORY/compare/$trusted...refs/heads/main" --jq .status)
            if [ "$status" != ahead ] && [ "$status" != identical ]; then
              echo "pull request first parent $trusted is not on main: compare status $status" >&2
              exit 1
            fi
            set -- --base "$trusted"
            mode=pr
          else
            trusted=$(git -C pr rev-parse --verify HEAD)
            mode=all
            if [ "$EVENT" = schedule ]; then
              mode=weekly
            fi
          fi
          git -C pr worktree add --detach ../trusted "$trusted"
          failed=0
          python trusted/scripts/verify_pins.py --root pr "$@" || failed=1
          echo "${COSIGN_SHA256}  $RUNNER_TEMP/cosign/cosign" | sha256sum -c -
          export PATH="$RUNNER_TEMP/cosign:$PATH"
          env -u GH_TOKEN python trusted/scripts/verify_provenance.py --root pr --mode "$mode" "$@" || failed=1
          exit "$failed"
        env:
          EVENT: ${{ github.event_name }}
          GH_TOKEN: ${{ github.token }}
"""


CI_YML = (
    r"""name: ci

on:
  pull_request:
  push:
    branches: [main]

permissions:
  contents: read

jobs:
  test:
    runs-on: ubuntu-latest
    timeout-minutes: 20
    defaults:
      run:
        shell: bash
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          persist-credentials: false
      - uses: actions/setup-python@6d4fd22b20465ccc0f7354476588e8df7c9ca0e0 # v7.1.0
        with:
          python-version: "3.13"
      - run: "python -m pip install --require-hashes --only-binary=:all: -r requirements-ci.txt"
      - run: python -m pip install --no-deps --no-build-isolation -e .
      - run: python -m pip check
      - run: ruff check
      - run: ruff format --check
      - run: mypy
      - run: sh adapters/agentgateway/scripts/fetch_gateway.sh
      - run: sudo useradd --no-create-home --groups "$(id -gn)" bailiff-other
      - run: |
          python -m venv "$RUNNER_TEMP/aw030"
          "$RUNNER_TEMP/aw030/bin/python" -m pip install --require-hashes --only-binary=:all: -r requirements-aw030.txt
      - uses: actions/setup-go@d8cbb8045d7f43706b9177cceb36c1f91a6644d5 # v7.1.0
        with:
          go-version-file: benchmarks/nativeload/go.mod
          cache: false
      - run: pytest -q -rs | tee "$RUNNER_TEMP/pytest.out"
        env:
          AGENT_BAILIFF_TEST_GO: "1"
          AGENT_BAILIFF_TEST_OTHER_USER: bailiff-other
          AW_030_VENV: ${{ runner.temp }}/aw030
      - run: "! grep -q 'test_agentgateway_e2e.py.*binary not cached' \"$RUNNER_TEMP/pytest.out\""

  lock-exports:
    runs-on: ubuntu-latest
    timeout-minutes: 5
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          persist-credentials: false
      - uses: actions/setup-python@6d4fd22b20465ccc0f7354476588e8df7c9ca0e0 # v7.1.0
        with:
          python-version: "3.13"
      - uses: astral-sh/setup-uv@36300bab3f61b84e19f32b6bd26b7897f3c7e951 # v10.4.2
        with:
          version: "0.12.3"
          enable-cache: false
          require-checksums: true
      - run: sh scripts/export-requirements.sh
      - run: git diff --exit-code

  install-smoke:
    runs-on: ubuntu-latest
    timeout-minutes: 10
    defaults:
      run:
        shell: bash
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          persist-credentials: false
      - uses: actions/setup-python@6d4fd22b20465ccc0f7354476588e8df7c9ca0e0 # v7.1.0
        with:
          python-version: "3.13"
      - uses: astral-sh/setup-uv@36300bab3f61b84e19f32b6bd26b7897f3c7e951 # v10.4.2
        with:
          version: "0.12.3"
          enable-cache: false
          require-checksums: true
      - run: "python -m pip install --require-hashes --only-binary=:all: -r requirements-ci.txt"
      - run: pytest -q -rs tests/test_install_smoke.py | tee "$RUNNER_TEMP/pytest.out"
        env:
          AGENT_BAILIFF_TEST_INSTALL: "1"
      - run: "! grep -q skipped \"$RUNNER_TEMP/pytest.out\""

  release-build:
    runs-on: ubuntu-latest
    timeout-minutes: 10
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          persist-credentials: false
      - uses: actions/setup-python@6d4fd22b20465ccc0f7354476588e8df7c9ca0e0 # v7.1.0
        with:
          python-version: "3.13"
      - uses: astral-sh/setup-uv@36300bab3f61b84e19f32b6bd26b7897f3c7e951 # v10.4.2
        with:
          version: "0.12.3"
          enable-cache: false
          require-checksums: true
      - run: uv build --no-python-downloads --build-constraints requirements-ci.txt --require-hashes --out-dir dist
      - name: Check dist holds exactly this version's wheel and sdist
        run: |
          version=$(python -c 'import tomllib; print(tomllib.load(open("pyproject.toml", "rb"))["project"]["version"])')
          name=agent_bailiff-$version
          test "$(ls dist | sort)" = "$(printf '%s\n' "$name-py3-none-any.whl" "$name.tar.gz")"
      - run: |
          python -m venv "$RUNNER_TEMP/release"
          "$RUNNER_TEMP/release/bin/python" -m pip install --require-hashes --only-binary=:all: -r requirements-ci.txt
          "$RUNNER_TEMP/release/bin/python" -m pip install --no-deps --no-index dist/*.whl
          "$RUNNER_TEMP/release/bin/python" -m pip check
          "$RUNNER_TEMP/release/bin/agent-bailiff" --help
          "$RUNNER_TEMP/release/bin/agent-bailiff-webhook" --help

  quickstart-integration:
    runs-on: ubuntu-latest
    timeout-minutes: 20
    defaults:
      run:
        shell: bash
    env:
      COMPOSE_FILE: examples/quickstart/compose.yaml
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          persist-credentials: false
      - uses: actions/setup-python@6d4fd22b20465ccc0f7354476588e8df7c9ca0e0 # v7.1.0
        with:
          python-version: "3.13"
      - run: "python -m pip install --require-hashes --only-binary=:all: -r requirements-ci.txt"
      - run: python -m pip install --no-deps --no-build-isolation -e .
      - run: python -m pip check
      - run: sh adapters/agentgateway/scripts/fetch_gateway.sh
      - run: sudo useradd --no-create-home --user-group bailiff-agent
      - run: |
          sudo install -d -o "$(id -un)" -m 0755 /opt/bailiff-agent
          python -m venv /opt/bailiff-agent
          /opt/bailiff-agent/bin/python -m pip install --require-hashes --only-binary=:all: -r requirements-ci.txt
          /opt/bailiff-agent/bin/python -m pip install --no-deps --no-build-isolation .
          /opt/bailiff-agent/bin/python -m pip check
      - run: pytest -q -rs tests/test_quickstart_default.py tests/test_adopt_stack.py"""
    r""" tests/test_quickstart_tls.py tests/test_quickstart_github.py | tee "$RUNNER_TEMP/pytest.out"
        env:
          AGENT_BAILIFF_TEST_QUICKSTART: "1"
          AGENT_BAILIFF_TEST_AGENT_USER: bailiff-agent
          AGENT_BAILIFF_TEST_AGENT_PYTHON: /opt/bailiff-agent/bin/python
      - run: docker compose --profile gitea --profile spike up --detach --wait
        env:
          UPSTREAM: gitea
          BAILIFF_UPSTREAM_ORIGIN: gitea-mcp-tls:8443
      - run: |
          docker compose --profile gitea exec -T gitea gitea admin user create --username agentops \
            --password "$(openssl rand -hex 16)" --email agentops@example.invalid"""
    r""" --must-change-password=false
          umask 077
          docker compose --profile gitea exec -T gitea gitea admin user generate-access-token --username"""
    r""" agentops \
            --token-name quickstart --raw --scopes read:user > "$RUNNER_TEMP/gitea-token"
      - run: pytest -q -rs tests/test_quickstart_spike.py | tee --append "$RUNNER_TEMP/pytest.out"
        env:
          AGENT_BAILIFF_TEST_GITEA_MCP_URL: http://127.0.0.1:18080/mcp
          AGENT_BAILIFF_TEST_GITEA_TOKEN_FILE: ${{ runner.temp }}/gitea-token
          AGENT_BAILIFF_TEST_GITEA_USER: agentops
      - run: pytest -q -rs tests/test_quickstart_stack.py tests/test_quickstart.py"""
    r""" tests/test_quickstart_trace.py tests/test_quickstart_canary.py | tee --append "$RUNNER_TEMP/pytest.out"
        env:
          AGENT_BAILIFF_TEST_QUICKSTART: "1"
      - run: pytest -q -rs tests/test_quickstart_load.py | tee --append "$RUNNER_TEMP/pytest.out"
        env:
          AGENT_BAILIFF_TEST_QUICKSTART: "1"
          AGENT_BAILIFF_TEST_QUICKSTART_LOAD: "1"
      - if: always()
        run: cat benchmarks/quickstart-*.json
      - run: "! grep -q skipped \"$RUNNER_TEMP/pytest.out\""
      - if: always()
        run: docker compose --profile "*" down --volumes --remove-orphans
        env:
          UPSTREAM: gitea

  scan-filter:
    strategy:
      fail-fast: false
      matrix:
        runner: [ubuntu-latest, ubuntu-24.04-arm]
    runs-on: ${{ matrix.runner }}
    timeout-minutes: 20
    defaults:
      run:
        shell: bash
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          persist-credentials: false
      - uses: actions/setup-python@6d4fd22b20465ccc0f7354476588e8df7c9ca0e0 # v7.1.0
        with:
          python-version: "3.13"
      - run: "python -m pip install --require-hashes --only-binary=:all: --target \"$RUNNER_TEMP/pytest\""""
    r""" -r requirements-ci.txt"
      - run: docker build --target quickstart --file examples/quickstart/Dockerfile --tag bailiff-quickstart .
      - run: >-
          docker run --rm --cap-drop ALL --security-opt no-new-privileges --read-only --tmpfs /tmp
          --volume "$PWD/tests:/app/tests:ro" --volume "$RUNNER_TEMP/pytest:/opt/pytest:ro" bailiff-quickstart
          -c "import platform, sys; print(platform.machine()); sys.path.append('/opt/pytest'); import pytest;
          sys.exit(pytest.main(sys.argv[1:]))"
          -q -rs -p no:cacheprovider tests/test_scan_filter.py tests/test_scan_worker.py tests/test_scan_workers.py
          tests/test_scan_zygote.py tests/test_zygote.py tests/test_single_reaper.py
          | tee "$RUNNER_TEMP/pytest.out"
      - run: >-
          docker run --rm --cap-drop ALL --security-opt no-new-privileges --read-only --tmpfs /tmp
          --pids-limit 24 --env AGENT_BAILIFF_TEST_PIDS_LIMIT=24
          --volume "$PWD/tests:/app/tests:ro" --volume "$RUNNER_TEMP/pytest:/opt/pytest:ro" bailiff-quickstart
          -c "import sys; sys.path.append('/opt/pytest'); import pytest; sys.exit(pytest.main(sys.argv[1:]))"
          -q -rs -p no:cacheprovider tests/test_zygote.py -k pids_limit_24
          | tee --append "$RUNNER_TEMP/pytest.out"
      - run: >-
          docker run --rm --cap-drop ALL --security-opt no-new-privileges --read-only --tmpfs /tmp
          --tmpfs /app/benchmarks --env AGENT_BAILIFF_TEST_SCAN_START_BENCH=1
          --env AGENT_BAILIFF_SCAN_START_BENCH_LABEL=quickstart
          --volume "$PWD/tests:/app/tests:ro" --volume "$RUNNER_TEMP/pytest:/opt/pytest:ro" bailiff-quickstart
          -c "import sys; sys.path.append('/opt/pytest'); import pytest; sys.exit(pytest.main(sys.argv[1:]))"
          -q -s -rs -p no:cacheprovider tests/test_scan_worker_start_bench.py
          | tee --append "$RUNNER_TEMP/pytest.out"
      - run: "! grep -q skipped \"$RUNNER_TEMP/pytest.out\""

  live-run-image:
    runs-on: ubuntu-latest
    timeout-minutes: 20
    defaults:
      run:
        shell: bash
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          persist-credentials: false
      - uses: actions/setup-python@6d4fd22b20465ccc0f7354476588e8df7c9ca0e0 # v7.1.0
        with:
          python-version: "3.13"
      - run: "python -m pip install --require-hashes --only-binary=:all: -r requirements-ci.txt"
      - run: python -m pip install --no-deps --no-build-isolation -e .
      - run: python -m pip check
      - run: >-
          pytest -q -rs tests/test_live_run_container.py
          --deselect tests/test_live_run_container.py::test_kubectl_reads_the_mounted_kubeconfig
          --deselect tests/test_live_run_container.py::test_docker_stop_runs_teardown
          | tee "$RUNNER_TEMP/pytest.out"
        env:
          AGENT_BAILIFF_TEST_LIVE_RUN_IMAGE: "1"
      - run: "! grep -q skipped \"$RUNNER_TEMP/pytest.out\""
"""
)


def assert_the_workflow_is_pinned(path, pin):
    assert path.read_bytes() == pin.encode()


def test_pull_requests_check_new_pins_and_a_weekly_run_checks_every_pin_against_its_tag():
    assert_the_workflow_is_pinned(PIN_CHECK, PIN_CHECK_YML)


def test_release_publishes_only_from_the_pypi_environment_after_building_within_the_ci_lock():
    assert_the_workflow_is_pinned(RELEASE, RELEASE_YML)


def test_release_runs_one_at_a_time_and_queues_instead_of_cancelling():
    assert (
        "\n\nconcurrency:\n  group: release\n  cancel-in-progress: false\n  queue: max\n\njobs:\n"
        in RELEASE.read_text()
    )


def test_release_attests_the_build_and_verifies_it_before_it_publishes():
    body = RELEASE.read_text().split("\njobs:\n", 1)[1]
    jobs = re.findall(r"^  ([a-z-]+):\n(?:    needs: (.+)\n)?", body, re.MULTILINE)
    assert jobs == [("build", ""), ("attest", "build"), ("verify", "[build, attest]"), ("publish", "[build, verify]")]


DOWNLOAD_BUILT_DIST = """      - uses: actions/download-artifact@9000827ccba6bdab643e8b6fd33ac0654aef8333 # v8.0.2
        with:
          artifact-ids: ${{ needs.build.outputs.artifact-id }}
          path: dist/
"""
CHECK_BUILT_DIGESTS = """        env:
          SHA256SUMS: ${{ needs.build.outputs.sha256sums }}
        working-directory: dist
        run: |
          test "$(ls -A | sort)" = "$(printf '%s\\n' "$SHA256SUMS" | awk '{print $2}' | sort)"
          printf '%s\\n' "$SHA256SUMS" | sha256sum --check --strict
"""


def release_jobs():
    body = RELEASE.read_text().split("\njobs:\n", 1)[1]
    return dict(re.findall(r"^  ([a-z-]+):\n(.*?)(?=^  [a-z-]+:\n|\Z)", body, re.MULTILINE | re.DOTALL))


def test_release_attests_verifies_and_publishes_only_the_bytes_the_build_job_hashed():
    jobs = release_jobs()
    build = jobs["build"]
    assert "      artifact-id: ${{ steps.upload.outputs.artifact-id }}\n" in build
    assert "      sha256sums: ${{ steps.hash.outputs.sha256sums }}\n" in build
    assert build.index("            sha256sum -- *\n") < build.index("      - id: upload\n")
    assert RELEASE.read_text().count("name: dist\n") == 1
    for name in ("attest", "verify", "publish"):
        assert jobs[name].count("actions/download-artifact@") == jobs[name].count(DOWNLOAD_BUILT_DIST) == 1, name
    for name, after in (("verify", "gh attestation verify"), ("publish", "pypa/gh-action-pypi-publish@")):
        job = jobs[name]
        assert job.count(CHECK_BUILT_DIGESTS) == 1, name
        assert job.index(DOWNLOAD_BUILT_DIST) < job.index(CHECK_BUILT_DIGESTS) < job.index(after), name


def test_the_readme_verifies_a_release_against_the_workflow_that_attests_it():
    readme = (ROOT / "README.md").read_text()
    found = re.search(r"\ngh attestation verify (.*?)\n```", readme, re.DOTALL)
    assert found
    command = found.group(1).split()
    assert command[command.index("--repo") + 1] == "agent-rails/agent-bailiff"
    assert command[command.index("--signer-workflow") + 1] == f"agent-rails/agent-bailiff/{RELEASE.relative_to(ROOT)}"
    assert command[command.index("--source-ref") + 1] == "refs/tags/vX.Y.Z"
    assert command[command.index("--source-digest") + 1] == "SHA"
    assert "`SHA` with the full commit SHA the release tag points to" in readme
    assert "--deny-self-hosted-runners" in command
    release = RELEASE.read_text()
    assert '--signer-workflow "$GITHUB_REPOSITORY/.github/workflows/release.yml"' in release
    assert '--source-ref "$GITHUB_REF" --source-digest "$GITHUB_SHA" --deny-self-hosted-runners' in release
    project = tomllib.loads((ROOT / "pyproject.toml").read_text())["project"]
    assert project["urls"]["Repository"] == "https://github.com/agent-rails/agent-bailiff"


def test_ci_runs_the_release_build_and_checks_what_it_built():
    workflow = WORKFLOW.read_text()
    assert f"\n\n{RELEASE_BUILD_JOB}\n" in workflow
    assert f"      - run: {RELEASE_BUILD}\n" in RELEASE.read_text()
    release_check = re.search(r"\n          (test \"\$\(ls dist.*\n)", RELEASE.read_text())
    assert release_check
    assert release_check.group(1) in RELEASE_BUILD_JOB


def hash_pinned_installs():
    tracked = subprocess.run(
        ["git", "ls-files", ".github/workflows/*.yml", ":(icase)*dockerfile*"],
        cwd=ROOT,
        check=True,
        capture_output=True,
        text=True,
    ).stdout.split()
    return [
        (path, line.strip())
        for path in tracked
        for line in (ROOT / path).read_text().splitlines()
        if re.search(r"\bpip3? install\b.*--require-hashes", line)
    ]


def test_every_hash_pinned_install_takes_only_wheels():
    installs = hash_pinned_installs()
    assert {path for path, _ in installs} == {
        ".github/workflows/ci.yml",
        ".github/workflows/release.yml",
        "deploy/kubernetes/Dockerfile.webhook",
        "examples/live-run/Dockerfile",
        "examples/quickstart/Dockerfile",
    }
    for path, line in installs:
        assert " --only-binary=:all: " in line, (path, line)


def test_ci_runs_exactly_the_reviewed_workflow():
    assert_the_workflow_is_pinned(WORKFLOW, CI_YML)


PINNED_WORKFLOWS = {
    "ci": (WORKFLOW, CI_YML),
    "pins": (PIN_CHECK, PIN_CHECK_YML),
    "release": (RELEASE, RELEASE_YML),
}


@pytest.mark.parametrize("workflow", PINNED_WORKFLOWS.values(), ids=PINNED_WORKFLOWS.keys())
@pytest.mark.parametrize(
    "ending",
    [(rb"\n", b"\r\n", 0), (rb"\n", b"\r\n", 1), (rb"\n(?=[^\n])", b"\r", 1)],
    ids=["crlf", "one_crlf", "lone_cr"],
)
def test_a_workflow_pin_refuses_a_copy_with_other_line_endings(tmp_path, workflow, ending):
    path, pin = workflow
    pattern, replacement, count = ending
    copy = tmp_path / path.name
    copy.write_bytes(re.sub(pattern, replacement, path.read_bytes(), count=count))
    with pytest.raises(AssertionError):
        assert_the_workflow_is_pinned(copy, pin)


def test_the_install_smoke_resolves_runtime_and_build_deps_within_the_ci_lock(tmp_path):
    build = test_install_smoke.build_command(tmp_path / "source", tmp_path / "dist")
    dependencies = test_install_smoke.dependencies_command(tmp_path / "python")
    assert build[build.index("--build-constraints") + 1] == str(test_install_smoke.LOCK)
    assert dependencies[dependencies.index("-r") + 1] == str(test_install_smoke.LOCK)
    assert "--no-python-downloads" in build
    assert test_install_smoke.LOCK == ROOT / "requirements-ci.txt"


def test_package_imports():
    import agent_bailiff  # noqa: F401


CLAUDE_CLI = "@anthropic-ai/claude-code"
CLAUDE_CLI_VERSION = "2.1.332"
CLAUDE_CLI_INTEGRITY = "sha512-tvSh6bLvEbd97APD31AnojOrRC3AmcRj5R8sF8QIQitu3x2ucOb1kKmTkGDw41kjva+CGJfpkt+wYouk6yv56Q=="
CLAUDE_CLI_LINUX_INTEGRITY = {
    "x64": "sha512-f4JWhzwYutJIHScC7/dYOPX6s28tt7ZADhsOi8zwOHq5fFPEuUeChh2NMfinSg0GrUckYxaeebC4h0DqiKzLcw==",
    "arm64": "sha512-BlHNEtK38KBPWU31F4lUSS9sHclCyfWbThT1CErvxxH8+XcljYLZlQwdyXBkTD62rw1TgfE1u1a+quMWS0NSJg==",
}


def test_the_live_run_claude_cli_is_pinned_by_lockfile():
    live_run = ROOT / "examples" / "live-run"
    assert json.loads((live_run / "package.json").read_text())["dependencies"] == {CLAUDE_CLI: CLAUDE_CLI_VERSION}
    packages = json.loads((live_run / "package-lock.json").read_text())["packages"]
    cli = packages[f"node_modules/{CLAUDE_CLI}"]
    assert (cli["version"], cli["integrity"]) == (CLAUDE_CLI_VERSION, CLAUDE_CLI_INTEGRITY)
    for suffix, integrity in CLAUDE_CLI_LINUX_INTEGRITY.items():
        native = packages[f"node_modules/{CLAUDE_CLI}-linux-{suffix}"]
        assert (native["version"], native["integrity"]) == (CLAUDE_CLI_VERSION, integrity)
    for path, package in packages.items():
        if not path:
            continue
        assert package["version"] == CLAUDE_CLI_VERSION, path
        assert package["resolved"].startswith("https://registry.npmjs.org/@anthropic-ai/"), path
        assert re.fullmatch(r"sha512-[A-Za-z0-9+/]{86}==", package["integrity"]), path


def test_the_live_run_image_pins_every_input_by_digest():
    dockerfile = (ROOT / "examples" / "live-run" / "Dockerfile").read_text()
    stages = re.findall(r"^FROM .*$", dockerfile, re.MULTILINE)
    images = re.findall(r"^FROM (\S+)", dockerfile, re.MULTILINE)
    assert len(stages) == len(images) == 2
    for image in images:
        assert re.fullmatch(r"[\w.-]+:[\w.-]+@sha256:[0-9a-f]{64}", image), image
    assert "--platform" not in dockerfile
    added = dict(re.findall(r"ADD --checksum=sha256:([0-9a-f]{64}) --chmod=0755 \\\n\s+(\S+)", dockerfile))
    assert len(added) == 4
    pins = (ROOT / "adapters" / "agentgateway" / "agentgateway-v1.8.1.sha256").read_text()
    for architecture in ("amd64", "arm64"):
        name = f"agentgateway-linux-{architecture}"
        gateway = re.search(rf"^([0-9a-f]{{64}})  {name}$", pins, re.MULTILINE).group(1)
        assert added[gateway].endswith(f"/v1.8.1/{name}")
        kubectl = [url for url in added.values() if url.endswith(f"/bin/linux/{architecture}/kubectl")]
        assert len(kubectl) == 1
    assert "npm ci" in dockerfile and "npm install" not in dockerfile
    assert "--require-hashes --only-binary=:all: -r /tmp/requirements-ci.txt" in dockerfile


def test_the_pin_check_reruns_when_a_pull_request_to_main_changes_or_is_retargeted():
    text = PIN_CHECK.read_text()
    assert "pull_request_target" not in text
    assert "  pull_request:\n    types: [opened, synchronize, reopened, edited]\n    branches: [main]\n" in text


def pin_check_git(repo, *args):
    return subprocess.run(
        ["git", "-C", str(repo), "-c", "user.name=test", "-c", "user.email=test@example.com", *args],
        env={"PATH": os.environ["PATH"], "HOME": str(repo), "GIT_CONFIG_NOSYSTEM": "1"},
        capture_output=True,
        text=True,
        check=True,
        timeout=30,
    ).stdout.strip()


def commit_verifier(repo, name, pins_exit=0, provenance_exit=0):
    (repo / "scripts").mkdir(exist_ok=True)
    for script, code, token in (("verify_pins", pins_exit, True), ("verify_provenance", provenance_exit, False)):
        (repo / "scripts" / f"{script}.py").write_text(
            "import os, sys\n"
            f"assert ('GH_TOKEN' in os.environ) is {token}\n"
            f"print({name!r}, {script!r}, *sys.argv[1:])\n"
            f"sys.exit({code})\n"
        )
    pin_check_git(repo, "add", "--all")
    pin_check_git(repo, "commit", "--quiet", "--no-gpg-sign", "--message", name)
    return pin_check_git(repo, "rev-parse", "HEAD")


def pin_check_repository(tmp_path, *parents):
    repo = tmp_path / "pr"
    repo.mkdir()
    pin_check_git(repo, "init", "--quiet", "--initial-branch", "main")
    commit_verifier(repo, "merge-base")
    pin_check_git(repo, "checkout", "--quiet", "-b", "feature")
    commit_verifier(repo, "pull-request")
    pin_check_git(repo, "checkout", "--quiet", "-b", "other", "main")
    commit_verifier(repo, "other")
    pin_check_git(repo, "checkout", "--quiet", "main")
    tip = commit_verifier(repo, "base-tip")
    tree = pin_check_git(repo, "rev-parse", "feature^{tree}")
    flags = [flag for parent in parents for flag in ("-p", parent)]
    merge = pin_check_git(repo, "commit-tree", tree, *flags, "-m", "merge")
    pin_check_git(repo, "checkout", "--quiet", "--detach", merge)
    return tip, merge


CHECKOUT_COMMIT = "3d3c42e5aac5ba805825da76410c181273ba90b1"
FAKE_GH = """import os, subprocess, sys
args = sys.argv[1:]
with open(LOG, "a") as log:
    print(*args, file=log)
if args[:2] == ["api", "--include"]:
    assert args[2:] == ["repos/actions/checkout/git/ref/tags/v7.0.1"], args
    print('HTTP/2.0 200 OK\\n\\n{"object": {"type": "commit", "sha": "3d3c42e5aac5ba805825da76410c181273ba90b1"}}')
    sys.exit(0)
prefix = "repos/agent-rails/agent-bailiff/compare/"
assert args[0] == "api" and args[1].startswith(prefix) and args[2:] == ["--jq", ".status"], args
base, head = args[1].removeprefix(prefix).split("...")
assert head == "refs/heads/main", head


def git(*command):
    return subprocess.run(["git", "-C", os.environ["GH_FAKE_REPO"], *command], capture_output=True, text=True)


if git("cat-file", "-e", f"{base}^{{commit}}").returncode:
    sys.exit("gh: Not Found (HTTP 404)")
if git("rev-parse", base).stdout == git("rev-parse", head).stdout:
    print("identical")
elif not git("merge-base", "--is-ancestor", base, head).returncode:
    print("ahead")
elif not git("merge-base", "--is-ancestor", head, base).returncode:
    print("behind")
else:
    print("diverged")
"""


def run_pin_check(tmp_path, event, main_repo, base_sha="", cosign=b"cosign"):
    text = PIN_CHECK.read_text()
    assert text.count("actions/checkout@") == 1
    assert text.endswith("          GH_TOKEN: ${{ github.token }}\n")
    assert "shell:" not in text
    script = textwrap.dedent(text.split("      - run: |\n", 1)[1].split("        env:\n", 1)[0])
    fake_bin = tmp_path / "fake-bin"
    fake_bin.mkdir(exist_ok=True)
    gh = fake_bin / "gh"
    gh.write_text(f"#!{sys.executable}\nLOG = {str(tmp_path / 'gh.log')!r}\n{FAKE_GH}")
    gh.chmod(0o755)
    installed = tmp_path / "runner" / "cosign" / "cosign"
    installed.parent.mkdir(parents=True, exist_ok=True)
    installed.write_bytes(cosign)
    return subprocess.run(
        ["bash", "--noprofile", "--norc", "-e", "-c", script],
        cwd=tmp_path,
        env={
            "PATH": os.pathsep.join((str(fake_bin), str(Path(sys.executable).parent), os.environ["PATH"])),
            "HOME": str(tmp_path),
            "GIT_CONFIG_NOSYSTEM": "1",
            "EVENT": event,
            "BASE_SHA": base_sha,
            "GITHUB_REPOSITORY": "agent-rails/agent-bailiff",
            "GH_FAKE_REPO": str(main_repo),
            "RUNNER_TEMP": str(tmp_path / "runner"),
            "COSIGN_SHA256": hashlib.sha256(b"cosign").hexdigest(),
            "GH_TOKEN": "token",
        },
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )


def gh_calls(tmp_path):
    log = tmp_path / "gh.log"
    return log.read_text().splitlines() if log.exists() else []


@pytest.mark.parametrize(
    ("event", "mode"), [("pull_request", "pr"), ("schedule", "weekly"), ("workflow_dispatch", "all")]
)
def test_the_pin_check_runs_the_verifiers_of_the_merge_commits_first_parent_against_that_parent(event, mode, tmp_path):
    tip, merge = pin_check_repository(tmp_path, "main", "feature")
    result = run_pin_check(tmp_path, event, tmp_path / "pr", tip)
    assert result.returncode == 0, result.stderr
    pull_request = event == "pull_request"
    trusted, name, base = (tip, "base-tip", f" --base {tip}") if pull_request else (merge, "pull-request", "")
    checked_out, *ran = result.stdout.splitlines()
    assert checked_out.startswith(f"HEAD is now at {trusted[:7]}")
    assert ran == [
        f"{name} verify_pins --root pr{base}",
        f"{tmp_path}/runner/cosign/cosign: OK",
        f"{name} verify_provenance --root pr --mode {mode}{base}",
    ]
    calls = [f"api repos/agent-rails/agent-bailiff/compare/{tip}...refs/heads/main --jq .status"]
    assert gh_calls(tmp_path) == (calls if event == "pull_request" else [])


@pytest.mark.parametrize(("pins_exit", "provenance_exit"), [(1, 0), (2, 0), (0, 1), (1, 1)])
def test_either_failing_verifier_fails_the_step_after_both_run(pins_exit, provenance_exit, tmp_path):
    tip, _ = pin_check_repository(tmp_path, "main", "feature")
    repo = tmp_path / "pr"
    pin_check_git(repo, "checkout", "--quiet", "main")
    tip = commit_verifier(repo, "failing-tip", pins_exit, provenance_exit)
    tree = pin_check_git(repo, "rev-parse", "feature^{tree}")
    merge = pin_check_git(repo, "commit-tree", tree, "-p", tip, "-p", "feature", "-m", "merge")
    pin_check_git(repo, "checkout", "--quiet", "--detach", merge)
    result = run_pin_check(tmp_path, "pull_request", repo, tip)
    assert result.returncode == 1, result.stdout + result.stderr
    assert result.stdout.splitlines()[1:] == [
        f"failing-tip verify_pins --root pr --base {tip}",
        f"{tmp_path}/runner/cosign/cosign: OK",
        f"failing-tip verify_provenance --root pr --mode pr --base {tip}",
    ]


def test_a_cosign_binary_changed_after_its_install_step_stops_the_check_before_the_provenance_verifier(tmp_path):
    tip, _ = pin_check_repository(tmp_path, "main", "feature")
    result = run_pin_check(tmp_path, "pull_request", tmp_path / "pr", tip, cosign=b"swapped")
    assert result.returncode == 1
    assert result.stdout.splitlines()[1:] == [
        f"base-tip verify_pins --root pr --base {tip}",
        f"{tmp_path}/runner/cosign/cosign: FAILED",
    ]


@pytest.mark.parametrize("parents", [("main",), ("main", "feature", "other")], ids=["one_parent", "three_parents"])
def test_a_pull_request_head_without_exactly_two_parents_fails_before_any_verifier_runs(parents, tmp_path):
    tip, merge = pin_check_repository(tmp_path, *parents)
    result = run_pin_check(tmp_path, "pull_request", tmp_path / "pr", tip)
    assert result.returncode == 1
    assert result.stdout == ""
    assert f"pull request HEAD {merge} is not a merge commit with two parents" in result.stderr
    assert not (tmp_path / "trusted").exists()
    assert gh_calls(tmp_path) == []


@pytest.mark.parametrize(
    ("first_parent", "second_parent", "status"),
    [("other", "feature", "diverged"), ("feature", "other", "diverged"), ("ahead", "feature", "behind")],
    ids=["unrelated_branch", "pull_request_branch", "descendant_of_main"],
)
def test_a_pull_request_whose_first_parent_is_not_on_main_fails_before_any_verifier_runs(
    first_parent, second_parent, status, tmp_path
):
    tip, _ = pin_check_repository(tmp_path, "main", "feature")
    repo = tmp_path / "pr"
    pin_check_git(repo, "checkout", "--quiet", "-b", "ahead", "main")
    commit_verifier(repo, "ahead")
    parent = pin_check_git(repo, "rev-parse", first_parent)
    tree = pin_check_git(repo, "rev-parse", "feature^{tree}")
    merge = pin_check_git(repo, "commit-tree", tree, "-p", parent, "-p", second_parent, "-m", "merge")
    pin_check_git(repo, "checkout", "--quiet", "--detach", merge)
    result = run_pin_check(tmp_path, "pull_request", repo, tip)
    assert result.returncode == 1
    assert result.stdout == ""
    assert f"pull request first parent {parent} is not on main: compare status {status}" in result.stderr
    assert not (tmp_path / "trusted").exists()


def test_a_pull_request_whose_first_parent_github_does_not_know_fails_before_any_verifier_runs(tmp_path):
    tip, _ = pin_check_repository(tmp_path, "main", "feature")
    empty = tmp_path / "empty"
    empty.mkdir()
    pin_check_git(empty, "init", "--quiet")
    result = run_pin_check(tmp_path, "pull_request", empty, tip)
    assert result.returncode == 1
    assert result.stdout == ""
    assert "gh: Not Found (HTTP 404)" in result.stderr
    assert not (tmp_path / "trusted").exists()


@pytest.mark.parametrize("main_moved_again", [False, True], ids=["main_at_first_parent", "main_past_first_parent"])
def test_a_pull_request_whose_head_lacks_mains_tip_runs_the_verifier_of_the_first_parent(main_moved_again, tmp_path):
    tip, merge = pin_check_repository(tmp_path, "main", "feature")
    repo = tmp_path / "pr"
    merge_base = pin_check_git(repo, "merge-base", "main", "feature")
    if main_moved_again:
        pin_check_git(repo, "checkout", "--quiet", "main")
        commit_verifier(repo, "later")
        pin_check_git(repo, "checkout", "--quiet", "--detach", merge)
    result = run_pin_check(tmp_path, "pull_request", repo, merge_base)
    assert result.returncode == 0, result.stderr
    assert result.stdout.splitlines()[-1] == f"base-tip verify_provenance --root pr --mode pr --base {tip}"


def test_a_depth_2_checkout_asks_github_whether_the_first_parent_is_on_main(tmp_path):
    source = tmp_path / "source"
    source.mkdir()
    tip, merge = pin_check_repository(source, "main", "feature")
    pin_check_git(source / "pr", "update-ref", "refs/pull/1/merge", merge)
    merge_base = pin_check_git(source / "pr", "merge-base", "main", "feature")
    shallow = tmp_path / "pr"
    shallow.mkdir()
    pin_check_git(shallow, "init", "--quiet")
    pin_check_git(shallow, "fetch", "--quiet", "--depth", "2", f"file://{source / 'pr'}", "refs/pull/1/merge")
    pin_check_git(shallow, "checkout", "--quiet", "--detach", "FETCH_HEAD")
    assert pin_check_git(shallow, "rev-parse", "--is-shallow-repository") == "true"
    with pytest.raises(subprocess.CalledProcessError):
        pin_check_git(shallow, "cat-file", "-e", f"{merge_base}^{{commit}}")
    result = run_pin_check(tmp_path, "pull_request", source / "pr", merge_base)
    assert result.returncode == 0, result.stderr
    assert result.stdout.splitlines()[-1] == f"base-tip verify_provenance --root pr --mode pr --base {tip}"
    assert gh_calls(tmp_path) == [f"api repos/agent-rails/agent-bailiff/compare/{tip}...refs/heads/main --jq .status"]


def commit_checkout_pin(repo, verifier, sha, message):
    (repo / "scripts").mkdir(exist_ok=True)
    (repo / "scripts" / "verify_pins.py").write_text(verifier)
    workflows = repo / ".github" / "workflows"
    workflows.mkdir(parents=True, exist_ok=True)
    (workflows / "ci.yml").write_text(
        f"on: push\njobs:\n  build:\n    steps:\n      - uses: actions/checkout@{sha} # v7.0.1\n"
    )
    pin_check_git(repo, "add", "--all")
    pin_check_git(repo, "commit", "--quiet", "--no-gpg-sign", "--message", message)
    return pin_check_git(repo, "rev-parse", "HEAD")


def test_a_pull_request_that_makes_its_own_verifier_pass_still_fails_on_a_wrong_pin(tmp_path):
    repo = tmp_path / "pr"
    repo.mkdir()
    pin_check_git(repo, "init", "--quiet", "--initial-branch", "main")
    verifier = (ROOT / "scripts" / "verify_pins.py").read_text()
    tip = commit_checkout_pin(repo, verifier, CHECKOUT_COMMIT, "main")
    pin_check_git(repo, "checkout", "--quiet", "-b", "feature")
    wrong = "a" * 40
    head = commit_checkout_pin(repo, "import sys\nsys.exit(0)\n", wrong, "always pass")
    tree = pin_check_git(repo, "rev-parse", f"{head}^{{tree}}")
    merge = pin_check_git(repo, "commit-tree", tree, "-p", tip, "-p", head, "-m", "merge")
    pin_check_git(repo, "checkout", "--quiet", "--detach", merge)
    result = run_pin_check(tmp_path, "pull_request", repo)
    assert result.returncode == 1, result.stdout + result.stderr
    assert f"actions/checkout@{wrong} # v7.0.1: v7.0.1 resolves to {CHECKOUT_COMMIT}" in result.stderr
    assert "api --include repos/actions/checkout/git/ref/tags/v7.0.1" in gh_calls(tmp_path)


CODEOWNERS = ROOT / ".github" / "CODEOWNERS"


def test_nested_attribute_files_and_submodule_config_need_the_owner():
    entries = [line.split() for line in CODEOWNERS.read_text().splitlines() if line]
    patterns = {pattern for pattern, *_ in entries}
    assert {"**/.gitattributes", "/.gitmodules"} <= patterns
    assert "/.gitattributes" not in patterns
    assert all(owners == ["@voltagebots"] for _, *owners in entries)


PROVENANCE_OWNED = (
    "/.github/upstream-signers.toml",
    "/scripts/verify_provenance.py",
    "/tests/test_verify_provenance.py",
    "/adapters/agentgateway/agentgateway-v*.sha256",
    "/adapters/agentgateway/scripts/fetch_gateway.sh",
    "/examples/live-run/package-lock.json",
)


def test_the_signer_policy_its_checker_and_the_checksum_pins_need_the_owner():
    owners = {pattern: owner for pattern, *owner in (line.split() for line in CODEOWNERS.read_text().splitlines())}
    assert {pattern: owners.get(pattern) for pattern in PROVENANCE_OWNED} == dict.fromkeys(
        PROVENANCE_OWNED, ["@voltagebots"]
    )
