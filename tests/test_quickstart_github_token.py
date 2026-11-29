import base64
import fcntl
import importlib.util
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa

_spec = importlib.util.spec_from_file_location(
    "quickstart_github_token", Path(__file__).resolve().parents[1] / "examples" / "quickstart" / "github_token.py"
)
assert _spec is not None and _spec.loader is not None
g = importlib.util.module_from_spec(_spec)
sys.modules[_spec.name] = g
_spec.loader.exec_module(g)

NOW = 1_800_000_000
TOKEN = "ghs_" + "A1b2" * 20
KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)


def pem(key=KEY):
    return key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL, serialization.NoEncryption()
    )


@pytest.fixture
def config(tmp_path):
    state = tmp_path / "state"
    state.mkdir(mode=0o700)
    key_file = tmp_path / "app.pem"
    key_file.write_bytes(pem())
    key_file.chmod(0o600)
    return g.Config(
        app_id="12345",
        installation_id=678,
        private_key_file=key_file,
        repository="agent-bailiff",
        compose_file=tmp_path / "compose.yaml",
        docker=Path("/usr/local/bin/docker"),
        docker_context="orbstack",
        state_dir=state,
        notify_command=(),
    )


def response(**changes):
    document = {
        "token": TOKEN,
        "expires_at": g._timestamp(NOW + 3600),
        "permissions": dict(g.PERMISSIONS),
        "repository_selection": "selected",
        "repositories": [{"name": "agent-bailiff"}],
    }
    document.update(changes)
    return {name: value for name, value in document.items() if value is not None}


class Github:
    def __init__(self, document=None, status=201):
        self.document = response() if document is None else document
        self.status = status
        self.requests = []

    def __call__(self, url, headers, body):
        self.requests.append((url, dict(headers), json.loads(body)))
        return self.status, json.dumps(self.document).encode()


class Docker:
    def __init__(self, put=(0, b"stored\n"), check=0, timeout=None):
        self.put = put
        self.check = check
        self.timeout = timeout
        self.calls = []

    def __call__(self, command, **options):
        self.calls.append((list(command), options))
        name = "put-credential" if "put-credential" in command else "check-credentials"
        if self.timeout == name:
            raise subprocess.TimeoutExpired(command, options["timeout"])
        if name == "put-credential":
            return subprocess.CompletedProcess(command, self.put[0], self.put[1], b"")
        return subprocess.CompletedProcess(command, self.check, b"", b"")


def last_success(config):
    path = config.state_dir / g.LAST_SUCCESS_FILE
    return path.read_text() if path.exists() else None


def test_the_app_jwt_is_backdated_and_short_and_verifies_with_the_key():
    header, claims, signature = g.app_jwt("12345", KEY, NOW).split(".")

    def decode(segment):
        return base64.urlsafe_b64decode(segment + "=" * (-len(segment) % 4))

    assert json.loads(decode(header)) == {"alg": "RS256", "typ": "JWT"}
    assert json.loads(decode(claims)) == {"iat": NOW - 60, "exp": NOW + 540, "iss": "12345"}
    KEY.public_key().verify(decode(signature), f"{header}.{claims}".encode(), padding.PKCS1v15(), hashes.SHA256())


def test_mint_asks_for_one_repository_and_the_read_permissions(config):
    github = Github()
    assert g.mint_token(config, KEY, NOW, github) == TOKEN
    ((url, headers, body),) = github.requests
    assert url == "https://api.github.com/app/installations/678/access_tokens"
    assert headers["Authorization"].startswith("Bearer ")
    assert body == {
        "repositories": ["agent-bailiff"],
        "permissions": {"contents": "read", "issues": "read", "metadata": "read", "pull_requests": "read"},
    }


def test_mint_accepts_a_token_that_is_not_forty_characters(config):
    token = "ghs_" + "x" * 300
    assert g.mint_token(config, KEY, NOW, Github(response(token=token))) == token


@pytest.mark.parametrize(
    ("changes", "message"),
    [
        ({"permissions": {**g.PERMISSIONS, "issues": "write"}}, "permissions differ"),
        ({"permissions": {**g.PERMISSIONS, "actions": "read"}}, "permissions differ"),
        ({"permissions": {"metadata": "read"}}, "permissions differ"),
        ({"permissions": None}, "permissions differ"),
        ({"repository_selection": "all"}, "not limited to the repository"),
        ({"repositories": None}, "not limited to the repository"),
        ({"repositories": []}, "not limited to the repository"),
        ({"repositories": [{"name": "agent-bailiff"}, {"name": "other"}]}, "not limited to the repository"),
        ({"repositories": [{"name": "other"}]}, "not limited to the repository"),
        ({"repositories": ["agent-bailiff"]}, "not limited to the repository"),
        ({"expires_at": None}, "no expires_at"),
        ({"expires_at": "soon"}, "not a UTC timestamp"),
        ({"expires_at": g._timestamp(NOW + 50 * 60 - 1)}, "expires in less than 50 minutes"),
        ({"token": None}, "not a non-empty printable ASCII string"),
        ({"token": ""}, "not a non-empty printable ASCII string"),
        ({"token": "ghs_a b"}, "not a non-empty printable ASCII string"),
        ({"token": 7}, "not a non-empty printable ASCII string"),
    ],
)
def test_mint_refuses_a_response_that_is_not_the_narrow_token(config, changes, message):
    with pytest.raises(g.RefreshError, match=message) as refusal:
        g.mint_token(config, KEY, NOW, Github(response(**changes)))
    assert TOKEN not in str(refusal.value)


def test_mint_accepts_a_token_that_expires_in_exactly_fifty_minutes(config):
    assert g.mint_token(config, KEY, NOW, Github(response(expires_at=g._timestamp(NOW + 50 * 60)))) == TOKEN


@pytest.mark.parametrize("status", [200, 401, 403, 404, 422, 500])
def test_mint_reports_the_status_and_not_the_body(config, status):
    with pytest.raises(g.RefreshError, match=f"HTTP {status}") as refusal:
        g.mint_token(config, KEY, NOW, Github(status=status))
    assert TOKEN not in str(refusal.value)


@pytest.mark.parametrize("payload", [b"not json", b"[]", b'"text"'])
def test_mint_refuses_a_response_that_is_not_a_json_object(config, payload):
    with pytest.raises(g.RefreshError, match="token response is not"):
        g.mint_token(config, KEY, NOW, lambda *_: (201, payload))


def test_store_puts_the_header_value_on_stdin_then_checks_the_store(config):
    docker = Docker()
    g.store_token(config, TOKEN, docker)
    (put, put_options), (check, check_options) = docker.calls
    prefix = ["/usr/local/bin/docker", "--context", "orbstack", "compose", "--file", str(config.compose_file)]
    assert put == [
        *prefix,
        "run",
        "--rm",
        "--no-deps",
        "-T",
        "--name",
        "bailiff-github-token-put",
        "custodian",
        "-m",
        "agent_bailiff.cli",
        "custodian",
        "put-credential",
        "--tenant",
        "quickstart",
        "--credential-id",
        "github-token",
        "--target",
        "github",
        "--config",
        "/var/lib/bailiff/custodian/config.json",
    ]
    assert check == [
        *prefix,
        "run",
        "--rm",
        "--no-deps",
        "-T",
        "custodian",
        "-m",
        "agent_bailiff.cli",
        "custodian",
        "check-credentials",
        "--config",
        "/var/lib/bailiff/custodian/config.json",
    ]
    assert put_options["input"] == f"Bearer {TOKEN}".encode()
    assert put_options["timeout"] == 60
    assert put_options["stderr"] == subprocess.DEVNULL
    assert check_options["input"] == b""
    assert all(TOKEN not in argument for argument in put + check)


@pytest.mark.parametrize(
    ("docker", "message"),
    [
        (Docker(put=(3, b"")), r"put-credential did not store the token \(exit 3\)"),
        (Docker(put=(0, b"")), "put-credential did not store the token"),
        (Docker(put=(0, b"stored elsewhere")), "put-credential did not store the token"),
        (Docker(check=3), r"check-credentials reports .* \(exit 3\)"),
        (Docker(timeout="put-credential"), "put-credential did not finish in 60 s; whether the token was stored"),
        (Docker(timeout="check-credentials"), "check did not finish in 60 s"),
    ],
)
def test_store_fails_when_the_put_or_the_check_fails(config, docker, message):
    with pytest.raises(g.RefreshError, match=message) as refusal:
        g.store_token(config, TOKEN, docker)
    assert TOKEN not in str(refusal.value)


def test_store_does_not_check_after_a_failed_put(config):
    docker = Docker(put=(3, b""))
    with pytest.raises(g.RefreshError):
        g.store_token(config, TOKEN, docker)
    assert len(docker.calls) == 1


def test_store_reports_a_docker_binary_that_cannot_start(config):
    def missing(*_, **__):
        raise FileNotFoundError(2, "No such file or directory")

    with pytest.raises(g.RefreshError, match="put-credential could not start: No such file or directory"):
        g.store_token(config, TOKEN, missing)


def test_refresh_mints_stores_and_records_the_time(config):
    docker = Docker()
    assert g.refresh(config, lambda: NOW, Github(), docker) == "refreshed"
    assert len(docker.calls) == 2
    assert last_success(config) == "2027-01-15T08:00:00Z\n"
    assert sorted(os.listdir(config.state_dir)) == ["last-success", "lock"]
    assert (config.state_dir / "last-success").stat().st_mode & 0o777 == 0o600


@pytest.mark.parametrize(
    ("github", "docker"),
    [
        (Github(status=500), Docker()),
        (Github(response(permissions={"metadata": "read"})), Docker()),
        (Github(), Docker(put=(3, b""))),
        (Github(), Docker(timeout="put-credential")),
        (Github(), Docker(check=3)),
    ],
)
def test_a_failed_refresh_records_no_success(config, github, docker):
    with pytest.raises(g.RefreshError, match="no refresh has succeeded yet"):
        g.refresh(config, lambda: NOW, github, docker)
    assert last_success(config) is None


def test_a_failed_mint_stores_nothing(config):
    docker = Docker()
    with pytest.raises(g.RefreshError):
        g.refresh(config, lambda: NOW, Github(status=401), docker)
    assert docker.calls == []


@pytest.mark.parametrize(
    ("age", "text"),
    [
        (15 * 60, "; the last refresh succeeded 15 minutes ago"),
        (50 * 60, "; the last refresh succeeded 50 minutes ago"),
        (50 * 60 + 1, "; STALE: the last refresh succeeded 50 minutes ago and the stored token may have expired"),
        (3 * 3600, "; STALE: the last refresh succeeded 180 minutes ago and the stored token may have expired"),
    ],
)
def test_a_failure_says_how_old_the_last_success_is(config, age, text):
    g.refresh(config, lambda: NOW, Github(), Docker())
    with pytest.raises(g.RefreshError) as failure:
        g.refresh(config, lambda: NOW + age, Github(status=500), Docker())
    assert str(failure.value) == f"GitHub answered the token request with HTTP 500{text}"
    assert last_success(config) == "2027-01-15T08:00:00Z\n"


def test_a_failure_reports_an_unreadable_last_success(config):
    (config.state_dir / "last-success").write_text("yesterday\n")
    with pytest.raises(g.RefreshError, match="the last refresh is unknown: last-success does not hold a UTC timestamp"):
        g.refresh(config, lambda: NOW, Github(status=500), Docker())


def test_a_second_refresh_does_nothing_while_the_lock_is_held(config):
    held = os.open(config.state_dir / "lock", os.O_RDWR | os.O_CREAT, 0o600)
    try:
        fcntl.flock(held, fcntl.LOCK_EX | fcntl.LOCK_NB)
        github, docker = Github(), Docker()
        assert g.refresh(config, lambda: NOW, github, docker) == "another refresh is running"
        assert (github.requests, docker.calls, last_success(config)) == ([], [], None)
    finally:
        os.close(held)
    assert g.refresh(config, lambda: NOW, Github(), Docker()) == "refreshed"


@pytest.mark.parametrize("mode", [0o640, 0o604, 0o660])
def test_a_private_key_readable_by_others_is_refused(config, mode):
    config.private_key_file.chmod(mode)
    with pytest.raises(g.RefreshError, match="must be a regular file owned by this user with mode 0600 or 0400"):
        g.refresh(config, lambda: NOW, Github(), Docker())


def test_a_private_key_behind_a_symlink_is_refused(config, tmp_path):
    link = tmp_path / "link.pem"
    link.symlink_to(config.private_key_file)
    with pytest.raises(g.RefreshError, match="cannot be opened"):
        g.load_private_key(link)


@pytest.mark.parametrize(
    ("data", "message"),
    [
        (b"not a key", "is not an unencrypted PEM private key"),
        (pem(ec.generate_private_key(ec.SECP256R1())), "is not an RSA key"),
        (b"x" * (g.MAX_KEY_BYTES + 1), "is larger than"),
    ],
)
def test_a_private_key_that_is_not_an_rsa_pem_is_refused(config, data, message):
    config.private_key_file.write_bytes(data)
    with pytest.raises(g.RefreshError, match=message):
        g.load_private_key(config.private_key_file)


def test_a_state_directory_others_can_write_is_refused(config):
    config.state_dir.chmod(0o770)
    with pytest.raises(g.RefreshError, match="must be owned by this user and not group or other writable"):
        g.refresh(config, lambda: NOW, Github(), Docker())


def document(tmp_path, **changes):
    fields = {
        "app_id": "12345",
        "installation_id": 678,
        "private_key_file": str(tmp_path / "app.pem"),
        "repository": "agent-bailiff",
        "compose_file": str(tmp_path / "compose.yaml"),
        "docker": "/usr/local/bin/docker",
        "docker_context": "orbstack",
        "state_dir": str(tmp_path / "state"),
        "notify_command": ["/usr/bin/true"],
    }
    fields.update(changes)
    path = tmp_path / "refresh.json"
    path.write_text(json.dumps({name: value for name, value in fields.items() if value is not None}))
    return path


def test_a_config_loads(tmp_path):
    config = g.load_config(document(tmp_path))
    assert (config.app_id, config.installation_id, config.repository) == ("12345", 678, "agent-bailiff")
    assert config.docker == Path("/usr/local/bin/docker")
    assert config.notify_command == ("/usr/bin/true",)


@pytest.mark.parametrize(
    ("changes", "message"),
    [
        ({"docker": None}, "must hold exactly the fields"),
        ({"token": "x"}, "must hold exactly the fields"),
        ({"app_id": 12345}, "must be non-empty strings"),
        ({"repository": ""}, "must be non-empty strings"),
        ({"installation_id": "678"}, "installation_id must be a positive integer"),
        ({"installation_id": True}, "installation_id must be a positive integer"),
        ({"installation_id": 0}, "installation_id must be a positive integer"),
        ({"notify_command": "say"}, "notify_command must be a list"),
        ({"notify_command": ["say", 1]}, "notify_command must be a list"),
        ({"docker": "docker"}, "must be absolute paths"),
        ({"state_dir": "state"}, "must be absolute paths"),
    ],
)
def test_a_config_with_a_wrong_field_is_refused(tmp_path, changes, message):
    with pytest.raises(g.RefreshError, match=message):
        g.load_config(document(tmp_path, **changes))


def test_an_unreadable_config_is_refused(tmp_path):
    with pytest.raises(g.RefreshError, match="is unreadable"):
        g.load_config(tmp_path / "missing.json")
    (tmp_path / "bad.json").write_text("{")
    with pytest.raises(g.RefreshError, match="is unreadable"):
        g.load_config(tmp_path / "bad.json")


def test_notify_appends_the_message_to_the_command(config):
    calls = []
    notifying = g.Config(**{**config.__dict__, "notify_command": ("/usr/bin/say", "-v")})
    g.notify(notifying, "it failed", lambda command, **options: calls.append((command, options)))
    ((command, options),) = calls
    assert command == ["/usr/bin/say", "-v", "it failed"]
    assert options["timeout"] == 10


def test_notify_does_nothing_without_a_command(config):
    g.notify(config, "it failed", lambda *_, **__: pytest.fail("ran a command"))


def test_main_fails_and_notifies_without_printing_the_token(tmp_path, monkeypatch, capsys):
    key_file = tmp_path / "app.pem"
    key_file.write_bytes(pem())
    key_file.chmod(0o600)
    (tmp_path / "state").mkdir(mode=0o700)
    runs = []

    def run(command, **options):
        runs.append(list(command))
        if "put-credential" in command:
            return subprocess.CompletedProcess(command, 3, b"", b"")
        return subprocess.CompletedProcess(command, 0, b"", b"")

    monkeypatch.setattr(g, "post_https", Github())
    monkeypatch.setattr(g.subprocess, "run", run)
    monkeypatch.setattr(g.time, "time", lambda: NOW)
    assert g.main(["--config", str(document(tmp_path))]) == 1
    captured = capsys.readouterr()
    assert captured.out == ""
    assert captured.err.startswith("github_token failed: put-credential did not store the token (exit 3); no refresh")
    assert TOKEN not in captured.err
    assert runs[-1][0] == "/usr/bin/true"
    assert runs[-1][-1].startswith("GitHub token refresh failed: put-credential did not store the token")


def test_main_refuses_a_bad_config_without_notifying(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(g.subprocess, "run", lambda *_, **__: pytest.fail("ran a command"))
    assert g.main(["--config", str(tmp_path / "missing.json")]) == 1
    assert "github_token refused: config" in capsys.readouterr().err
