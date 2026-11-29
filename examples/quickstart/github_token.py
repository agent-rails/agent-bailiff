from __future__ import annotations

import argparse
import base64
import datetime
import fcntl
import json
import os
import stat
import subprocess
import sys
import time
import urllib.error
import urllib.request
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.serialization import load_pem_private_key

API_URL = "https://api.github.com"
PERMISSIONS = {"contents": "read", "issues": "read", "metadata": "read", "pull_requests": "read"}
JWT_BACKDATE_SECONDS = 60
JWT_LIFETIME_SECONDS = 540
MIN_TOKEN_LIFETIME_SECONDS = 50 * 60
STALE_AFTER_SECONDS = 50 * 60
HTTP_TIMEOUT_SECONDS = 10
MAX_RESPONSE_BYTES = 65536
MAX_KEY_BYTES = 16384
PUT_TIMEOUT_SECONDS = 60
CHECK_TIMEOUT_SECONDS = 60
NOTIFY_TIMEOUT_SECONDS = 10
PUT_CONTAINER = "bailiff-github-token-put"
CUSTODIAN_CONFIG = "/var/lib/bailiff/custodian/config.json"
TENANT = "quickstart"
CREDENTIAL_ID = "github-token"
TARGET = "github"
LOCK_FILE = "lock"
LAST_SUCCESS_FILE = "last-success"
CONFIG_FIELDS = frozenset(
    {
        "app_id",
        "installation_id",
        "private_key_file",
        "repository",
        "compose_file",
        "docker",
        "docker_context",
        "state_dir",
        "notify_command",
    }
)

Post = Callable[[str, Mapping[str, str], bytes], tuple[int, bytes]]
Run = Callable[..., "subprocess.CompletedProcess[bytes]"]


class RefreshError(Exception):
    pass


@dataclass(frozen=True)
class Config:
    app_id: str
    installation_id: int
    private_key_file: Path
    repository: str
    compose_file: Path
    docker: Path
    docker_context: str
    state_dir: Path
    notify_command: tuple[str, ...]


def load_config(path: Path) -> Config:
    try:
        document = json.loads(path.read_text())
    except (OSError, ValueError) as error:
        raise RefreshError(f"config {path} is unreadable: {type(error).__name__}") from None
    if not isinstance(document, dict) or set(document) != CONFIG_FIELDS:
        raise RefreshError(f"config {path} must hold exactly the fields {', '.join(sorted(CONFIG_FIELDS))}")
    texts = ("app_id", "private_key_file", "repository", "compose_file", "docker", "docker_context", "state_dir")
    if not all(isinstance(document[name], str) and document[name] for name in texts):
        raise RefreshError(f"config {path}: {', '.join(texts)} must be non-empty strings")
    installation = document["installation_id"]
    if not isinstance(installation, int) or isinstance(installation, bool) or installation <= 0:
        raise RefreshError(f"config {path}: installation_id must be a positive integer")
    notify = document["notify_command"]
    if not isinstance(notify, list) or not all(isinstance(item, str) and item for item in notify):
        raise RefreshError(f"config {path}: notify_command must be a list of non-empty strings")
    paths = {name: Path(document[name]) for name in ("private_key_file", "compose_file", "docker", "state_dir")}
    if not all(item.is_absolute() for item in paths.values()):
        raise RefreshError(f"config {path}: {', '.join(paths)} must be absolute paths")
    return Config(
        app_id=document["app_id"],
        installation_id=installation,
        repository=document["repository"],
        docker_context=document["docker_context"],
        notify_command=tuple(notify),
        **paths,
    )


def load_private_key(path: Path) -> rsa.RSAPrivateKey:
    try:
        descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except OSError as error:
        raise RefreshError(f"private key {path} cannot be opened: {error.strerror}") from None
    with os.fdopen(descriptor, "rb") as handle:
        status = os.fstat(handle.fileno())
        if not stat.S_ISREG(status.st_mode) or status.st_uid != os.geteuid() or status.st_mode & 0o077:
            raise RefreshError(f"private key {path} must be a regular file owned by this user with mode 0600 or 0400")
        data = handle.read(MAX_KEY_BYTES + 1)
    if len(data) > MAX_KEY_BYTES:
        raise RefreshError(f"private key {path} is larger than {MAX_KEY_BYTES} bytes")
    try:
        key = load_pem_private_key(data, password=None)
    except (ValueError, TypeError):
        raise RefreshError(f"private key {path} is not an unencrypted PEM private key") from None
    if not isinstance(key, rsa.RSAPrivateKey):
        raise RefreshError(f"private key {path} is not an RSA key")
    return key


def app_jwt(app_id: str, key: rsa.RSAPrivateKey, now: int) -> str:
    header = {"alg": "RS256", "typ": "JWT"}
    claims = {"iat": now - JWT_BACKDATE_SECONDS, "exp": now + JWT_LIFETIME_SECONDS, "iss": app_id}
    signed = ".".join(_segment(json.dumps(part, separators=(",", ":")).encode()) for part in (header, claims))
    signature = key.sign(signed.encode(), padding.PKCS1v15(), hashes.SHA256())
    return f"{signed}.{_segment(signature)}"


def _segment(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def mint_token(config: Config, key: rsa.RSAPrivateKey, now: int, post: Post) -> str:
    headers = {
        "Accept": "application/vnd.github+json",
        "Authorization": f"Bearer {app_jwt(config.app_id, key, now)}",
        "Content-Type": "application/json",
        "User-Agent": "agent-bailiff-github-token",
        "X-GitHub-Api-Version": "2022-11-28",
    }
    body = json.dumps({"repositories": [config.repository], "permissions": PERMISSIONS}).encode()
    status, payload = post(f"{API_URL}/app/installations/{config.installation_id}/access_tokens", headers, body)
    if status != 201:
        raise RefreshError(f"GitHub answered the token request with HTTP {status}")
    try:
        document = json.loads(payload)
    except ValueError:
        raise RefreshError("GitHub's token response is not JSON") from None
    if not isinstance(document, dict):
        raise RefreshError("GitHub's token response is not an object")
    if document.get("permissions") != PERMISSIONS:
        raise RefreshError("the token's permissions differ from the requested read-only set")
    repositories = document.get("repositories")
    if (
        document.get("repository_selection") != "selected"
        or not isinstance(repositories, list)
        or len(repositories) != 1
        or not isinstance(repositories[0], dict)
        or repositories[0].get("name") != config.repository
    ):
        raise RefreshError(f"the token is not limited to the repository {config.repository}")
    if _expiry(document.get("expires_at")) - now < MIN_TOKEN_LIFETIME_SECONDS:
        raise RefreshError(f"the token expires in less than {MIN_TOKEN_LIFETIME_SECONDS // 60} minutes")
    token = document.get("token")
    if not isinstance(token, str) or not token or not all("!" <= character <= "~" for character in token):
        raise RefreshError("the token is not a non-empty printable ASCII string without spaces")
    return token


def _expiry(value: object) -> int:
    if not isinstance(value, str):
        raise RefreshError("GitHub's token response has no expires_at")
    try:
        moment = datetime.datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ")
    except ValueError:
        raise RefreshError("GitHub's token response has an expires_at that is not a UTC timestamp") from None
    return int(moment.replace(tzinfo=datetime.UTC).timestamp())


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *_: Any, **__: Any) -> None:
        return None


def post_https(url: str, headers: Mapping[str, str], body: bytes) -> tuple[int, bytes]:
    request = urllib.request.Request(url, data=body, headers=dict(headers), method="POST")
    opener = urllib.request.build_opener(_NoRedirect)
    try:
        with opener.open(request, timeout=HTTP_TIMEOUT_SECONDS) as response:
            return response.status, response.read(MAX_RESPONSE_BYTES + 1)[:MAX_RESPONSE_BYTES]
    except urllib.error.HTTPError as error:
        return error.code, b""
    except (OSError, ValueError) as error:
        raise RefreshError(f"the token request to GitHub failed: {type(error).__name__}") from None


def custodian_command(config: Config, name: str | None, *arguments: str) -> list[str]:
    named = ["--name", name] if name else []
    return [
        str(config.docker),
        "--context",
        config.docker_context,
        "compose",
        "--file",
        str(config.compose_file),
        "run",
        "--rm",
        "--no-deps",
        "-T",
        *named,
        "custodian",
        "-m",
        "agent_bailiff.cli",
        "custodian",
        *arguments,
        "--config",
        CUSTODIAN_CONFIG,
    ]


def store_token(config: Config, token: str, run: Run) -> None:
    put = custodian_command(
        config,
        PUT_CONTAINER,
        "put-credential",
        "--tenant",
        TENANT,
        "--credential-id",
        CREDENTIAL_ID,
        "--target",
        TARGET,
    )
    result = _run(run, put, f"Bearer {token}".encode(), PUT_TIMEOUT_SECONDS, "put-credential")
    if result.returncode != 0 or result.stdout.strip() != b"stored":
        raise RefreshError(f"put-credential did not store the token (exit {result.returncode})")
    check = _run(run, custodian_command(config, None, "check-credentials"), b"", CHECK_TIMEOUT_SECONDS, "check")
    if check.returncode != 0:
        raise RefreshError(
            f"check-credentials reports a stored credential that would be refused (exit {check.returncode})"
        )


def _run(run: Run, command: Sequence[str], data: bytes, timeout: int, name: str) -> subprocess.CompletedProcess[bytes]:
    try:
        return run(command, input=data, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=timeout, check=False)
    except subprocess.TimeoutExpired:
        raise RefreshError(f"{name} did not finish in {timeout} s; whether the token was stored is unknown") from None
    except OSError as error:
        raise RefreshError(f"{name} could not start: {error.strerror}") from None


def open_state_dir(path: Path) -> int:
    try:
        descriptor = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except OSError as error:
        raise RefreshError(f"state directory {path} cannot be opened: {error.strerror}") from None
    status = os.fstat(descriptor)
    if status.st_uid != os.geteuid() or status.st_mode & 0o022:
        os.close(descriptor)
        raise RefreshError(f"state directory {path} must be owned by this user and not group or other writable")
    return descriptor


def take_lock(dir_fd: int) -> int | None:
    descriptor = os.open(LOCK_FILE, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600, dir_fd=dir_fd)
    try:
        fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        os.close(descriptor)
        return None
    return descriptor


def write_last_success(dir_fd: int, now: int) -> None:
    staged = f"{LAST_SUCCESS_FILE}.{os.getpid()}.tmp"
    descriptor = os.open(
        staged, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600, dir_fd=dir_fd
    )
    try:
        os.write(descriptor, f"{_timestamp(now)}\n".encode())
        os.fsync(descriptor)
    finally:
        os.close(descriptor)
    os.rename(staged, LAST_SUCCESS_FILE, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
    os.fsync(dir_fd)


def read_last_success(dir_fd: int) -> int | None:
    try:
        descriptor = os.open(LAST_SUCCESS_FILE, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=dir_fd)
    except FileNotFoundError:
        return None
    with os.fdopen(descriptor) as handle:
        text = handle.read(64).strip()
    try:
        moment = datetime.datetime.strptime(text, "%Y-%m-%dT%H:%M:%SZ")
    except ValueError:
        raise RefreshError(f"{LAST_SUCCESS_FILE} does not hold a UTC timestamp") from None
    return int(moment.replace(tzinfo=datetime.UTC).timestamp())


def _timestamp(moment: int) -> str:
    return datetime.datetime.fromtimestamp(moment, datetime.UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def last_refresh(dir_fd: int, now: int) -> str:
    try:
        last_success = read_last_success(dir_fd)
    except (RefreshError, OSError) as error:
        return f"the last refresh is unknown: {error}"
    if last_success is None:
        return "no refresh has succeeded yet"
    age = now - last_success
    if age > STALE_AFTER_SECONDS:
        return f"STALE: the last refresh succeeded {age // 60} minutes ago and the stored token may have expired"
    return f"the last refresh succeeded {age // 60} minutes ago"


def notify(config: Config, message: str, run: Run) -> None:
    if not config.notify_command:
        return
    try:
        run(
            [*config.notify_command, message],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=NOTIFY_TIMEOUT_SECONDS,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as error:
        print(f"github_token: the notify command failed: {type(error).__name__}", file=sys.stderr)


def refresh(config: Config, clock: Callable[[], float], post: Post, run: Run) -> str:
    dir_fd = open_state_dir(config.state_dir)
    try:
        lock = take_lock(dir_fd)
        if lock is None:
            return "another refresh is running"
        try:
            try:
                token = mint_token(config, load_private_key(config.private_key_file), int(clock()), post)
                store_token(config, token, run)
                write_last_success(dir_fd, int(clock()))
            except (RefreshError, OSError) as error:
                reason = str(error) if isinstance(error, RefreshError) else f"state write failed: {error.strerror}"
                raise RefreshError(f"{reason}; {last_refresh(dir_fd, int(clock()))}") from None
        finally:
            os.close(lock)
    finally:
        os.close(dir_fd)
    return "refreshed"


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="mint a read-only GitHub App installation token and store it")
    parser.add_argument("--config", type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        config = load_config(args.config)
    except RefreshError as error:
        print(f"github_token refused: {error}", file=sys.stderr)
        return 1
    try:
        print(f"github_token: {refresh(config, time.time, post_https, subprocess.run)}")
    except RefreshError as error:
        print(f"github_token failed: {error}", file=sys.stderr)
        notify(config, f"GitHub token refresh failed: {error}", subprocess.run)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
