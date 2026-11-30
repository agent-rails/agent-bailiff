from __future__ import annotations

import argparse
import datetime
import fcntl
import json
import os
import re
import stat
import subprocess
import sys
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from pathlib import Path

from agent_warrant.identity import is_valid_public_key

from agent_bailiff.proxy.agent_key import KEY_DIR_MODE, KEY_SUFFIX, AgentKeyError, generate_agent_key, open_key_dir
from agent_bailiff.task.task_file import MAX_TASK_FILE_BYTES, TaskFile, TaskFileError

TOOLS = ("github.issues.list", "github.issues.read", "github.pulls.list", "github.pulls.read")
BUDGET = 100
TTL_SECONDS = 8 * 60 * 60
ISSUER_UID = 10007
TASK_DIR_MODE = 0o755
TASK_FILE_NAME = "task.json"
TASK_LOCK_SUFFIX = ".lock"
TASK_LOCK_MODE = 0o600
NEXT_SUBJECT_FILE = "next-subject"
NEXT_SUBJECT_MODE = 0o600
MAX_SUBJECT_BYTES = 64
OWN_TIMEOUT_SECONDS = 60
ISSUE_TIMEOUT_SECONDS = 120
AGENT = re.compile(r"[a-z0-9][a-z0-9-]{0,31}")
PATTERNS = {
    "owner": re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,38}"),
    "repository": re.compile(r"(?!\.{1,2}$)[A-Za-z0-9._-]{1,100}"),
    "docker_context": re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}"),
}

Run = Callable[..., "subprocess.CompletedProcess[bytes]"]


class TaskError(Exception):
    pass


@dataclass(frozen=True)
class Settings:
    agent: str
    owner: str
    repository: str
    key_root: Path
    task_root: Path
    compose_file: Path
    docker: Path
    docker_context: str

    def __post_init__(self) -> None:
        if not AGENT.fullmatch(self.agent):
            raise TaskError("the agent name must be 1 to 32 of a-z, 0-9 and -, starting with a letter or digit")
        for name, pattern in PATTERNS.items():
            if not pattern.fullmatch(getattr(self, name)):
                raise TaskError(f"{name} has characters or a length that are not allowed")
        paths = {name: getattr(self, name) for name in ("key_root", "task_root", "compose_file", "docker")}
        if not all(path.is_absolute() for path in paths.values()):
            raise TaskError(f"{', '.join(paths)} must be absolute paths")

    @property
    def key_dir(self) -> Path:
        return self.key_root / self.agent

    @property
    def task_dir(self) -> Path:
        return self.task_root / self.agent

    @property
    def task_file(self) -> Path:
        return self.task_dir / TASK_FILE_NAME


def scope(settings: Settings) -> dict[str, object]:
    resource = f"github/repos/{settings.owner}/{settings.repository}/*"
    return {"permissions": [{"tools": list(TOOLS), "resources": [resource], "max_cost_per_call": 1}]}


def issuer_command(settings: Settings, *arguments: str) -> list[str]:
    return [
        str(settings.docker),
        "--context",
        settings.docker_context,
        "compose",
        "--file",
        str(settings.compose_file),
        "--profile",
        "operator",
        "run",
        "--rm",
        "--no-deps",
        "-T",
        *arguments,
    ]


def check_root(path: Path, name: str) -> None:
    try:
        status = os.stat(path, follow_symlinks=False)
    except OSError as error:
        raise TaskError(f"{name} {path} cannot be read: {error.strerror}") from None
    if not stat.S_ISDIR(status.st_mode) or status.st_uid != os.geteuid() or status.st_mode & 0o022:
        raise TaskError(f"{name} {path} must be a directory owned by this user and not group or other writable")


def make_directory(path: Path, mode: int) -> None:
    try:
        os.mkdir(path, mode)
    except FileExistsError:
        return
    except OSError as error:
        raise TaskError(f"{path} cannot be created: {error.strerror}") from None
    os.chmod(path, mode)


def read_task(settings: Settings) -> TaskFile | None:
    try:
        descriptor = os.open(settings.task_file, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    except FileNotFoundError:
        return None
    except OSError as error:
        raise TaskError(f"{settings.task_file} cannot be opened: {error.strerror}") from None
    try:
        if not stat.S_ISREG(os.fstat(descriptor).st_mode):
            raise TaskError(f"{settings.task_file} is not a regular file")
        raw = os.read(descriptor, MAX_TASK_FILE_BYTES + 1)
    finally:
        os.close(descriptor)
    try:
        return TaskFile.decode(raw)
    except TaskFileError as error:
        raise TaskError(f"{settings.task_file} is not a task file ({error})") from None


def check_roots_apart(settings: Settings) -> None:
    key_root, task_root = settings.key_root.resolve(), settings.task_root.resolve()
    if key_root.is_relative_to(task_root) or task_root.is_relative_to(key_root):
        raise TaskError("the key root and the task root must not be the same directory or inside one another")


def check_task_dir(settings: Settings) -> None:
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    try:
        descriptor = os.open(settings.task_dir, flags)
    except OSError as error:
        raise TaskError(f"the task directory {settings.task_dir} cannot be opened: {error.strerror}") from None
    try:
        status = os.fstat(descriptor)
    finally:
        os.close(descriptor)
    if status.st_uid not in (os.geteuid(), ISSUER_UID) or status.st_mode & 0o022:
        raise TaskError(
            f"the task directory {settings.task_dir} must be owned by this user or uid {ISSUER_UID} "
            "and not group or other writable"
        )


def read_next_subject(dir_fd: int) -> str | None:
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
    try:
        descriptor = os.open(NEXT_SUBJECT_FILE, flags, dir_fd=dir_fd)
    except FileNotFoundError:
        return None
    try:
        if not stat.S_ISREG(os.fstat(descriptor).st_mode):
            return None
        subject = os.read(descriptor, MAX_SUBJECT_BYTES + 1).decode("ascii", "replace").strip()
    finally:
        os.close(descriptor)
    if not is_valid_public_key(subject) or not _exists(dir_fd, subject + KEY_SUFFIX):
        return None
    return subject


def write_next_subject(dir_fd: int, subject: str) -> None:
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW | os.O_CLOEXEC
    descriptor = os.open(NEXT_SUBJECT_FILE, flags, NEXT_SUBJECT_MODE, dir_fd=dir_fd)
    try:
        os.write(descriptor, f"{subject}\n".encode())
        os.fsync(descriptor)
    finally:
        os.close(descriptor)
    os.fsync(dir_fd)


def clear_next_subject(dir_fd: int) -> None:
    try:
        os.unlink(NEXT_SUBJECT_FILE, dir_fd=dir_fd)
    except FileNotFoundError:
        return
    os.fsync(dir_fd)


def _exists(dir_fd: int, name: str) -> bool:
    try:
        os.stat(name, dir_fd=dir_fd, follow_symlinks=False)
    except FileNotFoundError:
        return False
    return True


def next_subject(settings: Settings, dir_fd: int, current: TaskFile | None) -> str:
    subject = read_next_subject(dir_fd)
    if subject is not None and (current is None or current.root.subject != subject):
        return subject
    try:
        subject = generate_agent_key(settings.key_dir)
    except AgentKeyError as error:
        raise TaskError(str(error)) from None
    write_next_subject(dir_fd, subject)
    return subject


def own_task_dir(settings: Settings, environment: dict[str, str], run: Run) -> None:
    owner = f"{ISSUER_UID}:{ISSUER_UID}"
    command = issuer_command(
        settings, "--user", "0:0", "--cap-add", "CHOWN", "--entrypoint", "chown", "task-issuer", owner, "/out"
    )
    result = _run(run, command, environment, OWN_TIMEOUT_SECONDS, "giving the task directory to the issuer")
    if result.returncode != 0:
        raise TaskError(f"the task directory could not be given to uid {ISSUER_UID} (exit {result.returncode})")


def issue_task(settings: Settings, subject: str, environment: dict[str, str], run: Run) -> None:
    command = issuer_command(
        settings,
        "task-issuer",
        "--purpose",
        f"github-read-{settings.agent}",
        "--scope",
        json.dumps(scope(settings)),
        "--budget",
        str(BUDGET),
        "--ttl",
        str(TTL_SECONDS),
        f"--subject={subject}",
    )
    result = _run(run, command, environment, ISSUE_TIMEOUT_SECONDS, "task issue")
    if result.returncode != 0:
        raise TaskError(
            f"task issue failed (exit {result.returncode}); run this command again to retry with the same key"
        )


def _run(
    run: Run, command: Sequence[str], environment: dict[str, str], timeout: int, name: str
) -> subprocess.CompletedProcess[bytes]:
    try:
        return run(
            command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, env=environment, timeout=timeout, check=False
        )
    except subprocess.TimeoutExpired:
        raise TaskError(
            f"{name} did not finish in {timeout} s; whether it took effect is unknown, run this command again"
        ) from None
    except OSError as error:
        raise TaskError(f"{name} could not start: {error.strerror}") from None


def take_lock(settings: Settings) -> int:
    try:
        dir_fd = open_key_dir(settings.key_dir)
    except AgentKeyError as error:
        raise TaskError(str(error)) from None
    try:
        fcntl.flock(dir_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        os.close(dir_fd)
        raise TaskError(f"another task issue is running for the agent {settings.agent}") from None
    return dir_fd


def take_task_lock(settings: Settings) -> int:
    path = settings.task_root / f"{settings.agent}{TASK_LOCK_SUFFIX}"
    flags = os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC
    try:
        descriptor = os.open(path, flags, TASK_LOCK_MODE)
    except OSError as error:
        raise TaskError(f"the lock file {path} cannot be opened: {error.strerror}") from None
    try:
        fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        os.close(descriptor)
        raise TaskError(f"another task issue is running for the agent {settings.agent}") from None
    return descriptor


def issue(
    settings: Settings, replace: bool, clock: Callable[[], float], environment: dict[str, str], run: Run
) -> TaskFile:
    check_root(settings.key_root, "key root")
    check_root(settings.task_root, "task root")
    check_roots_apart(settings)
    make_directory(settings.key_dir, KEY_DIR_MODE)
    make_directory(settings.task_dir, TASK_DIR_MODE)
    check_task_dir(settings)
    task_lock = take_task_lock(settings)
    try:
        dir_fd = take_lock(settings)
    except TaskError:
        os.close(task_lock)
        raise
    try:
        current = read_task(settings)
        if current is not None and current.root.expires_at > clock() and not replace:
            if read_next_subject(dir_fd) == current.root.subject:
                clear_next_subject(dir_fd)
                return current
            raise TaskError(
                f"the agent {settings.agent} has a live task until {_timestamp(current.root.expires_at)}: "
                f"{current.root.task_id}; revoke it and pass --replace to issue another"
            )
        subject = next_subject(settings, dir_fd, current)
        environment = {**environment, "BAILIFF_TASK_DIR": str(settings.task_dir)}
        own_task_dir(settings, environment, run)
        issue_task(settings, subject, environment, run)
        issued = read_task(settings)
        if issued is None or issued.root.subject != subject:
            raise TaskError(
                f"task issue reported success but {settings.task_file} does not hold a task for the new key"
            )
        clear_next_subject(dir_fd)
        return issued
    except OSError as error:
        raise TaskError(f"the key directory {settings.key_dir} could not be used: {error.strerror}") from None
    finally:
        os.close(dir_fd)
        os.close(task_lock)


def _timestamp(moment: int) -> str:
    return datetime.datetime.fromtimestamp(moment, datetime.UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="issue one read-only GitHub task to a named agent with a new key")
    parser.add_argument("--agent", required=True, help="1 to 32 of a-z, 0-9 and -")
    parser.add_argument("--owner", required=True, help="the repository's owner, as in upstreams/github.json")
    parser.add_argument("--repository", required=True)
    parser.add_argument("--key-root", type=Path, required=True, help="holds one 0700 key directory per agent")
    parser.add_argument("--task-root", type=Path, required=True, help="holds one task directory per agent")
    parser.add_argument("--compose-file", type=Path, default=Path(__file__).resolve().with_name("compose.yaml"))
    parser.add_argument("--docker", type=Path, required=True, help="absolute path of the docker CLI")
    parser.add_argument("--docker-context", required=True)
    parser.add_argument("--replace", action="store_true", help="issue even while the task of this agent is live")
    args = vars(parser.parse_args(argv))
    replace = args.pop("replace")
    try:
        settings = Settings(**args)
        issued = issue(settings, replace, time.time, dict(os.environ), subprocess.run)
    except TaskError as error:
        print(f"github_task refused: {error}", file=sys.stderr)
        return 1
    print(f"task {issued.root.task_id} for {settings.agent}, expires at {_timestamp(issued.root.expires_at)}")
    print(f"--task-file {settings.task_file} --key-dir {settings.key_dir}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
