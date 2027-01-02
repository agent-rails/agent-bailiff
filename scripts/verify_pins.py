import argparse
import ast
import codecs
import json
import os
import queue
import random
import re
import signal
import subprocess
import sys
import tempfile
import threading
import time
import warnings
from collections import Counter
from collections.abc import Callable, Collection, Iterable, Iterator, Mapping
from contextlib import contextmanager, suppress
from dataclasses import dataclass
from functools import partial
from pathlib import Path
from typing import IO, Any

ROOT = Path(__file__).resolve().parent.parent
TIMEOUT_SECONDS = 60
ATTEMPTS = 3
WORKERS = 8
LOOKUP_DEADLINE_SECONDS = 480
JITTER = random.random
NO_PULL = ("build", "never")
CHILD_ENVIRONMENT = ("PATH", "HOME")
DOCKER_ENVIRONMENT = ("DOCKER_CONFIG", "DOCKER_HOST", "DOCKER_CONTEXT", "DOCKER_CERT_PATH", "DOCKER_TLS_VERIFY")
STATUS = r"(?:429|5\d\d)"
GITHUB_LIMIT = r"^gh: .*(?:(?i:rate limit).*\(HTTP 403\)|\(HTTP 429\))$"
GITHUB_STATUS = re.compile(r"HTTP/\S+ (\d{3})")
TRANSIENT = re.compile(
    rf"^(?:gh: )?HTTP {STATUS}\b|\(HTTP {STATUS}\)$|unexpected (?:status from [A-Z]+ request to|[A-Z]+ status code)"
    rf" \S+: {STATUS} [A-Z]|{GITHUB_LIMIT}|(?:^|\s)(?i:toomanyrequests): ",
    re.MULTILINE,
)
SECONDARY_WAIT_SECONDS = 60
STDERR_LIMIT = 500
GITLINK_MODE = "160000"
SYMLINK_MODE = "120000"
MAX_BLOB_BYTES = 1_048_576
MAX_PATH_BYTES = 4096
GREP_RECORD_BYTES = MAX_PATH_BYTES + 1 + MAX_BLOB_BYTES + 1
PATH_RECORD_BYTES = MAX_PATH_BYTES + 128
READ_BYTES = 65_536
IMAGE_PATHS = (".", ":(exclude)tests")
WIDE_CODECS = ("utf-16-le", "utf-16-be", "utf-32-le", "utf-32-be")
WIDE_BOMS = (codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE, codecs.BOM_UTF32_LE, codecs.BOM_UTF32_BE)
WIDE_DIGESTS = tuple("@sha256:".encode(codec) for codec in WIDE_CODECS)
WIDE_DIGEST_OVERLAP = max(len(digest) for digest in WIDE_DIGESTS) - 1
ASCII_TEXT = re.compile(r"[\t\n\r\x20-\x7e]+")
WIDE_SAMPLE_BYTES = 32
WIDE_TEXT = "is UTF-16 or UTF-32 text, which git grep cannot search for pins"
GITATTRIBUTES = "is a .gitattributes file, which can make the checkout differ from the commit the pins are read from"
SYMLINK = "is a symbolic link, and the pins in the file it points to may not be checked"
OVERRIDE_NAMES = frozenset(
    f"{stem}.override.{suffix}" for stem in ("compose", "docker-compose") for suffix in ("yaml", "yml")
)
OVERRIDE = "is a compose override file, which docker compose merges into its base file without this check"
DOTENV = "is a .env file, whose COMPOSE_* keys can point docker compose at files this check never resolves"
GITHUB_HOST = "github.com"
GITHUB_TOKENS = ("GH_TOKEN", "GITHUB_TOKEN")
GITHUB_CREDENTIALS: dict[str, str] = {}
HEREDOC = re.compile(r"\d*<<-?[^<]+")
UNREADABLE_SPACE = re.compile(r"[^\S \t\r\n]|\r(?!\n)|\ufeff")
UNREADABLE_DOCKERFILE = "has a byte order mark, a lone carriage return or a space character other than space and tab"
PROBLEM_PREFIX = "pin check: "
FIRST_LINE = "cannot check a Dockerfile whose first line starts with #!, // or {"
SPLIT_WORD = "cannot check a word split across lines"
DOUBLE_BACKSLASH = "cannot check a line that ends in two backslashes"
UNREADABLE_OPTION = "cannot check an option with a quote, a backslash or a variable in its name or mount key"
LOCAL_ADD = re.compile(r"[\w./*-]+")
ADD_OPTION = re.compile(r"--[a-z-]+(?:=[\w:./*-]+)?")
ADD_CHECKSUM = re.compile(r"sha256:[0-9a-f]{64}")
UNCHECKED_ADD = "ADD needs a literal sha256 --checksum unless every argument is a plain local path"
TAG_DEPTH = 5
DIGEST_SHAPES = {"image": re.compile(r"[0-9a-f]{64}"), "action": re.compile(r"[0-9a-f]{40}")}
DIGEST = re.compile(r"@sha256:[0-9a-f]{64}")
NAME = r"[a-z0-9][\w.-]*(?:/[\w.-]+)*"
TAG = r"\w[\w.-]*"
IMAGE = re.compile(rf"(?<![\w./:@-])({NAME}):({TAG})@sha256:([0-9a-f]{{64}})")
PINNED_FULL = re.compile(rf"{NAME}:{TAG}@sha256:[0-9a-f]{{64}}")
PINNED = re.compile(rf"{NAME}:{TAG}@sha256:[0-9a-f]{{64}}")
PINNED_IMAGE_LINE = re.compile(rf"\s*(?:- )?image: {PINNED.pattern}")
LITERAL_IMAGE_LINE = re.compile(rf" +image: (?P<quote>[\"']?)(?P<image>{NAME}:{TAG})(?P=quote)(?: +#.*)?")
NOT_COMPOSE = (".trivyignore.yaml",)
GITHUB_FILES = ".github/"
ACTION_FILES = ("action.yml", "action.yaml")
LOCAL_ACTION = "composite actions are not checked, so the repository must not hold an action file"
SERVICES_KEY = re.compile(r"""\bservices["']?\s*:""")
NOT_COMPOSE_SERVICES = "a file that is not a compose file must not have a services key"
INTERPOLATED = "cannot check a build input that compose interpolates"
CACHE_FROM = "build cache_from imports layers this check does not pin"
MODELS = "compose models pull artifacts this check does not pin"
PROVIDER = "a service provider runs a tool this check does not pin"
SBOM = "build sbom may only be true or false, since a generator image is not pinned"
UNDER_TESTS = "Dockerfile is under tests/, where pins are not checked"
SYNTAX_ARG = re.compile("BUILDKIT_SYNTAX", re.IGNORECASE)
PINNED_SYNTAX_ARG = re.compile(rf"\s*(?:BUILDKIT_SYNTAX: |- BUILDKIT_SYNTAX=){PINNED.pattern}")
COMPOSE_LINK = re.compile(r"""\b(?:include|extends)["']?\s*:""")
INCLUDE = re.compile(r"include:(?: +#.*)?")
INCLUDE_ITEM = re.compile(r"(?P<indent> *)- (?P<target>\S+)(?: +#.*)?")
EXTENDS = re.compile(r"(?P<indent> *)extends:(?: +#.*)?")
EXTENDS_SERVICE = re.compile(r" *extends: [\w.-]+(?: +#.*)?")
EXTENDS_ITEM = re.compile(r"(?P<indent> *)(?:file: (?P<target>\S+)|service: [\w.-]+)(?: +#.*)?")
LINK_TARGET = re.compile(r"[\w.][\w./-]*")
ESCAPED_KEY = re.compile(r'"[^"]*\\[^"]*"\s*:')
UNREADABLE_LINK = "cannot check an include or extends written this way"
OUTSIDE_LINK = "include or extends must name a tracked YAML file in the repository by relative path"
LINK_UNDER_TESTS = "include or extends must not name a file under tests/, where pins are not checked"
NOT_RESOLVED = "not resolved while a YAML file has a key, include or extends this check cannot follow"
IMAGE_KEY = re.compile(r"""\bimage["']?\s*:|"[^"]*\\[^"]*"\s*:""")
JOB_IMAGE_KEY = re.compile(r"""\b(?:container|services)["']?\s*:""")
DIRECTIVE = re.compile(r"\s*#\s*([a-z]+)\s*=\s*(.*?)\s*", re.IGNORECASE)
IMAGE_FLAG = "--image="
FLAG_METHODS = {"add_argument", "startswith", "removeprefix"}
UNPINNED = "image is not one literal name:tag@sha256:<digest>"
USES = re.compile(r"""\buses["']?\s*:|"[^"]*\\[^"]*"\s*:""")
COMMENT = re.compile(r"\s*#.*")
UNREADABLE = re.compile(r"^\s*(?:-\s+)*[?:](?:\s|$)|[{\[,]\s*\?(?:\s|$)|\*[^\s,\[\]{}]+\s*:")
QUOTED = re.compile(r""""(?:[^"\\]|\\.)*"|'[^']*'""")
UNREADABLE_KEY = "cannot check an explicit key, alias key or split flow key"
OWNER = r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?"
REPOSITORY = r"(?!\.\.?@)[A-Za-z0-9_.-]{1,100}"
ACTION = re.compile(rf"\s*(?:- )?uses: ({OWNER}/{REPOSITORY})@([0-9a-f]{{40}}) # (\w[\w.-]*)")


class Cooldowns:
    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.until: dict[str, float] = {}

    def clear(self) -> None:
        with self.lock:
            self.until.clear()

    def hold(self, host: str, delay: float) -> tuple[float, bool]:
        with self.lock:
            target = time.monotonic() + delay
            current = self.until.get(host, 0.0)
            self.until[host] = max(current, target)
            return self.until[host], target >= current

    def wait(self, host: str, deadline: float, command: tuple[str, ...], settled: float = 0.0) -> None:
        while True:
            with self.lock:
                until = self.until.get(host, 0.0)
            pause = until - time.monotonic()
            if until == settled or pause <= 0:
                return
            if until >= deadline:
                raise TimeoutError(
                    f"{' '.join(command)} not started: {host} is rate limited past the {LOOKUP_DEADLINE_SECONDS} s"
                    " lookup deadline"
                )
            time.sleep(pause)
            settled = until


COOLDOWNS = Cooldowns()
Resolver = Callable[[str, str, float], str]
Key = tuple[str, str, str]


@dataclass(frozen=True, order=True)
class Pin:
    kind: str
    name: str
    tag: str
    digest: str

    def __str__(self) -> str:
        if self.kind == "image":
            return f"{self.name}:{self.tag}@sha256:{self.digest}"
        return f"{self.name}@{self.digest} # {self.tag}"


def image_pins(lines: Iterable[str]) -> tuple[set[Pin], list[str]]:
    pins: set[Pin] = set()
    errors = []
    for line in lines:
        found = IMAGE.findall(line)
        if len(found) != len(DIGEST.findall(line)):
            errors.append(f"cannot check a digest without a name:tag: {line.strip()}")
            continue
        pins.update(Pin("image", name, tag, digest) for name, tag, digest in found)
    return pins, errors


def action_pins(lines: Iterable[str]) -> tuple[set[Pin], list[str]]:
    pins: set[Pin] = set()
    errors = []
    for line in lines:
        if COMMENT.fullmatch(line) or not USES.search(line):
            continue
        match = ACTION.fullmatch(line)
        if not match:
            errors.append(f"cannot check a uses: without owner/repo@<sha> # <tag>: {line.strip()}")
            continue
        repository, sha, tag = match.groups()
        pins.add(Pin("action", repository, tag, sha))
    return pins, errors


def mount_fields(option: str) -> list[tuple[str, str]]:
    if not option.startswith("--mount="):
        return []
    fields = (field.partition("=") for field in option.removeprefix("--mount=").split(","))
    return [(key, value) for key, _, value in fields]


def unreadable_option(option: str) -> bool:
    names = [option.partition("=")[0], *(key for key, _ in mount_fields(option))]
    return any(mark in option for mark in "\"'\\") or any("$" in name for name in names)


def stage_references(instruction: str, options: list[str], arguments: list[str]) -> list[str]:
    if instruction == "FROM":
        named = len(arguments) == 3 and arguments[1].upper() == "AS"
        return arguments[:1] if len(arguments) == 1 or named else [""]
    references = [option.removeprefix("--from=") for option in options if option.startswith("--from=")]
    return references + [value for option in options for key, value in mount_fields(option) if key.lower() == "from"]


def directive_errors(path: str, lines: list[str]) -> list[str]:
    errors = []
    for line in lines:
        match = DIRECTIVE.fullmatch(line)
        if match is None:
            break
        key, value = match.groups()
        if key.lower() != "syntax" or not PINNED.fullmatch(value):
            errors.append(f"{path}: {UNPINNED}: {' '.join(line.split())}")
    return errors


def first_line_errors(path: str, lines: list[str]) -> list[str]:
    first = next((stripped for line in lines if (stripped := line.strip())), "")
    return [f"{path}: {FIRST_LINE}: {first}"] if first.startswith(("#!", "//", "{")) else []


def continuation_errors(path: str, lines: list[str]) -> list[str]:
    errors = []
    previous = ""
    for line in lines:
        if COMMENT.fullmatch(line) or (previous and not line.strip()):
            continue
        body = line.rstrip()
        if previous[-2:-1].strip() and line[0].strip():
            errors.append(f"{path}: {SPLIT_WORD}: {body}")
        if body.endswith("\\\\"):
            errors.append(f"{path}: {DOUBLE_BACKSLASH}: {body}")
        previous = body if body.endswith("\\") else ""
    return errors


def instructions(lines: list[str]) -> list[str]:
    joined = []
    pending = ""
    for line in lines:
        if COMMENT.fullmatch(line) or (pending and not line.strip()):
            continue
        body = line.rstrip()
        if body.endswith("\\"):
            pending += body[:-1] + " "
            continue
        joined.append(pending + line)
        pending = ""
    return [*joined, pending] if pending else joined


def checked_add(options: list[str], arguments: list[str]) -> bool:
    if not all(ADD_OPTION.fullmatch(option) for option in options):
        return False
    values = dict(option.split("=", 1) for option in options if "=" in option)
    if ADD_CHECKSUM.fullmatch(values.get("--checksum", "")):
        return True
    return all(LOCAL_ADD.fullmatch(argument) for argument in arguments)


def dockerfile_errors(path: str, text: str) -> list[str]:
    stages: set[str] = set()
    count = 0
    lines = text.splitlines()
    errors = first_line_errors(path, lines) + directive_errors(path, lines) + continuation_errors(path, lines)
    if UNREADABLE_SPACE.search(text):
        errors.append(f"{path}: {UNREADABLE_DOCKERFILE}")
    for line in instructions(lines):
        words = line.split()
        while words and words[0].upper() == "ONBUILD":
            words = words[1:]
        if not words:
            continue
        if any(HEREDOC.fullmatch(word) for word in words):
            errors.append(f"{path}: cannot check a heredoc: {' '.join(line.split())}")
            continue
        instruction = words[0].upper()
        options = []
        for word in words[1:]:
            if not word.startswith("--"):
                break
            options.append(word)
        if any(unreadable_option(option) for option in options):
            errors.append(f"{path}: {UNREADABLE_OPTION}: {' '.join(line.split())}")
            continue
        arguments = words[1 + len(options) :]
        references = stage_references(instruction, options, arguments)
        indices = {str(index) for index in range(count - 1)} if instruction == "COPY" else set()
        earlier = stages | indices
        if any(reference.lower() not in earlier and not PINNED.fullmatch(reference) for reference in references):
            errors.append(f"{path}: {UNPINNED}: {' '.join(line.split())}")
        if instruction == "ADD" and not checked_add(options, arguments):
            errors.append(f"{path}: {UNCHECKED_ADD}: {' '.join(line.split())}")
        if instruction == "FROM":
            count += 1
        if instruction == "FROM" and len(arguments) == 3:
            stages.add(arguments[2].lower())
    return errors


def excerpt(stderr: str) -> str:
    text = stderr.strip()
    if len(text) <= STDERR_LIMIT:
        return text
    return f"{text[:STDERR_LIMIT]}... ({len(text) - STDERR_LIMIT} more characters)"


def file_excerpt(file: IO[bytes]) -> str:
    size = file.seek(0, os.SEEK_END)
    file.seek(0)
    text = file.read(STDERR_LIMIT).decode("utf-8", errors="replace").strip()
    if size <= STDERR_LIMIT:
        return text
    return f"{text}... ({size - STDERR_LIMIT} more bytes)"


def remaining(deadline: float) -> float:
    return min(TIMEOUT_SECONDS, deadline - time.monotonic())


def call_timeout(deadline: float) -> float:
    timeout = remaining(deadline)
    if timeout <= 0:
        raise TimeoutError(f"the {LOOKUP_DEADLINE_SECONDS} s deadline passed before this command started")
    return timeout


def child_environment(*names: str) -> dict[str, str]:
    kept = {key: os.environ[key] for key in (*CHILD_ENVIRONMENT, *names) if key in os.environ}
    return {**kept, "LC_ALL": "C"}


def compose_services(root: Path, path: str, deadline: float) -> Mapping[str, Mapping[str, object]]:
    result = subprocess.run(
        [
            "docker",
            "compose",
            "--profile",
            "*",
            "--file",
            path,
            "--env-file",
            os.devnull,
            "config",
            "--format",
            "json",
            "--no-interpolate",
        ],
        cwd=root,
        env=child_environment(*DOCKER_ENVIRONMENT),
        capture_output=True,
        text=True,
        timeout=call_timeout(deadline),
        check=False,
    )
    if result.returncode != 0:
        raise RuntimeError(excerpt(result.stderr) or f"docker compose exited {result.returncode}")
    project = json.loads(result.stdout)
    if "models" in project:
        raise RuntimeError(f"{MODELS}: {', '.join(project['models'])}")
    services = project.get("services")
    if not isinstance(services, dict):
        raise RuntimeError("docker compose config has no services")
    return services


def allowed_image(service: Mapping[str, object]) -> bool:
    image = service.get("image")
    if not isinstance(image, str):
        return False
    return PINNED_FULL.fullmatch(image) is not None or ("build" in service and service.get("pull_policy") in NO_PULL)


def yaml_errors(path: str, text: str) -> list[str]:
    return [
        f"{path}:{number}: {UNREADABLE_KEY}: {line.strip()}"
        for number, line in enumerate(text.splitlines(), 1)
        if not COMMENT.fullmatch(line) and UNREADABLE.search(QUOTED.sub('""', line))
    ]


def link_target_problem(root: Path, path: str, target: str, scanned: Collection[str]) -> str | None:
    if not LINK_TARGET.fullmatch(target):
        return OUTSIDE_LINK
    real_root = root.resolve()
    resolved = ((root / path).parent / target).resolve()
    if not resolved.is_relative_to(real_root) or resolved.relative_to(real_root).as_posix() not in scanned:
        return OUTSIDE_LINK
    if resolved.relative_to(real_root).as_posix().startswith("tests/") and not path.startswith("tests/"):
        return LINK_UNDER_TESTS
    return None


def link_block(lines: list[tuple[int, str]], start: int, head: str) -> list[tuple[int, str]]:
    depth = len(head) - len(head.lstrip())
    block = []
    for number, line in lines[start + 1 :]:
        indent = len(line) - len(line.lstrip())
        if indent <= depth and not (depth == 0 and line.startswith("- ") and INCLUDE.fullmatch(head)):
            break
        block.append((number, line))
    return block


def link_errors(root: Path, path: str, text: str, scanned: Collection[str]) -> list[str]:
    lines = [
        (number, line.rstrip())
        for number, line in enumerate(text.splitlines(), 1)
        if line.strip() and not COMMENT.fullmatch(line)
    ]
    errors = [
        f"{path}:{number}: cannot check an escaped key: {line.strip()}"
        for number, line in lines
        if ESCAPED_KEY.search(line)
    ]
    owned: set[int] = set()
    for index, (number, line) in enumerate(lines):
        if number in owned or not COMPOSE_LINK.search(line) or EXTENDS_SERVICE.fullmatch(line):
            continue
        item = INCLUDE_ITEM if INCLUDE.fullmatch(line) else EXTENDS_ITEM if EXTENDS.fullmatch(line) else None
        block = link_block(lines, index, line) if item else []
        owned.update(entry for entry, _ in block)
        if item is None or not block:
            errors.append(f"{path}:{number}: {UNREADABLE_LINK}: {line.strip()}")
            continue
        first = item.fullmatch(block[0][1])
        for entry, body in block:
            match = item.fullmatch(body)
            if match is None or first is None or match.group("indent") != first.group("indent"):
                errors.append(f"{path}:{entry}: {UNREADABLE_LINK}: {body.strip()}")
                continue
            target = match.group("target")
            if target is not None and (problem := link_target_problem(root, path, target, scanned)):
                errors.append(f"{path}:{entry}: {problem}: {body.strip()}")
    return errors


def interpolated_inputs(build: Mapping[str, object]) -> list[tuple[str, object]]:
    inputs = [(key, value) for key, value in build.items() if key not in ("additional_contexts", "args")]
    additional = build.get("additional_contexts")
    if isinstance(additional, Mapping):
        inputs += [(f"additional_contexts {key}", value) for key, value in additional.items()]
    args = build.get("args")
    if isinstance(args, list):
        inputs += [("args", entry) for entry in args if "$" in str(entry).partition("=")[0]]
    return [(key, value) for key, value in inputs if "$" in str(value)]


def local_directory(root: Path, value: object) -> bool:
    if not isinstance(value, str) or not Path(value).is_absolute():
        return False
    resolved = Path(value).resolve()
    return resolved.is_relative_to(root.resolve()) and resolved.is_dir()


def build_errors(root: Path, path: str, name: str, build: object, seen: set[str], files: Collection[str]) -> list[str]:
    prefix = f"{path}: service {name}"
    if not isinstance(build, Mapping):
        return [f"{prefix}: cannot check a build that is not a mapping: {build}"]
    interpolated = interpolated_inputs(build)
    if interpolated:
        return [f"{prefix}: {INTERPOLATED}: {key}: {value}" for key, value in interpolated]
    context = build.get("context")
    if not local_directory(root, context):
        return [f"{prefix}: build context is not a directory in the repository: {context}"]
    additional = build.get("additional_contexts", {})
    if not isinstance(additional, Mapping):
        return [f"{prefix}: cannot check additional_contexts that are not a mapping: {additional}"]
    errors = [
        f"{prefix}: additional_contexts {key} is not a directory in the repository: {value}"
        for key, value in additional.items()
        if not local_directory(root, value)
    ]
    if build.get("cache_from"):
        errors.append(f"{prefix}: {CACHE_FROM}: {build['cache_from']}")
    if build.get("sbom", "false") not in ("true", "false"):
        errors.append(f"{prefix}: {SBOM}: {build['sbom']}")
    inline = build.get("dockerfile_inline")
    if inline is not None:
        return errors + dockerfile_errors(f"{prefix}: dockerfile_inline", str(inline))
    dockerfile = build.get("dockerfile", "Dockerfile")
    file = (Path(str(context)) / str(dockerfile)).resolve()
    relative = file.relative_to(root.resolve(), walk_up=True).as_posix()
    if relative not in files:
        return [*errors, f"{prefix}: Dockerfile is not a tracked file in the repository: {dockerfile}"]
    if relative.startswith("tests/") and not path.startswith("tests/"):
        return [*errors, f"{prefix}: {UNDER_TESTS}: {relative}"]
    if relative in seen:
        return errors
    seen.add(relative)
    text = readable(root, relative, errors)
    return errors if text is None else errors + dockerfile_errors(f"{path}: {relative}", text)


def volume_errors(prefix: str, volumes: object) -> list[str]:
    if not isinstance(volumes, list):
        return [f"{prefix}: cannot check volumes that are not a list: {volumes}"]
    return [
        f"{prefix}: {UNPINNED}: volume source: {volume.get('source')}"
        for volume in volumes
        if isinstance(volume, Mapping)
        and volume.get("type") == "image"
        and not PINNED_FULL.fullmatch(str(volume.get("source")))
    ]


def compose_errors(
    root: Path,
    path: str,
    text: str,
    services: Callable[[], Mapping[str, Mapping[str, object]]],
    files: Collection[str],
) -> list[str]:
    candidates = [
        (number, line)
        for number, line in enumerate(text.splitlines())
        if not COMMENT.fullmatch(line) and IMAGE_KEY.search(line) and not PINNED_IMAGE_LINE.fullmatch(line)
    ]
    literals = {number: match for number, line in candidates if (match := LITERAL_IMAGE_LINE.fullmatch(line))}
    errors = []
    resolved: Mapping[str, Mapping[str, object]] = {}
    try:
        resolved = services()
    except (RuntimeError, OSError, subprocess.SubprocessError, ValueError) as error:
        errors.append(f"{path}: cannot resolve the compose file: {error}")
    seen: set[str] = set()
    for name, service in resolved.items():
        if "image" in service and not allowed_image(service):
            errors.append(f"{path}: service {name}: {UNPINNED}: image: {service.get('image')}")
        if "build" in service:
            errors += build_errors(root, path, name, service["build"], seen, files)
        if "volumes" in service:
            errors += volume_errors(f"{path}: service {name}", service["volumes"])
        if "models" in service:
            errors.append(f"{path}: service {name}: {MODELS}: {service['models']}")
        if "provider" in service:
            errors.append(f"{path}: service {name}: {PROVIDER}: {service['provider']}")
    images = {service.get("image") for service in resolved.values()}
    errors += [
        f"{path}:{number + 1}: {UNPINNED}: {line.strip()}"
        for number, line in candidates
        if number not in literals or literals[number].group("image") not in images
    ]
    return errors


def syntax_arg_errors(path: str, text: str) -> list[str]:
    return [
        f"{path}:{number}: {UNPINNED}: {line.strip()}"
        for number, line in enumerate(text.splitlines(), 1)
        if not COMMENT.fullmatch(line) and SYNTAX_ARG.search(line) and not PINNED_SYNTAX_ARG.fullmatch(line)
    ]


def not_compose_errors(path: str, text: str) -> list[str]:
    return [
        f"{path}:{number}: {NOT_COMPOSE_SERVICES}: {line.strip()}"
        for number, line in enumerate(text.splitlines(), 1)
        if not COMMENT.fullmatch(line) and SERVICES_KEY.search(line)
    ]


def unresolved() -> Mapping[str, Mapping[str, object]]:
    raise RuntimeError(NOT_RESOLVED)


def not_compose() -> Mapping[str, Mapping[str, object]]:
    return {}


def workflow_errors(path: str, text: str) -> list[str]:
    return [
        f"{path}:{number}: cannot check a job container or service image: {line.strip()}"
        for number, line in enumerate(text.splitlines(), 1)
        if not COMMENT.fullmatch(line) and JOB_IMAGE_KEY.search(line)
    ]


def is_image_key(node: ast.expr | None) -> bool:
    return isinstance(node, ast.Constant) and node.value == "image"


def required_parameters(
    node: ast.FunctionDef | ast.AsyncFunctionDef | ast.Lambda, outer: frozenset[str]
) -> frozenset[str]:
    signature = node.args
    positional = signature.posonlyargs + signature.args
    required = positional[: len(positional) - len(signature.defaults)]
    required += [
        arg for arg, default in zip(signature.kwonlyargs, signature.kw_defaults, strict=True) if default is None
    ]
    declared = [*positional, *signature.kwonlyargs, signature.vararg, signature.kwarg]
    return outer - {arg.arg for arg in declared if arg} | {arg.arg for arg in required}


def image_values(node: ast.AST, parameters: frozenset[str]) -> Iterator[tuple[ast.expr, frozenset[str], str]]:
    if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
        parameters = required_parameters(node, parameters)
    if isinstance(node, ast.Dict):
        yield from (
            (value, parameters, "") for key, value in zip(node.keys, node.values, strict=True) if is_image_key(key)
        )
    if isinstance(node, (ast.Assign, ast.AugAssign, ast.AnnAssign)) and node.value is not None:
        targets = node.targets if isinstance(node, ast.Assign) else [node.target]
        if any(isinstance(target, ast.Subscript) and is_image_key(target.slice) for target in targets):
            yield node.value, parameters, ""
    if isinstance(node, ast.Call):
        method = node.func.attr if isinstance(node.func, ast.Attribute) else None
        if (isinstance(node.func, ast.Name) and node.func.id == "dict") or method == "update":
            yield from ((keyword.value, parameters, "") for keyword in node.keywords if keyword.arg == "image")
        if method == "setdefault" and len(node.args) == 2 and is_image_key(node.args[0]):
            yield node.args[1], parameters, ""
    if isinstance(node, ast.Constant) and isinstance(node.value, str) and node.value.startswith("--image"):
        yield node, parameters, IMAGE_FLAG
    flag_method = isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr in FLAG_METHODS
    names = node.args if flag_method and isinstance(node, ast.Call) else []
    for child in ast.iter_child_nodes(node):
        if child not in names:
            yield from image_values(child, parameters)


def one_literal(node: ast.expr | None, text: str, prefix: str) -> bool:
    if not isinstance(node, ast.Constant) or not isinstance(node.value, str) or not node.value.startswith(prefix):
        return False
    single = ast.get_source_segment(text, node) in (f'"{node.value}"', f"'{node.value}'")
    return single and PINNED.fullmatch(node.value.removeprefix(prefix)) is not None


def python_errors(path: str, text: str) -> list[str]:
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            tree = ast.parse(text, path)
    except SyntaxError as error:
        place = f"{path}:{error.lineno}" if error.lineno else path
        return [f"{place}: cannot parse the file: {error.msg}"]
    stores = Counter(
        node.id for node in ast.walk(tree) if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Store)
    )
    constants = {
        statement.targets[0].id: statement.value
        for statement in tree.body
        if isinstance(statement, ast.Assign)
        and len(statement.targets) == 1
        and isinstance(statement.targets[0], ast.Name)
    }
    errors = []
    for value, parameters, prefix in image_values(tree, frozenset()):
        if isinstance(value, ast.Name) and value.id in parameters and stores[value.id] == 0:
            continue
        literal = constants.get(value.id) if isinstance(value, ast.Name) and stores[value.id] == 1 else value
        if not one_literal(literal, text, prefix):
            errors.append(f"{path}:{value.lineno}: {UNPINNED}: {ast.unparse(value)}")
    return errors


def kill_group(process: subprocess.Popen[bytes]) -> None:
    with suppress(PermissionError):
        os.killpg(process.pid, signal.SIGKILL)


@contextmanager
def git_output(root: Path, *arguments: str, deadline: float, accepted: Collection[int] = (0,)) -> Iterator[IO[bytes]]:
    command = ["git", *arguments]
    timeout = call_timeout(deadline)
    expired = threading.Event()
    with (
        tempfile.TemporaryFile() as stderr,
        subprocess.Popen(
            command,
            cwd=root,
            env=child_environment(),
            stdout=subprocess.PIPE,
            stderr=stderr,
            start_new_session=True,
        ) as process,
    ):
        if process.stdout is None:
            raise subprocess.SubprocessError(f"git {arguments[0]} started without a pipe")

        def expire() -> None:
            expired.set()
            kill_group(process)

        timer = threading.Timer(timeout, expire)
        timer.start()
        try:
            yield process.stdout
            os.waitid(os.P_PID, process.pid, os.WEXITED | os.WNOWAIT)
        except subprocess.SubprocessError as error:
            if expired.is_set():
                raise subprocess.TimeoutExpired(command, timeout) from error
            raise
        finally:
            timer.cancel()
            timer.join()
            kill_group(process)
        returncode = process.wait()
        if expired.is_set():
            raise subprocess.TimeoutExpired(command, timeout)
        if returncode not in accepted:
            raise subprocess.SubprocessError(f"git {arguments[0]} failed: {file_excerpt(stderr)}")


def path_records(root: Path, *arguments: str, deadline: float) -> Iterator[bytes]:
    with git_output(root, *arguments, deadline=deadline) as stdout:
        pending = b""
        while chunk := stdout.read(READ_BYTES):
            *records, pending = (pending + chunk).split(b"\0")
            if any(len(record) > PATH_RECORD_BYTES for record in (*records, pending)):
                raise subprocess.SubprocessError(
                    f"git {arguments[0]} printed a record over the {PATH_RECORD_BYTES} byte limit"
                )
            yield from records
        if pending:
            raise subprocess.SubprocessError(f"git {arguments[0]} stopped inside a record")


def tracked(root: Path, *paths: str, deadline: float) -> list[str]:
    return [record.decode() for record in path_records(root, "ls-files", "-z", "--", *paths, deadline=deadline)]


def readable(root: Path, path: str, errors: list[str]) -> str | None:
    real = (root / path).resolve()
    if not real.is_relative_to(root.resolve()):
        errors.append(f"{path}: is a link to a file outside the repository")
        return None
    if not real.is_file():
        errors.append(f"{path}: is not a regular file")
        return None
    with real.open("rb") as file:
        content = file.read(MAX_BLOB_BYTES + 1)
    if len(content) > MAX_BLOB_BYTES:
        errors.append(f"{path}: is over the {MAX_BLOB_BYTES} byte limit for a file with pins")
        return None
    try:
        return content.decode("utf-8")
    except UnicodeDecodeError as error:
        errors.append(f"{path}: is not valid UTF-8 in the checkout: {error.reason} at byte {error.start}")
        return None


def checked_as_text(path: str) -> bool:
    lowered = path.lower()
    return (
        "dockerfile" in lowered
        or "containerfile" in lowered
        or lowered.endswith((".py", ".yml", ".yaml"))
        or path.startswith(".github/workflows/")
    )


@dataclass(frozen=True)
class Blob:
    head: bytes
    wide_digest: bool


def has_wide_digest(content: bytes) -> bool:
    return any(digest in content for digest in WIDE_DIGESTS)


def blob_head(stdout: IO[bytes], sha: str) -> Blob:
    header = stdout.readline()
    fields = header.split()
    if len(fields) != 3 or fields[1] != b"blob":
        raise subprocess.SubprocessError(f"git cat-file --batch answered {header!r} for {sha}")
    size = int(fields[2])
    head = stdout.read(min(size, MAX_BLOB_BYTES))
    wide_digest = has_wide_digest(head)
    tail = head[-WIDE_DIGEST_OVERLAP:]
    left = size - len(head)
    while left > 0 and (chunk := stdout.read(min(left, MAX_BLOB_BYTES))):
        left -= len(chunk)
        window = tail + chunk
        wide_digest = wide_digest or has_wide_digest(window)
        tail = window[-WIDE_DIGEST_OVERLAP:]
    if left > 0 or stdout.read(1) != b"\n":
        raise subprocess.SubprocessError(f"git cat-file --batch stopped inside {sha}")
    return Blob(head, wide_digest)


def blob_contents(root: Path, shas: Iterable[str], deadline: float) -> Iterator[tuple[str, Blob]]:
    command = ["git", "cat-file", "--batch"]
    timeout = call_timeout(deadline)
    expired = threading.Event()
    try:
        with subprocess.Popen(
            command,
            cwd=root,
            env=child_environment(),
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
        ) as process:
            if process.stdin is None or process.stdout is None:
                raise subprocess.SubprocessError("git cat-file --batch started without pipes")

            def expire() -> None:
                expired.set()
                kill_group(process)

            timer = threading.Timer(timeout, expire)
            timer.start()
            try:
                for sha in shas:
                    process.stdin.write(f"{sha}\n".encode())
                    process.stdin.flush()
                    yield sha, blob_head(process.stdout, sha)
                process.stdin.close()
                os.waitid(os.P_PID, process.pid, os.WEXITED | os.WNOWAIT)
            finally:
                timer.cancel()
                timer.join()
                kill_group(process)
            if process.wait() != 0:
                raise subprocess.SubprocessError(f"git cat-file --batch exited {process.returncode}")
    except (BrokenPipeError, subprocess.SubprocessError) as error:
        if expired.is_set():
            raise subprocess.TimeoutExpired(command, timeout) from error
        if isinstance(error, BrokenPipeError):
            raise subprocess.SubprocessError(
                f"git cat-file --batch exited before it read every request: {error}"
            ) from error
        raise


def starts_as_wide_ascii(content: bytes, codec: str) -> bool:
    if len(content) < WIDE_SAMPLE_BYTES:
        return False
    head = content[:WIDE_SAMPLE_BYTES]
    try:
        return ASCII_TEXT.fullmatch(head.decode(codec)) is not None
    except UnicodeDecodeError:
        return False


def wide_text(blob: Blob) -> bool:
    return (
        blob.wide_digest
        or blob.head.startswith(WIDE_BOMS)
        or any(starts_as_wide_ascii(blob.head, codec) for codec in WIDE_CODECS)
    )


def blob_problem(path: str, blob: Blob) -> str | None:
    if not checked_as_text(path):
        return WIDE_TEXT if wide_text(blob) else None
    content = blob.head
    try:
        content.decode("utf-8")
    except UnicodeDecodeError:
        return "is not valid UTF-8, so a pin inside it would not be found"
    if b"\0" in content:
        return "has a NUL byte, which a file that can carry pins must not have"
    return None


def image_scope(root: Path, deadline: float) -> set[bytes]:
    empty = subprocess.run(
        ["git", "hash-object", "-t", "tree", os.devnull],
        cwd=root,
        env=child_environment(),
        capture_output=True,
        text=True,
        timeout=call_timeout(deadline),
        check=True,
    ).stdout.strip()
    command = ("diff-tree", "-r", "-z", "--name-only", empty, "HEAD", "--", *IMAGE_PATHS)
    return set(path_records(root, *command, deadline=deadline))


def tree_errors(root: Path, deadline: float) -> list[str]:
    scope = image_scope(root, deadline)
    errors = []
    blobs: dict[str, list[str]] = {}
    for entry in path_records(root, "ls-tree", "-r", "-l", "-z", "HEAD", deadline=deadline):
        meta, _, raw = entry.partition(b"\t")
        mode, _, sha, size = meta.decode().split()
        path = raw.decode("utf-8", errors="replace")
        if mode == GITLINK_MODE:
            errors.append(f"{path}: is a submodule, and the pins inside it are not checked")
            continue
        name = path.rpartition("/")[2].casefold()
        if name == ".gitattributes":
            errors.append(f"{path}: {GITATTRIBUTES}")
            continue
        if name in OVERRIDE_NAMES:
            errors.append(f"{path}: {OVERRIDE}")
            continue
        if name in ACTION_FILES:
            errors.append(f"{path}: {LOCAL_ACTION}")
            continue
        if name == ".env":
            errors.append(f"{path}: {DOTENV}")
            continue
        if raw not in scope:
            continue
        if mode == SYMLINK_MODE:
            errors.append(f"{path}: {SYMLINK}")
            continue
        if checked_as_text(path) and int(size) > MAX_BLOB_BYTES:
            errors.append(f"{path}: is {size} bytes, over the {MAX_BLOB_BYTES} byte limit for a file with pins")
            continue
        blobs.setdefault(sha, []).append(path)
    for sha, blob in blob_contents(root, blobs, deadline):
        errors += [f"{path}: {problem}" for path in blobs[sha] if (problem := blob_problem(path, blob))]
    return errors


def site_errors(root: Path, deadline: float) -> list[str]:
    errors = tree_errors(root, deadline)
    for path in tracked(root, ":(icase)*dockerfile*", ":(icase)*containerfile*", ":(exclude)tests", deadline=deadline):
        if (text := readable(root, path, errors)) is not None:
            errors += dockerfile_errors(path, text)
    texts = {}
    unreadable: list[str] = []
    for path in tracked(root, ":(icase)*.yml", ":(icase)*.yaml", ":(exclude).github/workflows", deadline=deadline):
        if (text := readable(root, path, unreadable)) is not None:
            texts[path] = text
    linkable = {path for path in texts if not path.startswith(GITHUB_FILES)}
    for path, text in texts.items():
        unreadable += yaml_errors(path, text) + link_errors(root, path, text, linkable)
    errors += unreadable
    files = set(tracked(root, deadline=deadline))
    for path, text in texts.items():
        errors += syntax_arg_errors(path, text)
        resolver: Callable[[], Mapping[str, Mapping[str, object]]] = partial(
            compose_services, root, path, deadline=deadline
        )
        if path in NOT_COMPOSE or path.startswith(GITHUB_FILES):
            errors += not_compose_errors(path, text)
            resolver = not_compose
        if unreadable:
            resolver = unresolved
        errors += compose_errors(root, path, text, resolver, files)
    for path in tracked(root, ".github/workflows", deadline=deadline):
        if (text := readable(root, path, errors)) is not None:
            errors += yaml_errors(path, text) + workflow_errors(path, text)
    checkers = (":(exclude)scripts/verify_pins.py", ":(exclude)examples/live-run/kubectl_guard.py")
    for path in tracked(root, ":(icase)*.py", ":(exclude)tests", *checkers, deadline=deadline):
        if (text := readable(root, path, errors)) is not None:
            errors += python_errors(path, text)
    return errors


def grep(root: Path, revision: str | None, pattern: str, *paths: str, deadline: float) -> Iterator[tuple[str, str]]:
    tree = [revision] if revision else []
    prefix = f"{revision}:" if revision else ""
    command = ("grep", "-a", "-z", "-E", pattern, *tree, "--", *paths)
    with git_output(root, *command, deadline=deadline, accepted=(0, 1)) as stdout:
        while record := stdout.readline(GREP_RECORD_BYTES):
            path, separator, content = record.removesuffix(b"\n").partition(b"\0")
            if len(content) > MAX_BLOB_BYTES or (len(record) == GREP_RECORD_BYTES and not record.endswith(b"\n")):
                raise subprocess.SubprocessError(f"git grep printed a line over the {MAX_BLOB_BYTES} byte limit")
            name = path.decode("utf-8", errors="replace").removeprefix(prefix)
            if not separator:
                raise subprocess.SubprocessError(f"git grep printed a line without its file name: {excerpt(name)}")
            text = content.decode("utf-8", errors="replace")
            yield from ((name, line) for line in text.splitlines())


def occurrences(
    lines: Iterable[tuple[str, str]], read: Callable[[Iterable[str]], tuple[set[Pin], list[str]]]
) -> tuple[Counter[tuple[str, Pin]], list[str]]:
    found: Counter[tuple[str, Pin]] = Counter()
    errors = []
    for path, line in lines:
        pins, line_errors = read([line])
        found.update((path, pin) for pin in pins)
        errors += line_errors
    return found, errors


def pins_at(root: Path, revision: str | None, deadline: float) -> tuple[Counter[tuple[str, Pin]], list[str]]:
    image_lines = grep(root, revision, DIGEST.pattern, *IMAGE_PATHS, deadline=deadline)
    images, image_errors = occurrences(image_lines, image_pins)
    actions, action_errors = occurrences(grep(root, revision, "^", ".github/workflows", deadline=deadline), action_pins)
    return images + actions, image_errors + action_errors


def no_wait(stdout: str, stderr: str, attempt: int) -> float:
    return 0.0


def run(
    *command: str,
    deadline: float,
    host: str,
    wait: Callable[[str, str, int], float] = no_wait,
    env: Mapping[str, str],
) -> str:
    settled = 0.0
    for attempt in range(1, ATTEMPTS + 1):
        COOLDOWNS.wait(host, deadline, command, settled)
        timeout = remaining(deadline)
        if timeout <= 0:
            raise TimeoutError(
                f"{' '.join(command)} not started: the {LOOKUP_DEADLINE_SECONDS} s lookup deadline passed"
            )
        try:
            result = subprocess.run(
                list(command), env=env, capture_output=True, text=True, timeout=timeout, check=False
            )
        except subprocess.TimeoutExpired:
            if attempt == ATTEMPTS or timeout < TIMEOUT_SECONDS:
                raise
            settled = pause(attempt, command, deadline, host, 0.0)
            continue
        if result.returncode == 0:
            return result.stdout
        if attempt == ATTEMPTS or not TRANSIENT.search(result.stderr):
            raise RuntimeError(f"{' '.join(command)} failed: {excerpt(result.stderr)}")
        settled = pause(attempt, command, deadline, host, wait(result.stdout, result.stderr, attempt))
    raise RuntimeError(f"{' '.join(command)} made no attempt")


def pause(attempt: int, command: tuple[str, ...], deadline: float, host: str, requested: float) -> float:
    delay = max(requested, 2 ** (attempt - 1) * (1 + JITTER()))
    if time.monotonic() + delay >= deadline:
        raise TimeoutError(
            f"{' '.join(command)} not retried: the {LOOKUP_DEADLINE_SECONDS} s lookup deadline would pass"
        )
    until, owned = COOLDOWNS.hold(host, delay)
    if not owned:
        return 0.0
    time.sleep(delay)
    return until


def http_headers(stdout: str) -> dict[str, str]:
    lines = stdout.partition("\n\n")[0].splitlines()
    if not lines or not lines[0].startswith("HTTP/"):
        return {}
    return {name.strip().lower(): value.strip() for name, _, value in (line.partition(":") for line in lines[1:])}


def header_seconds(headers: Mapping[str, str], name: str) -> float:
    value = headers[name]
    if not value.isdecimal():
        raise ValueError(f"cannot read the {name} header: {value!r}")
    return float(value)


def secondary_limit(stdout: str) -> bool:
    status = GITHUB_STATUS.match(stdout)
    if status is None:
        return False
    body = stdout.partition("\n\n")[2].lower()
    return status.group(1) == "429" or (status.group(1) == "403" and "rate limit" in body)


def github_wait(stdout: str, stderr: str, attempt: int) -> float:
    headers = http_headers(stdout)
    if "retry-after" in headers:
        return header_seconds(headers, "retry-after")
    if headers.get("x-ratelimit-remaining") == "0":
        return header_seconds(headers, "x-ratelimit-reset") - time.time()
    if secondary_limit(stdout):
        return float(SECONDARY_WAIT_SECONDS * 2 ** (attempt - 1))
    return 0.0


def github_api(path: str, deadline: float) -> Any:
    stdout = run(
        "gh",
        "api",
        "--include",
        path,
        deadline=deadline,
        host=GITHUB_HOST,
        wait=github_wait,
        env={**child_environment(), **GITHUB_CREDENTIALS},
    )
    status, separator, body = stdout.partition("\n\n")
    if not status.startswith("HTTP/") or not separator:
        raise ValueError(f"gh api {path} answered without an HTTP status line")
    return json.loads(body)


def registry_host(name: str) -> str:
    first, separator, _ = name.partition("/")
    return first if separator and ("." in first or ":" in first or first == "localhost") else "docker.io"


def image_digest(name: str, tag: str, deadline: float) -> str:
    manifest = json.loads(
        run(
            "docker",
            "buildx",
            "imagetools",
            "inspect",
            "--format",
            "{{json .Manifest}}",
            f"{name}:{tag}",
            deadline=deadline,
            host=registry_host(name),
            env=child_environment(*DOCKER_ENVIRONMENT),
        )
    )
    digest: str = manifest["digest"]
    return digest.removeprefix("sha256:")


def tag_commit(repository: str, tag: str, deadline: float) -> str:
    target = github_api(f"repos/{repository}/git/ref/tags/{tag}", deadline)["object"]
    depth = 0
    while target["type"] == "tag":
        if depth == TAG_DEPTH:
            raise ValueError(f"{repository} {tag} nests more than {TAG_DEPTH} annotated tags")
        target = github_api(f"repos/{repository}/git/tags/{target['sha']}", deadline)["object"]
        depth += 1
    if target["type"] != "commit":
        raise ValueError(f"{repository} {tag} points to a {target['type']}, not a commit")
    sha: str = target["sha"]
    return sha


RESOLVERS: Mapping[str, Resolver] = {"image": image_digest, "action": tag_commit}


def lookup(resolvers: Mapping[str, Resolver], key: Key, deadline: float) -> str | Exception:
    kind, name, tag = key
    if remaining(deadline) <= 0:
        return TimeoutError(f"the {LOOKUP_DEADLINE_SECONDS} s lookup deadline passed before this lookup started")
    try:
        answer = resolvers[kind](name, tag, deadline)
        if remaining(deadline) <= 0:
            raise TimeoutError(f"the answer arrived after the {LOOKUP_DEADLINE_SECONDS} s lookup deadline")
        if not (isinstance(answer, str) and DIGEST_SHAPES[kind].fullmatch(answer)):
            raise ValueError(f"upstream answered {answer!r}, not a {kind} digest")
        return answer
    except (
        subprocess.SubprocessError,
        OSError,
        RuntimeError,
        ValueError,
        KeyError,
        TypeError,
        AttributeError,
    ) as error:
        return error
    except Exception as error:
        return RuntimeError(f"unexpected {type(error).__name__}: {error}")


def work(
    resolvers: Mapping[str, Resolver],
    pending: queue.SimpleQueue[Key],
    answers: queue.SimpleQueue[tuple[Key, str | Exception]],
    deadline: float,
) -> None:
    while True:
        try:
            key = pending.get_nowait()
        except queue.Empty:
            return
        answers.put((key, lookup(resolvers, key, deadline)))


def resolve_all(resolvers: Mapping[str, Resolver], keys: list[Key], deadline: float) -> dict[Key, str | Exception]:
    pending: queue.SimpleQueue[Key] = queue.SimpleQueue()
    for key in keys:
        pending.put(key)
    answers: queue.SimpleQueue[tuple[Key, str | Exception]] = queue.SimpleQueue()
    for _ in range(min(WORKERS, len(keys))):
        threading.Thread(target=work, args=(resolvers, pending, answers, deadline), daemon=True).start()
    found: dict[Key, str | Exception] = {}
    while len(found) < len(keys):
        try:
            key, answer = answers.get(timeout=max(0.0, deadline - time.monotonic()))
        except queue.Empty:
            break
        found[key] = answer
    return {
        key: found[key]
        if key in found
        else TimeoutError(f"no answer within the {LOOKUP_DEADLINE_SECONDS} s lookup deadline")
        for key in keys
    }


def mismatches(pins: Iterable[Pin], resolvers: Mapping[str, Resolver], deadline: float) -> list[str]:
    problems = []
    ordered = sorted(pins)
    keys = sorted({(pin.kind, pin.name, pin.tag) for pin in ordered})
    lookups = resolve_all(resolvers, keys, deadline)
    for pin in ordered:
        upstream = lookups[pin.kind, pin.name, pin.tag]
        if isinstance(upstream, Exception):
            problems.append(f"{pin}: cannot resolve {pin.tag}: {upstream}")
            continue
        if upstream == pin.digest:
            print(f"ok {pin}")
            continue
        resolved = f"sha256:{upstream}" if pin.kind == "image" else upstream
        problems.append(f"{pin}: {pin.tag} resolves to {resolved}")
    return problems


def verify(root: Path, base: str | None, resolvers: Mapping[str, Resolver]) -> list[str]:
    deadline = time.monotonic() + LOOKUP_DEADLINE_SECONDS
    try:
        found, errors = pins_at(root, "HEAD", deadline)
        errors += site_errors(root, deadline)
        if not found:
            return [*errors, "found no pins"]
        if base:
            found -= pins_at(root, base, deadline)[0]
        return errors + mismatches({pin for _, pin in found}, resolvers, deadline)
    except (subprocess.SubprocessError, TimeoutError) as error:
        return [f"cannot finish the checks: {type(error).__name__}: {error}"]


def printable(text: str) -> str:
    escaped = "".join(char if char.isprintable() else char.encode("unicode_escape").decode() for char in text)
    return escaped.replace("##[", "## [")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Check each pinned digest and action SHA against its named tag.")
    parser.add_argument("--root", type=Path, default=ROOT)
    parser.add_argument("--base", help="check only the pins added or changed since this revision")
    args = parser.parse_args(argv)
    GITHUB_CREDENTIALS.update({name: os.environ.pop(name) for name in GITHUB_TOKENS if name in os.environ})
    problems = verify(args.root, args.base, RESOLVERS)
    for problem in problems:
        print(f"{PROBLEM_PREFIX}{printable(problem)}", file=sys.stderr)
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
