import argparse
import ast
import json
import random
import re
import subprocess
import sys
import time
from collections import Counter
from collections.abc import Callable, Iterable, Iterator, Mapping
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TIMEOUT_SECONDS = 60
ATTEMPTS = 3
WORKERS = 8
LOOKUP_DEADLINE_SECONDS = 480
JITTER = random.random
DEADLINE: float | None = None
NO_PULL = ("build", "never")
STATUS = r"(?:429|5\d\d)"
TRANSIENT = re.compile(
    rf"^(?:gh: )?HTTP {STATUS}\b|\(HTTP {STATUS}\)$|unexpected (?:status from [A-Z]+ request to|[A-Z]+ status code)"
    rf" \S+: {STATUS} [A-Z]",
    re.MULTILINE,
)
HEREDOC = re.compile(r"\d*<<-?[^<]+")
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
COMPOSE_FILE = re.compile(r"^(?:include|services)\s*:", re.MULTILINE)
COMPOSE_LINK = re.compile(r"""\b(?:include|extends)["']?\s*:""")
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

Resolver = Callable[[str, str], str]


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


def stage_references(instruction: str, options: list[str], arguments: list[str]) -> list[str]:
    if instruction == "FROM":
        named = len(arguments) == 3 and arguments[1].upper() == "AS"
        return arguments[:1] if len(arguments) == 1 or named else [""]
    references = [option.removeprefix("--from=") for option in options if option.startswith("--from=")]
    mounts = [option.removeprefix("--mount=").split(",") for option in options if option.startswith("--mount=")]
    return references + [part.removeprefix("from=") for mount in mounts for part in mount if part.startswith("from=")]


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


def dockerfile_errors(path: str, text: str) -> list[str]:
    stages: set[str] = set()
    count = 0
    lines = text.splitlines()
    errors = directive_errors(path, lines)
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
        arguments = words[1 + len(options) :]
        references = stage_references(instruction, options, arguments)
        indices = {str(index) for index in range(count - 1)} if instruction == "COPY" else set()
        earlier = stages | indices
        if any(reference.lower() not in earlier and not PINNED.fullmatch(reference) for reference in references):
            errors.append(f"{path}: {UNPINNED}: {' '.join(line.split())}")
        if instruction == "FROM":
            count += 1
        if instruction == "FROM" and len(arguments) == 3:
            stages.add(arguments[2].lower())
    return errors


def remaining() -> float:
    if DEADLINE is None:
        return TIMEOUT_SECONDS
    return min(TIMEOUT_SECONDS, DEADLINE - time.monotonic())


def call_timeout() -> float:
    timeout = remaining()
    if timeout <= 0:
        raise TimeoutError(f"the {LOOKUP_DEADLINE_SECONDS} s deadline passed before this command started")
    return timeout


@contextmanager
def budget() -> Iterator[None]:
    global DEADLINE
    if DEADLINE is not None:
        yield
        return
    DEADLINE = time.monotonic() + LOOKUP_DEADLINE_SECONDS
    try:
        yield
    finally:
        DEADLINE = None


def compose_services(root: Path, path: str) -> Mapping[str, Mapping[str, object]]:
    result = subprocess.run(
        ["docker", "compose", "--profile", "*", "--file", path, "config", "--format", "json", "--no-interpolate"],
        cwd=root,
        capture_output=True,
        text=True,
        timeout=call_timeout(),
        check=False,
    )
    if result.returncode != 0:
        raise RuntimeError(result.stderr.strip() or f"docker compose exited {result.returncode}")
    services = json.loads(result.stdout).get("services")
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


def compose_errors(path: str, text: str, services: Callable[[], Mapping[str, Mapping[str, object]]]) -> list[str]:
    lines = text.splitlines()
    candidates = [
        (number, line)
        for number, line in enumerate(lines)
        if not COMMENT.fullmatch(line) and IMAGE_KEY.search(line) and not PINNED_IMAGE_LINE.fullmatch(line)
    ]
    literals = {number: match for number, line in candidates if (match := LITERAL_IMAGE_LINE.fullmatch(line))}
    linked = COMPOSE_FILE.search(text) is not None and any(
        COMPOSE_LINK.search(line) and not COMMENT.fullmatch(line) for line in lines
    )
    errors = []
    resolved: Mapping[str, Mapping[str, object]] = {}
    if literals or linked:
        try:
            resolved = services()
        except (RuntimeError, OSError, subprocess.SubprocessError, ValueError) as error:
            errors.append(f"{path}: cannot resolve the compose file: {error}")
        errors += [
            f"{path}: service {name}: {UNPINNED}: image: {service.get('image')}"
            for name, service in resolved.items()
            if "image" in service and not allowed_image(service)
        ]
    images = {service.get("image") for service in resolved.values()}
    errors += [
        f"{path}:{number + 1}: {UNPINNED}: {line.strip()}"
        for number, line in candidates
        if number not in literals or literals[number].group("image") not in images
    ]
    return errors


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
    tree = ast.parse(text, path)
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


def tracked(root: Path, *paths: str) -> list[str]:
    result = subprocess.run(
        ["git", "ls-files", "-z", "--", *paths],
        cwd=root,
        capture_output=True,
        text=True,
        timeout=call_timeout(),
        check=True,
    )
    return [path for path in result.stdout.split("\0") if path]


def site_errors(root: Path) -> list[str]:
    errors = []
    for path in tracked(root, ":(icase)*dockerfile*", ":(icase)*containerfile*", ":(exclude)tests"):
        errors += dockerfile_errors(path, (root / path).read_text())
    for path in tracked(root, "*.yml", "*.yaml", ":(exclude)tests", ":(exclude).github"):
        errors += yaml_errors(path, (root / path).read_text())
        errors += compose_errors(path, (root / path).read_text(), lambda path=path: compose_services(root, path))
    for path in tracked(root, ".github/workflows"):
        errors += yaml_errors(path, (root / path).read_text())
        errors += workflow_errors(path, (root / path).read_text())
    checkers = (":(exclude)scripts/verify_pins.py", ":(exclude)examples/live-run/kubectl_guard.py")
    for path in tracked(root, "*.py", ":(exclude)tests", *checkers):
        errors += python_errors(path, (root / path).read_text())
    return errors


def grep(root: Path, revision: str | None, pattern: str, *paths: str) -> list[str]:
    tree = [revision] if revision else []
    result = subprocess.run(
        ["git", "grep", "-I", "-h", "-E", pattern, *tree, "--", *paths],
        cwd=root,
        capture_output=True,
        text=True,
        timeout=call_timeout(),
        check=False,
    )
    if result.returncode not in (0, 1):
        raise RuntimeError(f"git grep failed: {result.stderr.strip()}")
    return result.stdout.splitlines()


def pins_at(root: Path, revision: str | None = None) -> tuple[set[Pin], list[str]]:
    images, image_errors = image_pins(grep(root, revision, DIGEST.pattern, ".", ":(exclude)tests"))
    actions, action_errors = action_pins(grep(root, revision, "^", ".github/workflows"))
    return images | actions, image_errors + action_errors


def run(*command: str) -> str:
    for attempt in range(1, ATTEMPTS + 1):
        timeout = remaining()
        if timeout <= 0:
            raise TimeoutError(
                f"{' '.join(command)} not started: the {LOOKUP_DEADLINE_SECONDS} s lookup deadline passed"
            )
        try:
            result = subprocess.run(list(command), capture_output=True, text=True, timeout=timeout, check=False)
        except subprocess.TimeoutExpired:
            if attempt == ATTEMPTS or timeout < TIMEOUT_SECONDS:
                raise
            pause(attempt, command)
            continue
        if result.returncode == 0:
            return result.stdout
        if attempt == ATTEMPTS or not TRANSIENT.search(result.stderr):
            raise RuntimeError(f"{' '.join(command)} failed: {result.stderr.strip()}")
        pause(attempt, command)
    raise RuntimeError(f"{' '.join(command)} made no attempt")


def pause(attempt: int, command: tuple[str, ...]) -> None:
    delay = 2 ** (attempt - 1) * (1 + JITTER())
    if DEADLINE is not None and time.monotonic() + delay >= DEADLINE:
        raise TimeoutError(
            f"{' '.join(command)} not retried: the {LOOKUP_DEADLINE_SECONDS} s lookup deadline would pass"
        )
    time.sleep(delay)


def image_digest(name: str, tag: str) -> str:
    manifest = json.loads(
        run("docker", "buildx", "imagetools", "inspect", "--format", "{{json .Manifest}}", f"{name}:{tag}")
    )
    digest: str = manifest["digest"]
    return digest.removeprefix("sha256:")


def tag_commit(repository: str, tag: str) -> str:
    target = json.loads(run("gh", "api", f"repos/{repository}/git/ref/tags/{tag}"))["object"]
    depth = 0
    while target["type"] == "tag":
        if depth == TAG_DEPTH:
            raise ValueError(f"{repository} {tag} nests more than {TAG_DEPTH} annotated tags")
        target = json.loads(run("gh", "api", f"repos/{repository}/git/tags/{target['sha']}"))["object"]
        depth += 1
    if target["type"] != "commit":
        raise ValueError(f"{repository} {tag} points to a {target['type']}, not a commit")
    sha: str = target["sha"]
    return sha


RESOLVERS: Mapping[str, Resolver] = {"image": image_digest, "action": tag_commit}


def lookup(resolvers: Mapping[str, Resolver], key: tuple[str, str, str]) -> str | Exception:
    kind, name, tag = key
    if remaining() <= 0:
        return TimeoutError(f"the {LOOKUP_DEADLINE_SECONDS} s lookup deadline passed before this lookup started")
    try:
        answer = resolvers[kind](name, tag)
        if remaining() <= 0:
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


def mismatches(pins: Iterable[Pin], resolvers: Mapping[str, Resolver]) -> list[str]:
    problems = []
    ordered = sorted(pins)
    keys = sorted({(pin.kind, pin.name, pin.tag) for pin in ordered})
    with budget(), ThreadPoolExecutor(max_workers=WORKERS) as pool:
        lookups = dict(zip(keys, pool.map(lambda key: lookup(resolvers, key), keys), strict=True))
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
    try:
        with budget():
            pins, errors = pins_at(root)
            errors += site_errors(root)
            if not pins:
                return [*errors, "found no pins"]
            if base:
                pins -= pins_at(root, base)[0]
            return errors + mismatches(pins, resolvers)
    except (subprocess.SubprocessError, TimeoutError) as error:
        return [f"cannot finish the checks: {type(error).__name__}: {error}"]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Check each pinned digest and action SHA against its named tag.")
    parser.add_argument("--root", type=Path, default=ROOT)
    parser.add_argument("--base", help="check only the pins added or changed since this revision")
    args = parser.parse_args(argv)
    problems = verify(args.root, args.base, RESOLVERS)
    for problem in problems:
        print(problem, file=sys.stderr)
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
