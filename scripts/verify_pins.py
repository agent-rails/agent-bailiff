import argparse
import json
import re
import subprocess
import sys
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TIMEOUT_SECONDS = 60
DIGEST = re.compile(r"@sha256:[0-9a-f]{64}")
IMAGE = re.compile(r"(?<![\w./:@-])([a-z0-9][\w.-]*(?:/[\w.-]+)*):(\w[\w.-]*)@sha256:([0-9a-f]{64})")
USES = re.compile(r"""\buses["']?\s*:|"[^"]*\\[^"]*"\s*:""")
COMMENT = re.compile(r"\s*#.*")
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


def grep(root: Path, revision: str | None, pattern: str, *paths: str) -> list[str]:
    tree = [revision] if revision else []
    result = subprocess.run(
        ["git", "grep", "-I", "-h", "-E", pattern, *tree, "--", *paths],
        cwd=root,
        capture_output=True,
        text=True,
        timeout=TIMEOUT_SECONDS,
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
    return subprocess.run(list(command), stdout=subprocess.PIPE, text=True, timeout=TIMEOUT_SECONDS, check=True).stdout


def image_digest(name: str, tag: str) -> str:
    manifest = json.loads(
        run("docker", "buildx", "imagetools", "inspect", "--format", "{{json .Manifest}}", f"{name}:{tag}")
    )
    digest: str = manifest["digest"]
    return digest.removeprefix("sha256:")


def tag_commit(repository: str, tag: str) -> str:
    target = json.loads(run("gh", "api", f"repos/{repository}/git/ref/tags/{tag}"))["object"]
    while target["type"] == "tag":
        target = json.loads(run("gh", "api", f"repos/{repository}/git/tags/{target['sha']}"))["object"]
    if target["type"] != "commit":
        raise ValueError(f"{repository} {tag} points to a {target['type']}, not a commit")
    sha: str = target["sha"]
    return sha


RESOLVERS: Mapping[str, Resolver] = {"image": image_digest, "action": tag_commit}


def mismatches(pins: Iterable[Pin], resolvers: Mapping[str, Resolver]) -> list[str]:
    problems = []
    for pin in sorted(pins):
        upstream = resolvers[pin.kind](pin.name, pin.tag)
        if upstream == pin.digest:
            print(f"ok {pin}")
            continue
        resolved = f"sha256:{upstream}" if pin.kind == "image" else upstream
        problems.append(f"{pin}: {pin.tag} resolves to {resolved}")
    return problems


def verify(root: Path, base: str | None, resolvers: Mapping[str, Resolver]) -> list[str]:
    pins, errors = pins_at(root)
    if errors:
        return errors
    if not pins:
        return ["found no pins"]
    if base:
        pins -= pins_at(root, base)[0]
    return mismatches(pins, resolvers)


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
