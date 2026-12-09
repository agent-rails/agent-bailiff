from __future__ import annotations

import json
import re
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from agent_bailiff.webhook.manifests import IMAGE_DIGEST

ANY = re.compile(r".+")
VALUES = {
    "-n": re.compile(r"[a-z0-9](?:[-a-z0-9]*[a-z0-9])?"),
    "-o": re.compile(r"json|name|jsonpath=.+"),
    "-f": ANY,
    "--timeout": re.compile(r"\d+s"),
    "--for": re.compile(r"condition=\w+"),
    "--dry-run": re.compile(r"client"),
    "--image": IMAGE_DIGEST,
    "--cert": ANY,
    "--key": ANY,
    "--clusterrole": re.compile(r"[\w:.-]+"),
    "--serviceaccount": re.compile(r"[\w.-]+:[\w.-]+"),
    "--duration": re.compile(r"\d+m"),
}
SWITCHES = {"--ignore-not-found", "--minify", "--raw", "--flatten"}
SEPARATE = {"-n", "-o", "-f"}
ALIASES = {"--filename": "-f", "--namespace": "-n", "--output": "-o"}
NAME = re.compile(r"[A-Za-z0-9][\w./:-]*")
SHAPES: dict[tuple[str, ...], tuple[int | None, frozenset[str]]] = {
    ("auth", "whoami"): (0, frozenset({"-o"})),
    ("get",): (None, frozenset({"--ignore-not-found", "-o"})),
    ("config", "view"): (0, frozenset({"--minify", "--raw", "--flatten", "-o"})),
    ("rollout", "status"): (1, frozenset({"--timeout"})),
    ("wait",): (None, frozenset({"--for", "--timeout"})),
    ("delete",): (None, frozenset({"--ignore-not-found", "--timeout", "-f"})),
    ("apply",): (0, frozenset({"-f"})),
    ("create",): (0, frozenset({"-f"})),
    ("create", "namespace"): (1, frozenset({"--dry-run", "-o"})),
    ("create", "serviceaccount"): (1, frozenset({"--dry-run", "-o"})),
    ("create", "deployment"): (1, frozenset({"--image", "--dry-run", "-o"})),
    ("create", "secret", "tls"): (1, frozenset({"--cert", "--key", "--dry-run", "-o"})),
    ("create", "rolebinding"): (1, frozenset({"--clusterrole", "--serviceaccount", "--dry-run", "-o"})),
    ("create", "token"): (1, frozenset({"--duration"})),
}
LONGEST_FIRST = sorted(SHAPES, key=len, reverse=True)


class Refusal(Exception):
    pass


def unpinned_images(document: Any) -> list[str]:
    if isinstance(document, list):
        return [image for item in document for image in unpinned_images(item)]
    if not isinstance(document, dict):
        return []
    found = []
    for key, value in document.items():
        if key == "image" and not (isinstance(value, str) and IMAGE_DIGEST.fullmatch(value)):
            found.append(repr(value))
        else:
            found += unpinned_images(value)
    return found


def split_arguments(args: Sequence[str]) -> tuple[list[str], list[tuple[str, str | None]]]:
    words: list[str] = []
    flags: list[tuple[str, str | None]] = []
    tokens = iter(args)
    for token in tokens:
        if not token.startswith("-"):
            if NAME.fullmatch(token) is None:
                raise Refusal(f"argument {token!r} is not a resource name")
            words.append(token)
            continue
        name, equals, value = token.partition("=")
        name = ALIASES.get(name, name)
        if name in SEPARATE and not equals:
            value, equals = next(tokens, ""), "="
        if name in SWITCHES:
            if equals:
                raise Refusal(f"flag {name} takes no value")
            flags.append((name, None))
            continue
        if name not in VALUES:
            raise Refusal(f"flag {token!r} is not one the live run uses")
        if not equals:
            raise Refusal(f"flag {name} must be written {name}=VALUE")
        flags.append((name, value))
    return words, flags


def match_shape(words: list[str]) -> tuple[str, ...]:
    shape = next((key for key in LONGEST_FIRST if tuple(words[: len(key)]) == key), None)
    if shape is None:
        raise Refusal(f"{' '.join(words[:2]) or 'no verb'} is not a kubectl shape the live run uses")
    names = SHAPES[shape][0]
    if names is not None and len(words) - len(shape) != names:
        raise Refusal(f"kubectl {' '.join(shape)} takes {names} names")
    return shape


def manifest(path: str, stdin: str | None) -> Any:
    if path == "-" and stdin is None:
        raise Refusal("-f - without a manifest on stdin")
    if path != "-" and not Path(path).is_file():
        raise Refusal(f"-f {path!r} is not a local manifest file")
    text = stdin if path == "-" else Path(path).read_text()
    try:
        return json.loads(str(text))
    except ValueError:
        raise Refusal(f"manifest {path!r} is not one JSON document") from None


def check_arguments(args: Sequence[str], stdin: str | None) -> tuple[str, ...]:
    words, flags = split_arguments(args)
    shape = match_shape(words)
    allowed = SHAPES[shape][1] | {"-n"}
    found = []
    paths = []
    for name, value in flags:
        if name not in allowed:
            raise Refusal(f"flag {name} is not one kubectl {' '.join(shape)} takes here")
        if name == "--image" and IMAGE_DIGEST.fullmatch(str(value)) is None:
            found.append(repr(value))
        elif name == "-f":
            paths.append(str(value))
        elif value is not None and VALUES[name].fullmatch(value) is None:
            raise Refusal(f"{name}={value!r} is not a value the live run uses")
    if stdin is not None and "-" not in paths:
        raise Refusal("a manifest on stdin needs -f -")
    for path in paths:
        found += unpinned_images(manifest(path, stdin))
    if found:
        raise Refusal(f"images not pinned by sha256 digest: {', '.join(found)}")
    return shape


def kubectl_shape(args: Sequence[str], stdin: str | None = None) -> tuple[str, ...]:
    try:
        return check_arguments(args, stdin)
    except Refusal as refusal:
        raise RuntimeError(f"kubectl {' '.join(args[:3])} refused, {refusal}") from None
