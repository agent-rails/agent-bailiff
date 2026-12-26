import argparse
import hashlib
import json
import os
import posixpath
import re
import shlex
import shutil
import subprocess
import sys
import time
import tomllib
from collections import Counter
from collections.abc import Callable
from concurrent.futures import Future, ThreadPoolExecutor
from dataclasses import dataclass
from datetime import UTC, date, datetime
from functools import partial
from http.client import HTTPException, HTTPMessage, HTTPResponse
from pathlib import Path, PurePosixPath
from tempfile import TemporaryDirectory
from typing import IO
from urllib.error import URLError
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener

from verify_pins import (
    DIGEST,
    IMAGE_PATHS,
    LOOKUP_DEADLINE_SECONDS,
    MAX_BLOB_BYTES,
    Pin,
    call_timeout,
    excerpt,
    grep,
    instructions,
    pins_at,
)

ROOT = Path(__file__).resolve().parent.parent
POLICY = ".github/upstream-signers.toml"
KINDS = ("image", "blob", "npm")
SCHEMES = ("sig-cert", "bundle")
MODES = ("pr", "weekly", "all")
NO_SIGNATURES_EXIT = 10
COSIGN_ENVIRONMENT = ("PATH", "HOME")
DOWNLOAD_CAPS = {
    "dl.k8s.io/release": 125_000_000,
    "github.com/aquasecurity/trivy/releases/download": 110_000_000,
    "github.com/sigstore/cosign/releases/download": 300_000_000,
}
CHUNK = 1_048_576
REDIRECT_HOSTS = {"github.com": ("release-assets.githubusercontent.com",)}
IMAGE_WORKERS = 3
DOWNLOAD_WORKERS = 2
PROBES_PER_WEEK = 5
SIGNATURE_FILES = {
    "sig-cert": ((".sig", "signature"), (".cert", "certificate")),
    "bundle": ((".sigstore.json", "bundle"),),
}
VERSION_SEGMENT = re.compile(r"v?\d+(?:\.\d+)+")
SPACE = "[ \t]"


def caseless(word: str) -> str:
    return "".join(
        f"[{letter.lower()}{letter.upper()}]" if letter.isalpha() else f"{SPACE}+" if letter == " " else letter
        for letter in word
    )


SHA256_MARKERS = [caseless(word) for word in ("sha256sum", "shasum", "--checksum=")]
INTEGRITY = f"{caseless('"integrity"')}{SPACE}*:"
OTHER_HASH_PATTERN = "|".join(
    [
        *(caseless(tool) for tool in ("sha1sum", "sha224sum", "sha384sum", "sha512sum", "md5sum", "b2sum")),
        f"(^|[^A-Za-z0-9_-]){caseless('cksum')}",
        f"{caseless('openssl ')}({caseless('dgst')}|{caseless('sha')}[0-9]*|{caseless('md5')})",
        f"{caseless('--hash')}[ \t=]",
        f'{caseless("hash")}{SPACE}*={SPACE}*"{caseless("sha")}',
        f"{caseless('"hashes"')}{SPACE}*:",
        f'{caseless("checksum")}{SPACE}*={SPACE}*"',
        f"{caseless('integrity')}[ \t:]+{caseless('sha')}",
        "sha(1|256|384|512)-[A-Za-z0-9+/]{20}",
        "h1:[A-Za-z0-9+/]{43}=",
    ]
)
HASHLIB = caseless("hashlib")
MARKER_PATTERN = "|".join([*SHA256_MARKERS, INTEGRITY, OTHER_HASH_PATTERN])
MARKER = re.compile(MARKER_PATTERN)
OTHER_HASH = re.compile(f"{OTHER_HASH_PATTERN}|{HASHLIB}")
WORKFLOW_MARKERS = f"{caseless('_sha256')}|[0-9a-fA-F]{{64}}"
WORKFLOWS = ".github/workflows/"
LOCKFILES = (
    "deploy/kubernetes/webhook-requirements.txt",
    "examples/quickstart/trace-requirements.txt",
    "requirements-aw030.txt",
    "requirements-ci.txt",
    "uv.lock",
)
VENDORED_FILE_CHECKS = ("adapters/agentgateway/scripts/generate_proto.sh",)
FIXTURES = (
    "tests/test_pins.py",
    "tests/test_proto_vendored.py",
    "tests/test_verify_provenance.py",
)
SCAN_PATHS = (
    ".",
    ":(exclude)*.md",
    ":(exclude)scripts/verify_provenance.py",
    *(f":(exclude,literal){path}" for path in (*LOCKFILES, *VENDORED_FILE_CHECKS, *FIXTURES)),
)
SUMS_PATHS = ("*.sha256",)
CHECKSUM_ADD = re.compile(r"ADD --checksum=sha256:([0-9a-f]{64})(?: --chmod=[0-7]{3,4})? (https://\S+) \S+")
UNREADABLE_DOWNLOAD = "cannot check a checksum-pinned download written this way"
UNREADABLE_HASH = "cannot read a download pinned with this hash form"
WORKFLOW_VERSION = re.compile(r"\s+([A-Z][A-Z0-9_]*)_VERSION: (\S+)")
WORKFLOW_SHA256 = re.compile(r"\s+([A-Z][A-Z0-9_]*)_SHA256: ([0-9a-f]{64})")
HEX = re.compile(r"[0-9a-fA-F]{64}")
CHECKSUM_TOOL = re.compile(r"sha256sum|shasum", re.IGNORECASE)
CHECKSUM_WORD = re.compile(r"\b(?:sha256sum|shasum)\b", re.IGNORECASE)
LOCAL_MANIFEST_LINES = ("sha256sum -- *", "printf '%s\\n' \"$SHA256SUMS\" | sha256sum --check --strict")
URL = re.compile(r"https://[^\s\"']+")
FETCH = re.compile(r"\b(?:curl|wget|aria2c|Invoke-WebRequest|iwr)\b")
CURL_FLAGS = ("--fail", "--silent", "--show-error", "--location", "--tlsv1.2")
CURL_SHORT_FLAGS = re.compile(r"-(?=[fsSLo])[fsSL]*(o?)")
UNREADABLE_FETCH = "cannot read this fetch; write one curl [-fsSL] -o <file> <https URL> command on its own line"
CHECK_FORM = 'echo "${X_SHA256}  <file>" | sha256sum -c -'
SUMS_TOOL = r"(?:sha256sum|shasum -a 256) -c -"
SHELL_SUMS_TOOL = r"shasum -a 256 -c -"
CHECK_TARGET = r"[^\s\"]+"
RUN_BLOCK = re.compile(r"(\s*(?:- )?)run: \|[-+]?")
WORKFLOW_ESCAPES = re.compile(r"\b(?:shell|continue-on-error):|GITHUB_ENV|GITHUB_PATH|BASH_ENV")
DIGEST_BINDING = re.compile(
    r"""([A-Za-z_]\w*)=\$\(grep "  \$([A-Za-z_]\w*)\\\$" "\$([A-Za-z_]\w*)" \| cut -d' ' -f1\)"""
)
VARIABLE = re.compile(r"\$(?:\{([A-Za-z_]\w*)\}|([A-Za-z_]\w*))")
SHELL_NAME = r"[A-Za-z_]\w*+"
SHELL_VARIABLE = rf"\$(?:{SHELL_NAME}|\{{{SHELL_NAME}\}})"
PLAIN = r"[^\s\"'`$\\;&|<>()*?\[\]{}~#]"
INNER_DEFAULT = rf"\$\{{{SHELL_NAME}:-(?:{PLAIN}|{SHELL_VARIABLE})*+\}}"
SHELL_WORD = (
    rf"(?:{PLAIN}|{SHELL_VARIABLE}|\$\{{{SHELL_NAME}:-(?:{PLAIN}|{SHELL_VARIABLE}|{INNER_DEFAULT})*+\}}"
    rf"|\"(?:[^\"`$\\]|{SHELL_VARIABLE})*+\"|'[^']*+')++"
)
ARGUMENT = rf"(?!-){SHELL_WORD}"
SHELL_VALUE = rf"(?:{PLAIN}|{SHELL_VARIABLE})+"
SHELL_ASSIGNMENT = re.compile(rf"([A-Za-z_]\w*)=({SHELL_VALUE})")
PINS_BINDING = re.compile(rf"""([A-Za-z_]\w*)=\$\(cd "\$\(dirname "\$0"\)/([\w./-]+)" && pwd\)/({SHELL_VALUE})""")
CASE_ARM = re.compile(rf"\s*[^\s()]+\) ([A-Za-z_]\w*)=({SHELL_VALUE}) ;;")
SET_ERREXIT = re.compile(r"set -eu?(?:o pipefail)?")
FIXED_FORMS = re.compile(
    "|".join(
        f"(?:{form})"
        for form in (
            SET_ERREXIT.pattern,
            re.escape('case "$(uname -s)-$(uname -m)" in'),
            r"[A-Za-z0-9_.*-]++\)",
            ";;",
            "esac",
            "fi",
            rf'echo "(?:[^"`$\\]|{SHELL_VARIABLE}|\$\(uname -[sm]\))*+"(?: >&2)?',
            r"exit [0-9]+",
            rf"mkdir -p {ARGUMENT}",
        )
    )
)
ASSIGNMENT_FORMS = (
    re.compile(rf"({SHELL_NAME})=(?:{SHELL_WORD})?"),
    re.compile(rf"({SHELL_NAME})=\$\(mktemp {ARGUMENT}\)"),
    re.compile(rf"[A-Za-z0-9_.*-]++\) ({SHELL_NAME})={SHELL_VALUE} ;;"),
    PINS_BINDING,
    DIGEST_BINDING,
)
PROTECTED_NAMES = re.compile(r"PATH|IFS|ENV|BASH_ENV|CDPATH|HOME|GLOBIGNORE|SHELLOPTS|BASHOPTS|(?:LD_|DYLD_|PERL)\w*")
ENVIRONMENT_KEY = re.compile(rf"\s*(?:- )?([\"']?)({PROTECTED_NAMES.pattern})\1\s*:")
CHECKED_PATH = rf"(?:{PLAIN}|{SHELL_VARIABLE})++"
UNREAD_LINE = "has a line outside the forms this check reads"
EXPRESSIONS = {"RUNNER_TEMP": r"\$\{\{ *runner\.temp *\}\}"}
ARM_PATTERN = re.compile(r"\s*[^\s()]+\)")
ARM_EXIT = re.compile(r"exit [1-9][0-9]*")
OPENERS = ("if", "case", "for", "while", "until")
CLOSERS = ("fi", "esac", "done")
MAX_EXPANSIONS = 64
SUM_LINE = re.compile(r"([0-9a-f]{64})  ((?!\.\.?$)[A-Za-z0-9._+-]+)")
SAME_CHECKOUT = "pr mode must run the checker and its signer policy from a checkout other than --root"
DOCKER_HUB = "docker.io"
DOCKER_HUB_HOSTS = (DOCKER_HUB, "index.docker.io", "registry-1.docker.io")
DNS_LABEL = r"[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?"
HOST_NAME = rf"{DNS_LABEL}(?:\.{DNS_LABEL})+"
HOST_NAME_PATTERN = re.compile(HOST_NAME)
URL_SEGMENT = re.compile(r"[A-Za-z0-9._+-]+")
URL_TEXT = re.compile(r"[!-~]+")
BAD_SEGMENT = "has an empty or dot segment, or a character other than A-Z a-z 0-9 . _ + -"
IMAGE_PATH_PART = r"[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*"
IMAGE_NAME = re.compile(rf"(?:(?:{HOST_NAME}|localhost)/)?{IMAGE_PATH_PART}(?:/{IMAGE_PATH_PART})*")
BAD_IMAGE_NAME = "cannot read this image name; write a lowercase path under a host with no port and no trailing dot"
ANY_DIGEST = re.compile(r"@sha256:[0-9a-f]{64}", re.IGNORECASE)
ANY_DIGEST_PATTERN = "@[sS][hH][aA]256:[0-9a-fA-F]{64}"
ISSUERS = ("https://token.actions.githubusercontent.com", "https://accounts.google.com")
URL_PARTS = re.compile(
    r"""(https?://)([^\s/?#"'<>]*@)?([^\s?#"'<>]*)(?:[?#][^\s"'<>]*?(?=:?(?:[\s"'<>]|$)))?""", re.IGNORECASE
)
GITHUB_OWNER = r"(?=[A-Za-z0-9-]{1,39}/)[A-Za-z0-9](?:-?[A-Za-z0-9])*"
GITHUB_REPOSITORY = r"(?!\.+/)(?=[A-Za-z0-9_.-]{1,100}/)[A-Za-z0-9_.-]+"
WORKFLOW_IDENTITY = re.compile(
    rf"https://github\.com/{GITHUB_OWNER}/{GITHUB_REPOSITORY}/\.github/workflows/[A-Za-z0-9_.-]+\.ya?ml@refs/tags/\{{tag\}}"
)
EMAIL_IDENTITY = re.compile(rf"[A-Za-z0-9_.+-]+@{HOST_NAME}")
IMAGE_FIELDS = ("issuer", "identity")
BLOB_FIELDS = ("issuer", "identity", "signature")


class CheckError(Exception):
    pass


@dataclass(frozen=True)
class Signed:
    issuer: str
    identity: str
    signature: str | None


@dataclass(frozen=True)
class Unsigned:
    pass


@dataclass(frozen=True, order=True)
class Download:
    pin: Pin
    url: str

    def __str__(self) -> str:
        if self.pin.kind == "npm":
            return f"{self.pin.name}@{self.pin.tag}"
        return f"{self.url} sha256:{self.pin.digest}"


Entry = Signed | Unsigned
Policy = dict[tuple[str, str], Entry]
Item = Pin | Download
Found = Counter[tuple[str, Item]]
Sites = tuple[set[Download], list[str]]
Job = tuple[str, Callable[[], list[str]]]


def signed_fields(kind: str) -> tuple[str, ...] | None:
    return IMAGE_FIELDS if kind == "image" else BLOB_FIELDS if kind == "blob" else None


def signed_entry(kind: str, expected: tuple[str, ...], name: str, fields: object, source: str) -> Signed:
    if not isinstance(fields, dict) or set(fields) != set(expected):
        raise CheckError(f"{source}: {kind} {name}: needs exactly {', '.join(expected)}")
    for field in expected:
        if not isinstance(fields[field], str) or not fields[field]:
            raise CheckError(f"{source}: {kind} {name}: {field} must be a non-empty string")
    if fields["issuer"] not in ISSUERS:
        raise CheckError(f"{source}: {kind} {name}: issuer must be one of {', '.join(ISSUERS)}")
    if not (WORKFLOW_IDENTITY.fullmatch(fields["identity"]) or EMAIL_IDENTITY.fullmatch(fields["identity"])):
        raise CheckError(
            f"{source}: {kind} {name}: identity must be a GitHub workflow URI ending @refs/tags/{{tag}} or an"
            " email-form identity"
        )
    signature = fields.get("signature")
    if signature is not None and signature not in SCHEMES:
        raise CheckError(f"{source}: {kind} {name}: signature must be one of {', '.join(SCHEMES)}")
    return Signed(fields["issuer"], fields["identity"], signature)


def unsigned_entries(table: object, source: str) -> list[tuple[str, str]]:
    if not isinstance(table, dict):
        raise CheckError(f"{source}: unsigned must be a table")
    keys = []
    for kind, names in table.items():
        if kind not in KINDS:
            raise CheckError(f"{source}: unsigned: unknown kind {kind}")
        valid = isinstance(names, list) and all(isinstance(name, str) and name for name in names)
        if not valid or len(set(names)) != len(names):
            raise CheckError(f"{source}: unsigned {kind}: names must be unique non-empty strings")
        keys += [(kind, name) for name in names]
    return keys


def canonical_image(name: str) -> str:
    if not IMAGE_NAME.fullmatch(name):
        raise CheckError(f"image {name}: {BAD_IMAGE_NAME}")
    first, _, rest = name.partition("/")
    registry = bool(rest) and ("." in first or first == "localhost")
    host, path = (first.lower(), rest) if registry else (DOCKER_HUB, name)
    if host not in DOCKER_HUB_HOSTS:
        return f"{host}/{path}"
    return f"{DOCKER_HUB}/{path if '/' in path else f'library/{path}'}"


def spelling_errors(policy: Policy, source: str) -> list[str]:
    images = [name for kind, name in policy if kind == "image"]
    unreadable = [f"{source}: image {name}: {BAD_IMAGE_NAME}" for name in images if not IMAGE_NAME.fullmatch(name)]
    return unreadable or [
        f"{source}: image {name}: write it as {canonical_image(name)}"
        for name in images
        if canonical_image(name) != name
    ]


def parse_policy(text: str, source: str) -> Policy:
    if "@sha256:" in text:
        raise CheckError(f"{source}: must not hold an @sha256: digest, which the pin scan would read as an image pin")
    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError as error:
        raise CheckError(f"{source}: {error}") from error
    policy: Policy = {}
    for table, entries in data.items():
        if table == "unsigned":
            continue
        expected = signed_fields(table)
        if expected is None:
            raise CheckError(f"{source}: unknown table {table}")
        if not isinstance(entries, dict):
            raise CheckError(f"{source}: {table} must be a table of names")
        for name, fields in entries.items():
            if not name:
                raise CheckError(f"{source}: {table}: names must be non-empty")
            policy[table, name] = signed_entry(table, expected, name, fields, source)
    for key in unsigned_entries(data.get("unsigned", {}), source):
        if key in policy:
            raise CheckError(f"{source}: {key[0]} {key[1]}: is both signed and unsigned")
        policy[key] = Unsigned()
    spellings = spelling_errors(policy, source)
    if spellings:
        raise CheckError(spellings[0])
    return policy


def base_policy() -> Policy:
    return parse_policy((ROOT / POLICY).read_text(encoding="utf-8"), POLICY)


def key(item: Item) -> tuple[str, str]:
    pin = item.pin if isinstance(item, Download) else item
    return pin.kind, canonical_image(pin.name) if pin.kind == "image" else pin.name


def order(item: Item) -> tuple[str, str, str]:
    return (*key(item), str(item))


def coverage_errors(found: Found, policy: Policy) -> list[str]:
    paths: dict[Item, str] = {}
    for path, item in sorted(found, key=lambda entry: (entry[0], *order(entry[1]))):
        paths.setdefault(item, path)
    return [
        f"{path}: {item}: no entry in {POLICY}"
        for item, path in sorted(paths.items(), key=lambda entry: order(entry[0]))
        if key(item) not in policy
    ]


def upstream(url: str) -> tuple[str, str]:
    if not URL_TEXT.fullmatch(url):
        raise ValueError(BAD_SEGMENT)
    parts = urlsplit(url)
    if parts.scheme != "https" or parts.query or parts.fragment or parts.netloc.lower() != parts.hostname:
        raise ValueError("must be an https URL with no port, user, query or fragment")
    if parts.netloc != parts.hostname:
        raise ValueError("must write its host in lowercase")
    if not HOST_NAME_PATTERN.fullmatch(parts.netloc):
        raise ValueError("must name its host as dot-separated DNS labels with no trailing dot")
    segments = parts.path.split("/")[1:]
    if any(segment in (".", "..") or not URL_SEGMENT.fullmatch(segment) for segment in segments):
        raise ValueError(BAD_SEGMENT)
    for index, segment in enumerate(segments):
        if VERSION_SEGMENT.fullmatch(segment):
            return "/".join([parts.netloc, *segments[:index]]), segment
    raise ValueError("has no version segment")


def release(url: str, digest: str, path: str, errors: list[str]) -> set[Download]:
    try:
        name, tag = upstream(url)
    except ValueError as error:
        errors.append(f"{path}: {url}: {error}")
        return set()
    return {Download(Pin("blob", name, tag, digest), url)}


def dockerfile_downloads(path: str, text: str) -> Sites:
    downloads: set[Download] = set()
    errors: list[str] = []
    for line in instructions(text.splitlines()):
        if not MARKER.search(line):
            continue
        words = " ".join(line.split())
        match = CHECKSUM_ADD.fullmatch(words)
        if match is None:
            errors.append(f"{path}: {UNREADABLE_DOWNLOAD}: {words}")
            continue
        downloads |= release(match[2], match[1], path, errors)
    return downloads, errors


def workflow_pairs(path: str, lines: list[str], errors: list[str]) -> tuple[dict[str, str], dict[str, str]]:
    versions: dict[str, str] = {}
    sums: dict[str, str] = {}
    for line in lines:
        version = WORKFLOW_VERSION.fullmatch(line)
        if version and version[1] in versions:
            errors.append(f"{path}: {version[1]}_VERSION is set twice")
        if version:
            versions[version[1]] = version[2]
        if "_sha256:" not in line.lower():
            continue
        digest = WORKFLOW_SHA256.fullmatch(line)
        if digest is None:
            errors.append(f"{path}: cannot read a _SHA256 line: {line.strip()}")
            continue
        if digest[1] in sums:
            errors.append(f"{path}: {digest[1]}_SHA256 is set twice")
        sums[digest[1]] = digest[2]
    return versions, sums


def curl_fetch(line: str) -> tuple[str, str] | None:
    try:
        words = shlex.split(line)
    except ValueError:
        return None
    if len(words) < 2 or words[0] != "curl" or not words[-1].startswith("https://"):
        return None
    targets: list[str] = []
    flags = iter(words[1:-1])
    for word in flags:
        short = CURL_SHORT_FLAGS.fullmatch(word)
        if word == "--proto" and next(flags, None) == "=https":
            continue
        if word in ("-o", "--output") or (short and short[1]):
            targets.append(next(flags, "-"))
            continue
        if word not in CURL_FLAGS and short is None:
            return None
    if len(targets) != 1 or targets[0].startswith("-"):
        return None
    return targets[0], words[-1]


def check_pattern(digest: str, target: str, tool: str) -> str:
    return rf'echo "(?:\$\{{{digest}\}}|\${digest})  {target}" \| {tool}'


def installed_path(word: str) -> str:
    return VARIABLE.sub(lambda match: f"${{{match[1] or match[2]}}}", word.replace('"', ""))


def target_spelling(target: str) -> str:
    quoted = re.escape(f'"{target}"')
    return f"(?:{quoted}|{re.escape(target)})" if re.fullmatch(f"{PLAIN}+", target) else quoted


def assigns(line: str) -> str | None:
    return next((match[1] for form in ASSIGNMENT_FORMS if (match := form.fullmatch(line))), None)


class LineForms:
    def __init__(self, target: str, digest: str, tool: str, fetch: int, checked: int) -> None:
        spelled = target_spelling(target)
        anywhere = (
            FIXED_FORMS.pattern,
            rf"""trap 'rm -f "{re.escape(target)}"' EXIT""",
            rf"rm -f {spelled}",
            rf"if {check_pattern(digest, CHECKED_PATH, tool)} >/dev/null 2>&1; then",
        )
        self.anywhere = re.compile("|".join(f"(?:{form})" for form in anywhere))
        self.fetch_form = re.compile(rf"curl(?: {SHELL_WORD})++")
        self.fetch_target = re.compile(rf" (?:-o|--output|-[fsSL]*o) {spelled}(?: |$)")
        self.unpack = re.compile(rf"tar -xz?f {spelled} -C ({ARGUMENT})((?: {ARGUMENT})*+)")
        self.move = re.compile(rf"mv {spelled} ({ARGUMENT})")
        self.mode = re.compile(rf"chmod [0-7]{{3,4}} {spelled}")
        self.use = re.compile(rf"({SHELL_WORD})(?: {SHELL_WORD})*+")
        self.fetch = fetch
        self.checked = checked
        self.installed: set[str] = set()

    def reads(self, index: int, line: str) -> bool:
        if index == self.fetch:
            return bool(self.fetch_form.fullmatch(line) and self.fetch_target.search(line))
        if self.anywhere.fullmatch(line):
            return True
        name = assigns(line)
        if name is not None:
            return index < self.fetch and not PROTECTED_NAMES.fullmatch(name)
        return index > self.checked and self.reads_after_check(line)

    def reads_after_check(self, line: str) -> bool:
        if self.mode.fullmatch(line):
            return True
        unpacked = self.unpack.fullmatch(line)
        if unpacked:
            members = re.findall(rf" ({ARGUMENT})", unpacked[2])
            self.installed |= {installed_path(f"{unpacked[1]}/{member}") for member in members}
            return True
        moved = self.move.fullmatch(line)
        if moved:
            self.installed.add(installed_path(moved[1]))
            return True
        used = self.use.fullmatch(line)
        return bool(used and installed_path(used[1]) in self.installed)


def guard_errors(
    scope: list[str], fetch: int, target: str, check: str, digest: str, tool: str, shown: str
) -> tuple[list[str], set[str]]:
    following = [index for index in range(fetch + 1, len(scope)) if scope[index].strip()]
    if not following or not re.fullmatch(check, scope[following[0]].strip()):
        return [
            f"the fetched file {target} is not checked against {shown} on the next line, written as {CHECK_FORM}"
        ], set()
    errors = ["has a comment on the fetch line"] if "#" in scope[fetch] else []
    forms = LineForms(target, digest, tool, fetch, following[0])
    for index, line in enumerate(scope):
        stripped = line.strip()
        if stripped and not stripped.startswith("#") and index != following[0] and not forms.reads(index, stripped):
            errors.append(f"{UNREAD_LINE}: {stripped}")
    return errors, forms.installed


def path_pattern(path: str) -> re.Pattern[str]:
    parts = re.split(r"\$\{([A-Za-z_]\w*)\}", path)
    spelled = [
        re.escape(part)
        if position % 2 == 0
        else rf"(?:\${part}(?!\w)|\$\{{{part}\}}" + (f"|{EXPRESSIONS[part]}" if part in EXPRESSIONS else "") + ")"
        for position, part in enumerate(parts)
    ]
    return re.compile("".join(spelled) + r"(?![\w.-])")


def run_blocks(lines: list[str]) -> list[int | None]:
    owners: list[int | None] = []
    start: int | None = None
    column = 0
    for index, line in enumerate(lines):
        if start is not None and line.strip() and len(line) - len(line.lstrip()) <= column:
            start = None
        owners.append(start)
        block = RUN_BLOCK.fullmatch(line)
        if block:
            start, column = index, len(block[1])
    return owners


def workflow_fetches(path: str, lines: list[str], sums: dict[str, str], errors: list[str]) -> dict[str, set[str]]:
    variables = {f"${{{name}_VERSION}}": name for name in sums}
    owners = run_blocks(lines)
    urls: dict[str, set[str]] = {}
    scopes: set[int] = set()
    installed: set[str] = set()
    for index, line in enumerate(lines):
        if not FETCH.search(line):
            errors += [
                f"{path}: an https URL outside a fetch uses {variable}: {url}"
                for url in URL.findall(line)
                for variable in variables
                if variable in url
            ]
            continue
        fetch = curl_fetch(line)
        if fetch is None:
            errors.append(f"{path}: {UNREADABLE_FETCH}: {line.strip()}")
            continue
        target, url = fetch
        names = sorted({name for variable, name in variables.items() if variable in url})
        if len(names) != 1:
            errors.append(f"{path}: fetch uses no paired _VERSION, or more than one: {url}")
            continue
        if owners[index] is None:
            errors.append(f"{path}: {names[0]}: a fetch must be inside a run: | block")
            continue
        step = [number for number, owner in enumerate(owners) if owner == owners[index]]
        digest = f"{names[0]}_SHA256"
        check = check_pattern(digest, re.escape(target), SUMS_TOOL)
        scope = [lines[number] for number in step]
        guards, paths = guard_errors(scope, step.index(index), target, check, digest, SUMS_TOOL, digest)
        errors += [f"{path}: {names[0]}: {error}" for error in guards]
        scopes.update(step)
        installed |= paths
        urls.setdefault(names[0], set()).add(url)
    for tool in sorted(installed):
        pattern = path_pattern(tool)
        errors += [
            f"{path}: names {tool}, which a checked download installs, outside the step that checks it: {line.strip()}"
            for number, line in enumerate(lines)
            if number not in scopes and pattern.search(line)
        ]
    return urls


def job_owners(lines: list[str]) -> list[int | None]:
    owners: list[int | None] = [None] * len(lines)
    top = next((index for index, line in enumerate(lines) if line.rstrip() == "jobs:"), len(lines))
    column: int | None = None
    job: int | None = None
    for index in range(top + 1, len(lines)):
        line = lines[index]
        stripped = line.strip()
        indent = len(line) - len(line.lstrip())
        if stripped and not stripped.startswith("#"):
            if indent == 0:
                break
            column = indent if column is None else column
            job = index if indent <= column else job
        owners[index] = job
    return owners


def escape_lines(lines: list[str]) -> list[str]:
    owners = job_owners(lines)
    fetching = {owners[index] for index, line in enumerate(lines) if FETCH.search(line)}
    return [
        line
        for index, line in enumerate(lines)
        if (owners[index] is None or owners[index] in fetching) and not line.strip().startswith("#")
    ]


def digest_use_errors(path: str, text: str, sums: dict[str, str]) -> list[str]:
    lines = escape_lines(text.splitlines())
    errors = [
        f"{path}: {match[0]} can change how a checked download runs"
        for line in lines
        for match in WORKFLOW_ESCAPES.finditer(line)
    ]
    errors += [
        f"{path}: {match[2]}: can change how a checked download runs"
        for match in map(ENVIRONMENT_KEY.match, lines)
        if match
    ]
    for name in sorted(sums):
        digest = f"{name}_SHA256"
        uses = len(re.findall(rf"(?<!\w){digest}(?!\w)", text))
        checks = sum(
            bool(re.fullmatch(check_pattern(digest, CHECK_TARGET, SUMS_TOOL), line.strip()))
            for line in text.splitlines()
        )
        if uses != 1 + checks:
            errors.append(f"{path}: {digest} is used outside its definition and {CHECK_FORM} lines")
    return errors


def workflow_downloads(path: str, text: str) -> Sites:
    lines = text.splitlines()
    errors: list[str] = []
    versions, sums = workflow_pairs(path, lines, errors)
    fetched = workflow_fetches(path, lines, sums, errors) if sums else {}
    errors += digest_use_errors(path, text, sums) if sums else []
    downloads: set[Download] = set()
    for name, digest in sorted(sums.items()):
        if name not in versions:
            errors.append(f"{path}: {name}_SHA256 has no {name}_VERSION")
            continue
        variable = f"${{{name}_VERSION}}"
        urls = {url.replace(variable, versions[name]) for url in fetched.get(name, set())}
        if len(urls) != 1:
            reason = "download URLs differ" if urls else f"no download URL uses {variable}"
            errors.append(f"{path}: {name}_VERSION: {reason}")
            continue
        downloads |= release(urls.pop(), digest, path, errors)
    for line in lines:
        errors += [
            f"{path}: {digest} is not a paired _SHA256 value"
            for digest in HEX.findall(DIGEST.sub("", line))
            if digest not in sums.values()
        ]
    if not sums and any(CHECKSUM_WORD.search(line) and line.strip() not in LOCAL_MANIFEST_LINES for line in lines):
        errors.append(f"{path}: has sha256sum or shasum but no _VERSION and _SHA256 pair")
    return downloads, errors


def block_depths(lines: list[str]) -> list[int] | None:
    depths = []
    depth = 0
    for line in lines:
        words = line.split()
        first, last = (words[0], words[-1]) if words else ("", "")
        if first in (*CLOSERS, "}"):
            depth -= 1
        if depth < 0:
            return None
        depths.append(depth)
        if first in OPENERS or (line.rstrip().endswith("{") and first not in (*CLOSERS, "}")):
            depth += 1
            if last in (*CLOSERS, "}") and len(words) > 1:
                depth -= 1
    return depths if depth == 0 else None


@dataclass(frozen=True)
class ShellScript:
    lines: list[str]
    depths: list[int]
    fetch: int
    subject: str

    def assignments(self, name: str) -> list[tuple[int, str, bool]]:
        found = []
        for index, line in enumerate(self.lines):
            top = SHELL_ASSIGNMENT.fullmatch(line.strip()) if self.depths[index] == 0 else None
            arm = CASE_ARM.fullmatch(line)
            found += [
                (index, match[2], in_arm) for match, in_arm in ((top, False), (arm, True)) if match and match[1] == name
            ]
        return found

    def case_block(self, index: int) -> tuple[int, int] | None:
        depth = self.depths[index] - 1
        starts = [start for start in range(index) if self.first(start) == "case" and self.depths[start] == depth]
        ends = [
            end for end in range(index + 1, len(self.lines)) if self.first(end) == "esac" and self.depths[end] == depth
        ]
        return (starts[-1], ends[0]) if starts and ends and depth == 0 else None

    def first(self, index: int) -> str:
        words = self.lines[index].split()
        return words[0] if words else ""

    def exhaustive(self, name: str, block: tuple[int, int]) -> bool:
        for arm in "\n".join(self.lines[block[0] + 1 : block[1]]).split(";;"):
            body = [line.strip() for line in ARM_PATTERN.sub("", arm, count=1).splitlines() if line.strip()]
            assigned = CASE_ARM.fullmatch(f"{arm.strip()} ;;")
            if arm.strip() and not (assigned and assigned[1] == name) and not (body and ARM_EXIT.fullmatch(body[-1])):
                return False
        return True

    def values(self, name: str) -> list[str]:
        unreadable = ValueError(f"${name} in {self.subject} is unset, or set in a way this check cannot read")
        found = self.assignments(name)
        mentions = sum(len(re.findall(rf"(?<![\w${{]){re.escape(name)}(?!\w)", line)) for line in self.lines)
        if not found or mentions != len(found) or any(index > self.fetch for index, _, _ in found):
            raise unreadable
        arms = [index for index, _, in_arm in found if in_arm]
        if not arms:
            if len(found) != 1:
                raise unreadable
            return [found[0][1]]
        blocks = {self.case_block(index) for index in arms}
        block = blocks.pop() if len(blocks) == 1 else None
        if len(arms) != len(found) or block is None or not self.exhaustive(name, block):
            raise unreadable
        return [value for _, value, _ in found]

    def expand(self, text: str, seen: tuple[str, ...] = ()) -> set[str]:
        match = VARIABLE.search(text)
        if match is None:
            if "$" in text or "`" in text:
                raise ValueError(f"cannot resolve every part of {text}")
            return {text}
        name = match[1] or match[2]
        if name in seen:
            raise ValueError(f"${name} refers to itself")
        heads = {value for raw in self.values(name) for value in self.expand(raw, (*seen, name))}
        tails = self.expand(text[match.end() :], seen)
        expanded = {f"{text[: match.start()]}{head}{tail}" for head in heads for tail in tails}
        if len(expanded) > MAX_EXPANSIONS:
            raise ValueError(f"has more than {MAX_EXPANSIONS} expansions")
        return expanded


def sums_entries(owned: list[str], sums: dict[str, list[str]], errors: list[str]) -> dict[str, tuple[str, str]]:
    entries: dict[str, tuple[str, str]] = {}
    for sums_path in owned:
        for line in sums[sums_path]:
            match = SUM_LINE.fullmatch(line)
            if match is None:
                errors.append(f"{sums_path}: cannot read checksum line: {line}")
                continue
            if match[2] in entries:
                errors.append(f"{sums_path}: {match[2]} has more than one checksum line")
                continue
            entries[match[2]] = (match[1], sums_path)
    return entries


def shell_download(path: str, url: str, entries: dict[str, tuple[str, str]], errors: list[str]) -> set[Download]:
    try:
        name, tag = upstream(url)
    except ValueError as error:
        errors.append(f"{path}: {url}: {error}")
        return set()
    entry = url.removeprefix(f"https://{name}/{tag}/")
    if "/" in entry:
        errors.append(f"{path}: {url}: must end in its version segment and one file name")
        return set()
    if entry not in entries:
        errors.append(f"{path}: {url}: no claimed checksum file has a line for {entry}")
        return set()
    return {Download(Pin("blob", name, tag, entries[entry][0]), url)}


def bound_once(script: ShellScript, pattern: re.Pattern[str], before: int) -> re.Match[str] | None:
    bindings = [(index, match) for index, line in enumerate(script.lines) if (match := pattern.fullmatch(line.strip()))]
    if len(bindings) != 1 or script.depths[bindings[0][0]] != 0 or bindings[0][0] > before:
        return None
    return bindings[0][1]


def mentions(text: str, name: str) -> int:
    return len(re.findall(rf"(?<!\w){re.escape(name)}(?!\w)", text))


def shell_sums(path: str, script: ShellScript, written: str) -> tuple[str, str]:
    binding = bound_once(script, DIGEST_BINDING, script.fetch)
    if binding is None:
        raise ValueError(
            """needs one top-level SUM=$(grep "  $NAME\\$" "$PINS" | cut -d' ' -f1) line before the fetch"""
        )
    digest, name, pins = binding.groups()
    if not (written.endswith(f"/${name}") or written.endswith(f"/${{{name}}}")):
        raise ValueError(f"the fetch URL must end in ${name}, the file its digest line looks up")
    if mentions("\n".join(script.lines), pins) != 2:
        raise ValueError(f"${pins} is used outside its definition and the digest line")
    location = bound_once(script, PINS_BINDING, script.fetch)
    if location is None or location[1] != pins:
        raise ValueError(
            f'needs one top-level {pins}=$(cd "$(dirname "$0")/<dir>" && pwd)/<file> line before the fetch'
        )
    files = ShellScript(script.lines, script.depths, script.fetch, f"${pins}").expand(location[3])
    if len(files) != 1:
        raise ValueError(f"${pins} must name one checksum file")
    return digest, posixpath.normpath(posixpath.join(posixpath.dirname(path), location[2], files.pop()))


def check_line_errors(lines: list[str], digest: str) -> list[str]:
    form = rf"(?:if )?{check_pattern(digest, CHECK_TARGET, SHELL_SUMS_TOOL)}(?: >/dev/null(?: 2>&1)?)?(?:; then)?"
    checks = [line.strip() for line in lines if CHECKSUM_TOOL.search(line)]
    errors = [f"cannot read this checksum line: {line}" for line in checks if not re.fullmatch(form, line)]
    if mentions("\n".join(lines), digest) != 1 + len(checks):
        errors.append(f"${digest} is used outside its definition and checksum lines")
    return errors


def shell_downloads(path: str, text: str, sums: dict[str, list[str]], claimed: set[str]) -> Sites:
    lines = text.splitlines()
    fetches = [index for index, line in enumerate(lines) if FETCH.search(line)]
    if len(fetches) != 1:
        return set(), [f"{path}: needs exactly one fetch command"]
    fetch = curl_fetch(lines[fetches[0]])
    if fetch is None:
        return set(), [f"{path}: {UNREADABLE_FETCH}: {lines[fetches[0]].strip()}"]
    target, written = fetch
    strays = [url for url in URL.findall(text) if url != written and url.strip("\"'") != written]
    if strays:
        return set(), [f"{path}: an https URL outside the fetch command: {strays[0]}"]
    depths = block_depths(lines)
    if depths is None:
        return set(), [f"{path}: cannot read its if, case and loop nesting"]
    if depths[fetches[0]] != 0:
        return set(), [f"{path}: the fetch must not be inside an if, case, loop or function"]
    script = ShellScript(lines, depths, fetches[0], "the fetch URL")
    try:
        urls = script.expand(written)
        digest, owned = shell_sums(path, script, written)
    except ValueError as error:
        return set(), [f"{path}: {error}"]
    check = check_pattern(digest, re.escape(target), SHELL_SUMS_TOOL) + "(?: >/dev/null)?"
    guards = guard_errors(lines, fetches[0], target, check, digest, SHELL_SUMS_TOOL, f"${digest}")[0]
    guards += check_line_errors(lines, digest)
    if not any(
        SET_ERREXIT.fullmatch(line.strip()) and depths[index] == 0 for index, line in enumerate(lines[: fetches[0]])
    ):
        guards.append("needs a top-level set -e before the fetch")
    if guards:
        return set(), [f"{path}: {error}" for error in guards]
    if owned not in sums:
        return set(), [f"{path}: claims no *.sha256 file: it names {owned}"]
    claimed.add(owned)
    errors: list[str] = []
    entries = sums_entries([owned], sums, errors)
    downloads: set[Download] = set()
    for url in sorted(urls):
        downloads |= shell_download(path, url, entries, errors)
    fetched = {download.url.rpartition("/")[2] for download in downloads}
    errors += [
        f"{sums_path}: {entry}: {path} never fetches this file"
        for entry, (_, sums_path) in sorted(entries.items())
        if entry not in fetched
    ]
    return downloads, errors


def lock_downloads(path: str, text: str) -> Sites:
    try:
        data = json.loads(text)
    except json.JSONDecodeError as error:
        return set(), [f"{path}: is not JSON: {error}"]
    if not isinstance(data, dict) or data.get("lockfileVersion") not in (2, 3):
        return set(), [f"{path}: lockfileVersion must be 2 or 3"]
    packages = data.get("packages")
    if not isinstance(packages, dict):
        return set(), [f"{path}: packages must be an object"]
    downloads: set[Download] = set()
    errors: list[str] = []
    for location, entry in packages.items():
        if location == "":
            continue
        fields = entry if isinstance(entry, dict) else {}
        version, integrity, resolved = fields.get("version"), fields.get("integrity"), fields.get("resolved")
        if not (
            isinstance(version, str)
            and version
            and isinstance(integrity, str)
            and integrity
            and isinstance(resolved, str)
            and resolved.startswith("https://")
        ):
            errors.append(f"{path}: {location}: needs version, integrity and an https resolved")
            continue
        name = location.rsplit("node_modules/", 1)[-1]
        downloads.add(Download(Pin("npm", name, version, integrity), resolved))
    return downloads, errors


def show(root: Path, revision: str, path: str, deadline: float) -> str:
    result = subprocess.run(
        ["git", "show", f"{revision}:{path}"],
        cwd=root,
        capture_output=True,
        timeout=call_timeout(deadline),
        check=True,
    )
    return result.stdout.decode("utf-8", errors="replace")


def site_downloads(path: str, text: str, sums: dict[str, list[str]], claimed: set[str]) -> Sites:
    lines = [] if PurePosixPath(path).name == "package-lock.json" else text.splitlines()
    other = [f"{path}: {UNREADABLE_HASH}: {line.strip()}" for line in lines if OTHER_HASH.search(line)]
    downloads, errors = known_site_downloads(path, text, sums, claimed)
    return downloads, other + errors


def known_site_downloads(path: str, text: str, sums: dict[str, list[str]], claimed: set[str]) -> Sites:
    name = PurePosixPath(path).name
    if "dockerfile" in name.lower() or "containerfile" in name.lower():
        return dockerfile_downloads(path, text)
    if path.startswith(WORKFLOWS):
        return workflow_downloads(path, text)
    if name.endswith(".sh"):
        return shell_downloads(path, text, sums, claimed)
    if name == "package-lock.json":
        return lock_downloads(path, text)
    return set(), [f"{path}: has a checksum marker this check cannot read"]


def downloads_at(root: Path, revision: str, deadline: float) -> tuple[Found, list[str]]:
    marked = {path for path, _ in grep(root, revision, MARKER_PATTERN, *SCAN_PATHS, deadline=deadline)}
    marked |= {path for path, _ in grep(root, revision, HASHLIB, *SCAN_PATHS, ":(exclude)*.py", deadline=deadline)}
    marked |= {path for path, _ in grep(root, revision, WORKFLOW_MARKERS, WORKFLOWS, deadline=deadline)}
    sums: dict[str, list[str]] = {}
    for path, line in grep(root, revision, "^", *SUMS_PATHS, deadline=deadline):
        sums.setdefault(path, []).append(line)
    found: Found = Counter()
    errors: list[str] = []
    claimed: set[str] = set()
    for path in sorted(marked):
        downloads, site_errors = site_downloads(path, show(root, revision, path, deadline), sums, claimed)
        found.update((path, download) for download in downloads)
        errors += site_errors
    errors += [f"{path}: no shell site claims this checksum file" for path in sorted(set(sums) - claimed)]
    return found, errors


def head_policy(root: Path, deadline: float) -> Policy:
    result = subprocess.run(
        ["git", "show", f"HEAD:{POLICY}"],
        cwd=root,
        capture_output=True,
        encoding="utf-8",
        errors="replace",
        timeout=call_timeout(deadline),
        check=False,
    )
    if result.returncode != 0:
        raise CheckError(f"pull request head has no readable signer policy: {excerpt(result.stderr)}")
    return parse_policy(result.stdout, f"HEAD:{POLICY}")


def digest_case_errors(root: Path, revision: str, deadline: float) -> list[str]:
    return [
        f"{path}: an image digest must be written @sha256: with lowercase hex: {line.strip()}"
        for path, line in grep(root, revision, ANY_DIGEST_PATTERN, *IMAGE_PATHS, deadline=deadline)
        if len(ANY_DIGEST.findall(line)) != len(DIGEST.findall(line))
    ]


def items_at(root: Path, revision: str, deadline: float) -> tuple[Found, list[str]]:
    pins, pin_errors = pins_at(root, revision, deadline)
    images = {(path, item): count for (path, item), count in pins.items() if item.kind == "image"}
    found: Found = Counter({entry: count for entry, count in images.items() if IMAGE_NAME.fullmatch(entry[1].name)})
    names = sorted({f"{path}: {item}: {BAD_IMAGE_NAME}" for path, item in images if (path, item) not in found})
    downloads, errors = downloads_at(root, revision, deadline)
    return found + downloads, pin_errors + names + digest_case_errors(root, revision, deadline) + errors


def cosign(*args: str, deadline: float) -> tuple[int, str]:
    path = shutil.which("cosign")
    if path is None:
        raise CheckError("cosign not on PATH")
    result = subprocess.run(
        [path, *args],
        env={name: os.environ[name] for name in COSIGN_ENVIRONMENT if name in os.environ},
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
        encoding="utf-8",
        errors="replace",
        timeout=call_timeout(deadline),
        check=False,
    )
    return result.returncode, result.stderr


def exit_text(code: int, stderr: str) -> str:
    detail = excerpt(stderr)
    return f"cosign exit {code}: {detail}" if detail else f"cosign exit {code}"


def signature_errors(subject: str, identity: str, issuer: str, code: int, stderr: str) -> list[str]:
    if code == 0:
        return []
    if code == NO_SIGNATURES_EXIT:
        return [
            f"{subject}: no signature found by {identity}, or the registry lookup failed;"
            f" re-run before treating as unsigned (cosign exit {code})"
        ]
    return [f"{subject}: no signature by {identity} ({issuer}): {exit_text(code, stderr)}"]


def reference(pin: Pin) -> str:
    return f"{pin.name}@sha256:{pin.digest}"


def image_errors(pin: Pin, entry: Signed, deadline: float) -> list[str]:
    identity = entry.identity.replace("{tag}", pin.tag)
    code, stderr = cosign(
        "verify",
        f"--certificate-identity={identity}",
        f"--certificate-oidc-issuer={entry.issuer}",
        "--",
        reference(pin),
        deadline=deadline,
    )
    return signature_errors(str(pin), identity, entry.issuer, code, stderr)


def probe(pin: Pin, deadline: float) -> tuple[int, str]:
    return cosign(
        "verify",
        "--certificate-identity-regexp=.*",
        "--certificate-oidc-issuer-regexp=.*",
        "--",
        reference(pin),
        deadline=deadline,
    )


def unsigned_probe_errors(pin: Pin, deadline: float) -> list[str]:
    code, stderr = probe(pin, deadline)
    if code == NO_SIGNATURES_EXIT:
        return []
    if code == 0:
        return [f"{pin}: upstream signs this digest; record its signer in {POLICY}"]
    return [f"{pin}: cannot tell whether upstream signs this digest: {exit_text(code, stderr)}"]


def redirect_error(url: str, hop: str) -> str | None:
    parts = urlsplit(hop)
    if parts.scheme != "https":
        return f"{url}: was redirected away from https"
    origin = urlsplit(url).hostname or ""
    if parts.hostname not in {origin, *REDIRECT_HOSTS.get(origin, ())}:
        return f"{url}: was redirected to {parts.hostname}, which is not an allowed download host"
    if parts.netloc.lower() != parts.hostname:
        return f"{url}: was redirected to a host written with a port or user name"
    return None


class AllowedRedirects(HTTPRedirectHandler):
    def __init__(self, url: str) -> None:
        self.url = url

    def redirect_request(
        self, req: Request, fp: IO[bytes], code: int, msg: str, headers: HTTPMessage, newurl: str
    ) -> Request | None:
        error = redirect_error(self.url, newurl)
        if error is not None:
            fp.close()
            raise CheckError(error)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def urlopen(url: str, timeout: float) -> HTTPResponse:
    response: HTTPResponse = build_opener(AllowedRedirects(url)).open(url, timeout=timeout)
    return response


def fetch(url: str, path: Path, cap: int, deadline: float) -> str:
    digest = hashlib.sha256()
    total = 0
    try:
        opened = urlopen(url, timeout=call_timeout(deadline))
    except (URLError, HTTPException) as error:
        raise CheckError(f"{url}: cannot download: {type(error).__name__}: {error}") from error
    with opened as response, path.open("wb") as output:
        redirected = redirect_error(url, response.url)
        if redirected is not None:
            raise CheckError(redirected)
        length = response.headers.get("Content-Length")
        if length is not None and not length.isdecimal():
            raise CheckError(f"{url}: Content-Length {length!r} is not a byte count")
        if length is not None and int(length) > cap:
            raise CheckError(f"{url}: Content-Length {length} is over the {cap} byte cap")
        while True:
            call_timeout(deadline)
            try:
                chunk = response.read1(CHUNK)
            except (OSError, HTTPException) as error:
                raise CheckError(f"{url}: cannot download: {type(error).__name__}: {error}") from error
            if not chunk:
                return digest.hexdigest()
            total += len(chunk)
            if total > cap:
                raise CheckError(f"{url}: is over the {cap} byte cap")
            digest.update(chunk)
            output.write(chunk)


def blob_errors(download: Download, entry: Signed, deadline: float) -> list[str]:
    if entry.signature is None:
        raise CheckError(f"{download}: the signer entry names no signature files")
    pin = download.pin
    if pin.name not in DOWNLOAD_CAPS:
        raise CheckError(f"{download}: no download cap for {pin.name}")
    with TemporaryDirectory() as directory:
        artifact = Path(directory) / "artifact"
        sha = fetch(download.url, artifact, DOWNLOAD_CAPS[pin.name], deadline)
        if sha != pin.digest:
            return [f"{download}: downloaded sha256 {sha}, pinned {pin.digest}"]
        signature_args = []
        for suffix, name in SIGNATURE_FILES[entry.signature]:
            fetch(download.url + suffix, Path(directory) / name, MAX_BLOB_BYTES, deadline)
            signature_args.append(f"--{name}={Path(directory) / name}")
        identity = entry.identity.replace("{tag}", pin.tag)
        code, stderr = cosign(
            "verify-blob",
            f"--certificate-identity={identity}",
            f"--certificate-oidc-issuer={entry.issuer}",
            *signature_args,
            "--",
            str(artifact),
            deadline=deadline,
        )
        return signature_errors(str(download), identity, entry.issuer, code, stderr)


def entry_change(base: Entry | None, head: Entry | None) -> str | None:
    if not isinstance(base, Signed):
        return None
    if isinstance(head, Unsigned):
        return "a signed upstream cannot become unsigned in a pull request; owner bypass"
    if isinstance(head, Signed) and (head.issuer, head.identity) != (base.issuer, base.identity):
        return "a signed upstream cannot change its issuer or identity in a pull request; owner bypass"
    return None


def check(item: Item, entry: Entry, deadline: float) -> list[str]:
    if isinstance(entry, Unsigned):
        return []
    if isinstance(item, Download):
        return blob_errors(item, entry, deadline)
    return image_errors(item, entry, deadline)


def pull_request_errors(item: Item, base: Entry | None, head: Entry | None, deadline: float) -> list[str]:
    if isinstance(head, Unsigned) and not isinstance(base, Signed) and isinstance(item, Pin):
        return unsigned_probe_errors(item, deadline)
    if base is None or head is None:
        return [f"{item}: no entry in the {'base' if base is None else 'head'} signer policy"]
    if base == head:
        return check(item, base, deadline)
    if change := entry_change(base, head):
        return [f"{item}: {change}"]
    return check(item, base, deadline) + check(item, head, deadline)


def targets(found: Found, base_found: Found, base: Policy, head: Policy) -> list[Item]:
    changed = {item for _, item in found - base_found}
    changed |= {item for _, item in found if base.get(key(item)) != head.get(key(item))}
    return sorted(changed, key=order)


def dropped_errors(base_found: Found, found: Found, policy: Policy) -> list[str]:
    head_keys = {key(item) for _, item in found}
    dropped = sorted({key(item) for _, item in base_found} - head_keys)
    return [
        f"{kind} {name}: signed pin no longer found at head; a signed pin cannot be removed or hidden in a pull"
        " request; owner bypass"
        for kind, name in dropped
        if isinstance(policy.get((kind, name)), Signed)
    ]


def policy_errors(found: Found, base: Policy, head: Policy) -> list[str]:
    pinned = {key(item) for _, item in found}
    changes = ((name, entry_change(entry, head.get(name))) for name, entry in sorted(base.items()))
    return [f"{kind} {name}: {change}" for (kind, name), change in changes if change and (kind, name) not in pinned]


def run_checks(jobs: list[Job]) -> list[str]:
    with (
        ThreadPoolExecutor(IMAGE_WORKERS) as images,
        ThreadPoolExecutor(DOWNLOAD_WORKERS) as downloads,
    ):
        futures: list[Future[list[str]]] = [(downloads if kind == "blob" else images).submit(job) for kind, job in jobs]
        try:
            return [error for future in futures for error in future.result()]
        except BaseException:
            images.shutdown(cancel_futures=True)
            downloads.shutdown(cancel_futures=True)
            raise


def pull_request_mode_errors(root: Path, base: str, found: Found, policy: Policy, deadline: float) -> list[str]:
    head = head_policy(root, deadline)
    base_found, _ = items_at(root, base, deadline)
    jobs: list[Job] = [
        (key(item)[0], partial(pull_request_errors, item, policy.get(key(item)), head.get(key(item)), deadline))
        for item in targets(found, base_found, policy, head)
    ]
    return run_checks(jobs) + dropped_errors(base_found, found, policy) + policy_errors(found, policy, head)


def rotation(images: list[Pin], epoch_week: int) -> list[Pin]:
    by_name: dict[str, dict[str, Pin]] = {}
    for pin in sorted(images, key=lambda pin: (pin.name, pin.tag, pin.digest)):
        by_name.setdefault(key(pin)[1], {}).setdefault(pin.digest, pin)
    columns = [list(by_name[name].values()) for name in sorted(by_name)]
    depth = max((len(column) for column in columns), default=0)
    cycle = [column[row] for row in range(depth) for column in columns if row < len(column)]
    if len(cycle) <= PROBES_PER_WEEK:
        return cycle
    start = (epoch_week * PROBES_PER_WEEK) % len(cycle)
    return [cycle[(start + offset) % len(cycle)] for offset in range(PROBES_PER_WEEK)]


def now_signed(pin: Pin, deadline: float) -> list[str]:
    code, stderr = probe(pin, deadline)
    if code == NO_SIGNATURES_EXIT:
        return []
    if code == 0:
        return [f"{pin}: upstream now signs this image; record its signer in {POLICY}"]
    return [f"{pin}: cannot tell whether upstream signs this image: {exit_text(code, stderr)}"]


def now_signed_errors(found: Found, policy: Policy, deadline: float, epoch_week: int) -> list[str]:
    unsigned = [item for _, item in found if isinstance(item, Pin) and isinstance(policy.get(key(item)), Unsigned)]
    jobs: list[Job] = [("image", partial(now_signed, pin, deadline)) for pin in rotation(unsigned, epoch_week)]
    return run_checks(jobs)


def all_mode_errors(found: Found, policy: Policy, deadline: float) -> list[str]:
    signed = sorted({item for _, item in found if isinstance(policy.get(key(item)), Signed)}, key=order)
    jobs: list[Job] = [(key(item)[0], partial(check, item, policy[key(item)], deadline)) for item in signed]
    return coverage_errors(found, policy) + run_checks(jobs)


def same_checkout(root: Path) -> bool:
    checker, target = ROOT.resolve(), root.resolve()
    return checker.is_relative_to(target) or target.is_relative_to(checker)


def redacted(problem: str) -> str:
    return URL_PARTS.sub(lambda match: f"{match[1]}{'<user>@' if match[2] else ''}{match[3]}", problem)


def verify(root: Path, mode: str, base: str | None, epoch_week: int) -> list[str]:
    return [redacted(problem) for problem in mode_errors(root, mode, base, epoch_week)]


def mode_errors(root: Path, mode: str, base: str | None, epoch_week: int) -> list[str]:
    if mode == "pr" and same_checkout(root):
        return [SAME_CHECKOUT]
    deadline = time.monotonic() + LOOKUP_DEADLINE_SECONDS
    try:
        found, errors = items_at(root, "HEAD", deadline)
        if not found:
            return [*errors, "found no pins"]
        policy = base_policy()
        if mode == "pr" and base is not None:
            return errors + pull_request_mode_errors(root, base, found, policy, deadline)
        if mode == "weekly":
            return errors + coverage_errors(found, policy) + now_signed_errors(found, policy, deadline, epoch_week)
        return errors + all_mode_errors(found, policy, deadline)
    except CheckError as error:
        return [str(error)]
    except (subprocess.SubprocessError, TimeoutError, OSError) as error:
        return [f"cannot finish the checks: {type(error).__name__}: {error}"]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Check each pinned image and download against the upstream signer policy."
    )
    parser.add_argument("--root", type=Path, default=ROOT)
    parser.add_argument("--mode", choices=MODES, required=True)
    parser.add_argument("--base", help="pr mode: check only the pins and policy entries changed since this revision")
    args = parser.parse_args(argv)
    if (args.mode == "pr") != (args.base is not None):
        parser.error("--base is required with --mode pr and refused otherwise")
    epoch_week = (datetime.now(UTC).date() - date(1970, 1, 1)).days // 7
    problems = verify(args.root, args.mode, args.base, epoch_week)
    for problem in problems:
        print(problem, file=sys.stderr)
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
