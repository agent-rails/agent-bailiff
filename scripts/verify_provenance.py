import argparse
import os
import shutil
import subprocess
import sys
import time
import tomllib
from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass
from functools import partial
from pathlib import Path

from verify_pins import LOOKUP_DEADLINE_SECONDS, Pin, call_timeout, excerpt, pins_at

ROOT = Path(__file__).resolve().parent.parent
POLICY = ".github/upstream-signers.toml"
KINDS = ("image", "blob", "npm")
SCHEMES = ("sig-cert", "bundle")
MODES = ("pr", "all")
NO_SIGNATURES_EXIT = 10
COSIGN_ENVIRONMENT = ("PATH", "HOME")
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


Entry = Signed | Unsigned
Policy = dict[tuple[str, str], Entry]
Found = Counter[tuple[str, Pin]]
Job = tuple[str, Callable[[], list[str]]]


def signed_fields(kind: str) -> tuple[str, ...] | None:
    return IMAGE_FIELDS if kind == "image" else BLOB_FIELDS if kind == "blob" else None


def signed_entry(kind: str, expected: tuple[str, ...], name: str, fields: object, source: str) -> Signed:
    if not isinstance(fields, dict) or set(fields) != set(expected):
        raise CheckError(f"{source}: {kind} {name}: needs exactly {', '.join(expected)}")
    for field in expected:
        if not isinstance(fields[field], str) or not fields[field]:
            raise CheckError(f"{source}: {kind} {name}: {field} must be a non-empty string")
    if not fields["issuer"].startswith("https://"):
        raise CheckError(f"{source}: {kind} {name}: issuer must start with https://")
    literal = fields["identity"].replace("{tag}", "")
    if "{" in literal or "}" in literal:
        raise CheckError(f"{source}: {kind} {name}: identity may hold no placeholder other than {{tag}}")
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
    return policy


def base_policy() -> Policy:
    return parse_policy((ROOT / POLICY).read_text(encoding="utf-8"), POLICY)


def key(item: Pin) -> tuple[str, str]:
    return item.kind, item.name


def coverage_errors(found: Found, policy: Policy) -> list[str]:
    paths: dict[Pin, str] = {}
    for path, item in sorted(found):
        paths.setdefault(item, path)
    return [f"{path}: {item}: no entry in {POLICY}" for item, path in sorted(paths.items()) if key(item) not in policy]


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


def images_at(root: Path, revision: str, deadline: float) -> Found:
    found, _ = pins_at(root, revision, deadline)
    return Counter({(path, item): count for (path, item), count in found.items() if item.kind == "image"})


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


def flip_errors(item: Pin) -> list[str]:
    return [f"{item}: a signed upstream cannot become unsigned in a pull request; owner bypass"]


def check(item: Pin, entry: Entry, deadline: float) -> list[str]:
    if isinstance(entry, Unsigned):
        return []
    return image_errors(item, entry, deadline)


def pull_request_errors(item: Pin, base: Entry | None, head: Entry | None, deadline: float) -> list[str]:
    if isinstance(head, Unsigned) and not isinstance(base, Signed) and item.kind == "image":
        return unsigned_probe_errors(item, deadline)
    if base is None or head is None:
        return [f"{item}: no entry in the {'base' if base is None else 'head'} signer policy"]
    if base == head:
        return check(item, base, deadline)
    if isinstance(base, Signed) and isinstance(head, Unsigned):
        return flip_errors(item)
    return check(item, base, deadline) + check(item, head, deadline)


def targets(found: Found, base_found: Found, base: Policy, head: Policy) -> list[Pin]:
    changed = {item for _, item in found - base_found}
    changed |= {item for _, item in found if base.get(key(item)) != head.get(key(item))}
    return sorted(changed, key=lambda item: (*key(item), str(item)))


def dropped_errors(base_found: Found, found: Found, policy: Policy) -> list[str]:
    head_keys = {key(item) for _, item in found}
    dropped = sorted({key(item) for _, item in base_found} - head_keys)
    return [
        f"{kind} {name}: signed pin no longer found at head; a signed pin cannot be removed or hidden in a pull"
        " request; owner bypass"
        for kind, name in dropped
        if isinstance(policy.get((kind, name)), Signed)
    ]


def run_checks(jobs: list[Job]) -> list[str]:
    return [error for _, job in jobs for error in job()]


def pull_request_mode_errors(root: Path, base: str, found: Found, policy: Policy, deadline: float) -> list[str]:
    head = head_policy(root, deadline)
    base_found = images_at(root, base, deadline)
    jobs: list[Job] = [
        (item.kind, partial(pull_request_errors, item, policy.get(key(item)), head.get(key(item)), deadline))
        for item in targets(found, base_found, policy, head)
    ]
    return run_checks(jobs) + dropped_errors(base_found, found, policy)


def all_mode_errors(found: Found, policy: Policy, deadline: float) -> list[str]:
    signed = sorted({item for _, item in found if isinstance(policy.get(key(item)), Signed)})
    jobs: list[Job] = [(item.kind, partial(check, item, policy[key(item)], deadline)) for item in signed]
    return coverage_errors(found, policy) + run_checks(jobs)


def verify(root: Path, mode: str, base: str | None) -> list[str]:
    deadline = time.monotonic() + LOOKUP_DEADLINE_SECONDS
    try:
        found = images_at(root, "HEAD", deadline)
        if not found:
            return ["found no pins"]
        policy = base_policy()
        if mode == "pr" and base is not None:
            return pull_request_mode_errors(root, base, found, policy, deadline)
        return all_mode_errors(found, policy, deadline)
    except CheckError as error:
        return [str(error)]
    except (subprocess.SubprocessError, TimeoutError, OSError) as error:
        return [f"cannot finish the checks: {type(error).__name__}: {error}"]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Check each pinned image against the upstream signer policy.")
    parser.add_argument("--root", type=Path, default=ROOT)
    parser.add_argument("--mode", choices=MODES, required=True)
    parser.add_argument("--base", help="pr mode: check only the pins and policy entries changed since this revision")
    args = parser.parse_args(argv)
    if (args.mode == "pr") != (args.base is not None):
        parser.error("--base is required with --mode pr and refused otherwise")
    problems = verify(args.root, args.mode, args.base)
    for problem in problems:
        print(problem, file=sys.stderr)
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
