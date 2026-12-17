import tomllib
from collections import Counter
from dataclasses import dataclass
from pathlib import Path

from verify_pins import Pin

ROOT = Path(__file__).resolve().parent.parent
POLICY = ".github/upstream-signers.toml"
KINDS = ("image", "blob", "npm")
SCHEMES = ("sig-cert", "bundle")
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


def coverage_errors(found: Counter[tuple[str, Pin]], policy: Policy) -> list[str]:
    paths: dict[Pin, str] = {}
    for path, item in sorted(found):
        paths.setdefault(item, path)
    return [f"{path}: {item}: no entry in {POLICY}" for item, path in sorted(paths.items()) if key(item) not in policy]
