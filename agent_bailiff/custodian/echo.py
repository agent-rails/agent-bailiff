from __future__ import annotations

import base64
import binascii
import hmac
import json
import math
import re
from bisect import bisect_right
from collections.abc import Iterable, Iterator, Sequence
from dataclasses import dataclass
from itertools import accumulate, groupby
from typing import Any
from urllib.parse import quote, quote_plus

from agent_bailiff.scan_worker import LOCATED_OFFSET
from agent_bailiff.strict_json import parse_strict_json

MIN_NEEDLE_LENGTH = 12
MARKER = "[redacted by agent-bailiff]"
MAX_RESULT_BYTES = 2 * 1024 * 1024
MAX_REDACTED_BYTES = 4 * 1024 * 1024
BASE64_ENCODERS = (base64.b64encode, base64.urlsafe_b64encode)
PREFIX_CHARACTERS = (0, 2, 3)
PERCENT_ESCAPE = re.compile(r"%[0-9A-F]{2}")
KEY_END = re.compile(r"[ \t\n\r]*:")
OUTSIDE_STRINGS = re.compile(r'(?:[^"\\]++|"(?:[^"\\]++|\\.)*+")*+')
DECODER = json.JSONDecoder()
ENCODER = json.JSONEncoder()


class UnreadableResult(Exception):
    pass


class Oversize(Exception):
    pass


class BadTable(Exception):
    pass


@dataclass(frozen=True)
class Redaction:
    result: bytes
    hits: int


def needles(header_value: str) -> tuple[str, ...]:
    if not header_value:
        raise ValueError("header value must be non-empty")
    found: set[str] = set()
    for form in credential_forms(header_value):
        upper = quote(form, safe="")
        found.update((form, upper, PERCENT_ESCAPE.sub(_lower_escape, upper), quote_plus(form)))
        found.update(_base64_needles(form.encode("utf-8")))
    kept = (needle for needle in found if len(needle) >= MIN_NEEDLE_LENGTH and "\0" not in needle)
    return tuple(sorted(kept, key=lambda needle: (-len(needle), needle)))


def redaction_problem(header_value: str) -> str | None:
    parts = header_value.split(None, 1)
    if len(parts) == 2 and parts[0].lower() == "basic" and len(_basic_forms(parts[1])) != 2:
        return "its basic token is not base64 of a UTF-8 user:password"
    forms = credential_forms(header_value)
    if any("\0" in form for form in forms):
        return "a form of it contains a NUL character"
    if any(len(form) < MIN_NEEDLE_LENGTH for form in forms if form):
        return f"a form of it is shorter than {MIN_NEEDLE_LENGTH} characters"
    return None


def has_echo(strings: bytes, needles: Sequence[str]) -> bool:
    return any(needle.encode("utf-8", "surrogatepass") in strings for needle in needles)


def redact(result: bytes, needles: Sequence[str]) -> Redaction | None:
    document = _parse(result)
    hits = _scrub_document(document, needles)
    if hits == 0:
        return None
    mutated = json.dumps(document, separators=(",", ":"), ensure_ascii=True).encode("ascii")
    if len(mutated) > MAX_REDACTED_BYTES:
        raise Oversize("redacted result exceeds the size cap")
    return Redaction(mutated, hits)


def splice(result: bytes, strings: bytes, located: bytes, needles: Sequence[str]) -> Redaction | None:
    if any("\0" in needle for needle in needles):
        raise ValueError("a needle contains a NUL character")
    if len(located) % LOCATED_OFFSET.size:
        raise BadTable("locate table ends inside an entry")
    try:
        text = result.decode(json.detect_encoding(result))
    except UnicodeDecodeError as error:
        raise BadTable("result does not decode as the scan read it") from error
    spans, values = _located_strings(text, located)
    joined = "\0".join(values)
    for needle in needles:
        if joined.count(needle) != strings.count(needle.encode("utf-8", "surrogatepass")):
            raise BadTable("locate table misses a string with an echo")
    starts = list(accumulate((len(value) + 1 for value in values), initial=0))
    marked = _merged(_occurrences(joined, needles))
    if not marked:
        return None
    pieces: list[str] = []
    cursor = 0
    key_echoed = False
    for index, intervals in groupby(marked, key=lambda interval: bisect_right(starts, interval[0]) - 1):
        start, end = spans[index]
        if OUTSIDE_STRINGS.fullmatch(text, cursor, start) is None:
            raise BadTable("locate table has an echoed entry that does not open a string")
        scrubbed = _marked(joined, intervals, starts[index], starts[index + 1] - 1)
        pieces.extend((text[cursor:start], ENCODER.encode(scrubbed)))
        cursor = end
        key_echoed = key_echoed or KEY_END.match(text, end) is not None
    pieces.append(text[cursor:])
    spliced = "".join(pieces)
    if key_echoed:
        _refuse_colliding_keys(spliced)
    mutated = spliced.encode("utf-8")
    if len(mutated) > MAX_REDACTED_BYTES:
        raise Oversize("redacted result exceeds the size cap")
    return Redaction(mutated, len(marked))


def _located_strings(text: str, located: bytes) -> tuple[list[tuple[int, int]], list[str]]:
    spans: list[tuple[int, int]] = []
    values: list[str] = []
    cursor = 0
    for (offset,) in LOCATED_OFFSET.iter_unpack(located):
        if not cursor <= offset < len(text) or text[offset] != '"':
            raise BadTable("locate table has an entry out of order or off a quote")
        try:
            value, end = DECODER.raw_decode(text, offset)
        except ValueError as error:
            raise BadTable("locate table has an entry that is not a string") from error
        spans.append((offset, end))
        values.append(value)
        cursor = end
    return spans, values


def _refuse_colliding_keys(spliced: str) -> None:
    try:
        json.loads(spliced, object_pairs_hook=_keys_kept_apart)
    except UnreadableResult:
        raise
    except (ValueError, RecursionError) as error:
        raise BadTable("spliced result is not JSON") from error


def _keys_kept_apart(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    kept = dict(pairs)
    if len(kept) != len(pairs):
        raise UnreadableResult("redacted keys collide")
    return kept


def forms_intersect(first: str, second: str) -> bool:
    theirs = [form.encode("utf-8") for form in credential_forms(second) if form]
    return any(
        hmac.compare_digest(form.encode("utf-8"), other) for form in credential_forms(first) if form for other in theirs
    )


def credential_forms(header_value: str) -> list[str]:
    forms = [header_value]
    parts = header_value.split(None, 1)
    if len(parts) != 2:
        return forms
    scheme, token = parts
    forms.append(token)
    if scheme.lower() == "basic":
        forms.extend(_basic_forms(token))
    return forms


def _basic_forms(token: str) -> list[str]:
    try:
        pair = base64.b64decode(token, validate=True).decode("utf-8")
    except (binascii.Error, UnicodeDecodeError):
        return []
    _user, separator, password = pair.partition(":")
    return [pair, password] if separator else [pair]


def _lower_escape(match: re.Match[str]) -> str:
    return match.group(0).lower()


def _base64_needles(form: bytes) -> Iterator[str]:
    for encode in BASE64_ENCODERS:
        for offset, prefix_characters in enumerate(PREFIX_CHARACTERS):
            encoded = encode(b"\0" * offset + form).decode("ascii")
            end = len(encoded) if (offset + len(form)) % 3 == 0 else len(encoded) - 4
            yield encoded[prefix_characters:end]


def _parse(result: bytes) -> dict[str, Any]:
    try:
        document = parse_strict_json(result)
    except (ValueError, RecursionError) as error:
        raise UnreadableResult("result is not strict JSON") from error
    if not isinstance(document, dict):
        raise UnreadableResult("result is not a JSON object")
    return document


def _scrub_document(document: dict[str, Any], needles: Sequence[str]) -> int:
    hits = 0
    pending: list[dict[str, Any] | list[Any]] = [document]
    while pending:
        container = pending.pop()
        if isinstance(container, list):
            for index, item in enumerate(container):
                container[index], found = _scrub_value(item, needles, pending)
                hits += found
            continue
        items: list[tuple[str, Any]] = []
        for key, item in container.items():
            scrubbed_key, key_hits = _scrub_text(key, needles)
            scrubbed_item, item_hits = _scrub_value(item, needles, pending)
            hits += key_hits + item_hits
            items.append((scrubbed_key, scrubbed_item))
        if len({key for key, _item in items}) != len(items):
            raise UnreadableResult("redacted keys collide")
        container.clear()
        container.update(items)
    return hits


def _scrub_value(value: Any, needles: Sequence[str], pending: list[dict[str, Any] | list[Any]]) -> tuple[Any, int]:
    if isinstance(value, str):
        return _scrub_text(value, needles)
    if isinstance(value, dict | list):
        pending.append(value)
    elif isinstance(value, float) and math.isinf(value):
        raise UnreadableResult("result has an infinite number")
    return value, 0


def _scrub_text(text: str, needles: Sequence[str]) -> tuple[str, int]:
    merged = _merged(_occurrences(text, needles))
    if not merged:
        return text, 0
    return _marked(text, merged, 0, len(text)), len(merged)


def _merged(occurrences: Iterable[tuple[int, int]]) -> list[tuple[int, int]]:
    merged: list[tuple[int, int]] = []
    for start, end in sorted(occurrences):
        if merged and start <= merged[-1][1]:
            merged[-1] = (merged[-1][0], max(merged[-1][1], end))
        else:
            merged.append((start, end))
    return merged


def _marked(text: str, merged: Iterable[tuple[int, int]], start: int, end: int) -> str:
    kept: list[str] = []
    cursor = start
    for interval_start, interval_end in merged:
        kept.append(text[cursor:interval_start])
        cursor = interval_end
    kept.append(text[cursor:end])
    return MARKER.join(kept)


def _occurrences(text: str, needles: Sequence[str]) -> Iterator[tuple[int, int]]:
    for needle in needles:
        index = text.find(needle)
        while index != -1:
            yield index, index + len(needle)
            index = text.find(needle, index + 1)
