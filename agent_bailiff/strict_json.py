from __future__ import annotations

import json
from typing import Any

MAX_SHOWN_CHARS = 128


def parse_strict_json(raw: bytes | bytearray | str) -> Any:
    text = raw if isinstance(raw, str) else raw.decode(json.detect_encoding(raw))
    return json.loads(text, object_pairs_hook=_unique_keys, parse_constant=_no_constant)


def _unique_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate key {_shown(key)}")
        result[key] = value
    return result


def _shown(key: str) -> str:
    text = repr(key)
    return text if len(text) <= MAX_SHOWN_CHARS else f"{text[:MAX_SHOWN_CHARS]}..."


def _no_constant(name: str) -> Any:
    raise ValueError(f"{name} is not valid JSON")
