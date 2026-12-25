from __future__ import annotations

import ipaddress
import re

HOST_LABEL = re.compile(r"(?!-)[a-z0-9_-]{1,63}(?<!-)")
NUMERIC_LABEL = re.compile(r"[0-9]+|0x[0-9a-f]*")
MAX_HOST_NAME = 253


def canonical_host(text: str) -> str | None:
    if not text.isascii():
        return None
    bracketed = text.startswith("[") and text.endswith("]")
    host = text[1:-1] if bracketed else text.lower().removesuffix(".")
    try:
        address: ipaddress.IPv4Address | ipaddress.IPv6Address | None = ipaddress.ip_address(host)
    except ValueError:
        address = None
    if isinstance(address, ipaddress.IPv6Address) and address.scope_id is not None:
        return None
    if bracketed:
        return str(address) if isinstance(address, ipaddress.IPv6Address) else None
    if address is not None:
        return str(address)
    labels = host.split(".")
    if len(host) > MAX_HOST_NAME or not all(HOST_LABEL.fullmatch(label) for label in labels):
        return None
    if NUMERIC_LABEL.fullmatch(labels[-1]):
        return None
    return host
