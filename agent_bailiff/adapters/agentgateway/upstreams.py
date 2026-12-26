from __future__ import annotations

import ipaddress
import re
from collections.abc import Iterable
from dataclasses import dataclass

HOST_LABEL = re.compile(r"(?!-)[a-z0-9_-]{1,63}(?<!-)")
NUMERIC_LABEL = re.compile(r"[0-9]+|0x[0-9a-f]*")
MAX_HOST_NAME = 253
PORT = re.compile(r"[1-9][0-9]{0,4}")
MAX_PORT = 65535
UPSTREAM_FLAG = "--upstream SERVICE=HOST:PORT"
MAX_SHOWN_CHARS = 128
LOOPBACK_NAMES = frozenset(
    {
        "localhost",
        "localhost.localdomain",
        "localhost4",
        "localhost4.localdomain4",
        "localhost6",
        "localhost6.localdomain6",
        "ip6-localhost",
        "ip6-loopback",
    }
)
NOT_A_HOST = "must be an ASCII DNS host name or an IP address other than an IPv4-mapped IPv6 address"


@dataclass(frozen=True)
class UpstreamOrigin:
    host: str
    port: int

    def __post_init__(self) -> None:
        host = canonical_host(self.host) if isinstance(self.host, str) else None
        if host is None:
            raise ValueError(
                f"upstream host {_shown(self.host)} {NOT_A_HOST}; write an internationalized host in its IDNA form"
            )
        if not isinstance(self.port, int) or isinstance(self.port, bool) or not 1 <= self.port <= MAX_PORT:
            raise ValueError(f"upstream port {_shown(self.port)} must be an integer from 1 to {MAX_PORT}")
        object.__setattr__(self, "host", host)

    def __str__(self) -> str:
        host = f"[{self.host}]" if ":" in self.host else self.host
        return f"{host}:{self.port}"

    @property
    def listener(self) -> str:
        if self.host in LOOPBACK_NAMES or self.host.endswith(".localhost"):
            return f"loopback port {self.port}"
        try:
            address = ipaddress.ip_address(self.host)
        except ValueError:
            return str(self)
        return f"loopback port {self.port}" if address.is_loopback or address.is_unspecified else str(self)


def parse_upstream_flag(text: str) -> tuple[str, UpstreamOrigin]:
    service, separator, origin = text.rpartition("=")
    if not separator or not service:
        raise ValueError(f"{UPSTREAM_FLAG} {_shown(text)} must name a service before the last =")
    if "/" in origin:
        raise ValueError(f"{UPSTREAM_FLAG} {_shown(text)} must give HOST:PORT, not a URL")
    if origin.startswith("["):
        address, closer, port = origin[1:].partition("]:")
        host = f"[{address}]"
        if not closer:
            raise ValueError(f"{UPSTREAM_FLAG} {_shown(text)} must give a port after the bracketed IPv6 address")
    else:
        host, colon, port = origin.rpartition(":")
        if not colon:
            raise ValueError(f"{UPSTREAM_FLAG} {_shown(text)} must give a port")
        if ":" in host:
            raise ValueError(f"{UPSTREAM_FLAG} {_shown(text)} must put an IPv6 address in brackets")
    if not PORT.fullmatch(port) or int(port) > MAX_PORT:
        raise ValueError(f"{UPSTREAM_FLAG} {_shown(text)} port must be a number from 1 to {MAX_PORT}, no leading zero")
    try:
        return service, UpstreamOrigin(host, int(port))
    except ValueError as exc:
        raise ValueError(f"{UPSTREAM_FLAG} {_shown(text)}: {exc}") from None


def canonical_host(text: str) -> str | None:
    if not text.isascii():
        return None
    bracketed = text.startswith("[") and text.endswith("]")
    host = text[1:-1] if bracketed else text.lower().removesuffix(".")
    try:
        address: ipaddress.IPv4Address | ipaddress.IPv6Address | None = ipaddress.ip_address(host)
    except ValueError:
        address = None
    if isinstance(address, ipaddress.IPv6Address) and (address.scope_id is not None or address.ipv4_mapped):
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


def parse_upstream_flags(texts: Iterable[str]) -> dict[str, UpstreamOrigin]:
    upstreams: dict[str, UpstreamOrigin] = {}
    for text in texts:
        service, origin = parse_upstream_flag(text)
        if service in upstreams:
            raise ValueError(f"--upstream names service {_shown(service)} more than once")
        upstreams[service] = origin
    return upstreams


def _shown(value: object) -> str:
    text = repr(value)
    return text if len(text) <= MAX_SHOWN_CHARS else f"{text[:MAX_SHOWN_CHARS]}..."
