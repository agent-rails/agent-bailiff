from __future__ import annotations

import base64
import binascii
import http.client
import io
import json
import logging
import queue
import re
import socket
import ssl
import threading
import time
import urllib.parse
from collections.abc import Buffer, Callable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal, Protocol

from agent_bailiff.custodian.files import OwnedFileError, read_owned
from agent_bailiff.effector.catalog import CatalogOperation

TIMEOUT_SECONDS = 10
MAX_TOKEN_BYTES = 16384
TOKEN_LABEL = "effector token file"
MAX_TOKEN_LIFETIME_SECONDS = 600
USER_PREFIX = "bailiff"
OP_ID_EXTRA = "bailiff.dev/op-id"
TRACE_EXTRA = "bailiff.dev/trace-id"
RELEASE_EXTRA = "bailiff.dev/release"
FIELD_MANAGER = "bailiff-effector"
MONTHS = ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec")
DAY_NAME = "(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun)"
MONTH = f"(?P<month>{'|'.join(MONTHS)})"
TIME_OF_DAY = "(?P<hour>[0-9]{2}):(?P<minute>[0-9]{2}):(?P<second>[0-9]{2})"
DELAY_SECONDS = re.compile("[0-9]+")
HTTP_DATES = (
    re.compile(f"{DAY_NAME}, (?P<day>[0-9]{{2}}) {MONTH} (?P<year>[0-9]{{4}}) {TIME_OF_DAY} GMT"),
    re.compile(
        f"(?:Monday|Tuesday|Wednesday|Thursday|Friday|Saturday|Sunday), "
        f"(?P<day>[0-9]{{2}})-{MONTH}-(?P<year>[0-9]{{2}}) {TIME_OF_DAY} GMT"
    ),
    re.compile(f"{DAY_NAME} {MONTH} (?P<day>[0-9]{{2}}| [0-9]) {TIME_OF_DAY} (?P<year>[0-9]{{4}})"),
)
RETRY_AFTER_REFUSED = "the API server answered 429 with a Retry-After that is neither seconds nor an HTTP date"
RETRY_AFTER_SHOWN = 64

logger = logging.getLogger(__name__)


class KubernetesUnavailable(Exception):
    pass


class StaleConnection(KubernetesUnavailable):
    pass


class RequestUnsent(KubernetesUnavailable):
    pass


class TokenExpired(RequestUnsent):
    pass


class TokenUnusable(RequestUnsent):
    pass


class TokenUnchecked(RequestUnsent):
    pass


TokenState = Literal["usable", "expired", "unusable", "unchecked"]
TOKEN_PROBLEMS: dict[TokenState, str] = {
    "unusable": "the effector token cannot be used",
    "unchecked": "the effector token could not be checked before the claim",
}


class DeadlinePassed(KubernetesUnavailable):
    pass


class Throttled(KubernetesUnavailable):
    def __init__(self, retry_after: float | None) -> None:
        super().__init__("the API server throttled the request")
        self.retry_after = retry_after


def retry_after_seconds(value: str | None, now: float) -> float | None:
    if value is None:
        return None
    stripped = value.strip(" \t")
    if DELAY_SECONDS.fullmatch(stripped):
        return float(stripped)
    match = next((match for pattern in HTTP_DATES if (match := pattern.fullmatch(stripped))), None)
    if match is None or int(match["second"]) > 60:
        raise _refused(value)
    month = MONTHS.index(match["month"]) + 1
    year = int(match["year"])
    if len(match["year"]) == 2:
        rest = (month, *(int(match[field]) for field in ("day", "hour", "minute", "second")))
        year = _two_digit_year(year, rest, now)
    try:
        moment = datetime(year, month, int(match["day"]), int(match["hour"]), int(match["minute"]), tzinfo=UTC)
    except ValueError:
        raise _refused(value) from None
    return max(0.0, moment.timestamp() + int(match["second"]) - now)


def _refused(value: str) -> KubernetesUnavailable:
    return KubernetesUnavailable(f"{RETRY_AFTER_REFUSED}: {value[:RETRY_AFTER_SHOWN]!r}")


def _two_digit_year(two_digits: int, rest: tuple[int, ...], now: float) -> int:
    today = datetime.fromtimestamp(now, UTC)
    present = (today.year, today.month, today.day, today.hour, today.minute, today.second + today.microsecond / 1e6)
    year = today.year - today.year % 100 + two_digits
    if (year - 50, *rest) > present:
        return year - 100
    if (year + 50, *rest) <= present:
        return year + 100
    return year


@dataclass(frozen=True)
class KubernetesResult:
    status: int
    payload: Any


class Transport(Protocol):
    def request(self, method: str, path: str, headers: Mapping[str, str], body: bytes | None) -> tuple[int, bytes]: ...


class HttpsTransport:
    def __init__(self, host: str, port: int, ca_file: Path, max_response_bytes: int = 1 << 20) -> None:
        self._host = host
        self._port = port
        self._context = ssl.create_default_context(cafile=str(ca_file))
        self._max = max_response_bytes

    def request(self, method: str, path: str, headers: Mapping[str, str], body: bytes | None) -> tuple[int, bytes]:
        try:
            connection = http.client.HTTPSConnection(
                self._host, self._port, timeout=TIMEOUT_SECONDS, context=self._context
            )
        except (http.client.HTTPException, ValueError, OverflowError) as exc:
            raise KubernetesUnavailable(str(exc)) from None
        try:
            connection.request(method, path, body=body, headers=dict(headers))
            response = connection.getresponse()
            if not 200 <= response.status < 300:
                return response.status, b""
            data = response.read(self._max + 1)
            if len(data) > self._max:
                raise KubernetesUnavailable("response larger than the limit")
            if response.length:
                raise http.client.IncompleteRead(data, response.length)
            return response.status, data
        except (OSError, http.client.HTTPException, ValueError, OverflowError) as exc:
            raise KubernetesUnavailable(str(exc)) from None
        finally:
            connection.close()


class PooledTransport:
    def __init__(self, host: str, port: int, ca_file: Path, size: int, max_response_bytes: int = 1 << 20) -> None:
        self._host = host
        self._port = port
        self._context = ssl.create_default_context(cafile=str(ca_file))
        self._max = max_response_bytes
        self._idle: queue.LifoQueue[http.client.HTTPSConnection] = queue.LifoQueue(maxsize=size)
        self._closed = False

    def request(
        self,
        method: str,
        path: str,
        headers: Mapping[str, str],
        body: bytes | None,
        *,
        timeout: float = TIMEOUT_SECONDS,
        deadline: float | None = None,
    ) -> tuple[int, bytes]:
        try:
            connection = self._idle.get_nowait()
        except queue.Empty:
            connection = self._connect(timeout, deadline)
            status, will_close, data, retry_after = self._exchange(connection, method, path, headers, body, deadline)
        else:
            connection.timeout = timeout
            if connection.sock is not None:
                connection.sock.settimeout(timeout)
            try:
                status, will_close, data, retry_after = self._exchange(
                    connection, method, path, headers, body, deadline
                )
            except StaleConnection:
                connection = self._connect(timeout, deadline)
                status, will_close, data, retry_after = self._exchange(
                    connection, method, path, headers, body, deadline
                )
        oversized = len(data) > self._max
        if oversized or will_close:
            connection.close()
        else:
            try:
                self._idle.put_nowait(connection)
            except queue.Full:
                connection.close()
            if self._closed:
                self.close()
        if oversized:
            raise KubernetesUnavailable("response larger than the limit")
        if status == 429:
            raise Throttled(retry_after_seconds(retry_after, time.time()))
        return status, data if 200 <= status < 300 else b""

    def close(self) -> None:
        self._closed = True
        while True:
            try:
                self._idle.get_nowait().close()
            except queue.Empty:
                return

    def _connect(self, timeout: float, deadline: float | None) -> http.client.HTTPSConnection:
        if deadline is not None:
            left = deadline - time.monotonic()
            if left <= 0:
                raise DeadlinePassed("the request passed its deadline before it connected")
            timeout = min(timeout, left)
        try:
            return http.client.HTTPSConnection(self._host, self._port, timeout=timeout, context=self._context)
        except (http.client.HTTPException, ValueError, OverflowError) as exc:
            raise KubernetesUnavailable(str(exc)) from None

    def _exchange(
        self,
        connection: http.client.HTTPSConnection,
        method: str,
        path: str,
        headers: Mapping[str, str],
        body: bytes | None,
        deadline: float | None,
    ) -> tuple[int, bool, bytes, str | None]:
        connection.response_class = (
            http.client.HTTPResponse if deadline is None else _deadline_response(deadline, connection.timeout)
        )
        try:
            connection.request(method, path, body=body, headers=dict(headers))
            response = connection.getresponse()
            data = response.read(self._max + 1)
            if 200 <= response.status < 300 and response.length and len(data) <= self._max:
                raise http.client.IncompleteRead(data, response.length)
        except (BrokenPipeError, ConnectionResetError) as exc:
            connection.close()
            raise StaleConnection(str(exc)) from None
        except DeadlinePassed:
            connection.close()
            raise
        except (OSError, http.client.HTTPException, ValueError, OverflowError) as exc:
            connection.close()
            if deadline is not None and time.monotonic() >= deadline:
                raise DeadlinePassed(f"the request passed its deadline: {exc}") from None
            raise KubernetesUnavailable(str(exc)) from None
        will_close = not response.isclosed() or response.will_close
        return response.status, will_close, data, response.getheader("Retry-After")


class _DeadlineReader(io.RawIOBase):
    def __init__(self, raw: io.RawIOBase, sock: socket.socket, deadline: float, timeout: float) -> None:
        super().__init__()
        self._raw = raw
        self._sock = sock
        self._deadline = deadline
        self._timeout = timeout

    def readable(self) -> bool:
        return True

    def readinto(self, buffer: Buffer) -> int | None:
        left = self._deadline - time.monotonic()
        if left <= 0:
            raise DeadlinePassed("the request passed its deadline while reading the response")
        self._sock.settimeout(min(self._timeout, left))
        return self._raw.readinto(buffer)

    def close(self) -> None:
        if not self.closed:
            self._raw.close()
        super().close()


def _deadline_response(deadline: float, timeout: float | None) -> type[http.client.HTTPResponse]:
    class DeadlineResponse(http.client.HTTPResponse):
        def __init__(
            self, sock: socket.socket, debuglevel: int = 0, method: str | None = None, url: str | None = None
        ) -> None:
            super().__init__(sock, debuglevel, method, url)
            raw = self.fp.detach()
            self.fp = io.BufferedReader(
                _DeadlineReader(raw, sock, deadline, TIMEOUT_SECONDS if timeout is None else timeout)
            )

    return DeadlineResponse


class KubernetesClient:
    def __init__(
        self, transport: Transport, token_file: Path, clock: Callable[[], int] = lambda: int(time.time())
    ) -> None:
        self._transport = transport
        self._token_file = token_file
        self._clock = clock
        self._problem: tuple[TokenState, str] | None = None
        self._problem_lock = threading.Lock()

    def token_state(self) -> TokenState:
        with self._problem_lock:
            state, failure = self._check_token()
            problem = None if failure is None else (state, f"{type(failure).__name__}: {failure}")
            changed = problem is not None and problem != self._problem
            self._problem = problem
        if changed:
            logger.error(TOKEN_PROBLEMS[state], exc_info=failure)
        return state

    def _check_token(self) -> tuple[TokenState, Exception | None]:
        try:
            return ("expired" if expired(self._read_token(), self._clock()) else "usable"), None
        except TokenUnusable as exc:
            return "unusable", exc
        except Exception as exc:
            return "unchecked", exc

    def _read_token(self) -> str:
        try:
            return read_token(self._token_file)
        except (KubernetesUnavailable, OwnedFileError) as exc:
            raise TokenUnusable(str(exc)) from None

    def call(
        self,
        operation: CatalogOperation,
        arguments: Mapping[str, Any],
        tenant: str,
        op_id: str,
        trace_id: str,
        issued_at: int,
        release_token: str | None = None,
    ) -> KubernetesResult:
        token = self._read_token()
        try:
            method, path, headers, payload = _build_request(
                operation, arguments, tenant, op_id, trace_id, issued_at, release_token, token
            )
        except Exception as exc:
            raise RequestUnsent(f"the request could not be built: {type(exc).__name__}: {exc}") from exc
        try:
            now = self._clock()
        except Exception as exc:
            raise TokenUnchecked(f"the clock could not be read before the send: {type(exc).__name__}: {exc}") from exc
        if expired(token, now):
            raise TokenExpired(f"the token in {self._token_file} has expired")
        status, data = self._transport.request(method, path, headers, payload)
        call = operation.call
        if not 200 <= status < 300:
            return KubernetesResult(status, None)
        if call.subresource == "log":
            return KubernetesResult(status, log_text(data, operation.max_response_bytes))
        try:
            document = json.loads(data)
        except ValueError:
            raise KubernetesUnavailable("response is not JSON") from None
        return KubernetesResult(status, project(operation, document))


def _build_request(
    operation: CatalogOperation,
    arguments: Mapping[str, Any],
    tenant: str,
    op_id: str,
    trace_id: str,
    issued_at: int,
    release_token: str | None,
    token: str,
) -> tuple[str, str, dict[str, str], bytes | None]:
    call = operation.call
    headers = {
        "Authorization": f"Bearer {token}",
        "Accept": "text/plain, */*" if call.subresource == "log" else "application/json",
        "Impersonate-User": f"{USER_PREFIX}:{tenant}:{operation.identity}",
        f"Impersonate-Extra-{urllib.parse.quote(OP_ID_EXTRA, safe='')}": op_id,
        f"Impersonate-Extra-{urllib.parse.quote(TRACE_EXTRA, safe='')}": trace_id or "none",
    }
    if call.verb == "patch":
        if not isinstance(release_token, str) or not release_token:
            raise KubernetesUnavailable("a write requires a release")
        headers[f"Impersonate-Extra-{urllib.parse.quote(RELEASE_EXTRA, safe='')}"] = release_token
    body = call.body(arguments, issued_at, op_id)
    payload = None
    if body is not None:
        payload = json.dumps(body).encode()
        headers["Content-Type"] = "application/apply-patch+yaml" if call.restarts else "application/merge-patch+json"
    method = {"list": "GET", "get": "GET", "patch": "PATCH"}[call.verb]
    return method, request_path(operation, arguments), headers, payload


def log_text(data: bytes, limit: int) -> str:
    text = data[:limit].decode("utf-8", "replace")
    return text.encode()[:limit].decode("utf-8", "ignore")


def read_token(path: Path) -> str:
    try:
        token = read_owned(path, TOKEN_LABEL, MAX_TOKEN_BYTES).decode("ascii").strip()
    except (OSError, ValueError) as exc:
        raise KubernetesUnavailable(f"cannot read the token file {path}: {exc}") from None
    times = token_times(token)
    if times is None or not 0 < times[1] - times[0] <= MAX_TOKEN_LIFETIME_SECONDS:
        raise KubernetesUnavailable(
            f"the token in {path} must be a service account token with a lifetime of at most"
            f" {MAX_TOKEN_LIFETIME_SECONDS} seconds"
        )
    return token


def expired(token: str, now: float) -> bool:
    times = token_times(token)
    return times is None or now >= times[1]


def token_times(token: str) -> tuple[int, int] | None:
    parts = token.split(".")
    if len(parts) != 3:
        return None
    try:
        claims = json.loads(base64.urlsafe_b64decode(parts[1] + "=" * (-len(parts[1]) % 4)))
    except (binascii.Error, UnicodeDecodeError, ValueError, RecursionError):
        return None
    if not isinstance(claims, dict):
        return None
    issued, expires = claims.get("iat"), claims.get("exp")
    if (
        not isinstance(issued, int)
        or not isinstance(expires, int)
        or isinstance(issued, bool)
        or isinstance(expires, bool)
    ):
        return None
    return issued, expires


def request_path(operation: CatalogOperation, arguments: Mapping[str, Any]) -> str:
    call = operation.call
    base = f"/api/{call.version}" if call.group == "" else f"/apis/{call.group}/{call.version}"
    path = f"{base}/namespaces/{arguments['namespace']}/{call.resource}"
    if call.named:
        path += f"/{arguments['name']}"
    if call.subresource:
        path += f"/{call.subresource}"
    query = {parameter: str(arguments[argument]) for parameter, argument in sorted(call.query.items())}
    if call.subresource == "log":
        query["limitBytes"] = str(operation.max_response_bytes)
    if call.restarts:
        query["fieldManager"] = FIELD_MANAGER
        query["force"] = "true"
    return f"{path}?{urllib.parse.urlencode(query)}" if query else path


def project(operation: CatalogOperation, document: Any) -> Any:
    if operation.call.verb == "list":
        items = document.get("items", []) if isinstance(document, dict) else []
        return [_fields(operation.response_fields, item) for item in items if isinstance(item, dict)]
    return _fields(operation.response_fields, document) if isinstance(document, dict) else {}


def _fields(paths: tuple[str, ...], document: Mapping[str, Any]) -> dict[str, Any]:
    projected: dict[str, Any] = {}
    for path in paths:
        value: Any = document
        for part in path.split("."):
            value = value.get(part) if isinstance(value, dict) else None
        if isinstance(value, (str, int, float, bool)) or value is None:
            projected[path] = value
    return projected
