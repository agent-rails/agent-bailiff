"""Checks, before deploy, that one upstream answers an uncredentialed MCP 2026-07-28 tools/list and that its
x-mcp-header annotations equal the routes' headers maps. Everything the upstream returns is untrusted, so failures
carry fixed reasons and escaped, bounded details, never response bodies."""

from __future__ import annotations

import http.client
import json
import socket
import ssl
import threading
import time
from collections.abc import Callable
from concurrent.futures import Future
from typing import Any

from agent_bailiff.client.contract import (
    METHOD_HEADER,
    PROTOCOL_HEADER,
    PROTOCOL_VERSION,
    RESULT_TYPE_COMPLETE,
    request_meta,
)
from agent_bailiff.client.deadline_response import deadline_response, time_left
from agent_bailiff.client.event_lines import LineEndings
from agent_bailiff.plain_http import PLAIN_HTTP_HOSTS, allows_plain_http, parse_transport_url
from agent_bailiff.route_generation import MAX_TOOLS_BYTES, draft_param_headers
from agent_bailiff.routes import ToolRoutes

LISTING_METHOD = "tools/list"
MAX_PAGES = 10
READ_CHUNK_BYTES = 64 * 1024
RETRY_START = 0.1
RETRY_CAP = 2.0
NOT_READY_REASONS = frozenset({"http_502", "http_503", "http_504"})
DEFAULT_PROBE_SECONDS = 30.0
MAX_PROBE_SECONDS = 600.0


class UpstreamProbeFailed(Exception):
    def __init__(self, reason: str, problems: tuple[str, ...] = ()) -> None:
        super().__init__("; ".join((reason, *problems)))
        self.reason = reason
        self.problems = problems


def escaped(value: object) -> str:
    return repr(value)[:80]


def probe_upstream(url: str, cafile: str | None, routes: ToolRoutes, service: str, deadline: float) -> None:
    tools = list_tools_modern(url, cafile, deadline)
    problems = compare_annotations(tools, routes, service)
    if problems:
        raise UpstreamProbeFailed("annotation_mismatch", tuple(problems))


def list_tools_modern(url: str, cafile: str | None, deadline: float) -> list[dict[str, Any]]:
    parts = parse_transport_url(url)
    if parts.scheme == "http" and not allows_plain_http(parts.hostname or ""):
        raise ValueError(f"an http upstream url must name {PLAIN_HTTP_HOSTS}; use https for any other host")
    context = ssl.create_default_context(cafile=cafile) if parts.scheme == "https" else None
    target = Target(parts.hostname or "", parts.port, parts.path or "/", context)
    tools: list[dict[str, Any]] = []
    names: set[str] = set()
    cursors: set[str] = set()
    params: dict[str, Any] = {}
    received = 0
    for page_number in range(1, MAX_PAGES + 1):
        result, size = list_page_when_ready(target, page_number, params, deadline, MAX_TOOLS_BYTES - received)
        received += size
        page = result.get("tools")
        if not isinstance(page, list) or not all(isinstance(tool, dict) for tool in page):
            raise UpstreamProbeFailed("not_a_listing", ("the result has no list of tool objects",))
        for tool in page:
            name = tool.get("name")
            if not isinstance(name, str):
                raise UpstreamProbeFailed("not_a_listing", ("a tool has no string name",))
            if name in names:
                raise UpstreamProbeFailed("not_a_listing", (f"tool {escaped(name)} is listed twice",))
            names.add(name)
        tools.extend(page)
        cursor = result.get("nextCursor")
        if cursor is None:
            return tools
        if not isinstance(cursor, str) or not cursor:
            raise UpstreamProbeFailed("not_a_listing", ("nextCursor is not a non-empty string",))
        if cursor in cursors:
            raise UpstreamProbeFailed("cursor_repeated")
        cursors.add(cursor)
        params = {"cursor": cursor}
    raise UpstreamProbeFailed("too_many_pages", (f"more than {MAX_PAGES} pages",))


class Target:
    def __init__(self, host: str, port: int | None, path: str, context: ssl.SSLContext | None) -> None:
        self._host = host
        self._port = port
        self._path = path
        self._context = context

    def list_page(
        self, request_id: int, params: dict[str, Any], deadline: float, limit: int
    ) -> tuple[dict[str, Any], int]:
        body = json.dumps(
            {
                "jsonrpc": "2.0",
                "id": request_id,
                "method": LISTING_METHOD,
                "params": {**params, "_meta": request_meta()},
            }
        ).encode()
        headers = {
            "content-type": "application/json",
            "accept": "application/json, text/event-stream",
            PROTOCOL_HEADER: PROTOCOL_VERSION,
            METHOD_HEADER: LISTING_METHOD,
        }
        connection = self._connect(deadline)
        connection.response_class = deadline_response(deadline)
        try:
            sock = connection.sock
            set_remaining(sock, deadline)
            connection.request("POST", self._path, body, headers)
            set_remaining(sock, deadline)
            response = connection.getresponse()
            streaming = (response.getheader("content-type") or "").startswith("text/event-stream")
            reader: EventStream | JsonBody = EventStream(request_id) if streaming else JsonBody()
            size = read_bounded(response, sock, deadline, limit, reader.feed)
        except TimeoutError:
            raise UpstreamProbeFailed("deadline") from None
        except (OSError, http.client.HTTPException) as error:
            raise UpstreamProbeFailed("connection_failed", (escaped(type(error).__name__),)) from None
        finally:
            connection.close()
        return listing_result(response, reader.message(), request_id), size

    def _connect(self, deadline: float) -> http.client.HTTPConnection:
        delay = RETRY_START
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise UpstreamProbeFailed("unreachable", (f"no connection to {escaped(self._host)} by the deadline",))
            connection = self._connection(remaining)
            try:
                connection.sock = self._open(connection.host, connection.port, deadline)
                return connection
            except ssl.SSLCertVerificationError as error:
                connection.close()
                raise UpstreamProbeFailed("tls", (escaped(error.verify_message),)) from None
            except OSError:
                connection.close()
            time.sleep(max(0.0, min(delay, deadline - time.monotonic())))
            delay = min(delay * 2, RETRY_CAP)

    def _open(self, host: str, port: int, deadline: float) -> socket.socket:
        sock = dial(resolve(host, port, deadline), deadline)
        if self._context is None:
            return sock
        return self._context.wrap_socket(sock, server_hostname=host)

    def _connection(self, timeout: float) -> http.client.HTTPConnection:
        if self._context is not None:
            return http.client.HTTPSConnection(self._host, self._port, timeout=timeout, context=self._context)
        return http.client.HTTPConnection(self._host, self._port, timeout=timeout)


def resolve(host: str, port: int, deadline: float) -> list[tuple[Any, ...]]:
    lookup: Future[list[tuple[Any, ...]]] = Future()

    def look_up() -> None:
        try:
            lookup.set_result(socket.getaddrinfo(host, port, type=socket.SOCK_STREAM))
        except BaseException as error:
            lookup.set_exception(error)

    worker = threading.Thread(target=look_up, daemon=True)
    try:
        worker.start()
    except RuntimeError:
        raise UpstreamProbeFailed(
            "connection_failed", (f"the name lookup for {escaped(host)} could not start",)
        ) from None
    worker.join(max(0.0, deadline - time.monotonic()))
    if not lookup.done():
        raise UpstreamProbeFailed("deadline", (f"the name lookup for {escaped(host)} did not return",))
    return lookup.result()


def dial(addresses: list[tuple[Any, ...]], deadline: float) -> socket.socket:
    failure = OSError("the name lookup returned no address")
    for family, kind, protocol, _, address in addresses:
        sock = None
        try:
            sock = socket.socket(family, kind, protocol)
            sock.settimeout(time_left(deadline))
            sock.connect(address)
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            sock.settimeout(time_left(deadline))
            return sock
        except OSError as error:
            failure = error
            if sock is not None:
                sock.close()
    raise failure


def list_page_when_ready(
    target: Target, request_id: int, params: dict[str, Any], deadline: float, limit: int
) -> tuple[dict[str, Any], int]:
    delay = RETRY_START
    while True:
        try:
            return target.list_page(request_id, params, deadline, limit)
        except UpstreamProbeFailed as failure:
            if failure.reason not in NOT_READY_REASONS:
                raise
            last = failure
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise last
        time.sleep(min(delay, remaining))
        if time.monotonic() >= deadline:
            raise last
        delay = min(delay * 2, RETRY_CAP)


def set_remaining(sock: socket.socket | None, deadline: float) -> None:
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise TimeoutError
    if sock is not None:
        sock.settimeout(remaining)


def read_bounded(
    response: http.client.HTTPResponse,
    sock: socket.socket | None,
    deadline: float,
    limit: int,
    feed: Callable[[bytes], bool],
) -> int:
    size = 0
    while not response.isclosed():
        set_remaining(sock, deadline)
        chunk = response.read1(READ_CHUNK_BYTES)
        if not chunk:
            break
        size += len(chunk)
        if size > limit:
            raise UpstreamProbeFailed("oversize", (f"the listing is larger than {MAX_TOOLS_BYTES} bytes",))
        if feed(chunk):
            break
    return size


class JsonBody:
    def __init__(self) -> None:
        self._raw = bytearray()

    def feed(self, chunk: bytes) -> bool:
        self._raw += chunk
        return False

    def message(self) -> dict[str, Any] | None:
        return json_message(bytes(self._raw))


class EventStream:
    def __init__(self, request_id: int) -> None:
        self._request_id = request_id
        self._pending = bytearray()
        self._line_endings = LineEndings()
        self._message: dict[str, Any] | None = None

    def feed(self, chunk: bytes) -> bool:
        start = max(0, len(self._pending) - 1)
        self._pending += self._line_endings.normalize(chunk)
        consumed = 0
        while self._message is None:
            boundary = self._pending.find(b"\n\n", start)
            if boundary < 0:
                break
            message = event_data(bytes(self._pending[consumed:boundary]))
            if message is not None and message.get("id") == self._request_id:
                self._message = message
            consumed = start = boundary + 2
        del self._pending[:consumed]
        return self._message is not None

    def message(self) -> dict[str, Any] | None:
        return self._message


def listing_result(
    response: http.client.HTTPResponse, message: dict[str, Any] | None, request_id: int
) -> dict[str, Any]:
    code = error_code(message)
    if response.status != 200:
        detail = f"HTTP {response.status}" + (f", JSON-RPC error {code}" if code is not None else "")
        raise UpstreamProbeFailed(f"http_{response.status}", (detail,))
    if response.getheader("mcp-session-id") is not None:
        raise UpstreamProbeFailed("session_required", ("the upstream answered with an Mcp-Session-Id",))
    if message is None or message.get("id") != request_id:
        raise UpstreamProbeFailed("not_a_listing", ("no JSON-RPC response with the request id",))
    if "error" in message:
        raise UpstreamProbeFailed("jsonrpc_error", (f"JSON-RPC error {code}",))
    result = message.get("result")
    if not isinstance(result, dict):
        raise UpstreamProbeFailed("not_a_listing", ("the response has no result object",))
    if result.get("resultType") != RESULT_TYPE_COMPLETE:
        raise UpstreamProbeFailed(
            "not_a_listing", (f"resultType {escaped(result.get('resultType'))} is not {RESULT_TYPE_COMPLETE!r}",)
        )
    return result


def error_code(message: dict[str, Any] | None) -> str | None:
    if message is None or not isinstance(message.get("error"), dict):
        return None
    code = message["error"].get("code")
    return str(code) if isinstance(code, int) and not isinstance(code, bool) else escaped(code)


def json_message(raw: bytes) -> dict[str, Any] | None:
    try:
        message = json.loads(raw)
    except ValueError:
        return None
    return message if isinstance(message, dict) else None


def event_data(event: bytes) -> dict[str, Any] | None:
    data = [line[len(b"data:") :].removeprefix(b" ") for line in event.split(b"\n") if line.startswith(b"data:")]
    return json_message(b"\n".join(data))


def compare_annotations(tools: list[dict[str, Any]], routes: ToolRoutes, service: str) -> list[str]:
    listed = {tool["name"]: tool for tool in tools}
    routed = sorted((route for route in routes if route.service == service), key=lambda route: route.name)
    if not routed:
        return [f"the routes table has no route for service {escaped(service)}"]
    problems = []
    for route in routed:
        tool = listed.get(route.name)
        if tool is None:
            problems.append(f"tool {escaped(route.name)} is routed but not listed")
            continue
        drafted = draft_param_headers(tool.get("inputSchema"))
        if isinstance(drafted, str):
            problems.append(f"tool {escaped(route.name)}: {drafted}")
            continue
        annotated = tuple(sorted(drafted.headers.items()))
        if annotated != route.param_headers:
            problems.append(
                f"tool {escaped(route.name)}: the upstream annotates {escaped(dict(annotated))}"
                f" but the route maps {escaped(dict(route.param_headers))}"
            )
    return problems
