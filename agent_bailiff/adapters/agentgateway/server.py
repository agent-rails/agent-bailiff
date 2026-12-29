from __future__ import annotations

import errno
import logging
import os
import socket
import stat
import threading
import time
from collections.abc import Callable, Mapping
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any, Protocol

import grpc

from agent_bailiff.adapters.agentgateway._proto import ext_mcp_pb2
from agent_bailiff.adapters.agentgateway.admission import FairSlots, Refusal, TenantCounts, TenantPlaces
from agent_bailiff.custodian.config import DEFAULT_RESPONSE_WORKERS, MAX_RESPONSE_WORKERS
from agent_bailiff.custodian.inflight import InflightRelease
from agent_bailiff.docket.peer import PeerCredentialsUnavailable, peer_uid
from agent_bailiff.docket.socket_dir import (
    SOCKET_MODE,
    open_lock_file,
    prepare_socket_dir,
    remove_stale_socket,
    try_lock,
    unlink_if_same,
)
from agent_bailiff.reported_count import ReportedCount

SERVICE = "agentgateway.dev.ext_mcp.ExtMcp"
GRPC_SOCKET_NAME = "grpc.sock"
RESPONSE_GRPC_SOCKET_NAME = "grpc-response.sock"
PRIVATE_DIR_FORBIDDEN_BITS = 0o077
DEFAULT_WORKERS = 8
DEFAULT_MAX_CONNECTIONS = 64
DEFAULT_MAX_CONCURRENT_RPCS = 256
RESPONSE_MAX_CONCURRENT_RPCS = 16
RESPONSE_GRPC_THREADS = 2 * RESPONSE_MAX_CONCURRENT_RPCS
ACCEPT_POLL_SECONDS = 0.2
GRPC_ABORT_STOP_SECONDS = 2.0
SCAN_WAIT_POLL_SECONDS = 0.1
SHED_LOG_INTERVAL_SECONDS = 10.0
SHED_LOG_TENANTS = 5
SHED_COUNT_TENANTS = 16
SHED_LOG_NAME_CHARS = 64
ACCEPT_BACKOFF_SECONDS = 0.05
ACCEPT_BACKOFF_CAP_SECONDS = 1.0
ACCEPT_RETRY_ERRNOS = frozenset({errno.EMFILE, errno.ENFILE, errno.ENOBUFS, errno.ENOMEM})
CHUNK_BYTES = 65536

logger = logging.getLogger(__name__)


class ExtMcpProcessor(Protocol):
    def check_request(self, message: ext_mcp_pb2.McpRequest) -> ext_mcp_pb2.McpRequestResult: ...


ClaimResult = ext_mcp_pb2.McpResponseResult | InflightRelease


class ClaimingProcessor(Protocol):
    def claim_response(self, message: ext_mcp_pb2.McpResponse) -> ClaimResult: ...

    def scan_response(
        self, claimed: InflightRelease, message: ext_mcp_pb2.McpResponse
    ) -> ext_mcp_pb2.McpResponseResult: ...


class ProcessorLocked(Exception):
    pass


class ResponseAdmission:
    def __init__(
        self,
        processor: ClaimingProcessor,
        workers: int,
        limit: int,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._processor = processor
        self._limit = limit
        share = limit // workers
        self._places = TenantPlaces(limit, share, min(2 * share, limit))
        self._slots = FairSlots(workers, SCAN_WAIT_POLL_SECONDS)
        self._shed = ReportedCount(clock, SHED_LOG_INTERVAL_SECONDS)
        self._tenant_shed = TenantCounts(clock, SHED_LOG_INTERVAL_SECONDS, SHED_COUNT_TENANTS)
        self._abandoned = ReportedCount(clock, SHED_LOG_INTERVAL_SECONDS)

    def check_response(self, message: ext_mcp_pb2.McpResponse, context: Any) -> ext_mcp_pb2.McpResponseResult:
        claim = self._processor.claim_response(message)
        if isinstance(claim, ext_mcp_pb2.McpResponseResult):
            return claim
        refusal = self._places.take(claim.tenant)
        if refusal is not None:
            self._refuse_place(refusal, claim.tenant, context)
        try:
            if not self._slots.acquire(claim.tenant, context.is_active):
                self._record_abandon()
                context.abort(grpc.StatusCode.CANCELLED, "response check abandoned while queued")
            try:
                return self._processor.scan_response(claim, message)
            finally:
                self._slots.release(claim.tenant)
        finally:
            self._places.give(claim.tenant)

    def _refuse_place(self, refusal: Refusal, tenant: str, context: Any) -> None:
        if refusal == "limit":
            self._record_shed()
            context.abort(grpc.StatusCode.RESOURCE_EXHAUSTED, "response check limit reached")
        self._record_tenant_shed(tenant)
        context.abort(grpc.StatusCode.RESOURCE_EXHAUSTED, "response check limit for the tenant reached")

    def _record_tenant_shed(self, tenant: str) -> None:
        due = self._tenant_shed.add(tenant)
        if due is None:
            return
        counts, others, total = due
        named = counts.most_common(SHED_LOG_TENANTS)
        more = len(counts) - len(named)
        logger.warning(
            "shed %d response checks of tenants over their share of the %d concurrent check limit after the"
            " upstream acted since the last report (%d shed since start); per tenant: %s%s%s",
            counts.total() + others,
            self._limit,
            total,
            ", ".join(f"{name[:SHED_LOG_NAME_CHARS]!r}={count}" for name, count in named),
            f" and {more} more tenants" if more else "",
            f" and {others} shed of tenants past the first {SHED_COUNT_TENANTS} counted by name" if others else "",
        )

    def _record_shed(self) -> None:
        due = self._shed.add()
        if due is None:
            return
        logger.warning(
            "shed %d response checks over the %d concurrent check limit after the upstream acted"
            " since the last report (%d shed since start)",
            due[0],
            self._limit,
            due[1],
        )

    def _record_abandon(self) -> None:
        due = self._abandoned.add()
        if due is None:
            return
        logger.warning(
            "abandoned %d response checks whose caller left while they were queued, after the upstream acted,"
            " since the last report (%d abandoned since start)",
            *due,
        )


class ProcessorServer:
    def __init__(
        self,
        handlers: Mapping[str, grpc.RpcMethodHandler],
        socket_path: Path,
        private_dir: Path,
        *,
        gateway_uid: int,
        socket_gid: int | None = None,
        workers: int = DEFAULT_WORKERS,
        max_connections: int = DEFAULT_MAX_CONNECTIONS,
        max_concurrent_rpcs: int = DEFAULT_MAX_CONCURRENT_RPCS,
        grpc_socket_name: str = GRPC_SOCKET_NAME,
        stop: threading.Event | None = None,
    ) -> None:
        if isinstance(gateway_uid, bool) or not isinstance(gateway_uid, int) or gateway_uid < 0:
            raise ValueError("gateway_uid must be a non-negative integer")
        self._handlers = dict(handlers)
        self._socket_path = socket_path
        self._grpc_path = private_dir / grpc_socket_name
        self._private_dir = private_dir
        self._gateway_uid = gateway_uid
        self._socket_gid = os.getegid() if socket_gid is None else socket_gid
        self._workers = workers
        self._max_connections = max_connections
        self._max_concurrent_rpcs = max_concurrent_rpcs
        self._grpc: Any = None
        self._listener: socket.socket | None = None
        self._lock_fd: int | None = None
        self._identity: tuple[int, int] | None = None
        self._accepting: threading.Thread | None = None
        self._stopping = threading.Event()
        self._relays: set[tuple[socket.socket, socket.socket]] = set()
        self._relays_lock = threading.Lock()
        self._stop = stop
        self._accept_errors = ReportedCount(time.monotonic, SHED_LOG_INTERVAL_SECONDS)
        self._relay_refused = ReportedCount(time.monotonic, SHED_LOG_INTERVAL_SECONDS)
        self.failed = threading.Event()
        self.failure: str | None = None

    def start(self) -> None:
        try:
            self._start()
        except BaseException as exc:
            try:
                self.close()
            except BaseException as cleanup:
                exc.add_note(f"closing the processor after the failed start also failed: {cleanup!r}")
            raise

    def close(self) -> None:
        self._stopping.set()
        errors: list[BaseException] = []
        for step in (self._join_accepting, self._close_listener, self._unlink_socket, self._shutdown_relays):
            try:
                step()
            except BaseException as exc:
                errors.append(exc)
        final_steps = (self._stop_grpc, self._close_lock) if self._accepting is None else (self._stop_grpc,)
        for step in final_steps:
            try:
                step()
            except BaseException as exc:
                errors.append(exc)
        if errors:
            for later in errors[1:]:
                errors[0].add_note(f"another close step also failed: {later!r}")
            raise errors[0]

    def _join_accepting(self) -> None:
        if self._accepting is not None and self._accepting.ident is not None:
            self._accepting.join()
        self._accepting = None

    def _close_listener(self) -> None:
        listener, self._listener = self._listener, None
        if listener is not None:
            listener.close()

    def _unlink_socket(self) -> None:
        identity, self._identity = self._identity, None
        if identity is not None:
            unlink_if_same(self._socket_path, identity)

    def _shutdown_relays(self) -> None:
        with self._relays_lock:
            relays = list(self._relays)
        for pair in relays:
            for connection in pair:
                _shutdown(connection)

    def _stop_grpc(self) -> None:
        server, self._grpc = self._grpc, None
        if server is not None:
            server.stop(None).wait()

    def _close_lock(self) -> None:
        fd, self._lock_fd = self._lock_fd, None
        if fd is not None:
            os.close(fd)

    def _start(self) -> None:
        _check_private_dir(self._private_dir)
        prepare_socket_dir(self._socket_path.parent, self._socket_gid)
        lock_path = self._socket_path.with_name(f"{self._socket_path.name}.lock")
        self._lock_fd = open_lock_file(lock_path)
        if not try_lock(self._lock_fd):
            raise ProcessorLocked(f"{lock_path} is held by another processor")
        remove_stale_socket(self._grpc_path)
        self._grpc = _grpc_server(self._handlers, self._grpc_path, self._workers, self._max_concurrent_rpcs)
        remove_stale_socket(self._socket_path)
        listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self._listener = listener
        listener.bind(str(self._socket_path))
        info = os.lstat(self._socket_path)
        self._identity = (info.st_dev, info.st_ino)
        os.chown(self._socket_path, -1, self._socket_gid)
        os.chmod(self._socket_path, SOCKET_MODE)
        listener.listen(self._max_connections)
        listener.settimeout(ACCEPT_POLL_SECONDS)
        self._accepting = threading.Thread(target=self._accept_loop, name="ext-mcp-accept", daemon=True)
        self._accepting.start()

    def _accept_loop(self) -> None:
        listener = self._listener
        if listener is None:
            return
        backoff = ACCEPT_BACKOFF_SECONDS
        while not self._stopping.is_set():
            try:
                connection, _ = listener.accept()
            except TimeoutError:
                continue
            except OSError as exc:
                if self._stopping.is_set():
                    return
                if exc.errno == errno.ECONNABORTED:
                    continue
                if exc.errno not in ACCEPT_RETRY_ERRNOS:
                    logger.exception("processor socket stopped accepting connections")
                    self._fail(f"the processor socket {self._socket_path} stopped accepting connections: {exc}")
                    return
                self._record_accept_error(exc)
                self._stopping.wait(backoff)
                backoff = min(2 * backoff, ACCEPT_BACKOFF_CAP_SECONDS)
                continue
            backoff = ACCEPT_BACKOFF_SECONDS
            connection.settimeout(None)
            self._admit(connection)

    def _fail(self, failure: str) -> None:
        self.failure = failure
        self.failed.set()
        if self._stop is not None:
            self._stop.set()

    def _record_accept_error(self, exc: OSError) -> None:
        due = self._accept_errors.add()
        if due is None:
            return
        logger.warning(
            "could not take %d processor connections since the last report (%d since start): %s; retrying",
            due[0],
            due[1],
            exc,
        )

    def _admit(self, connection: socket.socket) -> None:
        try:
            uid = peer_uid(connection)
        except (OSError, PeerCredentialsUnavailable):
            logger.warning("refused a processor connection whose peer uid could not be read")
            connection.close()
            return
        if uid != self._gateway_uid:
            logger.warning("refused a processor connection from uid %d; only the gateway uid may connect", uid)
            connection.close()
            return
        with self._relays_lock:
            full = len(self._relays) >= self._max_connections
        if full:
            logger.warning("refused a processor connection over the %d connection limit", self._max_connections)
            connection.close()
            return
        try:
            upstream = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        except OSError as exc:
            self._record_accept_error(exc)
            connection.close()
            return
        try:
            upstream.connect(str(self._grpc_path))
        except OSError:
            logger.exception("processor gRPC socket is unreachable")
            upstream.close()
            connection.close()
            return
        self._relay(connection, upstream)

    def _relay(self, downstream: socket.socket, upstream: socket.socket) -> None:
        pair = (downstream, upstream)
        with self._relays_lock:
            self._relays.add(pair)
        remaining = [2]
        remaining_lock = threading.Lock()

        def pump(source: socket.socket, target: socket.socket) -> None:
            try:
                while chunk := source.recv(CHUNK_BYTES):
                    target.sendall(chunk)
            except OSError:
                pass
            finally:
                try:
                    target.shutdown(socket.SHUT_WR)
                except OSError:
                    pass
                with remaining_lock:
                    remaining[0] -= 1
                    done = remaining[0] == 0
                if done:
                    self._forget(pair)

        for started, (source, target) in enumerate(((downstream, upstream), (upstream, downstream))):
            try:
                threading.Thread(target=pump, args=(source, target), name="ext-mcp-relay", daemon=True).start()
            except RuntimeError:
                self._refuse_relay(pair, started, remaining, remaining_lock)
                return

    def _refuse_relay(
        self,
        pair: tuple[socket.socket, socket.socket],
        started: int,
        remaining: list[int],
        remaining_lock: threading.Lock,
    ) -> None:
        for connection in pair:
            _shutdown(connection)
        with remaining_lock:
            remaining[0] -= 2 - started
            done = remaining[0] == 0
        if done:
            self._forget(pair)
        due = self._relay_refused.add()
        if due is None:
            return
        logger.warning(
            "refused %d processor connections whose relay thread could not start since the last report"
            " (%d since start)",
            *due,
        )

    def _forget(self, pair: tuple[socket.socket, socket.socket]) -> None:
        with self._relays_lock:
            self._relays.discard(pair)
        for connection in pair:
            connection.close()


def request_handlers(processor: ExtMcpProcessor) -> dict[str, grpc.RpcMethodHandler]:
    return {
        "CheckRequest": grpc.unary_unary_rpc_method_handler(
            lambda message, _context: processor.check_request(message),
            request_deserializer=ext_mcp_pb2.McpRequest.FromString,
            response_serializer=ext_mcp_pb2.McpRequestResult.SerializeToString,
        )
    }


def response_handlers(admission: ResponseAdmission) -> dict[str, grpc.RpcMethodHandler]:
    return {
        "CheckResponse": grpc.unary_unary_rpc_method_handler(
            admission.check_response,
            request_deserializer=ext_mcp_pb2.McpResponse.FromString,
            response_serializer=ext_mcp_pb2.McpResponseResult.SerializeToString,
        )
    }


def response_server(
    processor: ClaimingProcessor,
    socket_path: Path,
    private_dir: Path,
    *,
    gateway_uid: int,
    socket_gid: int | None = None,
    workers: int = DEFAULT_RESPONSE_WORKERS,
    stop: threading.Event | None = None,
) -> ProcessorServer:
    if isinstance(workers, bool) or not isinstance(workers, int) or not 1 <= workers <= MAX_RESPONSE_WORKERS:
        raise ValueError(f"response workers must be an integer between 1 and {MAX_RESPONSE_WORKERS}")
    return ProcessorServer(
        response_handlers(ResponseAdmission(processor, workers, RESPONSE_MAX_CONCURRENT_RPCS)),
        socket_path,
        private_dir,
        gateway_uid=gateway_uid,
        socket_gid=socket_gid,
        workers=RESPONSE_GRPC_THREADS,
        max_concurrent_rpcs=RESPONSE_GRPC_THREADS,
        grpc_socket_name=RESPONSE_GRPC_SOCKET_NAME,
        stop=stop,
    )


def _grpc_server(
    handlers: Mapping[str, grpc.RpcMethodHandler], path: Path, workers: int, max_concurrent_rpcs: int
) -> Any:
    server = grpc.server(
        ThreadPoolExecutor(max_workers=workers, thread_name_prefix="ext-mcp"),
        maximum_concurrent_rpcs=max_concurrent_rpcs,
    )
    server.add_generic_rpc_handlers((grpc.method_handlers_generic_handler(SERVICE, dict(handlers)),))
    server.add_insecure_port(f"unix:{path}")
    try:
        server.start()
    except BaseException as exc:
        try:
            if not server.stop(0).wait(GRPC_ABORT_STOP_SECONDS):
                exc.add_note(
                    f"the gRPC server did not stop within {GRPC_ABORT_STOP_SECONDS} s;"
                    " its socket stays bound until the process exits"
                )
        except BaseException as stop_error:
            exc.add_note(f"stopping the gRPC server after the failed start also failed: {stop_error!r}")
        raise
    return server


def _check_private_dir(directory: Path) -> None:
    info = os.lstat(directory)
    if (
        not stat.S_ISDIR(info.st_mode)
        or info.st_uid != os.geteuid()
        or stat.S_IMODE(info.st_mode) & PRIVATE_DIR_FORBIDDEN_BITS
    ):
        raise PermissionError(f"{directory} must be a directory owned by uid {os.geteuid()} with mode 0700")


def _shutdown(connection: socket.socket) -> None:
    try:
        connection.shutdown(socket.SHUT_RDWR)
    except OSError:
        pass
