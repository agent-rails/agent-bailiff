from __future__ import annotations

import logging
import time
from collections.abc import Callable, Iterable, Sequence
from typing import Protocol

from google.protobuf import struct_pb2

from agent_bailiff.adapters.agentgateway._proto import ext_mcp_pb2
from agent_bailiff.adapters.agentgateway.calls import TOOLS_CALL, CallRefused, read_call, read_routed_call
from agent_bailiff.adapters.agentgateway.server import ClaimResult
from agent_bailiff.chain_headers import (
    LEAF_PROOF_HEADER,
    LINKS_HEADER,
    NONCE_HEADER,
    TASK_ROOT_HEADER,
    TRACEPARENT_HEADER,
)
from agent_bailiff.custodian.bindings import HEADER_NAME
from agent_bailiff.custodian.custodian import (
    Released,
    ReleaseResult,
    ResponseChecked,
    ResponseClaim,
    ResponseRefused,
    ResponseResult,
)
from agent_bailiff.custodian.inflight import InflightRelease
from agent_bailiff.custodian.release import RELEASE_HEADER
from agent_bailiff.decide.decider import Decision
from agent_bailiff.decide.request import OperationRequest
from agent_bailiff.routes import ToolRoutes

CLEARANCE_KEY = "clearance"
RELEASE_REFUSED = "release_refused"
METHOD_REFUSED = "method_refused"
LISTING_METHODS = frozenset({"tools/list"})
AGENT_CREDENTIAL_HEADERS = frozenset({"authorization", "proxy-authorization", "cookie", RELEASE_HEADER})
CHAIN_HEADERS = frozenset({LEAF_PROOF_HEADER, LINKS_HEADER, NONCE_HEADER, TASK_ROOT_HEADER})
UPSTREAM_HEADERS = frozenset({"accept", "content-type", "mcp-protocol-version", TRACEPARENT_HEADER, "tracestate"})

logger = logging.getLogger(__name__)

Clock = Callable[[], int]


class CallDecider(Protocol):
    def check(self, request: OperationRequest, now: int) -> Decision: ...


class CredentialReleaser(Protocol):
    def release(self, clearance_token: object, request: object, service: str, now: int) -> ReleaseResult: ...


class CallResultChecker(Protocol):
    def claim_response(self, clearance_token: object, result_size: int, now: int) -> ResponseClaim: ...

    def scan_response(self, release: InflightRelease, result: bytes, now: int) -> ResponseResult: ...


def system_clock() -> int:
    return int(time.time())


class DecideProcessor:
    def __init__(self, decider: CallDecider, routes: ToolRoutes, clock: Clock = system_clock) -> None:
        self._decider = decider
        self._routes = routes
        self._clock = clock

    def check_request(self, message: ext_mcp_pb2.McpRequest) -> ext_mcp_pb2.McpRequestResult:
        try:
            return self._check(message)
        except Exception:
            logger.exception("decide processor failed with an internal error")
            return refuse("internal_error")

    def _check(self, message: ext_mcp_pb2.McpRequest) -> ext_mcp_pb2.McpRequestResult:
        if message.method in LISTING_METHODS:
            return passed()
        if message.method != TOOLS_CALL:
            logger.warning("decide processor refused a method outside the allowlist: %r", message.method[:64])
            return refuse(METHOD_REFUSED)
        try:
            request = read_call(message, self._routes)
        except CallRefused as refusal:
            logger.warning("decide processor refused an unreadable call: %s", refusal.reason)
            return refuse(refusal.reason)
        decision = self._decider.check(request, self._clock())
        if not decision.allowed or not decision.clearance:
            return refuse(decision.reason)
        metadata = struct_pb2.Struct()
        metadata.update({CLEARANCE_KEY: decision.clearance})
        return ext_mcp_pb2.McpRequestResult(**{"pass": ext_mcp_pb2.Pass()}, metadata=metadata)


class CustodianProcessor:
    def __init__(
        self,
        custodian: CredentialReleaser,
        routes: ToolRoutes,
        credential_headers: Iterable[str],
        clock: Clock = system_clock,
    ) -> None:
        names = frozenset(credential_headers)
        if not all(isinstance(name, str) and HEADER_NAME.fullmatch(name) for name in names):
            raise ValueError("credential_headers must be HTTP field names")
        self._custodian = custodian
        self._routes = routes
        self._clock = clock
        self._stripped = AGENT_CREDENTIAL_HEADERS | CHAIN_HEADERS | {name.lower() for name in names}

    def check_request(self, message: ext_mcp_pb2.McpRequest) -> ext_mcp_pb2.McpRequestResult:
        try:
            return self._check(message)
        except Exception:
            logger.exception("custodian processor failed with an internal error")
            return refuse("internal_error")

    def _check(self, message: ext_mcp_pb2.McpRequest) -> ext_mcp_pb2.McpRequestResult:
        if message.method != TOOLS_CALL:
            return self._passed_without(message, frozenset())
        clearance = _clearance(message)
        if clearance is None:
            logger.warning("custodian processor refused a call without a clearance in the metadata context")
            return refuse("clearance_missing")
        try:
            route, request = read_routed_call(message, self._routes)
        except CallRefused as refusal:
            logger.warning("custodian processor refused an unreadable call: %s", refusal.reason)
            return refuse(refusal.reason)
        try:
            params = [
                ext_mcp_pb2.McpHeader(key=name, value=value.encode("ascii"))
                for name, value in route.param_header_values(request.args)
            ]
        except ValueError:
            logger.error("custodian processor refused a call whose header arguments the route did not check")
            return refuse("internal_error")
        result = self._custodian.release(clearance, request, route.service, self._clock())
        if not isinstance(result, Released):
            logger.warning("custodian processor refused a release: %s", result.reason)
            return refuse(RELEASE_REFUSED)
        released = ext_mcp_pb2.McpHeader(key=result.header_name, value=result.header_value.encode("ascii"))
        kept = frozenset({result.header_name.lower()} | {header.key for header in params})
        return self._passed_without(message, kept, [released, *params])

    def _passed_without(
        self,
        message: ext_mcp_pb2.McpRequest,
        kept: frozenset[str],
        released: Sequence[ext_mcp_pb2.McpHeader] = (),
    ) -> ext_mcp_pb2.McpRequestResult:
        seen = {header.key.lower() for header in message.headers if not header.key.startswith(":")}
        mutation = ext_mcp_pb2.HeaderMutation(
            set=released,
            remove=sorted((self._stripped | seen) - UPSTREAM_HEADERS - kept),
        )
        return ext_mcp_pb2.McpRequestResult(**{"pass": ext_mcp_pb2.Pass()}, header_mutation=mutation)


class RedactorProcessor:
    def __init__(self, custodian: CallResultChecker, clock: Clock = system_clock) -> None:
        self._custodian = custodian
        self._clock = clock

    def claim_response(self, message: ext_mcp_pb2.McpResponse) -> ClaimResult:
        try:
            return self._claim(message)
        except Exception:
            logger.exception("redactor processor failed to claim a call result with an internal error")
            return refuse_response("response_internal_error")

    def scan_response(
        self, claimed: InflightRelease, message: ext_mcp_pb2.McpResponse
    ) -> ext_mcp_pb2.McpResponseResult:
        try:
            return self._scan(claimed, message)
        except Exception:
            logger.exception("redactor processor failed with an internal error")
            return refuse_response("response_internal_error")

    def _claim(self, message: ext_mcp_pb2.McpResponse) -> ClaimResult:
        if message.method != TOOLS_CALL:
            return ext_mcp_pb2.McpResponseResult(**{"pass": ext_mcp_pb2.Pass()})
        clearance = _clearance(message)
        if clearance is None:
            logger.warning("redactor processor refused a call result without a clearance in the metadata context")
            return refuse_response("response_clearance_missing")
        claim = self._custodian.claim_response(clearance, len(message.mcp_response), self._clock())
        if isinstance(claim, ResponseRefused):
            return refuse_response(claim.reason)
        return claim

    def _scan(self, claimed: InflightRelease, message: ext_mcp_pb2.McpResponse) -> ext_mcp_pb2.McpResponseResult:
        result = self._custodian.scan_response(claimed, message.mcp_response, self._clock())
        if not isinstance(result, ResponseChecked):
            return refuse_response(result.reason)
        if result.result is None:
            return ext_mcp_pb2.McpResponseResult(**{"pass": ext_mcp_pb2.Pass()})
        return ext_mcp_pb2.McpResponseResult(mutated=result.result)


def passed() -> ext_mcp_pb2.McpRequestResult:
    return ext_mcp_pb2.McpRequestResult(**{"pass": ext_mcp_pb2.Pass()})


def refuse(reason: str) -> ext_mcp_pb2.McpRequestResult:
    error = ext_mcp_pb2.AuthorizationError(code=ext_mcp_pb2.AuthorizationError.PERMISSION_DENIED, reason=reason)
    return ext_mcp_pb2.McpRequestResult(error=error)


def refuse_response(reason: str) -> ext_mcp_pb2.McpResponseResult:
    error = ext_mcp_pb2.AuthorizationError(code=ext_mcp_pb2.AuthorizationError.PERMISSION_DENIED, reason=reason)
    return ext_mcp_pb2.McpResponseResult(error=error)


def _clearance(message: ext_mcp_pb2.McpRequest | ext_mcp_pb2.McpResponse) -> str | None:
    if not message.HasField("metadata_context"):
        return None
    value = message.metadata_context.fields.get(CLEARANCE_KEY)
    if value is None or not value.string_value:
        return None
    clearance: str = value.string_value
    return clearance
