from __future__ import annotations

import heapq
import json
import re
import urllib.parse
from collections.abc import Iterator, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from types import MappingProxyType
from typing import Any

from agent_bailiff.adapters.agentgateway.processors import CLEARANCE_KEY
from agent_bailiff.adapters.agentgateway.upstreams import NOT_A_HOST, UpstreamOrigin, canonical_host
from agent_bailiff.chain_headers import CALL_HEADERS, REQUIRED_HEADERS, TRACEPARENT_HEADER
from agent_bailiff.client.client import REFUSAL_REASONS
from agent_bailiff.client.contract import PROTOCOL_HEADER, PROTOCOL_VERSION
from agent_bailiff.custodian.bindings import HEADER_NAME
from agent_bailiff.custodian.config import MAX_UPSTREAM_TIMEOUT
from agent_bailiff.custodian.release import RELEASE_HEADER
from agent_bailiff.plain_http import LOOPBACK_HOSTS, PLAIN_HTTP_HOSTS, allows_plain_http, parse_transport_url

TOP_LEVEL_KEYS = frozenset({"config", "mcp", "frontendPolicies", "gateways"})
FRONTEND_KEYS = frozenset({"accessLog", "http"})
MAX_BUFFER_SIZE = 2 * 1024 * 1024
GATEWAY_LISTENER_KEYS = frozenset({"port", "tls"})
GATEWAY_TLS_KEYS = frozenset({"cert", "key"})
LISTENER_ADDRESS_KEYS = ("adminAddr", "statsAddr", "readinessAddr")
CONFIG_KEYS = frozenset({*LISTENER_ADDRESS_KEYS, "logging"})
LOOPBACK_ADDRESS = re.compile(r"(?:127\.0\.0\.1|\[::1\]):([1-9][0-9]{0,4})")
LOGGING_KEYS = frozenset({"level", "format"})
LOGGING_LEVELS = ("error", "warn", "info")
LOGGING_FORMATS = ("text", "json")
MCP_KEYS = frozenset({"port", "targets", "policies", "statefulMode", "dnsRebindingProtection"})
DEFAULT_MCP_PORT = 3000
MCP_POLICY_KEYS = frozenset(
    {"mcpGuardrails", "mcpAuthorization", "authorization", "timeout", "requestHeaderModifier", "transformations"}
)
TARGET_KEYS = frozenset({"name", "mcp", "sse", "stdio", "openapi", "policies"})
TARGET_POLICY_KEYS = frozenset({"backendTLS"})
TARGET_TLS_KEYS = frozenset({"root"})
HTTP_TARGET_KEYS = frozenset({"host", "port", "path"})
TARGET_PATH = re.compile(r"/(?!/)[A-Za-z0-9._~!$&'()*+,;=:@%/-]*")
BAILIFF_PROCESSOR_KEYS = frozenset({"kind", "host", "methods", "failureMode", "requestHeaders", "metadata"})
HEADER_FILTER_KEYS = frozenset({"allowed", "disallowed"})
BAILIFF_METHODS = {"*": "request"}
REDACTOR_METHODS = {"tools/call": "response"}
TIMEOUT_KEYS = frozenset({"requestTimeout", "backendRequestTimeout", "responseIdleTimeout"})
BOUNDED_TIMEOUTS = ("requestTimeout", "backendRequestTimeout")
MAX_UPSTREAM_TIMEOUT_MS = MAX_UPSTREAM_TIMEOUT * 1000
DURATION = re.compile(r"([1-9][0-9]{0,8})(ms|s|m)")
DURATION_UNIT_MS = {"ms": 1, "s": 1000, "m": 60_000}
METHOD_RULE = 'mcp.methodName == "tools/call" || mcp.methodName == "tools/list"'
PROTOCOL_RULE = (
    f'"{PROTOCOL_HEADER}" in request.headers && request.headers["{PROTOCOL_HEADER}"] == "{PROTOCOL_VERSION}"'
    ' && has(mcp.methodName) && !mcp.methodName.startsWith("notifications/")'
)
AGENT_CREDENTIAL_HEADERS = frozenset({"authorization", "proxy-authorization", "cookie", RELEASE_HEADER})
CHAIN_HEADER_PREFIX = "x-bailiff-"
REMOVE_PATH = "$.mcp.policies.requestHeaderModifier.remove"
PROTOCOL_POLICY_KEY = ("$.mcp.policies", "authorization")
CLEARANCE_EXPRESSION = f"mcpGuardrails.{CLEARANCE_KEY}"
ACCESS_LOG_REMOVED_FIELDS = frozenset({"mcp.error.message"})
SESSION_LOG_FIELD = "agentgateway.session"
DEFAULT_PORTS = {"http": 80, "https": 443}
LEADING_ZERO_PORT = re.compile(r":0[0-9]*$")
MAX_LISTED_KEYS = 10
MAX_SHOWN_CHARS = 128
MAX_REPORTED_PROBLEMS = 50
MAX_PROBLEM_CHARS = 2048

_REFUSAL_REASON_LIST = "[" + ", ".join(f"'{reason}'" for reason in sorted(REFUSAL_REASONS)) + "]"


def _refusal_shape(result: str) -> str:
    return (
        f"has({result}.isError) && {result}.isError == true"
        f" && has({result}.content) && size({result}.content) == 1"
        f" && has({result}.content[0].text) && {result}.content[0].text in {_REFUSAL_REASON_LIST}"
    )


REFUSAL_SHAPE = _refusal_shape("mcp.result")
REQUEST_ONLY_PHASES = frozenset({"request", "off"})
RESPONSE_ONLY_PHASES = frozenset({"response", "off"})
REFUSAL_GUARD = {
    "kind": "expression",
    "methods": {"tools/call": "response"},
    "condition": REFUSAL_SHAPE,
    "reject": "the upstream answer has the shape of a bailiff refusal",
}

EVENT_FRAME = "event: message\ndata: "
KEPT_ERROR_CODES = (-32001, -32022, -32600, -32601, -32602, -32603)
WITHHELD_ERROR_CODE = -32603
WITHHELD_ERROR_TEXT = "error text withheld"
_FRAME = json.dumps(EVENT_FRAME)
_EVENT_END = json.dumps("\n\n")
_OWN_EVENTS = (
    f"[string(response.body).split({_EVENT_END}).filter(e, e.startsWith({_FRAME})"
    f" && [json(e.substring({len(EVENT_FRAME)}))].exists(m, has(m.id) && m.id == rid))]"
)
_OWN_MESSAGE = f"json(own[0].substring({len(EVENT_FRAME)}))"
_CODE_OF_M = (
    f"has(m.error) && has(m.error.code) && m.error.code in {list(KEPT_ERROR_CODES)}"
    f" ? m.error.code : {WITHHELD_ERROR_CODE}"
)


def _withheld(code: str) -> str:
    return (
        f'toJson({{"jsonrpc": "2.0", "id": rid, "error": {{"code": {code},'
        f' "message": {json.dumps(WITHHELD_ERROR_TEXT)}}}}})'
    )


_KEPT_EVENT_CODE = f"size(own) == 1 ? [{_OWN_MESSAGE}].map(m, {_CODE_OF_M})[0] : {WITHHELD_ERROR_CODE}"
_EVENT_STREAM = (
    f"{_OWN_EVENTS}.map(own, size(own) == 1 && [{_OWN_MESSAGE}].exists(m, has(m.result))"
    f" ? own[0] + {_EVENT_END} : {_FRAME} + {_withheld(_KEPT_EVENT_CODE)} + {_EVENT_END})[0]"
)
_REFUSAL = (
    'toJson({"jsonrpc": "2.0", "id": rid, "result": {"resultType": "complete",'
    ' "content": [{"type": "text", "text": m.result.content[0].text}], "isError": true}})'
)
_OWN_M = "has(m.id) && m.id == rid"
_PLAIN_JSON = (
    f"[json(string(response.body))].map(m, {_OWN_M} && has(m.result) && {_refusal_shape('m.result')}"
    f" ? {_REFUSAL} : {_withheld(f'{_OWN_M} ? ({_CODE_OF_M}) : {WITHHELD_ERROR_CODE}')})[0]"
)
RESPONSE_FILTER = (
    f'response.code == 200 ? [json(request.body).id].map(rid, string(response.body).startsWith("{{")'
    f" ? {_PLAIN_JSON} : {_EVENT_STREAM})[0]"
    ' : int("upstream status not 200")'
)
RESPONSE_TRANSFORMATIONS = {"response": {"body": RESPONSE_FILTER}}


@dataclass(frozen=True)
class GatewayExpectations:
    decide_socket: Path
    custodian_socket: Path
    redactor_socket: Path
    services: frozenset[str]
    credential_headers: frozenset[str]
    effector_services: frozenset[str] = frozenset()
    stack_hosts: frozenset[str] = frozenset()
    upstreams: Mapping[str, UpstreamOrigin] = field(default_factory=lambda: MappingProxyType({}))

    def __post_init__(self) -> None:
        sockets = (self.decide_socket, self.custodian_socket, self.redactor_socket)
        for name, value in zip(("decide_socket", "custodian_socket", "redactor_socket"), sockets, strict=True):
            if not isinstance(value, Path) or not value.is_absolute():
                raise ValueError(f"{name} must be an absolute path")
        if len(set(sockets)) != len(sockets):
            raise ValueError("decide, custodian and redactor must listen on different sockets")
        if not self.services or not all(isinstance(item, str) and item for item in self.services):
            raise ValueError("services must be a non-empty set of non-empty str")
        if not all(isinstance(item, str) and HEADER_NAME.fullmatch(item) for item in self.credential_headers):
            raise ValueError("credential_headers must be HTTP field names")
        object.__setattr__(self, "stack_hosts", frozenset(_approved_host(name) for name in self.stack_hosts))
        if not all(isinstance(name, str) and name for name in self.upstreams):
            raise ValueError("upstreams must be keyed by non-empty service names")
        if not all(isinstance(origin, UpstreamOrigin) for origin in self.upstreams.values()):
            raise ValueError("upstreams must map each service to an UpstreamOrigin")
        object.__setattr__(self, "upstreams", MappingProxyType(dict(self.upstreams)))


def cut_problem(text: str) -> str:
    return text if len(text) <= MAX_PROBLEM_CHARS else f"{text[:MAX_PROBLEM_CHARS]}..."


class Problems:
    def __init__(self) -> None:
        self._kept: list[str] = []
        self._omitted = 0

    def append(self, problem: str) -> None:
        if len(self._kept) < MAX_REPORTED_PROBLEMS:
            self._kept.append(cut_problem(problem))
        else:
            self._omitted += 1

    def report(self) -> tuple[str, ...]:
        if self._omitted:
            return (*self._kept, f"and {self._omitted} more problems")
        return tuple(self._kept)


def validate_gateway_config(document: object, expected: GatewayExpectations) -> tuple[str, ...]:
    if not isinstance(document, dict):
        return ("the gateway config must be a JSON object",)
    problems = Problems()
    _only_keys(problems, "the top level", document, TOP_LEVEL_KEYS)
    config = document.get("config", {})
    if isinstance(config, dict):
        _only_keys(problems, "config", config, CONFIG_KEYS)
        _check_listener_addresses(problems, config, _mcp_listener_port(document))
        _check_logging(problems, config.get("logging", {}))
    else:
        problems.append("config must be an object")
    mcp = document.get("mcp")
    if not isinstance(mcp, dict):
        problems.append("the gateway config must have an mcp object")
        return problems.report()
    _only_keys(problems, "mcp", mcp, MCP_KEYS)
    if "port" in mcp and not _is_valid_target_port(mcp["port"]):
        problems.append("mcp.port must be an integer from 1 to 65535")
    if "dnsRebindingProtection" in mcp and mcp["dnsRebindingProtection"] is not True:
        problems.append("mcp.dnsRebindingProtection may only be the JSON boolean true")
    if "gateways" in document:
        _check_gateways(problems, document["gateways"], mcp)
    if mcp.get("statefulMode") != "stateless":
        problems.append('mcp.statefulMode must be "stateless"; the stateful event stream reaches upstreams unchecked')
    _check_targets(problems, mcp.get("targets"), expected)
    _check_policies(problems, mcp.get("policies"), expected)
    _check_access_log(problems, document.get("frontendPolicies"))
    _check_body_limit(problems, document.get("frontendPolicies"))
    _check_credential_headers(problems, document, expected.credential_headers)
    return problems.report()


def _check_gateways(problems: Problems, gateways: object, mcp: Mapping[str, Any]) -> None:
    if not isinstance(gateways, dict) or set(gateways) != {"default"}:
        problems.append("gateways must be an object holding only default")
        return
    listener = gateways["default"]
    if not isinstance(listener, dict) or set(listener) != GATEWAY_LISTENER_KEYS:
        problems.append("gateways.default must hold only port and tls")
        return
    if not _is_valid_target_port(listener["port"]):
        problems.append("gateways.default.port must be a number from 1 to 65535")
    tls = listener["tls"]
    if (
        not isinstance(tls, dict)
        or set(tls) != GATEWAY_TLS_KEYS
        or not all(isinstance(tls[key], str) and tls[key] for key in GATEWAY_TLS_KEYS)
    ):
        problems.append("gateways.default.tls must hold only cert and key, each a non-empty path")
    if "port" in mcp:
        problems.append("mcp.port must be absent when gateways is set; it would keep a plaintext listener")


def _check_listener_addresses(problems: Problems, config: Mapping[str, Any], mcp_port: int | None) -> None:
    seen: dict[str, str] = {}
    for key in LISTENER_ADDRESS_KEYS:
        address = config.get(key)
        match = LOOPBACK_ADDRESS.fullmatch(address) if isinstance(address, str) else None
        if match is None or int(match.group(1)) > 65535:
            problems.append(
                f"config.{key} must be 127.0.0.1:PORT or [::1]:PORT; "
                "agentgateway binds statsAddr and readinessAddr on every interface when they are absent"
            )
            continue
        bound = match.group(0)
        if bound in seen:
            problems.append(f"config.{key} and config.{seen[bound]} both name {bound}; each needs its own")
        seen.setdefault(bound, key)
        if int(match.group(1)) == mcp_port:
            problems.append(
                f"config.{key} must not use port {mcp_port}; the MCP listener binds that port on every interface"
            )


def _mcp_listener_port(document: Mapping[str, Any]) -> int | None:
    gateways = document.get("gateways")
    mcp = document.get("mcp")
    if isinstance(gateways, dict):
        listener = gateways.get("default")
        port = listener.get("port") if isinstance(listener, dict) else None
    elif isinstance(mcp, dict):
        port = mcp.get("port", DEFAULT_MCP_PORT)
    else:
        return None
    return port if _is_valid_target_port(port) else None


def _check_logging(problems: Problems, logging: object) -> None:
    if not isinstance(logging, dict) or not set(logging) <= LOGGING_KEYS:
        problems.append(
            "config.logging may set only level and format; its other keys add, filter or ship access-log fields "
            "outside frontendPolicies.accessLog"
        )
        return
    if "level" in logging and logging["level"] not in LOGGING_LEVELS:
        problems.append(
            "config.logging.level must be error, warn or info; "
            "more verbose levels and filter directives were not checked for credential output"
        )
    if "format" in logging and logging["format"] not in LOGGING_FORMATS:
        problems.append("config.logging.format must be text or json")


def _check_access_log(problems: Problems, frontend: object) -> None:
    access_log = frontend.get("accessLog") if isinstance(frontend, dict) else None
    remove = access_log.get("remove") if isinstance(access_log, dict) else None
    if (
        not isinstance(frontend, dict)
        or not {"accessLog"} <= set(frontend) <= FRONTEND_KEYS
        or not isinstance(access_log, dict)
        or set(access_log) != {"remove"}
        or not isinstance(remove, list)
        or not all(isinstance(name, str) for name in remove)
        or len(set(remove)) != len(remove)
    ):
        problems.append(
            'frontendPolicies must be exactly {"accessLog": {"remove": [unique field names]}}, '
            'with or without "http"; '
            "the access log keeps upstream error text, which can echo a released credential"
        )
        return
    missing = sorted(ACCESS_LOG_REMOVED_FIELDS - set(remove))
    if missing:
        problems.append(
            f"frontendPolicies.accessLog.remove is missing {', '.join(missing)}; "
            "upstream error text can echo a released credential"
        )
    if SESSION_LOG_FIELD not in remove:
        problems.append(
            f"frontendPolicies.accessLog.remove must include {SESSION_LOG_FIELD}; "
            "agentgateway logs it from a header the agent sets, so an agent could write a value of its choosing "
            "into the access log"
        )


def _check_body_limit(problems: Problems, frontend: object) -> None:
    http = frontend.get("http") if isinstance(frontend, dict) else None
    size = http.get("maxBufferSize") if isinstance(http, dict) else None
    if not isinstance(http, dict) or set(http) != {"maxBufferSize"} or type(size) is not int or size != MAX_BUFFER_SIZE:
        problems.append(
            f'frontendPolicies.http must be exactly {{"maxBufferSize": {MAX_BUFFER_SIZE}}}; '
            "the redactor and the response transformation are sized for a body of at most that many bytes"
        )


def _check_targets(problems: Problems, targets: object, expected: GatewayExpectations) -> None:
    if not isinstance(targets, list):
        problems.append("mcp.targets must be a list")
        return
    seen: dict[str, Mapping[str, Any]] = {}
    for index, target in enumerate(targets):
        if not isinstance(target, dict) or not isinstance(target.get("name"), str):
            problems.append(f"mcp.targets[{index}] must be an object with a name")
            continue
        name = target["name"]
        if name in seen:
            problems.append(f"mcp target {_shown(name)} is defined more than once")
        seen[name] = target
        _only_keys(problems, f"mcp target {_shown(name)}", target, TARGET_KEYS)
        policies = target.get("policies", {})
        if not isinstance(policies, dict):
            problems.append(f"mcp target {_shown(name)} policies must be an object")
        else:
            _only_keys(problems, f"mcp target {_shown(name)} policies", policies, TARGET_POLICY_KEYS)
            if "backendTLS" in policies:
                _check_backend_tls(problems, name, policies["backendTLS"])
    for name in sorted(set(seen) - expected.services):
        problems.append(
            f"mcp target {_shown(name)} is not a gateway-bound service; check-config validates the transport "
            "only of services the routes name, so this target's transport is not checked"
        )
    catalog_listeners: dict[str, str] = {}
    for service in sorted(expected.services):
        target = seen.get(service)
        if target is None:
            problems.append(f"gateway-bound service {_shown(service)} has no mcp target")
            continue
        transport = [key for key in ("mcp", "sse", "stdio", "openapi") if key in target]
        if transport != ["mcp"] or not isinstance(target["mcp"], dict):
            problems.append(
                f"gateway-bound service {_shown(service)} must be an HTTP mcp target; "
                "stdio, sse and openapi upstreams cannot carry the released header"
            )
            continue
        _only_keys(problems, f"mcp target {_shown(service)} mcp", target["mcp"], HTTP_TARGET_KEYS)
        try:
            url = _parse_target_host(target["mcp"])
            origin = _target_origin(target["mcp"], url)
        except ValueError as exc:
            problems.append(f"mcp target {_shown(service)} is malformed: {exc}")
            continue
        host = url.hostname or ""
        entry = expected.upstreams.get(service)
        if service in expected.effector_services:
            catalog_listeners.setdefault(origin.listener, service)
            if url.scheme != "http" or host not in LOOPBACK_HOSTS:
                problems.append(
                    f"catalog service {_shown(service)} must target the effector over http on {PLAIN_HTTP_HOSTS}; "
                    "releases and clearances must not leave the host"
                )
        elif url.scheme != "https" and not allows_plain_http(host):
            problems.append(
                f"gateway-bound service {_shown(service)} must target https, or http only on {PLAIN_HTTP_HOSTS}; "
                "a host without a scheme is http, and the released credential must not cross the network in cleartext"
            )
        elif _names_host(host, expected.stack_hosts) and not _has_backend_root(target):
            problems.append(
                f"gateway-bound service {_shown(service)} targets a host in the stack over https and must set "
                "policies.backendTLS.root; with the system roots any public CA can vouch for that name"
            )
        elif entry is None:
            problems.append(
                f"gateway-bound service {_shown(service)} has no --upstream entry; name the one origin "
                "the custodian may release the service's credential to"
            )
        elif origin != entry:
            problems.append(
                f"gateway-bound service {_shown(service)} targets {_shown(str(origin))}, but its --upstream entry "
                f"is {_shown(str(entry))}; the custodian would release the service's credential to that origin"
            )
    _check_upstream_entries(problems, expected, catalog_listeners)


def _check_upstream_entries(
    problems: Problems, expected: GatewayExpectations, catalog_listeners: Mapping[str, str]
) -> None:
    services_by_listener: dict[str, list[str]] = {}
    for service, origin in sorted(expected.upstreams.items()):
        if service not in expected.services:
            problems.append(f"--upstream names {_shown(service)}, which is not a gateway-bound service")
            continue
        if service in expected.effector_services:
            problems.append(
                f"--upstream names catalog service {_shown(service)}; a catalog service targets the effector "
                "and takes no --upstream entry"
            )
            continue
        services_by_listener.setdefault(origin.listener, []).append(service)
        catalog = catalog_listeners.get(origin.listener)
        if catalog is not None:
            problems.append(
                f"--upstream entry for {_shown(service)} is {_shown(str(origin))}, the listener of catalog service "
                f"{_shown(catalog)}; the custodian would release the service's credential to the effector"
            )
    for listener, services in services_by_listener.items():
        if len(services) > 1:
            problems.append(
                f"--upstream entries for {_listed(services)} share the listener {_shown(listener)}; "
                "each gateway-bound service must have its own upstream origin"
            )


def _check_backend_tls(problems: Problems, name: str, backend_tls: object) -> None:
    if not isinstance(backend_tls, dict):
        problems.append(f"mcp target {_shown(name)} policies.backendTLS must be an object with a root")
        return
    _only_keys(problems, f"mcp target {_shown(name)} policies.backendTLS", backend_tls, TARGET_TLS_KEYS)
    root = backend_tls.get("root")
    if not isinstance(root, str) or not root:
        problems.append(f"mcp target {_shown(name)} policies.backendTLS root must be a non-empty string")


def _parse_target_host(target: Mapping[str, Any]) -> urllib.parse.SplitResult:
    host = target.get("host")
    if not isinstance(host, str):
        raise ValueError("host must be a string")
    has_scheme = "://" in host
    if has_scheme and ("port" in target or "path" in target):
        raise ValueError("a host with a scheme must not be split into port and path")
    if not has_scheme and ("port" in target or "path" in target) and not ("port" in target and "path" in target):
        raise ValueError("a host split into parts must give host, port and path")
    if "port" in target and not _is_valid_target_port(target["port"]):
        raise ValueError("port must be an integer from 1 to 65535")
    if "path" in target and not _is_valid_target_path(target["path"]):
        raise ValueError("path must start with a single / and hold only RFC 3986 path characters")
    url = parse_transport_url(host, bare_host=not has_scheme)
    if LEADING_ZERO_PORT.search(url.netloc):
        raise ValueError("port must not have a leading zero")
    if "port" in target and url.port is not None:
        raise ValueError("a host with a port must not be split into port and path")
    return url


def _target_origin(target: Mapping[str, Any], url: urllib.parse.SplitResult) -> UpstreamOrigin:
    host = canonical_host(url.hostname or "")
    if host is None:
        raise ValueError(
            f"host {_shown(url.hostname)} {NOT_A_HOST}; a name ending in a number is read as an IPv4 address"
        )
    if "port" in target:
        return UpstreamOrigin(host, target["port"])
    return UpstreamOrigin(host, url.port or DEFAULT_PORTS[url.scheme])


def _is_valid_target_port(port: object) -> bool:
    return isinstance(port, int) and not isinstance(port, bool) and 1 <= port <= 65535


def _is_valid_target_path(path: object) -> bool:
    return isinstance(path, str) and TARGET_PATH.fullmatch(path) is not None


def _names_host(host: str, names: frozenset[str]) -> bool:
    canonical = canonical_host(host)
    return canonical is not None and canonical in names


def _approved_host(name: object) -> str:
    host = canonical_host(name) if isinstance(name, str) else None
    if host is None:
        raise ValueError(
            f"--stack-host {_shown(name)} {NOT_A_HOST}, "
            "without a scheme, port or path; write an internationalized host in its IDNA form"
        )
    return host


def _has_backend_root(target: Mapping[str, Any]) -> bool:
    policies = target.get("policies")
    backend_tls = policies.get("backendTLS") if isinstance(policies, dict) else None
    root = backend_tls.get("root") if isinstance(backend_tls, dict) else None
    return isinstance(root, str) and bool(root)


def _check_policies(problems: Problems, policies: object, expected: GatewayExpectations) -> None:
    if not isinstance(policies, dict):
        problems.append("mcp.policies must be an object")
        return
    _only_keys(problems, "mcp.policies", policies, MCP_POLICY_KEYS)
    if policies.get("mcpAuthorization") != {"rules": [METHOD_RULE]}:
        problems.append(f"mcp.policies.mcpAuthorization must be exactly {{'rules': [{METHOD_RULE!r}]}}")
    if policies.get("authorization") != {"rules": [PROTOCOL_RULE]}:
        problems.append(f"mcp.policies.authorization must be exactly {{'rules': [{PROTOCOL_RULE!r}]}}")
    _check_header_modifier(problems, policies.get("requestHeaderModifier"), expected.credential_headers)
    _check_timeouts(problems, policies.get("timeout"))
    if policies.get("transformations") != RESPONSE_TRANSFORMATIONS:
        problems.append(
            "mcp.policies.transformations must be exactly config_check.RESPONSE_TRANSFORMATIONS; "
            "without it an upstream's JSON-RPC error text, event-stream side messages and non-2xx status, "
            "headers and body reach a direct client unscanned"
        )
    guardrails = policies.get("mcpGuardrails")
    if (
        not isinstance(guardrails, dict)
        or set(guardrails) != {"processors"}
        or not isinstance(guardrails["processors"], list)
    ):
        problems.append("mcp.policies.mcpGuardrails must be an object with only a processors list")
        return
    processors = guardrails["processors"]
    _check_response_phase(problems, processors, expected.redactor_socket)
    decide = _bailiff_processors(processors, expected.decide_socket)
    custodian = _bailiff_processors(processors, expected.custodian_socket)
    for label, found in (("decide", decide), ("custodian", custodian)):
        if len(found) != 1:
            problems.append(f"exactly one remote {label} processor must target its unix socket; found {len(found)}")
    if len(decide) != 1 or len(custodian) != 1:
        return
    requesting = [index for index, processor in enumerate(processors) if not _in_phase(processor, RESPONSE_ONLY_PHASES)]
    if requesting[-2:] != [decide[0], custodian[0]]:
        problems.append(
            "processor order: decide must run immediately before custodian, "
            "and custodian must be the last request-phase processor"
        )
    _check_bailiff_processor(problems, "decide", processors[decide[0]], BAILIFF_METHODS, {})
    _check_header_filter(problems, "decide", processors[decide[0]].get("requestHeaders"))
    _check_bailiff_processor(
        problems, "custodian", processors[custodian[0]], BAILIFF_METHODS, {CLEARANCE_KEY: CLEARANCE_EXPRESSION}
    )
    if "requestHeaders" in processors[custodian[0]]:
        problems.append(
            "the custodian processor must not filter requestHeaders; "
            "it removes every header outside the upstream allowlist, so it must see them all"
        )


def _check_timeouts(problems: Problems, timeout: object) -> None:
    if not isinstance(timeout, dict):
        problems.append(
            "mcp.policies.timeout must set requestTimeout and backendRequestTimeout; "
            "an unbounded upstream call outlives the in-flight release the redactor needs"
        )
        return
    _only_keys(problems, "mcp.policies.timeout", timeout, TIMEOUT_KEYS)
    optional = ("responseIdleTimeout",) if "responseIdleTimeout" in timeout else ()
    for key in (*BOUNDED_TIMEOUTS, *optional):
        milliseconds = _duration_ms(timeout.get(key))
        if milliseconds is None or milliseconds > MAX_UPSTREAM_TIMEOUT_MS:
            problems.append(
                f"mcp.policies.timeout.{key} must be a duration with a unit, at most {MAX_UPSTREAM_TIMEOUT}s"
            )


def _duration_ms(value: object) -> int | None:
    match = DURATION.fullmatch(value) if isinstance(value, str) else None
    if match is None:
        return None
    return int(match.group(1)) * DURATION_UNIT_MS[match.group(2)]


def _in_phase(processor: object, phases: frozenset[str]) -> bool:
    return (
        isinstance(processor, dict)
        and isinstance(processor.get("methods"), dict)
        and all(isinstance(phase, str) and phase in phases for phase in processor["methods"].values())
    )


def _check_response_phase(problems: Problems, processors: list[Any], redactor_socket: Path) -> None:
    redactor = _bailiff_processors(processors, redactor_socket)
    if len(redactor) != 1:
        problems.append(f"exactly one remote redactor processor must target its unix socket; found {len(redactor)}")
    else:
        _check_bailiff_processor(
            problems, "redactor", processors[redactor[0]], REDACTOR_METHODS, {CLEARANCE_KEY: CLEARANCE_EXPRESSION}
        )
        if "requestHeaders" in processors[redactor[0]]:
            problems.append("the redactor processor must not set requestHeaders; it runs only on call results")
    responding = [index for index, processor in enumerate(processors) if not _in_phase(processor, REQUEST_ONLY_PHASES)]
    if (
        len(redactor) != 1
        or len(responding) != 2
        or responding[0] != redactor[0]
        or processors[responding[1]] != REFUSAL_GUARD
    ):
        problems.append(
            "the response-phase processors must be exactly the redactor then the refusal guard "
            "(config_check.REFUSAL_GUARD); without the guard an upstream can answer with a bailiff refusal "
            "after acting, and without the redactor an echoed credential reaches the agent"
        )


def _bailiff_processors(processors: list[Any], socket_path: Path) -> list[int]:
    host = f"unix:{socket_path}"
    return [
        index
        for index, processor in enumerate(processors)
        if isinstance(processor, dict) and processor.get("kind") == "remote" and processor.get("host") == host
    ]


def _check_bailiff_processor(
    problems: Problems,
    label: str,
    processor: Mapping[str, Any],
    methods: Mapping[str, str],
    metadata: Mapping[str, str],
) -> None:
    _only_keys(problems, f"the {label} processor", processor, BAILIFF_PROCESSOR_KEYS)
    if processor.get("methods") != methods:
        problems.append(f"the {label} processor methods must be exactly {json.dumps(methods)}")
    if processor.get("failureMode", "failClosed") != "failClosed":
        problems.append(f"the {label} processor must be failClosed")
    if processor.get("metadata", {}) != metadata:
        expected = f"exactly {dict(metadata)}" if metadata else "no metadata"
        problems.append(f"the {label} processor must send {expected} (clearance channel)")


def _check_header_filter(problems: Problems, label: str, header_filter: object) -> None:
    allowed = header_filter.get("allowed") if isinstance(header_filter, dict) else None
    if (
        not isinstance(header_filter, dict)
        or not isinstance(allowed, list)
        or not all(isinstance(name, str) for name in allowed)
    ):
        problems.append(f"the {label} processor needs a requestHeaders allowlist")
        return
    _only_keys(problems, f"the {label} processor requestHeaders", header_filter, HEADER_FILTER_KEYS)
    names = {name.lower() for name in allowed}
    extra = [name for name in allowed if name.lower() not in CALL_HEADERS]
    if extra:
        problems.append(f"the {label} processor allowlist forwards headers it must not see: {_listed(extra)}")
    missing = sorted(REQUIRED_HEADERS - names)
    if missing:
        problems.append(f"the {label} processor allowlist is missing {', '.join(missing)}")
    disallowed = header_filter.get("disallowed", [])
    if not isinstance(disallowed, list) or not all(isinstance(name, str) for name in disallowed):
        problems.append(f"the {label} processor requestHeaders disallowed must be a list of names")
        return
    dropped = [name for name in disallowed if name.lower() in CALL_HEADERS]
    if dropped:
        problems.append(f"the {label} processor disallowed list drops chain headers: {_listed(dropped)}")


def _check_header_modifier(problems: Problems, modifier: object, credential_headers: frozenset[str]) -> None:
    remove = modifier.get("remove") if isinstance(modifier, dict) else None
    if (
        not isinstance(modifier, dict)
        or set(modifier) != {"remove"}
        or not isinstance(remove, list)
        or not all(isinstance(name, str) for name in remove)
    ):
        problems.append('mcp.policies.requestHeaderModifier must be exactly {"remove": [header names]}')
        return
    invalid = [name for name in remove if not HEADER_NAME.fullmatch(name)]
    if invalid:
        problems.append(
            f"mcp.policies.requestHeaderModifier remove has entries that are not field names: {_listed(invalid)}"
        )
    names = {name.lower() for name in remove}
    required = AGENT_CREDENTIAL_HEADERS | {name.lower() for name in credential_headers}
    missing = sorted(required - names)
    if missing:
        problems.append(
            f"mcp.policies.requestHeaderModifier remove is missing {len(missing)} of the required header "
            f"names: {', '.join(missing)}"
        )
    chain = [name for name in names if name.startswith(CHAIN_HEADER_PREFIX) or name == TRACEPARENT_HEADER]
    if chain:
        problems.append(f"mcp.policies.requestHeaderModifier must not remove chain headers: {_listed(chain)}")


def _check_credential_headers(problems: Problems, document: object, headers: frozenset[str]) -> None:
    patterns = {
        header: re.compile(rf"(?<![A-Za-z0-9_-]){re.escape(header)}(?![A-Za-z0-9_-])", re.IGNORECASE)
        for header in sorted(headers)
    }
    for path, text in _strings(document, "$"):
        if path.startswith(f"{REMOVE_PATH}[") or (path, text) == PROTOCOL_POLICY_KEY:
            continue
        for header, pattern in patterns.items():
            if pattern.search(text):
                problems.append(f"credential header {_shown(header)} appears in the gateway config at {_shown(path)}")


def _strings(document: object, root: str) -> Iterator[tuple[str, str]]:
    pending: list[tuple[object, str]] = [(document, root)]
    while pending:
        value, path = pending.pop()
        if isinstance(value, str):
            yield path, value
        elif isinstance(value, dict):
            children = [
                entry for key, inner in value.items() for entry in ((str(key), path), (inner, _child(path, f".{key}")))
            ]
            pending.extend(reversed(children))
        elif isinstance(value, list):
            pending.extend(reversed([(inner, _child(path, f"[{index}]")) for index, inner in enumerate(value)]))


def _child(path: str, step: str) -> str:
    return f"{path}{step}"[: MAX_SHOWN_CHARS + 1]


def _only_keys(problems: Problems, label: str, mapping: Mapping[str, Any], allowed: frozenset[str]) -> None:
    unknown = [str(key) for key in mapping if key not in allowed]
    if unknown:
        problems.append(f"{label} has keys check-config does not validate: {_listed(unknown)}")


def _listed(names: list[str]) -> str:
    more = f" and {len(names) - MAX_LISTED_KEYS} more" if len(names) > MAX_LISTED_KEYS else ""
    return ", ".join(_shown(name) for name in heapq.nsmallest(MAX_LISTED_KEYS, names)) + more


def _shown(value: object) -> str:
    text = repr(value)
    return text if len(text) <= MAX_SHOWN_CHARS else f"{text[:MAX_SHOWN_CHARS]}..."
