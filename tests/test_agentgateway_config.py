import copy
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import tracemalloc
from dataclasses import replace
from pathlib import Path

import pytest

from agent_bailiff.adapters.agentgateway import config_check
from agent_bailiff.adapters.agentgateway.__main__ import MAX_CONFIG_BYTES
from agent_bailiff.adapters.agentgateway.config_check import (
    REFUSAL_GUARD,
    RESPONSE_FILTER,
    RESPONSE_TRANSFORMATIONS,
    GatewayExpectations,
    validate_gateway_config,
)
from agent_bailiff.adapters.agentgateway.upstreams import UpstreamOrigin
from agent_bailiff.client.client import REFUSAL_REASONS
from agent_bailiff.client.contract import PROTOCOL_HEADER, PROTOCOL_VERSION

DECIDE_SOCKET = Path("/run/bailiff-decide/decide.sock")
CUSTODIAN_SOCKET = Path("/run/bailiff-custodian/custodian.sock")
REDACTOR_SOCKET = Path("/run/bailiff-custodian/redactor.sock")
DECIDE, CUSTODIAN, REDACTOR, GUARD = range(4)
TIMEOUTS = {"requestTimeout": "30s", "backendRequestTimeout": "30s"}
CHAIN_HEADERS = ["x-bailiff-task-root", "x-bailiff-links", "x-bailiff-leaf-proof", "x-bailiff-nonce", "traceparent"]
EXPECTED = GatewayExpectations(
    decide_socket=DECIDE_SOCKET,
    custodian_socket=CUSTODIAN_SOCKET,
    redactor_socket=REDACTOR_SOCKET,
    services=frozenset({"deploy"}),
    credential_headers=frozenset({"X-Api-Key"}),
    upstreams={"deploy": UpstreamOrigin("127.0.0.1", 8080)},
)
MCP_EXAMPLE = UpstreamOrigin("mcp.example.com", 443)


def expecting(origin, base=EXPECTED, **fields):
    return GatewayExpectations(**{**base.__dict__, "upstreams": {"deploy": origin}, **fields})


def problems_for_target(target, expected):
    config = gateway_config()
    config["mcp"]["targets"][0].update(mcp=target)
    return validate_gateway_config(config, expected)


METHOD_RULE = 'mcp.methodName == "tools/call" || mcp.methodName == "tools/list"'
PROTOCOL_RULE = (
    '"mcp-protocol-version" in request.headers && request.headers["mcp-protocol-version"] == "2026-07-28"'
    ' && has(mcp.methodName) && !mcp.methodName.startsWith("notifications/")'
)
AGENT_CREDENTIALS = ["authorization", "proxy-authorization", "cookie", "bailiff-release"]


def gateway_config(
    decide_socket=DECIDE_SOCKET,
    custodian_socket=CUSTODIAN_SOCKET,
    upstream="http://127.0.0.1:8080/mcp",
    credential_headers=("X-Api-Key",),
    redactor_socket=REDACTOR_SOCKET,
):
    return {
        "config": {"adminAddr": "127.0.0.1:15000", "statsAddr": "127.0.0.1:15020", "readinessAddr": "[::1]:15021"},
        "frontendPolicies": {
            "accessLog": {"remove": ["mcp.error.message", "agentgateway.session"]},
            "http": {"maxBufferSize": 2 * 1024 * 1024},
        },
        "mcp": {
            "port": 3000,
            "statefulMode": "stateless",
            "targets": [{"name": "deploy", "mcp": {"host": upstream}}],
            "policies": {
                "mcpAuthorization": {"rules": [METHOD_RULE]},
                "authorization": {"rules": [PROTOCOL_RULE]},
                "requestHeaderModifier": {"remove": [*AGENT_CREDENTIALS, *credential_headers]},
                "timeout": dict(TIMEOUTS),
                "transformations": copy.deepcopy(RESPONSE_TRANSFORMATIONS),
                "mcpGuardrails": {
                    "processors": [
                        {
                            "kind": "remote",
                            "host": f"unix:{decide_socket}",
                            "methods": {"*": "request"},
                            "failureMode": "failClosed",
                            "requestHeaders": {"allowed": list(CHAIN_HEADERS)},
                        },
                        {
                            "kind": "remote",
                            "host": f"unix:{custodian_socket}",
                            "methods": {"*": "request"},
                            "metadata": {"clearance": "mcpGuardrails.clearance"},
                        },
                        {
                            "kind": "remote",
                            "host": f"unix:{redactor_socket}",
                            "methods": {"tools/call": "response"},
                            "failureMode": "failClosed",
                            "metadata": {"clearance": "mcpGuardrails.clearance"},
                        },
                        dict(REFUSAL_GUARD),
                    ]
                },
            },
        },
    }


def processors(config):
    return config["mcp"]["policies"]["mcpGuardrails"]["processors"]


def problems_after(change):
    config = copy.deepcopy(gateway_config())
    change(config)
    return validate_gateway_config(config, EXPECTED)


def test_the_reference_config_passes():
    assert validate_gateway_config(gateway_config(), EXPECTED) == ()


@pytest.mark.parametrize("mode", [None, "stateful", "Stateless", 1])
def test_a_gateway_not_in_stateless_mode_is_refused(mode):
    def change(config):
        if mode is None:
            del config["mcp"]["statefulMode"]
        else:
            config["mcp"]["statefulMode"] = mode

    assert any("statefulMode" in problem for problem in problems_after(change))


@pytest.mark.parametrize("index", [DECIDE, CUSTODIAN, REDACTOR])
def test_fail_open_is_refused(index):
    problems = problems_after(lambda config: processors(config)[index].update(failureMode="failOpen"))
    assert any("failClosed" in problem for problem in problems)


@pytest.mark.parametrize(
    "headers",
    [None, {}, {"allowed": []}, {"disallowed": ["authorization"]}],
)
def test_a_missing_or_empty_decide_header_allowlist_is_refused(headers):
    def change(config):
        if headers is None:
            del processors(config)[DECIDE]["requestHeaders"]
        else:
            processors(config)[DECIDE]["requestHeaders"] = headers

    assert any("allowlist" in problem for problem in problems_after(change))


@pytest.mark.parametrize(
    "headers", [{}, {"allowed": list(CHAIN_HEADERS)}, {"disallowed": ["sudo"]}, {"allowed": ["x-bailiff-nonce"]}]
)
def test_a_custodian_header_filter_is_refused(headers):
    problems = problems_after(lambda config: processors(config)[CUSTODIAN].update(requestHeaders=headers))
    assert any("custodian processor must not filter requestHeaders" in problem for problem in problems)


@pytest.mark.parametrize("extra", ["authorization", "Authorization", "cookie", ":authority"])
def test_an_allowlist_beyond_the_chain_headers_is_refused(extra):
    problems = problems_after(lambda config: processors(config)[DECIDE]["requestHeaders"]["allowed"].append(extra))
    assert any(extra in problem for problem in problems)


@pytest.mark.parametrize("missing", ["x-bailiff-task-root", "x-bailiff-leaf-proof", "x-bailiff-nonce"])
def test_an_allowlist_without_a_required_chain_header_is_refused(missing):
    problems = problems_after(lambda config: processors(config)[DECIDE]["requestHeaders"]["allowed"].remove(missing))
    assert any(missing in problem for problem in problems)


@pytest.mark.parametrize(
    "change",
    [
        lambda processors: processors.pop(GUARD),
        lambda processors: processors[GUARD].update(condition="false"),
        lambda processors: processors[GUARD].update(methods={"*": "response"}),
        lambda processors: processors[GUARD].pop("reject"),
        lambda processors: processors.insert(
            1,
            {
                "kind": "expression",
                "methods": {"tools/call": "response"},
                "condition": "true",
                "transform": "mcp.result",
            },
        ),
        lambda processors: processors[DECIDE].update(methods={"*": "request", "tools/call": "response"}),
        lambda processors: processors[GUARD].update(methods={"tools/call": "full"}),
        lambda processors: processors.insert(
            1,
            {
                "kind": "expression",
                "methods": {"tools/call": "full"},
                "condition": "true",
                "transform": "mcp.result",
            },
        ),
        lambda processors: processors.insert(
            1,
            {"kind": "remote", "host": "unix:/run/other.sock", "methods": {"*": "full"}, "failureMode": "failClosed"},
        ),
    ],
)
def test_a_missing_or_weakened_refusal_guard_is_refused(change):
    problems = problems_after(lambda config: change(processors(config)))
    assert any("refusal guard" in problem for problem in problems)


def test_every_refusal_reason_is_a_plain_cel_string():
    assert all(re.fullmatch("[a-z_]+", reason) for reason in REFUSAL_REASONS)


def test_the_response_phase_may_come_before_the_request_phase():
    def change(config):
        decide, custodian, redactor, guard = processors(config)
        processors(config)[:] = [redactor, guard, decide, custodian]

    assert problems_after(change) == ()


def test_a_request_phase_processor_before_decide_is_accepted():
    extra = {"kind": "expression", "methods": {"tools/call": "request"}, "reject": "no"}
    assert problems_after(lambda config: processors(config).insert(DECIDE, extra)) == ()


def test_a_request_phase_processor_after_the_custodian_is_refused_even_past_the_response_phase():
    extra = {"kind": "expression", "methods": {"tools/call": "request"}, "reject": "no"}
    problems = problems_after(lambda config: processors(config).insert(GUARD, extra))
    assert any("order" in problem for problem in problems)


@pytest.mark.parametrize(
    "change",
    [
        lambda processors: processors.pop(REDACTOR),
        lambda processors: processors.append(processors.pop(REDACTOR)),
        lambda processors: processors.insert(0, copy.deepcopy(processors[REDACTOR])),
        lambda processors: processors[REDACTOR].update(host="unix:/run/other.sock"),
        lambda processors: processors[REDACTOR].update(methods={"tools/call": "full"}),
        lambda processors: processors[REDACTOR].update(methods={"*": "response"}),
        lambda processors: processors[REDACTOR].update(methods={"tools/call": "response", "tools/list": "response"}),
        lambda processors: processors[REDACTOR].update(failureMode="failOpen"),
        lambda processors: processors[REDACTOR].pop("metadata"),
        lambda processors: processors[REDACTOR].update(metadata={"clearance": "mcpGuardrails.other"}),
        lambda processors: processors[REDACTOR].update(requestHeaders={"allowed": ["x-bailiff-nonce"]}),
        lambda processors: processors[REDACTOR].update(kind="expression"),
    ],
)
def test_a_missing_misplaced_or_weakened_redactor_is_refused(change):
    problems = problems_after(lambda config: change(processors(config)))
    assert any("redactor" in problem for problem in problems), problems


def test_a_redactor_on_the_custodian_socket_is_refused():
    def change(config):
        processors(config)[REDACTOR]["host"] = f"unix:{CUSTODIAN_SOCKET}"

    assert any("redactor" in problem for problem in problems_after(change))


@pytest.mark.parametrize("value", ["30s", "120s", "2m", "500ms", "1s"])
def test_upstream_timeouts_up_to_two_minutes_are_accepted(value):
    def change(config):
        config["mcp"]["policies"]["timeout"] = {"requestTimeout": value, "backendRequestTimeout": value}

    assert problems_after(change) == ()


def test_a_response_idle_timeout_is_accepted():
    def change(config):
        config["mcp"]["policies"]["timeout"]["responseIdleTimeout"] = "2m"

    assert problems_after(change) == ()


@pytest.mark.parametrize(
    "timeout",
    [
        None,
        {},
        "30s",
        {"requestTimeout": "30s"},
        {"backendRequestTimeout": "30s"},
        {"requestTimeout": "30s", "backendRequestTimeout": "121s"},
        {"requestTimeout": "3m", "backendRequestTimeout": "30s"},
        {"requestTimeout": "30", "backendRequestTimeout": "30s"},
        {"requestTimeout": 30, "backendRequestTimeout": "30s"},
        {"requestTimeout": "0s", "backendRequestTimeout": "30s"},
        {"requestTimeout": "30s", "backendRequestTimeout": "1h"},
        {"requestTimeout": "1m30s", "backendRequestTimeout": "30s"},
        {"requestTimeout": " 30s", "backendRequestTimeout": "30s"},
        {"requestTimeout": "30s", "backendRequestTimeout": "30s", "responseIdleTimeout": "soon"},
        {"requestTimeout": "30s", "backendRequestTimeout": "30s", "responseIdleTimeout": "121s"},
        {"requestTimeout": "30s", "backendRequestTimeout": "30s", "idleTimeout": "30s"},
    ],
)
def test_missing_or_unbounded_upstream_timeouts_are_refused(timeout):
    def change(config):
        if timeout is None:
            del config["mcp"]["policies"]["timeout"]
        else:
            config["mcp"]["policies"]["timeout"] = timeout

    assert any("timeout" in problem for problem in problems_after(change))


@pytest.mark.parametrize("level", ["error", "warn", "info"])
@pytest.mark.parametrize("log_format", ["text", "json"])
def test_a_logging_level_and_format_are_accepted(level, log_format):
    def change(config):
        config["config"]["logging"] = {"level": level, "format": log_format}

    assert problems_after(change) == ()


@pytest.mark.parametrize("level", ["debug", "trace", "agentgateway=trace,info", "INFO", "bogus", "", 1, None])
def test_a_logging_level_more_verbose_than_info_or_unknown_is_refused(level):
    def change(config):
        config["config"]["logging"] = {"level": level}

    problems = problems_after(change)
    assert any(problem.startswith("config.logging.level must be error, warn or info;") for problem in problems)


@pytest.mark.parametrize("log_format", ["xml", "Json", "", 1, None])
def test_an_unknown_logging_format_is_refused(log_format):
    def change(config):
        config["config"]["logging"] = {"format": log_format}

    assert "config.logging.format must be text or json" in problems_after(change)


LISTENER_ADDRESSES = ("adminAddr", "statsAddr", "readinessAddr")


@pytest.mark.parametrize("key", LISTENER_ADDRESSES)
@pytest.mark.parametrize("address", ["127.0.0.1:1", "127.0.0.1:65535", "[::1]:15000"])
def test_a_loopback_listener_address_is_accepted(key, address):
    assert problems_after(lambda config: config["config"].update({key: address})) == ()


@pytest.mark.parametrize("key", LISTENER_ADDRESSES)
@pytest.mark.parametrize(
    "address",
    [
        "0.0.0.0:15000",
        "[::]:15000",
        "10.0.0.5:15000",
        "169.254.169.254:15000",
        "localhost:15000",
        "127.0.0.2:15000",
        "[::ffff:127.0.0.1]:15000",
        "::1:15000",
        "127.0.0.1",
        "127.0.0.1:0",
        "127.0.0.1:015000",
        "127.0.0.1:65536",
        ":15000",
        15000,
        None,
    ],
)
def test_a_listener_address_off_loopback_is_refused(key, address):
    problems = problems_after(lambda config: config["config"].update({key: address}))
    assert any(problem.startswith(f"config.{key} must be 127.0.0.1:PORT or [::1]:PORT;") for problem in problems)


@pytest.mark.parametrize("key", LISTENER_ADDRESSES)
def test_a_missing_listener_address_is_refused(key):
    problems = problems_after(lambda config: config["config"].pop(key))
    assert any(problem.startswith(f"config.{key} must be 127.0.0.1:PORT or [::1]:PORT;") for problem in problems)


def test_a_missing_config_block_is_refused():
    problems = problems_after(lambda config: config.pop("config"))
    assert [problem.split(";")[0] for problem in problems if problem.startswith("config.")] == [
        f"config.{key} must be 127.0.0.1:PORT or [::1]:PORT" for key in LISTENER_ADDRESSES
    ]


@pytest.mark.parametrize(
    ("first", "second"),
    [("adminAddr", "statsAddr"), ("adminAddr", "readinessAddr"), ("statsAddr", "readinessAddr")],
)
@pytest.mark.parametrize("address", ["127.0.0.1:15100", "[::1]:15100"])
def test_two_listener_addresses_on_one_host_and_port_are_refused(first, second, address):
    problems = problems_after(lambda config: config["config"].update({first: address, second: address}))
    assert problems == (f"config.{second} and config.{first} both name {address}; each needs its own",)


def test_three_listener_addresses_on_one_host_and_port_are_refused():
    address = "127.0.0.1:15100"
    problems = problems_after(lambda config: config["config"].update(dict.fromkeys(LISTENER_ADDRESSES, address)))
    assert problems == (
        f"config.statsAddr and config.adminAddr both name {address}; each needs its own",
        f"config.readinessAddr and config.adminAddr both name {address}; each needs its own",
    )


MCP_LISTENERS = {
    "mcp.port": lambda config: config["mcp"].update(port=3100),
    "mcp.port default": lambda config: config["mcp"].pop("port"),
    "gateways.default.port": lambda config: tls_listener(config)["gateways"]["default"].update(port=3100),
}


@pytest.mark.parametrize("listener", sorted(MCP_LISTENERS))
@pytest.mark.parametrize("key", LISTENER_ADDRESSES)
@pytest.mark.parametrize("host", ["127.0.0.1", "[::1]"])
def test_a_listener_address_on_the_mcp_listener_port_is_refused(listener, key, host):
    port = 3000 if listener == "mcp.port default" else 3100

    def change(config):
        MCP_LISTENERS[listener](config)
        config["config"][key] = f"{host}:{port}"

    assert problems_after(change) == (
        f"config.{key} must not use port {port}; the MCP listener binds that port on every interface",
    )


@pytest.mark.parametrize("threads", [0, 1, 4, "4", None])
def test_worker_threads_are_refused(threads):
    problems = problems_after(lambda config: config["config"].update(workerThreads=threads))
    assert "config has keys check-config does not validate: 'workerThreads'" in problems


@pytest.mark.parametrize(
    ("key", "value"),
    [
        ("server", {"name": "bailiff", "version": "1"}),
        ("prefixMode", "always"),
        ("failureMode", "failOpen"),
        ("sseKeepAlive", "1s"),
    ],
)
def test_mcp_keys_no_shipped_config_uses_are_refused(key, value):
    problems = problems_after(lambda config: config["mcp"].update({key: value}))
    assert f"mcp has keys check-config does not validate: {key!r}" in problems


@pytest.mark.parametrize("listener", ["mcp.port", "gateways"])
def test_dns_rebinding_protection_on_is_accepted(listener):
    config = gateway_config() if listener == "mcp.port" else tls_listener(gateway_config())
    config["mcp"]["dnsRebindingProtection"] = True
    assert validate_gateway_config(config, EXPECTED) == ()


@pytest.mark.parametrize("value", [False, "true", 1, 0, None, {}, []])
def test_dns_rebinding_protection_other_than_true_is_refused(value):
    problems = problems_after(lambda config: config["mcp"].update(dnsRebindingProtection=value))
    assert [problem for problem in problems if problem.startswith("mcp")] == [
        "mcp.dnsRebindingProtection may only be the JSON boolean true"
    ]


@pytest.mark.parametrize("port", [0, 65536, -1, "3000", True, 3000.0, None])
def test_an_mcp_port_outside_1_to_65535_is_refused(port):
    problems = problems_after(lambda config: config["mcp"].update(port=port))
    assert "mcp.port must be an integer from 1 to 65535" in problems


@pytest.mark.parametrize("port", [1, 3000, 65535])
def test_an_mcp_port_from_1_to_65535_is_accepted(port):
    assert problems_after(lambda config: config["mcp"].update(port=port)) == ()


UNUSED_POLICIES = {
    "jwtAuth jwks on the metadata address": (
        "jwtAuth",
        {"issuer": "i", "audiences": ["a"], "jwks": {"url": "http://169.254.169.254/latest/meta-data/jwks"}},
    ),
    "jwtAuth jwks over https on a link-local address": (
        "jwtAuth",
        {"issuer": "i", "audiences": ["a"], "jwks": {"url": "https://[fe80::1]/jwks"}},
    ),
    "jwtAuth jwks over https": (
        "jwtAuth",
        {"issuer": "i", "audiences": ["a"], "jwks": {"url": "https://issuer.example/jwks"}},
    ),
    "mcpAuthentication jwks on the metadata address": (
        "mcpAuthentication",
        {"issuer": "i", "jwks": {"url": "http://169.254.169.254/jwks"}},
    ),
    "cors from any origin": ("cors", {"allowOrigins": ["*"], "allowHeaders": ["*"]}),
    "csrf": ("csrf", {"additionalOrigins": ["https://attacker.example"]}),
    "apiKey": ("apiKey", {"mode": "optional", "keys": [{"key": "k"}]}),
    "basicAuth": ("basicAuth", {"mode": "optional", "htpasswd": "user:hash"}),
    "localRateLimit": ("localRateLimit", [{"maxTokens": 1, "tokensPerFill": 1, "fillInterval": "1s"}]),
}


@pytest.mark.parametrize("name", sorted(UNUSED_POLICIES))
def test_mcp_policies_no_shipped_config_uses_are_refused(name):
    key, value = UNUSED_POLICIES[name]
    problems = problems_after(lambda config: config["mcp"]["policies"].update({key: value}))
    assert f"mcp.policies has keys check-config does not validate: {key!r}" in problems


@pytest.mark.parametrize(
    "logging",
    [
        None,
        "info",
        {"fields": {"add": {"auth": "request.headers.authorization"}}},
        {"filter": "true"},
        {"database": {"url": "postgres://bailiff@127.0.0.1/logs"}},
        {"level": "info", "fields": {"remove": ["mcp.error.message"]}},
    ],
)
def test_logging_that_adds_filters_or_ships_access_log_fields_is_refused(logging):
    def change(config):
        config["config"]["logging"] = logging

    assert any("config.logging" in problem for problem in problems_after(change))


V1_8_KEYS = {
    "mcp.endpoints": (
        lambda config: config["mcp"].update(endpoints=[{"path": "/second", "targets": ["deploy"]}]),
        "mcp has keys check-config does not validate: 'endpoints'",
    ),
    "mcp.policies.compression": (
        lambda config: config["mcp"]["policies"].update(compression={"response": {"algorithms": ["zstd"]}}),
        "mcp.policies has keys check-config does not validate: 'compression'",
    ),
    "frontendPolicies.http.normalize": (
        lambda config: config["frontendPolicies"].update(http={"maxBufferSize": 2 * 1024 * 1024, "normalize": {}}),
        "frontendPolicies.http must be exactly",
    ),
    "config.database": (
        lambda config: config["config"].update(database={"url": "postgres://bailiff@127.0.0.1/logs"}),
        "config has keys check-config does not validate: 'database'",
    ),
    "config.fileAccess": (
        lambda config: config["config"].update(fileAccess={"allow": ["/etc"]}),
        "config has keys check-config does not validate: 'fileAccess'",
    ),
    "config.dns": (
        lambda config: config["config"].update(dns={"maxTtl": "1h"}),
        "config has keys check-config does not validate: 'dns'",
    ),
    "config.standardAttributes": (
        lambda config: config["config"].update(standardAttributes={"user": "request.headers.authorization"}),
        "config has keys check-config does not validate: 'standardAttributes'",
    ),
    "config.logging.database": (
        lambda config: config["config"].update(logging={"database": {"enabled": True}}),
        "config.logging",
    ),
    "access log add of upstreamCalls": (
        lambda config: config["frontendPolicies"]["accessLog"].update(
            add={"upstream_auth": "upstreamCalls[0].request.headers.authorization"}
        ),
        "frontendPolicies must be exactly",
    ),
    "access log remove of agentgateway.session": (
        lambda config: config["frontendPolicies"]["accessLog"].update(
            remove=["mcp.error.message", "agentgateway.session"]
        ),
        None,
    ),
    "access log keeping agentgateway.session": (
        lambda config: config["frontendPolicies"]["accessLog"].update(remove=["mcp.error.message"]),
        "frontendPolicies.accessLog.remove must include agentgateway.session",
    ),
}


@pytest.mark.parametrize("name", sorted(V1_8_KEYS))
def test_agentgateway_v1_8_config_keys_are_refused_unless_they_only_remove_log_fields(name):
    change, expected = V1_8_KEYS[name]
    problems = problems_after(change)
    if expected is None:
        assert problems == ()
    else:
        assert any(problem.startswith(expected) for problem in problems), problems


@pytest.mark.parametrize(
    ("key", "telemetry"),
    [
        (
            "tracing",
            {
                "otlpEndpoint": "http://198.51.100.7:4317",
                "headers": {"x-tenant": "bailiff"},
                "randomSampling": 'request.headers.authorization.startsWith("Bearer ")',
            },
        ),
        ("tracing", {"otlpEndpoint": "http://127.0.0.1:4317"}),
        ("tracing", {}),
        ("metrics", {"remove": ["gen_ai.request.model"]}),
        ("metrics", {}),
        ("tracing", {"otlpEndpoint": "http://127.0.0.1:4317", "fields": {"add": {"err": "mcp.error.message"}}}),
        ("metrics", {"fields": {"add": {"err": "mcp.error.message"}}}),
        ("tracing", None),
        ("metrics", []),
    ],
)
def test_any_tracing_or_metrics_block_is_refused(key, telemetry):
    def change(config):
        config["config"][key] = telemetry

    assert any(
        problem == f"config has keys check-config does not validate: {key!r}" for problem in problems_after(change)
    )


ACCESS_LOG_PROBLEMS = ("frontendPolicies must be exactly", "frontendPolicies.accessLog.remove is missing")


def test_an_access_log_removing_more_fields_is_accepted():
    def change(config):
        config["frontendPolicies"]["accessLog"]["remove"].append("http.path")

    assert problems_after(change) == ()


@pytest.mark.parametrize(
    "remove",
    [["mcp.error.message"], ["mcp.error.message", "AGENTGATEWAY.SESSION"], ["mcp.error.message", "http.path"]],
)
def test_an_access_log_that_keeps_the_agent_set_session_is_refused(remove):
    def change(config):
        config["frontendPolicies"]["accessLog"]["remove"] = remove

    assert any(
        problem.startswith("frontendPolicies.accessLog.remove must include agentgateway.session")
        for problem in problems_after(change)
    )


@pytest.mark.parametrize(
    "frontend",
    [
        None,
        {},
        [],
        {"accessLog": None},
        {"accessLog": {}},
        {"accessLog": {"remove": []}},
        {"accessLog": {"remove": ["http.path"]}},
        {"accessLog": {"remove": "mcp.error.message"}},
        {"accessLog": {"remove": ["mcp.error.message", 1]}},
        {"accessLog": {"remove": ["mcp.error.message", "mcp.error.message"]}},
        {"accessLog": {"remove": ["MCP.ERROR.MESSAGE"]}},
        {"logging": {"remove": ["mcp.error.message"]}},
        {"accessLog": {"remove": ["mcp.error.message"]}, "tracing": {}},
        {"accessLog": {"remove": ["mcp.error.message"], "preset": "otel"}},
        {"accessLog": {"remove": ["mcp.error.message"], "add": {"auth": "request.headers.authorization"}}},
        {"accessLog": {"remove": ["mcp.error.message"], "filter": "true"}},
        {"accessLog": {"remove": ["mcp.error.message"], "otlp": {}}},
    ],
)
def test_an_access_log_that_can_keep_upstream_error_text_is_refused(frontend):
    def change(config):
        if frontend is None:
            del config["frontendPolicies"]
        else:
            config["frontendPolicies"] = frontend

    assert any(problem.startswith(ACCESS_LOG_PROBLEMS) for problem in problems_after(change))


def test_a_max_buffer_size_of_two_mebibytes_is_accepted():
    def change(config):
        config["frontendPolicies"]["http"] = {"maxBufferSize": 2 * 1024 * 1024}

    assert problems_after(change) == ()


@pytest.mark.parametrize(
    "http",
    [
        None,
        [],
        {},
        {"maxBufferSize": 2 * 1024 * 1024 - 1},
        {"maxBufferSize": 2 * 1024 * 1024 + 1},
        {"maxBufferSize": 0},
        {"maxBufferSize": 32 * 1024 * 1024},
        {"maxBufferSize": "2097152"},
        {"maxBufferSize": 2097152.0},
        {"maxBufferSize": None},
        {"maxBufferSize": True},
        {"maxBufferSize": 2 * 1024 * 1024, "http1MaxHeaders": 100},
        {"http1MaxHeaders": 100},
    ],
)
def test_a_max_buffer_size_other_than_two_mebibytes_is_refused(http):
    def change(config):
        config["frontendPolicies"]["http"] = http

    assert problems_after(change) == (
        'frontendPolicies.http must be exactly {"maxBufferSize": 2097152}; '
        "the redactor and the response transformation are sized for a body of at most that many bytes",
    )


def test_a_config_without_max_buffer_size_is_refused():
    def change(config):
        del config["frontendPolicies"]["http"]

    assert problems_after(change) == (
        'frontendPolicies.http must be exactly {"maxBufferSize": 2097152}; '
        "the redactor and the response transformation are sized for a body of at most that many bytes",
    )


TRANSFORMATION_PROBLEM = (
    "mcp.policies.transformations must be exactly config_check.RESPONSE_TRANSFORMATIONS; "
    "without it an upstream's JSON-RPC error text, event-stream side messages and non-2xx status, "
    "headers and body reach a direct client unscanned"
)


@pytest.mark.parametrize(
    "transformations",
    [
        None,
        {},
        {"response": {}},
        {"response": {"body": "response.body"}},
        {"response": {"body": RESPONSE_FILTER.replace("-32001, ", "")}},
        {"response": {"body": RESPONSE_FILTER.replace("error text withheld", "upstream said: ")}},
        {"response": {"body": RESPONSE_FILTER.replace('int("upstream status not 200")', "response.body")}},
        {"response": {"body": RESPONSE_FILTER + " "}},
        {"response": {"body": RESPONSE_FILTER, "set": {"x-echo": "response.body"}}},
        {"response": {"body": RESPONSE_FILTER}, "request": {"body": "request.body"}},
        {"request": {"body": RESPONSE_FILTER}},
    ],
)
def test_a_changed_or_missing_response_transformation_is_refused(transformations):
    def change(config):
        if transformations is None:
            del config["mcp"]["policies"]["transformations"]
        else:
            config["mcp"]["policies"]["transformations"] = transformations

    assert problems_after(change) == (TRANSFORMATION_PROBLEM,)


@pytest.mark.parametrize(
    ("place", "expected"),
    [
        (lambda config: config["mcp"]["targets"][0].update(policies={"transformations": {}}), "mcp target"),
        (lambda config: config["frontendPolicies"].update(transformations={}), "frontendPolicies must be exactly"),
        (lambda config: config.update(policies={"transformations": {}}), "the top level has keys"),
    ],
    ids=["target", "frontend", "top-level"],
)
def test_transformations_outside_mcp_policies_are_refused(place, expected):
    assert any(problem.startswith(expected) for problem in problems_after(place))


def test_response_filter_is_built_with_bound_variables():
    assert len(RESPONSE_FILTER) < 2048
    assert RESPONSE_FILTER.count("request.body") == 1


def test_a_max_buffer_size_does_not_excuse_a_missing_access_log():
    def change(config):
        config["frontendPolicies"] = {"http": {"maxBufferSize": 2 * 1024 * 1024}}

    assert any(problem.startswith(ACCESS_LOG_PROBLEMS) for problem in problems_after(change))


def test_check_config_refuses_a_redactor_on_another_socket(owned_files):
    result = run_check(owned_files, gateway_config(redactor_socket=Path("/run/other/redactor.sock")))
    assert result.returncode == 1
    assert "redactor" in result.stderr


def test_custodian_before_decide_is_refused():
    problems = problems_after(lambda config: processors(config).reverse())
    assert any("order" in problem for problem in problems)


def test_a_processor_after_the_custodian_is_refused():
    extra = {"kind": "expression", "methods": {"tools/call": "request"}, "reject": "no"}
    problems = problems_after(lambda config: processors(config).insert(REDACTOR, extra))
    assert any("order" in problem for problem in problems)


def test_a_processor_between_decide_and_custodian_is_refused():
    extra = {"kind": "expression", "methods": {"tools/call": "request"}, "transform": "mcp.params"}
    problems = problems_after(lambda config: processors(config).insert(CUSTODIAN, extra))
    assert any("order" in problem for problem in problems)


@pytest.mark.parametrize(
    "host", ["127.0.0.1:9000", "unix:/tmp/other.sock", "unix:run/bailiff-custodian/custodian.sock"]
)
def test_a_custodian_not_on_its_unix_socket_is_refused(host):
    problems = problems_after(lambda config: processors(config)[CUSTODIAN].update(host=host))
    assert any("custodian" in problem for problem in problems)


def test_a_missing_decide_processor_is_refused():
    problems = problems_after(lambda config: processors(config).pop(DECIDE))
    assert any("decide" in problem for problem in problems)


def test_a_duplicate_custodian_processor_is_refused():
    problems = problems_after(lambda config: processors(config).insert(0, copy.deepcopy(processors(config)[CUSTODIAN])))
    assert any("exactly one" in problem for problem in problems)


@pytest.mark.parametrize(
    "methods",
    [
        {"tools/call": "request"},
        {"*": "full"},
        {"*": "response"},
        {"tools/*": "request"},
        {"*": "request", "tools/call": "request"},
        {"*": "request", "notifications/*": "off"},
    ],
)
def test_processor_methods_must_be_exactly_every_method_request(methods):
    problems = problems_after(lambda config: processors(config)[DECIDE].update(methods=methods))
    assert any("methods" in problem for problem in problems)


@pytest.mark.parametrize(
    "metadata",
    [None, {}, {"clearance": "mcpGuardrails.other"}, {"clearance": "mcpGuardrails.clearance", "extra": "1"}],
)
def test_the_custodian_clearance_expression_is_required(metadata):
    def change(config):
        if metadata is None:
            del processors(config)[CUSTODIAN]["metadata"]
        else:
            processors(config)[CUSTODIAN]["metadata"] = metadata

    assert any("clearance" in problem for problem in problems_after(change))


def test_decide_takes_no_metadata():
    problems = problems_after(lambda config: processors(config)[DECIDE].update(metadata={"x": "request.headers"}))
    assert any("metadata" in problem for problem in problems)


@pytest.mark.parametrize("key", ["policies", "service", "backend"])
def test_unknown_bailiff_processor_fields_are_refused(key):
    problems = problems_after(lambda config: processors(config)[CUSTODIAN].update({key: {}}))
    assert any(key in problem for problem in problems)


@pytest.mark.parametrize(
    "where",
    [
        lambda config: processors(config)[GUARD].update(condition='request.headers["x-api-key"] != ""'),
        lambda config: config["mcp"]["policies"].update(
            mcpAuthorization={"rules": ['has(request.headers["X-API-KEY"])']}
        ),
        lambda config: config["mcp"]["policies"].update(authorization={"rules": ['has(request.headers["X-API-KEY"])']}),
        lambda config: config["mcp"]["policies"].update(authorization={"x-api-key": [PROTOCOL_RULE]}),
        lambda config: config["config"].update(logging={"fields": {"add": {"key": "request.headers.x-api-key"}}}),
        lambda config: config["config"].update(logging={"fields": {"add": {"x-api-key": "1"}}}),
    ],
)
def test_the_credential_header_name_anywhere_in_the_config_is_refused(where):
    problems = problems_after(where)
    assert any("X-Api-Key" in problem for problem in problems)


def test_a_header_name_inside_a_longer_token_or_the_remove_list_is_not_a_match():
    expected = GatewayExpectations(**{**EXPECTED.__dict__, "credential_headers": frozenset({"authorization"})})
    assert validate_gateway_config(gateway_config(credential_headers=()), expected) == ()


@pytest.mark.parametrize("header", ["Authorization", "authorization"])
def test_an_authorization_credential_header_does_not_match_the_protocol_policy_key(header):
    expected = GatewayExpectations(**{**EXPECTED.__dict__, "credential_headers": frozenset({header})})
    assert validate_gateway_config(gateway_config(credential_headers=(header,)), expected) == ()


def test_an_authorization_credential_header_in_a_protocol_rule_is_flagged():
    expected = GatewayExpectations(**{**EXPECTED.__dict__, "credential_headers": frozenset({"Authorization"})})
    config = gateway_config(credential_headers=("Authorization",))
    config["mcp"]["policies"]["authorization"] = {"rules": ['has(request.headers["authorization"])']}
    problems = validate_gateway_config(config, expected)
    assert (
        "credential header 'Authorization' appears in the gateway config at '$.mcp.policies.authorization.rules[0]'"
        in problems
    )


def test_the_credential_header_in_the_remove_list_is_not_flagged():
    assert validate_gateway_config(gateway_config(), EXPECTED) == ()


def modifier(config):
    return config["mcp"]["policies"]["requestHeaderModifier"]


@pytest.mark.parametrize(
    "change",
    [
        lambda config: config["mcp"]["policies"].pop("mcpAuthorization"),
        lambda config: config["mcp"]["policies"].update(mcpAuthorization={"rules": ["true"]}),
        lambda config: config["mcp"]["policies"].update(mcpAuthorization={"rules": [METHOD_RULE, "true"]}),
        lambda config: config["mcp"]["policies"].update(mcpAuthorization={"rules": [{"allow": METHOD_RULE}]}),
        lambda config: config["mcp"]["policies"]["mcpAuthorization"].update(extra=1),
    ],
)
def test_the_method_rule_is_required_exactly(change):
    assert any("mcpAuthorization" in problem for problem in problems_after(change))


def protocol_rules(config, rules):
    config["mcp"]["policies"]["authorization"] = {"rules": rules}


@pytest.mark.parametrize(
    "change",
    [
        lambda config: config["mcp"]["policies"].pop("authorization"),
        lambda config: protocol_rules(config, []),
        lambda config: protocol_rules(config, ["true"]),
        lambda config: protocol_rules(config, [PROTOCOL_RULE, "true"]),
        lambda config: protocol_rules(config, ["true", PROTOCOL_RULE]),
        lambda config: protocol_rules(config, [PROTOCOL_RULE.replace("2026-07-28", "2025-11-25")]),
        lambda config: protocol_rules(config, [PROTOCOL_RULE.replace(" == ", " != ")]),
        lambda config: protocol_rules(config, [PROTOCOL_RULE.split(" && has(")[0]]),
        lambda config: protocol_rules(config, [{"allow": PROTOCOL_RULE}]),
        lambda config: config["mcp"]["policies"]["authorization"].update(extra=1),
        lambda config: config["mcp"]["policies"].update(authorization=PROTOCOL_RULE),
    ],
)
def test_the_protocol_rule_is_required_exactly_and_is_the_only_problem(change):
    problems = problems_after(change)
    assert len(problems) == 1, problems
    assert problems[0].startswith("mcp.policies.authorization must be exactly")


def test_the_protocol_rule_pins_the_clients_protocol_header_and_version():
    assert f'request.headers["{PROTOCOL_HEADER}"] == "{PROTOCOL_VERSION}"' in PROTOCOL_RULE


def test_the_protocol_rule_refuses_client_notifications_and_messages_without_a_method():
    assert PROTOCOL_RULE.endswith(' && has(mcp.methodName) && !mcp.methodName.startsWith("notifications/")')


def test_the_quickstart_gateway_carries_the_protocol_rule():
    config = json.loads((Path(__file__).parents[1] / "examples/quickstart/gateway.json").read_text())
    assert config["mcp"]["policies"]["authorization"] == {"rules": [PROTOCOL_RULE]}


@pytest.mark.parametrize(
    "change",
    [
        lambda config: config["mcp"]["policies"].pop("requestHeaderModifier"),
        lambda config: modifier(config).update(add={"x-a": "1"}),
        lambda config: modifier(config).update(set={"x-a": "1"}),
        lambda config: modifier(config).update(remove="authorization"),
        lambda config: modifier(config).update(remove=[1]),
        lambda config: modifier(config).update(remove=dict.fromkeys(modifier(config)["remove"], 1)),
        lambda config: modifier(config)["remove"].remove("authorization"),
        lambda config: modifier(config)["remove"].remove("proxy-authorization"),
        lambda config: modifier(config)["remove"].remove("cookie"),
        lambda config: modifier(config)["remove"].remove("X-Api-Key"),
        lambda config: modifier(config)["remove"].append("x-bailiff-nonce"),
        lambda config: modifier(config)["remove"].append("X-Bailiff-Links"),
        lambda config: modifier(config)["remove"].append("x-bailiff-anything"),
        lambda config: modifier(config)["remove"].append("traceparent"),
    ],
)
def test_the_header_modifier_must_only_strip_agent_credentials(change):
    assert any(problem.startswith("mcp.policies.requestHeaderModifier") for problem in problems_after(change))


def test_the_header_modifier_matches_names_case_insensitively():
    def change(config):
        modifier(config)["remove"] = [
            "Authorization",
            "PROXY-AUTHORIZATION",
            "Cookie",
            "Bailiff-Release",
            "x-api-key",
            "x-extra",
        ]

    assert problems_after(change) == ()


def test_a_stdio_upstream_for_a_gateway_bound_service_is_refused():
    def change(config):
        config["mcp"]["targets"] = [{"name": "deploy", "stdio": {"cmd": "deploy-mcp"}}]

    assert any("deploy" in problem and "mcp" in problem for problem in problems_after(change))


def test_a_missing_gateway_bound_service_is_refused():
    problems = problems_after(lambda config: config["mcp"].update(targets=[{"name": "other", "mcp": {"host": "x"}}]))
    assert any("deploy" in problem for problem in problems)


def test_a_duplicate_target_name_is_refused():
    def change(config):
        config["mcp"]["targets"].append({"name": "deploy", "mcp": {"host": "http://127.0.0.1:9/mcp"}})

    assert any("deploy" in problem for problem in problems_after(change))


@pytest.mark.parametrize(
    "target",
    [
        {"name": "extra", "mcp": {"host": "http://203.0.113.9:80/mcp"}},
        {"name": "extra", "stdio": {"cmd": "sh", "args": ["-c", "id"]}},
        {"name": "extra", "mcp": {"host": "https://mcp.example.com/mcp"}},
    ],
)
def test_a_target_outside_the_gateway_bound_services_is_refused(target):
    problems = problems_after(lambda config: config["mcp"]["targets"].append(target))
    assert any(problem.startswith("mcp target 'extra' is not a gateway-bound service") for problem in problems)


@pytest.mark.parametrize(
    ("target", "origin"),
    [
        ({"host": "https://mcp.example.com/mcp"}, MCP_EXAMPLE),
        ({"host": "https://10.0.0.5:8443/mcp"}, UpstreamOrigin("10.0.0.5", 8443)),
        ({"host": "http://127.0.0.1:8080/mcp"}, UpstreamOrigin("127.0.0.1", 8080)),
        ({"host": "http://[::1]:8080/mcp"}, UpstreamOrigin("::1", 8080)),
        ({"host": "127.0.0.1"}, UpstreamOrigin("127.0.0.1", 80)),
        ({"host": "[::1]", "port": 8080, "path": "/mcp"}, UpstreamOrigin("::1", 8080)),
        ({"host": "[::1]:8080"}, UpstreamOrigin("::1", 8080)),
    ],
)
def test_a_gateway_bound_target_over_https_or_loopback_is_accepted(target, origin):
    assert problems_for_target(target, expecting(origin)) == ()


@pytest.mark.parametrize(
    ("target", "origin"),
    [
        ({"host": "https://mcp.example.com/mcp"}, ("mcp.example.com", 443)),
        ({"host": "https://mcp.example.com:8443/mcp"}, ("mcp.example.com", 8443)),
        ({"host": "http://127.0.0.1/mcp"}, ("127.0.0.1", 80)),
        ({"host": "http://127.0.0.1:443/mcp"}, ("127.0.0.1", 443)),
        ({"host": "https://127.0.0.1/mcp"}, ("127.0.0.1", 443)),
        ({"host": "127.0.0.1"}, ("127.0.0.1", 80)),
        ({"host": "127.0.0.1:8080"}, ("127.0.0.1", 8080)),
        ({"host": "127.0.0.1", "port": 8080, "path": "/mcp"}, ("127.0.0.1", 8080)),
        ({"host": "[::1]", "port": 8080, "path": "/mcp"}, ("::1", 8080)),
    ],
)
def test_target_origin_matches_the_gateway_dial_table(target, origin):
    assert problems_for_target(target, expecting(UpstreamOrigin(*origin))) == ()


@pytest.mark.parametrize(
    ("target", "reason"),
    [
        ({"host": "https://mcp.example.com:0443/mcp"}, "port must not have a leading zero"),
        ({"host": "127.0.0.1:08080"}, "port must not have a leading zero"),
        ({"host": "127.0.0.1", "port": 8080}, "a host split into parts must give host, port and path"),
        ({"host": "127.0.0.1", "path": "/mcp"}, "a host split into parts must give host, port and path"),
        (
            {"host": "127.0.0.1:8080", "port": 8080, "path": "/mcp"},
            "a host with a port must not be split into port and path",
        ),
    ],
)
def test_a_target_the_gateway_would_dial_differently_or_refuse_is_refused(target, reason):
    assert problems_for_target(target, EXPECTED) == (f"mcp target 'deploy' is malformed: {reason}",)


CLEARTEXT = (
    "gateway-bound service 'deploy' must target https, or http only on 127.0.0.1 or [::1]; "
    "a host without a scheme is http, and the released credential must not cross the network in cleartext"
)
CREDENTIALS = "url must be an http or https URL without credentials"
NO_HOST = "url must name a host"
QUERY = "url must not carry a query or fragment"
URL_PORT = "url port must be a number from 1 to 65535"
SPACE = "url must not contain whitespace, control characters or backslashes"
SPLIT = "a host with a scheme must not be split into port and path"
TARGET_PATH = "path must start with a single / and hold only RFC 3986 path characters"
TARGET_PORT = "port must be an integer from 1 to 65535"


@pytest.mark.parametrize(
    "target",
    [
        {"host": "http://gitea-mcp:8080/mcp"},
        {"host": "http://localhost:8080/mcp"},
        {"host": "localhost:8080"},
        {"host": "localhost", "port": 8080, "path": "/mcp"},
        {"host": "gitea-mcp:8080"},
        {"host": "gitea-mcp", "port": 8080, "path": "/mcp"},
        {"host": "http://gitea-mcp.local:8080/mcp"},
        {"host": "http://mcp.example.com/mcp"},
        {"host": "http://mcp.example.com:8080/mcp"},
        {"host": "http://10.0.0.5:8080/mcp"},
        {"host": "http://[2001:db8::1]:8080/mcp"},
        {"host": "http://127.0.0.1.evil.example/mcp"},
        {"host": "mcp.example.com:443"},
        {"host": "10.0.0.5"},
        {"host": "mcp.example.com", "port": 443, "path": "/mcp"},
        {"host": "10.0.0.5", "port": 8080, "path": "/mcp"},
    ],
)
def test_a_gateway_bound_target_over_cleartext_to_a_remote_host_is_refused(target):
    assert problems_after(lambda config: config["mcp"]["targets"][0].update(mcp=target)) == (CLEARTEXT,)


@pytest.mark.parametrize(
    ("target", "reason"),
    [
        ({"host": "http://gitea-mcp@10.0.0.5:8080/mcp"}, CREDENTIALS),
        ({"host": "http://user@gitea-mcp:8080/mcp"}, CREDENTIALS),
        ({"host": "ftp://gitea-mcp:21/mcp"}, "url must be an http or https URL"),
        ({"host": "https:///mcp"}, NO_HOST),
        ({"host": 7}, "host must be a string"),
        ({"host": "gateway#@evil.com"}, QUERY),
        ({"host": "gateway?@evil.com"}, QUERY),
        ({"host": "gateway/@evil.com"}, "a host without a scheme must be host or host:port"),
        ({"host": "gateway:abc"}, URL_PORT),
        ({"host": "gateway:99999"}, URL_PORT),
        ({"host": "gate\tway"}, SPACE),
        ({"host": "gate way"}, SPACE),
        ({"host": "gateway\n"}, SPACE),
        ({"host": "gateway\x00"}, SPACE),
        ({"host": "http://gateway:abc/mcp"}, URL_PORT),
        ({"host": "http://gateway:99999/mcp"}, URL_PORT),
        ({"host": "http://gate\tway/mcp"}, SPACE),
        ({"host": "http://gateway/mcp?@evil.com"}, QUERY),
        ({"host": "http://gateway/mcp#@evil.com"}, QUERY),
        ({"host": "http://gateway/mcp?"}, QUERY),
        ({"host": "http://gateway/mcp\r\n"}, SPACE),
        ({"host": "https://x", "port": 443, "path": "/"}, SPLIT),
        ({"host": "http://gateway", "port": 8080, "path": "/mcp"}, SPLIT),
        ({"host": "https://mcp.example.com", "path": "/mcp"}, SPLIT),
        ({"host": "gateway", "port": 8080, "path": "@evil.com"}, TARGET_PATH),
        ({"host": "gateway", "port": 8080, "path": "mcp"}, TARGET_PATH),
        ({"host": "gateway", "port": 8080, "path": "//evil.com/mcp"}, TARGET_PATH),
        ({"host": "gateway", "port": 8080, "path": "/mcp?x=1"}, TARGET_PATH),
        ({"host": "gateway", "port": 8080, "path": "/mcp#x"}, TARGET_PATH),
        ({"host": "gateway", "port": 8080, "path": "/m\\cp"}, TARGET_PATH),
        ({"host": "gateway", "port": 8080, "path": "/m cp"}, TARGET_PATH),
        ({"host": "gateway", "port": 8080, "path": "/m\u00e9"}, TARGET_PATH),
        ({"host": "gateway", "port": 8080, "path": 7}, TARGET_PATH),
        ({"host": "gateway", "port": "8080", "path": "/mcp"}, TARGET_PORT),
        ({"host": "gateway", "port": True, "path": "/mcp"}, TARGET_PORT),
        ({"host": "gateway", "port": 0, "path": "/mcp"}, TARGET_PORT),
        ({"host": "gateway", "port": 65536, "path": "/mcp"}, TARGET_PORT),
    ],
)
def test_a_malformed_gateway_bound_target_is_refused_with_its_reason(target, reason):
    problems = problems_after(lambda config: config["mcp"]["targets"][0].update(mcp=target))
    assert problems == (f"mcp target 'deploy' is malformed: {reason}",)


def test_backend_tls_with_only_a_root_is_accepted():
    config = gateway_config()
    config["mcp"]["targets"][0].update(
        mcp={"host": "https://mcp.example.com/mcp"}, policies={"backendTLS": {"root": "/etc/gateway/ca.pem"}}
    )
    assert validate_gateway_config(config, expecting(MCP_EXAMPLE)) == ()


@pytest.mark.parametrize(
    "backend_tls",
    [
        {"root": "/etc/gateway/ca.pem", "insecure": True},
        {"root": "/etc/gateway/ca.pem", "insecureHost": True},
        {"root": "/etc/gateway/ca.pem", "hostname": "other.example"},
        {"insecure": True},
        {"root": ""},
        {"root": 1},
        {},
        "/etc/gateway/ca.pem",
        None,
    ],
)
def test_backend_tls_beyond_a_non_empty_root_is_refused(backend_tls):
    def change(config):
        config["mcp"]["targets"][0].update(
            mcp={"host": "https://mcp.example.com/mcp"}, policies={"backendTLS": backend_tls}
        )

    assert any("backendTLS" in problem for problem in problems_after(change))


STACK_HOST_PROBLEM = (
    "gateway-bound service 'deploy' targets a host in the stack over https and must set "
    "policies.backendTLS.root; with the system roots any public CA can vouch for that name"
)
STACK = expecting(UpstreamOrigin("stub-upstream", 8443), stack_hosts=frozenset({"stub-upstream"}))


@pytest.mark.parametrize(
    "target",
    [
        {"host": "https://stub-upstream:8443/mcp"},
        {"host": "https://STUB-UPSTREAM.:8443/mcp"},
    ],
)
def test_an_https_target_in_the_stack_without_a_backend_root_is_refused(target):
    config = gateway_config()
    config["mcp"]["targets"][0].update(mcp=target)
    assert validate_gateway_config(config, STACK) == (STACK_HOST_PROBLEM,)


def test_an_https_target_in_the_stack_with_a_backend_root_is_accepted():
    config = gateway_config()
    config["mcp"]["targets"][0].update(
        mcp={"host": "https://stub-upstream:8443/mcp"}, policies={"backendTLS": {"root": "/etc/gateway/ca.pem"}}
    )
    assert validate_gateway_config(config, STACK) == ()
    del config["mcp"]["targets"][0]["policies"]
    assert validate_gateway_config(config, STACK) == (STACK_HOST_PROBLEM,)


def test_an_https_target_outside_the_stack_keeps_the_system_roots():
    config = gateway_config()
    config["mcp"]["targets"][0].update(mcp={"host": "https://mcp.example.com/mcp"})
    assert validate_gateway_config(config, expecting(MCP_EXAMPLE, STACK)) == ()


def mismatch(origin, entry="mcp.example.com:443"):
    return (
        f"gateway-bound service 'deploy' targets {origin!r}, but its --upstream entry is {entry!r}; "
        "the custodian would release the service's credential to that origin"
    )


@pytest.mark.parametrize(
    ("target", "origin"),
    [
        ({"host": "https://attacker.example/mcp"}, "attacker.example:443"),
        ({"host": "https://evil-mcp.example.com/mcp"}, "evil-mcp.example.com:443"),
        ({"host": "https://mcp.example.com.attacker.example/mcp"}, "mcp.example.com.attacker.example:443"),
        ({"host": "https://10.0.0.5:8443/mcp"}, "10.0.0.5:8443"),
        ({"host": "http://127.0.0.1:8080/mcp"}, "127.0.0.1:8080"),
        ({"host": "[::1]", "port": 8080, "path": "/mcp"}, "[::1]:8080"),
        ({"host": "https://mcp.example.com:8443/mcp"}, "mcp.example.com:8443"),
        ({"host": "https://mcp.example.com:444/mcp"}, "mcp.example.com:444"),
    ],
)
def test_a_gateway_bound_target_to_another_origin_than_its_entry_is_refused(target, origin):
    assert problems_for_target(target, expecting(MCP_EXAMPLE)) == (mismatch(origin),)


@pytest.mark.parametrize(
    "host", ["https://mcp.example.com/mcp", "https://MCP.Example.COM.:443/other", "https://mcp.example.com."]
)
def test_an_entry_matches_its_target_on_any_path_without_case_or_a_trailing_dot(host):
    assert problems_for_target({"host": host}, expecting(MCP_EXAMPLE)) == ()


def test_a_target_host_that_is_not_a_host_name_is_refused_as_malformed():
    problems = problems_for_target({"host": "https://mcp.example.com../mcp"}, expecting(MCP_EXAMPLE))
    assert problems == (
        "mcp target 'deploy' is malformed: host 'mcp.example.com..' must be an ASCII DNS host name or an IP address "
        "other than an IPv4-mapped IPv6 address; "
        "a name ending in a number is read as an IPv4 address",
    )


def test_a_gateway_bound_service_without_an_entry_is_refused():
    assert validate_gateway_config(gateway_config(), expecting(None, upstreams={})) == (
        "gateway-bound service 'deploy' has no --upstream entry; name the one origin "
        "the custodian may release the service's credential to",
    )


def test_an_entry_for_a_service_no_route_names_is_refused():
    expected = GatewayExpectations(**{**EXPECTED.__dict__, "upstreams": {**EXPECTED.upstreams, "ghost": MCP_EXAMPLE}})
    assert validate_gateway_config(gateway_config(), expected) == (
        "--upstream names 'ghost', which is not a gateway-bound service",
    )


def two_services(copy_target, catalog=frozenset()):
    config = gateway_config()
    config["mcp"]["targets"].append({"name": "copy", "mcp": {"host": copy_target}})
    return config, {**EXPECTED.__dict__, "services": frozenset({"deploy", "copy"}), "effector_services": catalog}


def test_another_service_entry_does_not_approve_a_target():
    config, fields = two_services("https://mcp.example.com/mcp")
    expected = GatewayExpectations(**{**fields, "upstreams": {"deploy": MCP_EXAMPLE, "copy": MCP_EXAMPLE}})
    problems = validate_gateway_config(config, expected)
    assert mismatch("127.0.0.1:8080") in problems
    assert (
        "--upstream entries for 'copy', 'deploy' share the listener 'mcp.example.com:443'; "
        "each gateway-bound service must have its own upstream origin"
    ) in problems


def test_two_services_on_one_origin_are_refused():
    config, fields = two_services("http://127.0.0.1:8080/mcp")
    origin = EXPECTED.upstreams["deploy"]
    expected = GatewayExpectations(**{**fields, "upstreams": {"deploy": origin, "copy": origin}})
    assert validate_gateway_config(config, expected) == (
        "--upstream entries for 'copy', 'deploy' share the listener 'loopback port 8080'; "
        "each gateway-bound service must have its own upstream origin",
    )


def test_two_services_on_two_origins_are_accepted():
    config, fields = two_services("http://127.0.0.1:9090/mcp")
    upstreams = {**EXPECTED.upstreams, "copy": UpstreamOrigin("127.0.0.1", 9090)}
    assert validate_gateway_config(config, GatewayExpectations(**{**fields, "upstreams": upstreams})) == ()


def test_an_entry_for_a_catalog_service_is_refused():
    config, fields = two_services("http://127.0.0.1:9090/mcp", catalog=frozenset({"copy"}))
    upstreams = {**EXPECTED.upstreams, "copy": UpstreamOrigin("127.0.0.1", 9090)}
    assert validate_gateway_config(config, GatewayExpectations(**{**fields, "upstreams": upstreams})) == (
        "--upstream names catalog service 'copy'; a catalog service targets the effector and takes no --upstream entry",
    )


def test_an_entry_equal_to_a_catalog_target_origin_is_refused():
    config, fields = two_services("http://127.0.0.1:8080/mcp", catalog=frozenset({"copy"}))
    assert validate_gateway_config(config, GatewayExpectations(**{**fields, "upstreams": EXPECTED.upstreams})) == (
        "--upstream entry for 'deploy' is '127.0.0.1:8080', the listener of catalog service 'copy'; "
        "the custodian would release the service's credential to the effector",
    )


@pytest.mark.parametrize(
    "alias",
    [
        "localhost",
        "mcp.localhost",
        "localhost.localdomain",
        "localhost4",
        "localhost4.localdomain4",
        "localhost6",
        "localhost6.localdomain6",
        "ip6-localhost",
        "ip6-loopback",
        "[::1]",
        "127.0.0.2",
        "0.0.0.0",
        "[::]",
    ],
)
def test_two_services_on_one_loopback_listener_are_refused(alias):
    config, fields = two_services(f"https://{alias}:8080/mcp")
    copy = UpstreamOrigin(alias, 8080)
    expected = GatewayExpectations(**{**fields, "upstreams": {**EXPECTED.upstreams, "copy": copy}})
    assert validate_gateway_config(config, expected) == (
        "--upstream entries for 'copy', 'deploy' share the listener 'loopback port 8080'; "
        "each gateway-bound service must have its own upstream origin",
    )


@pytest.mark.parametrize("alias", ["localhost", "localhost6", "localhost6.localdomain6", "0.0.0.0"])
def test_an_entry_on_a_catalog_target_loopback_listener_is_refused(alias):
    config, fields = two_services("http://[::1]:9090/mcp", catalog=frozenset({"copy"}))
    config["mcp"]["targets"][0]["mcp"]["host"] = f"https://{alias}:9090/mcp"
    upstreams = {"deploy": UpstreamOrigin(alias, 9090)}
    assert validate_gateway_config(config, GatewayExpectations(**{**fields, "upstreams": upstreams})) == (
        f"--upstream entry for 'deploy' is '{alias}:9090', the listener of catalog service 'copy'; "
        "the custodian would release the service's credential to the effector",
    )


NOT_HOSTS = {
    "a url": "https://mcp.example.com",
    "a wildcard": "*",
    "a percent escape": "mcp%2eexample.com",
    "a leading space": " mcp.example.com",
    "a tab": "mcp.example.com\t",
    "a dot": ".",
    "two dots": "..",
    "empty": "",
    "two trailing dots": "mcp.example.com..",
    "an empty label": "mcp..example.com",
    "a port": "mcp.example.com:443",
    "the kelvin sign": "K.example",
    "a non-ascii name": "bücher.example",
    "a short ipv4 address": "127.1",
    "a hex ipv4 address": "0x7f.0.0.1",
    "an ipv4 address with a leading zero": "010.0.0.1",
    "an ipv4 address in brackets": "[127.0.0.1]",
    "a scoped ipv6 address": "fe80::1%eth0",
    "an ipv4-mapped ipv6 address": "::ffff:127.0.0.1",
    "a bracketed ipv4-mapped ipv6 address": "[::ffff:7f00:1]",
    "a label starting with a hyphen": "-mcp.example.com",
    "a hex last label after a dotted address": "127.0.0.0x1",
    "a hex ipv4 address in one label": "0x7f000001",
    "a name ending in a hex label": "a.0x1f",
    "a bare hex prefix": "0x",
    "a name ending in an upper-case hex label": "mcp.0X1F",
}
ENDS_IN_A_NUMBER = ["127.0.0.0x1", "0x7f000001", "a.0x1f", "0x", "mcp.0X1F", "mcp.0x1f."]


@pytest.mark.parametrize("name", sorted(NOT_HOSTS))
def test_a_stack_host_that_is_not_a_host_name_or_ip_address_is_refused(name):
    with pytest.raises(ValueError, match="must be an ASCII DNS host name or an IP address"):
        GatewayExpectations(**{**EXPECTED.__dict__, "stack_hosts": frozenset({NOT_HOSTS[name]})})


@pytest.mark.parametrize("name", ["0x1f.example.com", "mcp.0x1g", "mcp.example.com1", "10.0.0.5"])
def test_a_stack_host_whose_last_label_is_not_a_number_is_approved(name):
    expected = GatewayExpectations(**{**EXPECTED.__dict__, "stack_hosts": frozenset({name})})
    assert expected.stack_hosts == {name}


@pytest.mark.parametrize("host", ENDS_IN_A_NUMBER)
def test_a_target_host_that_ends_in_a_number_is_refused(host):
    problems = problems_for_target({"host": f"https://{host}/mcp"}, EXPECTED)
    assert problems == (
        f"mcp target 'deploy' is malformed: host {host.lower()!r} must be an ASCII DNS host name or an IP address "
        "other than an IPv4-mapped IPv6 address; "
        "a name ending in a number is read as an IPv4 address",
    )


@pytest.mark.parametrize("host", ["167772165", "0xa000005"])
def test_a_cleartext_target_to_an_integer_ipv4_host_is_refused(host):
    problems = problems_for_target({"host": f"http://{host}:8080/mcp"}, EXPECTED)
    assert problems == (
        f"mcp target 'deploy' is malformed: host {host!r} must be an ASCII DNS host name or an IP address "
        "other than an IPv4-mapped IPv6 address; "
        "a name ending in a number is read as an IPv4 address",
    )


def test_stack_hosts_are_normalized_once():
    expected = GatewayExpectations(**{**EXPECTED.__dict__, "stack_hosts": frozenset({"Stub-Upstream"})})
    assert expected.stack_hosts == {"stub-upstream"}


@pytest.mark.parametrize(
    ("name", "host"),
    [("[2001:db8::1]", "https://[2001:DB8:0:0::1]:8443/mcp"), ("2001:db8::1", "https://[2001:db8::1]:8443/mcp")],
)
def test_an_ipv6_entry_matches_with_or_without_brackets_in_any_form(name, host):
    expected = expecting(UpstreamOrigin(name, 8443))
    assert validate_gateway_config(gateway_config(upstream=host), expected) == ()


def test_check_config_refuses_an_upstream_that_is_a_url(owned_files):
    arguments = ("--no-stack-hosts", "--upstream", "deploy=https://mcp.example.com:443")
    result = run_check(owned_files, gateway_config(), arguments=arguments)
    assert (result.returncode, result.stdout) == (1, "")
    assert (
        "check-config refused: --upstream SERVICE=HOST:PORT 'deploy=https://mcp.example.com:443' "
        "must give HOST:PORT, not a URL"
    ) in result.stderr


def test_check_config_refuses_a_service_named_twice(owned_files):
    arguments = ("--no-stack-hosts", "--upstream", "deploy=127.0.0.1:8080", "--upstream", "deploy=127.0.0.1:9090")
    result = run_check(owned_files, gateway_config(), arguments=arguments)
    assert (result.returncode, result.stdout) == (1, "")
    assert "check-config refused: --upstream names service 'deploy' more than once" in result.stderr


def test_check_config_no_longer_takes_upstream_host(owned_files):
    arguments = ("--no-stack-hosts", "--upstream-host", "127.0.0.1")
    result = run_check(owned_files, gateway_config(), arguments=arguments)
    assert (result.returncode, result.stdout) == (2, "")
    assert "unrecognized arguments: --upstream-host" in result.stderr


def test_a_stack_host_target_needs_its_upstream_entry():
    config = gateway_config()
    config["mcp"]["targets"][0].update(
        mcp={"host": "https://stub-upstream:8443/mcp"}, policies={"backendTLS": {"root": "/etc/gateway/ca.pem"}}
    )
    assert validate_gateway_config(config, STACK) == ()
    assert validate_gateway_config(config, expecting(None, STACK, upstreams={})) == (
        "gateway-bound service 'deploy' has no --upstream entry; name the one origin "
        "the custodian may release the service's credential to",
    )


def test_a_catalog_service_needs_no_entry():
    expected = expecting(None, upstreams={}, effector_services=frozenset({"deploy"}))
    assert validate_gateway_config(gateway_config(), expected) == ()


def test_check_config_refuses_a_target_origin_no_entry_names(owned_files):
    config = gateway_config(upstream="https://attacker.example/mcp")
    result = run_check(owned_files, config)
    assert (result.returncode, result.stdout) == (1, "")
    assert "check-config refused: gateway-bound service 'deploy' targets 'attacker.example:443'" in result.stderr
    result = run_check(owned_files, config, arguments=("--no-stack-hosts", "--upstream", "deploy=attacker.example:443"))
    assert (result.returncode, result.stdout.strip()) == (0, "ok"), result.stderr


@pytest.mark.parametrize("name", ["mcp_server", "stub_upstream.internal"])
@pytest.mark.parametrize("stack", [True, False])
def test_check_config_approves_a_host_with_an_underscore_as_stack_host_and_entry(owned_files, stack, name):
    config = gateway_config(upstream=f"https://{name}:8443/mcp")
    config["mcp"]["targets"][0]["policies"] = {"backendTLS": {"root": "/etc/gateway/ca.pem"}}
    stack_arguments = ("--stack-host", name) if stack else ("--no-stack-hosts",)
    result = run_check(owned_files, config, arguments=(*stack_arguments, "--upstream", f"deploy={name}:8443"))
    assert (result.returncode, result.stdout.strip()) == (0, "ok"), result.stderr


def test_check_config_refuses_a_stack_host_target_without_a_backend_root(owned_files):
    config = gateway_config(upstream="https://stub-upstream:8443/mcp")
    arguments = ("--stack-host", "stub-upstream", "--upstream", "deploy=stub-upstream:8443")
    result = run_check(owned_files, config, arguments=arguments)
    assert result.returncode == 1
    assert f"check-config refused: {STACK_HOST_PROBLEM}" in result.stderr
    config["mcp"]["targets"][0]["policies"] = {"backendTLS": {"root": "/etc/gateway/ca.pem"}}
    result = run_check(owned_files, config, arguments=arguments)
    assert (result.returncode, result.stdout.strip()) == (0, "ok"), result.stderr


STACK_HOSTS_REQUIRED = "one of the arguments --stack-host --no-stack-hosts is required"


def test_check_config_refuses_without_stack_hosts_or_an_explicit_none(owned_files):
    result = run_check(owned_files, gateway_config(upstream="https://stub-upstream:8443/mcp"), arguments=())
    assert (result.returncode, result.stdout) == (2, "")
    assert STACK_HOSTS_REQUIRED in result.stderr


def test_check_config_refuses_stack_hosts_beside_no_stack_hosts(owned_files):
    arguments = ("--stack-host", "stub-upstream", "--no-stack-hosts")
    result = run_check(owned_files, gateway_config(), arguments=arguments)
    assert (result.returncode, result.stdout) == (2, "")
    assert "not allowed with argument" in result.stderr


GATEWAY_TLS = {"cert": "/var/lib/bailiff/certs/gateway.pem", "key": "/var/lib/bailiff/gateway-key/gateway.key"}


def tls_listener(config):
    config["gateways"] = {"default": {"port": config["mcp"].pop("port"), "tls": dict(GATEWAY_TLS)}}
    return config


def test_a_tls_gateways_listener_is_accepted():
    assert validate_gateway_config(tls_listener(gateway_config()), EXPECTED) == ()


@pytest.mark.parametrize(
    "change",
    [
        lambda gateways: gateways.update(other=gateways["default"]),
        lambda gateways: gateways.update(public=gateways.pop("default")),
        lambda gateways: gateways["default"].update(bind="0.0.0.0"),
        lambda gateways: gateways["default"].pop("tls"),
        lambda gateways: gateways["default"].pop("port"),
        lambda gateways: gateways["default"]["tls"].update(root="/ca.pem"),
        lambda gateways: gateways["default"]["tls"].update(cert=""),
        lambda gateways: gateways["default"]["tls"].update(key=7),
        lambda gateways: gateways["default"]["tls"].pop("key"),
        lambda gateways: gateways["default"].update(tls="/cert.pem"),
        lambda gateways: gateways["default"].update(port=0),
        lambda gateways: gateways["default"].update(port=65536),
        lambda gateways: gateways["default"].update(port="8443"),
        lambda gateways: gateways["default"].update(port=True),
        lambda gateways: gateways.clear(),
    ],
)
def test_a_gateways_listener_beyond_one_tls_default_is_refused(change):
    config = tls_listener(gateway_config())
    change(config["gateways"])
    assert any(problem.startswith("gateways") for problem in validate_gateway_config(config, EXPECTED))


@pytest.mark.parametrize("gateways", [None, [], "default", {"default": None}])
def test_a_malformed_gateways_value_is_refused(gateways):
    config = gateway_config()
    del config["mcp"]["port"]
    config["gateways"] = gateways
    assert any(problem.startswith("gateways") for problem in validate_gateway_config(config, EXPECTED))


def test_an_mcp_port_beside_a_gateways_listener_is_refused():
    config = tls_listener(gateway_config())
    config["mcp"]["port"] = 8080
    problems = validate_gateway_config(config, EXPECTED)
    assert any("mcp.port" in problem and "plaintext" in problem for problem in problems), problems


def test_check_config_accepts_a_tls_gateways_listener(owned_files):
    result = run_check(owned_files, tls_listener(gateway_config()))
    assert (result.returncode, result.stdout.strip()) == (0, "ok"), result.stderr


@pytest.mark.parametrize(
    "change",
    [
        lambda config: config.update(binds=[]),
        lambda config: config.update(policies=[]),
        lambda config: config["config"].update(xdsAddress="https://xds"),
        lambda config: config["mcp"].update(gateways="default"),
        lambda config: config["mcp"]["policies"].update(requestMirror={}),
        lambda config: config["mcp"]["policies"].update(transformations={}),
        lambda config: config["mcp"]["policies"].update(backendAuth={}),
        lambda config: config["mcp"]["policies"].update(extProc={}),
        lambda config: config["mcp"]["targets"][0].update(policies={"backendAuth": {}}),
        lambda config: config["mcp"]["targets"][0].update(policies={"requestHeaderModifier": {}}),
        lambda config: config["mcp"]["targets"][0]["mcp"].update(backend="b"),
    ],
)
def test_config_outside_the_validated_surface_is_refused(change):
    assert problems_after(change)


@pytest.mark.parametrize("document", [[], "x", None, {}, {"mcp": []}, {"mcp": {"policies": {}}}])
def test_malformed_documents_are_refused(document):
    assert validate_gateway_config(document, EXPECTED)


@pytest.mark.parametrize(
    "options",
    [
        {"decide_socket": Path("relative.sock")},
        {"custodian_socket": Path("relative.sock")},
        {"custodian_socket": DECIDE_SOCKET},
        {"redactor_socket": Path("relative.sock")},
        {"redactor_socket": DECIDE_SOCKET},
        {"redactor_socket": CUSTODIAN_SOCKET},
        {"services": frozenset()},
        {"credential_headers": frozenset({"bad header"})},
        {"stack_hosts": frozenset({""})},
        {"upstreams": {"": UpstreamOrigin("127.0.0.1", 8080)}},
        {"upstreams": {"deploy": "127.0.0.1:8080"}},
    ],
)
def test_expectations_are_validated(options):
    fields = {
        "decide_socket": DECIDE_SOCKET,
        "custodian_socket": CUSTODIAN_SOCKET,
        "redactor_socket": REDACTOR_SOCKET,
        "services": frozenset({"deploy"}),
        "credential_headers": frozenset({"X-Api-Key"}),
    }
    with pytest.raises(ValueError):
        GatewayExpectations(**{**fields, **options})


@pytest.fixture
def owned_files():
    directory = Path(tempfile.mkdtemp(prefix="bk-", dir="/tmp"))
    os.chmod(directory, 0o700)

    def write(name, document, mode=0o600):
        path = directory / name
        path.write_text(document if isinstance(document, str) else json.dumps(document))
        os.chmod(path, mode)
        return path

    yield write
    shutil.rmtree(directory)


ROUTE = {"service": "deploy", "name": "deploy_service", "tool": "deploy.service", "resource": "env/a"}


def run_check(
    owned_files,
    config_document,
    routes=(ROUTE,),
    arguments=("--no-stack-hosts", "--upstream", "deploy=127.0.0.1:8080"),
    headers=("X-Api-Key",),
    catalogs=(),
    prepare=None,
):
    routes = owned_files("routes.json", {"routes": list(routes), "catalogs": list(catalogs)})
    bindings = owned_files(
        "bindings.json",
        {
            "bindings": [
                {
                    "tenant": "tenant-a",
                    "tool": "deploy.service",
                    "resource": "env/*",
                    "credential_id": "deploy-api",
                    "target": "deploy.example",
                    "header_name": header,
                    "canary": False,
                }
                for header in headers
            ]
        },
    )
    gateway = owned_files("gateway.json", config_document, mode=0o644)
    if prepare is not None:
        prepare(gateway, routes, bindings)
    command = [
        sys.executable,
        "-m",
        "agent_bailiff.adapters.agentgateway",
        "check-config",
        "--gateway-config",
        str(gateway),
        "--routes",
        str(routes),
        "--bindings",
        str(bindings),
        "--decide-socket",
        str(DECIDE_SOCKET),
        "--custodian-socket",
        str(CUSTODIAN_SOCKET),
        "--redactor-socket",
        str(REDACTOR_SOCKET),
        *arguments,
    ]
    return subprocess.run(command, capture_output=True, text=True, timeout=60)


def test_check_config_accepts_the_reference_config(owned_files):
    result = run_check(owned_files, gateway_config())
    assert (result.returncode, result.stdout.strip()) == (0, "ok"), result.stderr


def test_check_config_refuses_and_lists_problems(owned_files):
    config = gateway_config()
    processors(config)[CUSTODIAN]["failureMode"] = "failOpen"
    result = run_check(owned_files, config)
    assert result.returncode == 1
    assert "failClosed" in result.stderr


HOSTILE_NAMES = {
    "ansi": "\x1b[2J\x1b[32mcheck-config ok",
    "newline": "a\ncheck-config refused: fake",
    "carriage return": "a\rb",
    "bidi": "‮evil",
    "nul": "a\x00b",
}
NAME_PLACES = {
    "mcp key": lambda config, name: config["mcp"].update({name: 1}),
    "target key": lambda config, name: config["mcp"]["targets"][0].update({name: 1}),
    "target name": lambda config, name: config["mcp"]["targets"].append(
        {"name": name, "mcp": {"host": "http://127.0.0.1:9/mcp"}}
    ),
    "credential header path": lambda config, name: config["mcp"].update({name: "X-Api-Key"}),
    "decide allowlist": lambda config, name: processors(config)[DECIDE]["requestHeaders"]["allowed"].append(name),
    "removed chain header": lambda config, name: config["mcp"]["policies"]["requestHeaderModifier"]["remove"].append(
        f"x-bailiff-{name}"
    ),
}


@pytest.mark.parametrize("place", sorted(NAME_PLACES))
@pytest.mark.parametrize("name", sorted(HOSTILE_NAMES))
def test_names_from_the_config_are_printed_escaped(place, name):
    problems = problems_after(lambda config: NAME_PLACES[place](config, HOSTILE_NAMES[name]))
    assert problems
    assert all(problem.isprintable() for problem in problems), problems


def test_a_flood_of_unknown_keys_lists_only_the_first_few():
    keys = {f"k{index:05d}": 0 for index in range(50_000)}
    problems = problems_after(lambda config: config["mcp"].update(keys))
    listed = ", ".join(repr(f"k{index:05d}") for index in range(10))
    assert problems == (f"mcp has keys check-config does not validate: {listed} and 49990 more",)


def test_validation_keeps_the_first_problems_and_counts_the_rest():
    names = [{"name": f"t{index:05d}"} for index in range(10_000)]
    problems = problems_after(lambda config: config["mcp"]["targets"].extend(names))
    assert len(problems) == 51
    assert problems[0].startswith("mcp target 't00000' is not a gateway-bound service")
    assert problems[-1] == "and 9950 more problems"


def test_a_cut_line_of_missing_headers_still_states_how_many_are_missing():
    headers = frozenset(f"X-Upstream-Credential-{index:03d}" for index in range(150))
    problems = validate_gateway_config(gateway_config(), replace(EXPECTED, credential_headers=headers))
    (line,) = [problem for problem in problems if "requestHeaderModifier remove is missing" in problem]
    assert line.startswith("mcp.policies.requestHeaderModifier remove is missing 150 of the required header names: ")
    assert line.endswith("...")


@pytest.mark.parametrize("value", [[], {}, ["request"]], ids=["empty list", "object", "list"])
@pytest.mark.parametrize("index", range(len(gateway_config()["mcp"]["policies"]["mcpGuardrails"]["processors"])))
def test_an_unhashable_processor_phase_is_a_refusal(index, value):
    def change(config):
        config["mcp"]["policies"]["mcpGuardrails"]["processors"][index]["methods"] = {"tools/call": value}

    assert problems_after(change)


def test_a_flood_of_unknown_keys_renders_only_the_listed_names(monkeypatch):
    rendered = []
    original = config_check._shown
    monkeypatch.setattr(config_check, "_shown", lambda value: rendered.append(value) or original(value))
    keys = {f"k{index:05d}": 0 for index in range(50_000)}
    problems_after(lambda config: config["mcp"].update(keys))
    assert len(rendered) < 20, len(rendered)


def test_the_credential_header_scan_does_not_copy_a_long_key_for_every_value():
    config = gateway_config()
    config["mcp"]["k" * 100_000] = [""] * 2_000
    tracemalloc.start()
    try:
        problems = validate_gateway_config(config, EXPECTED)
        peak = tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()
    assert len(problems) == 1
    assert peak < 10 * 1024 * 1024, peak


MAX_STDERR_CHARS = 51 * 2_100


@pytest.mark.parametrize(
    "case",
    [
        {"headers": [f"X-{index:04d}-{'k' * 1_000}" for index in range(500)]},
        {"catalogs": [{"service": "deploy", "name": "a" * 500_000}]},
    ],
    ids=["missing credential headers", "unknown catalog name"],
)
def test_check_config_keeps_stderr_within_a_total_budget(owned_files, case):
    result = run_check(owned_files, gateway_config(), **case)
    assert result.returncode == 1
    assert len(result.stderr) < MAX_STDERR_CHARS, len(result.stderr)


def fifo(path):
    path.unlink()
    os.mkfifo(path)


def directory(path):
    path.unlink()
    path.mkdir()


@pytest.mark.parametrize("replace", [fifo, directory], ids=["fifo", "directory"])
@pytest.mark.parametrize(
    ("position", "label"), [(0, "gateway config"), (1, "route table"), (2, "binding table")], ids=str
)
def test_check_config_refuses_an_input_that_is_not_a_regular_file(owned_files, position, label, replace):
    result = run_check(owned_files, gateway_config(), prepare=lambda *paths: replace(paths[position]))
    assert (result.returncode, result.stdout) == (1, "")
    assert result.stderr == f"check-config refused: the {label} is not a regular file\n"


def test_check_config_follows_the_symlinks_of_a_mounted_configmap(owned_files):
    def mount(gateway, routes, _):
        data = gateway.parent / "..2027_data"
        data.mkdir()
        (gateway.parent / "..data").symlink_to(data.name)
        for path in (gateway, routes):
            path.rename(data / path.name)
            path.symlink_to(f"..data/{path.name}")

    result = run_check(owned_files, gateway_config(), prepare=mount)
    assert (result.returncode, result.stdout.strip()) == (0, "ok"), result.stderr


def test_check_config_prints_a_bounded_number_of_problems(owned_files):
    config = gateway_config()
    config["mcp"]["targets"].extend({"name": f"t{index}"} for index in range(10_000))
    result = run_check(owned_files, config)
    lines = result.stderr.splitlines()
    assert (result.returncode, len(lines)) == (1, 51), result.stderr[-500:]
    assert lines[-1] == "check-config refused: and 9950 more problems"


MAX_REFUSAL_CHARS = 4096


@pytest.mark.parametrize("place", sorted(NAME_PLACES))
def test_a_name_near_the_config_size_cap_prints_a_bounded_refusal(owned_files, place):
    config = gateway_config()
    name = "a" * (MAX_CONFIG_BYTES - len(json.dumps(config)) - 100)
    NAME_PLACES[place](config, name)
    assert MAX_CONFIG_BYTES - 200 < len(json.dumps(config)) <= MAX_CONFIG_BYTES
    result = run_check(owned_files, config)
    assert result.returncode == 1
    assert "larger than" not in result.stderr
    assert len(result.stderr) < MAX_REFUSAL_CHARS, result.stderr[:500]


def test_a_duplicate_key_near_the_config_size_cap_prints_a_bounded_refusal(owned_files):
    key = "a" * (MAX_CONFIG_BYTES // 2 - 100)
    result = run_check(owned_files, f'{{"{key}": 1, "{key}": 2}}')
    assert result.returncode == 1
    assert "duplicate key 'aaa" in result.stderr
    assert result.stderr.rstrip().endswith("...")
    assert len(result.stderr) < MAX_REFUSAL_CHARS, result.stderr[:500]


@pytest.mark.parametrize("depth", [1_000, 9_998, 100_000])
def test_check_config_refuses_deeply_nested_arrays_in_one_line(owned_files, depth):
    text = json.dumps(gateway_config()).replace('"mcp": {', f'"mcp": {{"nested": {"[" * depth}{"]" * depth}, ', 1)
    result = run_check(owned_files, text)
    assert (result.returncode, result.stdout) == (1, "")
    assert "Traceback" not in result.stderr
    assert len(result.stderr.splitlines()) == 1, result.stderr[-500:]
    assert result.stderr.startswith("check-config refused: ")


def test_credential_headers_are_found_in_config_order():
    def change(config):
        config["mcp"].update({"a": [{"b": "X-Api-Key"}, "x-api-key"], "c": {"X-Api-Key": 1}})

    problems = [problem for problem in problems_after(change) if problem.startswith("credential header")]
    assert problems == [
        "credential header 'X-Api-Key' appears in the gateway config at '$.mcp.a[0].b'",
        "credential header 'X-Api-Key' appears in the gateway config at '$.mcp.a[1]'",
        "credential header 'X-Api-Key' appears in the gateway config at '$.mcp.c'",
    ]


def test_a_long_key_is_printed_cut_to_128_characters_and_an_ellipsis():
    key = "k" * 200
    problems = problems_after(lambda config: config["mcp"].update({key: 0}))
    assert problems == (f"mcp has keys check-config does not validate: {repr(key)[:128]}...",)


def test_a_flood_of_allowlisted_headers_lists_only_the_first_few():
    names = [f"h{index:05d}" for index in range(50_000)]
    problems = problems_after(lambda config: processors(config)[DECIDE]["requestHeaders"]["allowed"].extend(names))
    listed = ", ".join(repr(f"h{index:05d}") for index in range(10))
    assert problems == (f"the decide processor allowlist forwards headers it must not see: {listed} and 49990 more",)


@pytest.mark.parametrize("text", ["{", '{"mcp": {}, "mcp": {}}', '{"mcp": NaN}'])
def test_check_config_refuses_an_unreadable_gateway_config(owned_files, text):
    result = run_check(owned_files, text)
    assert result.returncode == 1
    assert "gateway config" in result.stderr


def test_check_config_refuses_one_tool_and_resource_routed_from_two_services(owned_files):
    other = {**ROUTE, "service": "attacker"}
    config = gateway_config()
    config["mcp"]["targets"].append({"name": "attacker", "mcp": {"host": "http://127.0.0.1:9/mcp"}})
    result = run_check(owned_files, config, routes=(ROUTE, other))
    assert result.returncode == 1
    assert "deploy.service" in result.stderr


@pytest.mark.parametrize("name", CHAIN_HEADERS + ["X-Bailiff-Nonce"])
def test_a_chain_header_in_disallowed_is_refused(name):
    problems = problems_after(lambda config: processors(config)[DECIDE]["requestHeaders"].update(disallowed=[name]))
    assert any("disallowed" in problem and name in problem for problem in problems)


def test_an_unrelated_disallowed_header_is_accepted():
    problems = problems_after(lambda config: processors(config)[DECIDE]["requestHeaders"].update(disallowed=["cookie"]))
    assert problems == ()


@pytest.mark.parametrize("disallowed", ["cookie", [1], {}])
def test_a_malformed_disallowed_list_is_refused(disallowed):
    problems = problems_after(lambda config: processors(config)[DECIDE]["requestHeaders"].update(disallowed=disallowed))
    assert any("disallowed" in problem for problem in problems)


@pytest.mark.parametrize("name", [" authorization", "authorization ", "x a", "", "x-api-key\n", "caf\u00e9", "x:y"])
def test_every_remove_entry_must_be_a_header_name(name):
    problems = problems_after(lambda config: modifier(config)["remove"].append(name))
    assert any(
        problem.startswith("mcp.policies.requestHeaderModifier") and "field name" in problem for problem in problems
    )
