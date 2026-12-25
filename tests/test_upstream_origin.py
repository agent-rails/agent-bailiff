import re

import pytest
from test_agentgateway_config import NOT_HOSTS

from agent_bailiff.adapters.agentgateway.upstreams import UpstreamOrigin, parse_upstream_flag, parse_upstream_flags


@pytest.mark.parametrize(
    ("text", "service", "origin"),
    [
        ("stub=stub-upstream:8443", "stub", UpstreamOrigin("stub-upstream", 8443)),
        ("a=10.0.0.1:443", "a", UpstreamOrigin("10.0.0.1", 443)),
        ("b=[::1]:9000", "b", UpstreamOrigin("::1", 9000)),
        ("c=MCP.Example.COM.:65535", "c", UpstreamOrigin("mcp.example.com", 65535)),
        ("d=[2001:DB8:0::1]:1", "d", UpstreamOrigin("2001:db8::1", 1)),
    ],
)
def test_parse_accepts_dns_ipv4_and_bracketed_ipv6(text, service, origin):
    assert parse_upstream_flag(text) == (service, origin)


def test_parse_splits_on_the_last_equals():
    assert parse_upstream_flag("a=b=h:1") == ("a=b", UpstreamOrigin("h", 1))


@pytest.mark.parametrize(
    ("text", "reason"),
    [
        ("stub-upstream:8443", "must name a service before the last ="),
        ("=stub-upstream:8443", "must name a service before the last ="),
        ("stub=stub-upstream", "must give a port"),
        ("stub=[::1]", "must give a port after the bracketed IPv6 address"),
        ("stub=h:0", "port must be a number from 1 to 65535, no leading zero"),
        ("stub=h:65536", "port must be a number from 1 to 65535, no leading zero"),
        ("stub=h:0443", "port must be a number from 1 to 65535, no leading zero"),
        ("stub=h:\u0664\u0664\u0663", "port must be a number from 1 to 65535, no leading zero"),
        ("stub=h:+80", "port must be a number from 1 to 65535, no leading zero"),
        ("stub=h:", "port must be a number from 1 to 65535, no leading zero"),
        ("stub=::1:80", "must put an IPv6 address in brackets"),
        ("stub=https://h:443", "must give HOST:PORT, not a URL"),
        ("stub=h:443/mcp", "must give HOST:PORT, not a URL"),
        ("stub=127.1:80", "must be an ASCII DNS host name or an IP address"),
        ("stub=[fe80::1%eth0]:80", "must be an ASCII DNS host name or an IP address"),
        ("stub=a..b:80", "must be an ASCII DNS host name or an IP address"),
        ("stub=[127.0.0.1]:80", "must be an ASCII DNS host name or an IP address"),
        ("stub=:80", "must be an ASCII DNS host name or an IP address"),
        ("stub=[::ffff:127.0.0.1]:80", "or an IP address other than an IPv4-mapped IPv6 address"),
    ],
)
def test_parse_refuses(text, reason):
    with pytest.raises(ValueError, match=f"^--upstream SERVICE=HOST:PORT {re.escape(repr(text))}.*{re.escape(reason)}"):
        parse_upstream_flag(text)


def test_a_long_flag_is_shown_cut():
    with pytest.raises(ValueError) as refused:
        parse_upstream_flag("x" * 1000)
    assert len(str(refused.value)) < 300


def test_flags_map_each_service_to_its_origin():
    assert parse_upstream_flags(["a=h:1", "b=h:2"]) == {"a": UpstreamOrigin("h", 1), "b": UpstreamOrigin("h", 2)}


def test_flags_refuse_a_service_named_twice():
    with pytest.raises(ValueError, match="^--upstream names service 'a' more than once$"):
        parse_upstream_flags(["a=h:1", "a=h:1"])


@pytest.mark.parametrize("name", sorted(NOT_HOSTS))
def test_an_origin_host_that_is_not_a_host_name_or_ip_address_is_refused(name):
    with pytest.raises(ValueError, match="must be an ASCII DNS host name or an IP address"):
        UpstreamOrigin(NOT_HOSTS[name], 443)


@pytest.mark.parametrize("port", [0, 65536, -1, True, "443", 443.0, None])
def test_an_origin_port_outside_1_to_65535_is_refused(port):
    with pytest.raises(ValueError, match="must be an integer from 1 to 65535"):
        UpstreamOrigin("h", port)


@pytest.mark.parametrize(
    ("host", "canonical"),
    [
        ("MCP.Example.COM.", "mcp.example.com"),
        ("[::1]", "::1"),
        ("2001:DB8:0::1", "2001:db8::1"),
        ("mcp_server", "mcp_server"),
    ],
)
def test_an_origin_host_is_canonical(host, canonical):
    assert UpstreamOrigin(host, 443).host == canonical


@pytest.mark.parametrize(
    ("origin", "text"),
    [
        (UpstreamOrigin("h", 1), "h:1"),
        (UpstreamOrigin("::1", 8443), "[::1]:8443"),
        (UpstreamOrigin("10.0.0.5", 80), "10.0.0.5:80"),
    ],
)
def test_an_origin_prints_as_host_and_port(origin, text):
    assert str(origin) == text
    assert parse_upstream_flag(f"s={text}") == ("s", origin)
