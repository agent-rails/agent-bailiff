from urllib.parse import urlsplit

from agent_bailiff.adapters.agentgateway.config_check import GatewayExpectations
from agent_bailiff.adapters.agentgateway.upstreams import UpstreamOrigin

DEFAULT_PORTS = {"http": 80, "https": 443}


def upstream_origin(url):
    parts = urlsplit(url)
    return UpstreamOrigin(parts.hostname, parts.port or DEFAULT_PORTS[parts.scheme])


def expectations_for(upstream_url, decide_socket, custodian_socket, redactor_socket, services, credential_headers):
    return GatewayExpectations(
        decide_socket,
        custodian_socket,
        redactor_socket,
        services,
        credential_headers,
        upstreams={service: upstream_origin(upstream_url) for service in services},
    )
