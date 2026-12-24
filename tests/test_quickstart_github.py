import json
import os
import shutil
import subprocess
import sys
import time

import pytest
import test_quickstart_stack
from test_adopt_stack import own_directory
from test_quickstart_stack import QUICKSTART, RUN_TIMEOUT_SECONDS

pytestmark = test_quickstart_stack.pytestmark
stack = test_quickstart_stack.stack
PROFILES = ("github",)
TOOLS = ["issue_read", "list_issues", "list_pull_requests", "pull_request_read"]
MALFORMED = "Bearer placeholder"
AUTHORIZATION_SCRIPT = """
import http.client, json, ssl, sys
context = ssl.create_default_context(cafile="/v/certs-public/current/ca.pem")
meta = {
    "io.modelcontextprotocol/protocolVersion": "2026-07-28",
    "io.modelcontextprotocol/clientCapabilities": {},
    "io.modelcontextprotocol/clientInfo": {"name": "probe", "version": "1"},
}
body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": sys.argv[1], "params": {
    "_meta": meta, "name": "list_issues", "arguments": {"owner": "agent-rails", "repo": "agent-bailiff"}}})
statuses = []
for authorization in sys.argv[2:]:
    headers = {
        "content-type": "application/json", "accept": "application/json, text/event-stream",
        "mcp-protocol-version": "2026-07-28", "mcp-method": sys.argv[1],
    }
    if sys.argv[1] == "tools/call":
        headers["mcp-name"] = "list_issues"
    if authorization:
        headers["authorization"] = authorization
    connection = http.client.HTTPSConnection("github-mcp-tls", 8443, timeout=10, context=context)
    connection.request("POST", "/mcp", body, headers)
    response = connection.getresponse()
    statuses.append([response.status, response.read().decode().strip()[:60]])
json.dump(statuses, sys.stdout)
"""


def answers(stack, method, *authorizations):
    arguments = (method, *authorizations)
    network = f"{stack.project}_upstream"
    return stack.probe(AUTHORIZATION_SCRIPT, user="65534:65534", arguments=arguments, network=network)


@pytest.fixture(autouse=True, scope="module")
def answering(stack):
    for _ in range(60):
        if answers(stack, "tools/list", "")[0][0] == 200:
            return
        time.sleep(0.5)
    pytest.fail("github-mcp did not answer tools/list through its sidecar")


def test_the_upstream_check_passes_against_the_github_sidecar(stack):
    logs = stack.compose("logs", "--no-color", "--no-log-prefix", "upstream-check").strip().splitlines()
    assert logs == ["upstream: https://github-mcp-tls:8443/mcp lists every github route over 2026-07-28"]


def test_the_sidecar_lists_tools_without_a_credential_but_adds_none_to_other_methods(stack):
    assert [answers(stack, method, "")[0][0] for method in ("tools/list", "initialize", "ping")] == [200, 401, 401]


def test_the_sidecar_gives_a_tool_call_without_a_credential_no_placeholder(stack):
    assert answers(stack, "tools/call", "") == [[401, "Unauthorized"]]


def test_the_sidecar_leaves_a_request_that_carries_an_authorization_header_unchanged(stack):
    assert answers(stack, "tools/list", MALFORMED) == [[400, "bad request: Authorization header is badly formatted"]]


@pytest.fixture
def task_arguments(stack, tmp_path):
    for name, mode in (("keys", 0o700), ("tasks", 0o755)):
        (tmp_path / name).mkdir()
        (tmp_path / name).chmod(mode)
    context = subprocess.run(
        ["docker", "context", "show"], env=stack.env, capture_output=True, text=True, timeout=30, check=True
    ).stdout.strip()
    docker = shutil.which("docker")
    assert docker is not None
    command = [
        sys.executable, str(QUICKSTART / "github_task.py"), "--agent", "main", "--owner", "agent-rails",
        "--repository", "agent-bailiff", "--key-root", str(tmp_path / "keys"), "--task-root", str(tmp_path / "tasks"),
        "--docker", docker, "--docker-context", context,
    ]  # fmt: skip
    try:
        issued = subprocess.run(
            command, env=stack.env, capture_output=True, text=True, timeout=RUN_TIMEOUT_SECONDS, check=False
        )
        assert issued.returncode == 0, issued.stderr
        yield issued.stdout.strip().splitlines()[-1].split()
    finally:
        own_directory(tmp_path / "tasks", os.getuid())


def test_the_proxy_lists_the_four_tools_through_the_gateway_with_no_stored_credential(stack, task_arguments):
    command = [
        sys.executable, "-m", "agent_bailiff.cli", "proxy", "tools", *task_arguments,
        "--gateway-url", stack.gateway_url, "--gateway-ca", str(stack.gateway_ca),
    ]  # fmt: skip
    listed = subprocess.run(command, capture_output=True, text=True, timeout=RUN_TIMEOUT_SECONDS, check=False)
    assert listed.returncode == 0, listed.stderr
    assert sorted(tool["name"] for tool in json.loads(listed.stdout)["tools"]) == TOOLS
