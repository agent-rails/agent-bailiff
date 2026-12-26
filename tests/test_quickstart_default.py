import datetime
import json
import os
import shutil
import socket
import subprocess
import tempfile
import uuid
from pathlib import Path

import test_quickstart_stack
from test_quickstart_stack import RUN_TIMEOUT_SECONDS, UP_TIMEOUT_SECONDS, Stack, b, down

pytestmark = test_quickstart_stack.pytestmark
stack = test_quickstart_stack.stack
GITEA_SERVICES = {
    "gitea",
    "gitea-mcp",
    "gitea-secret",
    "gitea-admin",
    "bootstrap",
    "credential-put",
    "agent-key",
    "gitea-task",
}


def test_the_default_stack_runs_the_stub_without_gitea(stack):
    services = set(stack.compose("ps", "--all", "--services").split())
    assert {"stub-upstream", "gateway", "decide", "custodian", "docket"} <= services
    assert not services & GITEA_SERVICES


def test_the_gateway_listens_on_loopback(stack):
    with socket.create_connection(("127.0.0.1", stack.gateway_port), timeout=5):
        pass


GATEWAY_FILES = """
import json, sys
targets = json.load(open("/var/lib/bailiff/gateway/gateway.json"))["mcp"]["targets"]
ca = open(targets[0]["policies"]["backendTLS"]["root"]).read()
print(json.dumps({"targets": targets, "ca": ca, "install": open(sys.argv[1]).read()}))
"""


def test_the_gateway_targets_the_stub_upstream_over_https_pinned_to_the_install_ca(stack):
    output = stack.compose(
        "run", "--rm", "--no-deps", "--entrypoint", "python", "gateway-init", "-c", GATEWAY_FILES, str(b.INSTALL_CA)
    )  # fmt: skip
    files = json.loads(output)
    upstream = b.load_upstream(b.QUICKSTART_UPSTREAMS / "stub.json")
    assert files["targets"] == b.gateway_document(upstream)["mcp"]["targets"]
    assert files["targets"][0]["mcp"]["host"].startswith("https://stub-upstream:")
    assert files["ca"] == files["install"]
    assert files["ca"].startswith("-----BEGIN CERTIFICATE-----")


def test_the_default_init_steps_rerun_as_kept(stack):
    for service, step in [("decide-init", "decide"), ("custodian-init", "custodian"), ("gateway-init", "gateway")]:
        output = stack.compose("run", "--rm", "--no-deps", service)
        assert output.strip().splitlines()[-1] == f"{step}: kept", output


def container_state(stack, service):
    command = ["docker", "inspect", "--format", "{{json .State}}", stack.container(service)]
    output = subprocess.run(command, capture_output=True, text=True, timeout=RUN_TIMEOUT_SECONDS, check=True).stdout
    return json.loads(output)


def moment(stamp):
    return datetime.datetime.fromisoformat(stamp)


def check_log(stack):
    return stack.compose("logs", "--no-color", "--no-log-prefix", "upstream-check").strip().splitlines()


def test_the_upstream_check_passes_before_the_gateway_starts(stack):
    check, gateway = container_state(stack, "upstream-check"), container_state(stack, "gateway")
    assert (check["Status"], check["ExitCode"]) == ("exited", 0)
    assert moment(check["FinishedAt"]) <= moment(gateway["StartedAt"])
    assert check_log(stack) == ["upstream: https://stub-upstream:8443/mcp lists every stub route over 2026-07-28"]


def failed_up(env):
    failing = Stack(f"bailiff-qs-{uuid.uuid4().hex[:8]}", env=env)
    try:
        failing.compose("up", "--detach", "--wait", timeout=UP_TIMEOUT_SECONDS, expect=1)
        return container_state(failing, "upstream-check"), container_state(failing, "gateway"), check_log(failing)
    finally:
        down(failing)


def test_a_route_header_the_upstream_does_not_annotate_fails_the_check_and_leaves_the_gateway_created():
    upstreams = Path(tempfile.mkdtemp(prefix="bailiff-upstreams-"))
    try:
        os.chmod(upstreams, 0o755)
        shutil.copyfile(b.QUICKSTART_UPSTREAMS / "stub.json", upstreams / "stub.json")
        routes = json.loads((b.QUICKSTART_UPSTREAMS / "stub-routes.json").read_text())
        routes["routes"][0]["headers"] = {"note": "Note"}
        (upstreams / "stub-routes.json").write_text(json.dumps(routes))
        check, gateway, log = failed_up({"BAILIFF_UPSTREAMS": str(upstreams)})
    finally:
        shutil.rmtree(upstreams)
    assert (check["Status"], check["ExitCode"]) == ("exited", 1)
    assert gateway["Status"] == "created"
    assert log == [
        "bootstrap upstream refused: https://stub-upstream:8443/mcp failed the 2026-07-28 tools/list check: "
        "annotation_mismatch; tool 'read_note': the upstream annotates {} but the route maps {'note': 'Note'}"
    ]


def test_an_upstream_whose_profile_is_not_running_fails_the_check_at_its_deadline():
    check, gateway, log = failed_up({"UPSTREAM": "github", "BAILIFF_UPSTREAM_ORIGIN": "github-mcp-tls:8443"})
    assert (check["Status"], check["ExitCode"]) == ("exited", 1)
    assert gateway["Status"] == "created"
    assert log == [
        "bootstrap upstream refused: https://github-mcp-tls:8443/mcp failed the 2026-07-28 tools/list check: "
        "unreachable; no connection to 'github-mcp-tls' by the deadline"
    ]
    elapsed = moment(check["FinishedAt"]) - moment(check["StartedAt"])
    assert elapsed >= datetime.timedelta(seconds=b.UPSTREAM_CHECK_SECONDS)
