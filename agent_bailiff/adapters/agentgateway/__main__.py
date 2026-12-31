from __future__ import annotations

import argparse
import os
import stat
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from agent_bailiff.adapters.agentgateway.config_check import GatewayExpectations, validate_gateway_config
from agent_bailiff.adapters.agentgateway.upstreams import parse_upstream_flags
from agent_bailiff.custodian.bindings import BindingTable
from agent_bailiff.custodian.files import OwnedFileError
from agent_bailiff.routes import ToolRoutes
from agent_bailiff.strict_json import parse_strict_json

MAX_CONFIG_BYTES = 1 << 20
MAX_PRINTED_PROBLEMS = 50


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m agent_bailiff.adapters.agentgateway")
    commands = parser.add_subparsers(dest="command", required=True)
    check = commands.add_parser("check-config", help="refuse an agentgateway config the processors cannot enforce")
    check.add_argument("--gateway-config", type=Path, required=True, help="agentgateway config file, in JSON")
    check.add_argument("--routes", type=Path, required=True, help="route table shared by both processors")
    check.add_argument("--bindings", type=Path, required=True, help="custodian binding table (run as its owner)")
    check.add_argument("--decide-socket", type=Path, required=True)
    check.add_argument("--custodian-socket", type=Path, required=True)
    check.add_argument("--redactor-socket", type=Path, required=True)
    stack = check.add_mutually_exclusive_group(required=True)
    stack.add_argument(
        "--stack-host",
        action="append",
        default=[],
        help="a host served by a private CA; an https target to it must set backendTLS.root (repeatable)",
    )
    stack.add_argument(
        "--no-stack-hosts",
        action="store_true",
        help="no target host is served by a private CA; required when no --stack-host is given",
    )
    check.add_argument(
        "--upstream",
        action="append",
        default=[],
        metavar="SERVICE=HOST:PORT",
        help="the one origin a gateway-bound service may target; every non-catalog service needs one (repeatable)",
    )
    args = parser.parse_args(argv)
    try:
        document = _load_json(args.gateway_config, "gateway config")
        routes = ToolRoutes.from_document(_load_json(args.routes, "route table"))
        bindings = BindingTable.load(args.bindings)
        expected = GatewayExpectations(
            decide_socket=args.decide_socket,
            custodian_socket=args.custodian_socket,
            redactor_socket=args.redactor_socket,
            services=routes.services,
            credential_headers=frozenset(binding.header_name for binding in bindings.credential_bindings),
            effector_services=routes.catalog_services,
            stack_hosts=frozenset(args.stack_host),
            upstreams=parse_upstream_flags(args.upstream),
        )
    except (OSError, ValueError, OwnedFileError) as exc:
        print(f"check-config refused: {exc}", file=sys.stderr)
        return 1
    problems = validate_gateway_config(document, expected)
    for problem in problems[:MAX_PRINTED_PROBLEMS]:
        print(f"check-config refused: {problem}", file=sys.stderr)
    if len(problems) > MAX_PRINTED_PROBLEMS:
        print(f"check-config refused: and {len(problems) - MAX_PRINTED_PROBLEMS} more problems", file=sys.stderr)
    if problems:
        return 1
    print("ok")
    return 0


def _load_json(path: Path, label: str) -> Any:
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise ValueError(f"the {label} is not a regular file")
        with open(fd, "rb", closefd=False) as source:
            raw = source.read(MAX_CONFIG_BYTES + 1)
    finally:
        os.close(fd)
    if len(raw) > MAX_CONFIG_BYTES:
        raise ValueError(f"the {label} is larger than {MAX_CONFIG_BYTES} bytes")
    try:
        return parse_strict_json(raw)
    except (ValueError, UnicodeDecodeError) as exc:
        raise ValueError(f"the {label} is not valid JSON: {exc}") from None
    except RecursionError:
        raise ValueError(f"the {label} is nested too deeply to parse") from None


if __name__ == "__main__":
    sys.exit(main())
