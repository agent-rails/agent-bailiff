from __future__ import annotations

import argparse
import ipaddress
import json
import logging
import math
import sys
from contextlib import closing
from pathlib import Path
from typing import Any

from agent_bailiff.core_dumps import turn_off_dumping
from agent_bailiff.effector.catalog import OperationCatalog
from agent_bailiff.effector.kubernetes import KubernetesUnavailable, PooledTransport, read_token
from agent_bailiff.effector.rbac import parse_tenants
from agent_bailiff.effector.release import ReleaseCheckConfig
from agent_bailiff.keys import parse_pinned_keys
from agent_bailiff.service.init import DEFAULT_CATALOG
from agent_bailiff.strict_json import parse_strict_json
from agent_bailiff.webhook.admission import MAX_SKEW_SECONDS, RESTART_INTERVAL_BOUNDS, Admission
from agent_bailiff.webhook.audit import DEADLINE_SECONDS, REVIEW_WORKERS, AuditIncomplete, WebhookAudit
from agent_bailiff.webhook.certs import issue_serving_certificate
from agent_bailiff.webhook.manifests import NAME, generate_manifests
from agent_bailiff.webhook.server import WebhookServer


def _pins(path: Path) -> dict[str, Any]:
    value = parse_strict_json(path.read_bytes())
    if not isinstance(value, dict):
        raise ValueError("pins must be an object")
    return value


def _admission(config: dict[str, Any], catalog: OperationCatalog, *, enforce: bool | None = None) -> Admission:
    required = {
        "effector_id",
        "custodian_id",
        "decider_id",
        "custodian_keys",
        "decide_keys",
        "catalog_digest",
        "skew_seconds",
        "max_clearance_lifetime",
        "restart_min_interval_seconds",
        "enforce",
    }
    if set(config) != required or config["catalog_digest"] != catalog.digest:
        raise ValueError("webhook config fields or catalog digest do not match")
    for name in ("effector_id", "custodian_id", "decider_id"):
        if not isinstance(config[name], str) or not config[name]:
            raise ValueError(f"{name} must be a nonempty string")
    if not isinstance(config["enforce"], bool):
        raise ValueError("enforce must be a boolean")
    if type(config["skew_seconds"]) is not int or config["skew_seconds"] not in range(MAX_SKEW_SECONDS + 1):
        raise ValueError(f"skew_seconds must be 0..{MAX_SKEW_SECONDS}")
    if type(config["max_clearance_lifetime"]) is not int or config["max_clearance_lifetime"] < 1:
        raise ValueError("max_clearance_lifetime must be a positive integer")
    low, high = RESTART_INTERVAL_BOUNDS
    interval = config["restart_min_interval_seconds"]
    if type(interval) is not int or not low <= interval <= high:
        raise ValueError(f"restart_min_interval_seconds must be {low}..{high}")
    checks = ReleaseCheckConfig(
        effector_id=config["effector_id"],
        custodian_id=config["custodian_id"],
        decider_id=config["decider_id"],
        custodian_keys=parse_pinned_keys(config["custodian_id"], config["custodian_keys"]),
        decide_keys=parse_pinned_keys(config["decider_id"], config["decide_keys"]),
        skew_seconds=config["skew_seconds"],
        max_clearance_lifetime=config["max_clearance_lifetime"],
    )
    return Admission(
        checks, catalog, enforce=config["enforce"] if enforce is None else enforce, restart_min_interval=interval
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="agent-bailiff-webhook")
    commands = parser.add_subparsers(dest="command", required=True)
    certs = commands.add_parser("certs")
    certs.add_argument("--namespace", required=True)
    certs.add_argument("--output-dir", type=Path, required=True)
    manifests = commands.add_parser("manifests")
    manifests.add_argument("--namespace", required=True)
    manifests.add_argument("--image", required=True)
    manifests.add_argument("--ca", type=Path, required=True)
    manifests.add_argument("--pins", type=Path, required=True)
    manifests.add_argument("--catalog", type=Path, default=DEFAULT_CATALOG)
    manifests.add_argument("--enforce", action="store_true")
    manifests.add_argument(
        "--deployer",
        action="append",
        required=True,
        help="a user allowed to change the webhook's objects (the GitOps applier); repeat for more",
    )
    manifests.add_argument(
        "--phase",
        choices=("all", "prepare", "register", "target"),
        default="all",
        help="stage an Enforce transition: prepare pods, register the policy, or render a full audit target",
    )
    serve = commands.add_parser("serve")
    serve.add_argument("--config", type=Path, required=True)
    serve.add_argument("--catalog", type=Path, default=DEFAULT_CATALOG)
    serve.add_argument("--cert", type=Path, required=True)
    serve.add_argument("--key", type=Path, required=True)
    serve.add_argument("--mode", choices=("audit", "enforce"), required=True)
    serve.add_argument("--host", default="0.0.0.0")
    serve.add_argument("--port", type=int, default=9443)
    audit = commands.add_parser("audit")
    audit.add_argument("--manifest", type=Path, required=True)
    audit.add_argument("--kube-host", required=True)
    audit.add_argument("--kube-port", type=int, default=443)
    audit.add_argument("--kube-ca", type=Path, required=True)
    audit.add_argument("--token-file", type=Path, required=True)
    audit.add_argument("--effector-namespace", required=True)
    audit.add_argument("--effector-account", required=True)
    audit.add_argument("--tenant", action="append", required=True)
    audit.add_argument(
        "--review-workers",
        type=int,
        default=REVIEW_WORKERS,
        help="access reviews sent at once; lower it if the audit fails on repeated 429",
    )
    audit.add_argument(
        "--deadline",
        type=float,
        default=DEADLINE_SECONDS,
        help="seconds the whole audit must finish in, or it fails",
    )
    args = parser.parse_args(argv)
    logging.basicConfig(level=logging.INFO)
    if args.command == "certs":
        issue_serving_certificate(args.output_dir, NAME, args.namespace)
        return 0
    if args.command == "audit":
        if args.review_workers < 1:
            parser.error("--review-workers must be at least 1")
        if not 1 <= args.kube_port <= 65535:
            parser.error("--kube-port must be between 1 and 65535")
        try:
            address = ipaddress.ip_address(args.kube_host)
        except ValueError:
            parser.error("--kube-host must be an IP address: a host name is resolved without a deadline")
        if getattr(address, "scope_id", None) is not None:
            parser.error("--kube-host must not have an IPv6 zone ID: the zone is resolved without a deadline")
        target = getattr(address, "ipv4_mapped", None) or address
        if target.is_unspecified or target.is_multicast or target == ipaddress.IPv4Address("255.255.255.255"):
            parser.error("--kube-host must be a unicast address")
        if not math.isfinite(args.deadline) or args.deadline <= 0:
            parser.error("--deadline must be a positive number of seconds")
        manifest = _pins(args.manifest)
        tenants = parse_tenants(args.tenant)
        users = [f"bailiff:{tenant}:{identity}" for tenant in tenants for identity in ("read", "scale", "restart")]
        with closing(PooledTransport(args.kube_host, args.kube_port, args.kube_ca, args.review_workers)) as transport:
            try:
                audit_check = WebhookAudit(
                    transport,
                    read_token(args.token_file),
                    manifest,
                    args.effector_namespace,
                    args.effector_account,
                    users,
                    sorted({namespace for namespaces in tenants.values() for namespace in namespaces}),
                    review_workers=args.review_workers,
                    deadline=args.deadline,
                )
            except (KubernetesUnavailable, ValueError) as exc:
                parser.error(str(exc))
            try:
                problems = audit_check.check()
            except AuditIncomplete as exc:
                for problem in exc.findings:
                    print(problem)
                print("findings: audit incomplete; this list is partial")
                print(exc, file=sys.stderr)
                return 2
        for problem in problems:
            print(problem)
        return 1 if problems else 0
    catalog = OperationCatalog.load(args.catalog)
    if args.command == "manifests":
        try:
            pins = _pins(args.pins)
            _admission({**pins, "enforce": args.enforce}, catalog)
            generated = generate_manifests(
                namespace=args.namespace,
                image=args.image,
                ca_pem=args.ca.read_bytes(),
                pins=pins,
                catalog=catalog,
                enforce=args.enforce,
                deployers=args.deployer,
                phase=args.phase,
            )
        except ValueError as exc:
            parser.error(str(exc))
        print(json.dumps(generated, indent=2, sort_keys=True))
        return 0
    turn_off_dumping()
    admission = _admission(_pins(args.config), catalog, enforce=args.mode == "enforce")
    with WebhookServer(admission, args.host, args.port, args.cert, args.key) as server:
        server.serve_forever()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
