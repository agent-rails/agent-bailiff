from __future__ import annotations

import asyncio
import logging
import os
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from agent_bailiff.adapters.agentgateway.processors import CustodianProcessor, DecideProcessor, RedactorProcessor
from agent_bailiff.adapters.agentgateway.server import (
    RESPONSE_MAX_CONCURRENT_RPCS,
    ExtMcpProcessor,
    ProcessorServer,
    request_handlers,
    response_server,
)
from agent_bailiff.control.control import Control
from agent_bailiff.control.suspension import Suspension, SuspensionView
from agent_bailiff.custodian.backend import LocalBackend
from agent_bailiff.custodian.bindings import BindingTable
from agent_bailiff.custodian.claims import ClaimsStore
from agent_bailiff.custodian.config import CustodianConfig
from agent_bailiff.custodian.custodian import Custodian
from agent_bailiff.custodian.inflight import tenant_byte_share
from agent_bailiff.custodian.release import ReleaseSigner
from agent_bailiff.custodian.scan_workers import ScanWorkers
from agent_bailiff.custodian.store import CredentialCheck, CredentialStore
from agent_bailiff.decide.config import DeciderConfig
from agent_bailiff.decide.decider import Decider
from agent_bailiff.docket.client import DocketClient
from agent_bailiff.docket.sink import DocketSink
from agent_bailiff.effector.catalog import OperationCatalog
from agent_bailiff.effector.drift import REVIEW_WORKERS, RbacAudit, RbacGate
from agent_bailiff.effector.kubernetes import HttpsTransport, KubernetesClient, PooledTransport
from agent_bailiff.effector.platform import check_catalog
from agent_bailiff.effector.rbac import generate_manifests
from agent_bailiff.effector.release import ReleaseCheck, ReleaseCheckConfig
from agent_bailiff.effector.server import Effector, EffectorConfig, EffectorServer
from agent_bailiff.keys import key_id, load_signing_key
from agent_bailiff.routes import ToolRoutes
from agent_bailiff.service.ledger import open_reader, open_writer
from agent_bailiff.service.settings import (
    ConfigError,
    ControlSettings,
    CustodianSettings,
    DecideSettings,
    DocketClientSettings,
    DocketSettings,
    EffectorSettings,
    GatewaySettings,
    read_config,
)

logger = logging.getLogger(__name__)
sink_euid = os.geteuid


class Closeable(Protocol):
    def close(self) -> None: ...


@dataclass
class RunningDecide:
    decider: Decider
    server: ProcessorServer
    reconcile_seconds: int
    _close: tuple[Closeable, ...]

    def serve(self, stop: threading.Event) -> None:
        while not stop.wait(self.reconcile_seconds):
            reconcile(self.decider, int(time.time()))

    def close(self) -> None:
        self.server.close()
        _close_all(self._close)

    def failure(self) -> str | None:
        return self.server.failure


@dataclass
class RunningCustodian:
    custodian: Custodian
    server: ProcessorServer
    redactor: ProcessorServer
    _close: tuple[Closeable, ...]

    def close(self) -> None:
        self.server.close()
        _close_all(self._close)

    def failure(self) -> str | None:
        return self.server.failure or self.redactor.failure


def load_routes(path: Path) -> ToolRoutes:
    try:
        return ToolRoutes.from_document(read_config(path, "route table"))
    except (TypeError, ValueError) as exc:
        raise ValueError(f"the route table is invalid: {exc}") from None


def docket_client(settings: DocketClientSettings, writer: str, key: Ed25519PrivateKey) -> DocketClient:
    return DocketClient(
        settings.socket,
        writer,
        key_id(writer, key.public_key()),
        key,
        sink_uid=settings.sink_uid,
        state_dir=settings.state_dir,
    )


def processor_server(processor: ExtMcpProcessor, settings: GatewaySettings, stop: threading.Event) -> ProcessorServer:
    return ProcessorServer(
        request_handlers(processor),
        settings.socket,
        settings.private_dir,
        gateway_uid=settings.uid,
        socket_gid=settings.socket_group,
        stop=stop,
    )


def start_decide(settings: DecideSettings, stop: threading.Event) -> RunningDecide:
    key = load_signing_key(settings.key)
    routes = load_routes(settings.routes)
    ledger = open_writer(settings.ledger.path, settings.ledger.group)
    opened: list[Closeable] = [ledger]
    try:
        docket = docket_client(settings.docket, settings.name, key)
        opened.append(docket)
        decider = Decider(
            config=DeciderConfig(
                settings.name,
                key_id(settings.name, key.public_key()),
                settings.custodians,
                settings.max_proof_age,
                settings.bindings,
                settings.name,
                settings.scope_v1_cutoff,
            ),
            ledger=ledger,
            resolver=settings.issuers.resolver,
            trust_policy=settings.issuers.trust_policy,
            policy=settings.policy,
            suspension=Suspension(settings.suspension_dir, settings.ledger.group),
            docket=docket,
            signing_key=key,
            costs=settings.costs,
        )
        server = processor_server(DecideProcessor(decider, routes), settings.gateway, stop)
        server.start()
    except BaseException:
        _close_all(tuple(opened))
        raise
    return RunningDecide(decider, server, settings.reconcile_seconds, tuple(opened))


def start_custodian(settings: CustodianSettings, stop: threading.Event) -> RunningCustodian:
    _check_byte_share(settings)
    key = load_signing_key(settings.key)
    routes = load_routes(settings.routes)
    bindings = BindingTable.load(settings.bindings)
    opened: list[Closeable] = []
    try:
        store = CredentialStore.open(settings.credentials, LocalBackend.load(settings.kek))
        opened.append(store)
        claims = ClaimsStore.open(settings.claims)
        opened.append(claims)
        ledger = open_reader(settings.ledger.path, settings.ledger.writer_uid, settings.ledger.group)
        opened.append(ledger)
        docket = docket_client(settings.docket, settings.name, key)
        opened.append(docket)
        if settings.response_workers == 1:
            logger.warning(
                "response_workers is 1: one large call result holds every other result until its scan ends, "
                "and one tenant can hold all %d response admission places, so tenants are not isolated; "
                "raise response_workers in the custodian config",
                RESPONSE_MAX_CONCURRENT_RPCS,
            )
        scan_workers = ScanWorkers(settings.response_workers)
        scan_workers.start()
        opened.append(scan_workers)
        custodian = Custodian(
            config=CustodianConfig(
                custodian_id=settings.name,
                decider_id=settings.decider,
                decide_keys=settings.decide_keys,
                docket_writer=settings.name,
                max_proof_age=settings.max_proof_age,
                max_clearance_lifetime=settings.max_clearance_lifetime,
                skew_seconds=settings.skew_seconds,
                rate_limit=settings.rate_limit,
                rate_window=settings.rate_window,
                inflight_ttl=settings.inflight_ttl,
                inflight_max=settings.inflight_max,
                inflight_max_bytes=settings.inflight_max_bytes,
                inflight_per_tenant=settings.inflight_per_tenant,
                scope_v1_cutoff=settings.scope_v1_cutoff,
            ),
            bindings=bindings,
            store=store,
            claims=claims,
            ledger=ledger,
            resolver=settings.issuers.resolver,
            trust_policy=settings.issuers.trust_policy,
            docket=docket,
            suspension=SuspensionView(settings.suspension_dir, settings.ledger.writer_uid, settings.ledger.group),
            result_strings=scan_workers,
            release_signer=ReleaseSigner(settings.name, key, key_id(settings.name, key.public_key())),
        )
        redactor = response_server(
            RedactorProcessor(custodian),
            settings.response_socket,
            settings.gateway.private_dir,
            gateway_uid=settings.gateway.uid,
            socket_gid=settings.gateway.socket_group,
            workers=settings.response_workers,
            stop=stop,
        )
        redactor.start()
        opened.append(redactor)
        headers = frozenset(binding.header_name for binding in bindings.credential_bindings)
        server = processor_server(CustodianProcessor(custodian, routes, headers), settings.gateway, stop)
        server.start()
    except BaseException:
        _close_all(tuple(opened))
        raise
    return RunningCustodian(custodian, server, redactor, tuple(opened))


def _byte_share(settings: CustodianSettings) -> int:
    return tenant_byte_share(settings.inflight_max_bytes, settings.inflight_per_tenant, settings.inflight_max)


def _check_byte_share(settings: CustodianSettings) -> None:
    share = _byte_share(settings)
    if share == 0:
        raise ConfigError(
            "the per-tenant in-flight byte share (inflight_max_bytes x inflight_per_tenant // inflight_max) is 0: "
            "every credential release would be refused inflight_full; raise inflight_max_bytes or "
            "inflight_per_tenant in the custodian config"
        )
    if share >= settings.inflight_max_bytes:
        logger.warning(
            "the per-tenant in-flight byte share (%d bytes) is not below inflight_max_bytes (%d): one tenant can "
            "fill every in-flight byte; lower inflight_per_tenant below inflight_max in the custodian config",
            share,
            settings.inflight_max_bytes,
        )


def put_credential(
    settings: CustodianSettings,
    tenant: str,
    credential_id: str,
    target: str,
    secret: bytes,
    *,
    accept_unredactable: bool = False,
    accept_broader: bool = False,
) -> None:
    share = _byte_share(settings)
    if len(secret) > share:
        raise ValueError(
            f"secret is longer than the per-tenant in-flight byte share of {share} bytes "
            "(inflight_max_bytes x inflight_per_tenant // inflight_max), so every release of it would be refused; "
            "raise inflight_max_bytes or inflight_per_tenant in the custodian config"
        )
    store = CredentialStore.open(settings.credentials, LocalBackend.load(settings.kek))
    try:
        store.put(
            tenant,
            credential_id,
            target,
            secret,
            accept_unredactable=accept_unredactable,
            accept_broader=accept_broader,
        )
    finally:
        store.close()


def check_credentials(settings: CustodianSettings) -> CredentialCheck:
    bindings = BindingTable.load(settings.bindings)
    required = {
        (binding.tenant, binding.credential_id, binding.target)
        for binding in bindings.credential_bindings
        if not binding.canary
    }
    store = CredentialStore.open(settings.credentials, LocalBackend.load(settings.kek))
    try:
        return store.check(required, byte_share=_byte_share(settings))
    finally:
        store.close()


async def serve_docket(settings: DocketSettings, stop: asyncio.Event) -> None:
    euid = sink_euid()
    if euid == 0:
        raise ValueError("the docket sink is running as root; run it as its own uid so it cannot write receipts")
    if settings.retention.archiver_uid == euid:
        raise ValueError(
            f"docket.archiver_uid {settings.retention.archiver_uid} is the sink's own uid; "
            "run the archiver as another uid so the sink cannot write the receipts it removes segments by"
        )
    sink = DocketSink(
        settings.docket,
        settings.socket,
        settings.writers,
        settings.allowed_uids,
        grant_writers=settings.grant_writers,
        socket_gid=settings.socket_group,
        reader_gid=settings.reader_group,
        snapshot_every=settings.snapshot_every,
        free_space_floor=settings.free_space_floor,
        segment_bytes=settings.segment_bytes,
        retention=settings.retention,
    )
    await sink.start()
    try:
        await stop.wait()
    finally:
        await sink.close()


@dataclass
class ControlSession:
    control: Control
    _close: tuple[Closeable, ...]

    def close(self) -> None:
        _close_all(self._close)


def open_control(settings: ControlSettings, decide: DecideSettings) -> ControlSession:
    key = load_signing_key(settings.key)
    ledger = open_writer(decide.ledger.path, decide.ledger.group)
    opened: list[Closeable] = [ledger]
    try:
        docket = docket_client(settings.docket, settings.name, key)
        opened.append(docket)
        control = Control(
            component=settings.name,
            writers=settings.writers,
            ledger=ledger,
            suspension=Suspension(decide.suspension_dir, decide.ledger.group),
            docket=docket,
            docket_writer=settings.name,
            resolver=settings.issuers.resolver,
            trust_policy=settings.issuers.trust_policy,
            grant_writers=settings.grant_writers,
        )
    except BaseException:
        _close_all(tuple(opened))
        raise
    return ControlSession(control, tuple(opened))


def reconcile(decider: Decider, now: int) -> None:
    try:
        reconciled = decider.reconcile(now)
    except Exception:
        logger.exception("reconcile failed; it runs again at the next interval")
        return
    if reconciled:
        logger.info("reconciled %d expired clearances to outcome_unknown", len(reconciled))


def _close_all(resources: tuple[Closeable, ...]) -> None:
    for resource in reversed(resources):
        resource.close()


@dataclass
class RunningEffector:
    server: EffectorServer
    rbac: RbacGate
    docket: DocketClient

    def close(self) -> None:
        self.server.close()
        self.rbac.close()
        self.docket.close()


def start_effector(settings: EffectorSettings) -> RunningEffector:
    key = load_signing_key(settings.key)
    catalog = OperationCatalog.load(settings.catalog)
    check_catalog(settings.platform, catalog.operations)
    check = ReleaseCheck(
        ReleaseCheckConfig(
            effector_id=settings.name,
            custodian_id=settings.custodian,
            decider_id=settings.decider,
            custodian_keys=settings.custodian_keys,
            decide_keys=settings.decide_keys,
            skew_seconds=settings.skew_seconds,
            max_clearance_lifetime=settings.max_clearance_lifetime,
        ),
        catalog,
        int(time.time()),
    )
    kubernetes = settings.kubernetes
    transport = HttpsTransport(kubernetes.host, kubernetes.port, kubernetes.ca)
    client = KubernetesClient(transport, kubernetes.token_file)
    manifests = generate_manifests(catalog, settings.rbac, settings.tenants)
    audit = RbacAudit(
        PooledTransport(kubernetes.host, kubernetes.port, kubernetes.ca, REVIEW_WORKERS),
        kubernetes.token_file,
        kubernetes.audit_token_file,
        settings.rbac,
        manifests,
        settings.tenants,
        catalog.operations,
        platform=settings.platform,
    )
    rbac = RbacGate(audit, lambda: int(time.time()))
    try:
        rbac.verify()
    except BaseException:
        rbac.close()
        raise
    suspension = SuspensionView(settings.suspension_dir, settings.ledger.writer_uid, settings.ledger.group)
    docket = docket_client(settings.docket, settings.name, key)
    try:
        effector = Effector(
            EffectorConfig(settings.name, settings.name),
            catalog,
            check,
            client,
            suspension,
            docket,
            rbac,
        )
        server = EffectorServer(effector, settings.port)
    except BaseException:
        docket.close()
        raise
    running = RunningEffector(server, rbac, docket)
    try:
        server.start()
        rbac.start()
    except BaseException:
        running.close()
        raise
    return running
