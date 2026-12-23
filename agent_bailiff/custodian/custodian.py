from __future__ import annotations

import logging
import threading
import time
import uuid
from collections.abc import Callable
from dataclasses import dataclass, field, replace
from typing import Protocol

from agent_warrant.chain import ChainContext, ChainLink, verify_chain
from agent_warrant.ledger import LedgerError, Operation, Reservation
from agent_warrant.resolver import IssuerResolver
from agent_warrant.task_root import TaskRoot
from agent_warrant.trust import IssuerTrustPolicy

from agent_bailiff.custodian.backend import BackendError
from agent_bailiff.custodian.bindings import Binding, BindingTable, CredentialBinding, EffectorBinding
from agent_bailiff.custodian.claims import ClaimsStore, ClaimsUnavailable, EchoedSecretRecord, EchoTrip, StoreKey
from agent_bailiff.custodian.config import CustodianConfig
from agent_bailiff.custodian.echo import (
    MAX_RESULT_BYTES,
    BadTable,
    Oversize,
    UnreadableResult,
    forms_intersect,
    has_echo,
    needles,
    redaction_problem,
    splice,
)
from agent_bailiff.custodian.inflight import CredentialKey, InflightFull, InflightRelease, InflightReleases
from agent_bailiff.custodian.inflight import Reservation as InflightReservation
from agent_bailiff.custodian.ratelimit import TaskRateLimiter
from agent_bailiff.custodian.release import RELEASE_HEADER, ReleaseSigner, ReleaseTooLarge
from agent_bailiff.custodian.scan_workers import ResultUnreadable, ScanWorkerFailed
from agent_bailiff.custodian.store import (
    UNREDACTABLE,
    CredentialStore,
    CredentialStoreBusy,
    CredentialUnavailable,
    OpenedSecret,
    TripSeal,
    TripSealInvalid,
    header_value,
)
from agent_bailiff.decide.clearance import Clearance, decode_clearance, verify_clearance
from agent_bailiff.decide.decider import DocketWriter, SuspensionCheck
from agent_bailiff.decide.identity import ArgsError, ArgsSnapshot, derive_op_id, request_digest, snapshot_args
from agent_bailiff.decide.request import OperationRequest
from agent_bailiff.docket.client import UNACKNOWLEDGED, DocketError
from agent_bailiff.docket.entry import Entry, Record
from agent_bailiff.reported_count import ReportedCount
from agent_bailiff.scope_pattern import scope_refusal
from agent_bailiff.signing import Refused as SigningRefused
from agent_bailiff.signing import token_hash

HOP = "custodian"
TIER = "gateway-bound"
EFFECTOR_TIER = "effector"
CLEARANCE_REFUSALS = {
    "wrong_issuer": "clearance_wrong_issuer",
    "wrong_audience": "clearance_wrong_audience",
    "expired": "clearance_expired",
    "not_yet_valid": "clearance_not_yet_valid",
}
ONCE_REFUSALS = frozenset(
    {"already_issued", "task_denied", "chain_refused", "echo_breaker_open", "echoed_secret_retired"}
)
RESPONSE_REASONS = frozenset(
    {
        "response_unmatched",
        "response_unreadable",
        "response_oversize",
        "response_clearance_missing",
        "response_internal_error",
    }
)
MAX_RECORDED_REFUSALS = 65536
UNMATCHED_RECORD_LIMIT = 4
UNMATCHED_LOG_INTERVAL_NS = 10_000_000_000
TRIP_LOG_IDS = 10
MAX_HOLDS_PER_TENANT = 256
MAX_ECHOED_SECRETS_PER_TENANT = 1024
REFUSAL_ENTRY = "docket entry for custodian refusal (tenant %r, task %r, op %r, reason %s)"

logger = logging.getLogger(__name__)


class ReservationReader(Protocol):
    def reservation_readonly(self, tenant_id: str, task_id: str, op_id: str) -> Reservation | None: ...

    def is_revoked(self, context: ChainContext) -> bool: ...


@dataclass(frozen=True)
class Released:
    header_name: str
    header_value: str = field(repr=False)
    tier: str = TIER
    op_id: str = ""
    entry_id: str = ""

    @property
    def ok(self) -> bool:
        return True


@dataclass(frozen=True)
class Refused:
    reason: str

    @property
    def ok(self) -> bool:
        return False


ReleaseResult = Released | Refused


@dataclass
class _Hold:
    credential: CredentialKey
    alert_id: str
    tripped_at: int
    echoes: int = 1


@dataclass
class _Tripped:
    sample: list[StoreKey] = field(default_factory=list)
    count: int = 0

    def add(self, keys: tuple[StoreKey, ...]) -> None:
        self.sample.extend(keys[: TRIP_LOG_IDS - len(self.sample)])
        self.count += len(keys)


@dataclass
class _BurnedSecrets:
    lock: threading.Lock = field(default_factory=threading.Lock)
    last_id: int = 0
    opened: list[tuple[int, OpenedSecret]] = field(default_factory=list)


@dataclass(frozen=True)
class ResponseChecked:
    result: bytes | None


@dataclass(frozen=True)
class ResponseRefused:
    reason: str


ResponseResult = ResponseChecked | ResponseRefused
ResponseClaim = InflightRelease | ResponseRefused


@dataclass(frozen=True)
class _Verified:
    clearance: Clearance
    root: TaskRoot
    links: tuple[ChainLink, ...]
    agent_key: str
    leaf_binding: str
    snapshot: ArgsSnapshot
    token: str


class _Refusal(Exception):
    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


class _ChainRefused(_Refusal):
    def __init__(self, clearance: Clearance, token: str, library_reason: str) -> None:
        super().__init__("chain_invalid")
        self.clearance = clearance
        self.token = token
        self.library_reason = library_reason


class _EchoedSecretsFull(Exception):
    pass


class _UnacknowledgedRelease(_Refusal):
    def __init__(self) -> None:
        super().__init__("docket_unavailable")


class ResultStrings(Protocol):
    def scan(self, result: bytes, wanted: Callable[[bytes], bool]) -> tuple[bytes, bytes | None]: ...


class Custodian:
    def __init__(
        self,
        config: CustodianConfig,
        bindings: BindingTable,
        store: CredentialStore,
        claims: ClaimsStore,
        ledger: ReservationReader,
        resolver: IssuerResolver,
        trust_policy: IssuerTrustPolicy,
        docket: DocketWriter,
        suspension: SuspensionCheck,
        result_strings: ResultStrings,
        release_signer: ReleaseSigner | None = None,
        monotonic_ns: Callable[[], int] = time.monotonic_ns,
    ) -> None:
        self._config = config
        self._bindings = bindings
        self._store = store
        self._claims = claims
        self._ledger = ledger
        self._resolver = resolver
        self._trust_policy = trust_policy
        self._docket = docket
        self._suspension = suspension
        self._result_strings = result_strings
        self._release_signer = release_signer
        self._monotonic_ns = monotonic_ns
        self._limiter = TaskRateLimiter(config.rate_limit, config.rate_window)
        self._inflight = InflightReleases(
            max_entries=config.inflight_max,
            max_bytes=config.inflight_max_bytes,
            per_tenant=config.inflight_per_tenant,
            ttl_ns=config.inflight_ttl * 1_000_000_000,
            monotonic_ns=monotonic_ns,
        )
        self._admit_lock = threading.Lock()
        self._recorded_refusals: dict[tuple[str, str, str, str], None] = {}
        self._refusals_lock = threading.Lock()
        self._unmatched_gate = threading.BoundedSemaphore(UNMATCHED_RECORD_LIMIT)
        self._unmatched_skipped = ReportedCount(monotonic_ns, UNMATCHED_LOG_INTERVAL_NS)
        self._echo_scanned: dict[tuple[str, str, str, bytes], None] = {}
        self._echo_lock = threading.Lock()
        self._breaker_locks: dict[StoreKey, threading.Lock] = {}
        self._resets_recorded: dict[StoreKey, frozenset[bytes]] = {}
        self._holds: dict[str, dict[str, _Hold]] = {}
        self._blocked: set[str] = set()
        self._holds_lock = threading.Lock()
        self._tenant_locks: dict[str, threading.Lock] = {}
        self._tenant_locks_lock = threading.Lock()
        self._secrets_checked: dict[StoreKey, tuple[bytes, int, bool]] = {}
        self._secrets_checked_lock = threading.Lock()
        self._burned: dict[str, _BurnedSecrets] = {}
        logger.info("custodian %s effective scope_v1_cutoff=%d", config.custodian_id, config.scope_v1_cutoff)

    def release(self, clearance_token: object, request: object, now: int) -> ReleaseResult:
        started = self._monotonic_ns()
        try:
            return self._release(clearance_token, request, now, started)
        except _Refusal as refusal:
            return Refused(refusal.reason)
        except Exception:
            logger.exception("custodian release failed with an internal error")
            return Refused("internal_error")

    def claim_response(self, clearance_token: object, result_size: int, now: int) -> ResponseClaim:
        try:
            return self._claim_response(clearance_token, result_size, now)
        except Exception:
            logger.exception("custodian response claim failed with an internal error")
            return ResponseRefused("response_internal_error")

    def scan_response(self, release: InflightRelease, result: bytes, now: int) -> ResponseResult:
        try:
            return self._scan_response(release, result, now)
        except Exception:
            logger.exception("custodian response check failed with an internal error")
            return ResponseRefused("response_internal_error")

    def _claim_response(self, clearance_token: object, result_size: int, now: int) -> ResponseClaim:
        if isinstance(now, bool) or not isinstance(now, int) or now < 0:
            raise ValueError("now must be a non-negative integer")
        if isinstance(result_size, bool) or not isinstance(result_size, int) or result_size < 0:
            raise ValueError("result_size must be a non-negative integer")
        if not isinstance(clearance_token, str) or not clearance_token:
            return ResponseRefused("response_clearance_missing")
        release = self._inflight.take(token_hash(clearance_token)) if clearance_token.isascii() else None
        if release is None:
            self._note_unmatched(clearance_token, now)
            return ResponseRefused("response_unmatched")
        if result_size > MAX_RESULT_BYTES:
            logger.warning("call result for op %s is over the input size cap", release.entry.op_id)
            return self._refuse_response(release, "response_oversize", now)
        return release

    def _scan_response(self, release: InflightRelease, result: bytes, now: int) -> ResponseResult:
        if isinstance(now, bool) or not isinstance(now, int) or now < 0:
            raise ValueError("now must be a non-negative integer")
        op_id = release.entry.op_id
        if len(result) > MAX_RESULT_BYTES:
            logger.warning("call result for op %s is over the input size cap", op_id)
            return self._refuse_response(release, "response_oversize", now)
        echoes = needles(release.header_value)
        try:
            strings, located = self._result_strings.scan(result, lambda found: has_echo(found, echoes))
        except ResultUnreadable:
            logger.warning("call result for op %s is not a readable JSON object", op_id)
            return self._refuse_response(release, "response_unreadable", now)
        except ScanWorkerFailed as failure:
            logger.error("call result for op %s was not scanned: %s", op_id, failure)
            return self._refuse_response(release, "response_internal_error", now)
        if located is None:
            return ResponseChecked(None)
        try:
            redaction = splice(result, strings, located, echoes)
        except UnreadableResult:
            logger.warning("call result for op %s is not a readable JSON object", op_id)
            return self._refuse_response(release, "response_unreadable", now)
        except Oversize:
            logger.warning("redacted call result for op %s is over the size cap", op_id)
            return self._refuse_response(release, "response_oversize", now)
        except BadTable as error:
            logger.error("call result for op %s has a bad locate table: %s", op_id, error)
            return self._refuse_response(release, "response_internal_error", now)
        except Exception:
            logger.exception("custodian response check for op %s failed with an internal error", op_id)
            return self._refuse_response(release, "response_internal_error", now)
        if redaction is None:
            return ResponseChecked(None)
        logger.error(
            "redacted %d echoes of the released credential from the call result for op %s", redaction.hits, op_id
        )
        self._trip_echo_breaker(release, uuid.uuid4().hex, now)
        return ResponseChecked(redaction.result)

    def _refuse_response(self, release: InflightRelease, reason: str, now: int) -> ResponseRefused:
        entry = release.entry
        refusal = replace(
            entry,
            entry_id=uuid.uuid4().hex,
            decision="refuse",
            reason=reason,
            parent_entry=release.release_entry_id,
            at=now,
        )
        self._append_refusal((release.tenant, entry.handles["task"], str(entry.op_id), reason), refusal)
        return ResponseRefused(reason)

    def _note_unmatched(self, clearance_token: str, now: int) -> None:
        if not self._unmatched_gate.acquire(blocking=False):
            due = self._unmatched_skipped.add()
            if due is not None:
                logger.warning(
                    "did not record %d unmatched call results (%d since start): %d records were already being "
                    "written; their clearances were not verified",
                    *due,
                    UNMATCHED_RECORD_LIMIT,
                )
            return
        try:
            self._record_unmatched(clearance_token, now)
        finally:
            self._unmatched_gate.release()

    def _record_unmatched(self, clearance_token: str, now: int) -> None:
        clearance = self._signed_clearance(clearance_token)
        if clearance is None:
            logger.warning("no in-flight release matches a call result whose clearance does not verify")
            return
        logger.warning("no in-flight release matches the call result for op %s", clearance.op_id)
        reason = "response_unmatched"
        key = (clearance.tenant, clearance.task, clearance.op_id, reason)
        if not self._mark_refusal(key):
            return
        entry = _clearance_entry(clearance, clearance_token, self._config.custodian_id, now)
        self._append_refusal(key, replace(entry, entry_id=uuid.uuid4().hex, reason=reason))

    def _signed_clearance(self, clearance_token: str) -> Clearance | None:
        config = self._config
        clearance = decode_clearance(clearance_token, config.decide_keys, max_lifetime=config.max_clearance_lifetime)
        if isinstance(clearance, SigningRefused):
            return None
        if (clearance.iss, clearance.aud) != (config.decider_id, config.custodian_id):
            return None
        return clearance

    def _trip_echo_breaker(self, release: InflightRelease, alert_id: str, now: int) -> None:
        credential = release.credential
        if credential is None:
            self._alert_echo(release, alert_id, now)
            return
        held = self._take_hold(credential, release.header_value, alert_id, now)
        tripped = _Tripped()
        committed, secret = self._trip_own_echo(credential, release.header_value, alert_id, now, release, tripped)
        if not (committed or held):
            self._block_tenant(credential.tenant)
        if committed:
            self._trip_same_secret_rows(release, credential, alert_id, now, secret, tripped)
        self._alert_echo(release, alert_id, now)
        self._alert_echo_trips(release, tripped, alert_id, now)

    def _trip_own_echo(
        self,
        credential: CredentialKey,
        released: str,
        alert_id: str,
        now: int,
        release: InflightRelease,
        tripped: _Tripped,
    ) -> tuple[bool, EchoedSecretRecord | None]:
        op_id = release.entry.op_id
        committed = False
        try:
            with self._tenant_lock(credential.tenant):
                keys, secret = self._commit_echo(credential, released, alert_id, now)
            committed = True
            tripped.add(keys)
            return True, secret
        except ClaimsUnavailable:
            logger.error(
                "echo trip for op %s held pending; credential releases are refused until the claims database is "
                "written",
                op_id,
            )
        except Exception:
            logger.exception(
                "echo trip for credential %r for target %r of tenant %r after op %s was not written; releases of its "
                "secret in the tenant are refused until it is",
                credential.credential_id,
                credential.target,
                credential.tenant,
                op_id,
            )
        finally:
            self._finish_hold(credential.tenant, released, committed)
        tripped.add((credential.store_key,))
        return False, None

    def _commit_echo(
        self, credential: CredentialKey, value: str, alert_id: str, now: int
    ) -> tuple[tuple[StoreKey, ...], EchoedSecretRecord | None]:
        secret = self._new_echoed_secret(credential.tenant, value, alert_id, now)
        trips = self._own_echo_trip(credential, value, alert_id, now)
        if not trips and secret is None:
            return (), None
        flags = self._claims.trip_echoes(trips, secret)
        return tuple(trip.store_key for trip, flag in zip(trips, flags, strict=True) if flag), secret

    def _take_hold(self, credential: CredentialKey, value: str, alert_id: str, now: int) -> bool:
        with self._holds_lock:
            held = self._holds.setdefault(credential.tenant, {})
            hold = held.get(value)
            if hold is not None:
                hold.echoes += 1
                return True
            if len(held) >= MAX_HOLDS_PER_TENANT:
                return False
            held[value] = _Hold(credential, alert_id, now)
            return True

    def _block_tenant(self, tenant: str) -> None:
        with self._holds_lock:
            if tenant in self._blocked:
                return
            self._blocked.add(tenant)
        logger.error(
            "tenant %r has %d unsealed echoes held; an echo past them was not held or written, so the tenant's "
            "credential releases are refused until its held echoes are written",
            tenant,
            MAX_HOLDS_PER_TENANT,
        )

    def _unblock_settled_tenant(self, tenant: str) -> None:
        with self._holds_lock:
            if tenant not in self._blocked or tenant in self._holds:
                return
            self._blocked.discard(tenant)
        logger.warning(
            "tenant %r has no unsealed echoes held; its credential releases resume, and the echo that was not held "
            "or written is not refused",
            tenant,
        )

    def _finish_hold(self, tenant: str, value: str, committed: bool) -> None:
        with self._holds_lock:
            held = self._holds.get(tenant)
            hold = None if held is None else held.get(value)
            if held is None or hold is None:
                return
            if committed:
                del held[value]
            else:
                hold.echoes = max(0, hold.echoes - 1)
            if not held:
                del self._holds[tenant]

    def _settle_holds(self, tenant: str) -> None:
        with self._holds_lock:
            idle = tuple((value, hold) for value, hold in self._holds.get(tenant, {}).items() if not hold.echoes)
        if not idle:
            return
        lock = self._tenant_lock(tenant)
        if not lock.acquire(blocking=False):
            return
        try:
            for value, hold in idle:
                self._settle_hold(value, hold)
        finally:
            lock.release()

    def _settle_hold(self, value: str, hold: _Hold) -> None:
        try:
            self._commit_echo(hold.credential, value, hold.alert_id, hold.tripped_at)
        except Exception:
            logger.error(
                "echo of tenant %r credential %r target %r is still not sealed; releases of its secret stay refused",
                *hold.credential.store_key,
                exc_info=True,
            )
            return
        self._finish_hold(hold.credential.tenant, value, True)

    def _refuse_held(self, tenant: str, value: str) -> None:
        with self._holds_lock:
            if tenant in self._blocked:
                raise _Refusal("claims_unavailable")
            held = tuple(self._holds.get(tenant, ()))
        if any(forms_intersect(value, secret) for secret in held):
            raise _Refusal("echo_breaker_open")

    def _new_echoed_secret(self, tenant: str, value: str, alert_id: str, now: int) -> EchoedSecretRecord | None:
        burned = self._burned_secrets(tenant)
        if any(opened.covers(value) for _, opened in burned):
            return None
        if len(burned) >= MAX_ECHOED_SECRETS_PER_TENANT:
            logger.error(
                "tenant %r has %d echoed-secret records; a new echoed secret was not recorded, so it stays held and "
                "its releases are refused",
                tenant,
                len(burned),
            )
            raise _EchoedSecretsFull(tenant)
        return EchoedSecretRecord(tenant, self._store.seal_secret(tenant, value), now, alert_id)

    def _burned_secrets(self, tenant: str) -> tuple[tuple[int, OpenedSecret], ...]:
        with self._tenant_locks_lock:
            burned = self._burned.setdefault(tenant, _BurnedSecrets())
        with burned.lock:
            for record in self._claims.echoed_secrets(tenant, burned.last_id):
                try:
                    opened = self._store.open_secret(tenant, record.seal)
                except (BackendError, TripSealInvalid):
                    logger.error(
                        "echoed-secret record %d of tenant %r cannot be verified; the tenant's releases are refused",
                        record.id,
                        tenant,
                        exc_info=True,
                    )
                    raise
                burned.opened.append((record.id, opened))
                burned.last_id = record.id
            return tuple(burned.opened)

    def _tenant_lock(self, tenant: str) -> threading.Lock:
        with self._tenant_locks_lock:
            return self._tenant_locks.setdefault(tenant, threading.Lock())

    def _breaker_lock(self, key: StoreKey) -> threading.Lock:
        with self._tenant_locks_lock:
            return self._breaker_locks.setdefault(key, threading.Lock())

    def _write_echo_trips(
        self, trips: tuple[EchoTrip, ...], secret: EchoedSecretRecord | None, op_id: str | None
    ) -> tuple[StoreKey, ...]:
        if not trips and secret is None:
            return ()
        try:
            flags = self._claims.trip_echoes(trips, secret)
        except ClaimsUnavailable:
            logger.error(
                "echo trip for op %s held pending; credential releases are refused until the claims database is "
                "written",
                op_id,
            )
            return tuple(trip.store_key for trip in trips)
        return tuple(trip.store_key for trip, flag in zip(trips, flags, strict=True) if flag)

    def _own_echo_trip(self, credential: CredentialKey, released: str, alert_id: str, now: int) -> tuple[EchoTrip, ...]:
        tenant, credential_id, target = credential.store_key
        try:
            current = self._store.current(tenant, credential_id, target)
        except CredentialUnavailable:
            logger.warning(
                "stored credential %r for target %r of tenant %r could not be read after an echo; tripping the "
                "released secret",
                credential_id,
                target,
                tenant,
            )
            current = (credential.generation, released)
        if current is None:
            logger.warning(
                "echoed credential %r for target %r of tenant %r is no longer stored; it was not tripped",
                credential_id,
                target,
                tenant,
            )
            return ()
        generation, value = current
        if generation != credential.generation and not forms_intersect(value, released):
            logger.warning(
                "echo of a rotated credential %r for target %r of tenant %r; the stored secret differs, so it was "
                "not tripped",
                credential_id,
                target,
                tenant,
            )
            return ()
        seal = self._store.seal_trip(tenant, credential_id, target, value)
        return (EchoTrip(tenant, credential_id, target, generation, seal, now, alert_id),)

    def _trip_same_secret_rows(
        self,
        release: InflightRelease,
        credential: CredentialKey,
        alert_id: str,
        now: int,
        secret: EchoedSecretRecord | None,
        tripped: _Tripped,
    ) -> None:
        guard = (*credential.store_key, credential.generation)
        if not self._mark_echo_scanned(guard):
            return
        after: tuple[str, str] | None = None
        try:
            while True:
                found, after = self._store.same_secret_trips(
                    credential.tenant, release.header_value, credential.store_key, after
                )
                trips = self._unchanged_echo_trips(credential.tenant, found, alert_id, now)
                if trips:
                    tripped.add(self._write_echo_trips(trips, secret, release.entry.op_id))
                if after is None:
                    return
        except (CredentialUnavailable, BackendError):
            logger.error(
                "same-secret rows of tenant %r were not checked after the echo of credential %r for target %r; a "
                "later echo checks them",
                credential.tenant,
                credential.credential_id,
                credential.target,
                exc_info=True,
            )
        except Exception:
            logger.exception("same-secret trips for op %s failed with an internal error", release.entry.op_id)
        self._forget_echo_scanned(guard)

    def _unchanged_echo_trips(
        self, tenant: str, found: tuple[tuple[StoreKey, bytes, TripSeal], ...], alert_id: str, now: int
    ) -> tuple[EchoTrip, ...]:
        if not found:
            return ()
        try:
            generations = self._store.generations(key for key, _, _ in found)
        except CredentialUnavailable:
            logger.warning("same-secret rows of tenant %r were not read again before they were tripped", tenant)
            generations = {key: generation for key, generation, _ in found}
        trips = []
        for key, generation, seal in found:
            if generations.get(key) != generation:
                logger.warning(
                    "credential %r for target %r of tenant %r changed after it was found holding the echoed secret; "
                    "it was not tripped",
                    key[1],
                    key[2],
                    key[0],
                )
                continue
            trips.append(EchoTrip(*key, generation, seal, now, alert_id))
        return tuple(trips)

    def _mark_echo_scanned(self, guard: tuple[str, str, str, bytes]) -> bool:
        with self._echo_lock:
            if guard in self._echo_scanned:
                return False
            if len(self._echo_scanned) >= self._config.inflight_max:
                del self._echo_scanned[next(iter(self._echo_scanned))]
            self._echo_scanned[guard] = None
            return True

    def _forget_echo_scanned(self, guard: tuple[str, str, str, bytes]) -> None:
        with self._echo_lock:
            self._echo_scanned.pop(guard, None)

    def _alert_echo_trips(self, release: InflightRelease, tripped: _Tripped, alert_id: str, now: int) -> None:
        if not tripped.count:
            return
        listed = ", ".join(f"credential {key[1]!r} for target {key[2]!r}" for key in tripped.sample)
        unlisted = tripped.count - len(tripped.sample)
        logger.error(
            "echo breaker of tenant %r tripped after an echo in op %s for %s%s",
            tripped.sample[0][0],
            release.entry.op_id,
            listed,
            f" and {unlisted} more" if unlisted > 0 else "",
        )
        alert = replace(
            release.entry,
            entry_id=uuid.uuid4().hex,
            decision="alert",
            reason="echo_breaker_tripped",
            parent_entry=alert_id,
            at=now,
        )
        try:
            self._docket.append(alert)
        except Exception:
            logger.exception("echo breaker trip alert entry for op %s was not acknowledged", release.entry.op_id)

    def _alert_echo(self, release: InflightRelease, alert_id: str, now: int) -> None:
        alert = replace(
            release.entry,
            entry_id=alert_id,
            decision="alert",
            reason="credential_echo",
            parent_entry=release.release_entry_id,
            at=now,
        )
        try:
            self._docket.append(alert)
        except Exception:
            logger.exception("credential echo alert entry for op %s was not acknowledged", release.entry.op_id)

    def _release(self, clearance_token: object, request: object, now: int, started: int) -> Released:
        if isinstance(now, bool) or not isinstance(now, int) or now < 0:
            raise ValueError("now must be a non-negative integer")
        try:
            verified = self._verify(clearance_token, request, now)
        except _ChainRefused as refusal:
            logger.warning("custodian refused the chain of a verified clearance: %s", refusal.library_reason)
            self._record_chain_refusal(refusal, now, started)
            raise
        except _Refusal as refusal:
            logger.warning("custodian refused an unverified request: %s", refusal.reason)
            raise
        entry = self._entry(verified, now)
        try:
            return self._release_verified(verified, entry, now, started)
        except _UnacknowledgedRelease:
            raise
        except _Refusal as refusal:
            self._record_refusal(verified.clearance, entry, refusal.reason, started)
            raise
        except Exception:
            logger.exception("custodian release failed with an internal error")
            self._record_refusal(verified.clearance, entry, "internal_error", started)
            raise _Refusal("internal_error") from None

    def _release_verified(self, verified: _Verified, entry: Entry, now: int, started: int) -> Released:
        clearance = verified.clearance
        _check_scope(verified)
        binding = self._binding(verified)
        self._check_reservation(verified, now)
        if isinstance(binding, EffectorBinding):
            return self._release_to_effector(verified, binding, entry, now, started)
        if binding.canary:
            self._trip_canary(clearance.tenant, clearance.task, entry, now)
            raise _Refusal("canary")
        self._precheck(clearance, now)
        header_value, exceptions, generation = self._decrypt(binding)
        self._check_echo_breaker(binding, header_value, generation, entry)
        if self._suspension.suspended is not False:
            raise _Refusal("suspended")
        _warn_unredactable(header_value)
        reservation = self._reserve(verified, header_value)
        try:
            self._admit(clearance, now)
            release_entry = replace(
                entry,
                entry_id=uuid.uuid4().hex,
                decision="release",
                reason="ok",
                performed=True,
                credential_tier=TIER,
                credential_exceptions=exceptions,
                latency_ms=self._elapsed_ms(started),
            )
            self._record(release_entry)
        except BaseException:
            self._inflight.discard(reservation)
            raise
        credential = CredentialKey(binding.tenant, binding.credential_id, binding.target, generation)
        self._inflight.commit(reservation, release_entry.entry_id, entry, credential)
        return Released(binding.header_name, header_value, TIER, clearance.op_id, release_entry.entry_id)

    def _verify(self, clearance_token: object, request: object, now: int) -> _Verified:
        if clearance_token is None or clearance_token == "":
            raise _Refusal("clearance_missing")
        if not isinstance(clearance_token, str):
            raise _Refusal("clearance_invalid")
        config = self._config
        clearance = verify_clearance(
            clearance_token,
            config.decide_keys,
            now=now,
            expected_aud=config.custodian_id,
            expected_iss=config.decider_id,
            skew_seconds=config.skew_seconds,
            max_lifetime=config.max_clearance_lifetime,
        )
        if isinstance(clearance, SigningRefused):
            raise _Refusal(CLEARANCE_REFUSALS.get(clearance.reason, "clearance_invalid"))
        if not isinstance(request, OperationRequest):
            raise _Refusal("malformed_request")
        try:
            snapshot = snapshot_args(request.args)
        except ArgsError:
            raise _Refusal("malformed_request") from None
        if request.refusal() is not None:
            raise _Refusal("malformed_request")
        digest = request_digest(request.tool, request.resource, snapshot.thaw(), request.nonce)
        _match_clearance(clearance, request, digest, snapshot)
        chain = verify_chain(
            request.task_root,
            list(request.links),
            request.leaf_proof,
            self._resolver,
            self._trust_policy,
            self._ledger,
            now,
            expected_audience=config.decider_id,
            expected_request_digest=digest,
            max_proof_age_seconds=config.max_proof_age,
            scope_v1_cutoff=config.scope_v1_cutoff,
        )
        if not chain.valid or chain.root is None or chain.leaf_subject is None:
            raise _ChainRefused(clearance, clearance_token, chain.reason)
        root = chain.root
        leaf_binding = chain.links[-1].binding() if chain.links else root.binding()
        return _Verified(clearance, root, chain.links, chain.leaf_subject, leaf_binding, snapshot, clearance_token)

    def _release_to_effector(
        self, verified: _Verified, binding: EffectorBinding, entry: Entry, now: int, started: int
    ) -> Released:
        clearance = verified.clearance
        if self._release_signer is None:
            raise _Refusal("release_unavailable")
        self._precheck(clearance, now)
        if self._suspension.suspended is not False:
            raise _Refusal("suspended")
        release_entry = replace(
            entry,
            entry_id=uuid.uuid4().hex,
            decision="release",
            reason="ok",
            performed=True,
            credential_tier=EFFECTOR_TIER,
            latency_ms=self._elapsed_ms(started),
        )
        try:
            token = self._release_signer.sign(
                clearance, verified.token, binding.credential_id, binding.catalog, release_entry.entry_id, now
            )
        except ReleaseTooLarge:
            raise _Refusal("release_too_large") from None
        reservation = self._reserve(verified, token)
        try:
            self._admit(clearance, now)
            self._record(release_entry)
        except BaseException:
            self._inflight.discard(reservation)
            raise
        self._inflight.commit(reservation, release_entry.entry_id, entry, None)
        return Released(RELEASE_HEADER, token, EFFECTOR_TIER, clearance.op_id, release_entry.entry_id)

    def _binding(self, verified: _Verified) -> Binding:
        clearance = verified.clearance
        binding = self._bindings.resolve(clearance.tenant, clearance.tool, clearance.resource)
        if binding is None:
            raise _Refusal("no_binding")
        if (binding.credential_id, binding.target) != (clearance.credential_id, clearance.target):
            raise _Refusal("binding_mismatch")
        return binding

    def _check_reservation(self, verified: _Verified, now: int) -> None:
        clearance = verified.clearance
        operation = Operation(
            op_id=clearance.op_id,
            tenant_id=clearance.tenant,
            task_id=clearance.task,
            leaf_binding=verified.leaf_binding,
            tool=clearance.tool,
            resource=clearance.resource,
            args_digest=verified.snapshot.digest,
            cost=clearance.cost,
            verdict_allowed=True,
            expires_at=clearance.exp,
        )
        try:
            reservation = self._ledger.reservation_readonly(clearance.tenant, clearance.task, clearance.op_id)
        except LedgerError as err:
            logger.warning("reservation for op %s could not be read: %r", clearance.op_id, str(err))
            raise _Refusal("ledger_unavailable") from None
        if reservation is None:
            raise _Refusal("reservation_missing")
        if reservation.state != "issued":
            raise _Refusal("reservation_not_issued")
        if reservation.digest != operation.digest():
            raise _Refusal("reservation_mismatch")
        if now >= reservation.expires_at:
            raise _Refusal("reservation_expired")

    def _entry(self, verified: _Verified, now: int) -> Entry:
        clearance = verified.clearance
        root = verified.root
        link_bindings = tuple(link.binding() for link in verified.links)
        handles = {
            "agent_key": verified.agent_key,
            "task": root.task_id,
            "tenant": root.tenant_id,
            "root": root.binding(),
        }
        if link_bindings:
            handles["link"] = link_bindings[-1]
        return Entry(
            entry_id=HOP,
            trace_id=clearance.trace_id,
            hop=HOP,
            component=self._config.custodian_id,
            decision="refuse",
            at=now,
            op_id=clearance.op_id,
            parent_entry=clearance.entry_id,
            principal=root.principal,
            tenant=root.tenant_id,
            task_root=root.binding(),
            links=link_bindings,
            agent_key=verified.agent_key,
            tool=clearance.tool,
            resource=clearance.resource,
            args_digest=clearance.args_digest,
            cost=clearance.cost,
            clearance_digest=token_hash(verified.token),
            handles=handles,
        )

    def _trip_canary(self, tenant: str, task: str, entry: Entry, now: int) -> None:
        try:
            self._claims.deny(tenant, task, now)
        except ClaimsUnavailable:
            logger.error("canary deny for a task is held in memory only; it was not written to the claims database")
        try:
            self._docket.append(replace(entry, entry_id=uuid.uuid4().hex, decision="alert", reason="canary"))
        except Exception:
            logger.exception("canary alert entry was not acknowledged")

    def _precheck(self, clearance: Clearance, now: int) -> None:
        try:
            if self._claims.is_denied(clearance.tenant, clearance.task):
                raise _Refusal("task_denied")
            if self._claims.is_claimed(clearance.op_id):
                raise _Refusal("already_issued")
        except ClaimsUnavailable:
            raise _Refusal("claims_unavailable") from None
        if self._limiter.exhausted(clearance.tenant, clearance.task, now):
            raise _Refusal("rate_limited")

    def _reserve(self, verified: _Verified, header_value: str) -> InflightReservation:
        try:
            return self._inflight.reserve(token_hash(verified.token), verified.clearance.tenant, header_value)
        except InflightFull:
            raise _Refusal("inflight_full") from None
        except ValueError:
            raise _Refusal("already_issued") from None

    def _admit(self, clearance: Clearance, now: int) -> None:
        with self._admit_lock:
            if self._limiter.exhausted(clearance.tenant, clearance.task, now):
                raise _Refusal("rate_limited")
            try:
                result = self._claims.claim(clearance.op_id, clearance.tenant, clearance.task, now)
            except ClaimsUnavailable:
                raise _Refusal("claims_unavailable") from None
            if result != "claimed":
                raise _Refusal(result)
            self._limiter.record(clearance.tenant, clearance.task, now)

    def _decrypt(self, binding: CredentialBinding) -> tuple[str, tuple[str, ...], bytes]:
        try:
            stored = self._store.get(binding.tenant, binding.credential_id, binding.target)
        except CredentialStoreBusy:
            raise _Refusal("store_busy") from None
        except CredentialUnavailable:
            raise _Refusal("credential_unavailable") from None
        value = header_value(stored.secret)
        if value is None:
            raise _Refusal("credential_unavailable")
        problem = redaction_problem(value)
        if problem is not None and UNREDACTABLE not in stored.exceptions:
            logger.warning(
                "stored credential %r for target %r cannot be redacted from results and has no accepted exception: %s",
                binding.credential_id,
                binding.target,
                problem,
            )
            raise _Refusal("credential_unredactable")
        return value, tuple(sorted(stored.exceptions)), stored.generation

    def _check_echo_breaker(self, binding: CredentialBinding, value: str, generation: bytes, entry: Entry) -> None:
        key = (binding.tenant, binding.credential_id, binding.target)
        try:
            self._claims.flush_pending()
            self._settle_holds(binding.tenant)
            self._unblock_settled_tenant(binding.tenant)
            self._refuse_held(binding.tenant, value)
            if not self._claims.echo_trips_of(*key):
                self._check_echoed_secrets(key, value, generation)
                return
            with self._breaker_lock(key):
                trips = self._claims.echo_trips_of(*key)
                if trips:
                    self._refuse_an_open_breaker(key, value, generation, trips)
                self._check_echoed_secrets(key, value, generation)
                if trips:
                    self._reset_echo_breaker(key, entry, trips)
        except ClaimsUnavailable:
            raise _Refusal("claims_unavailable") from None

    def _check_echoed_secrets(self, key: StoreKey, value: str, generation: bytes) -> None:
        tenant = key[0]
        with self._secrets_checked_lock:
            checked = self._secrets_checked.get(key)
        after = 0
        if checked is not None and checked[0] == generation:
            if checked[2]:
                raise _Refusal("echoed_secret_retired")
            after = checked[1]
        try:
            burned = self._burned_secrets(tenant)
        except (BackendError, TripSealInvalid):
            raise _Refusal("echo_breaker_open") from None
        for record_id, opened in burned:
            if record_id > after and opened.matches(value):
                self._mark_secrets_checked(key, (generation, record_id, True))
                logger.error(
                    "tenant %r credential %r target %r holds a secret an upstream echoed; rotate it at the provider "
                    "and store a new secret",
                    *key,
                )
                raise _Refusal("echoed_secret_retired")
        self._mark_secrets_checked(key, (generation, burned[-1][0] if burned else after, False))

    def _mark_secrets_checked(self, key: StoreKey, checked: tuple[bytes, int, bool]) -> None:
        with self._secrets_checked_lock:
            self._secrets_checked[key] = checked

    def _refuse_an_open_breaker(
        self, key: StoreKey, value: str, generation: bytes, trips: tuple[EchoTrip, ...]
    ) -> None:
        if any(trip.generation == generation for trip in trips):
            raise _Refusal("echo_breaker_open")
        for trip in trips:
            try:
                same_secret = self._store.matches_trip(*key, value, trip.seal)
            except (BackendError, TripSealInvalid):
                logger.error("echo trip for tenant %r credential %r target %r cannot be verified", *key, exc_info=True)
                raise _Refusal("echo_breaker_open") from None
            if same_secret:
                if self._claims.retag_echo_trip(*key, trip.generation, generation):
                    logger.error(
                        "tenant %r credential %r target %r re-stored the echoed secret; its releases stay refused",
                        *key,
                    )
                raise _Refusal("echo_breaker_open")

    def _reset_echo_breaker(self, key: StoreKey, entry: Entry, trips: tuple[EchoTrip, ...]) -> None:
        generations = frozenset(trip.generation for trip in trips)
        if self._resets_recorded.get(key) != generations:
            self._record_echo_reset(key, entry)
            self._resets_recorded[key] = generations
        self._claims.clear_echo_trips(*key, generations)
        del self._resets_recorded[key]

    def _record_echo_reset(self, key: StoreKey, entry: Entry) -> None:
        logger.warning("echo breaker reset for tenant %r credential %r target %r: a different secret is stored", *key)
        self._record(replace(entry, entry_id=uuid.uuid4().hex, decision="reset", reason="echo_breaker_reset"))

    def _record_refusal(self, clearance: Clearance, entry: Entry, reason: str, started: int) -> None:
        key = (clearance.tenant, clearance.task, clearance.op_id, reason)
        if reason in ONCE_REFUSALS and not self._mark_refusal(key):
            return
        refusal = replace(
            entry,
            entry_id=uuid.uuid4().hex,
            decision="refuse",
            reason=reason,
            latency_ms=self._elapsed_ms(started),
        )
        self._append_refusal(key, refusal)

    def _append_refusal(self, key: tuple[str, str, str, str], refusal: Entry) -> None:
        try:
            self._docket.append(refusal)
        except DocketError as exc:
            if exc.reason == "state_write_failed":
                logger.warning(f"{REFUSAL_ENTRY} was recorded but its head was not saved", *key, exc_info=True)
                return
            if exc.reason in UNACKNOWLEDGED:
                logger.warning(f"{REFUSAL_ENTRY} was not acknowledged and may be recorded", *key, exc_info=True)
            else:
                logger.warning(f"{REFUSAL_ENTRY} was not written", *key, exc_info=True)
            self._forget_refusal(key)
        except Exception:
            logger.warning(f"{REFUSAL_ENTRY} was not written", *key, exc_info=True)
            self._forget_refusal(key)

    def _forget_refusal(self, key: tuple[str, str, str, str]) -> None:
        with self._refusals_lock:
            self._recorded_refusals.pop(key, None)

    def _record_chain_refusal(self, refusal: _ChainRefused, now: int, started: int) -> None:
        entry = _clearance_entry(refusal.clearance, refusal.token, self._config.custodian_id, now)
        self._record_refusal(refusal.clearance, entry, "chain_refused", started)

    def _elapsed_ms(self, started: int) -> int:
        return max(0, (self._monotonic_ns() - started) // 1_000_000)

    def _mark_refusal(self, key: tuple[str, str, str, str]) -> bool:
        with self._refusals_lock:
            if key in self._recorded_refusals:
                return False
            if len(self._recorded_refusals) >= MAX_RECORDED_REFUSALS:
                del self._recorded_refusals[next(iter(self._recorded_refusals))]
            self._recorded_refusals[key] = None
            return True

    def _record(self, entry: Entry) -> None:
        try:
            record = self._docket.append(entry)
        except Exception:
            logger.exception("docket entry for a release was not acknowledged")
            raise _UnacknowledgedRelease from None
        if not (
            isinstance(record, Record)
            and record.entry == entry
            and record.writer == self._config.docket_writer
            and isinstance(record.token, str)
            and bool(record.token)
        ):
            logger.error("docket acknowledgement does not match the release entry")
            raise _UnacknowledgedRelease


def _clearance_entry(clearance: Clearance, token: str, component: str, now: int) -> Entry:
    handles = {"task": clearance.task, "tenant": clearance.tenant, "root": clearance.root_binding}
    if clearance.leaf_binding != clearance.root_binding:
        handles["link"] = clearance.leaf_binding
    return Entry(
        entry_id=HOP,
        trace_id=clearance.trace_id,
        hop=HOP,
        component=component,
        decision="refuse",
        at=now,
        op_id=clearance.op_id,
        parent_entry=clearance.entry_id,
        tenant=clearance.tenant,
        task_root=clearance.root_binding,
        tool=clearance.tool,
        resource=clearance.resource,
        args_digest=clearance.args_digest,
        cost=clearance.cost,
        clearance_digest=token_hash(token),
        handles=handles,
    )


def _match_clearance(clearance: Clearance, request: OperationRequest, digest: str, snapshot: ArgsSnapshot) -> None:
    try:
        root = TaskRoot.decode(request.task_root)
        leaf_binding = ChainLink.decode(request.links[-1]).binding() if request.links else root.binding()
    except ValueError:
        raise _Refusal("clearance_mismatch") from None
    expected = {
        "op_id": derive_op_id(root.tenant_id, root.task_id, leaf_binding, digest),
        "tenant": root.tenant_id,
        "task": root.task_id,
        "root_binding": root.binding(),
        "leaf_binding": leaf_binding,
        "request_digest": digest,
        "tool": request.tool,
        "resource": request.resource,
        "args_digest": snapshot.digest,
    }
    if any(getattr(clearance, name) != value for name, value in expected.items()):
        raise _Refusal("clearance_mismatch")


def _check_scope(verified: _Verified) -> None:
    clearance = verified.clearance
    refusal = scope_refusal((verified.root, *verified.links), clearance.tool, clearance.resource, clearance.cost)
    if refusal is not None:
        raise _Refusal(refusal)


def _warn_unredactable(value: str) -> None:
    problem = redaction_problem(value)
    if problem is not None:
        logger.warning("released credential has an accepted exception and cannot be redacted from results: %s", problem)
