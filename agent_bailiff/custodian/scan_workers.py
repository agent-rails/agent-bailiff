from __future__ import annotations

import json
import logging
import math
import os
import select
import signal
import subprocess
import sys
import threading
import time
from collections import OrderedDict, deque
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from typing import IO, Protocol

from agent_bailiff import scan_worker
from agent_bailiff.reported_count import ReportedCount
from agent_bailiff.scan_filter import FilterUnavailable, status_count
from agent_bailiff.scan_worker import (
    HEAD_BYTES,
    LENGTH,
    LOCATE,
    LOCATED,
    MAX_LOCATED_BYTES,
    MAX_RESULT_BYTES,
    READY,
    SCAN,
    TEXT,
    UNREADABLE,
)
from agent_bailiff.strict_json import parse_strict_json

SCAN_DEADLINE = 5.0
START_DEADLINE = 2.0
REUSE_RESULTS = 32
REUSE_AGE = 30.0
MIN_START_BUDGET = 0.3
ADDRESS_SPACE_BYTES = 256 * 1024 * 1024
MAX_READY_BYTES = 4096
EXIT_WAIT = 0.2
FAILURE_LOG_INTERVAL = 10.0
STATS_LOG_INTERVAL = 60.0
REPLACE_BACKOFF = 0.125
MAX_REPLACE_DOUBLINGS = 4
TENANT_FAILURE_LIMIT = 3
TENANT_FAILURE_WINDOW = 60.0
WAIT_SAMPLES = 8192
START_PROBE = b'{"probe": ["start"]}'
START_PROBE_STRINGS = b"probe\0start"
FRAME_NAMES = {READY: "ready", TEXT: "text", LOCATED: "located"}
BOOTSTRAP = (
    "import sys; sys.path.insert(0, sys.argv.pop(1)); from agent_bailiff import scan_worker; "
    "sys.exit(scan_worker.main(sys.argv[1:]))"
)

logger = logging.getLogger(__name__)


class ResultUnreadable(Exception):
    pass


class ScanWorkerFailed(Exception):
    pass


class PayloadFailed(ScanWorkerFailed):
    pass


class ScanOverloaded(ScanWorkerFailed):
    pass


def worker_command(deadline: float, confine: bool, address_space_bytes: int = ADDRESS_SPACE_BYTES) -> tuple[str, ...]:
    package_root = os.path.dirname(os.path.dirname(scan_worker.__file__))
    confinement = "confined" if confine else "unconfined"
    return (sys.executable, "-I", "-c", BOOTSTRAP, package_root, str(address_space_bytes), str(deadline), confinement)


class WorkerProcess(Protocol):
    @property
    def pid(self) -> int: ...

    @property
    def stdin(self) -> IO[bytes] | None: ...

    @property
    def stdout(self) -> IO[bytes] | None: ...

    def poll(self) -> int | None: ...

    def wait(self, timeout: float | None = None) -> int: ...

    def kill(self) -> None: ...


class Launcher(Protocol):
    def start(self, deadline: float, on_rotated: Callable[[int], None]) -> None: ...

    def launch(self, deadline: float) -> tuple[WorkerProcess, int]: ...

    def failed(self, generation: int) -> None: ...

    def close(self) -> None: ...

    def stats(self) -> dict[str, int | float]: ...


class SpawnLauncher:
    def __init__(self, command: Sequence[str]) -> None:
        self._command = tuple(command)

    def start(self, deadline: float, on_rotated: Callable[[int], None]) -> None:
        return

    def failed(self, generation: int) -> None:
        return

    def close(self) -> None:
        return

    def stats(self) -> dict[str, int | float]:
        return {}

    def launch(self, deadline: float) -> tuple[WorkerProcess, int]:
        try:
            process = subprocess.Popen(
                self._command,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                env={},
                cwd="/",
                close_fds=True,
                start_new_session=True,
                bufsize=0,
            )
        except OSError as error:
            raise ScanWorkerFailed(f"scan worker could not be started: {error.strerror}") from error
        return process, 0


class TenantFailures:
    def __init__(
        self,
        limit: int = TENANT_FAILURE_LIMIT,
        window: float = TENANT_FAILURE_WINDOW,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._limit = limit
        self._window = window
        self._clock = clock
        self._lock = threading.Lock()
        self._settled = threading.Condition(self._lock)
        self._failures: dict[str, deque[float]] = {}
        self._in_flight: dict[str, int] = {}

    def admit(self, tenant: str, deadline: float) -> None:
        with self._lock:
            while True:
                now = self._clock()
                failed = self._recent(tenant, now)
                if failed >= self._limit:
                    raise ScanWorkerFailed("scan worker not used: the tenant is over its scan failure budget")
                in_flight = self._in_flight.get(tenant, 0)
                if failed + in_flight < self._limit:
                    self._in_flight[tenant] = in_flight + 1
                    return
                if now >= deadline:
                    raise ScanOverloaded(
                        "scan worker not used: the tenant's scans in flight held the rest of its failure budget "
                        "until the deadline"
                    )
                expiry = self._failures[tenant][0] + self._window if failed else deadline
                self._settled.wait(min(deadline, expiry) - now)

    def settle(self, tenant: str, failed: bool) -> None:
        with self._lock:
            in_flight = self._in_flight.pop(tenant) - 1
            if in_flight:
                self._in_flight[tenant] = in_flight
            if failed:
                now = self._clock()
                self._failures = {
                    name: times for name, times in self._failures.items() if now - times[-1] < self._window
                }
                self._failures.setdefault(tenant, deque(maxlen=self._limit)).append(now)
            self._settled.notify_all()

    def _recent(self, tenant: str, now: float) -> int:
        times = self._failures.get(tenant)
        if times is None:
            return 0
        while times and now - times[0] >= self._window:
            times.popleft()
        if not times:
            del self._failures[tenant]
        return len(times)


class ScanWorker:
    def __init__(self, process: WorkerProcess, generation: int) -> None:
        self._process = process
        self.generation = generation
        self.tenant: str | None = None
        self.uses = 0
        self.bound_at: float | None = None
        try:
            assert self._process.stdin is not None and self._process.stdout is not None
            self._requests = self._process.stdin
            self._replies = self._process.stdout
            self._writable = select.poll()
            self._readable = select.poll()
            for stream, poller, event in (
                (self._requests, self._writable, select.POLLOUT),
                (self._replies, self._readable, select.POLLIN),
            ):
                os.set_blocking(stream.fileno(), False)
                poller.register(stream.fileno(), event)
        except BaseException:
            self._process.kill()
            self._process.wait()
            for pipe in (self._process.stdin, self._process.stdout):
                if pipe is not None:
                    pipe.close()
            raise

    def await_ready(self, deadline: float, filters: int | None) -> None:
        status, body = self._reply(deadline, "ready frame")
        if status != READY:
            raise self._failure("did not start with a ready frame")
        try:
            limits = parse_strict_json(body)
        except ValueError as error:
            raise self._failure("sent an unreadable ready frame") from error
        reported = limits.pop("pid", None) if isinstance(limits, dict) else None
        if type(reported) is not int or reported != self._process.pid:
            raise self._failure("reported a pid other than its own")
        if limits != scan_worker.parse_limits():
            raise self._failure("resolved different code or parse limits than the custodian")
        if filters is not None:
            self._check_filters(filters)
        try:
            strings = self._scan(START_PROBE, deadline, "probe reply")
        except ResultUnreadable:
            strings = None
        if strings != START_PROBE_STRINGS:
            raise self._failure("answered the start probe wrongly")

    def _check_filters(self, filters: int) -> None:
        try:
            found = status_count(str(self._process.pid), "Seccomp_filters")
        except FilterUnavailable as error:
            raise self._failure(
                f"has no readable seccomp filter count ({error}) and scan_workers_unconfined is not set"
            ) from error
        if found != filters:
            raise self._failure(f"is not filtered: {found} seccomp filters, not {filters}")

    def bind(self, tenant: str, now: float) -> None:
        if self.tenant is None:
            self.tenant = tenant
            self.bound_at = now
        elif self.tenant != tenant:
            raise RuntimeError("scan worker is bound to another tenant")
        self.uses += 1

    def expired(self, now: float) -> bool:
        if self.bound_at is None:
            return False
        return self.uses >= REUSE_RESULTS or now - self.bound_at >= REUSE_AGE

    def reusable(self) -> bool:
        return self._process.poll() is None and not self._readable.poll(0)

    def strings(self, result: bytes, deadline: float) -> bytes:
        return self._scan(result, deadline, "reply")

    def locate(self, result: bytes, deadline: float) -> bytes:
        try:
            return self._exchange(LOCATE, result, deadline, "located reply", LOCATED, "a locate request")
        except ResultUnreadable:
            raise self._failure("found a readable result unreadable") from None

    def _scan(self, result: bytes, deadline: float, step: str) -> bytes:
        return self._exchange(SCAN, result, deadline, step, TEXT, "a result")

    def _exchange(self, kind: bytes, result: bytes, deadline: float, step: str, answer: bytes, asked: str) -> bytes:
        self._write(kind + LENGTH.pack(len(result)), deadline)
        self._write(result, deadline)
        status, body = self._reply(deadline, step)
        if self._readable.poll(0):
            raise self._failure("sent bytes after its reply", exiting=True)
        if status == UNREADABLE:
            raise ResultUnreadable("result is not a readable JSON object")
        if status != answer:
            raise self._failure(f"answered {asked} with a {FRAME_NAMES[status]} frame")
        return body

    def exit(self) -> str:
        code = self._process.poll()
        if code is None:
            return "was still running"
        if code == -signal.SIGSYS:
            return "hit the scan filter (unlisted syscall)"
        if code < 0:
            return f"was killed by signal {-code}"
        return f"exited with status {code}"

    def terminate(self) -> None:
        self._process.kill()

    def reap(self) -> None:
        self._process.wait()

    def discard(self) -> None:
        try:
            self._process.kill()
            self._process.wait()
        finally:
            try:
                self._requests.close()
            finally:
                self._replies.close()

    def _reply(self, deadline: float, step: str) -> tuple[bytes, bytes]:
        head = self._read(HEAD_BYTES, deadline, step)
        status = head[:1]
        (length,) = LENGTH.unpack(head[1:])
        limit = {READY: MAX_READY_BYTES, TEXT: MAX_RESULT_BYTES, LOCATED: MAX_LOCATED_BYTES, UNREADABLE: 0}.get(status)
        if limit is None:
            raise self._failure("sent an unknown status")
        if length > limit:
            raise self._failure("sent a reply over the size cap")
        return status, self._read(length, deadline, step)

    def _write(self, data: bytes, deadline: float) -> None:
        view = memoryview(data)
        while view:
            self._wait(self._writable, deadline, "write")
            try:
                sent = os.write(self._requests.fileno(), view)
            except BlockingIOError:
                continue
            except OSError as error:
                raise self._failure("stopped reading", exiting=True) from error
            view = view[sent:]

    def _read(self, count: int, deadline: float, step: str) -> bytes:
        data = bytearray()
        while len(data) < count:
            self._wait(self._readable, deadline, step)
            try:
                chunk = os.read(self._replies.fileno(), count - len(data))
            except BlockingIOError:
                continue
            if not chunk:
                raise self._failure("closed its output", exiting=True)
            data += chunk
        return bytes(data)

    def _wait(self, poller: select.poll, deadline: float, step: str) -> None:
        remaining = deadline - time.monotonic()
        if remaining <= 0 or not poller.poll(math.ceil(remaining * 1000)):
            raise ScanOverloaded(str(self._failure(f"{step} passed the deadline")))

    def _failure(self, problem: str, exiting: bool = False) -> ScanWorkerFailed:
        if exiting:
            try:
                self._process.wait(timeout=EXIT_WAIT)
            except subprocess.TimeoutExpired:
                pass
        return ScanWorkerFailed(f"scan worker {problem}; the child {self.exit()}")


@dataclass(frozen=True)
class Evicted:
    worker: ScanWorker


class IdleWorkers:
    def __init__(self) -> None:
        self._fresh: deque[ScanWorker | None] = deque()
        self._bound: OrderedDict[ScanWorker, None] = OrderedDict()

    def put_fresh(self, slot: ScanWorker | None) -> None:
        if slot is not None and slot.tenant is not None:
            raise RuntimeError("a scan worker bound to a tenant cannot go back as fresh")
        self._fresh.append(slot)

    def put_bound(self, worker: ScanWorker) -> None:
        self._bound[worker] = None

    def take_bound(self, tenant: str) -> ScanWorker | None:
        for worker in reversed(self._bound):
            if worker.tenant == tenant:
                del self._bound[worker]
                return worker
        return None

    def take_least_recent(self, sparing: str | None = None) -> ScanWorker | None:
        for worker in self._bound:
            if worker.tenant != sparing:
                del self._bound[worker]
                return worker
        return None

    def has_fresh(self) -> bool:
        return bool(self._fresh)

    def ready(self) -> int:
        return sum(slot is not None for slot in self._fresh)

    def take_fresh(self) -> ScanWorker | None:
        for index, slot in enumerate(self._fresh):
            if slot is not None:
                del self._fresh[index]
                return slot
        return self._fresh.popleft()

    def take_older(self, generation: int) -> list[ScanWorker]:
        older = [slot for slot in self.slots() if slot is not None and slot.generation < generation]
        self._fresh = deque(slot for slot in self._fresh if slot not in older)
        for worker in older:
            self._bound.pop(worker, None)
        return older

    def drain(self) -> list[ScanWorker]:
        workers = [slot for slot in self.slots() if slot is not None]
        self._fresh.clear()
        self._bound.clear()
        return workers

    def slots(self) -> list[ScanWorker | None]:
        return [*self._fresh, *self._bound]


class ScanWorkers:
    def __init__(
        self,
        count: int,
        deadline: float = SCAN_DEADLINE,
        start_deadline: float = START_DEADLINE,
        *,
        confined: bool,
        launcher: Launcher | None = None,
    ) -> None:
        if isinstance(count, bool) or not isinstance(count, int) or count < 1:
            raise ValueError("count must be an integer of at least 1")
        for name, seconds in (("deadline", deadline), ("start_deadline", start_deadline)):
            if isinstance(seconds, bool) or not isinstance(seconds, int | float) or not 0 < seconds < math.inf:
                raise ValueError(f"{name} must be a finite number of seconds above 0")
        self._filters = _worker_filters() if confined else None
        self._count = count
        self._deadline = deadline
        self._start_deadline = start_deadline
        self._launcher = _default_launcher(deadline, confined) if launcher is None else launcher
        self._lock = threading.Lock()
        self._started_all = threading.Condition(self._lock)
        self._starting = 0
        self._replaced = threading.Condition(self._lock)
        self._replacing = 0
        self._replace_failures = 0
        self._starts_failing = False
        self._closing = threading.Event()
        self._closed = False
        self._tracked: set[ScanWorker] = set()
        self._changed = threading.Condition(self._lock)
        self._idle = IdleWorkers()
        self._failures = ReportedCount(time.monotonic, FAILURE_LOG_INTERVAL)
        self._on_demand = 0
        self._evicted = 0
        self._retired_for_spares = 0
        self._scans = 0
        self._reused = 0
        self._retired_at_cap = 0
        self._retired_on_echo_or_unreadable = 0
        self._start_failures = 0
        self._stats_due = time.monotonic() + STATS_LOG_INTERVAL
        self._overloaded = 0
        self._idle_waits: deque[float] = deque(maxlen=WAIT_SAMPLES)
        self._retires: deque[float] = deque(maxlen=WAIT_SAMPLES)
        self._rotated = 0
        self._tenant_failures = TenantFailures()

    def start(self) -> None:
        try:
            self._launcher.start(time.monotonic() + self._start_deadline, self._discard_older)
            for _ in range(self._count):
                self._give_back(self._started(time.monotonic() + self._start_deadline))
        except BaseException:
            self.close()
            raise

    def strings(self, result: bytes, tenant: str) -> bytes:
        return self.scan(result, _nothing_wanted, tenant)[0]

    def scan(self, result: bytes, wanted: Callable[[bytes], bool], tenant: str) -> tuple[bytes, bytes | None]:
        try:
            return self._scanned(result, wanted, tenant)
        except ScanWorkerFailed as error:
            if isinstance(error, ScanOverloaded):
                with self._lock:
                    self._overloaded += 1
            self._report(str(error))
            raise
        finally:
            self._log_stats_if_due()

    def close(self) -> None:
        with self._lock:
            self._closed = True
            self._closing.set()
            self._changed.notify_all()
            self._started_all.wait_for(lambda: self._starting == 0)
            tracked = list(self._tracked)
        for worker in tracked:
            worker.terminate()
        with self._lock:
            self._replaced.wait_for(lambda: self._replacing == 0)
            idle = self._idle.drain()
        for worker in idle:
            self._retire(worker)
        for worker in tracked:
            worker.reap()
        try:
            self._launcher.close()
        finally:
            with self._lock:
                stats = self._stats()
            logger.info("scan worker stats: %s", json.dumps(stats | self._launcher.stats(), sort_keys=True))

    def _log_stats_if_due(self) -> None:
        with self._lock:
            now = time.monotonic()
            if now < self._stats_due:
                return
            self._stats_due = now + STATS_LOG_INTERVAL
            stats = self._stats()
        logger.info("scan worker stats: %s", json.dumps(stats | self._launcher.stats(), sort_keys=True))

    def _stats(self) -> dict[str, int | float]:
        return {
            "evicted_bound": self._evicted,
            "start_failures": self._start_failures,
            "idle_wait_p99_ms": p99_ms(self._idle_waits),
            "idle_wait_samples": len(self._idle_waits),
            "on_demand_starts": self._on_demand,
            "overloaded_scans": self._overloaded,
            "retire_p99_ms": p99_ms(self._retires),
            "retired_at_cap": self._retired_at_cap,
            "retired_for_spares": self._retired_for_spares,
            "retired_on_echo_or_unreadable": self._retired_on_echo_or_unreadable,
            "reuse_hit_rate": round(self._reused / self._scans, 3) if self._scans else 0.0,
            "reused_scans": self._reused,
            "scans": self._scans,
        }

    def _scanned(self, result: bytes, wanted: Callable[[bytes], bool], tenant: str) -> tuple[bytes, bytes | None]:
        deadline = time.monotonic() + self._deadline
        self._tenant_failures.admit(tenant, deadline)
        failed = False
        try:
            return self._admitted(result, wanted, deadline, tenant)
        except ScanWorkerFailed as error:
            failed = isinstance(error, PayloadFailed)
            raise
        finally:
            self._tenant_failures.settle(tenant, failed)

    def _admitted(
        self, result: bytes, wanted: Callable[[bytes], bool], deadline: float, tenant: str
    ) -> tuple[bytes, bytes | None]:
        waited = time.monotonic()
        slot = self._usable(deadline, tenant)
        used = False
        try:
            with self._lock:
                self._idle_waits.append(time.monotonic() - waited)
                rotated = self._rotated
                aged = slot is not None and slot.tenant is not None and slot.expired(time.monotonic())
                self._retired_at_cap += aged and slot is not None and slot.generation >= rotated
            if slot is not None and (slot.generation < rotated or aged):
                older, slot = slot, None
                self._retire(older)
            elif slot is not None and not slot.reusable():
                stale, slot = slot, None
                self._retire(stale)
                self._report(f"idle scan worker was replaced before use; the child {stale.exit()}")
            if slot is None:
                left = deadline - time.monotonic()
                if left < MIN_START_BUDGET:
                    raise ScanOverloaded(
                        f"scan worker not started: {max(0.0, left) * 1000:.0f} ms of the deadline left, "
                        f"under the {MIN_START_BUDGET * 1000:.0f} ms a start needs"
                    )
                with self._lock:
                    self._on_demand += 1
                slot = self._started(deadline)
                with self._lock:
                    self._starts_failing = False
            worker = slot
            used = True
            clean = False
            try:
                worker.bind(tenant, time.monotonic())
                with self._lock:
                    self._scans += 1
                    self._reused += worker.uses > 1
                strings = worker.strings(result, deadline)
                located = worker.locate(result, deadline) if wanted(strings) else None
                clean = located is None
                if not clean:
                    self._count_retired_on_content()
                return strings, located
            except ResultUnreadable:
                self._count_retired_on_content()
                raise
            except ScanOverloaded:
                raise
            except ScanWorkerFailed as error:
                self._launcher.failed(worker.generation)
                raise PayloadFailed(str(error)) from error
            finally:
                if not (clean and self._kept(worker)):
                    self._dismiss(worker)
        finally:
            if not used and slot is not None and slot.tenant is not None:
                self._dismiss(slot)
            elif not used:
                self._give_back(slot)

    def _count_retired_on_content(self) -> None:
        with self._lock:
            self._retired_on_echo_or_unreadable += 1

    def _kept(self, worker: ScanWorker) -> bool:
        if not worker.reusable():
            return False
        with self._lock:
            if self._closed or worker.generation < self._rotated:
                return False
            if worker.expired(time.monotonic()):
                self._retired_at_cap += 1
                return False
            self._idle.put_bound(worker)
            self._changed.notify_all()
            spare = None
            if not self._starts_failing and self._idle.ready() + self._replacing < self._count // 2:
                spare = self._idle.take_least_recent(sparing=worker.tenant)
            if spare is not None:
                self._retired_for_spares += 1
        if spare is not None:
            self._dismiss(spare)
        return True

    def _dismiss(self, worker: ScanWorker) -> None:
        try:
            worker.terminate()
        finally:
            self._replace(worker)

    def _usable(self, deadline: float, tenant: str) -> ScanWorker | None:
        while True:
            slot = self._borrowed(deadline, tenant)
            if slot is None or slot.tenant is None:
                return slot
            try:
                with self._lock:
                    stale = slot.generation < self._rotated
                    aged = not stale and slot.expired(time.monotonic())
                    self._retired_at_cap += aged
                current = not (stale or aged)
                if current and slot.reusable():
                    return slot
                ended = None if not current else slot.exit()
            except BaseException:
                self._dismiss(slot)
                raise
            self._dismiss(slot)
            if ended is not None:
                self._report(f"idle scan worker was replaced before use; the child {ended}")

    def _discard_older(self, generation: int) -> None:
        with self._lock:
            self._rotated = max(self._rotated, generation)
            older = self._idle.take_older(generation)
        for worker in older:
            try:
                self._retire(worker)
            finally:
                self._replace()

    def _replace(self, used: ScanWorker | None = None) -> None:
        with self._lock:
            closed = self._closed
            if not closed:
                self._replacing += 1
        if closed:
            if used is not None:
                self._retire(used)
            return
        claim = threading.Lock()
        try:
            threading.Thread(target=self._replacement, args=(claim, used), daemon=True).start()
        except RuntimeError as error:
            self._abandon(claim, used)
            self._report(f"scan worker replacement not started: {error}")
        except BaseException:
            self._abandon(claim, used)
            raise

    def _abandon(self, claim: threading.Lock, used: ScanWorker | None) -> None:
        if not claim.acquire(blocking=False):
            return
        try:
            if used is not None:
                self._retire_used(used)
        finally:
            self._replacement_ended(None)

    def _replacement(self, claim: threading.Lock, used: ScanWorker | None) -> None:
        if not claim.acquire(blocking=False):
            return
        worker = None
        try:
            if used is not None:
                self._retire_used(used)
            worker = self._replacement_started()
        finally:
            self._replacement_ended(worker)

    def _retire_used(self, worker: ScanWorker) -> None:
        began = time.monotonic()
        try:
            self._retire(worker)
        finally:
            with self._lock:
                self._retires.append(time.monotonic() - began)

    def _replacement_started(self) -> ScanWorker | None:
        with self._lock:
            failures = self._replace_failures
        if failures and self._closing.wait(_replace_backoff(failures)):
            return None
        try:
            worker = self._started(time.monotonic() + self._start_deadline)
        except ScanWorkerFailed as error:
            with self._lock:
                self._replace_failures += 1
                self._starts_failing = True
                closed = self._closed
            if not closed:
                self._report(str(error))
            return None
        with self._lock:
            self._replace_failures = 0
            self._starts_failing = False
        return worker

    def _replacement_ended(self, worker: ScanWorker | None) -> None:
        try:
            self._give_back(worker)
        finally:
            with self._lock:
                self._replacing -= 1
                self._replaced.notify_all()
                self._changed.notify_all()

    def _give_back(self, slot: ScanWorker | None) -> None:
        with self._lock:
            if not self._closed:
                self._idle.put_fresh(slot)
                self._changed.notify_all()
                return
        if slot is not None:
            self._retire(slot)

    def _borrowed(self, deadline: float, tenant: str) -> ScanWorker | None:
        while True:
            evicted = self._taken_or_evicted(deadline, tenant)
            if not isinstance(evicted, Evicted):
                return evicted
            self._dismiss(evicted.worker)

    def _taken_or_evicted(self, deadline: float, tenant: str) -> ScanWorker | None | Evicted:
        with self._lock:
            while True:
                if self._closed:
                    raise ScanWorkerFailed("scan workers are closed")
                left = deadline - time.monotonic()
                if left <= 0:
                    raise ScanOverloaded("no scan worker became idle before the deadline")
                own = self._idle.take_bound(tenant)
                if own is not None:
                    return own
                if self._idle.has_fresh():
                    return self._idle.take_fresh()
                if self._replacing == 0:
                    least_recent = self._idle.take_least_recent()
                    if least_recent is not None:
                        self._evicted += 1
                        return Evicted(least_recent)
                self._changed.wait(left)

    def _started(self, deadline: float) -> ScanWorker:
        try:
            return self._launched(deadline)
        except ScanWorkerFailed:
            with self._lock:
                self._start_failures += not self._closed
            raise

    def _launched(self, deadline: float) -> ScanWorker:
        with self._lock:
            if self._closed:
                raise ScanWorkerFailed("scan workers are closed")
            self._starting += 1
        worker = None
        try:
            worker = ScanWorker(*self._launcher.launch(deadline))
        finally:
            with self._lock:
                self._starting -= 1
                if worker is not None:
                    self._tracked.add(worker)
                closed = self._closed
                self._started_all.notify_all()
        try:
            if closed:
                raise ScanWorkerFailed("scan workers are closed")
            try:
                worker.await_ready(deadline, self._filters)
            except ScanOverloaded:
                raise
            except ScanWorkerFailed:
                self._launcher.failed(worker.generation)
                raise
        except BaseException:
            self._retire(worker)
            raise
        return worker

    def _retire(self, worker: ScanWorker) -> None:
        try:
            worker.discard()
        finally:
            with self._lock:
                self._tracked.discard(worker)

    def _report(self, problem: str) -> None:
        due = self._failures.add()
        if due is not None:
            logger.warning("%d scan worker failures (%d since start), the last: %s", *due, problem)


def _default_launcher(deadline: float, confined: bool) -> Launcher:
    if sys.platform == "linux" and confined:
        from agent_bailiff.custodian.zygote import ZygoteLauncher, zygote_command

        return ZygoteLauncher(zygote_command(deadline))
    return SpawnLauncher(worker_command(deadline, confine=confined))


def _nothing_wanted(strings: bytes) -> bool:
    return False


def _worker_filters() -> int:
    if sys.platform != "linux":
        raise ValueError("scan workers need Linux for the scan filter and scan_workers_unconfined is not set")
    try:
        return status_count("self", "Seccomp_filters") + 1
    except FilterUnavailable as error:
        raise ScanWorkerFailed(
            f"scan workers cannot read the custodian's seccomp filter count ({error}) "
            "and scan_workers_unconfined is not set"
        ) from error


def _replace_backoff(failures: int) -> float:
    return REPLACE_BACKOFF * 2.0 ** min(failures - 1, MAX_REPLACE_DOUBLINGS)


def p99_ms(samples: deque[float]) -> float:
    if not samples:
        return 0.0
    ranked = sorted(samples)
    return round(ranked[math.ceil(len(ranked) * 0.99) - 1] * 1000, 3)
