import contextlib
import errno
import logging
import os
import random
import shutil
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

import grpc
import pytest

from agent_bailiff.adapters.agentgateway import server as server_module
from agent_bailiff.adapters.agentgateway._proto import ext_mcp_pb2
from agent_bailiff.adapters.agentgateway.processors import passed, refuse, refuse_response
from agent_bailiff.adapters.agentgateway.server import (
    RESPONSE_MAX_CONCURRENT_RPCS,
    SHED_LOG_INTERVAL_SECONDS,
    ProcessorLocked,
    ProcessorServer,
    ResponseAdmission,
    request_handlers,
    response_server,
)

UID = os.geteuid()
GID = os.getegid()
CHECK_REQUEST = "/agentgateway.dev.ext_mcp.ExtMcp/CheckRequest"
CHECK_RESPONSE = "/agentgateway.dev.ext_mcp.ExtMcp/CheckResponse"


class RecordingProcessor:
    def __init__(self):
        self.messages = []

    def check_request(self, message):
        self.messages.append(message)
        return refuse("out_of_scope") if message.method == "tools/call" else passed()


@pytest.fixture
def workdir():
    path = Path(tempfile.mkdtemp(prefix="bg-", dir="/tmp"))
    os.chmod(path, 0o700)
    yield path
    shutil.rmtree(path)


@pytest.fixture
def private_dir(workdir):
    directory = workdir / "p"
    directory.mkdir(mode=0o700)
    os.chmod(directory, 0o700)
    return directory


@pytest.fixture
def running(workdir, private_dir):
    servers = []

    def start(processor, *, gateway_uid=UID, socket_path=None, private=None, **limits):
        server = ProcessorServer(
            request_handlers(processor),
            socket_path or workdir / "s" / "decide.sock",
            private or private_dir,
            gateway_uid=gateway_uid,
            socket_gid=GID,
            **limits,
        )
        server.start()
        servers.append(server)
        return server

    yield start
    for server in servers:
        server.close()


class Claimed:
    def __init__(self, tenant):
        self.tenant = tenant


CLAIMED = Claimed("tenant-a")


class RecordingRedactor:
    def __init__(self):
        self.messages = []
        self.entered = threading.Event()
        self.release = threading.Event()
        self.release.set()

    def claim_response(self, message):
        return CLAIMED

    def scan_response(self, claimed, message):
        assert claimed is CLAIMED
        self.messages.append(message)
        self.entered.set()
        self.release.wait(10)
        return ext_mcp_pb2.McpResponseResult(mutated=b'{"content":[]}')


@pytest.fixture
def responding(workdir, private_dir):
    servers = []

    def start(processor, **options):
        server = response_server(
            processor, workdir / "s" / "redactor.sock", private_dir, gateway_uid=UID, socket_gid=GID, **options
        )
        server.start()
        servers.append(server)
        return server

    yield start
    for server in servers:
        server.close()


def check_response(socket_path, timeout=5):
    return call(
        socket_path,
        method=CHECK_RESPONSE,
        message=ext_mcp_pb2.McpResponse(method="tools/call", mcp_response=b"{}"),
        response=ext_mcp_pb2.McpResponseResult,
        timeout=timeout,
    )


def call(socket_path, method=CHECK_REQUEST, message=None, response=ext_mcp_pb2.McpRequestResult, timeout=5):
    with grpc.insecure_channel(f"unix:{socket_path}") as channel:
        stub = channel.unary_unary(
            method,
            request_serializer=type(message or ext_mcp_pb2.McpRequest()).SerializeToString,
            response_deserializer=response.FromString,
        )
        return stub(message or ext_mcp_pb2.McpRequest(method="tools/call"), timeout=timeout)


class BlockingProcessor(RecordingProcessor):
    def __init__(self):
        super().__init__()
        self.entered = threading.Event()
        self.release = threading.Event()

    def check_request(self, message):
        result = super().check_request(message)
        self.entered.set()
        self.release.wait(10)
        return result


def call_in_background(socket_path):
    def run():
        try:
            call(socket_path)
        except grpc.RpcError:
            pass

    thread = threading.Thread(target=run)
    thread.start()
    return thread


def test_a_call_abandoned_while_queued_never_reaches_the_processor(running, workdir):
    processor = BlockingProcessor()
    running(processor, workers=1)
    first = call_in_background(workdir / "s" / "decide.sock")
    assert processor.entered.wait(5)
    with pytest.raises(grpc.RpcError) as caught:
        call(workdir / "s" / "decide.sock", timeout=0.5)
    assert caught.value.code() == grpc.StatusCode.DEADLINE_EXCEEDED
    processor.release.set()
    first.join(10)
    time.sleep(0.5)
    assert len(processor.messages) == 1


def test_calls_past_the_concurrency_limit_are_shed(running, workdir):
    processor = BlockingProcessor()
    running(processor, workers=1, max_concurrent_rpcs=1)
    first = call_in_background(workdir / "s" / "decide.sock")
    assert processor.entered.wait(5)
    with pytest.raises(grpc.RpcError) as caught:
        call(workdir / "s" / "decide.sock")
    assert caught.value.code() == grpc.StatusCode.RESOURCE_EXHAUSTED
    processor.release.set()
    first.join(10)
    assert len(processor.messages) == 1


def test_a_gateway_uid_peer_reaches_the_processor(running, workdir):
    processor = RecordingProcessor()
    running(processor)
    result = call(workdir / "s" / "decide.sock")
    assert (result.WhichOneof("result"), result.error.reason) == ("error", "out_of_scope")
    assert [message.method for message in processor.messages] == ["tools/call"]


def test_a_peer_with_another_uid_is_refused_before_the_processor(running, workdir):
    processor = RecordingProcessor()
    running(processor, gateway_uid=UID + 1)
    with pytest.raises(grpc.RpcError) as caught:
        call(workdir / "s" / "decide.sock")
    assert caught.value.code() == grpc.StatusCode.UNAVAILABLE
    assert processor.messages == []


def test_check_response_is_not_served(running, workdir):
    running(RecordingProcessor())
    with pytest.raises(grpc.RpcError) as caught:
        call(
            workdir / "s" / "decide.sock",
            method=CHECK_RESPONSE,
            message=ext_mcp_pb2.McpResponse(method="tools/call"),
            response=ext_mcp_pb2.McpResponseResult,
        )
    assert caught.value.code() == grpc.StatusCode.UNIMPLEMENTED


def test_the_socket_is_group_only_in_a_0750_directory(running, workdir):
    running(RecordingProcessor())
    directory = os.lstat(workdir / "s")
    socket_info = os.lstat(workdir / "s" / "decide.sock")
    assert (stat.S_IMODE(directory.st_mode), directory.st_gid) == (0o750, GID)
    assert stat.S_ISSOCK(socket_info.st_mode)
    assert (stat.S_IMODE(socket_info.st_mode), socket_info.st_gid) == (0o660, GID)


@pytest.mark.parametrize("mode", [0o750, 0o701, 0o710])
def test_a_private_directory_open_to_others_is_refused(running, workdir, mode):
    directory = workdir / "open"
    directory.mkdir()
    os.chmod(directory, mode)
    with pytest.raises(PermissionError):
        running(RecordingProcessor(), private=directory)
    assert not (workdir / "s" / "decide.sock").exists()


def test_a_private_path_that_is_a_file_is_refused(running, workdir):
    path = workdir / "file"
    path.write_bytes(b"")
    os.chmod(path, 0o700)
    with pytest.raises(PermissionError):
        running(RecordingProcessor(), private=path)


def test_a_symlinked_private_directory_is_refused(running, workdir, private_dir):
    link = workdir / "link"
    link.symlink_to(private_dir)
    with pytest.raises(PermissionError):
        running(RecordingProcessor(), private=link)


def test_a_second_processor_on_the_same_socket_is_refused(running, workdir):
    running(RecordingProcessor())
    other = workdir / "q"
    other.mkdir(mode=0o700)
    with pytest.raises(ProcessorLocked):
        running(RecordingProcessor(), private=other)
    assert call(workdir / "s" / "decide.sock").error.reason == "out_of_scope"


def test_close_removes_the_socket_and_refuses_new_calls(running, workdir):
    server = running(RecordingProcessor())
    server.close()
    assert not (workdir / "s" / "decide.sock").exists()
    with pytest.raises(grpc.RpcError) as caught:
        call(workdir / "s" / "decide.sock")
    assert caught.value.code() == grpc.StatusCode.UNAVAILABLE


def test_a_directory_with_the_wrong_group_is_refused(workdir, private_dir):
    directory = workdir / "s"
    directory.mkdir(mode=0o750)
    os.chmod(directory, 0o750)
    server = ProcessorServer(
        request_handlers(RecordingProcessor()),
        directory / "decide.sock",
        private_dir,
        gateway_uid=UID,
        socket_gid=GID + 1,
    )
    with pytest.raises(PermissionError):
        server.start()


def test_the_response_server_serves_only_check_response(responding, workdir):
    redactor = RecordingRedactor()
    responding(redactor)
    assert check_response(workdir / "s" / "redactor.sock").mutated == b'{"content":[]}'
    with pytest.raises(grpc.RpcError) as caught:
        call(workdir / "s" / "redactor.sock")
    assert caught.value.code() == grpc.StatusCode.UNIMPLEMENTED
    assert [message.method for message in redactor.messages] == ["tools/call"]


def test_request_and_response_servers_share_one_private_directory(running, responding, workdir):
    running(RecordingProcessor())
    responding(RecordingRedactor())
    assert call(workdir / "s" / "decide.sock").error.reason == "out_of_scope"
    assert check_response(workdir / "s" / "redactor.sock").mutated == b'{"content":[]}'
    with pytest.raises(grpc.RpcError) as caught:
        check_response(workdir / "s" / "decide.sock")
    assert caught.value.code() == grpc.StatusCode.UNIMPLEMENTED


def test_response_checks_run_one_at_a_time_and_shed_past_the_limit(responding, workdir, caplog):
    redactor = RecordingRedactor()
    redactor.release.clear()
    responding(redactor, workers=1)
    socket_path = workdir / "s" / "redactor.sock"
    waiting = []
    for _ in range(RESPONSE_MAX_CONCURRENT_RPCS):
        thread = threading.Thread(target=lambda: _ignore_errors(lambda: check_response(socket_path, timeout=20)))
        thread.start()
        waiting.append(thread)
    assert redactor.entered.wait(5)
    codes = set()
    deadline = time.monotonic() + 10
    while grpc.StatusCode.RESOURCE_EXHAUSTED not in codes and time.monotonic() < deadline:
        try:
            check_response(socket_path, timeout=0.5)
        except grpc.RpcError as error:
            codes.add(error.code())
    assert grpc.StatusCode.RESOURCE_EXHAUSTED in codes
    assert len(redactor.messages) == 1
    sheds = [record.getMessage() for record in caplog.records if "response checks over" in record.getMessage()]
    assert sheds[0] == (
        f"shed 1 response checks over the {RESPONSE_MAX_CONCURRENT_RPCS} concurrent check limit "
        "after the upstream acted since the last report (1 shed since start)"
    )
    redactor.release.set()
    for thread in waiting:
        thread.join(30)
    assert check_response(socket_path).mutated == b'{"content":[]}'


class Aborted(Exception):
    def __init__(self, code, details):
        self.code = code
        self.details = details


class FakeContext:
    def __init__(self):
        self.active = True
        self.asked = threading.Event()

    def is_active(self):
        self.asked.set()
        return self.active

    def abort(self, code, details):
        raise Aborted(code, details)


class GatedRedactor:
    def __init__(self):
        self.claim = None
        self.claims = []
        self.messages = []
        self.error = None
        self.entered = threading.Semaphore(0)
        self.release = threading.Event()

    def claim_response(self, message):
        self.claims.append(message)
        return Claimed(message.mcp_response.decode()) if self.claim is None else self.claim

    def scan_response(self, claimed, message):
        assert isinstance(claimed, Claimed)
        self.messages.append(message)
        self.entered.release()
        assert self.release.wait(10)
        if self.error:
            raise self.error
        return passed()


def tenant_response(tenant="tenant-a"):
    return ext_mcp_pb2.McpResponse(method="tools/call", mcp_response=tenant.encode())


class AdmissionCall:
    def __init__(self, admission, context=None, tenant="tenant-a"):
        self.context = context or FakeContext()
        self.code = None
        self.thread = threading.Thread(target=self._run, args=(admission, tenant))
        self.thread.start()

    def _run(self, admission, tenant):
        try:
            admission.check_response(tenant_response(tenant), self.context)
        except Aborted as aborted:
            self.code = aborted.code

    def join(self):
        self.thread.join(10)
        assert not self.thread.is_alive()


def shed(admission, tenant="tenant-a"):
    with pytest.raises(Aborted) as caught:
        admission.check_response(tenant_response(tenant), FakeContext())
    return caught.value


def shed_code(admission, tenant="tenant-a"):
    return shed(admission, tenant).code


def test_a_response_check_abandoned_while_queued_frees_its_slot_unscanned():
    redactor = GatedRedactor()
    admission = ResponseAdmission(redactor, workers=1, limit=2)
    scanning = AdmissionCall(admission)
    assert redactor.entered.acquire(timeout=5)
    abandoned = AdmissionCall(admission)
    assert shed_code(admission) == grpc.StatusCode.RESOURCE_EXHAUSTED
    abandoned.context.active = False
    abandoned.join()
    assert abandoned.code == grpc.StatusCode.CANCELLED
    queued = AdmissionCall(admission)
    redactor.release.set()
    scanning.join()
    queued.join()
    assert queued.code is None
    assert len(redactor.messages) == 2


def test_a_shed_call_has_already_claimed_its_entry():
    redactor = GatedRedactor()
    admission = ResponseAdmission(redactor, workers=1, limit=RESPONSE_MAX_CONCURRENT_RPCS)
    held = [AdmissionCall(admission) for _ in range(RESPONSE_MAX_CONCURRENT_RPCS)]
    assert redactor.entered.acquire(timeout=5)
    for call in held:
        assert call.context.asked.wait(5)
    assert shed_code(admission) == grpc.StatusCode.RESOURCE_EXHAUSTED
    assert len(redactor.claims) == RESPONSE_MAX_CONCURRENT_RPCS + 1
    assert len(redactor.messages) == 1
    redactor.release.set()
    for call in held:
        call.join()
    assert len(redactor.messages) == RESPONSE_MAX_CONCURRENT_RPCS


def test_a_final_claim_result_takes_no_slot():
    redactor = GatedRedactor()
    admission = ResponseAdmission(redactor, workers=1, limit=1)
    held = AdmissionCall(admission)
    assert redactor.entered.acquire(timeout=5)
    redactor.claim = refuse_response("response_unmatched")
    for _ in range(3):
        assert admission.check_response(tenant_response(), FakeContext()).error.reason == "response_unmatched"
    redactor.release.set()
    held.join()
    assert (held.code, len(redactor.messages)) == (None, 1)


def test_a_scan_that_raises_returns_both_slots():
    redactor = GatedRedactor()
    redactor.release.set()
    redactor.error = RuntimeError("boom")
    admission = ResponseAdmission(redactor, workers=1, limit=1)
    message = tenant_response()
    for _ in range(2):
        with pytest.raises(RuntimeError):
            admission.check_response(message, FakeContext())
    redactor.error = None
    assert admission.check_response(message, FakeContext()) == passed()


def test_a_shed_response_check_frees_no_slot_it_did_not_take():
    redactor = GatedRedactor()
    admission = ResponseAdmission(redactor, workers=2, limit=2)
    held = [AdmissionCall(admission, tenant=tenant) for tenant in ("tenant-a", "tenant-b")]
    for _ in held:
        assert redactor.entered.acquire(timeout=5)
    assert [shed_code(admission) for _ in range(3)] == [grpc.StatusCode.RESOURCE_EXHAUSTED] * 3
    assert shed_code(admission) == grpc.StatusCode.RESOURCE_EXHAUSTED
    redactor.release.set()
    for call in held:
        call.join()
    assert [call.code for call in held] == [None, None]
    assert len(redactor.messages) == 2


def test_a_client_gone_while_queued_is_counted_as_an_abandon(caplog):
    now = [100.0]
    redactor = GatedRedactor()
    admission = ResponseAdmission(redactor, workers=1, limit=4, clock=lambda: now[0])
    scanning = AdmissionCall(admission)
    assert redactor.entered.acquire(timeout=5)
    for at in (0.0, 1.0, SHED_LOG_INTERVAL_SECONDS):
        now[0] = 100.0 + at
        gone = FakeContext()
        gone.active = False
        abandoned = AdmissionCall(admission, gone)
        abandoned.join()
        assert abandoned.code == grpc.StatusCode.CANCELLED
    redactor.release.set()
    scanning.join()
    assert (len(redactor.claims), len(redactor.messages)) == (4, 1)
    assert [record.getMessage() for record in caplog.records] == [
        "abandoned 1 response checks whose caller left while they were queued, after the upstream acted,"
        " since the last report (1 abandoned since start)",
        "abandoned 2 response checks whose caller left while they were queued, after the upstream acted,"
        " since the last report (3 abandoned since start)",
    ]
    for _ in range(4):
        assert admission.check_response(tenant_response(), FakeContext()) == passed()


def test_sheds_are_logged_at_most_once_per_interval_with_the_count_since_the_last_line(caplog):
    now = [100.0]
    redactor = GatedRedactor()
    admission = ResponseAdmission(redactor, workers=1, limit=1, clock=lambda: now[0])
    held = AdmissionCall(admission)
    assert redactor.entered.acquire(timeout=5)
    for at in (0.0, 0.0, 1.0, SHED_LOG_INTERVAL_SECONDS - 0.1, SHED_LOG_INTERVAL_SECONDS, SHED_LOG_INTERVAL_SECONDS):
        now[0] = 100.0 + at
        shed_code(admission)
    redactor.release.set()
    held.join()
    assert [record.getMessage() for record in caplog.records] == [
        "shed 1 response checks over the 1 concurrent check limit after the upstream acted"
        " since the last report (1 shed since start)",
        "shed 4 response checks over the 1 concurrent check limit after the upstream acted"
        " since the last report (5 shed since start)",
    ]


def test_a_tenant_over_its_share_is_shed_with_its_own_detail_while_another_tenant_is_admitted(caplog):
    redactor = GatedRedactor()
    admission = ResponseAdmission(redactor, workers=4, limit=RESPONSE_MAX_CONCURRENT_RPCS)
    held = [AdmissionCall(admission) for _ in range(8)]
    for call in held:
        assert call.context.asked.wait(5)
    refused = shed(admission)
    assert (refused.code, refused.details) == (
        grpc.StatusCode.RESOURCE_EXHAUSTED,
        "response check limit for the tenant reached",
    )
    assert len(redactor.claims) == 9
    other = AdmissionCall(admission, tenant="tenant-b")
    assert other.context.asked.wait(5)
    redactor.release.set()
    for call in (*held, other):
        call.join()
    assert [call.code for call in (*held, other)] == [None] * 9
    assert len(redactor.messages) == 9
    assert [record.getMessage() for record in caplog.records] == [
        "shed 1 response checks of tenants over their share of the 16 concurrent check limit after the upstream"
        " acted since the last report (1 shed since start); per tenant: 'tenant-a'=1"
    ]


def test_a_borrower_and_two_tenants_within_their_share_leave_a_victim_no_place_at_four_workers():
    redactor = GatedRedactor()
    admission = ResponseAdmission(redactor, workers=4, limit=RESPONSE_MAX_CONCURRENT_RPCS)
    held = [
        AdmissionCall(admission, tenant=tenant)
        for tenant, count in (("borrower", 8), ("within-b", 4), ("within-c", 4))
        for _ in range(count)
    ]
    for call in held:
        assert call.context.asked.wait(5)
    assert (admission._places._total, admission._places._held) == (
        16,
        {"borrower": 8, "within-b": 4, "within-c": 4},
    )
    refused = shed(admission, "victim")
    assert (refused.code, refused.details) == (grpc.StatusCode.RESOURCE_EXHAUSTED, "response check limit reached")
    redactor.release.set()
    for call in held:
        call.join()
    assert [call.code for call in held] == [None] * 16
    assert "victim" not in {message.mcp_response.decode() for message in redactor.messages}


def test_tenant_shed_report_counts_per_tenant(caplog):
    now = [100.0]
    redactor = GatedRedactor()
    admission = ResponseAdmission(redactor, workers=16, limit=16, clock=lambda: now[0])
    tenants = "abcdefg"
    held = [AdmissionCall(admission, tenant=tenant) for tenant in tenants for _ in range(2)]
    for call in held:
        assert call.context.asked.wait(5)
    for at, tenant in [(0, "a"), (1, "a"), (1, "b"), (1, "a"), (2, "c"), (2, "d"), (2, "e"), (2, "f"), (10, "g")]:
        now[0] = 100.0 + at
        assert shed(admission, tenant).details == "response check limit for the tenant reached"
    now[0] = 120.0
    shed(admission, "b")
    redactor.release.set()
    for call in held:
        call.join()
    prefix = (
        "response checks of tenants over their share of the 16 concurrent check limit after the upstream acted"
        " since the last report"
    )
    assert [record.getMessage() for record in caplog.records] == [
        f"shed 1 {prefix} (1 shed since start); per tenant: 'a'=1",
        f"shed 8 {prefix} (9 shed since start); per tenant: 'a'=2, 'b'=1, 'c'=1, 'd'=1, 'e'=1 and 2 more tenants",
        f"shed 1 {prefix} (10 shed since start); per tenant: 'b'=1",
    ]


def test_tenant_shed_report_counts_tenants_past_the_named_ones_together(caplog, monkeypatch):
    monkeypatch.setattr(server_module, "SHED_COUNT_TENANTS", 3)
    now = [100.0]
    redactor = GatedRedactor()
    admission = ResponseAdmission(redactor, workers=16, limit=16, clock=lambda: now[0])
    held = [AdmissionCall(admission, tenant=tenant) for tenant in "abcdefg" for _ in range(2)]
    for call in held:
        assert call.context.asked.wait(5)
    for at, tenant in [(0, "a"), (1, "a"), (1, "b"), (1, "a"), (2, "c"), (2, "d"), (2, "e"), (2, "f"), (10, "g")]:
        now[0] = 100.0 + at
        shed(admission, tenant)
    redactor.release.set()
    for call in held:
        call.join()
    assert caplog.records[-1].getMessage() == (
        "shed 8 response checks of tenants over their share of the 16 concurrent check limit after the upstream"
        " acted since the last report (9 shed since start); per tenant: 'a'=2, 'b'=1, 'c'=1"
        " and 4 shed of tenants past the first 3 counted by name"
    )


def test_tenant_shed_report_cuts_each_tenant_name_to_64_characters(caplog):
    tenant = "t" * 63 + "\u00e9" + "x" * 300
    redactor = GatedRedactor()
    admission = ResponseAdmission(redactor, workers=4, limit=RESPONSE_MAX_CONCURRENT_RPCS)
    held = [AdmissionCall(admission, tenant=tenant) for _ in range(8)]
    for call in held:
        assert call.context.asked.wait(5)
    shed(admission, tenant)
    redactor.release.set()
    for call in held:
        call.join()
    [message] = [record.getMessage() for record in caplog.records]
    assert message.endswith("; per tenant: " + repr("t" * 63 + "\u00e9") + "=1")


class LeavingAtGrant(FakeContext):
    def __init__(self, admission, tenant):
        super().__init__()
        self.admission = admission
        self.tenant = tenant

    def is_active(self):
        self.asked.set()
        return self.tenant not in self.admission._slots._held


def test_a_response_check_abandoned_at_its_grant_is_cancelled_unscanned_and_returns_both_slots():
    redactor = GatedRedactor()
    admission = ResponseAdmission(redactor, workers=1, limit=4)
    scanning = AdmissionCall(admission)
    assert redactor.entered.acquire(timeout=5)
    leaving = AdmissionCall(admission, LeavingAtGrant(admission, "tenant-b"), tenant="tenant-b")
    assert leaving.context.asked.wait(5)
    redactor.release.set()
    scanning.join()
    leaving.join()
    assert (scanning.code, leaving.code) == (None, grpc.StatusCode.CANCELLED)
    assert [message.mcp_response for message in redactor.messages] == [b"tenant-a"]
    assert (admission._places._total, admission._slots._free, admission._slots._waiting) == (0, 1, {})


def test_a_lone_tenant_is_shed_at_its_ninth_check_at_default_workers_with_eight_places_free(
    responding, workdir, monkeypatch
):
    admissions = []

    class RecordedAdmission(ResponseAdmission):
        def __init__(self, *args, **kwargs):
            super().__init__(*args, **kwargs)
            admissions.append(self)

    monkeypatch.setattr(server_module, "ResponseAdmission", RecordedAdmission)
    redactor = GatedRedactor()
    responding(redactor)
    socket_path = workdir / "s" / "redactor.sock"
    [admission] = admissions
    results = []

    def check():
        results.append(call(socket_path, CHECK_RESPONSE, tenant_response(), ext_mcp_pb2.McpResponseResult, 20))

    admitted = [threading.Thread(target=check) for _ in range(8)]
    for thread in admitted:
        thread.start()
    deadline = time.monotonic() + 10
    while admission._places._total < 8 and time.monotonic() < deadline:
        time.sleep(0.01)
    assert admission._places._held == {"tenant-a": 8}
    with pytest.raises(grpc.RpcError) as refused:
        call(socket_path, CHECK_RESPONSE, tenant_response(), ext_mcp_pb2.McpResponseResult)
    assert (refused.value.code(), refused.value.details()) == (
        grpc.StatusCode.RESOURCE_EXHAUSTED,
        "response check limit for the tenant reached",
    )
    assert admission._places._total == 8
    redactor.release.set()
    for thread in admitted:
        thread.join(30)
        assert not thread.is_alive()
    assert len(results) == 8
    assert len(redactor.claims) == 9
    assert len(redactor.messages) == 8


class FaultyRedactor:
    def __init__(self, seed):
        self.rng = random.Random(seed)
        self.lock = threading.Lock()

    def claim_response(self, message):
        return Claimed(message.mcp_response.decode())

    def scan_response(self, claimed, message):
        with self.lock:
            pause = self.rng.choice((0.0, 0.01, 0.05))
            fails = self.rng.random() < 0.2
        time.sleep(pause)
        if fails:
            raise RuntimeError("scan failed")
        return passed()


@pytest.mark.parametrize("workers", [1, 4, 16])
def test_faults_leave_no_place_slot_or_waiter_held(responding, workdir, monkeypatch, workers):
    admissions = []

    class RecordedAdmission(ResponseAdmission):
        def __init__(self, *args, **kwargs):
            super().__init__(*args, **kwargs)
            admissions.append(self)

    monkeypatch.setattr(server_module, "ResponseAdmission", RecordedAdmission)
    responding(FaultyRedactor(workers), workers=workers)
    rng = random.Random(272 + workers)
    plans = [(f"tenant-{rng.randrange(4)}", rng.choice(("wait", "deadline", "cancel"))) for _ in range(200)]
    with grpc.insecure_channel(f"unix:{workdir / 's' / 'redactor.sock'}") as channel:
        stub = channel.unary_unary(
            CHECK_RESPONSE,
            request_serializer=ext_mcp_pb2.McpResponse.SerializeToString,
            response_deserializer=ext_mcp_pb2.McpResponseResult.FromString,
        )
        futures = []
        for tenant, fault in plans:
            future = stub.future(tenant_response(tenant), timeout=0.02 if fault == "deadline" else 10)
            if fault == "cancel":
                future.cancel()
            futures.append(future)
        for future in futures:
            with contextlib.suppress(grpc.RpcError, grpc.FutureCancelledError):
                future.result(timeout=30)
    [admission] = admissions
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline and admission._places._total:
        time.sleep(0.05)
    assert (admission._places._total, admission._places._held) == (0, {})
    assert (admission._slots._free, admission._slots._held, admission._slots._waiting) == (workers, {}, {})


def test_sixteen_response_workers_are_accepted(responding):
    responding(RecordingRedactor(), workers=16)


@pytest.mark.parametrize("workers", [0, 17, True, 1.5])
def test_response_workers_are_one_to_sixteen(responding, workers):
    with pytest.raises(ValueError):
        responding(RecordingRedactor(), workers=workers)


def accept_failing(failures):
    original = socket.socket.accept

    def accept(self):
        if failures:
            raise failures.pop(0)
        return original(self)

    return accept


def connection_closed_by_server(path):
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
        client.settimeout(5)
        client.connect(str(path))
        return client.recv(1) == b""


def relays_drained(server):
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        with server._relays_lock:
            if not server._relays:
                return True
        time.sleep(0.01)
    return False


def warnings(caplog, text):
    return [record.getMessage() for record in caplog.records if text in record.getMessage()]


def test_accept_survives_emfile(running, workdir, monkeypatch, caplog):
    caplog.set_level(logging.WARNING)
    failures = [OSError(errno.EMFILE, "Too many open files") for _ in range(3)]
    monkeypatch.setattr(socket.socket, "accept", accept_failing(failures))
    server = running(RecordingProcessor())
    assert call(workdir / "s" / "decide.sock").error.reason == "out_of_scope"
    assert failures == []
    assert server._accepting.is_alive() and not server.failed.is_set()
    assert warnings(caplog, "could not take") == [
        "could not take 1 processor connections since the last report (1 since start):"
        " [Errno 24] Too many open files; retrying"
    ]


def test_an_accept_thread_that_cannot_start_releases_everything_the_start_took(
    running, workdir, private_dir, monkeypatch
):
    original = threading.Thread.start

    def start(self):
        if self.name == "ext-mcp-accept":
            raise RuntimeError("cannot start accept thread")
        original(self)

    monkeypatch.setattr(threading.Thread, "start", start)
    server = ProcessorServer(
        request_handlers(RecordingProcessor()),
        workdir / "s" / "decide.sock",
        private_dir,
        gateway_uid=UID,
        socket_gid=GID,
    )
    with pytest.raises(RuntimeError, match="cannot start accept thread"):
        server.start()
    assert server._listener is None
    assert server._grpc is None
    assert server._lock_fd is None
    assert not (workdir / "s" / "decide.sock").exists()
    monkeypatch.setattr(threading.Thread, "start", original)
    running(RecordingProcessor())
    assert call(workdir / "s" / "decide.sock").error.reason == "out_of_scope"


def new_server(workdir, private_dir):
    return ProcessorServer(
        request_handlers(RecordingProcessor()),
        workdir / "s" / "decide.sock",
        private_dir,
        gateway_uid=UID,
        socket_gid=GID,
    )


def accept_threads():
    return [thread for thread in threading.enumerate() if thread.name == "ext-mcp-accept" and thread.is_alive()]


def test_an_exception_after_the_accept_thread_launched_joins_it_before_releasing(workdir, private_dir, monkeypatch):
    original = threading.Thread.start

    def start(self):
        original(self)
        if self.name == "ext-mcp-accept":
            raise KeyboardInterrupt("interrupted after launch")

    monkeypatch.setattr(threading.Thread, "start", start)
    server = new_server(workdir, private_dir)
    with pytest.raises(KeyboardInterrupt):
        server.start()
    assert accept_threads() == []
    assert server._listener is None and server._lock_fd is None


def test_a_failing_close_step_does_not_skip_the_others_and_keeps_the_start_error(workdir, private_dir, monkeypatch):
    def refuse_unlink(path, identity):
        raise PermissionError("unlink denied")

    monkeypatch.setattr(server_module, "unlink_if_same", refuse_unlink)
    stopped = []
    original_grpc = server_module._grpc_server

    def recording_grpc(*args):
        server = original_grpc(*args)
        original_stop = server.stop
        server.stop = lambda grace: (stopped.append(grace), original_stop(grace))[1]
        return server

    monkeypatch.setattr(server_module, "_grpc_server", recording_grpc)
    original_start = threading.Thread.start

    def start(self):
        if self.name == "ext-mcp-accept":
            raise RuntimeError("cannot start accept thread")
        original_start(self)

    monkeypatch.setattr(threading.Thread, "start", start)
    server = new_server(workdir, private_dir)
    with pytest.raises(RuntimeError, match="cannot start accept thread") as caught:
        server.start()
    assert any("unlink denied" in note for note in caught.value.__notes__)
    assert stopped == [None]
    assert server._grpc is None and server._lock_fd is None


def test_a_grpc_server_that_fails_to_start_is_stopped(workdir, private_dir, monkeypatch):
    made = []
    real = grpc.server

    def fake(*args, **kwargs):
        server = real(*args, **kwargs)
        stops = []
        server.start = lambda: (_ for _ in ()).throw(RuntimeError("grpc start failed"))
        original_stop = server.stop
        server.stop = lambda grace: (stops.append(grace), original_stop(grace))[1]
        made.append(stops)
        return server

    monkeypatch.setattr(grpc, "server", fake)
    server = new_server(workdir, private_dir)
    with pytest.raises(RuntimeError, match="grpc start failed"):
        server.start()
    assert made == [[0]]
    assert server._lock_fd is None


SERVE_THREAD_REFUSED = """
import pathlib, sys, tempfile, threading
import grpc._server as grpc_server
from agent_bailiff.adapters.agentgateway import server as processor_server

original = threading.Thread.start


def start(self):
    if getattr(self, "_target", None) is grpc_server._serve:
        raise RuntimeError("serve thread refused")
    original(self)


threading.Thread.start = start
path = pathlib.Path(tempfile.mkdtemp(prefix="bg-", dir="/tmp")) / "grpc.sock"
try:
    processor_server._grpc_server({}, path, 2, 2)
except RuntimeError as exc:
    print(exc)
    for note in getattr(exc, "__notes__", []):
        print(note)
    sys.exit(0)
sys.exit(3)
"""


def test_a_grpc_server_whose_serve_thread_cannot_start_fails_start_without_hanging():
    environment = {**os.environ, "PYTHONPATH": os.pathsep.join(sys.path)}
    try:
        result = subprocess.run(
            [sys.executable, "-c", SERVE_THREAD_REFUSED],
            capture_output=True,
            text=True,
            timeout=30,
            env=environment,
        )
    except subprocess.TimeoutExpired:
        pytest.fail("starting a gRPC server whose serve thread cannot start hung")
    assert result.returncode == 0, result.stderr
    first, *notes = result.stdout.splitlines()
    assert first == "serve thread refused"
    assert notes == [
        f"the gRPC server did not stop within {server_module.GRPC_ABORT_STOP_SECONDS} s;"
        " its socket stays bound until the process exits"
    ]


def test_a_grpc_stop_that_raises_is_attached_to_the_start_error(monkeypatch):
    real = grpc.server

    def fake(*args, **kwargs):
        server = real(*args, **kwargs)

        def refuse_start():
            raise RuntimeError("grpc start failed")

        def refuse_stop(grace):
            raise ValueError("stop failed")

        server.start = refuse_start
        server.stop = refuse_stop
        return server

    monkeypatch.setattr(grpc, "server", fake)
    with pytest.raises(RuntimeError, match="grpc start failed") as caught:
        server_module._grpc_server({}, Path(tempfile.mkdtemp(prefix="bg-", dir="/tmp")) / "g.sock", 2, 2)
    assert any("stop failed" in note for note in caught.value.__notes__)


def test_an_interrupted_accept_join_keeps_the_lock_and_a_second_close_finishes(workdir, private_dir, monkeypatch):
    server = new_server(workdir, private_dir)
    server.start()
    original = threading.Thread.join
    interrupted = []

    def join(self, timeout=None):
        if self.name == "ext-mcp-accept" and not interrupted:
            interrupted.append(self)
            raise KeyboardInterrupt("interrupted join")
        original(self, timeout)

    monkeypatch.setattr(threading.Thread, "join", join)
    with pytest.raises(KeyboardInterrupt):
        server.close()
    assert server._accepting is not None and server._lock_fd is not None
    server.close()
    assert accept_threads() == []
    assert server._accepting is None and server._lock_fd is None


@pytest.mark.parametrize("refused", [0, 1], ids=["first_pump", "second_pump"])
def test_relay_thread_start_failure_closes_connection(running, workdir, monkeypatch, caplog, refused):
    caplog.set_level(logging.WARNING)
    original = threading.Thread.start
    relay_starts = []

    def start(self):
        if self.name == "ext-mcp-relay":
            relay_starts.append(self)
            if len(relay_starts) == refused + 1:
                raise RuntimeError("can't start new thread")
        original(self)

    monkeypatch.setattr(threading.Thread, "start", start)
    server = running(RecordingProcessor())
    assert connection_closed_by_server(workdir / "s" / "decide.sock")
    assert relays_drained(server)
    assert call(workdir / "s" / "decide.sock").error.reason == "out_of_scope"
    assert server._accepting.is_alive() and not server.failed.is_set()
    assert warnings(caplog, "relay thread") == [
        "refused 1 processor connections whose relay thread could not start since the last report (1 since start)"
    ]


def test_an_upstream_socket_that_cannot_open_refuses_only_that_connection(running, workdir, monkeypatch, caplog):
    caplog.set_level(logging.WARNING)
    original = socket.socket.__init__
    failures = [OSError(errno.EMFILE, "Too many open files")]

    def init(self, *args, **kwargs):
        if threading.current_thread().name == "ext-mcp-accept" and "fileno" not in kwargs and failures:
            raise failures.pop(0)
        original(self, *args, **kwargs)

    monkeypatch.setattr(socket.socket, "__init__", init)
    server = running(RecordingProcessor())
    assert connection_closed_by_server(workdir / "s" / "decide.sock")
    assert call(workdir / "s" / "decide.sock").error.reason == "out_of_scope"
    assert server._accepting.is_alive() and not server.failed.is_set()
    assert len(warnings(caplog, "could not take")) == 1


def test_unrecoverable_accept_error_marks_failed(running, workdir, monkeypatch):
    monkeypatch.setattr(socket.socket, "accept", accept_failing([OSError(errno.EBADF, "Bad file descriptor")]))
    stop = threading.Event()
    server = running(RecordingProcessor(), stop=stop)
    assert stop.wait(5)
    assert server.failed.is_set()
    assert server.failure == (
        f"the processor socket {workdir / 's' / 'decide.sock'} stopped accepting connections:"
        " [Errno 9] Bad file descriptor"
    )


@pytest.mark.parametrize("errno_value", [errno.ECONNABORTED, errno.ENFILE, errno.ENOBUFS, errno.ENOMEM])
def test_transient_accept_errors_do_not_stop_the_socket(running, workdir, monkeypatch, errno_value):
    failures = [OSError(errno_value, os.strerror(errno_value))]
    monkeypatch.setattr(socket.socket, "accept", accept_failing(failures))
    server = running(RecordingProcessor())
    assert call(workdir / "s" / "decide.sock").error.reason == "out_of_scope"
    assert failures == [] and not server.failed.is_set()


def _ignore_errors(function):
    try:
        function()
    except grpc.RpcError:
        pass
