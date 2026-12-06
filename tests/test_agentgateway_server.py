import os
import shutil
import stat
import tempfile
import threading
import time
from pathlib import Path

import grpc
import pytest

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


CLAIMED = object()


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
    def __init__(self, code):
        self.code = code


class FakeContext:
    def __init__(self):
        self.active = True
        self.asked = threading.Event()

    def is_active(self):
        self.asked.set()
        return self.active

    def abort(self, code, _details):
        raise Aborted(code)


class GatedRedactor:
    def __init__(self):
        self.claim = CLAIMED
        self.claims = []
        self.messages = []
        self.error = None
        self.entered = threading.Semaphore(0)
        self.release = threading.Event()

    def claim_response(self, message):
        self.claims.append(message)
        return self.claim

    def scan_response(self, claimed, message):
        assert claimed is CLAIMED
        self.messages.append(message)
        self.entered.release()
        assert self.release.wait(10)
        if self.error:
            raise self.error
        return passed()


class AdmissionCall:
    def __init__(self, admission, context=None):
        self.context = context or FakeContext()
        self.code = None
        self.thread = threading.Thread(target=self._run, args=(admission,))
        self.thread.start()

    def _run(self, admission):
        try:
            admission.check_response(ext_mcp_pb2.McpResponse(method="tools/call"), self.context)
        except Aborted as aborted:
            self.code = aborted.code

    def join(self):
        self.thread.join(10)
        assert not self.thread.is_alive()


def shed_code(admission):
    with pytest.raises(Aborted) as caught:
        admission.check_response(ext_mcp_pb2.McpResponse(method="tools/call"), FakeContext())
    return caught.value.code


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
    message = ext_mcp_pb2.McpResponse(method="tools/call")
    for _ in range(3):
        assert admission.check_response(message, FakeContext()).error.reason == "response_unmatched"
    redactor.release.set()
    held.join()
    assert (held.code, len(redactor.messages)) == (None, 1)


def test_a_scan_that_raises_returns_both_slots():
    redactor = GatedRedactor()
    redactor.release.set()
    redactor.error = RuntimeError("boom")
    admission = ResponseAdmission(redactor, workers=1, limit=1)
    message = ext_mcp_pb2.McpResponse(method="tools/call")
    for _ in range(2):
        with pytest.raises(RuntimeError):
            admission.check_response(message, FakeContext())
    redactor.error = None
    assert admission.check_response(message, FakeContext()) == passed()


def test_a_shed_response_check_frees_no_slot_it_did_not_take():
    redactor = GatedRedactor()
    admission = ResponseAdmission(redactor, workers=2, limit=2)
    held = [AdmissionCall(admission) for _ in range(2)]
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
        assert admission.check_response(ext_mcp_pb2.McpResponse(method="tools/call"), FakeContext()) == passed()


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


def test_sixteen_response_workers_are_accepted(responding):
    responding(RecordingRedactor(), workers=16)


@pytest.mark.parametrize("workers", [0, 17, True, 1.5])
def test_response_workers_are_one_to_sixteen(responding, workers):
    with pytest.raises(ValueError):
        responding(RecordingRedactor(), workers=workers)


def _ignore_errors(function):
    try:
        function()
    except grpc.RpcError:
        pass
