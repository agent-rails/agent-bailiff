import json
import os
import shutil
import sys
import tempfile
import threading
import time
from collections.abc import Iterator
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest
from opentelemetry.exporter.otlp.proto.http.trace_exporter import OTLPSpanExporter
from opentelemetry.proto.collector.trace.v1.trace_service_pb2 import (
    ExportTraceServiceRequest,
    ExportTraceServiceResponse,
)
from opentelemetry.sdk.resources import Resource
from opentelemetry.sdk.trace import ReadableSpan
from opentelemetry.sdk.trace.export import SpanExporter, SpanExportResult
from opentelemetry.trace import SpanContext, SpanKind, StatusCode, TraceFlags
from test_docket import make_entry
from test_docket_report import GRANT_WRITERS, PINS, WRITERS, Docket
from test_effector import EFFECTOR_TOKEN, NOW, FakeTransport, effector, release_for, scale_params

from agent_bailiff import cli
from agent_bailiff.docket import DocketCorrupt, Grant
from agent_bailiff.docket.entry import Head, Record
from agent_bailiff.docket.follower import CheckpointMismatch, FollowerLocked, load_checkpoint
from agent_bailiff.docket.manifest import Base, Manifest, manifest_path, segment_path, write_manifest
from agent_bailiff.docket.otlp import DocketExporter, ExportFailed, OtlpHttpExporter, span_id_for, to_span
from agent_bailiff.docket.report import RELEASED
from agent_bailiff.docket.sink import VerifiedLine, build_kid_index

INDEX = build_kid_index(WRITERS)
GRANT_INDEX = build_kid_index(GRANT_WRITERS, {"issuer"})
TRACE = "0af7651916cd43dd8448eb211c80319c"


class Collector:
    def __init__(self) -> None:
        self.requests: list[ExportTraceServiceRequest] = []
        self.reply = b""
        self.status = 200
        collector = self

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self) -> None:
                body = self.rfile.read(int(self.headers["Content-Length"]))
                request = ExportTraceServiceRequest()
                request.ParseFromString(body)
                collector.requests.append(request)
                self.send_response(collector.status)
                if collector.status in (301, 302, 307, 308):
                    self.send_header("Location", "https://elsewhere.invalid/v1/traces")
                self.send_header("Content-Type", "application/x-protobuf")
                self.send_header("Content-Length", str(len(collector.reply)))
                self.end_headers()
                self.wfile.write(collector.reply)

            def log_message(self, format: str, *args: object) -> None:
                pass

        self.server = HTTPServer(("127.0.0.1", 0), Handler)
        self.endpoint = f"http://127.0.0.1:{self.server.server_port}/v1/traces"

    def spans(self):
        return [
            span
            for request in self.requests
            for resource in request.resource_spans
            for scope in resource.scope_spans
            for span in scope.spans
        ]


class FakeExporter(SpanExporter):
    def __init__(self, failures=0, during=None):
        self.batches: list[list[ReadableSpan]] = []
        self.failures = failures
        self.attempts = 0
        self.during = during

    def export(self, spans):
        self.attempts += 1
        if self.during is not None:
            self.during(self)
        if self.failures:
            self.failures -= 1
            return SpanExportResult.FAILURE
        self.batches.append(list(spans))
        return SpanExportResult.SUCCESS

    def shutdown(self):
        pass

    def entry_ids(self):
        return [span.attributes["bailiff.entry_id"] for batch in self.batches for span in batch]


@pytest.fixture
def collector() -> Iterator[Collector]:
    stub = Collector()
    thread = threading.Thread(target=stub.server.serve_forever, daemon=True)
    thread.start()
    yield stub
    stub.server.shutdown()
    stub.server.server_close()


@pytest.fixture
def workdir():
    path = Path(tempfile.mkdtemp(prefix="bo-", dir="/tmp"))
    yield path
    shutil.rmtree(path)


@pytest.fixture
def docket(workdir):
    path = workdir / "docket.log"
    path.touch(mode=0o600)
    return Docket(path)


@pytest.fixture
def checkpoint(workdir):
    directory = workdir / "exporter"
    directory.mkdir(mode=0o700)
    return directory / "checkpoint.json"


def fill(docket, count, start=1):
    for number in range(start, start + count):
        docket.append("decide", make_entry(number, trace_id=TRACE))


def export(docket, checkpoint, exporter, index=INDEX, **options):
    stop = threading.Event()
    return DocketExporter(docket.path, index, checkpoint, exporter, **options).run(stop, follow=False)


def verified(record, line=1):
    return VerifiedLine(line=line, record=record, start=0, end=len(record.token) + 1)


def test_sdk_exports_a_span_with_the_given_ids(collector):
    trace_id = 0x0AF7651916CD43DD8448EB211C80319C
    span_id = 0x00F067AA0BA902B7
    parent_id = 0x1111111111111111
    span = ReadableSpan(
        name="decide",
        context=SpanContext(trace_id, span_id, is_remote=False, trace_flags=TraceFlags(TraceFlags.SAMPLED)),
        parent=SpanContext(trace_id, parent_id, is_remote=False, trace_flags=TraceFlags(TraceFlags.SAMPLED)),
        start_time=1_700_000_000_000_000_000,
        end_time=1_700_000_000_000_000_000,
        attributes={"bailiff.decision": "allow"},
        kind=SpanKind.INTERNAL,
        resource=Resource.create({"service.name": "agent-bailiff-docket"}),
    )
    exporter = OTLPSpanExporter(endpoint=collector.endpoint, timeout=5)

    assert exporter.export([span]) is SpanExportResult.SUCCESS

    exported = collector.requests[0].resource_spans[0].scope_spans[0].spans[0]
    assert exported.trace_id == trace_id.to_bytes(16, "big")
    assert exported.span_id == span_id.to_bytes(8, "big")
    assert exported.parent_span_id == parent_id.to_bytes(8, "big")
    assert exported.start_time_unix_nano == 1_700_000_000_000_000_000
    assert exported.end_time_unix_nano == 1_700_000_000_000_000_000


def test_span_ids_derive_from_the_docket_ids(docket):
    record = docket.append("decide", make_entry(1, trace_id=TRACE, parent_entry="e-0"))
    span = to_span(verified(record))
    assert span.context.trace_id == int(TRACE, 16)
    assert span.context.span_id == span_id_for("e-1") == to_span(verified(record)).context.span_id
    assert span.parent.span_id == span_id_for("e-0")
    assert span.parent.trace_id == int(TRACE, 16)
    assert span.end_time == (make_entry(1).at) * 1_000_000_000
    assert span.start_time == span.end_time - 4_000_000
    assert span.resource.attributes["service.name"] == "agent-bailiff-decide"


def test_a_root_entry_has_no_parent(docket):
    record = docket.append("decide", make_entry(1, trace_id=TRACE))
    assert to_span(verified(record)).parent is None


@pytest.mark.parametrize("trace_id", ["trace-1", "0" * 32, TRACE.upper(), TRACE + "0"])
def test_a_trace_id_that_is_not_w3c_is_mapped_and_not_exported(docket, trace_id):
    record = docket.append("decide", make_entry(1, trace_id=trace_id))
    span = to_span(verified(record))
    assert span.context.trace_id != 0
    assert span.context.trace_id != int(TRACE, 16)
    assert span.attributes["bailiff.trace_id_mapped"] is True
    assert trace_id not in [value for value in span.attributes.values() if isinstance(value, str)]


def test_a_mapped_trace_id_is_stable_per_entry(docket):
    first = to_span(verified(docket.append("decide", make_entry(1, trace_id="x"))))
    second = to_span(verified(docket.append("decide", make_entry(1, trace_id="y"))))
    assert first.context.trace_id == second.context.trace_id


def test_span_attributes_carry_the_record_but_never_arguments(docket):
    record = docket.append("decide", make_entry(1, trace_id=TRACE))
    attributes = to_span(verified(record)).attributes
    assert attributes["bailiff.args_digest"] == "digest-1"
    assert attributes["bailiff.docket.hash"] == record.hash
    assert attributes["bailiff.docket.writer"] == "decide"
    assert attributes["bailiff.handle.task"] == "root-1"
    assert attributes["gen_ai.operation.name"] == "execute_tool"
    assert attributes["gen_ai.tool.name"] == "github.create_issue"
    assert not [name for name in attributes if "argument" in name]
    assert "bailiff.note" not in attributes


def test_span_attributes_carry_credential_exceptions_only_when_present(docket):
    plain = docket.append("custodian", make_entry(1, trace_id=TRACE))
    marked = docket.append("custodian", make_entry(2, trace_id=TRACE, credential_exceptions=("unredactable",)))
    assert "bailiff.credential_exceptions" not in to_span(verified(plain)).attributes
    assert to_span(verified(marked)).attributes["bailiff.credential_exceptions"] == ["unredactable"]


def test_a_release_is_labelled_outcome_unknown(docket):
    record = docket.append("custodian", make_entry(1, trace_id=TRACE, decision="release", performed=True))
    assert to_span(verified(record)).attributes["bailiff.note"] == RELEASED


def test_a_refusal_is_an_error_span_with_its_reason(docket):
    record = docket.append("decide", make_entry(1, trace_id=TRACE, decision="refuse", reason="out_of_scope"))
    span = to_span(verified(record))
    assert span.status.status_code is StatusCode.ERROR
    assert span.attributes["error.type"] == "out_of_scope"


def test_an_effector_refusal_is_an_error_span_under_its_release(tmp_path):
    token_file = tmp_path / "token"
    token_file.write_text(EFFECTOR_TOKEN)
    os.chmod(token_file, 0o600)
    instance, _, effector_docket = effector(token_file, rbac_healthy=False)
    instance.call(scale_params(), release_for(), NOW + 2)
    [entry] = effector_docket.entries
    span = to_span(verified(Record("effector.homelab", 1, None, entry, "k", "t")))
    assert span.status.status_code is StatusCode.ERROR
    assert span.attributes["error.type"] == "rbac_unverified"
    assert span.attributes["bailiff.handle.task"] == "task-1"
    assert span.parent.span_id == span_id_for("f" * 32)


def test_a_refused_effector_outcome_is_an_error_span_with_its_reason(tmp_path):
    token_file = tmp_path / "token"
    token_file.write_text(EFFECTOR_TOKEN)
    os.chmod(token_file, 0o600)
    instance, _, effector_docket = effector(token_file, FakeTransport(status=403))
    instance.call(scale_params(), release_for(), NOW + 2)
    attempt, outcome = effector_docket.entries
    span = to_span(verified(Record("effector.homelab", 2, None, outcome, "k", "t")))
    assert (outcome.decision, outcome.outcome) == ("outcome", "refused")
    assert span.status.status_code is StatusCode.ERROR
    assert span.attributes["error.type"] == "403"
    attempt_span = to_span(verified(Record("effector.homelab", 1, None, attempt, "k", "t")))
    assert attempt_span.status.status_code is StatusCode.UNSET


def test_export_ships_every_record_in_batches_and_checkpoints(docket, checkpoint):
    fill(docket, 5)
    exporter = FakeExporter()
    assert export(docket, checkpoint, exporter, batch_size=2) == 5
    assert [len(batch) for batch in exporter.batches] == [2, 2, 1]
    assert exporter.entry_ids() == [f"e-{n}" for n in range(1, 6)]
    saved = load_checkpoint(checkpoint)
    assert saved.entries == 5 and saved.offset == docket.path.stat().st_size
    assert saved.heads["decide"].hash == docket.records[-1].hash
    assert saved.last_hash == docket.records[-1].hash and saved.first_hash == docket.records[0].hash
    assert checkpoint.stat().st_mode & 0o777 == 0o600


def grant(docket, number):
    return docket.grant(Grant(grant_id=f"g-{number}", at=1_700_000_000 + number, root_token="root.token"))


def test_grants_are_skipped_and_the_checkpoint_passes_them(docket, checkpoint):
    fill(docket, 2)
    grant(docket, 3)
    fill(docket, 1, start=4)
    exporter = FakeExporter()
    assert export(docket, checkpoint, exporter, GRANT_INDEX, batch_size=2) == 4
    assert [len(batch) for batch in exporter.batches] == [2, 1]
    assert exporter.entry_ids() == ["e-1", "e-2", "e-4"]
    saved = load_checkpoint(checkpoint)
    assert saved.entries == 4 and saved.offset == docket.path.stat().st_size
    assert saved.heads["issuer"].hash == docket.records[2].hash


def test_a_batch_of_only_grants_advances_the_checkpoint(docket, checkpoint, caplog):
    grant(docket, 1)
    grant(docket, 2)
    exporter = FakeExporter()
    with caplog.at_level("INFO", logger="agent_bailiff.docket.otlp"):
        assert export(docket, checkpoint, exporter, GRANT_INDEX) == 2
    assert exporter.attempts == 0
    assert "lines 1-2 hold no entries to export" in caplog.text
    saved = load_checkpoint(checkpoint)
    assert saved.entries == 2 and saved.last_hash == docket.records[-1].hash
    fill(docket, 1, start=3)
    assert export(docket, checkpoint, exporter, GRANT_INDEX) == 1
    assert exporter.entry_ids() == ["e-3"]


def test_a_grant_has_no_span(docket):
    record = grant(docket, 1)
    with pytest.raises(ValueError, match="is not an entry"):
        to_span(verified(record))


def test_resume_exports_only_new_records(docket, checkpoint):
    fill(docket, 3)
    export(docket, checkpoint, FakeExporter())
    fill(docket, 2, start=4)
    docket.append("custodian", make_entry(6, trace_id=TRACE, hop="custodian", component="custodian"))
    exporter = FakeExporter()
    assert export(docket, checkpoint, exporter) == 3
    assert exporter.entry_ids() == ["e-4", "e-5", "e-6"]
    assert export(docket, checkpoint, FakeExporter()) == 0


def test_an_empty_docket_exports_nothing_and_writes_no_checkpoint(docket, checkpoint):
    assert export(docket, checkpoint, FakeExporter()) == 0
    assert not checkpoint.exists()


def test_a_failed_batch_is_retried_and_the_checkpoint_waits(docket, checkpoint):
    fill(docket, 2)
    seen = []
    exporter = FakeExporter(failures=2, during=lambda _: seen.append(checkpoint.exists()))
    assert export(docket, checkpoint, exporter, max_failures=3) == 2
    assert exporter.attempts == 3 and seen == [False, False, False]
    assert load_checkpoint(checkpoint).entries == 2


def test_export_exits_after_max_failures_with_the_checkpoint_unchanged(docket, checkpoint):
    fill(docket, 2)
    export(docket, checkpoint, FakeExporter(), batch_size=1)
    before = checkpoint.read_bytes()
    fill(docket, 1, start=3)
    exporter = FakeExporter(failures=10)
    with pytest.raises(ExportFailed, match="lines 3-3 were not exported after 3 attempts"):
        export(docket, checkpoint, exporter, max_failures=3)
    assert exporter.attempts == 3
    assert checkpoint.read_bytes() == before


def test_a_torn_tail_is_left_for_the_next_pass(docket, checkpoint):
    fill(docket, 2)
    whole = docket.path.read_bytes()
    first_line = whole.split(b"\n")[0]
    with open(docket.path, "ab") as stream:
        stream.write(first_line[:40])
    exporter = FakeExporter()
    assert export(docket, checkpoint, exporter) == 2
    assert load_checkpoint(checkpoint).offset == len(whole)


def test_a_corrupt_record_stops_the_export_after_the_verified_prefix(docket, checkpoint):
    fill(docket, 2)
    with open(docket.path, "ab") as stream:
        stream.write(b"not-a-token\n")
    exporter = FakeExporter()
    with pytest.raises(DocketCorrupt):
        export(docket, checkpoint, exporter)
    assert exporter.entry_ids() == ["e-1", "e-2"]
    assert load_checkpoint(checkpoint).entries == 2


def test_a_pass_reads_only_up_to_the_size_at_its_start(docket, checkpoint):
    fill(docket, 2)
    added = []

    def grow(_):
        if not added:
            added.append(docket.append("decide", make_entry(3, trace_id=TRACE)))

    exporter = FakeExporter(during=grow)
    assert export(docket, checkpoint, exporter, batch_size=1) == 2
    assert exporter.entry_ids() == ["e-1", "e-2"]
    assert export(docket, checkpoint, FakeExporter()) == 1


def test_stop_drains_the_batch_in_flight_then_exits(docket, checkpoint):
    fill(docket, 4)
    stop = threading.Event()
    exporter = FakeExporter(during=lambda _: stop.set())
    runner = DocketExporter(docket.path, INDEX, checkpoint, exporter, batch_size=2)
    assert runner.run(stop, follow=True) == 2
    assert exporter.entry_ids() == ["e-1", "e-2"]
    assert load_checkpoint(checkpoint).entries == 2


def test_follow_waits_for_new_records(docket, checkpoint):
    fill(docket, 1)
    stop = threading.Event()
    exporter = FakeExporter()
    runner = DocketExporter(docket.path, INDEX, checkpoint, exporter, poll_interval=0.01)
    thread = threading.Thread(target=runner.run, args=(stop,), kwargs={"follow": True})
    thread.start()
    try:
        fill(docket, 1, start=2)
        for _ in range(500):
            if len(exporter.entry_ids()) == 2:
                break
            threading.Event().wait(0.01)
    finally:
        stop.set()
        thread.join(5)
    assert exporter.entry_ids() == ["e-1", "e-2"]


def test_a_replaced_docket_is_refused(docket, checkpoint):
    fill(docket, 2)
    export(docket, checkpoint, FakeExporter())
    other = Docket(docket.path.with_name("replacement.log"))
    other.append("custodian", make_entry(1, hop="custodian", component="custodian"))
    other.append("custodian", make_entry(2, hop="custodian", component="custodian"))
    other.append("custodian", make_entry(3, hop="custodian", component="custodian"))
    os.replace(other.path, docket.path)
    with pytest.raises(CheckpointMismatch, match="first record"):
        export(docket, checkpoint, FakeExporter())


def test_a_truncated_docket_is_refused(docket, checkpoint):
    fill(docket, 2)
    export(docket, checkpoint, FakeExporter())
    os.truncate(docket.path, 10)
    with pytest.raises(CheckpointMismatch, match="shorter"):
        export(docket, checkpoint, FakeExporter())


def test_a_rewritten_docket_of_the_same_length_is_refused(docket, checkpoint):
    fill(docket, 2)
    export(docket, checkpoint, FakeExporter())
    with open(docket.path, "r+b") as stream:
        stream.seek(5)
        stream.write(b"X")
    with pytest.raises(CheckpointMismatch, match="first record"):
        export(docket, checkpoint, FakeExporter())


def test_a_checkpoint_with_a_loose_mode_is_refused(docket, checkpoint):
    fill(docket, 1)
    export(docket, checkpoint, FakeExporter())
    os.chmod(checkpoint, 0o644)
    with pytest.raises(PermissionError, match="mode 0600"):
        export(docket, checkpoint, FakeExporter())


@pytest.mark.parametrize(
    "change",
    [
        {"version": 3},
        {"version": 1},
        {"segment": 0},
        {"segment": True},
        {"extra": 1},
        {"offset": -1},
        {"entries": 0},
        {"heads": {}},
        {"heads": {"decide": {"seq": 0, "hash": "h"}}},
        {"first_hash": ""},
    ],
)
def test_a_malformed_checkpoint_is_refused(docket, checkpoint, change):
    fill(docket, 1)
    export(docket, checkpoint, FakeExporter())
    document = {**json.loads(checkpoint.read_text()), **change}
    checkpoint.write_text(json.dumps(document))
    with pytest.raises(ValueError):
        export(docket, checkpoint, FakeExporter())


def test_export_failure_says_how_to_skip_one_record(docket, checkpoint):
    fill(docket, 1)
    with pytest.raises(ExportFailed, match="--batch-size 1 and pass its line to --skip-line"):
        export(docket, checkpoint, FakeExporter(failures=10), max_failures=1)


def test_a_skipped_line_is_exported_as_a_marker_and_checkpointed(docket, checkpoint, caplog):
    fill(docket, 1)
    export(docket, checkpoint, FakeExporter())
    fill(docket, 2, start=2)
    exporter = FakeExporter()
    before = time.time_ns()
    assert export(docket, checkpoint, exporter, skip_line=2) == 2
    [marker, after] = exporter.batches[0]
    assert marker.start_time == marker.end_time >= before
    assert marker.attributes["bailiff.entry_at"] == docket.records[1].entry.at
    assert marker.name == "docket export_skipped" and marker.status.status_code is StatusCode.ERROR
    assert marker.attributes["bailiff.export_skipped"] is True
    assert marker.attributes["bailiff.docket.line"] == 2
    assert marker.attributes["bailiff.docket.hash"] == docket.records[1].hash
    assert marker.context.span_id == span_id_for("e-2")
    assert "bailiff.principal" not in marker.attributes
    assert after.attributes["bailiff.entry_id"] == "e-3" and "bailiff.export_skipped" not in after.attributes
    assert load_checkpoint(checkpoint).entries == 3
    assert "line 2 (writer decide seq 2) is exported as a skipped marker" in caplog.text


@pytest.mark.parametrize("line", [1, 3])
def test_a_skip_line_that_is_not_next_exports_nothing(docket, checkpoint, line):
    fill(docket, 1)
    export(docket, checkpoint, FakeExporter())
    fill(docket, 2, start=2)
    before = checkpoint.read_bytes()
    exporter = FakeExporter()
    with pytest.raises(ExportFailed, match=f"--skip-line {line} is not the next line to export, which is line 2"):
        export(docket, checkpoint, exporter, skip_line=line)
    assert exporter.attempts == 0 and checkpoint.read_bytes() == before


def test_a_skip_line_past_the_end_is_refused(docket, checkpoint):
    fill(docket, 2)
    export(docket, checkpoint, FakeExporter())
    with pytest.raises(ExportFailed, match="line 3 was not reached; nothing was skipped"):
        export(docket, checkpoint, FakeExporter(), skip_line=3)


def test_a_stopped_follow_that_never_reached_the_skip_line_fails(docket, checkpoint):
    fill(docket, 2)
    export(docket, checkpoint, FakeExporter())
    stop = threading.Event()
    stop.set()
    exporter = DocketExporter(docket.path, INDEX, checkpoint, FakeExporter(), skip_line=3)
    with pytest.raises(ExportFailed, match="line 3 was not reached; nothing was skipped"):
        exporter.run(stop, follow=True)


def test_cli_exports_once_to_an_otlp_endpoint(docket, checkpoint, workdir, collector, capsys):
    fill(docket, 3)
    pin = workdir / "decide.pub.json"
    pin.write_text(json.dumps(PINS["decide"].to_document()))
    arguments = [
        "docket",
        "export",
        "--docket",
        str(docket.path),
        "--pin",
        str(pin),
        "--checkpoint",
        str(checkpoint),
        "--otlp",
        collector.endpoint,
        "--once",
    ]
    assert cli.main(arguments) == 0
    assert "3 records exported" in capsys.readouterr().err
    assert [span.span_id for span in collector.spans()] == [
        span_id_for(f"e-{n}").to_bytes(8, "big") for n in range(1, 4)
    ]
    assert cli.main(arguments) == 0
    assert "0 records exported" in capsys.readouterr().err
    assert len(collector.spans()) == 3


def test_cli_skip_line_exports_a_marker(docket, checkpoint, workdir, collector, capsys):
    fill(docket, 2)
    pin = workdir / "decide.pub.json"
    pin.write_text(json.dumps(PINS["decide"].to_document()))
    arguments = ["docket", "export", "--docket", str(docket.path), "--pin", str(pin)]
    arguments += ["--checkpoint", str(checkpoint), "--otlp", collector.endpoint, "--once", "--skip-line", "1"]
    assert cli.main(arguments) == 0
    assert "2 records exported" in capsys.readouterr().err
    [marker, record] = collector.spans()
    assert marker.name == "docket export_skipped" and record.name != "docket export_skipped"


@pytest.mark.parametrize("endpoint", ["ftp://host/v1/traces", "http:///v1/traces", "http://user:pw@host/v1/traces"])
def test_cli_refuses_a_bad_endpoint(docket, checkpoint, workdir, capsys, endpoint):
    pin = workdir / "decide.pub.json"
    pin.write_text(json.dumps(PINS["decide"].to_document()))
    arguments = ["docket", "export", "--docket", str(docket.path), "--pin", str(pin)]
    arguments += ["--checkpoint", str(checkpoint), "--otlp", endpoint, "--once"]
    assert cli.main(arguments) == 1
    assert "--otlp must be an http or https URL" in capsys.readouterr().err


def partial_success(rejected, message=""):
    reply = ExportTraceServiceResponse()
    reply.partial_success.rejected_spans = rejected
    reply.partial_success.error_message = message
    return reply.SerializeToString()


def test_a_partial_rejection_fails_without_retry_and_keeps_the_checkpoint(docket, checkpoint, collector):
    fill(docket, 3)
    collector.reply = partial_success(1, "span 2 has an invalid attribute")
    exporter = OtlpHttpExporter(collector.endpoint, timeout=5)

    with pytest.raises(ExportFailed) as failure:
        export(docket, checkpoint, exporter, max_failures=5)

    assert "lines 1-3: the backend rejected 1 of the spans: span 2 has an invalid attribute" in str(failure.value)
    assert "not retried" in str(failure.value) and "--skip-line" in str(failure.value)
    assert len(collector.requests) == 1
    assert not checkpoint.exists()


def test_a_partial_success_warning_without_rejections_is_exported_and_logged(docket, checkpoint, collector, caplog):
    fill(docket, 2)
    collector.reply = partial_success(0, "attribute truncated\x1b[2J")
    exporter = OtlpHttpExporter(collector.endpoint, timeout=5)

    with caplog.at_level("WARNING", logger="agent_bailiff.docket.otlp"):
        assert export(docket, checkpoint, exporter) == 2

    assert load_checkpoint(checkpoint).entries == 2
    assert "the backend accepted the batch with a warning: attribute truncated\\x1b[2J" in caplog.text


def test_a_reply_that_is_not_an_otlp_response_fails_the_export(docket, checkpoint, collector):
    fill(docket, 1)
    collector.reply = b"\xff\xff\xff"
    exporter = OtlpHttpExporter(collector.endpoint, timeout=5)

    with pytest.raises(ExportFailed, match="were not exported after 2 attempts"):
        export(docket, checkpoint, exporter, max_failures=2)

    assert not checkpoint.exists()


@pytest.mark.parametrize("status", [201, 202, 204, 302, 307])
def test_a_success_status_other_than_200_fails_without_retry(docket, checkpoint, collector, status):
    fill(docket, 2)
    collector.status = status
    collector.reply = b"" if status == 204 else partial_success(1)
    exporter = OtlpHttpExporter(collector.endpoint, timeout=5)

    with pytest.raises(ExportFailed, match=f"lines 1-2: the backend answered HTTP {status} instead of 200"):
        export(docket, checkpoint, exporter, max_failures=5)

    assert len(collector.requests) == 1
    assert not checkpoint.exists()


def test_a_long_backend_message_is_cut_before_it_is_escaped(docket, checkpoint, collector):
    fill(docket, 1)
    collector.reply = partial_success(1, "\x1b" * 1_000_000)
    exporter = OtlpHttpExporter(collector.endpoint, timeout=5)

    with pytest.raises(ExportFailed) as failure:
        export(docket, checkpoint, exporter)

    assert "\\x1b" * 200 + "... (1000000 characters)" in str(failure.value)
    assert len(str(failure.value)) < 2000


def test_cli_fails_a_partially_rejected_export(docket, checkpoint, workdir, collector, capsys):
    fill(docket, 2)
    collector.reply = partial_success(2, "quota")
    pin = workdir / "decide.pub.json"
    pin.write_text(json.dumps(PINS["decide"].to_document()))
    arguments = ["docket", "export", "--docket", str(docket.path), "--pin", str(pin)]
    arguments += ["--checkpoint", str(checkpoint), "--otlp", collector.endpoint, "--once"]

    assert cli.main(arguments) == 1

    assert "the backend rejected 2 of the spans: quota" in capsys.readouterr().err
    assert not checkpoint.exists()


def test_a_lasting_torn_tail_is_logged(docket, checkpoint, caplog):
    fill(docket, 1)
    with open(docket.path, "ab") as stream:
        stream.write(b"partial")
    stop = threading.Event()
    ticks = iter([0.0, 10.0, 31.0])

    def clock():
        moment = next(ticks, None)
        if moment is None:
            stop.set()
            return 31.0
        return moment

    runner = DocketExporter(docket.path, INDEX, checkpoint, FakeExporter(), poll_interval=0, clock=clock)
    with caplog.at_level("WARNING", logger="agent_bailiff.docket.otlp"):
        runner.run(stop, follow=True)
    warnings = [record.getMessage() for record in caplog.records]
    assert warnings == ["the line after 1 has been incomplete for 31s; see Torn tail repair in docs/DOCKET.md"]


def test_cli_without_the_otel_extra_says_what_to_install(docket, checkpoint, workdir, capsys, monkeypatch):
    monkeypatch.setitem(sys.modules, "opentelemetry.exporter.otlp.proto.http.trace_exporter", None)
    monkeypatch.delitem(sys.modules, "agent_bailiff.docket.otlp")
    pin = workdir / "decide.pub.json"
    pin.write_text(json.dumps(PINS["decide"].to_document()))
    arguments = ["docket", "export", "--docket", str(docket.path), "--pin", str(pin)]
    arguments += ["--checkpoint", str(checkpoint), "--otlp", "http://127.0.0.1:1/v1/traces", "--once"]
    assert cli.main(arguments) == 1
    assert "needs the otel extra" in capsys.readouterr().err


def test_a_docket_replaced_while_following_is_refused(docket, checkpoint):
    fill(docket, 1)
    stop = threading.Event()
    replaced = []

    def replace(_):
        if not replaced:
            content = docket.path.read_bytes()
            docket.path.unlink()
            docket.path.write_bytes(content)
            replaced.append(True)

    runner = DocketExporter(docket.path, INDEX, checkpoint, FakeExporter(during=replace), poll_interval=0.01)
    errors = []

    def follow():
        try:
            runner.run(stop, follow=True)
        except CheckpointMismatch as exc:
            errors.append(str(exc))

    thread = threading.Thread(target=follow)
    thread.start()
    thread.join(5)
    stop.set()
    thread.join(5)
    assert errors == [f"{docket.path} was replaced while following"]
    assert load_checkpoint(checkpoint).entries == 1


def test_a_second_exporter_on_the_same_checkpoint_is_refused(docket, checkpoint):
    fill(docket, 1)
    attempts = []

    def second(_):
        if not attempts:
            with pytest.raises(FollowerLocked, match="held by another follower"):
                export(docket, checkpoint, FakeExporter())
            attempts.append(True)

    assert export(docket, checkpoint, FakeExporter(during=second)) == 1
    assert attempts == [True]
    assert export(docket, checkpoint, FakeExporter()) == 0


def test_cli_refuses_a_checkpoint_behind_a_removed_segment(docket, checkpoint, workdir, collector, capsys):
    fill(docket, 2)
    export(docket, checkpoint, FakeExporter())
    heads = {writer: Head(*head) for writer, head in docket.heads.items()}
    docket.path.rename(segment_path(docket.path, 1))
    docket.path.touch(mode=0o600)
    write_manifest(manifest_path(docket.path), Manifest("0" * 32, 2, Base(1, 2, heads)))
    pin = workdir / "decide.pub.json"
    pin.write_text(json.dumps(PINS["decide"].to_document()))
    arguments = ["docket", "export", "--docket", str(docket.path), "--pin", str(pin)]
    arguments += ["--checkpoint", str(checkpoint), "--otlp", collector.endpoint, "--once"]
    assert cli.main(arguments) == 1
    assert "segment 1 of" in capsys.readouterr().err
