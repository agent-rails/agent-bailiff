import io
import json
import os
import re
import signal
import subprocess
import sys
from pathlib import Path

import pytest

import agent_bailiff
from agent_bailiff import scan_worker
from agent_bailiff.custodian import echo
from agent_bailiff.scan_worker import (
    HEAD_BYTES,
    JSON_ENCODINGS,
    LENGTH,
    LOCATE,
    LOCATED,
    LOCATED_OFFSET,
    MAX_LOCATED_BYTES,
    MAX_RESULT_BYTES,
    MIN_LOCATED_LENGTH,
    READY,
    SCAN,
    TEXT,
    UNCAUGHT_EXIT,
    UNREADABLE,
    BadFrame,
    Unreadable,
    collect_strings,
    locate_strings,
    read_frame,
    serve,
    write_frame,
)

PACKAGE_ROOT = str(Path(agent_bailiff.__file__).resolve().parent.parent)
LAUNCH = (
    "import sys; sys.path.insert(0, sys.argv.pop(1)); from agent_bailiff import scan_worker; "
    "sys.exit(scan_worker.main(sys.argv[1:]))"
)
STUCK_LAUNCH = (
    "import sys, time; sys.path.insert(0, sys.argv.pop(1)); from agent_bailiff import scan_worker; "
    "scan_worker.collect_strings = lambda result: time.sleep(600); sys.exit(scan_worker.main(sys.argv[1:]))"
)
RAISING_LAUNCH = (
    "import sys; sys.path.insert(0, sys.argv.pop(1)); from agent_bailiff import scan_worker; "
    "scan_worker.collect_strings = lambda result: [][0]; sys.exit(scan_worker.main(sys.argv[1:]))"
)
THREADED_LAUNCH = (
    "import sys, threading; sys.path.insert(0, sys.argv.pop(1)); from agent_bailiff import scan_worker; "
    "threading.Thread(target=threading.Event().wait, daemon=True).start(); sys.exit(scan_worker.main(sys.argv[1:]))"
)
SPINNING_LAUNCH = (
    "import collections, itertools, sys; sys.path.insert(0, sys.argv.pop(1)); from agent_bailiff import scan_worker; "
    "scan_worker.collect_strings = lambda result: collections.deque(itertools.count(), 0); "
    "sys.exit(scan_worker.main(sys.argv[1:]))"
)
OPENING_LAUNCH = (
    "import sys; sys.path.insert(0, sys.argv.pop(1)); from agent_bailiff import scan_worker; "
    "scan_worker.collect_strings = lambda result: open(scan_worker.__file__, 'rb').read(); "
    "sys.exit(scan_worker.main(sys.argv[1:]))"
)
ADDRESS_SPACE_BYTES = 256 * 1024 * 1024
DEADLINE = 5.0
CONFINED = "confined"
UNCONFINED = "unconfined"
SERVED_PID = 4242
linux = pytest.mark.skipif(sys.platform != "linux", reason="seccomp filters install only on Linux")


def strings(document):
    return sorted(collect_strings(json.dumps(document).encode()).split(b"\0"))


def request(result, kind=SCAN):
    return kind + LENGTH.pack(len(result)) + result


def replies(stream):
    stream.seek(0)
    found = []
    while head := stream.read(HEAD_BYTES):
        (length,) = LENGTH.unpack(head[1:])
        found.append((head[:1], stream.read(length)))
    return found


def served(requests):
    out = io.BytesIO()
    code = serve(io.BytesIO(requests), out, DEADLINE, SERVED_PID)
    return code, replies(out)


def test_the_frame_cap_is_the_result_cap():
    assert MAX_RESULT_BYTES == echo.MAX_RESULT_BYTES


def test_keys_and_string_values_are_collected_at_every_depth():
    document = {"content": [{"type": "text", "text": "hello"}], "structuredContent": {"a": [{"b": ["deep"]}]}}
    assert strings(document) == sorted(
        [b"content", b"type", b"text", b"text", b"hello", b"structuredContent", b"a", b"b", b"deep"]
    )


def test_a_key_with_a_non_string_value_is_collected():
    assert strings({"only-a-key": 1, "flag": None, "ratio": 1.5, "on": True}) == sorted(
        [b"only-a-key", b"flag", b"ratio", b"on"]
    )


def test_an_empty_object_collects_nothing():
    assert collect_strings(b"{}") == b""


def test_json_escapes_are_decoded_before_collection():
    assert collect_strings(b'{"text": "a\\/b\\u00e9"}') == b"text\0a/b\xc3\xa9"


def test_a_lone_surrogate_is_collected():
    assert collect_strings(b'{"text": "\\ud800 x"}') == b"text\0\xed\xa0\x80 x"


@pytest.mark.parametrize(
    "raw",
    [
        b"not json",
        b"\xff\xfe\xfd",
        b"[1, 2]",
        b'"text"',
        b'{"a": 1, "a": 2}',
        b'{"a": NaN}',
        b'{"a": Infinity}',
        b'{"a": 1e999}',
        b'{"a": [{"b": 1e999}]}',
        b'{"a": ' + b"[" * 100_000 + b"]" * 100_000 + b"}",
        b'{"a": ' + b"9" * 5000 + b"}",
    ],
)
def test_a_result_the_scan_would_refuse_is_unreadable(raw):
    with pytest.raises(Unreadable):
        collect_strings(raw)


def test_a_frame_round_trips():
    stream = io.BytesIO()
    write_frame(stream, TEXT, b"body")
    assert stream.getvalue() == b"T\0\0\0\x04body"
    assert read_frame(io.BytesIO(request(b"body")), 4) == (SCAN, b"body")


def test_end_of_input_before_a_frame_reads_as_none():
    assert read_frame(io.BytesIO(b""), 4) is None


@pytest.mark.parametrize("raw", [b"S\0\0", request(b"body")[:-1], request(b"body!")])
def test_a_cut_or_oversize_frame_is_refused(raw):
    with pytest.raises(BadFrame):
        read_frame(io.BytesIO(raw), 4)


def test_serving_starts_with_the_parse_limits_and_the_pid():
    code, (ready, *rest) = served(b"")
    assert (code, rest) == (0, [])
    assert ready[0] == READY
    assert json.loads(ready[1]) == {
        "module": scan_worker.__file__,
        "int_max_str_digits": sys.get_int_max_str_digits(),
        "recursion_limit": sys.getrecursionlimit(),
        "pid": SERVED_PID,
    }


def test_each_result_is_answered_in_order_until_input_ends():
    code, (_ready, *answers) = served(request(b'{"a": "b"}') + request(b"[]") + request(b'{"c": 1}'))
    assert code == 0
    assert answers == [(TEXT, b"a\0b"), (UNREADABLE, b""), (TEXT, b"c")]


def test_serving_leaves_no_alarm_armed():
    served(request(b"{}"))
    assert signal.getitimer(signal.ITIMER_REAL) == (0.0, 0.0)


def test_a_frame_over_the_result_cap_ends_serving_with_a_failure():
    code, answers = served(SCAN + LENGTH.pack(MAX_RESULT_BYTES + 1))
    assert code == 1
    assert [status for status, _body in answers] == [READY]


def test_a_cut_frame_ends_serving_with_a_failure():
    code, _answers = served(request(b"{}")[:-1])
    assert code == 1


def launched(launch, deadline, confinement=UNCONFINED, address_space_bytes=ADDRESS_SPACE_BYTES):
    return subprocess.Popen(
        [sys.executable, "-I", "-c", launch, PACKAGE_ROOT, str(address_space_bytes), str(deadline), confinement],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env={},
        cwd="/",
    )


def test_the_worker_process_sets_its_limits_and_serves():
    worker = launched(LAUNCH, DEADLINE)
    out, err = worker.communicate(request(b'{"a": "b"}'), timeout=30)
    assert (worker.returncode, err) == (0, b"")
    ready, answer = replies(io.BytesIO(out))
    assert json.loads(ready[1])["module"] == scan_worker.__file__
    assert answer == (TEXT, b"a\0b")


def test_the_worker_process_loads_no_custodian_or_grpc_module():
    probe = (
        "import sys; sys.path.insert(0, sys.argv[1]); import agent_bailiff.scan_worker; "
        "print(sorted(name for name in sys.modules if name.split('.')[0] in ('grpc', 'cryptography') "
        "or name.startswith('agent_bailiff.custodian')))"
    )
    found = subprocess.run(
        [sys.executable, "-I", "-c", probe, PACKAGE_ROOT], capture_output=True, env={}, cwd="/", timeout=30, check=True
    )
    assert found.stdout.strip() == b"[]"


@pytest.mark.skipif(sys.platform != "linux", reason="only Linux workers turn off dumping")
def test_a_worker_killed_by_a_core_dumping_signal_dumps_no_core():
    worker = launched(LAUNCH, DEADLINE)
    try:
        head = worker.stdout.read(HEAD_BYTES)
        worker.stdout.read(LENGTH.unpack(head[1:])[0])
        memory_owner = os.stat(f"/proc/{worker.pid}/mem").st_uid
        os.kill(worker.pid, signal.SIGTRAP)
        _pid, status = os.waitpid(worker.pid, 0)
        worker.returncode = os.waitstatus_to_exitcode(status)
    finally:
        worker.kill()
        worker.communicate(timeout=30)
    assert (head[:1], memory_owner, os.WTERMSIG(status), os.WCOREDUMP(status)) == (READY, 0, signal.SIGTRAP, False)


def test_a_worker_stuck_past_its_deadline_is_killed_by_its_alarm():
    worker = launched(STUCK_LAUNCH, -0.9)
    _out, err = worker.communicate(request(b"{}"), timeout=30)
    assert (worker.returncode, err) == (-signal.SIGALRM, b"")


def offsets(located):
    return [offset for (offset,) in LOCATED_OFFSET.iter_unpack(located)]


def quotes_of(text, *strings):
    return [text.index(json.dumps(value)) for value in strings]


def test_the_located_length_is_the_needle_length():
    assert MIN_LOCATED_LENGTH == echo.MIN_NEEDLE_LENGTH


def test_locate_lists_the_opening_quote_of_every_string_at_the_needle_length_in_order():
    text = '{"short": "abc", "a key of 12!": ["value of twelve", "x"], "eleven char": {"twelve chars": 1}}'
    assert offsets(locate_strings(text.encode())) == quotes_of(text, "a key of 12!", "value of twelve", "twelve chars")


def test_locate_measures_a_string_by_its_decoded_characters():
    text = '{"a": "' + "\\u00e9" * 6 + '", "b": "a\\/b\\/c\\/d\\/e\\/f", "c": "a\\/b\\/c\\/d\\/e\\/f\\/"}'
    assert offsets(locate_strings(text.encode())) == [text.index('"a\\/b\\/c\\/d\\/e\\/f\\/"')]


def test_locate_steps_over_escaped_quotes_and_backslashes():
    text = '{"a": "\\\\", "b": "say \\"twelve\\" \\\\", "c": "\\t\\ttwelve chars\\t"}'
    assert offsets(locate_strings(text.encode())) == [text.index('"say'), text.index('"\\t\\t')]


@pytest.mark.parametrize("encoding", ["utf-16-le", "utf-16-be", "utf-32-le", "utf-32-be"])
def test_locate_offsets_index_the_decoded_text_of_any_json_encoding(encoding):
    text = '{"café": "twelve chars \U0001f600 here", "b": 1}'
    assert offsets(locate_strings(text.encode(encoding))) == [text.index('"twelve')]


@pytest.mark.parametrize("raw", [b"not json", b"[1, 2]", b'{"a": 1, "a": 2}', b'{"a": NaN}'])
def test_locate_refuses_a_result_that_is_not_a_strict_json_object(raw):
    with pytest.raises(Unreadable):
        locate_strings(raw)


def densest_text(units):
    count = (units - 1) // (2 * (MIN_LOCATED_LENGTH + 3))
    members = (f'"{index:0{MIN_LOCATED_LENGTH}d}":"{"x" * MIN_LOCATED_LENGTH}"' for index in range(count))
    return "{" + ",".join(members) + "}", 2 * count


def test_the_located_reply_cap_is_one_offset_per_fifteen_bytes_of_result():
    assert MAX_LOCATED_BYTES == LOCATED_OFFSET.size * (MAX_RESULT_BYTES // (MIN_LOCATED_LENGTH + 3))


def test_the_densest_utf8_result_fills_the_located_reply_cap_exactly():
    text, count = densest_text(MAX_RESULT_BYTES)
    assert len(text.encode()) <= MAX_RESULT_BYTES
    assert len(locate_strings(text.encode())) == LOCATED_OFFSET.size * count == MAX_LOCATED_BYTES


def test_the_densest_utf16_result_stays_under_the_located_reply_cap():
    text, count = densest_text(MAX_RESULT_BYTES // 2)
    raw = text.encode("utf-16-le")
    assert len(raw) <= MAX_RESULT_BYTES
    assert len(locate_strings(raw)) == LOCATED_OFFSET.size * count < MAX_LOCATED_BYTES


def test_a_locate_request_is_answered_with_the_located_table():
    raw = b'{"a key of 12!": 1}'
    code, (_ready, *answers) = served(request(raw) + request(raw, LOCATE) + request(b"[]", LOCATE))
    assert code == 0
    assert answers == [(TEXT, b"a key of 12!"), (LOCATED, LOCATED_OFFSET.pack(1)), (UNREADABLE, b"")]


def test_a_request_of_an_unknown_kind_ends_serving_with_a_failure():
    code, answers = served(request(b"{}", b"X"))
    assert code == 1
    assert [status for status, _body in answers] == [READY]


def finished(launch, requests, confinement=CONFINED, deadline=DEADLINE, address_space_bytes=ADDRESS_SPACE_BYTES):
    worker = launched(launch, deadline, confinement, address_space_bytes)
    out, err = worker.communicate(requests, timeout=30)
    return worker.returncode, err, replies(io.BytesIO(out))


def statuses(answers):
    return [status for status, _body in answers]


def seccomp_filters(pid):
    status = Path(f"/proc/{pid}/status").read_text()
    return int(re.search(r"^Seccomp_filters:\s*(\d+)$", status, re.MULTILINE).group(1))


def test_the_json_encodings_are_every_encoding_json_detects():
    assert len(JSON_ENCODINGS) == 8
    assert {json.detect_encoding("{}".encode(encoding)) for encoding in JSON_ENCODINGS} == set(JSON_ENCODINGS)


def test_an_uncaught_error_exits_with_the_fixed_status_and_writes_nothing_to_stderr():
    code, err, answers = finished(RAISING_LAUNCH, request(b"{}"), UNCONFINED)
    assert (code, err, statuses(answers)) == (UNCAUGHT_EXIT, b"", [READY])


def test_an_unknown_confinement_exits_with_the_fixed_status_before_the_ready_frame():
    assert finished(LAUNCH, b"", "maybe") == (UNCAUGHT_EXIT, b"", [])


def test_a_worker_that_cannot_install_the_filter_exits_1_before_the_ready_frame():
    assert finished(THREADED_LAUNCH, request(b"{}")) == (1, b"", [])


@linux
@pytest.mark.parametrize(("confinement", "added"), [(CONFINED, 1), (UNCONFINED, 0)])
def test_a_confined_worker_has_one_filter_more_than_its_parent_by_its_ready_frame(confinement, added):
    worker = launched(LAUNCH, DEADLINE, confinement)
    try:
        head = worker.stdout.read(HEAD_BYTES)
        worker.stdout.read(LENGTH.unpack(head[1:])[0])
        filters = seccomp_filters(worker.pid)
    finally:
        worker.stdin.close()
        worker.wait(timeout=30)
        worker.stdout.close()
        worker.stderr.close()
    assert (head[:1], filters, worker.returncode) == (READY, seccomp_filters("self") + added, 0)


@linux
def test_a_filtered_worker_answers_the_start_probe_and_exits_0_at_end_of_input():
    code, err, (ready, answer) = finished(LAUNCH, request(b'{"probe": ["start"]}'))
    assert (code, err, ready[0], answer) == (0, b"", READY, (TEXT, b"probe\0start"))


@linux
@pytest.mark.parametrize("encoding", JSON_ENCODINGS)
def test_a_filtered_worker_scans_and_locates_a_result_in_every_json_encoding(encoding):
    text = '{"café": "twelve chars \U0001f600 here", "b": ["\\ud800 lone"]}'
    raw = text.encode(encoding)
    code, err, (_ready, *answers) = finished(LAUNCH, request(raw) + request(raw, LOCATE))
    assert (code, err) == (0, b"")
    assert answers == [
        (TEXT, "café\0b\0twelve chars \U0001f600 here\0\ud800 lone".encode("utf-8", "surrogatepass")),
        (LOCATED, LOCATED_OFFSET.pack(text.index('"twelve'))),
    ]


@linux
@pytest.mark.parametrize(
    "raw",
    [
        b'{"a": ' + b"[" * 100_000 + b"]" * 100_000 + b"}",
        b'{"a": ' + b"9" * 5000 + b"}",
        b'{"a": "\xff\xfe"}',
        b'{"a": 1e999}',
        b'{"a": NaN}',
        b"[]",
    ],
    ids=["deep nesting", "bigint", "invalid utf-8", "inf", "nan", "not an object"],
)
def test_a_filtered_worker_answers_an_unreadable_result_and_exits_0(raw):
    code, err, (_ready, *answers) = finished(LAUNCH, request(raw) + request(b"{}"))
    assert (code, err, answers) == (0, b"", [(UNREADABLE, b""), (TEXT, b"")])


@linux
@pytest.mark.parametrize(
    "requests",
    [request(b"{}", b"X"), request(b"{}")[:-1], SCAN + LENGTH.pack(MAX_RESULT_BYTES + 1)],
    ids=["unknown kind", "cut frame", "oversize frame"],
)
def test_a_filtered_worker_ends_with_a_failure_on_a_malformed_frame(requests):
    code, err, answers = finished(LAUNCH, requests)
    assert (code, err, statuses(answers)) == (1, b"", [READY])


@linux
def test_a_filtered_worker_out_of_address_space_exits_with_the_fixed_status():
    huge = b'{"a":[' + b",".join([b"{}"] * 600_000) + b"]}"
    code, err, answers = finished(LAUNCH, request(huge), address_space_bytes=40 * 1024 * 1024)
    assert (code, err, statuses(answers)) == (UNCAUGHT_EXIT, b"", [READY])


@linux
def test_a_filtered_worker_stuck_past_its_deadline_is_killed_by_its_alarm():
    code, err, answers = finished(SPINNING_LAUNCH, request(b"{}"), deadline=-0.9)
    assert (code, err, statuses(answers)) == (-signal.SIGALRM, b"", [READY])


@linux
def test_a_filtered_worker_that_opens_a_file_is_killed_by_the_filter():
    code, err, answers = finished(OPENING_LAUNCH, request(b"{}"))
    assert (code, err, statuses(answers)) == (-signal.SIGSYS, b"", [READY])


@linux
def test_a_filtered_worker_scans_and_locates_a_result_near_the_size_cap():
    members = 60_000
    raw = json.dumps({f"key {index:08d}": "twelve chars" for index in range(members)}).encode()
    assert 1_900_000 < len(raw) < MAX_RESULT_BYTES
    code, err, (_ready, scanned, located) = finished(LAUNCH, request(raw) + request(raw, LOCATE))
    assert (code, err, scanned[0], located[0]) == (0, b"", TEXT, LOCATED)
    assert len(scanned[1].split(b"\0")) == 2 * members
    assert len(located[1]) == LOCATED_OFFSET.size * 2 * members
