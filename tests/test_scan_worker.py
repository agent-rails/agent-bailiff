import io
import json
import os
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
ADDRESS_SPACE_BYTES = 256 * 1024 * 1024
DEADLINE = 5.0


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
    code = serve(io.BytesIO(requests), out, DEADLINE)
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


def test_serving_starts_with_the_parse_limits():
    code, (ready, *rest) = served(b"")
    assert (code, rest) == (0, [])
    assert ready[0] == READY
    assert json.loads(ready[1]) == {
        "module": scan_worker.__file__,
        "int_max_str_digits": sys.get_int_max_str_digits(),
        "recursion_limit": sys.getrecursionlimit(),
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


def launched(launch, deadline):
    return subprocess.Popen(
        [sys.executable, "-I", "-c", launch, PACKAGE_ROOT, str(ADDRESS_SPACE_BYTES), str(deadline)],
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
