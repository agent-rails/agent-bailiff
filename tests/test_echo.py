import base64
import json
import os
import random
import string
from urllib.parse import quote, quote_plus

import pytest

from agent_bailiff.client.client import REFUSAL_REASONS
from agent_bailiff.custodian.echo import (
    MARKER,
    MAX_REDACTED_BYTES,
    MAX_RESULT_BYTES,
    MIN_NEEDLE_LENGTH,
    BadTable,
    Oversize,
    Redaction,
    UnreadableResult,
    credential_forms,
    forms_intersect,
    has_echo,
    needles,
    redact,
    redaction_problem,
    splice,
)
from agent_bailiff.scan_worker import LOCATED_OFFSET, Unreadable, collect_strings, locate_strings
from agent_bailiff.strict_json import parse_strict_json

TOKEN = "s3cr3t-T0ken/with+chars=="
HEADER = f"Bearer {TOKEN}"
ENCODERS = (base64.b64encode, base64.urlsafe_b64encode)


def result(value):
    return json.dumps({"content": [{"type": "text", "text": value}]}).encode()


def text(redaction):
    return json.loads(redaction.result)["content"][0]["text"]


def found(header, embedded):
    return any(needle in embedded for needle in needles(header))


def test_min_needle_length_is_twelve():
    assert MIN_NEEDLE_LENGTH == 12


def test_the_marker_is_not_a_refusal_reason():
    assert MARKER not in REFUSAL_REASONS


def test_an_empty_header_value_is_refused():
    with pytest.raises(ValueError):
        needles("")


@pytest.mark.parametrize("encode", ENCODERS)
def test_every_base64_embedding_of_a_token_is_found(encode):
    chooser = random.Random(80)
    alphabet = string.ascii_letters + string.digits + "-._~+/="
    for length in range(12, 65):
        token = "".join(chooser.choice(alphabet) for _ in range(length))
        header = f"Bearer {token}"
        for prefix in range(6):
            for suffix in range(6):
                embedded = encode(b"p" * prefix + token.encode() + b"s" * suffix).decode()
                assert found(header, embedded), (length, prefix, suffix)
                assert found(header, embedded.rstrip("=")), (length, prefix, suffix)


def test_no_needle_carries_padding():
    assert all("=" not in needle for needle in needles(HEADER) if needle not in (HEADER, TOKEN))


def test_the_token_after_the_scheme_is_a_needle():
    assert TOKEN in needles(HEADER)
    assert HEADER in needles(HEADER)


def test_the_scheme_split_takes_the_whole_whitespace_run():
    header = f"Bearer  \t{TOKEN}"
    assert TOKEN in needles(header)
    assert f" \t{TOKEN}" not in needles(header)


def test_needles_are_unique_and_longest_first():
    found_needles = needles(HEADER)
    assert len(found_needles) == len(set(found_needles))
    assert [len(needle) for needle in found_needles] == sorted((len(needle) for needle in found_needles), reverse=True)


def test_basic_credentials_yield_the_pair_and_the_password():
    pair = "deploy-user:correct-horse-battery"
    header = "Basic " + base64.b64encode(pair.encode()).decode()
    assert pair in needles(header)
    assert "correct-horse-battery" in needles(header)


def basic_header(pair):
    return "Basic " + base64.b64encode(pair.encode()).decode()


def test_credential_forms_lists_header_token_pair_password():
    header = basic_header("deploy-user:correct-horse-battery")
    assert credential_forms(header) == [
        header,
        header.split(" ", 1)[1],
        "deploy-user:correct-horse-battery",
        "correct-horse-battery",
    ]
    assert credential_forms(HEADER) == [HEADER, TOKEN]
    assert credential_forms(TOKEN) == [TOKEN]


@pytest.mark.parametrize(
    ("first", "second", "expected"),
    [
        ("Bearer correct-horse-battery", basic_header("deploy-user:correct-horse-battery"), True),
        (basic_header("other-user:correct-horse-battery"), basic_header("deploy-user:correct-horse-battery"), True),
        ("Token correct-horse-battery", "Bearer correct-horse-battery", True),
        ("Bearer correct-horse-battery", "Bearer correct-horse-staple", False),
        (basic_header("deploy-user-one:"), basic_header("deploy-user-two:"), False),
    ],
)
def test_forms_intersect_across_schemes(first, second, expected):
    assert forms_intersect(first, second) is expected
    assert forms_intersect(second, first) is expected


def test_a_basic_scheme_that_does_not_decode_is_not_basic():
    header = "Basic not*base64*at*all"
    assert header in needles(header)
    assert "not*base64*at*all" in needles(header)


def test_percent_forms_cover_upper_lower_and_plus():
    token = "value with/slash and space"
    found_needles = needles(f"Bearer {token}")
    upper = quote(token, safe="")
    assert upper in found_needles
    assert upper.replace("%2F", "%2f") in found_needles
    assert quote_plus(token) in found_needles


def test_short_needles_are_dropped():
    assert needles("tok-1234") == ()
    assert "short" not in needles("Bearer short")
    assert all(len(needle) >= MIN_NEEDLE_LENGTH for needle in needles(HEADER))


@pytest.mark.parametrize(
    "header",
    ["tok-1234", "Bearer short-key", "Basic dXNlcjpzaG9ydHB3"],
)
def test_a_credential_with_any_form_under_the_needle_length_is_too_short_to_redact(header):
    assert redaction_problem(header) == "a form of it is shorter than 12 characters"


@pytest.mark.parametrize(
    "header",
    [
        f"Basic {base64.b64encode(b'user-long-name:\xff\xfe-password-long').decode()}",
        f"Basic {base64.b64encode(b'user-long-name-without-a-separator').decode()}",
        "Basic not-base64-at-all!",
    ],
)
def test_a_basic_token_that_is_not_a_utf8_user_password_cannot_be_redacted(header):
    assert redaction_problem(header) == "its basic token is not base64 of a UTF-8 user:password"


@pytest.mark.parametrize(
    "header",
    [HEADER, f"Basic {base64.b64encode(b'user-long-name:password-long').decode()}", "Bearer long-enough-token"],
)
def test_a_credential_with_every_form_at_the_needle_length_is_redactable(header):
    assert redaction_problem(header) is None


def test_no_hit_returns_none():
    assert redact(result("nothing to see"), needles(HEADER)) is None


def test_no_needles_returns_none():
    assert redact(result(HEADER), ()) is None


def test_a_raw_echo_is_replaced_by_the_marker():
    redaction = redact(result(f"auth was {HEADER}."), needles(HEADER))
    assert isinstance(redaction, Redaction)
    assert text(redaction) == f"auth was {MARKER}."
    assert redaction.hits == 1


@pytest.mark.parametrize("encode", ENCODERS)
def test_a_base64_echo_leaves_no_token_fragment(encode):
    encoded = encode(f"Authorization: {HEADER}\n".encode()).decode()
    redaction = redact(result(encoded), needles(HEADER))
    assert redaction is not None
    assert MARKER in text(redaction)


def test_each_occurrence_is_replaced():
    redaction = redact(result(f"{TOKEN} and {TOKEN}"), needles(HEADER))
    assert text(redaction) == f"{MARKER} and {MARKER}"
    assert redaction.hits == 2


def test_overlapping_needles_merge_into_one_marker():
    token = "abcabcabcabc"
    redaction = redact(result("abcabcabcabcabc"), needles(f"Bearer {token}"))
    assert text(redaction) == MARKER
    assert redaction.hits == 1


def test_the_marker_is_never_nested():
    redaction = redact(result(f"x{HEADER}y"), needles(HEADER))
    assert text(redaction) == f"x{MARKER}y"
    assert MARKER + "]" not in text(redaction)


def test_keys_are_redacted():
    raw = json.dumps({"content": [], "structuredContent": {TOKEN: 1}}).encode()
    redaction = redact(raw, needles(HEADER))
    assert json.loads(redaction.result)["structuredContent"] == {MARKER: 1}


def test_nested_structured_content_and_error_results_are_redacted():
    document = {
        "content": [{"type": "text", "text": "failed"}],
        "isError": True,
        "structuredContent": {"a": [{"b": [f"x {TOKEN}"]}], "n": 1.5, "flag": None},
    }
    redaction = redact(json.dumps(document).encode(), needles(HEADER))
    parsed = json.loads(redaction.result)
    assert parsed["isError"] is True
    assert parsed["structuredContent"] == {"a": [{"b": [f"x {MARKER}"]}], "n": 1.5, "flag": None}


def test_the_mutated_result_is_compact_ascii_json():
    redaction = redact(json.dumps({"text": f"café {TOKEN}"}).encode(), needles(HEADER))
    assert redaction.result == b'{"text":"caf\\u00e9 ' + MARKER.encode() + b'"}'


def test_a_lone_surrogate_does_not_crash():
    raw = b'{"text": "\\ud800 ' + TOKEN.replace("/", "\\/").encode() + b'"}'
    redaction = redact(raw, needles(HEADER))
    assert redaction.result == b'{"text":"\\ud800 ' + MARKER.encode() + b'"}'


NON_BMP_HEADER = "Basic " + base64.b64encode("deploy:pass-\U0001f600-secret-value".encode()).decode()
NON_BMP_FORMS = {
    "utf-8": "\U0001f600".encode(),
    "raw cesu-8 pair": b"\xed\xa0\xbd\xed\xb8\x80",
    "escaped pair": b"\\ud83d\\ude00",
    "raw high and escaped low": b"\xed\xa0\xbd\\ude00",
    "escaped high and raw low": b"\\ud83d\xed\xb8\x80",
}


def non_bmp_echo(form):
    return b'{"text": "echo pass-' + NON_BMP_FORMS[form] + b'-secret-value"}'


@pytest.mark.parametrize("form", ["utf-8", "escaped pair"])
def test_a_non_bmp_credential_echo_is_redacted(form):
    redaction = redact(non_bmp_echo(form), needles(NON_BMP_HEADER))
    assert json.loads(redaction.result)["text"] == f"echo {MARKER}"


@pytest.mark.parametrize("form", ["raw cesu-8 pair", "raw high and escaped low", "escaped high and raw low"])
def test_a_non_bmp_credential_echo_with_a_raw_surrogate_is_unreadable(form):
    with pytest.raises(UnreadableResult):
        redact(non_bmp_echo(form), needles(NON_BMP_HEADER))
    with pytest.raises(Unreadable):
        collect_strings(non_bmp_echo(form))


def test_json_escaped_slashes_are_matched_after_decoding():
    raw = b'{"text": "' + TOKEN.replace("/", "\\/").encode() + b'"}'
    assert json.loads(redact(raw, needles(HEADER)).result)["text"] == MARKER


@pytest.mark.parametrize(
    "raw",
    [
        b'{"a": 1, "a": 2}',
        b'{"a": NaN}',
        b'{"a": Infinity}',
        b'{"a": 1e400}',
        b"[1, 2]",
        b'"text"',
        b"not json",
        b"\xff\xfe\xfd",
        b"[" * 100_000 + b"]" * 100_000,
    ],
)
def test_unreadable_results_are_refused(raw):
    with pytest.raises(UnreadableResult):
        redact(raw, needles(HEADER))


def test_an_unreadable_result_is_refused_even_without_needles():
    with pytest.raises(UnreadableResult):
        redact(b'{"a": NaN}', ())


def test_a_key_collision_after_redaction_is_refused():
    raw = json.dumps({"structuredContent": {TOKEN: 1, MARKER: 2}}).encode()
    with pytest.raises(UnreadableResult):
        redact(raw, needles(HEADER))


def test_redact_scans_an_input_over_the_input_cap():
    raw = result("a" * MAX_RESULT_BYTES)
    assert len(raw) > MAX_RESULT_BYTES
    assert redact(raw, needles(HEADER)) is None


def test_a_mutated_result_over_the_cap_is_oversize():
    raw = json.dumps({"text": "é" * 1_000_000 + TOKEN}, ensure_ascii=False).encode()
    assert len(raw) <= MAX_RESULT_BYTES
    with pytest.raises(Oversize):
        redact(raw, needles(HEADER))


def test_a_mutated_result_between_the_input_and_output_caps_is_returned():
    raw = json.dumps({"text": "é" * 500_000 + TOKEN}, ensure_ascii=False).encode()
    redaction = redact(raw, needles(HEADER))
    assert MAX_RESULT_BYTES < len(redaction.result) <= MAX_REDACTED_BYTES


@pytest.mark.parametrize("pair", [b"user-long-name:", b":password-long"])
def test_a_basic_token_with_an_empty_user_or_password_can_be_redacted(pair):
    header = f"Basic {base64.b64encode(pair).decode()}"
    assert redaction_problem(header) is None
    assert pair.decode() in needles(header)


def scanned(raw, found_needles):
    try:
        return redact(raw, found_needles)
    except UnreadableResult:
        return "unreadable"
    except Oversize:
        return "oversize"


def spliced(raw, found_needles):
    try:
        strings = collect_strings(raw)
    except Unreadable:
        return "unreadable"
    if not has_echo(strings, found_needles):
        return None
    try:
        return splice(raw, strings, locate_strings(raw), found_needles)
    except UnreadableResult:
        return "unreadable"
    except Oversize:
        return "oversize"


def parsed(outcome):
    if isinstance(outcome, Redaction):
        return parse_strict_json(outcome.result), outcome.hits
    return outcome


def records(value):
    rows = [{"id": index, "name": f"row-{index}", "note": value, "tags": ["a", "b"]} for index in range(50)]
    return json.dumps({"content": [{"type": "text", "text": "50 rows"}], "structuredContent": {"records": rows}})


BASE64_ECHO = base64.b64encode(f"Authorization: {HEADER}\n".encode()).decode()
EQUIVALENCE_CASES = {
    "text without an echo": result("nothing to see"),
    "text with an echo": result(f"auth was {HEADER}."),
    "records without an echo": records("plain").encode(),
    "records with an echo": records(f"x {TOKEN}").encode(),
    "echo in a key": json.dumps({"structuredContent": {TOKEN: 1}}).encode(),
    "echo in a key under a list": json.dumps({"a": [[{"b": [{HEADER: None}]}]]}).encode(),
    "base64 echo": result(BASE64_ECHO),
    "percent echo": result(quote(TOKEN, safe="")),
    "lower percent echo": result(quote(TOKEN, safe="").lower()),
    "escaped slash echo": b'{"text": "' + TOKEN.replace("/", "\\/").encode() + b'"}',
    "unicode escaped echo": b'{"text": "' + "".join(f"\\u{ord(letter):04x}" for letter in TOKEN).encode() + b'"}',
    "echo beside a lone surrogate": b'{"text": "\\ud800 ' + TOKEN.replace("/", "\\/").encode() + b'"}',
    "echo split across two strings": json.dumps({"a": TOKEN[:10], "b": TOKEN[10:]}).encode(),
    "echo split across a key and its value": json.dumps({TOKEN[:10]: TOKEN[10:]}).encode(),
    "echo cut one character short": result(TOKEN[:-1]),
    "echo beside non-ascii text": json.dumps({"text": f"caf\u00e9 {TOKEN} \U0001f600"}, ensure_ascii=False).encode(),
    "redacted keys collide": json.dumps({"structuredContent": {TOKEN: 1, MARKER: 2}}).encode(),
    "echo and an infinite number": b'{"a": "' + TOKEN.encode() + b'", "b": 1e999}',
    "infinite number in a list": b'{"a": [[1e999]]}',
    "echo and a duplicate key": b'{"a": "' + TOKEN.encode() + b'", "a": 1}',
    "echo and a constant": b'{"a": "' + TOKEN.encode() + b'", "b": NaN}',
    "top-level list with an echo": json.dumps([TOKEN]).encode(),
    "top-level string with an echo": json.dumps(TOKEN).encode(),
    "not json": TOKEN.encode(),
    "not utf-8": b'{"a": "\xff' + TOKEN.encode() + b'"}',
    "echo beside a surrogate encoded as utf-8": b'{"a": "\xed\xa0\xbd' + TOKEN.encode() + b'"}',
    "nested past the recursion limit": b'{"a": ' + b"[" * 100_000 + b"]" * 100_000 + b"}",
    "echo in a redaction over the output cap": json.dumps(
        {"text": "\u00e9" * 1_000_000 + TOKEN}, ensure_ascii=False
    ).encode(),
    "empty object": b"{}",
}


@pytest.mark.parametrize("raw", EQUIVALENCE_CASES.values(), ids=EQUIVALENCE_CASES.keys())
def test_a_splice_of_the_located_strings_gives_the_outcome_of_the_whole_document_scan(raw):
    assert parsed(spliced(raw, needles(HEADER))) == parsed(scanned(raw, needles(HEADER)))


def test_the_equivalence_cases_cover_every_outcome():
    outcomes = [scanned(raw, needles(HEADER)) for raw in EQUIVALENCE_CASES.values()]
    assert {"unreadable", "oversize", None} <= {outcome for outcome in outcomes if not isinstance(outcome, Redaction)}
    assert any(isinstance(outcome, Redaction) for outcome in outcomes)


def generated_text(chooser, found_needles):
    kind = chooser.randrange(8)
    filler = "".join(
        chooser.choice(string.ascii_letters + " /+=%\u00e9\U0001f600") for _ in range(chooser.randrange(20))
    )
    if kind == 0:
        return filler + chooser.choice(found_needles) + filler
    if kind == 1:
        needle = chooser.choice(found_needles)
        return filler + needle[: chooser.randrange(1, len(needle))]
    if kind == 2:
        return base64.b64encode((filler + HEADER + filler).encode()).decode()
    return filler


def generated_json(chooser, found_needles, depth):
    kind = chooser.randrange(100)
    if kind < 2:
        return chooser.choice(["NaN", "Infinity", "1e999", "-1e999", "9" * 5000])
    if kind < 30 or depth > 4:
        return chooser.choice(
            [
                json.dumps(generated_text(chooser, found_needles), ensure_ascii=chooser.random() < 0.5),
                "1",
                "1.5",
                "null",
            ]
        )
    if kind < 60:
        return (
            "[" + ",".join(generated_json(chooser, found_needles, depth + 1) for _ in range(chooser.randrange(4))) + "]"
        )
    return generated_object(chooser, found_needles, depth)


def generated_object(chooser, found_needles, depth):
    keys = [generated_text(chooser, found_needles) + str(index) for index in range(chooser.randrange(4))]
    if keys and chooser.random() < 0.02:
        keys.append(keys[0])
    members = (f"{json.dumps(key)}:{generated_json(chooser, found_needles, depth + 1)}" for key in keys)
    return "{" + ",".join(members) + "}"


def test_generated_documents_splice_to_the_outcome_of_the_whole_document_scan():
    chooser = random.Random(179)
    found_needles = needles(HEADER)
    outcomes = {"unreadable": 0, "passed": 0, "redacted": 0}
    for _ in range(2000):
        raw = generated_object(chooser, found_needles, 0).encode(chooser.choice(["utf-8", "utf-16-le", "utf-32-be"]))
        direct = scanned(raw, found_needles)
        assert parsed(spliced(raw, found_needles)) == parsed(direct), raw
        outcomes["redacted" if isinstance(direct, Redaction) else "passed" if direct is None else direct] += 1
    assert min(outcomes.values()) >= 100, outcomes


def located(*offsets):
    return b"".join(LOCATED_OFFSET.pack(offset) for offset in offsets)


def honest_splice(raw, found_needles=None):
    found_needles = needles(HEADER) if found_needles is None else found_needles
    return splice(raw, collect_strings(raw), locate_strings(raw), found_needles)


def test_a_splice_keeps_the_upstream_bytes_outside_the_echoed_strings():
    raw = '{ "a" :\t"caf\u00e9 \\u00e9",\n  "b": [ 1.50, "x", "got TOKEN \\/ here" ], "c": "\U0001f600" }'
    redaction = honest_splice(raw.replace("TOKEN", TOKEN).encode())
    assert redaction == Redaction(raw.replace('"got TOKEN \\/ here"', f'"got {MARKER} / here"').encode(), 1)


@pytest.mark.parametrize(
    ("escaped", "kept"),
    [
        ("\\tTOKEN\\t", "\\tMARKER\\t"),
        ("\\\\TOKEN\\\\", "\\\\MARKER\\\\"),
        ('\\"TOKEN\\"', '\\"MARKER\\"'),
        ("TOKEN\\u00e9", "MARKER\\u00e9"),
        ("\\ud800TOKEN\\udc00", "\\ud800MARKER\\udc00"),
        ("TOKEN\\n", "MARKER\\n"),
    ],
)
def test_a_spliced_string_keeps_its_escapes_around_the_echo(escaped, kept):
    raw = '{"a": "x", "b": "ESCAPED", "c": "after\\\\"}'
    redaction = honest_splice(raw.replace("ESCAPED", escaped.replace("TOKEN", TOKEN)).encode())
    assert redaction.result == raw.replace("ESCAPED", kept.replace("MARKER", MARKER)).encode()


def test_an_echo_spelt_with_unicode_and_slash_escapes_is_spliced():
    spelt = "".join(f"\\u{ord(letter):04x}" if letter != "/" else "\\/" for letter in TOKEN)
    redaction = honest_splice(('{"a": "' + spelt + '"}').encode())
    assert redaction == Redaction(f'{{"a": "{MARKER}"}}'.encode(), 1)


@pytest.mark.parametrize("encoding", ["utf-16", "utf-16-le", "utf-16-be", "utf-32-le", "utf-32-be", "utf-8-sig"])
def test_a_spliced_result_of_any_json_encoding_is_utf8(encoding):
    raw = f'{{"caf\u00e9": "x {TOKEN} \U0001f600", "b": 1}}'
    redaction = honest_splice(raw.encode(encoding))
    assert redaction == Redaction(f'{{"caf\u00e9": "x {MARKER} \\ud83d\\ude00", "b": 1}}'.encode(), 1)


def test_an_echo_in_a_key_is_spliced():
    redaction = honest_splice(json.dumps({"a": {TOKEN: TOKEN}}).encode())
    assert redaction == Redaction(json.dumps({"a": {MARKER: MARKER}}).encode(), 2)


@pytest.mark.parametrize(
    "document",
    [
        {"a": {TOKEN: 1, MARKER: 2}},
        {"a": {MARKER: 1, "b": [], TOKEN: 2}},
        {"a": {f"x{TOKEN}": 1, f"x{HEADER}": 2}},
    ],
)
def test_keys_that_collide_after_a_splice_are_refused(document):
    with pytest.raises(UnreadableResult, match="^redacted keys collide$"):
        honest_splice(json.dumps(document).encode())


def test_keys_in_different_objects_may_match_after_a_splice():
    redaction = honest_splice(json.dumps({"a": {TOKEN: 1}, "b": {MARKER: 2}}).encode())
    assert redaction == Redaction(json.dumps({"a": {MARKER: 1}, "b": {MARKER: 2}}).encode(), 1)


def test_a_splice_over_the_output_cap_is_oversize():
    raw = json.dumps({"text": "\u00e9" * (MAX_REDACTED_BYTES // 6) + TOKEN}, ensure_ascii=False).encode()
    assert len(raw) <= MAX_RESULT_BYTES
    with pytest.raises(Oversize):
        honest_splice(raw)


def test_a_splice_at_the_output_cap_is_returned():
    filler = "\u00e9" * ((MAX_REDACTED_BYTES - len(MARKER) - 10) // 6)
    raw = json.dumps({"text": filler + TOKEN}, ensure_ascii=False).encode()
    redaction = honest_splice(raw)
    assert len(redaction.result) <= MAX_REDACTED_BYTES
    assert json.loads(redaction.result) == {"text": filler + MARKER}


LIAR_RESULT = '{"a": "x", "b": "say TOKEN", "c": ["TOKEN \\" TOKEN", "after the echoes"]}'.replace("TOKEN", TOKEN)


def lie(change):
    honest = [offset for (offset,) in LOCATED_OFFSET.iter_unpack(locate_strings(LIAR_RESULT.encode()))]
    return change(honest, LIAR_RESULT)


@pytest.mark.parametrize(
    ("name", "table"),
    [
        ("offset off a quote", lambda honest, text: located(honest[0] + 1, *honest[1:])),
        ("offset past the end", lambda honest, text: located(*honest, len(text))),
        ("offset far past the end", lambda honest, text: located(*honest, 2**32 - 1)),
        ("offset at a closing quote", lambda honest, text: located(text.index('x"') + 1, honest[1])),
        ("offset at the last closing quote", lambda honest, text: located(*honest[:-1], len(text) - 3)),
        ("offset at an escaped quote", lambda honest, text: located(text.index('\\"') + 1, *honest[1:])),
        ("missing entry", lambda honest, text: located(*honest[1:])),
        ("missing table", lambda honest, text: b""),
        ("repeated entry", lambda honest, text: located(honest[0], *honest)),
        ("entries out of order", lambda honest, text: located(*reversed(honest))),
        ("overlapping entries", lambda honest, text: located(honest[1], text.index('\\"') + 1)),
        ("cut entry", lambda honest, text: located(*honest)[:-1]),
    ],
)
def test_a_table_a_worker_got_wrong_is_refused(name, table):
    raw = LIAR_RESULT.encode()
    with pytest.raises(BadTable):
        splice(raw, collect_strings(raw), lie(table), needles(HEADER))


def test_the_liar_result_has_three_located_strings_and_three_echoes():
    assert len(lie(lambda honest, text: honest)) == 3
    assert honest_splice(LIAR_RESULT.encode()).hits == 3


@pytest.mark.parametrize(
    ("header", "raw", "before"),
    [
        ("123456789012345", '{"n": 123456789012345, "b": "tok 123456789012345 end"}', 'n"'),
        ("123456789012345", '{"a": ["v", 123456789012345, "tok 123456789012345 end"]}', 'v"'),
        ("-1.5e+10, 2.25E-3", '{"a": ["v", -1.5e+10, 2.25E-3, "tok -1.5e+10, 2.25E-3 end"]}', 'v"'),
        ("true,false,null", '{"a": ["v", true,false,null, "tok true,false,null end"]}', 'v"'),
        ("true , false", '{"a": ["v", true , false , "tok true , false end"]}', 'v"'),
        ("123456789012345", '{"a": "q\\" tok 123456789012345 end"}', "\\"),
    ],
)
def test_a_table_entry_at_a_quote_that_does_not_open_a_string_is_refused(header, raw, before):
    found_needles = needles(header)
    redacted = raw.replace(f"tok {header} end", f"tok {MARKER} end")
    assert honest_splice(raw.encode(), found_needles) == Redaction(redacted.encode(), 1)
    with pytest.raises(BadTable):
        splice(raw.encode(), collect_strings(raw.encode()), located(raw.index(before) + 1), found_needles)


def lying_document(chooser, header):
    values = [f"[{header}]", f'"tok {header} end"', '"v"', '"q\\" x"', f'"{"a" * 12}"', f'["v", {header}, "w"]']
    members = (f'"k{index}": {chooser.choice(values)}' for index in range(chooser.randrange(1, 6)))
    return "{" + ", ".join(members) + "}"


@pytest.mark.parametrize("header", ["123456789012345", "true,false,null"])
def test_a_table_with_entries_at_any_quotes_is_refused_or_splices_as_the_honest_table_does(header):
    chooser = random.Random(226)
    found_needles = needles(header)
    outcomes = {"refused": 0, "honest": 0}
    for _ in range(300):
        text = lying_document(chooser, header)
        raw = text.encode()
        strings, honest = collect_strings(raw), locate_strings(raw)
        expected = splice(raw, strings, honest, found_needles)
        quotes = [index for index, character in enumerate(text) if character == '"']
        honest_offsets = {offset for (offset,) in LOCATED_OFFSET.iter_unpack(honest)}
        for _ in range(20):
            lies = set(chooser.sample(quotes, min(len(quotes), chooser.randrange(1, 4))))
            offsets = sorted(lies | {offset for offset in honest_offsets if chooser.random() < 0.7})
            try:
                outcome = splice(raw, strings, located(*offsets), found_needles)
            except BadTable:
                outcomes["refused"] += 1
                continue
            assert outcome == expected, (text, offsets)
            outcomes["honest"] += 1
    assert min(outcomes.values()) >= 100, outcomes


NUL_HEADERS = [
    "Basic " + base64.b64encode(b"user:pa\0ssword-long1").decode(),
    "Basic " + base64.b64encode(b"us\0er-long-name:password-long1").decode(),
]


@pytest.mark.parametrize("header", NUL_HEADERS)
def test_a_basic_token_with_a_nul_in_its_user_or_password_cannot_be_redacted(header):
    assert redaction_problem(header) == "a form of it contains a NUL character"


@pytest.mark.parametrize("header", NUL_HEADERS)
def test_no_needle_holds_a_nul(header):
    assert needles(header)
    assert not any("\0" in needle for needle in needles(header))


def test_a_splice_refuses_a_needle_with_a_nul():
    raw = json.dumps({"k": ["aaaaaaaaaaaa pa", "S zzzzzzzzzz pa\0ssword-long1", "ssword-long1 bbbbbbbbbbbb"]}).encode()
    with pytest.raises(ValueError, match="NUL"):
        splice(raw, collect_strings(raw), located(*[raw.index(b'"aaa'), raw.index(b'"sswo')]), ("pa\0ssword-long1",))


FUZZ_HEADERS = (
    HEADER,
    "Basic " + base64.b64encode(b'deploy-user:pass"word\\with/escapes').decode(),
    "123456789012345",
)
FUZZ_ALPHABET = string.ascii_letters + ' /+=%"\\\0\n\té \U0001f600'
FUZZ_DOCUMENTS = int(os.environ.get("AGENT_BAILIFF_TEST_SPLICE_FUZZ", "5000"))


def fuzz_text(chooser, found_needles):
    filler = "".join(chooser.choice(FUZZ_ALPHABET) for _ in range(chooser.randrange(16)))
    needle = chooser.choice(found_needles)
    kind = chooser.randrange(7)
    if kind == 0:
        return filler + needle + filler
    if kind == 1:
        return needle + needle[: chooser.randrange(len(needle))] + needle
    if kind == 2:
        cut = chooser.randrange(1, len(needle))
        return filler + needle[:cut] + chooser.choice(["\0", '"', "\\"]) + needle[cut:]
    if kind == 3:
        return filler + needle[: chooser.randrange(1, len(needle))]
    return filler


def fuzz_literal(chooser, value):
    pieces = ['"']
    for character in value:
        roll = chooser.random()
        if character in '"\\' or character < " ":
            pieces.append(json.dumps(character)[1:-1] if roll < 0.5 else f"\\u{ord(character):04x}")
        elif character == "/" and roll < 0.5:
            pieces.append("\\/")
        elif roll < 0.1 and ord(character) < 0x10000:
            pieces.append(f"\\u{ord(character):04X}")
        else:
            pieces.append(character)
    pieces.append('"')
    return "".join(pieces)


def fuzz_json(chooser, found_needles, depth):
    kind = chooser.randrange(100)
    if kind < 2:
        return chooser.choice(["NaN", "1e999", "123456789012345", "true"])
    if kind < 40 or depth > 4:
        return chooser.choice([fuzz_literal(chooser, fuzz_text(chooser, found_needles)), "1", "null"])
    if kind < 65:
        return "[" + ", ".join(fuzz_json(chooser, found_needles, depth + 1) for _ in range(chooser.randrange(4))) + "]"
    return fuzz_object(chooser, found_needles, depth)


def fuzz_object(chooser, found_needles, depth):
    keys = [fuzz_text(chooser, found_needles) + str(index) for index in range(chooser.randrange(4))]
    if keys and chooser.random() < 0.02:
        keys.append(keys[0])
    if keys and chooser.random() < 0.02:
        keys.append(MARKER + str(len(keys) - 1))
    members = (f"{fuzz_literal(chooser, key)} :{fuzz_json(chooser, found_needles, depth + 1)}" for key in keys)
    return "{" + ",\n".join(members) + "}"


@pytest.mark.parametrize("seed", [261, 2610, 26100])
def test_fuzzed_documents_with_escapes_nuls_and_echoed_keys_splice_to_the_outcome_of_the_whole_document_scan(seed):
    chooser = random.Random(seed)
    outcomes = {"unreadable": 0, "passed": 0, "redacted": 0, "key echoed": 0}
    for _ in range(FUZZ_DOCUMENTS):
        found_needles = needles(chooser.choice(FUZZ_HEADERS))
        document = fuzz_object(chooser, found_needles, 0)
        raw = document.encode(chooser.choice(["utf-8", "utf-16-le", "utf-32-be"]), "surrogatepass")
        direct = scanned(raw, found_needles)
        assert parsed(spliced(raw, found_needles)) == parsed(direct), document
        outcomes["redacted" if isinstance(direct, Redaction) else "passed" if direct is None else direct] += 1
        if isinstance(direct, Redaction) and any(MARKER in key for key in keys_of(parse_strict_json(direct.result))):
            outcomes["key echoed"] += 1
    assert min(outcomes.values()) >= FUZZ_DOCUMENTS // 20, outcomes


def keys_of(value):
    if isinstance(value, dict):
        for key, item in value.items():
            yield key
            yield from keys_of(item)
    elif isinstance(value, list):
        for item in value:
            yield from keys_of(item)
