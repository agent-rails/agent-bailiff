import os

import pytest

from agent_bailiff.custodian.bindings import BindingTable, BindingTableError
from agent_bailiff.strict_json import parse_strict_json


def test_a_plain_document_parses():
    assert parse_strict_json(b'{"a": [1, 2.5, "x", null, true]}') == {"a": [1, 2.5, "x", None, True]}


@pytest.mark.parametrize("raw", [b'{"a": 1, "a": 2}', b'{"a": NaN}', b'{"a": Infinity}', b'{"a": -Infinity}'])
def test_duplicate_keys_and_non_finite_numbers_are_refused(raw):
    with pytest.raises(ValueError):
        parse_strict_json(raw)


@pytest.mark.parametrize(
    "raw",
    [
        b'{"a": "\xed\xa0\xbd"}',
        b'{"a": "\xed\xb8\x80"}',
        b'{"a": "\xed\xa0\xbd\\ude00"}',
        b'{"a": "\\ud83d\xed\xb8\x80"}',
        b'{"a": "\xed\xa0\xbd\xed\xb8\x80"}',
    ],
)
@pytest.mark.parametrize("container", [bytes, bytearray])
def test_a_surrogate_encoded_as_utf_8_is_refused(raw, container):
    with pytest.raises(ValueError):
        parse_strict_json(container(raw))


def test_an_escaped_surrogate_pair_is_joined():
    assert parse_strict_json(b'{"a": "\\ud83d\\ude00"}') == {"a": "\U0001f600"}


@pytest.mark.parametrize("encoding", ["utf-8-sig", "utf-16-le", "utf-16-be", "utf-32"])
def test_a_document_in_another_json_encoding_still_parses(encoding):
    assert parse_strict_json('{"a": "\U0001f600"}'.encode(encoding)) == {"a": "\U0001f600"}


def test_a_short_duplicate_key_is_named_whole():
    with pytest.raises(ValueError) as refusal:
        parse_strict_json(b'{"version": 1, "version": 2}')
    assert str(refusal.value) == "duplicate key 'version'"


def test_a_long_duplicate_key_is_cut_to_128_characters_and_marked():
    key = "a" * 125 + "\x1b"
    with pytest.raises(ValueError) as refusal:
        parse_strict_json(f'{{"{key}": 1, "{key}": 2}}'.replace("\x1b", "\\u001b").encode())
    assert str(refusal.value) == f"duplicate key {repr(key)[:128]}..."


def test_the_binding_table_refuses_a_duplicate_key(tmp_path):
    path = tmp_path / "bindings.json"
    path.write_text('{"bindings": [], "bindings": []}')
    os.chmod(path, 0o600)
    with pytest.raises(BindingTableError, match="not valid JSON"):
        BindingTable.load(path)
