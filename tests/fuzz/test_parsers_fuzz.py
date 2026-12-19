"""The parsers that read untrusted bytes raise only their documented errors.

The same properties ClusterFuzzLite fuzzes with Atheris (fuzz/fuzz_*.py), here with
Hypothesis so every test run checks them. Each example under ``TestFoundByFuzzing`` is an
input that once escaped its parser with another exception.
"""

from __future__ import annotations

import contextlib
import json
import os
from decimal import Decimal
from pathlib import Path

import pytest
from hypothesis import given
from hypothesis import strategies as st

from agent_airlock.doors.ext_mcp import ProtobufError, decode_request, decode_result
from agent_airlock.doors.wire import DoorInputError, number_problem, read_json
from agent_airlock.policy_file import (
    PolicyFileError,
    PolicyFileInternalError,
    load_policy_file,
)
from agent_airlock.sanitizer import sanitize_output

_JSON = st.recursive(
    st.none()
    | st.booleans()
    | st.integers()
    | st.floats(allow_nan=False, allow_infinity=False)
    | st.text(max_size=16),
    lambda inner: (
        st.lists(inner, max_size=4) | st.dictionaries(st.text(max_size=12), inner, max_size=4)
    ),
    max_leaves=12,
)
_POLICY_KEYS = st.sampled_from(
    [
        "schema_version",
        "allowed_tools",
        "denied_tools",
        "rate_limits",
        "enforcement",
        "default_deny",
        "guards",
        "airlock",
        "filesystem",
        "network",
    ]
)


def _every_reader_agrees(value: object) -> bool:
    """Whether every reader reads every number in ``value``, as ``json.dumps`` spells it,
    as the same value: past 2^53 only a double's exact value is."""
    if isinstance(value, dict):
        return all(_every_reader_agrees(item) for item in value.values())
    if isinstance(value, list):
        return all(_every_reader_agrees(item) for item in value)
    if isinstance(value, bool) or not isinstance(value, int | float) or abs(value) <= 2**53:
        return True
    if isinstance(value, int):
        return abs(value) < 2**1024 and float(value) == value
    return Decimal(repr(value)) == Decimal(value)


def _varint(value: int) -> bytes:
    out = bytearray()
    while True:
        byte, value = value & 0x7F, value >> 7
        out.append(byte | (0x80 if value else 0))
        if not value:
            return bytes(out)


def _decode_both(data: bytes) -> None:
    for decode in (decode_request, decode_result):
        with contextlib.suppress(ProtobufError):
            decode(data)


def _load(tmp: Path, suffix: str, data: bytes) -> None:
    path = tmp / f"policy{suffix}"
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(fd, data)
    finally:
        os.close(fd)
    try:
        load_policy_file(path)
    except PolicyFileInternalError:
        raise  # a crash in the builder, not a refusal
    except PolicyFileError:
        pass


class TestTheDoorJsonReader:
    @given(st.binary(max_size=400))
    def test_bytes_are_read_or_refused(self, data: bytes) -> None:
        with contextlib.suppress(DoorInputError):
            read_json(data)

    @given(_JSON)
    def test_json_round_trips(self, value: object) -> None:
        read = read_json(json.dumps(value))
        assert read == value
        assert (number_problem(read) is None) is _every_reader_agrees(value)


class TestTheExtMcpDecoder:
    @given(st.binary(max_size=300))
    def test_bytes_decode_or_raise_protobuf_error(self, data: bytes) -> None:
        _decode_both(data)


class TestThePolicyFileLoader:
    @given(st.dictionaries(_POLICY_KEYS, _JSON, max_size=5))
    def test_json_documents_load_or_are_refused(self, document: dict[str, object]) -> None:
        import tempfile

        with tempfile.TemporaryDirectory() as tmp:
            _load(Path(tmp), ".json", json.dumps(document).encode("utf-8"))

    @given(st.binary(max_size=200))
    def test_toml_bytes_load_or_are_refused(self, data: bytes) -> None:
        import tempfile

        with tempfile.TemporaryDirectory() as tmp:
            _load(Path(tmp), ".toml", data)


class TestOutputMasking:
    @given(st.text(max_size=500))
    def test_any_text_is_masked_without_raising(self, text: str) -> None:
        result = sanitize_output(text)
        assert isinstance(result.content, str)
        assert result.original_length == len(text)


class TestFoundByFuzzing:
    @pytest.mark.parametrize(
        "hex_input",
        [
            "1025",  # field 2 (mutated) as a varint
            "1838",  # field 3 (error) as a varint
            "1568f84604",  # field 2 as a fixed32
            "15631a6c34b6f483178c",  # field 2 as a fixed32, with trailing bytes
            "1202f846",  # field 2 bytes that are not UTF-8
            "12017b",  # field 2 bytes that are UTF-8 but not JSON
            "0800",  # field 1 (pass) as a varint
            "1a000a00",  # an error and a pass: protobuf keeps the last, so refuse both
            "0a00ff",  # a pass followed by a truncated field
        ],
    )
    def test_decode_result_raises_only_protobuf_error(self, hex_input: str) -> None:
        with pytest.raises(ProtobufError):
            decode_result(bytes.fromhex(hex_input))

    def test_a_scalar_field_written_null_is_refused_not_crashed(self, tmp_path: Path) -> None:
        path = tmp_path / "policy.json"
        fd = os.open(path, os.O_WRONLY | os.O_CREAT, 0o600)
        os.write(fd, b'{"schema_version": 1, "time_restrictions": null}')
        os.close(fd)
        with pytest.raises(PolicyFileError) as raised:
            load_policy_file(path)
        assert not isinstance(raised.value, PolicyFileInternalError)
        assert "time_restrictions is null" in str(raised.value)

    def test_a_deeply_nested_mutated_body_is_a_protobuf_error(self) -> None:
        body = b"[" * 5000  # json.loads raises RecursionError on this
        with pytest.raises(ProtobufError):
            decode_result(b"\x12" + _varint(len(body)) + body)
