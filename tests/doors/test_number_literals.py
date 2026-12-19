"""How the doors read JSON numbers (1.3.6).

A number past a double's range, or an integer past the digit limit, is unreadable input,
never an uncaught error. In a call's arguments a number is decided only where every reader
reads the same value (``wire.number_problem``): a fraction or exponent spelled as the
shortest form of its double, and past 2^53 a double's exact value. A schema's bounds are
read as doubles, so they never make a request unreadable. ``const`` and ``enum`` compare
JSON values (``1`` is not ``true``) and the keywords beside them apply too.
"""

from __future__ import annotations

import http.client
import io
import json
import sys
import threading
from collections.abc import Iterator
from decimal import Decimal
from pathlib import Path
from typing import Any

import pytest

from agent_airlock import AirlockConfig, SecurityPolicy
from agent_airlock.argument_secret_guard import ArgumentSecretGuard
from agent_airlock.cli.check import main as check_main
from agent_airlock.cli.hook_lint import lint_file
from agent_airlock.doors.engine import DecisionEngine
from agent_airlock.doors.ext_mcp import ExtMcpPolicy, _length_delimited, decode_result
from agent_airlock.doors.hosts import HOOK_HANDLERS
from agent_airlock.doors.server import DoorServer, ServeOptions
from agent_airlock.doors.stdio_proxy import PinFile, StdioProxy
from agent_airlock.doors.wire import DoorInputError, NumberReading, number_problem, read_json

TOKEN = "t" * 40
LONG_INT = "9" * 5000
PAY_SCHEMA = {
    "type": "object",
    "properties": {"amount": {"type": "number", "maximum": 1}},
    "required": ["amount"],
}
#: A tool listing as a server written in C or PHP may send it: 0.1 printed with ``%.17g``.
PRECISE_LISTING = (
    b'{"tools": [{"name": "pay", "inputSchema": {"type": "object", "properties": '
    b'{"amount": {"type": "number", "maximum": 1, "default": 0.10000000000000001}}, '
    b'"required": ["amount"]}}]}'
)
#: The double nearest 10^23 is 99999999999999991611392; a Decimal or BigDecimal reader
#: reads ``1e23`` as 10^23 itself.
BIG_SCHEMA = {
    "type": "object",
    "properties": {"amount": {"type": "number", "maximum": 99999999999999991611392}},
    "required": ["amount"],
}
COUNT_SCHEMA = {
    "type": "object",
    "properties": {"count": {"type": "integer", "maximum": 9007199254740992}},
    "required": ["count"],
}


def _request_text(name: str, schema: dict[str, Any], arguments: str) -> str:
    """A check request whose arguments are spelled by hand, so a literal survives as written."""
    head = json.dumps(
        {"schema": "airlock.check/v1", "tool": {"name": name, "input_schema": schema}}
    )
    return head[:-1] + f', "arguments": {arguments}}}'


class TestReadJson:
    @pytest.mark.parametrize(
        "literal",
        ["1e400", "-1e400", "1.7976931348623159e308", "1e99999999999999999999999", LONG_INT],
    )
    def test_refused(self, literal: str) -> None:
        with pytest.raises(DoorInputError):
            read_json('{"x": ' + literal + "}")

    @pytest.mark.parametrize("numbers", ["exact", "forwarded", "as_sent"])
    def test_the_digit_limit_is_the_doors_own(self, numbers: NumberReading) -> None:
        before = sys.get_int_max_str_digits()
        sys.set_int_max_str_digits(0)
        try:
            with pytest.raises(DoorInputError):
                read_json('{"x": ' + LONG_INT + "}", numbers=numbers)
        finally:
            sys.set_int_max_str_digits(before)

    @pytest.mark.parametrize(
        "bound",
        [
            "1.7976931348623157e308",
            "9223372036854775807",
            "18446744073709551615",
            "0.29999999999999999",
            "1e-400",
        ],
    )
    def test_a_schemas_numbers_never_make_it_unreadable(self, bound: str) -> None:
        text = _request_text("pay", PAY_SCHEMA, "{}").replace(
            '"maximum": 1}', '"maximum": ' + bound + "}"
        )
        assert bound in text
        assert isinstance(
            read_json(text)["tool"]["input_schema"]["properties"]["amount"]["maximum"], int | float
        )


class TestNumberProblem:
    @pytest.mark.parametrize(
        "literal",
        [
            "1.0000000000000001",
            "1e-400",
            "4e-324",
            "9007199254740993.0",
            "0e99999999999999999999",
            "4503599627370496.5",
            "9007199254740993",
            "-9007199254740993",
            "-9223372036854775809",
            "18446744073709551615",
            "1" + "0" * 400,
            "1e23",
            "-1e23",
            "1e300",
            "1.7976931348623157e308",
            "1152921504606847000",
            "1.152921504606847e18",
            "99999999999999991611392.0",
        ],
    )
    def test_refused_in_arguments(self, literal: str) -> None:
        assert number_problem(read_json('{"x": ' + literal + "}")) is not None
        assert number_problem(read_json('{"a": [{"b": ' + literal + "}]}")) is not None

    @pytest.mark.parametrize(
        ("literal", "value"),
        [
            ("0.1", 0.1),
            ("1.50", 1.5),
            ("-0.0", -0.0),
            ("1E2", 100.0),
            ("1e22", 1e22),
            ("5e-324", 5e-324),
            ("0.30000000000000004", 0.30000000000000004),
            ("9007199254740992.0", 9007199254740992.0),
            ("9007199254740992", 9007199254740992),
            ("-9007199254740992", -9007199254740992),
            ("1152921504606846976", 2**60),
            ("-9223372036854775808", -(2**63)),
            ("99999999999999991611392", 99999999999999991611392),
        ],
    )
    def test_read_in_arguments(self, literal: str, value: float | int) -> None:
        read = read_json('{"x": ' + literal + "}")
        assert number_problem(read) is None
        assert read["x"] == value and isinstance(read["x"], type(value))

    @pytest.mark.parametrize(
        ("arguments", "problem"),
        [
            ({"x": 1e23}, True),
            ({"x": float("inf")}, True),
            ({"x": [{"y": 9007199254740993}]}, True),
            ({"x": 0.1}, False),
            ({"x": True, "y": None, "z": "1e23"}, False),
        ],
    )
    def test_a_value_no_door_parsed_is_judged_by_repr(
        self, arguments: dict[str, Any], problem: bool
    ) -> None:
        assert (number_problem(arguments) is not None) is problem


class TestCheck:
    @pytest.fixture
    def policy(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> str:
        monkeypatch.setenv("AIRLOCK_STATE_DIR", str(tmp_path))
        path = tmp_path / "policy.toml"
        path.write_text(
            'schema_version = 1\nallowed_tools = ["pay", "count"]\ndefault_deny = true\n',
            encoding="utf-8",
        )
        path.chmod(0o600)
        return str(path)

    def _check(
        self,
        monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str],
        policy: str,
        stdin: str,
    ) -> tuple[int, str]:
        monkeypatch.setattr("sys.stdin", io.TextIOWrapper(io.BytesIO(stdin.encode())))
        code = check_main(["--policy", policy])
        return code, capsys.readouterr().out

    def test_a_number_past_a_doubles_range_is_unreadable(
        self, policy: str, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        stdin = _request_text("pay", PAY_SCHEMA, '{"amount": 1e400}')
        assert self._check(monkeypatch, capsys, policy, stdin) == (2, "")

    @pytest.mark.parametrize("amount", ["1.0000000000000001", "1e-400"])
    def test_a_number_read_otherwise_is_denied(
        self,
        policy: str,
        monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str],
        amount: str,
    ) -> None:
        stdin = _request_text("pay", PAY_SCHEMA, '{"amount": ' + amount + "}")
        code, out = self._check(monkeypatch, capsys, policy, stdin)
        verdict = json.loads(out)
        assert code == 1 and (verdict["decision"], verdict["rule_id"]) == ("deny", "number_reading")
        assert amount not in out

    @pytest.mark.parametrize(
        "bound",
        ["1.7976931348623157E+308", "9223372036854775807", "18446744073709551615"],
    )
    def test_a_wide_bound_still_decides(
        self,
        policy: str,
        monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str],
        bound: str,
    ) -> None:
        stdin = _request_text("pay", PAY_SCHEMA, '{"amount": 25}').replace(
            '"maximum": 1}', '"maximum": ' + bound + "}"
        )
        assert bound in stdin
        code, out = self._check(monkeypatch, capsys, policy, stdin)
        assert code == 0 and json.loads(out)["decision"] == "allow"

    def test_a_bound_reads_the_number_as_written(
        self, policy: str, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        code, out = self._check(
            monkeypatch, capsys, policy, _request_text("pay", PAY_SCHEMA, '{"amount": 1.0}')
        )
        assert code == 0 and json.loads(out)["decision"] == "allow"
        code, out = self._check(
            monkeypatch, capsys, policy, _request_text("pay", PAY_SCHEMA, '{"amount": 1.5}')
        )
        assert code == 1 and json.loads(out)["decision"] == "deny"

    def test_an_integer_past_2_53_a_double_cannot_hold_is_denied(
        self, policy: str, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        stdin = _request_text("count", COUNT_SCHEMA, '{"count": 9007199254740993}')
        code, out = self._check(monkeypatch, capsys, policy, stdin)
        assert code == 1 and json.loads(out)["rule_id"] == "number_reading"

    def test_an_integer_a_double_holds_is_decided(
        self, policy: str, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        stdin = _request_text("count", COUNT_SCHEMA, '{"count": 9007199254740992}')
        code, out = self._check(monkeypatch, capsys, policy, stdin)
        assert code == 0 and json.loads(out)["decision"] == "allow"
        stdin = _request_text("count", COUNT_SCHEMA, '{"count": 9007199254740994}')
        code, out = self._check(monkeypatch, capsys, policy, stdin)
        assert code == 1 and json.loads(out)["decision"] == "deny"

    def test_a_number_past_2_53_is_read_only_as_its_exact_double(
        self, policy: str, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        for amount in ("1e23", "99999999999999991611392.0"):
            stdin = _request_text("pay", BIG_SCHEMA, '{"amount": ' + amount + "}")
            code, out = self._check(monkeypatch, capsys, policy, stdin)
            assert code == 1 and json.loads(out)["rule_id"] == "number_reading"
        stdin = _request_text("pay", BIG_SCHEMA, '{"amount": 99999999999999991611392}')
        code, out = self._check(monkeypatch, capsys, policy, stdin)
        assert code == 0 and json.loads(out)["decision"] == "allow"

    def test_a_long_integer_is_unreadable(
        self, policy: str, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        stdin = _request_text("count", COUNT_SCHEMA, '{"count": ' + LONG_INT + "}")
        assert self._check(monkeypatch, capsys, policy, stdin) == (2, "")


class TestServe:
    @pytest.fixture
    def door(self, tmp_path: Path) -> Iterator[DoorServer]:
        engine = DecisionEngine(
            SecurityPolicy(allowed_tools=["pay"], default_deny=True), state_dir=tmp_path
        )
        door = DoorServer(
            engine, ServeOptions(port=0, tokens={TOKEN: "alice"}), hooks=HOOK_HANDLERS
        )
        threading.Thread(target=door.serve_forever, daemon=True).start()
        yield door
        door.shutdown()

    def _post(self, door: DoorServer, body: str) -> tuple[int, dict[str, Any]]:
        port = int(door.server.server_address[1])  # type: ignore[index]
        connection = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        connection.request(
            "POST",
            "/v1/check",
            body=body.encode(),
            headers={"Content-Type": "application/json", "Authorization": f"Bearer {TOKEN}"},
        )
        response = connection.getresponse()
        status, payload = response.status, json.loads(response.read() or b"{}")
        connection.close()
        return status, payload

    @pytest.mark.parametrize("amount", [LONG_INT, "1e400"])
    def test_unreadable_numbers_are_400(self, door: DoorServer, amount: str) -> None:
        status, payload = self._post(
            door, _request_text("pay", PAY_SCHEMA, '{"amount": ' + amount + "}")
        )
        assert status == 400 and "error" in payload

    def test_a_number_read_otherwise_is_denied(self, door: DoorServer) -> None:
        status, payload = self._post(
            door, _request_text("pay", PAY_SCHEMA, '{"amount": 1.0000000000000001}')
        )
        assert status == 200 and (payload["decision"], payload["rule_id"]) == (
            "deny",
            "number_reading",
        )

    def test_a_number_within_the_bound_is_decided(self, door: DoorServer) -> None:
        status, payload = self._post(door, _request_text("pay", PAY_SCHEMA, '{"amount": 0.5}'))
        assert status == 200 and payload["decision"] == "allow"


class TestRun:
    TOOL = {"name": "pay", "description": "Pay.", "inputSchema": PAY_SCHEMA}

    def _proxy(self, tmp_path: Path, schema: dict[str, Any] = PAY_SCHEMA) -> StdioProxy:
        engine = DecisionEngine(
            SecurityPolicy(allowed_tools=["pay"], default_deny=True),
            config=AirlockConfig(audit_log_path=tmp_path / "audit.jsonl"),
            state_dir=tmp_path / "state",
            defer_to_host=False,
        )
        proxy = StdioProxy(engine, pin_file=PinFile(tmp_path / "pins.json"))
        sent, _ = proxy.from_client(b'{"jsonrpc": "2.0", "id": 2, "method": "tools/list"}\n')
        assert len(sent) == 1
        tool = {**self.TOOL, "inputSchema": schema}
        listing = {"jsonrpc": "2.0", "id": 2, "result": {"tools": [tool]}}
        assert proxy.from_server(json.dumps(listing).encode() + b"\n")
        return proxy

    def _call(self, proxy: StdioProxy, amount: str) -> tuple[list[bytes], list[bytes]]:
        line = (
            '{"jsonrpc": "2.0", "id": 7, "method": "tools/call", '
            '"params": {"name": "pay", "arguments": {"amount": ' + amount + "}}}\n"
        )
        return proxy.from_client(line.encode())

    @pytest.mark.parametrize("amount", ["1e400", "-1e400", LONG_INT])
    def test_an_unreadable_number_is_not_forwarded(self, tmp_path: Path, amount: str) -> None:
        sent, reply = self._call(self._proxy(tmp_path), amount)
        assert sent == [] and json.loads(reply[0])["error"]["code"] == -32700

    @pytest.mark.parametrize("amount", ["9007199254740993", "1e23", "1.152921504606847e18"])
    def test_a_number_read_otherwise_is_refused(self, tmp_path: Path, amount: str) -> None:
        sent, reply = self._call(self._proxy(tmp_path, BIG_SCHEMA), amount)
        assert sent == [] and "AIRLOCK_BLOCK" in json.dumps(json.loads(reply[0]))

    def test_the_server_reads_the_checked_value(self, tmp_path: Path) -> None:
        sent, reply = self._call(self._proxy(tmp_path), "1.0000000000000001")
        assert reply == []
        assert json.loads(sent[0])["params"]["arguments"]["amount"] == 1.0
        assert b"1.0000000000000001" not in sent[0]

    def test_a_number_past_2_53_is_forwarded_as_its_exact_double(self, tmp_path: Path) -> None:
        sent, reply = self._call(self._proxy(tmp_path / "a", BIG_SCHEMA), "9007199254740993.0")
        assert reply == [] and b"9007199254740992.0" in sent[0]
        sent, reply = self._call(self._proxy(tmp_path / "b", BIG_SCHEMA), "99999999999999991611392")
        assert reply == [] and b"99999999999999991611392" in sent[0]

    def test_a_precise_number_in_a_result_still_passes(self, tmp_path: Path) -> None:
        proxy = self._proxy(tmp_path)
        sent, _ = self._call(proxy, "0.5")
        assert len(sent) == 1
        result = (
            b'{"jsonrpc": "2.0", "id": 7, "result": {"content": [], '
            b'"structuredContent": {"pi": 3.14159265358979323846}}}\n'
        )
        (out,) = proxy.from_server(result)
        assert json.loads(out)["result"]["structuredContent"]["pi"] == pytest.approx(3.14159265)

    def test_a_listing_with_precise_numbers_is_still_enforced(self, tmp_path: Path) -> None:
        engine = DecisionEngine(
            SecurityPolicy(allowed_tools=["pay"], default_deny=True),
            config=AirlockConfig(audit_log_path=tmp_path / "audit.jsonl"),
            state_dir=tmp_path / "state",
            defer_to_host=False,
        )
        proxy = StdioProxy(engine, pin_file=PinFile(tmp_path / "pins.json"))
        proxy.from_client(b'{"jsonrpc": "2.0", "id": 2, "method": "tools/list"}\n')
        listing = PRECISE_LISTING.replace(b"{", b'{"jsonrpc": "2.0", "id": 2, "result": {', 1)
        assert proxy.from_server(listing + b"}\n")
        sent, reply = self._call(proxy, "5000")
        assert sent == [] and "AIRLOCK_BLOCK" in json.dumps(json.loads(reply[0]))


class TestExtMcp:
    def _policy(self, tmp_path: Path) -> ExtMcpPolicy:
        engine = DecisionEngine(
            SecurityPolicy(allowed_tools=["pay"], default_deny=True),
            config=AirlockConfig(audit_log_path=tmp_path / "audit.jsonl"),
            state_dir=tmp_path / "state",
            defer_to_host=False,
        )
        return ExtMcpPolicy(engine)

    @staticmethod
    def _message(method: bytes, body: bytes) -> bytes:
        return (
            _length_delimited(1, b"pay-backend")
            + _length_delimited(2, method)
            + _length_delimited(4, body)
        )

    def _call(self, policy: ExtMcpPolicy, amount: str) -> dict[str, Any]:
        body = ('{"name": "pay", "arguments": {"amount": ' + amount + "}}").encode()
        return decode_result(policy.check_request(self._message(b"tools/call", body)))

    def test_a_listing_with_precise_numbers_is_recorded(self, tmp_path: Path) -> None:
        policy = self._policy(tmp_path)
        listed = policy.check_response(self._message(b"tools/list", PRECISE_LISTING))
        assert decode_result(listed) == {"pass": True}
        assert self._call(policy, "0.5") == {"pass": True}
        assert "AIRLOCK_BLOCK" in self._call(policy, "5000")["error"]["reason"]

    @pytest.mark.parametrize("amount", ["1.0000000000000001", "1e400", "9007199254740993"])
    def test_a_call_with_an_unreadable_number_is_refused(self, tmp_path: Path, amount: str) -> None:
        policy = self._policy(tmp_path)
        policy.check_response(self._message(b"tools/list", PRECISE_LISTING))
        assert self._call(policy, amount)["error"]["code"] == 1


class TestHookLint:
    def test_a_config_is_read_as_sent(self, tmp_path: Path) -> None:
        shipped = Path(__file__).resolve().parents[2] / "plugins/agent-airlock/hooks/hooks.json"
        text = shipped.read_text(encoding="utf-8")
        config = tmp_path / "hooks.json"
        config.write_text(
            text.replace("{", '{"x-ratio": 0.10000000000000001, "x-id": 9007199254740993, ', 1),
            encoding="utf-8",
        )
        result = lint_file(config)
        assert result.error is None
        assert result.exit_code == lint_file(shipped).exit_code == 0


def _engine(tmp_path: Path, policy: SecurityPolicy | None = None) -> DecisionEngine:
    return DecisionEngine(
        policy or SecurityPolicy(allowed_tools=["*"]),
        config=AirlockConfig(audit_log_path=tmp_path / "audit.jsonl"),
        state_dir=tmp_path / "state",
        defer_to_host=False,
    )


def _decide(engine: DecisionEngine, schema: dict[str, Any], value: Any) -> str:
    request = {
        "schema": "airlock.check/v1",
        "tool": {
            "name": "t",
            "input_schema": {"type": "object", "properties": {"x": schema}, "required": ["x"]},
        },
        "arguments": {"x": value},
    }
    return engine.check(request).decision


class TestChangedArguments:
    def test_a_rewritten_call_keeps_its_numbers(self, tmp_path: Path) -> None:
        engine = _engine(
            tmp_path,
            SecurityPolicy(
                allowed_tools=["*"], argument_secret_guard=ArgumentSecretGuard(mode="mask")
            ),
        )
        schema = {
            "type": "object",
            "properties": {
                "memo": {"type": "string"},
                "amount": BIG_SCHEMA["properties"]["amount"],
            },
        }
        head = json.dumps(
            {"schema": "airlock.check/v1", "tool": {"name": "pay", "input_schema": schema}}
        )
        for amount, decision in (("99999999999999991611392.0", "deny"), ("1e22", "allow")):
            text = (
                head[:-1]
                + ', "arguments": {"memo": "AKIAIOSFODNN7EXAMPLE", "amount": '
                + amount
                + "}}"
            )
            verdict = engine.check(read_json(text))
            assert verdict.decision == decision
            if decision == "allow":
                assert verdict.updated_arguments is not None
                sent = json.loads(json.dumps(verdict.updated_arguments), parse_float=Decimal)
                assert sent["amount"] == Decimal(1e22)


class TestListedValues:
    @pytest.mark.parametrize(
        ("schema", "value"),
        [
            ({"const": True}, 1),
            ({"type": "integer", "enum": [0, 1]}, False),
            ({"const": 1}, True),
            ({"enum": [False]}, 0),
            ({"type": "number", "enum": [1, 2]}, True),
            ({"const": {"a": 1}}, {"a": True}),
            ({"type": "array", "items": {"const": 1}}, [True]),
            ({"type": "number", "enum": [1, 500], "maximum": 100}, 500),
            ({"type": "number", "const": 500, "maximum": 100}, 500),
            ({"type": "string", "enum": ["abc", "abcdef"], "maxLength": 3}, "abcdef"),
            ({"type": "string", "enum": ["abc", "ABC"], "pattern": "^[a-z]+$"}, "ABC"),
            ({"type": "integer", "enum": [1, "1"]}, "1"),
            ({"type": "integer", "enum": [1, 2.5]}, 2.5),
            ({"type": "array", "enum": [[1, 2, 3]], "maxItems": 2}, [1, 2, 3]),
            ({"const": 1, "enum": [2]}, 1),
        ],
    )
    def test_denied(self, tmp_path: Path, schema: dict[str, Any], value: Any) -> None:
        assert _decide(_engine(tmp_path), schema, value) == "deny"

    @pytest.mark.parametrize(
        ("schema", "value"),
        [
            ({"const": True}, True),
            ({"type": "integer", "enum": [0, 1]}, 0),
            ({"const": 1}, 1.0),
            ({"enum": [None, "a"]}, None),
            ({"const": {"a": [1, "b"]}}, {"a": [1, "b"]}),
            ({"type": "number", "enum": [1, 500], "maximum": 100}, 1),
            ({"type": "string", "enum": ["abc", "abcdef"], "maxLength": 3}, "abc"),
        ],
    )
    def test_allowed(self, tmp_path: Path, schema: dict[str, Any], value: Any) -> None:
        assert _decide(_engine(tmp_path), schema, value) == "allow"
