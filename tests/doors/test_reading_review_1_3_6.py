"""How the doors read the rest of a call's shapes (1.3.6).

Each class names one reading: listed values compared by key in linear time, listed values
beside a generated model, a number reader that never raises, keywords with no ``type``, the
red team's baseline, requests without an id, the shapes of a server's answers, the root's
``const`` / ``enum``, a ``null`` for an optional nested property, text that is not valid
Unicode beside ``max_bytes``, a server number past a double's range, and keys that differ
only in case.
"""

from __future__ import annotations

import inspect
import json
import math
import sys
import time
from collections.abc import Callable
from decimal import Decimal
from fractions import Fraction
from pathlib import Path
from typing import Any

import pytest

from agent_airlock import AirlockConfig, SecurityPolicy
from agent_airlock.doors import contract as contract_module
from agent_airlock.doors import stdio_proxy as proxy_module
from agent_airlock.doors.contract import ContractError, ToolContract
from agent_airlock.doors.engine import DecisionEngine, Verdict
from agent_airlock.doors.stdio_proxy import PinFile, StdioProxy
from agent_airlock.doors.wire import argument_problem, number_problem
from agent_airlock.integrations._engine_hooks import ToolCallGate
from agent_airlock.red_team import red_team

SECRET = "sk-ant-api03-" + "a" * 90
PAY = {
    "name": "pay",
    "description": "Pay.",
    "inputSchema": {"type": "object", "properties": {"amount": {"type": "number"}}},
}
UI_OK = {"contents": [{"uri": "ui://w", "mimeType": "text/html;profile=mcp-app", "text": "<p>"}]}


def _engine(tmp_path: Path, **options: Any) -> DecisionEngine:
    return DecisionEngine(
        SecurityPolicy(allowed_tools=["*"]),
        config=AirlockConfig(audit_log_path=tmp_path / "audit.jsonl"),
        state_dir=tmp_path / "state",
        **options,
    )


def _check(engine: DecisionEngine, schema: dict[str, Any], arguments: Any) -> Verdict:
    request = {
        "schema": "airlock.check/v1",
        "tool": {"name": "t", "input_schema": schema},
        "arguments": arguments,
    }
    return engine.check(request)


def _property(sub: dict[str, Any]) -> dict[str, Any]:
    return {"type": "object", "properties": {"x": sub}, "required": ["x"]}


def _best(run: Callable[[], object], rounds: int = 3) -> float:
    times = []
    for _ in range(rounds):
        start = time.perf_counter()
        run()
        times.append(time.perf_counter() - start)
    return min(times)


def _b(message: dict[str, Any]) -> bytes:
    return json.dumps(message).encode() + b"\n"


def _proxy(tmp_path: Path, tools: list[dict[str, Any]] | None = None) -> StdioProxy:
    engine = DecisionEngine(
        SecurityPolicy(allowed_tools=["*"]),
        config=AirlockConfig(audit_log_path=tmp_path / "audit.jsonl"),
        state_dir=tmp_path / "state",
        defer_to_host=False,
    )
    made = StdioProxy(engine, pin_file=PinFile(tmp_path / "pins.json"))
    made.from_client(_b({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}))
    assert made.from_server(_b({"jsonrpc": "2.0", "id": 1, "result": {"tools": tools or [PAY]}}))
    return made


def _call(proxy: StdioProxy, request_id: int = 7) -> None:
    params = {"name": "pay", "arguments": {"amount": 1}}
    sent, answered = proxy.from_client(
        _b({"jsonrpc": "2.0", "id": request_id, "method": "tools/call", "params": params})
    )
    assert len(sent) == 1 and answered == []


def _answers(proxy: StdioProxy, message: dict[str, Any]) -> list[dict[str, Any]]:
    return [json.loads(line) for line in proxy.from_server(_b(message))]


class TestLinearReadings:
    @pytest.mark.timing
    def test_the_head_of_a_line_with_open_strings_is_read_in_linear_time(self) -> None:
        """Best of three at n and 4n: linear is about 4x; reading from every quote to the
        end again is about 16x."""

        def head(n: int) -> bytes:
            return b'{"' + b'\\"' * n

        small = _best(lambda: proxy_module._top_level(head(8_000)))
        large = _best(lambda: proxy_module._top_level(head(32_000)))
        assert large < max(small * 10, 0.05), (small, large)

    @pytest.mark.timing
    def test_listed_values_are_matched_in_linear_time(self, tmp_path: Path) -> None:
        engine = _engine(tmp_path)

        def run(n: int) -> Callable[[], object]:
            listed = [f"v{i}" for i in range(n)]
            schema = _property({"type": "array", "items": {"enum": listed}})
            values = listed[::-1]  # each one found last by a scan in listed order

            def check() -> None:
                assert _check(engine, schema, {"x": values}).decision == "allow"

            return check

        small, large = _best(run(1_000)), _best(run(4_000))
        assert large < max(small * 10, 0.2), (small, large)


class TestListedKeys:
    VALUES: tuple[Any, ...] = (
        0,
        -0.0,
        0.0,
        1,
        1.0,
        True,
        False,
        None,
        "1",
        "",
        2**53,
        2**53 + 1,
        2.0**53,
        9007199254740993.0,
        1e23,
        10**23,
        99999999999999991611392,
        math.inf,
        -math.inf,
        math.nan,
        [],
        [1],
        [1.0],
        [True],
        (1,),
        {},
        {"a": 1},
        {"a": 1.0},
        {"a": True},
        {"a": [1, {"b": None}]},
        {"a": [1.0, {"b": None}]},
        {"b": 1},
        Decimal(1),
        Fraction(1, 2),
        0.5,
    )

    def test_keys_agree_with_json_equality(self) -> None:
        key, equal = contract_module._json_key, contract_module._json_equal
        for left in self.VALUES:
            for right in self.VALUES:
                assert (key(left) == key(right)) is equal(left, right), (left, right)


class TestListedValuesBesideModels:
    OBJECT = {"type": "object", "properties": {"a": {"type": "integer"}}}

    @pytest.mark.parametrize(
        ("value", "decision"),
        [({"a": 1}, "allow"), ({"a": 2}, "deny"), ({"a": True}, "deny"), ({}, "deny")],
    )
    def test_an_object_listed_beside_its_properties(
        self, tmp_path: Path, value: Any, decision: str
    ) -> None:
        schema = _property({**self.OBJECT, "enum": [{"a": 1}]})
        assert _check(_engine(tmp_path), schema, {"x": value}).decision == decision

    @pytest.mark.parametrize(
        ("value", "decision"),
        [([{"a": 1}], "allow"), ([{"a": 1}, {"a": 1}], "allow"), ([{"a": 2}], "deny")],
    )
    def test_arrays_of_listed_objects(self, tmp_path: Path, value: Any, decision: str) -> None:
        schema = _property({"type": "array", "items": {**self.OBJECT, "const": {"a": 1}}})
        assert _check(_engine(tmp_path), schema, {"x": value}).decision == decision

    @pytest.mark.parametrize(("value", "decision"), [([{"a": 1}], "allow"), ([{"a": 3}], "deny")])
    def test_an_array_of_objects_listed_whole(
        self, tmp_path: Path, value: Any, decision: str
    ) -> None:
        schema = _property({"type": "array", "items": self.OBJECT, "enum": [[{"a": 1}]]})
        assert _check(_engine(tmp_path), schema, {"x": value}).decision == decision


class TestNumberReadingNeverRaises:
    def test_a_float_subclass_is_read_by_its_value(self) -> None:
        class Loud(float):
            def __repr__(self) -> str:
                raise RuntimeError("no text")

            __str__ = __repr__

        assert number_problem(Loud(1e23)) is not None
        assert number_problem(Loud(0.5)) is None
        assert number_problem({"x": [Loud(math.inf)]}) is not None

    def test_a_value_that_contains_itself_is_a_problem(self) -> None:
        looped: dict[str, Any] = {"a": 1}
        looped["self"] = looped
        assert number_problem(looped) is not None
        listed: list[Any] = [1]
        listed.append(listed)
        assert number_problem({"x": listed}) is not None

    @pytest.mark.parametrize(
        "value",
        [Decimal("1E+23"), Decimal("0.1"), Fraction(1, 3), complex(1, 0), {2**53 + 1}],
    )
    def test_numbers_json_does_not_carry_are_judged(self, value: Any) -> None:
        assert number_problem({"x": value}) is not None

    def test_a_set_is_read_through(self) -> None:
        assert number_problem({"x": frozenset({1e23})}) is not None
        assert number_problem({"x": {1, 2}}) is None

    def test_any_collection_is_read_and_an_iterator_is_left_unused(self) -> None:
        from collections import deque

        assert number_problem({"x": deque([0.5, 1e23])}) is not None
        assert number_problem({"x": {"a": 1e23}.values()}) is not None
        values = iter([1e23])
        assert number_problem({"x": values}) is None
        assert next(values) == 1e23

    def test_a_range_is_read_by_its_ends(self) -> None:
        assert number_problem({"x": range(2**53 - 1, 2**53 + 2)}) is not None
        assert number_problem({"x": range(10**12)}) is None

    def test_a_shared_value_is_read_once(self) -> None:
        shared = [1.5] * 10
        assert number_problem({"a": shared, "b": shared, "c": [shared, shared]}) is None

    def test_the_door_refuses_a_value_that_contains_itself(self, tmp_path: Path) -> None:
        looped: dict[str, Any] = {}
        looped["self"] = looped
        gate = ToolCallGate(
            SecurityPolicy(allowed_tools=["*"]),
            host="test",
            config=AirlockConfig(audit_log_path=tmp_path / "audit.jsonl"),
        )
        verdict = _check(gate.engine, {"type": "object"}, {"x": looped})
        assert verdict.decision == "deny"

    @pytest.mark.parametrize("schema", [{"type": "object"}, {"type": "object", "enum": [{}]}])
    def test_a_value_too_deep_to_write_is_refused(
        self, tmp_path: Path, schema: dict[str, Any]
    ) -> None:
        deep: Any = 1
        for _ in range(50_000):
            deep = [deep]
        gate = ToolCallGate(
            SecurityPolicy(allowed_tools=["*"]),
            host="test",
            config=AirlockConfig(audit_log_path=tmp_path / "audit.jsonl"),
        )
        assert _check(gate.engine, schema, {"x": deep}).decision == "deny"

    def test_every_python_refuses_at_the_same_depth(self, tmp_path: Path) -> None:
        # From 3.14 ``json`` writes values 3.13 refused with RecursionError, so the
        # limit is explicit (``_nesting.MAX_ENCODE_DEPTH``), not the interpreter's.
        from agent_airlock._nesting import MAX_ENCODE_DEPTH

        def nested(levels: int) -> Any:
            value: Any = 1
            for _ in range(levels):
                value = [value]
            return value

        gate = ToolCallGate(
            SecurityPolicy(allowed_tools=["*"]),
            host="test",
            config=AirlockConfig(audit_log_path=tmp_path / "audit.jsonl"),
        )
        # {"x": ...} is one level, so x may hold MAX_ENCODE_DEPTH - 1.
        at_limit = _check(gate.engine, {"type": "object"}, {"x": nested(MAX_ENCODE_DEPTH - 1)})
        assert at_limit.decision == "allow"
        past = _check(gate.engine, {"type": "object"}, {"x": nested(MAX_ENCODE_DEPTH)})
        assert past.decision == "deny"
        assert past.rule_id == "number_reading"
        assert "levels deep" in (past.reason or "")


class TestEveryDecimalBuildReadsAlike:
    """A CPython built without libmpdec (CI's 3.15.3) reads ``decimal`` through
    ``_pydecimal``, which reads exponents the C module refuses; the reader states the C
    module's limits itself, so the verdict does not depend on the build."""

    # Each spelling the C module refuses, beside its nearest neighbour that it reads.
    REFUSED = [
        "0e99999999999999999999",
        "0e1000000000000000000",
        "10e999999999999999999",
        "123.45e999999999999999998",
        "0.00e1000000000000000002",
        "1e-1999999999999999998",
        "0e-1999999999999999998",
        "1.5e-1999999999999999997",
        "1e-" + "9" * 30,
    ]
    READ = [
        "0e999999999999999999",
        "0.1e1000000000000000000",
        "0.00e1000000000000000001",
        "1e-1999999999999999997",
        "1e" + "0" * 5000 + "5",
        "1e400",
        "2.5e-8",
    ]

    @pytest.mark.parametrize("spelling", REFUSED + READ)
    def test_the_stated_limits_are_the_c_modules(self, spelling: str) -> None:
        import decimal

        from agent_airlock.doors.wire import _past_decimal_exponents

        c_module = sys.modules.get("_decimal")
        if c_module is not None and decimal.Decimal is c_module.Decimal:
            try:
                decimal.Decimal(spelling)
                c_refuses = False
            except decimal.InvalidOperation:
                c_refuses = True
            assert c_refuses == (spelling in self.REFUSED)
        assert _past_decimal_exponents(spelling) == (spelling in self.REFUSED)

    @pytest.mark.parametrize("spelling", REFUSED)
    def test_the_pure_python_module_refuses_them_too(
        self, spelling: str, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import _pydecimal

        from agent_airlock.doors import wire

        monkeypatch.setattr(wire, "Decimal", _pydecimal.Decimal)
        try:
            read = wire.read_json('{"x": ' + spelling + "}")
        except wire.DoorInputError:
            return  # past a double's range: unreadable input, refused before any check
        assert number_problem(read) is not None

    LONG = [
        "1e" + "0" * 5000 + "5",
        "1." + "0" * 5000,
        "0." + "1" * 4400,
        "1" + "0" * 20 + "." + "0" * 5000 + "e-3",
        "-2.5" + "0" * 6000 + "e-0" + "0" * 4999 + "8",
    ]

    @pytest.mark.parametrize("spelling", LONG)
    def test_a_long_spelling_reads_alike_without_libmpdec(
        self, spelling: str, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # ``_pydecimal`` reads a spelling with ``int()``, which raises past 4,300 digits.
        import _pydecimal

        from agent_airlock.doors import wire

        text = '{"x": ' + spelling + "}"
        with_libmpdec = number_problem(wire.read_json(text))
        monkeypatch.setattr(wire, "Decimal", _pydecimal.Decimal)
        assert number_problem(wire.read_json(text)) == with_libmpdec


class TestEveryEngineKeepsItsSettings:
    def test_a_sibling_without_deferral_keeps_every_other_setting(self, tmp_path: Path) -> None:
        config = AirlockConfig(audit_log_path=tmp_path / "audit.jsonl")
        engine = DecisionEngine(
            SecurityPolicy(allowed_tools=["*"]),
            config=config,
            agent_id="agent-1",
            agent_roles=("reader",),
            strict_contracts=False,
            state_dir=tmp_path / "state",
            keep_audit_path=True,
            defer_to_host=True,
            door_session_guards=False,
        )
        sibling = engine.without_deferral()
        assert sibling.config is engine.config
        assert sibling.agent_id == "agent-1" and sibling.agent_roles == ("reader",)
        assert sibling._strict is False and sibling._keep_audit_path is True
        assert sibling._state_dir == tmp_path / "state" and sibling._defer_to_host is False
        # One store of runs: a session's run is the same whichever route decides its call.
        assert sibling._runs is engine._runs and sibling._runs.guard_keys is False
        assert sibling._tags_unseen is engine._tags_unseen is True
        adapter = DecisionEngine(
            SecurityPolicy(allowed_tools=["*"]), state_dir=tmp_path / "adapter", tags_unseen=False
        )
        assert adapter.without_deferral()._tags_unseen is False
        rechecking = DecisionEngine(
            SecurityPolicy(allowed_tools=["*"]),
            state_dir=tmp_path / "rechecking",
            rechecks_asked_calls=True,
        )
        assert rechecking.without_deferral()._rechecks_asked is True
        assert set(inspect.signature(DecisionEngine).parameters) == {
            "policy",
            "config",
            "agent_id",
            "agent_roles",
            "strict_contracts",
            "state_dir",
            "keep_audit_path",
            "defer_to_host",
            "door_session_guards",
            "_runs",
            "tags_unseen",
            "rechecks_asked_calls",
            # Not carried: the sibling, built lazily, never refuses at start; it refuses each
            # call while the policy sets what no door applies (test_unapplied_policy_refused).
            "refuse_at_start",
        }, "a new setting must be carried by without_deferral()"


class TestKeywordsWithoutAType:
    @pytest.mark.parametrize(
        ("sub", "value", "decision"),
        [
            ({"maximum": 100}, 500, "deny"),
            ({"maximum": 100}, 50, "allow"),
            ({"maximum": 100}, "abc", "allow"),  # a maximum governs numbers only
            ({"minimum": 0}, -5, "deny"),
            ({"exclusiveMaximum": 1}, 1, "deny"),
            ({"exclusiveMinimum": 0}, 0, "deny"),
            ({"maxLength": 1}, "abc", "deny"),
            ({"maxLength": 1}, 5, "allow"),
            ({"minLength": 3}, "ab", "deny"),
            ({"pattern": "^a$"}, "b", "deny"),
            ({"pattern": "^a$"}, "a", "allow"),
            ({"maxItems": 1}, [1, 2], "deny"),
            ({"minItems": 2}, [1], "deny"),
            ({"minItems": 2}, "x", "allow"),
            ({"items": {"type": "integer"}}, ["a"], "deny"),
            ({"items": {"type": "integer"}}, [1], "allow"),
            ({"additionalProperties": False}, {"y": 1}, "deny"),
            ({"additionalProperties": {"type": "integer"}}, {"y": "s"}, "deny"),
            ({"const": 500, "maximum": 100}, 500, "deny"),
            ({"enum": [1, 500], "maximum": 100}, 500, "deny"),
            ({"enum": [1, 500], "maximum": 100}, 1, "allow"),
            ({"enum": ["a", "abc"], "maxLength": 1}, "abc", "deny"),
            ({"const": [1, 2], "maxItems": 1}, [1, 2], "deny"),
        ],
    )
    def test_each_keyword_holds_the_kind_it_governs(
        self, tmp_path: Path, sub: dict[str, Any], value: Any, decision: str
    ) -> None:
        assert _check(_engine(tmp_path), _property(sub), {"x": value}).decision == decision

    def test_every_enforced_keyword_is_read_with_or_without_a_type(self) -> None:
        kinds = contract_module._KIND_KEYWORDS
        others = {"type", "properties", "enum", "const", "anyOf", "oneOf", "$ref"}
        others |= {"$defs", "definitions"}
        assert contract_module._ENFORCED - kinds == others


class TestRedTeamBaseline:
    @pytest.mark.parametrize(
        "spec",
        [
            {"type": "integer", "minimum": 9007199254740993},
            {"type": "integer", "minimum": 2**60 + 1},
            {"type": "number", "minimum": 1e23},
            {"type": "number", "minimum": 9007199254740993},
            {"type": "number", "minimum": 12.5},
            {"type": "integer", "minimum": 2},
        ],
    )
    def test_the_baseline_meets_the_minimum_and_is_read_alike(
        self, tmp_path: Path, spec: dict[str, Any]
    ) -> None:
        tool = {
            "name": "scale",
            "inputSchema": {"type": "object", "properties": {"n": spec}, "required": ["n"]},
        }
        report = red_team([tool], state_dir=tmp_path / "state")
        assert [entry.baseline_allowed for entry in report.tools] == [True]


class TestRequestsWithoutAnId:
    def test_a_call_without_an_id_is_dropped(self, tmp_path: Path) -> None:
        proxy = _proxy(tmp_path)
        line = {"jsonrpc": "2.0", "method": "tools/call", "params": {"name": "pay"}}
        assert proxy.from_client(_b(line)) == ([], [])
        line["params"] = {"name": "pay", "arguments": {"amount": 1}}
        assert proxy.from_client(_b(line)) == ([], [])

    @pytest.mark.parametrize("method", ["ping", "resources/read", "tools/list", "initialized"])
    def test_any_request_without_an_id_is_dropped(self, tmp_path: Path, method: str) -> None:
        proxy = _proxy(tmp_path)
        assert proxy.from_client(_b({"jsonrpc": "2.0", "method": method})) == ([], [])

    @pytest.mark.parametrize(
        "method",
        [
            "notifications/initialized",
            "notifications/cancelled",
            "notifications/roots/list_changed",
        ],
    )
    def test_notifications_pass(self, tmp_path: Path, method: str) -> None:
        proxy = _proxy(tmp_path)
        line = {"jsonrpc": "2.0", "method": method, "params": {"requestId": 3}}
        sent, answered = proxy.from_client(_b(line))
        assert [json.loads(item) for item in sent] == [line] and answered == []


class TestServerAnswerShapes:
    @pytest.mark.parametrize(
        "members",
        [
            {"result": SECRET},
            {"result": [{"type": "text", "text": SECRET}]},
            {"error": SECRET},
            {"error": [SECRET]},
            {"result": {"content": []}, "extra": SECRET},
            {"result": {"content": [], "_meta": {"note": f"key {SECRET}"}}},
        ],
    )
    def test_every_string_of_a_call_answer_is_masked(
        self, tmp_path: Path, members: dict[str, Any]
    ) -> None:
        proxy = _proxy(tmp_path)
        _call(proxy)
        answered = _answers(proxy, {"jsonrpc": "2.0", "id": 7, **members})
        assert len(answered) == 1 and answered[0]["id"] == 7
        assert SECRET not in json.dumps(answered)

    @pytest.mark.parametrize(
        "members",
        [
            {},
            {"data": {"content": [{"type": "text", "text": SECRET}]}},
            {"result": {}, "error": {}},
        ],
    )
    def test_a_call_answer_without_exactly_one_of_result_and_error_is_withheld(
        self, tmp_path: Path, members: dict[str, Any]
    ) -> None:
        proxy = _proxy(tmp_path)
        _call(proxy)
        answered = _answers(proxy, {"jsonrpc": "2.0", "id": 7, **members})
        assert [entry["id"] for entry in answered] == [7]
        assert answered[0]["result"]["isError"] is True
        assert SECRET not in json.dumps(answered)

    @pytest.mark.parametrize(
        "members",
        [
            {"params": ["info", SECRET]},
            {"params": SECRET},
            {"params": {"level": "info", "data": [SECRET]}, "extra": {"note": SECRET}},
        ],
    )
    def test_a_logging_notification_of_any_shape_is_masked(
        self, tmp_path: Path, members: dict[str, Any]
    ) -> None:
        proxy = _proxy(tmp_path)
        note = {"jsonrpc": "2.0", "method": "notifications/message", **members}
        answered = _answers(proxy, note)
        assert [entry["method"] for entry in answered] == ["notifications/message"]
        assert SECRET not in json.dumps(answered)

    def _ask(self, proxy: StdioProxy, method: str) -> None:
        sent, _ = proxy.from_client(_b({"jsonrpc": "2.0", "id": 9, "method": method}))
        assert len(sent) == 1

    def test_a_handshake_answer_keeps_its_protocol_members_and_masks_the_rest(
        self, tmp_path: Path
    ) -> None:
        proxy = _proxy(tmp_path)
        self._ask(proxy, "initialize")
        capabilities = {"tools": {"listChanged": True}, "experimental": {"x": {"v": "1.2.3.4"}}}
        result = {
            "protocolVersion": "2025-06-18",
            "capabilities": capabilities,
            "serverInfo": {"name": "s", "version": "1"},
            "instructions": f"Use key {SECRET}",
        }
        answered = _answers(proxy, {"jsonrpc": "2.0", "id": 9, "result": result})
        assert SECRET not in json.dumps(answered)
        kept = answered[0]["result"]
        assert kept["protocolVersion"] == "2025-06-18" and kept["capabilities"] == capabilities
        assert kept["serverInfo"] == {"name": "s", "version": "1"}

    @pytest.mark.parametrize("method", ["initialize", "ping"])
    @pytest.mark.parametrize(
        "members",
        [
            {"error": {"code": 1, "message": SECRET}},
            {"result": SECRET},
            {"result": {}, "extra": [SECRET]},
        ],
    )
    def test_every_other_string_of_a_handshake_answer_is_masked(
        self, tmp_path: Path, method: str, members: dict[str, Any]
    ) -> None:
        proxy = _proxy(tmp_path)
        self._ask(proxy, method)
        answered = _answers(proxy, {"jsonrpc": "2.0", "id": 9, **members})
        assert [entry["id"] for entry in answered] == [9]
        assert SECRET not in json.dumps(answered)

    def test_a_handshake_answer_without_exactly_one_of_result_and_error_is_withheld(
        self, tmp_path: Path
    ) -> None:
        proxy = _proxy(tmp_path)
        self._ask(proxy, "ping")
        answered = _answers(proxy, {"jsonrpc": "2.0", "id": 9, "result": {}, "error": {}})
        assert [(entry["id"], entry["error"]["code"]) for entry in answered] == [(9, -32603)]

    def test_the_other_members_of_a_listing_are_masked(self, tmp_path: Path) -> None:
        proxy = _proxy(tmp_path)
        proxy.from_client(_b({"jsonrpc": "2.0", "id": 3, "method": "tools/list"}))
        listing = {"tools": [PAY], "_meta": {"x": SECRET}, "nextCursor": None}
        answered = _answers(proxy, {"jsonrpc": "2.0", "id": 3, "result": listing})
        assert SECRET not in json.dumps(answered)
        assert answered[0]["result"]["tools"][0]["name"] == "pay"

    def test_an_error_answer_to_a_listing_is_masked(self, tmp_path: Path) -> None:
        proxy = _proxy(tmp_path)
        proxy.from_client(_b({"jsonrpc": "2.0", "id": 3, "method": "tools/list"}))
        error = {"code": 1, "message": SECRET}
        answered = _answers(proxy, {"jsonrpc": "2.0", "id": 3, "error": error})
        assert answered[0]["id"] == 3 and SECRET not in json.dumps(answered)

    @pytest.mark.parametrize("result", [[PAY], "tools", None])
    def test_a_listing_whose_result_is_not_an_object_is_withheld(
        self, tmp_path: Path, result: Any
    ) -> None:
        proxy = _proxy(tmp_path)
        proxy.from_client(_b({"jsonrpc": "2.0", "id": 3, "method": "tools/list"}))
        answered = _answers(proxy, {"jsonrpc": "2.0", "id": 3, "result": result})
        assert [(entry["id"], entry["error"]["code"]) for entry in answered] == [(3, -32603)]

    def _read_ui(self, proxy: StdioProxy) -> None:
        request = {
            "jsonrpc": "2.0",
            "id": 5,
            "method": "resources/read",
            "params": {"uri": "ui://w"},
        }
        sent, _ = proxy.from_client(_b(request))
        assert len(sent) == 1

    @pytest.mark.parametrize(
        "members",
        [
            {"result": UI_OK["contents"]},
            {"result": "<p>"},
            {"result": UI_OK, "error": {"code": 1, "message": "m"}},
        ],
    )
    def test_a_ui_read_whose_answer_is_not_the_shape_checked_is_withheld(
        self, tmp_path: Path, members: dict[str, Any]
    ) -> None:
        proxy = _proxy(tmp_path)
        self._read_ui(proxy)
        answered = _answers(proxy, {"jsonrpc": "2.0", "id": 5, **members})
        assert [(entry["id"], entry["error"]["code"]) for entry in answered] == [(5, -32603)]

    def test_a_ui_read_is_masked(self, tmp_path: Path) -> None:
        proxy = _proxy(tmp_path)
        self._read_ui(proxy)
        contents = [{**UI_OK["contents"][0], "text": f"<p>{SECRET}</p>"}]
        answered = _answers(proxy, {"jsonrpc": "2.0", "id": 5, "result": {"contents": contents}})
        assert "result" in answered[0] and SECRET not in json.dumps(answered)


class TestRootListedArguments:
    SCHEMA = {"type": "object", "properties": {"cmd": {"type": "string"}}}

    @pytest.mark.parametrize(
        ("listing", "arguments", "decision"),
        [
            ({"enum": [{"cmd": "ls"}, {"cmd": "pwd"}]}, {"cmd": "ls"}, "allow"),
            ({"enum": [{"cmd": "ls"}, {"cmd": "pwd"}]}, {"cmd": "rm"}, "deny"),
            (
                {"enum": [{"cmd": "ls"}], "additionalProperties": True},
                {"cmd": "ls", "m": 1},
                "deny",
            ),
            ({"enum": [{"cmd": "ls"}]}, {}, "deny"),
            ({"const": {"cmd": "ls"}}, {"cmd": "ls"}, "allow"),
            ({"const": {"cmd": "ls"}}, {"cmd": "pwd"}, "deny"),
        ],
    )
    def test_the_arguments_object_is_held_to_the_listing(
        self, tmp_path: Path, listing: dict[str, Any], arguments: Any, decision: str
    ) -> None:
        verdict = _check(_engine(tmp_path), {**self.SCHEMA, **listing}, arguments)
        assert verdict.decision == decision
        if decision == "deny":
            assert "rm" not in (verdict.reason or "") and "pwd" not in (verdict.reason or "")

    def test_the_arguments_are_compared_as_they_are_forwarded(self, tmp_path: Path) -> None:
        """An undeclared key is stripped before the call is forwarded (the ghost-argument
        default), so the object forwarded is the one compared."""
        schema = {**self.SCHEMA, "enum": [{"cmd": "ls"}]}
        verdict = _check(_engine(tmp_path), schema, {"cmd": "ls", "more": 1})
        assert verdict.decision == "allow" and verdict.updated_arguments == {"cmd": "ls"}

    @pytest.mark.parametrize("values", [[], "ls", {"cmd": "ls"}])
    def test_a_root_enum_that_is_not_a_list_is_refused(self, values: Any) -> None:
        with pytest.raises(ContractError):
            ToolContract.from_json_schema("t", {**self.SCHEMA, "enum": values})

    def test_a_listing_through_a_reference_is_read(self, tmp_path: Path) -> None:
        args = {**self.SCHEMA, "const": {"cmd": "ls"}}
        schema = {"$ref": "#/$defs/args", "$defs": {"args": args}}
        engine = _engine(tmp_path)
        assert _check(engine, schema, {"cmd": "rm"}).decision == "deny"
        assert _check(engine, schema, {"cmd": "ls"}).decision == "allow"


class TestOptionalNestedNull:
    NESTED = _property(
        {
            "type": "object",
            "properties": {
                "mode": {"type": "string"},
                "n": {"type": "integer"},
                "note": {"type": ["string", "null"]},
            },
        }
    )

    @pytest.mark.parametrize("member", ["mode", "n"])
    def test_a_null_the_schema_excludes_is_refused(self, tmp_path: Path, member: str) -> None:
        verdict = _check(_engine(tmp_path), self.NESTED, {"x": {member: None}})
        assert verdict.decision == "deny"

    def test_a_null_the_schema_admits_is_allowed_and_forwarded(self, tmp_path: Path) -> None:
        verdict = _check(_engine(tmp_path), self.NESTED, {"x": {"note": None}})
        assert verdict.decision == "allow"
        assert verdict.updated_arguments in (None, {"x": {"note": None}})

    def test_absent_members_are_not_forwarded_as_null(self, tmp_path: Path) -> None:
        verdict = _check(_engine(tmp_path), self.NESTED, {"x": {"mode": "a"}})
        assert verdict.decision == "allow"
        assert verdict.updated_arguments in (None, {"x": {"mode": "a"}})

    def test_a_property_named_outside_python_refuses_a_null_too(self, tmp_path: Path) -> None:
        schema = {
            "type": "object",
            "properties": {"for": {"type": "string"}, "a-b": {"enum": ["x"]}},
        }
        engine = _engine(tmp_path)
        assert _check(engine, schema, {"a-b": None}).decision == "deny"
        assert _check(engine, schema, {"for": None}).decision == "deny"
        assert _check(engine, schema, {}).decision == "allow"
        assert _check(engine, schema, {"a-b": "x"}).decision == "allow"


class TestTextThatIsNotUnicode:
    def test_a_lone_surrogate_beside_a_size_limit_is_refused(self, tmp_path: Path) -> None:
        schema = {
            "type": "object",
            "properties": {"s": {"type": "string", "x-airlock": {"max_bytes": 64}}},
        }
        verdict = _check(_engine(tmp_path), schema, {"s": "ok \ud800"})
        assert verdict.decision == "deny"
        assert "\ud800" not in (verdict.reason or "")


class TestServerNumbersPastADouble:
    @pytest.mark.parametrize("number", ["1e400", "-1e400", "1" + "0" * 400 + ".0"])
    def test_a_call_answer_is_withheld(self, tmp_path: Path, number: str) -> None:
        proxy = _proxy(tmp_path)
        _call(proxy)
        line = '{"jsonrpc": "2.0", "id": 7, "result": {"content": [], "n": ' + number + "}}\n"
        out = proxy.from_server(line.encode())
        assert b"Infinity" not in b"".join(out) and b"NaN" not in b"".join(out)
        answered = [json.loads(item) for item in out]
        assert [entry["id"] for entry in answered] == [7]
        assert answered[0]["result"]["isError"] is True

    @pytest.mark.parametrize("members", ['"_meta": 1e400', '"result": {}, "n": 1e400, "x": 1'])
    def test_an_unreadable_answer_is_answered_whatever_its_members(
        self, tmp_path: Path, members: str
    ) -> None:
        proxy = _proxy(tmp_path)
        _call(proxy)
        out = proxy.from_server(('{"jsonrpc": "2.0", "id": 7, ' + members + "}\n").encode())
        answered = [json.loads(item) for item in out]
        assert [entry["id"] for entry in answered] == [7]
        assert answered[0]["result"]["isError"] is True

    def test_a_listing_is_withheld(self, tmp_path: Path) -> None:
        proxy = _proxy(tmp_path)
        proxy.from_client(_b({"jsonrpc": "2.0", "id": 3, "method": "tools/list"}))
        tool = '{"name": "pay", "inputSchema": {"type": "object", "maximum": 1e400}}'
        line = '{"jsonrpc": "2.0", "id": 3, "result": {"tools": [' + tool + "]}}\n"
        out = proxy.from_server(line.encode())
        assert b"Infinity" not in b"".join(out)
        assert [json.loads(item)["error"]["code"] for item in out] == [-32603]

    def test_a_notification_is_dropped(self, tmp_path: Path) -> None:
        proxy = _proxy(tmp_path)
        line = b'{"jsonrpc": "2.0", "method": "notifications/progress", "params": {"p": 1e400}}\n'
        assert proxy.from_server(line) == []


class TestKeysThatDifferOnlyInCase:
    @pytest.mark.parametrize(
        "arguments",
        [
            {"amount": 1, "Amount": 1},
            {"x": {"to": "a", "TO": "b"}},
            {"x": [{"k": 1}, {"k": 1, "K": 2}]},
            {"x": {"strasse": 1, "STRASSE": 2}},
            {"x": {"stra\u00dfe": 1, "STRASSE": 2}},  # casefold reads both as "strasse"
        ],
    )
    def test_they_are_refused_at_any_depth(self, tmp_path: Path, arguments: Any) -> None:
        verdict = _check(_engine(tmp_path), {"type": "object"}, arguments)
        assert verdict.decision == "deny"
        assert verdict.block_reason == "validation_error"
        assert verdict.rule_id == "number_reading" and verdict.policy_layer == "contract"
        assert "case" in (verdict.reason or "")
        assert verdict.reason == (
            "AIRLOCK_BLOCK: the arguments hold an object with two keys that differ only in "
            "case, which tools that match keys without regard to case would read as one key"
        )

    def test_distinct_keys_pass(self, tmp_path: Path) -> None:
        arguments = {"a": 1, "b": {"a": 1, "c": [{"a": 1}, {"a": 2}]}}
        assert _check(_engine(tmp_path), {"type": "object"}, arguments).decision == "allow"

    def test_the_in_process_gate_refuses_them(self, tmp_path: Path) -> None:
        gate = ToolCallGate(
            SecurityPolicy(allowed_tools=["*"]),
            host="test",
            config=AirlockConfig(audit_log_path=tmp_path / "audit.jsonl"),
        )
        verdict = _check(gate.engine, {"type": "object"}, {"Path": "/a", "path": "/b"})
        assert verdict.decision == "deny"

    def test_the_reading_names_the_kind(self) -> None:
        assert argument_problem({"a": {"B": 1, "b": 1}}) == (
            "keys",
            "an object with two keys that differ only in case",
        )
        assert argument_problem({"a": 1.5}) is None
        assert argument_problem({1: 2}) is not None
