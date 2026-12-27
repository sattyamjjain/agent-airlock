"""What an approval binds to and shows when an argument holds more than its digest writes.

A dataclass's ``__post_init__`` sets an attribute, a string of the host's own class carries
a unit. The digest stays as it was, since ledgers and effect stores hold old ones; the
approval binds to that state beside it, and the person who decides is shown it (1.3.14).
"""

from __future__ import annotations

import asyncio
import collections
import dataclasses
import enum
import functools
import time
from decimal import Decimal
from pathlib import Path
from typing import Any

import pytest
from pydantic import BaseModel, ConfigDict, PrivateAttr, SecretStr
from pydantic.dataclasses import dataclass as pydantic_dataclass
from typing_extensions import TypedDict

from agent_airlock import Airlock, AirlockConfig, AirlockContext, SecurityPolicy, approvals
from agent_airlock.approvals import (
    InMemoryApprovalLedger,
    SQLiteApprovalLedger,
    StandingGrant,
    args_digest,
    binding_digest,
    read_arguments,
)
from agent_airlock.argument_secret_guard import ArgumentSecretGuard
from agent_airlock.conformance.decision_log import DecisionLog
from agent_airlock.effect_guard import EffectGuard
from agent_airlock.oversight import (
    OversightRequest,
    OversightResponse,
    OversightVerdict,
    requires_human_oversight,
)


@dataclasses.dataclass
class Line:
    price: int
    count: int

    def __post_init__(self) -> None:
        self.total = self.price * self.count


@dataclasses.dataclass(frozen=True)
class Key:
    name: str

    def __post_init__(self) -> None:
        object.__setattr__(self, "_hash", len(self.name))

    def __hash__(self) -> int:
        return self._hash  # type: ignore[attr-defined, no-any-return]


class Unit(str):
    unit: Any


class Order(BaseModel):
    line: Line
    _note: str = PrivateAttr(default="")


class Conn:
    pass


def _unit(text: str, unit: Any) -> Unit:
    made = Unit(text)
    made.unit = unit
    return made


def _total(total: Any) -> Line:
    line = Line(2, 3)
    line.total = total
    return line


class Desk:
    """An approver that grants, and keeps what it was asked."""

    def __init__(self, act: Any = None) -> None:
        self.asked: list[OversightRequest] = []
        self.act = act

    def __call__(self, request: OversightRequest) -> OversightResponse:
        self.asked.append(request)
        if self.act is not None:
            self.act()
        return OversightResponse(
            request.request_id, OversightVerdict.GRANT, args_digest=request.args_digest
        )


def _policy(**options: Any) -> SecurityPolicy:
    return SecurityPolicy(allowed_tools=["*"], escalate_tools={"order": "r"}, **options)


def _tool(policy: SecurityPolicy, runs: list[Any], **options: Any) -> Any:
    @Airlock(policy=policy, **options)
    def order(line: Any) -> str:
        runs.append(line)
        return "ran"

    return order


ORDINARY = [
    (Line(2, 3), {"line.total": "6"}),
    (Key("ab"), {"line._hash": "2"}),
    (_unit("5", "INR"), {"line.unit": "'INR'"}),
    ([{"a": Line(2, 3)}], {"line[0]['a'].total": "6"}),
    (Order(line=Line(2, 3)), {"line.line.total": "6"}),
    ({"card": {_unit("x", 1)}}, {"line['card'][...].unit": "1"}),
    ({_unit("x", 1): 2}, {"line[...].unit": "1"}),
    (_unit("5", _unit("INR", "x")), {"line.unit": "'INR'", "line.unit.unit": "'x'"}),
]


class TestTheApprover:
    @pytest.mark.parametrize(("value", "state"), ORDINARY)
    def test_is_asked_and_shown_the_state(self, value: Any, state: dict[str, str]) -> None:
        desk, runs = Desk(), []
        assert _tool(_policy(approver=desk), runs)(line=value) == "ran"
        (request,) = desk.asked
        assert {k: v for k, v in request.args_preview.items() if k != "line"} == state
        assert "line" in request.args_preview and runs == [value]

    def test_echoes_a_digest_that_tells_the_state(self) -> None:
        desk = Desk()
        order = _tool(_policy(approver=desk), [])
        order(line=_total(6))
        order(line=_total(7))
        first, second = desk.asked
        assert first.args_digest == binding_digest({"line": _total(6)})
        assert second.args_digest == binding_digest({"line": _total(7)})
        assert first.args_digest != second.args_digest

    def test_is_not_shown_a_methods_own_object(self) -> None:
        desk = Desk()

        class Kit:
            def __init__(self) -> None:
                self.dsn = "postgres://"

            @Airlock(policy=_policy(approver=desk))
            def order(self, line: Any) -> str:
                return "ran"

        assert Kit().order(line=_total(6)) == "ran"
        assert set(desk.asked[0].args_preview) <= {"self", "line", "line.total"}
        assert desk.asked[0].args_digest is not None

    def test_an_answer_about_other_state_admits_nothing(self) -> None:
        def approver(request: OversightRequest) -> OversightResponse:
            told = binding_digest({"line": _total(6)})
            return OversightResponse(request.request_id, OversightVerdict.GRANT, args_digest=told)

        runs: list[Any] = []
        order = _tool(_policy(approver=approver), runs)
        assert order(line=_total(7))["success"] is False and runs == []
        assert order(line=_total(6)) == "ran"

    def test_state_that_moves_while_the_approver_decides(self) -> None:
        line, runs = _total(6), []
        desk = Desk(lambda: setattr(line, "total", 7))
        assert _tool(_policy(approver=desk), runs)(line=line)["success"] is False
        assert runs == []

    def test_nor_when_another_argument_is_masked_after(self) -> None:
        line, runs = _total(6), []
        policy = _policy(
            approver=Desk(lambda: setattr(line, "total", 7)),
            argument_secret_guard=ArgumentSecretGuard(mode="mask"),
        )

        @Airlock(policy=policy)
        def order(line: Any, note: str) -> str:
            runs.append(line)
            return "ran"

        assert order(line=line, note="ghp_" + "a1B2c3D4e5" * 3 + "f6G7h8")["success"] is False
        assert runs == []

    def test_a_secret_named_attribute_is_masked(self) -> None:
        line = _total(6)
        line.password = "hunter2"  # type: ignore[attr-defined]
        desk = Desk()
        assert _tool(_policy(approver=desk), [])(line=line) == "ran"
        assert "hunter2" not in str(desk.asked[0].args_preview)
        assert "line.password" in desk.asked[0].args_preview

    def test_a_langgraph_interrupt_shows_it(self) -> None:
        from agent_airlock.approvals import InMemoryApprovalLedger
        from agent_airlock.integrations.langgraph import InterruptApprovals
        from agent_airlock.policy import PolicyEscalation

        interrupts = InterruptApprovals(b"k" * 16, InMemoryApprovalLedger())
        escalation = PolicyEscalation("m", tool_name="order", reason="r", rule="order")
        asked = interrupts.ask("b", "order", escalation, {"line": _total(6)})
        assert asked["airlock_approval"]["arguments"] == {"line": _total(6), "line.total": 6}

    def test_a_long_one_is_shortened_as_an_argument_is(self) -> None:
        desk = Desk()
        _tool(_policy(approver=desk), [])(line=_total("x" * 5000))
        assert len(desk.asked[0].args_preview["line.total"]) < 1000

    def test_the_decorator_binds_and_shows_the_same(self) -> None:
        desk = Desk()

        @requires_human_oversight(approver=desk)
        def order(line: Any) -> str:
            return "ran"

        assert order(line=_total(6)) == "ran"
        assert desk.asked[0].args_digest == binding_digest({"line": _total(6)})
        assert desk.asked[0].args_preview["line.total"] == "6"
        with pytest.raises(ValueError, match="'line'"):
            order(line=_total(Conn()))


class TestRecordedApprovals:
    def test_a_ledger_approval_admits_that_state_once(self, tmp_path: Path) -> None:
        ledger, runs = SQLiteApprovalLedger(tmp_path / "a.db"), []
        order = _tool(_policy(approval_ledger=ledger), runs)
        ledger.grant("order", binding_digest({"line": _total(6)}), expires_at=time.time() + 60)
        assert order(line=_total(7))["success"] is False
        assert order(line=_total(6)) == "ran"
        assert order(line=_total(6))["success"] is False
        assert len(runs) == 1

    def test_one_recorded_without_the_state_admits_none(self, tmp_path: Path) -> None:
        """One an earlier release recorded: the call is asked about again, and runs."""
        ledger, desk = SQLiteApprovalLedger(tmp_path / "a.db"), Desk()
        ledger.grant("order", args_digest({"line": _total(6)}), expires_at=time.time() + 60)
        order = _tool(_policy(approval_ledger=ledger, approver=desk), [])
        assert order(line=_total(6)) == "ran" and len(desk.asked) == 1

    def test_a_standing_grant_tells_the_state(self) -> None:
        grant = StandingGrant("order", {"line": _total(6)})
        assert grant.matches("order", {"line": _total(6)})
        assert not grant.matches("order", {"line": _total(7)})
        assert not grant.matches("order", {"line": _total(Conn())})
        plain = StandingGrant("order", {"line": "5"})
        assert plain.matches("order", {"line": Unit("5")})
        assert not plain.matches("order", {"line": _unit("5", "INR")})
        with pytest.raises(ValueError, match="cannot be read"):
            StandingGrant("order", {"line": _total(Conn())})


class Colour(enum.Enum):
    RED = 1


class TestTheDigests:
    def test_the_place_of_the_state_counts(self) -> None:
        one, other = _unit("x", 1), Unit("x")
        pairs = [
            ([one, other], [other, one]),
            ({"a": one, "b": other}, {"a": other, "b": one}),
            ({one: "x"}, {"x": one}),
            (_unit("x", {"a": 1}), _unit("x", {"a": "1"})),
            (_unit("x", 1), _unit("x", True)),
            (_total(_unit("6", 1)), _total(_unit("6", 2))),
            ({one: one}, {one: other}),
            ({one: other}, {other: one}),
        ]
        for left, right in pairs:
            assert binding_digest({"x": left}) != binding_digest({"x": right})

    def test_the_order_of_a_set_or_a_mapping_does_not(self) -> None:
        a, b = _unit("a", 1), _unit("b", 2)
        assert binding_digest({"x": {"p": a, "q": b}}) == binding_digest({"x": {"q": b, "p": a}})
        assert binding_digest({"x": {a, b}}) == binding_digest({"x": {b, a}})

    def test_an_argument_without_state_has_one_digest(self) -> None:
        plain = {"x": [1, {"a": Decimal("1")}], "y": Colour.RED, "z": SecretStr("s")}
        assert binding_digest(plain) == args_digest(plain)
        assert approvals.shown_state(plain) == {} and approvals.shown_arguments(plain) == plain

    def test_state_that_holds_itself_or_nests_too_deep_is_not_read(self) -> None:
        line = _total(0)
        line.total = line
        deep: Any = 1
        for _ in range(40):
            deep = [deep]
        chained: Any = _unit("x", 1)
        for _ in range(40):
            chained = _unit("x", chained)
        for value in (line, _total(deep), chained):
            assert read_arguments({"x": value}).unbindable == ("x",)
            approvals.shown_arguments({"x": value})

    def test_a_repeat_is_told_why_its_result_is_withheld(self) -> None:
        @Airlock(policy=SecurityPolicy(allowed_tools=["*"], effect_guard=EffectGuard()))
        def order(line: Any) -> str:
            return "ran"

        with AirlockContext(agent_id="a", metadata={"tool_call_id": "c1"}):
            assert order(line=_total(6)) == "ran"
            refused: Any = order(line=_total(7))
        assert "already ran" in refused["error"] and "attribute" in refused["error"]

    def test_undeclared_keys_are_told_to_be_declared(self) -> None:
        @pydantic_dataclass(config=ConfigDict(extra="allow"))
        class Open:
            a: int

        order = _tool(_policy(approver=Desk()), [])
        refused = order(line=Open(**{"a": 1, "b": 2}))
        assert refused["success"] is False and "declare them" in str(refused["fix_hints"])

    def test_state_keeps_the_label_an_argument_has_too(self) -> None:
        shown = approvals.shown_arguments({"x": _unit("a", 1), "x.unit": 9})
        assert shown == {"x": "a", "'x.unit' (argument)": 9, "x.unit": 1}

    @pytest.mark.parametrize("name", ["x.discount", "x[0].total", "x.a.b"])
    def test_an_argument_named_like_state_of_another_says_so(self, name: str) -> None:
        shown = approvals.shown_arguments({"x": 1, name: 2, f"{name!r} (argument)": 3})
        assert shown["x"] == 1 and name not in shown and sorted(shown.values()) == [1, 2, 3]
        assert all(" (argument)" in label for label in shown if label != "x")

    def test_any_other_name_is_shown_as_it_is(self) -> None:
        plain = {"x": 1, "y.z": 2, "file-path": 3, "and 2 more": 4, "xa.b": 5}
        assert approvals.shown_arguments(plain) == plain


class TestALongPreview:
    def test_what_is_left_out_is_counted_and_named(self) -> None:
        lines = [_total(n) for n in range(500)]
        shown = approvals.shown_state({"lines": lines})
        assert len(shown) == 51 and shown["lines[49].total"] == 49
        assert shown["and 450 more"] == "450 of .total"
        lines[499].total = -1
        assert binding_digest({"lines": lines}) != binding_digest(
            {"lines": [_total(n) for n in range(500)]}
        )

    def test_a_value_json_may_have_written_comes_first(self) -> None:
        lines: list[Any] = [_total(n) for n in range(500)]
        shown = approvals.shown_state({"lines": [*lines, _priced(total=99)]})
        assert next(iter(shown.items())) == ("lines[500].total", 99)
        for n in range(30):
            vars(lines[n])[f"other{n}"] = 1
        shown = approvals.shown_state({"lines": [_priced(total=1)] * 60 + lines})
        assert shown["and 540 more"].startswith("510 of .total, 1 of .other0, ")
        assert shown["and 540 more"].endswith("and 23 of other names")

    def test_an_argument_cannot_stand_for_the_count(self) -> None:
        lines = [_total(n) for n in range(60)]
        shown = approvals.shown_arguments({"lines": lines, "and 10 more": "nothing"})
        assert shown["and 10 more"] == "10 of .total"
        assert shown["'and 10 more' (argument)"] == "nothing"

    def test_a_long_key_is_shortened(self) -> None:
        shown = approvals.shown_state({"x": {"k" * 5000: _unit("a", 1)}})
        assert len(next(iter(shown))) < 100

    def test_the_approver_gets_a_preview_of_bounded_size(self) -> None:
        desk = Desk()
        tool = _tool(_policy(approver=desk), [])
        assert tool(line=[_total(n) for n in range(2000)]) == "ran"
        assert len(desk.asked[0].args_preview) == 52

    def test_items_told_by_one_encoding(self) -> None:
        held = collections.deque([_unit("a", 1), _unit("a", 2)])
        assert read_arguments({"x": held}).unbindable == ()


class TestPydanticAI:
    def test_a_deferred_call_shows_the_state_and_runs_when_approved(self) -> None:
        pytest.importorskip("pydantic_ai")
        from pydantic_ai import Agent, DeferredToolRequests, DeferredToolResults
        from pydantic_ai.messages import ModelResponse, TextPart, ToolCallPart
        from pydantic_ai.models.function import FunctionModel

        from agent_airlock.approvals import InMemoryApprovalLedger
        from agent_airlock.integrations.pydantic_ai import PydanticAIAdapter

        def model(messages: Any, _info: Any) -> ModelResponse:
            if len(messages) > 1:
                return ModelResponse(parts=[TextPart(str(messages[-1].parts[0].content))])
            call = ToolCallPart("order", {"line": {"price": 2, "count": 3}}, "c1")
            return ModelResponse(parts=[call])

        agent = Agent(FunctionModel(model), output_type=[str, DeferredToolRequests])

        @agent.tool_plain
        def order(line: Line) -> str:
            return f"ran {line.total}"

        policy = _policy(approval_ledger=InMemoryApprovalLedger())
        guarded = PydanticAIAdapter(defer_escalations=True).wrap_agent(agent, policy=policy)

        async def run() -> Any:
            first = await guarded.run("go")
            asked = first.output
            assert isinstance(asked, DeferredToolRequests)
            assert asked.metadata["c1"]["airlock"]["state"] == {"line.total": "6"}
            return await guarded.run(
                message_history=first.all_messages(),
                deferred_tool_results=DeferredToolResults(approvals={"c1": True}),
            )

        assert asyncio.run(run()).output == "ran 6"


@dataclasses.dataclass
class Priced:
    price: int

    @functools.cached_property
    def total(self) -> Any:
        return self.price * 10


def _priced(**kept: Any) -> Priced:
    made = Priced(1)
    vars(made).update(kept)
    return made


@pydantic_dataclass
class Closed:
    price: int

    @functools.cached_property
    def total(self) -> int:
        return self.price * 10


class Extra(BaseModel):
    model_config = ConfigDict(extra="allow")
    line: Priced


class Boxed(TypedDict):
    __pydantic_config__ = ConfigDict(extra="allow")  # type: ignore[misc]
    line: Priced


class TestAPropertyThatKeepsItsValue:
    """On a dataclass with no configuration of its own the value is state like any other."""

    def test_it_is_bound_and_shown(self) -> None:
        desk, runs = Desk(), []
        assert _tool(_policy(approver=desk), runs)(line=_priced(total=9)) == "ran"
        assert desk.asked[0].args_preview == {"line": "Priced(price=1)", "line.total": "9"}
        digests = {binding_digest({"line": _priced(**kept)}) for kept in KEPT}
        assert len(digests) == len(KEPT)
        assert len({args_digest({"line": _priced(**kept)}) for kept in KEPT}) == 1

    def test_an_approval_without_it_admits_no_call_that_has_it(self, tmp_path: Path) -> None:
        ledger = SQLiteApprovalLedger(tmp_path / "ledger.db")
        ledger.grant("order", binding_digest({"line": _priced()}), expires_at=time.time() + 60)
        tool = _tool(_policy(approval_ledger=ledger), [], return_dict=True)
        assert tool(line=_priced(total=9))["success"] is False
        assert tool(line=_priced())["success"] is True

    @pytest.mark.parametrize("nested", [False, True])
    def test_reading_it_while_the_approver_decides(self, nested: bool) -> None:
        line = _priced()
        value: Any = {"lines": [line]} if nested else line
        runs: list[Any] = []
        tool = _tool(_policy(approver=Desk(lambda: line.total)), runs, return_dict=True)
        assert tool(line=value)["success"] is True and runs == [value]

    @pytest.mark.parametrize("admitted", ["ledger", "grant"])
    @pytest.mark.parametrize("log", [False, True])
    def test_reading_it_after_an_approval_matched(
        self, tmp_path: Path, admitted: str, log: bool
    ) -> None:
        line, target = _priced(), {"line": _priced()}

        class Reading(InMemoryApprovalLedger):
            def claim(self, *args: Any) -> bool:
                claimed = super().claim(*args)
                assert log or line.total
                return claimed

        class ReadingLog(DecisionLog):
            def append(self, *args: Any, **kwargs: Any) -> Any:
                assert line.total
                return super().append(*args, **kwargs)

        ledger = Reading()
        ledger.grant("order", binding_digest(target), expires_at=time.time() + 60)
        grants = [StandingGrant("order", target)]
        options = {"approval_ledger": ledger} if admitted == "ledger" else {}
        policy = _policy(standing_grants=grants if admitted == "grant" else [], **options)
        kept = ReadingLog(tmp_path / "log.jsonl") if log else None
        config = AirlockConfig(decision_log=kept, enable_audit_log=False)
        assert _tool(policy, [], config=config, return_dict=True)(line=line)["success"] is True

    @pytest.mark.parametrize("change", ["value", "gone", "inside"])
    def test_one_that_was_there_and_changed(self, change: str) -> None:
        kept = Line(1, 2)
        line = _priced(total=kept)

        def edit() -> None:
            if change == "inside":
                kept.note = "x"  # type: ignore[attr-defined]
            elif change == "gone":
                del line.total
            else:
                line.total = 5

        tool = _tool(_policy(approver=Desk(edit)), [], return_dict=True)
        assert tool(line=line)["success"] is False

    def test_one_read_inside_a_kept_value(self) -> None:
        inner = _priced()
        line = _priced(total=inner)
        tool = _tool(_policy(approver=Desk(lambda: inner.total)), [], return_dict=True)
        assert tool(line=line)["success"] is True

    def test_another_change_beside_one_that_was_read(self) -> None:
        line = _priced()

        def edit() -> None:
            line.price += line.total

        tool = _tool(_policy(approver=Desk(edit)), [], return_dict=True)
        assert tool(line=line)["success"] is False

    def test_the_wait_for_the_decision_record(self, tmp_path: Path) -> None:
        line = _priced(total=5)

        class Editing(DecisionLog):
            def append(self, *args: Any, **kwargs: Any) -> Any:
                line.total = 7
                return super().append(*args, **kwargs)

        config = AirlockConfig(decision_log=Editing(tmp_path / "log.jsonl"), enable_audit_log=False)
        tool = _tool(_policy(approver=Desk()), [], config=config, return_dict=True)
        assert tool(line=line)["success"] is False

    def test_a_class_that_takes_no_undeclared_keys_keeps_its_exemption(self) -> None:
        read = Closed(1)
        assert read.total == 10
        assert binding_digest({"o": read}) == binding_digest({"o": Closed(1)})


#: What the property of a ``Priced`` may keep: nothing, and two values.
KEPT: list[dict[str, Any]] = [{}, {"total": 9}, {"total": 10}]


class TestLangChain:
    """A key the tool's schema does not declare, where the schema allows extra ones."""

    @pytest.mark.parametrize("typed", [True, False])
    def test_it_is_bound_and_shown(self, typed: bool) -> None:
        tools = pytest.importorskip("langchain_core.tools")
        desk = Desk()
        policy = SecurityPolicy(allowed_tools=["*"], escalate_tools={"*": "r"}, approver=desk)

        def box(box: Boxed) -> str:
            """Pay it."""
            return f"paid {box['line'].total}"

        def plain(line: Priced) -> str:
            """Pay it."""
            return f"paid {line.total}"

        guard = Airlock(policy=policy)
        if typed:
            tool = tools.tool(guard(box))
        else:
            tool = tools.StructuredTool.from_function(guard(plain), args_schema=Extra)
        for total in ({}, {"total": 99}):
            line = {"line": {"price": 1, **total}}
            assert tool.invoke({"box": line} if typed else line).startswith("paid")
        first, second = desk.asked
        assert first.args_digest != second.args_digest
        assert [v for k, v in second.args_preview.items() if k.endswith(".total")] == ["99"]
