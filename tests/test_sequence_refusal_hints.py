"""A call refused for its order tells the model which call comes next.

The general policy hints say to contact the administrator, though the refused tool may be
permitted one step later.
"""

from __future__ import annotations

import json
from collections.abc import Mapping
from pathlib import Path
from typing import Any

import pytest

from agent_airlock import Airlock, AirlockConfig, AirlockContext, SecurityPolicy
from agent_airlock.sequence_guard import SequenceGuard, SequenceViolation

ORDER_ONLY = "The refusal is about the order of calls; changing the arguments will not help"
GENERAL = [
    "This operation is not permitted by the current security policy",
    "Contact the administrator if you believe this is an error",
]
SHOP = {"__entry__": ["order"], "order": ["pay"]}


def _tools(
    guard: SequenceGuard, *names: str, config: AirlockConfig | None = None
) -> tuple[dict[str, Any], list[str]]:
    ran: list[str] = []
    policy = SecurityPolicy(allowed_tools=["*"], sequence_guard=guard)

    def make(name: str) -> Any:
        def tool() -> str:
            ran.append(name)
            return name

        tool.__name__ = tool.__qualname__ = name
        return Airlock(policy=policy, config=config or AirlockConfig())(tool)

    return {name: make(name) for name in names}, ran


def _hints(dag: Mapping[str, list[str]], *calls: str) -> list[str]:
    """The hints of the last of ``calls``, the only one refused."""
    tools, ran = _tools(SequenceGuard(mode="declared", dag=dag), *calls)
    with AirlockContext(agent_id="a", session_id="s"):
        *_, last = [tools[name]() for name in calls]
    assert ran == list(calls[:-1])
    assert last["success"] is False and last["block_reason"] == "policy_violation"
    hints: list[str] = last["fix_hints"]
    return hints


class TestDeclaredOrder:
    def test_a_refused_first_call(self) -> None:
        assert _hints(SHOP, "pay") == [
            ORDER_ONLY,
            "Tools permitted as the next call: order",
            "'pay' is permitted right after: order",
        ]

    def test_a_refused_later_step_names_every_tool_sorted(self) -> None:
        dag = {
            "__entry__": ["read"],
            "read": ["quote", "check"],
            "quote": ["pay"],
            "check": ["pay"],
        }
        assert _hints(dag, "read", "pay") == [
            ORDER_ONLY,
            "Tools permitted as the next call: check, quote",
            "'pay' is permitted right after: check, quote",
        ]

    def test_a_tool_no_step_leads_to(self) -> None:
        assert _hints(SHOP, "order", "wipe") == [
            ORDER_ONLY,
            "Tools permitted as the next call: pay",
            "No step leads to 'wipe'; continue without it, or tell the user",
        ]

    def test_a_tool_only_its_own_step_leads_to(self) -> None:
        assert _hints(SHOP | {"wipe": ["wipe"]}, "wipe")[-1] == (
            "No step leads to 'wipe'; continue without it, or tell the user"
        )

    def test_nothing_is_permitted_after_the_last_step(self) -> None:
        assert _hints(SHOP | {"pay": []}, "order", "pay", "order") == [
            ORDER_ONLY,
            "No tool is permitted after the last one; tell the user",
        ]

    def test_an_empty_entry_set(self) -> None:
        assert _hints({"__entry__": []}, "pay") == [
            ORDER_ONLY,
            "No tool is permitted as the first call; tell the user",
            "No step leads to 'pay'; continue without it, or tell the user",
        ]

    def test_the_sentinel_is_never_named(self) -> None:
        assert "__entry__" not in " ".join(_hints(SHOP, "order", "order"))

    def test_following_the_hint_runs_both_tools(self) -> None:
        tools, ran = _tools(SequenceGuard(mode="declared", dag=SHOP), "order", "pay")
        with AirlockContext(agent_id="a", session_id="s"):
            assert tools["pay"]()["success"] is False
            assert (tools["order"](), tools["pay"]()) == ("order", "pay")
        assert ran == ["order", "pay"]


class TestWhatStays:
    def test_only_the_hints_change(self) -> None:
        seen: list[dict[str, Any]] = []
        config = AirlockConfig(on_blocked=lambda _tool, _reason, info: seen.append(dict(info)))
        tools, _ = _tools(SequenceGuard(mode="declared", dag=SHOP), "pay", config=config)
        with AirlockContext(agent_id="a", session_id="s"):
            refused = tools["pay"]()
        assert refused["error"] == (
            "AIRLOCK_BLOCK: Policy violation for 'pay'. "
            "sequence_guard: tool 'pay' is not in the entry set ['order']"
        )
        assert "violation_type" not in refused["metadata"]
        assert seen[0]["violation_type"] == "sequence_violation"
        assert "fix_hints" not in seen[0]

    def test_the_hints_stay_out_of_the_details_that_are_logged(self) -> None:
        guard = SequenceGuard(mode="declared", dag=SHOP)
        with pytest.raises(SequenceViolation) as refused:
            guard.record_and_check(session_key="s", tool_name="pay", args=(), kwargs={})
        assert isinstance(refused.value.fix_hints, list) and refused.value.fix_hints
        assert "fix_hints" not in refused.value.details

    def test_a_baseline_refusal_keeps_the_general_hints(self, tmp_path: Path) -> None:
        path = tmp_path / "b.json"
        path.write_text(
            json.dumps({"a": {"__none__": {"read": 100}}, "s": {"__none__": {"read": 100}}})
        )
        guard = SequenceGuard(mode="baseline", baseline_path=path, min_baseline_samples=5)
        tools, ran = _tools(guard, "wipe")
        with AirlockContext(agent_id="a", session_id="s"):
            refused = tools["wipe"]()
        assert ran == [] and refused["fix_hints"] == GENERAL
