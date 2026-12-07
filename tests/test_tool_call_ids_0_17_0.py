"""Adapters pass the framework's own tool-call id, so at-most-once dispatch works behind them.

Before 0.17.0 an irreversible tool behind the Anthropic adapter was refused whenever the
effect guard required a ``tool_call_id`` (its default): nothing put the ``tool_use`` id on
the call. ``tool_call_scope`` carries it; a host-set id still wins, and a model-written
argument can never name the call.
"""

from __future__ import annotations

from typing import Any

from agent_airlock import Airlock
from agent_airlock.config import AirlockConfig
from agent_airlock.context import AirlockContext, framework_call_id, tool_call_scope
from agent_airlock.effect_guard import EffectGuard, InMemoryEffectStore, reversibility
from agent_airlock.integrations.anthropic import ToolRegistry
from agent_airlock.policy import SecurityPolicy


def _registry(store: InMemoryEffectStore, ran: list[int]) -> ToolRegistry:
    policy = SecurityPolicy(allowed_tools=["*"], effect_guard=EffectGuard(store=store))
    registry = ToolRegistry(policy=policy, config=AirlockConfig())

    @registry.tool
    @reversibility("irreversible")
    def pay(amount: int) -> str:
        ran.append(amount)
        return f"paid {amount}"

    return registry


def _use(tool_use_id: str) -> dict[str, Any]:
    return {"type": "tool_use", "id": tool_use_id, "name": "pay", "input": {"amount": 5}}


class TestTheAnthropicAdapter:
    def test_a_tool_use_id_names_the_call_and_a_replay_does_not_run_it_again(self) -> None:
        ran: list[int] = []
        registry = _registry(InMemoryEffectStore(), ran)
        first = registry.process_tool_use(_use("toolu_1"))
        again = registry.process_tool_use(_use("toolu_1"))
        other = registry.process_tool_use(_use("toolu_2"))
        assert not first.get("is_error") and not again.get("is_error") and not other.get("is_error")
        assert ran == [5, 5]  # toolu_1 once, toolu_2 once


class TestTheScope:
    def test_it_is_set_only_inside_and_resets(self) -> None:
        assert framework_call_id() is None
        with tool_call_scope("call-1"):
            assert framework_call_id() == "call-1"
            with tool_call_scope(None):
                assert framework_call_id() is None
        assert framework_call_id() is None

    def test_a_host_set_id_wins(self) -> None:
        store = InMemoryEffectStore()
        policy = SecurityPolicy(allowed_tools=["*"], effect_guard=EffectGuard(store=store))

        @Airlock(policy=policy)
        @reversibility("irreversible")
        def pay(amount: int) -> str:
            return "ok"

        with AirlockContext(metadata={"tool_call_id": "host-1"}), tool_call_scope("framework-1"):
            pay(amount=1)
        assert store.get("host-1") is not None and store.get("framework-1") is None

    def test_a_model_written_argument_cannot_name_the_call(self) -> None:
        store = InMemoryEffectStore()
        policy = SecurityPolicy(allowed_tools=["*"], effect_guard=EffectGuard(store=store))
        ran: list[str] = []

        @Airlock(policy=policy)
        @reversibility("irreversible")
        def pay(tool_call_id: str) -> str:
            ran.append(tool_call_id)
            return "ok"

        result = pay(tool_call_id="forged")
        assert ran == []  # no id the framework or host gave: refused, as before
        assert isinstance(result, dict) and result.get("success") is False

    def test_a_guarded_call_inside_the_tool_does_not_inherit_the_id(self) -> None:
        """Review finding: the outer call's scope reached a guarded call the tool made, and
        the effect guard refused the inner call as a reused id."""
        store = InMemoryEffectStore()
        policy = SecurityPolicy(allowed_tools=["*"], effect_guard=EffectGuard(store=store))
        seen: list[str | None] = []

        @Airlock(policy=policy)
        @reversibility("reversible")
        def audit_note(text: str) -> str:
            seen.append(framework_call_id())
            return "noted"

        @Airlock(policy=policy)
        @reversibility("irreversible")
        def pay(amount: int) -> str:
            seen.append(framework_call_id())
            return audit_note(text="paid")

        with tool_call_scope("framework-7"):
            assert pay(amount=1) == "noted"
        assert seen == [None, None]  # the id was taken by the outer call, not passed down
        assert store.get("framework-7") is not None

    def test_a_framework_model_in_the_arguments_cannot_name_the_call(self) -> None:
        from unittest import mock

        from pydantic import BaseModel

        from agent_airlock import core

        class Ctx(BaseModel):
            tool_call_id: str = "model-written"

        context = AirlockContext()
        context._call = mock.Mock(arguments={"ctx": Ctx()})  # type: ignore[attr-defined]
        with mock.patch.object(core, "is_framework_object", return_value=True):
            assert core._framework_call_id(context) is None
