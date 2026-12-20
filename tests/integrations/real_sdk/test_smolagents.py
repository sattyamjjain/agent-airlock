"""``wrap_agent`` on a real HuggingFace ``smolagents`` ``ToolCallingAgent``.

A scripted model (a ``smolagents.models.Model`` subclass, no LiteLLM, no network)
drives a real ``ToolCallingAgent`` with real ``@tool`` instances wrapped by
``wrap_agent``. Both direct ``agent.tools[name](...)`` calls and full
``agent.run(...)`` turns are verified. CI's ``integrations (smolagents)`` job
installs ``smolagents`` and fails on any skip.
"""

from __future__ import annotations

from typing import Any

import pytest

pytest.importorskip("smolagents")

from smolagents import ToolCallingAgent, tool  # noqa: E402
from smolagents.models import (  # noqa: E402
    ChatMessage,
    ChatMessageToolCall,
    ChatMessageToolCallFunction,
    MessageRole,
    Model,
)

from agent_airlock.exceptions import AirlockError  # noqa: E402
from agent_airlock.integrations.smolagents_wrapper import (  # noqa: E402
    PolicyBundle,
    SmolAgentsToolBlocked,
    wrap_agent,
)

RAN: list[dict[str, Any]] = []


class ScriptedModel(Model):
    """Minimal ``smolagents.Model`` subclass emitting scripted tool calls."""

    def __init__(self, calls: list[tuple[str, dict[str, Any]]] | None = None) -> None:
        super().__init__(model_id="scripted-test-model")
        self._calls: list[tuple[str, dict[str, Any]]] = list(calls or [])
        self._turn = 0
        self.seen_messages: list[list[ChatMessage]] = []

    def generate(
        self,
        messages: list[ChatMessage],
        stop_sequences: list[str] | None = None,
        response_format: dict[str, str] | None = None,
        tools_to_call_from: list[Any] | None = None,
        **kwargs: Any,
    ) -> ChatMessage:
        self.seen_messages.append(list(messages))
        self._turn += 1
        if self._calls:
            name, arguments = self._calls.pop(0)
        else:
            name, arguments = "final_answer", {"answer": "done"}
        return ChatMessage(
            role=MessageRole.ASSISTANT,
            content="",
            tool_calls=[
                ChatMessageToolCall(
                    id=f"call_{self._turn}",
                    type="function",
                    function=ChatMessageToolCallFunction(name=name, arguments=arguments),
                )
            ],
        )


def _make_tools() -> list[Any]:
    @tool
    def lookup_city(city: str) -> str:
        """Look up basic info for a city.

        Args:
            city: Name of the city to look up.
        """
        RAN.append({"tool": "lookup_city", "city": city})
        return f"info:{city}"

    @tool
    def delete_record(record_id: str) -> str:
        """Delete a record by identifier.

        Args:
            record_id: Identifier of the record to delete.
        """
        RAN.append({"tool": "delete_record", "record_id": record_id})
        return f"deleted:{record_id}"

    return [lookup_city, delete_record]


def _deny_delete(tool_name: str, args: dict[str, Any]) -> None:
    if tool_name == "delete_record":
        raise AirlockError(f"destructive tool {tool_name!r} denied by policy")


@pytest.fixture(autouse=True)
def _reset_ran() -> None:
    RAN.clear()


def _make_wrapped_agent(
    calls: list[tuple[str, dict[str, Any]]] | None = None,
    guards: tuple[Any, ...] = (_deny_delete,),
) -> tuple[ToolCallingAgent, ScriptedModel]:
    model = ScriptedModel(calls=calls)
    agent = ToolCallingAgent(tools=_make_tools(), model=model, max_steps=4)
    wrapped = wrap_agent(agent, PolicyBundle(bundle_id="real-sdk", guards=guards))
    return wrapped, model


class TestWrapAgentRealSmolagents:
    def test_allowed_tool_runs_and_denied_tool_raises_blocked(self) -> None:
        observed: list[tuple[str, dict[str, Any]]] = []

        def audit_guard(tool_name: str, args: dict[str, Any]) -> None:
            observed.append((tool_name, dict(args)))

        agent, _ = _make_wrapped_agent(guards=(audit_guard, _deny_delete))

        result = agent.tools["lookup_city"](city="Istanbul")
        assert result == "info:Istanbul"
        assert RAN == [{"tool": "lookup_city", "city": "Istanbul"}]
        assert observed == [("lookup_city", {"city": "Istanbul"})]

        with pytest.raises(SmolAgentsToolBlocked) as exc_info:
            agent.tools["delete_record"](record_id="rec-42")

        assert exc_info.value.tool_name == "delete_record"
        assert exc_info.value.guard_id == "_deny_delete"
        assert RAN == [{"tool": "lookup_city", "city": "Istanbul"}]

    def test_multiple_guards_short_circuit_before_tool_forward(self) -> None:
        trace: list[str] = []

        def first_guard(tool_name: str, args: dict[str, Any]) -> None:
            trace.append(f"first:{tool_name}")
            if tool_name == "delete_record":
                raise AirlockError("blocked by first guard")

        def second_guard(tool_name: str, args: dict[str, Any]) -> None:
            trace.append(f"second:{tool_name}")

        agent, _ = _make_wrapped_agent(guards=(first_guard, second_guard))

        assert agent.tools["lookup_city"](city="Ankara") == "info:Ankara"
        with pytest.raises(SmolAgentsToolBlocked) as exc_info:
            agent.tools["delete_record"](record_id="rec-99")

        assert exc_info.value.guard_id == "first_guard"
        assert trace == ["first:lookup_city", "second:lookup_city", "first:delete_record"]
        assert all(entry["tool"] != "delete_record" for entry in RAN)

    def test_full_agent_run_executes_allowed_tool(self) -> None:
        agent, _ = _make_wrapped_agent(
            calls=[
                ("lookup_city", {"city": "Izmir"}),
                ("final_answer", {"answer": "looked up Izmir"}),
            ]
        )

        final = agent.run("Look up Izmir")

        assert final == "looked up Izmir"
        assert RAN == [{"tool": "lookup_city", "city": "Izmir"}]

    def test_full_agent_run_blocks_denied_tool_and_reports_error(self) -> None:
        agent, model = _make_wrapped_agent(
            calls=[
                ("delete_record", {"record_id": "rec-7"}),
                ("final_answer", {"answer": "refused"}),
            ]
        )

        final = agent.run("Delete record rec-7")

        assert final == "refused"
        assert RAN == []
        rendered_messages = " ".join(
            str(msg.content) for turn in model.seen_messages for msg in turn
        )
        assert "SmolAgentsToolBlocked" in rendered_messages
        assert "delete_record" in rendered_messages
