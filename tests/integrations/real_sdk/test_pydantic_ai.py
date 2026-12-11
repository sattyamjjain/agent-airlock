"""PydanticAIAdapter on a real pydantic-ai 2.x ``Agent`` under ``TestModel`` (0.15.0).

Until 0.15.0 nothing ran the adapter against the SDK in CI, and on 2.x the output
sanitiser could not attach (``output_validate`` is gone): the adapter only warned. It is
now registered through ``Agent.output_validator``. CI's ``integrations`` job installs the
``[pydantic-ai]`` extra and fails on a skip.
"""

from __future__ import annotations

import os
import warnings

import pytest

pytest.importorskip("pydantic_ai")
os.environ.setdefault("PYDANTIC_AI_NO_BANNER", "1")

from pydantic import BaseModel, Field  # noqa: E402
from pydantic_ai import Agent  # noqa: E402
from pydantic_ai.models.test import TestModel  # noqa: E402

from agent_airlock import SecurityPolicy  # noqa: E402
from agent_airlock.core import OutputWithheldError  # noqa: E402
from agent_airlock.integrations.pydantic_ai import PydanticAIAdapter  # noqa: E402


class Note(BaseModel):
    title: str
    body: str


class Payment(BaseModel):
    card: str = Field(pattern=r"^[0-9]{16}$")


def _wrap(agent: Agent, policy: SecurityPolicy | None = None) -> Agent:
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", UserWarning)  # a version outside the tested list
        return PydanticAIAdapter().wrap_agent(agent, policy=policy)


class TestOutput:
    def test_text_output_is_masked(self) -> None:
        agent = _wrap(Agent(TestModel(custom_output_text="mail bob@example.com", call_tools=[])))
        output = agent.run_sync("hi").output
        assert "bob@example.com" not in output and output.startswith("mail ")

    def test_structured_output_keeps_its_type(self) -> None:
        model = TestModel(
            custom_output_args={"title": "t", "body": "key sk-ant-api03-" + "a" * 90},
            call_tools=[],
        )
        output = _wrap(Agent(model, output_type=Note)).run_sync("hi").output
        assert isinstance(output, Note) and output.title == "t"
        assert "sk-ant-api03" not in output.body

    def test_a_model_that_cannot_hold_the_mask_is_withheld(self) -> None:
        model = TestModel(custom_output_args={"card": "4111111111111111"}, call_tools=[])
        agent = _wrap(Agent(model, output_type=Payment))
        with pytest.raises(OutputWithheldError):
            agent.run_sync("hi")

    def test_wrapping_twice_registers_one_sanitiser(self) -> None:
        agent = Agent(TestModel(custom_output_text="ok", call_tools=[]))
        _wrap(_wrap(agent))
        assert len(agent._output_validators) == 1

    def test_no_warning_says_output_is_not_sanitised(self) -> None:
        agent = Agent(TestModel(custom_output_text="ok", call_tools=[]))
        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter("always")
            PydanticAIAdapter().wrap_agent(agent)
        assert not [w for w in caught if "NOT sanitised" in str(w.message)]


class TestTools:
    def test_a_denied_tool_never_runs(self) -> None:
        ran: list[str] = []
        agent = Agent(TestModel(call_tools="all"))

        @agent.tool_plain
        def wipe(path: str) -> str:
            ran.append(path)
            return "wiped"

        _wrap(agent, SecurityPolicy(allowed_tools=["lookup"], default_deny=True))
        agent.run_sync("hi")
        assert ran == []

    def test_an_allowed_tool_runs(self) -> None:
        ran: list[str] = []
        agent = Agent(TestModel(call_tools="all"))

        @agent.tool_plain
        def lookup(city: str) -> str:
            ran.append(city)
            return city

        _wrap(agent, SecurityPolicy(allowed_tools=["lookup"], default_deny=True))
        agent.run_sync("hi")
        assert len(ran) == 1


class _Recording:
    """A wrapped toolset that keeps what each ``call_tool`` received."""

    def __init__(self) -> None:
        self.received: list[object] = []

    async def call_tool(self, name: str, tool_args: object, ctx: object, tool: object) -> str:
        self.received.append(tool_args)
        return "ok"


class TestRunToolsetAddsNoArguments:
    """CVE-2026-148142 / GHSA-h696-j8vf-685g (fixed in pydantic-ai 2.80.0).

    From 2.57.0 to 2.79.0 a value that a capability hook or a ``WrapperToolset`` added to
    an MCP App tool's arguments reached the chat frontend as the tool's input. Airlock puts
    its own ``WrapperToolset`` subclass around every toolset it wraps, so it must hand the
    arguments on as it got them: the same object, with no key added.
    """

    def test_the_wrapped_toolset_gets_the_same_arguments_object(self) -> None:
        import asyncio

        from pydantic_ai.toolsets import WrapperToolset

        from agent_airlock.integrations.pydantic_ai_approvals import run_toolset

        inner = _Recording()
        toolset = run_toolset(inner, tracker=None)
        assert isinstance(toolset, WrapperToolset)
        tool_args = {"path": "notes.txt"}
        result = asyncio.run(toolset.call_tool("read_file", tool_args, object(), object()))
        assert result == "ok"
        assert len(inner.received) == 1
        assert inner.received[0] is tool_args
        assert tool_args == {"path": "notes.txt"}
