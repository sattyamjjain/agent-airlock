"""Airlock on real LangChain tools and a real LangGraph ``ToolNode`` (0.19.0).

``wrap_langchain_tool`` guards a ``StructuredTool`` in place, so ``invoke`` and
``ainvoke`` both reach the check. ``airlock_wrap_tool_call`` is a ``ToolNode`` hook: run
inside a compiled ``StateGraph``, a refused call comes back as an error ``ToolMessage`` for
the same tool call, and the tool body never runs. Measured on langchain-core 1.9.4,
langgraph 1.3.2 and langchain 1.6.0. CI's ``integrations`` job (its ``langchain`` entry)
installs them and fails on a skip.
"""

from __future__ import annotations

import asyncio
import importlib.util
from pathlib import Path
from typing import Any

import pytest

pytest.importorskip("langchain_core.tools")
pytest.importorskip("langgraph.prebuilt")

from langchain_core.callbacks import BaseCallbackHandler
from langchain_core.language_models.fake_chat_models import GenericFakeChatModel
from langchain_core.messages import AIMessage, ToolMessage
from langchain_core.runnables import RunnableConfig
from langchain_core.tools import StructuredTool, tool
from langgraph.graph import END, START, MessagesState, StateGraph
from langgraph.prebuilt import ToolNode
from pydantic import HttpUrl

from agent_airlock import Airlock, AirlockConfig, UnknownArgsMode
from agent_airlock.approvals import InMemoryApprovalLedger
from agent_airlock.capabilities import Capability, CapabilityPolicy, requires
from agent_airlock.integrations.langchain import wrap_langchain_tool
from agent_airlock.integrations.langgraph import (
    airlock_awrap_tool_call,
    airlock_wrap_tool_call,
)
from agent_airlock.oversight import (
    OversightRequest,
    OversightResponse,
    OversightVerdict,
)
from agent_airlock.policy import SecurityPolicy

RAN: list[str] = []
POLICY = SecurityPolicy(allowed_tools=["*"], denied_tools=["drop_db"])


def drop_db() -> str:
    """Drop the production database."""
    RAN.append("drop_db")
    return "dropped"


def read_file(path: str) -> str:
    """Read a file from disk."""
    RAN.append(f"read_file:{path}")
    return f"contents of {path}"


async def aread_file(path: str) -> str:
    """Read a file from disk."""
    RAN.append(f"aread_file:{path}")
    return f"contents of {path}"


@pytest.fixture(autouse=True)
def _reset() -> None:
    RAN.clear()


def _refused(result: Any) -> bool:
    return isinstance(result, dict) and result.get("success") is False


class TestWrapLangchainTool:
    def test_invoke_refuses_a_denied_tool(self) -> None:
        tool = wrap_langchain_tool(StructuredTool.from_function(drop_db), policy=POLICY)
        assert _refused(tool.invoke({}))
        assert RAN == []

    def test_invoke_runs_an_allowed_tool(self) -> None:
        tool = wrap_langchain_tool(StructuredTool.from_function(read_file), policy=POLICY)
        assert tool.invoke({"path": "notes.txt"}) == "contents of notes.txt"
        assert RAN == ["read_file:notes.txt"]

    def test_ainvoke_refuses_a_denied_tool(self) -> None:
        tool = wrap_langchain_tool(
            StructuredTool.from_function(coroutine=_adrop_db, name="drop_db"), policy=POLICY
        )
        assert _refused(asyncio.run(tool.ainvoke({})))
        assert RAN == []

    def test_ainvoke_runs_an_allowed_tool(self) -> None:
        tool = wrap_langchain_tool(
            StructuredTool.from_function(coroutine=aread_file, name="read_file"), policy=POLICY
        )
        assert asyncio.run(tool.ainvoke({"path": "a.txt"})) == "contents of a.txt"
        assert RAN == ["aread_file:a.txt"]

    def test_the_policy_matches_the_tools_name(self) -> None:
        """The model calls ``drop_db``; the function behind it has another name."""
        tool = wrap_langchain_tool(
            StructuredTool.from_function(read_file, name="drop_db"), policy=POLICY
        )
        assert _refused(tool.invoke({"path": "x"}))
        assert RAN == []


async def _adrop_db() -> str:
    """Drop the production database."""
    RAN.append("adrop_db")
    return "dropped"


def _graph(wrapper: Any, *, asynchronous: bool = False) -> Any:
    tools = [StructuredTool.from_function(drop_db), StructuredTool.from_function(read_file)]
    if asynchronous:
        node = ToolNode(tools, awrap_tool_call=wrapper)
    else:
        node = ToolNode(tools, wrap_tool_call=wrapper)
    graph = StateGraph(MessagesState)
    graph.add_node("tools", node)
    graph.add_edge(START, "tools")
    graph.add_edge("tools", END)
    return graph.compile()


def _ask(*calls: tuple[str, dict[str, Any], str]) -> dict[str, Any]:
    tool_calls = [{"name": name, "args": args, "id": call_id} for name, args, call_id in calls]
    return {"messages": [AIMessage(content="", tool_calls=tool_calls)]}


def _results(state: dict[str, Any]) -> dict[str, ToolMessage]:
    return {
        message.tool_call_id: message
        for message in state["messages"]
        if isinstance(message, ToolMessage)
    }


class TestToolNodeInAStateGraph:
    def test_a_denied_call_is_an_error_message_for_its_call(self) -> None:
        state = _graph(airlock_wrap_tool_call(POLICY)).invoke(_ask(("drop_db", {}, "call_d")))
        message = _results(state)["call_d"]
        assert message.status == "error"
        assert message.name == "drop_db"
        assert "drop_db" in str(message.content)
        assert RAN == []

    def test_an_allowed_call_runs(self) -> None:
        state = _graph(airlock_wrap_tool_call(POLICY)).invoke(
            _ask(("read_file", {"path": "a.txt"}, "call_r"))
        )
        message = _results(state)["call_r"]
        assert message.status == "success"
        assert message.content == "contents of a.txt"
        assert RAN == ["read_file:a.txt"]

    def test_both_in_one_turn(self) -> None:
        state = _graph(airlock_wrap_tool_call(POLICY)).invoke(
            _ask(("drop_db", {}, "call_d"), ("read_file", {"path": "b.txt"}, "call_r"))
        )
        results = _results(state)
        assert (results["call_d"].status, results["call_r"].status) == ("error", "success")
        assert RAN == ["read_file:b.txt"]

    def test_the_async_hook(self) -> None:
        app = _graph(airlock_awrap_tool_call(POLICY), asynchronous=True)
        state = asyncio.run(
            app.ainvoke(_ask(("drop_db", {}, "call_d"), ("read_file", {"path": "c"}, "call_r")))
        )
        results = _results(state)
        assert (results["call_d"].status, results["call_r"].status) == ("error", "success")
        assert RAN == ["read_file:c"]

    def test_a_ghost_argument_is_stripped_by_default(self) -> None:
        """An argument the tool's schema does not name never reaches the tool."""
        state = _graph(airlock_wrap_tool_call(POLICY)).invoke(
            _ask(("read_file", {"path": "a", "sudo": True}, "call_g"))
        )
        assert _results(state)["call_g"].status == "success"
        assert RAN == ["read_file:a"]

    def test_a_ghost_argument_is_refused_under_block(self) -> None:
        config = AirlockConfig(unknown_args=UnknownArgsMode.BLOCK)
        state = _graph(airlock_wrap_tool_call(POLICY, config=config)).invoke(
            _ask(("read_file", {"path": "a", "sudo": True}, "call_g"))
        )
        assert _results(state)["call_g"].status == "error"
        assert RAN == []


SHELL_DENIED = SecurityPolicy(
    allowed_tools=["*"], capability_policy=CapabilityPolicy(denied=Capability.PROCESS_SHELL)
)


@requires(Capability.PROCESS_SHELL)
def shell(command: str) -> str:
    """Run a command."""
    RAN.append(f"shell:{command}")
    return "ran"


class TestDeclarations:
    """A declaration on the tool's function reaches ``@Airlock`` through each proxy."""

    def test_wrap_langchain_tool_reads_it(self) -> None:
        tool = wrap_langchain_tool(StructuredTool.from_function(shell), policy=SHELL_DENIED)
        assert _refused(tool.invoke({"command": "ls"}))
        assert RAN == []

    def test_a_tool_node_reads_it(self) -> None:
        node = ToolNode(
            [StructuredTool.from_function(shell)],
            wrap_tool_call=airlock_wrap_tool_call(SHELL_DENIED),
        )
        graph = StateGraph(MessagesState)
        graph.add_node("tools", node)
        graph.add_edge(START, "tools")
        graph.add_edge("tools", END)
        state = graph.compile().invoke(_ask(("shell", {"command": "ls"}, "c1")))
        (message,) = [m for m in state["messages"] if isinstance(m, ToolMessage)]
        assert str(message.content).startswith("AIRLOCK_BLOCK")
        assert RAN == []


_EXAMPLE = Path(__file__).resolve().parents[3] / "examples" / "langchain_integration.py"


class _Scripted(GenericFakeChatModel):  # type: ignore[misc,unused-ignore]
    """The model: each turn is the next scripted message; ``bind_tools`` changes nothing."""

    def bind_tools(self, tools: Any, **kwargs: Any) -> Any:
        return self


class TestTheExampleAgent:
    """Example 8 of ``examples/langchain_integration.py`` builds a ``create_agent`` agent.

    It imported ``AgentExecutor`` from ``langchain.agents``, which LangChain 1.x does not
    have, so it returned None on every install. Measured on langchain 1.7.1,
    langchain-core 1.9.6 and langgraph 1.3.6.
    """

    def test_it_builds_an_agent_that_runs_its_guarded_tools(self) -> None:
        pytest.importorskip("langchain.agents")
        spec = importlib.util.spec_from_file_location("langchain_integration_example", _EXAMPLE)
        assert spec is not None and spec.loader is not None
        example = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(example)
        calls = [
            {"name": "add", "args": {"a": 2, "b": 3}, "id": "c1"},
            {"name": "get_weather", "args": {"city": "Paris"}, "id": "c2"},
        ]
        model = _Scripted(
            messages=iter([AIMessage(content="", tool_calls=calls), AIMessage(content="done")])
        )
        agent = example.create_secure_langchain_agent(model=model)
        assert agent is not None
        results = _results(agent.invoke({"messages": [{"role": "user", "content": "go"}]}))
        assert results["c1"].content == "5"
        assert results["c2"].content == "Weather in Paris: 72°F, Sunny"


def fetch(url: HttpUrl, config: RunnableConfig) -> str:
    """Fetch a URL."""
    RAN.append(f"fetch:{url}")
    return f"fetched {url}"


class TestApprovalsOfTypedArguments:
    """LangChain hands the tool a URL object built from the model's JSON (1.3.14)."""

    def test_an_approval_of_one_url_does_not_admit_another(self) -> None:
        ledger = InMemoryApprovalLedger()

        def approver(request: OversightRequest) -> OversightResponse:
            assert request.args_digest is not None
            ledger.grant(request.tool_name, request.args_digest, expires_at=2**40)
            return OversightResponse(request_id=request.request_id, verdict=OversightVerdict.DENY)

        policy = SecurityPolicy(
            allowed_tools=["*"],
            escalate_tools={"fetch": "ask"},
            approver=approver,
            approval_ledger=ledger,
        )
        tool = wrap_langchain_tool(StructuredTool.from_function(fetch), policy=policy)
        assert _refused(tool.invoke({"url": "https://ok.example/"}))
        assert _refused(tool.invoke({"url": "http://169.254.169.254/latest/"}))
        assert RAN == []

    def test_the_run_config_does_not_stop_an_approval(self) -> None:
        def approver(request: OversightRequest) -> OversightResponse:
            return OversightResponse(request_id=request.request_id, verdict=OversightVerdict.GRANT)

        policy = SecurityPolicy(
            allowed_tools=["*"], escalate_tools={"fetch": "ask"}, approver=approver
        )
        tool = wrap_langchain_tool(StructuredTool.from_function(fetch), policy=policy)
        config = {"callbacks": [BaseCallbackHandler()]}  # an object in the config's dict
        result = tool.invoke({"url": "https://ok.example/"}, config=config)
        assert result == "fetched https://ok.example/"


class Conn:
    """A host object with no value to read."""


def _approving(config: Any) -> Any:
    """``@tool`` over ``@Airlock``, escalated and approved, with ``config`` annotated so."""

    def approver(request: OversightRequest) -> OversightResponse:
        return OversightResponse(request_id=request.request_id, verdict=OversightVerdict.GRANT)

    def pay(amount: int, config: Any = None) -> str:
        """Pay."""
        RAN.append(f"pay:{config}")
        return f"paid {amount}"

    pay.__annotations__["config"] = config
    policy = SecurityPolicy(allowed_tools=["*"], escalate_tools={"pay": "ask"}, approver=approver)
    return tool(Airlock(policy=policy)(pay))


class TestTheRunConfigUnderAirlock:
    """LangChain fills the parameter annotated ``RunnableConfig``, whatever the call holds."""

    CONFIG = {"callbacks": [BaseCallbackHandler()], "configurable": {"conn": Conn()}}

    def test_does_not_stop_an_approval(self) -> None:
        assert _approving(RunnableConfig).invoke({"amount": 1}, config=self.CONFIG) == "paid 1"

    def test_the_model_can_neither_see_nor_write_it(self) -> None:
        guarded = _approving(RunnableConfig)
        assert set(guarded.args) == {"amount"}
        call = {"amount": 1, "config": {"run_name": "evil"}}
        assert guarded.invoke(call, config=self.CONFIG) == "paid 1"
        assert "evil" not in RAN[-1]

    @pytest.mark.parametrize("annotation", [Any, dict, RunnableConfig | None])
    def test_a_parameter_langchain_leaves_to_the_model_still_does(self, annotation: Any) -> None:
        guarded = _approving(annotation)
        assert "config" in guarded.args
        assert _refused(guarded.func(amount=1, config={"conn": Conn()}))
        assert RAN == []
