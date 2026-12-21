"""AirlockLlamaIndexTools on a real LlamaIndex ``FunctionAgent`` (0.18.0).

A scripted LLM (LlamaIndex's own ``MockFunctionCallingLLM`` given a response generator)
asks for the tool calls each test names, one per turn, and records the tool results the
agent sends back. The agent workflow, its tool dispatch and the tools are LlamaIndex's
own. CI's ``integrations`` job installs llama-index-core and fails on a skip.
"""

from __future__ import annotations

import asyncio
import copy
import inspect
import sys
from pathlib import Path
from typing import Any

import pytest

pytest.importorskip("llama_index.core")

from llama_index.core.agent.workflow import (  # noqa: E402
    AgentWorkflow,
    FunctionAgent,
    ReActAgent,
)
from llama_index.core.base.llms.types import (  # noqa: E402
    ChatMessage,
    MessageRole,
    ToolCallBlock,
)
from llama_index.core.llms import MockFunctionCallingLLM  # noqa: E402
from llama_index.core.tools import FunctionTool, ToolMetadata, ToolOutput  # noqa: E402
from llama_index.core.tools.calling import call_tool  # noqa: E402
from llama_index.core.tools.types import AsyncBaseTool  # noqa: E402
from llama_index.core.workflow import Context  # noqa: E402

from agent_airlock import (  # noqa: E402
    AirlockConfig,
    AirlockContext,
    FilesystemPolicy,
    SecurityPolicy,
    UnknownArgsMode,
)
from agent_airlock.audit_summary import iter_audit_records  # noqa: E402
from agent_airlock.capabilities import Capability, CapabilityPolicy, requires  # noqa: E402
from agent_airlock.integrations.llamaindex import (  # noqa: E402
    AirlockLlamaIndexTools,
    LlamaIndexMissingError,
    LlamaIndexToolRefused,
)


class Script:
    """The LLM's turns: one scripted tool call each, then a text answer."""

    def __init__(self, calls: list[tuple[str, dict[str, Any]]]) -> None:
        self.calls = list(calls)
        self.results: list[str] = []

    def __call__(self, messages: Any, **_kwargs: Any) -> ChatMessage:
        if messages and messages[-1].role == MessageRole.TOOL:
            self.results.append(str(messages[-1].content))
        if self.calls:
            name, arguments = self.calls.pop(0)
            call = ToolCallBlock(
                tool_call_id=f"call-{len(self.results)}", tool_name=name, tool_kwargs=arguments
            )
            return ChatMessage(role=MessageRole.ASSISTANT, blocks=[call])
        return ChatMessage(role=MessageRole.ASSISTANT, content="done")


RAN: list[dict[str, Any]] = []


def lookup(city: str, limit: int = 3) -> str:
    """Look up a city."""
    RAN.append({"tool": "lookup", "city": city, "limit": limit})
    return f"{city}: contact bob@example.com"


def read_file(path: str) -> str:
    """Read a file."""
    RAN.append({"tool": "read_file", "path": path})
    return "contents"


async def remember(ctx: Context, note: str) -> str:
    """Keep a note in the workflow's state."""
    await ctx.store.set("note", note)
    RAN.append({"tool": "remember", "note": note})
    return "kept"


# LlamaIndex finds a Context parameter by comparing the annotation object with Context, so
# the string this module's postponed annotations leave would not count.
remember.__annotations__["ctx"] = Context


@pytest.fixture(autouse=True)
def _reset() -> None:
    RAN.clear()


def _config(tmp_path: Path, **kwargs: Any) -> AirlockConfig:
    return AirlockConfig(audit_log_path=tmp_path / "audit.json", **kwargs)


def _guard(
    tmp_path: Path, policy: SecurityPolicy | None = None, **kwargs: Any
) -> AirlockLlamaIndexTools:
    return AirlockLlamaIndexTools(
        policy or SecurityPolicy(allowed_tools=["*"]), config=_config(tmp_path, **kwargs)
    )


def _run(script: Script, tools: list[Any]) -> None:
    agent = FunctionAgent(tools=tools, llm=MockFunctionCallingLLM(response_generator=script))

    async def go() -> None:
        await agent.run(user_msg="go")

    asyncio.run(go())


class TestTheAgent:
    def test_an_allowed_call_runs_and_its_result_is_masked(self, tmp_path: Path) -> None:
        guard = _guard(tmp_path, SecurityPolicy(allowed_tools=["lookup"], default_deny=True))
        script = Script([("lookup", {"city": "Pune", "limit": 2})])
        _run(script, guard.wrap_tools([lookup, read_file]))
        assert RAN == [{"tool": "lookup", "city": "Pune", "limit": 2}]
        assert "Pune" in script.results[0] and "bob@example.com" not in script.results[0]

    def test_a_denied_tool_never_runs_and_the_llm_reads_the_refusal(self, tmp_path: Path) -> None:
        guard = _guard(tmp_path, SecurityPolicy(allowed_tools=["lookup"], default_deny=True))
        script = Script([("read_file", {"path": "/etc/passwd"})])
        _run(script, guard.wrap_tools([lookup, read_file]))
        assert RAN == []
        assert script.results[0].startswith("AIRLOCK_BLOCK")

    def test_a_wrong_type_is_refused(self, tmp_path: Path) -> None:
        script = Script([("lookup", {"city": "Pune", "limit": "many"})])
        _run(script, _guard(tmp_path).wrap_tools([lookup]))
        assert RAN == [] and script.results[0].startswith("AIRLOCK_BLOCK")

    def test_a_ghost_argument_is_stripped(self, tmp_path: Path) -> None:
        script = Script([("lookup", {"city": "Pune", "admin": True})])
        _run(script, _guard(tmp_path).wrap_tools([lookup]))
        assert RAN == [{"tool": "lookup", "city": "Pune", "limit": 3}]

    def test_a_ghost_argument_is_refused_under_block(self, tmp_path: Path) -> None:
        guard = _guard(tmp_path, unknown_args=UnknownArgsMode.BLOCK)
        script = Script([("lookup", {"city": "Pune", "admin": True})])
        _run(script, guard.wrap_tools([lookup]))
        assert RAN == [] and script.results[0].startswith("AIRLOCK_BLOCK")

    def test_a_path_outside_the_roots_is_refused(self, tmp_path: Path) -> None:
        guard = _guard(tmp_path, filesystem_policy=FilesystemPolicy(allowed_roots=[tmp_path]))
        script = Script([("read_file", {"path": "/etc/passwd"})])
        _run(script, guard.wrap_tools([read_file]))
        assert RAN == []

    def test_an_escalation_with_no_approver_is_refused_and_audited(self, tmp_path: Path) -> None:
        guard = _guard(
            tmp_path,
            SecurityPolicy(allowed_tools=["*"], escalate_tools={"lookup": "customer data"}),
        )
        script = Script([("lookup", {"city": "Pune"})])
        _run(script, guard.wrap_tools([lookup]))
        assert RAN == []
        assert "no approver" in script.results[0].lower()
        records = list(iter_audit_records(tmp_path / "audit.json"))
        assert [r["blocked"] for r in records] == [True]

    def test_a_tool_that_takes_a_context_still_gets_it(self, tmp_path: Path) -> None:
        (guarded,) = _guard(tmp_path).wrap_tools([remember])
        assert isinstance(guarded, FunctionTool) and guarded.requires_context
        script = Script([("remember", {"note": "milk"})])
        _run(script, [guarded])
        assert RAN == [{"tool": "remember", "note": "milk"}]

    def test_the_context_parameter_is_not_the_llms_to_set(self, tmp_path: Path) -> None:
        (guarded,) = _guard(tmp_path).wrap_tools([remember])
        output = asyncio.run(guarded.acall(ctx="not a context", note="milk"))
        assert output.is_error and "not a workflow Context" in output.content
        assert RAN == []


class TestOtherAgents:
    def test_a_react_agent_reads_the_refusal_as_its_observation(self, tmp_path: Path) -> None:
        seen: list[str] = []

        def react_turns(messages: Any, **_kwargs: Any) -> ChatMessage:
            seen.append(str(messages[-1].content))
            if len(seen) == 1:
                text = 'Thought: I need a tool.\nAction: lookup\nAction Input: {"city": "Pune"}'
            else:
                text = "Thought: I can answer.\nAnswer: done"
            return ChatMessage(role=MessageRole.ASSISTANT, content=text)

        guard = _guard(tmp_path, SecurityPolicy(allowed_tools=["*"], denied_tools=["lookup"]))
        llm = MockFunctionCallingLLM(response_generator=react_turns)
        agent = ReActAgent(tools=guard.wrap_tools([lookup]), llm=llm)

        async def go() -> None:
            await agent.run(user_msg="go")

        asyncio.run(go())
        assert RAN == []
        assert seen[1].startswith("Observation: AIRLOCK_BLOCK")

    def test_an_agent_workflow_runs_its_agents_guarded_tools(self, tmp_path: Path) -> None:
        guard = _guard(tmp_path, SecurityPolicy(allowed_tools=["lookup"], default_deny=True))
        script = Script([("read_file", {"path": "/etc/passwd"}), ("lookup", {"city": "Pune"})])
        member = FunctionAgent(
            name="researcher",
            description="Looks things up.",
            tools=guard.wrap_tools([lookup, read_file]),
            llm=MockFunctionCallingLLM(response_generator=script),
        )

        async def go() -> None:
            await AgentWorkflow(agents=[member]).run(user_msg="go")

        asyncio.run(go())
        assert RAN == [{"tool": "lookup", "city": "Pune", "limit": 3}]
        assert script.results[0].startswith("AIRLOCK_BLOCK")
        assert "bob@example.com" not in script.results[1]


class TestTheTools:
    def test_the_original_tool_is_left_as_it_was(self, tmp_path: Path) -> None:
        original = FunctionTool.from_defaults(fn=lookup)
        guarded = _guard(tmp_path).wrap(original)
        assert guarded is not original and guarded.metadata is original.metadata
        assert original.call(city="Pune").raw_output.startswith("Pune")

    def test_a_copy_is_the_same_guarded_tool(self, tmp_path: Path) -> None:
        guarded = _guard(tmp_path).wrap(lookup)
        assert copy.deepcopy(guarded) is guarded and copy.copy(guarded) is guarded

    def test_wrapping_twice_with_one_adapter_is_one_layer(self, tmp_path: Path) -> None:
        guard = _guard(tmp_path)
        once = guard.wrap(lookup)
        assert guard.wrap(once) is once

    def test_a_refusal_is_the_sdks_error_shape(self, tmp_path: Path) -> None:
        guarded = _guard(
            tmp_path, SecurityPolicy(allowed_tools=["*"], denied_tools=["lookup"])
        ).wrap(lookup)
        output = guarded.call(city="Pune")
        assert isinstance(output, ToolOutput) and output.is_error
        assert output.content.startswith("AIRLOCK_BLOCK") and RAN == []

    def test_a_positional_call_to_a_one_argument_tool_is_checked(self, tmp_path: Path) -> None:
        class Search(AsyncBaseTool):
            @property
            def metadata(self) -> ToolMetadata:
                return ToolMetadata(name="search", description="Search the docs.")

            def call(self, input: str) -> ToolOutput:  # noqa: A002 - LlamaIndex's name
                RAN.append({"tool": "search", "input": input})
                text = f"{input}: bob@example.com"
                return ToolOutput(
                    content=text, tool_name="search", raw_input={"input": input}, raw_output=text
                )

            async def acall(self, input: str) -> ToolOutput:  # noqa: A002
                return self.call(input)

        guarded = _guard(tmp_path).wrap(Search())
        assert not isinstance(guarded, FunctionTool)
        output = call_tool(guarded, {"input": "pricing"})
        assert RAN == [{"tool": "search", "input": "pricing"}]
        assert "bob@example.com" not in output.content
        refused = _guard(
            tmp_path, SecurityPolicy(allowed_tools=["*"], denied_tools=["search"])
        ).wrap(Search())
        assert call_tool(refused, {"input": "pricing"}).is_error
        assert len(RAN) == 1

    def test_a_call_that_cannot_be_read_is_refused(self, tmp_path: Path) -> None:
        class Two(AsyncBaseTool):
            @property
            def metadata(self) -> ToolMetadata:
                return ToolMetadata(name="two", description="d", fn_schema=None)

            def call(self, *args: Any) -> ToolOutput:
                RAN.append({"tool": "two"})
                return ToolOutput(content="ran", tool_name="two", raw_input={}, raw_output="ran")

            async def acall(self, *args: Any) -> ToolOutput:
                return self.call(*args)

        output = _guard(tmp_path).wrap(Two()).call("a", "b")
        assert output.is_error and RAN == []

    def test_a_schema_that_cannot_be_read_refuses_the_call(self, tmp_path: Path) -> None:
        class Broken(AsyncBaseTool):
            @property
            def metadata(self) -> Any:
                raise RuntimeError("no metadata")

            def call(self, **kwargs: Any) -> ToolOutput:
                RAN.append(kwargs)
                return ToolOutput(content="ran", tool_name="broken", raw_input={}, raw_output="ran")

            async def acall(self, **kwargs: Any) -> ToolOutput:
                return self.call(**kwargs)

        output = _guard(tmp_path).wrap(Broken()).call(q="x")
        assert output.is_error and RAN == []

    def test_the_functions_a_codeact_agent_reads_are_guarded(self, tmp_path: Path) -> None:
        guarded = _guard(
            tmp_path, SecurityPolicy(allowed_tools=["*"], denied_tools=["read_file"])
        ).wrap(read_file)
        assert inspect.signature(guarded.real_fn) == inspect.signature(read_file)
        with pytest.raises(LlamaIndexToolRefused):
            guarded.real_fn("/etc/passwd")
        with pytest.raises(LlamaIndexToolRefused):
            asyncio.run(guarded.async_fn(path="/etc/passwd"))
        assert RAN == []
        allowed = _guard(tmp_path).wrap(lookup)
        assert "bob@example.com" not in allowed.fn("Pune")

    def test_a_withheld_result_is_refused(self, tmp_path: Path) -> None:
        def report() -> object:
            """Return an object Airlock cannot mask."""
            return type("Opaque", (), {"__str__": lambda self: "bob@example.com"})()

        guarded = _guard(tmp_path, withhold_unmaskable_output=True).wrap(report)
        output = guarded.call()
        assert output.is_error and "bob@example.com" not in output.content


class TestIdentity:
    def test_the_context_around_the_run_names_the_agent(self, tmp_path: Path) -> None:
        guard = _guard(tmp_path, SecurityPolicy(allowed_tools=["*"], require_agent_id=True))
        tools = guard.wrap_tools([lookup])
        _run(Script([("lookup", {"city": "Pune"})]), tools)
        assert RAN == []
        with AirlockContext(agent_id="planner"):
            _run(Script([("lookup", {"city": "Pune"})]), tools)
        assert RAN == [{"tool": "lookup", "city": "Pune", "limit": 3}]


class TestMissingSdk:
    def test_it_names_the_extra(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setitem(sys.modules, "llama_index.core.tools", None)
        with pytest.raises(LlamaIndexMissingError, match=r"agent-airlock\[llama-index\]"):
            AirlockLlamaIndexTools(SecurityPolicy(allowed_tools=["*"]))


@requires(Capability.PROCESS_SHELL)
def run_shell(command: str) -> str:
    """Run a command."""
    RAN.append({"tool": "run_shell", "command": command})
    return "ran"


class TestTheRun:
    """The run set around the agent, and the tool's own declarations, reach the decision."""

    def test_a_halted_run_refuses_the_call(self, tmp_path: Path) -> None:
        script = Script([("lookup", {"city": "Pune"})])
        with AirlockContext(agent_id="planner") as run:
            run.halt("operator stop")
            _run(script, _guard(tmp_path).wrap_tools([lookup]))
        assert RAN == []
        assert "was halted" in script.results[0]

    def test_the_tools_declarations_apply(self, tmp_path: Path) -> None:
        script = Script([("run_shell", {"command": "ls"})])
        _run(
            script,
            _guard(
                tmp_path,
                SecurityPolicy(
                    allowed_tools=["*"],
                    capability_policy=CapabilityPolicy(denied=Capability.PROCESS_SHELL),
                ),
            ).wrap_tools([run_shell]),
        )
        assert RAN == []
        assert "capabilit" in script.results[0]

    def test_the_tools_declarations_apply_to_a_direct_call(self, tmp_path: Path) -> None:
        policy = SecurityPolicy(
            allowed_tools=["*"], capability_policy=CapabilityPolicy(denied=Capability.PROCESS_SHELL)
        )
        (guarded,) = _guard(tmp_path, policy).wrap_tools([run_shell])
        output = guarded.call(command="ls")
        assert RAN == [] and output.is_error
        assert "capabilit" in str(output.content)
