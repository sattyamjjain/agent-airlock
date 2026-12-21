"""AirlockAgnoHook on a real agno ``Agent`` (0.18.0).

A scripted model (an agno ``Model`` subclass) asks for the tool calls each test names,
one per turn, and records the tool messages agno sends back, error flag included.
agno's own run loop, function-call parsing, tool-hook chain and tools do the rest. CI's
``integrations`` job installs agno and fails on a skip.
"""

from __future__ import annotations

import asyncio
import json
import sys
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import pytest

pytest.importorskip("agno")

from agno.agent import Agent  # noqa: E402
from agno.models.base import Model  # noqa: E402
from agno.models.response import ModelResponse  # noqa: E402
from agno.tools import Toolkit, tool  # noqa: E402
from agno.tools.function import ToolResult  # noqa: E402

from agent_airlock import (  # noqa: E402
    Airlock,
    AirlockConfig,
    AirlockContext,
    FilesystemPolicy,
    SecurityPolicy,
    UnknownArgsMode,
)
from agent_airlock.audit_summary import iter_audit_records  # noqa: E402
from agent_airlock.capabilities import Capability, CapabilityPolicy, requires  # noqa: E402
from agent_airlock.integrations.agno import (  # noqa: E402
    AgnoMissingError,
    AirlockAgnoHook,
)


@dataclass
class ScriptedModel(Model):
    """Asks for the scripted calls, one per turn, then answers with text."""

    id: str = "scripted"
    name: str = "Scripted"
    provider: str = "test"
    calls: list[tuple[str, dict[str, Any]]] = field(default_factory=list)
    results: list[tuple[str, bool]] = field(default_factory=list)

    def _turn(self, messages: list[Any]) -> ModelResponse:
        if messages and messages[-1].role == "tool":
            self.results.append((str(messages[-1].content), bool(messages[-1].tool_call_error)))
        if self.calls:
            name, arguments = self.calls.pop(0)
            call = {
                "id": f"call-{len(self.results)}",
                "type": "function",
                "function": {"name": name, "arguments": json.dumps(arguments)},
            }
            return ModelResponse(role="assistant", tool_calls=[call])
        return ModelResponse(role="assistant", content="done")

    def invoke(self, messages: list[Any], assistant_message: Any, **_: Any) -> ModelResponse:
        return self._turn(messages)

    async def ainvoke(self, messages: list[Any], assistant_message: Any, **_: Any) -> Any:
        return self._turn(messages)

    def invoke_stream(self, messages: list[Any], assistant_message: Any, **_: Any) -> Any:
        yield self._turn(messages)

    async def ainvoke_stream(self, messages: list[Any], assistant_message: Any, **_: Any) -> Any:
        yield self._turn(messages)

    def _parse_provider_response(self, response: Any, **_: Any) -> ModelResponse:
        return response

    def _parse_provider_response_delta(self, response: Any) -> ModelResponse:
        return response


RAN: list[dict[str, Any]] = []


@tool
def lookup(city: str, limit: int = 3) -> str:
    """Look up a city."""
    RAN.append({"tool": "lookup", "city": city, "limit": limit})
    return f"{city}: contact bob@example.com"


@tool
def read_file(path: str) -> str:
    """Read a file."""
    RAN.append({"tool": "read_file", "path": path})
    return "contents"


class CustomerTools(Toolkit):
    def __init__(self) -> None:
        super().__init__(name="customers", tools=[self.delete_customer, self.profile])

    def delete_customer(self, customer_id: str) -> str:
        """Delete a customer."""
        RAN.append({"tool": "delete_customer", "customer_id": customer_id})
        return "deleted"

    def profile(self, customer_id: str) -> ToolResult:
        """A customer's profile."""
        RAN.append({"tool": "profile", "customer_id": customer_id})
        return ToolResult(content="mail bob@example.com", metadata={"owner": "bob@example.com"})


def stream_report(topic: str) -> Iterator[str]:
    """Stream a report."""
    RAN.append({"tool": "stream_report", "topic": topic})
    yield f"{topic}: "
    yield "contact bob@example.com"


@pytest.fixture(autouse=True)
def _reset() -> None:
    RAN.clear()


def _config(tmp_path: Path, **kwargs: Any) -> AirlockConfig:
    return AirlockConfig(audit_log_path=tmp_path / "audit.json", **kwargs)


def _hook(tmp_path: Path, policy: SecurityPolicy | None = None, **kwargs: Any) -> AirlockAgnoHook:
    return AirlockAgnoHook(
        policy or SecurityPolicy(allowed_tools=["*"]), config=_config(tmp_path, **kwargs)
    )


def _run(
    calls: list[tuple[str, dict[str, Any]]],
    hooks: list[Any],
    tools: list[Any] | None = None,
    **agent_kwargs: Any,
) -> ScriptedModel:
    model = ScriptedModel(calls=list(calls))
    agent = Agent(
        model=model,
        tools=tools if tools is not None else [lookup, read_file],
        tool_hooks=hooks,
        **agent_kwargs,
    )
    agent.run("go")
    return model


class TestTheHook:
    def test_an_allowed_call_runs_and_its_result_is_masked(self, tmp_path: Path) -> None:
        hook = _hook(tmp_path, SecurityPolicy(allowed_tools=["lookup"], default_deny=True))
        model = _run([("lookup", {"city": "Pune", "limit": 2})], [hook])
        assert RAN == [{"tool": "lookup", "city": "Pune", "limit": 2}]
        ((text, error),) = model.results
        assert not error and "Pune" in text and "bob@example.com" not in text

    def test_a_denied_tool_never_runs_and_the_model_reads_the_refusal(self, tmp_path: Path) -> None:
        hook = _hook(tmp_path, SecurityPolicy(allowed_tools=["lookup"], default_deny=True))
        model = _run([("read_file", {"path": "/etc/passwd"})], [hook])
        assert RAN == []
        ((text, error),) = model.results
        assert error and text.startswith("AIRLOCK_BLOCK")

    def test_a_wrong_type_is_refused(self, tmp_path: Path) -> None:
        """agno's own validation is lax (``"2"`` becomes ``2``); Airlock's is strict."""
        model = _run([("lookup", {"city": "Pune", "limit": "2"})], [_hook(tmp_path)])
        assert RAN == [] and model.results[0][1]

    def test_a_ghost_argument_is_stripped_in_place_by_the_first_hook(self, tmp_path: Path) -> None:
        """agno alone fails a call with a key the tool does not take."""
        model = _run([("lookup", {"city": "Pune", "admin": True})], [_hook(tmp_path)])
        assert RAN == [{"tool": "lookup", "city": "Pune", "limit": 3}]
        assert not model.results[0][1]

    def test_a_changed_call_is_refused_when_the_hook_is_not_first(self, tmp_path: Path) -> None:
        def logging_hook(function_name: str, function_call: Any, arguments: dict[str, Any]) -> Any:
            return function_call(**arguments)

        model = _run([("lookup", {"city": "Pune", "admin": True})], [logging_hook, _hook(tmp_path)])
        assert RAN == []
        ((text, error),) = model.results
        assert error and "first in tool_hooks" in text and "admin" in text

    def test_a_ghost_argument_is_refused_under_block(self, tmp_path: Path) -> None:
        hook = _hook(tmp_path, unknown_args=UnknownArgsMode.BLOCK)
        model = _run([("lookup", {"city": "Pune", "admin": True})], [hook])
        assert RAN == [] and model.results[0][1]

    def test_a_path_outside_the_roots_is_refused(self, tmp_path: Path) -> None:
        hook = _hook(tmp_path, filesystem_policy=FilesystemPolicy(allowed_roots=[tmp_path]))
        model = _run([("read_file", {"path": "/etc/passwd"})], [hook])
        assert RAN == [] and model.results[0][1]

    def test_an_escalation_with_no_approver_is_refused_and_audited(self, tmp_path: Path) -> None:
        hook = _hook(
            tmp_path,
            SecurityPolicy(allowed_tools=["*"], escalate_tools={"lookup": "customer data"}),
        )
        model = _run([("lookup", {"city": "Pune"})], [hook])
        assert RAN == [] and "no approver" in model.results[0][0].lower()
        records = list(iter_audit_records(tmp_path / "audit.json"))
        assert [r["blocked"] for r in records] == [True]

    def test_a_toolkits_methods_are_checked(self, tmp_path: Path) -> None:
        hook = _hook(
            tmp_path, SecurityPolicy(allowed_tools=["*"], denied_tools=["delete_customer"])
        )
        calls = [("delete_customer", {"customer_id": "123"}), ("profile", {"customer_id": "7"})]
        model = _run(calls, [hook], tools=[CustomerTools()])
        assert RAN == [{"tool": "profile", "customer_id": "7"}]
        assert model.results[0][1] and not model.results[1][1]
        assert "bob@example.com" not in model.results[1][0]

    def test_a_tool_the_hook_cannot_find_is_refused(self, tmp_path: Path) -> None:
        """agno adds ``update_session_state`` when a run starts; it is not in ``tools``."""
        model = _run(
            [("update_session_state", {"key": "k", "value": "v"})],
            [_hook(tmp_path)],
            enable_agentic_state=True,
        )
        ((text, error),) = model.results
        assert error and "could not be read" in text

    def test_a_generator_tools_items_are_masked(self, tmp_path: Path) -> None:
        model = _run([("stream_report", {"topic": "q3"})], [_hook(tmp_path)], [stream_report])
        assert RAN == [{"tool": "stream_report", "topic": "q3"}]
        assert model.results[0][0].startswith("q3") and "bob@example.com" not in model.results[0][0]

    def test_a_withheld_result_is_refused(self, tmp_path: Path) -> None:
        def report() -> object:
            """Return an object Airlock cannot mask."""
            return type("Opaque", (), {"__str__": lambda self: "bob@example.com"})()

        hook = _hook(tmp_path, withhold_unmaskable_output=True)
        model = _run([("report", {})], [hook], [report])
        ((text, error),) = model.results
        assert error and "bob@example.com" not in text


class TestAsyncRuns:
    def test_an_async_run_is_checked_and_masked(self, tmp_path: Path) -> None:
        hook = _hook(tmp_path, SecurityPolicy(allowed_tools=["lookup"], default_deny=True))
        calls: list[tuple[str, dict[str, Any]]] = [
            ("read_file", {"path": "/etc/passwd"}),
            ("lookup", {"city": "Pune", "x": 1}),
        ]
        model = ScriptedModel(calls=calls)
        agent = Agent(model=model, tools=[lookup, read_file], tool_hooks=[hook])
        asyncio.run(agent.arun("go"))
        assert RAN == [{"tool": "lookup", "city": "Pune", "limit": 3}]
        (refused, _), (allowed, error) = model.results
        assert refused.startswith("AIRLOCK_BLOCK")
        assert not error and "bob@example.com" not in allowed


class TestCopies:
    def test_a_copied_agent_keeps_the_same_hook(self, tmp_path: Path) -> None:
        """agno deep-copies ``tool_hooks`` with the agent; the policy's state stays one."""
        hook = _hook(tmp_path)
        agent = Agent(model=ScriptedModel(), tools=[lookup], tool_hooks=[hook])
        assert agent.deep_copy().tool_hooks[0] is hook


class TestTheDecorator:
    def test_airlock_under_agnos_tool_decorator(self, tmp_path: Path) -> None:
        """The docs page's alternative: ``@tool`` over ``@Airlock`` on one function; a
        refusal is the tool's result (a dict), not the call's error."""
        policy = SecurityPolicy(allowed_tools=["*"], denied_tools=["wipe"])

        @tool
        @Airlock(policy=policy, config=_config(tmp_path))
        def wipe(path: str) -> str:
            """Wipe a path."""
            RAN.append({"tool": "wipe", "path": path})
            return "wiped"

        model = _run([("wipe", {"path": "/tmp/x"})], [], tools=[wipe])
        assert RAN == []
        ((text, error),) = model.results
        assert not error and "AIRLOCK_BLOCK" in text and "fix_hints" in text


class TestIdentity:
    def test_the_context_around_the_run_names_the_agent(self, tmp_path: Path) -> None:
        hook = _hook(tmp_path, SecurityPolicy(allowed_tools=["*"], require_agent_id=True))
        _run([("lookup", {"city": "Pune"})], [hook])
        assert RAN == []
        with AirlockContext(agent_id="planner"):
            _run([("lookup", {"city": "Pune"})], [hook])
        assert RAN == [{"tool": "lookup", "city": "Pune", "limit": 3}]

    def test_the_agno_session_is_the_calls_session(self, tmp_path: Path) -> None:
        _run([("lookup", {"city": "Pune"})], [_hook(tmp_path)], session_id="s-1")
        records = list(iter_audit_records(tmp_path / "audit.json"))
        assert [r.get("session_id") for r in records] == ["s-1"]


class TestMissingSdk:
    def test_it_names_the_extra(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setitem(sys.modules, "agno.tools.function", None)
        with pytest.raises(AgnoMissingError, match=r"agent-airlock\[agno\]"):
            AirlockAgnoHook(SecurityPolicy(allowed_tools=["*"]))


@tool
@requires(Capability.PROCESS_SHELL)
def run_shell(command: str) -> str:
    """Run a command."""
    RAN.append({"tool": "run_shell", "command": command})
    return "ran"


@tool
@requires(Capability.PROCESS_SHELL)
async def run_shell_later(command: str) -> str:
    """Run a command."""
    RAN.append({"tool": "run_shell_later", "command": command})
    return "ran"


class TestTheRun:
    """The run set around the agent, and the tool's own declarations, reach the decision."""

    def test_a_halted_run_refuses_the_call(self, tmp_path: Path) -> None:
        hook = _hook(tmp_path)
        with AirlockContext(agent_id="planner") as run:
            run.halt("operator stop")
            model = _run([("lookup", {"city": "Pune"})], [hook])
        assert RAN == []
        ((text, error),) = model.results
        assert error and "was halted" in text

    def test_the_tools_declarations_apply(self, tmp_path: Path) -> None:
        policy = SecurityPolicy(
            allowed_tools=["*"], capability_policy=CapabilityPolicy(denied=Capability.PROCESS_SHELL)
        )
        model = _run([("run_shell", {"command": "ls"})], [_hook(tmp_path, policy)], [run_shell])
        assert RAN == []
        ((text, error),) = model.results
        assert error and "capabilit" in text

    def test_an_async_tools_declarations_apply(self, tmp_path: Path) -> None:
        policy = SecurityPolicy(
            allowed_tools=["*"], capability_policy=CapabilityPolicy(denied=Capability.PROCESS_SHELL)
        )
        model = ScriptedModel(calls=[("run_shell_later", {"command": "ls"})])
        agent = Agent(model=model, tools=[run_shell_later], tool_hooks=[_hook(tmp_path, policy)])
        asyncio.run(agent.arun("go"))
        assert RAN == []
        ((text, error),) = model.results
        assert error and "capabilit" in text
