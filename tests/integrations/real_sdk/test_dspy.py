"""AirlockDSPyTools on a real ``dspy.ReAct`` (0.18.0).

DSPy's own ``DummyLM`` stands in for the LM: each turn it answers with the scripted
``tool_calls``, then calls ``submit``. ReAct's loop, its tool dispatch, DSPy's argument
validation and the tools are DSPy's own; what each tool returned (or the error the LM was
shown) is read back from the prediction's history. CI's ``integrations`` job installs
dspy and fails on a skip.
"""

from __future__ import annotations

import asyncio
import sys
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

pytest.importorskip("dspy")

import dspy  # noqa: E402
from dspy.utils import DummyLM  # noqa: E402

from agent_airlock import (  # noqa: E402
    AirlockConfig,
    AirlockContext,
    FilesystemPolicy,
    SecurityPolicy,
    UnknownArgsMode,
)
from agent_airlock.audit_summary import iter_audit_records  # noqa: E402
from agent_airlock.capabilities import Capability, CapabilityPolicy, requires  # noqa: E402
from agent_airlock.integrations.dspy import (  # noqa: E402
    AirlockDSPyTools,
    DSPyMissingError,
    DSPyToolRefused,
)

RAN: list[dict[str, Any]] = []


def lookup(city: str, limit: int = 3) -> str:
    """Look up a city."""
    RAN.append({"tool": "lookup", "city": city, "limit": limit})
    return f"{city}: contact bob@example.com"


def read_file(path: str) -> str:
    """Read a file."""
    RAN.append({"tool": "read_file", "path": path})
    return "contents"


@pytest.fixture(autouse=True)
def _reset() -> None:
    RAN.clear()


def _config(tmp_path: Path, **kwargs: Any) -> AirlockConfig:
    return AirlockConfig(audit_log_path=tmp_path / "audit.json", **kwargs)


def _guard(tmp_path: Path, policy: SecurityPolicy | None = None, **kwargs: Any) -> AirlockDSPyTools:
    return AirlockDSPyTools(
        policy or SecurityPolicy(allowed_tools=["*"]), config=_config(tmp_path, **kwargs)
    )


def _turns(calls: list[tuple[str, dict[str, Any]]]) -> list[dict[str, Any]]:
    turns = [
        {"next_thought": "t", "tool_calls": {"tool_calls": [{"name": n, "args": a}]}}
        for n, a in calls
    ]
    submit = {"name": "submit", "args": {"answer": "done"}}
    return [*turns, {"next_thought": "t", "tool_calls": {"tool_calls": [submit]}}]


def _results(prediction: Any) -> list[Any]:
    """Each tool call's result (or the error the LM read), in order, without ``submit``."""
    results = []
    for event in prediction.history.messages:
        for result in event["tool_calls"].tool_call_results.tool_call_results:
            if result.name != "submit":
                results.append(result)
    return results


def _run(tools: list[Any], calls: list[tuple[str, dict[str, Any]]]) -> list[Any]:
    react = dspy.ReAct("question -> answer", tools=tools)
    with dspy.context(lm=DummyLM(_turns(calls))):
        return _results(react(question="go"))


class TestReAct:
    def test_an_allowed_call_runs_and_its_result_is_masked(self, tmp_path: Path) -> None:
        guard = _guard(tmp_path, SecurityPolicy(allowed_tools=["lookup"], default_deny=True))
        (result,) = _run(guard.wrap_tools([lookup]), [("lookup", {"city": "Pune", "limit": 2})])
        assert RAN == [{"tool": "lookup", "city": "Pune", "limit": 2}]
        assert not result.is_error
        assert "Pune" in result.value and "bob@example.com" not in result.value

    def test_a_denied_tool_never_runs_and_the_lm_reads_the_refusal(self, tmp_path: Path) -> None:
        guard = _guard(tmp_path, SecurityPolicy(allowed_tools=["lookup"], default_deny=True))
        tools = guard.wrap_tools([lookup, read_file])
        (result,) = _run(tools, [("read_file", {"path": "/etc/passwd"})])
        assert RAN == [] and result.is_error
        assert "AIRLOCK_BLOCK" in result.value and "Execution error in read_file" in result.value

    def test_a_wrong_type_is_refused_by_airlock(self, tmp_path: Path) -> None:
        (result,) = _run(
            _guard(tmp_path).wrap_tools([lookup]), [("lookup", {"city": "Pune", "limit": "x"})]
        )
        assert RAN == [] and "AIRLOCK_BLOCK" in result.value

    def test_a_ghost_argument_is_stripped(self, tmp_path: Path) -> None:
        """DSPy alone refuses a key the tool does not take; Airlock strips it first."""
        (result,) = _run(
            _guard(tmp_path).wrap_tools([lookup]), [("lookup", {"city": "Pune", "admin": True})]
        )
        assert RAN == [{"tool": "lookup", "city": "Pune", "limit": 3}] and not result.is_error

    def test_a_ghost_argument_is_refused_under_block(self, tmp_path: Path) -> None:
        guard = _guard(tmp_path, unknown_args=UnknownArgsMode.BLOCK)
        (result,) = _run(guard.wrap_tools([lookup]), [("lookup", {"city": "Pune", "x": 1})])
        assert RAN == [] and "AIRLOCK_BLOCK" in result.value

    def test_a_path_outside_the_roots_is_refused(self, tmp_path: Path) -> None:
        guard = _guard(tmp_path, filesystem_policy=FilesystemPolicy(allowed_roots=[tmp_path]))
        (result,) = _run(guard.wrap_tools([read_file]), [("read_file", {"path": "/etc/passwd"})])
        assert RAN == [] and result.is_error

    def test_an_escalation_with_no_approver_is_refused_and_audited(self, tmp_path: Path) -> None:
        guard = _guard(
            tmp_path,
            SecurityPolicy(allowed_tools=["*"], escalate_tools={"lookup": "customer data"}),
        )
        (result,) = _run(guard.wrap_tools([lookup]), [("lookup", {"city": "Pune"})])
        assert RAN == [] and "no approver" in result.value.lower()
        records = list(iter_audit_records(tmp_path / "audit.json"))
        assert [r["blocked"] for r in records] == [True]

    def test_the_async_loop_is_checked_too(self, tmp_path: Path) -> None:
        guard = _guard(tmp_path, SecurityPolicy(allowed_tools=["lookup"], default_deny=True))
        react = dspy.ReAct("question -> answer", tools=guard.wrap_tools([lookup, read_file]))
        calls = [("read_file", {"path": "/etc/passwd"}), ("lookup", {"city": "Pune"})]

        async def go() -> Any:
            with dspy.context(lm=DummyLM(_turns(calls))):
                return await react.acall(question="go")

        refused, allowed = _results(asyncio.run(go()))
        assert refused.is_error and "AIRLOCK_BLOCK" in refused.value
        assert RAN == [{"tool": "lookup", "city": "Pune", "limit": 3}]
        assert "bob@example.com" not in allowed.value


class TestTheTools:
    def test_a_guarded_tool_is_a_dspy_tool_shown_as_the_original(self, tmp_path: Path) -> None:
        original = dspy.Tool(lookup)
        guarded = _guard(tmp_path).wrap(original)
        assert isinstance(guarded, dspy.Tool) and guarded is not original
        assert str(guarded) == str(original)
        assert guarded.as_function_tool() == original.as_function_tool()

    def test_a_copied_program_keeps_the_same_guarded_tool(self, tmp_path: Path) -> None:
        """``Module.deepcopy`` (optimizers copy programs) keeps one policy's state."""
        guarded = _guard(tmp_path).wrap(lookup)
        react = dspy.ReAct("question -> answer", tools=[guarded])
        assert react.deepcopy().tools["lookup"] is guarded

    def test_wrapping_twice_with_one_adapter_is_one_layer(self, tmp_path: Path) -> None:
        guard = _guard(tmp_path)
        once = guard.wrap(lookup)
        assert guard.wrap(once) is once

    def test_tool_calls_execute_reaches_the_guarded_function(self, tmp_path: Path) -> None:
        """``ToolCalls.execute`` calls ``tool.func`` directly, so it is guarded too."""
        guarded = _guard(
            tmp_path, SecurityPolicy(allowed_tools=["*"], denied_tools=["read_file"])
        ).wrap(read_file)
        call = dspy.ToolCalls.ToolCall(name="read_file", args={"path": "/etc/passwd"})
        with pytest.raises(RuntimeError, match="AIRLOCK_BLOCK"):
            call.execute(functions=[guarded])
        with pytest.raises(DSPyToolRefused):
            guarded.func("/etc/passwd")
        assert RAN == []

    def test_a_tool_built_from_an_mcp_schema(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """``Tool.from_mcp_tool`` builds a ``**kwargs`` function and keeps the schema's
        ``required`` only as text, so an argument the function does not require is not
        required by the contract either; the schema's types still are."""
        import dspy.utils.mcp as dspy_mcp

        class Session:
            def __init__(self) -> None:
                self.calls: list[dict[str, Any]] = []

            async def call_tool(self, name: str, arguments: dict[str, Any] | None = None) -> Any:
                self.calls.append(dict(arguments or {}))
                return "ok"

        # The real converter reads an mcp CallToolResult; the mcp package is not needed to
        # check the arguments that reach the session.
        monkeypatch.setattr(dspy_mcp, "_convert_mcp_tool_result", lambda result, **_: result)
        schema = {
            "type": "object",
            "properties": {"query": {"type": "string"}, "limit": {"type": "integer"}},
            "required": ["query"],
        }
        listed = SimpleNamespace(name="search", description="Search.", inputSchema=schema)
        session = Session()
        guarded = _guard(tmp_path).wrap(dspy.Tool.from_mcp_tool(session, listed))
        assert asyncio.run(guarded.acall(query="pricing")) == "ok"
        assert session.calls == [{"query": "pricing"}]
        with pytest.raises(DSPyToolRefused):
            asyncio.run(guarded.acall(query="pricing", limit="many"))
        assert len(session.calls) == 1
        # 0.18.0 review: a key the server's schema does not name is a ghost argument
        # (stripped by default), never passed on to the MCP server.
        assert asyncio.run(guarded.acall(query="pricing", admin=True)) == "ok"
        assert session.calls[-1] == {"query": "pricing"}

    def test_a_withheld_result_is_refused(self, tmp_path: Path) -> None:
        def report() -> object:
            """Return an object Airlock cannot mask."""
            return type("Opaque", (), {"__str__": lambda self: "bob@example.com"})()

        guarded = _guard(tmp_path, withhold_unmaskable_output=True).wrap(report)
        with pytest.raises(DSPyToolRefused):
            guarded()


class TestIdentity:
    def test_the_context_around_the_run_names_the_agent(self, tmp_path: Path) -> None:
        tools = _guard(
            tmp_path, SecurityPolicy(allowed_tools=["*"], require_agent_id=True)
        ).wrap_tools([lookup])
        (refused,) = _run(tools, [("lookup", {"city": "Pune"})])
        assert RAN == [] and refused.is_error
        with AirlockContext(agent_id="planner"):
            _run(tools, [("lookup", {"city": "Pune"})])
        assert RAN == [{"tool": "lookup", "city": "Pune", "limit": 3}]


class TestMissingSdk:
    def test_it_names_the_extra(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setitem(sys.modules, "dspy", None)
        with pytest.raises(DSPyMissingError, match=r"agent-airlock\[dspy\]"):
            AirlockDSPyTools(SecurityPolicy(allowed_tools=["*"]))


@requires(Capability.PROCESS_SHELL)
def run_shell(command: str) -> str:
    """Run a command."""
    RAN.append({"tool": "run_shell", "command": command})
    return "ran"


class TestTheRun:
    """The run set around the program, and the tool's own declarations, reach the decision."""

    def test_a_halted_run_refuses_the_call(self, tmp_path: Path) -> None:
        guard = _guard(tmp_path)
        with AirlockContext(agent_id="planner") as run:
            run.halt("operator stop")
            (result,) = _run(guard.wrap_tools([lookup]), [("lookup", {"city": "Pune"})])
        assert RAN == [] and result.is_error
        assert "was halted" in result.value

    def test_the_tools_declarations_apply(self, tmp_path: Path) -> None:
        guard = _guard(
            tmp_path,
            SecurityPolicy(
                allowed_tools=["*"],
                capability_policy=CapabilityPolicy(denied=Capability.PROCESS_SHELL),
            ),
        )
        (result,) = _run(guard.wrap_tools([run_shell]), [("run_shell", {"command": "ls"})])
        assert RAN == [] and result.is_error
        assert "capabilit" in result.value
