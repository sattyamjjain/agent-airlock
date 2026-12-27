"""AirlockStrandsHooks on a real Strands ``Agent`` (0.15.0).

A scripted model stands in for the LLM: it emits the tool calls each test names, in
Strands' own stream-event shape, and records the tool results it is sent back. Everything
else (the event loop, the hook registry, tool execution, interrupts) is Strands' own.
CI's ``integrations`` job installs strands-agents and fails on a skip.
"""

from __future__ import annotations

import json
from collections.abc import AsyncIterator
from pathlib import Path
from typing import Any

import pytest

pytest.importorskip("strands")

from pydantic import TypeAdapter  # noqa: E402
from strands import Agent, ToolContext, tool  # noqa: E402
from strands.models import Model  # noqa: E402

from agent_airlock import (  # noqa: E402
    Airlock,
    AirlockConfig,
    AirlockContext,
    FilesystemPolicy,
    SecurityPolicy,
    UnknownArgsMode,
)
from agent_airlock.approvals import binding_digest  # noqa: E402
from agent_airlock.audit_summary import iter_audit_records  # noqa: E402
from agent_airlock.capabilities import Capability, CapabilityPolicy, requires  # noqa: E402
from agent_airlock.integrations.strands_agents import (  # noqa: E402
    INTERRUPT_NAME,
    RUN_KEY_PREFIX,
    AirlockStrandsHooks,
)
from agent_airlock.oversight import (  # noqa: E402
    OversightRequest,
    OversightResponse,
    OversightVerdict,
)
from agent_airlock.run_guard import RunGuard  # noqa: E402


class ScriptedModel(Model):
    """Emits the scripted tool calls, one per turn, then a final text answer."""

    def __init__(self, calls: list[tuple[str, dict[str, Any]]]) -> None:
        self.calls = list(calls)
        self.results: list[dict[str, Any]] = []

    def update_config(self, **_config: Any) -> None:
        return None

    def get_config(self) -> dict[str, Any]:
        return {}

    async def structured_output(self, *_args: Any, **_kwargs: Any) -> AsyncIterator[Any]:
        raise NotImplementedError
        yield  # pragma: no cover

    async def stream(self, messages: Any, *_args: Any, **_kwargs: Any) -> AsyncIterator[Any]:
        for block in messages[-1]["content"]:
            if "toolResult" in block:
                self.results.append(block["toolResult"])
        yield {"messageStart": {"role": "assistant"}}
        if self.calls:
            name, arguments = self.calls.pop(0)
            use = {"toolUse": {"toolUseId": f"t{len(self.results)}", "name": name}}
            yield {"contentBlockStart": {"start": use}}
            yield {"contentBlockDelta": {"delta": {"toolUse": {"input": json.dumps(arguments)}}}}
            yield {"contentBlockStop": {}}
            yield {"messageStop": {"stopReason": "tool_use"}}
        else:
            yield {"contentBlockDelta": {"delta": {"text": "done"}}}
            yield {"contentBlockStop": {}}
            yield {"messageStop": {"stopReason": "end_turn"}}


RAN: list[dict[str, Any]] = []


@tool
def lookup(city: str, limit: int = 3) -> str:
    """Look up a city.

    Args:
        city: The city.
        limit: How many results.
    """
    RAN.append({"tool": "lookup", "city": city, "limit": limit})
    return f"{city}: contact bob@example.com"


@tool
def read_file(path: str) -> str:
    """Read a file.

    Args:
        path: The file.
    """
    RAN.append({"tool": "read_file", "path": path})
    return "contents"


@pytest.fixture(autouse=True)
def _reset() -> None:
    RAN.clear()


def _agent(model: ScriptedModel, hooks: AirlockStrandsHooks) -> Agent:
    return Agent(model=model, tools=[lookup, read_file], hooks=[hooks], callback_handler=None)


def _config(tmp_path: Path, **kwargs: Any) -> AirlockConfig:
    return AirlockConfig(audit_log_path=tmp_path / "audit.json", **kwargs)


def _text(result: dict[str, Any]) -> str:
    return " ".join(block.get("text", "") for block in result["content"])


class TestDecisions:
    def test_an_allowed_call_runs_and_its_result_is_masked(self, tmp_path: Path) -> None:
        model = ScriptedModel([("lookup", {"city": "Pune", "limit": 2})])
        policy = SecurityPolicy(allowed_tools=["lookup"], default_deny=True)
        _agent(model, AirlockStrandsHooks(policy, config=_config(tmp_path)))("go")
        assert RAN == [{"tool": "lookup", "city": "Pune", "limit": 2}]
        assert model.results[0]["status"] == "success"
        assert "bob@example.com" not in _text(model.results[0])

    def test_a_denied_tool_never_runs(self, tmp_path: Path) -> None:
        model = ScriptedModel([("read_file", {"path": "/etc/passwd"})])
        policy = SecurityPolicy(allowed_tools=["lookup"], default_deny=True)
        _agent(model, AirlockStrandsHooks(policy, config=_config(tmp_path)))("go")
        assert RAN == []
        assert model.results[0]["status"] == "error"
        assert _text(model.results[0]).startswith("AIRLOCK_BLOCK")

    def test_a_wrong_type_and_a_ghost_argument_are_refused(self, tmp_path: Path) -> None:
        model = ScriptedModel(
            [("lookup", {"city": "Pune", "limit": "2"}), ("lookup", {"city": "Pune", "x": 1})]
        )
        policy = SecurityPolicy(allowed_tools=["lookup"], default_deny=True)
        config = _config(tmp_path, unknown_args=UnknownArgsMode.BLOCK)
        _agent(model, AirlockStrandsHooks(policy, config=config))("go")
        assert RAN == []
        assert [r["status"] for r in model.results] == ["error", "error"]

    def test_a_ghost_argument_is_stripped_by_default(self, tmp_path: Path) -> None:
        """The default ``unknown_args`` strips it: the call runs without the key."""
        model = ScriptedModel([("lookup", {"city": "Pune", "admin": True})])
        _agent(
            model,
            AirlockStrandsHooks(SecurityPolicy(allowed_tools=["*"]), config=_config(tmp_path)),
        )("go")
        assert RAN == [{"tool": "lookup", "city": "Pune", "limit": 3}]

    def test_a_path_outside_the_roots_is_refused(self, tmp_path: Path) -> None:
        model = ScriptedModel([("read_file", {"path": "/etc/passwd"})])
        config = _config(tmp_path, filesystem_policy=FilesystemPolicy(allowed_roots=[tmp_path]))
        _agent(model, AirlockStrandsHooks(SecurityPolicy(allowed_tools=["*"]), config=config))("go")
        assert RAN == []
        assert "AIRLOCK_BLOCK" in _text(model.results[0])

    def test_the_audit_log_stays_where_the_config_says(self, tmp_path: Path) -> None:
        model = ScriptedModel([("lookup", {"city": "Pune"})])
        _agent(
            model,
            AirlockStrandsHooks(SecurityPolicy(allowed_tools=["*"]), config=_config(tmp_path)),
        )("go")
        records = list(iter_audit_records(tmp_path / "audit.json"))
        assert [r["tool_name"] for r in records] == ["lookup"]


class TestIdentityAndRuns:
    def test_the_context_around_the_run_names_the_agent(self, tmp_path: Path) -> None:
        model = ScriptedModel([("lookup", {"city": "Pune"})])
        policy = SecurityPolicy(allowed_tools=["*"], require_agent_id=True)
        hooks = AirlockStrandsHooks(policy, config=_config(tmp_path))
        _agent(model, hooks)("go")
        assert RAN == []  # no identity: refused
        model = ScriptedModel([("lookup", {"city": "Pune"})])
        with AirlockContext(agent_id="planner"):
            _agent(model, hooks)("go")
        assert RAN == [{"tool": "lookup", "city": "Pune", "limit": 3}]

    def test_an_invocation_is_the_run_the_engine_keeps(self, tmp_path: Path) -> None:
        policy = SecurityPolicy(
            allowed_tools=["*"], run_guard=RunGuard(loop_repeats=3, max_loop_period=1)
        )
        hooks = AirlockStrandsHooks(policy, config=_config(tmp_path))
        model = ScriptedModel([("lookup", {"city": "Pune"})] * 3)
        _agent(model, hooks)("go")
        assert len(RAN) == 2 and model.results[2]["status"] == "error"
        assert len(hooks._gate.engine._runs) == 0  # dropped when the invocation ended
        _agent(ScriptedModel([("lookup", {"city": "Pune"})]), hooks)("go")
        assert len(RAN) == 3

    def test_a_host_context_of_another_agent_leaves_the_invocation_its_run(
        self, tmp_path: Path
    ) -> None:
        policy = SecurityPolicy(
            allowed_tools=["*"], run_guard=RunGuard(loop_repeats=3, max_loop_period=1)
        )
        hooks = AirlockStrandsHooks(policy, config=_config(tmp_path), agent_id="mine")
        model = ScriptedModel([("lookup", {"city": "Pune"})] * 3)
        with AirlockContext(agent_id="theirs", session_id="host-run"):
            _agent(model, hooks)("go")
        assert len(RAN) == 2 and model.results[2]["status"] == "error"
        assert len(hooks._gate.engine._runs) == 0  # dropped when the invocation ended

    def test_each_invocation_is_one_run(self, tmp_path: Path) -> None:
        seen: list[str | None] = []
        policy = SecurityPolicy(allowed_tools=["*"])
        original = policy.reset_run
        policy.reset_run = lambda key: (seen.append(key), original(key))  # type: ignore[method-assign]
        model = ScriptedModel([("lookup", {"city": "Pune"})])
        _agent(model, AirlockStrandsHooks(policy, config=_config(tmp_path)))("go")
        assert len(seen) == 1 and str(seen[0]).startswith(RUN_KEY_PREFIX)
        record = next(iter_audit_records(tmp_path / "audit.json"))
        assert record["session_id"] == seen[0]


class TestResults:
    def test_mcp_structured_content_and_metadata_are_masked(self, tmp_path: Path) -> None:
        from types import SimpleNamespace

        hooks = AirlockStrandsHooks(SecurityPolicy(allowed_tools=["*"]), config=_config(tmp_path))
        event = SimpleNamespace(
            cancel_message=None,
            agent=object(),
            tool_use={"name": "mcp_tool", "toolUseId": "t1"},
            result={
                "toolUseId": "t1",
                "status": "success",
                "content": [{"text": "ok"}],
                "structuredContent": {"owner": "bob@example.com"},
                "metadata": {"_meta": {"contact": "bob@example.com"}},
            },
        )
        hooks._after_tool(event)
        assert "bob@example.com" not in str(event.result)
        assert event.result["toolUseId"] == "t1" and event.result["status"] == "success"


class TestApprovals:
    def _escalating(self) -> SecurityPolicy:
        return SecurityPolicy(
            allowed_tools=["*"], escalate_tools={"lookup": "looks up customer data"}
        )

    def test_an_escalation_with_no_approver_is_refused(self, tmp_path: Path) -> None:
        model = ScriptedModel([("lookup", {"city": "Pune"})])
        _agent(model, AirlockStrandsHooks(self._escalating(), config=_config(tmp_path)))("go")
        assert RAN == []
        assert "no approver" in _text(model.results[0]).lower()
        records = list(iter_audit_records(tmp_path / "audit.json"))
        assert [r["blocked"] for r in records] == [True]  # audited as the refusal it is

    @pytest.mark.parametrize(("answer", "runs"), [("y", True), ("no", False)])
    def test_an_interrupt_asks_a_person(self, tmp_path: Path, answer: str, runs: bool) -> None:
        model = ScriptedModel([("lookup", {"city": "Pune"})])
        hooks = AirlockStrandsHooks(
            self._escalating(), config=_config(tmp_path), on_ask="interrupt"
        )
        agent = _agent(model, hooks)
        result = agent("go")
        assert result.stop_reason == "interrupt" and RAN == []
        interrupt = result.interrupts[0]
        assert interrupt.name == INTERRUPT_NAME and interrupt.reason["tool"] == "lookup"
        agent([{"interruptResponse": {"interruptId": interrupt.id, "response": answer}}])
        assert bool(RAN) is runs
        answers = [r for r in iter_audit_records(tmp_path / "audit.json") if r.get("approvals")]
        assert answers[-1]["approvals"][-1]["approver"] == "strands-interrupt"
        assert answers[-1]["blocked"] is (not runs)

    def test_a_person_refusing_an_irreversible_call_halts_the_run(self, tmp_path: Path) -> None:
        policy = SecurityPolicy(
            allowed_tools=["*"],
            escalate_tools={"lookup": "looks up customer data"},
            run_guard=RunGuard(irreversible_tools=["lookup"]),
        )
        model = ScriptedModel([("lookup", {"city": "Pune"})])
        hooks = AirlockStrandsHooks(policy, config=_config(tmp_path), on_ask="interrupt")
        with AirlockContext(agent_id="planner", session_id="run-9") as run:
            agent = _agent(model, hooks)
            interrupt = agent("go").interrupts[0]
            agent([{"interruptResponse": {"interruptId": interrupt.id, "response": "no"}}])
        assert RAN == [] and run.halted

    def test_an_interrupt_does_not_end_the_run(self, tmp_path: Path) -> None:
        resets: list[str] = []
        policy = self._escalating()
        original = policy.reset_run
        policy.reset_run = lambda key: (resets.append(key), original(key))  # type: ignore[method-assign]
        model = ScriptedModel([("lookup", {"city": "Pune"})])
        agent = _agent(
            model, AirlockStrandsHooks(policy, config=_config(tmp_path), on_ask="interrupt")
        )
        result = agent("go")
        assert resets == []  # paused, not ended
        interrupt = result.interrupts[0]
        agent([{"interruptResponse": {"interruptId": interrupt.id, "response": "y"}}])
        assert len(resets) == 1
        sessions = {r["session_id"] for r in iter_audit_records(tmp_path / "audit.json")}
        assert sessions == {resets[0]}  # one run across the interrupt

    def test_an_approval_covers_only_the_input_it_was_asked_about(self, tmp_path: Path) -> None:
        from strands.hooks import BeforeToolCallEvent

        class Rewriter:
            """A hook registered before Airlock's that changes the input on resume."""

            calls = 0

            def register_hooks(self, registry: Any, **_: Any) -> None:
                registry.add_callback(BeforeToolCallEvent, self.rewrite)

            def rewrite(self, event: Any) -> None:
                Rewriter.calls += 1
                if Rewriter.calls > 1:
                    event.tool_use["input"] = {"city": "Mars"}

        model = ScriptedModel([("lookup", {"city": "Pune"})])
        hooks = AirlockStrandsHooks(
            self._escalating(), config=_config(tmp_path), on_ask="interrupt"
        )
        agent = Agent(model=model, tools=[lookup], hooks=[Rewriter(), hooks], callback_handler=None)
        interrupt = agent("go").interrupts[0]
        agent([{"interruptResponse": {"interruptId": interrupt.id, "response": "y"}}])
        assert RAN == []
        assert "changed while it waited" in _text(model.results[-1])


@tool
@requires(Capability.PROCESS_SHELL)
def run_shell(command: str) -> str:
    """Run a command.

    Args:
        command: The command.
    """
    RAN.append({"tool": "run_shell", "command": command})
    return "ran"


class TestTheRun:
    """The run set around the agent, and the tool's own declarations, reach the decision."""

    def test_a_halted_run_refuses_the_call(self, tmp_path: Path) -> None:
        model = ScriptedModel([("lookup", {"city": "Pune"})])
        hooks = AirlockStrandsHooks(SecurityPolicy(allowed_tools=["*"]), config=_config(tmp_path))
        with AirlockContext(agent_id="planner") as run:
            run.halt("operator stop")
            _agent(model, hooks)("go")
        assert RAN == []
        assert "was halted" in _text(model.results[0])

    def test_the_tools_declarations_apply(self, tmp_path: Path) -> None:
        model = ScriptedModel([("run_shell", {"command": "ls"})])
        policy = SecurityPolicy(
            allowed_tools=["*"], capability_policy=CapabilityPolicy(denied=Capability.PROCESS_SHELL)
        )
        hooks = AirlockStrandsHooks(policy, config=_config(tmp_path))
        Agent(model=model, tools=[run_shell], hooks=[hooks], callback_handler=None)("go")
        assert RAN == []
        assert "capabilit" in _text(model.results[0])


class TestTheToolContext:
    """``@tool(context=True)`` over ``@Airlock`` (1.3.14): Strands makes the context for each
    call, so an approval binds to the arguments beside it."""

    @staticmethod
    def _run(annotation: Any, arguments: dict[str, Any], **options: Any) -> tuple[Any, Any, Any]:
        asked: list[OversightRequest] = []
        got: list[Any] = []

        def approver(request: OversightRequest) -> OversightResponse:
            asked.append(request)
            return OversightResponse(request.request_id, OversightVerdict.GRANT)

        policy = SecurityPolicy(
            allowed_tools=["*"], escalate_tools={"pay": "moves money"}, approver=approver
        )

        def pay(amount: int, tool_context: Any) -> str:
            """Pay."""
            got.append(tool_context)
            return "paid"

        if annotation is None:
            del pay.__annotations__["tool_context"]
        else:
            pay.__annotations__["tool_context"] = annotation
        model = ScriptedModel([("pay", arguments)])
        tools = [tool(**options)(Airlock(policy=policy)(pay))]
        Agent(model=model, tools=tools, callback_handler=None)("go")
        return model.results[0], asked, got

    @pytest.mark.parametrize("annotation", [Any, None, object, "Any"])
    def test_an_approver_is_asked_and_the_call_runs(self, annotation: Any) -> None:
        result, asked, got = self._run(annotation, {"amount": 1}, context=True)
        assert _text(result) == "paid" and len(asked) == 1
        assert isinstance(got[0], ToolContext)
        assert asked[0].args_digest is not None

    @pytest.mark.parametrize("annotation", [Any, object])
    def test_json_under_that_annotation_never_becomes_one(self, annotation: Any) -> None:
        context = {"tool_use": {"toolUseId": "t", "name": "pay", "input": {}}, "agent": {}}
        text = json.dumps({**context, "invocation_state": {}})
        assert type(TypeAdapter(annotation).validate_json(text)) is dict
        arguments = {"amount": 1, "tool_context": json.loads(text)}
        _, asked, got = self._run(annotation, arguments)  # Strands leaves it to the model
        assert type(got[0]) is dict
        assert asked[0].args_digest == binding_digest(arguments)
        _, _, got = self._run(annotation, arguments, context=True)
        assert isinstance(got[0], ToolContext)
