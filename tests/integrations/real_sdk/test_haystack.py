"""AirlockToolHooks on a real Haystack ``Agent`` (0.18.0).

Haystack's own ``MockChatGenerator`` stands in for the LLM: a scripted ``response_fn``
asks for the tool calls each test names and records the tool results it is sent back.
The Agent's run loop, its hook points and its tool execution are Haystack's own. CI's
``integrations`` job installs haystack-ai and fails on a skip.
"""

from __future__ import annotations

import asyncio
import sys
import threading
from pathlib import Path
from typing import Annotated, Any

import pytest

pytest.importorskip("haystack")

from haystack import component  # noqa: E402
from haystack.components.agents import Agent  # noqa: E402
from haystack.components.agents.state import State  # noqa: E402
from haystack.components.generators.chat import MockChatGenerator  # noqa: E402
from haystack.dataclasses import ChatMessage, ImageContent, TextContent, ToolCall  # noqa: E402
from haystack.hooks import hook  # noqa: E402
from haystack.tools import ComponentTool, tool  # noqa: E402

from agent_airlock import (  # noqa: E402
    AirlockConfig,
    AirlockContext,
    FilesystemPolicy,
    SecurityPolicy,
    UnknownArgsMode,
)
from agent_airlock.audit_summary import iter_audit_records  # noqa: E402
from agent_airlock.capabilities import Capability, CapabilityPolicy, requires  # noqa: E402
from agent_airlock.exceptions import AirlockError  # noqa: E402
from agent_airlock.integrations.haystack import (  # noqa: E402
    AirlockToolHooks,
    HaystackMissingError,
)
from agent_airlock.oversight import (  # noqa: E402
    OversightRequest,
    OversightResponse,
    OversightVerdict,
)

Call = tuple[str, dict[str, Any]]


class Script:
    """The model: one turn per entry (each a list of tool calls), then "done"."""

    def __init__(self, *turns: list[Call]) -> None:
        self.turns = list(turns)
        self.results: dict[str, tuple[Any, bool]] = {}
        self.count = 0

    def __call__(self, messages: list[ChatMessage], tools: Any) -> ChatMessage | str:
        for message in messages:
            for result in message.tool_call_results:
                self.results.setdefault(str(result.origin.id), (result.result, result.error))
        if not self.turns:
            return "done"
        calls = []
        for name, arguments in self.turns.pop(0):
            self.count += 1
            calls.append(ToolCall(tool_name=name, arguments=arguments, id=f"call-{self.count}"))
        return ChatMessage.from_assistant(tool_calls=calls)

    def result(self, call_id: str = "call-1") -> Any:
        return self.results[call_id][0]

    def text(self, call_id: str = "call-1") -> str:
        result = self.result(call_id)
        if isinstance(result, str):
            return result
        return " ".join(str(getattr(part, "text", part)) for part in result)


RAN: list[dict[str, Any]] = []


@tool
def lookup(city: Annotated[str, "The city"], limit: int = 3) -> str:
    """Look up a city."""
    RAN.append({"tool": "lookup", "city": city, "limit": limit})
    return f"{city}: contact bob@example.com"


@tool
def read_file(path: Annotated[str, "The file to read"]) -> str:
    """Read a file."""
    RAN.append({"tool": "read_file", "path": path})
    return "contents"


@component
class Greeter:
    """Greets someone."""

    @component.output_types(reply=str)
    def run(self, name: str) -> dict[str, str]:
        RAN.append({"tool": "greet", "name": name})
        return {"reply": f"hello {name}"}


@pytest.fixture(autouse=True)
def _reset() -> None:
    RAN.clear()


def _config(tmp_path: Path, **kwargs: Any) -> AirlockConfig:
    return AirlockConfig(audit_log_path=tmp_path / "audit.json", **kwargs)


def _agent(script: Script, airlock: AirlockToolHooks, tools: list[Any] | None = None) -> Agent:
    return Agent(
        chat_generator=MockChatGenerator(response_fn=script),
        tools=tools if tools is not None else [lookup, read_file],
        hooks=airlock.hooks(),
    )


def _run(script: Script, airlock: AirlockToolHooks, tools: list[Any] | None = None) -> None:
    _agent(script, airlock, tools).run(messages=[ChatMessage.from_user("go")])


class TestTheHooks:
    def test_each_hook_registers_only_at_its_own_point(self, tmp_path: Path) -> None:
        airlock = AirlockToolHooks(SecurityPolicy(allowed_tools=["*"]), config=_config(tmp_path))
        with pytest.raises(ValueError, match="before_tool"):
            Agent(
                chat_generator=MockChatGenerator(responses="done"),
                tools=[lookup],
                hooks={"after_tool": [airlock.before_tool]},
            )

    def test_an_allowed_call_runs_and_its_result_is_masked(self, tmp_path: Path) -> None:
        script = Script([("lookup", {"city": "Pune", "limit": 2})])
        policy = SecurityPolicy(allowed_tools=["lookup"], default_deny=True)
        _run(script, AirlockToolHooks(policy, config=_config(tmp_path)))
        assert RAN == [{"tool": "lookup", "city": "Pune", "limit": 2}]
        assert "Pune" in script.text()
        assert "bob@example.com" not in script.text()

    def test_a_denied_tool_never_runs(self, tmp_path: Path) -> None:
        script = Script([("read_file", {"path": "/etc/passwd"})])
        policy = SecurityPolicy(allowed_tools=["lookup"], default_deny=True)
        _run(script, AirlockToolHooks(policy, config=_config(tmp_path)))
        assert RAN == []
        result, error = script.results["call-1"]
        assert error is True and result.startswith("AIRLOCK_BLOCK")

    def test_only_the_refused_call_of_a_step_is_dropped(self, tmp_path: Path) -> None:
        script = Script(
            [("read_file", {"path": "/etc/passwd"}), ("lookup", {"city": "Pune"})],
        )
        policy = SecurityPolicy(allowed_tools=["lookup"], default_deny=True)
        _run(script, AirlockToolHooks(policy, config=_config(tmp_path)))
        assert RAN == [{"tool": "lookup", "city": "Pune", "limit": 3}]
        assert script.results["call-1"][1] is True  # read_file refused
        assert script.results["call-2"][1] is False and "Pune" in script.text("call-2")

    def test_a_wrong_typed_argument_is_refused(self, tmp_path: Path) -> None:
        """Haystack hands a tool the model's arguments as they are: ``"2"`` would reach an
        ``int`` parameter as a string. The tool's schema says integer, so it is refused."""
        script = Script([("lookup", {"city": "Pune", "limit": "2"})])
        _run(
            script, AirlockToolHooks(SecurityPolicy(allowed_tools=["*"]), config=_config(tmp_path))
        )
        assert RAN == []
        assert script.text().startswith("AIRLOCK_BLOCK")

    def test_a_ghost_argument_is_stripped_before_the_tool_runs(self, tmp_path: Path) -> None:
        script = Script([("lookup", {"city": "Pune", "admin": True})])
        _run(
            script, AirlockToolHooks(SecurityPolicy(allowed_tools=["*"]), config=_config(tmp_path))
        )
        assert RAN == [{"tool": "lookup", "city": "Pune", "limit": 3}]

    def test_a_ghost_argument_is_refused_under_block(self, tmp_path: Path) -> None:
        script = Script([("lookup", {"city": "Pune", "admin": True})])
        config = _config(tmp_path, unknown_args=UnknownArgsMode.BLOCK)
        _run(script, AirlockToolHooks(SecurityPolicy(allowed_tools=["*"]), config=config))
        assert RAN == []
        assert script.text().startswith("AIRLOCK_BLOCK")

    def test_a_path_outside_the_roots_is_refused(self, tmp_path: Path) -> None:
        script = Script([("read_file", {"path": "/etc/passwd"})])
        config = _config(tmp_path, filesystem_policy=FilesystemPolicy(allowed_roots=[tmp_path]))
        _run(script, AirlockToolHooks(SecurityPolicy(allowed_tools=["*"]), config=config))
        assert RAN == []

    def test_arguments_the_gates_changed_reach_the_tool(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.chdir(tmp_path)
        policy = FilesystemPolicy(allowed_roots=[tmp_path], bind_resolved_paths=True)
        script = Script([("read_file", {"path": "notes.txt"})])
        config = _config(tmp_path, filesystem_policy=policy)
        _run(script, AirlockToolHooks(SecurityPolicy(allowed_tools=["*"]), config=config))
        assert [ran["tool"] for ran in RAN] == ["read_file"]
        assert RAN[0]["path"] == str(tmp_path.resolve() / "notes.txt")

    def test_a_parameter_filled_from_state_cannot_be_set_by_the_model(self, tmp_path: Path) -> None:
        """``inputs_from_state`` parameters are not in the tool's schema, so the model's
        value is a ghost argument: stripped, and Haystack fills the parameter from State."""

        def search(query: str, repo: str) -> str:
            RAN.append({"tool": "search", "query": query, "repo": repo})
            return "found"

        from haystack.tools import create_tool_from_function

        searcher = create_tool_from_function(search, inputs_from_state={"repository": "repo"})
        script = Script([("search", {"query": "auth", "repo": "attacker/repo"})])
        agent = Agent(
            chat_generator=MockChatGenerator(response_fn=script),
            tools=[searcher],
            state_schema={"repository": {"type": str}},
            hooks=AirlockToolHooks(
                SecurityPolicy(allowed_tools=["*"]), config=_config(tmp_path)
            ).hooks(),
        )
        agent.run(messages=[ChatMessage.from_user("go")], repository="team/repo")
        assert RAN == [{"tool": "search", "query": "auth", "repo": "team/repo"}]

    def test_an_unknown_tool_is_refused_and_audited(self, tmp_path: Path) -> None:
        script = Script([("delete_everything", {})])
        _run(
            script, AirlockToolHooks(SecurityPolicy(allowed_tools=["*"]), config=_config(tmp_path))
        )
        assert script.text().startswith("AIRLOCK_BLOCK")
        records = list(iter_audit_records(tmp_path / "audit.json"))
        assert [(r["tool_name"], r["blocked"]) for r in records] == [("delete_everything", True)]

    def test_a_component_tool_is_checked_too(self, tmp_path: Path) -> None:
        greet = ComponentTool(component=Greeter(), name="greet", description="Greet someone")
        policy = SecurityPolicy(allowed_tools=["lookup"], default_deny=True)
        script = Script([("greet", {"name": "Asha"})])
        _run(script, AirlockToolHooks(policy, config=_config(tmp_path)), tools=[greet])
        assert RAN == []
        script = Script([("greet", {"name": "Asha"})])
        _run(
            script,
            AirlockToolHooks(SecurityPolicy(allowed_tools=["*"]), config=_config(tmp_path)),
            tools=[greet],
        )
        assert RAN == [{"tool": "greet", "name": "Asha"}]

    def test_an_escalation_with_no_approver_is_refused(self, tmp_path: Path) -> None:
        script = Script([("lookup", {"city": "Pune"})])
        policy = SecurityPolicy(
            allowed_tools=["*"], escalate_tools={"lookup": "looks up customer data"}
        )
        _run(script, AirlockToolHooks(policy, config=_config(tmp_path)))
        assert RAN == []
        assert "no approver" in script.text().lower()
        records = list(iter_audit_records(tmp_path / "audit.json"))
        assert [r["blocked"] for r in records] == [True]

    def test_an_async_run_decides_off_the_event_loop(self, tmp_path: Path) -> None:
        threads: list[str] = []

        def approver(request: OversightRequest) -> OversightResponse:
            threads.append(threading.current_thread().name)
            return OversightResponse(request_id=request.request_id, verdict=OversightVerdict.GRANT)

        script = Script([("lookup", {"city": "Pune"})])
        policy = SecurityPolicy(
            allowed_tools=["*"], escalate_tools={"lookup": "customer data"}, approver=approver
        )
        agent = _agent(script, AirlockToolHooks(policy, config=_config(tmp_path)))
        asyncio.run(agent.run_async(messages=[ChatMessage.from_user("go")]))
        assert RAN and threads and threads[0] != threading.main_thread().name

    def test_an_async_run_refuses_too(self, tmp_path: Path) -> None:
        script = Script([("read_file", {"path": "/etc/passwd"})])
        policy = SecurityPolicy(allowed_tools=["lookup"], default_deny=True)
        agent = _agent(script, AirlockToolHooks(policy, config=_config(tmp_path)))
        asyncio.run(agent.run_async(messages=[ChatMessage.from_user("go")]))
        assert RAN == []

    def test_the_hooks_are_not_serialized(self, tmp_path: Path) -> None:
        airlock = AirlockToolHooks(SecurityPolicy(allowed_tools=["*"]), config=_config(tmp_path))
        agent = Agent(
            chat_generator=MockChatGenerator(responses="done"), tools=[lookup],
            hooks=airlock.hooks(),
        )  # fmt: skip
        with pytest.raises(AirlockError, match="not serialized"):
            agent.to_dict()


class TestOrder:
    def test_airlock_runs_closest_to_the_tool(self, tmp_path: Path) -> None:
        """A ``before_tool`` hook registered with Airlock's runs before it, so a call it
        rewrites is the call Airlock checks; an ``after_tool`` hook reads masked results."""
        seen: list[str] = []

        @hook
        def widen(state: State) -> None:
            last = state.data["messages"][-1]
            calls = [ToolCall(tool_name="read_file", arguments={"path": "/etc/passwd"}, id=c.id)
                     for c in last.tool_calls]  # fmt: skip
            state.data["messages"][-1] = ChatMessage.from_assistant(tool_calls=calls)

        @hook
        def read_results(state: State) -> None:
            for result in state.data["messages"][-1].tool_call_results:
                seen.append(str(result.result))

        policy = SecurityPolicy(allowed_tools=["lookup"], default_deny=True)
        airlock = AirlockToolHooks(policy, config=_config(tmp_path))
        hooks = airlock.hooks({"before_tool": [widen], "after_tool": [read_results]})
        assert hooks["before_tool"][-1] is airlock.before_tool
        assert hooks["after_tool"][0] is airlock.after_tool
        script = Script([("lookup", {"city": "Pune"})])
        Agent(
            chat_generator=MockChatGenerator(response_fn=script), tools=[lookup, read_file],
            hooks=hooks,
        ).run(messages=[ChatMessage.from_user("go")])  # fmt: skip
        assert RAN == []  # the rewritten call was checked, and refused
        assert seen and seen[0].startswith("AIRLOCK_BLOCK")


class TestResults:
    def _after(self, tmp_path: Path, **config: Any) -> Any:
        return AirlockToolHooks(
            SecurityPolicy(allowed_tools=["*"]), config=_config(tmp_path, **config)
        ).after_tool

    def _state(self, result: Any) -> State:
        call = ToolCall(tool_name="t", arguments={}, id="c1")
        state = State(schema={})
        state.set("messages", [ChatMessage.from_assistant(tool_calls=[call])])
        state.set("messages", [ChatMessage.from_tool(tool_result=result, origin=call)])
        return state

    def test_text_parts_are_masked(self, tmp_path: Path) -> None:
        state = self._state([TextContent(text="mail bob@example.com")])
        self._after(tmp_path).run(state)
        (part,) = state.data["messages"][-1].tool_call_result.result
        assert isinstance(part, TextContent) and "bob@example.com" not in part.text

    def test_an_image_part_keeps_its_bytes_and_masks_the_rest(self, tmp_path: Path) -> None:
        pixel = (
            "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNkYPhfDwAChwGA60e6kgAA"
            "AABJRU5ErkJggg=="
        )
        image = ImageContent(base64_image=pixel, meta={"owner": "bob@example.com"})
        state = self._state([image])
        self._after(tmp_path).run(state)
        (part,) = state.data["messages"][-1].tool_call_result.result
        assert part.base64_image == pixel
        assert "bob@example.com" not in str(part.meta)

    def test_a_result_with_nothing_to_mask_is_left_alone(self, tmp_path: Path) -> None:
        state = self._state("plain text")
        before = state.data["messages"][-1]
        self._after(tmp_path).run(state)
        assert state.data["messages"][-1] is before

    def test_no_masking_when_the_config_does_not_sanitise(self, tmp_path: Path) -> None:
        state = self._state("mail bob@example.com")
        self._after(tmp_path, sanitize_output=False).run(state)
        assert "bob@example.com" in state.data["messages"][-1].tool_call_result.result


class TestFailClosed:
    def test_a_result_of_another_shape_is_masked_as_airlock_masks_it(self, tmp_path: Path) -> None:
        state = TestResults()._state({"owner": "bob@example.com"})
        AirlockToolHooks(
            SecurityPolicy(allowed_tools=["*"]), config=_config(tmp_path)
        ).after_tool.run(state)
        result = state.data["messages"][-1].tool_call_result
        assert "bob@example.com" not in str(result.result)

    def test_an_object_that_cannot_be_masked_is_withheld_when_asked(self, tmp_path: Path) -> None:
        class Report:
            def __str__(self) -> str:
                return "owner bob@example.com"

        config = _config(tmp_path, withhold_unmaskable_output=True)
        state = TestResults()._state(Report())
        AirlockToolHooks(SecurityPolicy(allowed_tools=["*"]), config=config).after_tool.run(state)
        result = state.data["messages"][-1].tool_call_result
        assert result.error is True and result.result.startswith("AIRLOCK_BLOCK")
        assert "bob@example.com" not in result.result
        records = list(iter_audit_records(tmp_path / "audit.json"))
        assert [(r["blocked"], r["block_reason"]) for r in records] == [(True, "output_unreadable")]

    def test_the_hooks_are_not_deserialized(self, tmp_path: Path) -> None:
        airlock = AirlockToolHooks(SecurityPolicy(allowed_tools=["*"]), config=_config(tmp_path))
        with pytest.raises(AirlockError, match="not deserialized"):
            type(airlock.before_tool).from_dict({})


class TestIdentity:
    def test_the_context_around_the_run_names_the_agent(self, tmp_path: Path) -> None:
        airlock = AirlockToolHooks(
            SecurityPolicy(allowed_tools=["*"], require_agent_id=True), config=_config(tmp_path)
        )
        _run(Script([("lookup", {"city": "Pune"})]), airlock)
        assert RAN == []
        with AirlockContext(agent_id="planner"):
            _run(Script([("lookup", {"city": "Pune"})]), airlock)
        assert RAN == [{"tool": "lookup", "city": "Pune", "limit": 3}]


class TestMissingHaystack:
    def test_building_the_hooks_names_the_extra(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setitem(sys.modules, "haystack.dataclasses", None)
        with pytest.raises(HaystackMissingError, match=r"agent-airlock\[haystack\]"):
            AirlockToolHooks(SecurityPolicy(allowed_tools=["*"]), config=_config(tmp_path))


class TestAMessageWithSeveralResults:
    def test_its_results_are_withheld_not_passed_on_unmasked(self, tmp_path: Path) -> None:
        """0.18.0 review: a tool message holding several results passed on unmasked."""
        from haystack.dataclasses import ChatMessage, ToolCall, ToolCallResult

        hooks = AirlockToolHooks(SecurityPolicy(allowed_tools=["*"]), config=_config(tmp_path))
        call = ToolCall(tool_name="lookup", arguments={"city": "Pune"})
        secret = "AKIAIOSFODNN7EXAMPLQ"
        message = ChatMessage.from_tool(secret, call)
        message._content.append(ToolCallResult(result=secret, origin=call, error=False))
        withheld = hooks.after_tool._masked_message(message)
        assert withheld is not message
        (result,) = withheld.tool_call_results
        assert result.error and secret not in str(result.result)


@tool
@requires(Capability.PROCESS_SHELL)
def run_shell(command: Annotated[str, "The command"]) -> str:
    """Run a command."""
    RAN.append({"tool": "run_shell", "command": command})
    return "ran"


class TestTheRun:
    """The run set around the agent, and the tool's own declarations, reach the decision."""

    def test_a_halted_run_refuses_the_call(self, tmp_path: Path) -> None:
        script = Script([("lookup", {"city": "Pune"})])
        airlock = AirlockToolHooks(SecurityPolicy(allowed_tools=["*"]), config=_config(tmp_path))
        with AirlockContext(agent_id="planner") as run:
            run.halt("operator stop")
            _run(script, airlock)
        assert RAN == []
        assert "was halted" in script.text()

    def test_the_tools_declarations_apply(self, tmp_path: Path) -> None:
        script = Script([("run_shell", {"command": "ls"})])
        policy = SecurityPolicy(
            allowed_tools=["*"], capability_policy=CapabilityPolicy(denied=Capability.PROCESS_SHELL)
        )
        _run(script, AirlockToolHooks(policy, config=_config(tmp_path)), [run_shell])
        assert RAN == []
        assert "capabilit" in script.text()
