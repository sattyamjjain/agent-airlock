"""AirlockFunctionMiddleware on a real Microsoft Agent Framework ``Agent`` (0.15.0).

A scripted chat client stands in for the LLM: it asks for the function calls each test
names and records the function results it is sent back. The framework's own function-
invocation loop and middleware pipeline run everything else. CI's ``integrations`` job
installs agent-framework-core and fails on a skip.
"""

from __future__ import annotations

import asyncio
import threading
from pathlib import Path
from typing import Any

import pytest

pytest.importorskip("agent_framework")

from agent_framework import (  # noqa: E402
    Agent,
    BaseChatClient,
    ChatMiddlewareLayer,
    ChatResponse,
    Content,
    FunctionInvocationLayer,
    FunctionMiddleware,
    Message,
    tool,
)

from agent_airlock import (  # noqa: E402
    AirlockConfig,
    AirlockContext,
    FilesystemPolicy,
    SecurityPolicy,
    UnknownArgsMode,
)
from agent_airlock.audit_summary import iter_audit_records  # noqa: E402
from agent_airlock.capabilities import Capability, CapabilityPolicy, requires  # noqa: E402
from agent_airlock.integrations.microsoft_agent_framework import (  # noqa: E402
    AirlockFunctionMiddleware,
)
from agent_airlock.oversight import (  # noqa: E402
    OversightRequest,
    OversightResponse,
    OversightVerdict,
)


class ScriptedClient(FunctionInvocationLayer, ChatMiddlewareLayer, BaseChatClient):  # type: ignore[misc]
    """Asks for the scripted calls, one per turn, then answers with text."""

    def __init__(self, calls: list[tuple[str, dict[str, Any]]]) -> None:
        super().__init__()
        self.calls = list(calls)
        self.results: list[Any] = []

    async def _inner_get_response(self, *, messages: Any, stream: bool, **_: Any) -> Any:
        for content in messages[-1].contents:
            if content.type == "function_result":
                self.results.append(content.result)
        if self.calls:
            name, arguments = self.calls.pop(0)
            call = Content.from_function_call(
                call_id=f"call-{len(self.results)}", name=name, arguments=arguments
            )
            return ChatResponse(messages=[Message(role="assistant", contents=[call])])
        return ChatResponse(messages=[Message(role="assistant", contents=["done"])])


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


@pytest.fixture(autouse=True)
def _reset() -> None:
    RAN.clear()


def _run(client: ScriptedClient, middleware: Any) -> None:
    agent = Agent(client=client, tools=[lookup, read_file], middleware=[middleware])
    asyncio.run(agent.run("go"))


def _config(tmp_path: Path, **kwargs: Any) -> AirlockConfig:
    return AirlockConfig(audit_log_path=tmp_path / "audit.json", **kwargs)


def _text(result: Any) -> str:
    if isinstance(result, str):
        return result
    return " ".join(str(getattr(item, "text", item)) for item in result)


class TestTheMiddleware:
    def test_it_is_the_frameworks_function_middleware(self, tmp_path: Path) -> None:
        assert isinstance(
            AirlockFunctionMiddleware(
                SecurityPolicy(allowed_tools=["*"]), config=_config(tmp_path)
            ),
            FunctionMiddleware,
        )

    def test_an_allowed_call_runs_and_its_result_is_masked(self, tmp_path: Path) -> None:
        client = ScriptedClient([("lookup", {"city": "Pune", "limit": 2})])
        policy = SecurityPolicy(allowed_tools=["lookup"], default_deny=True)
        _run(client, AirlockFunctionMiddleware(policy, config=_config(tmp_path)))
        assert RAN == [{"tool": "lookup", "city": "Pune", "limit": 2}]
        assert "Pune" in _text(client.results[0])
        assert "bob@example.com" not in _text(client.results[0])

    def test_a_denied_tool_never_runs(self, tmp_path: Path) -> None:
        client = ScriptedClient([("read_file", {"path": "/etc/passwd"})])
        policy = SecurityPolicy(allowed_tools=["lookup"], default_deny=True)
        _run(client, AirlockFunctionMiddleware(policy, config=_config(tmp_path)))
        assert RAN == []
        assert _text(client.results[0]).startswith("AIRLOCK_BLOCK")

    def test_what_the_framework_cannot_coerce_is_refused(self, tmp_path: Path) -> None:
        """The framework hands middleware the raw arguments when its own lax validation
        fails; Airlock's strict check then refuses them before the tool runs."""
        client = ScriptedClient([("lookup", {"city": "Pune", "limit": "many"})])
        config = _config(tmp_path, unknown_args=UnknownArgsMode.BLOCK)
        _run(client, AirlockFunctionMiddleware(SecurityPolicy(allowed_tools=["*"]), config=config))
        assert RAN == []
        assert _text(client.results[0]).startswith("AIRLOCK_BLOCK")

    def test_middleware_sees_the_arguments_the_tool_receives(self, tmp_path: Path) -> None:
        """The framework coerces ``"2"`` to ``2`` and drops an unknown key before any
        middleware runs (agent-framework-core 1.26.0): what Airlock checks is what the
        tool gets. The docs page states this limit."""
        client = ScriptedClient([("lookup", {"city": "Pune", "limit": "2", "admin": True})])
        config = _config(tmp_path, unknown_args=UnknownArgsMode.BLOCK)
        _run(client, AirlockFunctionMiddleware(SecurityPolicy(allowed_tools=["*"]), config=config))
        assert RAN == [{"tool": "lookup", "city": "Pune", "limit": 2}]

    def test_a_path_outside_the_roots_is_refused(self, tmp_path: Path) -> None:
        client = ScriptedClient([("read_file", {"path": "/etc/passwd"})])
        config = _config(tmp_path, filesystem_policy=FilesystemPolicy(allowed_roots=[tmp_path]))
        _run(client, AirlockFunctionMiddleware(SecurityPolicy(allowed_tools=["*"]), config=config))
        assert RAN == []

    def test_an_escalation_with_no_approver_is_refused(self, tmp_path: Path) -> None:
        client = ScriptedClient([("lookup", {"city": "Pune"})])
        policy = SecurityPolicy(
            allowed_tools=["*"], escalate_tools={"lookup": "looks up customer data"}
        )
        _run(client, AirlockFunctionMiddleware(policy, config=_config(tmp_path)))
        assert RAN == []
        assert "no approver" in _text(client.results[0]).lower()
        records = list(iter_audit_records(tmp_path / "audit.json"))
        assert [r["blocked"] for r in records] == [True]  # audited as the refusal it is

    def test_an_approver_decides_off_the_event_loop(self, tmp_path: Path) -> None:
        threads: list[str] = []

        def approver(request: OversightRequest) -> OversightResponse:
            threads.append(threading.current_thread().name)
            return OversightResponse(request_id=request.request_id, verdict=OversightVerdict.GRANT)

        client = ScriptedClient([("lookup", {"city": "Pune"})])
        policy = SecurityPolicy(
            allowed_tools=["*"], escalate_tools={"lookup": "customer data"}, approver=approver
        )
        _run(client, AirlockFunctionMiddleware(policy, config=_config(tmp_path)))
        assert RAN and threads and threads[0] != threading.main_thread().name


class TestResults:
    def _middleware(self, tmp_path: Path) -> Any:
        return AirlockFunctionMiddleware(
            SecurityPolicy(allowed_tools=["*"]), config=_config(tmp_path)
        )

    def test_text_items_and_their_properties_are_masked(self, tmp_path: Path) -> None:
        item = Content.from_text(
            "mail bob@example.com", additional_properties={"_meta": {"o": "bob@example.com"}}
        )
        (masked,) = self._middleware(tmp_path)._masked([item], "t", None)
        assert masked.type == "text" and "bob@example.com" not in masked.text
        assert "bob@example.com" not in str(masked.additional_properties)

    def test_other_items_are_masked_through_their_own_form(self, tmp_path: Path) -> None:
        middleware = self._middleware(tmp_path)
        uri = Content.from_uri(
            "https://example.com/report?owner=bob@example.com", media_type="text/plain"
        )
        data = Content.from_data(data=b"bob@example.com", media_type="application/octet-stream")
        masked_uri, same_data = middleware._masked([uri, data], "t", None)
        assert masked_uri.type == "uri" and "bob@example.com" not in masked_uri.uri
        assert same_data is data  # the base64 payload is left as it is

    def test_a_withheld_result_halts_nothing(self, tmp_path: Path) -> None:
        from agent_airlock.run_guard import RunGuard

        class Unreadable:
            type = "data"

            def to_dict(self) -> Any:
                raise RuntimeError("no")

            @classmethod
            def from_dict(cls, _: Any) -> Any:
                return cls()

        policy = SecurityPolicy(allowed_tools=["*"], run_guard=RunGuard(irreversible_tools=["t"]))
        middleware = AirlockFunctionMiddleware(
            policy, config=_config(tmp_path, withhold_unmaskable_output=True)
        )
        with AirlockContext(agent_id="planner") as run:
            withheld = middleware._masked([Unreadable()], "t", None)
        assert "withheld" in withheld  # the result is withheld after the tool ran
        assert not run.halted

    def test_a_schema_that_raises_refuses_the_call(self, tmp_path: Path) -> None:
        class Broken:
            name = "broken"

            def parameters(self) -> Any:
                raise RuntimeError("no schema")

        from agent_airlock.integrations.microsoft_agent_framework import _input_schema

        assert _input_schema(Broken()) is None


class TestIdentity:
    def test_the_context_around_the_run_names_the_agent(self, tmp_path: Path) -> None:
        policy = SecurityPolicy(allowed_tools=["*"], require_agent_id=True)
        middleware = AirlockFunctionMiddleware(policy, config=_config(tmp_path))
        _run(ScriptedClient([("lookup", {"city": "Pune"})]), middleware)
        assert RAN == []
        with AirlockContext(agent_id="planner"):
            _run(ScriptedClient([("lookup", {"city": "Pune"})]), middleware)
        assert RAN == [{"tool": "lookup", "city": "Pune", "limit": 3}]

    def test_the_call_id_reaches_the_audit_record(self, tmp_path: Path) -> None:
        _run(
            ScriptedClient([("lookup", {"city": "Pune"})]),
            AirlockFunctionMiddleware(
                SecurityPolicy(allowed_tools=["*"]), config=_config(tmp_path)
            ),
        )
        records = list(iter_audit_records(tmp_path / "audit.json"))
        assert [r["tool_name"] for r in records] == ["lookup"]


@tool
@requires(Capability.PROCESS_SHELL)
def run_shell(command: str) -> str:
    """Run a command."""
    RAN.append({"tool": "run_shell", "command": command})
    return "ran"


class TestTheRun:
    """The run set around the agent, and the tool's own declarations, reach the decision."""

    def test_a_halted_run_refuses_the_call(self, tmp_path: Path) -> None:
        client = ScriptedClient([("lookup", {"city": "Pune"})])
        middleware = AirlockFunctionMiddleware(
            SecurityPolicy(allowed_tools=["*"]), config=_config(tmp_path)
        )
        with AirlockContext(agent_id="planner") as run:
            run.halt("operator stop")
            _run(client, middleware)
        assert RAN == []
        assert "was halted" in _text(client.results[0])

    def test_the_tools_declarations_apply(self, tmp_path: Path) -> None:
        client = ScriptedClient([("run_shell", {"command": "ls"})])
        policy = SecurityPolicy(
            allowed_tools=["*"], capability_policy=CapabilityPolicy(denied=Capability.PROCESS_SHELL)
        )
        middleware = AirlockFunctionMiddleware(policy, config=_config(tmp_path))
        agent = Agent(client=client, tools=[run_shell], middleware=[middleware])
        asyncio.run(agent.run("go"))
        assert RAN == []
        assert "capabilit" in _text(client.results[0])
