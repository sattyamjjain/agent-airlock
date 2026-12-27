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

from pydantic import BaseModel, Field, HttpUrl  # noqa: E402
from pydantic_ai import Agent  # noqa: E402
from pydantic_ai.messages import ModelResponse, TextPart, ToolCallPart  # noqa: E402
from pydantic_ai.models.function import FunctionModel  # noqa: E402
from pydantic_ai.models.test import TestModel  # noqa: E402

from agent_airlock import SecurityPolicy  # noqa: E402
from agent_airlock.approvals import InMemoryApprovalLedger  # noqa: E402
from agent_airlock.capabilities import Capability, CapabilityPolicy, requires  # noqa: E402
from agent_airlock.core import OutputWithheldError  # noqa: E402
from agent_airlock.integrations.pydantic_ai import PydanticAIAdapter  # noqa: E402
from agent_airlock.oversight import (  # noqa: E402
    OversightRequest,
    OversightResponse,
    OversightVerdict,
)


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


class TestDeclarations:
    def test_a_capability_the_policy_denies_is_refused(self) -> None:
        """A declaration on the tool's function reaches ``@Airlock`` through the proxy."""
        ran: list[str] = []
        agent = Agent(TestModel(call_tools="all"))

        @agent.tool_plain
        @requires(Capability.PROCESS_SHELL)
        def shell(command: str) -> str:
            ran.append(command)
            return "ran"

        policy = SecurityPolicy(
            allowed_tools=["*"], capability_policy=CapabilityPolicy(denied=Capability.PROCESS_SHELL)
        )
        _wrap(agent, policy)
        agent.run_sync("hi")
        assert ran == []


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


def _version() -> tuple[int, ...]:
    import pydantic_ai

    return tuple(int(part) for part in pydantic_ai.__version__.split(".")[:3] if part.isdigit())


_NEEDS_2_81 = pytest.mark.skipif(
    _version() < (2, 81, 0), reason="resumed-approval attribution and tool-less errors: 2.81.0"
)


@_NEEDS_2_81
class TestResumedApprovals281:
    """pydantic-ai 2.81.0 records who approved a resumed tool call on its ``execute_tool``
    span (``DeferredToolResults.answered_by`` becomes ``pydantic_ai.approval.answered_by``).
    Through an Airlock-wrapped agent the approval does not get past the policy: a denied
    tool is still refused on resume and never runs, an allowed approved tool runs once, and
    the approver attribute reaches the span unchanged."""

    @staticmethod
    def _deferred_then_resumed(
        policy: SecurityPolicy, *, capability: object = None
    ) -> tuple[list[str], object]:
        from pydantic_ai.tools import DeferredToolRequests, DeferredToolResults

        ran: list[str] = []
        agent = Agent(
            TestModel(call_tools=["deploy"]),
            output_type=[str, DeferredToolRequests],
            capabilities=[capability] if capability is not None else None,
        )

        @agent.tool_plain(requires_approval=True)
        def deploy(target: str) -> str:
            ran.append(target)
            return "deployed"

        _wrap(agent, policy)
        first = agent.run_sync("go")
        assert isinstance(first.output, DeferredToolRequests)
        assert ran == []  # deferred, not run
        call = first.output.approvals[0]
        second = agent.run_sync(
            message_history=first.all_messages(),
            deferred_tool_results=DeferredToolResults(
                approvals={call.tool_call_id: True}, answered_by={call.tool_call_id: "alice"}
            ),
        )
        return ran, second.output

    def test_a_policy_denied_tool_is_refused_on_resume(self) -> None:
        ran, output = self._deferred_then_resumed(
            SecurityPolicy(allowed_tools=["lookup"], default_deny=True)
        )
        assert ran == []
        assert "deployed" not in str(output)

    def test_an_allowed_approved_tool_runs_once(self) -> None:
        ran, _ = self._deferred_then_resumed(
            SecurityPolicy(allowed_tools=["deploy"], default_deny=True)
        )
        assert ran == ["a"]

    def test_the_approver_reaches_the_execute_tool_span(self) -> None:
        sdk = pytest.importorskip("opentelemetry.sdk.trace", reason="needs opentelemetry-sdk")
        from opentelemetry.sdk.trace.export import SimpleSpanProcessor
        from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter
        from pydantic_ai.capabilities.instrumentation import Instrumentation
        from pydantic_ai.models.instrumented import InstrumentationSettings

        exporter = InMemorySpanExporter()
        provider = sdk.TracerProvider()  # local: tests/CLAUDE.md, never the global provider
        provider.add_span_processor(SimpleSpanProcessor(exporter))
        ran, _ = self._deferred_then_resumed(
            SecurityPolicy(allowed_tools=["deploy"], default_deny=True),
            capability=Instrumentation(settings=InstrumentationSettings(tracer_provider=provider)),
        )
        assert ran == ["a"]
        spans = [s for s in exporter.get_finished_spans() if s.name == "execute_tool deploy"]
        assert len(spans) == 1
        assert spans[0].attributes is not None
        assert spans[0].attributes.get("pydantic_ai.approval.answered_by") == "alice"


@_NEEDS_2_81
class TestToolLessModel281:
    """pydantic-ai 2.81.0 errors before the request when an agent sends function tools to a
    model whose profile declares no tool support. The Airlock-wrapped agent raises the same
    error: Airlock neither swallows it nor turns it into an ``AIRLOCK_BLOCK``."""

    @staticmethod
    def _raised(*, wrapped: bool) -> BaseException:
        agent = Agent(TestModel(profile={"supports_tools": False}))

        @agent.tool_plain
        def lookup(city: str) -> str:
            return city

        if wrapped:
            _wrap(agent)
        with pytest.raises(Exception) as raised:  # noqa: B017 - the type is asserted below
            agent.run_sync("hi")
        return raised.value

    def test_the_wrapped_agent_raises_what_the_unwrapped_one_does(self) -> None:
        from pydantic_ai.exceptions import ModelFeatureUnsupportedError

        unwrapped = self._raised(wrapped=False)
        wrapped = self._raised(wrapped=True)
        assert isinstance(unwrapped, ModelFeatureUnsupportedError)
        assert type(wrapped) is type(unwrapped)
        assert str(wrapped) == str(unwrapped)
        assert "AIRLOCK" not in str(wrapped)


class TestApprovalsOfTypedArguments:
    def test_an_approval_of_one_url_does_not_admit_another(self) -> None:
        """pydantic-ai hands the tool a URL object built from the model's JSON (1.3.14)."""
        ran: list[str] = []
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

        def call(url: str) -> None:
            def model(messages: list, _info: object) -> ModelResponse:
                if len(messages) == 1:
                    return ModelResponse(parts=[ToolCallPart("fetch", {"url": url})])
                return ModelResponse(parts=[TextPart("done")])

            agent = Agent(FunctionModel(model))

            @agent.tool_plain
            def fetch(url: HttpUrl) -> str:
                ran.append(str(url))
                return "fetched"

            _wrap(agent, policy).run_sync("go")

        call("https://ok.example/")
        call("http://169.254.169.254/latest/")
        assert ran == []
        call("https://ok.example/")
        assert ran == ["https://ok.example/"]
