"""AirlockAdkPlugin and the ADK walker on a real google-adk ``Runner`` (0.20.0).

Until 0.20.0 the plugin was tested only against stand-ins of ``BasePlugin`` and the runner
(``tests/integrations/test_google_adk_plugin_0_10_29.py``). Here ADK runs everything: an
``App`` holding the plugin, ``Runner`` with ``InMemorySessionService``, ``LlmAgent`` and
its ``FunctionTool`` dispatch. The model is ADK's own ``MockModel``
(``google.adk.cli.agent_test_runner``, what ``adk`` agent tests run on), which replays a
script of model turns, so a run needs no API key and no network. CI's ``integrations`` job
installs ``[google-adk]`` and fails on a skip.

What ADK does before the call reaches Airlock (google-adk 2.16.1):

* ``FunctionTool`` drops argument keys the callable does not declare
  (``_prepare_invocation_args``), so a ghost argument never reaches the guarded tool: no
  refusal and no audit record, even under ``AIRLOCK_UNKNOWN_ARGS=block``.
  ``TestAGhostArgument`` pins that, and that the same guarded tool refuses the key when one
  does arrive.
* ADK's own argument validation (``FUNCTION_TOOL_ARG_VALIDATION``) is experimental and off
  by default, so a wrong-typed value reaches Airlock as the model sent it.
"""

from __future__ import annotations

import asyncio
import warnings
from typing import Any

import pytest

pytest.importorskip("google.adk")

from google.adk.agents import LlmAgent  # noqa: E402
from google.adk.apps import App  # noqa: E402
from google.adk.cli.agent_test_runner import MockModel  # noqa: E402
from google.adk.runners import Runner  # noqa: E402
from google.adk.sessions import InMemorySessionService  # noqa: E402
from google.genai import types  # noqa: E402
from pydantic import TypeAdapter  # noqa: E402
from pydantic.errors import PydanticSchemaGenerationError  # noqa: E402

import agent_airlock.core as core  # noqa: E402
from agent_airlock import Airlock, AirlockConfig, SecurityPolicy  # noqa: E402
from agent_airlock.amplification import AmplificationBudget  # noqa: E402
from agent_airlock.capabilities import Capability, CapabilityPolicy, requires  # noqa: E402
from agent_airlock.context import get_current_context  # noqa: E402
from agent_airlock.integrations.google_adk import GoogleADKAdapter  # noqa: E402
from agent_airlock.integrations.google_adk_plugin import (  # noqa: E402
    RUN_KEY_PREFIX,
    AirlockAdkPlugin,
)
from agent_airlock.oversight import (  # noqa: E402
    OversightRequest,
    OversightResponse,
    OversightVerdict,
)
from agent_airlock.unknown_args import UnknownArgsMode  # noqa: E402

_APP = "airlock_real_adk"
Call = tuple[str, dict[str, Any]]


def _script(turns: list[list[Call]]) -> MockModel:
    """Per invocation, one model turn of function calls, then ``done`` after the results."""
    contents: list[types.Content] = []
    for calls in turns:
        parts = [
            types.Part(function_call=types.FunctionCall(name=name, args=args))
            for name, args in calls
        ]
        contents.append(types.Content(role="model", parts=parts))
        contents.append(types.Content(role="model", parts=[types.Part(text="done")]))
    return MockModel.create(contents)


def _agent(policy: SecurityPolicy, turns: list[list[Call]], ran: list[Call]) -> LlmAgent:
    def search(query: str) -> str:
        """Search the index for ``query``."""
        context = get_current_context()
        ran.append((query, {"run": context.session_id if context else None}))
        return f"found {query}"

    agent = LlmAgent(name="assistant", model=_script(turns), tools=[search])
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", UserWarning)  # a version outside the tested list
        GoogleADKAdapter().wrap_agent(agent, policy=policy)
    return agent


async def _invoke(
    agent: LlmAgent, plugin: AirlockAdkPlugin | None, invocations: int
) -> list[tuple[str, list[dict[str, Any]]]]:
    """Run ``invocations`` user turns in one session: each one's id and tool responses."""
    app = App(name=_APP, root_agent=agent, plugins=[plugin] if plugin is not None else [])
    runner = Runner(app=app, session_service=InMemorySessionService())
    session = await runner.session_service.create_session(app_name=_APP, user_id="u")
    message = types.Content(role="user", parts=[types.Part(text="go")])
    runs: list[tuple[str, list[dict[str, Any]]]] = []
    try:
        for _ in range(invocations):
            invocation_id, responses = "", []
            async for event in runner.run_async(
                user_id="u", session_id=session.id, new_message=message
            ):
                invocation_id = event.invocation_id or invocation_id
                for part in (event.content.parts if event.content else None) or []:
                    if part.function_response is not None:
                        responses.append(dict(part.function_response.response or {}))
            runs.append((invocation_id, responses))
    finally:
        await runner.close()
    return runs


def _policy(**kwargs: Any) -> SecurityPolicy:
    return SecurityPolicy(allowed_tools=["search"], **kwargs)


class TestTheGuardedToolOnTheRealRunner:
    def test_a_valid_call_runs_inside_the_invocation_s_run(self) -> None:
        ran: list[Call] = []
        policy = _policy()
        agent = _agent(policy, [[("search", {"query": "a"})]], ran)
        [(invocation_id, responses)] = asyncio.run(_invoke(agent, AirlockAdkPlugin(policy), 1))
        assert responses == [{"result": "found a"}]
        assert ran == [("a", {"run": RUN_KEY_PREFIX + invocation_id})]

    def test_a_wrong_typed_argument_is_refused(self) -> None:
        ran: list[Call] = []
        policy = _policy()
        agent = _agent(policy, [[("search", {"query": 5})]], ran)
        [(_, [refused])] = asyncio.run(_invoke(agent, AirlockAdkPlugin(policy), 1))
        assert refused["success"] is False
        assert refused["block_reason"] == "validation_error"
        assert ran == []


@pytest.fixture
def block_ghosts(monkeypatch: pytest.MonkeyPatch) -> None:
    """``AIRLOCK_UNKNOWN_ARGS=block`` as set before the process imported Airlock.

    The walker builds ``Airlock(policy=...)`` with no config, so ``DEFAULT_CONFIG`` applies,
    and it reads the environment once, at import: setting the variable in a test is too late.
    """
    monkeypatch.setattr(core, "DEFAULT_CONFIG", AirlockConfig(unknown_args=UnknownArgsMode.BLOCK))


@pytest.mark.usefixtures("block_ghosts")
class TestAGhostArgument:
    def test_adk_drops_it_before_the_guarded_tool(self) -> None:
        # Under block, Airlock refuses a ghost argument it sees: this call ran, so it saw none.
        ran: list[Call] = []
        policy = _policy()
        agent = _agent(policy, [[("search", {"query": "b", "admin": True})]], ran)
        [(_, responses)] = asyncio.run(_invoke(agent, AirlockAdkPlugin(policy), 1))
        assert responses == [{"result": "found b"}]
        assert [query for query, _ in ran] == ["b"]

    def test_the_guarded_tool_refuses_one_that_arrives(self) -> None:
        ran: list[Call] = []
        agent = _agent(_policy(), [], ran)
        [guarded] = agent.tools
        assert callable(guarded)
        refused = guarded(query="b", admin=True)
        assert refused["block_reason"] == "ghost_arguments"
        assert ran == []


class TestEachInvocationIsItsOwnRun:
    @staticmethod
    def _budgeted() -> SecurityPolicy:
        return _policy(amplification_budget=AmplificationBudget(max_calls_per_run=1))

    def test_with_the_plugin_each_invocation_gets_the_budget(self) -> None:
        ran: list[Call] = []
        policy = self._budgeted()
        turns = [[("search", {"query": "a"})], [("search", {"query": "b"})]]
        plugin = AirlockAdkPlugin(policy)
        runs = asyncio.run(_invoke(_agent(policy, turns, ran), plugin, 2))
        assert [responses for _, responses in runs] == [
            [{"result": "found a"}],
            [{"result": "found b"}],
        ]
        assert [context["run"] for _, context in ran] == [
            RUN_KEY_PREFIX + invocation_id for invocation_id, _ in runs
        ]
        guard = policy._amplification_guard
        assert guard is not None and len(guard._ledgers) == 0  # each run's entries dropped
        assert len(plugin._runs) == 0

    def test_without_the_plugin_the_next_invocation_is_refused(self) -> None:
        ran: list[Call] = []
        policy = self._budgeted()
        turns = [[("search", {"query": "a"})], [("search", {"query": "b"})]]
        runs = asyncio.run(_invoke(_agent(policy, turns, ran), None, 2))
        assert runs[0][1] == [{"result": "found a"}]
        assert runs[1][1][0]["block_reason"] == "amplification_exceeded"
        assert [query for query, _ in ran] == ["a"]


class TestDeclarations:
    def test_a_declaration_on_a_tool_context_tool_is_read(self) -> None:
        """A tool taking ``tool_context`` runs through the adapter's relaxed shim; the
        function's ``@requires`` still reaches ``@Airlock``."""
        from google.adk.tools import FunctionTool
        from google.adk.tools.tool_context import ToolContext

        ran: list[str] = []

        @requires(Capability.PROCESS_SHELL)
        def shell(command: str, tool_context: ToolContext) -> str:
            ran.append(command)
            return "ran"

        tool = FunctionTool(shell)
        agent = LlmAgent(name="a", model=_script([]), tools=[tool])
        policy = SecurityPolicy(
            allowed_tools=["*"], capability_policy=CapabilityPolicy(denied=Capability.PROCESS_SHELL)
        )
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", UserWarning)
            GoogleADKAdapter().wrap_agent(agent, policy=policy)
        result = agent.tools[0].func(command="ls", tool_context=None)
        assert result["block_reason"] == "capability_denied" and ran == []


class TestTheToolContext:
    """``@Airlock`` on a tool that takes ``tool_context`` (1.3.14): ADK makes the context for
    each call, so an approval binds to the arguments beside it."""

    @staticmethod
    def _run(tool: Any, arguments: dict[str, Any]) -> list[OversightRequest]:
        asked: list[OversightRequest] = []

        def approver(request: OversightRequest) -> OversightResponse:
            asked.append(request)
            return OversightResponse(request.request_id, OversightVerdict.GRANT)

        policy = SecurityPolicy(
            allowed_tools=["*"], escalate_tools={"pay": "moves money"}, approver=approver
        )
        agent = LlmAgent(
            name="assistant",
            model=_script([[("pay", arguments)]]),
            tools=[Airlock(policy=policy)(tool)],
        )
        asyncio.run(_invoke(agent, None, 1))
        return asked

    @pytest.mark.parametrize("annotated", [True, False])
    def test_an_approver_is_asked_and_the_call_runs(self, annotated: bool) -> None:
        from google.adk.tools.tool_context import ToolContext

        got: list[Any] = []

        def pay(amount: int, tool_context: Any) -> str:
            """Pay."""
            got.append(tool_context)
            return "paid"

        if not annotated:
            del pay.__annotations__["tool_context"]
        # What the model writes under the name is replaced by ADK's own object.
        asked = self._run(pay, {"amount": 1, "tool_context": {"state": {}}})
        assert len(asked) == 1 and len(got) == 1 and isinstance(got[0], ToolContext)
        assert asked[0].args_digest is not None

    def test_json_never_becomes_one(self) -> None:
        from google.adk.tools.tool_context import ToolContext

        assert type(TypeAdapter(Any).validate_json('{"invocation_context": {}}')) is dict
        with pytest.raises(PydanticSchemaGenerationError):
            TypeAdapter(ToolContext)
