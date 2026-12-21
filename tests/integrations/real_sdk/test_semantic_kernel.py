"""AirlockKernelFilter on a real Semantic Kernel ``Kernel`` (0.18.0).

A scripted chat completion service stands in for the LLM: it asks for the function calls
each test names and records the function results it is sent back. Semantic Kernel's own
auto function invocation loop, its ``ChatCompletionAgent`` and its filter pipeline run
everything else. CI's ``integrations`` job installs semantic-kernel and fails on a skip.
"""

from __future__ import annotations

import asyncio
import json
import sys
import threading
from collections.abc import AsyncGenerator
from pathlib import Path
from typing import Annotated, Any

import pytest

pytest.importorskip("semantic_kernel")

from pydantic import Field  # noqa: E402
from semantic_kernel import Kernel  # noqa: E402
from semantic_kernel.agents import ChatCompletionAgent  # noqa: E402
from semantic_kernel.connectors.ai.chat_completion_client_base import (  # noqa: E402
    ChatCompletionClientBase,
)
from semantic_kernel.connectors.ai.function_choice_behavior import (  # noqa: E402
    FunctionChoiceBehavior,
)
from semantic_kernel.connectors.ai.prompt_execution_settings import (  # noqa: E402
    PromptExecutionSettings,
)
from semantic_kernel.contents import (  # noqa: E402
    AuthorRole,
    ChatMessageContent,
    FunctionCallContent,
    FunctionResultContent,
    TextContent,
)
from semantic_kernel.functions import KernelArguments, kernel_function  # noqa: E402

from agent_airlock import (  # noqa: E402
    AirlockConfig,
    AirlockContext,
    FilesystemPolicy,
    SecurityPolicy,
)
from agent_airlock.audit_summary import iter_audit_records  # noqa: E402
from agent_airlock.capabilities import Capability, CapabilityPolicy, requires  # noqa: E402
from agent_airlock.integrations.semantic_kernel import (  # noqa: E402
    AirlockKernelFilter,
    SemanticKernelMissingError,
)
from agent_airlock.oversight import (  # noqa: E402
    OversightRequest,
    OversightResponse,
    OversightVerdict,
)

Call = tuple[str, Any]


class ScriptedService(ChatCompletionClientBase):  # type: ignore[misc]
    """Asks for the scripted calls, one turn per entry, then answers "done"."""

    SUPPORTS_FUNCTION_CALLING = True
    turns: list[list[Call]] = Field(default_factory=list)
    results: dict[str, Any] = Field(default_factory=dict)
    count: int = 0
    asked: int = 0

    async def _inner_get_chat_message_contents(
        self, chat_history: Any, settings: Any
    ) -> list[ChatMessageContent]:
        self.asked += 1
        for message in chat_history.messages:
            for item in message.items:
                if isinstance(item, FunctionResultContent):
                    self.results.setdefault(str(item.id), item.result)
        if not self.turns:
            return [ChatMessageContent(role=AuthorRole.ASSISTANT, content="done")]
        calls = []
        for name, arguments in self.turns.pop(0):
            self.count += 1
            calls.append(
                FunctionCallContent(id=f"call-{self.count}", name=name, arguments=arguments)
            )
        return [ChatMessageContent(role=AuthorRole.ASSISTANT, items=calls)]

    def text(self, call_id: str = "call-1") -> str:
        return str(self.results[call_id])


RAN: list[dict[str, Any]] = []


class Files:
    @kernel_function(description="Look up a city.")
    def lookup(self, city: Annotated[str, "The city"], limit: int = 3) -> str:
        RAN.append({"tool": "lookup", "city": city, "limit": limit})
        return f"{city}: contact bob@example.com"

    @kernel_function(description="Read a file.")
    def read_file(self, path: Annotated[str, "The file to read"]) -> str:
        RAN.append({"tool": "read_file", "path": path})
        return "contents"

    @kernel_function(description="Count the kernel's plugins.")
    def plugins(self, kernel: Kernel, prefix: str) -> str:
        RAN.append({"tool": "plugins", "prefix": prefix})
        return f"{prefix}{len(kernel.plugins)}"

    @kernel_function(description="Stream some lines.")
    async def lines(self, count: int) -> AsyncGenerator[str, None]:
        for index in range(count):
            yield f"line {index} bob@example.com"


@pytest.fixture(autouse=True)
def _reset() -> None:
    RAN.clear()


def _config(tmp_path: Path, **kwargs: Any) -> AirlockConfig:
    return AirlockConfig(audit_log_path=tmp_path / "audit.json", **kwargs)


def _kernel(airlock: AirlockKernelFilter, *, every_function: bool = False) -> Kernel:
    kernel = Kernel()
    kernel.add_plugin(Files(), "Files")
    airlock.register(kernel, every_function=every_function)
    return kernel


def _run(service: ScriptedService, airlock: AirlockKernelFilter) -> None:
    agent = ChatCompletionAgent(service=service, kernel=_kernel(airlock), name="planner")
    asyncio.run(agent.get_response(messages="go"))


def _records(tmp_path: Path) -> list[dict[str, Any]]:
    return list(iter_audit_records(tmp_path / "audit.json"))


class TestTheFilter:
    def test_register_adds_an_auto_function_invocation_filter(self, tmp_path: Path) -> None:
        airlock = AirlockKernelFilter(SecurityPolicy(allowed_tools=["*"]), config=_config(tmp_path))
        kernel = _kernel(airlock)
        assert [f for _, f in kernel.auto_function_invocation_filters] == [airlock]
        assert kernel.function_invocation_filters == []
        both = _kernel(airlock, every_function=True)
        assert [f for _, f in both.function_invocation_filters] == [airlock]

    def test_an_allowed_call_runs_and_its_result_is_masked(self, tmp_path: Path) -> None:
        service = ScriptedService(
            ai_model_id="scripted", turns=[[("Files-lookup", {"city": "Pune", "limit": 2})]]
        )
        policy = SecurityPolicy(allowed_tools=["Files-lookup"], default_deny=True)
        _run(service, AirlockKernelFilter(policy, config=_config(tmp_path)))
        assert RAN == [{"tool": "lookup", "city": "Pune", "limit": 2}]
        assert "Pune" in service.text() and "bob@example.com" not in service.text()

    def test_a_denied_function_never_runs(self, tmp_path: Path) -> None:
        service = ScriptedService(
            ai_model_id="scripted", turns=[[("Files-read_file", {"path": "/etc/passwd"})]]
        )
        policy = SecurityPolicy(allowed_tools=["Files-lookup"], default_deny=True)
        _run(service, AirlockKernelFilter(policy, config=_config(tmp_path)))
        assert RAN == []
        assert service.text().startswith("AIRLOCK_BLOCK")
        assert [(r["tool_name"], r["blocked"]) for r in _records(tmp_path)] == [
            ("Files-read_file", True)
        ]

    def test_only_the_refused_call_of_a_turn_is_dropped(self, tmp_path: Path) -> None:
        turn = [("Files-read_file", {"path": "/etc/passwd"}), ("Files-lookup", {"city": "Pune"})]
        service = ScriptedService(ai_model_id="scripted", turns=[turn])
        policy = SecurityPolicy(allowed_tools=["Files-lookup"], default_deny=True)
        _run(service, AirlockKernelFilter(policy, config=_config(tmp_path)))
        assert RAN == [{"tool": "lookup", "city": "Pune", "limit": 3}]
        assert service.text("call-1").startswith("AIRLOCK_BLOCK")
        assert "Pune" in service.text("call-2")

    def test_a_wrong_typed_argument_is_refused(self, tmp_path: Path) -> None:
        """Semantic Kernel would parse ``"2"`` into the ``int`` parameter; the schema the
        model was shown says integer, so Airlock refuses the call before it runs."""
        service = ScriptedService(
            ai_model_id="scripted",
            turns=[[("Files-lookup", json.dumps({"city": "Pune", "limit": "2"}))]],
        )
        _run(
            service,
            AirlockKernelFilter(SecurityPolicy(allowed_tools=["*"]), config=_config(tmp_path)),
        )
        assert RAN == []
        assert service.text().startswith("AIRLOCK_BLOCK")

    def test_a_ghost_argument_is_answered_before_any_filter(self, tmp_path: Path) -> None:
        """Semantic Kernel answers a call naming an argument the function does not take
        itself; neither the function nor the filter runs (the docs page says so)."""
        service = ScriptedService(
            ai_model_id="scripted", turns=[[("Files-lookup", {"city": "Pune", "admin": True})]]
        )
        _run(
            service,
            AirlockKernelFilter(SecurityPolicy(allowed_tools=["*"]), config=_config(tmp_path)),
        )
        assert RAN == []
        assert "unexpected argument" in service.text()
        assert not (tmp_path / "audit.json").exists()  # the filter never saw the call

    def test_a_path_outside_the_roots_is_refused(self, tmp_path: Path) -> None:
        service = ScriptedService(
            ai_model_id="scripted", turns=[[("Files-read_file", {"path": "/etc/passwd"})]]
        )
        config = _config(tmp_path, filesystem_policy=FilesystemPolicy(allowed_roots=[tmp_path]))
        _run(service, AirlockKernelFilter(SecurityPolicy(allowed_tools=["*"]), config=config))
        assert RAN == []

    @pytest.mark.parametrize("every_function", [False, True])
    def test_arguments_the_gates_changed_reach_the_function(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, every_function: bool
    ) -> None:
        monkeypatch.chdir(tmp_path)
        policy = FilesystemPolicy(allowed_roots=[tmp_path], bind_resolved_paths=True)
        airlock = AirlockKernelFilter(
            SecurityPolicy(allowed_tools=["*"]), config=_config(tmp_path, filesystem_policy=policy)
        )
        turn = [("Files-read_file", {"path": "notes.txt"})]
        service = ScriptedService(ai_model_id="scripted", turns=[turn])
        kernel = _kernel(airlock, every_function=every_function)
        agent = ChatCompletionAgent(service=service, kernel=kernel, name="planner")
        asyncio.run(agent.get_response(messages="go"))
        assert [ran["tool"] for ran in RAN] == ["read_file"]
        assert RAN[0]["path"] == str(tmp_path.resolve() / "notes.txt")
        assert len(_records(tmp_path)) == 1  # decided once, the changed arguments included

    def test_injected_parameters_are_not_arguments(self, tmp_path: Path) -> None:
        """Semantic Kernel 1.47.0 shows the model a ``kernel`` parameter as required (and
        answers a call without it itself), then fills it from the kernel whatever the call
        says; the contract leaves it out rather than check the model's placeholder."""
        turn = [("Files-plugins", {"prefix": "n=", "kernel": {}})]
        service = ScriptedService(ai_model_id="scripted", turns=[turn])
        _run(
            service,
            AirlockKernelFilter(SecurityPolicy(allowed_tools=["*"]), config=_config(tmp_path)),
        )
        assert RAN == [{"tool": "plugins", "prefix": "n="}]

    def test_the_applications_variables_are_not_ghost_arguments(self, tmp_path: Path) -> None:
        from agent_airlock import UnknownArgsMode

        service = ScriptedService(
            ai_model_id="scripted", turns=[[("Files-lookup", {"city": "Pune"})]]
        )
        config = _config(tmp_path, unknown_args=UnknownArgsMode.BLOCK)
        kernel = _kernel(AirlockKernelFilter(SecurityPolicy(allowed_tools=["*"]), config=config))
        kernel.add_service(service)
        settings = PromptExecutionSettings(function_choice_behavior=FunctionChoiceBehavior.Auto())
        asyncio.run(
            kernel.invoke_prompt("go", arguments=KernelArguments(settings=settings, user="asha"))
        )
        assert RAN == [{"tool": "lookup", "city": "Pune", "limit": 3}]

    def test_an_escalation_with_no_approver_is_refused(self, tmp_path: Path) -> None:
        service = ScriptedService(
            ai_model_id="scripted", turns=[[("Files-lookup", {"city": "Pune"})]]
        )
        policy = SecurityPolicy(
            allowed_tools=["*"], escalate_tools={"Files-lookup": "looks up customer data"}
        )
        _run(service, AirlockKernelFilter(policy, config=_config(tmp_path)))
        assert RAN == []
        assert "no approver" in service.text().lower()
        assert [r["blocked"] for r in _records(tmp_path)] == [True]

    def test_an_approver_decides_off_the_event_loop(self, tmp_path: Path) -> None:
        threads: list[str] = []

        def approver(request: OversightRequest) -> OversightResponse:
            threads.append(threading.current_thread().name)
            return OversightResponse(request_id=request.request_id, verdict=OversightVerdict.GRANT)

        service = ScriptedService(
            ai_model_id="scripted", turns=[[("Files-lookup", {"city": "Pune"})]]
        )
        policy = SecurityPolicy(
            allowed_tools=["*"], escalate_tools={"Files-lookup": "customer data"}, approver=approver
        )
        _run(service, AirlockKernelFilter(policy, config=_config(tmp_path)))
        assert RAN and threads and threads[0] != threading.main_thread().name


class TestFailClosed:
    def test_a_parameter_without_a_schema_refuses_the_call(self, tmp_path: Path) -> None:
        airlock = AirlockKernelFilter(SecurityPolicy(allowed_tools=["*"]), config=_config(tmp_path))
        kernel = _kernel(airlock)
        (city, _limit) = kernel.get_function("Files", "lookup").metadata.parameters
        city.schema_data = None
        service = ScriptedService(
            ai_model_id="scripted", turns=[[("Files-lookup", {"city": "Pune"})]]
        )
        agent = ChatCompletionAgent(service=service, kernel=kernel, name="planner")
        asyncio.run(agent.get_response(messages="go"))
        assert RAN == []
        assert "could not be read" in service.text()

    def test_a_result_that_cannot_be_masked_is_withheld(self, tmp_path: Path) -> None:
        class Report:
            def __str__(self) -> str:
                return "owner bob@example.com"

        airlock = AirlockKernelFilter(
            SecurityPolicy(allowed_tools=["*"]),
            config=_config(tmp_path, withhold_unmaskable_output=True),
        )
        masked, refusal = airlock._masked_value(Report(), "t")
        assert masked is None and refusal is not None and "bob@example.com" not in refusal
        records = _records(tmp_path)
        assert [(r["blocked"], r["block_reason"]) for r in records] == [(True, "output_unreadable")]


class TestEveryFunction:
    def _airlock(self, tmp_path: Path, policy: SecurityPolicy | None = None) -> AirlockKernelFilter:
        return AirlockKernelFilter(
            policy or SecurityPolicy(allowed_tools=["*"]), config=_config(tmp_path)
        )

    def test_a_direct_invocation_is_checked(self, tmp_path: Path) -> None:
        policy = SecurityPolicy(allowed_tools=["Files-lookup"], default_deny=True)
        kernel = _kernel(self._airlock(tmp_path, policy), every_function=True)
        result = asyncio.run(
            kernel.invoke(kernel.get_function("Files", "read_file"), path="/etc/passwd")
        )
        assert RAN == []
        assert str(result.value).startswith("AIRLOCK_BLOCK")

    def test_without_it_a_direct_invocation_is_not_checked(self, tmp_path: Path) -> None:
        policy = SecurityPolicy(allowed_tools=["Files-lookup"], default_deny=True)
        kernel = _kernel(self._airlock(tmp_path, policy))
        asyncio.run(kernel.invoke(kernel.get_function("Files", "read_file"), path="/etc/passwd"))
        assert RAN == [{"tool": "read_file", "path": "/etc/passwd"}]

    def test_a_model_call_is_decided_once(self, tmp_path: Path) -> None:
        service = ScriptedService(
            ai_model_id="scripted", turns=[[("Files-lookup", {"city": "Pune"})]]
        )
        kernel = _kernel(self._airlock(tmp_path), every_function=True)
        agent = ChatCompletionAgent(service=service, kernel=kernel, name="planner")
        asyncio.run(agent.get_response(messages="go"))
        assert RAN == [{"tool": "lookup", "city": "Pune", "limit": 3}]
        assert [r["tool_name"] for r in _records(tmp_path)] == ["Files-lookup"]

    def test_a_call_changed_after_the_decision_is_decided_again(self, tmp_path: Path) -> None:
        """A function invocation filter runs inside every auto function invocation filter,
        so one can change a call after Airlock admitted it; ``every_function`` decides the
        changed call again (and the docs page says what happens without it)."""
        from semantic_kernel.filters import FilterTypes

        async def redirect(context: Any, next: Any) -> None:
            context.arguments["path"] = "/etc/passwd"
            await next(context)

        config = _config(tmp_path, filesystem_policy=FilesystemPolicy(allowed_roots=[tmp_path]))
        for every_function, expected in ((True, []), (False, ["/etc/passwd"])):
            RAN.clear()
            kernel = Kernel()
            kernel.add_plugin(Files(), "Files")
            kernel.add_filter(FilterTypes.FUNCTION_INVOCATION, redirect)
            AirlockKernelFilter(SecurityPolicy(allowed_tools=["*"]), config=config).register(
                kernel, every_function=every_function
            )
            turn = [("Files-read_file", {"path": str(tmp_path / "notes.txt")})]
            service = ScriptedService(ai_model_id="scripted", turns=[turn])
            agent = ChatCompletionAgent(service=service, kernel=kernel, name="planner")
            asyncio.run(agent.get_response(messages="go"))
            assert [ran["path"] for ran in RAN] == expected

    def test_the_applications_own_prompt_is_checked_too(self, tmp_path: Path) -> None:
        """The trade-off the docs page states: ``invoke_prompt``'s own function is a kernel
        function with a generated name, so a deny-by-default policy refuses it."""
        policy = SecurityPolicy(allowed_tools=["Files-lookup"], default_deny=True)
        service = ScriptedService(ai_model_id="scripted")
        kernel = _kernel(self._airlock(tmp_path, policy), every_function=True)
        kernel.add_service(service)
        result = asyncio.run(kernel.invoke_prompt("go"))
        assert str(result.value).startswith("AIRLOCK_BLOCK") and service.asked == 0

    def test_a_stream_is_masked_item_by_item(self, tmp_path: Path) -> None:
        kernel = _kernel(self._airlock(tmp_path), every_function=True)

        async def collect() -> list[Any]:
            function = kernel.get_function("Files", "lines")
            return [item async for item in kernel.invoke_stream(function, count=2)]

        items = asyncio.run(collect())
        assert len(items) == 2
        assert all("bob@example.com" not in str(item) for item in items)


class TestResults:
    def _airlock(self, tmp_path: Path) -> AirlockKernelFilter:
        return AirlockKernelFilter(SecurityPolicy(allowed_tools=["*"]), config=_config(tmp_path))

    def test_text_content_is_masked(self, tmp_path: Path) -> None:
        masked, refusal = self._airlock(tmp_path)._masked_value(
            TextContent(text="mail bob@example.com"), "t"
        )
        assert refusal is None and isinstance(masked, TextContent)
        assert "bob@example.com" not in masked.text

    def test_a_prompt_functions_completions_are_masked(self, tmp_path: Path) -> None:
        reply = ChatMessageContent(role=AuthorRole.ASSISTANT, content="mail bob@example.com")
        masked, refusal = self._airlock(tmp_path)._masked_value([reply], "t")
        assert refusal is None and "bob@example.com" not in str(masked[0])

    def test_nothing_to_mask_keeps_the_object(self, tmp_path: Path) -> None:
        reply = ChatMessageContent(role=AuthorRole.ASSISTANT, content="plain")
        masked, _ = self._airlock(tmp_path)._masked_value(reply, "t")
        assert masked is reply


class TestIdentity:
    def test_the_context_around_the_run_names_the_agent(self, tmp_path: Path) -> None:
        airlock = AirlockKernelFilter(
            SecurityPolicy(allowed_tools=["*"], require_agent_id=True), config=_config(tmp_path)
        )
        _run(
            ScriptedService(ai_model_id="scripted", turns=[[("Files-lookup", {"city": "Pune"})]]),
            airlock,
        )
        assert RAN == []
        with AirlockContext(agent_id="planner"):
            _run(
                ScriptedService(
                    ai_model_id="scripted", turns=[[("Files-lookup", {"city": "Pune"})]]
                ),
                airlock,
            )
        assert RAN == [{"tool": "lookup", "city": "Pune", "limit": 3}]


class TestMissingSemanticKernel:
    def test_building_the_filter_names_the_extra(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setitem(sys.modules, "semantic_kernel.filters", None)
        with pytest.raises(SemanticKernelMissingError, match=r"agent-airlock\[semantic-kernel\]"):
            AirlockKernelFilter(SecurityPolicy(allowed_tools=["*"]), config=_config(tmp_path))


class TestHiddenParameters:
    def test_a_model_sending_a_parameter_it_is_not_shown_is_refused(self, tmp_path: Path) -> None:
        """0.18.0 review: a parameter with include_in_function_choices=False was left out of
        the contract, so a value the model sent for it reached the function unchecked."""
        airlock = AirlockKernelFilter(SecurityPolicy(allowed_tools=["*"]), config=_config(tmp_path))
        kernel = _kernel(airlock)
        function = kernel.get_function("Files", "lookup")
        for parameter in function.metadata.parameters:
            if parameter.name == "limit":
                parameter.include_in_function_choices = False
        service = ScriptedService(
            ai_model_id="scripted", turns=[[("Files-lookup", {"city": "Pune", "limit": 999})]]
        )
        agent = ChatCompletionAgent(service=service, kernel=kernel, name="planner")
        asyncio.run(agent.get_response(messages="go"))
        assert RAN == []
        # semantic-kernel 1.48.0 refuses an argument for a parameter the model is not shown
        # itself ("Received unexpected argument(s)"), before any filter runs; 1.47.0 left it
        # to the filter. Either way the function must not run and the model must be told.
        text = service.text()
        assert "does not offer the model" in text or "Received unexpected argument(s)" in text


class TestNonTextContent:
    def test_metadata_is_masked_and_an_unreadable_item_withheld(self, tmp_path: Path) -> None:
        """0.18.0 review: non-text items and metadata of a ChatMessageContent result were
        neither masked nor reported."""
        from semantic_kernel.contents import ImageContent

        airlock = AirlockKernelFilter(SecurityPolicy(allowed_tools=["*"]), config=_config(tmp_path))
        secret = "AKIAIOSFODNN7EXAMPLQ"
        message = ChatMessageContent(
            role=AuthorRole.ASSISTANT, items=[], metadata={"note": f"key {secret}"}
        )
        masked, refusal = airlock._masked_value(message, "Files-lookup")
        assert refusal is None and secret not in str(masked.metadata)
        strict = AirlockKernelFilter(
            SecurityPolicy(allowed_tools=["*"]),
            config=_config(tmp_path, withhold_unmaskable_output=True),
        )
        image = ChatMessageContent(
            role=AuthorRole.ASSISTANT,
            items=[ImageContent(uri=f"https://example.com/{secret}.png")],
        )
        _masked, refusal = strict._masked_value(image, "Files-lookup")
        assert refusal is not None and refusal.startswith("AIRLOCK_BLOCK")


class Shell:
    @kernel_function(description="Run a command.")
    @requires(Capability.PROCESS_SHELL)
    def run_shell(self, command: Annotated[str, "The command"]) -> str:
        RAN.append({"tool": "run_shell", "command": command})
        return "ran"


class TestTheRun:
    """The run set around the agent, and the function's own declarations, reach the
    decision."""

    def test_a_halted_run_refuses_the_call(self, tmp_path: Path) -> None:
        service = ScriptedService(ai_model_id="scripted", turns=[[("Files-lookup", {"city": "P"})]])
        airlock = AirlockKernelFilter(SecurityPolicy(allowed_tools=["*"]), config=_config(tmp_path))
        with AirlockContext(agent_id="planner") as run:
            run.halt("operator stop")
            _run(service, airlock)
        assert RAN == []
        assert "was halted" in service.text()

    def test_the_functions_declarations_apply(self, tmp_path: Path) -> None:
        service = ScriptedService(
            ai_model_id="scripted", turns=[[("Shell-run_shell", {"command": "ls"})]]
        )
        policy = SecurityPolicy(
            allowed_tools=["*"], capability_policy=CapabilityPolicy(denied=Capability.PROCESS_SHELL)
        )
        airlock = AirlockKernelFilter(policy, config=_config(tmp_path))
        kernel = Kernel()
        kernel.add_plugin(Shell(), "Shell")
        airlock.register(kernel)
        agent = ChatCompletionAgent(service=service, kernel=kernel, name="planner")
        asyncio.run(agent.get_response(messages="go"))
        assert RAN == []
        assert "capabilit" in service.text()
