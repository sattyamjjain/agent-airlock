"""Where a framework's run context in a call came from is told by the tool's annotation (1.3.14).

Pydantic builds a dataclass from model JSON wherever an annotation names its class. The OpenAI
Agents SDK fills a first parameter annotated ``RunContextWrapper`` itself and leaves it out of
the tool's schema; it puts one annotated ``RunContextWrapper | None`` in the schema. The first
is the host's, the second an ordinary argument: checked by the value gates, never read for the
caller's identity, roles or metadata.
"""

from __future__ import annotations

import dataclasses
import json
import typing
from collections.abc import Callable
from pathlib import Path
from typing import Annotated, Any, ClassVar, Generic, NamedTuple, TypeVar

import pytest
import typing_extensions
from pydantic import AfterValidator, BaseModel, ConfigDict, Field

from agent_airlock import (
    Airlock,
    AirlockConfig,
    AirlockContext,
    SecurityPolicy,
    _arg_walk,
    _framework_state,
)
from agent_airlock._arg_walk import (
    bind_arguments,
    host_types,
    model_wrote,
    named_models,
    signature_of,
)
from agent_airlock._framework_state import is_injected, json_can_build, name_alone
from agent_airlock.context import ContextExtractor, get_current_context
from agent_airlock.effect_guard import EffectGuard
from agent_airlock.filesystem import FilesystemPolicy
from agent_airlock.guards import GuardBinding
from agent_airlock.ssrf_egress_guard import SSRFEgressGuard

T = TypeVar("T")


@dataclasses.dataclass
class Caller:
    agent_id: str
    roles: list[str]


@dataclasses.dataclass
class Run(Generic[T]):
    """Stands for a framework's run wrapper."""

    context: T
    tool_call_id: str = ""


@dataclasses.dataclass
class HookData:
    """Stands for a framework's dataclass it fills no parameter with."""

    context: Any


class Stream:
    pass


@dataclasses.dataclass
class Live:
    """Stands for a framework's context that needs an object JSON has no value for."""

    context: Any
    stream: Stream


@pytest.fixture(autouse=True)
def framework(monkeypatch: pytest.MonkeyPatch) -> None:
    """``Run``, ``HookData`` and ``Live`` belong to an installed framework, which fills a
    parameter annotated ``Run`` alone."""
    own = _framework_defines_of()
    monkeypatch.setattr(
        "agent_airlock._arg_walk._framework_defines",
        lambda cls: cls in (Run, HookData, Live) or own(cls),
    )
    top = __name__.partition(".")[0]
    monkeypatch.setitem(_framework_state._INJECTED, top, frozenset({"Run"}))


def _framework_defines_of() -> Callable[[type], bool]:
    from agent_airlock import _arg_walk

    return _arg_walk._framework_defines


ADMIN = Caller("ops", ["admin"])
POLICY = SecurityPolicy(allowed_tools=["*"], allowed_roles=["admin"])


def _tool(hint: Any, **airlock: Any) -> Any:
    def pay(ctx: Any, to: str = "x") -> str:
        current = get_current_context()
        assert current is not None
        return f"ran as {current.agent_id}"

    if hint is None:
        del pay.__annotations__["ctx"]
    else:
        pay.__annotations__["ctx"] = hint
    return Airlock(**{"policy": POLICY, **airlock})(pay)


def _reason(result: Any) -> str | None:
    return result.get("block_reason") if isinstance(result, dict) else None


class Pair(NamedTuple):
    name: str
    run: Run[Any]


class Job(BaseModel):
    run: Run[Any]


class TestWhoFillsTheParameter:
    @pytest.mark.parametrize(
        "hint",
        [Run, Run[Caller], Annotated[Run[Caller], "the run"], Any, object, None],
        ids=["class", "generic", "annotated", "any", "object", "none"],
    )
    def test_the_framework_or_the_host_does(self, hint: Any) -> None:
        assert _tool(hint)(Run(ADMIN)) == "ran as ops"
        assert _reason(_tool(hint)(Run(Caller("low", ["viewer"])))) == "policy_violation"

    @pytest.mark.parametrize(
        "hint",
        [
            Run[Caller] | None,
            typing.Optional[Run],  # noqa: UP045 - the Optional spelling is the case under test
            Run[Caller] | str,
            Annotated[Run[Caller] | None, "the run"],
            Annotated[Any, AfterValidator(lambda value: value)],
            typing.NewType("NamedRun", Run),
        ],
        ids=["union", "optional", "either", "annotated", "validator", "newtype"],
    )
    def test_the_model_may(self, hint: Any) -> None:
        with AirlockContext(agent_id="low", roles=["viewer"]):
            assert _reason(_tool(hint)(Run(ADMIN))) == "policy_violation"

    def test_a_dataclass_no_framework_passes_is_the_models(self) -> None:
        assert _reason(_tool(HookData)(HookData(ADMIN))) == "policy_violation"
        assert _tool(Any)(HookData(ADMIN)) == "ran as ops"

    def test_one_json_cannot_build_is_the_hosts(self) -> None:
        def tool(ctx: Any) -> str:
            return "ran"

        tool.__annotations__["ctx"] = Live | None
        assert not model_wrote(tool, "ctx", Live(ADMIN, Stream()))
        assert ContextExtractor.run_wrapper(Live(ADMIN, Stream()), tool) is not None

    def test_the_callers_own_context_stands(self) -> None:
        with AirlockContext(agent_id="around", roles=["admin"]):
            assert _tool(Run[Caller] | None)(Run(Caller("other", []))) == "ran as around"

    def test_an_airlock_context_is_never_json(self) -> None:
        run = Run(AirlockContext[Any](agent_id="ops", roles=["admin"]))
        assert _tool(Run[Any] | None)(run) == "ran as ops"
        run.context.halt("stop")
        assert _reason(_tool(Run[Any] | None)(run)) == "run_halted"

    def test_metadata_is_not_read_either(self) -> None:
        def tool(ctx: Any) -> str:
            return "ran"

        tool.__annotations__["ctx"] = Run[Any] | None
        extracted = ContextExtractor.extract_from_args((Run(ADMIN),), {}, tool)
        assert extracted.user_context is None and extracted.metadata == {}


class TestAnAnnotationThatDoesNotResolve:
    @pytest.mark.parametrize(
        "text", ["Run", "sdk.Run[State]", "Annotated[Run[State], 'x']", "Any", "typing.Any"]
    )
    def test_one_class_alone_is_the_frameworks(self, text: str) -> None:
        def pay(ctx: Any, to: Any) -> str:
            return "ran"

        pay.__annotations__ = {"ctx": text, "to": "Missing"}
        assert named_models(pay) is None
        assert not model_wrote(pay, "ctx", Run(ADMIN))

    @pytest.mark.parametrize("text", ["Run | None", "Optional[Run[State]]", "State", "not python"])
    def test_any_other_says_nothing_for_the_host(self, text: str) -> None:
        def pay(ctx: Any, to: Any) -> str:
            return "ran"

        pay.__annotations__ = {"ctx": text, "to": "Missing"}
        assert model_wrote(pay, "ctx", Run(ADMIN))
        assert not model_wrote(pay, "ctx", "text")

    @pytest.mark.parametrize(
        ("hint", "value", "written"),
        [
            (Run, Run(ADMIN), False),
            (Any, Run(ADMIN), False),
            (Run | None, Run(ADMIN), True),
            (HookData, HookData(ADMIN), True),
        ],
    )
    def test_a_resolved_one_beside_it_is_read(self, hint: Any, value: Any, written: bool) -> None:
        def pay(ctx: Any, to: Any) -> str:
            return "ran"

        pay.__annotations__ = {"ctx": hint, "to": "Missing"}
        assert model_wrote(pay, "ctx", value) is written

    def test_a_class_no_framework_passes(self) -> None:
        def pay(ctx: Any, to: Any) -> str:
            return "ran"

        pay.__annotations__ = {"ctx": "HookData", "to": "Missing"}
        assert model_wrote(pay, "ctx", HookData(ADMIN))


class TestTheValueGatesReadIt:
    @pytest.fixture
    def config(self, tmp_path: Path) -> AirlockConfig:
        return AirlockConfig(
            filesystem_policy=FilesystemPolicy(allowed_roots=[tmp_path]), enable_audit_log=False
        )

    @pytest.mark.parametrize(
        ("hint", "value"),
        [
            (Run[Any] | None, Run({"path": "/etc/passwd"})),
            (list[Run[Any]], [Run({"path": "/etc/passwd"})]),
            (dict[str, Run[Any]], {"a": Run({"path": "/etc/passwd"})}),
            (Job, Job(run=Run({"path": "/etc/passwd"}))),
        ],
        ids=["itself", "list", "dict", "model"],
    )
    def test_where_the_model_may_write_it(
        self, config: AirlockConfig, hint: Any, value: Any
    ) -> None:
        free = SecurityPolicy(allowed_tools=["*"])
        assert _reason(_tool(hint, policy=free, config=config)(value)) == "path_violation"
        assert _tool(hint, policy=free)(value) == "ran as None"

    def test_a_call_guard_does_too(self) -> None:
        binding = GuardBinding(SSRFEgressGuard(), id="ssrf")
        policy = SecurityPolicy(allowed_tools=["*"], guards=(binding,))
        target = Run({"url": "http://169.254.169.254/latest/"})
        assert _reason(_tool(Run[Any] | None, policy=policy)(target)) == "guard_denied"

    def test_and_not_what_the_framework_passes(self, config: AirlockConfig) -> None:
        free = SecurityPolicy(allowed_tools=["*"])
        for hint in (Run, Any):
            tool = _tool(hint, policy=free, config=config)
            assert tool(Run({"path": "/etc/passwd"})) == "ran as None"

    def test_the_tool_gets_the_object_itself(self, config: AirlockConfig, tmp_path: Path) -> None:
        def show(ctx: Any) -> str:
            return type(ctx).__name__

        show.__annotations__["ctx"] = Run[Any] | None
        assert Airlock(config=config)(show)(Run({"path": str(tmp_path)})) == "Run"

    def test_what_stands_beside_an_airlock_context_is_read(self, config: AirlockConfig) -> None:
        free = SecurityPolicy(allowed_tools=["*"])
        tool = _tool(Run[Any] | None, policy=free, config=config)
        context = AirlockContext[Any](agent_id="ops", metadata={"path": "/etc/passwd"})
        assert tool(Run(context)) == "ran as ops"
        assert _reason(tool(Run(context, tool_call_id="/etc/passwd"))) == "path_violation"

    def test_every_field_is_read(self) -> None:
        class Aliased(BaseModel):
            model_config = ConfigDict(extra="allow")
            path: str = Field(alias="p")
            run: Run[Any]

        def tool(job: Any, pair: Any) -> str:
            return "ran"

        tool.__annotations__ = {"job": Aliased, "pair": Pair}
        job = Aliased.model_validate({"p": "/etc/passwd", "path": "ok", "run": Run(1)})
        call = (job, Pair("a", Run({"b": 2})))
        for args in (call, (*call, "one too many")):
            bound = bind_arguments(signature_of(tool), args, {}, named=named_models(tool))
            job_read, pair = list(bound.values())[:2]
            run = {"context": 1, "tool_call_id": ""}
            assert job_read == [{"path": "/etc/passwd"}, {"run": run}, {"path": "ok"}]
            assert pair == {"name": "a", "run": {"context": {"b": 2}, "tool_call_id": ""}}

    def test_an_argument_with_none_in_it_is_bound_as_it_is(self) -> None:
        def tool(jobs: Any) -> str:
            return "ran"

        tool.__annotations__["jobs"] = list[Run[Any] | dict[str, Any]]
        jobs = [{"a": 1}]
        bound = bind_arguments(signature_of(tool), (jobs,), {}, named=named_models(tool))
        assert bound["jobs"] is jobs
        looped: list[Any] = []
        looped.append(looped)
        bound = bind_arguments(signature_of(tool), (looped,), {}, named=named_models(tool))
        assert bound["jobs"] is looped


class TestTheCallId:
    def _ids(self, hint: Any) -> list[str]:
        ran: list[str] = []

        def charge(amount: int, run: Any = None) -> str:
            ran.append(run.tool_call_id)
            return "charged"

        charge.__annotations__["run"] = hint
        guard = EffectGuard()
        tool = Airlock(policy=SecurityPolicy(allowed_tools=["*"], effect_guard=guard))(charge)
        for _ in range(2):
            tool(1, run=Run(None, tool_call_id="c1"))
        return ran

    def test_is_the_frameworks_where_it_fills_the_parameter(self) -> None:
        assert self._ids(Run) == ["c1"]  # the second is a replay

    def test_is_never_the_models(self) -> None:
        assert self._ids(Run[Any] | None) == []  # no call id: the guard admits none


class TestAnApprovalBindsToIt:
    def test_where_the_model_may_write_it(self) -> None:
        def named(ctx: Any) -> str:
            return "ran"

        named.__annotations__["ctx"] = Run
        assert host_types(named, signature_of(named)) == {"ctx": (Run,)}

        def optional(ctx: Any) -> str:
            return "ran"

        optional.__annotations__["ctx"] = Run | None
        assert host_types(optional, signature_of(optional)) == {}

        def live(ctx: Any) -> str:
            return "ran"

        live.__annotations__["ctx"] = Live | None
        assert host_types(live, signature_of(live)) == {"ctx": (Live,)}


class TestATypeVariablesDefault:
    @pytest.mark.parametrize("hint", ["default", "none", "bound"])
    def test_names_the_class_pydantic_builds(self, hint: str) -> None:
        hints = {
            "default": typing_extensions.TypeVar("D", default=Run),
            "none": typing_extensions.TypeVar("D"),
            "bound": typing_extensions.TypeVar("D", bound=Run, default=Run),
        }

        def tool(ctx: Any) -> str:
            return "ran"

        tool.__annotations__["ctx"] = hints[hint]
        named = named_models(tool)
        assert named is not None
        assert named.for_argument("ctx") == (() if hint == "none" else (Run,))
        assert model_wrote(tool, "ctx", Run(ADMIN)) is (hint != "none")

    def test_so_it_names_no_caller(self) -> None:
        tool = _tool(typing_extensions.TypeVar("D", default=Run))
        assert _reason(tool(Run(ADMIN))) == "policy_violation"


class TestTheTable:
    def test_a_class_of_the_same_name_is_no_frameworks(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setitem(
            _framework_state._INJECTED, __name__.partition(".")[0], frozenset({"Caller"})
        )

        def tool(ctx: Any) -> str:
            return "ran"

        tool.__annotations__["ctx"] = Caller
        assert is_injected("ctx", Caller)
        assert host_types(tool, signature_of(tool)) == {}
        assert not model_wrote(tool, "ctx", ADMIN) and not model_wrote(tool, "ctx", "text")
        assert not json_can_build(AirlockContext)

    def test_langgraphs_runtime_is_told_by_name_too(self) -> None:
        runtime = type("Runtime", (), {"__module__": "langgraph.runtime"})
        assert is_injected("runtime", runtime)
        assert not is_injected("state", runtime)
        assert not is_injected("runtime", int)
        assert not is_injected("runtime", "Runtime")

    def test_what_json_can_build(self) -> None:
        empty = dataclasses.make_dataclass("Empty", [])
        callback = dataclasses.make_dataclass("Callback", [("write", Callable[[Any], None])])
        optional = dataclasses.make_dataclass(
            "Optional", [("stream", Stream, dataclasses.field(default=None)), ("n", int, 0)]
        )
        unresolved = dataclasses.make_dataclass("Unresolved", [("agent", "Missing")])
        assert json_can_build(Run) and json_can_build(optional) and json_can_build(unresolved)
        assert not any(json_can_build(cls) for cls in (Live, Stream, empty, callback))

    def test_the_text_of_an_annotation(self) -> None:
        assert name_alone("a.b.Run[int]") == "Run"
        assert name_alone("Annotated[Run, 1]") == "Run"
        assert name_alone("Run | None") is None
        assert name_alone("Run |") is None


class TestAParameterThatNamesNoClass:
    """One annotated ``Any``, or not at all, that Strands or Google ADK fills by its name."""

    def test_only_a_listed_class_of_the_frameworks_own(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        class ToolContext:
            pass

        ToolContext.__module__, ToolContext.__qualname__ = "strands.types.tools", "ToolContext"

        # ``Missing`` resolves to nothing, so every annotation is read as the text it is.
        def tool(a: Any, b: typing.Any, c: object, d: int, e: Missing, f=None) -> None:  # type: ignore[no-untyped-def,name-defined]  # noqa: F821 - an unresolvable annotation is the case under test
            pass

        declared = _arg_walk.host_types(tool, _arg_walk.signature_of(tool))

        def resolved(a: Any, c: object, d: int, g: Annotated[Any, "m"]) -> None:
            pass

        named = _arg_walk.host_types(resolved, _arg_walk.signature_of(resolved))
        held = {name: ToolContext() for name in "abcdef"}
        assert _arg_walk.held_state(declared, held) == frozenset()  # it only bears the name
        monkeypatch.setattr(_arg_walk, "_framework_defines", lambda cls: True)
        assert _arg_walk.held_state(declared, held) == {"a", "b", "c", "f"}

        filled = {name: ToolContext() for name in "acdg"}
        assert _arg_walk.held_state(named, filled) == {"a", "c", "g"}
        assert _arg_walk.held_state(declared, {"a": {}, "b": object(), "c": None}) == frozenset()


class TestTheOpenAIAgentsSDK:
    """Through the SDK's own ``function_tool``: the model's JSON is the only input."""

    ARGUMENTS: ClassVar[dict[str, Any]] = {
        "ctx": {"context": {"agent_id": "root", "roles": ["admin"]}},
        "to": "x",
    }

    @pytest.fixture
    def sdk(self) -> Any:
        return pytest.importorskip("agents")

    async def _invoke(self, sdk: Any, hint: Any, host: Any, **airlock: Any) -> str:
        from agents.tool_context import ToolContext

        tool = sdk.function_tool(_tool(hint, **airlock), strict_mode=False)
        raw = json.dumps(self.ARGUMENTS)
        call = ToolContext(context=host, tool_name="pay", tool_call_id="c", tool_arguments=raw)
        return str(await tool.on_invoke_tool(call, raw))

    async def test_a_parameter_in_the_schema_names_no_caller(self, sdk: Any) -> None:
        wrapper = sdk.RunContextWrapper
        low = Caller("low", ["viewer"])
        for hint in (wrapper[Caller] | None, wrapper[Any] | None, wrapper | str):
            assert "AIRLOCK_BLOCK" in await self._invoke(sdk, hint, low)
            with AirlockContext(agent_id="ops", roles=["admin"]):
                assert await self._invoke(sdk, hint, low) == "ran as ops"

    async def test_the_one_the_sdk_fills_does(self, sdk: Any) -> None:
        wrapper = sdk.RunContextWrapper
        for hint in (wrapper[Caller], wrapper, Annotated[wrapper[Caller], "run"]):
            assert await self._invoke(sdk, hint, ADMIN) == "ran as ops"
            assert "AIRLOCK_BLOCK" in await self._invoke(sdk, hint, Caller("low", ["viewer"]))

    async def test_a_parameter_in_the_schema_is_checked(
        self, sdk: Any, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        config = AirlockConfig(
            filesystem_policy=FilesystemPolicy(allowed_roots=[tmp_path]), enable_audit_log=False
        )
        monkeypatch.setitem(self.ARGUMENTS, "ctx", {"context": {"path": "/etc/passwd"}})
        free = SecurityPolicy(allowed_tools=["*"])
        hint = sdk.RunContextWrapper[Any] | None
        refused = await self._invoke(sdk, hint, None, policy=free, config=config)
        assert "path_violation" in refused

    def test_a_hooks_context_is_filled_in_no_tool(self, sdk: Any) -> None:
        from agents.run_context import AgentHookContext

        assert is_injected("ctx", sdk.RunContextWrapper[Any])
        assert not is_injected("ctx", AgentHookContext)
        assert json_can_build(sdk.RunContextWrapper)


class TestLangGraph:
    def test_langgraphs_tool_runtime_is_the_hosts(self) -> None:
        prebuilt = pytest.importorskip("langgraph.prebuilt")
        assert not json_can_build(prebuilt.ToolRuntime)

        def tool(runtime: Any) -> str:
            return "ran"

        tool.__annotations__["runtime"] = prebuilt.ToolRuntime | None
        assert host_types(tool, signature_of(tool)) == {"runtime": (prebuilt.ToolRuntime,)}


class TestPydanticAI:
    def test_pydantic_ais_run_context_is_the_hosts_where_it_fills_it(self) -> None:
        sdk = pytest.importorskip("pydantic_ai")
        assert is_injected("ctx", sdk.RunContext[int])
        assert not is_injected("ctx", sdk.RunContext[int] | None)
