"""Every declaration a tool carries reaches ``@Airlock`` through an adapter's stand-in.

``@Airlock`` reads ``@argument_roles``, ``@source`` / ``@sink``, ``@requires``,
``@lease_scoped`` and ``@reversibility`` from the callable it wraps and down its
``__wrapped__`` chain. The walkers (CrewAI, LangChain, PydanticAI, the Claude Agent SDK),
Google ADK's relaxed shim and LangGraph's ToolNode proxy hand it a stand-in that sets no
``__wrapped__``, so each declaration must be carried onto the stand-in
(``agent_airlock._tool_tags.carry_tags``). Each case here is decided once on the tool
decorated directly and once through the stand-in, and the two verdicts must agree.
"""

from __future__ import annotations

import ast
import dataclasses
import functools
import sys
import types
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import pytest
from pydantic import BaseModel

from agent_airlock import Airlock, AirlockContext, DataFlowPolicy, SecurityPolicy, sink, source
from agent_airlock._tool_tags import TAG_ATTRIBUTES, carry_tags, tags_key, tool_tags
from agent_airlock.capabilities import Capability, CapabilityPolicy, requires
from agent_airlock.capability_caps import Capability as LeaseCapability
from agent_airlock.capability_caps import CapabilityCapEngine, CapabilityRulesConfig, Lease
from agent_airlock.effect_guard import EffectGuard, reversibility
from agent_airlock.integrations._claude_sdk_tools import guard_sdk_tool
from agent_airlock.integrations._tool_proxy import named_tool_proxy
from agent_airlock.integrations.crewai import CrewAIAdapter
from agent_airlock.integrations.google_adk import GoogleADKAdapter
from agent_airlock.integrations.langchain import _guard as langchain_guard
from agent_airlock.integrations.pydantic_ai import _guard_callable as pydantic_ai_guard
from agent_airlock.lease_scope import lease_scoped
from agent_airlock.roles import ROLES_ATTRIBUTE, argument_roles

SRC = Path(__file__).resolve().parents[2] / "src" / "agent_airlock"

#: ``__airlock_*__`` attributes that are not a tool's declaration: Airlock's own marks.
NOT_DECLARATIONS = {
    "__airlock_wrapper__",
    "__airlock_injected_params__",
    "__airlock_host_params__",
    "__airlock_guarded__",
    "__airlock_guarded_settings__",
    "__airlock_guarded_layers__",
    "__airlock_runs_as__",
    # text the shell reader puts in place of a word of the line, on no tool
    "__airlock_handed_input__",
    "__airlock_joined_text__",
    "__airlock_no_input__",
}


def _verdict(result: Any) -> str:
    """``ran``, else the refusal's violation type, refusing policy or block reason."""
    if isinstance(result, dict) and result.get("success") is False:
        metadata = result.get("metadata", {})
        return str(
            metadata.get("violation_type") or metadata.get("policy") or result["block_reason"]
        )
    if isinstance(result, dict) and result.get("is_error"):
        return "refused"
    return "ran"


class TestTheTagList:
    def test_every_airlock_attribute_in_the_package_is_listed_or_a_mark(self) -> None:
        found: set[str] = set()
        for path in SRC.rglob("*.py"):
            for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
                if (
                    isinstance(node, ast.Constant)
                    and isinstance(node.value, str)
                    and node.value.startswith("__airlock_")
                    and node.value.endswith("__")
                ):
                    found.add(node.value)
        assert found - NOT_DECLARATIONS == set(TAG_ATTRIBUTES)


class TestToolTags:
    def test_the_strictest_reversibility_on_any_holder_wins(self) -> None:
        @reversibility("reversible")
        def inner() -> None: ...

        holder = types.SimpleNamespace(__airlock_reversibility__="irreversible")
        assert tool_tags(holder, inner)["__airlock_reversibility__"] == "irreversible"
        assert tool_tags(inner)["__airlock_reversibility__"] == "reversible"

    def test_capability_requirements_are_combined(self) -> None:
        @requires(Capability.PROCESS_SHELL)
        def inner() -> None: ...

        holder = types.SimpleNamespace(__airlock_capabilities__=Capability.NETWORK_HTTPS)
        combined = tool_tags(holder, inner)["__airlock_capabilities__"]
        assert combined == Capability.PROCESS_SHELL | Capability.NETWORK_HTTPS

    def test_roles_merge_as_a_chain_does_and_a_path_segment_stands(self) -> None:
        @argument_roles(a="path_segment", b="path")
        def inner(a: str, b: str) -> None: ...

        holder = types.SimpleNamespace(**{ROLES_ATTRIBUTE: {"a": "free_text", "b": "url"}})
        assert tool_tags(holder, inner)[ROLES_ATTRIBUTE] == {"a": "path_segment", "b": "url"}

    def test_a_tool_with_no_declaration_carries_nothing(self) -> None:
        def plain() -> None: ...

        target = types.SimpleNamespace()
        assert carry_tags(target, None, plain) == {}
        assert vars(target) == {}

    def test_the_key_tells_different_declarations_apart(self) -> None:
        @sink
        def a() -> None: ...

        @sink(kind="email")
        def b() -> None: ...

        assert tags_key(tool_tags(a)) != tags_key(tool_tags(b))
        assert tags_key(tool_tags(a)) == tags_key(tool_tags(a))


# --- the declarations and the policy under which each one changes the verdict -------------

_FLOW = SecurityPolicy(allowed_tools=["*"], data_flow_policy=DataFlowPolicy())
_SHELL_DENIED = SecurityPolicy(
    allowed_tools=["*"], capability_policy=CapabilityPolicy(denied=Capability.PROCESS_SHELL)
)
_AT_MOST_ONCE = SecurityPolicy(allowed_tools=["*"], effect_guard=EffectGuard())


def _lease_engine() -> CapabilityCapEngine:
    engine = CapabilityCapEngine(CapabilityRulesConfig(rules=()))
    engine.grant_lease(
        "agent",
        Lease(
            lease_id="docs",
            capability="write_file",
            categories=frozenset(),
            target="/repo/docs/*",
        ),
    )
    return engine


def _fetch(url: str) -> str:
    return "page"


def _send(to: str) -> str:
    return "sent"


def _shell(command: str) -> str:
    return "ran"


def _save(path: str) -> str:
    return "saved"


def _label(value: str) -> str:
    return "set"


@dataclasses.dataclass
class Case:
    """A declared tool, the policy that reads the declaration and the verdict expected."""

    name: str
    policy: SecurityPolicy
    tool: Callable[..., Any]
    arguments: dict[str, Any]
    expected: str
    #: A tool to call first in the same run (an untrusted source before a sink).
    before: Callable[..., Any] | None = None


def _cases() -> list[Case]:
    engine = _lease_engine()
    return [
        Case(
            "sink",
            _FLOW,
            sink(_copy(_send)),
            {"to": "x"},
            "sink_after_untrusted_source",
            before=source(trust="untrusted")(_copy(_fetch)),
        ),
        Case(
            "requires",
            _SHELL_DENIED,
            requires(Capability.PROCESS_SHELL)(_copy(_shell)),
            {"command": "ls"},
            "capability_denied",
        ),
        Case(
            "lease_scoped",
            SecurityPolicy(allowed_tools=["*"]),
            lease_scoped(arg="path", capability=LeaseCapability.WRITE_FILE, engine=engine)(
                _copy(_save)
            ),
            {"path": "/repo/src/main.py"},
            "lease_scope",
        ),
        Case(
            "reversibility",
            _AT_MOST_ONCE,
            reversibility("reversible")(_copy(_label)),
            {"value": "v"},
            "ran",
        ),
    ]


def _copy(func: Callable[..., Any]) -> Callable[..., Any]:
    """A fresh function object, so one case's tags never reach another's."""
    copied = types.FunctionType(
        func.__code__, func.__globals__, func.__name__, func.__defaults__, func.__closure__
    )
    annotate = getattr(func, "__annotate__", None)
    if annotate is not None:
        # Python 3.14+: functools.wraps copies __annotate__, not __annotations__, so a copy
        # without it hands every wrapper (and pydantic) an empty annotation set.
        copied.__annotate__ = annotate
    else:
        copied.__annotations__ = dict(func.__annotations__)
    return copied


CASES = {case.name: case for case in _cases()}


def _decide(case: Case, wrap: Callable[[Callable[..., Any], SecurityPolicy], Any]) -> str:
    with AirlockContext(agent_id="agent"):
        if case.before is not None:
            wrap(case.before, case.policy)(url="https://example.com")
        return _verdict(wrap(case.tool, case.policy)(**case.arguments))


def _direct(func: Callable[..., Any], policy: SecurityPolicy) -> Any:
    return Airlock(policy=policy)(func)


@pytest.mark.parametrize("name", sorted(CASES))
def test_each_case_is_decided_as_expected_on_the_tool_itself(name: str) -> None:
    case = CASES[name]
    assert _decide(case, _direct) == case.expected


class TestTheWalkerProxy:
    """``named_tool_proxy``: CrewAI, LangChain, PydanticAI and the Claude SDK's ``forward``."""

    @pytest.mark.parametrize("name", sorted(CASES))
    def test_a_declaration_on_the_function_is_read(self, name: str) -> None:
        case = CASES[name]

        def proxied(func: Callable[..., Any], policy: SecurityPolicy) -> Any:
            return Airlock(policy=policy)(named_tool_proxy(func, name=func.__name__))

        assert _decide(case, proxied) == case.expected

    @pytest.mark.parametrize("name", sorted(CASES))
    def test_a_declaration_behind_a_partial_is_read(self, name: str) -> None:
        case = CASES[name]

        def proxied(func: Callable[..., Any], policy: SecurityPolicy) -> Any:
            forward = functools.partial(func)
            return Airlock(policy=policy)(named_tool_proxy(forward, name=func.__name__))

        assert _decide(case, proxied) == case.expected

    @pytest.mark.parametrize("name", sorted(CASES))
    def test_a_declaration_on_the_tool_object_is_read(self, name: str) -> None:
        case = CASES[name]

        def proxied(func: Callable[..., Any], policy: SecurityPolicy) -> Any:
            tool = types.SimpleNamespace(name=func.__name__)
            carry_tags(tool, func)  # the declaration sits on the tool, not on its function
            bare = _copy(func)
            return Airlock(policy=policy)(named_tool_proxy(bare, name=func.__name__, tool=tool))

        assert _decide(case, proxied) == case.expected

    def test_an_irreversible_tool_object_outranks_a_reversible_function(self) -> None:
        tool = types.SimpleNamespace(__airlock_reversibility__="irreversible")
        guarded = Airlock(policy=_AT_MOST_ONCE)(
            named_tool_proxy(reversibility("reversible")(_copy(_label)), name="label", tool=tool)
        )
        with AirlockContext(agent_id="agent"):
            assert _verdict(guarded(value="v")) == "EffectGuard"

    def test_a_role_on_the_tool_object_is_read(self) -> None:
        tool = types.SimpleNamespace(**{ROLES_ATTRIBUTE: {"value": "path_segment"}})
        guarded = Airlock()(named_tool_proxy(_copy(_label), name="label", tool=tool))
        assert _verdict(guarded(value="../etc")) == "path_segment_escape"


class TestTheAdapters:
    """Each adapter entry point that builds the walker proxy passes its tool object."""

    @pytest.mark.parametrize("name", sorted(CASES))
    def test_crewai(self, name: str) -> None:
        case = CASES[name]

        def wrapped(func: Callable[..., Any], policy: SecurityPolicy) -> Any:
            tool = types.SimpleNamespace(name=func.__name__, func=func)
            return CrewAIAdapter()._wrap_one(tool, name=func.__name__, policy=policy).func

        assert _decide(case, wrapped) == case.expected

    @pytest.mark.parametrize("name", sorted(CASES))
    def test_langchain(self, name: str) -> None:
        case = CASES[name]

        def wrapped(func: Callable[..., Any], policy: SecurityPolicy) -> Any:
            airlock = Airlock(policy=policy)
            return langchain_guard(
                func, name=func.__name__, airlock=airlock, settings=(policy,), tool=None
            )

        assert _decide(case, wrapped) == case.expected

    @pytest.mark.parametrize("name", sorted(CASES))
    def test_pydantic_ai(self, name: str) -> None:
        case = CASES[name]

        def wrapped(func: Callable[..., Any], policy: SecurityPolicy) -> Any:
            tool = types.SimpleNamespace(name=func.__name__, function=func, takes_ctx=False)
            return pydantic_ai_guard(tool, func, name=func.__name__, policy=policy)

        assert _decide(case, wrapped) == case.expected


@dataclasses.dataclass
class _SdkTool:
    """The shape of ``claude_agent_sdk.SdkMcpTool`` (0.2.160)."""

    name: str
    description: str
    input_schema: Any
    handler: Callable[..., Any]
    annotations: Any = None


_SCHEMAS: dict[str, dict[str, Any]] = {
    "_fetch": {"url": str},
    "_send": {"to": str},
    "_shell": {"command": str},
    "_save": {"path": str},
    "_label": {"value": str},
}


class TestTheClaudeAgentSdkTool:
    """``guard_sdk_tool``: an ``SdkMcpTool`` whose ``handler`` takes one ``args`` dict."""

    @pytest.mark.parametrize("name", sorted(CASES))
    async def test_a_declaration_on_the_handler_is_read(self, name: str) -> None:
        case = CASES[name]

        def sdk_tool(func: Callable[..., Any]) -> _SdkTool:
            async def handler(args: dict[str, Any]) -> dict[str, Any]:
                return {"content": [{"type": "text", "text": func(**args)}]}

            carry_tags(handler, func)
            return _SdkTool(func.__name__, "A tool", _SCHEMAS[func.__name__], handler)

        async def decide() -> str:
            with AirlockContext(agent_id="agent"):
                if case.before is not None:
                    await guard_sdk_tool(sdk_tool(case.before), policy=case.policy).handler(
                        {"url": "https://example.com"}
                    )
                guarded = guard_sdk_tool(sdk_tool(case.tool), policy=case.policy)
                reply = await guarded.handler(case.arguments)
            return "ran" if not reply.get("is_error") else _sdk_reason(reply)

        assert await decide() == _sdk_expected(case.expected)

    async def test_a_declaration_on_the_tool_object_is_read(self) -> None:
        async def handler(args: dict[str, Any]) -> dict[str, Any]:
            return {"content": [{"type": "text", "text": "ran"}]}

        tool = _SdkTool("shell", "A tool", {"command": str}, handler)
        requires(Capability.PROCESS_SHELL)(tool)
        guarded = guard_sdk_tool(tool, policy=_SHELL_DENIED)
        with AirlockContext(agent_id="agent"):
            reply = await guarded.handler({"command": "ls"})
        assert reply.get("is_error") and _sdk_reason(reply) == "capabilities the policy denies"


def _sdk_reason(reply: dict[str, Any]) -> str:
    text = "\n".join(block["text"] for block in reply["content"])
    for reason in ("acts outward", "capabilities the policy denies", "lease", "tool_call_id"):
        if reason in text.lower():
            return reason
    return text


def _sdk_expected(expected: str) -> str:
    return {
        "sink_after_untrusted_source": "acts outward",
        "capability_denied": "capabilities the policy denies",
        "lease_scope": "lease",
    }.get(expected, expected)


class TestTheGoogleAdkShim:
    """``GoogleADKAdapter``: a tool taking ``tool_context`` is called through a relaxed shim."""

    @pytest.mark.parametrize("name", sorted(CASES))
    def test_a_declaration_on_a_function_taking_tool_context_is_read(self, name: str) -> None:
        case = CASES[name]

        def wrapped(func: Callable[..., Any], policy: SecurityPolicy) -> Any:
            params = list(_SCHEMAS[func.__name__])
            namespace: dict[str, Any] = {"inner": func}
            exec(  # noqa: S102 - builds a test tool with the right parameter names
                f"def {func.__name__}({params[0]}: str, tool_context: object = None) -> str:\n"
                f"    return inner({params[0]}={params[0]})\n",
                namespace,
            )
            with_context = namespace[func.__name__]
            carry_tags(with_context, func)
            tool = types.SimpleNamespace(name=func.__name__, func=with_context)
            GoogleADKAdapter()._wrap_one(tool, policy=policy)
            return tool.func

        assert _decide(case, wrapped) == case.expected

    def test_a_declaration_on_the_function_tool_is_read(self) -> None:
        def send(to: str, tool_context: object = None) -> str:
            return "sent"

        tool = types.SimpleNamespace(name="send", func=send)
        requires(Capability.PROCESS_SHELL)(tool)
        GoogleADKAdapter()._wrap_one(tool, policy=_SHELL_DENIED)
        with AirlockContext(agent_id="agent"):
            assert _verdict(tool.func(to="x")) == "capability_denied"


# --- LangGraph's ToolNode proxy ------------------------------------------------------------


class _ToolMessage:
    def __init__(self, content: Any, *, tool_call_id: str, name: str = "", status: str = "ok"):
        self.content, self.tool_call_id, self.name, self.status = (
            content,
            tool_call_id,
            name,
            status,
        )

    def model_copy(self, *, update: dict[str, Any]) -> _ToolMessage:
        copied = _ToolMessage(
            self.content, tool_call_id=self.tool_call_id, name=self.name, status=self.status
        )
        for key, value in update.items():
            setattr(copied, key, value)
        return copied


@pytest.fixture
def langgraph_modules(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    """``langchain_core`` and ``langgraph`` as far as the adapter imports them."""
    for name in ("langchain_core", "langchain_core.messages", "langgraph", "langgraph.types"):
        module = types.ModuleType(name)
        module.__path__ = []  # type: ignore[attr-defined,unused-ignore]
        monkeypatch.setitem(sys.modules, name, module)
    sys.modules["langchain_core.messages"].ToolMessage = _ToolMessage  # type: ignore[attr-defined]
    yield


class _Args(BaseModel):
    value: str


@dataclasses.dataclass
class _LangGraphTool:
    name: str
    func: Callable[..., Any] | None = None
    tool_call_schema: type[BaseModel] = _Args


@dataclasses.dataclass
class _Request:
    tool_call: dict[str, Any]
    tool: Any

    def override(self, **overrides: Any) -> _Request:
        return dataclasses.replace(self, **overrides)


@pytest.mark.usefixtures("langgraph_modules")
class TestTheLangGraphProxy:
    def _run(
        self,
        policy: SecurityPolicy,
        tool: _LangGraphTool,
        *,
        call_id: str = "c1",
        node: Callable[..., Any] | None = None,
    ) -> Any:
        from agent_airlock.integrations.langgraph import airlock_wrap_tool_call

        def execute(request: _Request) -> _ToolMessage:
            return _ToolMessage("done", tool_call_id=request.tool_call["id"])

        request = _Request({"name": tool.name, "args": {"value": "v"}, "id": call_id}, tool)
        return (node or airlock_wrap_tool_call(policy))(request, execute)

    def test_a_sink_after_an_untrusted_source_is_refused(self) -> None:
        @source(trust="untrusted")
        def fetch(value: str) -> str:
            return "page"

        @sink
        def send(value: str) -> str:
            return "sent"

        with AirlockContext(agent_id="agent"):
            first = self._run(_FLOW, _LangGraphTool("fetch", fetch))
            second = self._run(_FLOW, _LangGraphTool("send", send), call_id="c2")
        assert first.content == "done"
        assert second.content.startswith("AIRLOCK_BLOCK") and "acts outward" in second.content

    def test_a_denied_capability_is_refused(self) -> None:
        @requires(Capability.PROCESS_SHELL)
        def shell(value: str) -> str:
            return "ran"

        with AirlockContext(agent_id="agent"):
            message = self._run(_SHELL_DENIED, _LangGraphTool("shell", shell))
        assert message.content.startswith("AIRLOCK_BLOCK")

    def test_a_reversible_tool_needs_no_call_id(self) -> None:
        @reversibility("reversible")
        def label(value: str) -> str:
            return "set"

        with AirlockContext(agent_id="agent"):
            message = self._run(_AT_MOST_ONCE, _LangGraphTool("label", label))
        assert message.content == "done"

    def test_a_changed_declaration_builds_a_new_proxy(self) -> None:
        def shell(value: str) -> str:
            return "ran"

        from agent_airlock.integrations.langgraph import airlock_wrap_tool_call

        tool = _LangGraphTool("shell", shell)
        node = airlock_wrap_tool_call(_SHELL_DENIED)  # one node, so its proxy cache is shared
        with AirlockContext(agent_id="agent"):
            assert self._run(_SHELL_DENIED, tool, node=node).content == "done"
            requires(Capability.PROCESS_SHELL)(shell)
            refused = self._run(_SHELL_DENIED, tool, node=node, call_id="c2")
        assert refused.content.startswith("AIRLOCK_BLOCK")
