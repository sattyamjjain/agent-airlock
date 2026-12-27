"""PydanticAI canonical adapter (v0.7.1+).

PydanticAI cut three releases in the past 7 days (v1.88.0 → v1.89.1)
that landed concrete `Agent`-level extension hooks. Until v0.7.0,
agent-airlock listed PydanticAI as "example-only" — users had to remember
the ``@framework_decorator`` over ``@Airlock()`` rule themselves. This
adapter promotes PydanticAI to adapter-shipped: ``wrap_agent(agent,
policy=...)`` walks the agent's toolsets, replaces each function-tool
callable with the Airlock-decorated version, and masks sensitive data
in the agent's final output, keeping its type (``output_validate`` on
1.x, an ``output_validator`` on 2.x since 0.15.0).

The PydanticAI package is **not** imported at module load — callers
without the ``[pydantic-ai]`` extra installed still ``import
agent_airlock`` cleanly. Stub agents (any object with a ``toolsets``
attribute) bypass the SDK import — the test seam.

Toolset shapes walked (0.10.28)
-------------------------------
Until 0.10.28 only a toolset with its own ``tools`` was walked; every
other one was skipped without a word, and its tools ran under a deny-all
policy (verified on pydantic-ai 2.63.0). The walk now reaches:

* a function toolset (``tools``), whose ``Tool`` callables are guarded;
* a wrapper toolset (``prefixed``, ``filtered``, ``renamed``,
  ``prepared``, approval-required, durable...) through its ``wrapped``;
* a ``CombinedToolset`` through each of its ``toolsets``;
* a ``DynamicToolset``, whose factory is re-pointed so each toolset it
  builds during a run is walked before use;
* toolsets passed at run time (``agent.run(..., toolsets=[...])``),
  ``agent.override(...)`` ones, and tools registered after the wrap: the
  agent's ``_get_toolset``, through which every run builds its toolset,
  is wrapped so the run's toolset is walked first.

A toolset with no local callable to wrap (an MCP server, an external or
deferred toolset) is reported with a ``UserWarning``, never skipped in
silence; calls through it are not validated by agent-airlock. Policy
lists match the name a tool is registered under, not a prefixed or
renamed one.

Optional dep
------------
``pip install "agent-airlock[pydantic-ai]"`` pulls
``pydantic-ai>=2.80.0,<3.0`` (0.18.3): 2.80.0 fixes CVE-2026-148142 /
GHSA-h696-j8vf-685g (an MCP App's tool input carried arguments added by a hook or a
``WrapperToolset`` to the chat frontend, 2.57.0 to 2.79.0). The floor was 2.53.0 from
0.12.1, the first release that fixes PYSEC-2026-4275 to -4291.
The adapter itself still binds to v1.88.0 or later, which introduced the
``output_validate`` / ``output_process`` hooks (2.x has ``output_validator``
instead), if you install pydantic-ai yourself; older versions raise :class:`PydanticAIMissingError` with a "needs
>=1.88.0" hint rather than silently mis-wiring.

Primary sources
---------------
- PydanticAI v1.88.0 (2026-04-29):
  https://github.com/pydantic/pydantic-ai/releases/tag/v1.88.0
- PydanticAI v1.89.0 (2026-05-01):
  https://github.com/pydantic/pydantic-ai/releases/tag/v1.89.0
- PydanticAI v1.89.1 (2026-05-01):
  https://github.com/pydantic/pydantic-ai/releases/tag/v1.89.1
"""

from __future__ import annotations

import functools
import inspect
import warnings
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from typing import Any

from .._log import structlog
from ..core import Airlock
from ..exceptions import AirlockError
from ..policy import SecurityPolicy
from ._tool_proxy import already_guarded, guarded_with, mark_guarded, named_tool_proxy
from .pydantic_ai_approvals import Deferral, RejectionTracker, deferring, run_toolset

logger = structlog.get_logger("agent-airlock.integrations.pydantic_ai")


SUPPORTED_PYDANTIC_AI_VERSIONS: tuple[str, ...] = (
    "1.88.0",
    "1.89.0",
    "1.89.1",
    "2.31.1",
    "2.43.0",
    "2.63.0",
    "2.71.0",
    "2.80.0",
    "2.81.0",
    "2.84.0",
)
"""PydanticAI versions this adapter has been smoke-tested against.

A user running an unsupported version sees a :class:`UserWarning`
(via ``warnings.warn``) at ``wrap_agent`` time but no hard failure —
the public surface tested is the toolsets walk, which has been stable
since v1.88.0. Update this tuple when a new version is verified.

**2.43.0 was verified by introspection, and it is not fully equivalent
to the 1.x entries.** ``agent.toolsets`` is unchanged (a list of
toolsets, each with a ``tools`` dict of ``Tool`` objects carrying
``.function``), so the walk works. But ``output_validate`` is **gone**
in 2.x; until 0.15.0 :meth:`PydanticAIAdapter._maybe_attach_output_validate`
only warned, and model output went out unmasked. Since 0.15.0 it registers
the sanitiser with 2.x's ``Agent.output_validator``.

**Introspection is not verification.** It confirmed the walk on 2.43.0, but
only a real run showed that the replaced ``tool.function`` is never called
(fixed in 0.10.9 by re-pointing ``function_schema.function``). 2.31.1 was
verified by a real ``Agent`` run under ``TestModel``: with a deny-all policy,
no tool body ran.

**2.63.0 and 2.43.0 were verified by real ``TestModel`` runs for 0.10.28**,
under a deny-all policy with an allow-policy control: tools in prefixed,
filtered and renamed toolsets, a ``CombinedToolset``, a ``DynamicToolset``
(``@agent.toolset``), ``run(toolsets=...)``, ``override(tools=...)`` and a
tool registered after ``wrap_agent`` were all refused, and wrapping twice
wrote one audit record per call.

**2.71.0 is verified by the real-SDK tests CI's ``integrations`` job runs (0.15.0,
``tests/integrations/real_sdk/test_pydantic_ai.py``)**: tools refused under a
``TestModel`` run, and the 2.x output sanitiser masking text and structured output.

**2.80.0 is verified by the same real-SDK tests (0.18.3).** Since 0.18.3 the
``[pydantic-ai]`` extra installs nothing below 2.80.0, the release that fixes
CVE-2026-148142 / GHSA-h696-j8vf-685g. The older entries stay because they record what
was verified; the adapter still runs on them if you install pydantic-ai yourself.

**2.81.0 is verified by the same real-SDK tests (0.19.3)**, plus two cases for what 2.81.0
added: a deferred tool resumed with an approval is still refused when the policy denies
it, and runs once when it allows it, with the approver
(``DeferredToolResults.answered_by``) reaching the ``execute_tool`` span as
``pydantic_ai.approval.answered_by`` unchanged; and a function tool on a model whose
profile declares no tool support raises the same ``ModelFeatureUnsupportedError`` wrapped
as unwrapped. No adapter change was needed.

**2.84.0 is verified by the same real-SDK tests** (run 2026-12-27), with no adapter change.
"""

_INSTALL_HINT = (
    "pydantic-ai>=2.80.0 is not installed. "
    'Install the extra: pip install "agent-airlock[pydantic-ai]"'
)


class PydanticAIMissingError(AirlockError):
    """Raised when ``wrap_agent`` is called without the extra installed.

    Subclass of :class:`AirlockError` so callers get a clear,
    actionable error instead of a deep ``ImportError`` from inside
    PydanticAI's package layout.
    """


def _run_context_params(tool: Any, forward: Callable[..., Any]) -> frozenset[str]:
    """The parameter PydanticAI fills with a ``RunContext``: the first, when ``takes_ctx``.

    It is relaxed to ``Any`` for strict validation. The model never supplies it, and a
    ``RunContext`` carries a model, a tracer and the run's usage, which have no Pydantic
    schema to validate against.
    """
    if not getattr(tool, "takes_ctx", False):
        return frozenset()
    try:
        parameters = inspect.signature(forward).parameters
    except (TypeError, ValueError):
        return frozenset()
    return frozenset(list(parameters)[:1])


def _guard_callable(
    tool: Any,
    forward: Callable[..., Any],
    *,
    name: str,
    policy: SecurityPolicy | None,
    deferral: Deferral | None = None,
) -> Callable[..., Any]:
    """``forward`` behind a new ``Airlock``, re-tagged with the tool's name and contract.

    With a ``deferral`` (``defer_escalations=True``), a call the policy escalates is
    deferred to pydantic-ai's approvals before the ``Airlock`` runs (V0.10.29).
    """
    # The proxy carries the tool's name, so SecurityPolicy lists match the tool rather
    # than `function`, and the tool's signature, so Airlock validates it.
    proxy = named_tool_proxy(
        forward,
        name=name,
        relaxed_params=_run_context_params(tool, forward),
        tool=None if tool is forward else tool,
    )
    airlock = Airlock(policy=policy) if policy is not None else Airlock()
    wrapped: Callable[..., Any] = airlock(proxy)
    if deferral is not None and policy is not None:
        wrapped = deferring(
            wrapped,
            proxy=proxy,
            name=name,
            policy=policy,
            takes_ctx=bool(getattr(tool, "takes_ctx", False)),
            deferral=deferral,
        )
        mark_guarded(wrapped, policy, deferral, beneath=forward)
    else:
        mark_guarded(wrapped, policy, beneath=forward)
    return wrapped


def _call_path(tool: Any) -> Any:
    """The callable a run invokes for ``tool``: ``function_schema.function`` when it has one.

    PydanticAI runs a tool through ``tool.function_schema.call``, which invokes the function
    captured when the ``Tool`` was built, not ``tool.function``. Replacing only
    ``tool.function`` left real agent runs outside Airlock entirely: on pydantic-ai 2.31.1,
    both a plain and a ``RunContext`` tool ran under a deny-all policy (fixed in 0.10.9).
    """
    schema_function = getattr(getattr(tool, "function_schema", None), "function", None)
    if callable(schema_function):
        return schema_function
    for candidate in ("function", "run"):
        attr = getattr(tool, candidate, None)
        if callable(attr):
            return attr
    return tool


def _describe_toolset(toolset: Any) -> str:
    """How a toolset the walk cannot see into is named in the warning."""
    label = getattr(toolset, "label", None) or getattr(toolset, "id", None)
    kind = type(toolset).__name__
    if isinstance(label, str) and label and label != kind:
        return f"toolset {kind} ({label})"
    return f"toolset {kind}"


def _is_output_toolset(toolset: Any, skip: set[int]) -> bool:
    """Whether ``toolset`` is the run's output toolset, the model's final-answer schema.

    It holds no agent tools (``agent.toolsets`` leaves it out), but an output *function*
    in it (``output_type=[fn]``) runs with arguments the model wrote, so the walk guards
    those (:meth:`PydanticAIAdapter._guard_output_functions`).
    """
    return id(toolset) in skip or (
        type(toolset).__name__ == "OutputToolset"
        and type(toolset).__module__.startswith("pydantic_ai")
    )


def _sanitized_output(value: Any) -> Any:
    """``value`` with sensitive data masked and its type kept.

    A string is masked; a dict, list, tuple or set value by value
    (:func:`~agent_airlock.sanitizer.sanitize_structured`); a pydantic model is dumped,
    masked and validated back into its own class; a dataclass (both are output types
    PydanticAI builds) is rebuilt with ``dataclasses.replace`` from its fields, each masked
    the same way, so a nested model or dataclass keeps its type. Either is returned
    unchanged when nothing was found. One that no longer validates once masked (a 16-digit
    card field holding ``**** **** **** 1111``) is withheld: returning it unmasked would
    leak what was found. Anything else is returned as it is, and what its text shows is
    logged as not masked.

    Raises:
        OutputWithheldError: The masked model or dataclass does not validate as its own type.
    """
    import dataclasses

    from pydantic import BaseModel, ValidationError

    from ..core import OutputWithheldError
    from ..sanitizer import sanitize_output, sanitize_structured

    if isinstance(value, str):
        return sanitize_output(value).content
    if isinstance(value, dict | list | tuple | set | frozenset):
        return sanitize_structured(value)[0]
    withheld = f"masked {type(value).__name__} no longer validates as its own type"
    if isinstance(value, BaseModel):
        masked, count = sanitize_structured(value.model_dump(mode="python"))
        if not count:
            return value
        try:
            return type(value).model_validate(masked)
        except ValidationError as exc:
            raise OutputWithheldError("agent output", withheld) from exc
    if dataclasses.is_dataclass(value) and not isinstance(value, type):
        changes: dict[str, Any] = {}
        for item in dataclasses.fields(value):
            if not item.init:
                continue
            current = getattr(value, item.name)
            masked_field = _sanitized_output(current)
            if masked_field is not current and not (
                isinstance(current, str) and masked_field == current
            ):
                changes[item.name] = masked_field
        if not changes:
            return value
        try:
            return dataclasses.replace(value, **changes)
        except (ValidationError, TypeError, ValueError) as exc:
            raise OutputWithheldError("agent output", withheld) from exc
    found = sanitize_output(str(value)).detection_count
    if found:
        logger.warning(
            "pydantic_ai_output_unmasked", output_type=type(value).__name__, detections=found
        )
    return value


def _airlock_output_validator(output: Any) -> Any:
    """The output validator the adapter registers on a PydanticAI 2.x agent."""
    return _sanitized_output(output)


def _has_output_sanitiser(agent: Any) -> bool:
    """Whether ``agent`` already runs :func:`_airlock_output_validator`. Read from the
    agent's validator list when it has one; without it the sanitiser is registered
    again, which masks the masked text once more and changes nothing."""
    validators = getattr(agent, "_output_validators", None)
    if not isinstance(validators, list):
        return False
    return any(
        getattr(validator, "function", None) is _airlock_output_validator
        for validator in validators
    )


@dataclass
class PydanticAIAdapter:
    """Single facade that wraps a ``pydantic_ai.Agent`` with Airlock.

    Attributes:
        attach_output_validate: When ``True`` (default), the adapter
            masks sensitive data in the agent's final output, keeping its
            type: through ``output_validate`` on 1.x (v1.88.0+) and an
            ``output_validator`` on 2.x (0.15.0; until then it only warned).
        warn_on_unwrappable: When ``True`` (default), emit a
            :class:`UserWarning` naming every toolset the walk cannot
            see into (an MCP server, an external or deferred toolset),
            at wrap time and, for one first met during a run, then.
            Calls through such a toolset are not validated by
            agent-airlock; silence would read as protection.
    """

    attach_output_validate: bool = True
    warn_on_unwrappable: bool = True
    defer_escalations: bool = False
    approval_ttl_seconds: float = 60.0
    log_rejections: bool = True
    _deferral: Deferral | None = field(default=None, init=False, repr=False)
    _rejections: RejectionTracker | None = field(default=None, init=False, repr=False)

    def __post_init__(self) -> None:
        if self.defer_escalations:
            self._deferral = Deferral(grant_ttl_seconds=self.approval_ttl_seconds)
        if self.log_rejections:
            self._rejections = RejectionTracker()

    def _settings(self, policy: SecurityPolicy | None) -> tuple[object, ...]:
        """What a shim this adapter installs is built from: a wrap that asks for something
        else (deferred approvals or not) gets its own layer rather than being skipped."""
        return (policy,) if self._deferral is None else (policy, self._deferral)

    def wrap_agent(self, agent: Any, *, policy: SecurityPolicy | None = None) -> Any:
        """Wrap a PydanticAI ``Agent`` so every tool routes through Airlock.

        Walks every toolset shape (function, wrapper, combined, dynamic; see the module
        docstring) and, on an agent that builds its run toolset through
        ``_get_toolset`` (pydantic-ai 2.x), re-walks each run's toolset first, so
        toolsets passed to ``run(toolsets=...)`` are guarded too. Idempotent per tool:
        wrapping twice costs one audit record and one rate-limit token per call.

        Args:
            agent: A :class:`pydantic_ai.Agent`-shaped object. The
                adapter requires either a ``toolsets`` attribute
                (PydanticAI v1.88.0+ public surface — list of toolsets,
                each carrying a ``tools`` dict mapping name → callable
                or tool object), or a flat ``tools`` dict/list (test
                stub). Real ``Agent`` objects expose ``toolsets``.
            policy: Optional :class:`SecurityPolicy`. When set, every
                tool callable is wrapped with
                :class:`Airlock(policy=policy)`.

        Returns:
            The same agent, mutated in place — every tool callable
            replaced by an Airlock-decorated shim.

        Raises:
            PydanticAIMissingError: ``pydantic-ai`` extra is missing
                AND the agent is not a structural stub. Stub agents
                (``hasattr(agent, "toolsets") or hasattr(agent,
                "tools")``) bypass the SDK import.
            AirlockError: The agent exposes neither ``toolsets`` nor
                ``tools``, so it's not a recognised PydanticAI shape.
        """
        self._maybe_check_sdk(agent)
        self._check_deferrable(policy)
        unwrappable: list[tuple[int, str]] = []
        wrapped_count = self._wrap_toolsets_or_tools(agent, policy=policy, report=unwrappable)
        output_toolset = getattr(agent, "_output_toolset", None)
        if output_toolset is not None:
            wrapped_count += self._guard_output_functions(output_toolset, policy=policy)
        run_toolsets_hooked = self._hook_run_toolsets(agent, policy=policy)
        if self.attach_output_validate:
            self._maybe_attach_output_validate(agent)

        logger.info(
            "pydantic_ai_agent_wrapped",
            tool_count=wrapped_count,
            unwrapped_count=len(unwrappable),
            run_toolsets_hooked=run_toolsets_hooked,
            policy_set=policy is not None,
            output_validate_attached=self.attach_output_validate,
        )
        self._warn_unwrappable([description for _, description in unwrappable])
        return agent

    def _check_deferrable(self, policy: SecurityPolicy | None) -> None:
        """Refuse ``defer_escalations`` that could not work, before any tool is wrapped.

        An approved call is admitted through the policy's ``approval_ledger``, and the
        deferral is pydantic-ai's own ``ApprovalRequired``: without either, every escalated
        call would be refused however it was approved.

        Raises:
            AirlockError: ``defer_escalations`` with no policy, or one with no
                ``approval_ledger``.
            PydanticAIMissingError: pydantic-ai, which defines ``ApprovalRequired``, is not
                installed.
        """
        if self._deferral is None:
            return
        if policy is None or policy.approval_ledger is None:
            raise AirlockError(
                "defer_escalations needs a SecurityPolicy with an approval_ledger "
                "(InMemoryApprovalLedger, or SQLiteApprovalLedger shared by replicas): an "
                "approved call is admitted by claiming the approval recorded there"
            )
        try:
            from pydantic_ai.exceptions import ApprovalRequired  # noqa: F401 - probes for ApprovalRequired before deferring
        except ImportError as exc:
            raise PydanticAIMissingError(_INSTALL_HINT) from exc

    def _wrap_toolsets_or_tools(
        self, agent: Any, *, policy: SecurityPolicy | None, report: list[tuple[int, str]]
    ) -> int:
        """Walk the agent's tool surface and replace callables. Returns count."""
        toolsets = getattr(agent, "toolsets", None)
        if toolsets is not None:
            return self._wrap_toolsets(toolsets, policy=policy, report=report)

        tools = getattr(agent, "tools", None)
        if tools is None:
            raise AirlockError(
                "agent exposes neither `toolsets` nor `tools`; not a PydanticAI shape"
            )
        return self._wrap_tools_collection(tools, policy=policy)

    def _wrap_toolsets(
        self, toolsets: Any, *, policy: SecurityPolicy | None, report: list[tuple[int, str]]
    ) -> int:
        """Walk a list/iterable of toolsets, each down to its function toolsets."""
        seen: set[int] = set()
        return sum(
            self._walk_toolset(toolset, policy=policy, report=report, seen=seen, skip=set())
            for toolset in toolsets
        )

    def _walk_toolset(
        self,
        toolset: Any,
        *,
        policy: SecurityPolicy | None,
        report: list[tuple[int, str]],
        seen: set[int],
        skip: set[int],
    ) -> int:
        """Guard every function tool under ``toolset``; report what has none to guard.

        Recognised by attribute, as ``FunctionToolset.tools``,
        ``WrapperToolset.wrapped``, ``CombinedToolset.toolsets`` and
        ``DynamicToolset.toolset_func`` are named in pydantic-ai 1.88 to 2.63, so test
        stubs of the same shape walk the same way.
        """
        if toolset is None or id(toolset) in seen:
            return 0
        seen.add(id(toolset))
        if _is_output_toolset(toolset, skip):
            return self._guard_output_functions(toolset, policy=policy)

        tools = getattr(toolset, "tools", None)
        if tools is not None:
            return self._wrap_tools_collection(tools, policy=policy)

        wrapped = getattr(toolset, "wrapped", None)
        if wrapped is not None:
            return self._walk_toolset(wrapped, policy=policy, report=report, seen=seen, skip=skip)

        members = getattr(toolset, "toolsets", None)
        if members is not None and not isinstance(members, str | bytes):
            return sum(
                self._walk_toolset(member, policy=policy, report=report, seen=seen, skip=skip)
                for member in members
            )

        factory = getattr(toolset, "toolset_func", None)
        if callable(factory):
            self._guard_factory(toolset, factory, policy=policy)
            built = getattr(toolset, "_toolset", None)  # a per-run copy already evaluated
            return self._walk_toolset(built, policy=policy, report=report, seen=seen, skip=skip)

        report.append((id(toolset), _describe_toolset(toolset)))
        return 0

    def _guard_output_functions(self, toolset: Any, *, policy: SecurityPolicy | None) -> int:
        """Guard the functions an output toolset calls with the model's final answer.

        With ``output_type=[fn]`` the model writes ``fn``'s arguments and PydanticAI runs
        it, through ``processor._function_schema.function``: a tool call by another name.
        That callable is re-pointed to a guarded shim named for the function, so policy
        lists match the function's name. An output type that is a model or a scalar calls
        nothing and is left alone. Until the 0.10.28 review the output toolset was skipped
        whole, and so was the warning that its functions ran unguarded.
        """
        processors = getattr(toolset, "processors", None)
        if not isinstance(processors, Mapping):
            return 0
        count = 0
        for key, processor in processors.items():
            schema = getattr(processor, "_function_schema", None)
            function = getattr(schema, "function", None)
            if schema is None or not callable(function):
                continue
            name = str(getattr(function, "__name__", key))
            if already_guarded(function, policy, tool=name):
                continue
            schema.function = _guard_callable(schema, function, name=name, policy=policy)
            count += 1
        return count

    def _guard_factory(
        self, toolset: Any, factory: Callable[..., Any], *, policy: SecurityPolicy | None
    ) -> None:
        """Re-point a ``DynamicToolset``'s factory so each toolset it builds is walked first.

        A dynamic toolset is built per run (or per run step) by calling its factory with
        the run context; there is nothing static to wrap. Its per-run copies are made from
        the same ``toolset_func`` attribute, so they inherit the re-pointed factory.
        """
        if already_guarded(factory, *self._settings(policy), tool=_describe_toolset(toolset)):
            return
        adapter = self

        def walk_built(built: Any) -> Any:
            report: list[tuple[int, str]] = []
            adapter._walk_toolset(built, policy=policy, report=report, seen=set(), skip=set())
            adapter._warn_unwrappable([description for _, description in report])
            return built

        @functools.wraps(factory)
        def guarded_factory(*args: Any, **kwargs: Any) -> Any:
            built = factory(*args, **kwargs)
            if inspect.isawaitable(built):

                async def walk_when_built() -> Any:
                    return walk_built(await built)

                return walk_when_built()
            return walk_built(built)

        mark_guarded(guarded_factory, *self._settings(policy), beneath=factory)
        toolset.toolset_func = guarded_factory

    def _hook_run_toolsets(self, agent: Any, *, policy: SecurityPolicy | None) -> bool:
        """Walk each run's toolset before the run uses it. Returns whether it is hooked.

        pydantic-ai 2.x builds every run's toolset in ``Agent._get_toolset`` (``iter``, so
        ``run`` / ``run_sync`` / ``run_stream``, and realtime sessions), from the agent's
        toolsets, any ``override(tools=..., toolsets=...)`` and the toolsets passed to the
        run. Wrapping that method on this agent instance (only it) walks the run's toolset
        first, so a toolset first seen at run time is guarded before any of its tools can
        be called. A copy of the agent made after the wrap shares the hook, which builds
        the original agent's toolset; wrap the copy itself instead.
        """
        original = getattr(agent, "_get_toolset", None)
        if not callable(original):
            if type(agent).__module__.startswith("pydantic_ai"):
                warnings.warn(
                    "agent-airlock cannot guard toolsets passed at run time on this "
                    "PydanticAI version (the agent has no _get_toolset): tools in "
                    "run(toolsets=...) and override(...) are NOT validated. Register them "
                    "on the agent before wrap_agent.",
                    UserWarning,
                    stacklevel=4,
                )
            return False
        if already_guarded(original, *self._settings(policy), tool="the agent's run toolsets"):
            return True

        adapter = self
        warned: set[int] = set()

        @functools.wraps(original)
        def guarded_get_toolset(*args: Any, **kwargs: Any) -> Any:
            toolset = original(*args, **kwargs)
            skip = {
                id(candidate)
                for candidate in (
                    kwargs.get("output_toolset"),
                    getattr(agent, "_output_toolset", None),
                )
                if candidate is not None
            }
            report: list[tuple[int, str]] = []
            for output in (kwargs.get("output_toolset"), getattr(agent, "_output_toolset", None)):
                if output is not None:
                    adapter._guard_output_functions(output, policy=policy)
            adapter._walk_toolset(toolset, policy=policy, report=report, seen=set(), skip=skip)
            fresh = [(key, description) for key, description in report if key not in warned]
            warned.update(key for key, _ in fresh)
            adapter._warn_unwrappable([description for _, description in fresh])
            if adapter._deferral is None and adapter._rejections is None:
                return toolset
            # V0.10.29: hands each call's run context to the deferral (a tool_plain tool
            # gets none) and logs the calls pydantic-ai rejects before any tool runs.
            return run_toolset(toolset, tracker=adapter._rejections)

        mark_guarded(guarded_get_toolset, *self._settings(policy), beneath=original)
        agent._get_toolset = guarded_get_toolset
        return True

    def _warn_unwrappable(self, descriptions: list[str]) -> None:
        """Name every toolset the walk could not see into, unless warnings are off."""
        if not descriptions or not self.warn_on_unwrappable:
            return
        warnings.warn(
            f"agent-airlock did not guard {len(descriptions)} PydanticAI toolset(s): "
            f"{', '.join(descriptions)}. These run tools that have no local Python callable "
            "to wrap (an MCP server, an external or deferred toolset); calls through them "
            "are NOT validated by agent-airlock.",
            UserWarning,
            stacklevel=4,
        )

    def _wrap_tools_collection(self, tools: Any, *, policy: SecurityPolicy | None) -> int:
        """Replace every tool's callable with the Airlock-decorated version."""
        count = 0
        if isinstance(tools, dict):
            for name, tool in tools.items():
                tools[name] = self._wrap_one(tool, name=str(name), policy=policy)
                count += 1
        elif isinstance(tools, list):
            for idx, tool in enumerate(tools):
                tools[idx] = self._wrap_one(
                    tool,
                    name=getattr(tool, "name", f"tool_{idx}"),
                    policy=policy,
                )
                count += 1
        else:
            raise AirlockError(
                f"unrecognised tools type {type(tools).__name__}; expected dict or list"
            )
        return count

    def _wrap_one(self, tool: Any, *, name: str, policy: SecurityPolicy | None) -> Any:
        """Replace ``tool.function`` / ``tool.run`` / ``tool`` with a guarded shim.

        The callable a run invokes, ``tool.function_schema.function``, is guarded too,
        whether or not it is the same object as ``tool.function``. A tool whose call path
        is already guarded is left alone (idempotent per tool).
        """
        settings = self._settings(policy)
        if already_guarded(_call_path(tool), *settings, tool=name):
            return tool

        target_attr: str | None = None
        forward: Callable[..., Any] | None = None
        # PydanticAI v1.88+ Tool objects use ``.function`` for the user
        # callable; some older shapes expose ``.run``. Plain callables
        # are wrapped directly.
        for candidate in ("function", "run"):
            attr = getattr(tool, candidate, None)
            if callable(attr):
                target_attr = candidate
                forward = attr
                break
        if forward is None and callable(tool):
            forward = tool
        if forward is None:
            raise AirlockError(
                f"tool {name!r} has no callable attribute (`function`/`run`/__call__); cannot wrap"
            )

        wrapped = (
            forward
            if guarded_with(forward, *settings)
            else _guard_callable(tool, forward, name=name, policy=policy, deferral=self._deferral)
        )
        schema: Any = getattr(tool, "function_schema", None)
        schema_function = getattr(schema, "function", None)
        if schema is not None and callable(schema_function):
            # The run path. Re-pointed to the same shim when it holds the tool's function,
            # and guarded on its own when it holds another callable, which is what runs.
            schema.function = (
                wrapped
                if schema_function is forward
                else _guard_callable(
                    tool, schema_function, name=name, policy=policy, deferral=self._deferral
                )
            )

        if target_attr is not None:
            setattr(tool, target_attr, wrapped)
            return tool
        return wrapped

    def _maybe_attach_output_validate(self, agent: Any) -> None:
        """Sanitise the agent's final output: ``output_validate`` on 1.x, an
        ``output_validator`` on 2.x (0.15.0), and a warning when neither exists.

        PydanticAI 2.x removed ``output_validate``; until 0.15.0 the adapter then only
        warned, and model output went out unmasked. 2.x runs every function registered
        with ``Agent.output_validator`` on the final output and uses what it returns, so
        the sanitiser is registered there, once per agent (a second ``wrap_agent`` finds
        it). :func:`_sanitized_output` keeps the output's type: a string is masked, a
        dict or list masked value by value, a pydantic model rebuilt from its masked dump.

        Without either surface this **warns** rather than returning quietly: believing a
        sanitiser is attached when it is not is worse than knowing it is off.

        It masks what PydanticAI runs output validators on, the final output. Text streamed
        with ``stream_text(delta=True)``, the raw responses of ``stream_responses()`` and
        the message history keep the model's own text (``docs/integrations/pydantic-ai.md``).
        """
        if hasattr(agent, "output_validate"):
            existing = getattr(agent, "output_validate", None)

            def _airlock_output_validate(value: Any) -> Any:
                sanitized = _sanitized_output(value)
                # A user's own output_validate runs on the masked value.
                if callable(existing) and existing is not _airlock_output_validate:
                    return existing(sanitized)
                return sanitized

            agent.output_validate = _airlock_output_validate
            return
        register = getattr(agent, "output_validator", None)
        if callable(register):
            if not _has_output_sanitiser(agent):
                register(_airlock_output_validator)
            return
        warnings.warn(
            "agent-airlock could not attach output sanitisation: this agent has neither "
            "`output_validate` (PydanticAI 1.x) nor `output_validator` (2.x). Tool "
            "arguments are still validated, but model output is NOT sanitised by this "
            "adapter. Pass attach_output_validate=False to silence this, or sanitise output "
            "yourself with agent_airlock.sanitizer.sanitize_output.",
            UserWarning,
            stacklevel=4,
        )

    def _maybe_check_sdk(self, agent: Any) -> None:
        """Raise :class:`PydanticAIMissingError` only for real PydanticAI objects.

        Stubs (test doubles) carrying ``toolsets`` / ``tools`` but no
        real PydanticAI provenance are allowed through — the test
        surface needs to run without the optional dep installed.

        Also emits a :class:`UserWarning` when the installed PydanticAI
        version is outside :data:`SUPPORTED_PYDANTIC_AI_VERSIONS`.
        """
        module = type(agent).__module__
        if not module.startswith("pydantic_ai"):
            return
        try:
            import pydantic_ai as _pai
        except ImportError as exc:
            raise PydanticAIMissingError(_INSTALL_HINT) from exc
        installed = getattr(_pai, "__version__", "unknown")
        if installed not in SUPPORTED_PYDANTIC_AI_VERSIONS:
            warnings.warn(
                f"pydantic-ai {installed} is outside SUPPORTED_PYDANTIC_AI_VERSIONS "
                f"{SUPPORTED_PYDANTIC_AI_VERSIONS}; adapter behaviour is best-effort",
                UserWarning,
                stacklevel=3,
            )


__all__ = [
    "SUPPORTED_PYDANTIC_AI_VERSIONS",
    "PydanticAIAdapter",
    "PydanticAIMissingError",
]
