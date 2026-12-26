"""Airlock's argument contract as a policy backend for Microsoft's Agent Governance Toolkit.

The toolkit's ``agent_os.policies.PolicyEvaluator`` takes extra policy backends through
``add_backend()`` (tutorial 08 at v5.0.0, "The ExternalPolicyBackend Protocol"): an object
with a ``name`` property and ``evaluate(context) -> BackendDecision``.
:class:`AirlockPolicyBackend` is one. For each evaluation it reads the tool call in the
toolkit's context and decides it through
:class:`~agent_airlock.doors.engine.DecisionEngine`, the decision the doors and the hook
adapters run: the tool's contract, its input JSON Schema, is checked strictly, a key the
contract does not declare is a ghost argument (at the top level, and in a nested object that
declares ``properties``), a ``pattern`` is read as ECMA-262 reads it and as pydantic does (a
value must match both), and the policy runs as it does at the doors: ``data_flow_policy``,
which reads the ``@source`` / ``@sink`` tags of a tool's own function, is refused, and
``capability_policy``, which reads its ``@requires``, is not applied. The tool never runs
here; the backend only says allow or deny. A function or a class is not taken as a contract:
its validators, format types (``SafePath``, ``HttpUrl``), argument roles and ``@requires``
do not travel through a JSON Schema, so a schema made from it would admit calls the function
refuses. Each contract is built when the backend is, as the check builds it, so one the
check cannot build (a ``pattern`` it cannot compile, a key that is not a string) raises then
rather than refusing every call. A policy with an ``effect_guard`` is refused too (when
built, and per call, since each call's policy is read again): the backend never runs the
tool, so it has no result to store for a repeated call id.

**What it reads from the context.** ``tool_name``; the arguments under ``tool_args`` (the
key the toolkit's own integrations write, ``BaseIntegration._build_cedar_context``) or
``arguments``, and when both are present they must be the same JSON value; and
``action_type``, which, when present, must be ``tool_call``: the toolkit also asks its
evaluator about other actions, such as a LangGraph node's execution, which are not tool
calls. The context's ``agent_id`` is not read as the caller: as for the other in-process
adapters, the identity is the backend's ``agent_id``, else the ``AirlockContext`` around the
evaluation.

**Deny by default.** A context the backend cannot read, a tool with no contract, an
escalation with no approver to ask (the policy's ``approver`` is asked inside the check),
and any exception are a deny, never an allow. The deny is ``allowed=False`` itself; it does
not rest on the evaluator reading ``BackendDecision.error``: before the toolkit's #2992 an
errored backend was skipped and the YAML default action applied. A call whose arguments the
gates would change is denied too, before the run records it: the evaluator hands a
backend's decision on without its arguments, so the host would run the call as it was sent.
A ghost argument is refused at step 1 whatever ``unknown_args`` says, a secret an
``argument_secret_guard`` in ``mask`` mode would mask is refused at the policy check, and a
filesystem policy that sets ``bind_resolved_paths`` is refused when the backend is built
(and each call while a policy file's ``[airlock]`` table sets it). Arguments that are not a
JSON value are refused before the check. Each refusal the engine did not audit itself gets
an audit record of its own.

**The run.** A call is decided inside the run of the ``AirlockContext`` around the
evaluation, as the hook adapters decide one (``ToolCallGate``): a ``RunGuard``'s halt latch
and loop history, a sequence guard's trace, an amplification budget's ledger and the other
run state are that run's, shared with the ``@Airlock`` tools called in it, and a refusal the
backend makes itself halts the run when the policy's ``RunGuard`` says so. The toolkit's
context names no session, so with no ``AirlockContext`` around the evaluation a call belongs
to no run, as an ``@Airlock`` call with none: a policy with a ``RunGuard`` refuses it. The
context must be set on the thread that evaluates and name the backend's agent (or no
agent): in an executor thread, a thread the host starts, or under a context naming another
agent than the backend's ``agent_id``, no run is visible, so the halt latch, loop history
and delegation ceiling do not apply and a call can be admitted. ``require_run=True`` refuses
such a call (``agt_no_run``); a policy that relies on run state or delegation should set it.

**When it is asked** (read from ``PolicyEvaluator._evaluate_flat`` in
agent-governance-toolkit-core 5.0.0): only when no YAML rule matches the context. A matching
rule whose action is ``allow`` or ``audit`` admits the call without this backend seeing it.
The first registered backend's decision is final, so a backend registered after another is
never asked, and once a backend is registered the YAML document's default action no longer
applies to a call that reaches it. The host asks, through the evaluator, a kernel's
``pre_execute`` or ``LangGraphKernel.before_tool_call``, which nothing in the toolkit calls
for a tool call; a graph that kernel wraps asks only about its nodes, CrewAI's wrapped crew
asks at kickoff with no tool name, the Agent Framework middleware asks per run with no tool
name, and the OpenAI Agents run hook hands on ``{}``. ``AsyncPolicyEvaluator.evaluate`` runs
the backend in an executor thread, where the ambient ``AirlockContext`` is not seen; from
async code, call ``asyncio.to_thread(evaluator.evaluate_sync, ...)``, which carries it.

The toolkit is imported when the backend is built, so this module imports without it.
"""

from __future__ import annotations

import contextlib
import copy
import dataclasses
import json
import os
import time
import warnings
from collections.abc import Mapping, Sequence
from contextvars import ContextVar
from dataclasses import dataclass, field
from typing import Any

from .._arg_walk import without_arguments
from .._log import structlog
from ..config import AirlockConfig
from ..context import AirlockContext
from ..core import _chain_roles
from ..doors.contract import ContractError, ToolContract
from ..doors.engine import DecisionEngine, PolicySource
from ..doors.schema import Verdict
from ..exceptions import AirlockError
from ..policy import SecurityPolicy
from ..roles import names_with
from ..unknown_args import UnknownArgsMode
from ._engine_hooks import ToolCallGate, message

logger = structlog.get_logger("agent-airlock.integrations.agt")

__all__ = [
    "SUPPORTED_AGT_VERSIONS",
    "AgtMissingError",
    "AirlockPolicyBackend",
]

SUPPORTED_AGT_VERSIONS: tuple[str, ...] = ("5.0.0",)
"""agent-governance-toolkit-core versions this backend has been verified against, through
the toolkit's own ``PolicyEvaluator`` (``tests/integrations/real_sdk/test_agt.py``).
Another version warns once."""

_DISTRIBUTION = "agent-governance-toolkit-core"
_INSTALL_HINT = (
    "agent-governance-toolkit-core is not installed. Install the extra: "
    'pip install "agent-airlock[agt]"'
)
_MAX_TOOL_NAME = 256
_ARGUMENT_KEYS = ("tool_args", "arguments")
_UNNAMED = "<tool>"
_EFFECT_GUARD = (
    "the policy sets an effect_guard, and this backend never runs the tool, so it has no "
    "result to store for a repeated call id"
)
_BOUND_PATHS = (
    "the filesystem policy sets bind_resolved_paths, and the toolkit hands the tool the "
    "arguments as they were sent, so a path cannot be bound to where the check looked"
)
_NO_RUN = (
    "the backend requires the call's run (require_run), and no AirlockContext of its agent "
    "is set around the evaluation"
)


@dataclass
class _Checking:
    """One check, as the backend hands it to the engine's policy read
    (:class:`_BackendEngine`): the call, the arguments its ``secret_ok`` role exempts from
    the argument secret guard, and why the read refused it, if it did."""

    tool: str
    arguments: Mapping[str, Any]
    secret_ok: frozenset[str] = frozenset()
    refused: list[str] = field(default_factory=list)


#: Set around one check by the backend (``_decide``), read by the engine's policy read.
_CHECKING: ContextVar[_Checking | None] = ContextVar("agent_airlock_agt_checking", default=None)

#: ``AirlockConfig`` settings that act around a tool's execution (the network airgap, the
#: sandbox): the backend never runs the tool, so each one set away from its default warns
#: when the backend is built.
_EXECUTION_SETTINGS: tuple[str, ...] = (
    "network_policy",
    "e2b_api_key",
    "sandbox_timeout",
    "sandbox_pool_size",
)

#: A default ``AirlockConfig`` reads from the environment when none is given: a value taken
#: from there was not set for the backend, so it does not warn.
_ENVIRONMENT_DEFAULTS: dict[str, str] = {"e2b_api_key": "E2B_API_KEY"}

#: ``AirlockConfig`` settings that act on a tool's result: the toolkit never hands a
#: backend the result, so each one set away from its default warns when the backend is
#: built. ``known_secrets`` and ``known_secret_env`` still mask audit previews and log lines.
_OUTPUT_SETTINGS: tuple[str, ...] = (
    "sanitize_output",
    "mask_pii",
    "mask_secrets",
    "max_output_chars",
    "pii_locales",
    "strip_hidden_html",
    "withhold_unmaskable_output",
    "output_policy",
    "output_trust_guard",
    "known_secrets",
    "known_secret_env",
)

_VERSION_WARNED = False


class AgtMissingError(AirlockError):
    """``AirlockPolicyBackend`` was built without the Agent Governance Toolkit installed."""


def _backend_decision() -> Any:
    """The toolkit's ``BackendDecision``.

    Raises:
        AgtMissingError: The toolkit is not installed.
    """
    try:
        from agent_os.policies.backends import BackendDecision
    except ImportError as exc:
        raise AgtMissingError(_INSTALL_HINT) from exc
    return BackendDecision


def _check_version() -> None:
    global _VERSION_WARNED
    if _VERSION_WARNED:
        return
    from importlib.metadata import PackageNotFoundError, version

    try:
        installed = version(_DISTRIBUTION)
    except PackageNotFoundError:
        installed = "unknown"
    if installed not in SUPPORTED_AGT_VERSIONS:
        _VERSION_WARNED = True
        warnings.warn(
            f"{_DISTRIBUTION} {installed} is outside SUPPORTED_AGT_VERSIONS "
            f"{SUPPORTED_AGT_VERSIONS}; the backend uses the toolkit's documented "
            "ExternalPolicyBackend protocol, but this version has not been verified",
            UserWarning,
            stacklevel=3,
        )


def _passed(contract: Any) -> str:
    """What was passed as a contract, for the error that refuses it."""
    if isinstance(contract, type):
        return f"the class {contract.__qualname__}"
    if callable(contract):
        named = getattr(contract, "__qualname__", None) or type(contract).__qualname__
        return f"the callable {named}"
    kind = type(contract).__name__
    return f"{'an' if kind[:1].lower() in 'aeiou' else 'a'} {kind}"


def _contract_schema(tool: Any, contract: Any, strict: bool) -> dict[str, Any]:
    """A copy of ``contract``, the tool's input JSON Schema, read as the engine reads it.

    Raises:
        AirlockError: The name or the contract cannot be used.
    """
    if not isinstance(tool, str) or not tool or len(tool) > _MAX_TOOL_NAME:
        raise AirlockError(
            f"a tool name must be a string of 1 to {_MAX_TOOL_NAME} characters, not {tool!r}"
        )
    if not isinstance(contract, Mapping):
        raise AirlockError(
            f"the contract of {tool!r} must be the tool's input JSON Schema, a mapping such "
            f"as {{'type': 'object', 'properties': {{...}}}}, not {_passed(contract)}: the "
            "backend checks what a schema states, and a function's or a class's validators, "
            "format types, argument roles and decorators are not in one"
        )
    where = _non_string_key(contract)
    if where is not None:
        raise AirlockError(
            f"the contract of {tool!r} has a key that is not a string ({where}): its JSON copy "
            "would rename it, or drop it beside a string key of the same text"
        )
    try:
        copied = json.loads(json.dumps(contract, allow_nan=False))
    except (TypeError, ValueError, RecursionError) as exc:
        raise AirlockError(f"the contract of {tool!r} is not JSON ({exc})") from exc
    try:
        ToolContract.from_json_schema(tool, copied, strict=strict)
    except ContractError:
        raise
    except Exception as exc:  # noqa: BLE001 - a nested model's pattern, say: Pydantic's error
        raise _unbuilt(tool, exc) from exc
    return dict(copied)


def _non_string_key(schema: Any) -> str | None:
    """Where in ``schema`` a mapping has a key that is not a string, or None. Walked with a
    stack, so a deep schema cannot exhaust the interpreter's recursion limit here."""
    stack: list[tuple[Any, str]] = [(schema, "(root)")]
    while stack:
        value, where = stack.pop()
        if isinstance(value, Mapping):
            for key, item in value.items():
                if not isinstance(key, str):
                    return f"{where}: {key!r}"
                stack.append((item, f"{where}/{key}"))
        elif isinstance(value, list | tuple):
            stack.extend((item, f"{where}/{index}") for index, item in enumerate(value))
    return None


def _unbuilt(tool: str, exc: Exception) -> AirlockError:
    """The error for a contract the check cannot build (a ``pattern`` its regex engine
    refuses), with the last line of Pydantic's message, which names the cause."""
    lines = [line.strip() for line in str(exc).splitlines() if line.strip()]
    cause = lines[-1] if lines else type(exc).__name__
    return AirlockError(
        f"the contract of {tool!r} does not build into the check: {cause} "
        f"({type(exc).__name__}); every call to the tool would be refused"
    )


def _log(level: str, event: str, **fields: Any) -> None:
    """A log line that never raises: a refusal stands, with its own record, whatever the
    logger does."""
    with contextlib.suppress(Exception):
        getattr(logger, level)(event, **fields)


def _has_effect_guard(policy: Any) -> bool:
    return getattr(policy, "effect_guard", None) is not None


def _binds_paths(config: AirlockConfig) -> bool:
    filesystem = config.filesystem_policy
    return filesystem is not None and bool(filesystem.bind_resolved_paths)


def _would_mask(policy: Any, checking: _Checking) -> bool:
    """Whether the policy's ``argument_secret_guard`` in ``mask`` mode would mask an
    argument of this call (step 2.76), which runs it with the masked value: the toolkit
    would run the value as sent. A finding the guard refuses is left to step 2.76."""
    guard = getattr(policy, "argument_secret_guard", None)
    if guard is None or guard.mode != "mask" or not guard.applies_to(checking.tool):
        return False
    # The arguments step 2.76 reads: every one but those the secret_ok role exempts.
    screened = without_arguments(checking.arguments, checking.secret_ok)
    decision = guard.evaluate(screened, keywords=tuple(checking.arguments))
    return bool(decision.allowed and decision.masked)


def _not_json(arguments: Any) -> str | None:
    """Why ``arguments`` are not a JSON value, or None. The check compares the arguments
    the gates handed on with those sent, as JSON: a value JSON has no form for (bytes, a
    set, a non-finite number) or a key that is not a string would read as changed only
    after the run had counted the call."""
    try:
        # First: it refuses a container that holds itself, which the key walk would not end.
        json.dumps(arguments, allow_nan=False)
    except (TypeError, ValueError, RecursionError) as exc:
        return type(exc).__name__
    where = _non_string_key(arguments)
    if where is not None:
        return f"a key that is not a string at {where}"
    return None


def _unapplicable(policy: Any, config: AirlockConfig, checking: _Checking) -> str | None:
    """What in the call's policy or config the backend cannot apply, or None."""
    if _has_effect_guard(policy):
        return "effect_guard"
    if _binds_paths(config):
        return "bound_paths"
    if _would_mask(policy, checking):
        return "masked"
    return None


def _settings(config: AirlockConfig) -> tuple[Any, ...]:
    """Each field's value, compared by identity to see that a config was changed."""
    return tuple(getattr(config, name) for name in AirlockConfig.__dataclass_fields__)


def _set_away(config: AirlockConfig, name: str) -> bool:
    """Whether ``config`` sets ``name`` away from the field's own default (a config built
    here would read the environment), or from the environment variable it is read from."""
    spec = AirlockConfig.__dataclass_fields__[name]
    factory: Any = spec.default_factory
    default = spec.default if factory is dataclasses.MISSING else factory()
    value = getattr(config, name)
    variable = _ENVIRONMENT_DEFAULTS.get(name)
    if variable is not None and value == os.environ.get(variable):
        return False
    return not (value == default or (not value and not default))


def _warn_unapplied_settings(config: AirlockConfig) -> None:
    """Warn of each execution and output setting (:data:`_EXECUTION_SETTINGS`,
    :data:`_OUTPUT_SETTINGS`) set away from its default. A warning names the setting,
    never its value."""
    for name in _EXECUTION_SETTINGS:
        if _set_away(config, name):
            warnings.warn(
                f"AirlockConfig.{name} does nothing through the Agent Governance Toolkit "
                "backend: it applies to the tool's execution, and the backend never runs "
                "the tool",
                UserWarning,
                stacklevel=3,
            )
    for name in _OUTPUT_SETTINGS:
        if not _set_away(config, name):
            continue
        still = (
            "; it still masks Airlock's audit previews and log lines"
            if name in ("known_secrets", "known_secret_env")
            else ""
        )
        warnings.warn(
            f"AirlockConfig.{name} does nothing to a tool's result through the Agent "
            f"Governance Toolkit backend: the toolkit never hands a backend the result{still}",
            UserWarning,
            stacklevel=3,
        )


class _BackendEngine(DecisionEngine):
    """The engine the backend checks calls with. The toolkit runs a call with the arguments
    as they were sent, so a call whose arguments the gates would change is refused before
    the run records it (its loop history, a sequence guard's trace, an amplification
    budget's ledger, its rate buckets), never admitted with changed arguments:

    - every config it runs under reads ghost arguments as ``UnknownArgsMode.BLOCK``
      (step 1), whatever ``unknown_args`` says: a copy, the host's config left as it is.
      A field the host sets on its config after the build is followed, as ``@Airlock``
      follows it: each check copies the config again when one has changed;
    - a call that an ``argument_secret_guard`` in ``mask`` mode would mask (its ``secret_ok``
      arguments left out, as step 2.76 leaves them) is refused at its policy check (step
      2), as is every call while the config's filesystem policy sets
      ``bind_resolved_paths``;
    - so is a call whose policy sets an ``effect_guard``, before step 6.5 could store
      anything under its call id.

    The proxy's ``@Airlock`` resolves every call's policy here, a policy given as is
    included, so a policy that gains one of these after the backend is built is refused
    too; a ``PolicyFile`` stays the engine's own source, read one load per check. Only the
    proxy asks this, and only inside the backend's check (``_CHECKING`` set); a refusal's
    halt and a digest read the policy without it.
    """

    def __init__(self, policy: PolicySource, **kwargs: Any) -> None:
        super().__init__(policy, **kwargs)
        given = kwargs.get("config")
        self._given: AirlockConfig | None = given
        self._given_settings = _settings(given) if given is not None else ()

    def _placed(self, config: AirlockConfig) -> AirlockConfig:
        # Always a copy, never the host's own object: a host that sets unknown_args on it
        # while a check runs cannot have that check strip a ghost argument.
        blocking = copy.copy(super()._placed(config))
        blocking.unknown_args = UnknownArgsMode.BLOCK
        return blocking

    def check(self, *args: Any, **kwargs: Any) -> Verdict:
        given = self._given
        if given is not None:
            now = _settings(given)
            if len(now) != len(self._given_settings) or any(
                a is not b for a, b in zip(now, self._given_settings, strict=False)
            ):
                # The setter drops the proxies built under the old copy.
                self.config = self._placed(given)
                self._given_settings = now
        return super().check(*args, **kwargs)

    def _resolve(self, context: AirlockContext[Any] | None = None) -> SecurityPolicy | None:
        policy = super()._resolve(context)
        checking = _CHECKING.get()
        if checking is None:
            return policy
        found = _unapplicable(policy, self.config, checking)
        if found is not None:
            checking.refused.append(found)
            raise AirlockError(f"the backend cannot apply this call's {found}")
        return policy


class AirlockPolicyBackend:
    """An Agent Governance Toolkit policy backend that decides tool calls with Airlock.

    Register it with ``PolicyEvaluator.add_backend(backend)``, first or alone (the first
    backend's decision is final).

    Args:
        policy: A ``SecurityPolicy``, or a resolver such as ``PolicyFile``. Since 0.20.0 an
            empty allowlist denies every tool: list the tools, or ``["*"]``.
        contracts: Tool name to contract: the tool's input JSON Schema (an object schema,
            as an MCP server lists it; ``x-airlock-role`` and ``x-airlock`` keywords as at
            the doors). A tool missing here is denied.
        config: The ``AirlockConfig`` the gates run under; its audit log is where the
            backend's records go. Ghost arguments are refused whatever its ``unknown_args``
            says, and each setting that acts on a tool's result (``output_policy``,
            ``output_trust_guard``, ``withhold_unmaskable_output``, ``known_secrets``,
            ``max_output_chars`` and the others in ``_OUTPUT_SETTINGS``) warns when set:
            the toolkit never hands the backend the result.
        agent_id: The caller's identity; left out, the ``AirlockContext`` around the
            evaluation names it.
        agent_roles: The caller's roles, for a policy's role rules.
        strict_contracts: Refuse a contract that uses a keyword the check cannot enforce
            (the default), rather than drop the keyword.
        name: The backend's name, which the toolkit records in its audit entry.
        require_run: Refuse a call when no run of the backend's agent is visible around
            the evaluation (``agt_no_run``): no ``AirlockContext`` set around it on the
            thread that evaluates (``AsyncPolicyEvaluator.evaluate`` runs the backend in an
            executor thread, where none is seen; so does a thread the host starts), or one
            naming another agent than ``agent_id``. Without it such a call is decided in no
            run: the halt latch, loop history and delegation ceiling do not apply to it, and
            it can be admitted. Set it for a policy that relies on run state or delegation.

    Raises:
        AgtMissingError: The toolkit is not installed.
        AirlockError: A tool name or contract cannot be used, ``name`` is empty, the
            policy sets an ``effect_guard``, or the config's filesystem policy sets
            ``bind_resolved_paths`` (a policy or config read later that sets one refuses
            each call instead).
        DoorPolicyError: The policy or config sets ``data_flow_policy``, which reads the
            ``@source`` / ``@sink`` tags of a tool's own function: the backend holds only a
            schema, so it refuses the setting as a door does (a resolver's policy that sets
            it refuses each call instead). ``capability_policy`` is logged as not applied.
    """

    def __init__(
        self,
        policy: PolicySource,
        contracts: Mapping[str, Mapping[str, Any]],
        *,
        config: AirlockConfig | None = None,
        agent_id: str | None = None,
        agent_roles: Sequence[str] = (),
        strict_contracts: bool = True,
        name: str = "airlock",
        require_run: bool = False,
    ) -> None:
        self._decision_type = _backend_decision()
        _check_version()
        if not isinstance(name, str) or not name:
            raise AirlockError("the backend's name must be a non-empty string")
        if not isinstance(contracts, Mapping):
            raise AirlockError("contracts must map each tool's name to its contract")
        self._name = name
        self._require_run = bool(require_run)
        if isinstance(policy, SecurityPolicy) and _has_effect_guard(policy):
            raise AirlockError(f"{_EFFECT_GUARD}: build the backend on a policy without one")
        # A contract is a JSON Schema, never a function: no declaration of the tool's own
        # function reaches the check, so the gates that read them are refused or warned of
        # as at a door, and a pattern is read as a door reads it (ECMA-262 and pydantic).
        self._gate = ToolCallGate(
            policy,
            host="agt",
            config=config,
            agent_id=agent_id,
            agent_roles=tuple(agent_roles),
            strict_contracts=strict_contracts,
            defer_to_host=False,
            sees_declarations=False,
            ecma_patterns=True,
            engine_type=_BackendEngine,
        )
        if _binds_paths(self._gate.config):
            raise AirlockError(
                f"{_BOUND_PATHS}: give the backend a filesystem policy without it (a path is "
                "still checked where it resolves)"
            )
        _warn_unapplied_settings(self._gate.config)
        self._secret_ok: dict[str, frozenset[str]] = {}
        self._schemas: Mapping[str, dict[str, Any]] = {
            tool: self._built(tool, contract, strict_contracts)
            for tool, contract in contracts.items()
        }

    def _built(self, tool: Any, contract: Any, strict: bool) -> dict[str, Any]:
        """``contract`` read, then built as the engine builds it for a call: the validator
        its check runs. So a contract the check cannot build (a ``pattern`` that Pydantic's
        regex engine, which has no lookaround, cannot compile) is refused here, not found
        at the tool's first call.

        Raises:
            AirlockError: The name or the contract cannot be used.
        """
        schema = _contract_schema(tool, contract, strict)
        try:
            _built, proxy = self._gate.engine._tool(tool, schema)
        except Exception as exc:  # noqa: BLE001 - Pydantic's SchemaError, among others
            raise _unbuilt(tool, exc) from exc
        # The arguments step 2.76 leaves out, read from the proxy as core reads them.
        self._secret_ok[tool] = names_with(_chain_roles(proxy), "secret_ok")
        return schema

    @property
    def name(self) -> str:
        """The name the toolkit records for this backend."""
        return self._name

    def evaluate(self, context: dict[str, Any]) -> Any:
        """Decide the tool call ``context`` describes; a ``BackendDecision``. Never raises:
        what cannot be checked is denied (``raw_result["error"]`` names an exception)."""
        started = time.perf_counter()
        try:
            allowed, reason, verdict = self._decide(context)
            raw = verdict.model_dump(mode="json", exclude={"updated_arguments"})
        except Exception as exc:  # noqa: BLE001 - a call that cannot be checked never runs
            self._audit_failure(context, exc)
            return self._decision_type(
                allowed=False,
                action="deny",
                reason="AIRLOCK_BLOCK: Airlock could not check this call, so it is refused",
                backend=self._name,
                raw_result={"decision": "deny", "error": type(exc).__name__},
                evaluation_ms=_elapsed(started),
            )
        return self._decision_type(
            allowed=allowed,
            action="allow" if allowed else "deny",
            reason=reason,
            backend=self._name,
            raw_result=raw,
            evaluation_ms=_elapsed(started),
        )

    def _decide(self, context: Any) -> tuple[bool, str, Verdict]:
        """``(allowed, reason, verdict)`` for one context."""
        if not isinstance(context, Mapping):
            return self._refuse(
                _UNNAMED, "the evaluation context is not a mapping", "agt_context_unreadable"
            )
        tool = context.get("tool_name")
        if not isinstance(tool, str) or not tool or len(tool) > _MAX_TOOL_NAME:
            return self._refuse(
                _UNNAMED,
                f"the context names no tool (tool_name must be a string of 1 to "
                f"{_MAX_TOOL_NAME} characters)",
                "agt_context_unreadable",
            )
        action_type = context.get("action_type", "tool_call")
        if action_type != "tool_call":
            return self._refuse(
                tool,
                "Airlock decides tool calls, and this evaluation's action_type is not 'tool_call'",
                "agt_not_a_tool_call",
                hint="Decide that action with a YAML rule, which the evaluator reads first",
            )
        present = [context[key] for key in _ARGUMENT_KEYS if key in context]
        if not present:
            return self._refuse(
                tool,
                f"the context carries no arguments for '{tool}' (tool_args)",
                "agt_context_unreadable",
            )
        if len(present) == 2 and not _same_arguments(present[0], present[1]):
            return self._refuse(
                tool,
                f"the context carries two argument sets for '{tool}' (tool_args and "
                "arguments) that are not the same JSON value",
                "agt_context_unreadable",
            )
        arguments = present[0]
        problem = _not_json(arguments)
        if problem is not None:
            return self._refuse(
                tool,
                f"the arguments of '{tool}' are not a JSON value ({problem})",
                "agt_context_unreadable",
                hint="Send the arguments as JSON: objects with string keys, arrays, strings, "
                "finite numbers, booleans and null",
            )
        schema = self._schemas.get(tool)
        if schema is None:
            return self._refuse(
                tool,
                f"Airlock holds no argument contract for tool '{tool}'",
                "agt_no_contract",
                block_reason="policy_violation",
                hint="The operator must give the backend this tool's contract",
            )
        if self._require_run and self._gate.host_run() is None:
            return self._refuse(
                tool,
                _NO_RUN,
                "agt_no_run",
                hint="Evaluate inside the run, on its thread: from async code, call "
                "evaluate_sync through asyncio.to_thread",
            )
        checking = _Checking(
            tool,
            arguments if isinstance(arguments, Mapping) else {},
            self._secret_ok.get(tool, frozenset()),
        )
        token = _CHECKING.set(checking)
        try:
            verdict = self._gate.check(tool, schema, arguments)
        finally:
            _CHECKING.reset(token)
        if checking.refused:
            # The engine refused the call at its policy (``policy_resolver_error``, audited)
            # before the run recorded it; this record says why.
            return self._unapplied(tool, checking.refused[0])
        if verdict.decision != "allow":
            # No deferral is configured, so "ask" cannot come back; denied all the same.
            _log("info", "agt_call_refused", tool=tool, decision=verdict.decision)
            if verdict.decision == "deny":
                # Audited by the engine. Its refusal halts the run as the RunGuard says
                # whatever step made it (one made before the policy check, or one that no
                # door's run would halt on, included); a run already halted keeps its
                # first reason. A honeypot's answer (door_not_admitted) does not say which
                # refusal it answered: read as a refusal with no reason, it halts the run
                # of an irreversible tool, as any refusal of one does.
                unsaid = verdict.rule_id == "door_not_admitted"
                self._gate.halt_on_refusal(tool, None if unsaid else verdict.block_reason)
            if verdict.decision != "deny" or verdict.rule_id == "door_not_admitted":
                # Refusals the engine saw are audited; these two never reached a gate's log.
                # A honeypot answered a refusal the engine's check already applied to the
                # run (door_not_admitted), so its record halts nothing again.
                self._gate.record(
                    tool,
                    blocked=True,
                    reason=verdict.reason,
                    block_reason=verdict.block_reason or "policy_indeterminate",
                    rule_id=verdict.rule_id or "agt_not_admitted",
                    session_id=None,
                    halts=verdict.rule_id != "door_not_admitted",
                )
            return False, message(verdict), verdict
        if verdict.updated_arguments is not None:
            # A change the engine's policy read did not foresee (_BackendEngine), refused
            # all the same.
            return self._unapplied(tool, "masked")
        if verdict.shadow_refusals:
            return (
                True,
                f"Airlock: admitted under shadow mode; {len(verdict.shadow_refusals)} "
                "check(s) would have refused the call",
                verdict,
            )
        return True, "Airlock: the call meets its tool's contract and the policy", verdict

    def _unapplied(self, tool: str, found: str) -> tuple[bool, str, Verdict]:
        """The refusal of a call the backend cannot apply its policy or config to."""
        if found == "effect_guard":
            return self._refuse(
                tool,
                _EFFECT_GUARD,
                "agt_effect_guard",
                hint="The operator must resolve this tool's calls to a policy without an "
                "effect_guard",
            )
        if found == "bound_paths":
            return self._refuse(
                tool,
                _BOUND_PATHS,
                "agt_bound_paths",
                hint="The operator must give the backend a filesystem policy without "
                "bind_resolved_paths",
            )
        return self._refuse(
            tool,
            f"the checks would change the arguments of '{tool}', and the toolkit hands "
            "the tool the arguments as they were sent",
            "agt_arguments_changed",
            block_reason="validation_error",
            hint="Send only the arguments the tool declares, with no secret or personal "
            "data in them",
            retryable=True,
        )

    def _refuse(
        self,
        tool: str,
        reason: str,
        rule_id: str,
        *,
        block_reason: str = "policy_indeterminate",
        hint: str = "The operator can find the error in Airlock's log",
        retryable: bool = False,
    ) -> tuple[bool, str, Verdict]:
        """A refusal the engine never audited, or never said why: recorded, then rendered
        for the toolkit."""
        verdict = Verdict(
            request_id="agt",
            decision="deny",
            reason=f"AIRLOCK_BLOCK: {reason}, so it is refused",
            fix_hints=[hint],
            block_reason=block_reason,
            rule_id=rule_id,
            policy_layer="agt",
            retryable=retryable,
            input_digest="",
        )
        _log("info", "agt_call_refused", tool=tool, rule=rule_id)
        self._gate.record(
            tool,
            blocked=True,
            reason=verdict.reason,
            block_reason=block_reason,
            rule_id=rule_id,
            session_id=None,
        )
        return False, message(verdict), verdict

    def _audit_failure(self, context: Any, exc: Exception) -> None:
        """The log line and audit record of a check that raised. Never raises."""
        _log("error", "agt_backend_failed", error_type=type(exc).__name__)
        named: str | None = None
        try:
            tool = context.get("tool_name") if isinstance(context, Mapping) else None
            if isinstance(tool, str) and 0 < len(tool) <= _MAX_TOOL_NAME:
                named = str(tool)
        except Exception:  # noqa: BLE001 - a context that cannot be read is recorded unnamed
            named = None
        try:
            self._gate.record(
                named or _UNNAMED,
                blocked=True,
                reason="AIRLOCK_BLOCK: Airlock could not check this call, so it is refused",
                block_reason="policy_indeterminate",
                rule_id="agt_error",
                session_id=None,
            )
        except Exception:  # noqa: BLE001 - the deny stands without its record
            _log("error", "agt_backend_unaudited", error_type=type(exc).__name__)


def _elapsed(started: float) -> float:
    return (time.perf_counter() - started) * 1000


def _same_arguments(first: Any, second: Any) -> bool:
    """Whether two argument sets are the same JSON value of the same types, all the way down.

    Python's ``==`` reads ``1``, ``1.0`` and ``True`` (and the keys ``1`` and ``True``) as
    equal, and ``0.0`` and ``-0.0`` too, so a context could carry one set the backend checks
    and another the host runs. A key that is not a string, a NaN, two different types and
    any leaf JSON has no form for (a set, bytes) are never the same.
    """
    if type(first) is not type(second):
        return False
    if isinstance(first, Mapping):
        keys = list(first)
        if not all(isinstance(key, str) for key in (*keys, *second)):
            return False
        return set(keys) == set(second) and all(
            _same_arguments(first[key], second[key]) for key in keys
        )
    if isinstance(first, list | tuple):
        return len(first) == len(second) and all(
            _same_arguments(a, b) for a, b in zip(first, second, strict=True)
        )
    if isinstance(first, float):
        # hex() tells -0.0 from 0.0; a NaN is never the same as anything.
        return first == first and second == second and first.hex() == second.hex()
    if first is None or isinstance(first, str | int):
        return bool(first == second)
    return False
