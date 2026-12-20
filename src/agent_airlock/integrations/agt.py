"""Airlock's argument contract as a policy backend for Microsoft's Agent Governance Toolkit.

The toolkit's ``agent_os.policies.PolicyEvaluator`` takes extra policy backends through
``add_backend()`` (tutorial 08 at v5.0.0, "The ExternalPolicyBackend Protocol"): an object
with a ``name`` property and ``evaluate(context) -> BackendDecision``.
:class:`AirlockPolicyBackend` is one. For each evaluation it reads the tool call in the
toolkit's context and decides it through :class:`~agent_airlock.doors.engine.DecisionEngine`,
the decision the doors and the hook adapters run: the tool's contract, its input JSON
Schema, is checked strictly, a key the contract does not declare is a ghost argument, and
the policy runs as it does at the doors. The tool never runs here; the backend only says
allow or deny. A typed Python function is not taken as a contract: its validators, format
types (``SafePath``, ``HttpUrl``), argument roles and ``@requires`` do not travel through
a JSON Schema, so a schema made from it would admit calls the function refuses.

**What it reads from the context.** ``tool_name``; the arguments under ``tool_args`` (the
key the toolkit's own integrations write, ``BaseIntegration._build_cedar_context``) or
``arguments``, and when both are present they must be equal; and ``action_type``, which,
when present, must be ``tool_call``: the toolkit also asks its evaluator about LangGraph
node executions and Bedrock agent invocations, which are not tool calls. The context's
``agent_id`` is not read as the caller: as for the other in-process adapters, the identity
is the backend's ``agent_id``, else the ``AirlockContext`` around the evaluation.

**Deny by default.** A context the backend cannot read, a tool with no contract, an
escalation with no approver to ask (the policy's ``approver`` is asked inside the check),
and any exception are a deny, never an allow. The deny is ``allowed=False`` itself; it does
not rest on the evaluator reading ``BackendDecision.error``: before the toolkit's #2992 an
errored backend was skipped and the YAML default action applied. A call whose arguments
the gates would change (a stripped ghost argument, a masked secret, a rebound path) is
denied too: the evaluator hands a backend's decision on without its arguments, so the host
would run the call as it was sent. Each refusal the engine did not audit itself gets an
audit record of its own.

**When it is asked** (read from ``PolicyEvaluator._evaluate_flat`` in
agent-governance-toolkit-core 5.0.0): only when no YAML rule matches the context. A
matching rule whose action is ``allow`` or ``audit`` admits the call without this backend
seeing it. The first registered backend's decision is final, so a backend registered
after another is never asked, and once a backend is registered the YAML document's default
action no longer applies to a call that reaches it. The host asks: none of the toolkit's
own framework kernels hands the evaluator a tool call's arguments (CrewAI's asks at kickoff
with no tool name, which this backend refuses), while a kernel's ``pre_execute(ctx,
{"tool_name": ..., "tool_args": ...})`` does. ``AsyncPolicyEvaluator`` runs the backend in
an executor thread, where the ambient ``AirlockContext`` is not seen.

The toolkit is imported when the backend is built, so this module imports without it.
"""

from __future__ import annotations

import contextlib
import json
import time
import warnings
from collections.abc import Mapping, Sequence
from typing import Any

from .._log import structlog
from ..config import AirlockConfig
from ..doors.contract import ToolContract
from ..doors.engine import PolicySource
from ..doors.schema import Verdict
from ..exceptions import AirlockError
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


def _contract_schema(tool: Any, contract: Any, strict: bool) -> dict[str, Any]:
    """A copy of ``contract``, the tool's input JSON Schema, checked as the engine builds it.

    Raises:
        AirlockError: The name or the contract cannot be used.
    """
    if not isinstance(tool, str) or not tool or len(tool) > _MAX_TOOL_NAME:
        raise AirlockError(
            f"a tool name must be a string of 1 to {_MAX_TOOL_NAME} characters, not {tool!r}"
        )
    if not isinstance(contract, Mapping):
        raise AirlockError(
            f"the contract of {tool!r} must be the tool's input JSON Schema, not "
            f"{type(contract).__name__}: a function's validators, format types, argument "
            "roles and decorators do not travel through a schema, so none is taken"
        )
    try:
        copied = json.loads(json.dumps(contract, allow_nan=False))
    except (TypeError, ValueError) as exc:
        raise AirlockError(f"the contract of {tool!r} is not JSON ({exc})") from exc
    ToolContract.from_json_schema(tool, copied, strict=strict)  # raises ContractError
    return dict(copied)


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
            backend's records go.
        agent_id: The caller's identity; left out, the ``AirlockContext`` around the
            evaluation names it.
        agent_roles: The caller's roles, for a policy's role rules.
        strict_contracts: Refuse a contract that uses a keyword the check cannot enforce
            (the default), rather than drop the keyword.
        name: The backend's name, which the toolkit records in its audit entry.

    Raises:
        AgtMissingError: The toolkit is not installed.
        AirlockError: A tool name or contract cannot be used, or ``name`` is empty.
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
    ) -> None:
        self._decision_type = _backend_decision()
        _check_version()
        if not isinstance(name, str) or not name:
            raise AirlockError("the backend's name must be a non-empty string")
        if not isinstance(contracts, Mapping):
            raise AirlockError("contracts must map each tool's name to its contract")
        self._name = name
        self._schemas: Mapping[str, dict[str, Any]] = {
            tool: _contract_schema(tool, contract, strict_contracts)
            for tool, contract in contracts.items()
        }
        self._gate = ToolCallGate(
            policy,
            host="agt",
            config=config,
            agent_id=agent_id,
            agent_roles=tuple(agent_roles),
            strict_contracts=strict_contracts,
            defer_to_host=False,
        )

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
                f"the context carries two different argument sets for '{tool}' "
                "(tool_args and arguments)",
                "agt_context_unreadable",
            )
        arguments = present[0]
        schema = self._schemas.get(tool)
        if schema is None:
            return self._refuse(
                tool,
                f"Airlock holds no argument contract for tool '{tool}'",
                "agt_no_contract",
                block_reason="policy_violation",
                hint="The operator must give the backend this tool's contract",
            )
        verdict = self._gate.check(tool, schema, arguments)
        if verdict.decision != "allow":
            # No deferral is configured, so "ask" cannot come back; denied all the same.
            logger.info("agt_call_refused", tool=tool, decision=verdict.decision)
            if verdict.decision != "deny" or verdict.rule_id == "door_not_admitted":
                # Refusals the engine saw are audited; these two never reached a gate's log.
                self._gate.record(
                    tool,
                    blocked=True,
                    reason=verdict.reason,
                    block_reason=verdict.block_reason or "policy_indeterminate",
                    rule_id=verdict.rule_id or "agt_not_admitted",
                    session_id=None,
                )
            return False, message(verdict), verdict
        if verdict.updated_arguments is not None:
            return self._refuse(
                tool,
                f"the checks would change the arguments of '{tool}', and the toolkit hands "
                "the tool the arguments as they were sent",
                "agt_arguments_changed",
                block_reason="validation_error",
                hint="Send only the arguments the tool declares, with no secret or "
                "personal data in them",
                retryable=True,
            )
        if verdict.shadow_refusals:
            return (
                True,
                f"Airlock: admitted under shadow mode; {len(verdict.shadow_refusals)} "
                "check(s) would have refused the call",
                verdict,
            )
        return True, "Airlock: the call meets its tool's contract and the policy", verdict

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
        """A refusal the engine never audited: recorded, then rendered for the toolkit."""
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
        logger.info("agt_call_refused", tool=tool, rule=rule_id)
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
        with contextlib.suppress(Exception):
            logger.error("agt_backend_failed", error_type=type(exc).__name__)
        try:
            tool = context.get("tool_name") if isinstance(context, Mapping) else None
            named = tool if isinstance(tool, str) and 0 < len(tool) <= _MAX_TOOL_NAME else None
            self._gate.record(
                named or _UNNAMED,
                blocked=True,
                reason="AIRLOCK_BLOCK: Airlock could not check this call, so it is refused",
                block_reason="policy_indeterminate",
                rule_id="agt_error",
                session_id=None,
            )
        except Exception:  # noqa: BLE001 - the deny stands without its record
            with contextlib.suppress(Exception):
                logger.error("agt_backend_unaudited", error_type=type(exc).__name__)


def _elapsed(started: float) -> float:
    return (time.perf_counter() - started) * 1000


def _same_arguments(first: Any, second: Any) -> bool:
    """Whether two argument sets are the same value of the same types, all the way down.

    Python's ``==`` reads ``1``, ``1.0`` and ``True`` (and the keys ``1`` and ``True``) as
    equal, so a context could carry one set the backend checks and another the host runs.
    A key that is not a string, a NaN and two different types are never the same.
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
    if isinstance(first, float) and (first != first or second != second):
        return False
    return bool(first == second)
