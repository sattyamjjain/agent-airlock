"""Self-healing error response system for Agent-Airlock.

Instead of crashing on validation errors, Airlock returns structured
error responses that help the LLM retry with corrected arguments.
"""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Literal

from pydantic import ValidationError

from ._base_dir import RELATIVE_PATH_HINT
from ._log import structlog
from ._pq import PQ_KEY_EXCHANGE_GROUPS
from .validator import GhostArgumentError, format_validation_error

logger = structlog.get_logger("agent-airlock.self_heal")


class BlockReason(str, Enum):
    """Reasons why a tool call was blocked."""

    VALIDATION_ERROR = "validation_error"
    GHOST_ARGUMENTS = "ghost_arguments"
    POLICY_VIOLATION = "policy_violation"
    RATE_LIMIT = "rate_limit"
    SANDBOX_ERROR = "sandbox_error"
    OUTPUT_SANITIZED = "output_sanitized"
    # V0.3.0 security reasons
    PATH_VIOLATION = "path_violation"
    NETWORK_BLOCKED = "network_blocked"
    # V0.4.0 security reasons
    CAPABILITY_DENIED = "capability_denied"
    # V0.4.1 security reasons
    ENDPOINT_BLOCKED = "endpoint_blocked"
    ANOMALY_DETECTED = "anomaly_detected"
    # V0.8.7 cost-budget reasons
    BUDGET_EXCEEDED = "budget_exceeded"
    # V0.8.74 third-verdict reasons (issue #143). Distinct from POLICY_VIOLATION on
    # purpose: "blocked because nobody could approve it" and "blocked because it is
    # forbidden" are different operational situations, and collapsing them hides a
    # missing approver integration behind a working-looking denial.
    ESCALATION_REQUIRED = "escalation_required"
    ESCALATION_DENIED = "escalation_denied"
    ESCALATION_TIMEOUT = "escalation_timeout"
    # V0.8.86: an operator froze the fleet. Distinct from POLICY_VIOLATION for the same
    # reason the three above are: "an operator halted everything" and "this call is
    # forbidden" need different responses, and collapsing them hides an active incident
    # behind a routine denial.
    KILL_SWITCH = "kill_switch"
    # V0.8.74 resource-amplification reasons (issue #142).
    AMPLIFICATION_EXCEEDED = "amplification_exceeded"
    # V0.8.77 capability-handle reasons (MCP 2026-07-28 / SEP-2567). One per failure mode,
    # because "the integration was never wired up" (HANDLE_NOT_ISSUED on every call) and "an
    # agent is replaying a capability across scopes" (HANDLE_WRONG_SCOPE on some calls) need
    # different responses from whoever reads the log. These are *reasons*, not verdicts: a
    # handle rejection is an ordinary deny, so allow/deny/escalate stays the whole verdict set.
    HANDLE_NOT_ISSUED = "handle_not_issued"
    HANDLE_WRONG_ISSUER = "handle_wrong_issuer"
    HANDLE_WRONG_SCOPE = "handle_wrong_scope"
    HANDLE_EXPIRED = "handle_expired"
    # V0.10.27: the call's OAuth access token was issued for another audience, or the call
    # carried no claims to check (CVE-2026-115413). The credential is wrong, not the call,
    # so it is not a POLICY_VIOLATION.
    TOKEN_AUDIENCE = "token_audience"  # nosec B105 - enum value name, not a credential
    # V0.10.27: the interpreter runs startup hooks no allowlist covers. Like KILL_SWITCH, a
    # condition of the process rather than of the call: no argument change helps.
    STARTUP_HOOK = "startup_hook"
    # V0.10.28: the tool ran, but its result could not be read to be masked (nested too
    # deeply to rebuild), so it was withheld rather than returned unmasked.
    OUTPUT_UNREADABLE = "output_unreadable"
    # V0.10.28: a string argument carried shell syntax, or an installer argument was not a
    # bare version (ToolArgSinkGuard). Unlike a POLICY_VIOLATION the tool is allowed; the
    # value is not, so the caller can retry with a plain one.
    TOOL_ARG_SINK = "tool_arg_sink"
    # V0.10.29: an approval came back unreadable: the approver raised, returned something
    # other than an OversightResponse, or a verdict outside OversightVerdict (the string
    # "grant" included). Not ESCALATION_DENIED: nobody decided, the integration is broken.
    POLICY_INDETERMINATE = "policy_indeterminate"
    # V0.10.29: the call's run was halted by a hard stop or a repeated loop (RunGuard), so
    # no later call in it runs, whatever the call and its own policy.
    RUN_HALTED = "run_halted"
    # V0.10.29: the run tree's depth or turn budget (run_budget) is spent. The calling agent
    # gets it as a failed tool result it can finish on, not a policy refusal: nothing about
    # the call is wrong, the tree has no room left for it.
    RUN_BUDGET_EXHAUSTED = "run_budget_exhausted"
    # V0.10.29: the tool ran, and its output carried text shaped like instructions, so a
    # ToolOutputTrustGuard with on_flag="typed_error" withheld it. Not OUTPUT_SANITIZED:
    # nothing was masked, the whole output is refused, and no placeholder stands in for it.
    OUTPUT_UNTRUSTED = "output_untrusted"
    # V0.10.29: an earlier attempt of this tool_call_id may have taken effect (its
    # response was lost, or it is still running), and the tool is not reversible, so it is
    # not run again (EffectGuard).
    EFFECT_STATUS_UNKNOWN = "effect_status_unknown"

    # V0.10.29: a tool argument carried a secret or personal data (ArgumentSecretGuard).
    # The refusal names the argument and the kind of data, never the value.
    ARGUMENT_SECRET = "argument_secret"  # nosec B105 - enum value name, not a credential

    # 0.13.0: a call guard bound to the policy (SecurityPolicy.guards, step 2.78) refused
    # the call. Its binding id and rule go to rule_id ("<id>:<rule>"), never to the model.
    GUARD_DENIED = "guard_denied"

    # 0.17.0: the tool ran, and its masked result broke the config's OutputPolicy (too large
    # as JSON, not the declared return type, or a confidentiality marker), so it is withheld.
    OUTPUT_REFUSED = "output_refused"

    # 1.3.0: an argument with the path_segment role (an ID the tool puts into a URL path)
    # stepped out of its segment: a separator, a query or fragment mark, a control
    # character or a dot segment, as written or once decoded (step 2.74, CVE-2026-152952).
    # The tool is allowed; the value is not, so a plain ID passes on a retry.
    PATH_SEGMENT_ESCAPE = "path_segment_escape"


#: Whether a refusal with this block reason can pass on a retry, when the reason alone
#: says. A rate limit says only with its reset time, so handle_rate_limit sets it, and a
#: policy violation only when it is a denial of the tool, so the policy step sets it.
_RETRYABLE: dict[BlockReason, bool] = {
    BlockReason.KILL_SWITCH: False,
    BlockReason.STARTUP_HOOK: False,
    BlockReason.BUDGET_EXCEEDED: False,
    BlockReason.AMPLIFICATION_EXCEEDED: False,
    BlockReason.ESCALATION_DENIED: False,
    BlockReason.POLICY_INDETERMINATE: False,
    BlockReason.RUN_HALTED: False,
    BlockReason.RUN_BUDGET_EXHAUSTED: False,
    BlockReason.EFFECT_STATUS_UNKNOWN: False,
    BlockReason.VALIDATION_ERROR: True,
    BlockReason.TOOL_ARG_SINK: True,
    BlockReason.ARGUMENT_SECRET: True,
    BlockReason.PATH_SEGMENT_ESCAPE: True,
}


@dataclass
class AirlockResponse:
    """Structured response from Airlock for blocked or modified calls.

    This response format is designed to be easily parsed by LLMs
    to understand what went wrong and how to fix it.
    """

    success: bool
    status: str
    result: Any = None
    error: str | None = None
    block_reason: BlockReason | None = None
    fix_hints: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    metadata: dict[str, Any] = field(default_factory=dict)
    # Operator-only (V0.10.29): the rule that refused (a deny or escalation pattern, a
    # violation type) and the layer it sits in. Written to the audit record; to_dict()
    # leaves both out, so the model never reads a rule it could probe around.
    rule_id: str | None = None
    policy_layer: str | None = None
    # V0.10.29: whether retrying can help. False when no retry will (a frozen fleet, a
    # spent budget, a denial), True when a corrected or later call can pass (a validation
    # error, a rate limit with its reset time), None when the refusal does not say.
    # Defaults by block reason (_RETRYABLE) when not set.
    retryable: bool | None = None

    def __post_init__(self) -> None:
        """A refusal names its rule and layer even when its maker did not: the block
        reason, and the layer that returns it (``_LAYER_FOR``). It says whether a retry
        can help when its block reason does (``_RETRYABLE``)."""
        if self.block_reason is not None:
            if self.rule_id is None:
                self.rule_id = self.block_reason.value
            if self.policy_layer is None:
                self.policy_layer = _LAYER_FOR.get(self.block_reason, self.block_reason.value)
            if self.retryable is None:
                self.retryable = _RETRYABLE.get(self.block_reason)

    def to_dict(self) -> dict[str, Any]:
        """Convert to dictionary for JSON serialization."""
        data: dict[str, Any] = {
            "success": self.success,
            "status": self.status,
        }

        if self.result is not None:
            data["result"] = self.result

        if self.error:
            data["error"] = self.error

        if self.block_reason:
            data["block_reason"] = self.block_reason.value

        if self.fix_hints:
            data["fix_hints"] = self.fix_hints

        if self.warnings:
            data["warnings"] = self.warnings

        if self.metadata:
            data["metadata"] = (
                {k: v for k, v in self.metadata.items() if k not in _RESOLVED_PATH_DETAILS}
                if self.block_reason is BlockReason.PATH_VIOLATION
                else self.metadata
            )

        if self.retryable is not None:
            data["retryable"] = self.retryable

        return data

    @classmethod
    def success_response(
        cls,
        result: Any,
        warnings: list[str] | None = None,
        metadata: dict[str, Any] | None = None,
    ) -> AirlockResponse:
        """Create a successful response. ``metadata`` carries the output's provenance tag
        when it has one (V0.10.29)."""
        return cls(
            success=True,
            status="completed",
            result=result,
            warnings=warnings or [],
            metadata=metadata or {},
        )

    @classmethod
    def blocked_response(
        cls,
        reason: BlockReason,
        error: str,
        fix_hints: list[str] | None = None,
        metadata: dict[str, Any] | None = None,
        *,
        rule_id: str | None = None,
        policy_layer: str | None = None,
    ) -> AirlockResponse:
        """Create a blocked response with fix hints.

        ``rule_id`` defaults to the block reason and ``policy_layer`` to the layer that
        returns it (``_LAYER_FOR``); both go to the audit record only.
        """
        return cls(
            success=False,
            status="blocked",
            error=error,
            block_reason=reason,
            fix_hints=fix_hints or [],
            metadata=metadata or {},
            rule_id=rule_id,
            policy_layer=policy_layer,
        )


#: The call-path layer each block reason comes from, for the audit record's ``policy_layer``.
_LAYER_FOR: dict[BlockReason, str] = {
    BlockReason.VALIDATION_ERROR: "validation",
    BlockReason.GHOST_ARGUMENTS: "ghost_arguments",
    BlockReason.POLICY_VIOLATION: "policy",
    BlockReason.RATE_LIMIT: "policy",
    BlockReason.SANDBOX_ERROR: "sandbox",
    BlockReason.PATH_VIOLATION: "filesystem",
    BlockReason.NETWORK_BLOCKED: "network",
    BlockReason.CAPABILITY_DENIED: "capability",
    BlockReason.ENDPOINT_BLOCKED: "endpoint",
    BlockReason.BUDGET_EXCEEDED: "budget",
    BlockReason.ESCALATION_REQUIRED: "escalation",
    BlockReason.ESCALATION_DENIED: "escalation",
    BlockReason.ESCALATION_TIMEOUT: "escalation",
    BlockReason.POLICY_INDETERMINATE: "policy",
    BlockReason.AMPLIFICATION_EXCEEDED: "amplification",
    BlockReason.OUTPUT_UNREADABLE: "output",
    BlockReason.GUARD_DENIED: "guard",
    BlockReason.OUTPUT_REFUSED: "output",
}


def is_refusal(result: Any) -> bool:
    """Whether ``result`` is Airlock's own refusal, ``AirlockResponse.to_dict()`` of a block.

    ``status == "blocked"`` is checked as well as ``success``: a tool may itself return a
    dict with ``"success": False``, and that is its result, not a refusal.

    Args:
        result: Whatever an ``@Airlock``-wrapped callable returned.

    Returns:
        True when ``result`` is a dict with ``success`` False and ``status`` "blocked".
    """
    return (
        isinstance(result, dict)
        and result.get("success") is False
        and result.get("status") == "blocked"
    )


def refusal_text(refusal: Mapping[str, Any]) -> str:
    """The text a model reads for a refusal: the error, then the fix hints.

    The ``metadata`` of a refusal is never included. It is for the audit log and the
    operator, and it can carry what a model must not be told (a resolved path, the
    detail an operator attached), so the adapters that return a refusal to a model use
    this one rendering.

    Args:
        refusal: A refusal, as :func:`is_refusal` recognises it.

    Returns:
        ``error`` on the first line, then ``Fix hints:`` and one ``- hint`` line per
        hint when there are any.
    """
    lines = [str(refusal.get("error") or "AIRLOCK_BLOCK: call refused")]
    hints = refusal.get("fix_hints") or []
    if isinstance(hints, str):
        hints = [hints]
    if hints:
        lines.append("Fix hints:")
        lines.extend(f"- {hint}" for hint in hints)
    return "\n".join(lines)


def handle_validation_error(
    error: ValidationError,
    func_name: str,
) -> AirlockResponse:
    """Convert a Pydantic ValidationError into a self-healing response.

    Args:
        error: The Pydantic validation error.
        func_name: Name of the function that was being called.

    Returns:
        AirlockResponse with structured error info and fix hints. A capability-handle
        rejection (V0.8.77) is recognised here and reported with its own
        :class:`BlockReason` instead of the generic ``VALIDATION_ERROR``, so the four
        handle failure modes stay distinguishable in the audit log.
    """
    handle_response = _handle_field_rejection(error, func_name)
    if handle_response is not None:
        return handle_response

    formatted = format_validation_error(error)
    # Once each, in the order the errors came: three surplus positional arguments are one
    # thing to fix, not three. ``metadata.errors`` keeps one hint per error.
    fix_hints = list(dict.fromkeys(err["fix_hint"] for err in formatted["errors"]))

    # Create LLM-friendly error message
    error_summary = "; ".join(f"{err['field']}: {err['message']}" for err in formatted["errors"])

    return AirlockResponse.blocked_response(
        reason=BlockReason.VALIDATION_ERROR,
        error=f"AIRLOCK_BLOCK: Tool '{func_name}' validation failed. {error_summary}",
        fix_hints=fix_hints,
        metadata={
            "function": func_name,
            "error_count": formatted["error_count"],
            "errors": formatted["errors"],
        },
    )


#: ``HandleRejectionReason`` value -> ``BlockReason``. Written out rather than derived from
#: the string values so that renaming one enum without the other fails at import of the test
#: that walks this map, instead of silently falling back to a generic block reason.
_HANDLE_BLOCK_REASONS: dict[str, BlockReason] = {
    "handle_not_issued": BlockReason.HANDLE_NOT_ISSUED,
    "handle_wrong_issuer": BlockReason.HANDLE_WRONG_ISSUER,
    "handle_wrong_scope": BlockReason.HANDLE_WRONG_SCOPE,
    "handle_expired": BlockReason.HANDLE_EXPIRED,
}

#: What the model should do about each failure mode. A handle rejection is one of the few
#: blocks where retrying the *same* call is always wrong: the value is a capability, so the
#: fix is always to obtain a different one, never to reformat this one.
_HANDLE_FIX_HINTS: dict[str, str] = {
    "handle_not_issued": (
        "This handle was not issued in this run. Call the tool that mints it and pass the "
        "value that call returned — do not reuse a handle from an earlier run, a transcript, "
        "or another tool's output."
    ),
    "handle_wrong_issuer": (
        "This handle came from a different tool than this parameter accepts. Mint one from "
        "the issuer this parameter declares."
    ),
    "handle_wrong_scope": (
        "This handle was issued for a different scope. Mint a handle for the scope this tool "
        "operates on; a handle is not transferable between scopes."
    ),
    "handle_expired": (
        "This handle has expired. Mint a fresh one; an expired handle cannot be replayed."
    ),
}


def _handle_field_rejection(
    error: ValidationError,
    func_name: str,
) -> AirlockResponse | None:
    """Return a handle-specific response, or ``None`` if this is ordinary validation failure.

    A ``HandleField`` rejection arrives here wrapped in a Pydantic ``ValidationError``,
    because the check runs as an ``AfterValidator`` — which is the point: the capability
    check rides the validation path that already exists rather than adding a gate beside it.
    Unwrapping it back into a structured reason is what keeps the audit record specific.

    ``None`` is the common case and is not a degraded one; the caller falls through to the
    generic formatter.
    """
    from .handles import handle_rejection_from

    errors = error.errors()
    for err in errors:
        ctx = err.get("ctx") or {}
        rejection = handle_rejection_from(ctx.get("error"), err.get("msg", ""))
        if rejection is None:
            continue

        reason = rejection.reason.value
        field_path = ".".join(str(loc) for loc in err["loc"]) or (rejection.field_name or "handle")
        fix_hints = [_HANDLE_FIX_HINTS.get(reason, "Obtain a valid handle and retry.")]

        # `block_reason` can only hold one value, and a capability failure is the one worth
        # surfacing — mixing a type error into it would dilute a security signal. But the
        # other errors must not vanish silently, or the model fixes the handle, retries, and
        # discovers the rest one round trip at a time.
        others = len(errors) - 1
        if others:
            fix_hints.append(
                f"{others} other validation error(s) on this call are not shown while the "
                f"handle is invalid; they will be reported once a valid handle is supplied."
            )

        return AirlockResponse.blocked_response(
            reason=_HANDLE_BLOCK_REASONS.get(reason, BlockReason.VALIDATION_ERROR),
            error=(
                f"AIRLOCK_BLOCK: Tool '{func_name}' refused the capability handle in "
                f"'{field_path}'. {rejection}"
            ),
            fix_hints=fix_hints,
            metadata={
                "function": func_name,
                "field": field_path,
                "other_error_count": others,
                **rejection.audit_event,
            },
        )
    return None


def handle_ghost_argument_error(
    error: GhostArgumentError,
) -> AirlockResponse:
    """Convert a GhostArgumentError into a self-healing response.

    Args:
        error: The ghost argument error.

    Returns:
        AirlockResponse with info about unknown arguments.
    """
    ghost_list = ", ".join(sorted(error.ghost_args))
    fix_hints = [
        f"Remove these unknown arguments: {ghost_list}",
        "Check the function signature for valid parameter names",
    ]

    return AirlockResponse.blocked_response(
        reason=BlockReason.GHOST_ARGUMENTS,
        error=f"AIRLOCK_BLOCK: Unknown arguments detected: {ghost_list}",
        fix_hints=fix_hints,
        metadata={
            "function": error.func_name,
            "ghost_arguments": sorted(error.ghost_args),
        },
    )


_CONTINUE_OR_TELL = "Continue without it, or tell the user"

#: What the model should do about a policy denial, by ``PolicyViolation.violation_type``.
#: Each says whether a retry can help: told only "not permitted", a model retries with
#: other arguments, and no argument changes any of these verdicts.
_POLICY_FIX_HINTS: dict[str, list[str]] = {
    "tool_denied": [
        "This tool is not permitted whatever the arguments; do not retry it",
        f"{_CONTINUE_OR_TELL} it is not permitted",
    ],
    "tool_not_allowed": [
        "This tool is not permitted whatever the arguments; do not retry it",
        f"{_CONTINUE_OR_TELL} it is not permitted",
    ],
    "time_restricted": [
        "This tool is permitted only during its allowed time window; retrying now will not help",
        f"{_CONTINUE_OR_TELL} when it is available",
    ],
    "agent_required": [
        "This tool requires an agent identity and this call carried none; changing the "
        "arguments will not help",
        _CONTINUE_OR_TELL,
    ],
    "role_required": [
        "This tool requires a role this agent does not hold; changing the arguments will not help",
        _CONTINUE_OR_TELL,
    ],
    "reauth_required": [
        "The host must authorize this call before it can run; changing the arguments will not help",
        _CONTINUE_OR_TELL,
    ],
    "sink_after_untrusted_source": [
        "This tool acts outward, and this run has read content from outside it; the host "
        "must review the run before any outward action. Changing the arguments will not help",
        _CONTINUE_OR_TELL,
    ],
    "sink_outside_run": [
        "This tool acts outward and the call belongs to no run, so what the run has read "
        "cannot be checked; changing the arguments will not help",
        _CONTINUE_OR_TELL,
    ],
    "loop_detected": [
        "You have made the same calls in the same order several times in a row; they are "
        "not getting you closer to the goal",
        "Change your approach, or stop and tell the user what is blocking you. One more "
        "repeat ends this run",
    ],
    "shell_command_denied": [
        "This command is not permitted, however it is wrapped or phrased; do not retry it",
        _CONTINUE_OR_TELL,
    ],
    "shell_command_unanalyzable": [
        "Write the command as plain words: no command substitution, inline code (-c, -e) or "
        "program read from a pipe; a command that cannot be checked is refused",
        _CONTINUE_OR_TELL,
    ],
    "run_guard_outside_run": [
        "This tool is under a run guard and the call belongs to no run, so it cannot be "
        "checked against the run; changing the arguments will not help",
        _CONTINUE_OR_TELL,
    ],
    "pq_key_exchange_required": [
        "This tool runs only over a transport whose host declared a post-quantum hybrid key "
        "exchange, and this call's host has not declared one; changing the arguments will "
        "not help",
        "The host declares it on the call's context metadata, never in a tool argument: "
        "AirlockContext(metadata={'transport': {'key_exchange': GROUP}}), GROUP being the "
        "group the connection negotiated (Python 3.15's ssl.SSLSocket.group(), the TLS "
        "library's negotiated group, or the SSH key exchange)",
        "Accepted groups, in any case: "
        + ", ".join(sorted(PQ_KEY_EXCHANGE_GROUPS, key=str.casefold)),
        _CONTINUE_OR_TELL,
    ],
}

_DEFAULT_POLICY_FIX_HINTS = [
    "This operation is not permitted by the current security policy",
    "Contact the administrator if you believe this is an error",
]


def handle_policy_violation(
    func_name: str,
    policy_name: str,
    reason: str,
    *,
    violation_type: str | None = None,
) -> AirlockResponse:
    """Create a response for policy violations.

    Args:
        func_name: Name of the function that was blocked.
        policy_name: Name of the policy that was violated.
        reason: The reason, as the model may read it. It reaches the model: pass one that
            names no deny glob (``core`` drops the ``denied_tools`` pattern a
            ``tool_denied`` message quotes; ``on_blocked`` and the log keep it).
        violation_type: ``PolicyViolation.violation_type``, which picks hints that say
            whether a retry can help. Without one, the hints are generic.

    Returns:
        AirlockResponse explaining the policy violation.
    """
    metadata: dict[str, Any] = {
        "function": func_name,
        "policy": policy_name,
        "violation_reason": reason,
    }
    if violation_type is not None:
        metadata["violation_type"] = violation_type
    return AirlockResponse.blocked_response(
        reason=BlockReason.POLICY_VIOLATION,
        error=f"AIRLOCK_BLOCK: Policy violation for '{func_name}'. {reason}",
        fix_hints=list(_POLICY_FIX_HINTS.get(violation_type or "", _DEFAULT_POLICY_FIX_HINTS)),
        metadata=metadata,
    )


def handle_capability_denied(
    func_name: str,
    *,
    missing: Sequence[str],
    denied: Sequence[str],
) -> AirlockResponse:
    """Create a response for a tool whose declared capabilities the policy does not allow.

    The refusal is about what the tool does (its ``@requires`` declaration), not how it was
    called, so the hints say that no argument change helps. Until 0.10.25 this refusal
    carried no hints and no ``AIRLOCK_BLOCK`` prefix.

    Args:
        func_name: Name of the function that was blocked.
        missing: Capabilities the tool requires that the policy does not grant.
        denied: Capabilities the tool requires that the policy explicitly denies.

    Returns:
        AirlockResponse with ``block_reason=CAPABILITY_DENIED``.
    """
    parts: list[str] = []
    if denied:
        parts.append(f"the policy denies: {', '.join(denied)}")
    if missing:
        parts.append(f"the policy does not grant: {', '.join(missing)}")
    needed = "; ".join(parts) or "the policy does not allow"
    return AirlockResponse.blocked_response(
        reason=BlockReason.CAPABILITY_DENIED,
        error=f"AIRLOCK_BLOCK: Tool '{func_name}' requires capabilities {needed}",
        fix_hints=[
            f"This tool needs capabilities {needed}",
            "Changing the arguments will not help: the refusal is about what the tool "
            "does, not how it was called",
            "Use a tool that does not need these capabilities, or tell the user",
        ],
        metadata={
            "function": func_name,
            "missing_capabilities": list(missing),
            "denied_capabilities": list(denied),
        },
    )


def handle_capability_needs_sandbox(
    func_name: str, *, capabilities: Sequence[str]
) -> AirlockResponse:
    """Create a response for a tool whose capabilities the policy grants only inside a sandbox.

    ``CapabilityPolicy.require_sandbox_for`` names the capabilities that may run only in a
    sandbox. Until 0.10.33 the call path never read it (only ``airlock scan-tools`` did), so a
    tool requiring one ran in-process. The refusal is about where the tool runs, so the hints
    say that no argument change helps.

    Args:
        func_name: Name of the function that was blocked.
        capabilities: The tool's capabilities that the policy requires a sandbox for.

    Returns:
        AirlockResponse with ``block_reason=CAPABILITY_DENIED``.
    """
    named = ", ".join(capabilities)
    return AirlockResponse.blocked_response(
        reason=BlockReason.CAPABILITY_DENIED,
        error=(
            f"AIRLOCK_BLOCK: Tool '{func_name}' requires {named}, which the policy allows only "
            "in a sandbox, and this tool is not sandboxed"
        ),
        fix_hints=[
            f"This tool needs {named}, which may run only with sandbox=True",
            "Changing the arguments will not help: the refusal is about where the tool runs",
            "Use a tool that does not need these capabilities, or tell the user",
        ],
        metadata={
            "function": func_name,
            "sandbox_required_capabilities": list(capabilities),
        },
    )


def handle_effect_status_unknown(
    func_name: str,
    *,
    status: str,
    idempotency_key: str,
) -> AirlockResponse:
    """Create a response for a call an earlier attempt may already have carried out.

    Args:
        func_name: Name of the tool.
        status: The earlier attempt's status in the effect store (``pending`` or
            ``unknown``).
        idempotency_key: The call's idempotency key, which the backend can be asked
            about.

    Returns:
        AirlockResponse that tells the caller not to retry.
    """
    return AirlockResponse.blocked_response(
        reason=BlockReason.EFFECT_STATUS_UNKNOWN,
        error=(
            f"AIRLOCK_BLOCK: an earlier attempt of '{func_name}' with this tool_call_id may "
            f"already have taken effect (its outcome is {status}), and the tool is not "
            "reversible, so it is not run again"
        ),
        fix_hints=[
            "Do not retry this call: an earlier attempt may already have taken effect",
            f"Ask the backend whether idempotency key {idempotency_key} was applied",
            "If it was not, make a new tool call, which carries a new tool_call_id",
        ],
        metadata={"function": func_name, "effect_status": status},
    )


def handle_effect_result_withheld(func_name: str, *, arguments: Sequence[str]) -> AirlockResponse:
    """Create a response for a repeat of a call that ran, whose stored result is not returned
    because nothing shows it belongs to this call.

    Args:
        func_name: Name of the tool.
        arguments: The arguments holding an object whose value cannot be read, or an attribute
            the call's key does not count; empty when the record is one an earlier release
            wrote without reading every argument's value.

    Returns:
        AirlockResponse that says the call already ran, naming no argument's value.
    """
    if arguments:
        named = ", ".join(map(repr, arguments))
        why = f"argument {named} holds an object or an attribute that its record does not tell"
        hint = (
            f"The tool's author can take {named} from the call's context or a closure instead "
            "of an argument, and repeated calls then get the stored result"
        )
    else:
        why = "its record was written by an earlier release that did not read every value"
        hint = "Only records written before the upgrade are withheld for this reason"
    return AirlockResponse.blocked_response(
        reason=BlockReason.POLICY_VIOLATION,
        error=(
            f"AIRLOCK_BLOCK: '{func_name}' already ran under this tool_call_id, and its stored "
            f"result is not returned: {why}, so nothing shows that this is the same call"
        ),
        fix_hints=["Do not repeat this call: it already ran and took effect", hint],
        metadata={"function": func_name, "effect_status": "committed", "policy": "EffectGuard"},
    )


def handle_argument_secret(
    func_name: str,
    *,
    argument: str | None,
    kinds: tuple[str, ...],
    detail: str,
) -> AirlockResponse:
    """Create a response for a call whose arguments carry a secret or personal data.

    Args:
        func_name: Name of the tool.
        argument: The argument, or its nested place, that carried the data.
        kinds: The kinds of data found (``api_key``, ``email``, ...), never the value.
        detail: The guard's reason, which names no value.

    Returns:
        AirlockResponse naming the argument and the kinds of data.
    """
    return AirlockResponse.blocked_response(
        reason=BlockReason.ARGUMENT_SECRET,
        error=f"AIRLOCK_BLOCK: Tool '{func_name}' blocked by ArgumentSecretGuard: {detail}",
        fix_hints=[
            "Leave secrets and personal data out of tool arguments; they reach the tool "
            "and whatever it stores",
            "If the tool needs a credential, it should read it from its own configuration",
        ],
        metadata={"function": func_name, "argument": argument, "kinds": list(kinds)},
    )


def handle_amplification_exceeded(
    func_name: str,
    *,
    reason: str,
    run_call_count: int,
    baseline_calls: int | None,
    amplification_ratio: float | None,
    verdict: str,
) -> AirlockResponse:
    """Create a response for a run that exceeded its amplification budget.

    Args:
        func_name: Name of the function that tripped the budget.
        reason: Human-readable explanation from the guard.
        run_call_count: Calls recorded for the run, including this one.
        baseline_calls: The policy's declared baseline, when set.
        amplification_ratio: ``run_call_count / baseline_calls``, when computable.
        verdict: The :class:`~agent_airlock.amplification.AmplificationVerdict` value.

    Returns:
        AirlockResponse explaining the amplification block.
    """
    unconfigured = verdict == "unconfigured"
    fix_hints = (
        [
            "Amplification checking is enabled but no threshold is set",
            "Set AmplificationBudget(max_calls_per_run=N), max_wall_seconds=S, or "
            "max_amplification_ratio=R with baseline_calls_per_run=B",
            "Blocked deny-by-default: a budget that cannot fire is not a budget",
        ]
        if unconfigured
        else [
            "This run made more tool calls than its declared budget allows",
            "If the extra calls are legitimate, raise the budget; if not, the run may "
            "have been recruited into a detour (arXiv:2608.12273)",
            "Use action='warn' to record the ratio without blocking while you establish a baseline",
        ]
    )

    return AirlockResponse.blocked_response(
        reason=BlockReason.AMPLIFICATION_EXCEEDED,
        error=f"AIRLOCK_BLOCK: '{func_name}' — {reason}",
        fix_hints=fix_hints,
        metadata={
            "function": func_name,
            "amplification_verdict": verdict,
            "run_call_count": run_call_count,
            "run_baseline_calls": baseline_calls,
            "run_amplification_ratio": amplification_ratio,
        },
    )


def handle_run_halted(func_name: str, *, halt_reason: str) -> AirlockResponse:
    """Create a response for a call in a run a ``RunGuard`` halted (V0.10.29).

    Args:
        func_name: Name of the function that was refused.
        halt_reason: What halted the run (the first refusal that did).

    Returns:
        AirlockResponse with ``block_reason=RUN_HALTED``.
    """
    return AirlockResponse.blocked_response(
        reason=BlockReason.RUN_HALTED,
        error=(
            f"AIRLOCK_BLOCK: this run was halted ({halt_reason}), so '{func_name}' and every "
            "later call in it are refused"
        ),
        fix_hints=[
            "The run was stopped after a hard stop; no call in it will run, whatever the arguments",
            "Stop and tell the user. The host has to review the run and start a new one",
        ],
        metadata={"function": func_name, "halt_reason": halt_reason},
    )


def handle_run_budget_exhausted(func_name: str, *, kind: str) -> AirlockResponse:
    """Create a response for a nested run the run tree's budget has no room for (V0.10.29).

    Args:
        func_name: Name of the tool whose nested run was refused.
        kind: ``"depth"`` or ``"turns"``: what ran out.

    Returns:
        AirlockResponse with ``block_reason=RUN_BUDGET_EXHAUSTED``.
    """
    spent = "no nested run is left" if kind == "depth" else "no turn is left"
    return AirlockResponse.blocked_response(
        reason=BlockReason.RUN_BUDGET_EXHAUSTED,
        error=f"AIRLOCK_BLOCK: '{func_name}' did not run: {spent} in this run's budget",
        fix_hints=[
            f"The run's {kind} budget is spent, so retrying will not help",
            "Finish the task with what you have, or report what is left to do",
        ],
        metadata={"function": func_name, "budget": kind},
    )


def handle_output_untrusted(
    func_name: str, *, verdicts: Sequence[str], fix_hints: Sequence[str], aborted: bool
) -> AirlockResponse:
    """Create a response for a tool output the trust guard flagged (V0.10.29).

    Args:
        func_name: Name of the tool whose output was withheld.
        verdicts: The signals that fired (``override_directive``, ``fenced_command``, ...).
        fix_hints: The guard's own hints for the flagged output.
        aborted: Whether the guard halted the run too (``on_flag="abort"``).

    Returns:
        AirlockResponse with ``block_reason=OUTPUT_UNTRUSTED``, or ``RUN_HALTED`` when the
        run was halted.
    """
    found = ", ".join(verdicts) or "instructions"
    if aborted:
        return AirlockResponse.blocked_response(
            reason=BlockReason.RUN_HALTED,
            error=(
                f"AIRLOCK_BLOCK: '{func_name}' returned text shaped like instructions "
                f"({found}), so its output was withheld and this run was halted"
            ),
            fix_hints=[
                "No call in this run will run any more, whatever the arguments",
                "Stop and tell the user. The host has to review the run and start a new one",
            ],
            metadata={"function": func_name, "verdicts": list(verdicts)},
        )
    return AirlockResponse.blocked_response(
        reason=BlockReason.OUTPUT_UNTRUSTED,
        error=(
            f"AIRLOCK_BLOCK: '{func_name}' returned text shaped like instructions ({found}), "
            "so its output was withheld"
        ),
        fix_hints=[
            *fix_hints,
            "Calling the tool again with the same arguments returns the same output: do "
            "not retry it for this. Go on without it, or tell the user",
        ],
        metadata={"function": func_name, "verdicts": list(verdicts)},
    )


def handle_lease_scope_denied(
    func_name: str, *, argument: str, capability: str, reason: str
) -> AirlockResponse:
    """Create a response for an argument outside the caller's capability leases (V0.10.29).

    Args:
        func_name: Name of the function that was blocked.
        argument: The ``@lease_scoped`` argument.
        capability: The capability its leases are held for.
        reason: Why it was refused, as the model may read it (no lease target named).

    Returns:
        AirlockResponse with ``block_reason=CAPABILITY_DENIED``.
    """
    return AirlockResponse.blocked_response(
        reason=BlockReason.CAPABILITY_DENIED,
        error=f"AIRLOCK_BLOCK: '{func_name}' argument '{argument}' refused: {reason}",
        fix_hints=[
            f"Pass a '{argument}' within the {capability} leases this agent holds",
            "If the task needs another target, tell the user: only the host can grant a lease",
        ],
        metadata={
            "function": func_name,
            "argument": argument,
            "capability": capability,
            "violation_type": "lease_scope",
        },
    )


def _argument_hints(cause: str, arguments: Sequence[str]) -> list[str]:
    """The hints of an escalated call refused over its arguments, not an approver's answer."""
    if cause == "changed":
        return [
            "The arguments were changed after they were approved, so the call was not run",
            "Call again with the arguments it should run with; they are approved anew",
        ]
    if not arguments:
        return ["Send arguments that nest less deeply and do not contain themselves"]
    named = ", ".join(map(repr, arguments))
    return [
        f"The tool's author can take {named} from the call's context or a closure instead of "
        "an argument, or accept plain values (text, numbers, lists) and build it in the tool",
        "If the argument is a dataclass that takes undeclared keys, declare them as its fields",
        "Do not retry the same call; no approver was asked, and none could approve it",
    ]


def handle_escalation(
    func_name: str,
    *,
    reason: str,
    rule: str,
    outcome: Literal["no_approver", "denied", "timeout", "indeterminate"],
    detail: str = "",
    approver: str | None = None,
    cause: Literal["approver", "arguments", "changed"] = "approver",
    arguments: Sequence[str] = (),
) -> AirlockResponse:
    """Create a response for a call that escalated and did not come back approved.

    Args:
        func_name: Name of the function that was held.
        reason: The operator-authored reason from the matching escalation rule.
        rule: The ``escalate_tools`` pattern that fired.
        outcome: Why the call is blocked. ``"no_approver"`` means the policy escalated
            with nothing registered to escalate to — a **configuration** failure, and the
            reason this helper exists as its own block reason rather than reusing
            ``POLICY_VIOLATION``. ``"indeterminate"`` means nothing that can be read as an
            approval of this call exists (``POLICY_INDETERMINATE``); ``cause`` says why.
        detail: Free-form detail from the approver, when there was one.
        approver: Identifier of the human/system that decided, when known.
        cause: Under ``"indeterminate"``, what the hints are about: the approver's answer,
            arguments no approval can be bound to, or arguments that changed after they
            were approved.
        arguments: Under ``cause="arguments"``, the ones holding an object whose value
            cannot be read; empty when the arguments nest too deep or contain themselves.

    Returns:
        AirlockResponse explaining the escalation outcome, naming no argument's value.
    """
    block_reason = {
        "no_approver": BlockReason.ESCALATION_REQUIRED,
        "denied": BlockReason.ESCALATION_DENIED,
        "timeout": BlockReason.ESCALATION_TIMEOUT,
        "indeterminate": BlockReason.POLICY_INDETERMINATE,
    }[outcome]

    # The rule (an escalate_tools glob) is the operator's: it goes to the audit record as
    # rule_id, not into the text the model reads (until 0.10.29 both quoted it).
    if outcome == "no_approver":
        error = (
            f"AIRLOCK_BLOCK: '{func_name}' requires human approval ({reason}) "
            f"but no approver is registered on the policy. Blocked deny-by-default."
        )
        fix_hints = [
            "This call needs human approval and the policy has no approver wired up",
            "Register one: SecurityPolicy(..., approver=my_approver) — see "
            "agent_airlock.oversight.Approver",
            "Do not retry; this is a configuration gap, not a transient failure",
        ]
    elif outcome == "denied":
        error = f"AIRLOCK_BLOCK: '{func_name}' was denied by human approval ({reason}). {detail}"
        fix_hints = [
            "A human reviewed this call and declined it",
            "Do not retry the same call; ask the operator why it was declined",
        ]
    elif outcome == "indeterminate" and cause != "approver":
        error = f"AIRLOCK_BLOCK: '{func_name}' requires approval ({reason}). {detail}"
        fix_hints = _argument_hints(cause, arguments)
    elif outcome == "indeterminate":
        error = (
            f"AIRLOCK_BLOCK: the approval for '{func_name}' could not be read ({reason}). {detail}"
        )
        fix_hints = [
            "The approver integration answered with something that is not an approval",
            "Retrying will not help until the approver integration is fixed",
            "Blocked rather than allowed, because an unreadable answer is not consent",
        ]
    else:
        error = f"AIRLOCK_BLOCK: human approval for '{func_name}' timed out ({reason}). {detail}"
        fix_hints = [
            "The approval request was not answered in time",
            "Blocked rather than allowed, because an unanswered gate is not consent",
        ]

    return AirlockResponse.blocked_response(
        reason=block_reason,
        error=error,
        fix_hints=fix_hints,
        metadata={
            "function": func_name,
            "escalation_reason": reason,
            "escalation_outcome": outcome,
            "approver": approver,
            "detail": detail,
        },
        rule_id=rule,
        policy_layer="escalation",
    )


def handle_rate_limit(
    func_name: str,
    limit: str,
    reset_seconds: int,
) -> AirlockResponse:
    """Create a response for rate limit violations.

    Args:
        func_name: Name of the function that was rate limited.
        limit: The rate limit that was exceeded (e.g., "100/hour").
        reset_seconds: Seconds until the rate limit resets.

    Returns:
        AirlockResponse with rate limit info.
    """
    response = AirlockResponse.blocked_response(
        reason=BlockReason.RATE_LIMIT,
        error=f"AIRLOCK_BLOCK: Rate limit exceeded for '{func_name}'.",
        fix_hints=[
            f"Rate limit is {limit}",
            f"Wait {reset_seconds} second{'' if reset_seconds == 1 else 's'} before retrying",
        ],
        metadata={
            "function": func_name,
            "limit": limit,
            "reset_seconds": reset_seconds,
        },
    )
    # A retry after reset_seconds can pass (V0.10.29).
    response.retryable = True
    return response


#: ``PathValidationError.details`` keys kept out of the model-visible metadata: the deny
#: pattern that matched and where the refused symlink sits. A refusal reaches a model whose
#: context may be attacker-influenced; a deny list is incomplete by nature, and publishing
#: its coverage helps a search for the gaps. ``on_blocked`` still gets the full message.
_WITHHELD_PATH_DETAILS = frozenset({"pattern", "symlink_location"})

#: (1.3.7) Path-refusal details :meth:`AirlockResponse.to_dict` leaves out: where the path
#: resolved to tells the model where a symlink leads. They stay on ``metadata`` for the
#: host, and step 3 logs them.
_RESOLVED_PATH_DETAILS = frozenset({"resolved_path"})

#: Path refusals whose hints need nothing from the refusal's details.
_STATIC_PATH_FIX_HINTS: dict[str, list[str]] = {
    "denied_pattern": [
        "This path matches a protected location; choose a different file",
        "If the task needs this exact file, tell the user it is protected",
    ],
    "symlink_detected": [
        "This path goes through a symbolic link, which this tool does not follow; use a "
        "path with no symbolic link in it",
    ],
    "invalid_path": [
        "This path contains a NUL byte, which no real path contains; remove it",
    ],
    "path_not_found": [
        "This path does not exist; check the name",
    ],
    # (1.3.10) a door's host named no working directory to read a relative path under
    "relative_path": [RELATIVE_PATH_HINT],
}


def _path_fix_hints(violation_type: str, details: dict[str, Any]) -> list[str]:
    """The hints for one path refusal, by ``PathValidationError.violation_type``.

    They name the allowed roots (the space the model may use) and never the deny pattern
    or symlink location (the space it may not).
    """
    if violation_type in _STATIC_PATH_FIX_HINTS:
        return list(_STATIC_PATH_FIX_HINTS[violation_type])
    roots = details.get("allowed_roots")
    use_roots = (
        f"Use a path inside one of: {', '.join(str(root) for root in roots)}"
        if isinstance(roots, list) and roots
        else None
    )
    if violation_type == "outside_allowed_roots":
        return [
            "This path is outside the directories this tool may access",
            use_roots or "Use a path inside the directories this tool may access",
        ]
    if violation_type == "max_depth_exceeded":
        limit = details.get("max_depth")
        depth = f"more than {limit} levels" if limit is not None else "too many levels"
        return [f"This path is nested {depth} deep; use a shorter path"]
    if violation_type == "uninspectable_argument":
        reason = details.get("reason") or "it is nested too deeply or contains itself"
        return [f"This argument could not be inspected for paths ({reason}); pass a simpler value"]
    if violation_type == "resolution_failed":
        error = details.get("error")
        cause = f" ({error})" if error else ""
        return [f"This path could not be resolved{cause}; check that it is a well-formed path"]
    return [
        "This path is not accessible under the security policy; choose a different path",
        *([use_roots] if use_roots else []),
    ]


#: (1.3.7) The details a refusal of a path read from bytes keeps: none of them holds the
#: bytes or anything read from them.
_BYTES_PATH_DETAILS = frozenset({"allowed_roots", "max_depth"})


def handle_path_violation(
    func_name: str,
    path: str,
    violation_type: str,
    details: dict[str, Any] | None = None,
    *,
    argument: str | None = None,
) -> AirlockResponse:
    """Create a response for filesystem path violations.

    The hints depend on the violation: a path outside the allowed roots is told the roots
    to use, a deny-pattern match is told the location is protected, and so on. The
    metadata carries the details except :data:`_WITHHELD_PATH_DETAILS`: until 0.10.25 a
    refusal handed the model the deny pattern that matched and the symlink's location.

    Args:
        func_name: Name of the function that was blocked.
        path: The path that violated the policy (for ``uninspectable_argument``, where
            the argument walk stopped, e.g. ``"paths[0]"``).
        violation_type: Type of path violation (e.g., "outside_allowed_roots").
        details: Additional details about the violation.
        argument: (1.3.7) For a path read from bytes, the argument that held them: the
            refusal names it and the kind of problem, and keeps only
            :data:`_BYTES_PATH_DETAILS`, never the path, since the bytes may hold content
            (a token in a file name, a whole upload).

    Returns:
        AirlockResponse explaining the path violation.
    """
    details = details or {}
    if argument is not None:
        argument = argument.encode("utf-8", "backslashreplace").decode("utf-8")
        kept = {key: value for key, value in details.items() if key in _BYTES_PATH_DETAILS}
        return AirlockResponse.blocked_response(
            reason=BlockReason.PATH_VIOLATION,
            error=(
                f"AIRLOCK_BLOCK: Bytes in argument '{argument}' of '{func_name}' name a path "
                f"the policy refuses ({violation_type})"
            ),
            fix_hints=_path_fix_hints(violation_type, kept),
            metadata={
                "function": func_name,
                "argument": argument,
                "violation_type": violation_type,
                **kept,
            },
        )
    # (1.3.7) a path read from bytes may hold a lone surrogate, which a UTF-8 encoder of
    # the refusal raises on: written as its escape
    path = path.encode("utf-8", "backslashreplace").decode("utf-8")
    error = (
        f"AIRLOCK_BLOCK: Argument '{path}' of '{func_name}' could not be inspected for paths"
        if violation_type == "uninspectable_argument"
        else f"AIRLOCK_BLOCK: Path '{path}' blocked for '{func_name}'"
    )
    return AirlockResponse.blocked_response(
        reason=BlockReason.PATH_VIOLATION,
        error=error,
        fix_hints=_path_fix_hints(violation_type, details),
        metadata={
            "function": func_name,
            "path": path,
            "violation_type": violation_type,
            **{key: value for key, value in details.items() if key not in _WITHHELD_PATH_DETAILS},
        },
    )


def handle_network_blocked(
    func_name: str,
    operation: str,
    target: str | None,
    details: dict[str, Any] | None = None,
) -> AirlockResponse:
    """Create a response for blocked network operations.

    Args:
        func_name: Name of the function that was blocked.
        operation: Type of network operation (e.g., "connect", "dns_lookup").
        target: The target host/address that was blocked.
        details: Additional details about the blocked operation.

    Returns:
        AirlockResponse explaining the network block.
    """
    return AirlockResponse.blocked_response(
        reason=BlockReason.NETWORK_BLOCKED,
        error=f"AIRLOCK_BLOCK: Network {operation} blocked for '{func_name}'",
        fix_hints=[
            "Network access is restricted during tool execution",
            "This operation requires explicit network permission",
        ],
        metadata={
            "function": func_name,
            "operation": operation,
            "target": target,
            **(details or {}),
        },
    )


def handle_endpoint_violation(
    func_name: str,
    url: str,
    hostname: str,
    reason: str,
    allowed_endpoints: list[str] | None = None,
) -> AirlockResponse:
    """Create a response for endpoint policy violations.

    Args:
        func_name: Name of the function that was blocked.
        url: The URL that violated the policy; only the log reads it, masked.
        hostname: The hostname that was blocked; only the log reads it, masked.
        reason: The reason for blocking.
        allowed_endpoints: List of allowed endpoints (for fix hints).

    Returns:
        AirlockResponse explaining the endpoint violation with fix hints.
    """
    from .audit import masked_for_log

    # (1.3.8) the refused value is copied into neither the error, the hints nor the
    # metadata, all of which to_dict() hands to the model: a value read as a URL by its
    # shape once came back whole, personal data and all, and a masked preview still kept a
    # query token. The log keeps the masked preview, and the audit record the masked
    # arguments.
    logger.info(
        "endpoint_refusal",
        function=func_name,
        url=masked_for_log(url),
        hostname=masked_for_log(hostname),
        reason=reason,
    )
    fix_hints = [
        "This URL is not permitted by the endpoint policy for this tool",
    ]
    if allowed_endpoints:
        fix_hints.append(f"Allowed endpoints for this tool: {', '.join(allowed_endpoints)}")
    fix_hints.append("Use only URLs that match the tool's configured endpoint allowlist")

    return AirlockResponse.blocked_response(
        reason=BlockReason.ENDPOINT_BLOCKED,
        error=(
            f"AIRLOCK_BLOCK: Endpoint blocked for '{func_name}': a URL in its arguments is "
            "outside this tool's endpoint policy"
        ),
        fix_hints=fix_hints,
        metadata={
            "function": func_name,
            "block_reason": reason,
            "allowed_endpoints": allowed_endpoints or [],
        },
    )


def _priced_at_own_row(model_id: str, priced_as: str) -> bool:
    """Whether ``priced_as`` is ``model_id``'s own row: the same key, or its dated snapshot."""
    return (
        model_id == priced_as
        or re.fullmatch(re.escape(priced_as) + r"-\d{8}", model_id) is not None
    )


def handle_budget_exceeded(
    func_name: str,
    *,
    tier: str,
    cap_cost_cents: int | None,
    cap_output_tokens: int | None,
    estimated_cost_cents: int,
    estimated_output_tokens: int,
    budget_type: str,
    model_id: str | None = None,
    priced_as: str | None = None,
) -> AirlockResponse:
    """Create a response for per-model-tier budget violations (v0.8.7).

    Args:
        func_name: Name of the function that was blocked.
        tier: Resolved tier label (e.g. "frontier").
        cap_cost_cents: The tier's per-call cost cap in cents (if set).
        cap_output_tokens: The tier's per-call output-token cap (if set).
        estimated_cost_cents: Worst-case estimated cost that triggered the block.
        estimated_output_tokens: Worst-case output assumed by the estimate.
        budget_type: "cost" or "tokens" — which cap was breached.
        model_id: Optional model identifier for telemetry.
        priced_as: The pricing-table row the estimate used (v0.10.24). When it is not
            ``model_id``'s own row, the model was unlisted and priced at the dearest one.

    Returns:
        AirlockResponse with ``block_reason=BUDGET_EXCEEDED`` and the tier,
        cap, and estimate in ``metadata``.
    """
    fix_hints: list[str] = []
    if cap_cost_cents is not None:
        fix_hints.append(
            f"Tier {tier!r} caps per-call cost at {cap_cost_cents}¢ "
            f"(this call estimated {estimated_cost_cents}¢)."
        )
    if cap_output_tokens is not None:
        fix_hints.append(f"Tier {tier!r} caps per-call output at {cap_output_tokens} tokens.")
    if (
        model_id is not None
        and priced_as is not None
        and not _priced_at_own_row(model_id, priced_as)
    ):
        fix_hints.append(
            f"Model {model_id!r} is not in the pricing table, so its worst case was priced "
            f"at the dearest row ({priced_as!r}). Tag the call with the table's key, or add "
            "the model with CostTracker(pricing=...)."
        )
    fix_hints.append("Reduce input_tokens, route to a cheaper tier, or raise the cap on this tier.")

    return AirlockResponse.blocked_response(
        reason=BlockReason.BUDGET_EXCEEDED,
        error=(
            f"AIRLOCK_BLOCK: Tier {tier!r} budget exceeded for '{func_name}' "
            f"(budget_type={budget_type})"
        ),
        fix_hints=fix_hints,
        metadata={
            "function": func_name,
            "tier": tier,
            "cap": {
                "max_cost_cents": cap_cost_cents,
                "max_output_tokens": cap_output_tokens,
            },
            "estimated_cost_cents": estimated_cost_cents,
            "estimated_output_tokens": estimated_output_tokens,
            "budget_type": budget_type,
            "model_id": model_id,
            "priced_as": priced_as,
        },
    )


def handle_anomaly_block(
    func_name: str,
    session_id: str,
    anomaly_type: str,
    details: dict[str, Any] | None = None,
) -> AirlockResponse:
    """Create a response for anomaly-based session blocks.

    Args:
        func_name: Name of the function that was blocked.
        session_id: The blocked session ID.
        anomaly_type: Type of anomaly that triggered the block.
        details: Additional details about the anomaly.

    Returns:
        AirlockResponse explaining the anomaly block.
    """
    return AirlockResponse.blocked_response(
        reason=BlockReason.ANOMALY_DETECTED,
        error=(f"AIRLOCK_BLOCK: Session blocked due to anomalous behavior for '{func_name}'"),
        fix_hints=[
            "Your session has been temporarily blocked due to unusual activity",
            f"Anomaly type: {anomaly_type}",
            "Wait for the block to expire or contact the administrator",
        ],
        metadata={
            "function": func_name,
            "session_id": session_id,
            "anomaly_type": anomaly_type,
            **(details or {}),
        },
    )
