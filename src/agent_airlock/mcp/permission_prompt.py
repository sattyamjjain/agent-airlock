"""A permission-prompt tool for ``claude -p --permission-prompt-tool`` (V0.10.29).

In non-interactive mode Claude Code can hand each permission prompt to an MCP tool
(anthropics/claude-code#99813). :func:`permission_prompt_server` is a FastMCP server with
one such tool, ``permission_prompt``, that answers from a :class:`SecurityPolicy`::

    claude -p --mcp-config airlock.json \\
        --permission-prompt-tool mcp__airlock__permission_prompt "..."

The contract was read off Claude Code 2.1.316 by running it against a probe server: the
tool is called with ``{"tool_name", "input", "tool_use_id"}`` and answers with one text
block holding JSON, ``{"behavior": "allow", "updatedInput": {...}}`` or
``{"behavior": "deny", "message": "..."}``, where ``"interrupt": true`` ends the run. An
answer that also carries ``structuredContent`` is refused as invalid, so the tool has no
output schema.

The decision, in order:

* the fleet kill switch: while it is engaged every request is denied with
  ``interrupt``, which ends the run;
* a request that is not a tool name and an input object is denied;
* the policy's identity, allow and deny lists, time windows and rate limits refuse as
  they do for ``@Airlock``. A request from Claude Code names no agent, so an identity the
  policy requires is the server's own (``agent=``);
* a tool the policy escalates goes to its ``approver``. The request is bound to the input
  as ``@Airlock``'s are: it carries the input's ``args_digest``, a masked
  ``args_preview`` of it (never the raw input) and the ``tool_use_id``. Only a ``GRANT``
  that echoes the request's ``request_id`` within ``escalation_timeout_seconds``, and
  names this ``args_digest`` or none, allows; no approver, a denial, a timeout, an
  approver that raises or answers anything else, denies. Standing grants and the
  approval ledger are not consulted: every escalation goes to the approver;
* anything else is allowed with its input unchanged.

A request denied after the policy took its rate token gives the token back, since Claude
Code does not run a denied tool.

Without an ``engine`` the input itself is not screened: the policy decides by tool name.
With one (``decide(..., engine=)``, ``permission_prompt_server(screen_input=True)``, the
default of ``airlock permission-prompt``; 0.14.0) the engine decides instead, names and
values together, as ``airlock hook --host claude-code`` does: Claude Code's built-in tools
take their argument roles from the host snapshot and any other tool is pinned on first
use. One decision charges one rate token, and a refused request gives it back. An
escalation goes to the policy's approver; with none it is denied, since a permission
prompt cannot ask again. Changed arguments (a masked secret) come back as
``updatedInput``. A request names no working directory: a relative path in it is read
under this server's own, the session's directory, where Claude Code starts it (1.3.10).
Guard your own tools with ``@Airlock`` as well.
"""

from __future__ import annotations

import asyncio
import inspect
import json
import os
import uuid
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any, Literal

from .._held_arguments import set_apart
from .._log import structlog
from ..approvals import binding_digest, shown_arguments
from ..audit import AuditLogger
from ..kill_switch.registry import get as _kill_switch_get
from ..kill_switch.registry import is_frozen as _kill_switch_frozen
from ..oversight import (
    OversightRequest,
    OversightResponse,
    OversightVerdict,
    _deadline,
    _expires_at,
    _seconds,
)
from ..policy import AgentIdentity, PolicyEscalation, PolicyViolation, SecurityPolicy
from ..self_heal import handle_escalation, handle_policy_violation, refusal_text

if TYPE_CHECKING:
    from ..doors.engine import DecisionEngine

logger = structlog.get_logger("agent-airlock.mcp.permission_prompt")

__all__ = ["TOOL_NAME", "decide", "permission_prompt_server"]

#: The tool's name: Claude Code calls it as ``mcp__<server name>__permission_prompt``.
TOOL_NAME = "permission_prompt"

_Outcome = Literal["no_approver", "denied", "timeout", "indeterminate"]


def _allow(tool_input: dict[str, Any]) -> dict[str, Any]:
    return {"behavior": "allow", "updatedInput": tool_input}


def _deny(message: str, *, interrupt: bool = False) -> dict[str, Any]:
    answer: dict[str, Any] = {"behavior": "deny", "message": message}
    if interrupt:
        answer["interrupt"] = True
    return answer


def _decided(answer: dict[str, Any], tool: str, tool_use_id: Any, why: str) -> dict[str, Any]:
    logger.info(
        "permission_prompt_decision",
        tool=tool,
        tool_use_id=tool_use_id if isinstance(tool_use_id, str) else None,
        behavior=answer["behavior"],
        why=why,
    )
    return answer


def _frozen(tool: str) -> dict[str, Any]:
    listener = _kill_switch_get()
    reason = listener.last_reason if listener else ""
    message = f"AIRLOCK_BLOCK: kill switch engaged; '{tool}' refused." + (
        f" Operator reason: {reason}" if reason else ""
    )
    return _deny(message, interrupt=True)


async def decide(
    policy: SecurityPolicy,
    tool_name: Any,
    tool_input: Any,
    tool_use_id: Any = None,
    *,
    agent: AgentIdentity | None = None,
    engine: DecisionEngine | None = None,
) -> dict[str, Any]:
    """Answer one of Claude Code's permission requests from ``policy``.

    Args:
        policy: The policy that decides.
        tool_name: The ``tool_name`` of the request (``"Bash"``, ``"mcp__github__..."``).
        tool_input: Its ``input``, the arguments the tool would run with.
        tool_use_id: Its ``tool_use_id``, passed on to the approver.
        agent: The identity the policy checks: the server's own.
        engine: Decide with this door engine instead, screening the input too (0.14.0).
            Without one, a ``policy`` that sets what every door refuses
            (``data_flow_policy``) denies every request.

    Returns:
        The result object, ``{"behavior": "allow", "updatedInput": ...}`` or
        ``{"behavior": "deny", "message": ..., ["interrupt": True]}``. ``updatedInput`` is the
        input that was decided on: a later change to ``tool_input`` is not in it (1.3.14).
    """
    label = tool_name if isinstance(tool_name, str) else ""
    if _kill_switch_frozen():
        return _decided(_frozen(label or "tool"), label, tool_use_id, "kill_switch")
    if (
        not label
        or not isinstance(tool_input, dict)
        or not (tool_use_id is None or isinstance(tool_use_id, str))
    ):
        message = (
            "AIRLOCK_BLOCK: malformed permission request: it needs a tool_name string, "
            "an input object and, if any, a tool_use_id string"
        )
        return _decided(_deny(message), label, tool_use_id, "malformed")
    # (1.3.14) one copy is asked about, screened and returned, whatever the caller does
    # to its own while a person or a worker thread decides
    tool_input = set_apart(dict(tool_input))
    if engine is not None:
        answer, why = await asyncio.to_thread(
            _screened, engine, label, tool_input, tool_use_id, agent
        )
        return _decided(answer, label, tool_use_id, why)
    from ..doors.engine import _unapplied

    unapplied = _unapplied(policy)
    if unapplied:
        # Decided by name, a request meets no gate that reads the tags: refused, not allowed.
        names = ", ".join(unapplied)
        message = (
            f"AIRLOCK_BLOCK: Airlock's policy sets {names}, which no door applies, so every "
            "request is refused until the operator removes it"
        )
        return _decided(_deny(message), label, tool_use_id, "door_policy_unapplied")
    needs = policy._call_metadata_requirement()
    if needs is not None:  # 1.4.0: nothing here carries it, so the check would be skipped
        message = (
            f"AIRLOCK_BLOCK: this policy requires {needs}, which a permission prompt "
            "without input screening cannot read; refused"
        )
        return _decided(_deny(message), label, tool_use_id, "policy")
    try:
        policy.check(label, agent=agent)
    except PolicyEscalation as escalation:
        answer, why = await _escalate(policy, label, tool_input, tool_use_id, escalation, agent)
        if answer["behavior"] != "allow" and escalation.rate_charge is not None:
            # Claude Code does not run a denied tool, so it spends no rate token.
            escalation.rate_charge.refund()
        return _decided(answer, label, tool_use_id, why)
    except PolicyViolation as violation:
        refusal = handle_policy_violation(
            label, "SecurityPolicy", violation.message, violation_type=violation.violation_type
        )
        return _decided(_deny(refusal_text(refusal.to_dict())), label, tool_use_id, "policy")
    return _decided(_allow(tool_input), label, tool_use_id, "policy")


def _session_dir() -> str | None:
    """This process's working directory, the session's (None when it cannot be read)."""
    try:
        return os.getcwd()
    except OSError:
        return None


def _screened(
    engine: DecisionEngine,
    tool: str,
    tool_input: dict[str, Any],
    tool_use_id: str | None,
    agent: AgentIdentity | None,
) -> tuple[dict[str, Any], str]:
    """The engine's decision on the request, as a permission-prompt answer."""
    from ..doors.hosts import HOSTS, HookCall, hook_verdict, model_text

    # (1.3.10) a request names no working directory: Claude Code starts this server in the
    # session's directory, where its tools open relative paths
    call = HookCall(tool=tool, arguments=tool_input, tool_call_id=tool_use_id, cwd=_session_dir())
    principal = agent.agent_id if agent is not None else None
    try:
        verdict = hook_verdict(engine, HOSTS["claude-code"], call, principal)
    except Exception as exc:  # noqa: BLE001 - a failed check never allows
        logger.error("permission_prompt_screen_failed", tool=tool, error_type=type(exc).__name__)
        return _deny("AIRLOCK_BLOCK: Airlock could not check this request, so it is refused."), (
            "screen_error"
        )
    if verdict.decision == "deny":
        return _deny(model_text(verdict)), f"screen:{verdict.rule_id or verdict.block_reason}"
    if verdict.decision == "ask":
        message = (
            f"AIRLOCK_BLOCK: '{tool}' needs a person's approval and this policy names no "
            "approver, so the request is refused."
        )
        return _deny(message), "escalation_no_approver"
    updated = verdict.updated_arguments
    return _allow(tool_input if updated is None else updated), "screen:allow"


async def _ask(approver: Any, request: OversightRequest) -> Any:
    """The approver's answer within the request's deadline; a sync approver runs in a
    thread, and an awaitable it returns is awaited in what is left of the deadline.

    Raises:
        asyncio.TimeoutError: The deadline passed first.
    """
    loop = asyncio.get_running_loop()
    # read as @Airlock reads it (1.4.0): until then a NaN set on the policy waited for the
    # approver, however long it took
    bound = _deadline(request.timeout_seconds)
    deadline = None if bound is None else loop.time() + bound
    answer = await asyncio.wait_for(asyncio.to_thread(approver, request), bound)
    if inspect.isawaitable(answer):
        left = None if deadline is None else max(0.0, deadline - loop.time())
        answer = await asyncio.wait_for(answer, left)
    return answer


def _digest(tool_input: dict[str, Any]) -> str | None:
    """What an approval of ``tool_input`` is bound to; None when nothing can be."""
    try:
        return binding_digest(tool_input)
    except ValueError:
        return None


async def _escalate(
    policy: SecurityPolicy,
    tool: str,
    tool_input: dict[str, Any],
    tool_use_id: str | None,
    escalation: PolicyEscalation,
    agent: AgentIdentity | None,
) -> tuple[dict[str, Any], str]:
    """Put an escalated request, bound to ``tool_input``'s digest, to the policy's
    approver; only a ``GRANT`` of that digest (or naming none) allows."""

    def refused(
        outcome: _Outcome,
        detail: str = "",
        by: str | None = None,
        cause: Literal["approver", "arguments", "changed"] = "approver",
    ) -> dict[str, Any]:
        response = handle_escalation(
            tool,
            reason=escalation.reason,
            rule=escalation.rule,
            outcome=outcome,
            detail=detail,
            approver=by,
            cause=cause,
        )
        return _deny(refusal_text(response.to_dict()))

    if policy.approver is None:
        return refused("no_approver"), "escalation_no_approver"
    digest = _digest(tool_input)
    if digest is None:
        detail = "the input cannot be read in full, so no approval can be bound to it"
        return refused("indeterminate", detail, cause="arguments"), "escalation_unbindable"
    now = datetime.now(UTC)
    timeout = _seconds(policy.escalation_timeout_seconds)
    preview, partial = AuditLogger._preview_args(shown_arguments(tool_input))
    request = OversightRequest(
        request_id=str(uuid.uuid4()),
        tool_name=tool,
        args={
            "escalation_reason": escalation.reason,
            "escalation_rule": escalation.rule,
            "tool_use_id": tool_use_id,
        },
        channel=policy.escalation_channel,
        timeout_seconds=timeout,
        requested_at=now.isoformat(),
        args_digest=digest,
        args_preview=preview,
        agent_id=agent.agent_id if agent is not None else None,
        policy_digest=policy._compute_policy_digest(),
        expires_at=_expires_at(now, timeout),
        args_preview_partial=partial,
    )
    try:
        answer = await _ask(policy.approver, request)
    except TimeoutError:
        detail = f"no answer within {request.timeout_seconds:g} seconds"
        return refused("timeout", detail), "escalation_timeout"
    except Exception as exc:  # noqa: BLE001 - an approver that raised did not approve
        return refused("denied", f"approver raised {type(exc).__name__}"), "escalation_error"
    if not isinstance(answer, OversightResponse) or answer.request_id != request.request_id:
        return refused(
            "denied", "the approver's answer is not for this request"
        ), "escalation_unread"
    if answer.verdict is OversightVerdict.GRANT:
        if answer.args_digest is not None and answer.args_digest != digest:
            detail = "the approval names other arguments"
            return refused("indeterminate", detail, answer.approver), "escalation_unread"
        if _digest(tool_input) != digest:  # a container of the caller's own class is no copy
            detail = "the input changed after the approval was asked"
            return refused("indeterminate", detail, cause="changed"), "escalation_changed"
        return _allow(tool_input), "escalation_granted"
    outcome: _Outcome = "timeout" if answer.verdict is OversightVerdict.TIMEOUT else "denied"
    return refused(outcome, answer.detail, answer.approver), f"escalation_{outcome}"


def permission_prompt_server(
    policy: SecurityPolicy,
    *,
    name: str = "airlock",
    agent: AgentIdentity | None = None,
    screen_input: bool = False,
    engine: DecisionEngine | None = None,
) -> Any:
    """A FastMCP server with the one ``permission_prompt`` tool, answering from ``policy``.

    Run it over stdio (``server.run()``) and point Claude Code at it with
    ``--permission-prompt-tool mcp__<name>__permission_prompt``.

    Args:
        policy: The policy that decides each request.
        name: The server's name, the middle of the tool's full name.
        agent: The identity the policy checks; a request from Claude Code names none.
        screen_input: Decide with a door engine built from ``policy``, screening each
            request's input too (0.14.0).
        engine: The door engine to decide with (implies ``screen_input``).

    A ``policy`` that sets what every door refuses (``data_flow_policy``: the server decides
    through the door engine or by tool name, and neither reads the tags it needs) still gets
    a server, which denies every request with the reason: whether Claude Code runs on
    without a permission-prompt server that exits is not verified. One that sets
    ``capability_policy``, which no door applies either, is logged once, at warning level,
    and decides as usual.

    Raises:
        ImportError: FastMCP is not installed (``pip install "agent-airlock[mcp]"``).
    """
    try:
        from fastmcp import FastMCP
    except ImportError as exc:
        raise ImportError('FastMCP is required: pip install "agent-airlock[mcp]"') from exc

    server = FastMCP(name)
    if engine is None and screen_input:
        from ..doors.engine import DecisionEngine

        engine = DecisionEngine(
            policy,
            agent_id=agent.agent_id if agent is not None else None,
            agent_roles=tuple(agent.roles) if agent is not None else (),
            refuse_at_start=False,  # it denies each request with the reason instead
        )
    elif engine is None:  # by name: an engine would have said it when built
        from ..doors.engine import _say_not_applied, _warned

        warned = _warned(policy)
        if warned:
            _say_not_applied(warned)

    async def permission_prompt(
        tool_name: Any = None, input: Any = None, tool_use_id: Any = None
    ) -> str:
        """Answer a Claude Code permission prompt from the Airlock policy."""
        answer = await decide(policy, tool_name, input, tool_use_id, agent=agent, engine=engine)
        return json.dumps(answer)

    # No output schema: Claude Code refuses an answer that carries structuredContent.
    try:
        server.tool(permission_prompt, name=TOOL_NAME, output_schema=None)
    except TypeError:  # FastMCP before 2.10 has no output_schema, and no structured output
        server.tool(name=TOOL_NAME)(permission_prompt)
    return server
