"""What the hook and middleware adapters share (0.15.0): one decision per tool call.

Strands Agents and Microsoft Agent Framework hand a callback every tool call before it
runs, whoever wrote the tool: the user's functions, an MCP server's tools, a framework's
built-ins. The adapters for them wrap no tool. Each call is checked by
:class:`~agent_airlock.doors.engine.DecisionEngine`, the decision the doors run: the
tool's own JSON Schema is the contract, the policy and every gate run as they do in
``@Airlock``, and the verdict says allow, deny or ask, with the arguments the gates
changed (a masked secret, a resolved path). After the tool runs, its result is masked as
``@Airlock`` masks one (``core._sanitize_tool_output``) when the config sanitises output.

The contract reads an object schema without ``additionalProperties: true`` as closed
(``doors/contract.py``), so a key a tool's schema does not name is a ghost argument,
handled as ``@Airlock`` handles one (``unknown_args``: stripped by default, refused under
``BLOCK``). Both frameworks describe a Python function that way.

The engine keeps the config's audit path (``keep_audit_path=True``), as ``@Airlock``
does, rather than a door's state directory. A call's identity is the adapter's
``agent_id``, else the agent id of the ``AirlockContext`` set around the run; its
session is the framework's, else that context's.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from .._log import structlog
from ..config import AirlockConfig
from ..context import get_current_context
from ..doors.engine import DecisionEngine, PolicySource
from ..doors.schema import Verdict
from ..self_heal import refusal_text

logger = structlog.get_logger("agent-airlock.integrations._engine_hooks")

#: Interrupt answers read as a person's approval (case and surrounding space ignored).
APPROVED_ANSWERS = frozenset({"y", "yes", "approve", "approved", "allow"})


class ToolCallGate:
    """One :class:`DecisionEngine` and the rendering an adapter needs around it.

    Args:
        policy: A ``SecurityPolicy``, or a resolver such as ``PolicyFile``.
        host: The framework's name, recorded on each check.
        config: The ``AirlockConfig`` the gates and the output masking run under.
        agent_id: The caller's identity; left out, the ``AirlockContext`` around the run
            names it.
        agent_roles: The caller's roles, for a policy's role rules.
        strict_contracts: Refuse a tool whose schema uses a keyword the contract cannot
            enforce (the default), rather than drop the keyword.
    """

    def __init__(
        self,
        policy: PolicySource,
        *,
        host: str,
        config: AirlockConfig | None = None,
        agent_id: str | None = None,
        agent_roles: tuple[str, ...] = (),
        strict_contracts: bool = True,
    ) -> None:
        self.host = host
        self.engine = DecisionEngine(
            policy,
            config=config,
            agent_id=agent_id,
            agent_roles=tuple(agent_roles),
            strict_contracts=strict_contracts,
            keep_audit_path=True,
        )

    @property
    def config(self) -> AirlockConfig:
        return self.engine.config

    def check(
        self,
        name: str,
        schema: Mapping[str, Any] | None,
        arguments: Any,
        *,
        tool_call_id: str | None = None,
        session_id: str | None = None,
    ) -> Verdict:
        """Decide one call. Never raises: what cannot be checked is denied."""
        ambient = get_current_context()
        principal = None
        if self.engine.agent_id is None and ambient is not None and ambient.agent_id:
            principal = ambient.agent_id
        if session_id is None and ambient is not None:
            session_id = ambient.session_id
        if not isinstance(arguments, Mapping):
            return _deny(f"the arguments of '{name}' are not an object")
        request = {
            "schema": "airlock.check/v1",
            "host": self.host,
            "tool": {"name": name, "input_schema": dict(schema) if schema else None},
            "arguments": dict(arguments),
            "context": {"session_id": session_id, "tool_call_id": tool_call_id},
        }
        try:
            return self.engine.check(request, principal=principal)
        except Exception as exc:  # noqa: BLE001 - a call that cannot be checked never runs
            logger.error(
                "tool_call_gate_failed",
                host=self.host,
                tool=name,
                error_type=type(exc).__name__,
            )
            return _deny(f"Airlock could not check the call to '{name}'")

    def sanitized(self, result: Any, tool: str) -> tuple[Any, str | None]:
        """``result`` masked as ``@Airlock`` masks a tool's result, keeping its type.

        Returns:
            ``(result, None)``, or ``(None, refusal)`` when the result cannot be read or
            holds data that cannot be masked under ``withhold_unmaskable_output``: the
            refusal is the text the model reads instead.
        """
        if not self.config.sanitize_output:
            return result, None
        from ..core import OutputUnreadableError, _sanitize_tool_output

        try:
            masked, _, _, _ = _sanitize_tool_output(result, self.config, tool)
        except OutputUnreadableError as exc:
            logger.warning("tool_output_withheld", host=self.host, tool=tool, reason=exc.reason)
            return None, refusal_text({"error": f"AIRLOCK_BLOCK: {exc}"})
        return masked, None


def message(verdict: Verdict) -> str:
    """What the model reads for a verdict that stops the call: its reason, then its hints."""
    return refusal_text({"error": verdict.reason, "fix_hints": verdict.fix_hints})


def approved(answer: Any) -> bool:
    """Whether an interrupt's answer approves the call: ``True``, an approving word, or a
    mapping whose ``approved`` is ``True``. Anything else refuses."""
    if answer is True:
        return True
    if isinstance(answer, str):
        return answer.strip().lower() in APPROVED_ANSWERS
    if isinstance(answer, Mapping):
        return answer.get("approved") is True
    return False


def _deny(reason: str) -> Verdict:
    return Verdict(
        request_id="adapter",
        decision="deny",
        reason=f"AIRLOCK_BLOCK: {reason}, so it is refused",
        fix_hints=["The operator can find the error in Airlock's log"],
        block_reason="policy_indeterminate",
        rule_id="adapter_error",
        retryable=False,
        input_digest="",
    )


__all__ = ["APPROVED_ANSWERS", "ToolCallGate", "approved", "message"]
