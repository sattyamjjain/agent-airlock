"""AWS Strands Agents: every tool call checked before it runs (0.15.0).

``Agent(hooks=[AirlockStrandsHooks(policy)])`` registers four Strands hook callbacks; it
wraps no tool, so it sees every call the agent makes, the agent's ``@tool`` functions,
an MCP server's tools and the community tools alike.

* ``BeforeToolCallEvent``: the call is decided by
  :class:`~agent_airlock.doors.engine.DecisionEngine` against the tool's own input schema
  (``tool_spec["inputSchema"]["json"]``); a schema the hooks cannot read refuses the call.
  A refusal sets ``cancel_tool`` to the refusal's error and fix hints, which Strands hands
  the model as an error tool result; arguments the gates changed (a masked secret, a
  resolved path) replace the call's ``input``. An escalation with no approver is refused
  and audited as a refusal under ``on_ask="deny"`` (the default). Under
  ``on_ask="interrupt"`` it is put to a person through Strands' own interrupts: the hook
  raises an interrupt named ``airlock-approval`` and, when the run resumes with an answer,
  decides the call again and admits it only if the answer approves it (``True``, "y",
  "yes", "approve", "approved", "allow", or ``{"approved": True}``) and the call's input is
  the one the person was asked about. The answer is audited (approver
  ``strands-interrupt``).
* ``AfterToolCallEvent``: what the result carries is masked as ``@Airlock`` masks a tool's
  result, under the config's ``sanitize_output``: its ``content`` and, from an MCP tool, its
  ``structuredContent`` and ``metadata``. A result withheld as unmaskable keeps none of them.
* ``BeforeInvocationEvent`` / ``AfterInvocationEvent``: each invocation of the agent is
  one Airlock run. When nothing around the run names a ``session_id``, the calls in it
  carry ``strands-invocation:<id>``, so the policy's per-run state (the amplification
  ledger, the sequence guard's trace) counts that run alone, and it is dropped
  (``SecurityPolicy.reset_run``; a resolver is asked for the run's policy) when the
  invocation ends. An invocation an interrupt or a hook's ``resume`` paused is the same
  run when it goes on.

Register the hooks after any other hook that changes a call's input: Strands runs before-
tool callbacks in registration order, and one that runs later can change a call these
hooks already admitted.

Strands is imported when the hooks are built, so this module imports without it.
"""

from __future__ import annotations

import threading
import uuid
import warnings
from collections import OrderedDict
from collections.abc import Mapping
from typing import Any, Literal

from .._log import structlog
from ..config import AirlockConfig
from ..context import AirlockContext
from ..doors.engine import PolicySource
from ..exceptions import AirlockError
from ..policy import SecurityPolicy
from ._engine_hooks import ToolCallGate, approved, message, tool_objects

logger = structlog.get_logger("agent-airlock.integrations.strands_agents")

__all__ = [
    "INTERRUPT_NAME",
    "RUN_KEY_PREFIX",
    "SUPPORTED_STRANDS_VERSIONS",
    "AirlockStrandsHooks",
    "StrandsMissingError",
]

#: The ``session_id`` prefix of a run the hooks name: ``strands-invocation:<id>``.
RUN_KEY_PREFIX = "strands-invocation:"

#: The name of the interrupt raised for an approval under ``on_ask="interrupt"``.
INTERRUPT_NAME = "airlock-approval"

#: Approvals asked for and not yet answered that the hooks remember (oldest dropped first).
_MAX_PENDING_APPROVALS = 10_000

#: The approver an interrupt's answer is audited under.
_APPROVER = "strands-interrupt"

#: Keys of a tool result that frame it rather than carry what the tool returned.
_RESULT_FRAME_KEYS = frozenset({"toolUseId", "status"})

SUPPORTED_STRANDS_VERSIONS: tuple[str, ...] = ("1.65.0", "1.71.0")
"""strands-agents versions this adapter has been verified against, by real agent runs
(``tests/integrations/real_sdk/test_strands_agents.py``). Another version warns once."""

_INSTALL_HINT = (
    'strands-agents is not installed. Install the extra: pip install "agent-airlock[strands]"'
)


class StrandsMissingError(AirlockError):
    """``AirlockStrandsHooks`` was built without strands-agents installed."""


def _events() -> tuple[type, type, type, type]:
    """Strands' hook event classes.

    Raises:
        StrandsMissingError: strands-agents is not installed.
    """
    try:
        from strands.hooks import (
            AfterInvocationEvent,
            AfterToolCallEvent,
            BeforeInvocationEvent,
            BeforeToolCallEvent,
        )
    except ImportError as exc:
        raise StrandsMissingError(_INSTALL_HINT) from exc
    return BeforeInvocationEvent, AfterInvocationEvent, BeforeToolCallEvent, AfterToolCallEvent


_VERSION_WARNED = False


def _check_version() -> None:
    global _VERSION_WARNED
    if _VERSION_WARNED:
        return
    from importlib.metadata import PackageNotFoundError, version

    try:
        installed = version("strands-agents")
    except PackageNotFoundError:
        installed = "unknown"
    if installed not in SUPPORTED_STRANDS_VERSIONS:
        _VERSION_WARNED = True
        warnings.warn(
            f"strands-agents {installed} is outside SUPPORTED_STRANDS_VERSIONS "
            f"{SUPPORTED_STRANDS_VERSIONS}; the hooks use Strands' public hook events, "
            "but this version has not been verified",
            UserWarning,
            stacklevel=3,
        )


def _input_schema(selected_tool: Any) -> Mapping[str, Any] | None:
    """The JSON Schema of a tool's input, from its ``tool_spec``; None for no tool."""
    spec = getattr(selected_tool, "tool_spec", None)
    if not isinstance(spec, Mapping):
        return None
    wrapper = spec.get("inputSchema")
    if isinstance(wrapper, Mapping):
        schema = wrapper.get("json", wrapper)
        return schema if isinstance(schema, Mapping) else None
    return None


class AirlockStrandsHooks:
    """A Strands hook provider deciding every tool call (see the module docstring).

    Args:
        policy: A ``SecurityPolicy``, or a resolver such as ``PolicyFile``.
        config: The ``AirlockConfig`` the gates and the output masking run under; its
            audit log goes where it says, as under ``@Airlock``.
        agent_id: The caller's identity; left out, the ``AirlockContext`` around the run
            names it.
        agent_roles: The caller's roles, for a policy's role rules.
        on_ask: What an escalation with no approver becomes: ``"deny"`` (the default) or
            ``"interrupt"``, a Strands interrupt for a person to answer.
        strict_contracts: Refuse a tool whose schema uses a keyword Airlock cannot
            enforce (the default), rather than drop the keyword.

    Raises:
        StrandsMissingError: strands-agents is not installed.
        ValueError: ``on_ask`` is neither ``"deny"`` nor ``"interrupt"``.
    """

    def __init__(
        self,
        policy: PolicySource,
        *,
        config: AirlockConfig | None = None,
        agent_id: str | None = None,
        agent_roles: tuple[str, ...] = (),
        on_ask: Literal["deny", "interrupt"] = "deny",
        strict_contracts: bool = True,
    ) -> None:
        if on_ask not in ("deny", "interrupt"):
            raise ValueError(f"on_ask must be 'deny' or 'interrupt'; got {on_ask!r}")
        _events()
        _check_version()
        self._policy = policy
        self._on_ask = on_ask
        self._gate = ToolCallGate(
            policy,
            host="strands",
            config=config,
            agent_id=agent_id,
            agent_roles=agent_roles,
            strict_contracts=strict_contracts,
            defer_to_host=on_ask == "interrupt",
        )
        self._runs: dict[int, str] = {}
        # toolUseId -> the input digest a person was asked about, until they answer.
        self._asked: OrderedDict[str, str] = OrderedDict()
        self._lock = threading.Lock()

    def register_hooks(self, registry: Any, **_kwargs: Any) -> None:
        """Strands' ``HookProvider`` entry point."""
        before_run, after_run, before_tool, after_tool = _events()
        registry.add_callback(before_run, self._start_run)
        registry.add_callback(after_run, self._end_run)
        registry.add_callback(before_tool, self._before_tool)
        registry.add_callback(after_tool, self._after_tool)

    # -- runs ---------------------------------------------------------------------------

    def _start_run(self, event: Any) -> None:
        host = self._gate.host_run()
        if host is not None and host.session_id:
            return  # the host named the run; its state is the host's to drop
        with self._lock:
            # A run an interrupt or a hook's resume paused is the same run when it goes on.
            self._runs.setdefault(id(event.agent), f"{RUN_KEY_PREFIX}{uuid.uuid4().hex}")

    def _end_run(self, event: Any) -> None:
        result = getattr(event, "result", None)
        if getattr(result, "stop_reason", None) == "interrupt" or (
            getattr(event, "resume", None) is not None
        ):
            return  # paused, not ended: the run's sequence and budget carry on
        with self._lock:
            key = self._runs.pop(id(event.agent), None)
        if key is None:
            return
        self._gate.end_run(key)
        try:
            policy: SecurityPolicy | None
            if isinstance(self._policy, SecurityPolicy):
                policy = self._policy
            else:
                agent, _ = self._gate.identity(key)
                policy = self._policy(AirlockContext(agent_id=agent, session_id=key))
            if isinstance(policy, SecurityPolicy):
                policy.reset_run(key)
            else:
                logger.warning("strands_run_not_reset", run=key, reason="no policy for the run")
        except Exception as exc:  # noqa: BLE001 - the policy's own bounds evict it later
            logger.warning("strands_run_reset_failed", run=key, error_type=type(exc).__name__)

    def _run_key(self, agent: Any) -> str | None:
        with self._lock:
            return self._runs.get(id(agent))

    # -- calls --------------------------------------------------------------------------

    def _before_tool(self, event: Any) -> None:
        tool_use = event.tool_use
        name = str(tool_use.get("name", ""))
        use_id = tool_use.get("toolUseId")
        session = self._run_key(event.agent)
        with self._lock:  # a call asked about before: this check is the interrupt's resume
            resumed = isinstance(use_id, str) and use_id in self._asked
        verdict = self._gate.check(
            name,
            _input_schema(event.selected_tool),
            tool_use.get("input", {}),
            tool_call_id=use_id,
            session_id=session,
            tags_from=tool_objects(event.selected_tool, "_tool_func"),
            resumed=resumed,
        )
        if verdict.decision == "deny":
            event.cancel_tool = message(verdict)
            return
        if verdict.decision == "ask":
            if self._on_ask != "interrupt" or not isinstance(use_id, str):
                text = f"AIRLOCK_BLOCK: {verdict.reason} No person can be asked, so it is refused."
                self._gate.record(
                    name, blocked=True, reason=text, block_reason="escalation_required",
                    rule_id="no_approver", session_id=session,
                )  # fmt: skip
                event.cancel_tool = text
                return
            with self._lock:
                asked = self._asked.get(use_id)
                if asked is None:
                    self._asked[use_id] = verdict.input_digest
                    while len(self._asked) > _MAX_PENDING_APPROVALS:
                        self._asked.popitem(last=False)
            # Raises Strands' interrupt the first time; returns the answer on resume.
            answer = event.interrupt(
                INTERRUPT_NAME,
                reason={"tool": name, "reason": verdict.reason, "input": verdict.input_digest},
            )
            with self._lock:
                asked = self._asked.pop(use_id, None)
            if asked is not None and asked != verdict.input_digest:
                text = (
                    f"AIRLOCK_BLOCK: the call to '{name}' changed while it waited for approval, "
                    "so the approval does not cover it."
                )
                self._gate.record(
                    name, blocked=True, reason=text, block_reason="escalation_denied",
                    rule_id="approval_binding", session_id=session, approver=_APPROVER,
                )  # fmt: skip
                self._gate.withdraw(use_id, session)  # it never runs
                event.cancel_tool = text
                return
            if not approved(answer):
                text = f"AIRLOCK_BLOCK: a person refused the call to '{name}'."
                self._gate.record(
                    name, blocked=True, reason=text, block_reason="escalation_denied",
                    rule_id="person_refused", session_id=session, approver=_APPROVER,
                )  # fmt: skip
                self._gate.withdraw(use_id, session)  # it never runs
                event.cancel_tool = text
                return
            self._gate.record(
                name, blocked=False, reason=None, block_reason=None,
                rule_id="person_approved", session_id=session, approver=_APPROVER,
            )  # fmt: skip
        if verdict.updated_arguments is not None:
            tool_use["input"] = verdict.updated_arguments

    def _after_tool(self, event: Any) -> None:
        if getattr(event, "cancel_message", None):
            return  # refused before it ran: the result is the refusal
        result = event.result
        name = str(event.tool_use.get("name", ""))
        if not isinstance(result, Mapping):
            logger.warning("strands_result_unmasked", tool=name, result_type=type(result).__name__)
            return
        # Everything the model or the session can read: the content blocks and, from an
        # MCP tool, its structuredContent and metadata (the server's _meta).
        readable = {k: v for k, v in result.items() if k not in _RESULT_FRAME_KEYS}
        masked, refusal = self._gate.sanitized(
            readable, name, session_id=self._run_key(event.agent)
        )
        if refusal is not None:
            frame = {k: v for k, v in result.items() if k in _RESULT_FRAME_KEYS}
            event.result = {**frame, "status": "error", "content": [{"text": refusal}]}
        elif masked is not readable:
            event.result = {**result, **masked}
