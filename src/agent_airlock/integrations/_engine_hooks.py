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

**What the audit log says.** The engine writes one record per decision, to the config's
audit path (``keep_audit_path=True``), as ``@Airlock`` does. An escalation with no approver
is refused by the engine and audited as a refusal, unless the adapter can ask a person
(``defer_to_host=True``, Strands' ``on_ask="interrupt"``): then the engine's record shows
the provisional grant, and :meth:`ToolCallGate.record` adds the person's answer. A refusal
the engine never saw (a schema or arguments the adapter could not read, a check that
failed, a result withheld after the tool ran) gets a record of its own. The record is the
decision, not the tool's run: its result preview says the check ran the tool no further.

**The run.** A call is decided as ``@Airlock`` decides one inside the ``AirlockContext`` set
around the run: its identity is the adapter's ``agent_id`` and ``agent_roles``, else that
context's agent and roles; its session is the framework's, else that context's; it reads
that context's workspace and user ids and metadata (a policy resolver's tags, token claims,
a transport declaration, budget tags); and, unless that context names a different agent,
it runs inside it as its run: the halt latch, loop history, data-flow taint,
untrusted-output counts, ``authorize_once`` grants and delegation chain are the run's, so a
call the run guard, the re-authorisation rule or the data-flow gate would refuse under
``@Airlock`` is refused here too. The declarations of the tool's own function and object
(``@requires``, ``@source`` / ``@sink``, ``@lease_scoped``, ``@reversibility``, argument
roles), when the adapter can see them (``tags_from=``), apply as under ``@Airlock``.
With no context around the run, a call that names a session (the framework's) joins the
run the engine keeps for the agent and that session (``doors/runs.py``; Strands drops it
when the invocation ends, ``end_run``), and one that names none belongs to no run, as an
``@Airlock`` call with no context around it.
"""

from __future__ import annotations

import asyncio
from collections.abc import Callable, Mapping
from typing import Any

from .._held_arguments import ARGUMENTS_CHANGED, HeldArguments, set_apart
from .._log import structlog
from .._tool_tags import runs_as, tool_tags
from ..audit import AuditLogger
from ..config import AirlockConfig
from ..context import AirlockContext, get_current_context
from ..doors.engine import ADMITTED_SOURCE, DecisionEngine, PolicySource
from ..doors.schema import Verdict
from ..effect_guard import RUNS_AS_ATTR
from ..self_heal import refusal_text

logger = structlog.get_logger("agent-airlock.integrations._engine_hooks")

#: Interrupt answers read as a person's approval (case and surrounding space ignored).
APPROVED_ANSWERS = frozenset({"y", "yes", "approve", "approved", "allow"})

#: An adapter's own refusals whose record says ``policy_indeterminate`` but which decide the
#: call: the run is halted with the block reason they stand for, so the default ``halt_on``
#: (answers nobody could read) does not halt on them, while ``irreversible_tools`` still
#: does. agno would run the model's arguments rather than the admitted ones, as a call
#: whose arguments its schema refuses. The Agent Governance Toolkit backend refuses an
#: evaluation of an action that is not a tool call, which Airlock does not decide, as a door
#: refuses an AuthZEN action it does not decide.
_HALTS_AS = {
    "arguments_not_applied": "validation_error",
    "agt_not_a_tool_call": "policy_violation",
}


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
        defer_to_host: Answer an escalation with no approver ``ask`` (the adapter asks a
            person). False, the default, has the engine refuse it. An adapter that answers
            ``ask`` checks the call again before it runs it (Strands' interrupt resumes
            through :meth:`check`), so the engine gives an asked call's effect record back.
        sees_declarations: The adapter hands each call the declarations of the tool's own
            function and object (``check(tags_from=)``), so the gates that read them
            (``data_flow_policy``, ``capability_policy``) apply as under ``@Airlock`` (the
            default). False, for a caller that holds a tool's schema and never its function
            (the Agent Governance Toolkit backend): the engine refuses ``data_flow_policy``
            and warns of ``capability_policy``, as a door does, since neither could ever
            apply (``DecisionEngine(tags_unseen=True)``).
        ecma_patterns: Read a schema's ``pattern`` as ECMA-262 reads it as well as as
            pydantic does, as the doors do, for a caller whose schemas are JSON Schemas
            written for any validator (the Agent Governance Toolkit backend). False, the
            default, keeps pydantic's reading only, as in 1.3.9.
        engine_type: The :class:`DecisionEngine` class to build, for a caller that adds a
            check of its own to how the engine resolves a call's policy (the Agent
            Governance Toolkit backend). The default builds ``DecisionEngine`` itself.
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
        defer_to_host: bool = False,
        sees_declarations: bool = True,
        ecma_patterns: bool = False,
        engine_type: type[DecisionEngine] = DecisionEngine,
    ) -> None:
        self.host = host
        self.engine = engine_type(
            policy,
            config=config,
            agent_id=agent_id,
            agent_roles=tuple(agent_roles),
            strict_contracts=strict_contracts,
            keep_audit_path=True,
            defer_to_host=defer_to_host,
            door_session_guards=False,
            # Each call hands the engine the tool's own declarations (check(tags=)), so the
            # gates that read them (data_flow_policy, capability_policy) apply as @Airlock
            # applies them, where a door refuses or warns of them. A caller that never
            # holds the tool's function refuses or warns of them as a door does.
            tags_unseen=not sees_declarations,
            # A call answered ask is checked again on resume, not run as asked.
            rechecks_asked_calls=True,
        )
        # The contract reads a ``pattern`` as pydantic does only, as in 1.3.9, not also as
        # ECMA-262 (1.3.10). A Python tool's schema is what pydantic generated from its
        # annotations, and the tool validates with pydantic's reading. An MCP server's own
        # schema handed on by Strands' hooks, Agno's MCP toolkit or Haystack's MCPTool is
        # read the same way, as in 1.3.9; reading those as ECMA-262 is for 1.4.0. A caller
        # whose schemas are JSON Schemas written for any validator reads both, as a door.
        self.engine._ecma_patterns = ecma_patterns

    @property
    def config(self) -> AirlockConfig:
        return self.engine.config

    def identity(self, session_id: str | None) -> tuple[str | None, str | None]:
        """The call's agent id and session: the adapter's, else those of the context set
        around the run, as ``@Airlock`` takes them (``core.inherit_identity_from``): that
        context's session only when it names no other agent."""
        ambient = get_current_context()
        agent = self.engine.agent_id
        if agent is None and ambient is not None and ambient.agent_id:
            agent = ambient.agent_id
        if session_id is None and self.host_run() is not None:
            session_id = ambient.session_id if ambient is not None else None
        return agent, session_id

    def host_run(self) -> AirlockContext[Any] | None:
        """The context set around the call when it is the call's run, as the engine joins
        it (``core.ambient_run``): None when there is none, when it names another agent than
        the adapter's, or when it belongs to no run."""
        ambient = get_current_context()
        if ambient is None or ambient._not_a_run:
            return None
        agent = self.engine.agent_id
        if ambient.agent_id and agent and ambient.agent_id != agent:
            return None
        return ambient

    def check(
        self,
        name: str,
        schema: Mapping[str, Any] | None,
        arguments: Any,
        *,
        tool_call_id: str | None = None,
        session_id: str | None = None,
        tags_from: tuple[Any, ...] = (),
        resumed: bool = False,
    ) -> Verdict:
        """Decide one call. Never raises: what cannot be checked is denied, an input schema
        the adapter could not read (``None``) included: both frameworks describe every
        tool's input as an object schema, so a missing one is a shape the adapter does not
        know, and checking against "no arguments" would strip every argument and run the
        tool on its defaults.

        Args:
            name: The tool's name, as the policy lists it.
            schema: The JSON Schema of its input.
            arguments: What the model sent.
            tool_call_id: The framework's id for the call.
            session_id: The framework's session for the run, if it has one.
            tags_from: The framework's tool object and the function it runs, outermost
                first: their declarations apply to the call. One whose declarations cannot
                be read (a roles map that is not one) refuses the call.
            resumed: The check of a call a person was asked about, on the framework's
                resume (``DecisionEngine.check(resumed=)``): its effect record is kept, and
                :meth:`withdraw` gives it back when the person refuses.
        """
        ambient = get_current_context()
        agent, session_id = self.identity(session_id)
        if schema is None:
            return self._refused(
                name, f"the input schema of '{name}' could not be read", session_id
            )
        if not isinstance(arguments, Mapping):
            return self._refused(name, f"the arguments of '{name}' are not an object", session_id)
        request = {
            "schema": "airlock.check/v1",
            "host": self.host,
            "tool": {"name": name, "input_schema": dict(schema)},
            "arguments": dict(arguments),
            "context": {"session_id": session_id, "tool_call_id": tool_call_id},
        }
        try:
            for holder in tags_from:
                if isinstance(holder, _UnreadableHolder):
                    raise holder.error
            tags = tool_tags(*tags_from)
            names = runs_as(*tags_from)
            if any(other != name for other in names):
                tags[RUNS_AS_ATTR] = names
        except Exception as exc:  # noqa: BLE001 - declarations that cannot be read refuse
            logger.warning(
                "tool_call_gate_tags_unreadable",
                host=self.host,
                tool=name,
                error_type=type(exc).__name__,
                error=str(exc),
            )
            return self._refused(
                name, f"the declarations on the tool '{name}' could not be read", session_id
            )
        try:
            return self._decide(request, ambient, agent, tags, resumed)
        except Exception as exc:  # noqa: BLE001 - a call that cannot be checked never runs
            logger.error(
                "tool_call_gate_failed",
                host=self.host,
                tool=name,
                error_type=type(exc).__name__,
            )
            return self._refused(name, f"Airlock could not check the call to '{name}'", session_id)

    async def acheck(
        self,
        name: str,
        schema: Mapping[str, Any] | None,
        live: Callable[[], Any],
        *,
        tool_call_id: str | None = None,
        session_id: str | None = None,
        tags_from: tuple[Any, ...] = (),
    ) -> Verdict:
        """:meth:`check` in a worker thread, for an adapter that then runs the tool with the
        framework's own arguments. ``live`` gives them as they are when it is called: the
        call is refused when they changed while it was checked (1.3.14). Arguments the
        gates changed are the verdict's own, and are not compared."""
        arguments = live()
        held = HeldArguments(arguments, walked=True) if isinstance(arguments, Mapping) else None
        sources: list[Any] = []
        token = ADMITTED_SOURCE.set(sources)  # the thread's context is a copy of this one
        try:
            verdict = await asyncio.to_thread(
                self.check,
                name,
                schema,
                set_apart(arguments),
                tool_call_id=tool_call_id,
                session_id=session_id,
                tags_from=tags_from,
            )
        finally:
            ADMITTED_SOURCE.reset(token)
        if verdict.decision != "allow" or verdict.updated_arguments is not None or held is None:
            return verdict
        now = live()
        if isinstance(now, Mapping) and not held.changed(now):
            return verdict
        self.withdraw(tool_call_id, session_id)
        for ticket in sources:
            ticket.withdraw()
        reason = f"the arguments of '{name}' changed while the call was checked"
        return self._refused(name, reason, self.identity(session_id)[1], ARGUMENTS_CHANGED)

    def _decide(
        self,
        request: dict[str, Any],
        ambient: AirlockContext[Any] | None,
        agent: str | None,
        tags: Mapping[str, Any],
        resumed: bool = False,
    ) -> Verdict:
        if ambient is not None:
            # The engine takes the agent, roles and run from the context as @Airlock does.
            return self.engine.check(request, ambient=ambient, tags=tags, resumed=resumed)
        principal = agent if self.engine.agent_id is None else None
        return self.engine.check(request, principal=principal, tags=tags, resumed=resumed)

    def withdraw(self, tool_call_id: str | None, session_id: str | None = None) -> None:
        """Give back the effect record of a resumed call a person refused, or whose approval
        no longer covers it (``check(resumed=True)`` kept it): it never runs, so a retry
        under its id is a first attempt. Never raises."""
        agent, session_id = self.identity(session_id)
        self.engine.withdraw_admission(tool_call_id, principal=agent, session_id=session_id)

    def end_run(self, session_id: str) -> None:
        """Drop the run the engine keeps for ``session_id`` (a call with no context around
        it joins one per adapter agent and session): the framework says the run ended."""
        self.engine.end_run(session_id)

    def record(
        self,
        tool: str,
        *,
        blocked: bool,
        reason: str | None,
        block_reason: str | None,
        rule_id: str,
        session_id: str | None,
        approver: str | None = None,
        ran: bool = False,
        halts: bool = True,
    ) -> None:
        """Audit what happened to a call after (or instead of) the engine's decision: a
        person's answer, a refusal the engine never saw, a withheld result. Never raises:
        a record that cannot be written is logged.

        A refusal of a call that has not run (``blocked``, not ``ran``: a person said no,
        an approval no longer covers the call, no person could be asked, arguments the
        framework would not run as admitted, a call the gate could not check) halts the
        call's run when the policy's ``RunGuard`` says so, as ``@Airlock`` halts it for a
        refusal before the tool runs: the host's run (:meth:`host_run`), else the engine's
        for the agent and session. A result withheld after the tool ran (``ran``) halts
        nothing, as under ``@Airlock``, and neither do arguments that changed while the call
        was checked, nor the record of a refusal the engine's own check already applied to
        the run (``halts=False``: a call a honeypot answered, whose refusal ``@Airlock``
        judged before it answered)."""
        agent, session_id = self.identity(session_id)
        approvals = None
        if approver is not None:
            approvals = [{"verdict": "deny" if blocked else "grant", "approver": approver}]
        try:
            AuditLogger(
                self.config.audit_log_path if self.config.enable_audit_log else None,
                self.config.enable_audit_log,
            ).log(
                tool,
                blocked=blocked,
                block_reason=block_reason,
                agent_id=agent,
                session_id=session_id,
                error=reason,
                rule_id=rule_id,
                policy_layer=self.host,
                approvals=approvals,
            )
        except Exception as exc:  # noqa: BLE001 - the refusal stands without its record
            logger.error(
                "tool_call_gate_unaudited", host=self.host, tool=tool, error_type=type(exc).__name__
            )
        if blocked and not ran and halts and rule_id != ARGUMENTS_CHANGED:
            self.halt_on_refusal(tool, _HALTS_AS.get(rule_id, block_reason), session_id=session_id)

    def halt_on_refusal(
        self, tool: str, block_reason: str | None, *, session_id: str | None = None
    ) -> None:
        """Halt the call's run when the policy's ``RunGuard`` says a refusal of ``tool``
        with ``block_reason`` halts it, writing no record: the host's run
        (:meth:`host_run`), else the engine's for the agent and session. A run already
        halted keeps its first reason. Never raises."""
        agent, session_id = self.identity(session_id)
        self.engine.halt_on_refusal(
            tool,
            block_reason,
            principal=agent,
            session_id=session_id,
            run=self.host_run(),
            ambient=get_current_context(),  # its metadata, as check() read it
        )

    def sanitized(
        self, result: Any, tool: str, *, session_id: str | None = None
    ) -> tuple[Any, str | None]:
        """``result`` masked as ``@Airlock`` masks a tool's result, keeping its type.

        Returns:
            ``(result, None)``, or ``(None, refusal)`` when the result cannot be read or
            holds data that cannot be masked under ``withhold_unmaskable_output``: the
            refusal is the text the model reads instead, and it is audited.
        """
        if not self.config.sanitize_output:
            return result, None
        from ..core import OutputUnreadableError, _sanitize_tool_output

        try:
            masked, _, _, _ = _sanitize_tool_output(result, self.config, tool)
        except OutputUnreadableError as exc:
            logger.warning("tool_output_withheld", host=self.host, tool=tool, reason=exc.reason)
            text = f"AIRLOCK_BLOCK: {exc}"
            self.record(
                tool,
                blocked=True,
                reason=text,
                block_reason="output_unreadable",
                rule_id="output_withheld",
                session_id=session_id,
                ran=True,
            )
            return None, refusal_text({"error": text})
        return masked, None

    def _refused(
        self, tool: str, reason: str, session_id: str | None, rule_id: str = "adapter_error"
    ) -> Verdict:
        """Refuse a call the gate could not hand the engine, audited, and halt its run (the
        host's, else the engine's for the agent and session) when the policy's
        ``RunGuard`` says so, as the engine does for its own refusals."""
        verdict = _deny(reason, rule_id)
        self.record(
            tool,
            blocked=True,
            reason=verdict.reason,
            block_reason=verdict.block_reason,
            rule_id=rule_id,
            session_id=session_id,
        )
        return verdict


class _UnreadableHolder:
    """An attribute :func:`tool_objects` could not read (its getter raised): its
    declarations are unknown, so ``ToolCallGate.check`` refuses the call."""

    __slots__ = ("error",)

    def __init__(self, error: Exception) -> None:
        self.error = error


def tool_objects(tool: Any, *attributes: str) -> tuple[Any, ...]:
    """``tool`` and the callables it holds under ``attributes`` (its function), the objects
    whose declarations apply to a call (``ToolCallGate.check(tags_from=...)``). Never
    raises: an attribute whose getter raises stands as one that refuses the call."""
    if tool is None:
        return ()
    held: list[Any] = [tool]
    for attribute in attributes:
        try:
            item = getattr(tool, attribute, None)
        except Exception as exc:  # noqa: BLE001 - refused in check(), never skipped
            item = _UnreadableHolder(exc)
        if item is not None:
            held.append(item)
    return tuple(held)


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


def _deny(reason: str, rule_id: str = "adapter_error") -> Verdict:
    return Verdict(
        request_id="adapter",
        decision="deny",
        reason=f"AIRLOCK_BLOCK: {reason}, so it is refused",
        fix_hints=["The operator can find the error in Airlock's log"],
        block_reason="policy_indeterminate",
        rule_id=rule_id,
        retryable=False,
        input_digest="",
    )


__all__ = ["APPROVED_ANSWERS", "ToolCallGate", "approved", "message", "tool_objects"]
