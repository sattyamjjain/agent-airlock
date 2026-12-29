"""Core Airlock decorator for securing MCP tool calls.

The @Airlock decorator provides:
1. Ghost argument detection and stripping
2. Pydantic strict schema validation
3. Self-healing error responses
4. Optional E2B sandbox execution
5. Policy enforcement
6. Audit logging (JSON Lines format)
7. Full async function support
8. Filesystem path validation (V0.3.0)
9. Network egress control (V0.3.0)
10. Honeypot deception (V0.3.0)

Security Notes
--------------

exec() Usage:
    This module contains exec() calls ONLY in docstring examples demonstrating
    how to safely execute user code with sandbox=True. These examples show the
    intended pattern:

        @Airlock(sandbox=True, sandbox_required=True)
        def run_code(code: str) -> str:
            exec(code)  # Runs in E2B MicroVM, never locally
            return "ok"

    With sandbox=True the function never runs in this process because E2B is missing
    or failed: the call is refused with a ``sandbox_error`` response. sandbox_required=True
    also refuses in the one case sandbox=True alone runs locally, which is
    ``agent_airlock.sandbox`` itself failing to import.
    Never use exec() without sandbox protection in production.

Thread Safety:
    This module is thread-safe. The Airlock class can be used as a decorator
    from multiple threads concurrently. State is managed through:
    - contextvars for request-scoped context (AirlockContext)
    - contextvars for the network airgap (in network.py), one per thread and asyncio task
    - Locks in sandbox pool and audit logger

    Lock Acquisition Order (to prevent deadlocks):
    1. _pool_lock (sandbox.py) - sandbox pool access
    2. audit._file_lock (audit.py) - audit file writes
    3. _patch_lock (network.py) - socket interceptor installation

    Note: Locks should never be held across await boundaries or external calls.
"""

from __future__ import annotations

import asyncio
import contextlib
import copy
import dataclasses
import functools
import inspect
import math
import numbers
import os
import re
import threading
import time
import traceback
import uuid
import weakref
from collections.abc import (
    AsyncGenerator,
    AsyncIterator,
    Callable,
    Coroutine,
    Generator,
    Iterable,
    Iterator,
    Mapping,
    Sequence,
)
from contextvars import ContextVar
from datetime import UTC, datetime
from os import PathLike
from pathlib import Path, PurePath
from types import MappingProxyType
from typing import Any, Literal, ParamSpec, TypeVar, overload

from pydantic import BaseModel, ValidationError

from . import telemetry as _telemetry
from ._arg_walk import (
    MAX_DEPTH,
    ArgumentName,
    ArgumentNestingError,
    ArgumentValue,
    BoundArguments,
    argument_walks,
    bind_arguments,
    dependency_markers,
    first_positional,
    held_state,
    host_params,
    host_types,
    injected_params,
    is_framework_object,
    iter_argument_values,
    model_written,
    named_models,
    path_text,
    resolved_params,
    signature_of,
    url_text,
    without_arguments,
    without_injected,
)
from ._base_dir import (
    BaseDirectory,
    current_base,
    file_uri_paths,
    file_uri_prose,
    names_a_local_entry,
    path_texts,
    remembering_entries,
)
from ._coro import is_coroutine_function
from ._held_arguments import ARGUMENTS_CHANGED, HeldArguments
from ._held_arguments import ArgumentsChangedError as ArgumentsChangedError
from ._log import structlog
from ._path_segment import segment_problem
from ._pq import is_pq_key_exchange
from ._sandbox_errors import SandboxError
from ._sandbox_errors import SandboxExecutionError as SandboxExecutionError
from ._sandbox_errors import SandboxUnavailableError as SandboxUnavailableError
from ._url_host import file_url_with_host, web_url_host, whatwg_trimmed
from .approvals import (
    ReadArguments,
    args_digest,
    read_arguments,
    shown_arguments,
    unserializable_arguments,
)
from .audit import (
    AuditLogger,
    _CallSecrets,
    _safe_repr,
    call_known_secrets,
    current_call_secrets,
    known_secrets_scope,
    masked_exception,
    masked_for_log,
    masked_known_names,
    reentered_known_secrets,
)
from .capabilities import (
    Capability,
    CapabilityDeniedError,
    capabilities_to_list,
    get_required_capabilities,
)
from .config import DEFAULT_CONFIG, AirlockConfig
from .context import (
    AirlockContext,
    ContextExtractor,
    _clear_framework_call_id,
    _restore_framework_call_id,
    framework_call_id,
    get_current_context,
    reset_context,
    set_current_context,
)
from .cost_tracking import (
    AirlockBudgetExceeded,
    BudgetEstimate,
    TokenUsage,
    UnknownTierError,
    get_global_tracker,
)
from .data_flow import DataFlowPolicy, TaintEntry, flow_tags, output_provenance
from .delegation import ceiling_chain, delegation_agents
from .effect_guard import (
    IN_PROCESS_SCOPE,
    EffectGuard,
    EffectStoreUnreadable,
    EffectTicket,
    checked_another_tool,
    get_reversibility,
    held_apart,
    held_under,
    is_check_result,
    is_scoped_id,
    records_apart,
)
from .exceptions import AirlockError
from .filesystem import FilesystemPolicy, PathValidationError, validate_path
from .guards import UNDECIDABLE_REASONS, GuardBinding, GuardCall, GuardResult
from .honeypot import (
    create_honeypot_response,
    create_honeypot_response_async,
    should_soft_block,
    should_use_honeypot,
)
from .kill_switch.registry import get as _kill_switch_get
from .kill_switch.registry import is_frozen as _kill_switch_frozen
from .lease_scope import LeaseRefusal, check_lease_scopes, lease_scopes
from .nested_runs import RunBudgetExhausted
from .network import NetworkBlockedError, network_airgap
from .oversight import _ApproverOutcome, _await_with_deadline, _call_with_deadline
from .pinned_dns import _merge_pins, _pinned_keys
from .policy import (
    AgentIdentity,
    PolicyEscalation,
    PolicyMutationError,
    PolicyViolation,
    RateCharge,
    SecurityPolicy,
    ViolationType,
)
from .roles import ROLES_ATTRIBUTE, merge_roles, names_with, role_for, roles_of
from .sanitizer import (
    _rebuild_like,
    sanitize_output,
    sanitize_structured_report,
)
from .self_heal import (
    AirlockResponse,
    BlockReason,
    handle_amplification_exceeded,
    handle_argument_secret,
    handle_budget_exceeded,
    handle_capability_denied,
    handle_capability_needs_sandbox,
    handle_effect_result_withheld,
    handle_effect_status_unknown,
    handle_endpoint_violation,
    handle_escalation,
    handle_ghost_argument_error,
    handle_lease_scope_denied,
    handle_network_blocked,
    handle_output_untrusted,
    handle_path_violation,
    handle_policy_violation,
    handle_rate_limit,
    handle_run_budget_exhausted,
    handle_run_halted,
    handle_validation_error,
)
from .tool_output_trust_guard import ToolOutputTrustError
from .unknown_args import UnknownArgsMode, handle_unknown_args
from .validator import (
    GhostArgumentError,
    create_argument_validator,
    create_strict_validator,
    strip_ghost_arguments,
)

logger = structlog.get_logger("agent-airlock")

P = ParamSpec("P")
R = TypeVar("R")
_T = TypeVar("_T")


@dataclasses.dataclass(frozen=True)
class _ApprovalAsk:
    """What step 2 waits on when a call escalates: the approver, the request it is asked,
    and the deadline (``escalation_timeout_seconds``). The pre-execution steps yield one
    and are sent back the :class:`~agent_airlock.oversight._ApproverOutcome`, so the sync
    path answers it in a worker thread and the async path without blocking the loop.
    Step 2.4 yields one too, under ``DataFlowPolicy(serialize_batch=True)``: a sink's wait
    for its run's untrusted sources, whose answer it does not read (V0.10.29)."""

    approver: Callable[[Any], Any]
    request: Any
    timeout: float


def _loop_key(call: _BoundCall) -> str:
    """The arguments' digest a loop is told by; ``unreadable`` when there is none."""
    try:
        return call.digest or "unreadable"
    except Exception:  # noqa: BLE001 - arguments that do not bind are still one call
        return "unreadable"


def _begin_source(
    wrapper: Callable[..., Any], func_name: str, context: AirlockContext[Any]
) -> None:
    """Count an admitted ``@source(trust="untrusted")`` call as running in its run."""
    source_tag, _ = flow_tags(wrapper)
    if source_tag is not None and source_tag.trust == "untrusted":
        entry = TaintEntry(tool=func_name, kind=source_tag.kind)
        context._flow_ticket = context._flow.begin_source(entry)


def _provenance_metadata(context: AirlockContext[Any] | None) -> dict[str, Any] | None:
    """The success envelope's metadata: the output's provenance tag, when it has one."""
    tag = context._provenance if context is not None else None
    return {"provenance": tag} if tag is not None else None


async def _let_batch_start(_request: Any) -> None:
    """Yield to the event loop once, so the other calls of a sink's batch reach step 2.4.

    ``asyncio.gather`` schedules every call of a batch before any runs; a source queued
    behind the sink counts itself as running when its turn comes, before its first await.
    """
    await asyncio.sleep(0)


def _drive(
    steps: Generator[_ApprovalAsk, _ApproverOutcome, _T], held: _HeldCallbacks | None = None
) -> _T:
    """Run ``steps`` to their result, answering each approval in a worker thread. While an
    approver decides, ``held`` holds nothing: a call the approver makes reports at once."""
    try:
        ask = next(steps)
        while True:
            if held is not None:
                held.active = False
            outcome = _call_with_deadline(ask.approver, ask.request, ask.timeout)
            if held is not None:
                held.active = True
            ask = steps.send(outcome)
    except StopIteration as done:
        result: _T = done.value
        return result


async def _drive_async(
    steps: Generator[_ApprovalAsk, _ApproverOutcome, _T], held: _HeldCallbacks | None = None
) -> _T:
    """:func:`_drive` for the async path: an approval is awaited, the loop runs meanwhile."""
    try:
        ask = next(steps)
        while True:
            if held is not None:
                held.active = False
            outcome = await _await_with_deadline(ask.approver, ask.request, ask.timeout)
            if held is not None:
                held.active = True
            ask = steps.send(outcome)
    except StopIteration as done:
        result: _T = done.value
        return result


class _BoundCall:
    """A call's arguments by name and what one reading of them gives (their digest, and
    what it could not read), each worked out when first asked for.

    Step 2 asks only when a grant, a standing grant or an escalation needs them, so a call
    no approval touches never pays for the digest. ``approval`` holds the digest an
    approver granted and the escalation it answered: pre-execution ends by working the
    digest out again from the live values, so an argument changed while the approver
    was deciding is refused rather than run (agno-agi/agno#10600, V0.10.29).

    The reading is kept while the values stay live, so everything a call is matched on
    before it runs is one digest. A step that waits says so (:meth:`waiting`), and
    :meth:`changed_while_waiting` then reads the values again before the tool runs.
    """

    def __init__(self, bind: Callable[[], Mapping[str, Any]]) -> None:
        self._bind = bind
        self._arguments: Mapping[str, Any] | None = None
        self._read: ReadArguments | None = None
        self._held: HeldArguments | None = None
        self._digested = False
        self._waited = False
        self._matched = False
        self._changed = False
        self.approval: tuple[str, PolicyEscalation] | None = None
        #: Whether a gate that walks argument values reads this call.
        self.walked = False
        #: The tool, whose own body a deferred result may be.
        self.tool: Callable[..., Any] | None = None

    def held(self) -> HeldArguments:
        """What the arguments hold now, to compare once the call has waited (1.3.14)."""
        return HeldArguments(self.arguments, walked=self.walked, bound=self.matched)

    @property
    def arguments(self) -> Mapping[str, Any]:
        if self._arguments is None:
            self._arguments = self._bind()
        return self._arguments

    @property
    def digest(self) -> str | None:
        """The arguments' digest; None when they nest too deep or contain themselves."""
        read = self.read
        return read.digest if read is not None else None

    @property
    def read(self) -> ReadArguments | None:
        """The arguments' one reading; None when they nest too deep or contain themselves."""
        if not self._digested:
            self._digested = True
            with contextlib.suppress(ValueError):
                self._read = read_arguments(self.arguments)
        return self._read

    @property
    def binding(self) -> str | None:
        """The digest an approval or a grant of this call is matched on; None when the
        arguments hold a value only its type stands for in ``digest`` (1.3.14), so nothing
        bound to arguments admits the call."""
        read = self.read
        return read.binding if read is not None else None

    @property
    def matched(self) -> bool:
        """Whether an approval or a grant was matched on the arguments."""
        return self.approval is not None or self._matched

    def grant_matched(self) -> None:
        """A grant or a recorded approval was matched on the arguments, so what it bound to
        is compared after every later wait, whatever replaces the values in between."""
        self._matched = True

    def waiting(self) -> None:
        """Another task may run before the next step: what was read must be read again."""
        self._waited = True
        if self._read is not None and not self.matched and self._held is None:
            self._held = HeldArguments(self.arguments, walked=False)

    def changed_while_waiting(self) -> bool:
        """Whether the values are no longer those read before the call waited (1.3.14). With
        nothing matched on them, their JSON is compared: a sibling call of the batch may
        update an object they share."""
        if self._changed or not self._waited or self._read is None:
            return self._changed
        if self.matched:
            return self.given_now() != self._read.given
        return self._held is not None and self._held.changed(self._bind())

    def given_now(self) -> str | None:
        """The digest of the arguments the host does not fill, as they are now: a method's
        own instance and a framework's context may change while a call waits (1.3.14)."""
        try:
            return read_arguments(self._bind(), self._read).given
        except ValueError:
            return None

    def replace(self, apply: Callable[[], None]) -> None:
        """Change the values the tool will get (``apply``: step 2.76's masking, step 3's
        ``bind_resolved_paths``), then work the arguments and their digest out again, so
        the later steps and the decision record read what the tool runs with. An approval
        moves onto the new digest only when the values were still the ones it approved: one
        changed while the approver was deciding is still refused."""
        approval = self.approval
        unchanged = approval is not None and self.given_now() == approval[0]
        if approval is None:
            self._changed = self.changed_while_waiting()
        apply()
        self._arguments = self._read = self._held = None
        self._digested = self._waited = False
        if approval is not None and unchanged and self.read is not None:
            self.approval = (self.read.given, approval[1])


#: The decision-log ``decision`` an outcome is written with.
_OUTCOME_DECISION: dict[str, Literal["allow", "block", "error"]] = {
    "returned": "allow",
    "replayed": "allow",
    "refused_after_run": "block",
    "network_blocked": "block",
    "arguments_changed": "block",
    "raised": "error",
}


def _block_reason_value(refusal: AirlockResponse | None) -> str:
    if refusal is None or refusal.block_reason is None:
        return ""
    return refusal.block_reason.value


def _refusal_rule(refusal: AirlockResponse | None) -> str:
    """The rule that refused: a call guard's ``rule_id``, the policy check's violation type,
    else the block reason."""
    if refusal is None:
        return "no_refusal"
    if refusal.policy_layer == "guard" and refusal.rule_id:
        # 0.13.0: a call guard's refusal names its binding and rule ("<id>:<rule>", or
        # "guard_error:<id>"); every other refusal keeps the rule it recorded before.
        return refusal.rule_id
    violation = refusal.metadata.get("violation_type")
    if isinstance(violation, str) and violation:
        return violation
    return _block_reason_value(refusal) or "unnamed"


def _digest_of(value: Any) -> str:
    """The canonical digest of ``value`` as one argument set, or ``"unreadable"``."""
    try:
        return args_digest({"value": value})
    except ValueError:
        return "unreadable"


def _decision_details(
    func_name: str,
    context: AirlockContext[Any],
    has_policy: bool,
    policy: SecurityPolicy | None,
    call: _BoundCall,
    refusal: AirlockResponse | None,
    attribution: Mapping[str, Any] | None = None,
) -> dict[str, object]:
    """What a decision entry records: digests of what was decided on, and the verdict.

    The decision context is split as CycloneDX/specification#1016 asks: what the caller
    supplied (the tool, its arguments, the ghost arguments stripped) and the authority
    state the policy judged it by (identity, call metadata, the policy). ``rule_id`` and
    ``layer`` name the refusal and the call-path step it came from. An absent value is
    named (``no_policy``, ``not_evaluated``, ``no_refusal``, ``unreadable``), never left out.

    ``attribution`` (V0.12.0, ``Airlock._attribution``) adds ``approvals``, ``tool_origin``,
    ``tool_definition_digest`` and ``delegation_chain``, each only when the call has it, so
    the entry of a call with none of them, and its record hash, are as before; so do
    ``shadow_refusals`` and (0.18.3) the refusing guard's ``guard_note``. Under
    ``telemetry="otel"`` (0.15.0) the entry names the call's ``trace_id`` and ``span_id``,
    so it joins its span; an untraced call's entry is unchanged.
    """
    if policy is not None:
        policy_digest = policy._compute_policy_digest()
    else:
        policy_digest = "not_evaluated" if has_policy else "no_policy"
    caller = {
        "tool": func_name,
        "args_digest": call.digest or "unreadable",
        "stripped_args": list(context._stripped_args),
    }
    authority = {
        "agent_id": context.agent_id,
        "roles": sorted(context.roles),
        "session_id": context.session_id,
        "workspace_id": context.workspace_id,
        "user_id": context.user_id,
        "metadata_digest": _digest_of(context.metadata),
        "policy_digest": policy_digest,
    }
    caller_digest, authority_digest = _digest_of(caller), _digest_of(authority)
    try:
        read = call.read
        unserializable = (
            list(read.unserializable) if read else unserializable_arguments(call.arguments)
        )
    except Exception:  # noqa: BLE001 - arguments that do not bind are unread here
        unserializable = []
    details: dict[str, object] = {
        "entry": "decision",
        "policy_digest": policy_digest,
        "args_digest": caller["args_digest"],
        "unserializable_args": unserializable,
        "stripped_args": caller["stripped_args"],
        "caller_digest": caller_digest,
        "authority_digest": authority_digest,
        "decision_context_digest": _digest_of([caller_digest, authority_digest]),
        "verdict": (
            "block" if refusal is not None else ("warn" if context._shadow_refusals else "allow")
        ),
        "rule_id": _refusal_rule(refusal),
        "layer": "no_refusal" if refusal is None else context._refused_at or "unnamed",
    }
    for key, value in (attribution or {}).items():
        if value:
            details[key] = value
    ids = _telemetry.current_trace_ids()
    if ids:
        details.update(ids)
    return details


#: What shadow mode (``SecurityPolicy(enforcement="shadow")``, 0.13.0) never records in
#: place of a refusal. Steps before 2 run before there is a policy; the delegation
#: ceiling, run-guard loops, the approval binding and at-most-once dispatch protect the
#: run rather than judge the call; steps 3, 4, 4.5 and 5 (paths, capabilities and the
#: sandbox requirement, leases, endpoints) are the config's gates, not the policy's; a
#: refusal a delegation chain's policy makes (``DelegationCeiling``, as step 2.2 can) is
#: not the tool's policy to waive; a changed frozen policy could otherwise be the very
#: change that turned shadow mode on.
_NEVER_SHADOWED_STEPS = frozenset(
    {"0", "0.5", "0.6", "0.7", "1", "2.1", "2.3", "3", "4", "4.5", "5", "6.5"}
)
_NEVER_SHADOWED_LAYERS = frozenset({"2:approval_binding"})
_NEVER_SHADOWED_REASONS = frozenset(
    {
        BlockReason.POLICY_INDETERMINATE,
        BlockReason.ESCALATION_DENIED,
        BlockReason.ESCALATION_TIMEOUT,
        BlockReason.VALIDATION_ERROR,
        BlockReason.SANDBOX_ERROR,
        BlockReason.KILL_SWITCH,
        BlockReason.STARTUP_HOOK,
        BlockReason.RUN_HALTED,
        BlockReason.EFFECT_STATUS_UNKNOWN,
    }
)
_NEVER_SHADOWED_RULES = frozenset(
    {"frozen_policy_digest", "policy_resolver_error", "policy_resolver_none"}
)
_NEVER_SHADOWED_POLICIES = frozenset({"DelegationCeiling"})
#: Guard rules a shadow-mode policy still enforces: a quarantine is a person's containment
#: decision, like the kill switch and the halt latch (0.17.0).
_NEVER_SHADOWED_GUARD_RULES = frozenset({"quarantined"})
#: Shadow mode's set of unreadable-input refusals lives in ``guards`` (1.3.8), which the
#: URL adapter reads too.
_UNDECIDABLE = UNDECIDABLE_REASONS


#: The shell policy's rule for a URL whose host it cannot read (1.3.8).
_SHELL_UNREADABLE_HOST = "url (unreadable host)"
#: (1.4.0) The rule id of a step-2.77 refusal of a command the shell policy could not read at
#: all (``ShellCommandDecision.unreadable``): its last part is in ``_UNDECIDABLE``.
_SHELL_UNREADABLE_RULE = "shell_command:uninspectable_argument"


def _undecidable(refusal: AirlockResponse) -> bool:
    rule = refusal.rule_id or ""
    return bool(
        {
            refusal.metadata.get("verdict"),
            refusal.metadata.get("violation_type"),
            rule,
            rule.rsplit(":", 1)[-1],
        }
        & _UNDECIDABLE
    )


def _would_escalate(policy: SecurityPolicy, func_name: str, tool: Any) -> bool:
    """Whether step 2 would ask an approver about this tool (``escalate_tools``, or an
    irreversible tool under ``effect_guard.require_approval_for_irreversible``)."""
    try:
        policy.check_escalation(func_name)
        if tool is not None:
            _escalate_irreversible(policy, func_name, tool)
    except PolicyEscalation:
        return True
    return False


#: (1.4.0) The approvers Airlock itself installs on a policy that names none, each the exact
#: object (a door's ``doors.engine._DeferToHost``, which hands an escalation to its host),
#: keyed by ``id`` and held weakly, so a collected one leaves no entry another object could
#: match. Step 2.77 asks only an approver the policy names about a refusal shadow mode would
#: waive, so a door keeps recording such a refusal and allowing the call when it names none.
_STAND_INS: weakref.WeakValueDictionary[int, Any] = weakref.WeakValueDictionary()


def _stand_in(approver: _T) -> _T:
    """Record ``approver`` as one Airlock installs in place of a policy's own (1.4.0), and
    return it. Only this object counts: another of its class, a subclass's, or one that
    carries any attribute, is an approver the policy names."""
    _STAND_INS[id(approver)] = approver
    return approver


def _names_approver(policy: SecurityPolicy) -> bool:
    """Whether ``policy`` names an approver of its own (1.4.0): one is set, and it is not an
    object :func:`_stand_in` recorded."""
    approver = policy.approver
    return approver is not None and _STAND_INS.get(id(approver)) is not approver


def _shadow_waives(
    policy: SecurityPolicy | None,
    layer: str,
    refusal: AirlockResponse,
    func_name: str,
    tool: Any = None,
) -> bool:
    """Whether a shadow-mode ``policy`` records ``refusal`` at ``layer`` and lets the call go
    on (``Airlock._shadowed``'s test, without its record)."""
    if policy is None or getattr(policy, "enforcement", "enforce") != "shadow":
        return False
    return not (
        layer.split(":", 1)[0] in _NEVER_SHADOWED_STEPS
        or layer in _NEVER_SHADOWED_LAYERS
        or refusal.block_reason in _NEVER_SHADOWED_REASONS
        or refusal.rule_id in _NEVER_SHADOWED_RULES
        or (
            refusal.block_reason is BlockReason.GUARD_DENIED
            and (refusal.rule_id or "").rsplit(":", 1)[-1] in _NEVER_SHADOWED_GUARD_RULES
        )
        or refusal.metadata.get("policy") in _NEVER_SHADOWED_POLICIES
        or _undecidable(refusal)
        # A step-2 denial is raised before the escalation is weighed, so shadowing it
        # would skip the approver: a tool an approver would be asked about is refused.
        or (layer == "2:policy" and _would_escalate(policy, func_name, tool))
    )


def _shadow_entry(layer: str, refusal: AirlockResponse) -> dict[str, Any]:
    """The record of a refusal that was let through: where, why and by which rule."""
    return {
        "layer": layer,
        "block_reason": refusal.block_reason.value if refusal.block_reason else None,
        "rule_id": refusal.rule_id,
        "policy_layer": refusal.policy_layer,
    }


class _HeldCallbacks:
    """The ``on_blocked`` calls a call's gates made while ``_pre_execution`` ran (0.13.0).

    They are released when it ends, so a refusal shadow mode recorded reaches the callback
    with ``info["shadow"] = True`` and an enforced one reaches it as before.
    """

    def __init__(self) -> None:
        # [callback, args, kwargs, shadowed, block reason of a shadowed refusal]
        self.calls: list[list[Any]] = []
        self._mark = 0
        # Hold only while the call's own gates run, on the thread that set this up, and
        # never after release: an approver's own calls (another thread, or an await while
        # this is inactive) and anything after the call report at once.
        self.active = True
        self.released = False
        self.thread = threading.get_ident()

    def holding(self) -> bool:
        return self.active and not self.released and threading.get_ident() == self.thread

    def hold(
        self, callback: Callable[..., Any], args: tuple[Any, ...], kwargs: dict[str, Any]
    ) -> None:
        self.calls.append([callback, args, kwargs, False, None])

    def shadow_since_mark(self, block_reason: str | None = None) -> None:
        """Mark every call held since the last mark as belonging to a shadowed refusal."""
        for entry in self.calls[self._mark :]:
            entry[3] = True
            entry[4] = block_reason
        self._mark = len(self.calls)


#: Where ``agent_airlock.doors`` collects a call's refusals, ``rule_id`` and layer
#: included, which ``AirlockResponse.to_dict()`` leaves out (0.14.0). Set only by a door
#: around one check; every refusal path logs through ``_log_blocked``.
_REFUSAL_OBSERVER: ContextVar[list[AirlockResponse] | None] = ContextVar(
    "airlock_refusal_observer", default=None
)

#: The current call's held ``on_blocked`` calls, set around ``_pre_execution`` only.
_HELD_CALLBACKS: ContextVar[_HeldCallbacks | None] = ContextVar(
    "airlock_held_on_blocked", default=None
)


#: The guarded call in progress, a one-slot cell its wrapper opens and ``_pre_execution``
#: fills once it has the call's context, so every ``on_blocked`` info names the agent and
#: session (0.17.0; until then an ``AlertRouter`` rule ``per="agent"`` saw none).
_CALL_IDENTITY: ContextVar[list[AirlockContext[Any]] | None] = ContextVar(
    "airlock_call_identity", default=None
)


#: The framework call id ``tool_call_scope`` set around this guarded call, taken at its
#: entry; the scope itself is cleared for the call's duration, so a guarded call the tool
#: makes does not inherit the outer call's id (an effect guard would read it as reused).
_SCOPED_CALL_ID: ContextVar[tuple[str | None] | None] = ContextVar(
    "airlock_scoped_call_id", default=None
)


@contextlib.contextmanager
def _identity_scope() -> Iterator[None]:
    """Open the call's identity cell, and take the framework's call id, for the duration
    of one guarded call."""
    token = _CALL_IDENTITY.set([])
    scoped = _SCOPED_CALL_ID.set((framework_call_id(),))
    cleared = _clear_framework_call_id()
    try:
        yield
    finally:
        _restore_framework_call_id(cleared)
        _SCOPED_CALL_ID.reset(scoped)
        _CALL_IDENTITY.reset(token)


def _note_identity(context: AirlockContext[Any]) -> None:
    cell = _CALL_IDENTITY.get()
    if cell is not None:
        cell[:] = [context]


def _with_identity(args: tuple[Any, ...]) -> tuple[Any, ...]:
    """``on_blocked``'s arguments with ``agent_id`` and ``session_id`` added to its info
    dict where the gate left them out: the call's own context, else the one set around it
    (a stream's body runs after the call returned)."""
    if len(args) < 3 or not isinstance(args[2], dict):
        return args
    info = args[2]
    if "agent_id" in info and "session_id" in info:
        return args
    cell = _CALL_IDENTITY.get()
    context = cell[0] if cell else get_current_context()
    if context is None:
        return args
    enriched = dict(info)
    enriched.setdefault("agent_id", context.agent_id)
    enriched.setdefault("session_id", context.session_id)
    return (*args[:2], enriched, *args[3:])


def _with_block_reason(args: tuple[Any, ...], block_reason: str | None) -> tuple[Any, ...]:
    """``on_blocked``'s arguments with the refusal's ``block_reason`` (the value the caller
    reads) added to its info dict, when the gate gave none."""
    if block_reason is None or len(args) < 3 or not isinstance(args[2], dict):
        return args
    if args[2].get("block_reason") is not None:
        return args
    return (*args[:2], {**args[2], "block_reason": block_reason}, *args[3:])


def _final_block_reason(result: Any) -> str | None:
    """The block reason of the refusal ``_pre_execution`` returned, if it returned one."""
    if isinstance(result, tuple) and len(result) > 3 and isinstance(result[3], AirlockResponse):
        reason = result[3].block_reason
        return reason.value if reason is not None else None
    return None


def _shadowed_info(args: tuple[Any, ...]) -> tuple[Any, ...]:
    """``on_blocked``'s arguments with ``"shadow": True`` added to its info dict."""
    if len(args) >= 3 and isinstance(args[2], dict):
        return (*args[:2], {**args[2], "shadow": True}, *args[3:])
    return args


def _merged_metadata(context: AirlockContext[Any]) -> Mapping[str, Any]:
    """The host tags a call guard reads: the call's own context metadata over the context
    set around the call, as :func:`_call_metadata` reads them one key at a time."""
    ambient = get_current_context()
    merged: dict[str, Any] = dict(ambient.metadata) if ambient is not None else {}
    merged.update({key: value for key, value in context.metadata.items() if value is not None})
    if merged.get("tool_call_id") is None:
        framework = _framework_call_id(context)
        if framework is not None:
            merged["tool_call_id"] = framework
    return MappingProxyType(merged)


def _guard_indeterminate(func_name: str, binding: GuardBinding) -> AirlockResponse:
    """The refusal of a call whose enforcing guard raised or returned no ``GuardResult``."""
    return AirlockResponse.blocked_response(
        reason=BlockReason.POLICY_INDETERMINATE,
        error=(
            f"AIRLOCK_BLOCK: Tool '{func_name}' refused: guard '{binding.id}' could not decide, "
            "so the call is refused rather than allowed"
        ),
        fix_hints=[
            "A guard failed; this is not about the arguments",
            "Retry once the operator has fixed the guard",
        ],
        metadata={"function": func_name, "policy": "CallGuard", "guard": binding.id},
        rule_id=f"guard_error:{binding.id}",
        policy_layer="guard",
    )


def _decision_unrecorded(func_name: str) -> AirlockResponse:
    """The refusal of an admitted call whose decision the log could not hold."""
    return AirlockResponse.blocked_response(
        reason=BlockReason.POLICY_INDETERMINATE,
        error=(
            f"AIRLOCK_BLOCK: the decision to run '{func_name}' could not be written to the "
            "decision log, so the call is not run"
        ),
        fix_hints=[
            "The decision log could not be written; this is not about the arguments",
            "Retry once the operator has fixed the log",
        ],
        metadata={"function": func_name},
    )


def _arguments_changed(func_name: str) -> AirlockResponse:
    """The refusal of an admitted call whose arguments changed before the tool ran."""
    return AirlockResponse.blocked_response(
        reason=BlockReason.POLICY_INDETERMINATE,
        error=(
            f"AIRLOCK_BLOCK: the arguments of '{func_name}' changed after they were checked, "
            "so the call is not run"
        ),
        fix_hints=[
            "Something else changed the arguments while the call waited to run",
            "Send the call again; its arguments are checked as they are then",
            "If parallel calls share an object their tools update, the host keeps it on the "
            "run's context instead of passing it as an argument",
        ],
        metadata={"function": func_name},
        rule_id=ARGUMENTS_CHANGED,
    )


def _escalate_irreversible(policy: SecurityPolicy, func_name: str, tool: Any) -> None:
    """Raise the escalation ``EffectGuard.require_approval_for_irreversible`` asks for.

    Raises:
        PolicyEscalation: The policy's effect guard escalates irreversible tools and this
            tool is irreversible (untagged counts), whatever ``escalate_tools`` says.
    """
    guard = policy.effect_guard
    if guard is None or not guard.require_approval_for_irreversible:
        return
    if get_reversibility(tool) != "irreversible":
        return
    raise PolicyEscalation(
        f"Tool '{func_name}' has an irreversible effect and needs a human's approval",
        tool_name=func_name,
        reason="irreversible effect (EffectGuard.require_approval_for_irreversible)",
        rule="effect_guard:irreversible",
    )


def _effect_refusal_reason(refusal: str, guard: Any) -> str:
    """What an effect-guard refusal tells the caller, by ``EffectTicket.refusal``."""
    if refusal == "no_target":
        return "an irreversible call names its target: pass one of " + ", ".join(guard.target_args)
    if refusal == "call_id_reused":
        return "this tool_call_id was used before for a call with other arguments or another tool"
    if refusal == "looked_up":
        return (
            "the effect store still holds this tool_call_id under a look-up it did not give "
            "back, so the call was not run; its release has to work, or it needs a "
            "get(tool_call_id)"
        )
    return (
        "the call carries no tool_call_id, so it cannot be run at most once; the host or "
        "adapter puts one on the call's context (AirlockContext(metadata={'tool_call_id': "
        "...}))"
    )


def _not_the_checked_call(guard: EffectGuard, call_id: str, tool_name: str) -> str | None:
    """Why a tool may not run under ``call_id`` after what a check recorded for it; None when
    it may (1.3.14). Its arguments are not compared with the checked ones: a framework fills
    in defaults and builds types on the way, and the tool's own policy judges them."""
    if is_scoped_id(call_id):
        return "this tool_call_id is spelled like the record of a check, which no framework sends"
    record = held_under(guard.store, f"{IN_PROCESS_SCOPE}:{call_id}")
    if record is not None and checked_another_tool(record, tool_name):
        return "this tool_call_id was used before for a check of another tool"
    return None


def _effect_replay(context: AirlockContext[Any]) -> Any:
    """The committed record a replayed call returns instead of running, or None."""
    ticket: EffectTicket | None = context._effect
    return ticket.replay if ticket is not None else None


def _held_for_record(
    context: AirlockContext[Any], refusal: AirlockResponse | None
) -> HeldArguments | None:
    """What an admitted call's arguments hold before its decision is written (1.3.14); None
    for a refused call and a replay, which run nothing."""
    call = context._call
    if refusal is not None or call is None or _effect_replay(context) is not None:
        return None
    held: HeldArguments = call.held()
    return held


def _changed_in_record(context: AirlockContext[Any], held: HeldArguments | None) -> bool:
    """Whether the arguments changed while the decision was written."""
    if held is None:
        return False
    arguments: Mapping[str, Any] = context._call.arguments
    return held.changed(arguments)


def _effect_released(context: AirlockContext[Any] | None) -> None:
    """Give back the effect ticket of a call refused before it ran (the decision log
    could not take it, after step 6.5 admitted it), so a retry is a first attempt."""
    ticket: EffectTicket | None = context._effect if context is not None else None
    if ticket is not None:
        ticket.released()


def _effect_failed(context: AirlockContext[Any] | None, error: BaseException) -> None:
    """Tell the call's effect ticket the tool raised: unknown or released."""
    ticket: EffectTicket | None = context._effect if context is not None else None
    if ticket is not None:
        ticket.failed(error)


def _effect_done(context: AirlockContext[Any] | None, value: _T, *, deferred: bool = False) -> _T:
    """Record ``value`` as the call's committed result; return it."""
    ticket: EffectTicket | None = context._effect if context is not None else None
    if ticket is not None:
        ticket.committed(value, deferred=deferred)
    return value


#: What the model reads for each signed-identity problem (1.4.0): no identity value.
_IDENTITY_PROBLEMS = {
    "identity_missing": "the call carries no signed agent identity",
    "identity_malformed": "its signed identity cannot be read",
    "identity_crypto_missing": "this server cannot check signatures without the [crypto] extra",
    "identity_unknown_signer": "no trusted key signed its identity",
    "identity_bad_signature": "its identity signature does not verify",
    "identity_no_expiry": "its signed identity carries no expiry",
    "identity_expired": "its signed identity has expired",
    "identity_not_yet_valid": "its signed identity is not valid yet",
    "identity_mismatch": (
        "the call runs as an agent, session or role its signed identity does not name"
    ),
}

#: Policy violations that refuse the tool itself, whatever the call: never retryable.
_TOOL_DENIALS = frozenset(
    {
        ViolationType.TOOL_DENIED.value,
        ViolationType.TOOL_NOT_ALLOWED.value,
        ViolationType.EMPTY_ALLOWLIST.value,
    }
)


def _hold_rate_charge(context: AirlockContext[Any], charge: RateCharge | None) -> None:
    """Keep the rate tokens one policy check took with those the call's earlier checks
    took: a delegated run's ceilings (step 2.1) each take their own."""
    if charge is None:
        return
    held: RateCharge | None = context._rate_charge
    if held is None:
        context._rate_charge = charge
    else:
        held.limiters.extend(charge.limiters)


def _refund_rate(context: AirlockContext[Any]) -> None:
    """Give back the rate tokens a call took at steps 2 and 2.1 and did not run on."""
    charge = context._rate_charge
    if charge is not None:
        charge.refund()
        context._rate_charge = None


# Type alias for policy resolver functions. A resolver that returns None refuses the call
# (V0.10.24; it used to run the call with no policy at all): return PERMISSIVE_POLICY to
# allow a call on purpose.
PolicyResolver = Callable[[AirlockContext[Any]], SecurityPolicy | None]

# Substrings that indicate a parameter name is sensitive and must not
# appear in debug logs. Any key whose lowercase form CONTAINS any of
# these substrings is filtered. This catches both exact matches
# (`password`) and compound variants (`user_password`, `my_api_key`,
# `aws_secret_key`, `session_cookie`, `db_token`, ...) that a previous
# exact-match implementation leaked.
SENSITIVE_PARAM_SUBSTRINGS: tuple[str, ...] = (
    "password",
    "passwd",
    "pwd",
    "secret",
    "token",
    "api_key",
    "apikey",
    "authorization",
    "auth",
    "credential",
    "private_key",
    "privatekey",
    "access_token",
    "refresh_token",
    "session",
    "cookie",
    "ssn",
    "credit_card",
    "card_number",
)

# Legacy exact-match set kept for backward compatibility with any
# downstream code that imported SENSITIVE_PARAM_NAMES before v0.5.0.
# New code should rely on the substring check in _filter_sensitive_keys.
SENSITIVE_PARAM_NAMES = frozenset(SENSITIVE_PARAM_SUBSTRINGS) | {"key"}


def _filter_sensitive_keys(keys: list[str]) -> list[str]:
    """Filter out sensitive parameter names from a list of keys.

    SECURITY: Prevents leaking sensitive parameter names to logs. Uses
    substring matching so that compound names (`user_password`,
    `my_api_key`, `aws_secret_key`, `session_cookie`) are caught in
    addition to exact matches.
    """
    filtered: list[str] = []
    for k in keys:
        lowered = k.lower()
        if any(s in lowered for s in SENSITIVE_PARAM_SUBSTRINGS):
            continue
        filtered.append(k)
    return filtered


# Parameter names that typically contain file paths. The plurals name a list of paths: an
# item of a list or set is checked under its container's name (`_arg_walk`).
PATH_PARAM_NAMES = frozenset(
    {
        "path",
        "paths",
        "file",
        "files",
        "filename",
        "filenames",
        "filepath",
        "filepaths",
        "file_path",
        "file_paths",
        "directory",
        "directories",
        "dir",
        "dirs",
        "folder",
        "folders",
        "source",
        "destination",
        "dest",
        "src",
        "target",
        "input_file",
        "output_file",
        "config_file",
        "log_file",
    }
)


def _looks_like_path(key: str, value: Any) -> bool:
    """Check if a parameter looks like a file path.

    Uses heuristics based on:
    - Parameter name patterns
    - Value patterns (absolute, drive-rooted, home-relative or traversing shape, path
      separators, common file extensions), read since 1.3.10 in each text a host may read
      the value as (``_base_dir.path_texts``: trimmed of whitespace and U+FEFF, prepared
      as a WHATWG URL parser prepares one), so ``\ufeff/etc/passwd`` is a path
    """
    if not isinstance(value, str):
        return False

    # Check parameter name
    if key.lower() in PATH_PARAM_NAMES:
        return True

    return any(_shaped_like_a_path(form) for form in path_texts(value))


def _shaped_like_a_path(value: str) -> bool:
    """:func:`_looks_like_path`'s value patterns, for one text."""
    value_lower = value.lower()

    # Absolute, drive-rooted, home-relative or parent-traversing by shape: the test the
    # nested walk applies. Until 0.10.26 only the first two were read here, so a bare
    # ``~`` or ``..`` under a parameter not named like a path had no separator to match
    # and never reached the filesystem gate, while the same value inside a list did.
    if _absolute_or_escaping_text(value.strip()):
        return True

    # Relative paths with separators
    if "/" in value or "\\" in value:
        # Exclude URLs, but (1.3.10) not a string whose first part names an entry where the
        # tool opens it: ``xy://creds`` opens ``xy:/creds`` beside a directory ``xy:``
        return "://" not in value or names_a_local_entry(value) is True

    # Common file extensions
    return any(
        value_lower.endswith(ext) for ext in (".txt", ".json", ".yaml", ".yml", ".env", ".py")
    )


# Parameter names that typically contain URLs
URL_PARAM_NAMES = frozenset(
    {
        "url",
        "uri",
        "endpoint",
        "href",
        "link",
        "api_url",
        "base_url",
        "callback_url",
        "redirect_url",
        "webhook_url",
        "resource_url",
        "urls",
        "uris",
        "endpoints",
        "links",
        "hrefs",
    }
)


def _looks_like_url(key: str, value: Any) -> bool:
    """Check if a parameter looks like a URL.

    Uses heuristics based on:
    - Parameter name patterns
    - Value patterns (starts with http://, https://)
    """
    if not isinstance(value, str):
        return False

    # Check parameter name
    if key.lower() in URL_PARAM_NAMES:
        return True

    # Check value patterns
    return value.startswith("http://") or value.startswith("https://")


# A URL as a string: any `scheme://`, case-insensitive, after optional whitespace. HTTP
# clients accept `HTTP://` and a leading space, and `file://` or `gopher://` reach a host or
# a file just as surely; deny-by-default reads them all.
_URL_SCHEME_PREFIX = re.compile(r"\s*[A-Za-z][A-Za-z0-9+.\-]*://")
_DRIVE_PATH = re.compile(r"[A-Za-z]:[\\/]")
# Home-relative by shape: a bare `~`, `~/...` or `~user/...` (a separator after the name).
# Not `~5` or `~ 10 minutes`: approximations in free text are not paths.
_HOME_RELATIVE = re.compile(r"~(?:[A-Za-z0-9._-]*[\\/]|$)")
_PATH_EXTENSIONS = (".txt", ".json", ".yaml", ".yml", ".env", ".py")


def _is_absolute_or_escaping(value: str) -> bool:
    """An absolute, drive-rooted, home-relative or parent-traversing path, by its shape, in
    any text a host may read it as (1.3.10, ``_base_dir.path_texts``)."""
    return any(_absolute_or_escaping_text(form.strip()) for form in path_texts(value))


def _absolute_or_escaping_text(stripped: str) -> bool:
    return (
        stripped.startswith(("/", "\\"))
        or _HOME_RELATIVE.match(stripped) is not None
        or _DRIVE_PATH.match(stripped) is not None
        or stripped == ".."
        or "../" in stripped
        or "..\\" in stripped
    )


def _looks_like_nested_path(key: str, value: str, nearest: str | None = None) -> bool:
    """Whether a string inside a container (or a mapping key) is a filesystem path.

    Stricter than :func:`_looks_like_path`, which still decides top-level arguments: a
    nested string is a path when its shape is absolute, home-relative or traversing, or
    when it sits under a path-named key and has a separator or a file extension, or when
    it has both a separator and a file extension. A MIME type (``application/json``),
    ``and/or`` in prose, or a bare word under ``source`` is not. Since 1.3.10 each test
    reads every text a host may read the value as (``_base_dir.path_texts``). ``nearest``
    (1.3.10): the key nearest the value, when ``key`` is another (:func:`_nested_key`).
    """
    if _is_absolute_or_escaping(value):
        return True
    return any(_nested_path_text(key, form, nearest) for form in path_texts(value))


def _nested_path_text(key: str, value: str, nearest: str | None = None) -> bool:
    """:func:`_looks_like_nested_path`'s separator and extension tests, for one text (1.3.10:
    each text a host may read the value as). A string holding ``://`` whose first part names
    no entry where the tool opens it (``_base_dir.names_a_local_entry``) is a URL; one whose
    first part does meets these tests as any other string does. Where a door has nothing to
    look in (its host named no directory), it is a path under a path-named key nearest it
    (``nearest``, else ``key``), which step 3 refuses as relative, and a URL under any other:
    ``{"source": {"url": "https://..."}}`` is a URL, ``{"files": ["xy://c"]}`` a path. In
    process, where nothing can be looked in only because this process may not search its
    working directory, it is a URL: no tool opens a relative path there either."""
    path_key = key.lower() in PATH_PARAM_NAMES
    if "://" in value:
        entry = names_a_local_entry(value)
        if not entry:
            named = key if nearest is None else nearest
            door = current_base() is not None
            return entry is None and door and named.lower() in PATH_PARAM_NAMES
    has_separator = "/" in value or "\\" in value
    has_extension = value.lower().endswith(_PATH_EXTENSIONS)
    if path_key:
        return has_separator or has_extension
    return has_separator and has_extension


def _prose(item: ArgumentValue, role: str | None, text: str) -> bool:
    """(1.3.10) Whether step 3 reads ``text``, a string that starts with ``file:`` followed
    by whitespace (``_base_dir.file_uri_prose``), as prose: in an argument with no ``path``
    role, under no path-named key (the argument's own name, or the key nearest the value).
    A path argument's ``file:`` text is read as a URI whatever follows the scheme."""
    if role == "path" or item.key.lower() in PATH_PARAM_NAMES:
        return False
    return item.argument.lower() not in PATH_PARAM_NAMES and file_uri_prose(text)


def _filesystem_path(item: ArgumentValue, role: str | None = None) -> str | None:
    """The filesystem path one argument value names, or None when it names none
    (:func:`_path_and_text`).

    Raises:
        UnreadableFileURI: A ``file:`` URI that names no single absolute path.
    """
    found = _path_and_text(item, role)
    return None if found is None else found[0]


def _path_and_text(item: ArgumentValue, role: str | None = None) -> tuple[str, str] | None:
    """The filesystem path one argument value names and the text it was read from, or None
    when it names none.

    An ``os.PathLike`` always names one, and so does a ``file:`` URI, as a string or as a
    URL object (pydantic ``FileUrl`` / ``AnyUrl``, ``urllib.parse`` results); until
    0.10.28 a URL object never did, so ``FileUrl("file:///etc/shadow")`` skipped this gate.
    A URL object of any other scheme names no path; step 5 reads it as a URL. A top-level
    string does when :func:`_looks_like_path` says so (unchanged); a nested string or a
    mapping key when :func:`_looks_like_nested_path` does. A ``path`` role makes the
    argument's string one whatever its shape, and (1.3.10) each string item of it reached
    through sequences and sets alone (``["xy://creds"]``); a mapping key in it, and a
    string under an object's property (``mode``, ``label``), is read by the nested rule as
    under a path-named key. ``free_text`` or ``command`` means none
    (``roles.py``, 0.14.0). Bytes are read by :func:`_bytes_paths`, not here. Since 1.3.7
    a string is read by its own text (``str.__str__``), whatever a subclass's methods say,
    and a string or key nested anywhere in a path-named argument is read as one under a
    path-named key (``files={"x": ".env"}``). Since 1.3.10 a ``file:`` URI is any value
    some text a host reads it as is one (``_base_dir.file_uri_paths``), its path the first
    path it names.

    Raises:
        UnreadableFileURI: A ``file:`` URI that names no single absolute path.
    """
    value = item.value
    if role in ("free_text", "command"):
        return None  # 0.14.0: text the tool stores or a command line, not a path
    if isinstance(value, str):
        value = str.__str__(value)  # (1.3.7) its own text, whatever a subclass overrides
    if role == "path" and not item.is_key and not item.in_object and isinstance(value, str):
        return value, value
    pathlike = path_text(value)
    if pathlike is not None:
        return str.__str__(pathlike), str.__str__(pathlike)
    url = url_text(value)
    text = str.__str__(url) if url is not None else value
    if not isinstance(text, str):
        return None
    uris = None if url is None and _prose(item, role, text) else file_uri_paths(text)
    if uris is not None:
        return uris[0], text
    if url is not None:
        return None
    if item.depth == 0:  # a top-level argument, or (1.3.7) an argument's own name
        return (text, text) if _looks_like_path(item.key, text) else None
    shaped = _looks_like_nested_path(_nested_key(item, role), text, _nearest_key(item, role))
    return (text, text) if shaped else None


def _nested_key(item: ArgumentValue, role: str | None) -> str:
    """The key a nested value or mapping key is read under: (1.3.7) in a path-named
    argument that argument's name, whatever the key nearest it; (1.3.10) under a ``path``
    role a path-named key; else the key nearest it."""
    if role == "path":
        return "path"
    return item.argument if item.argument.lower() in PATH_PARAM_NAMES else item.key


def _nearest_key(item: ArgumentValue, role: str | None) -> str:
    """(1.3.10) The key nearest a nested value (a list's items keep the list's name), which
    decides a string holding ``://`` where nothing can be looked in; under a ``path`` role
    a path-named key."""
    return "path" if role == "path" else item.key


class _UnreadableBytes(Exception):
    """Bytes step 3 cannot read from their own storage (1.3.7): the call is refused."""


#: (1.3.7) The values step 3 reads as bytes.
_BYTES_TYPES = (bytes, bytearray, memoryview)


def _bytes_readings(value: bytes | bytearray | memoryview) -> tuple[bytes, ...]:
    """The bytes a bytes value holds (1.3.7), read from its own storage: ``bytes.__bytes__``
    for a bytes subclass, bytearray's own copy for a bytearray subclass,
    ``memoryview.tobytes``, never a method a subclass can override (``__bytes__``,
    ``__buffer__``, ``decode``), which may say one thing while ``open`` reads another. For
    a subclass also what ``bytes()`` gives (1.3.5's reading), when it differs.

    Raises:
        _UnreadableBytes: A reading failed: a released view, or a subclass whose
            ``bytes()`` raises or gives no bytes.
    """
    try:
        if isinstance(value, memoryview):
            return (memoryview.tobytes(value),)
        exact = bytes.__bytes__(value) if isinstance(value, bytes) else bytes(bytearray.copy(value))
        if type(value) in (bytes, bytearray):
            return (exact,)
        told = bytes(value)
        if not isinstance(told, bytes):  # pragma: no cover - bytes() checks it
            raise TypeError("bytes() gave no bytes")
        told = bytes.__bytes__(told)
    except Exception as e:  # noqa: BLE001 - any failure is a value step 3 cannot read
        raise _UnreadableBytes(type(e).__name__) from e
    return (exact,) if told == exact else (exact, told)


def _bytes_name_a_path(item: ArgumentValue, role: str | None = None) -> bool:
    """Whether bytes at ``item`` are read as a path (1.3.7): under a path-named key, the
    argument's own at the top level, and nested ones by the key they sit under as a string
    nested there is (in a path-named argument, whatever the key nearest them), and (1.3.10)
    anywhere in an argument with a ``path`` role. Bytes anywhere else are content, an
    upload's ``data=b"..."``, and are not read, as in 1.3.5."""
    if role == "path":
        return True
    if item.depth == 0:
        return item.key.lower() in PATH_PARAM_NAMES
    return _nested_key(item, role).lower() in PATH_PARAM_NAMES


def _bytes_paths(item: ArgumentValue, role: str | None) -> tuple[tuple[str, str], ...]:
    """The paths a bytes value at ``item`` names (1.3.7), each with the text it was read
    from (1.3.10): each of its
    :func:`_bytes_readings` read as text (:func:`_bytes_text`) and shaped as a path where a
    string there would be. An ``os.PathLike`` bytes subclass always names one, also as
    ``os.fspath`` gives it (as 1.3.5 read it). A subclass's own reading is tried under any
    key (1.3.5 called ``bytes()`` on every bytes value), and a released view is read only
    where bytes name a path. (1.3.10) Under a ``path`` role bytes are read as a string
    there is (:func:`_path_and_text`): the argument's, or an item of it, as a path whatever
    its shape; a mapping key and an object's property by the nested rule.

    Raises:
        _UnreadableBytes: A reading the value needs failed.
        UnreadableFileURI: (1.3.10) A ``file:`` URI that names no single absolute path.
    """
    if role in ("free_text", "command"):
        return ()
    value = item.value
    pathlike = isinstance(value, PathLike)
    named = _bytes_name_a_path(item, role)
    if not named and not pathlike and type(value) in _BYTES_TYPES:
        return ()  # content, read by nothing here (1.3.5 read none of it as a path)
    readings = _bytes_readings(value)
    texts = [text for text in map(_bytes_text, readings) if text is not None]
    if pathlike:
        try:
            told = path_text(value)
        except Exception as e:  # noqa: BLE001 - 1.3.5 raised here: a value it cannot read
            raise _UnreadableBytes(type(e).__name__) from e
        named_texts = [*texts, *([str.__str__(told)] if told is not None else [])]
        return tuple((text, text) for text in dict.fromkeys(named_texts))
    if not named:
        return ()  # read only to see that it can be: 1.3.5 called bytes() on it
    # a ``file:`` URI names its path, as a string's does (1.3.10: in any text a host reads)
    found: list[tuple[str, str]] = []
    key = _nested_key(item, role)
    # (1.3.10) as a string there: a path whatever its shape (its URI read as its other form)
    every = role == "path" and not item.is_key and not item.in_object
    for text in texts:
        if every:
            found.append((text, text))
            continue
        uris = file_uri_paths(text)
        if uris is not None:
            found.append((uris[0], text))
            continue
        shaped = _looks_like_path(item.key, text) if item.depth == 0 else None
        nested = shaped is None and _looks_like_nested_path(key, text, _nearest_key(item, role))
        if shaped or nested:
            found.append((text, text))
    return tuple(dict.fromkeys(found))


def _bytes_word(item: ArgumentValue, text: str, role: str | None = None) -> bool:
    """Whether ``item`` holds bytes that are not shaped like a path (1.3.7): no absolute,
    home-relative or traversing shape, no separator and no file extension. Such bytes may
    be what a tool stores, an upload's ``file=b"hello world"``, so step 3 reads them
    against the deny rules (a pattern, where a link leads) but not against the allowed
    roots. Every bytes value 1.3.5 read as a path (under a path-named key, absolute or
    escaping) is shaped, so it still meets the roots, and (1.3.10) so do bytes under a
    ``path`` role, which declares them a path."""
    if role == "path" or not isinstance(item.value, (bytes, bytearray, memoryview)):
        return False
    return not _looks_like_path("", text)


def _without_roots(policy: FilesystemPolicy) -> FilesystemPolicy:
    """``policy`` with no allowed roots (1.3.7, for :func:`_bytes_word` values). A policy
    that cannot be copied is returned whole: its roots then apply."""
    try:
        return dataclasses.replace(policy, allowed_roots=[])
    except Exception:  # noqa: BLE001 - a subclass whose copy fails keeps its roots
        return policy


def _bytes_text(raw: bytes) -> str | None:
    """The text bytes name a path as (1.3.7), read as a POSIX name is: UTF-8, each byte
    that is not as its surrogate escape. None for bytes holding a NUL or longer than 4096
    bytes: no ``open`` takes either, so they are content."""
    if b"\x00" in raw or len(raw) > 4096:
        return None
    return raw.decode("utf-8", "surrogateescape")


def _with_argument_names(
    arguments: Mapping[str, Any],
    roles: Mapping[str, str] | None,
    passed_names: Iterable[Any] = (),
) -> Iterator[tuple[ArgumentValue, str | None]]:
    """Every leaf value of ``arguments`` (:func:`iter_argument_values`) with its role, and
    (1.3.7) first each argument's name, read with no role as a top-level string under a
    key that names no path is: a ``**kwargs`` item's name is the model's to choose, and a
    tool may open it (``f(**{".env": 1})``). A parameter's own name is an identifier, which
    names no path. A name is read by its own text (``str.__str__``), and so is each str
    subclass among ``passed_names`` (the keyword names as the call passed them), beside the
    name the argument walk bound it under, which its ``__str__`` gave."""
    for name in arguments:
        text = name.key if isinstance(name, ArgumentName) else name
        # (1.3.7) a name's own text, whatever a str subclass's ``__str__`` says
        text = str.__str__(text) if isinstance(text, str) else str(text)
        label = str.__str__(name) if isinstance(name, str) else str(name)
        # depth 0 with ``is_key``: read by the top-level rule, never rebound to a path
        name_item = ArgumentValue(key="kwargs", path=label, value=text, depth=0, is_key=True)
        yield name_item, None
    for name in passed_names:
        if isinstance(name, str) and type(name) is not str:
            text = str.__str__(name)
            yield ArgumentValue(key="kwargs", path=text, value=text, depth=0, is_key=True), None
    for item in iter_argument_values(arguments):
        yield item, role_for(item, roles)


#: (1.3.10) An ``http`` or ``https`` URL, which ``bind_resolved_paths`` passes as given.
_WEB_URL = re.compile(r"[\x00-\x20]*https?://", re.IGNORECASE)


def _bound_path_value(value: Any, path: str, resolved: Path) -> Any:
    """What ``FilesystemPolicy(bind_resolved_paths=True)`` hands the tool for ``value``.

    A plain path string becomes the absolute path it resolved to, a ``pathlib`` path the
    same, in its own class. None (passed as given): a ``file:`` URI, whose string is not
    the path, any other ``os.PathLike``, whose type cannot be rebuilt, and (1.3.10) an
    ``http`` or ``https`` URL in any text a host reads it as (``_base_dir.path_texts``,
    ``\ufeffhttps://`` among them), read as a path only beside a directory so named: the
    tool gets the URL. A string of another scheme so read is bound.
    """
    if isinstance(value, str):
        if any(_WEB_URL.match(form) for form in path_texts(value)):
            return None
        return str(resolved) if str.__eq__(value, path) is True else None
    if isinstance(value, PurePath):
        return type(value)(resolved)
    return None


def _path_base(path: str, base: BaseDirectory | None) -> str | None:
    """The directory step 3 reads ``path`` under (1.3.10): the call's base directory, or
    None for this process's working directory (no base directory set, or an absolute
    path).

    Raises:
        PathValidationError: ``path`` is relative (a ``~`` path's literal form included)
            and the call's host named no directory to read it under (``relative_path``).
    """
    if base is None:
        return None
    if base.path:
        return base.path
    if os.path.isabs(path):
        return None
    raise PathValidationError(
        "Path is relative, and the call names no absolute working directory to read it from",
        path,
        "relative_path",
    )


def _other_forms(path: str, sent: str, *, prose: bool = False) -> tuple[str, ...]:
    """(1.3.10) The other places a tool may open the value ``sent``, which step 3 read as
    ``path`` (step 3 reads them all), built from ``sent`` as the host sent it, so an empty
    or odd ``file:`` URI is refused, never dropped: ``sent`` read as a path, when ``path``
    is ``sent`` itself, as each text a host reads it as (``_base_dir.path_texts``: trimmed,
    prepared as a WHATWG URL parser prepares one); and each path a ``file:`` URI among them
    names (``_base_dir.file_uri_paths``), and its own texts. Each is read as step 3 reads
    ``path`` itself: a relative one under the call's base directory. ``prose`` text
    (:func:`_prose`) is read as written only.

    Raises:
        UnreadableFileURI: A ``file:`` URI that names no single absolute path.
    """
    uris = () if prose else (file_uri_paths(sent) or ())
    forms = [*(path_texts(sent) if path == sent else (path,)), *uris]
    found = dict.fromkeys(text for form in forms for text in path_texts(form))
    found.pop(path, None)
    found.pop("", None)
    return tuple(found)


def _opened_as_sent(path: str, resolved: Path, directory: str | None) -> bool:
    """Whether a relative ``path`` read under ``directory`` resolved to the very place its
    host opens it as sent (1.3.10): ``bind_resolved_paths`` then leaves it as sent. A ``~``
    path never is, since a tool may open it in the home directory instead."""
    return (
        directory is not None
        and not os.path.isabs(path)
        and not path.lstrip().startswith("~")
        and str(resolved) == os.path.join(directory, path)
    )


class _GatedKwargs(dict[str, Any]):
    """The keyword arguments a call runs with once the gates passed it.

    ``call_args`` carries its positional arguments when a gate rebound one (step 3 with
    ``bind_resolved_paths``), else None: the call's own.
    """

    call_args: tuple[Any, ...] | None = None


def _call_args(args: tuple[Any, ...], gated_kwargs: Mapping[str, Any]) -> tuple[Any, ...]:
    """The positional arguments to call the tool with: ``args``, or the rebound ones."""
    rebound = getattr(gated_kwargs, "call_args", None)
    return args if rebound is None else rebound


def _segment_arguments(
    arguments: Mapping[str, Any],
    segments: frozenset[str],
    signature: inspect.Signature | None,
) -> list[str]:
    """The bound names of ``arguments`` that step 2.74 holds to one URL path segment
    (1.3.0): each named by a ``path_segment`` role, and, when the role is on the
    ``**kwargs`` parameter, every item it collected (a bound name that is no parameter, or
    an :class:`~._arg_walk.ArgumentName` beside a same-named one)."""
    if not segments:
        return []
    parameters = signature.parameters if signature is not None else {}
    var_keyword = next(
        (n for n, p in parameters.items() if p.kind is inspect.Parameter.VAR_KEYWORD), None
    )
    every_extra = var_keyword is not None and var_keyword in segments
    found: list[str] = []
    for name in arguments:
        argument = getattr(name, "key", name)
        from_extra = every_extra and (
            argument not in parameters or getattr(name, "key", None) is not None
        )
        if argument in segments or from_extra:
            found.append(name)
    return found


def _rebind_arguments(
    signature: inspect.Signature | None,
    args: tuple[Any, ...],
    kwargs: Mapping[str, Any],
    bindings: Mapping[str, tuple[str, Any]],
) -> _GatedKwargs:
    """``kwargs`` with each binding applied, carrying the positional arguments with theirs.

    ``bindings`` maps an argument's bound name (``bind_arguments``) to the name it was
    passed under and its new value. A positional parameter passed positionally is rebound
    in place; one passed by keyword, a keyword-only one and a ``**kwargs`` item are
    rebound by key. A call that did not bind (``arg[i]`` names) is left as passed: it
    fails on its own.
    """
    positions: dict[str, int] = {}
    if signature is not None:
        for index, (name, parameter) in enumerate(signature.parameters.items()):
            if parameter.kind not in (
                inspect.Parameter.POSITIONAL_ONLY,
                inspect.Parameter.POSITIONAL_OR_KEYWORD,
            ):
                break
            positions[name] = index
    call_args = list(args)
    gated = _GatedKwargs(kwargs)
    for bound_name, (key, value) in bindings.items():
        if bound_name == key and positions.get(key, len(args)) < len(args):
            call_args[positions[key]] = value
        elif key in gated:
            gated[key] = value
    gated.call_args = tuple(call_args)
    return gated


def _endpoint_url(item: ArgumentValue, role: str | None = None) -> str | None:
    """The URL one argument value names, or None when it names none.

    A URL object (pydantic ``AnyUrl``, ``urllib.parse`` results, ``httpx.URL``) always
    names one. A string or bytes value does when it starts with a ``scheme://`` (any
    scheme, any case, after whitespace; since 1.3.8 also after a WHATWG parser's trimming,
    and a web scheme with no ``//`` before a host a WHATWG client reads,
    ``http:169.254.169.254/``) or, for a value rather than a mapping key, when it
    sits under a URL-named key. A ``url`` role makes a top-level string one whatever its
    shape; a ``free_text``, ``command`` or ``path`` role means none (``roles.py``).
    """
    value = item.value
    if role in ("free_text", "command", "path"):
        return None  # 0.14.0: the tool declares it is not a URL
    if isinstance(value, str):
        # (1.3.8) a str subclass is read as its text: its own strip() is never called
        value = str.__str__(value)
    if role == "url" and item.depth == 0 and not item.is_key and isinstance(value, str):
        return value.strip()
    url = url_text(value)
    if url is not None:
        return str.__str__(url)
    if isinstance(value, (bytes, bytearray)):
        value = bytes(value).decode("utf-8", "replace")
    if not isinstance(value, str):
        return None
    if _URL_SCHEME_PREFIX.match(value) is not None:
        return value.strip()
    if (
        _URL_SCHEME_PREFIX.match(whatwg_trimmed(value)) is not None
        or web_url_host(value)
        or file_url_with_host(value)
    ):
        # (1.3.8) a URL once a WHATWG parser trims it, a web scheme with no `//` before a
        # host such a client reads (`http:169.254.169.254/`), or a `file:` URL with two of
        # `/` and `\\` before its host (`file:\\\\10.0.0.5\\c$`), as SSRFEgressGuard reads
        # them; validate_endpoint refuses each. Text whose "host" holds whitespace
        # (`https:payroll note ...`) is no URL.
        return value.strip()
    if not item.is_key and item.key.lower() in URL_PARAM_NAMES:
        return value.strip()
    return None


#: (1.3.8) What a walk path may add to its argument and still be shown: list positions.
_POSITIONS = re.compile(r"(?:\[[0-9]+\])*")


def _positions_only(path: str, argument: str) -> bool:
    """Whether ``path`` is ``argument`` followed only by list positions (1.3.8)."""
    return path.startswith(argument) and _POSITIONS.fullmatch(path[len(argument) :]) is not None


def _endpoint_unreadable(
    func_name: str, path: str, reason: str, hint: str, allowed: list[str] | None
) -> AirlockResponse:
    """Step 5's refusal of an argument it cannot read whole (too deep, holding itself, or,
    since 1.3.8, raising when read): the argument's path and the kind of problem, never a
    value."""
    logger.warning(
        "endpoint_policy_violation",
        function=func_name,
        argument=masked_for_log(path),
        reason="uninspectable_argument",
    )
    # Until 0.10.26 this went through ``handle_endpoint_violation`` with the hostname
    # "unknown", so the model read "Endpoint blocked: unknown" and a hint about a URL that
    # was never found. Say what the other value gates say.
    return AirlockResponse.blocked_response(
        reason=BlockReason.ENDPOINT_BLOCKED,
        error=(
            f"AIRLOCK_BLOCK: Endpoint policy for '{func_name}' could not check "
            f"argument {path!r}: {reason}"
        ),
        fix_hints=[
            f"Argument {path!r} {hint}, so the URLs in it cannot be read",
            "Pass URLs as strings, or in containers nested no deeper than "
            f"{MAX_DEPTH} levels with no self-references",
            *([f"Allowed endpoints for this tool: {', '.join(allowed)}"] if allowed else []),
        ],
        metadata={
            "function": func_name,
            "argument": path,
            "block_reason": f"uninspectable_argument: {reason}",
            "allowed_endpoints": list(allowed) if allowed else [],
        },
    )


def _extract_token_usage(result: Any) -> TokenUsage | None:
    """Best-effort extraction of TokenUsage from a tool result (v0.8.7).

    Tries, in order:
      1. ``result.token_usage`` attribute (direct TokenUsage or dict-like).
      2. ``result["token_usage"]`` key (dict-style result envelopes).
      3. ``result.usage`` attribute with ``input_tokens`` / ``output_tokens``
         (OpenAI / Anthropic SDK convention).
    Returns None on any failure or absence — reconciliation is best-effort.
    """
    if result is None:
        return None
    candidate: Any = None
    # 1. Direct attribute
    candidate = getattr(result, "token_usage", None)
    # 2. Dict-style envelope
    if candidate is None and isinstance(result, dict):
        candidate = result.get("token_usage")
    # 3. LLM SDK ``usage`` attribute
    if candidate is None:
        candidate = getattr(result, "usage", None)
    if candidate is None:
        return None
    # Coerce to TokenUsage
    if isinstance(candidate, TokenUsage):
        return candidate
    try:
        if isinstance(candidate, dict):
            return TokenUsage(
                input_tokens=int(candidate.get("input_tokens", 0)),
                output_tokens=int(candidate.get("output_tokens", 0)),
            )
        # Duck-typed: read attributes
        input_tokens = int(getattr(candidate, "input_tokens", 0))
        output_tokens = int(getattr(candidate, "output_tokens", 0))
        if input_tokens == 0 and output_tokens == 0:
            return None
        return TokenUsage(input_tokens=input_tokens, output_tokens=output_tokens)
    except (TypeError, ValueError):
        return None


def _sanitize_tool_output(
    result: Any, config: AirlockConfig, func_name: str
) -> tuple[Any, list[str], int, bool]:
    """Mask sensitive data in a tool's result without changing its type.

    Returns ``(result, warnings, masked_count, was_truncated)``. A string is masked and
    truncated as it always was. A dict, list, tuple or set is masked value by value,
    keys included, and keeps its shape; ``max_output_chars`` does not apply to it,
    because truncating its serialized form would hand back a different type. Anything
    else is returned as it is, since rebuilding an arbitrary object with masked fields
    could break its own invariants, and what was detected in it is reported as *not*
    masked. So is what was detected in such an object inside a container (until 0.10.28
    those were skipped without a word).

    This replaced a defect as old as the sanitizer: every non-string result was
    serialized to JSON, masked, and the masked text discarded, while the log said
    ``output_sanitized``, the warning said "Masked N" and the audit record counted N,
    for data returned raw.
    """
    options: dict[str, Any] = {
        "mask_pii": config.mask_pii,
        "mask_secrets": config.mask_secrets,
        "pii_locales": config.pii_locales or None,
        "strip_hidden_html": config.strip_hidden_html,
    }
    known = call_known_secrets(config)
    if known is not None:
        options["known_secrets"] = known
    if isinstance(result, str):
        max_chars = config.max_output_chars if config.max_output_chars > 0 else None
        sanitization = sanitize_output(result, max_chars=max_chars, **options)
        warnings = _masked_warnings(sanitization.detection_count, func_name)
        if sanitization.was_truncated:
            warnings.append(
                f"Output truncated from {sanitization.original_length:,} "
                f"to {sanitization.sanitized_length:,} characters"
            )
        return (
            sanitization.content,
            warnings,
            sanitization.detection_count,
            sanitization.was_truncated,
        )
    if isinstance(result, dict | list | tuple | set | frozenset):
        try:
            report = sanitize_structured_report(result, **options)
        except RecursionError as error:
            raise OutputUnreadableError(func_name, "nested too deeply to mask") from error
        except Exception as error:  # noqa: BLE001 - a container that cannot be read is refused
            raise OutputUnreadableError(
                func_name, f"{type(error).__name__} while masking"
            ) from error
        warnings = _masked_warnings(report.masked_count, func_name)
        output_type = type(result).__name__
        for leaf_type, found in report.unmasked.items():
            logger.warning(
                "output_sensitive_data_unmasked",
                function=func_name,
                detections=found,
                output_type=output_type,
                value_type=leaf_type,
            )
            warnings.append(
                f"Detected {found} sensitive value(s) in {leaf_type} inside "
                f"{output_type} output; not masked"
            )
        for leaf_type, count in report.unreadable.items():
            warnings.append(_unreadable_warning(func_name, leaf_type, count, output_type))
        if report.unmasked and config.withhold_unmaskable_output:
            raise OutputWithheldError(
                func_name, f"sensitive data inside {output_type} output that cannot be masked"
            )
        return report.value, warnings, report.masked_count, False
    fields = _mcp_result_fields(result)
    if fields is not None:
        return _mask_mcp_result(result, fields, config, options, func_name)
    output_type = type(result).__name__
    try:
        detected = _object_detections(result, options)
    except Exception:  # noqa: BLE001 - an object with no text is reported, never raised
        return result, [_unreadable_warning(func_name, output_type)], 0, False
    if not detected:
        return result, [], 0, False
    if config.withhold_unmaskable_output:
        raise OutputWithheldError(
            func_name, f"{detected} sensitive value(s) in {output_type} output cannot be masked"
        )
    logger.warning(
        "output_sensitive_data_unmasked",
        function=func_name,
        detections=detected,
        output_type=output_type,
    )
    return (
        result,
        [f"Detected {detected} sensitive value(s) in {output_type} output; not masked"],
        0,
        False,
    )


def _object_text(result: Any) -> Any:
    """Every field of a model or dataclass result, as ``name=repr(value)``, for detection.

    ``str()`` leaves out a ``Field(repr=False)`` field, which a framework serializing the
    result (``model_dump``) still sends; until 0.10.29 only ``str()`` was read, so a hidden
    secret was not even reported. Each field is read with ``repr()``, never serialized, so
    a generator or other lazy value a field holds is not consumed. Anything else comes back
    as it is, and is read as its ``str()``.
    """
    if isinstance(result, BaseModel):
        names = list(type(result).model_fields)
    elif dataclasses.is_dataclass(result) and not isinstance(result, type):
        names = [item.name for item in dataclasses.fields(result)]
    else:
        return result
    return ", ".join(f"{name}={_safe_repr(getattr(result, name, None))}" for name in names)


def _object_detections(result: Any, options: dict[str, Any]) -> int:
    """What the detectors find in an object result: in its ``str()`` and in its serialized
    form (:func:`_object_text`), whichever finds more. The serialized form shows hidden
    fields; the ``str()`` keeps ``key='value'`` shapes a detector reads that JSON does not."""
    seen = sanitize_output(result, **options).detection_count
    serialized = _object_text(result)
    if serialized is result:
        return seen
    return max(seen, sanitize_output(serialized, **options).detection_count)


def _mcp_result_fields(result: Any) -> tuple[str, str] | None:
    """``(content, structured_content)`` field names of an MCP tool result, else None.

    Duck-typed, with no SDK import: a pydantic model with a ``content`` field and a
    ``structured_content`` (mcp 2.x, FastMCP's ``ToolResult``) or ``structuredContent``
    (mcp 1.x) one, as ``mcp.types.CallToolResult`` and FastMCP's ``ToolResult`` have.
    """
    if not isinstance(result, BaseModel):
        return None
    names = type(result).model_fields
    if "content" not in names:
        return None
    for structured in ("structured_content", "structuredContent"):
        if structured in names:
            return "content", structured
    return None


def _mask_mcp_result(
    result: BaseModel,
    fields: tuple[str, str],
    config: AirlockConfig,
    options: dict[str, Any],
    func_name: str,
) -> tuple[Any, list[str], int, bool]:
    """``result`` rebuilt (``model_copy``) with its text blocks, structured content and
    ``_meta`` masked, keeping its type; other content blocks are reported as not masked.

    Until 0.10.29 an MCP result was an object like any other: returned as it was, the key
    in its text block and in ``structuredContent`` included. A FastMCP ``ToolResult``
    keeps the raw ``CallToolResult`` it was made from (``_raw_mcp_result``, what it sends
    on the wire), and a copy would carry it unmasked, so that is masked the same way.
    """
    content_name, structured_name = fields
    blocks, masked_count, unmasked = _mask_content_blocks(getattr(result, content_name), options)
    update: dict[str, Any] = {content_name: blocks}
    for name in (structured_name, "meta"):
        value = getattr(result, name, None)
        if isinstance(value, dict | list):
            report = sanitize_structured_report(value, **options)
            update[name] = report.value
            masked_count += report.masked_count
            unmasked += sum(report.unmasked.values())
    if unmasked and config.withhold_unmaskable_output:
        raise OutputWithheldError(
            func_name, f"{unmasked} sensitive value(s) in MCP content that cannot be masked"
        )
    masked = result.model_copy(update=update)
    _mask_raw_mcp_result(masked, config, options, func_name)
    warnings = _masked_warnings(masked_count, func_name)
    if unmasked:
        logger.warning(
            "output_sensitive_data_unmasked",
            function=func_name,
            detections=unmasked,
            output_type=type(result).__name__,
        )
        warnings.append(
            f"Detected {unmasked} sensitive value(s) in non-text MCP content; not masked"
        )
    return masked, warnings, masked_count, False


def _mask_content_blocks(blocks: Any, options: dict[str, Any]) -> tuple[list[Any], int, int]:
    """MCP content blocks with each text block's ``text`` masked, the count masked, and
    the count detected in other blocks (an image, an embedded resource), left as they are."""
    out: list[Any] = []
    masked, unmasked = 0, 0
    for block in blocks or []:
        text = getattr(block, "text", None)
        is_text = getattr(block, "type", None) == "text" and isinstance(text, str)
        if isinstance(block, BaseModel) and is_text:
            sanitization = sanitize_output(text, max_chars=None, **options)
            masked += sanitization.detection_count
            out.append(block.model_copy(update={"text": sanitization.content}))
        else:
            unmasked += _object_detections(block, options)
            out.append(block)
    return out, masked, unmasked


def _mask_raw_mcp_result(
    masked: BaseModel, config: AirlockConfig, options: dict[str, Any], func_name: str
) -> None:
    """Mask, in place, the raw ``CallToolResult`` a FastMCP ``ToolResult`` copy carries."""
    private = getattr(masked, "__pydantic_private__", None)
    raw = private.get("_raw_mcp_result") if isinstance(private, dict) else None
    raw_fields = _mcp_result_fields(raw)
    if isinstance(private, dict) and raw is not None and raw_fields is not None:
        private["_raw_mcp_result"] = _mask_mcp_result(raw, raw_fields, config, options, func_name)[
            0
        ]


def _unreadable_warning(
    func_name: str, value_type: str, count: int = 1, output_type: str | None = None
) -> str:
    """Log, and word as a warning, output values whose text could not be read.

    Until 0.10.28 the exception their ``str()`` raised escaped the call after the tool
    ran, before its audit record was written. They are returned as they are, unchecked.
    """
    logger.warning(
        "output_value_unreadable",
        function=func_name,
        values=count,
        value_type=value_type,
        output_type=output_type or value_type,
    )
    if output_type is None:
        return f"{value_type} output could not be read; not checked"
    return (
        f"{count} {value_type} value(s) inside {output_type} output could not be read; not checked"
    )


class OutputPolicyError(AirlockError):
    """A tool's masked result broke the config's :class:`~agent_airlock.output_policy.OutputPolicy`
    (0.17.0), so it is withheld."""

    def __init__(self, func_name: str, problem: str) -> None:
        self.func_name = func_name
        self.problem = problem
        super().__init__(f"tool '{func_name}' ran, but {problem}, so its result is withheld")


class OutputUnreadableError(AirlockError):
    """A tool's result could not be read to be masked, so the call is refused.

    It stands in for a result nested too deeply for the output walk to rebuild: returning
    it would hand back unmasked every string the walk would have masked. A deferred result
    raises it to its consumer for a value it produced that cannot be read. Until 0.10.28 a
    ``RecursionError`` escaped the call instead, after the tool ran and with no audit record.

    Attributes:
        function: The tool's name.
        reason: Why its result could not be read.
    """

    def __init__(self, function: str, reason: str) -> None:
        self.function = function
        self.reason = reason
        super().__init__(f"the result of '{function}' could not be read: {reason}")


class OutputWithheldError(OutputUnreadableError):
    """A result held sensitive data that cannot be masked in place, so it is withheld.

    Raised only with ``AirlockConfig(withhold_unmaskable_output=True)``: an object result
    (a model, a dataclass, an MCP content block that is not text) in which a secret or PII
    was detected, which the output walk cannot rebuild masked. Refused as
    ``output_unreadable``, like the result it subclasses.
    """

    def __init__(self, function: str, reason: str) -> None:
        super().__init__(function, reason)
        self.args = (f"the result of '{function}' was withheld: {reason}",)


class _ResultRefused(Exception):  # noqa: N818 - private control flow, not an error
    """Carries the refusal ``_post_execution`` made of a result back to the wrapper."""

    def __init__(self, response: dict[str, Any]) -> None:
        self.response = response
        super().__init__(response.get("error"))


@contextlib.contextmanager
def _call_scope(
    config: AirlockConfig,
    context: AirlockContext[Any] | None,
    secrets: _CallSecrets | None = None,
) -> Iterator[None]:
    """The call's context and network airgap, which the tool's body runs inside, and, for a
    deferred result's step, the call's known secrets (``secrets``, 0.20.0).

    The airgap is entered whenever ``network_policy`` is set. Until 0.10.28 it was entered
    only when the policy disallowed egress, so a host or port allowlist, or ``block_dns``,
    on a policy that allowed egress was never applied.
    """
    token = set_current_context(context) if context is not None else None
    try:
        with reentered_known_secrets(secrets), _execution_scope(config, context):
            yield
    finally:
        if token is not None:
            reset_context(token)


def _dns_pins(context: AirlockContext[Any] | None) -> contextlib.AbstractContextManager[None]:
    """The DNS pins the call's guards set (``GuardResult.pins``, 1.4.0), held while the
    tool runs: its lookups of a pinned name return only the addresses a guard checked."""
    pins = getattr(context, "_dns_pins", None) if context is not None else None
    if not pins:
        return contextlib.nullcontext()
    # Imported with the module: a guarded stream closed at interpreter exit reaches here
    # when imports may already fail.
    return _pinned_keys(pins)


@contextlib.contextmanager
def _execution_scope(config: AirlockConfig, context: AirlockContext[Any] | None) -> Iterator[None]:
    """Where the tool's body runs: inside its guards' DNS pins (1.4.0) and, whenever
    ``network_policy`` is set, the network airgap, which checks the pinned answers."""
    with _dns_pins(context):
        if config.network_policy is not None:
            with network_airgap(config.network_policy):
                yield
        else:
            yield


#: Told about an exception a deferred result raised while producing a value, before it
#: reaches the consumer, so the call's refusal is audited (``_post_execution``).
_RefusalReporter = Callable[[Exception], None]


def _refusal_reason(error: BaseException) -> BlockReason | None:
    """The block reason of an Airlock refusal raised while a deferred result ran, or None.

    In the middle of a stream a refusal reaches the consumer as the exception itself, not
    as a refusal response; this names it for the audit record. Anything else is the
    tool's own error.
    """
    if isinstance(error, NetworkBlockedError):
        return BlockReason.NETWORK_BLOCKED
    if isinstance(error, PathValidationError):
        return BlockReason.PATH_VIOLATION
    if isinstance(error, CapabilityDeniedError):
        return BlockReason.CAPABILITY_DENIED
    if isinstance(error, AirlockBudgetExceeded):
        return BlockReason.BUDGET_EXCEEDED
    if isinstance(error, GhostArgumentError):
        return BlockReason.GHOST_ARGUMENTS
    if isinstance(error, PolicyEscalation):
        return BlockReason.ESCALATION_REQUIRED
    if isinstance(error, PolicyViolation):
        if error.violation_type == ViolationType.RATE_LIMITED.value:
            return BlockReason.RATE_LIMIT
        return BlockReason.POLICY_VIOLATION
    if isinstance(error, OutputUnreadableError):
        return BlockReason.OUTPUT_UNREADABLE
    if isinstance(error, OutputPolicyError):
        return BlockReason.OUTPUT_REFUSED
    if isinstance(error, ToolOutputTrustError):
        return BlockReason.RUN_HALTED if error.aborted else BlockReason.OUTPUT_UNTRUSTED
    if isinstance(error, ArgumentsChangedError):
        return BlockReason.POLICY_INDETERMINATE
    return None


def _report_refusal(
    on_refusal: _RefusalReporter | None,
    error: Exception,
    secrets: _CallSecrets | None = None,
) -> None:
    """Hand ``error`` to ``on_refusal``, with the call's known secrets re-entered (0.20.0).
    Never raises, so the error itself propagates."""
    if on_refusal is None:
        return
    try:
        with reentered_known_secrets(secrets):
            on_refusal(error)
    except Exception as e:  # the refusal still reaches the consumer
        logger.error("deferred_refusal_audit_failed", error=masked_for_log(str(e)))


#: Where Python keeps the frame of a generator, an async generator and a coroutine.
_FRAMES = ("gi_frame", "ag_frame", "cr_frame")


def _locals_beside_hosts(held: Mapping[str, Any], arguments: Mapping[str, Any]) -> dict[str, Any]:
    """What the body of a tool, or of a decorator around it, ``held`` of its arguments. A
    decorator's ``*args`` and ``**kwargs`` name none, so what the host fills, which may
    change, is taken out of those by the object it is."""
    apart: frozenset[str] = getattr(arguments, "not_compared", frozenset())
    hosts = {id(value) for name, value in arguments.items() if name in apart}
    found = dict(held)
    for name, value in held.items() if hosts else ():
        if name in arguments:
            continue
        if type(value) is tuple:
            found[name] = tuple(item for item in value if id(item) not in hosts)
        elif type(value) is dict:
            found[name] = {key: item for key, item in value.items() if id(item) not in hosts}
    return found


def _own_body_check(
    result: Any, config: AirlockConfig, context: AirlockContext[Any] | None
) -> Callable[[], None] | None:
    """A check to make as ``result`` starts, when it is the tool's own body (1.3.14).

    The body of a tool that is a generator starts when its result is first read, which may be
    long after the call. The arguments it holds are then compared with what they held as the
    call returned, and :class:`ArgumentsChangedError` raised when they changed. None when
    ``result`` is not the tool's own body, or no gate and no decision record read the
    arguments' values.
    """
    call = context._call if context is not None else None
    frame = next((f for f in (getattr(result, name, None) for name in _FRAMES) if f), None)
    if call is None or call.tool is None or frame is None:
        return None
    if frame.f_code not in _codes_of(call.tool):
        return None
    if not (call.walked or call.matched or config.decision_log is not None):
        return None

    def arguments() -> BoundArguments:
        named = BoundArguments(_locals_beside_hosts(frame.f_locals, call.arguments))
        named.model_written = getattr(call.arguments, "model_written", frozenset())
        named.run_wrapper = getattr(call.arguments, "run_wrapper", {})
        return named.filled_by_host(getattr(call.arguments, "host_params", frozenset()))

    held = HeldArguments(arguments(), walked=call.walked, bound=call.matched)

    def check() -> None:
        if held.changed(arguments()):
            if inspect.iscoroutine(result):
                result.close()  # it never runs, and Python would warn that it was not awaited
            raise ArgumentsChangedError(getattr(call.tool, "__name__", "tool"))

    return check


def _is_resource_handle(value: Any) -> bool:
    """A context manager (an open file, ``os.scandir``, a mock): its lifecycle is the caller's."""
    kind = type(value)
    return hasattr(kind, "__enter__") or hasattr(kind, "__aenter__")


def _guard_deferred(
    result: Any,
    config: AirlockConfig,
    func_name: str,
    context: AirlockContext[Any] | None,
    on_refusal: _RefusalReporter | None = None,
) -> Any | None:
    """The guarded form of a result whose body runs after the call returns, or None.

    A generator, an async generator, a coroutine, and a lazy iterator or async iterator
    (``map``, ``filter``, ``zip``, a class with ``__next__`` / ``__anext__``) compute their
    values when the caller asks for them, after ``@Airlock`` has returned. Each is wrapped
    so every step runs inside the call's airgap and context and every value it produces is
    sanitized as a returned value would be. Until 0.10.28 only generators were: a sync
    tool returning a coroutine or a ``map`` ran its body outside the airgap, without the
    call's context, and unmasked.

    Concrete values (strings, containers, models) are not deferred. Neither is an
    iterator that is also a context manager, whose lifecycle stays the caller's, nor an
    asyncio Task or Future, which runs on the loop whether or not it is awaited.
    """
    # 0.20.0: the call's known secrets, captured now, while the call's scope is open, and
    # re-entered for every step, report and sanitized value of the deferred result.
    secrets = current_call_secrets()
    check = _own_body_check(result, config, context)
    if inspect.isgenerator(result):
        return _guard_stream(result, config, func_name, context, on_refusal, secrets, check)
    if inspect.isasyncgen(result):
        return _guard_async_stream(result, config, func_name, context, on_refusal, secrets, check)
    if inspect.iscoroutine(result):
        return _guard_coroutine(result, config, func_name, context, on_refusal, secrets, check)
    if _is_resource_handle(result):
        return None
    if isinstance(result, Iterator):
        return _guard_iterator(result, config, func_name, context, on_refusal, secrets)
    if isinstance(result, AsyncIterator):
        return _guard_async_iterator(result, config, func_name, context, on_refusal, secrets)
    return None


#: The containers a result is walked through for deferred values, as output masking walks
#: it (``sanitizer.sanitize_structured``).
_RESULT_CONTAINERS = (dict, list, tuple, set, frozenset)

#: Leaf types that are never deferred, checked first so a large result is scanned quickly.
_PLAIN_TYPES = frozenset({str, bytes, bytearray, int, float, complex, bool, type(None)})


def _is_deferred(value: Any) -> bool:
    """Whether ``value`` computes its values after the call: what ``_guard_deferred`` guards."""
    if inspect.isgenerator(value) or inspect.isasyncgen(value) or inspect.iscoroutine(value):
        return True
    if _is_resource_handle(value):
        return False
    return isinstance(value, Iterator | AsyncIterator)


def _is_rebuilt_shape(value: Any) -> bool:
    """A dict, list, tuple, set, pydantic model or dataclass instance: what the guard rebuilds."""
    return isinstance(value, (*_RESULT_CONTAINERS, BaseModel)) or (
        dataclasses.is_dataclass(value) and not isinstance(value, type)
    )


def _items_inside(node: Any) -> Iterable[Any]:
    """The values inside a dict (its keys too), list, tuple, set, model or dataclass."""
    if isinstance(node, dict):
        return [*node.keys(), *node.values()]
    if isinstance(node, BaseModel):  # BaseModel's own __iter__, whatever a model overrides
        return [value for _name, value in BaseModel.__iter__(node)]
    if isinstance(node, _RESULT_CONTAINERS):
        return node
    return [getattr(node, item.name, None) for item in dataclasses.fields(node)]


def _holds_deferred(result: Any) -> bool:
    """Whether a deferred value is anywhere in ``result``'s containers, models and dataclasses."""
    pending = [result]
    seen: set[int] = set()
    while pending:
        node = pending.pop()
        if id(node) in seen:
            continue
        seen.add(id(node))
        for item in _items_inside(node):
            if type(item) in _PLAIN_TYPES:
                continue
            if _is_rebuilt_shape(item):
                pending.append(item)
            elif _is_deferred(item):
                return True
    return False


def _guard_nested_deferred(
    result: Any,
    config: AirlockConfig,
    func_name: str,
    context: AirlockContext[Any] | None,
    on_refusal: _RefusalReporter | None = None,
) -> Any:
    """``result`` with every deferred value inside it guarded.

    A generator, coroutine or lazy iterator held in a returned dict, list, tuple, set,
    pydantic model or dataclass runs when the caller reaches it, after the call. Until
    0.10.28 only one returned at the top level was guarded: ``{"rows": map(fetch, urls)}``
    ran outside the airgap, without the call's context, and unmasked. ``result`` itself
    comes back when it holds none; otherwise every container in it is rebuilt with each
    deferred value guarded (dict keys included; a model through ``model_copy``, a
    dataclass as a shallow copy, so neither runs its validation or ``__init__`` again), a
    container referenced twice or from inside itself once.

    Raises:
        OutputUnreadableError: ``result`` is nested too deeply to rebuild, or one of its
            containers raised while it was read or rebuilt.
    """
    if not _is_rebuilt_shape(result):
        return result
    memo: dict[int, Any] = {}

    def rebuild(node: Any) -> Any:
        if type(node) in _PLAIN_TYPES:
            return node
        if id(node) in memo:
            return memo[id(node)]
        if isinstance(node, dict):
            mapping = copy.copy(node)
            memo[id(node)] = mapping  # registered first, so a back-reference reaches the copy
            entries = [(rebuild(key), rebuild(item)) for key, item in node.items()]
            mapping.clear()
            for key, item in entries:  # one by one: Counter.update would add, not set
                mapping[key] = item
            return mapping
        if isinstance(node, list):
            items = copy.copy(node)
            memo[id(node)] = items
            items[:] = [rebuild(item) for item in node]
            return items
        if isinstance(node, _RESULT_CONTAINERS):
            rebuilt: Any = _rebuild_like(node, [rebuild(item) for item in node])
        elif isinstance(node, BaseModel):
            fields = BaseModel.__iter__(node)
            rebuilt = node.model_copy(update={name: rebuild(value) for name, value in fields})
        elif dataclasses.is_dataclass(node) and not isinstance(node, type):
            rebuilt = copy.copy(node)
            memo[id(node)] = rebuilt
            for item in dataclasses.fields(node):
                if hasattr(node, item.name):  # set as the dataclass's own __init__ sets it
                    object.__setattr__(rebuilt, item.name, rebuild(getattr(node, item.name)))
            return rebuilt
        else:
            guarded = _guard_deferred(node, config, func_name, context, on_refusal)
            rebuilt = node if guarded is None else guarded
        memo[id(node)] = rebuilt
        return rebuilt

    try:
        return rebuild(result) if _holds_deferred(result) else result
    except RecursionError as error:
        raise OutputUnreadableError(func_name, "nested too deeply to guard") from error
    except Exception as error:  # noqa: BLE001 - a container that cannot be rebuilt is refused
        raise OutputUnreadableError(func_name, f"{type(error).__name__} while guarding") from error


def _guard_result(
    result: Any,
    config: AirlockConfig,
    func_name: str,
    context: AirlockContext[Any] | None,
    on_refusal: _RefusalReporter | None = None,
) -> tuple[Any, list[str], int, bool]:
    """A result as its caller gets it: deferred values guarded, everything else masked.

    Returns ``(result, warnings, masked_count, was_truncated)``. A deferred result is
    returned guarded and masked value by value as it produces them, so nothing is counted
    here.

    Raises:
        OutputUnreadableError: The result cannot be read to be masked.
    """
    guarded = _guard_deferred(result, config, func_name, context, on_refusal)
    if guarded is not None:
        return guarded, [], 0, False
    nested = _guard_nested_deferred(result, config, func_name, context, on_refusal)
    # A container rebuilt around a deferred value keeps its shape: its readable values
    # are checked, and each value the deferred one produces gets the envelope itself.
    keep_shape = nested is not result
    if not config.sanitize_output or nested is None:
        return _output_checked(nested, config, context, envelope=not keep_shape), [], 0, False
    masked, warnings, count, truncated = _sanitize_tool_output(nested, config, func_name)
    return (
        _output_checked(masked, config, context, envelope=not keep_shape),
        warnings,
        count,
        truncated,
    )


def _output_checked(
    value: Any,
    config: AirlockConfig,
    context: AirlockContext[Any] | None,
    *,
    envelope: bool,
) -> Any:
    """``value`` after the config's tool-output trust guard, run after masking (V0.10.29).

    Returned as the guard's ``process`` returns it (the untrusted-data envelope by default,
    or as it was when ``envelope`` is False); ``None`` has nothing to check.

    Raises:
        ToolOutputTrustError: The guard flagged it under ``on_flag`` ``"typed_error"`` or
            ``"abort"`` (which has halted the call's run).
    """
    guard = config.output_trust_guard
    if guard is None or value is None:
        return value
    safe, _ = guard.process(value, context=context)
    return safe if envelope else value


def _sanitize_stream_item(
    item: Any,
    config: AirlockConfig,
    func_name: str,
    context: AirlockContext[Any] | None = None,
    on_refusal: _RefusalReporter | None = None,
    secrets: _CallSecrets | None = None,
) -> Any:
    """One value a deferred result produced, guarded and sanitized as a returned value,
    with the call's known secrets re-entered (0.20.0).

    A value that cannot be read is refused: ``OutputUnreadableError`` reaches the consumer
    after ``on_refusal`` has audited it.
    """
    try:
        with reentered_known_secrets(secrets):
            value = _guard_result(item, config, func_name, context, on_refusal)[0]
        policy = config.output_policy
        problem = policy.problem(value, None) if policy is not None else None
        if problem is not None:  # 0.17.0: each streamed value meets the output policy
            raise OutputPolicyError(func_name, problem)
        return value
    except (OutputUnreadableError, ToolOutputTrustError, OutputPolicyError) as error:
        _report_refusal(on_refusal, error, secrets)
        raise


def _still_as_checked(
    check: Callable[[], None] | None,
    on_refusal: _RefusalReporter | None,
    secrets: _CallSecrets | None = None,
) -> None:
    """Run a deferred result's ``check`` (:func:`_own_body_check`) before its body starts.

    Raises:
        ArgumentsChangedError: The arguments changed; ``on_refusal`` has audited it.
    """
    if check is None:
        return
    try:
        check()
    except ArgumentsChangedError as error:
        _report_refusal(on_refusal, error, secrets)
        raise


def _guard_stream(
    stream: Generator[Any, Any, Any],
    config: AirlockConfig,
    func_name: str,
    context: AirlockContext[Any] | None,
    on_refusal: _RefusalReporter | None = None,
    secrets: _CallSecrets | None = None,
    check: Callable[[], None] | None = None,
) -> Generator[Any, Any, Any]:
    """Run a generator tool's body under the call's guards, one step at a time.

    A generator's body runs when it is iterated, after ``@Airlock`` has returned. Until
    0.10.20 it therefore ran outside the network airgap and without the call's context,
    and nothing it yielded was sanitized: a tool that streamed its output could reach
    the network under ``allow_egress=False`` and stream PII unmasked. Each step, and the
    cleanup when the stream is closed early, now runs inside both, and each item is
    sanitized as a returned value would be. Values sent in pass through and the return
    value is kept. A refusal a step raises (the airgap's ``NetworkBlockedError``, or any
    Airlock refusal the body raised) goes to ``on_refusal`` before it reaches the
    consumer; until 0.10.28 the stream's audit record was the only one.
    """
    try:
        _still_as_checked(check, on_refusal, secrets)
        check = None  # its reading is not kept while the body runs
        sent: Any = None
        while True:
            try:
                with _call_scope(config, context, secrets):
                    try:
                        item = stream.send(sent)
                    except StopIteration as stop:
                        return stop.value
            except Exception as error:
                _report_refusal(on_refusal, error, secrets)
                raise
            sent = yield _sanitize_stream_item(
                item, config, func_name, context, on_refusal, secrets
            )
    finally:
        with _call_scope(config, context, secrets):
            stream.close()


async def _guard_async_stream(
    stream: AsyncGenerator[Any, Any],
    config: AirlockConfig,
    func_name: str,
    context: AirlockContext[Any] | None,
    on_refusal: _RefusalReporter | None = None,
    secrets: _CallSecrets | None = None,
    check: Callable[[], None] | None = None,
) -> AsyncGenerator[Any, Any]:
    """The async-generator form of ``_guard_stream``."""
    try:
        _still_as_checked(check, on_refusal, secrets)
        check = None  # its reading is not kept while the body runs
        sent: Any = None
        while True:
            try:
                with _call_scope(config, context, secrets):
                    try:
                        item = await stream.asend(sent)
                    except StopAsyncIteration:
                        return
            except Exception as error:
                _report_refusal(on_refusal, error, secrets)
                raise
            sent = yield _sanitize_stream_item(
                item, config, func_name, context, on_refusal, secrets
            )
    finally:
        with _call_scope(config, context, secrets):
            await stream.aclose()


async def _guard_coroutine(
    coroutine: Coroutine[Any, Any, Any],
    config: AirlockConfig,
    func_name: str,
    context: AirlockContext[Any] | None,
    on_refusal: _RefusalReporter | None = None,
    secrets: _CallSecrets | None = None,
    check: Callable[[], None] | None = None,
) -> Any:
    """Await a coroutine a tool returned under the call's guards, and sanitize its value."""
    try:
        _still_as_checked(check, None)
        check = None
        with _call_scope(config, context, secrets):
            value = await coroutine
    except Exception as error:
        _report_refusal(on_refusal, error, secrets)
        raise
    return _sanitize_stream_item(value, config, func_name, context, on_refusal, secrets)


def _guard_iterator(
    iterator: Iterator[Any],
    config: AirlockConfig,
    func_name: str,
    context: AirlockContext[Any] | None,
    on_refusal: _RefusalReporter | None = None,
    secrets: _CallSecrets | None = None,
) -> Generator[Any, None, None]:
    """Step a lazy iterator a tool returned under the call's guards, one item at a time.

    The iterator is closed inside the airgap when the guard is (if it has ``close``).
    """
    try:
        while True:
            try:
                with _call_scope(config, context, secrets):
                    try:
                        item = next(iterator)
                    except StopIteration:
                        return
            except Exception as error:
                _report_refusal(on_refusal, error, secrets)
                raise
            yield _sanitize_stream_item(item, config, func_name, context, on_refusal, secrets)
    finally:
        close = getattr(iterator, "close", None)
        if callable(close):
            with _call_scope(config, context, secrets):
                close()


async def _guard_async_iterator(
    iterator: AsyncIterator[Any],
    config: AirlockConfig,
    func_name: str,
    context: AirlockContext[Any] | None,
    on_refusal: _RefusalReporter | None = None,
    secrets: _CallSecrets | None = None,
) -> AsyncGenerator[Any, None]:
    """The async form of ``_guard_iterator``; ``aclose`` is called when the guard closes."""
    try:
        while True:
            try:
                with _call_scope(config, context, secrets):
                    try:
                        item = await iterator.__anext__()
                    except StopAsyncIteration:
                        return
            except Exception as error:
                _report_refusal(on_refusal, error, secrets)
                raise
            yield _sanitize_stream_item(item, config, func_name, context, on_refusal, secrets)
    finally:
        aclose = getattr(iterator, "aclose", None)
        if callable(aclose):
            with _call_scope(config, context, secrets):
                closing = aclose()
                if inspect.isawaitable(closing):
                    await closing


def _masked_warnings(count: int, func_name: str) -> list[str]:
    """The warning (and log line) for ``count`` values actually masked, or nothing."""
    if not count:
        return []
    logger.info("output_sanitized", function=func_name, detections=count)
    return [f"Masked {count} sensitive value(s) in output"]


def _caller_identity(context: AirlockContext[Any]) -> AgentIdentity | None:
    """The identity ``SecurityPolicy.check`` judges this call by, or ``None`` if it has none.

    ``context`` is read from the tool's first argument. A framework that passes none, or
    one without an agent id, leaves it empty; the context a host set around the call with
    ``with AirlockContext(agent_id=..., roles=[...])`` is used then. Until 0.10.13 no
    identity was passed at all, so ``require_agent_id`` refused every call and
    ``allowed_roles`` let every call through.
    """
    for candidate in (context, get_current_context()):
        if candidate is not None and candidate.agent_id:
            return AgentIdentity(
                agent_id=candidate.agent_id,
                session_id=candidate.session_id,
                roles=list(candidate.roles),
            )
    return None


def _inherit_ambient_identity(context: AirlockContext[Any]) -> None:
    """Give a call the identity and run ids of the context set around it, in place.

    The policy check has fallen back to the ambient context since 0.10.13, but the audit
    record, a policy resolver and ``get_current_context()`` inside the tool read the call's
    own context, so an identity set with ``with AirlockContext(...)`` was checked and never
    recorded. The agent id and roles are taken only when the call has none of its own. The
    session, workspace and user ids follow the rule ``_run_context`` applies: taken from
    the ambient context whenever the call lacks them, unless that context names a
    different agent. Until 0.10.26 they came only with an ambient agent id, so a run
    marked with ``with AirlockContext(session_id=...)`` alone kept no session on its
    calls: the per-run amplification ledger and the session-keyed guards folded every
    such run into one anonymous key.
    """
    inherit_identity_from(context, get_current_context())


def inherit_identity_from(
    context: AirlockContext[Any], ambient: AirlockContext[Any] | None
) -> None:
    """:func:`_inherit_ambient_identity` from a given context set around the call: also run by
    ``DecisionEngine`` for an in-process adapter, which decides a call under the context its
    host set around the run."""
    if ambient is None or ambient is context:
        return
    if ambient.agent_id and context.agent_id and ambient.agent_id != context.agent_id:
        return
    if not context.agent_id and ambient.agent_id:
        context.agent_id = ambient.agent_id
        if not context.roles:
            context.roles = list(ambient.roles)
    context.session_id = context.session_id or ambient.session_id
    context.workspace_id = context.workspace_id or ambient.workspace_id
    context.user_id = context.user_id or ambient.user_id


def _run_context(context: AirlockContext[Any]) -> AirlockContext[Any] | None:
    """The ``AirlockContext`` that outlives this call, or None when there is none.

    That is an ``AirlockContext`` the call's run wrapper carries (``context.user_context``,
    a first argument ``ContextExtractor.run_wrapper`` accepted), else the one set around
    the call with ``with AirlockContext(...)`` — unless that one names a different agent
    than the call does, so belongs to another run. The wrapper is judged by the same
    predicate that admitted it; until 0.10.28 any first argument with a ``context`` /
    ``ctx`` attribute counted, in an order ``PYTHONHASHSEED`` decided.
    """
    wrapper = (
        ContextExtractor.run_wrapper(context.user_context)
        if context.user_context is not None
        else None
    )
    if wrapper is not None and isinstance(wrapper.context, AirlockContext):
        return wrapper.context
    return ambient_run(context, get_current_context())


def refusal_halt_reason(
    policy: SecurityPolicy | None, func_name: str, block_reason: str | None
) -> str | None:
    """Why a refusal of ``func_name`` halts its run under ``policy``'s ``RunGuard``: its
    block reason is in ``halt_on``, or the tool is one of ``irreversible_tools``. None when
    it does not halt (no run guard, or a refusal of an already halted run). Shared by
    ``@Airlock`` and ``DecisionEngine``, which applies it to the refusals a door makes
    outside the proxy."""
    guard = policy.run_guard if policy is not None else None
    if guard is None or policy is None or block_reason == BlockReason.RUN_HALTED.value:
        return None
    reason = block_reason or ""
    if reason in guard.halt_on:
        return reason
    if any(policy._matches_pattern(func_name, glob) for glob in guard.irreversible_tools):
        return f"a call of irreversible '{func_name}' was refused ({reason})"
    return None


def _codes_of(func: Callable[..., Any]) -> set[Any]:
    """The code of ``func`` and of every function its decorators wrap."""
    found: dict[int, Any] = {}
    layer: Any = func
    while layer is not None and id(layer) not in found:
        found[id(layer)] = layer
        layer = getattr(layer, "__wrapped__", None)
    return {getattr(each, "__code__", None) for each in found.values()} - {None}


def _raised_in(error: BaseException, func: Callable[..., Any]) -> bool:
    """Whether ``error`` came out of ``func``'s own body, which had started, rather than from
    the check of its arguments."""
    codes = _codes_of(func)
    return any(frame.f_code in codes for frame, _ in traceback.walk_tb(error.__traceback__))


def ambient_run(
    context: AirlockContext[Any], ambient: AirlockContext[Any] | None
) -> AirlockContext[Any] | None:
    """``ambient``, the context set around a call, when it is that call's run: not the call's
    own context, not one naming a different agent, and not one a door marked as belonging
    to no run (``_not_a_run``). None otherwise."""
    if ambient is None or ambient is context or ambient._not_a_run:
        return None
    if ambient.agent_id and context.agent_id and ambient.agent_id != context.agent_id:
        return None
    return ambient


def _share_run_state(context: AirlockContext[Any]) -> AirlockContext[Any] | None:
    """Point this call's context at the run's guard state, in place; return the run's context.

    ``ContextExtractor`` builds a new context for every call, so until 0.10.23 the untrusted-
    output count and the ``authorize_once`` grants lived on an object the next call never saw:
    ``reauth_on_untrusted_reinvocation`` never fired, a tripped action-contradiction gate could
    not be re-opened, and a signal set on the run's metadata never reached that gate. The count
    and the grants are shared, not copied, so a mark or a consumed grant lands on the run. The
    run's metadata goes under the call's own, the precedence ``_call_metadata`` already uses.
    """
    run = _run_context(context)
    if run is None:
        _join_runless_call(context)
        return None
    join_run(context, run)
    return run


def _join_runless_call(context: AirlockContext[Any]) -> None:
    """Give a call decided in a door's runless call context (``_not_a_run``: the context
    ``DecisionEngine`` sets around its proxy for a call naming no session) that context's
    metadata under its own and its guard key (``doors.runs.guard_key``), as
    :func:`join_run` gives a run's call, and no run state: a run guard or reauth policy
    still refuses the call, as one made with no context around it."""
    ambient = get_current_context()
    if ambient is None or ambient is context or not ambient._not_a_run:
        return
    if ambient.agent_id and context.agent_id and ambient.agent_id != context.agent_id:
        return
    context.metadata = {**ambient.metadata, **context.metadata}
    context._door_session_key = ambient._door_session_key


def _unkept(context: AirlockContext[Any]) -> dict[str, bool]:
    """``keep=False`` for a session-scoped guard's record call when a door keeps the call
    in no run (``context._door_unkept``, 1.3.11), else nothing: a guard subclass that
    overrides the record call with its pre-1.3.11 signature still serves every other call,
    and a call kept in no run is refused naming it (:func:`_keepless`)."""
    return {"keep": False} if context._door_unkept else {}


#: Whether a guard's record method takes ``keep=`` (1.3.11), by function.
_TAKES_KEEP: dict[Any, bool] = {}
#: The record methods already logged as taking no ``keep=``: one log line each.
_KEEPLESS_LOGGED: set[str] = set()


def _takes_keep(method: Any) -> bool:
    """Whether ``method`` takes ``keep`` by keyword (or any keyword). Read once per
    function; one whose signature cannot be read takes none."""
    function = getattr(method, "__func__", method)
    with contextlib.suppress(TypeError):  # an unhashable callable is read every time
        if function in _TAKES_KEEP:
            return _TAKES_KEEP[function]
    try:
        parameters = inspect.signature(method).parameters.values()
    except (TypeError, ValueError):
        takes = False
    else:
        takes = any(
            parameter.kind is inspect.Parameter.VAR_KEYWORD
            or (
                parameter.name == "keep" and parameter.kind is not inspect.Parameter.POSITIONAL_ONLY
            )
            for parameter in parameters
        )
    with contextlib.suppress(TypeError):
        _TAKES_KEEP[function] = takes
    return takes


def _keepless(
    func_name: str, guard: object, method: str, context: AirlockContext[Any]
) -> AirlockResponse | None:
    """The refusal of a call a door keeps in no run (``context._door_unkept``, 1.3.11) when
    ``guard``'s record method takes no ``keep=``, else None. Calling it as it is would write
    the call into a run every caller with no identity shares, and calling it with
    ``keep=False`` raises a TypeError; it is refused, naming the guard and the parameter,
    and logged once per method."""
    if not context._door_unkept or _takes_keep(getattr(guard, method, None)):
        return None
    name = f"{type(guard).__qualname__}.{method}"
    if name not in _KEEPLESS_LOGGED:
        _KEEPLESS_LOGGED.add(name)
        logger.error(
            "guard_takes_no_keep",
            guard=f"{type(guard).__module__}.{name}",
            note=(
                "a door keeps this call in no run and the method takes no keep= parameter; "
                "such calls are refused until it takes keep= as its base class does (1.3.11)"
            ),
        )
    return AirlockResponse.blocked_response(
        reason=BlockReason.POLICY_INDETERMINATE,
        error=(
            f"AIRLOCK_BLOCK: Tool '{func_name}' refused: {name} takes no keep= parameter, so "
            "this call, which is kept in no run, cannot be checked; it is refused rather than "
            "allowed"
        ),
        fix_hints=[
            "A guard is out of date; this is not about the arguments",
            f"Give {name} the keep= parameter its base class takes (1.3.11)",
        ],
        metadata={"function": func_name, "policy": type(guard).__qualname__},
        rule_id=f"guard_error:{name}",
    )


def join_run(context: AirlockContext[Any], run: AirlockContext[Any]) -> None:
    """Point ``context`` at ``run``'s guard state by reference, and put ``run``'s metadata
    under its own (:func:`_share_run_state`). The one list of what a run shares: the
    untrusted-output counts, the ``authorize_once`` grants, the data-flow taint, the halt
    latch and call history, the delegation chain, and a door run's guard key (and whether
    the door keeps that key's guard state, ``_door_unkept``, 1.3.11)."""
    context.untrusted_reinvocation_count = run.untrusted_reinvocation_count
    context._authorized_once = run._authorized_once
    context._flow = run._flow
    context._run_state = run._run_state
    context._ceiling = run._ceiling
    context._delegation_agents = run._delegation_agents
    context._door_session_key = run._door_session_key
    context._door_unkept = run._door_unkept
    context.metadata = {**run.metadata, **context.metadata}


# The keyword arguments a router once tagged a call with. See _warn_on_retired_control_arguments.
_RETIRED_CONTROL_ARGUMENTS = ("_airlock_tier", "_airlock_input_tokens")


def _held_unscoped(guard: Any, keys: tuple[str, ...]) -> bool:
    """Whether ``guard``'s store holds a record under one of ``keys``, which stand for a
    door's or a gate's call beside its own scoped key (``effect_guard.records_apart``). A
    store with no ``get`` is asked by a claim, which ``EffectGuard.admit`` makes as it
    claims the call: here only for a guard with an ``admit`` of its own."""
    asked_later = getattr(type(guard), "admit", None) is EffectGuard.admit
    if asked_later and not callable(getattr(guard.store, "get", None)):
        return False
    return any(held_under(guard.store, key) is not None for key in keys)


def _call_metadata(context: AirlockContext[Any], key: str) -> Any:
    """A tag a host set on this call: the call's own context metadata first, then the context
    set around the call with ``with AirlockContext(metadata={...})``.

    The budget and amplification checks read ``airlock_tier``, ``input_tokens`` and
    ``model_id`` here and nowhere else, the token-audience check its claims and the
    deserialization guard its transport declaration. The model cannot write either context:
    the call's own comes only from a run wrapper model JSON cannot build
    (``ContextExtractor.run_wrapper``); until 0.10.28 a tool's own model with a ``context``
    field passed first supplied it.
    """
    value = context.metadata.get(key)
    if value is not None:
        return value
    ambient = get_current_context()
    value = ambient.metadata.get(key) if ambient is not None else None
    if value is None and key == "tool_call_id":
        value = _framework_call_id(context)
    return value


#: Attributes a framework's own call-context object names the call by (0.17.0): PydanticAI's
#: ``RunContext`` and the OpenAI Agents SDK's ``ToolContext`` (``tool_call_id``), Google
#: ADK's ``ToolContext`` (``function_call_id``).
_CALL_ID_ATTRIBUTES = ("tool_call_id", "function_call_id")


def _framework_call_id(context: AirlockContext[Any]) -> str | None:
    """The framework's own id for this call, after any the host set (0.17.0): an adapter's
    :func:`~agent_airlock.context.tool_call_scope`, else the framework call-context object
    the call carries. Only a framework's object counts (``is_framework_object``): an
    argument the model wrote, or may have (``BoundArguments.model_written``), is data and
    cannot name the call."""
    taken = _SCOPED_CALL_ID.get()
    scoped = taken[0] if taken is not None else framework_call_id()
    if scoped:
        return scoped
    candidates = [context.user_context]
    call = getattr(context, "_call", None)
    if call is not None:
        # Arguments that cannot be bound name no call.
        with contextlib.suppress(Exception):
            written: frozenset[str] = getattr(call.arguments, "model_written", frozenset())
            candidates += [v for name, v in call.arguments.items() if name not in written]
    for candidate in candidates:
        if candidate is None or isinstance(candidate, str | bytes | int | float | dict | list):
            continue
        # A pydantic model is what model JSON becomes where an annotation names its class,
        # so a framework's model in the arguments could carry an id the model wrote: only
        # the run wrapper (user_context) may be one (0.17.0 review).
        if candidate is not context.user_context and isinstance(candidate, BaseModel):
            continue
        if not is_framework_object(candidate):
            continue
        for attribute in _CALL_ID_ATTRIBUTES:
            value = getattr(candidate, attribute, None)
            if isinstance(value, str) and value:
                return value
    return None


#: How much of an attribution string (a tool origin, a definition digest, an approver's
#: name) the audit and decision records keep.
_ATTRIBUTION_CHARS = 200


def _attribution_text(value: Any) -> str | None:
    """``value`` cut to :data:`_ATTRIBUTION_CHARS` when it is a non-empty string, else None."""
    if not isinstance(value, str) or not value:
        return None
    return value[:_ATTRIBUTION_CHARS]


def _declared(context: AirlockContext[Any] | None, key: str) -> str | None:
    """An attribution the host declared on the call's context metadata (``_call_metadata``),
    never a tool argument: a string, cut to length; anything else is not read."""
    if context is None:
        return None
    return _attribution_text(_call_metadata(context, key))


def _record_answer(
    context: AirlockContext[Any],
    escalation: PolicyEscalation,
    request: Any,
    verdict: str,
    approver: Any = None,
) -> None:
    """Record what the approver did with ``request`` on the call's context (V0.12.0).

    ``args_digest`` is the digest the approver was shown, taken from the request, so it
    still names those arguments after step 2.76 or step 3 rebinds them
    (``_BoundCall.replace``). ``approver`` is the answer's own field, never filled in.
    """
    context._approvals.append(
        {
            "via": "approver",
            "verdict": verdict,
            "approver": _attribution_text(approver),
            "request_id": request.request_id,
            "args_digest": request.args_digest,
            "rule": escalation.rule,
        }
    )


def _token_count_tag(value: Any) -> int | None:
    """The ``input_tokens`` tag as a count, or None when it is not one.

    A count is an integer of zero or more: any ``numbers.Integral`` (numpy's included),
    never a bool. Until 0.10.28 anything but an ``int`` (a float, a string, a numpy
    integer) was priced as 0 tokens, and a negative ``int`` raised out of the call.
    """
    if isinstance(value, bool) or not isinstance(value, numbers.Integral):
        return None
    count = int(value)
    return count if count >= 0 else None


def _text_tag(value: Any) -> str | None:
    """A tag's text when it is a string, a str enum by its value; else None."""
    return str.__str__(value) if isinstance(value, str) else None


def _model_id_tag(value: Any) -> str | None:
    """The ``model_id`` step 6 prices the call's worst case by, or None when untagged.

    A string, a str enum by its value, is the model id. Any other value names no row of
    the pricing table, so it is priced as an unlisted model is, at the table's dearest row.
    Until 0.10.28 a bytes or enum ``model_id`` was priced at the tracker's own row.
    """
    if value is None:
        return None
    text = _text_tag(value)
    return text if text is not None else f"<unreadable model_id: {type(value).__name__}>"


#: The longest declared key-exchange name step 2.2 quotes in a refusal or a log line. The
#: declaration is the host's, and every TLS or SSH group name is far shorter.
_KEY_EXCHANGE_QUOTE_LIMIT = 64


def _pq_requirement(policy: SecurityPolicy | None, context: AirlockContext[Any]) -> str | None:
    """Which policy puts this call under ``require_pq_key_exchange`` (step 2.2), by the
    name its refusal gives it: the tool's own (``SecurityPolicy``), else one on the run's
    delegation chain (``DelegationCeiling``, since a ceiling applies the fields delegation
    compares); None when neither does."""
    if policy is not None and policy.require_pq_key_exchange:
        return "SecurityPolicy"
    if any(ceiling.require_pq_key_exchange for ceiling in ceiling_chain(context)):
        return "DelegationCeiling"
    return None


def _pq_transport_problem(declared: Any) -> tuple[str, str | None] | None:
    """Why the host's ``transport`` declaration names no post-quantum hybrid key exchange,
    with the declared group (cut to the quote limit) when it names another; None when it
    names one of ``_pq.PQ_KEY_EXCHANGE_GROUPS``, in any case.

    Only ``key_exchange`` is read and quoted, never another value of the declaration. Any
    other shape, an unreadable mapping included, is refused rather than skipped.
    """
    if declared is None:
        return "the host declared no transport for this call", None
    if not isinstance(declared, Mapping):
        kind = type(declared).__name__
        return f"the host's transport declaration is a {kind}, not a mapping", None
    try:
        value = declared.get("key_exchange")
    except Exception:  # a host mapping whose lookup raises declares nothing readable
        return "the host's transport declaration could not be read", None
    if value is None:
        return "the host's transport declaration names no key_exchange", None
    group = _text_tag(value)
    if group is None:
        kind = type(value).__name__
        return f"the host's transport.key_exchange is a {kind}, not a string", None
    if not group.strip():
        return "the host's transport.key_exchange is empty", None
    if is_pq_key_exchange(group):
        return None
    shown = group[:_KEY_EXCHANGE_QUOTE_LIMIT]
    quoted = repr(shown + "...") if len(group) > len(shown) else repr(shown)
    return f"the host declared key exchange {quoted}, not a post-quantum hybrid", shown


#: What each step-6 tag must be, for the refusal that names an unreadable one.
_BUDGET_TAG_SHAPES = {
    "airlock_tier": "a string naming one of the budget's tiers",
    "input_tokens": "an integer count of zero or more",
}


#: The ``AirlockContext`` metadata key the host puts an OAuth access token's claims under:
#: the decoded claims of a token whose signature, expiry and issuer the host has verified.
#: ``AirlockConfig.expected_token_audience`` checks their ``aud``. Like every key
#: ``_call_metadata`` reads, it is the host's to set; a tool argument of the same name is
#: the model's, and is never read for it.
ACCESS_TOKEN_CLAIMS_KEY = "access_token_claims"  # nosec B105 - a metadata key, not a secret


def _token_audience_problem(claims: Any, expected_audience: str) -> tuple[str, str] | None:
    """Why ``claims`` do not show a token issued for ``expected_audience``, or None.

    Returns:
        ``(code, detail)``: ``no_claims`` when the host attached none, ``claims_unreadable``
        when they are not a mapping, ``audience_mismatch`` when
        ``validate_access_token_audience`` refuses them, and (1.4.0) ``token_expired`` /
        ``token_not_yet_valid`` when an ``exp`` has passed or an ``nbf`` has not, or
        ``claims_unreadable`` when either is not a finite number; ``detail`` is for the
        operator. A token with neither claim is judged by its audience alone, as before.
    """
    from .mcp_spec.oauth import (
        ResourceURIError,
        TokenAudienceError,
        validate_access_token_audience,
    )

    if claims is None:
        return (
            "no_claims",
            f"the call carries no access token claims (AirlockContext metadata "
            f"{ACCESS_TOKEN_CLAIMS_KEY!r})",
        )
    if not isinstance(claims, Mapping):
        return (
            "claims_unreadable",
            f"the access token claims are a {type(claims).__name__}, not a mapping",
        )
    try:
        validate_access_token_audience(dict(claims), expected_audience=expected_audience)
    except (TokenAudienceError, ResourceURIError) as exc:
        return "audience_mismatch", str(exc)
    return _token_time_problem(claims, time.time())


#: Seconds of clock difference allowed on a token's ``exp`` and ``nbf`` (1.4.0).
_TOKEN_LEEWAY_SECONDS = 30.0


def _token_time_problem(claims: Mapping[str, Any], now: float) -> tuple[str, str] | None:
    """Why the claims' ``exp`` / ``nbf`` refuse a call at ``now`` (1.4.0, OWASP ASI03's
    workflow authorization drift: a token checked once and used after it expired)."""
    for name in ("exp", "nbf"):
        if name not in claims:
            continue
        value = claims[name]
        if isinstance(value, bool) or not isinstance(value, int | float):
            return "claims_unreadable", f"the token's {name} is not a number"
        try:
            seconds = float(value)  # a JSON integer past float range raises here
        except OverflowError:
            return "claims_unreadable", f"the token's {name} is out of range"
        if not math.isfinite(seconds):
            return "claims_unreadable", f"the token's {name} is not finite"
        if name == "exp" and now > seconds + _TOKEN_LEEWAY_SECONDS:
            return "token_expired", "the access token's exp has passed"
        if name == "nbf" and now + _TOKEN_LEEWAY_SECONDS < seconds:
            return "token_not_yet_valid", "the access token's nbf has not been reached"
    return None


def _warn_on_retired_control_arguments(func_name: str, kwargs: dict[str, Any]) -> None:
    """Point a router still passing ``_airlock_tier`` / ``_airlock_input_tokens`` at metadata.

    Until 0.10.14 those keyword arguments were popped and read as the call's tier and token
    count. In every framework that passes the model's arguments as keywords the model writes
    them, so a model could lower its own budget estimate or pick its tier. They are now
    ordinary arguments, stripped or refused as ghosts unless the tool declares them.
    """
    present = [name for name in _RETIRED_CONTROL_ARGUMENTS if name in kwargs]
    if present:
        logger.warning(
            "airlock_control_arguments_ignored",
            function=func_name,
            arguments=present,
            hint="tag the call with AirlockContext(metadata={'airlock_tier': ..., "
            "'input_tokens': ...}); tool arguments are the model's to write",
        )


def _model_safe_policy_reason(func_name: str, violation: PolicyViolation) -> str:
    """The reason a policy refusal gives the model: the violation's message, minus any deny glob.

    A ``tool_denied`` message quotes the ``denied_tools`` pattern that matched. The refusal
    reaches a model whose context may be attacker-influenced, and a deny list is incomplete
    by nature: quoting the entry that matched helps a search for a tool name it misses.
    Until 0.10.25 the model read it. The other messages ``SecurityPolicy`` raises name no
    deny pattern: a time window and the roles a tool requires describe what is allowed.
    """
    if violation.violation_type == ViolationType.TOOL_DENIED.value:
        return f"Tool '{func_name}' is denied by policy"
    return violation.message


def _role_chain(func: Any) -> list[Any]:
    """``func`` and each function its ``__wrapped__`` chain reaches, at most 64 (1.3.0)."""
    chain: list[Any] = []
    seen: set[int] = set()
    current = func
    while current is not None and id(current) not in seen and len(chain) < 64:
        seen.add(id(current))
        chain.append(current)
        current = getattr(current, "__wrapped__", None)
    return chain


def _chain_roles(func: Any) -> dict[str, str]:
    """The roles a tool declares on itself or on any function its ``__wrapped__`` chain
    reaches (1.3.0), the outer one winning, except that a ``path_segment`` role anywhere
    stands: it only adds a check, so an outer ``free_text`` cannot drop it. A decorator
    between ``@Airlock`` and ``@argument_roles`` that sets ``__wrapped__`` but copies no
    attributes hid them."""
    return merge_roles(*(roles_of(layer) for layer in reversed(_role_chain(func))))


def _role_snapshot(func: Any) -> list[Any]:
    """What each function on ``func``'s chain holds as its roles, copied, so a change
    (roles set above ``@Airlock`` or after decoration, a map changed in place) shows."""
    snapshot: list[Any] = []
    for layer in _role_chain(func):
        declared = getattr(layer, ROLES_ATTRIBUTE, None)
        snapshot.append(dict(declared) if isinstance(declared, Mapping) else declared)
    return snapshot


class Airlock:
    """Decorator that secures function calls with validation, sandboxing, and policies.

    Example:
        @Airlock()
        def read_file(filename: str) -> str:
            with open(filename) as f:
                return f.read()

        @Airlock(sandbox=True)
        def run_code(code: str) -> str:
            exec(code)
            return "executed"

        @Airlock(config=AirlockConfig(unknown_args=UnknownArgsMode.BLOCK))
        def delete_record(id: int) -> bool:
            ...
    """

    def __init__(
        self,
        _func: Callable[..., Any] | None = None,
        /,
        *,
        sandbox: bool = False,
        sandbox_required: bool = False,
        config: AirlockConfig | None = None,
        policy: SecurityPolicy | PolicyResolver | None = None,
        return_dict: bool = False,
    ) -> None:
        """Initialize the Airlock decorator.

        ``Airlock`` takes its options first, so it is written ``@Airlock()`` with the
        parentheses. The lowercase ``@airlock`` also works without them.

        Args:
            _func: Not an option. Bare ``@Airlock`` passes the function here, and it is
                refused with a TypeError that says to add the parentheses; until 0.10.19
                the TypeError only said too many positional arguments were given.
            sandbox: If True, execute the function in an E2B sandbox. When E2B is
                    missing or the sandbox fails, the call is refused with a
                    ``sandbox_error`` response; it is not run here instead.
            sandbox_required: If True and sandbox=True, refuse the call even in the one
                            case sandbox=True alone runs it locally: the
                            ``agent_airlock.sandbox`` module failing to import.
                            SECURITY: Always set this to True for dangerous operations
                            like exec() to prevent accidental local execution.
            config: Configuration options. Uses DEFAULT_CONFIG if not provided.
            policy: Security policy to enforce (RBAC, rate limits, time restrictions).
                   Can be a SecurityPolicy instance or a callable that takes an
                   AirlockContext and returns a SecurityPolicy (for dynamic resolution).
            return_dict: If True, always return AirlockResponse as dict.
                        If False (default), return the raw result on success,
                        and AirlockResponse dict on error.
        """
        if _func is not None:
            raise TypeError(
                "Airlock takes its options first: write @Airlock() with parentheses, "
                "or use @airlock, which also works without them"
            )
        self.sandbox = sandbox
        self.sandbox_required = sandbox_required
        self.config = config or DEFAULT_CONFIG
        self.policy = policy
        self.return_dict = return_dict
        # V0.12.0: where the tool came from and the definition it was pinned at, for the
        # audit and decision records when the host declares neither on context metadata.
        # Set by the FastMCP integration (``mcp/__init__.py``); the digest is looked up at
        # call time, since a pin can be approved after the tool is registered.
        self._tool_origin: str | None = None
        self._tool_definition_digest: Callable[[], str | None] | None = None

    def _attribution(self, context: AirlockContext[Any] | None) -> dict[str, Any]:
        """The attribution keywords of a call's audit record (V0.12.0): its approvals,
        tool origin, definition digest and delegation chain, each None when absent; the
        shadow refusals (0.13.0) and the refusing guard's note (0.18.3) likewise.

        Origin and digest are the host's declaration on context metadata first
        (``_call_metadata``, never a tool argument), else what this decorator was given.
        Read when a record is written, so it never raises: the call may already have run.
        """
        return {
            "approvals": (
                [dict(entry) for entry in context._approvals] if context is not None else None
            ),
            "tool_origin": (
                _declared(context, "tool_origin") or _attribution_text(self._tool_origin)
            ),
            "tool_definition_digest": (
                _declared(context, "tool_definition_digest") or self._pinned_definition()
            ),
            "delegation_chain": (list(delegation_agents(context)) if context is not None else None),
            "shadow_refusals": (
                [dict(entry) for entry in context._shadow_refusals]
                if context is not None and context._shadow_refusals
                else None
            ),
            "guard_note": (
                dict(context._guard_note) if context is not None and context._guard_note else None
            ),
        }

    def _pinned_definition(self) -> str | None:
        """The pinned definition digest this decorator's lookup gives, or None."""
        lookup = self._tool_definition_digest
        if lookup is None:
            return None
        try:
            return _attribution_text(lookup())
        except Exception as exc:  # noqa: BLE001 - attribution never fails a call
            logger.warning("tool_definition_digest_unreadable", error_type=type(exc).__name__)
            return None

    @overload
    def __call__(self, func: Callable[P, R]) -> Callable[P, R | dict[str, Any]]: ...

    @overload
    def __call__(
        self, func: None = None
    ) -> Callable[[Callable[P, R]], Callable[P, R | dict[str, Any]]]: ...

    def __call__(
        self,
        func: Callable[P, R] | None = None,
    ) -> (
        Callable[P, R | dict[str, Any]]
        | Callable[[Callable[P, R]], Callable[P, R | dict[str, Any]]]
    ):
        """Apply the Airlock decorator to a function.

        ``@Airlock(...)`` builds the decorator and calls this with the decorated function.
        Called with no function, it returns the decorator itself.
        """
        if func is None:
            return self._decorator

        return self._decorator(func)

    def _decorator(self, func: Callable[P, R]) -> Callable[P, R | dict[str, Any]]:
        """The actual decorator implementation.

        Detects if the function is async and creates the appropriate wrapper.
        Both sync and async wrappers share the same validation logic.
        """
        # Create strict validator wrapper
        validated_func = create_strict_validator(func)
        # The same contract, in a form the sandbox dispatch can use (V0.10.6).
        # `validated_func` validates on the way into a call, which is no help on a path
        # that never calls it: `sandbox=True` ships the *undecorated* `func` into the
        # micro-VM, so every `Annotated` validator was silently skipped there. Built once
        # here, next to the wrapper it mirrors, rather than per call.
        validate_sandbox_args = create_argument_validator(func)
        # Positional arguments are named against this signature for the gates that read
        # argument values (`_arg_walk.bind_arguments`); built once, not per call.
        call_signature = signature_of(func)
        host_filled = host_params(func, call_signature)
        markers = dependency_markers(func, call_signature)
        state_types = host_types(func, call_signature)
        # V0.10.29: the parameters an adapter's framework injects (a pydantic-ai RunContext)
        # are not the model's arguments, so no approval digest covers them.
        injected = injected_params(func)
        # 0.14.0: what each argument is (``roles.py``), read once: a free-text argument is
        # never read as a path, URL, shell input or payload; a path or URL role forces the
        # check whatever the value's shape.
        roles = _chain_roles(func)
        free_text = names_with(roles, "free_text")
        # 1.3.0: the arguments step 2.74 holds to one URL path segment. A tool with one
        # binds its arguments whatever else is on, so a positional ID is read too.
        segments = names_with(roles, "path_segment")

        role_cache: list[Any] = [None, (roles, free_text, segments)]

        def _call_roles() -> tuple[dict[str, str], frozenset[str], frozenset[str]]:
            """The tool's roles for this call, read again from the wrapper's chain (1.3.0):
            ``@argument_roles`` applied above ``@Airlock`` (directly, or through a
            decorator that copies the wrapper's attributes) sets them on the wrapper after
            this decorator has run, and a role set or changed after decoration counts; until
            1.3.0 all of these were silently dropped. Worked out again only on a change."""
            snapshot = _role_snapshot(wrapper)
            if snapshot != role_cache[0]:
                merged = _chain_roles(wrapper)
                role_cache[:] = [
                    snapshot,
                    (merged, names_with(merged, "free_text"), names_with(merged, "path_segment")),
                ]
            cached: tuple[dict[str, str], frozenset[str], frozenset[str]] = role_cache[1]
            return cached

        is_async = is_coroutine_function(func)
        # The wrapper this decorator returns: assigned below, read by the capability gate
        # at call time, because ``@requires`` applied above ``@Airlock`` sets its attribute
        # on this object (until 0.10.26 the gate read ``func`` and never saw it).
        wrapper: Callable[..., Any]

        # Initialize audit logger
        audit_logger = AuditLogger(
            self.config.audit_log_path if self.config.enable_audit_log else None,
            self.config.enable_audit_log,
        )
        if self.config.audit_max_bytes is not None or self.config.audit_retention_days:
            audit_logger.set_retention(
                max_bytes=self.config.audit_max_bytes,
                backups=self.config.audit_backup_count,
                retention_days=self.config.audit_retention_days,
            )

        def _audit_honeypot(
            func_name: str,
            block_reason: str,
            start_time: float,
            args: dict[str, Any],
            context: AirlockContext[Any],
            refusal: AirlockResponse,
        ) -> None:
            """Record a refusal the caller was answered with honeypot data for.

            The caller sees fake success; the operator's audit log must still see the
            refusal. Until 0.10.24 a honeypot reply wrote no record at all.
            """
            audit_logger.log(
                tool_name=func_name,
                blocked=True,
                block_reason=block_reason,
                duration_ms=(time.time() - start_time) * 1000,
                args=args,
                agent_id=context.agent_id,
                session_id=context.session_id,
                stripped_args=context._stripped_args,
                requested_args=context._requested_args,
                honeypot=True,
                rule_id=refusal.rule_id,
                policy_layer=refusal.policy_layer,
                **self._attribution(context),
            )

        def _pre_execution(
            func_name: str,
            args: tuple[Any, ...],
            kwargs: dict[str, Any],
        ) -> Generator[
            _ApprovalAsk,
            _ApproverOutcome,
            tuple[
                dict[str, Any],
                float,
                AirlockContext[Any],
                AirlockResponse | None,
                BudgetEstimate | None,
                SecurityPolicy | None,
            ],
        ]:
            """Shared pre-execution logic for sync and async wrappers.

            A generator: when step 2 escalates to an approver it yields an
            :class:`_ApprovalAsk` and resumes with the answer. The sync wrapper runs it
            with :func:`_drive`, the async one with :func:`_drive_async`.

            Runs the gates in the order the ``# Step N`` comments below number them: the
            kill switch (0), the startup-hook self-check (0.5), the OAuth token audience
            (0.6), the run's halt latch (0.7, checked again last), ghost arguments (1),
            policy resolution and check (2), the delegation ceiling (2.1), the transport's
            post-quantum key exchange (2.2), loops in the run (2.3), source-to-sink data flow
            (2.4), the sequence guard (2.5), the action-contradiction gate (2.6), the
            deserialization guard (2.7), shell syntax in string arguments (2.75), secrets in
            arguments (2.76), shell commands by rule (2.77), the amplification budget
            (2.8), filesystem paths (3), capabilities (4),
            argument leases (4.5), endpoint policies (5), the per-model-tier budget (6) and
            at-most-once dispatch (6.5). The first gate that refuses ends the call.

            Returns:
                Tuple of (cleaned_kwargs, start_time, context, error_response or None,
                          budget_estimate or None, resolved_policy or None). The estimate
                and the resolved policy are threaded to ``_post_execution``, which marks
                untrusted output and reconciles the tier budget against the policy the
                gates used, a resolver's included.
            """
            start_time = time.time()

            # Until 0.10.14 `_airlock_tier` and `_airlock_input_tokens` were popped here and
            # read as a router's tags. The model writes the keyword arguments in every
            # framework that passes its arguments as keywords, so they are now ordinary
            # arguments, stripped or refused as ghosts; a router tags the call through
            # AirlockContext metadata (`_call_metadata`).
            _warn_on_retired_control_arguments(func_name, kwargs)

            # Extract context from function arguments
            context = ContextExtractor.extract_from_args(args, kwargs, func)
            _inherit_ambient_identity(context)
            _note_identity(context)
            run_context = _share_run_state(context)

            logger.debug(
                "airlock_intercept",
                function=func_name,
                args_count=len(args),
                kwargs_keys=masked_known_names(_filter_sensitive_keys(list(kwargs.keys()))),
                is_async=is_async,
                agent_id=context.agent_id,
                session_id=context.session_id,
            )

            # Step 0: the kill switch, ahead of every other gate (V0.8.86).
            # A freeze means stop, not "stop after checking whether the arguments were
            # well-formed", so this runs before ghost-argument validation. No-op unless a
            # listener was installed via kill_switch.registry.install(); polling is bounded
            # by the listener's poll_interval_seconds so it is not a per-call transport read.
            if _kill_switch_frozen():
                listener = _kill_switch_get()
                reason = listener.last_reason if listener else ""
                logger.warning("airlock_kill_switch_block", function=func_name, reason=reason)
                frozen_error = AirlockResponse.blocked_response(
                    reason=BlockReason.KILL_SWITCH,
                    error=(
                        f"AIRLOCK_BLOCK: kill switch engaged; '{func_name}' refused."
                        + (f" Operator reason: {reason}" if reason else "")
                    ),
                    fix_hints=[
                        "An operator has frozen all tool calls for this fleet",
                        "This is not a per-call denial: retrying or changing arguments "
                        "will not help until the switch is reset",
                        "Resetting requires the configured multi-key quorum",
                    ],
                    metadata={"function": func_name, "operator_reason": reason},
                )
                self._safe_invoke_callback(
                    self.config.on_blocked,
                    "on_blocked",
                    func_name,
                    "kill switch engaged",
                    {"violation_type": "kill_switch", "operator_reason": reason},
                )
                context._refused_at = "0:kill_switch"
                return kwargs, start_time, context, frozen_error, None, None

            # Step 0.5: the startup-hook self-check (V0.10.27). A condition of the process,
            # so it comes before anything about the call. `warn` by default since 0.10.36
            # (off before). The walk runs once per process, on the first call admitted with
            # it on, and `deny` refuses the calls of tools guarded by this config, not every
            # tool in the process.
            hook_error = self._check_startup_hooks(func_name)
            if hook_error is not None:
                context._refused_at = "0.5:startup_hooks"
                return kwargs, start_time, context, hook_error, None, None

            # Step 0.6: the OAuth token audience (V0.10.27, CVE-2026-115413). The
            # credential before the arguments, as a server checks who calls before what is
            # asked. Inert until expected_token_audience is set.
            audience_error = self._check_token_audience(func_name, context)
            if audience_error is not None:
                context._refused_at = "0.6:token_audience"
                return kwargs, start_time, context, audience_error, None, None

            # Step 0.7: the run's halt latch (V0.10.29, openai/openai-agents-python#5351). A
            # run a RunGuard halted (a hard stop, a repeated loop) refuses every later call,
            # whatever the call and its own policy, before any gate reads the arguments.
            halted_error = self._check_run_halt(func_name, context)
            if halted_error is not None:
                context._refused_at = "0.7:run_halted"
                return kwargs, start_time, context, halted_error, None, None

            # Step 1: Validate and handle ghost arguments
            cleaned_kwargs, stripped, ghost_error = self._validate_ghost_arguments(
                func, func_name, kwargs
            )
            # V0.10.29: the audit and decision records name what step 1 stripped.
            if stripped:
                context._stripped_args = sorted(stripped)
                context._requested_args = dict(kwargs)
            if ghost_error is not None:
                context._refused_at = "1:ghost_arguments"
                return kwargs, start_time, context, ghost_error, None, None

            # The run wrapper the context came from is left out of the argument gates and
            # the approval digest when model JSON cannot have built it
            # (`ContextExtractor.run_wrapper`, the predicate that admitted it).
            # (Not named `wrapper`: step 4 reads the decorator's own `wrapper` below.)
            run_wrapper = (
                ContextExtractor.run_wrapper(context.user_context, func)
                if context.user_context is not None
                else None
            )
            skip_first = run_wrapper is not None and run_wrapper.host_object

            def _bound() -> BoundArguments:
                return without_injected(
                    bind_arguments(
                        call_signature,
                        _call_args(args, cleaned_kwargs),
                        cleaned_kwargs,
                        skip_first=skip_first,
                    ),
                    injected,
                )

            # Told from the values as they came: a later step may put others in their place.
            hosts = host_filled
            if markers or state_types:
                came = _bound()
                hosts |= resolved_params(markers, came) | held_state(state_types, came)

            def _named() -> BoundArguments:
                bound = _bound().filled_by_host(hosts)
                bound.model_written = model_written(func, bound)
                if run_wrapper is not None and not run_wrapper.host_object:
                    name = first_positional(func)
                    if name is not None and bound.get(name) is run_wrapper.wrapper:
                        bound.run_wrapper = {name: run_wrapper.attribute}
                return bound

            call = _BoundCall(_named)
            call.tool = func
            context._call = call

            # Step 2: Resolve and check security policy (an escalation waits here on the
            # approver, through the driver: yield from)
            resolved_policy, policy_error = yield from self._resolve_and_check_policy(
                func_name, context, run_context=run_context, call=call, tool=wrapper
            )
            # The refusals below return no policy; the decision record still names it.
            context._resolved_policy = resolved_policy
            if policy_error is not None:
                context._refused_at = "2:policy"
                if not self._shadowed(
                    func_name, context, resolved_policy, policy_error, tool=wrapper
                ):
                    return kwargs, start_time, context, policy_error, None, None

            # Step 2.1: the delegation ceiling (V0.10.29, openai/codex#36381). A call in a
            # run started from a DelegationLease must also pass every policy on the run's
            # delegation chain, its parent's included: their tool lists, identity, time
            # windows, rate limits, escalations, re-authorization and call budget.
            ceiling_error = yield from self._check_ceilings(
                func_name, resolved_policy, context, run_context=run_context, call=call
            )
            if ceiling_error is not None:
                context._refused_at = "2.1:delegation_ceiling"
                return kwargs, start_time, context, ceiling_error, None, None

            # Step 2.2: a post-quantum hybrid key exchange on the call's transport (V0.11.0).
            # Under require_pq_key_exchange, set by the tool's policy or one on the run's
            # delegation chain, the host must have declared a post-quantum hybrid group as
            # `transport.key_exchange` on the call's context metadata. Airlock sees no
            # handshake, so it checks that declaration; a tool argument never counts.
            pq_error = self._check_pq_key_exchange(func_name, resolved_policy, context)
            if pq_error is not None:
                context._refused_at = "2.2:pq_key_exchange"
                if not self._shadowed(func_name, context, resolved_policy, pq_error):
                    return kwargs, start_time, context, pq_error, None, None

            # Step 2.3: loops in the run (V0.10.29, prime-radiant-inc/evener#94). Under the
            # resolved policy's run_guard, a call completing a block of calls repeated
            # loop_repeats times is refused with a nudge, and the next repeat halts the run.
            loop_error = self._check_run_loop(
                func_name, resolved_policy, context, run_context=run_context, call=call
            )
            if loop_error is not None:
                context._refused_at = "2.3:run_loop"
                return kwargs, start_time, context, loop_error, None, None

            # Step 2.4: Source-to-sink data flow (V0.10.29, pydantic/pydantic-ai#11756). A
            # @sink call in a run an @source(trust="untrusted") call has tainted is refused
            # or escalated under the resolved policy's data_flow_policy; an untrusted source
            # is counted as running from here until it ends, whatever its own policy says.
            flow_error = yield from self._check_data_flow(
                wrapper,
                func_name,
                resolved_policy,
                context,
                run_context=run_context,
                call=call,
                is_async=is_async,
            )
            if flow_error is not None:
                context._refused_at = "2.4:data_flow"
                if not self._shadowed(func_name, context, resolved_policy, flow_error):
                    return kwargs, start_time, context, flow_error, None, None

            # Step 2.5: Behavioral tool-call sequence guard (V0.8.12).
            # Runs after the standard policy check so a denied tool never
            # gets recorded in the sequence trace in the first place.
            seq_error = self._check_sequence_guard(
                func_name=func_name,
                resolved_policy=resolved_policy,
                args=args,
                kwargs=cleaned_kwargs,
                context=context,
            )
            if seq_error is not None:
                context._refused_at = "2.5:sequence_guard"
                if not self._shadowed(func_name, context, resolved_policy, seq_error):
                    return kwargs, start_time, context, seq_error, None, None

            # Step 2.6: Action-time contradiction gate (V0.8.15,
            # arXiv:2605.27157). Runs after the sequence guard so a
            # transition-blocked tool never advances the contradiction
            # state. Inert when policy.action_contradiction_gate is None.
            acg_error = self._check_action_contradiction_gate(
                func_name=func_name,
                resolved_policy=resolved_policy,
                context=context,
                call=call,
            )
            if acg_error is not None:
                context._refused_at = "2.6:contradiction_gate"
                if not self._shadowed(func_name, context, resolved_policy, acg_error):
                    return kwargs, start_time, context, acg_error, None, None

            # Steps 2.7, 2.75, 2.76, 3 and 5 read argument values. Until 0.10.24 they read only
            # keyword arguments, and only str values, so a positional argument, a list of
            # paths, a pathlib.Path or a URL object walked past all three. They now read
            # every argument the call passes (`_arg_walk`), bound once and only when one of
            # them is on. A refusal from them hands the honeypot the arguments by name.
            # The run wrapper the context came from is left out when model JSON cannot have
            # built it (`ContextExtractor.run_wrapper`, the predicate that admitted it); one
            # only its AirlockContext vouches for (a dataclass or model wrapper) is walked,
            # that AirlockContext aside. Until 0.10.28 any first argument with a `context` /
            # `ctx` attribute was left out, the tool author's own model included.
            # (`run_wrapper` is worked out before step 2, which binds the approval digest.)
            # An agent framework's own model is walked where the tool's annotations name
            # its class, the only place pydantic builds one from the model's JSON
            # (`_arg_walk.NamedModels`); one in host-injected state is left alone.
            call_roles, call_free_text, call_segments = _call_roles()
            reads_values = bool(call_segments) or self._reads_argument_values(
                func_name, resolved_policy
            )
            call.walked = reads_values or (
                getattr(resolved_policy, "shell_command_policy", None) is not None
            )
            arguments = (
                bind_arguments(
                    call_signature,
                    args,
                    cleaned_kwargs,
                    skip_first=skip_first,
                    named=named_models(func),
                )
                if reads_values
                else cleaned_kwargs
            )

            # Step 2.74: one URL path segment (1.3.0, CVE-2026-152952). An argument the
            # tool marks `path_segment` (an ID it puts into a REST path) is refused when it
            # steps out of that segment, as written or once percent-decoded or NFKC-folded:
            # mcp-atlassian put `attachment_id` into a Confluence REST path, and a `../` in
            # it reached other endpoints. Runs whether or not there is a policy (the role is the
            # tool's); a shadow-mode policy records it instead, as it does step 2.75.
            segment_error = self._check_path_segments(
                func_name, arguments, call_segments, call_signature
            )
            if segment_error is not None:
                context._refused_at = "2.74:path_segment"
                if not self._shadowed(func_name, context, resolved_policy, segment_error):
                    return arguments, start_time, context, segment_error, None, None

            # Step 2.7: Unsafe-deserialization content guard (V0.8.19,
            # CVE-2026-25874). Inspects argument VALUES for pickle /
            # marshal / dill / jsonpickle payloads (and serialized-object
            # args over an unauthenticated channel, as the host declares it
            # on the call's context metadata). Inert when
            # policy.deserialization_guard is None.
            deser_error = self._check_deserialization_guard(
                func_name=func_name,
                resolved_policy=resolved_policy,
                arguments=without_arguments(arguments, call_free_text),
                context=context,
            )
            if deser_error is not None:
                context._refused_at = "2.7:deserialization_guard"
                if not self._shadowed(func_name, context, resolved_policy, deser_error):
                    return arguments, start_time, context, deser_error, None, None

            # Step 2.75: Shell syntax and package specs in string arguments (V0.10.28).
            # Nine MCP server CVEs of 27-28 Oct 2026 spliced an ordinary string argument
            # (`repo`, `target`, `args`, `version`) into a shell or `pnpm add` on the
            # server; nothing on the call path read it for that. Its `dispatch_args` refuse
            # an argument naming a function the tool must not call: CVE-2026-119050 (Agno
            # PandasTools) passed a model-chosen name such as `read_pickle` to `getattr`. Its
            # `option_args` refuse a value an argv parser reads as an option (CVE-2026-114496).
            # Inert when policy.tool_arg_sink_guard is None.
            sink_error = self._check_tool_arg_sinks(
                func_name=func_name,
                resolved_policy=resolved_policy,
                arguments=without_arguments(
                    arguments, names_with(call_roles, "free_text", "command")
                ),
                context=context,
            )
            if sink_error is not None:
                context._refused_at = "2.75:tool_arg_sinks"
                if not self._shadowed(func_name, context, resolved_policy, sink_error):
                    return arguments, start_time, context, sink_error, None, None

            # Step 2.76: Secrets and personal data in tool arguments (V0.10.29). Arguments
            # are model output: a key or a password in one reaches the tool, and a memory
            # tool stores it for every later run (BerriAI/litellm#46454, mem0ai/mem0#7283).
            # Inert when policy.argument_secret_guard is None. In mask mode a masked
            # keyword string replaces the original for the later gates and the tool.
            secret_error = self._check_argument_secrets(
                func_name=func_name,
                resolved_policy=resolved_policy,
                arguments=without_arguments(arguments, names_with(call_roles, "secret_ok")),
                kwargs=cleaned_kwargs,
                call=call,
            )
            if secret_error is not None:
                context._refused_at = "2.76:argument_secrets"
                if not self._shadowed(func_name, context, resolved_policy, secret_error):
                    return arguments, start_time, context, secret_error, None, None
            # Step 2.77: shell commands (V0.10.29, langchain-ai/langchain#40197). An agent
            # shell tool's command, followed through its wrappers, is allowed, escalated or
            # refused by the resolved policy's shell_command_policy rules.
            shell_error = yield from self._check_shell_command(
                func_name, resolved_policy, context, call=call
            )
            if shell_error is not None:
                context._refused_at = "2.77:shell_command"
                if not self._shadowed(func_name, context, resolved_policy, shell_error):
                    return arguments, start_time, context, shell_error, None, None

            # Step 2.78: call guards (0.13.0, guards.py). Each GuardBinding on the resolved
            # policy whose tools match runs over the call's arguments, in order, and the
            # first refusal wins (guard_denied). A guard that raises or returns no
            # GuardResult refuses as policy_indeterminate when its binding enforces: a
            # guard that cannot decide never allows. Inert when policy.guards is empty.
            guard_error = self._check_guards(
                func_name=func_name,
                resolved_policy=resolved_policy,
                arguments=arguments,
                context=context,
                roles=call_roles,
            )
            if guard_error is not None:
                context._refused_at = "2.78:guards"
                if not self._shadowed(func_name, context, resolved_policy, guard_error):
                    return arguments, start_time, context, guard_error, None, None

            # Step 2.8: Per-run resource-amplification budget (V0.8.74,
            # issue #142, arXiv:2608.12273). Counts calls against the run and
            # compares them to the budget the policy declares. Runs after the
            # gates above, so a call one of them refuses is never charged to the
            # run's ledger; one that steps 3-6 or validation refuse already has
            # been. Inert when
            # policy.amplification_budget is None; blocks when it is set but
            # carries no threshold.
            amp_error = self._check_amplification(
                func_name=func_name,
                resolved_policy=resolved_policy,
                context=context,
                input_tokens=_token_count_tag(_call_metadata(context, "input_tokens")),
            )
            if amp_error is not None:
                context._refused_at = "2.8:amplification_budget"
                if not self._shadowed(func_name, context, resolved_policy, amp_error):
                    return kwargs, start_time, context, amp_error, None, None

            # Step 3: Validate filesystem paths. With bind_resolved_paths, a top-level
            # str or pathlib argument is then rebound to the absolute path it resolved to
            # when checked, so the tool opens what was checked (GHSA-52hc-jp32-qrr3).
            path_bindings: dict[str, tuple[str, Any]] = {}
            with remembering_entries():  # (1.3.10) each first part looked up once
                fs_error = self._validate_filesystem_paths(
                    func_name, arguments, path_bindings, call_roles, passed_names=cleaned_kwargs
                )
            if fs_error is not None:
                context._refused_at = "3:filesystem_paths"
                if not self._shadowed(func_name, context, resolved_policy, fs_error):
                    return arguments, start_time, context, fs_error, None, None
            # (1.3.0) one URL path segment is never rebound: the bindings are keyed by the
            # bound name, a **kwargs item's own included
            for name in _segment_arguments(arguments, call_segments, call_signature):
                path_bindings.pop(str(name), None)
            if path_bindings:
                gated = _rebind_arguments(call_signature, args, cleaned_kwargs, path_bindings)

                def rebind() -> None:
                    nonlocal cleaned_kwargs
                    cleaned_kwargs = gated

                # Through the bound call, so the later steps, the decision record and an
                # approval granted at step 2 read the paths the tool will open.
                call.replace(rebind)

            # Step 4: Check capability requirements, read from the wrapper and the chain
            # beneath it so a ``@requires`` above or below ``@Airlock`` counts.
            cap_error = self._check_capabilities(wrapper, func_name, resolved_policy)
            if cap_error is not None:
                context._refused_at = "4:capabilities"
                if not self._shadowed(func_name, context, resolved_policy, cap_error):
                    return kwargs, start_time, context, cap_error, None, None

            # Step 4.5: argument leases (V0.10.29, modelcontextprotocol#3354). A
            # @lease_scoped argument must fall within a lease its caller holds for the
            # capability, whatever the tool's schema admits; the use is then metered.
            lease_error = self._check_lease_scopes(
                wrapper, func_name, context, call, call_signature
            )
            if lease_error is not None:
                context._refused_at = "4.5:lease_scope"
                if not self._shadowed(func_name, context, resolved_policy, lease_error):
                    return kwargs, start_time, context, lease_error, None, None

            # Step 5: Validate endpoint policies (V0.4.1)
            ep_error = self._validate_endpoint_policies(func_name, arguments, call_roles)
            if ep_error is not None:
                context._refused_at = "5:endpoint_policies"
                if not self._shadowed(func_name, context, resolved_policy, ep_error):
                    return arguments, start_time, context, ep_error, None, None

            # Step 6: Per-model-tier budget check (V0.8.7)
            budget_estimate, budget_error = self._check_model_tier_budget(
                func_name=func_name,
                resolved_policy=resolved_policy,
                context=context,
            )
            if budget_error is not None:
                context._refused_at = "6:tier_budget"
                if not self._shadowed(func_name, context, resolved_policy, budget_error):
                    return kwargs, start_time, context, budget_error, None, None

            # An approval binds to the arguments the approver saw: one changed while it
            # was deciding (a shared dict another task edited) is refused (V0.10.29).
            changed_error = self._changed_since_approval(func_name, call)
            if changed_error is not None:
                context._refused_at = "2:approval_binding"
                return kwargs, start_time, context, changed_error, None, None

            # Steps 0.6 and 2's signed identity again (1.4.0, OWASP ASI03's workflow
            # authorization drift): an approver can take minutes, and a token or signed
            # identity that expired while it decided refuses the call.
            if context._approvals:
                late_token_error = self._check_token_audience(func_name, context)
                if late_token_error is not None:
                    context._refused_at = "0.6:token_audience"
                    return kwargs, start_time, context, late_token_error, None, None
                late_identity_error = (
                    None
                    if resolved_policy is None
                    else self._identity_refusal(
                        func_name, resolved_policy, context, "SecurityPolicy"
                    )
                )
                if late_identity_error is not None:
                    context._refused_at = "2:policy"
                    if not self._shadowed(func_name, context, resolved_policy, late_identity_error):
                        return kwargs, start_time, context, late_identity_error, None, None
                late_ceiling_error = self._late_ceiling_identity_refusal(
                    func_name, resolved_policy, context
                )
                if late_ceiling_error is not None:
                    context._refused_at = "2.1:delegation_ceiling"
                    return kwargs, start_time, context, late_ceiling_error, None, None

            # Step 0.7 again: a run halted while this call waited (on an approver, or a
            # serialize_batch wait) refuses it before it is dispatched.
            late_halt_error = self._check_run_halt(func_name, context)
            if late_halt_error is not None:
                context._refused_at = "0.7:run_halted"
                return kwargs, start_time, context, late_halt_error, None, None

            # Step 6.5: at-most-once dispatch (V0.10.29). Last of the gates, so a replay meets
            # every gate again, the policy and an approval included, before it returns a
            # stored result. Inert when policy.effect_guard is None.
            effect_error = self._admit_effect(func_name, resolved_policy, context, call, wrapper)
            if effect_error is not None:
                context._refused_at = "6.5:effect_guard"
                return kwargs, start_time, context, effect_error, None, None

            # The store's claim may be a remote call: what was approved is looked at once more.
            ticket = context._effect
            if ticket is not None and ticket.recorded:
                changed_error = self._changed_since_approval(func_name, call)
                if changed_error is not None:
                    ticket.released()
                    context._effect = None
                    context._refused_at = "2:approval_binding"
                    return kwargs, start_time, context, changed_error, None, None

            # Step 2.4's other half: an untrusted source every gate admitted counts as running
            # in its run until the call ends (_end_source), so a serialize_batch sink waits for
            # it. Begun here, not at 2.4, so a refusal in between leaves nothing to release;
            # no await sits between the two, so the batch sees the same order.
            _begin_source(wrapper, func_name, context)
            return cleaned_kwargs, start_time, context, None, budget_estimate, resolved_policy

        def _post_execution(
            func_name: str,
            result: Any,
            start_time: float,
            kwargs: dict[str, Any],
            context: AirlockContext[Any] | None = None,
            budget_estimate: BudgetEstimate | None = None,
            resolved_policy: SecurityPolicy | None = None,
        ) -> tuple[Any, list[str], int, bool]:
            """Shared post-execution logic for sync and async wrappers.

            ``resolved_policy`` is the policy the gates checked this call against, so a
            resolver's policy marks untrusted output and reconciles its budget the way a
            static one does (until 0.10.23 both read ``self.policy`` and skipped a resolver).

            Returns:
                Tuple of (processed_result, warnings, sanitized_count, was_truncated)
            """

            def _refuse_after_run(error: Exception, reason: BlockReason) -> AirlockResponse:
                """Log and audit a refusal made after the tool ran, and return it."""
                if isinstance(error, NetworkBlockedError):
                    response = handle_network_blocked(
                        func_name,
                        operation=error.operation,
                        target=error.target,
                        details=error.details,
                    )
                elif isinstance(error, OutputWithheldError):
                    response = AirlockResponse.blocked_response(
                        reason=reason,
                        error=f"AIRLOCK_BLOCK: {error}",
                        fix_hints=[
                            "The tool ran, but its result held sensitive data that cannot be "
                            "masked in place, so it was withheld. A call that returns text or "
                            "a dict (which are masked) instead of an object may succeed."
                        ],
                    )
                elif isinstance(error, OutputPolicyError):
                    response = AirlockResponse.blocked_response(
                        reason=reason,
                        error=f"AIRLOCK_BLOCK: {error}",
                        fix_hints=[
                            "The tool ran, but its result broke the output policy, so it was "
                            "withheld. A call that asks for less, or for a different record, "
                            "may succeed."
                        ],
                    )
                elif isinstance(error, OutputUnreadableError):
                    response = AirlockResponse.blocked_response(
                        reason=reason,
                        error=f"AIRLOCK_BLOCK: {error}",
                        fix_hints=[
                            "The tool ran, but its result could not be checked for sensitive "
                            "data, so it was withheld. Arguments that return a smaller or "
                            "flatter result may succeed."
                        ],
                    )
                elif isinstance(error, ToolOutputTrustError):
                    response = handle_output_untrusted(
                        func_name,
                        verdicts=sorted({s.verdict.value for s in error.decision.signals}),
                        fix_hints=error.fix_hints,
                        aborted=error.aborted,
                    )
                else:
                    response = AirlockResponse.blocked_response(
                        reason=reason,
                        error=(
                            f"AIRLOCK_BLOCK: '{func_name}' was refused ({reason.value}) "
                            "while producing its result"
                        ),
                    )
                self._log_blocked(func_name, response, start_time)
                # The result was refused after the tool ran (0.17.0: on_blocked hears of it,
                # so an alert rule on output refusals fires).
                self._safe_invoke_callback(
                    self.config.on_blocked,
                    "on_blocked",
                    func_name,
                    str(error)[:500],
                    {
                        "violation_type": reason.value,
                        "block_reason": reason.value,
                        "after_run": True,
                    },
                )
                audit_logger.log(
                    tool_name=func_name,
                    blocked=True,
                    block_reason=reason.value,
                    duration_ms=(time.time() - start_time) * 1000,
                    args=kwargs,
                    error=response.error,
                    agent_id=context.agent_id if context else None,
                    session_id=context.session_id if context else None,
                    stripped_args=context._stripped_args if context else None,
                    requested_args=context._requested_args if context else None,
                    amplification=context._amplification if context else None,
                    rule_id=response.rule_id,
                    policy_layer=response.policy_layer,
                    **self._attribution(context),
                )
                return response

            call_secrets = current_call_secrets()

            def _audit_deferred_refusal(error: Exception) -> None:
                """Record a refusal a deferred result raised after the call returned.

                It reaches the consumer as the exception, mid-stream; until 0.10.28 it left
                no audit record of the block, only the call's own (not blocked) one. The
                record masks the call's known secrets, re-entered: the call's own scope has
                closed by then (0.20.0).
                """
                reason = _refusal_reason(error)
                if reason is not None:
                    with reentered_known_secrets(call_secrets):
                        _refuse_after_run(error, reason)

            # A deferred result (a generator, a coroutine, a lazy iterator), or one held in
            # a returned container, runs after this call returns, so its values are guarded
            # and sanitized as they are produced, and this call's audit record counts none
            # of them. A result that cannot be read to be masked is refused, not returned.
            try:
                result, warnings, sanitized_count, was_truncated = _guard_result(
                    result, self.config, func_name, context, _audit_deferred_refusal
                )
            except OutputUnreadableError as error:
                refusal = _refuse_after_run(error, BlockReason.OUTPUT_UNREADABLE)
                raise _ResultRefused(refusal.to_dict()) from error
            except ToolOutputTrustError as error:
                # V0.10.29: the trust guard flagged the result under typed_error or abort.
                # Refused, never replaced by a placeholder: a placeholder told the agent
                # nothing, so it called the tool again (google/adk-python#6966).
                reason = BlockReason.RUN_HALTED if error.aborted else BlockReason.OUTPUT_UNTRUSTED
                refusal = _refuse_after_run(error, reason)
                raise _ResultRefused(refusal.to_dict()) from error
            output_policy = self.config.output_policy
            problem = output_policy.problem(result, func) if output_policy is not None else None
            if problem is not None:
                withheld = OutputPolicyError(func_name, problem)
                refusal = _refuse_after_run(withheld, BlockReason.OUTPUT_REFUSED)
                raise _ResultRefused(refusal.to_dict()) from withheld

            elapsed = time.time() - start_time
            logger.info(
                "airlock_success",
                function=func_name,
                elapsed_ms=round(elapsed * 1000, 2),
                is_async=is_async,
            )

            # V0.10.29: the output's provenance, on the audit record and the envelope.
            if context is not None:
                context._provenance = output_provenance(
                    flow_tags(wrapper)[0], context._flow.sources()
                )

            # Audit log successful call
            audit_logger.log(
                tool_name=func_name,
                blocked=False,
                duration_ms=(time.time() - start_time) * 1000,
                sanitized_count=sanitized_count,
                truncated=was_truncated,
                args=kwargs,
                result=result,
                agent_id=context.agent_id if context else None,
                session_id=context.session_id if context else None,
                amplification=context._amplification if context else None,
                standing_grant=context._standing_grant if context else None,
                stripped_args=context._stripped_args if context else None,
                requested_args=context._requested_args if context else None,
                provenance=context._provenance if context else None,
                **self._attribution(context),
            )

            # V0.8.6 camouflage-resistant guard: tool output flowing back
            # into the model context is treated as potentially untrusted.
            # Increment the counter so a SecurityPolicy with
            # reauth_on_untrusted_reinvocation=True can require a fresh
            # authorize_once() grant on the next call (arXiv:2605.22001).
            # The count lands on the run's context (_share_run_state).
            if (
                context is not None
                and resolved_policy is not None
                and resolved_policy.reauth_on_untrusted_reinvocation
            ):
                context.mark_untrusted_output(
                    func_name, threshold=resolved_policy.untrusted_reinvocation_threshold
                )

            # V0.8.7: reconcile actual vs estimated cost for the tier
            # budget. Never raises — reconciliation is observability, not
            # a second gate, and it records nothing on the CostTracker. A hard
            # session cap needs the host to record each call's usage on a tracker
            # whose ``BudgetConfig.max_cost_per_session`` is set.
            if budget_estimate is not None and resolved_policy is not None:
                self._reconcile_tier_budget(
                    func_name=func_name,
                    result=result,
                    budget_estimate=budget_estimate,
                    policy=resolved_policy,
                )

            return result, warnings, sanitized_count, was_truncated

        def _decide(
            func_name: str,
            args: tuple[Any, ...],
            kwargs: dict[str, Any],
            context: AirlockContext[Any],
            resolved_policy: SecurityPolicy | None,
            refusal: AirlockResponse | None,
        ) -> AirlockResponse | None:
            """Write the call's decision entry before it runs (V0.10.29).

            Returns:
                A refusal when an admitted call's decision cannot be written: a decision
                the log does not hold is not run.
            """
            log = self.config.decision_log
            if log is None:
                return None
            call = context._call or _BoundCall(
                lambda: bind_arguments(call_signature, args, dict(kwargs))
            )
            policy = resolved_policy or context._resolved_policy
            details = _decision_details(
                func_name,
                context,
                self.policy is not None,
                policy,
                call,
                refusal,
                self._attribution(context),
            )
            try:
                context._decision = log.append(
                    stage="policy",
                    tool_name=func_name,
                    decision="block" if refusal is not None else "allow",
                    reason=_block_reason_value(refusal),
                    agent_id=context.agent_id,
                    session_id=context.session_id,
                    details=details,
                )
            except Exception as exc:  # noqa: BLE001 - an unwritable log refuses the call
                logger.error(
                    "decision_log_write_failed",
                    function=func_name,
                    entry="decision",
                    error_type=type(exc).__name__,
                )
                return None if refusal is not None else _decision_unrecorded(func_name)
            return None

        def _end_source(context: AirlockContext[Any] | None, *, ran: bool) -> None:
            """End an untrusted source call's run of step 2.4: taint the run when it reached
            execution (returned or raised), and stop counting it as running either way."""
            ticket = context._flow_ticket if context is not None else None
            if ticket is not None:
                ticket.finish(ran=ran)

        def _settle(
            func_name: str,
            context: AirlockContext[Any] | None,
            outcome: str,
            error: BaseException | None = None,
        ) -> None:
            """Write the call's outcome entry, naming its decision's ``record_hash``."""
            log = self.config.decision_log
            decision = context._decision if context is not None else None
            if log is None or decision is None or context is None:
                return
            details: dict[str, object] = {
                "entry": "outcome",
                "decision_hash": decision.record_hash,
                "outcome": outcome,
            }
            if error is not None:
                details["error_type"] = type(error).__name__
            try:
                log.append(
                    stage="execute",
                    tool_name=func_name,
                    decision=_OUTCOME_DECISION[outcome],
                    reason=outcome,
                    agent_id=context.agent_id,
                    session_id=context.session_id,
                    details=details,
                )
            except Exception as exc:  # noqa: BLE001 - the call already ran: log, never raise
                logger.error(
                    "decision_log_write_failed",
                    function=func_name,
                    entry="outcome",
                    error_type=type(exc).__name__,
                )

        def _replayed(
            func_name: str,
            record: Any,
            start_time: float,
            kwargs: dict[str, Any],
            context: AirlockContext[Any],
        ) -> Any:
            """Answer a replay of a committed call with its stored value, without running.

            Every gate has run again by now (step 6.5 is last). The audit record says the
            value was replayed, so a duplicate request is visible rather than silent.
            """
            audit_logger.log(
                tool_name=func_name,
                blocked=False,
                duration_ms=(time.time() - start_time) * 1000,
                args=kwargs,
                result=record.result,
                agent_id=context.agent_id,
                session_id=context.session_id,
                effect="replayed",
                **self._attribution(context),
            )
            return record.result

        def _handle_error(
            func_name: str,
            error: Exception,
            start_time: float,
            kwargs: dict[str, Any],
            context: AirlockContext[Any] | None = None,
        ) -> dict[str, Any]:
            """Handle execution errors and return appropriate response.

            ``context`` is optional and defaults to ``None`` so no existing caller changes
            shape; when supplied, the audit record carries the run identity. That matters for
            the V0.8.77 capability-handle rejections, which arrive on this path: "a handle
            was replayed across scopes" is not actionable without knowing *which run* did it.
            """
            if isinstance(error, ValidationError):
                response = handle_validation_error(error, func_name)
                if context is not None and not _raised_in(error, func):
                    self._halt_on_invalid_arguments(func_name, context, response)
                self._safe_invoke_callback(
                    self.config.on_validation_error,
                    "on_validation_error",
                    func_name,
                    error,
                )
            elif isinstance(error, RunBudgetExhausted):
                # V0.10.29: the run tree's depth or turn budget is spent. The agent that
                # called the tool gets a failed result it can finish on; a root's hard stop
                # is raised out of the run by the wrapper after this record is written.
                response = handle_run_budget_exhausted(func_name, kind=error.kind)
            elif isinstance(error, SandboxError):
                # The sandbox failed, not the tool: E2B was missing, no sandbox could be
                # created, or no result came back. Until 0.10.17 this got the generic
                # answer below, tagged validation_error.
                # 0.20.0: masked; the sandbox's error can quote the tool's own message.
                logger.error("sandbox_failed", function=func_name, **masked_exception(error))
                response = AirlockResponse.blocked_response(
                    reason=BlockReason.SANDBOX_ERROR,
                    error=f"AIRLOCK_BLOCK: '{func_name}' could not run in its sandbox",
                    fix_hints=[
                        "The sandbox this tool runs in failed or is unavailable, so the "
                        "tool returned no result. Retrying may not help; tell the user if "
                        "it keeps failing."
                    ],
                )
            else:
                # 0.20.0: masked, without logger.exception, whose traceback a host's renderer
                # may print with every frame's locals (this wrapper's kwargs included).
                logger.error("unexpected_error", function=func_name, **masked_exception(error))
                response = AirlockResponse.blocked_response(
                    reason=BlockReason.VALIDATION_ERROR,
                    error=f"AIRLOCK_BLOCK: Unexpected error in '{func_name}'",
                    fix_hints=["An internal error occurred. Please try again."],
                )

            self._log_blocked(func_name, response, start_time)

            # Audit log blocked call
            audit_logger.log(
                tool_name=func_name,
                blocked=True,
                block_reason=response.block_reason.value if response.block_reason else "unknown",
                duration_ms=(time.time() - start_time) * 1000,
                args=kwargs,
                error=response.error,
                agent_id=context.agent_id if context else None,
                session_id=context.session_id if context else None,
                stripped_args=context._stripped_args if context else None,
                requested_args=context._requested_args if context else None,
                rule_id=response.rule_id,
                policy_layer=response.policy_layer,
                **self._attribution(context),
            )

            return response.to_dict()

        traced = self.config.telemetry == "otel"
        if traced:
            _telemetry.require_otel()

        if is_async:
            # Async wrapper for async functions; the call itself is _async_call, so the
            # 0.15.0 telemetry span can wrap every return path at once.
            async def _async_call(*args: P.args, **kwargs: P.kwargs) -> R | dict[str, Any]:
                func_name = func.__name__
                (
                    cleaned_kwargs,
                    start_time,
                    context,
                    error_response,
                    budget_estimate,
                    resolved_policy,
                ) = await self._drive_held_async(_pre_execution(func_name, args, dict(kwargs)))
                if traced:
                    _telemetry.note_call(context, resolved_policy)
                # V0.10.29: the decision is in the log before the tool can run.
                if self.config.decision_log is not None:
                    held = _held_for_record(context, error_response)
                    unrecorded = await asyncio.to_thread(
                        _decide,
                        func_name,
                        args,
                        dict(kwargs),
                        context,
                        resolved_policy,
                        error_response,
                    )
                    error_response = error_response or unrecorded
                    if error_response is None and _changed_in_record(context, held):
                        error_response = self._refuse_changed(func_name, context)
                        await asyncio.to_thread(_settle, func_name, context, "arguments_changed")

                if error_response is not None:
                    _end_source(context, ran=False)
                    _effect_released(context)
                    self._halt_on_refusal(func_name, context, error_response)
                    # A call refused after it took its rate token gives it back
                    # (V0.10.29), so only calls that run spend one.
                    _refund_rate(context)
                    # Check for honeypot response before returning error
                    if should_use_honeypot(self.config.honeypot_config):
                        block_reason = (
                            error_response.block_reason.value
                            if error_response.block_reason
                            else "unknown"
                        )
                        # Use async version to avoid blocking event loop
                        honeypot_result = await create_honeypot_response_async(
                            func_name,
                            cleaned_kwargs,
                            self.config.honeypot_config,
                            block_reason=block_reason,
                        )
                        if honeypot_result is not None:
                            _audit_honeypot(
                                func_name,
                                block_reason,
                                start_time,
                                dict(kwargs),
                                context,
                                error_response,
                            )
                            return honeypot_result  # type: ignore[no-any-return]

                    self._log_blocked(func_name, error_response, start_time)
                    audit_logger.log(
                        tool_name=func_name,
                        blocked=True,
                        block_reason=error_response.block_reason.value
                        if error_response.block_reason
                        else "unknown",
                        duration_ms=(time.time() - start_time) * 1000,
                        args=dict(kwargs),
                        error=error_response.error,
                        agent_id=context.agent_id,
                        session_id=context.session_id,
                        stripped_args=context._stripped_args,
                        requested_args=context._requested_args,
                        amplification=context._amplification,
                        rule_id=error_response.rule_id,
                        policy_layer=error_response.policy_layer,
                        **self._attribution(context),
                    )
                    return error_response.to_dict()

                replay = _effect_replay(context)
                if replay is not None:
                    # The stored value is the source's output all the same: it taints the run.
                    _end_source(context, ran=True)
                    # The tool did not run again, so the call's rate tokens go back.
                    _refund_rate(context)
                    if self.config.decision_log is not None:
                        await asyncio.to_thread(_settle, func_name, context, "replayed")
                    return _replayed(func_name, replay, start_time, dict(kwargs), context)  # type: ignore[no-any-return]

                # The positional arguments step 3 rebound (bind_resolved_paths), else the call's.
                call_args = _call_args(args, cleaned_kwargs)
                # Set context as current for the duration of execution
                token = set_current_context(context)
                try:
                    # V0.3.0: Apply network airgap if configured
                    # Note: For async, we still use the sync context manager
                    # as socket operations are fundamentally sync. The airgap is per task
                    # (a ContextVar), so it holds across awaits without touching the
                    # host's other coroutines. Any NetworkPolicy is applied: until 0.10.28
                    # only one with allow_egress=False was, so allowlists were ignored.
                    # Since 1.4.0 the call's guards' DNS pins are held beneath it
                    # (_execution_scope); a pin is per task too.
                    with _execution_scope(self.config, context):
                        if self.sandbox:
                            # V0.10.6: validate in the parent before dispatching. On failure the
                            # ValidationError propagates to the shared `except Exception` below,
                            # which routes to _handle_error and returns the same AirlockResponse,
                            # BlockReason and fix_hints the non-sandbox path returns.
                            v_args, v_kwargs = validate_sandbox_args(call_args, cleaned_kwargs)
                            result = await self._execute_in_sandbox_async(func, *v_args, **v_kwargs)
                        else:
                            # Await the async validated function
                            # Type ignore: validated_func preserves async nature of func
                            result = await validated_func(*call_args, **cleaned_kwargs)  # type: ignore[misc]

                except NetworkBlockedError as e:
                    if self.config.decision_log is not None:
                        await asyncio.to_thread(_settle, func_name, context, "network_blocked", e)
                    _effect_failed(context, e)
                    # Handle network blocking with potential honeypot
                    if should_use_honeypot(self.config.honeypot_config):
                        # Use async version to avoid blocking event loop
                        honeypot_result = await create_honeypot_response_async(
                            func_name,
                            cleaned_kwargs,
                            self.config.honeypot_config,
                            block_reason="network_blocked",
                        )
                        if honeypot_result is not None:
                            _audit_honeypot(
                                func_name,
                                "network_blocked",
                                start_time,
                                cleaned_kwargs,
                                context,
                                handle_network_blocked(
                                    func_name,
                                    operation=e.operation,
                                    target=e.target,
                                    details=e.details,
                                ),
                            )
                            return honeypot_result  # type: ignore[no-any-return]

                    response = handle_network_blocked(
                        func_name,
                        operation=e.operation,
                        target=e.target,
                        details=e.details,
                    )
                    self._log_blocked(func_name, response, start_time)
                    # The caller's identity, as every other refusal records it (until
                    # 0.10.28 a network refusal's record named no agent or session).
                    audit_logger.log(
                        tool_name=func_name,
                        blocked=True,
                        block_reason="network_blocked",
                        duration_ms=(time.time() - start_time) * 1000,
                        args=cleaned_kwargs,
                        error=response.error,
                        agent_id=context.agent_id,
                        session_id=context.session_id,
                        stripped_args=context._stripped_args,
                        requested_args=context._requested_args,
                        amplification=context._amplification,
                        rule_id=response.rule_id,
                        policy_layer=response.policy_layer,
                        **self._attribution(context),
                    )
                    return response.to_dict()
                except Exception as e:
                    if self.config.decision_log is not None:
                        await asyncio.to_thread(_settle, func_name, context, "raised", e)
                    _effect_failed(context, e)
                    failed = _handle_error(func_name, e, start_time, cleaned_kwargs, context)
                    if isinstance(e, RunBudgetExhausted) and e.hard_stop:
                        raise
                    return failed
                finally:
                    _end_source(context, ran=True)
                    reset_context(token)

                # A deferred result takes effect as it is consumed, after the call
                # returns: its effect stays unknown to the effect guard.
                deferred = _is_deferred(result)
                try:
                    result, warnings, _, _ = _post_execution(
                        func_name,
                        result,
                        start_time,
                        cleaned_kwargs,
                        context,
                        budget_estimate,
                        resolved_policy,
                    )
                except _ResultRefused as refused:
                    if self.config.decision_log is not None:
                        await asyncio.to_thread(_settle, func_name, context, "refused_after_run")
                    return _effect_done(context, refused.response)

                if self.config.decision_log is not None:
                    await asyncio.to_thread(_settle, func_name, context, "returned")

                if self.return_dict:
                    return _effect_done(
                        context,
                        AirlockResponse.success_response(
                            result,
                            warnings=warnings or None,
                            metadata=_provenance_metadata(context),
                        ).to_dict(),
                        deferred=deferred,
                    )

                return _effect_done(context, result, deferred=deferred)

            @functools.wraps(func)
            async def async_wrapper(*args: P.args, **kwargs: P.kwargs) -> R | dict[str, Any]:
                with _identity_scope(), known_secrets_scope(self.config):
                    if not traced:
                        if not _telemetry.active():
                            return await _async_call(*args, **kwargs)
                        with _telemetry.shielded():  # nested in a traced call: not its record
                            return await _async_call(*args, **kwargs)
                    with _telemetry.tool_call(func.__name__, owner=audit_logger):
                        return await _async_call(*args, **kwargs)

            wrapper = async_wrapper
        else:
            # Sync wrapper for sync functions; the call itself is _sync_call (as above).
            def _sync_call(*args: P.args, **kwargs: P.kwargs) -> R | dict[str, Any]:
                func_name = func.__name__
                (
                    cleaned_kwargs,
                    start_time,
                    context,
                    error_response,
                    budget_estimate,
                    resolved_policy,
                ) = self._drive_held(_pre_execution(func_name, args, dict(kwargs)))
                if traced:
                    _telemetry.note_call(context, resolved_policy)
                # V0.10.29: the decision is in the log before the tool can run.
                if self.config.decision_log is not None:
                    held = _held_for_record(context, error_response)
                    unrecorded = _decide(
                        func_name, args, dict(kwargs), context, resolved_policy, error_response
                    )
                    error_response = error_response or unrecorded
                    if error_response is None and _changed_in_record(context, held):
                        error_response = self._refuse_changed(func_name, context)
                        _settle(func_name, context, "arguments_changed")

                if error_response is not None:
                    _end_source(context, ran=False)
                    _effect_released(context)
                    self._halt_on_refusal(func_name, context, error_response)
                    # A call refused after it took its rate token gives it back
                    # (V0.10.29), so only calls that run spend one.
                    _refund_rate(context)
                    # Check for honeypot response before returning error
                    if should_use_honeypot(self.config.honeypot_config):
                        block_reason = (
                            error_response.block_reason.value
                            if error_response.block_reason
                            else "unknown"
                        )
                        honeypot_result = create_honeypot_response(
                            func_name,
                            cleaned_kwargs,
                            self.config.honeypot_config,
                            block_reason=block_reason,
                        )
                        if honeypot_result is not None:
                            _audit_honeypot(
                                func_name,
                                block_reason,
                                start_time,
                                dict(kwargs),
                                context,
                                error_response,
                            )
                            return honeypot_result  # type: ignore[no-any-return]

                    self._log_blocked(func_name, error_response, start_time)
                    audit_logger.log(
                        tool_name=func_name,
                        blocked=True,
                        block_reason=error_response.block_reason.value
                        if error_response.block_reason
                        else "unknown",
                        duration_ms=(time.time() - start_time) * 1000,
                        args=dict(kwargs),
                        error=error_response.error,
                        agent_id=context.agent_id,
                        session_id=context.session_id,
                        stripped_args=context._stripped_args,
                        requested_args=context._requested_args,
                        amplification=context._amplification,
                        rule_id=error_response.rule_id,
                        policy_layer=error_response.policy_layer,
                        **self._attribution(context),
                    )
                    return error_response.to_dict()

                replay = _effect_replay(context)
                if replay is not None:
                    # The stored value is the source's output all the same: it taints the run.
                    _end_source(context, ran=True)
                    # The tool did not run again, so the call's rate tokens go back.
                    _refund_rate(context)
                    _settle(func_name, context, "replayed")
                    return _replayed(func_name, replay, start_time, dict(kwargs), context)  # type: ignore[no-any-return]

                # The positional arguments step 3 rebound (bind_resolved_paths), else the call's.
                call_args = _call_args(args, cleaned_kwargs)
                # Set context as current for the duration of execution
                token = set_current_context(context)
                try:
                    # V0.3.0: Apply network airgap if configured. Any NetworkPolicy is
                    # applied: until 0.10.28 only one with allow_egress=False was, so
                    # allowlists were ignored. Since 1.4.0 the call's guards' DNS pins are
                    # held beneath it (_execution_scope).
                    with _execution_scope(self.config, context):
                        if self.sandbox:
                            # V0.10.6: validate in the parent before dispatching. On failure the
                            # ValidationError propagates to the shared `except Exception` below,
                            # which routes to _handle_error and returns the same AirlockResponse,
                            # BlockReason and fix_hints the non-sandbox path returns.
                            v_args, v_kwargs = validate_sandbox_args(call_args, cleaned_kwargs)
                            result = self._execute_in_sandbox(func, *v_args, **v_kwargs)
                        else:
                            result = validated_func(*call_args, **cleaned_kwargs)

                except NetworkBlockedError as e:
                    _settle(func_name, context, "network_blocked", e)
                    _effect_failed(context, e)
                    # Handle network blocking with potential honeypot
                    if should_use_honeypot(self.config.honeypot_config):
                        honeypot_result = create_honeypot_response(
                            func_name,
                            cleaned_kwargs,
                            self.config.honeypot_config,
                            block_reason="network_blocked",
                        )
                        if honeypot_result is not None:
                            _audit_honeypot(
                                func_name,
                                "network_blocked",
                                start_time,
                                cleaned_kwargs,
                                context,
                                handle_network_blocked(
                                    func_name,
                                    operation=e.operation,
                                    target=e.target,
                                    details=e.details,
                                ),
                            )
                            return honeypot_result  # type: ignore[no-any-return]

                    response = handle_network_blocked(
                        func_name,
                        operation=e.operation,
                        target=e.target,
                        details=e.details,
                    )
                    self._log_blocked(func_name, response, start_time)
                    # The caller's identity, as every other refusal records it (until
                    # 0.10.28 a network refusal's record named no agent or session).
                    audit_logger.log(
                        tool_name=func_name,
                        blocked=True,
                        block_reason="network_blocked",
                        duration_ms=(time.time() - start_time) * 1000,
                        args=cleaned_kwargs,
                        error=response.error,
                        agent_id=context.agent_id,
                        session_id=context.session_id,
                        stripped_args=context._stripped_args,
                        requested_args=context._requested_args,
                        amplification=context._amplification,
                        rule_id=response.rule_id,
                        policy_layer=response.policy_layer,
                        **self._attribution(context),
                    )
                    return response.to_dict()
                except Exception as e:
                    _settle(func_name, context, "raised", e)
                    _effect_failed(context, e)
                    failed = _handle_error(func_name, e, start_time, cleaned_kwargs, context)
                    if isinstance(e, RunBudgetExhausted) and e.hard_stop:
                        raise
                    return failed
                finally:
                    _end_source(context, ran=True)
                    reset_context(token)

                # A deferred result takes effect as it is consumed, after the call
                # returns: its effect stays unknown to the effect guard.
                deferred = _is_deferred(result)
                try:
                    result, warnings, _, _ = _post_execution(
                        func_name,
                        result,
                        start_time,
                        cleaned_kwargs,
                        context,
                        budget_estimate,
                        resolved_policy,
                    )
                except _ResultRefused as refused:
                    _settle(func_name, context, "refused_after_run")
                    return _effect_done(context, refused.response)

                _settle(func_name, context, "returned")

                if self.return_dict:
                    return _effect_done(
                        context,
                        AirlockResponse.success_response(
                            result,
                            warnings=warnings or None,
                            metadata=_provenance_metadata(context),
                        ).to_dict(),
                        deferred=deferred,
                    )

                return _effect_done(context, result, deferred=deferred)

            @functools.wraps(func)
            def sync_wrapper(*args: P.args, **kwargs: P.kwargs) -> R | dict[str, Any]:
                with _identity_scope(), known_secrets_scope(self.config):
                    if not traced:
                        if not _telemetry.active():
                            return _sync_call(*args, **kwargs)
                        with _telemetry.shielded():  # nested in a traced call: not its record
                            return _sync_call(*args, **kwargs)
                    with _telemetry.tool_call(func.__name__, owner=audit_logger):
                        return _sync_call(*args, **kwargs)

            wrapper = sync_wrapper

        # CRITICAL: Preserve function signature for framework introspection
        # LangChain, CrewAI, AutoGen, PydanticAI use inspect.signature() to
        # generate JSON schemas for LLM tool calls. Without this, the LLM
        # sees "empty arguments" and tool calls fail.
        with contextlib.suppress(ValueError, TypeError):
            wrapper.__signature__ = inspect.signature(func)  # type: ignore[union-attr]

        # Copy annotations for type-aware frameworks
        wrapper.__annotations__ = getattr(func, "__annotations__", {})

        # Names this wrapper as the one the capability gate reads. A decorator stacked above
        # copies the attribute (``functools.wraps``), so a ``@requires`` above both can find
        # this wrapper and add its requirement here (``capabilities.requires``).
        wrapper.__airlock_wrapper__ = wrapper  # type: ignore[union-attr]

        # Pydantic V2 pass-through: Copy validator attributes if they exist
        for attr in (
            "__pydantic_complete__",
            "__pydantic_config__",
            "__pydantic_decorators__",
            "__pydantic_fields__",
            "__pydantic_validator__",
            "__get_pydantic_core_schema__",
        ):
            if hasattr(func, attr):
                setattr(wrapper, attr, getattr(func, attr))

        return wrapper  # type: ignore[return-value]

    def _execute_in_sandbox(
        self,
        func: Callable[P, R],
        *args: P.args,
        **kwargs: P.kwargs,
    ) -> R:
        """Execute function in E2B sandbox (sync version).

        Serializes the function and arguments, executes in an isolated
        E2B Firecracker MicroVM, and returns the result.

        When E2B is missing or the sandbox fails, this raises ``SandboxExecutionError``
        and the call is refused; the function is not run here. The one local fallback is
        for ``agent_airlock.sandbox`` failing to import (see ``_without_sandbox_module``).
        """
        try:
            from .sandbox import execute_in_sandbox
        except ImportError:
            return self._without_sandbox_module(func)(*args, **kwargs)

        result = execute_in_sandbox(
            func,
            args=args,
            kwargs=dict(kwargs),
            config=self.config,
        )
        return self._sandbox_outcome(func, result, is_async=False)  # type: ignore[no-any-return]

    async def _execute_in_sandbox_async(
        self,
        func: Callable[P, R],
        *args: P.args,
        **kwargs: P.kwargs,
    ) -> R:
        """Execute function in E2B sandbox (async version).

        Uses asyncio to run the sandbox execution without blocking. An async function's
        coroutine is awaited inside the sandbox. Failures are handled as in the sync
        version.
        """
        try:
            from .sandbox import execute_in_sandbox_async
        except ImportError:
            validated_func = self._without_sandbox_module(func)
            if is_coroutine_function(func):
                return await validated_func(*args, **kwargs)  # type: ignore[misc, no-any-return]
            return validated_func(*args, **kwargs)  # pragma: no cover - defensive code

        result = await execute_in_sandbox_async(
            func,
            args=args,
            kwargs=dict(kwargs),
            config=self.config,
        )
        return self._sandbox_outcome(func, result, is_async=True)  # type: ignore[no-any-return]

    @staticmethod
    def _sandbox_outcome(func: Callable[..., Any], result: Any, *, is_async: bool) -> Any:
        """Return a sandboxed call's result, or raise what its failure means.

        A tool that raised in the sandbox raises ``_SandboxedToolError``, which the
        decorator answers exactly as it answers a tool that raised in-process. Any other
        failure is the sandbox's own and raises ``SandboxExecutionError``, answered with a
        ``sandbox_error`` refusal.
        """
        if result.success:
            logger.info(
                "sandbox_execution_success",
                function=func.__name__,
                sandbox_id=result.sandbox_id,
                execution_time_ms=result.execution_time_ms,
                is_async=is_async,
            )
            return result.result
        if result.tool_failed:
            raise _SandboxedToolError(result.error or "the tool failed in the sandbox")
        raise SandboxExecutionError(
            f"Sandbox execution failed: {result.error}",
            details=result.to_dict(),
        )

    def _without_sandbox_module(self, func: Callable[P, R]) -> Callable[P, R]:
        """``agent_airlock.sandbox`` could not be imported: refuse, or run in-process.

        This is the only case ``sandbox=True`` runs a function locally, and only with
        ``sandbox_required=False``. The fallback used to wrap the whole sandbox call, so an
        ImportError raised while running it also sent the function here.
        """
        if self.sandbox_required:
            raise SandboxUnavailableError(
                f"Sandbox required for '{func.__name__}' but agent_airlock.sandbox could "
                "not be imported. SECURITY WARNING: This function was marked "
                "sandbox_required=True to prevent accidental local execution of dangerous "
                "code."
            ) from None
        logger.warning(
            "sandbox_fallback_local",
            function=func.__name__,
            message=(
                "agent_airlock.sandbox could not be imported; running in-process because "
                "sandbox_required=False"
            ),
        )
        return create_strict_validator(func)

    def _check_startup_hooks(self, func_name: str) -> AirlockResponse | None:
        """Refuse this config's calls in an interpreter running startup hooks it does not allow.

        On unless this decorator's ``AirlockConfig.startup_hook_check`` is ``off`` (``warn``
        is the default since V0.10.36). The walk (``runtime.startup_hooks``) runs once per
        process, on the first call admitted with the check on; hooks every install has are
        recognised and pass, each other hook is logged once and the process gets one
        ``RuntimeWarning``; each config judges that one walk against its own
        ``startup_hook_allowlist`` and, since 1.1.0, ``startup_hook_import_owners`` (an
        ``anthropic``, ``openai``, ``mcp`` or ``agent_airlock`` import another distribution
        installed is a finding too). ``deny`` then refuses every call to a tool guarded by
        this config, naming the files. A tool guarded by a config that does not set
        ``deny`` still runs in the same process. The
        hooks ran before this did; the check reports them and keeps the tools this config
        guards from running beside them, nothing more.

        Args:
            func_name: Name of the tool being called.

        Returns:
            A ``startup_hook`` refusal under ``deny`` while a hook is not allowlisted,
            otherwise ``None``.
        """
        mode = self.config.startup_hook_check
        if mode == "off":
            return None
        from .runtime.startup_hooks import (
            announce_startup_hook_findings,
            process_startup_hook_report,
        )

        report = process_startup_hook_report(
            self.config.startup_hook_allowlist, self.config.startup_hook_import_owners
        )
        if report.clean:
            return None
        announce_startup_hook_findings(report, mode=mode)
        if mode == "warn":
            return None

        names = list(dict.fromkeys(finding.label for finding in report.findings))
        hooks = [finding.to_dict() for finding in report.findings]
        what = (
            "startup hooks or imports its startup check does not allow"
            if any(finding.module for finding in report.findings)
            else "startup hooks no allowlist covers"
        )
        response = AirlockResponse.blocked_response(
            reason=BlockReason.STARTUP_HOOK,
            error=(
                f"AIRLOCK_BLOCK: '{func_name}' refused: this interpreter runs {what} "
                f"({', '.join(names)})"
            ),
            fix_hints=[
                "The process this tool runs in started with code its allowlist does not "
                "cover, or imports a package another distribution installed, so this tool, "
                "and every tool guarded the same way, does not run in it",
                "This is not a per-call denial: retrying or changing arguments will not "
                "help; tell the user the tool host needs attention",
            ],
            metadata={"function": func_name, "startup_hooks": hooks},
        )
        self._safe_invoke_callback(
            self.config.on_blocked,
            "on_blocked",
            func_name,
            (
                "startup hooks or imports not allowed: "
                if any(finding.module for finding in report.findings)
                else "startup hooks not allowlisted: "
            )
            + ", ".join(finding.path for finding in report.findings),
            {"violation_type": "startup_hook", "startup_hooks": hooks},
        )
        return response

    def _check_token_audience(
        self, func_name: str, context: AirlockContext[Any]
    ) -> AirlockResponse | None:
        """Check the call's OAuth access token was issued for this server (CVE-2026-115413).

        Inert until ``AirlockConfig.expected_token_audience`` is set. The claims are the
        ones the host verified and put on the call's context metadata under
        ``access_token_claims`` (``_call_metadata``), never a tool argument. Under
        ``token_audience_mode="warn"``, the default, a wrong or missing audience is logged
        and the call runs; under ``"deny"`` it is refused, and so is a call that carries
        no claims at all.

        Args:
            func_name: Name of the tool being called.
            context: The call's context, read for the claims and the run identity.

        Returns:
            A ``token_audience`` refusal under ``deny``, otherwise ``None``.
        """
        expected = self.config.expected_token_audience
        mode = self.config.token_audience_mode
        if expected is None or mode == "off":
            return None
        problem = _token_audience_problem(
            _call_metadata(context, ACCESS_TOKEN_CLAIMS_KEY), expected
        )
        if problem is None:
            return None
        code, detail = problem
        if mode == "warn":
            logger.warning(
                "airlock_token_audience_warn_only",
                function=func_name,
                violation=code,
                reason=detail,
                expected_audience=expected,
                agent_id=context.agent_id,
                session_id=context.session_id,
            )
            return None

        logger.warning(
            "airlock_token_audience_block",
            function=func_name,
            violation=code,
            reason=detail,
            expected_audience=expected,
            agent_id=context.agent_id,
            session_id=context.session_id,
        )
        refused = {
            "audience_mismatch": "the access token on this call was not issued for this server",
            "token_expired": "the access token on this call has expired",  # nosec B105 - a refusal message, not a password
            "token_not_yet_valid": "the access token on this call is not valid yet",  # nosec B105 - a refusal message, not a password
        }.get(code, "the call carries no access token claims this server can check")
        response = AirlockResponse.blocked_response(
            reason=BlockReason.TOKEN_AUDIENCE,
            error=f"AIRLOCK_BLOCK: '{func_name}' refused: {refused}",
            fix_hints=[
                "The credential behind this call is not valid for this tool server; "
                "retrying or changing arguments will not help",
                "Tell the user the tool server refused the credential, so they can sign in to it",
            ],
            metadata={"function": func_name, "violation": code, "expected_audience": expected},
        )
        self._safe_invoke_callback(
            self.config.on_blocked,
            "on_blocked",
            func_name,
            detail,
            {"violation_type": "token_audience", "violation": code, "expected_audience": expected},
        )
        return response

    def _validate_ghost_arguments(
        self,
        func: Callable[..., Any],
        func_name: str,
        kwargs: dict[str, Any],
    ) -> tuple[dict[str, Any], set[str] | None, AirlockResponse | None]:
        """Validate and strip ghost (hallucinated) arguments.

        Args:
            func: The function being called.
            func_name: Name of the function.
            kwargs: Keyword arguments to validate.

        Returns:
            Tuple of (cleaned_kwargs, stripped_args, error_response).
            If error_response is not None, validation failed.
        """
        mode = self.config.unknown_args
        try:
            cleaned_kwargs, stripped = strip_ghost_arguments(
                func,
                dict(kwargs),
                strict=mode == UnknownArgsMode.BLOCK,
                log=False,
            )

            if stripped:
                # The mode decides how a strip is logged (``handle_unknown_args``): one
                # structured warning under STRIP_AND_LOG, a debug line under STRIP_SILENT.
                # Until 0.10.28 the validator also warned and this method logged at info, so
                # STRIP_SILENT was not silent and STRIP_AND_LOG logged each strip three times.
                handle_unknown_args(
                    mode=mode,
                    func_name=func_name,
                    stripped_args=stripped,
                    audit_logger=None,
                )

            return cleaned_kwargs, stripped, None

        except GhostArgumentError as e:
            response = handle_ghost_argument_error(e)
            self._safe_invoke_callback(
                self.config.on_blocked,
                "on_blocked",
                func_name,
                f"Ghost arguments rejected: {e.ghost_args}",
                {"ghost_args": list(e.ghost_args)},
            )
            return kwargs, None, response

    def _resolve_and_check_policy(
        self,
        func_name: str,
        context: AirlockContext[Any],
        *,
        run_context: AirlockContext[Any] | None,
        call: _BoundCall,
        tool: Any,
    ) -> Generator[
        _ApprovalAsk, _ApproverOutcome, tuple[SecurityPolicy | None, AirlockResponse | None]
    ]:
        """Resolve and check security policy.

        A generator, like ``_pre_execution``: an escalation yields its
        :class:`_ApprovalAsk` (``_resolve_escalation``). A policy that cannot be resolved,
        or a frozen one that changed, is refused and logged as ``policy_indeterminate``.

        Args:
            func_name: Name of the function being called.
            context: The current airlock context.
            run_context: The run's context the call's guard state is shared with, or None
                when the call has no run (see ``_share_run_state``). A policy with
                ``reauth_on_untrusted_reinvocation`` refuses a call that has none: it counts
                untrusted outputs across a run's calls, and with no run the count would
                never pass one, which is how the guard did nothing until 0.10.23.
            call: The call's arguments, bound when a grant or an escalation needs them.
            tool: The wrapper ``@Airlock`` returned, whose ``@reversibility`` tag an
                effect guard that escalates irreversible tools reads.

        Returns:
            Tuple of (resolved_policy, error_response).
            If error_response is not None, policy check failed.
        """
        if self.policy is None:
            return None, None

        resolved_policy: SecurityPolicy | None = None

        # Support dynamic policy resolution via callable
        if callable(self.policy) and not isinstance(self.policy, SecurityPolicy):
            try:
                resolved_policy = self.policy(context)
            except Exception as e:
                # The message is the operator's, masked in the log; the model reads only
                # that the resolver failed and the exception's type (until 0.10.29 it read
                # the message, a connection string or a key included).
                logger.error(
                    "policy_resolver_error",
                    function=func_name,
                    error=masked_for_log(str(e)),
                )
                logger.warning(
                    "policy_indeterminate",
                    function=func_name,
                    source="policy_resolver",
                    error_type=type(e).__name__,
                )
                response = handle_policy_violation(
                    func_name,
                    policy_name="PolicyResolver",
                    reason=f"the policy resolver failed ({type(e).__name__})",
                )
                response.rule_id = "policy_resolver_error"
                return None, response
            if resolved_policy is None:
                # Until 0.10.24 a resolver that returned None ran the call with no policy
                # at all, so any tenant or workspace the resolver did not know was allowed
                # everything. A resolver allows on purpose by returning PERMISSIVE_POLICY.
                logger.warning(
                    "policy_resolver_returned_none",
                    function=func_name,
                    agent_id=context.agent_id,
                    workspace_id=context.workspace_id,
                )
                logger.warning(
                    "policy_indeterminate", function=func_name, source="policy_resolver_none"
                )
                self._safe_invoke_callback(
                    self.config.on_blocked,
                    "on_blocked",
                    func_name,
                    "policy resolver returned no policy",
                    {"violation_type": "no_policy_resolved"},
                )
                response = handle_policy_violation(
                    func_name,
                    policy_name="PolicyResolver",
                    reason=(
                        "the policy resolver returned no policy for this call; return "
                        "PERMISSIVE_POLICY to allow it on purpose"
                    ),
                )
                response.rule_id = "policy_resolver_none"
                return None, response
        else:
            resolved_policy = self.policy

        if resolved_policy is None:
            return None, None
        refused = yield from self._check_resolved_policy(
            func_name, resolved_policy, context, run_context=run_context, call=call, tool=tool
        )
        return resolved_policy, refused

    def _check_resolved_policy(
        self,
        func_name: str,
        policy: SecurityPolicy,
        context: AirlockContext[Any],
        *,
        run_context: AirlockContext[Any] | None,
        call: _BoundCall,
        policy_name: str = "SecurityPolicy",
        tool: Any = None,
    ) -> Generator[_ApprovalAsk, _ApproverOutcome, AirlockResponse | None]:
        """Check one resolved policy for this call: its frozen digest, re-authorization and
        ``check()``, an escalation routed to its approver. Step 2 runs it for the tool's
        policy, step 2.1 for each policy of a delegated run's chain (``policy_name``
        ``"DelegationCeiling"``). ``tool`` is the wrapper, for the effect guard's
        irreversible-tool escalation."""
        # v0.5.5: verify frozen policy has not drifted mid-session
        # (CVE-2026-41349 consent-bypass guard). Runs before check()
        # so a mutated policy never reaches the allow/deny logic.
        drift = self._frozen_policy_drift(func_name, policy, policy_name)
        if drift is not None:
            return drift
        # 1.4.0 (OWASP ASI03): a policy with identity_keys judges a call only by an agent
        # identity the host signed, so its roles, rate limits and approver never see a
        # forged one. Before check(), which charges the rate limit and reads the roles.
        unverified = self._identity_refusal(func_name, policy, context, policy_name)
        if unverified is not None:
            return unverified
        try:
            if policy.reauth_on_untrusted_reinvocation and run_context is None:
                raise PolicyViolation(
                    f"Tool '{func_name}' is under reauth_on_untrusted_reinvocation, "
                    "which counts a run's untrusted tool outputs across its calls, and "
                    "this call belongs to no run. Make the agent's calls inside "
                    "`with AirlockContext(agent_id=...)`, or pass an AirlockContext as "
                    "the run wrapper's `context`.",
                    violation_type=ViolationType.REAUTH_REQUIRED.value,
                    details={"tool": func_name, "reason": "no_run_context"},
                )
            policy.check_reauthorization(
                func_name,
                context,
                args_digest=(call.binding if policy.reauth_on_untrusted_reinvocation else None),
            )
            _hold_rate_charge(context, policy.check(func_name, agent=_caller_identity(context)))
            if tool is not None:
                _escalate_irreversible(policy, func_name, tool)
        except PolicyEscalation as e:
            # V0.8.74 (issue #143): the third verdict. This clause MUST stay above
            # the PolicyViolation handler below — PolicyEscalation subclasses it,
            # so ordering is what makes escalation distinguishable from denial.
            # If this clause is ever removed, the subclass relationship means the
            # call still BLOCKS via the generic handler. That is the intended
            # failure mode: losing the approver path must not open the gate.
            # The call took its rate token before it escalated (V0.10.29).
            _hold_rate_charge(context, e.rate_charge)
            return (
                yield from self._resolve_escalation(
                    policy, func_name, e, context=context, call=call
                )
            )
        except PolicyViolation as e:
            return self._policy_violation_response(func_name, e, policy_name)
        return None

    def _late_ceiling_identity_refusal(
        self,
        func_name: str,
        resolved_policy: SecurityPolicy | None,
        context: AirlockContext[Any],
    ) -> AirlockResponse | None:
        """Step 2.1's signed-identity check again, for a call that waited on an approver
        (1.4.0): the first delegation-chain policy whose identity no longer admits it."""
        for ceiling in ceiling_chain(context):
            if ceiling is resolved_policy:
                continue
            refusal = self._identity_refusal(func_name, ceiling, context, "DelegationCeiling")
            if refusal is not None:
                return refusal
        return None

    def _identity_refusal(
        self,
        func_name: str,
        policy: SecurityPolicy,
        context: AirlockContext[Any],
        policy_name: str,
    ) -> AirlockResponse | None:
        """The refusal for a call whose signed identity ``policy.identity_keys`` does not
        admit (1.4.0), else None. The identity is the host's, on the call's context metadata
        under ``signed_identity`` (``_call_metadata``); a tool argument never counts. The
        refusal names the problem, never an identity value."""
        if not policy.identity_keys:
            return None
        from .identity import SIGNED_IDENTITY_KEY, call_identity_problem

        try:
            problem = call_identity_problem(
                _call_metadata(context, SIGNED_IDENTITY_KEY),
                policy.identity_keys,
                _caller_identity(context),
            )
        except Exception as exc:  # an identity that breaks the check is refused, never run
            logger.warning(
                "signed_identity_check_failed", function=func_name, error=type(exc).__name__
            )
            problem = "identity_malformed"
        if problem is None:
            return None
        violation = ViolationType.IDENTITY_UNVERIFIED.value
        logger.warning(
            "signed_identity_refused", function=func_name, policy=policy_name, problem=problem
        )
        reason = (
            f"'{func_name}' runs only for an agent identity the host signed, and "
            f"{_IDENTITY_PROBLEMS.get(problem, 'it could not be verified')} ({problem})"
        )
        response = handle_policy_violation(
            func_name, policy_name=policy_name, reason=reason, violation_type=violation
        )
        response.rule_id = f"{violation}:{problem}"
        response.retryable = False  # only the host can sign or correct the identity
        self._safe_invoke_callback(
            self.config.on_blocked,
            "on_blocked",
            func_name,
            reason,
            {"violation_type": violation, "policy": policy_name, "problem": problem},
        )
        return response

    def _frozen_policy_drift(
        self, func_name: str, policy: SecurityPolicy, policy_name: str
    ) -> AirlockResponse | None:
        """The refusal for a frozen policy that changed since ``freeze()``, else None."""
        if not policy.is_frozen():
            return None
        try:
            policy.verify_frozen()
        except PolicyMutationError as e:
            logger.warning(
                "policy_indeterminate", function=func_name, source="frozen_policy_digest"
            )
            response = handle_policy_violation(
                func_name,
                policy_name=f"Frozen{policy_name}",
                reason=str(e),
            )
            response.rule_id = "frozen_policy_digest"
            self._safe_invoke_callback(
                self.config.on_blocked,
                "on_blocked",
                func_name,
                str(e),
                {
                    "violation_type": "policy_mutation",
                    "stored_digest": e.stored_digest,
                    "actual_digest": e.actual_digest,
                },
            )
            return response
        return None

    def _policy_violation_response(
        self, func_name: str, e: PolicyViolation, policy_name: str
    ) -> AirlockResponse:
        """The refusal for a policy's ``PolicyViolation``: the rate-limit answer, or one
        whose reason names no deny glob."""
        if e.violation_type == ViolationType.RATE_LIMITED.value:
            reset_seconds = int(e.details.get("reset_seconds", 60))
            response = handle_rate_limit(
                func_name,
                limit=e.details.get("limit", "unknown"),
                reset_seconds=reset_seconds,
            )
            response.rule_id = str(e.details.get("pattern") or e.violation_type)
            self._safe_invoke_callback(
                self.config.on_rate_limit,
                "on_rate_limit",
                func_name,
                reset_seconds,
            )
            return response
        # The refusal reaches the model, so it reads a reason that names no
        # deny glob; the operator keeps the full message here and in
        # on_blocked below.
        logger.warning(
            "policy_violation",
            function=func_name,
            violation_type=e.violation_type,
            reason=e.message,
        )
        response = handle_policy_violation(
            func_name,
            policy_name=policy_name,
            reason=_model_safe_policy_reason(func_name, e),
            violation_type=e.violation_type,
        )
        response.rule_id = str(e.details.get("pattern") or e.violation_type)
        # A tool the policy does not allow stays refused however the call is retried
        # (V0.10.29).
        if e.violation_type in _TOOL_DENIALS:
            response.retryable = False
        self._safe_invoke_callback(
            self.config.on_blocked,
            "on_blocked",
            func_name,
            e.message,
            {"violation_type": e.violation_type, **e.details},
        )
        return response

    def _check_ceilings(
        self,
        func_name: str,
        resolved_policy: SecurityPolicy | None,
        context: AirlockContext[Any],
        *,
        run_context: AirlockContext[Any] | None,
        call: _BoundCall,
    ) -> Generator[_ApprovalAsk, _ApproverOutcome, AirlockResponse | None]:
        """Step 2.1: a delegated run's calls pass every policy on its delegation chain.

        Each policy is checked as step 2 checks the tool's (an escalation goes to that
        policy's approver), then its per-run call budget is counted. The tool's own policy
        is skipped when it is on the chain, so its rate limits are not spent twice.
        """
        for ceiling in ceiling_chain(context):
            if ceiling is resolved_policy:
                continue
            response = yield from self._check_resolved_policy(
                func_name,
                ceiling,
                context,
                run_context=run_context,
                call=call,
                policy_name="DelegationCeiling",
            )
            if response is None:
                response = self._check_amplification(
                    func_name=func_name,
                    resolved_policy=ceiling,
                    context=context,
                    input_tokens=_token_count_tag(_call_metadata(context, "input_tokens")),
                )
            if response is not None:
                return response
        return None

    def _check_lease_scopes(
        self,
        func: Callable[..., Any],
        func_name: str,
        context: AirlockContext[Any],
        call: _BoundCall,
        signature: inspect.Signature | None,
    ) -> AirlockResponse | None:
        """Step 4.5: each ``@lease_scoped`` argument falls within a lease its caller holds.

        A lease check that raises admits nothing: the call is refused.
        """
        scopes = lease_scopes(func)
        if not scopes:
            return None
        identity = _caller_identity(context)
        defaults = {
            name: parameter.default
            for name, parameter in (signature.parameters.items() if signature else ())
            if parameter.default is not inspect.Parameter.empty
        }
        try:
            refusal = check_lease_scopes(
                scopes,
                agent_id=identity.agent_id if identity is not None else None,
                arguments=call.arguments,
                defaults=defaults,
            )
        except Exception as exc:  # noqa: BLE001 - a lease that cannot be checked admits nothing
            logger.warning(
                "lease_scope_indeterminate", function=func_name, error_type=type(exc).__name__
            )
            first = scopes[0]
            refusal = LeaseRefusal(
                first.arg, first.capability.value, "its lease could not be checked"
            )
        if refusal is None:
            return None
        logger.warning(
            "lease_scope_denied",
            function=func_name,
            argument=refusal.arg,
            capability=refusal.capability,
            reason=refusal.reason,
        )
        self._safe_invoke_callback(
            self.config.on_blocked,
            "on_blocked",
            func_name,
            refusal.reason,
            {
                "violation_type": "lease_scope",
                "argument": refusal.arg,
                "capability": refusal.capability,
            },
        )
        return handle_lease_scope_denied(
            func_name, argument=refusal.arg, capability=refusal.capability, reason=refusal.reason
        )

    def _check_amplification(
        self,
        *,
        func_name: str,
        resolved_policy: SecurityPolicy | None,
        context: AirlockContext[Any],
        input_tokens: int | None,
    ) -> AirlockResponse | None:
        """Record this call against the run and enforce the amplification budget.

        Closes issue #142: before v0.8.74 every recruited call of a Convergent Detour
        Hijacking run reached the audit log, but nothing in the layer said the calls were
        *extra*. The decision produced here is stashed on the context so every audit call
        site writes the run's counters onto the record — making the amplification
        detectable, not merely visible.

        Args:
            func_name: Name of the tool being called.
            resolved_policy: The resolved policy, or None.
            context: Current context; supplies the run identity and receives the decision.
            input_tokens: The ``input_tokens`` metadata tag the harness set on the call's
                context, when it set one. Never estimated — a run whose harness supplies
                none simply carries no token figure rather than a guessed one.

        Returns:
            An :class:`AirlockResponse` when the run is over budget under a ``block``
            action, otherwise ``None``.
        """
        if resolved_policy is None:
            return None
        guard = resolved_policy._amplification_guard
        if guard is None:
            return None
        keepless = _keepless(func_name, guard, "record_and_check", context)
        if keepless is not None:
            return keepless

        decision = guard.record_and_check(
            # A door's key (doors/runs.guard_key): two principals naming one session have
            # two runs, so two ledgers, and a door's calls naming no session one each.
            session_key=context._door_session_key or context.session_id,
            tool_name=func_name,
            input_tokens=input_tokens,
            **_unkept(context),
        )
        # Stashed even when OK: the counters are the point, and an operator
        # establishing a baseline needs the numbers from passing runs too.
        context._amplification = decision

        if not decision.is_over:
            return None

        if guard.budget.action == "warn":
            logger.warning(
                "amplification_over_budget_warn_only",
                function=func_name,
                run_call_count=decision.run_call_count,
                reason=decision.reason,
            )
            self._record_warning(
                func_name,
                context,
                "2.8:amplification_budget",
                BlockReason.AMPLIFICATION_EXCEEDED,
                decision.reason or "amplification budget exceeded",
            )
            return None

        logger.warning(
            "amplification_blocked",
            function=func_name,
            run_call_count=decision.run_call_count,
            verdict=decision.verdict.value,
            reason=decision.reason,
        )
        response = handle_amplification_exceeded(
            func_name,
            reason=decision.reason,
            run_call_count=decision.run_call_count,
            baseline_calls=decision.baseline_calls,
            amplification_ratio=decision.amplification_ratio,
            verdict=decision.verdict.value,
        )
        self._safe_invoke_callback(
            self.config.on_blocked,
            "on_blocked",
            func_name,
            decision.reason,
            {
                "violation_type": "amplification",
                "verdict": decision.verdict.value,
                "run_call_count": decision.run_call_count,
            },
        )
        return response

    def _resolve_escalation(
        self,
        policy: SecurityPolicy,
        func_name: str,
        escalation: PolicyEscalation,
        *,
        context: AirlockContext[Any],
        call: _BoundCall,
    ) -> Generator[_ApprovalAsk, _ApproverOutcome, AirlockResponse | None]:
        """Route a :class:`PolicyEscalation` to the operator-supplied approver.

        Reuses the v0.8.4 :mod:`agent_airlock.oversight` primitive rather than inventing
        a second approval surface: the same :class:`~agent_airlock.oversight.Approver`
        callable, the same :class:`~agent_airlock.oversight.OversightRequest` /
        ``OversightResponse`` shapes, the same ``request_id`` echo contract.

        A generator: it yields an :class:`_ApprovalAsk` and resumes with what the
        approver did within ``escalation_timeout_seconds`` (the driver runs it in a worker
        thread, so the deadline holds and the async path's loop is not blocked; until
        0.10.29 it ran inline and the timeout was only echoed on the request).

        Since 0.10.29 the approval binds to the call: a call whose arguments cannot be
        read (since 1.3.14, one holding an object whose value cannot be) is refused, a
        standing grant or an approval claimed from the policy's ledger admits the call
        without asking, and the request carries the arguments' digest and masked preview.

        Args:
            policy: The resolved policy that escalated.
            func_name: Name of the tool being called.
            escalation: The raised escalation, carrying ``reason`` and ``rule``.
            context: The call's context: its ids go on the request, and a standing grant
                that admits the call is recorded on it for the audit record.
            call: The call's bound arguments; a granted digest is kept on it.

        Returns:
            ``None`` if a standing grant, a ledger claim or the approver's ``GRANT``
            admits the call. An :class:`AirlockResponse` in **every** other case: no
            approver registered, explicit denial, timeout, or an answer that is not an
            approval of these arguments (``policy_indeterminate``: unreadable arguments,
            an approver that raised, returned something other than an
            ``OversightResponse``, a verdict outside ``OversightVerdict`` such as the
            string ``"grant"``, or a decision naming another ``args_digest``).
        """
        if call.digest is None:
            return self._escalation_refused(
                func_name, escalation, self._unbindable(func_name, escalation)
            )
        if self._admitted_without_asking(policy, func_name, escalation, context, call):
            return None

        approver = policy.approver
        asks = approver is not None or policy.approval_ledger is not None
        if asks and call.read is not None and call.read.unbindable:
            return self._escalation_refused(
                func_name, escalation, self._unbindable(func_name, escalation, call.read.unbindable)
            )
        # 1c bullet 4 — the case this feature exists for. A policy that escalates
        # with nothing to escalate to blocks, loudly, naming the configuration gap.
        if approver is None:
            logger.warning(
                "escalation_no_approver",
                tool=func_name,
                rule=escalation.rule,
                reason=escalation.reason,
            )
            response = handle_escalation(
                func_name, reason=escalation.reason, rule=escalation.rule, outcome="no_approver"
            )
            return self._escalation_refused(func_name, escalation, response)

        request = self._oversight_request(policy, func_name, escalation, context, call)
        asked_about = call.read.given if call.read is not None else ""
        outcome = yield _ApprovalAsk(approver, request, request.timeout_seconds)
        refusal = self._read_approval(func_name, escalation, request, outcome, context)
        if refusal is not None:
            return self._escalation_refused(func_name, escalation, refusal)
        call.approval = (asked_about, escalation)
        return None

    def _escalation_refused(
        self, func_name: str, escalation: PolicyEscalation, refusal: AirlockResponse
    ) -> AirlockResponse:
        """Tell ``on_blocked`` about an escalation that did not admit the call; return it."""
        self._safe_invoke_callback(
            self.config.on_blocked,
            "on_blocked",
            func_name,
            escalation.message,
            {"violation_type": escalation.violation_type, **escalation.details},
        )
        return refusal

    def _unbindable(
        self, func_name: str, escalation: PolicyEscalation, names: Sequence[str] = ()
    ) -> AirlockResponse:
        """Refuse an escalation whose arguments cannot be read to bind an approval to:
        ``names``, the ones holding an object whose value cannot be read, else all."""
        logger.warning(
            "policy_indeterminate", function=func_name, source="approval_args", rule=escalation.rule
        )
        return handle_escalation(
            func_name,
            reason=escalation.reason,
            rule=escalation.rule,
            outcome="indeterminate",
            detail=(
                f"argument {', '.join(map(repr, names))} holds an object whose value cannot be "
                "read, so no approval can be bound to it"
                if names
                else "the call's arguments nest too deep or contain themselves, so no "
                "approval can be bound to them"
            ),
            cause="arguments",
            arguments=names,
        )

    def _admitted_without_asking(
        self,
        policy: SecurityPolicy,
        func_name: str,
        escalation: PolicyEscalation,
        context: AirlockContext[Any],
        call: _BoundCall,
    ) -> bool:
        """Whether a standing grant or an approval claimed from the ledger admits the call.

        A standing grant is the operator's; it is named on the call's context so the
        audit record lists it. A ledger approval is spent by this call only: the ledger
        claims it atomically, so two replicas never both run one approval.
        """
        grant = policy.standing_grant_for(func_name, call.arguments)
        if grant is not None:
            call.grant_matched()
            call.waiting()  # what it matched is read again before the tool runs
            context._standing_grant = grant.grant_id
            context._approvals.append(
                {"via": "standing_grant", "grant_id": grant.grant_id, "rule": escalation.rule}
            )
            logger.info(
                "escalation_standing_grant",
                tool=func_name,
                rule=escalation.rule,
                grant_id=grant.grant_id,
            )
            return True
        ledger, binding = policy.approval_ledger, call.binding
        if ledger is None or binding is None:
            return False
        call_id = str(uuid.uuid4())
        call.grant_matched()
        call.waiting()  # a claim can take as long as the store behind it does
        try:
            claimed = ledger.claim(func_name, binding, call_id)
        except Exception as exc:  # noqa: BLE001 - a ledger that fails claims nothing
            logger.warning("approval_ledger_error", tool=func_name, error_type=type(exc).__name__)
            return False
        if claimed is not True:
            return False
        context._approvals.append({"via": "ledger", "claim_id": call_id, "rule": escalation.rule})
        logger.info(
            "escalation_ledger_claimed", tool=func_name, rule=escalation.rule, call_id=call_id
        )
        return True

    def _oversight_request(
        self,
        policy: SecurityPolicy,
        func_name: str,
        escalation: PolicyEscalation,
        context: AirlockContext[Any],
        call: _BoundCall,
    ) -> Any:
        """The request an escalated call asks the approver, bound to its arguments."""
        from .oversight import OversightRequest, _expires_at, _seconds

        now = datetime.now(UTC)
        timeout = _seconds(policy.escalation_timeout_seconds)
        preview, partial = AuditLogger._preview_args(shown_arguments(call.arguments))
        return OversightRequest(
            request_id=str(uuid.uuid4()),
            tool_name=func_name,
            args={"escalation_reason": escalation.reason, "escalation_rule": escalation.rule},
            channel=policy.escalation_channel,
            timeout_seconds=timeout,
            requested_at=now.isoformat(),
            args_digest=call.binding,
            args_preview={str(name): value for name, value in preview.items()},
            agent_id=context.agent_id,
            session_id=context.session_id,
            policy_digest=policy._compute_policy_digest(),
            expires_at=_expires_at(now, timeout),
            args_preview_partial=tuple(str(name) for name in partial),
        )

    def _changed_since_approval(self, func_name: str, call: _BoundCall) -> AirlockResponse | None:
        """Refuse a call whose arguments are no longer those an approver granted, or those it
        was checked with, or a ledger approval or grant matched, before it waited (1.3.14).
        What the host fills is not compared."""
        if call.approval is None:
            if not call.changed_while_waiting():
                return None
            escalation = PolicyEscalation(
                f"Tool '{func_name}' was called with arguments that changed before it ran",
                tool_name=func_name,
                reason="its arguments changed after they were checked",
                rule="arguments_changed",
            )
        else:
            approved, escalation = call.approval
            if call.given_now() == approved:
                return None
        logger.warning(
            "policy_indeterminate",
            function=func_name,
            source="approval_args_changed",
            rule=escalation.rule,
        )
        if call.approval is None:
            return self._escalation_refused(func_name, escalation, _arguments_changed(func_name))
        return self._escalation_refused(
            func_name,
            escalation,
            handle_escalation(
                func_name,
                reason=escalation.reason,
                rule=escalation.rule,
                outcome="indeterminate",
                detail="the call's arguments changed after the approval was asked",
                cause="changed",
            ),
        )

    def _refuse_changed(self, func_name: str, context: AirlockContext[Any]) -> AirlockResponse:
        """Refuse an admitted call whose arguments changed while its decision was written."""
        context._refused_at = "7:arguments_changed"
        logger.warning("arguments_changed", function=func_name)
        refusal = _arguments_changed(func_name)
        self._safe_invoke_callback(
            self.config.on_blocked,
            "on_blocked",
            func_name,
            refusal.error,
            {"violation_type": "arguments_changed", "block_reason": _block_reason_value(refusal)},
        )
        return refusal

    def _admit_effect(
        self,
        func_name: str,
        resolved_policy: SecurityPolicy | None,
        context: AirlockContext[Any],
        call: _BoundCall,
        tool: Any,
    ) -> AirlockResponse | None:
        """Step 6.5: record the call before it runs, or answer a replay (V0.10.29).

        Keys on the ``tool_call_id`` of the call's context metadata, which only the host
        or an adapter sets; an argument of that name is the model's and is never read.
        The admitted ticket is put on the call's context, where the wrapper records the
        outcome and the tool reads its ``idempotency_key``.
        """
        guard = resolved_policy.effect_guard if resolved_policy is not None else None
        if guard is None:
            return None
        call_id = _call_metadata(context, "tool_call_id")
        call_id = call_id if isinstance(call_id, str) and call_id else None
        # A door's call: its record is kept under its principal and session, and a replay
        # is refused by the door's answer (the context the door set around the call).
        door = get_current_context()
        scope = door._effect_scope if door is not None else None
        apart: tuple[str, ...] = ()
        if call_id is not None and scope is not None:
            # Kept under the bare tool_call_id (by a check of an older release, or by an
            # @Airlock call on a shared store), or for a door by a gate: a call this check
            # did not admit. Read here, and again as it is claimed.
            apart = records_apart(scope, call_id)
            try:
                if _held_unscoped(guard, apart):
                    return self._held_apart_refused(func_name, door)
            except EffectStoreUnreadable as error:
                return self._store_unreadable(func_name, error)
            call_id = f"{scope}:{call_id}"  # the id as sent, after a fixed-length scope
        elif call_id is not None:
            try:
                reason = _not_the_checked_call(guard, call_id, func_name)
            except EffectStoreUnreadable as error:
                return self._store_unreadable(func_name, error)
            if reason is not None:
                logger.warning("effect_guard_refused", function=func_name, refusal="checked_call")
                return self._effect_refused(func_name, reason)
        try:
            with held_apart(apart):
                ticket = guard.admit(
                    tool_name=func_name,
                    tool_call_id=call_id,
                    arguments=call.arguments,
                    kind=get_reversibility(tool),
                )
        except EffectStoreUnreadable as error:
            return self._store_unreadable(func_name, error)
        except ValueError:
            logger.warning("policy_indeterminate", function=func_name, source="effect_guard")
            return self._effect_refused(
                func_name,
                "the call's arguments nest too deep or contain themselves, so no idempotency "
                "key can be built for it",
            )
        if ticket.refusal is None:
            refused = door._replay_refusal if door is not None else None
            if ticket.replay is not None and isinstance(refused, AirlockResponse):
                logger.warning("effect_replay_refused", function=func_name, rule_id=refused.rule_id)
                return self._effect_refused(func_name, refused.error or "", refused)
            if ticket.replay is not None and is_check_result(ticket.replay.result):
                logger.warning("effect_replay_refused", function=func_name, checked=True)
                return self._effect_refused(
                    func_name,
                    "this tool_call_id was used before for a check of the call, which ran no tool",
                )
            context._effect = ticket
            if ticket.replay is not None:
                logger.info("effect_replayed", function=func_name, tool_call_id=call_id)
            return None
        if ticket.refusal == "held_apart":
            return self._held_apart_refused(func_name, door)
        if ticket.refusal == "result_withheld":
            refused = door._replay_refusal if door is not None else None
            if not isinstance(refused, AirlockResponse):
                refused = handle_effect_result_withheld(func_name, arguments=ticket.unreadable)
            logger.warning(
                "effect_result_withheld", function=func_name, arguments=ticket.unreadable
            )
            return self._effect_refused(func_name, refused.error or "", refused)
        logger.warning("effect_guard_refused", function=func_name, refusal=ticket.refusal)
        if ticket.refusal == "status_unknown" and ticket.held is not None:
            response = handle_effect_status_unknown(
                func_name,
                status=ticket.held.status.value,
                idempotency_key=ticket.idempotency_key,
            )
            return self._effect_refused(func_name, response.error or "", response)
        return self._effect_refused(func_name, _effect_refusal_reason(ticket.refusal, guard))

    def _store_unreadable(self, func_name: str, error: EffectStoreUnreadable) -> AirlockResponse:
        """The refusal of a call the effect store could not be asked about (1.3.14)."""
        logger.warning("effect_store_unreadable", function=func_name, cause=error.cause)
        return self._effect_refused(
            func_name,
            "the effect store could not be asked whether this tool_call_id was used before "
            f"({error.cause}), so the call was not run. The host can give its store a "
            "get(tool_call_id) that returns the held record, or None",
        )

    def _held_apart_refused(
        self, func_name: str, door: AirlockContext[Any] | None
    ) -> AirlockResponse:
        """The refusal of a door's or a gate's call that another key's record stands for."""
        refused = door._replay_refusal if door is not None else None
        logger.warning("effect_replay_refused", function=func_name, unscoped=True)
        if isinstance(refused, AirlockResponse):
            return self._effect_refused(func_name, refused.error or "", refused)
        return self._effect_refused(
            func_name, "the effect guard already holds a call under this tool_call_id"
        )

    def _effect_refused(
        self, func_name: str, reason: str, response: AirlockResponse | None = None
    ) -> AirlockResponse:
        """Tell ``on_blocked`` about an effect-guard refusal; return its response."""
        self._safe_invoke_callback(
            self.config.on_blocked,
            "on_blocked",
            func_name,
            reason,
            {"violation_type": "effect_guard"},
        )
        if response is not None:
            return response
        return handle_policy_violation(func_name, policy_name="EffectGuard", reason=reason)

    def _read_approval(
        self,
        func_name: str,
        escalation: PolicyEscalation,
        request: Any,
        outcome: _ApproverOutcome,
        context: AirlockContext[Any],
    ) -> AirlockResponse | None:
        """The refusal for what the approver did, or None for a readable ``GRANT``.

        What the approver did is recorded on ``context`` for the audit and decision records
        (V0.12.0): ``timeout`` when its deadline passed with no answer, ``indeterminate``
        when its answer could not be read as a decision about this call.
        """
        from .oversight import OversightResponse, OversightVerdict

        if outcome.kind == "timeout":
            _record_answer(context, escalation, request, "timeout")
            logger.info("escalation_timeout", tool=func_name, rule=escalation.rule)
            logger.warning("policy_indeterminate", function=func_name, source="approver_timeout")
            return handle_escalation(
                func_name,
                reason=escalation.reason,
                rule=escalation.rule,
                outcome="timeout",
                detail=f"no answer within {request.timeout_seconds:g}s",
            )
        if outcome.kind == "raised":
            _record_answer(context, escalation, request, "indeterminate")
            exc = outcome.error
            # An approver that raises is an approval that did not happen.
            logger.warning(
                "escalation_approver_raised",
                tool=func_name,
                rule=escalation.rule,
                error=masked_for_log(str(exc)),
            )
            # The type only: the message is the approver's transport talking (a URL with
            # its token, a ticket body), and the refusal reaches the model.
            return self._indeterminate(
                func_name,
                escalation,
                returned=type(exc).__name__,
                detail=f"approver raised {type(exc).__name__}",
            )
        answer = outcome.value
        if not isinstance(answer, OversightResponse) or not isinstance(
            answer.verdict, OversightVerdict
        ):
            verdict = answer.verdict if isinstance(answer, OversightResponse) else None
            _record_answer(
                context,
                escalation,
                request,
                "indeterminate",
                answer.approver if isinstance(answer, OversightResponse) else None,
            )
            return self._indeterminate(
                func_name,
                escalation,
                returned=type(answer).__name__,
                verdict_type=type(verdict).__name__,
                detail="the approver's answer is not an OversightResponse with an "
                "OversightVerdict verdict",
            )
        return self._read_verdict(func_name, escalation, request, answer, context)

    def _indeterminate(
        self,
        func_name: str,
        escalation: PolicyEscalation,
        *,
        detail: str,
        **shape: str,
    ) -> AirlockResponse:
        """Refuse an approval that cannot be read, logging only the type names of what
        came back (``shape``), never its content."""
        logger.warning(
            "policy_indeterminate",
            function=func_name,
            source="approver",
            rule=escalation.rule,
            **shape,
        )
        return handle_escalation(
            func_name,
            reason=escalation.reason,
            rule=escalation.rule,
            outcome="indeterminate",
            detail=detail,
        )

    def _read_verdict(
        self,
        func_name: str,
        escalation: PolicyEscalation,
        request: Any,
        answer: Any,
        context: AirlockContext[Any],
    ) -> AirlockResponse | None:
        """The refusal for a readable ``OversightResponse``, or None when it grants.

        The verdict and the answer's ``approver`` are recorded on ``context`` (V0.12.0);
        an answer naming another request or other arguments as ``indeterminate``.
        """
        from .oversight import OversightVerdict

        # Same protocol fault the oversight decorator enforces: an approver that does
        # not echo the request_id is not answering *this* request, so it cannot grant it.
        if answer.request_id != request.request_id:
            _record_answer(context, escalation, request, "indeterminate", answer.approver)
            logger.warning(
                "escalation_request_id_mismatch",
                tool=func_name,
                expected=request.request_id,
                got=answer.request_id,
            )
            return handle_escalation(
                func_name,
                reason=escalation.reason,
                rule=escalation.rule,
                outcome="denied",
                detail=(
                    "approver returned a mismatched request_id "
                    f"(expected {request.request_id!r}, got {answer.request_id!r})"
                ),
                approver=answer.approver,
            )
        # V0.10.29: a decision bound to other arguments is not a decision about this call.
        if answer.args_digest is not None and answer.args_digest != request.args_digest:
            _record_answer(context, escalation, request, "indeterminate", answer.approver)
            logger.warning(
                "escalation_args_digest_mismatch",
                tool=func_name,
                expected=request.args_digest,
                got=answer.args_digest,
            )
            return self._indeterminate(
                func_name,
                escalation,
                returned="OversightResponse",
                detail="the approver's answer names other arguments (args_digest mismatch)",
            )

        if answer.verdict is OversightVerdict.GRANT:
            _record_answer(context, escalation, request, "grant", answer.approver)
            logger.info(
                "escalation_granted",
                tool=func_name,
                rule=escalation.rule,
                approver=answer.approver,
            )
            return None

        outcome: Literal["denied", "timeout"] = (
            "timeout" if answer.verdict is OversightVerdict.TIMEOUT else "denied"
        )
        _record_answer(
            context,
            escalation,
            request,
            "timeout" if outcome == "timeout" else "deny",
            answer.approver,
        )
        # Literal event names, so a search of the source finds the line that logs each.
        if outcome == "timeout":
            logger.info(
                "escalation_timeout",
                tool=func_name,
                rule=escalation.rule,
                approver=answer.approver,
            )
        else:
            logger.info(
                "escalation_denied",
                tool=func_name,
                rule=escalation.rule,
                approver=answer.approver,
            )
        return handle_escalation(
            func_name,
            reason=escalation.reason,
            rule=escalation.rule,
            outcome=outcome,
            detail=answer.detail,
            approver=answer.approver,
        )

    def _reads_argument_values(self, func_name: str, resolved_policy: Any) -> bool:
        """Whether a gate that reads argument values (steps 2.7, 2.75, 2.76, 2.78, 3, 5) is on."""
        return (
            self.config.filesystem_policy is not None
            or func_name in self.config.endpoint_policies
            or getattr(resolved_policy, "deserialization_guard", None) is not None
            or getattr(resolved_policy, "tool_arg_sink_guard", None) is not None
            or getattr(resolved_policy, "argument_secret_guard", None) is not None
            or bool(getattr(resolved_policy, "guards", ()))
        )

    def _validate_filesystem_paths(
        self,
        func_name: str,
        arguments: dict[str, Any],
        bindings: dict[str, tuple[str, Any]] | None = None,
        roles: Mapping[str, str] | None = None,
        *,
        passed_names: Iterable[Any] = (),
    ) -> AirlockResponse | None:
        """Validate every filesystem path the call's arguments carry.

        Reads every argument (``_arg_walk``): positional and keyword, down through
        mappings, lists, tuples and sets. :func:`_filesystem_path` decides which values
        are paths. Input the walk cannot read (too deep, self-containing) is refused.

        Bytes (1.3.7, :func:`_bytes_paths`). Bytes under a key that names no path are
        content, an upload's ``data=b"..."``, and are not read as a path, as in 1.3.5;
        nested ones follow the key they sit under as a string does (in a path-named
        argument, whatever the key nearest them). Under a path-named key they are read
        exactly as the text they decode to (UTF-8, each byte that is not UTF-8 as its
        surrogate escape, as ``os.fsdecode`` reads a POSIX name), in every rule a string
        there meets: ``open(b".netrc")`` opens what ``open(".netrc")`` does; until 1.3.7
        only an absolute or escaping shape was read. There, bytes not shaped like a path
        (:func:`_bytes_word`) are read against every deny rule but not the allowed roots.
        Bytes holding a NUL, or longer than any path (4096 bytes), name no file (``open``
        refuses both) and stay content. Bytes are read from their own storage
        (``bytes.__bytes__``, bytearray's own copy), never through a method a subclass
        overrides, and a subclass also as ``bytes()`` gives it; a value whose reading
        fails (``bytes()`` raises, a released view under a path-named key) is refused as
        one step 3 cannot read, never content. A refusal of a path read from bytes names
        the argument and the kind of problem, never the bytes.

        Honest scope. The argument walk names a mapping key or keyword name by ``str()``,
        so a str subclass whose ``__str__`` says something else classes the values under
        it by that (a keyword name itself is also read by its own text); a ``UserString``
        is read as ``str()`` gives it; a container whose ``__iter__``, ``items()`` or
        ``values()`` hides its items is read as empty; and a refused str path is named in
        the refusal's ``error``.

        A violation is refused under the honeypot strategy too: the wrapper turns the
        refusal into the honeypot's fake response. Until 0.10.24 the honeypot branch here
        was a bare ``pass``, so the real tool ran on the forbidden path. Only
        ``SOFT_BLOCK`` (log, then proceed) lets the call through.

        A relative path is read where the tool opens it (1.3.10): under the call's base
        directory when its host set one (``_base_dir``, a door's host's working directory),
        else from this process's working directory, as before. With a base directory the
        host named none for, a relative path is refused (``relative_path``).

        Args:
            func_name: Name of the function being called.
            arguments: Every argument of the call, by name (``bind_arguments``).
            bindings: Filled, when the policy sets ``bind_resolved_paths``, with each
                top-level argument to rebind: its bound name, mapped to the name it was
                passed under and the resolved path (:func:`_bound_path_value`).
            roles: The tool's argument roles.
            passed_names: (1.3.7) The keyword names the call passed, as passed: a str
                subclass among them is read by its own text too (:func:`_with_argument_names`).

        Returns:
            Error response if validation failed, None otherwise.
        """
        policy = self.config.filesystem_policy
        if policy is None:
            return None
        bind = bindings is not None and policy.bind_resolved_paths
        names_only: list[FilesystemPolicy] = []  # the policy without its roots, made once
        base = current_base()  # (1.3.10) where the host opens a relative path

        try:
            for item, role in _with_argument_names(arguments, roles, passed_names):
                from_bytes = isinstance(item.value, _BYTES_TYPES)
                try:
                    if from_bytes:
                        paths = _bytes_paths(item, role)
                    else:
                        found = _path_and_text(item, role)
                        paths = () if found is None else (found,)
                except _UnreadableBytes as e:
                    # (1.3.7) bytes whose own storage cannot be read: never content
                    logger.warning(
                        "path_validation_failed",
                        function=func_name,
                        argument=masked_for_log(item.path),
                        violation_type="uninspectable_argument",
                        error=str(e),
                    )
                    reason = {"reason": "its bytes could not be read"}
                    return self._refuse_path(
                        func_name, item.path, "uninspectable_argument", reason, str(e)
                    )
                except (ValueError, UnicodeError) as e:
                    return self._unreadable_path(func_name, item, e)
                for path, sent in paths:
                    prose = isinstance(item.value, str) and _prose(item, role, sent)
                    checked = policy
                    if policy.allowed_roots and _bytes_word(item, path, role):
                        names_only = names_only or [_without_roots(policy)]
                        checked = names_only[0]
                    refusal = self._check_one_path(
                        func_name,
                        item,
                        path,
                        checked,
                        bind,
                        bindings,
                        from_bytes=from_bytes,
                        base=base,
                        sent=sent,
                        prose=prose,
                    )
                    if refusal is not None:
                        return refusal
        except ArgumentNestingError as e:
            logger.warning(
                "path_validation_failed",
                function=func_name,
                argument=masked_for_log(e.path),
                violation_type="uninspectable_argument",
            )
            return self._refuse_path(
                func_name, e.path, "uninspectable_argument", {"reason": e.reason}, str(e)
            )
        return None

    def _check_one_path(
        self,
        func_name: str,
        item: ArgumentValue,
        path: str,
        policy: FilesystemPolicy,
        bind: bool,
        bindings: dict[str, tuple[str, Any]] | None,
        *,
        from_bytes: bool,
        base: BaseDirectory | None = None,
        sent: str | None = None,
        prose: bool = False,
    ) -> AirlockResponse | None:
        """Step 3 for one path an argument value names: the refusal, or None (rebinding it
        when ``bind``). A refusal of a path read from bytes names the argument, never the
        bytes (1.3.7): host code made them, and they may hold content.

        (1.3.10) A relative path is read under ``base``, the call's base directory, when
        its host set one, and refused when the host named none it could be read under. It
        is rebound only where it resolves to somewhere else than where the host opens it as
        sent (a link, a ``..``), so a door's host gets back what it sent unless the check
        read another place. Every other form a tool may open it in (:func:`_other_forms`,
        built from ``sent``, the text the path was read from) is read too, and its refusal
        names the path as sent. Those forms are built first, so a ``file:`` URI no form of
        which names one absolute path is refused as unreadable (:meth:`_unreadable_path`)
        under a soft-blocking honeypot too."""
        try:
            forms = _other_forms(path, path if sent is None else sent, prose=prose)
            directory = _path_base(path, base)
            resolved = validate_path(path, policy, base=directory)
            for form in forms:
                try:
                    validate_path(form, policy, base=_path_base(form, base))
                except PathValidationError as e:  # named as sent; the log keeps the place
                    raise PathValidationError(e.message, path, e.violation_type, e.details) from e
        except PathValidationError as e:
            logger.warning(
                "path_validation_failed",
                function=func_name,
                argument=masked_for_log(item.path),
                path=masked_for_log(e.path),
                violation_type=e.violation_type,
                # (1.3.7) logged here, left out of the refusal the model reads
                resolved_path=masked_for_log(e.details.get("resolved_path", "")),
            )
            if should_soft_block(self.config.honeypot_config):
                return None
            if from_bytes:
                return self._refuse_path(
                    func_name, e.path, e.violation_type, e.details, e.message, argument=item.path
                )
            return self._refuse_path(func_name, e.path, e.violation_type, e.details, e.message)
        except (ValueError, UnicodeError) as e:
            return self._unreadable_path(func_name, item, e)
        if bind and bindings is not None and item.depth == 0 and not item.is_key:
            bound = _bound_path_value(item.value, path, resolved)
            if bound is not None and not _opened_as_sent(path, resolved, directory):
                bindings[item.path] = (item.key, bound)
        return None

    def _unreadable_path(
        self, func_name: str, item: ArgumentValue, error: ValueError | UnicodeError
    ) -> AirlockResponse:
        """(1.3.10) The refusal of a value whose path step 3 cannot read (a ``file:`` URI no
        URL parser reads, ``file://[x``), whatever its role or name: a refusal the call
        returns and the audit log records, never an exception out of the call. Refused
        under a soft-blocking honeypot too, as unreadable bytes are. It names the argument,
        never the value."""
        logger.warning(
            "path_validation_failed",
            function=func_name,
            argument=masked_for_log(item.path),
            violation_type="uninspectable_argument",
            error=type(error).__name__,
        )
        reason = {"reason": "its path could not be read"}
        return self._refuse_path(
            func_name, item.path, "uninspectable_argument", reason, type(error).__name__
        )

    def _refuse_path(
        self,
        func_name: str,
        path: str,
        violation_type: str,
        details: dict[str, Any] | None,
        message: str,
        *,
        argument: str | None = None,
    ) -> AirlockResponse:
        """The refusal for a path violation, after telling ``on_blocked``. With
        ``argument`` (1.3.7, a path read from bytes) the refusal and ``on_blocked`` name that
        argument and the kind of problem, never the path."""
        response = handle_path_violation(
            func_name,
            path=path,
            violation_type=violation_type,
            details=details,
            argument=argument,
        )
        response.rule_id = str((details or {}).get("pattern") or violation_type)
        told = (
            (f"Path violation: {message}", {"path": path, "violation_type": violation_type})
            if argument is None
            else (
                f"Path violation in bytes of argument '{argument}': {violation_type}",
                {"argument": argument, "violation_type": violation_type},
            )
        )
        self._safe_invoke_callback(self.config.on_blocked, "on_blocked", func_name, *told)
        return response

    def _check_shell_command(
        self,
        func_name: str,
        policy: SecurityPolicy | None,
        context: AirlockContext[Any],
        *,
        call: _BoundCall,
    ) -> Generator[_ApprovalAsk, _ApproverOutcome, AirlockResponse | None]:
        """Step 2.77: allow, escalate or refuse an agent shell tool's command by rule.

        A denial depends only on the command, so a retry or an argument for it gets the same
        answer. The refusal names the program, never the rule or the whole command.
        """
        if policy is None or policy.shell_command_policy is None:
            return None
        shell_policy = policy.shell_command_policy
        if not shell_policy.applies_to(func_name):
            return None
        try:
            arguments = dict(call.arguments)
        except Exception:  # noqa: BLE001 - arguments that do not bind are refused below
            arguments = {name: object() for name in shell_policy.command_args}
        if getattr(policy, "enforcement", "enforce") == "shadow":
            # (1.4.0) only a refusal shadow mode may waive is read on, for a part the policy
            # could not read (`ShellCommandDecision.unreadable`), within a work budget
            decision = shell_policy.evaluate(arguments, shadow=True)
        else:
            decision = shell_policy.evaluate(arguments)
        if decision is None or decision.verdict == "allow":
            return None
        if decision.verdict == "ask":
            escalation = PolicyEscalation(
                f"Tool '{func_name}' requires approval: {decision.detail}",
                tool_name=func_name,
                reason=f"{decision.detail} (argument '{decision.argument}')",
                rule="shell_command",
            )
            return (
                yield from self._resolve_escalation(
                    policy, func_name, escalation, context=context, call=call
                )
            )
        violation = (
            ViolationType.SHELL_COMMAND_UNANALYZABLE
            if decision.rule == "unanalyzable"
            else ViolationType.SHELL_COMMAND_DENIED
        )
        logger.warning(
            "shell_command_denied",
            function=func_name,
            argument=decision.argument,
            program=decision.program,
            rule=decision.rule,
        )
        self._safe_invoke_callback(
            self.config.on_blocked,
            "on_blocked",
            func_name,
            decision.detail,
            {"violation_type": violation.value, "rule": decision.rule},
        )
        response = handle_policy_violation(
            func_name,
            policy_name="ShellCommandPolicy",
            reason=f"{decision.detail} (argument '{decision.argument}')",
            violation_type=violation.value,
        )
        if decision.rule == _SHELL_UNREADABLE_HOST:
            # (1.3.8) a URL whose host the shell reading cannot read is unreadable input,
            # which shadow mode never waives (`_UNDECIDABLE`); the rule id is the operator's
            response.rule_id = "shell_command:unreadable_host"
        elif getattr(decision, "unreadable", True) is not False:
            # (1.4.0) a command the policy could not read at all (a NUL character, a value
            # that is neither text nor an argv, a reader failure, a nesting limit), or a
            # refusal whose line or call also holds one, is unreadable input too; a line it
            # read and cannot follow stays waivable. A decision that carries no mark counts
            # as unreadable. Only the operator's rule id changes: what the model reads is
            # the refusal as before, and it may name another command's rule.
            response.rule_id = _SHELL_UNREADABLE_RULE
        if _names_approver(policy) and _shadow_waives(
            policy, "2.77:shell_command", response, func_name
        ):
            # Shadow mode would let this deny through, where a command the rules asked about
            # reached the approver: ask the policy's approver about it instead, as step 2
            # asks about an escalating tool (`_would_escalate`). Only when the call goes on
            # (a grant) is what 2.77 found on the call's shadow record and its `on_blocked`
            # marked shadowed; the approver's deny or timeout is never shadowed, so then the
            # refusal is an enforced one. A door's stand-in (`_stand_in`) is not asked: with
            # no approver of the policy's own the refusal is recorded and the call goes on,
            # as before 1.4.0.
            escalation = PolicyEscalation(
                f"Tool '{func_name}' requires approval: {decision.detail}",
                tool_name=func_name,
                reason=f"{decision.detail} (argument '{decision.argument}')",
                rule="shell_command",
            )
            refused = yield from self._resolve_escalation(
                policy, func_name, escalation, context=context, call=call
            )
            if refused is None:
                self._note_shadowed(func_name, context, "2.77:shell_command", response)
            return refused
        return response

    def _check_pq_key_exchange(
        self,
        func_name: str,
        resolved_policy: SecurityPolicy | None,
        context: AirlockContext[Any],
    ) -> AirlockResponse | None:
        """Step 2.2: under ``require_pq_key_exchange``, the host must have declared a
        post-quantum hybrid key exchange for the call's transport (V0.11.0).

        Required when the tool's policy sets it or a policy on the run's delegation chain
        does (``_pq_requirement``). The declaration is the ``transport`` mapping on the
        call's context metadata (``_call_metadata``, as step 2.7 reads it), whose
        ``key_exchange`` must be one of ``_pq.PQ_KEY_EXCHANGE_GROUPS`` in any case. Airlock
        sees no TLS or SSH handshake, so this checks what the host says the connection
        negotiated. A tool argument named ``transport`` is the model's and declares
        nothing. The refusal and the log name the declared group, never another value of
        the host's metadata.
        """
        policy_name = _pq_requirement(resolved_policy, context)
        if policy_name is None:
            return None
        found = _pq_transport_problem(_call_metadata(context, "transport"))
        if found is None:
            return None
        problem, group = found
        violation = ViolationType.PQ_KEY_EXCHANGE_REQUIRED.value
        logger.warning(
            "pq_key_exchange_required",
            function=func_name,
            policy=policy_name,
            problem=problem,
            declared_key_exchange=group,
        )
        reason = (
            f"'{func_name}' runs only over a transport with a post-quantum hybrid key "
            f"exchange, and {problem}"
        )
        response = handle_policy_violation(
            func_name, policy_name=policy_name, reason=reason, violation_type=violation
        )
        response.rule_id = violation
        response.retryable = False  # only the host's declaration can change the verdict
        self._safe_invoke_callback(
            self.config.on_blocked,
            "on_blocked",
            func_name,
            reason,
            {"violation_type": violation, "policy": policy_name, "declared_key_exchange": group},
        )
        return response

    def _check_run_halt(
        self, func_name: str, context: AirlockContext[Any]
    ) -> AirlockResponse | None:
        """Steps 0.7: refuse a call in a run a ``RunGuard`` halted, whatever its policy."""
        reason = context._run_state.halt_reason
        if reason is None:
            return None
        logger.warning("run_halted_call_refused", function=func_name, halt_reason=reason)
        return handle_run_halted(func_name, halt_reason=reason)

    def _check_run_loop(
        self,
        func_name: str,
        policy: SecurityPolicy | None,
        context: AirlockContext[Any],
        *,
        run_context: AirlockContext[Any] | None,
        call: _BoundCall,
    ) -> AirlockResponse | None:
        """Step 2.3: refuse the call that completes a loop, and halt the run on the next.

        A call under a run guard that belongs to no run is refused: the guard keeps its
        history on the run's context, and with none it would never see a repeat.
        """
        guard = policy.run_guard if policy is not None else None
        if guard is None:
            return None
        if run_context is None:
            return handle_policy_violation(
                func_name,
                policy_name="RunGuard",
                reason=(
                    f"'{func_name}' is under a run guard and this call belongs to no run. "
                    "Make the agent's calls inside `with AirlockContext(agent_id=...)`, or "
                    "pass an AirlockContext as the run wrapper's `context`."
                ),
                violation_type=ViolationType.RUN_GUARD_OUTSIDE_RUN.value,
            )
        if not guard.detect_loops:
            return None
        tripped = context._run_state.record((func_name, _loop_key(call)), guard)
        if tripped is None:
            return None
        period, trips = tripped
        logger.warning("run_loop_detected", function=func_name, period=period, trips=trips)
        if trips >= 2:
            context._run_state.halt(f"a {period}-call loop repeated {guard.loop_repeats} times")
            return self._check_run_halt(func_name, context)
        return handle_policy_violation(
            func_name,
            policy_name="RunGuard",
            reason=(
                f"the last {period * guard.loop_repeats} calls repeat the same {period}-call "
                f"sequence {guard.loop_repeats} times"
            ),
            violation_type=ViolationType.LOOP_DETECTED.value,
        )

    def _halt_on_refusal(
        self, func_name: str, context: AirlockContext[Any], refusal: AirlockResponse
    ) -> None:
        """Halt the run when ``refusal`` is a hard stop under the call's ``RunGuard``: its
        block reason is in ``halt_on``, or the tool is one of ``irreversible_tools``. Also
        mark the run when its reauth guard refused the call: every refusal the call returns
        comes here, a shadowed one never does, and the mark lands on the run's state, shared
        by reference, which a door's run store reads (``doors.runs.holds_refusals``).
        Arguments that changed while the call waited halt nothing."""
        if refusal.rule_id == ViolationType.REAUTH_REQUIRED.value:
            context._run_state.mark_reauth_refused()
        if refusal.rule_id == ARGUMENTS_CHANGED:
            return  # another task's change says nothing of the run (1.3.14)
        policy = context._resolved_policy
        if policy is None:  # a refusal before step 2 resolved nothing
            door = get_current_context()
            if isinstance(self.policy, SecurityPolicy):
                policy = self.policy
            elif (
                door is not None
                and isinstance(door._door_policy, SecurityPolicy)
                # A door's sessions outlive a freeze: each call is refused while it lasts.
                and refusal.block_reason is not BlockReason.KILL_SWITCH
            ):
                policy = door._door_policy  # what the door's resolver answered (1.3.14)
        reason = refusal.block_reason.value if refusal.block_reason is not None else None
        halt = refusal_halt_reason(policy, func_name, reason)
        if halt is None:
            return
        context._run_state.halt(halt)
        logger.warning("run_halted", function=func_name, halt_reason=context._run_state.halt_reason)

    def _halt_on_invalid_arguments(
        self, func_name: str, context: AirlockContext[Any], refusal: AirlockResponse
    ) -> None:
        """Halt the run for arguments step 7 refuses only when the ``RunGuard``'s ``halt_on``
        names the refusal's block reason (1.3.14), for an irreversible tool too: the model
        may correct them and call again."""
        policy = context._resolved_policy
        guard = policy.run_guard if policy is not None else None
        reason = refusal.block_reason.value if refusal.block_reason is not None else ""
        if guard is None or reason not in guard.halt_on:
            return
        context._run_state.halt(reason)
        logger.warning("run_halted", function=func_name, halt_reason=context._run_state.halt_reason)

    def _check_data_flow(
        self,
        wrapper: Callable[..., Any],
        func_name: str,
        policy: SecurityPolicy | None,
        context: AirlockContext[Any],
        *,
        run_context: AirlockContext[Any] | None,
        call: _BoundCall,
        is_async: bool,
    ) -> Generator[_ApprovalAsk, _ApproverOutcome, AirlockResponse | None]:
        """Step 2.4: gate a sink called in a tainted run.

        The gate is the sink's policy's: a source taints its run whatever policy guards the
        source (``_begin_source``), since a run's tools are often guarded by different
        ``@Airlock`` configs.

        Returns:
            A refusal for a sink its policy's ``data_flow_policy`` does not admit, else None.
        """
        _, sink_tag = flow_tags(wrapper)
        if sink_tag is None or policy is None or policy.data_flow_policy is None:
            return None
        return (
            yield from self._gate_sink(
                func_name,
                policy,
                policy.data_flow_policy,
                context,
                run_context=run_context,
                call=call,
                is_async=is_async,
            )
        )

    def _gate_sink(
        self,
        func_name: str,
        policy: SecurityPolicy,
        flow_policy: DataFlowPolicy,
        context: AirlockContext[Any],
        *,
        run_context: AirlockContext[Any] | None,
        call: _BoundCall,
        is_async: bool,
    ) -> Generator[_ApprovalAsk, _ApproverOutcome, AirlockResponse | None]:
        """Refuse or escalate a sink called after an untrusted source completed in its run.

        Under ``serialize_batch`` the sink first lets the other calls of its batch reach this
        step (async path) and waits for the run's sources still running; one still running
        when the wait ends counts as having tainted the run. A sink in no run is refused,
        since there is no taint to read.
        """
        if run_context is None:
            return self._data_flow_refusal(
                func_name,
                ViolationType.SINK_OUTSIDE_RUN,
                f"'{func_name}' acts outward and this call belongs to no run, so what the run "
                "has read cannot be checked. Make the agent's calls inside "
                "`with AirlockContext(agent_id=...)`, or pass an AirlockContext as the run "
                "wrapper's `context`.",
                (),
            )
        flow, still_running = context._flow, 0
        if flow_policy.serialize_batch:
            wait = flow_policy.batch_wait_seconds
            call.waiting()
            if is_async:
                yield _ApprovalAsk(approver=_let_batch_start, request=None, timeout=wait)
            if flow.running():
                yield _ApprovalAsk(
                    approver=lambda _request: flow.wait_quiet(wait), request=None, timeout=wait
                )
            still_running = flow.running()
        sources = flow.sources()
        if not sources and not still_running:
            return None
        kinds = sorted({entry.kind for entry in sources}) + (
            ["a source still running"] if still_running else []
        )
        reason = (
            f"'{func_name}' acts outward, and this run has read untrusted content "
            f"({', '.join(kinds)}) since its taint was last cleared"
        )
        if flow_policy.on_sink_after_source == "escalate":
            escalation = PolicyEscalation(
                f"Tool '{func_name}' requires approval: {reason}",
                tool_name=func_name,
                reason=reason,
                rule="data_flow",
            )
            return (
                yield from self._resolve_escalation(
                    policy, func_name, escalation, context=context, call=call
                )
            )
        return self._data_flow_refusal(
            func_name, ViolationType.SINK_AFTER_UNTRUSTED_SOURCE, reason, sources
        )

    def _data_flow_refusal(
        self,
        func_name: str,
        violation: ViolationType,
        reason: str,
        sources: tuple[TaintEntry, ...],
    ) -> AirlockResponse:
        """A step 2.4 refusal, logged and passed to ``on_blocked`` with the run's taint."""
        taint = [f"{entry.tool}:{entry.kind}" for entry in sources]
        logger.warning(
            "data_flow_blocked", function=func_name, violation_type=violation.value, taint=taint
        )
        self._safe_invoke_callback(
            self.config.on_blocked,
            "on_blocked",
            func_name,
            reason,
            {"violation_type": violation.value, "taint": taint},
        )
        return handle_policy_violation(
            func_name, policy_name="DataFlowPolicy", reason=reason, violation_type=violation.value
        )

    def _check_sequence_guard(
        self,
        *,
        func_name: str,
        resolved_policy: SecurityPolicy | None,
        args: tuple[Any, ...],
        kwargs: dict[str, Any],
        context: AirlockContext[Any],
    ) -> AirlockResponse | None:
        """Behavioral tool-call sequence guard (V0.8.12, arXiv:2605.27901).

        Calls ``policy.sequence_guard.record_and_check(...)`` if configured.
        Per-session ordered transitions are flagged against either a
        declared DAG or a learned Markov baseline. See
        :mod:`agent_airlock.sequence_guard` for the contract.

        Args:
            func_name: Name of the function being called.
            resolved_policy: The resolved :class:`SecurityPolicy` (or None).
            args: Positional args — used only for the shape hash; values
                never leave the guard's memory.
            kwargs: Cleaned keyword args — same shape-only treatment.
            context: Current :class:`AirlockContext`. Used to derive the
                session key (``agent_id`` or ``session_id``).

        Returns:
            Error response if the transition is blocked, None otherwise.
            Returns None on warn-mode flags too — the guard already
            logged + emitted the OTel attribute.
        """
        if resolved_policy is None or resolved_policy.sequence_guard is None:
            return None

        guard = resolved_policy.sequence_guard

        # Resolve the session key from context per the guard's preference.
        # Falls back to '__anonymous__' if both ids are absent — the
        # guard logs a warning in that case but does not error, so
        # deployments without identity still record (just all into one
        # bucket).
        if context._door_session_key is not None:
            # A door's call (doors/runs.guard_key): the door's principal is a credential
            # many sessions share, so the trace is the principal's session (or, with no
            # session, the principal's own), whatever the kind.
            session_key = context._door_session_key
        elif guard.session_key_kind == "session_id":
            session_key = context.session_id or context.agent_id or "__anonymous__"
        else:
            session_key = context.agent_id or context.session_id or "__anonymous__"
        if session_key == "__anonymous__":
            logger.warning(
                "sequence_guard.anonymous_session_key",
                function=func_name,
                hint=(
                    "AirlockContext has no agent_id or session_id; all "
                    "calls without identity collapse into a single "
                    "'__anonymous__' bucket and the guard's "
                    "per-session semantics degrade."
                ),
            )

        keepless = _keepless(func_name, guard, "record_and_check", context)
        if keepless is not None:
            return keepless

        # Lazy import to avoid the module-level cycle (sequence_guard
        # imports PolicyViolation from policy.py).
        from .sequence_guard import SequenceViolation, _refusals_shadowed

        try:
            # Shadow mode runs the call it would have refused, so the guard records the step.
            with _refusals_shadowed(resolved_policy.enforcement == "shadow"):
                warned = guard.record_and_check(
                    session_key=session_key,
                    tool_name=func_name,
                    args=args,
                    kwargs=kwargs,
                    **_unkept(context),
                )
        except SequenceViolation as e:
            response = handle_policy_violation(
                func_name,
                policy_name="SequenceGuard",
                reason=e.message,
            )
            if e.fix_hints:
                response.fix_hints = list(e.fix_hints)
            self._safe_invoke_callback(
                self.config.on_blocked,
                "on_blocked",
                func_name,
                e.message,
                {
                    "violation_type": "sequence_violation",
                    "guard_mode": e.mode,
                    "from_tool": e.from_tool,
                    "to_tool": e.to_tool,
                    "session_key": e.session_key,
                    "observed_probability": e.observed_probability,
                },
            )
            return response

        if warned is not None:
            self._record_warning(
                func_name,
                context,
                "2.5:sequence_guard",
                BlockReason.POLICY_VIOLATION,
                warned.message,
            )
        return None

    def _check_action_contradiction_gate(
        self,
        *,
        func_name: str,
        resolved_policy: SecurityPolicy | None,
        context: AirlockContext[Any],
        call: _BoundCall,
    ) -> AirlockResponse | None:
        """Action-time contradiction gate (V0.8.15, arXiv:2605.27157).

        Calls ``policy.action_contradiction_gate.check_action(...)`` if
        configured. The gate's pluggable detectors (signal field,
        marker regex, predicate) decide whether the session has
        signalled acknowledged-contradiction evidence; if so AND the
        dispatched tool is a privileged sink, the gate raises
        :class:`ActionContradictionViolation` unless the caller has
        issued :meth:`AirlockContext.authorize_once` for this tool.

        See :mod:`agent_airlock.action_contradiction_gate` for the
        full contract.

        Args:
            func_name: Name of the function being called.
            resolved_policy: The resolved :class:`SecurityPolicy` (or None).
            context: Current :class:`AirlockContext` — read for the
                detector inputs (``metadata``) and the explicit-allow
                grant (``_authorized_once``).
            call: The call's bound arguments, whose digest a grant bound to
                arguments must match (V0.10.29).

        Returns:
            Error response if the action is blocked, None otherwise.
            Returns None on warn-mode flags too — the gate has already
            logged the warn event.
        """
        if resolved_policy is None or resolved_policy.action_contradiction_gate is None:
            return None

        gate = resolved_policy.action_contradiction_gate

        # Resolve the session key the same way the sequence guard does: a door's key
        # (per principal and session), else caller-preferred id first, fall back, fall
        # back to anonymous.
        if context._door_session_key is not None:
            session_key = context._door_session_key
        elif gate.session_key_kind == "session_id":
            session_key = context.session_id or context.agent_id or "__anonymous__"
        else:
            session_key = context.agent_id or context.session_id or "__anonymous__"

        # Lazy import to avoid the module-level cycle
        # (action_contradiction_gate imports PolicyViolation from
        # policy.py).
        from .action_contradiction_gate import ActionContradictionViolation

        keepless = _keepless(func_name, gate, "check_action", context)
        if keepless is not None:
            return keepless
        try:
            noted = gate.check_action(
                context=context,
                tool_name=func_name,
                session_key=session_key,
                args_digest=call.binding,
                **_unkept(context),
            )
        except ActionContradictionViolation as e:
            response = handle_policy_violation(
                func_name,
                policy_name="ActionContradictionGate",
                reason=e.message,
            )
            self._safe_invoke_callback(
                self.config.on_blocked,
                "on_blocked",
                func_name,
                e.message,
                {
                    "violation_type": "action_contradiction_violation",
                    "tool_name": e.tool_name,
                    "detector_kind": e.detector_kind,
                    "session_key": e.session_key,
                },
            )
            return response

        if noted is not None:
            self._record_warning(
                func_name,
                context,
                "2.6:contradiction_gate",
                BlockReason.POLICY_VIOLATION,
                noted.message,
            )
        return None

    def _check_deserialization_guard(
        self,
        *,
        func_name: str,
        resolved_policy: SecurityPolicy | None,
        arguments: dict[str, Any],
        context: AirlockContext[Any],
    ) -> AirlockResponse | None:
        """Unsafe-deserialization content guard (V0.8.19, CVE-2026-25874).

        Calls ``policy.deserialization_guard.evaluate(arguments, transport=...)`` if
        configured. Inspects the call's argument values for serialized-
        object payloads (pickle magic bytes, base64-encoded pickle,
        serializer marker tokens) and, when the guard requires it,
        serialized-object args sent over an unauthenticated transport.
        See :class:`agent_airlock.safe_types.UnsafeDeserializationGuard`.

        The transport declaration is the host's: the value under the guard's
        ``transport_metadata_key`` on the call's context metadata (``_call_metadata``).
        A tool argument of that name is the model's, so it is scanned as ordinary content
        and declares nothing; until 0.10.28 the guard read it as the declaration.

        Args:
            func_name: Name of the function being called.
            resolved_policy: The resolved :class:`SecurityPolicy` (or None).
            arguments: Every argument of the call, by name, positional ones
                included (``bind_arguments``); the guard reads nested values.
            context: The call's context, read for the transport declaration.

        Returns:
            A blocked :class:`AirlockResponse` carrying the guard's
            ``fix_hints`` (which include the advisory / CVE reference)
            when a payload is detected, else None.
        """
        if resolved_policy is None or resolved_policy.deserialization_guard is None:
            return None

        guard = resolved_policy.deserialization_guard
        decision = guard.evaluate(
            arguments, transport=_call_metadata(context, guard.transport_metadata_key)
        )
        if decision.allowed:
            return None

        # The model sees which argument was refused and why in general terms, never the
        # detector that matched: ``decision.detail`` names the sink token or encoding it
        # caught, and ``matched_pattern`` is that token. Both stay in the log line the
        # guard writes and in ``on_blocked`` (0.10.25: refusals withhold deny lists).
        response = AirlockResponse.blocked_response(
            reason=BlockReason.POLICY_VIOLATION,
            error=(
                f"AIRLOCK_BLOCK: Tool '{func_name}' blocked by UnsafeDeserializationGuard: "
                + (
                    f"argument {decision.matched_field!r} could not be inspected (nested too "
                    f"deeply, self-containing, or an unreadable shape)"
                    if decision.verdict.value == "deny_uninspectable"
                    else f"argument {decision.matched_field!r} carries a serialized-object "
                    f"payload this tool does not accept"
                )
            ),
            fix_hints=decision.fix_hints,
            metadata={
                "function": func_name,
                "policy": "UnsafeDeserializationGuard",
                "verdict": decision.verdict.value,
                "matched_field": decision.matched_field,
            },
        )
        self._safe_invoke_callback(
            self.config.on_blocked,
            "on_blocked",
            func_name,
            decision.detail,
            {
                "violation_type": "unsafe_deserialization",
                "verdict": decision.verdict.value,
                "matched_field": decision.matched_field,
                "matched_pattern": decision.matched_pattern,
            },
        )
        return response

    def _check_argument_secrets(
        self,
        *,
        func_name: str,
        resolved_policy: SecurityPolicy | None,
        arguments: dict[str, Any],
        kwargs: dict[str, Any],
        call: _BoundCall,
    ) -> AirlockResponse | None:
        """Secrets and personal data in tool arguments (Step 2.76, V0.10.29).

        Calls ``policy.argument_secret_guard.evaluate(arguments)`` when the guard applies
        to this tool. A finding refuses the call, naming the argument and the kind of data;
        in ``mask`` mode a top-level keyword string is masked in ``kwargs`` and
        ``arguments`` instead, so the tool and the later gates see the masked value, and
        ``call`` is bound again from them (``_BoundCall.replace``).
        """
        guard = getattr(resolved_policy, "argument_secret_guard", None)
        if guard is None or not guard.applies_to(func_name):
            return None
        decision = guard.evaluate(arguments, keywords=kwargs)
        if decision.allowed:

            def mask() -> None:
                for name, value in decision.masked.items():
                    kwargs[name] = arguments[name] = value

            if decision.masked:
                call.replace(mask)
                logger.info(
                    "airlock_argument_secret_masked",
                    function=func_name,
                    arguments=sorted(decision.masked),
                )
            return None
        logger.warning(
            "airlock_argument_secret_block",
            function=func_name,
            argument=decision.argument,
            kinds=list(decision.kinds),
        )
        self._safe_invoke_callback(
            self.config.on_blocked,
            "on_blocked",
            func_name,
            decision.detail,
            {"violation_type": "argument_secret", "argument": decision.argument},
        )
        response = handle_argument_secret(
            func_name, argument=decision.argument, kinds=decision.kinds, detail=decision.detail
        )
        if not decision.kinds:
            # No kind of data found: the argument could not be read (too deep,
            # self-containing). Marked so shadow mode does not waive it.
            response.rule_id = "uninspectable_argument"
        return response

    def _check_path_segments(
        self,
        func_name: str,
        arguments: Mapping[str, Any],
        segments: frozenset[str],
        signature: inspect.Signature | None = None,
    ) -> AirlockResponse | None:
        """Step 2.74 (1.3.0): refuse an argument with the ``path_segment`` role that is not
        one URL path segment.

        A string is read by :func:`._path_segment.segment_problem` (as written,
        percent-decoded and NFKC-folded); a list or tuple has each item read so; any
        other value, and a non-string item, is refused, since a tool that pastes it into
        a path pastes its ``str()``. The refusal names the argument and the kind of
        problem, never the value.

        Returns:
            A blocked :class:`AirlockResponse` (block reason ``path_segment_escape``), or
            None when every such argument is one segment or the tool declares none.
        """
        if not segments:
            return None
        for name in _segment_arguments(arguments, segments, signature):
            argument, value = getattr(name, "key", name), arguments[name]
            items = value if isinstance(value, list | tuple) else (value,)
            problem: str | None = None
            for item in items:
                problem = segment_problem(item) if isinstance(item, str) else "is not a string"
                if problem is not None:
                    break
            if problem is None:
                continue
            detail = f"argument '{argument}' must be one URL path segment, and it {problem}"
            logger.warning(
                "airlock_path_segment_block",
                function=func_name,
                argument=argument,
                problem=problem,
            )
            response = AirlockResponse.blocked_response(
                reason=BlockReason.PATH_SEGMENT_ESCAPE,
                error=f"AIRLOCK_BLOCK: Tool '{func_name}' blocked: {detail}",
                fix_hints=[
                    f"Pass '{argument}' as the one plain ID the tool asks for, with nothing "
                    "that reaches another part of the URL path, as written or once decoded.",
                ],
                metadata={
                    "function": func_name,
                    "argument": argument,
                    "problem": problem,
                },
            )
            self._safe_invoke_callback(
                self.config.on_blocked,
                "on_blocked",
                func_name,
                detail,
                {"violation_type": "path_segment_escape", "argument": argument},
            )
            return response
        return None

    def _check_tool_arg_sinks(
        self,
        *,
        func_name: str,
        resolved_policy: SecurityPolicy | None,
        arguments: dict[str, Any],
        context: AirlockContext[Any] | None = None,
    ) -> AirlockResponse | None:
        """Shell syntax and package specs in string arguments (Step 2.75, V0.10.28).

        Calls ``policy.tool_arg_sink_guard.evaluate(arguments)`` if configured: named (or
        all) string arguments may carry no shell metacharacters, installer arguments must
        be a bare version, an option argument may not start with ``-`` (CVE-2026-114496), and
        a dispatch argument must name a function its allowlist (or, without one, the default
        denylist) admits, the shape of CVE-2026-119050, where a model-chosen ``read_pickle``
        reached ``getattr(pandas, ...)``. See
        :class:`agent_airlock.tool_arg_sink_guard.ToolArgSinkGuard`.

        The refusal names the argument and the token that tripped it, never the whole
        value: the token is text the caller sent, so naming it tells a retry what to drop.

        Args:
            func_name: Name of the function being called.
            resolved_policy: The resolved :class:`SecurityPolicy` (or None).
            arguments: Every argument of the call, by name, positional ones included
                (``bind_arguments``); the guard reads nested values.

        Returns:
            A blocked :class:`AirlockResponse` (block reason ``tool_arg_sink``) when the
            guard finds something in ``deny`` mode, else None. In ``warn`` mode a finding
            is logged and the call runs.
        """
        guard = getattr(resolved_policy, "tool_arg_sink_guard", None)
        if guard is None:
            return None

        decision = guard.evaluate(arguments)
        if decision.allowed:
            return None

        if guard.mode == "warn":
            logger.warning(
                "airlock_tool_arg_sink_warn_only",
                function=func_name,
                verdict=decision.verdict.value,
                argument=decision.argument,
                token=decision.token,
            )
            if context is not None:
                # 0.13.0: a warn-mode finding is a shadow refusal on the audit record.
                warned = AirlockResponse.blocked_response(
                    reason=BlockReason.TOOL_ARG_SINK, error=""
                )
                self._record_shadow(
                    func_name, context, _shadow_entry("2.75:tool_arg_sinks", warned)
                )
                self._safe_invoke_callback(
                    self.config.on_blocked,
                    "on_blocked",
                    func_name,
                    decision.detail,
                    {
                        "violation_type": "tool_arg_sink",
                        "verdict": decision.verdict.value,
                        "argument": decision.argument,
                        "token": decision.token,
                        "shadow": True,
                    },
                )
            return None

        logger.warning(
            "airlock_tool_arg_sink_block",
            function=func_name,
            verdict=decision.verdict.value,
            argument=decision.argument,
            token=decision.token,
        )
        response = AirlockResponse.blocked_response(
            reason=BlockReason.TOOL_ARG_SINK,
            error=f"AIRLOCK_BLOCK: Tool '{func_name}' blocked by ToolArgSinkGuard: "
            + decision.detail,
            fix_hints=list(decision.fix_hints),
            metadata={
                "function": func_name,
                "policy": "ToolArgSinkGuard",
                "verdict": decision.verdict.value,
                "argument": decision.argument,
                "token": decision.token,
            },
        )
        self._safe_invoke_callback(
            self.config.on_blocked,
            "on_blocked",
            func_name,
            decision.detail,
            {
                "violation_type": "tool_arg_sink",
                "verdict": decision.verdict.value,
                "argument": decision.argument,
                "token": decision.token,
            },
        )
        return response

    def _check_guards(
        self,
        *,
        func_name: str,
        resolved_policy: SecurityPolicy | None,
        arguments: dict[str, Any],
        context: AirlockContext[Any],
        roles: Mapping[str, str] | None = None,
    ) -> AirlockResponse | None:
        """Run the policy's call guards over the call (Step 2.78, 0.13.0).

        Every :class:`~agent_airlock.guards.GuardBinding` in ``policy.guards`` whose
        ``tools`` match ``func_name`` runs, in order. The first refusal from an enforcing
        binding is returned as ``guard_denied``; a shadowed one (``mode="shadow"``, or a
        guard configured ``mode="warn"``) is recorded as a shadow refusal and the next
        binding runs. Under a shadow-mode policy an enforcing binding's refusal is shadowed
        by ``_pre_execution`` like any other gate's.

        A guard that raises, or returns anything but a ``GuardResult``, refuses the call
        as ``policy_indeterminate`` (rule ``guard_error:<id>``) when its binding enforces,
        whatever the policy's mode, and is recorded as a shadow refusal when it does not.

        Args:
            func_name: Name of the function being called.
            resolved_policy: The resolved :class:`SecurityPolicy` (or None).
            arguments: Every argument of the call, by name (``bind_arguments``).
            context: The call's context: agent and session ids, and host metadata.

        Returns:
            The refusal, or None when every matching binding allowed the call.
        """
        bindings: tuple[GuardBinding, ...] = getattr(resolved_policy, "guards", ())
        matching = [binding for binding in bindings if binding.applies_to(func_name)]
        if not matching:
            return None
        policy_shadow = getattr(resolved_policy, "enforcement", "enforce") == "shadow"
        call = GuardCall(
            tool=func_name,
            arguments=MappingProxyType(arguments),
            agent_id=context.agent_id,
            session_id=context.session_id,
            metadata=_merged_metadata(context),
            roles=MappingProxyType(dict(roles or {})),
        )
        for binding in matching:
            try:
                result = binding.check(call)
            except Exception as exc:  # noqa: BLE001 - a guard that cannot decide never allows
                logger.error(
                    "airlock_guard_error",
                    function=func_name,
                    guard=binding.id,
                    error_type=type(exc).__name__,
                    error=masked_for_log(str(exc))[:300],
                    shadow=binding.shadowed,
                )
                if binding.shadowed:
                    self._shadow_guard(
                        func_name,
                        context,
                        _guard_indeterminate(func_name, binding),
                        f"guard raised {type(exc).__name__} or returned no GuardResult",
                    )
                    continue
                self._safe_invoke_callback(
                    self.config.on_blocked,
                    "on_blocked",
                    func_name,
                    f"guard {binding.id!r} raised {type(exc).__name__} or returned no GuardResult",
                    {"violation_type": "guard_error", "guard": binding.id},
                )
                return _guard_indeterminate(func_name, binding)
            if result.allowed:
                if result.pins and not binding.shadowed and not policy_shadow:
                    # (1.4.0) the addresses an enforcing guard checked: the tool's lookups
                    # of those names return only them while it runs (_execution_scope). A
                    # name one guard pinned twice keeps every address it checked; a name two
                    # guards pinned keeps what both checked. A shadow binding or policy only
                    # records, so it changes no lookup.
                    context._dns_pins = _merge_pins(context._dns_pins, result.pins)
                if result.note:
                    # An admitting guard's notes (an unknown status it was told to allow)
                    # reach the audit record too (0.19.0); a later refusal replaces them.
                    context._guard_note = {
                        **(context._guard_note or {}),
                        **{
                            key[:_ATTRIBUTION_CHARS]: value[:_ATTRIBUTION_CHARS]
                            for key, value in result.note
                        },
                    }
                continue
            enforced_anyway = (
                result.rule_text in _UNDECIDABLE or result.rule_text in _NEVER_SHADOWED_GUARD_RULES
            )
            if binding.shadowed or (policy_shadow and not enforced_anyway):
                # A shadow binding records; so does every binding under a shadow-mode
                # policy, so each one's would-be refusal is on the record, not the first.
                # Unreadable input and a quarantine are refused under a shadow-mode policy
                # all the same.
                refusal = AirlockResponse.blocked_response(
                    reason=BlockReason.GUARD_DENIED,
                    error="",
                    rule_id=f"{binding.id}:{result.rule_text}",
                )
                self._shadow_guard(func_name, context, refusal, result.detail)
                continue
            if result.note:
                context._guard_note = {
                    key[:_ATTRIBUTION_CHARS]: value[:_ATTRIBUTION_CHARS]
                    for key, value in result.note
                }
            return self._guard_refusal(func_name, binding, result)
        return None

    def _record_warning(
        self,
        func_name: str,
        context: AirlockContext[Any],
        layer: str,
        reason: BlockReason,
        detail: str,
    ) -> None:
        """Record a finding a gate configured to warn let through (0.13.0): a shadow
        refusal on the call, and ``on_blocked`` with ``info["shadow"] = True``."""
        refusal = AirlockResponse.blocked_response(reason=reason, error="")
        self._record_shadow(func_name, context, _shadow_entry(layer, refusal))
        self._safe_invoke_callback(
            self.config.on_blocked,
            "on_blocked",
            func_name,
            detail,
            {"violation_type": reason.value, "block_reason": reason.value, "shadow": True},
        )

    def _shadow_guard(
        self,
        func_name: str,
        context: AirlockContext[Any],
        refusal: AirlockResponse,
        detail: str,
    ) -> None:
        """Record what a shadow guard binding (or a guard configured ``mode="warn"``) would
        have refused, and tell ``on_blocked`` with ``info["shadow"] = True``."""
        entry = _shadow_entry("2.78:guards", refusal)
        self._record_shadow(func_name, context, entry)
        self._safe_invoke_callback(
            self.config.on_blocked,
            "on_blocked",
            func_name,
            detail,
            {
                "violation_type": "guard",
                "block_reason": BlockReason.GUARD_DENIED.value,
                "rule": entry["rule_id"],
                "shadow": True,
            },
        )

    def _guard_refusal(
        self, func_name: str, binding: GuardBinding, result: GuardResult
    ) -> AirlockResponse:
        """The ``guard_denied`` refusal for ``result``, logged and passed to ``on_blocked``.

        The model reads the guard's ``message`` and fix hints; its ``rule`` goes to
        ``rule_id`` and its ``detail`` to the log and ``on_blocked`` only.
        """
        logger.warning(
            "airlock_guard_block",
            function=func_name,
            guard=binding.id,
            rule=result.rule_text,
            detail=result.detail,
        )
        message = result.message or "a guard refused this call"
        response = AirlockResponse.blocked_response(
            reason=BlockReason.GUARD_DENIED,
            error=f"AIRLOCK_BLOCK: Tool '{func_name}' blocked by guard '{binding.id}': {message}",
            fix_hints=result.hints,
            metadata={"function": func_name, "policy": "CallGuard", "guard": binding.id},
            rule_id=f"{binding.id}:{result.rule_text}",
        )
        if result.retryable is not None:
            response.retryable = result.retryable
        self._safe_invoke_callback(
            self.config.on_blocked,
            "on_blocked",
            func_name,
            result.detail or message,
            {"violation_type": "guard", "guard": binding.id, "rule": result.rule_text},
        )
        return response

    def _validate_endpoint_policies(
        self,
        func_name: str,
        arguments: dict[str, Any],
        roles: Mapping[str, str] | None = None,
    ) -> AirlockResponse | None:
        """Validate every URL the call's arguments carry against the tool's endpoint policy.

        Reads every argument (``_arg_walk``): positional and keyword, down through
        mappings, lists, tuples and sets. :func:`_endpoint_url` decides which values are
        URLs. Input the walk cannot read (too deep, self-containing) is refused.

        Args:
            func_name: Name of the function being called.
            arguments: Every argument of the call, by name (``bind_arguments``).

        Returns:
            Error response if validation failed, None otherwise.
        """
        if not self.config.endpoint_policies:
            return None

        policy = self.config.endpoint_policies.get(func_name)
        if policy is None:
            return None

        from .network import NetworkBlockedError as _NetworkBlockedError
        from .network import _printable, validate_endpoint

        allowed = policy.allowed_endpoints or None
        argument = "arguments"
        try:
            for walk in argument_walks(arguments):
                argument, leaves = walk  # the except clauses below name it
                for item in leaves:
                    url = _endpoint_url(item, role_for(item, roles))
                    if url is None:
                        continue
                    try:
                        validate_endpoint(url, policy)
                    except _NetworkBlockedError as e:
                        reason = e.details.get("reason", "unknown")
                        # A lone surrogate (a JSON "\ud800") is written as its escape: the raw
                        # URL made this log line raise out of the call (1.2.0).
                        shown = _printable(url)
                        logger.warning(
                            "endpoint_policy_violation",
                            function=func_name,
                            argument=masked_for_log(item.path),
                            url=masked_for_log(shown),
                            reason=reason,
                        )
                        response = handle_endpoint_violation(
                            func_name,
                            url=shown,
                            hostname=_printable(str(e.details.get("hostname", "unknown"))),
                            reason=reason,
                            allowed_endpoints=allowed,
                        )
                        response.rule_id = str(e.details.get("pattern") or reason)
                        return response
        except ArgumentNestingError as e:
            # (1.3.8) the path inside the argument only through list positions (`urls[1]`):
            # a mapping key or a field there is text the model may have written, and could
            # hold a token, so such a path is named by its top-level argument
            hint = "is nested too deeply or contains itself"
            shown = e.path if _positions_only(e.path, argument) else argument
            return _endpoint_unreadable(func_name, shown, e.reason, hint, allowed)
        except Exception as exc:  # noqa: BLE001 - a value that raises when read is refused
            # (1.3.8) a URL object whose __str__ raises, or a value whose own code raises
            # while it is walked, raised out of the call: it is refused as unreadable.
            # (1.3.8) named by the argument being read: the last leaf's path, which this
            # named until then, could be another argument's and hold a mapping key
            reason = f"{type(exc).__name__} while reading it"
            hint = "raised an error when it was read"
            return _endpoint_unreadable(func_name, argument, reason, hint, allowed)
        return None

    def _check_model_tier_budget(
        self,
        *,
        func_name: str,
        resolved_policy: SecurityPolicy | None,
        context: AirlockContext[Any],
    ) -> tuple[BudgetEstimate | None, AirlockResponse | None]:
        """Run the per-model-tier budget pre-execute check (v0.8.7).

        No-op when ``resolved_policy.model_tier_budget`` is None. When set,
        resolves the tier (priority: the ``airlock_tier`` metadata tag >
        ``tier_resolver(model_id)`` > ``strict_tier``) and computes a
        worst-case cost estimate via the global :class:`CostTracker`. On cap
        breach, returns a structured blocked response with
        ``block_reason=BUDGET_EXCEEDED``.

        The ``airlock_tier``, ``input_tokens`` and ``model_id`` tags are read
        with :func:`_call_metadata`, never from the tool's arguments. A tier or token tag
        the host set that cannot be read (a tier that is not a string; a token count that
        is not an integer of zero or more) refuses the call: until 0.10.28 it was priced
        as 0 tokens, or a negative count raised out of the call. A ``model_id`` that is
        not a string is priced at the table's dearest row, as an unlisted model is; a str
        enum is read by its value.

        Args:
            func_name: Tool being invoked (for telemetry).
            resolved_policy: The resolved SecurityPolicy (may be None or
                a non-SecurityPolicy if the caller wired in a stub).
            context: The current AirlockContext.

        Returns:
            ``(BudgetEstimate, None)`` on pass, ``(None, AirlockResponse)``
            on block, ``(None, None)`` when no budget is configured.
        """
        if not isinstance(resolved_policy, SecurityPolicy):
            return None, None
        if resolved_policy.model_tier_budget is None:
            return None, None

        tier_tag = _call_metadata(context, "airlock_tier")
        explicit_tier = _text_tag(tier_tag)
        tokens_tag = _call_metadata(context, "input_tokens")
        input_tokens = 0 if tokens_tag is None else _token_count_tag(tokens_tag)
        unreadable = {
            name: tag
            for name, tag, read in (
                ("airlock_tier", tier_tag, explicit_tier),
                ("input_tokens", tokens_tag, input_tokens),
            )
            if tag is not None and read is None
        }
        if unreadable or input_tokens is None:
            return None, self._refuse_unreadable_budget_tags(func_name, unreadable)
        model_id = _model_id_tag(_call_metadata(context, "model_id"))

        cost_tracker = get_global_tracker()
        try:
            estimate = resolved_policy.check_model_tier_budget(
                tier_label=explicit_tier,
                input_tokens=input_tokens,
                cost_tracker=cost_tracker,
                model_id=model_id,
            )
        except AirlockBudgetExceeded as exc:
            logger.info(
                "tier_budget_blocked",
                function=func_name,
                tier=exc.tier,
                estimated_cost_cents=exc.estimated_cost_cents,
                cap_cents=exc.cap.max_cost_cents,
                budget_type=exc.budget_type,
                model_id=exc.model_id,
            )
            return None, handle_budget_exceeded(
                func_name,
                tier=exc.tier,
                cap_cost_cents=exc.cap.max_cost_cents,
                cap_output_tokens=exc.cap.max_output_tokens,
                estimated_cost_cents=exc.estimated_cost_cents,
                estimated_output_tokens=exc.estimated_output_tokens,
                budget_type=exc.budget_type,
                model_id=exc.model_id,
                priced_as=exc.priced_as,
            )
        except UnknownTierError as exc:
            logger.warning(
                "tier_budget_unknown_tier",
                function=func_name,
                tier_label=exc.tier_label,
                known=exc.known,
            )
            return None, handle_policy_violation(
                func_name,
                policy_name="ModelTierBudget",
                reason=str(exc),
            )
        return estimate, None

    def _refuse_unreadable_budget_tags(
        self, func_name: str, tags: dict[str, Any]
    ) -> AirlockResponse:
        """The ``budget_exceeded`` refusal for step-6 tags the host set but that cannot be read.

        A budget that cannot read its inputs refuses, as every other gate does: pricing a
        float or string token count as 0 let any call under the cap. The hints name the
        tag and the type it had, never its value.

        Args:
            func_name: Tool being invoked.
            tags: Each unreadable tag's name and the value the host set.

        Returns:
            The refusal.
        """
        shapes = {name: type(tag).__name__ for name, tag in tags.items()}
        logger.warning("tier_budget_tags_unreadable", function=func_name, tags=shapes)
        return AirlockResponse.blocked_response(
            reason=BlockReason.BUDGET_EXCEEDED,
            error=(
                f"AIRLOCK_BLOCK: '{func_name}' refused: its budget cannot be checked, because "
                f"the call's {', '.join(repr(name) for name in tags)} tag could not be read"
            ),
            fix_hints=[
                *(
                    f"The {name!r} tag on this call is a {shape}; it must be "
                    f"{_BUDGET_TAG_SHAPES[name]}"
                    for name, shape in shapes.items()
                ),
                "The host sets these tags on the call's AirlockContext metadata; retrying or "
                "changing arguments will not help",
            ],
            metadata={"function": func_name, "unreadable_tags": shapes},
        )

    def _reconcile_tier_budget(
        self,
        *,
        func_name: str,
        result: Any,
        budget_estimate: BudgetEstimate,
        policy: SecurityPolicy,
    ) -> None:
        """Reconcile actual vs estimated cost for a tier budget (v0.8.7).

        Best-effort extraction of :class:`TokenUsage` from the tool result:
        looks for ``result.token_usage`` (attribute), ``result["token_usage"]``
        (dict key), or the LLM-SDK-style ``result.usage`` with
        ``input_tokens`` / ``output_tokens`` fields. If none of those are
        present, reconciliation is a no-op (the budget was a pre-execute
        gate only — observability of actuals is opt-in via the convention).

        Never raises; failures log a structlog warning. Reconciliation is
        observability, not a second gate.

        Args:
            func_name: Name of the tool, for logging.
            result: The tool's return value, read for its token usage.
            budget_estimate: The pre-execute estimate to reconcile.
            policy: The policy the call was checked against — the resolved one, so a
                policy resolver's budget is reconciled too.
        """
        if policy.model_tier_budget is None:
            return

        usage = _extract_token_usage(result)
        if usage is None:
            logger.debug(
                "tier_budget_no_usage_to_reconcile",
                function=func_name,
                tier=budget_estimate.tier,
            )
            return

        try:
            policy.model_tier_budget.reconcile_post_execute(
                estimate=budget_estimate,
                actual=usage,
                cost_tracker=get_global_tracker(),
            )
        except Exception:
            logger.exception(
                "tier_budget_reconcile_error",
                function=func_name,
                tier=budget_estimate.tier,
            )

    def _check_capabilities(
        self,
        func: Callable[..., Any],
        func_name: str,
        resolved_policy: SecurityPolicy | None,
    ) -> AirlockResponse | None:
        """Check capability requirements for the function.

        Args:
            func: The callable whose requirement is read: the wrapper ``@Airlock``
                returned, so a ``@requires`` applied above it (which adds its requirement
                to that wrapper, through any decorators between them that keep
                ``__wrapped__`` or copy its attributes) counts as well as one applied below
                it, which ``get_required_capabilities`` finds down the ``__wrapped__`` chain.
                Until 0.10.26 the undecorated tool was read and a ``@requires`` above
                ``@Airlock`` enforced nothing; until 0.10.28 one counted only when adjacent.
            func_name: Name of the function.
            resolved_policy: The resolved security policy (may have capability_policy).

        Returns:
            Error response if capability check failed, None otherwise.
        """
        # Determine which capability policy to use
        capability_policy = self.config.capability_policy
        if resolved_policy is not None and resolved_policy.capability_policy is not None:
            capability_policy = resolved_policy.capability_policy

        if capability_policy is None:
            return None

        required_caps = get_required_capabilities(func)
        if required_caps == Capability.NONE:
            return None

        try:
            capability_policy.check(required_caps, func_name)
            logger.debug(
                "capability_check_passed",
                function=func_name,
                required=capabilities_to_list(required_caps),
            )
            # ``require_sandbox_for`` names capabilities allowed only in a sandbox. Until
            # 0.10.33 only ``airlock scan-tools`` read it, so a tool requiring one ran here
            # unsandboxed.
            if capability_policy.requires_sandbox(required_caps) and not self.sandbox:
                needs = capabilities_to_list(capability_policy.require_sandbox_for & required_caps)
                logger.warning("capability_requires_sandbox", function=func_name, required=needs)
                self._safe_invoke_callback(
                    self.config.on_blocked,
                    "on_blocked",
                    func_name,
                    f"requires {', '.join(needs)} in a sandbox",
                    {"required": str(required_caps), "sandbox_required": needs},
                )
                return handle_capability_needs_sandbox(func_name, capabilities=needs)
        except CapabilityDeniedError as e:
            logger.warning(
                "capability_denied",
                function=func_name,
                required=str(e.required),
                missing=str(e.missing) if e.missing else None,
                denied=str(e.denied) if e.denied else None,
            )
            # Until 0.10.25 this refusal carried no fix_hints and no AIRLOCK_BLOCK prefix.
            response = handle_capability_denied(
                func_name,
                missing=capabilities_to_list(e.missing),
                denied=capabilities_to_list(e.denied),
            )
            self._safe_invoke_callback(
                self.config.on_blocked,
                "on_blocked",
                func_name,
                e.message,
                {"required": str(e.required), "denied": str(e.denied)},
            )
            return response

        return None

    def _safe_invoke_callback(
        self,
        callback: Callable[..., Any] | None,
        callback_name: str,
        *args: Any,
        **kwargs: Any,
    ) -> None:
        """Safely invoke a callback, logging any errors.

        Args:
            callback: The callback function to invoke (may be None).
            callback_name: Name of the callback for logging.
            *args: Positional arguments to pass to the callback.
            **kwargs: Keyword arguments to pass to the callback.
        """
        if callback is None:
            return
        if callback_name == "on_blocked":
            args = _with_identity(args)
        held = _HELD_CALLBACKS.get() if callback_name == "on_blocked" else None
        if held is not None and held.holding():
            held.hold(callback, args, kwargs)
            return
        self._invoke_callback_now(callback, callback_name, *args, **kwargs)

    @staticmethod
    def _invoke_callback_now(
        callback: Callable[..., Any], callback_name: str, *args: Any, **kwargs: Any
    ) -> None:
        try:
            callback(*args, **kwargs)
        except Exception as e:
            logger.warning("callback_error", callback=callback_name, **masked_exception(e))

    def _drive_held(self, steps: Generator[_ApprovalAsk, _ApproverOutcome, _T]) -> _T:
        """:func:`_drive` with the gates' ``on_blocked`` calls held until it ends."""
        held = _HeldCallbacks()
        token = _HELD_CALLBACKS.set(held)
        outcome: list[_T] = []
        try:
            outcome.append(_drive(steps, held))
            return outcome[0]
        finally:
            _HELD_CALLBACKS.reset(token)
            self._release_held(held, _final_block_reason(outcome[0] if outcome else None))

    async def _drive_held_async(self, steps: Generator[_ApprovalAsk, _ApproverOutcome, _T]) -> _T:
        """:func:`_drive_async` with the gates' ``on_blocked`` calls held until it ends."""
        held = _HeldCallbacks()
        token = _HELD_CALLBACKS.set(held)
        outcome: list[_T] = []
        try:
            outcome.append(await _drive_async(steps, held))
            return outcome[0]
        finally:
            _HELD_CALLBACKS.reset(token)
            self._release_held(held, _final_block_reason(outcome[0] if outcome else None))

    def _release_held(self, held: _HeldCallbacks, final_reason: str | None = None) -> None:
        """Make the ``on_blocked`` calls held while ``_pre_execution`` ran, in order; a
        shadowed refusal's carries ``info["shadow"] = True`` and its own block reason, the
        others the block reason of the refusal the call returned (0.17.0). Called directly,
        never held again (an outer call's buffer is not this call's)."""
        held.released = True
        for callback, args, kwargs, shadow, shadow_reason in held.calls:
            if shadow:
                args = _with_block_reason(_shadowed_info(args), shadow_reason)
            else:
                args = _with_block_reason(args, final_reason)
            self._invoke_callback_now(callback, "on_blocked", *args, **kwargs)

    def _record_shadow(
        self, func_name: str, context: AirlockContext[Any], entry: dict[str, Any]
    ) -> None:
        """Record a refusal that was let through on the call's context, and log it."""
        context._shadow_refusals.append(entry)
        logger.warning(
            "airlock_shadow_refusal",
            function=func_name,
            layer=entry["layer"],
            block_reason=entry["block_reason"],
            rule_id=entry["rule_id"],
        )

    def _shadowed(
        self,
        func_name: str,
        context: AirlockContext[Any],
        policy: SecurityPolicy | None,
        refusal: AirlockResponse,
        *,
        tool: Any = None,
    ) -> bool:
        """Whether shadow mode records ``refusal`` instead of returning it (0.13.0).

        True when ``policy`` sets ``enforcement="shadow"`` and the refusal is not one shadow
        mode never records (the steps before 2, 2.1, 2.3, 3 to 5, the approval binding,
        6.5, a delegation chain's policy, a changed frozen policy, an approver's denial or
        timeout, an undecidable gate or unreadable input, validation, the sandbox, and a
        step-2 denial of a tool an approver would be asked about). The refusal is then recorded on the call
        (``context._shadow_refusals``), its ``on_blocked`` call marked as shadowed, and the
        call's refusal layer cleared, so the next gate runs.
        """
        layer = context._refused_at
        if not _shadow_waives(policy, layer, refusal, func_name, tool):
            return False
        self._note_shadowed(func_name, context, layer, refusal)
        context._refused_at = ""
        return True

    def _note_shadowed(
        self, func_name: str, context: AirlockContext[Any], layer: str, refusal: AirlockResponse
    ) -> None:
        """Record a refusal shadow mode lets through, and mark its ``on_blocked`` call."""
        self._record_shadow(func_name, context, _shadow_entry(layer, refusal))
        held = _HELD_CALLBACKS.get()
        if held is not None:
            reason = refusal.block_reason
            held.shadow_since_mark(reason.value if reason is not None else None)

    def _log_blocked(
        self,
        func_name: str,
        response: AirlockResponse,
        start_time: float,
    ) -> None:
        """Log a blocked tool call, and hand it to a door's observer when one is set."""
        observed = _REFUSAL_OBSERVER.get()
        if observed is not None:
            observed.append(response)
        elapsed = time.time() - start_time
        logger.warning(
            "airlock_blocked",
            function=func_name,
            reason=response.block_reason.value if response.block_reason else "unknown",
            # 0.20.0: a refusal can quote an argument (a refused path); masked like a preview.
            error=masked_for_log(response.error, limit=1000) if response.error else response.error,
            elapsed_ms=round(elapsed * 1000, 2),
        )


class _SandboxedToolError(RuntimeError):
    """The tool raised inside the sandbox.

    Deliberately not a ``SandboxError``: the decorator answers it exactly as it answers a
    tool that raised in-process, so a tool fails the same way on both paths.
    """


# Convenience alias for common use case
def airlock(
    func: Callable[P, R] | None = None,
    *,
    sandbox: bool = False,
    sandbox_required: bool = False,
    config: AirlockConfig | None = None,
    policy: SecurityPolicy | PolicyResolver | None = None,
    return_dict: bool = False,
) -> Callable[P, R | dict[str, Any]] | Callable[[Callable[P, R]], Callable[P, R | dict[str, Any]]]:
    """Functional interface for the Airlock decorator.

    Example:
        @airlock
        def my_tool(x: int) -> int:
            return x * 2

        @airlock(sandbox=True, sandbox_required=True)
        def dangerous_tool(code: str) -> str:
            # SECURITY: sandbox_required=True ensures this never runs locally
            exec(code)
            return "ok"
    """
    decorator = Airlock(
        sandbox=sandbox,
        sandbox_required=sandbox_required,
        config=config,
        policy=policy,
        return_dict=return_dict,
    )

    if func is None:
        return decorator
    return decorator(func)
