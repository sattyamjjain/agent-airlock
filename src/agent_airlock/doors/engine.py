"""The decision engine every door shares: one tool call in, one verdict out (0.14.0).

A door never runs the tool. For each tool it builds, once, an ``@Airlock``-wrapped proxy
whose signature is the tool's contract (``contract.py``) and whose body only records the
arguments it was handed. Checking a call is calling that proxy: every gate runs as it runs
for a Python tool, and

- a refusal (pre-execution, validation, anything ``_log_blocked`` logs) is ``deny``, with
  the model-facing ``reason`` and ``fix_hints`` and the operator's ``rule_id`` and layer;
- a call that reaches the body is ``allow``, or ``ask`` when the policy escalated it (an
  escalated tool, a shell ask rule, an irreversible-action approval) and names
  no approver of its own: the engine's approver grants it provisionally, so
  every later gate still runs, and the host asks the person (an ``ask`` is never returned
  for a call a later gate would refuse);
- the arguments the body received, when they differ from the call's (a secret masked, a
  path rebound to where the check looked), come back as ``updated_arguments``.

Two gates read tags on the tool's own Python function, which a proxy never carries, so no
door applies them. A policy that sets the source-to-sink gate (:data:`NOT_APPLIED_IN_A_DOOR`,
``@source`` / ``@sink``) is refused, never run without it: the engine raises
:class:`DoorPolicyError` when it is built with one (unless told to start anyway), and
refuses every call, with the reason and an audit record, while its policy sets one (a
reloaded policy file, a resolver); :meth:`DecisionEngine.policy_digest` raises too. A policy
that sets the capability gate (:data:`WARNED_IN_A_DOOR`, ``@requires``; Airlock's own
postures do) is run without it: the engine says, in a warning, that it is not applied, once
for each policy that sets it and again when a reload adds it back, and
:meth:`DecisionEngine.not_applied` names it. A copy the engine makes of a policy keeps its
class and its freeze (:func:`_rebuilt`); a subclass it cannot copy is refused.

The caller's identity comes from the engine's configuration or the serve token's
principal, never from the request. An in-process adapter (``integrations._engine_hooks``)
also hands over the ``AirlockContext`` its host set around the run (``ambient=``): the call
is then decided as ``@Airlock`` decides one under that context, with its identity, roles,
session, workspace and user ids and metadata, and inside its run (the halt latch and call
history, the data-flow taint, untrusted-output counts, ``authorize_once`` grants and
delegation chain, shared by reference); and the declarations of the tool's own function
(``tags=``, :func:`agent_airlock._tool_tags.tool_tags`) are carried onto the proxy. Any
other call joins the run its principal and ``context.session_id`` name, which the engine
keeps between calls (:mod:`.runs`), or, naming no session, belongs to no run. Audit
records go to the state directory
(``$AIRLOCK_STATE_DIR``, else ``$XDG_STATE_HOME/agent-airlock``, else
``~/.local/state/agent-airlock``), never to the working directory a hook runs in.
"""

from __future__ import annotations

import dataclasses
import hashlib
import inspect
import json
import os
import threading
import uuid
import weakref
from collections import OrderedDict
from collections.abc import Callable, Iterator, Mapping
from contextlib import contextmanager
from contextvars import ContextVar
from pathlib import Path
from typing import Any, TypeGuard

from pydantic import ValidationError

from .._base_dir import reading_under
from .._log import structlog
from .._tool_tags import tags_key
from ..config import _DEFAULT_AUDIT_LOG_PATH, AirlockConfig
from ..context import AirlockContext, get_current_context
from ..core import (
    _REFUSAL_OBSERVER,
    Airlock,
    _stand_in,
    ambient_run,
    inherit_identity_from,
    join_run,
    refusal_halt_reason,
)
from ..effect_guard import IN_PROCESS_SCOPE, RUNS_AS_ATTR, check_result
from ..exceptions import AirlockError
from ..oversight import OversightRequest, OversightResponse, OversightVerdict
from ..policy import PolicyMutationError, SecurityPolicy
from ..policy_file import PolicyFile
from ..roles import ROLES_ATTRIBUTE, merge_roles
from ..self_heal import AirlockResponse, BlockReason, handle_validation_error
from .contract import ToolContract
from .runs import RunsFull, RunStore, effect_scope, guard_key
from .schema import CheckContext, CheckRequest, Verdict
from .wire import ArgumentProblem, argument_problem

__all__ = [
    "NOT_APPLIED_IN_A_DOOR",
    "WARNED_IN_A_DOOR",
    "DecisionEngine",
    "DoorPolicyError",
    "default_state_dir",
]

logger = structlog.get_logger("agent-airlock.doors.engine")

#: How many tool contracts (and their wrapped proxies) one engine keeps, least recently
#: used first out: a client sending many schemas cannot grow it without bound.
MAX_CACHED_CONTRACTS = 512

#: How many (settings, policy digest) pairs one engine remembers having logged, for a
#: refusal of what every door refuses and, apart, for a warning about what a door does not
#: apply; oldest first out: a resolver with endless answers cannot grow either without
#: bound (one forgotten is logged again).
MAX_LOGGED_REFUSALS = 64

_CAPTURED: ContextVar[list[dict[str, Any]] | None] = ContextVar(
    "airlock_door_captured", default=None
)
_ASKED: ContextVar[list[OversightRequest] | None] = ContextVar("airlock_door_asked", default=None)
#: The digest of each policy the proxy's ``@Airlock`` was handed for a call, as it stood
#: when it was handed over (:meth:`DecisionEngine._resolve`): the first is the verdict's.
_POLICY_USED: ContextVar[list[str] | None] = ContextVar("airlock_door_policy", default=None)
#: Where a check puts the ticket of an untrusted source it admitted, for a caller that may yet
#: refuse the call and take its taint back (``ToolCallGate.acheck``, 1.3.14).
ADMITTED_SOURCE: ContextVar[list[Any] | None] = ContextVar("airlock_door_source", default=None)


@dataclasses.dataclass(frozen=True)
class _Answer:
    """What the policy resolver answered for one call: a policy (None: it gave none), or
    the exception it raised."""

    policy: SecurityPolicy | None
    error: Exception | None = None


#: The resolver's answer for the call the proxy is deciding: ``check()`` asks it once, in
#: the call's context, and the proxy's ``@Airlock`` reads the same answer (``_resolve``).
_RESOLVED: ContextVar[_Answer | None] = ContextVar("airlock_door_resolved", default=None)


@dataclasses.dataclass(frozen=True)
class _Reading:
    """One reading of a policy file, for everything one check does (1.3.10): the policy its
    load gave (or the error the file raised) and that load's ``[airlock]`` config, placed.
    Read one after the other, the two could come from two loads, a policy checked under
    another version's config."""

    engine: DecisionEngine
    policy: SecurityPolicy | None
    error: Exception | None
    config: AirlockConfig


_READING: ContextVar[_Reading | None] = ContextVar("airlock_door_reading", default=None)

PolicySource = SecurityPolicy | Callable[..., SecurityPolicy | None]

#: The ``SecurityPolicy`` settings no door applies and every door refuses, each with why and
#: what to do instead. A door checks a call through a proxy built from the tool's JSON
#: Schema, so a gate keyed to the tool's own Python function never fires there. A policy
#: that sets one is refused (:class:`DoorPolicyError`) rather than run without it.
NOT_APPLIED_IN_A_DOOR: dict[str, str] = {
    "data_flow_policy": (
        "the source-to-sink gate reads the @source / @sink tags on the tool's own Python "
        "function, and a door's proxy carries none, so the gate would never run; leave it "
        "out of a policy a door loads and set it on in-process @Airlock tools marked with "
        "@source and @sink"
    ),
}

#: The settings no door applies that a door starts under anyway, saying once where its
#: operator reads it that they are not applied there: Airlock's own postures
#: (``STRICT_POLICY``, ``READ_ONLY_POLICY``, ``CAMOUFLAGE_RESISTANT_POLICY``) set
#: ``capability_policy``, so refusing it refused the default posture in every door. Read on
#: the policy and on the config (``[airlock.capabilities]``).
WARNED_IN_A_DOOR: dict[str, str] = {
    "capability_policy": (
        "the capability gate reads the @requires capabilities declared on the tool's own "
        "Python function, and a door's tools declare none, so it is not applied here; it "
        "applies to in-process @Airlock tools marked with @requires"
    ),
}

#: The structlog event a door's warning is logged as: once for each policy that sets a
#: setting, and again after a reload adds one back.
NOT_APPLIED_EVENT = "door_setting_not_applied"


class DoorPolicyError(AirlockError):
    """The policy sets what no door applies (:data:`NOT_APPLIED_IN_A_DOOR`), or is a
    ``SecurityPolicy`` subclass a door cannot copy.

    Not a ``ValueError``: LiteLLM starts its proxy without a guardrail whose constructor
    raises a ``ValueError`` or ``TypeError``.

    Attributes:
        settings: The settings the policy sets that no door applies (empty for a class a
            door cannot copy).
        policy_class: The ``SecurityPolicy`` subclass a door could not rebuild from
            ``SecurityPolicy``'s fields; None for a refused setting.
    """

    def __init__(self, settings: tuple[str, ...] = (), *, policy_class: type | None = None) -> None:
        self.settings = settings
        self.policy_class = policy_class
        if policy_class is not None:
            name = f"{policy_class.__module__}.{policy_class.__qualname__}"
            super().__init__(
                f"the policy is a {name}, which a door cannot rebuild from SecurityPolicy's "
                "fields (its constructor takes others), so it cannot copy the policy and keep "
                "the class's own checks; give the door a SecurityPolicy, or a subclass whose "
                "constructor takes SecurityPolicy's fields"
            )
            return
        why = "; ".join(f"{name}: {NOT_APPLIED_IN_A_DOOR[name]}" for name in settings)
        super().__init__(f"the policy sets {', '.join(settings)}, which no door applies ({why})")


def _set_in(
    settings: Mapping[str, str], policy: SecurityPolicy | None, config: AirlockConfig | None
) -> tuple[str, ...]:
    """The names in ``settings`` that ``policy`` or ``config`` sets, in ``settings`` order."""
    return tuple(
        name
        for name in settings
        if any(getattr(held, name, None) is not None for held in (policy, config))
    )


def _unapplied(
    policy: SecurityPolicy | None, config: AirlockConfig | None = None
) -> tuple[str, ...]:
    """The settings every door refuses (:data:`NOT_APPLIED_IN_A_DOOR`) that ``policy`` or
    ``config`` (the ``[airlock]`` table) sets."""
    return _set_in(NOT_APPLIED_IN_A_DOOR, policy, config)


def _warned(policy: SecurityPolicy | None, config: AirlockConfig | None = None) -> tuple[str, ...]:
    """The settings a door starts under but does not apply (:data:`WARNED_IN_A_DOOR`) that
    ``policy`` or ``config`` (the ``[airlock]`` table) sets."""
    return _set_in(WARNED_IN_A_DOOR, policy, config)


def _say_not_applied(found: tuple[str, ...]) -> None:
    """Log, at warning level, that ``found`` (:data:`WARNED_IN_A_DOOR` names) are not applied:
    a door's log is where its operator reads it (stderr, ``hook.log``, an adapter's own)."""
    logger.warning(
        NOT_APPLIED_EVENT,
        settings=", ".join(found),
        why="; ".join(f"{name}: {WARNED_IN_A_DOOR[name]}" for name in found),
    )


def _digest_of(policy: SecurityPolicy | None) -> str | None:
    """``policy``'s digest, None for no policy or one whose digest cannot be worked out."""
    if policy is None:
        return None
    try:
        return policy._compute_policy_digest()
    except Exception:  # noqa: BLE001 - said without a digest rather than not at all
        return None


class _NotAppliedNotice:
    """What one door has said it does not apply, so it says each once: a bounded set of
    (settings, policy digest), oldest first out, so callers whose policies differ get one
    warning each, not one per switch between them. Cleared only when the policy source
    reloads (a ``PolicyFile``'s load) or the ``[airlock]`` table the engine follows changes:
    then a setting a reload adds back is said again. An engine and its
    :meth:`DecisionEngine.without_deferral` sibling share one, so the sibling never says it
    again."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._said: OrderedDict[tuple[str, str | None], None] = OrderedDict()
        self._load: object | None = None

    def note(
        self, found: tuple[str, ...], policy: SecurityPolicy | None, load: object | None
    ) -> None:
        """Say ``found`` unless said since ``load`` (what the source last loaded) for a
        policy with ``policy``'s digest."""
        key = (", ".join(found), _digest_of(policy)) if found else None
        with self._lock:
            if load is not self._load:
                self._load, self._said = load, OrderedDict()
            if key is None or key in self._said:
                return
            self._said[key] = None
            while len(self._said) > MAX_LOGGED_REFUSALS:
                self._said.popitem(last=False)
        _say_not_applied(found)


#: The notice a sibling engine is built to share (set only while :meth:`without_deferral`
#: builds one, so the constructor keeps its signature).
_SHARED_NOTICE: ContextVar[_NotAppliedNotice | None] = ContextVar(
    "airlock_door_shared_notice", default=None
)


def _refuse_unapplied(policy: SecurityPolicy | None, config: AirlockConfig | None = None) -> None:
    """Raise :class:`DoorPolicyError` when ``policy`` or ``config`` sets what no door
    applies."""
    found = _unapplied(policy, config)
    if found:
        raise DoorPolicyError(found)


def _without_unapplied(
    policy: SecurityPolicy | Any,
) -> tuple[SecurityPolicy | Any, tuple[str, ...]]:
    """``policy`` (when a ``SecurityPolicy``) without the settings every door refuses
    (:data:`NOT_APPLIED_IN_A_DOOR`), and their names; a resolver, a ``None`` and a policy
    that sets none of them pass through. For a caller that knows its calls could not reach
    that gate anyway (``red_team``, the benign-cost replay): the engine still refuses the
    original. No ``AirlockConfig`` field is on that list, so a config needs no copy.

    The copy is the policy in every other respect (:func:`_rebuilt`, as the engine's own
    copy is): its class, its runtime state, and its freeze, a frozen policy changed since
    ``freeze()`` included, which stays refused (``frozen_policy_digest``).

    Raises:
        DoorPolicyError: The policy is a subclass whose constructor does not take
            ``SecurityPolicy``'s fields.
    """
    if not isinstance(policy, SecurityPolicy):
        return policy, ()
    found = _unapplied(policy)
    if not found:
        return policy, ()
    return _rebuilt(policy, **dict.fromkeys(found)), found


#: The prefix of the digest a copy of a frozen policy changed after ``freeze()`` stores in
#: place of its own: no digest it works out equals it, so the copy stays refused as the
#: policy is (``frozen_policy_digest``), never frozen afresh over the change.
_CHANGED_AFTER_FREEZE = "changed-after-freeze:"

#: (1.3.11) The (host, run-scoped guards) pairs already warned that a call the host keeps
#: in no run (``check(keep_run=False)``) came under a policy setting those guards: once per
#: pair, so a reload that adds a guard is warned about again.
_WARNED_UNKEPT: set[tuple[str | None, tuple[str, ...]]] = set()

#: The policy fields whose state carries from call to call within a run or session.
_RUN_SCOPED = ("amplification_budget", "sequence_guard", "action_contradiction_gate", "run_guard")


def _warn_unkept(host: str | None, policy: SecurityPolicy | None) -> None:
    """Log once per host and set of run-scoped guards that a call kept in no run met them:
    each such call is judged as the first call of a new run that is never stored, so
    nothing they count accumulates across such calls."""
    if policy is None:
        return
    guards = tuple(name for name in _RUN_SCOPED if getattr(policy, name, None) is not None)
    if not guards or (host, guards) in _WARNED_UNKEPT:
        return
    _WARNED_UNKEPT.add((host, guards))
    logger.warning(
        "door_call_in_no_kept_run",
        host=host,
        guards=list(guards),
        note=(
            "a call naming no caller is judged as the first call of a new run that is never "
            "stored: per-run budgets, loop detection, halts, sequence traces and the learned "
            "sequence baseline do not accumulate across such calls; rate limits still count "
            "every one"
        ),
    )


def _rebuilt(source: SecurityPolicy, **changes: Any) -> SecurityPolicy:
    """A copy of ``source`` with ``changes`` to its public fields, built as ``source``'s own
    class (so a subclass's overridden ``check()`` keeps applying, never a plain
    ``SecurityPolicy`` in its place), sharing its runtime state by reference (rate-limit
    buckets, revoked grants, amplification ledgers: ``SecurityPolicy._share_state``).

    A frozen ``source`` gives a frozen copy, its digest set here rather than by
    ``freeze()``, which rebuilds as a plain ``SecurityPolicy``. A frozen ``source`` changed
    since ``freeze()`` gives a copy that does not verify either: the change is refused in
    the copy as in the policy, not frozen into it.

    Raises:
        DoorPolicyError: ``source``'s class cannot be built from ``SecurityPolicy``'s
            fields (its constructor takes others).
    """
    try:
        copy = type(source)(**{**source._public_kwargs(), **changes})
    except Exception as exc:  # noqa: BLE001 - refused by name, never rebuilt as another class
        raise DoorPolicyError(policy_class=type(source)) from exc
    copy._share_state(source)
    if source.is_frozen():
        try:
            source.verify_frozen()
        except PolicyMutationError:
            copy._frozen_digest = f"{_CHANGED_AFTER_FREEZE}{source._frozen_digest}"
        else:
            copy._frozen_digest = copy._compute_policy_digest()
    return copy


def _as_frozen(source: SecurityPolicy, copy: SecurityPolicy) -> bool:
    """Whether ``copy``, built from ``source`` by :func:`_rebuilt`, still stands for it on
    the freeze: both verify, or neither does. A frozen ``source`` changed since the copy
    was built (or put back since) needs a copy built anew."""
    if not source.is_frozen():
        return True
    try:
        source.verify_frozen()
    except PolicyMutationError:
        return copy._frozen_digest is None or copy._frozen_digest.startswith(_CHANGED_AFTER_FREEZE)
    return not (copy._frozen_digest or "").startswith(_CHANGED_AFTER_FREEZE)


def default_state_dir() -> Path:
    """Where a door keeps its audit log and pins: created owner-only on first use."""
    configured = os.environ.get("AIRLOCK_STATE_DIR")
    if configured:
        base = Path(configured)
    else:
        xdg = os.environ.get("XDG_STATE_HOME")
        base = (Path(xdg) if xdg else Path.home() / ".local" / "state") / "agent-airlock"
    base.mkdir(parents=True, exist_ok=True, mode=0o700)
    return base


def _reads_one_load(source: object) -> TypeGuard[PolicyFile]:
    """Whether a door reads ``source`` through one load per check (1.3.10): a
    :class:`~agent_airlock.policy_file.PolicyFile`, or a subclass that keeps both how it
    resolves a call (``__call__``) and the config it gives (``config``). A subclass that
    overrides either is read through them, as 1.3.9 read every resolver: one load would
    skip what the override decides."""
    if not isinstance(source, PolicyFile):
        return False
    kind = type(source)
    return all(
        inspect.getattr_static(kind, name) is inspect.getattr_static(PolicyFile, name)
        for name in ("__call__", "config")
    )


class _DeferToHost:
    """The approver a door installs when the policy names none: it grants provisionally
    and records the escalation, so the verdict is ``ask`` and the host asks the person.
    The one a door installs is recorded with ``core._stand_in`` (1.4.0), so step 2.77 never
    asks it about a refusal shadow mode would waive: the policy named no approver."""

    def __call__(self, request: OversightRequest) -> OversightResponse:
        asked = _ASKED.get()
        if asked is None:
            # Outside a door's check nothing would turn this grant into an ask.
            return OversightResponse(
                request_id=request.request_id,
                verdict=OversightVerdict.DENY,
                detail="no door is asking the host",
                approver="airlock-door:deferred-to-host",
            )
        asked.append(request)
        return OversightResponse(
            request_id=request.request_id,
            verdict=OversightVerdict.GRANT,
            detail="deferred to the host, which asks the person",
            approver="airlock-door:deferred-to-host",
        )


def _digest(value: Any) -> str:
    """The SHA-256 of ``value`` as canonical JSON; of a fixed marker for a value JSON cannot
    write (one that contains itself, keys that cannot be sorted), which is refused anyway."""
    try:
        text = json.dumps(value, sort_keys=True, separators=(",", ":"), default=str)
    except (TypeError, ValueError, RecursionError):
        text = "airlock: arguments JSON cannot write"
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


#: How a refusal of arguments readers would read differently is worded, by what was found
#: (``wire.ArgumentProblem``): the reason (``{problem}`` is what was found, never a value)
#: and the fix hint.
_READING_REFUSALS: dict[str, tuple[str, str]] = {
    "number": (
        "AIRLOCK_BLOCK: the arguments hold {problem}, which tools that read JSON numbers "
        "differently would read as different values",
        "Send the number as the shortest decimal that reads back as the same double, or as "
        "a string if its exact digits matter",
    ),
    "keys": (
        "AIRLOCK_BLOCK: the arguments hold {problem}, which tools that match keys without "
        "regard to case would read as one key",
        "Send each key in one spelling only",
    ),
    "value": (
        "AIRLOCK_BLOCK: the arguments hold {problem}, which cannot be read as JSON",
        "Send the arguments as plain JSON values",
    ),
}


def _keyed(call: AirlockContext[Any]) -> str | None:
    """The principal a door's run store, guard key and effect scope keep ``call`` under: its
    tenant (``check(tenant=)``) when set, else its identity."""
    return call._door_tenant if call._door_tenant is not None else call.agent_id


def _readable_session(session_id: str | None) -> str | None:
    """``session_id`` when the request schema admits it (``CheckContext``: at most 256
    characters), else None: a session no request could name makes no run or held entry."""
    if session_id is None:
        return None
    try:
        return CheckContext.model_validate({"session_id": session_id}).session_id
    except ValidationError:
        return None


class DecisionEngine:
    """Decides tool calls described as ``airlock.check/v1`` requests.

    Args:
        policy: A ``SecurityPolicy``, or a resolver such as ``PolicyFile`` (called per check,
            so a reloaded file applies to the next call).
        config: The ``AirlockConfig`` the gates run under; its default audit path is moved
            to the state directory. Left out, a policy-file resolver's ``[airlock]`` table
            is used and followed across reloads.
        agent_id: The caller's identity when the check names no principal.
        agent_roles: The caller's roles, for a policy's role rules.
        strict_contracts: Refuse a tool whose schema uses a keyword the contract cannot
            enforce (the default), rather than drop the keyword.
        defer_to_host: When the policy names no approver, grant an escalation provisionally
            and answer ``ask`` so the host asks the person (the default, for a door). False
            (0.15.0) leaves the policy as it is, so the escalation is refused and audited as
            a refusal: for an in-process adapter that has no person to ask.
        keep_audit_path: Leave the config's audit log where it says (0.15.0). A door moves
            a default path into the state directory, since a hook's working directory is
            not where its log belongs; an in-process framework adapter keeps it, as
            ``@Airlock`` does.
        state_dir: Overrides :func:`default_state_dir`; the audit log and tool pins live here.
        door_session_guards: Keep the sequence guard's trace per principal and session
            (the default, for a door: its principal is a credential that many sessions
            share). False (an in-process adapter, whose agent id names one agent) keeps the
            guard's own ``session_key_kind``.
        refuse_at_start: Raise :class:`DoorPolicyError` when the policy (a ``PolicyFile``'s
            last load) or the config sets what every door refuses (the default). False
            starts the engine anyway, refusing every call with the reason: for a door whose
            host runs on without it when it fails to start (a ContextForge plug-in, Claude
            Code's permission-prompt server), and for :meth:`without_deferral`.
        tags_unseen: The engine's calls carry none of the tool's own declarations, as a
            door's request carries none (the default), so it refuses what
            :data:`NOT_APPLIED_IN_A_DOOR` lists and warns of what :data:`WARNED_IN_A_DOOR`
            lists. False, for an in-process adapter that hands each call the tool's
            declarations (``check(tags=)``, ``integrations._engine_hooks.ToolCallGate``),
            applies both as ``@Airlock`` does: neither is refused nor warned of.
        rechecks_asked_calls: The caller checks a call answered ``ask`` again before it runs
            it (``ToolCallGate``: Strands' interrupt resumes through ``check()``), so the
            effect guard's record of an asked call is given back and the re-check is a
            first attempt. False, the default: a door's host asks the person and runs the
            tool without another check, so the record stays and a replay is refused.

    Raises:
        DoorPolicyError: With ``refuse_at_start`` (and ``tags_unseen``, for a setting), the
            policy, a ``PolicyFile``'s last load or
            the config sets what every door refuses (:data:`NOT_APPLIED_IN_A_DOOR`), or the
            policy is a subclass the engine cannot copy to defer an escalation to the host
            (its constructor does not take ``SecurityPolicy``'s fields). One that a resolver
            returns, or a reload adds, later refuses each call.

    A policy, a ``PolicyFile``'s last load or a config that sets what a door does not apply
    but starts under (:data:`WARNED_IN_A_DOOR`) is logged, at warning level, when the engine
    is built; one that a resolver returns, or a reload adds, when a call first meets it:
    once for each policy that sets it, until the policy source reloads. No call is refused
    for it.

    Every engine refuses arguments that readers of the same JSON would read differently
    (:func:`.wire.argument_problem`), in-process adapters' too: a tool an adapter hands on
    may be an MCP server's, whose client writes the values again for another reader.
    """

    def __init__(
        self,
        policy: PolicySource,
        *,
        config: AirlockConfig | None = None,
        agent_id: str | None = None,
        agent_roles: tuple[str, ...] = (),
        strict_contracts: bool = True,
        state_dir: Path | None = None,
        keep_audit_path: bool = False,
        defer_to_host: bool = True,
        door_session_guards: bool = True,
        _runs: RunStore | None = None,
        refuse_at_start: bool = True,
        tags_unseen: bool = True,
        rechecks_asked_calls: bool = False,
    ) -> None:
        self._source = policy
        self._tags_unseen = tags_unseen
        self._rechecks_asked = rechecks_asked_calls
        # A policy given as is, or a PolicyFile's last load, is judged here, so a door never
        # starts under what it refuses and says at once what it does not apply; another
        # resolver's policy, and a later one, per call (check()). Only a PolicyFile's .policy
        # is read: another resolver's may be anything, or raise.
        held: SecurityPolicy | None = None
        if isinstance(policy, SecurityPolicy):
            held = policy
        elif isinstance(policy, PolicyFile):
            held = policy.policy
        if refuse_at_start and tags_unseen:
            _refuse_unapplied(held)
        self.agent_id = agent_id
        self.agent_roles = tuple(agent_roles)
        self._strict = strict_contracts
        # 1.3.10: a contract reads a schema's ``pattern`` as ECMA-262 does too, since a
        # door's schema comes from a client. An in-process adapter (``ToolCallGate``) sets
        # this False before its first check, as 1.3.9 read every pattern: a Python tool's
        # schema is what pydantic generated from its annotations (an MCP server's schema
        # such an adapter hands on is read the same way; ECMA-262 for those is for 1.4.0).
        self._ecma_patterns = True
        self._keep_audit_path = keep_audit_path
        self._defer_to_host = defer_to_host
        self._state_dir = state_dir
        self._fixed_config = config is not None
        self._config_from: AirlockConfig | None = (
            None if self._fixed_config else self._file_config()
        )
        if refuse_at_start and tags_unseen:
            _refuse_unapplied(None, config or self._config_from)
        self._config = self._placed(config or self._config_from or AirlockConfig())
        self._lock = threading.Lock()
        self._logged_refusals: OrderedDict[tuple[str, str | None], None] = OrderedDict()
        self._tools: OrderedDict[tuple[Any, ...], tuple[ToolContract, Callable[..., Any]]] = (
            OrderedDict()
        )
        # A source policy's deferral copy, and the source's digest when it was copied.
        self._derived: dict[int, tuple[weakref.ref[SecurityPolicy], SecurityPolicy, str]] = {}
        self._runs = _runs if _runs is not None else RunStore(guard_keys=door_session_guards)
        if refuse_at_start and held is not None:
            # A subclass the door cannot copy to defer to the host is refused now, by name
            # (DoorPolicyError), rather than on every call as a failed resolver.
            self._with_deferral(held)
        self._notice = _SHARED_NOTICE.get() or _NotAppliedNotice()
        self._notice.note(self._warned(held, config or self._config_from), held, self._load())

    def _warned(
        self, policy: SecurityPolicy | None, config: AirlockConfig | None = None
    ) -> tuple[str, ...]:
        """What this engine says it does not apply (:func:`_warned`); nothing for one whose
        calls carry the tool's declarations, which applies it."""
        return _warned(policy, config) if self._tags_unseen else ()

    def _unapplied(
        self, policy: SecurityPolicy | None, config: AirlockConfig | None = None
    ) -> tuple[str, ...]:
        """What this engine refuses (:func:`_unapplied`); nothing for one whose calls carry
        the tool's declarations, which applies it."""
        return _unapplied(policy, config) if self._tags_unseen else ()

    # -- configuration ------------------------------------------------------------------

    @property
    def config(self) -> AirlockConfig:
        """The configuration a check runs under: inside :meth:`_one_reading`, that reading's
        (a policy file's ``[airlock]`` table from the load its policy came from), else the
        one the engine follows now."""
        reading = _READING.get()
        if reading is not None and reading.engine is self:
            return reading.config
        return self._config

    @config.setter
    def config(self, value: AirlockConfig) -> None:
        """Set the configuration the engine follows, as assigning the attribute did before
        1.3.10: it holds until a policy file loads another ``[airlock]`` table (a config
        passed to the engine is never replaced), and a check already in progress keeps the
        one it read. Proxies built under the replaced one are dropped, so the next check of
        every tool runs under it."""
        with self._lock:
            self._config = value
            self._tools.clear()

    @contextmanager
    def _one_reading(self, *, refresh: bool = True) -> Iterator[None]:
        """Read the policy source once for everything inside (1.3.10; private until a minor
        release): a check, and a door's own readings around it, use one load of a policy
        file, its policy and its ``[airlock]`` config together, however often the file
        changes meanwhile. Nested uses share the outer reading. A policy, a fixed config,
        a resolver that is no :class:`~agent_airlock.policy_file.PolicyFile`, or a subclass
        that overrides ``__call__`` or ``config`` (:func:`_reads_one_load`) is read as
        before: with ``refresh``, its ``[airlock]`` table is followed first
        (``_refresh_config``); ``check()`` passes False, since it asks such a resolver
        once, in the call's context, and follows the table from that answer."""
        held = _READING.get()
        if held is not None and held.engine is self:
            yield
            return
        reading = self._read_source(refresh)
        if reading is None:
            yield
            return
        token = _READING.set(reading)
        try:
            yield
        finally:
            _READING.reset(token)

    def _read_source(self, refresh: bool = True) -> _Reading | None:
        source = self._source
        if self._fixed_config or not _reads_one_load(source):
            if refresh:
                self._refresh_config()
            return None
        try:
            loaded = source._current_load()
        except Exception as exc:  # noqa: BLE001 - the check refuses it as the resolver's failure
            return _Reading(engine=self, policy=None, error=exc, config=self._config)
        with self._lock:
            if loaded.config is self._config_from:
                return _Reading(engine=self, policy=loaded.policy, error=None, config=self._config)
            placed = self._placed(loaded.config or AirlockConfig())
            if source.loaded is loaded:
                # The newest load: the engine follows it. An older one (another check read
                # the file again since) serves this check only.
                self._config_from = loaded.config
                self._config = placed
                self._tools.clear()
                logger.info("door_config_reloaded")
        return _Reading(engine=self, policy=loaded.policy, error=None, config=placed)

    @property
    def state_dir(self) -> Path:
        """Where the audit log (for a door) and the tool pins live, created on first use:
        an in-process adapter that keeps its audit path never creates it."""
        if self._state_dir is None:
            self._state_dir = default_state_dir()
        return self._state_dir

    def _placed(self, config: AirlockConfig) -> AirlockConfig:
        """``config`` with its default audit log moved into the state directory."""
        if config.audit_log_path is _DEFAULT_AUDIT_LOG_PATH and not self._keep_audit_path:
            return dataclasses.replace(config, audit_log_path=self.state_dir / "audit.jsonl")
        return config

    def _file_config(self) -> AirlockConfig | None:
        """The ``[airlock]`` table of a policy-file resolver's last good load, if any."""
        if isinstance(self._source, SecurityPolicy):
            return None
        config = getattr(self._source, "config", None)
        return config if isinstance(config, AirlockConfig) else None

    def _load(self) -> object | None:
        """What the policy source last loaded, for the notice to clear on a reload: a
        ``PolicyFile``'s last load, else the ``[airlock]`` table this engine follows (None
        for a policy given as is, or a resolver with none)."""
        if isinstance(self._source, PolicyFile):
            return self._source.loaded
        return self._config_from

    def _refresh_config(self, asked: _Answer | None = None) -> None:
        """Follow a reloaded policy file's ``[airlock]`` table: the proxies are rebuilt
        under it, so filesystem, network and other config settings apply after a reload
        too. A config passed to the engine stays fixed. ``asked``: the resolver's answer
        for the call being checked, so it is not asked again (a resolver reloads a changed
        file when called)."""
        if self._fixed_config:
            return
        reading = _READING.get()
        if reading is not None and reading.engine is self:
            return  # one load's policy and table, read together (_one_reading)
        if asked is None:
            try:
                self._current(None)  # a resolver reloads a changed file when called
            except Exception:  # noqa: BLE001 - the call itself refuses a failing resolver
                return
        elif asked.error is not None:
            return
        current = self._file_config()
        if current is self._config_from:
            return
        with self._lock:
            if current is not self._config_from:
                self._config_from = current
                self._config = self._placed(current or AirlockConfig())
                self._tools.clear()
                logger.info("door_config_reloaded")

    def warm(self) -> None:
        """Do now the once-per-process work the first decision would otherwise pay for.

        The startup-hook walk (step 0.5) reads every ``RECORD`` in the site directories once
        per process, on the first call; a long-running door calls this before it accepts
        one, so no tool call waits on it. It decides nothing and touches no policy state. A
        walk that fails is logged and left to the first call, which meets it as it would
        have without this.
        """
        if self.config.startup_hook_check == "off":
            return
        from ..runtime.startup_hooks import process_startup_hook_report

        try:
            process_startup_hook_report(
                self.config.startup_hook_allowlist, self.config.startup_hook_import_owners
            )
        except Exception as exc:  # noqa: BLE001 - the first call meets the same failure
            logger.warning("door_warm_failed", error=type(exc).__name__)

    def without_deferral(self) -> DecisionEngine:
        """A sibling engine on the same policy, config and identity that refuses an
        escalation with no approver instead of answering ``ask``: for a protocol that has no
        way to ask a person (AuthZEN, OWASP ACS), whose refusal is then audited as one."""
        token = _SHARED_NOTICE.set(self._notice)  # it says nothing this engine has said
        try:
            return DecisionEngine(
                self._source,
                config=self.config if self._fixed_config else None,
                agent_id=self.agent_id,
                agent_roles=self.agent_roles,
                strict_contracts=self._strict,
                state_dir=self._state_dir,
                keep_audit_path=self._keep_audit_path,
                defer_to_host=False,
                door_session_guards=self._runs.guard_keys,
                _runs=self._runs,
                # Built lazily, maybe after a reload added what every door refuses: it
                # refuses each call with the reason (check()), as this engine does, rather
                # than fail to build.
                refuse_at_start=False,
                tags_unseen=self._tags_unseen,
                rechecks_asked_calls=self._rechecks_asked,
            )
        finally:
            _SHARED_NOTICE.reset(token)

    def end_run(self, session_id: str, *, principal: str | None = None) -> None:
        """Drop the run ``session_id`` names for ``principal`` (else the engine's
        ``agent_id``), when the host knows the session is over. A later call naming it
        starts a new run."""
        self._runs.end(principal or self.agent_id, session_id)

    def checks_paths(self) -> bool:
        """Whether this engine's configuration checks filesystem paths (step 3), after
        following a reloaded policy file: only then does where a relative path points
        matter to a door."""
        with self._one_reading():
            return self.config.filesystem_policy is not None

    # -- policy -------------------------------------------------------------------------

    def policy_digest(self) -> str | None:
        """The digest of the policy the next check would use (None: the resolver gave none).

        Raises:
            DoorPolicyError: The policy or the ``[airlock]`` table sets what no door applies,
                so every check is refused: a door is not ready (``GET /v1/contract``).
        """
        self._refresh_config()
        source = self._current(None)
        found = self._unapplied(source, self.config)
        if found:
            raise DoorPolicyError(found)
        return source._compute_policy_digest() if source is not None else None

    def not_applied(self) -> tuple[str, ...]:
        """The settings the policy the next check would use, or the ``[airlock]`` table,
        sets that this door starts under but does not apply (:data:`WARNED_IN_A_DOOR`), as
        ``GET /v1/contract`` names them; a reload that adds one is logged here too.

        Raises:
            Exception: Whatever the policy resolver raises.
        """
        self._refresh_config()
        current = self._current(None)
        found = self._warned(current, self.config)
        self._notice.note(found, current, self._load())
        return found

    def _current(self, context: AirlockContext[Any] | None) -> SecurityPolicy | None:
        if isinstance(self._source, SecurityPolicy):
            return self._source
        reading = _READING.get()
        if reading is not None and reading.engine is self:
            if reading.error is not None:
                raise reading.error
            return reading.policy
        return self._source(context)

    def _resolve(self, context: AirlockContext[Any] | None = None) -> SecurityPolicy | None:
        answer = _RESOLVED.get()
        if answer is None:
            source = self._current(context)
        else:
            # check() asked the resolver once, in the call's context: the same answer, or
            # the same failure (@Airlock refuses it as policy_resolver_error).
            source = answer.policy
            if answer.error is not None:
                raise answer.error
        if source is None:
            return None
        # check() refuses such a call by name first (_unapplied_refusal); this is the
        # backstop for a policy no check() read, raised to @Airlock, which refuses the call
        # as a failed resolver (policy_resolver_error).
        found = self._unapplied(source)
        if found:
            raise DoorPolicyError(found)
        used = _POLICY_USED.get()
        if used is None or used:
            return self._with_deferral(source)
        policy, digest = self._deferred(source)
        used.append(digest)
        return policy

    def _with_deferral(self, source: SecurityPolicy) -> SecurityPolicy:
        """The policy a call through the proxy is handed (:meth:`_deferred`)."""
        return self._deferred(source)[0]

    def _deferred(self, source: SecurityPolicy) -> tuple[SecurityPolicy, str]:
        """``source``, or, when it names no approver of its own, a copy whose approver
        defers to the host. One copy per source policy (:func:`_rebuilt`: ``source``'s own
        class, its freeze, a change since ``freeze()`` still refused), sharing the source's
        runtime state by reference (``SecurityPolicy._share_state``), so a resolver that
        alternates between policies, or a reloaded one, never hands a call a fresh bucket.
        A frozen source is verified at each call, as ``@Airlock`` verifies it: a change
        since ``freeze()`` made after the copy was built is refused in a copy built anew
        (``frozen_policy_digest``), not decided by the copy built before it.

        Returns:
            The policy and the digest of the policy it stands for: the source's, as it was
            when its copy was built (a copy goes on deciding as built), else as it is now.
            A verdict names that digest: the policy that decided the call.

        Raises:
            DoorPolicyError: ``source`` is a subclass whose constructor does not take
                ``SecurityPolicy``'s fields: refused when the engine is built, and as a
                failed resolver for a policy a resolver returns.
        """
        if source.approver is not None or not self._defer_to_host:
            return source, source._compute_policy_digest()
        entry = self._derived.get(id(source))
        if entry is not None and entry[0]() is source and _as_frozen(source, entry[1]):
            return entry[1], entry[2]
        with self._lock:
            digest = source._compute_policy_digest()
            derived = _rebuilt(source, approver=_stand_in(_DeferToHost()))
            self._derived = {k: v for k, v in self._derived.items() if v[0]() is not None}
            self._derived[id(source)] = (weakref.ref(source), derived, digest)
            return derived, digest

    # -- tools --------------------------------------------------------------------------

    def _tool(
        self,
        name: str,
        schema: Mapping[str, Any] | None,
        tags: Mapping[str, Any] | None = None,
    ) -> tuple[ToolContract, Any]:
        contract = ToolContract._built(
            name, schema, strict=self._strict, ecma_patterns=self._ecma_patterns
        )
        tags = dict(tags or {})
        key = (name, contract.digest, tags_key(tags))
        config = self.config
        with self._lock:
            # The cache holds proxies built under the config the engine follows; a check
            # whose reading has another (a load since replaced) builds its own.
            current = config is self._config
            cached = self._tools.get(key) if current else None
            if cached is not None:
                self._tools.move_to_end(key)
                return cached
            body = self._body(contract, tags)
            wrapped = Airlock(policy=self._resolve, config=config)(body)
            if current:
                self._tools[key] = (contract, wrapped)
                while len(self._tools) > MAX_CACHED_CONTRACTS:
                    self._tools.popitem(last=False)
            return contract, wrapped

    @staticmethod
    def _body(contract: ToolContract, tags: Mapping[str, Any]) -> Callable[..., Any]:
        """The proxy for ``contract``: it records the arguments it is handed and carries the
        schema's roles and the tool's own declarations (``tags``; a role there wins over
        the schema's, except that a ``path_segment`` role in either stands)."""

        result = check_result(tags.get(RUNS_AS_ATTR, ()))  # it never runs the tool

        def body(**kwargs: Any) -> str:
            captured = _CAPTURED.get()
            if captured is not None:
                call = get_current_context()
                shadow = list(call._shadow_refusals) if call is not None else []
                effect = call._effect if call is not None else None
                source = call._flow_ticket if call is not None else None
                captured.append(
                    {
                        "arguments": dict(kwargs),
                        "shadow": shadow,
                        "effect": effect,
                        "source": source,
                    }
                )
            return result

        proxy: Any = body
        proxy.__name__ = contract.name
        proxy.__qualname__ = contract.name
        proxy.__signature__ = contract.signature
        proxy.__annotations__ = {
            name: param.annotation for name, param in contract.signature.parameters.items()
        }
        for attribute, value in tags.items():
            setattr(proxy, attribute, value)
        setattr(proxy, ROLES_ATTRIBUTE, merge_roles(contract.roles, tags.get(ROLES_ATTRIBUTE, {})))
        return body

    # -- refusals no gate audited --------------------------------------------------------

    def audit_refusal(self, tool: str, verdict: Verdict, *, principal: str | None = None) -> None:
        """Write the audit record of a refusal no gate wrote: a schema the check cannot
        build, arguments refused before the gates, a check that failed, or a door's own
        refusal (a pin mismatch, a relative path, an unreadable payload), with the verdict's
        policy digest when it names one. Never raises."""
        from ..audit import AuditLogger

        config = self.config
        try:
            AuditLogger(
                config.audit_log_path if config.enable_audit_log else None,
                config.enable_audit_log,
            ).log(
                tool,
                blocked=True,
                block_reason=verdict.block_reason or "policy_indeterminate",
                agent_id=principal or self.agent_id,
                error=verdict.reason,
                rule_id=verdict.rule_id,
                policy_layer=verdict.policy_layer or "contract",
                policy_digest=verdict.policy_digest,
            )
        except Exception as exc:  # noqa: BLE001 - the refusal stands without its record
            logger.error("door_refusal_unaudited", tool=tool, error_type=type(exc).__name__)

    # -- checks -------------------------------------------------------------------------

    def _ask(self, call: AirlockContext[Any]) -> _Answer:
        """The resolver's answer for the call, asked once, inside the context the proxy
        runs in (``call``, passed and entered), so one that answers by caller is judged on
        this caller's policy whether it reads its argument or ``get_current_context()``.
        A failure is kept, for the proxy's ``@Airlock`` to refuse (``_resolve``)."""
        try:
            with call:
                return _Answer(self._current(call))
        except Exception as exc:  # noqa: BLE001 - kept and refused by the call's own check
            return _Answer(None, exc)

    def _unapplied_refusal(
        self, answer: _Answer, request_id: str, input_digest: str
    ) -> Verdict | None:
        """The refusal of every call while the policy or the ``[airlock]`` table sets what
        every door refuses (an engine started anyway, a reload that added it, a resolver's
        answer for this call), naming the policy's digest; None otherwise, and always None
        for an engine whose calls carry the tool's declarations (``tags_unseen=False``).
        What a door does not apply but starts under is logged once instead
        (:class:`_NotAppliedNotice`)."""
        current = answer.policy
        read = answer.error is None
        self._notice.note(self._warned(current, self.config), current, self._load())
        found = self._unapplied(current, self.config)
        if not found:
            if read and self._logged_refusals:
                # Read and refused nothing: a later refusal is logged again.
                with self._lock:
                    self._logged_refusals.clear()
            return None
        names = ", ".join(found)
        digest = _digest_of(current)
        self._log_refusal(names, digest)
        return Verdict(
            request_id=request_id,
            decision="deny",
            reason=f"AIRLOCK_BLOCK: Airlock's policy sets {names}, which no door applies, so "
            "every call is refused until the operator removes it",
            fix_hints=[f"The operator must remove {names} from the policy this door loads"],
            block_reason="policy_indeterminate",
            rule_id="door_policy_unapplied",
            policy_layer="contract",
            retryable=False,
            policy_digest=digest,
            input_digest=input_digest,
        )

    def _log_refusal(self, names: str, digest: str | None) -> None:
        """Log that ``names`` refuse every call, once for each (settings, policy digest)
        until a call's policy, read, sets none of them: so "refused, allowed, refused again"
        logs twice, and each resolver answer that differs is logged. A resolver that fails
        clears nothing. Every refused call still gets its verdict and audit record."""
        key = (names, digest)
        with self._lock:
            if key in self._logged_refusals:
                return
            self._logged_refusals[key] = None
            while len(self._logged_refusals) > MAX_LOGGED_REFUSALS:
                self._logged_refusals.popitem(last=False)
        logger.error("door_policy_unapplied", settings=names, policy_digest=digest)

    def check(
        self,
        request: CheckRequest | Mapping[str, Any],
        *,
        principal: str | None = None,
        ambient: AirlockContext[Any] | None = None,
        tags: Mapping[str, Any] | None = None,
        session_names_identity: bool = False,
        tenant: str | None = None,
        resumed: bool = False,
        base_dir: str | None = None,
        keep_run: bool = True,
    ) -> Verdict:
        """Decide one call.

        Args:
            request: An ``airlock.check/v1`` request.
            principal: The caller's identity (a serve token's principal), else the
                engine's ``agent_id``.
            ambient: For an in-process adapter only: the ``AirlockContext`` its host set
                around the run. The call takes its identity, roles and ids as ``@Airlock``
                takes them from such a context, reads its metadata (token claims, transport
                declaration, budget tags), and runs inside it as its run when it is one (not
                naming a different agent). A door outside the caller's process passes none.
            tags: The declarations of the tool's own function and object
                (:func:`agent_airlock._tool_tags.tool_tags`), for an adapter that can see
                them: carried onto the proxy, so ``@requires``, ``@source`` / ``@sink``,
                ``@lease_scoped``, ``@reversibility`` and argument roles apply (the
                policy's ``data_flow_policy`` and ``capability_policy`` only in an engine
                built with ``tags_unseen=False``).
            session_names_identity: For a gateway whose request names no session of its
                own: the request's ``session_id`` names an identity (a LiteLLM virtual key,
                a ContextForge user), which many runs share, not a run, or is absent (no
                key, no user). The call is decided in a run of its own, as 1.3.9 decided
                every door call: nothing it does halts or carries to another call. The
                session still keys the session-scoped guards (``runs.guard_key``) and the
                effect guard's records.
            tenant: The credential the call's run, its bounds, the session-scoped guards'
                key and the effect records are kept under, when it is not the identity
                the policy sees (a LiteLLM virtual key: each key's sessions and records
                are its own, while the policy still sees ``airlock_agent_id``). Defaults to
                the principal.
            resumed: The caller checks again a call a person was asked about, and runs it
                if they approved (a Strands interrupt's resume): an ``ask`` keeps the
                call's effect record, so its run is recorded and a replay refused, where an
                engine built with ``rechecks_asked_calls`` gives an asked call's record
                back. The caller withdraws it (``withdraw_admission``) if the person
                refuses.
            base_dir: (1.3.10) The directory the host opens the call's relative paths in,
                as the door's host named it (a hook's working directory), never read from
                the request. Every reader of a path argument reads a relative one there
                (``_base_dir``); an empty or relative one names none, and a relative path a
                reader needs is then refused. None keeps the base directory set around
                the call: every door sets it there (``_base_dir.reading_under``), so an
                engine subclass that overrides this method reads under it too. With none
                set (``airlock check``, ``airlock run``, the in-process adapters) a relative
                path is read from this process's working directory, as ``@Airlock`` reads
                it.
            keep_run: False (1.3.11) for a call that names no one to keep a run under
                (a LiteLLM call whose caller names no user, issued key, team, JWT subject
                or verified bearer, a ContextForge call naming no user), with
                ``session_names_identity``: besides its run of its own, its session-scoped
                guards (amplification, sequence, contradiction) judge it as the first call
                of a new run, on state of its own that is never stored, so one such
                caller's calls refuse no other's and evict no kept run's state. So nothing
                a run accumulates accumulates across such calls: the amplification budget
                sees one call, the run guard finds no loop and its halt reaches no later
                call, and a learned sequence baseline learns nothing from them (it judges
                them only by a first-call row stored under the door's own key, which no
                1.3.11 call writes, so in practice it never flags one). The policy's rate
                limits still count every such call, in the buckets the policy shares.
                Logged once per host and set of run-scoped guards in the policy.

        Raises:
            pydantic.ValidationError: ``request`` is not an ``airlock.check/v1`` request.
        """
        if not isinstance(request, CheckRequest):
            request = CheckRequest.model_validate(request)
        # 1.3.10: one load of a policy file for the whole check (_one_reading); a resolver
        # that is not read that way is asked once below, in the call's context (_ask).
        with self._one_reading(refresh=False):
            return self._check(
                request,
                principal=principal,
                ambient=ambient,
                tags=tags,
                session_names_identity=session_names_identity,
                tenant=tenant,
                resumed=resumed,
                base_dir=base_dir,
                keep_run=keep_run,
            )

    def _check(
        self,
        request: CheckRequest,
        *,
        principal: str | None,
        ambient: AirlockContext[Any] | None,
        tags: Mapping[str, Any] | None,
        session_names_identity: bool,
        tenant: str | None,
        resumed: bool,
        base_dir: str | None,
        keep_run: bool = True,
    ) -> Verdict:
        own_run = session_names_identity  # with no session, no run at all
        request_id = request.request_id or uuid.uuid4().hex
        input_digest = _digest({"tool": request.tool.name, "arguments": request.arguments})
        # The one context the call is decided in: the resolver is asked in it, once (the
        # config follows a reload from that answer, and the proxy's @Airlock reads it), a
        # refusal before the gates is recorded against its agent, and the proxy runs in
        # it, joined to its run only once nothing before the gates has refused the call.
        try:
            call = self._context_for(request, principal, ambient)
        except Exception as exc:  # noqa: BLE001 - a check that failed never allows
            refused = self._check_failed(request, exc, request_id, input_digest)
            self.audit_refusal(request.tool.name, refused, principal=principal)
            return refused
        recorded = call.agent_id
        call._door_tenant = tenant
        call._door_unkept = own_run and not keep_run
        answer = self._ask(call)
        if call._door_unkept:
            _warn_unkept(request.host, answer.policy)
        self._refresh_config(answer)
        unapplied = self._unapplied_refusal(answer, request_id, input_digest)
        if unapplied is not None:
            # Halts nothing: every call is refused while the policy stands, and the session
            # goes on once the operator has fixed it.
            self.audit_refusal(request.tool.name, unapplied, principal=recorded)
            return unapplied
        # A refusal below, made outside the proxy, halts the call's run as one the proxy
        # made would (_refused_outside).
        problem = argument_problem(request.arguments)
        if problem is not None:
            refused = self._unreadable(problem, request_id, input_digest)
            logger.warning("door_reading_refused", tool=request.tool.name, problem=problem[1])
            return self._refused_outside(request, refused, call, ambient, answer, own_run=own_run)
        try:
            contract, wrapped = self._tool(request.tool.name, request.tool.input_schema, tags)
        except Exception as exc:  # noqa: BLE001 - a schema that does not build is refused
            logger.error(
                "door_contract_refused",
                tool=request.tool.name,
                error_type=type(exc).__name__,
                error=str(exc),
            )
            refused = Verdict(
                request_id=request_id,
                decision="deny",
                reason=f"AIRLOCK_BLOCK: tool {request.tool.name!r} has an input schema the "
                "check cannot enforce, so the call is refused",
                fix_hints=["The operator must fix the tool's input schema"],
                block_reason="validation_error",
                rule_id="contract",
                policy_layer="contract",
                retryable=False,
                input_digest=input_digest,
            )
            return self._refused_outside(request, refused, call, ambient, answer, own_run=own_run)
        try:
            contract.check_extras(request.arguments)
        except ValidationError as exc:
            # Before the call: refused here, it spends no rate token and records no effect.
            refusal = handle_validation_error(exc, contract.name)
            logger.warning("door_arguments_refused", tool=request.tool.name)
            refused = self._denied([refusal], request_id, input_digest, None)
            return self._refused_outside(request, refused, call, ambient, answer, own_run=own_run)
        limits = contract.limit_violations(request.arguments)
        if limits:
            # The schema's own x-airlock limits, before any gate spends a token.
            refused = Verdict(
                request_id=request_id,
                decision="deny",
                reason=f"AIRLOCK_BLOCK: {'; '.join(limits)}, so the call is refused",
                fix_hints=[
                    "Send a smaller value, or a URL on a host the tool's schema allows "
                    "(its x-airlock limits)"
                ],
                block_reason="validation_error",
                rule_id="x-airlock",
                policy_layer="contract",
                retryable=True,
                input_digest=input_digest,
            )
            logger.warning("door_limits_refused", tool=request.tool.name, count=len(limits))
            return self._refused_outside(request, refused, call, ambient, answer, own_run=own_run)
        joined = False
        try:
            self._join_run(call, request, ambient, own_run)
            joined = True
            if base_dir is None:
                return self._run(
                    request, contract, wrapped, request_id, input_digest, call, answer, resumed
                )
            with reading_under(base_dir):
                return self._run(
                    request, contract, wrapped, request_id, input_digest, call, answer, resumed
                )
        except RunsFull as exc:
            refused = self._runs_full(request, exc, request_id, input_digest)
            self.audit_refusal(request.tool.name, refused, principal=call.agent_id)
            return refused
        except Exception as exc:  # noqa: BLE001 - a check that failed never allows
            refused = self._check_failed(request, exc, request_id, input_digest)
            return self._refused_outside(
                request, refused, call, ambient, answer, joined=joined, own_run=own_run
            )

    def _refused_outside(
        self,
        request: CheckRequest,
        refused: Verdict,
        call: AirlockContext[Any],
        ambient: AirlockContext[Any] | None,
        answer: _Answer,
        *,
        joined: bool = False,
        own_run: bool = False,
    ) -> Verdict:
        """Audit a refusal ``check()`` made outside the proxy, and halt the call's run when
        the policy's ``RunGuard`` says so (``core.refusal_halt_reason``), as ``@Airlock``
        halts its run on a refusal. A run the call has not joined yet is joined to halt it.
        The refusal stands whatever the halt does."""
        self.audit_refusal(request.tool.name, refused, principal=call.agent_id)
        try:
            halt = refusal_halt_reason(answer.policy, request.tool.name, refused.block_reason)
            if halt is not None:
                if not joined:
                    try:
                        self._join_run(call, request, ambient, own_run)
                    except RunsFull:
                        # The principal's halts fill its bound: holding one more would
                        # break it, and the session is refused until a halt expires.
                        logger.warning("door_halt_not_held", tool=request.tool.name)
                        return refused
                call._run_state.halt(halt)
                logger.warning("run_halted", function=request.tool.name, halt_reason=halt)
        except Exception as exc:  # noqa: BLE001 - the refusal stands without the halt
            logger.error("door_halt_failed", tool=request.tool.name, error_type=type(exc).__name__)
        return refused

    def halt_on_refusal(
        self,
        tool: str,
        block_reason: str | None,
        *,
        principal: str | None = None,
        session_id: str | None = None,
        run: AirlockContext[Any] | None = None,
        tenant: str | None = None,
        metadata: Mapping[str, Any] | None = None,
        ambient: AirlockContext[Any] | None = None,
    ) -> None:
        """Halt the run ``principal`` (else the engine's agent) and ``session_id`` name when
        the policy's ``RunGuard`` says a refusal of ``tool`` with ``block_reason`` halts it:
        for a refusal a door makes before or after ``check()`` (an unknown or app-only
        tool, a pin mismatch, a relative path), as ``check()`` does for its own. ``run``,
        the host's context an in-process adapter's call is decided in as its run
        (``ToolCallGate.host_run``), is halted in place of the engine's own. A call that
        names no session and has no such run belongs to no run, so nothing is halted.
        The resolver is asked in the context ``check()`` decides a call in: ``metadata``,
        the request's, and ``ambient`` (else ``run``), the host's context (``_call_context``).
        Never raises. A session the request schema would refuse (over 256 characters)
        names no run: nothing is made or held for it."""
        session_id = _readable_session(session_id)
        if run is None and session_id is None:
            return
        try:
            call = self._call_context(
                principal, session_id, metadata, ambient if ambient is not None else run
            )
            halt = refusal_halt_reason(self._ask(call).policy, tool, block_reason)
            if halt is None:
                return
            if run is not None:
                run._run_state.halt(halt)
            elif session_id is not None:
                try:
                    self._runs.run(tenant or call.agent_id, session_id)._run_state.halt(halt)
                except RunsFull:  # as in _refused_outside: the session is refused anyway
                    logger.warning("door_halt_not_held", tool=tool)
                    return
            logger.warning("run_halted", function=tool, halt_reason=halt)
        except Exception as exc:  # noqa: BLE001 - the refusal stands without the halt
            logger.error("door_halt_failed", tool=tool, error_type=type(exc).__name__)

    def withdraw_admission(
        self,
        tool_call_id: str | None,
        *,
        principal: str | None = None,
        session_id: str | None = None,
        tenant: str | None = None,
    ) -> None:
        """A door refused a call ``check()`` had just allowed (its own reading of the
        arguments): give back the effect guard's record of it, since it never ran, so a
        retry under its ``tool_call_id`` is a first attempt rather than a replay. Only
        right after that allow: a call admitted before would have been refused as a
        replay. Never raises."""
        if not tool_call_id:
            return
        try:
            ticket = self._runs.withdraw_effect(
                tenant or principal or self.agent_id, _readable_session(session_id), tool_call_id
            )
        except Exception as exc:  # noqa: BLE001 - the refusal stands without it
            logger.error("door_withdraw_failed", error_type=type(exc).__name__)
            return
        _give_back(ticket)

    def _check_failed(
        self,
        request: CheckRequest,
        exc: Exception,
        request_id: str,
        input_digest: str,
    ) -> Verdict:
        """The refusal of a call Airlock could not check (rule ``door_error``)."""
        logger.error(
            "door_check_failed",
            tool=request.tool.name,
            error_type=type(exc).__name__,
            error=str(exc),
        )
        refused = Verdict(
            request_id=request_id,
            decision="deny",
            reason="AIRLOCK_BLOCK: Airlock could not check this call, so it is refused",
            fix_hints=["The operator can find the error in Airlock's log"],
            block_reason="policy_indeterminate",
            rule_id="door_error",
            retryable=False,
            input_digest=input_digest,
        )
        return refused

    @staticmethod
    def _runs_full(
        request: CheckRequest, exc: RunsFull, request_id: str, input_digest: str
    ) -> Verdict:
        """The refusal of a session no run can be made for (rule ``door_runs_full``): the
        principal's halted sessions fill the holds table's bound (``runs.RunsFull``)."""
        logger.warning("door_runs_full", tool=request.tool.name, principal=exc.principal)
        return Verdict(
            request_id=request_id,
            decision="deny",
            reason=(
                "AIRLOCK_BLOCK: no new session is opened while this principal's halted "
                "sessions fill the bound a new session needs"
            ),
            fix_hints=[
                "Continue in an existing session",
                "Wait until one of this principal's halted sessions expires: a halt lasts a "
                "day from when it was set",
            ],
            block_reason="rate_limit",
            rule_id="door_runs_full",
            retryable=True,
            input_digest=input_digest,
        )

    @staticmethod
    def _unreadable(problem: ArgumentProblem, request_id: str, input_digest: str) -> Verdict:
        """The refusal of arguments readers would read differently (rule ``number_reading``)."""
        reason, hint = _READING_REFUSALS[problem[0]]
        return Verdict(
            request_id=request_id,
            decision="deny",
            reason=reason.format(problem=problem[1]),
            fix_hints=[hint],
            block_reason="validation_error",
            rule_id="number_reading",
            policy_layer="contract",
            retryable=True,
            input_digest=input_digest,
        )

    def _context_for(
        self,
        request: CheckRequest,
        principal: str | None,
        ambient: AirlockContext[Any] | None = None,
    ) -> AirlockContext[Any]:
        """The context a call is decided in, which its resolver is asked in and its proxy
        runs in: the door's identity and the request's session and metadata. With an
        in-process ``ambient`` context, also what ``@Airlock`` takes from one
        (``core.inherit_identity_from``) and its metadata under the door's. Its run is
        joined later (:meth:`_join_run`), once nothing before the gates refused the call."""
        metadata = dict(request.context.metadata)
        if request.context.tool_call_id is not None:
            metadata["tool_call_id"] = request.context.tool_call_id
        return self._call_context(principal, request.context.session_id, metadata, ambient)

    def _call_context(
        self,
        principal: str | None,
        session_id: str | None,
        metadata: Mapping[str, Any] | None,
        ambient: AirlockContext[Any] | None,
    ) -> AirlockContext[Any]:
        """The door's identity, the session and metadata, and with an in-process
        ``ambient`` context what ``@Airlock`` takes from one and its metadata under the
        door's: the one rule ``check()`` and ``halt_on_refusal`` build a call's context by,
        so a resolver answers a halt as it answered the call."""
        call: AirlockContext[Any] = AirlockContext(
            agent_id=principal or self.agent_id,
            roles=list(self.agent_roles),
            session_id=session_id,
            metadata=dict(metadata or {}),
        )
        if ambient is not None:
            inherit_identity_from(call, ambient)
            call.metadata = {**ambient.metadata, **call.metadata}
        return call

    def _join_run(
        self,
        call: AirlockContext[Any],
        request: CheckRequest,
        ambient: AirlockContext[Any] | None,
        own_run: bool = False,
    ) -> None:
        """Join ``call`` to its run: the in-process ``ambient`` context when it is the call's
        run (``core.ambient_run``); else, as with no context around the call, the run the
        principal and the request's session name (:class:`.runs.RunStore`), or, with no
        session, none: ``_not_a_run`` makes the proxy's call runless. Shared by reference
        (``core.join_run``). A door's runless call still keys the session-scoped guards on
        its principal (``runs.guard_key(principal, None)``), so one principal's calls never
        spend another's amplification budget nor trip another's contradiction gate. An
        ``ambient`` context that is not the call's run (it names another agent, or belongs
        to no run) still lends its delegation ceiling, as ``delegation.ceiling_chain`` reads
        the context set around an ``@Airlock`` call. With ``own_run`` (the session names an
        identity, ``check(session_names_identity=True)``), the call stays in a run of its
        own, the context it is decided in, keyed by the principal and that session."""
        if ambient is not None:
            run = ambient_run(call, ambient)
            if run is not None:
                join_run(call, run)
                return
        session = request.context.session_id
        if own_run:
            # An identity, or none (a gateway call naming no key or user): a run of its own,
            # as 1.3.9 decided every gateway call, never the runless path.
            if self._runs.guard_keys:
                call._door_session_key = guard_key(_keyed(call), session)
        elif session is None:
            call._not_a_run = True  # as a call with no context around it
            if self._runs.guard_keys:
                call._door_session_key = guard_key(_keyed(call), None)
        else:
            join_run(call, self._runs.run(_keyed(call), session))
        if ambient is not None:
            held = call._ceiling
            call._ceiling = (*held, *(p for p in ambient._ceiling if all(p is not q for q in held)))
            call._delegation_agents = call._delegation_agents or ambient._delegation_agents

    def _run(
        self,
        request: CheckRequest,
        contract: ToolContract,
        wrapped: Callable[..., Any],
        request_id: str,
        input_digest: str,
        call: AirlockContext[Any],
        answer: _Answer,
        resumed: bool = False,
    ) -> Verdict:
        captured: list[dict[str, Any]] = []
        asked: list[OversightRequest] = []
        refusals: list[AirlockResponse] = []
        used: list[str] = []
        call_id = call.metadata.get("tool_call_id")
        call_id = call_id if isinstance(call_id, str) and call_id else None
        session = request.context.session_id
        call._door_policy = answer.policy  # for a refusal before step 2 resolves it
        if call_id is not None:
            # The effect guard's terms for a door's call (core._admit_effect): its record is
            # kept under its principal (an in-process gate's under one scope for them all,
            # so it is never taken for the host tool's own), and a replay is refused, named
            # a replay only when this engine admitted that call in this session.
            call._effect_scope = (
                effect_scope(_keyed(call)) if self._runs.guard_keys else IN_PROCESS_SCOPE
            )
            admitted = self._runs.admitted(_keyed(call), session, call_id)
            call._replay_refusal = _replay_refusal(request.tool.name, admitted=admitted)
        tokens = (
            _CAPTURED.set(captured),
            _ASKED.set(asked),
            _REFUSAL_OBSERVER.set(refusals),
            _POLICY_USED.set(used),
            _RESOLVED.set(answer),
            ADMITTED_SOURCE.set(None),  # a check the approver makes is not this one
        )
        try:
            with call:
                wrapped(**request.arguments)
        finally:
            for var, token in zip(
                (
                    _CAPTURED,
                    _ASKED,
                    _REFUSAL_OBSERVER,
                    _POLICY_USED,
                    _RESOLVED,
                    ADMITTED_SOURCE,
                ),
                tokens,
                strict=True,
            ):
                var.reset(token)  # type: ignore[attr-defined]
        effect = captured[0]["effect"] if captured else None
        try:
            verdict = self._verdict(
                request, contract, request_id, input_digest, call, answer,
                (captured, asked, refusals, used),
            )  # fmt: skip
        except BaseException:
            _give_back(effect)
            raise
        sources = ADMITTED_SOURCE.get()
        if sources is not None and verdict.decision == "allow":
            sources.extend(taken["source"] for taken in captured if taken["source"] is not None)
        kept = verdict.decision == "allow" or (verdict.decision == "ask" and resumed)
        if kept and effect is not None and call_id is not None:
            # Allowed, or asked again on a resume, after which the person's approval runs
            # it: kept with the run, so a replay is refused and a refusal can withdraw it.
            self._runs.keep_effect(_keyed(call), session, call_id, _Admitted(effect))
        elif verdict.decision == "deny" or (self._rechecks_asked and not resumed):
            # Refused after the gates, or asked of a caller that checks the call again
            # before it runs it: the call has not run, so a retry under its tool_call_id is
            # a first attempt. A door's host asks the person and runs the tool with no
            # second check, so an asked call keeps its record and its replay is refused.
            _give_back(effect)
        return verdict

    def _verdict(
        self,
        request: CheckRequest,
        contract: ToolContract,
        request_id: str,
        input_digest: str,
        call: AirlockContext[Any],
        answer: _Answer,
        seen: tuple[list[dict[str, Any]], list[OversightRequest], list[AirlockResponse], list[Any]],
    ) -> Verdict:
        """The verdict on what the proxy saw: a refusal, nothing admitted, the arguments
        its schema's const / enum does not list, an ask, or an allow."""
        captured, asked, refusals, used = seen
        policy_digest = used[0] if used else None
        if refusals or not captured:
            return self._denied(refusals, request_id, input_digest, policy_digest)
        received = contract.to_wire(captured[0]["arguments"])
        if not contract.admits(received):
            # The schema's root const / enum, read on the arguments as they are sent on.
            refused = Verdict(
                request_id=request_id,
                decision="deny",
                reason="AIRLOCK_BLOCK: the call's arguments are not one of the argument "
                "objects the tool's schema lists",
                fix_hints=["Send arguments equal to one the tool's schema lists (const / enum)"],
                block_reason="validation_error",
                rule_id="contract",
                policy_layer="contract",
                retryable=True,
                policy_digest=policy_digest,
                input_digest=input_digest,
            )
            logger.warning("door_listed_arguments_refused", tool=request.tool.name)
            return self._refused_outside(request, refused, call, None, answer, joined=True)
        sent = json.loads(json.dumps(request.arguments, default=str))
        return Verdict(
            request_id=request_id,
            decision="ask" if asked else "allow",
            reason=_ask_reason(asked) if asked else None,
            updated_arguments=received if received != sent else None,
            shadow_refusals=captured[0]["shadow"],
            policy_digest=policy_digest,
            input_digest=input_digest,
        )

    @staticmethod
    def _denied(
        refusals: list[AirlockResponse],
        request_id: str,
        input_digest: str,
        policy_digest: str | None,
    ) -> Verdict:
        if not refusals:
            # The body never ran and nothing was refused: a honeypot or an exception path
            # answered instead. A door never allows what it could not see allowed.
            return Verdict(
                request_id=request_id,
                decision="deny",
                reason="AIRLOCK_BLOCK: the call was not admitted",
                block_reason="policy_indeterminate",
                rule_id="door_not_admitted",
                retryable=False,
                policy_digest=policy_digest,
                input_digest=input_digest,
            )
        refusal = refusals[-1]
        return Verdict(
            request_id=request_id,
            decision="deny",
            reason=refusal.error,
            fix_hints=list(refusal.fix_hints),
            block_reason=refusal.block_reason.value if refusal.block_reason else None,
            rule_id=refusal.rule_id,
            policy_layer=refusal.policy_layer,
            retryable=refusal.retryable,
            policy_digest=policy_digest,
            input_digest=input_digest,
        )


def _replay_refusal(tool: str, *, admitted: bool) -> AirlockResponse:
    """What a door answers a call whose ``tool_call_id`` the effect guard holds as done (it
    has no result to hand back): ``effect_replayed`` when this engine admitted that call in
    the same principal's session, and the host has the first attempt's outcome; else
    ``door_replay_not_admitted``, since what the record holds was never this door's to
    admit (a call admitted before a restart, or by another process sharing the store).
    Both are ``policy_violation``. ``door_not_admitted`` (``policy_indeterminate``) is the
    other answer: a call the proxy saw neither admitted nor refused (:meth:`_denied`)."""
    if admitted:
        refusal = AirlockResponse.blocked_response(
            BlockReason.POLICY_VIOLATION,
            f"AIRLOCK_BLOCK: '{tool}' was already admitted once under this tool_call_id, so "
            "it is not admitted again",
            [
                "The first attempt under this tool_call_id was admitted: use its outcome "
                "rather than run the tool again",
                "A new call gets a new tool_call_id",
            ],
            rule_id="effect_replayed",
            policy_layer="6.5:effect_guard",
        )
    else:
        refusal = AirlockResponse.blocked_response(
            BlockReason.POLICY_VIOLATION,
            f"AIRLOCK_BLOCK: the effect guard holds a call of '{tool}' under this "
            "tool_call_id that this door did not admit, so it is not admitted",
            ["A new call gets a new tool_call_id"],
            rule_id="door_replay_not_admitted",
            policy_layer="6.5:effect_guard",
        )
    refusal.retryable = False
    return refusal


class _Admitted:
    """What a run keeps of a call the engine admitted under an effect guard: enough to give
    its record back (``released``), and no more, since a run keeps up to
    ``runs.MAX_EFFECTS_PER_RUN`` of them."""

    __slots__ = ("_store", "_call_id")

    def __init__(self, ticket: Any) -> None:
        self._store = ticket.guard.store if ticket.recorded else None
        self._call_id: str = ticket.tool_call_id

    def released(self) -> None:
        if self._store is not None:
            self._store.release(self._call_id)


def _give_back(effect: Any) -> None:
    """Give back the effect guard's record of a call that did not run. Never raises."""
    if effect is None:
        return
    try:
        effect.released()
    except Exception as exc:  # noqa: BLE001 - a store that fails keeps the record
        logger.error("door_effect_release_failed", error_type=type(exc).__name__)


def _ask_reason(asked: list[OversightRequest]) -> str:
    tool = asked[0].tool_name
    return f"Airlock asks for a person's approval before '{tool}' runs."
