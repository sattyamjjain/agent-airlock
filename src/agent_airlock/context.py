"""Context management for Agent-Airlock.

Provides request-scoped context that persists across the decorator boundary.
This enables features like:
- Session isolation for multi-tenant applications
- Workspace-specific policy resolution
- Agent identity tracking
- Audit logging with full context

Uses Python's contextvars for thread-safe, async-safe context propagation.

Example:
    from agent_airlock import Airlock
    from agent_airlock.context import AirlockContext, get_current_context

    @Airlock()
    async def my_tool(ctx: RunContextWrapper[WorkspaceContext], query: str) -> str:
        # Context is automatically extracted and available
        current = get_current_context()
        print(f"Workspace: {current.workspace_id}")
        print(f"Agent: {current.agent_id}")
        return result
"""

from __future__ import annotations

import contextlib
import dataclasses
import enum
import numbers
from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence, Set
from contextvars import ContextVar, Token
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, Generic, TypeVar

from pydantic import BaseModel

from ._arg_walk import (
    first_positional,
    is_framework_object,
    is_pydantic_class,
    model_wrote,
)
from ._log import structlog
from .approvals import NOT_IN_DIGEST, GrantStore
from .data_flow import RunFlow, TaintEntry
from .run_guard import RunState

if TYPE_CHECKING:
    from pydantic import GetCoreSchemaHandler
    from pydantic_core import CoreSchema

    from .amplification import AmplificationDecision
    from .capability_caps import CapabilityCapEngine, Lease
    from .delegation import DelegationLease
    from .policy import SecurityPolicy

logger = structlog.get_logger("agent-airlock.context")

T = TypeVar("T")

# Context variable for current request/session
_current_context: ContextVar[AirlockContext[Any]] = ContextVar(
    "airlock_context",
    default=None,  # type: ignore[arg-type]
)


@dataclass
class AirlockContext(Generic[T]):
    """Context holder for request-scoped data.

    This context is automatically populated when @Airlock decorator
    intercepts a tool call. It's available throughout the request
    via get_current_context().

    Attributes:
        agent_id: Identifier of the AI agent making the call.
        session_id: Session or conversation identifier.
        workspace_id: Workspace/tenant identifier for multi-tenant apps.
        user_id: End-user identifier (if available).
        roles: List of roles for RBAC.
        user_context: The original context object (e.g., RunContextWrapper).
        metadata: Additional arbitrary metadata.

    Example:
        # Access context from anywhere in the call stack
        ctx = get_current_context()
        if ctx and ctx.workspace_id == "enterprise":
            # Apply enterprise-specific logic
            pass
    """

    agent_id: str | None = None
    session_id: str | None = None
    workspace_id: str | None = None
    user_id: str | None = None
    roles: list[str] = field(default_factory=list)
    user_context: T | None = None
    metadata: dict[str, Any] = field(default_factory=dict)
    # V0.8.6 camouflage-resistant guard. Counter of completed invocations
    # whose output has flowed back into the model context (each one a
    # potential domain-camouflaged injection vector per arXiv:2605.22001).
    # SecurityPolicy.check_reauthorization() reads these.
    untrusted_reinvocation_count: dict[str, int] = field(default_factory=dict)
    # V0.8.74 per-run amplification decision (issue #142). Written by the
    # @Airlock seam right after the policy check and read at audit time, so
    # every audit call site can carry the run's call/token counters without
    # threading a new parameter through each one.
    _amplification: AmplificationDecision | None = field(default=None, repr=False)
    # V0.10.29: a GrantStore, not a set of tool names: a grant can name the arguments it
    # admits and a time to live, is spent under a lock, and is shared by with_metadata()
    # clones rather than copied, so a grant spent through a clone is spent.
    _authorized_once: GrantStore = field(default_factory=GrantStore, repr=False)
    # V0.10.29: the StandingGrant that admitted this call's escalation, for its audit record.
    _standing_grant: str | None = field(default=None, repr=False)
    # V0.10.29: this call's EffectTicket when the policy has an effect guard.
    _effect: Any = field(default=None, repr=False)
    # V0.10.29: the ghost arguments step 1 stripped from this call, the arguments as the
    # caller sent them (kept only when something was stripped), the call's bound arguments
    # (step 2's _BoundCall), the policy step 2 resolved, its decision-log entry, and the
    # call-path step that refused it ("2.5:sequence_guard"), for the audit, decision and
    # outcome records.
    _stripped_args: list[str] = field(default_factory=list, repr=False)
    _requested_args: dict[str, Any] | None = field(default=None, repr=False)
    _call: Any = field(default=None, repr=False)
    _resolved_policy: Any = field(default=None, repr=False)
    _decision: Any = field(default=None, repr=False)
    _refused_at: str = field(default="", repr=False)
    # V0.10.29 source-to-sink gate: the run's taint (shared with the run's context by
    # _share_run_state and with with_metadata() clones), this call's in-flight ticket when
    # it is an untrusted source, and its output's provenance tag.
    _flow: RunFlow = field(default_factory=RunFlow, repr=False)
    # V0.10.29 run guard: the run's halt latch and recent calls, shared like _flow.
    _run_state: RunState = field(default_factory=RunState, repr=False)
    _flow_ticket: Any = field(default=None, repr=False)
    _provenance: dict[str, object] | None = field(default=None, repr=False)
    # V0.10.29 delegation: the run's delegation chain, outermost first (empty unless the
    # run was started from a DelegationLease). Every call in the run must pass each policy
    # on it at step 2.1; shared like _flow.
    _ceiling: tuple[SecurityPolicy, ...] = field(default=(), repr=False)
    # V0.12.0: the agent ids of the run's delegation chain, root to leaf (empty unless the
    # run was started from a DelegationLease), for the audit and decision records; shared
    # like _ceiling.
    _delegation_agents: tuple[str, ...] = field(default=(), repr=False)
    # A context a door sets around a call that names no session: the call belongs to no
    # run (core.ambient_run), as a call with no context around it. Copied by with_metadata.
    _not_a_run: bool = field(default=False, repr=False)
    # The key a door run's session-scoped guards keep its trace under
    # (doors.runs.guard_key): set on a door run, shared like _ceiling.
    _door_session_key: str | None = field(default=None, repr=False)
    # The credential a door's run store, guard key and effect scope key this call under,
    # when it is not the call's identity (a LiteLLM virtual key; DecisionEngine.check(tenant=)).
    _door_tenant: str | None = field(default=None, repr=False)
    # (1.3.11) Set by a door on a call it keeps in no run (one that names no caller,
    # DecisionEngine.check(keep_run=False)): its session-scoped guards judge it as a new
    # run's first call, on state of its own, never stored (core passes keep=False).
    _door_unkept: bool = field(default=False, repr=False)
    # Set by a door (doors.engine) on the context it sets around one call, and read there
    # by step 6.5 (core._admit_effect): the scope the effect guard keeps the call's record
    # under (its principal, doors.runs.effect_scope, or effect_guard.IN_PROCESS_SCOPE for an
    # in-process gate), and the refusal a replay
    # of an admitted tool_call_id gets, since a door has no result to hand back. Per call:
    # never shared with a run or a with_metadata() clone.
    _effect_scope: str | None = field(default=None, repr=False)
    _replay_refusal: Any = field(default=None, repr=False)
    # (1.3.14) Set the same way: the policy a door resolved for this one call, whose
    # RunGuard decides whether a refusal before step 2 halts the run (core._halt_on_refusal).
    _door_policy: Any = field(default=None, repr=False, metadata=NOT_IN_DIGEST)
    # V0.12.0: one entry per approval fact on this call (an approver's answer, a ledger
    # claim, a standing grant), in the order they happened, for the audit and decision
    # records. Per call: never shared with the run or a with_metadata() clone.
    _approvals: list[dict[str, Any]] = field(default_factory=list, repr=False)
    # 0.13.0: what this call's gates would have refused but only recorded, in order: one
    # {"layer", "block_reason", "rule_id", "policy_layer"} per refusal a shadow-mode policy,
    # a shadow guard binding or a warn-mode guard let through. Per call, like _approvals.
    _shadow_refusals: list[dict[str, Any]] = field(default_factory=list, repr=False)
    # 0.18.3: the note of the guard that refused this call (``GuardResult.note``), for its
    # audit record's ``guard_note``. Per call, like _approvals.
    _guard_note: dict[str, str] | None = field(default=None, repr=False)
    # 1.4.0: the addresses this call's guards pinned (``GuardResult.pins``), keyed by each
    # spelling a lookup may arrive as (``pinned_dns._keys``). The tool runs with its lookups
    # of those names held to them. Per call, like _approvals.
    _dns_pins: dict[str, tuple[str, ...]] | None = field(
        default=None, repr=False, metadata=NOT_IN_DIGEST
    )
    # V0.10.29: the rate tokens this call took at steps 2 and 2.1, given back when a later
    # gate or the approver refuses the call, or it is replayed, so only calls that run
    # spend one.
    _rate_charge: Any = field(default=None, repr=False)
    _token: Token[AirlockContext[Any]] | None = field(default=None, repr=False)

    def __class_getitem__(cls, params: Any) -> Any:
        """``AirlockContext[X]`` is ``AirlockContext`` at run time; type checkers still
        read the parameter.

        Pydantic builds a parametrized standard-library dataclass from a dict without
        asking :meth:`__get_pydantic_core_schema__`, so until 0.10.28 a field typed
        ``AirlockContext[Any]`` let a model's JSON construct one.
        """
        return cls

    @classmethod
    def __get_pydantic_core_schema__(
        cls, source_type: Any, handler: GetCoreSchemaHandler
    ) -> CoreSchema:
        """Pydantic accepts an existing instance and never builds one from JSON or a dict.

        An ``AirlockContext`` carries identity, roles and host metadata (the access-token
        claims, the budget tags), so only host code may make one: a run wrapper whose
        context is an ``AirlockContext`` is read as the host's
        (:meth:`ContextExtractor.run_wrapper`).
        """
        from pydantic_core import core_schema

        return core_schema.is_instance_schema(cls)

    def __enter__(self) -> AirlockContext[T]:
        """Enter the context, making it the current context."""
        self._token = _current_context.set(self)
        return self

    def __exit__(self, *args: Any) -> None:
        """Exit the context, restoring the previous context."""
        if self._token is not None:
            _current_context.reset(self._token)
            self._token = None

    async def __aenter__(self) -> AirlockContext[T]:
        """Async enter (same as sync, contextvars work with async)."""
        return self.__enter__()

    async def __aexit__(self, *args: Any) -> None:
        """Async exit (same as sync)."""
        self.__exit__(*args)

    def with_metadata(self, **kwargs: Any) -> AirlockContext[T]:
        """Create a copy with additional metadata.

        Args:
            **kwargs: Metadata key-value pairs to add.

        Returns:
            New context with merged metadata.
        """
        new_metadata = {**self.metadata, **kwargs}
        clone: AirlockContext[T] = AirlockContext(
            agent_id=self.agent_id,
            session_id=self.session_id,
            workspace_id=self.workspace_id,
            user_id=self.user_id,
            roles=list(self.roles),
            user_context=self.user_context,
            metadata=new_metadata,
            untrusted_reinvocation_count=dict(self.untrusted_reinvocation_count),
        )
        clone._authorized_once = self._authorized_once
        clone._flow = self._flow
        clone._run_state = self._run_state
        clone._ceiling = self._ceiling
        clone._delegation_agents = self._delegation_agents
        clone._not_a_run = self._not_a_run
        clone._door_session_key = self._door_session_key
        clone._door_unkept = self._door_unkept
        return clone

    @property
    def ceiling(self) -> SecurityPolicy | None:
        """The policy this run was delegated (V0.10.29): the innermost of its delegation
        chain, which every call in it must pass besides its tool's own. None for a run
        that was not delegated."""
        return self._ceiling[-1] if self._ceiling else None

    def delegate(
        self,
        child_policy: SecurityPolicy,
        *,
        agent_id: str | None = None,
        parent_policy: SecurityPolicy | None = None,
        engine: CapabilityCapEngine | None = None,
        leases: Sequence[Lease] = (),
        max_depth: int | None = None,
        max_turns: int | None = None,
    ) -> DelegationLease:
        """Issue a one-use lease on a child run under ``child_policy`` (V0.10.29).

        Refused unless ``child_policy`` admits no call the parent's policy refuses
        (:meth:`SecurityPolicy.is_subset_of`). Enter the lease (``with lease as child:``)
        to start the child's run; see :class:`agent_airlock.delegation.DelegationLease`.

        Args:
            child_policy: The child's policy, best built with the parent's
                :meth:`~agent_airlock.policy.SecurityPolicy.narrow`. The lease keeps a
                frozen copy.
            agent_id: The child's agent id; the parent's when omitted.
            parent_policy: The policy this run is under. Needed only when the run was not
                itself delegated: a delegated run's parent is its own ceiling.
            engine: A :class:`~agent_airlock.capability_caps.CapabilityCapEngine` that
                meters the parent's ``delegate_to_agent`` capability on entry and holds
                the leases below.
            leases: Capability leases granted to the child for its run, each within one
                the parent holds in ``engine``, and revoked when the run ends.
            max_depth: The child run's own depth budget (``nested_run``).
            max_turns: The child run's own turn budget, taken from what is left.

        Raises:
            DelegationRefused: The child's policy or leases are wider than the parent's,
                or this run has no policy to narrow.
            ValueError: A limit is not a whole number of 0 or more, or ``parent_policy``
                is given to a delegated run.
        """
        from .delegation import issue_delegation

        return issue_delegation(
            self,
            child_policy,
            agent_id=agent_id,
            parent_policy=parent_policy,
            engine=engine,
            leases=leases,
            max_depth=max_depth,
            max_turns=max_turns,
        )

    @property
    def halted(self) -> bool:
        """Whether this run was halted (V0.10.29): every later call in it is refused."""
        return self._run_state.halted

    @property
    def halt_reason(self) -> str | None:
        """What halted this run, or None."""
        return self._run_state.halt_reason

    def halt(self, reason: str = "halted by the host") -> None:
        """Halt this run from host code: every later call in it is refused as
        ``run_halted``. A halted run stays halted; start a new run to go on."""
        self._run_state.halt(reason)

    @property
    def taint_sources(self) -> tuple[TaintEntry, ...]:
        """The untrusted source calls that completed in this run since the taint was last
        cleared (V0.10.29). Empty when nothing untrusted has entered it."""
        return self._flow.sources()

    def clear_taint(self) -> None:
        """Re-admit sinks after the host has reviewed what entered the run (V0.10.29).

        Call it on the run's context: the one a run wrapper carries, or the one set around
        the calls. A source still running when it is called taints the run again when it
        ends.
        """
        self._flow.clear()

    @property
    def idempotency_key(self) -> str | None:
        """The call's idempotency key, when its policy has an effect guard.

        The sha256 of the tool's name and its canonical arguments: the same for the same
        business input whatever the call's ``tool_call_id``, so a tool can send it to its
        backend (``get_current_context().idempotency_key``). None outside such a call.
        """
        effect = self._effect
        return effect.idempotency_key if effect is not None else None

    def authorize_once(
        self,
        tool_name: str,
        *,
        args_digest: str | None = None,
        ttl_seconds: float | None = None,
    ) -> None:
        """Grant a single subsequent invocation of ``tool_name`` past the
        camouflage-resistant reauthorization threshold or a tripped action-contradiction
        gate.

        The grant is consumed by the next such check for this tool, under a lock, so two
        concurrent calls never both spend it. Use when the harness has independently
        verified that the next call's arguments did NOT originate from prior tool output.

        Args:
            tool_name: The tool the grant admits one call of.
            args_digest: When given, the grant admits only a call whose bound arguments
                hash to it (:func:`agent_airlock.approvals.args_digest`); a call with
                other arguments is refused and the grant kept (0.10.29).
            ttl_seconds: When given, the grant lapses this many seconds from now, and a
                call at or after that moment is refused (0.10.29).

        Raises:
            ValueError: ``ttl_seconds`` is not a positive number.
        """
        self._authorized_once.add(tool_name, args_digest=args_digest, ttl_seconds=ttl_seconds)

    def mark_untrusted_output(self, tool_name: str, *, threshold: int | None = None) -> None:
        """Record that ``tool_name`` produced output that flows back into
        the model context, so any subsequent invocation past threshold
        requires a fresh ``authorize_once`` grant under
        ``reauth_on_untrusted_reinvocation``. ``threshold`` is the policy's, which a door
        run's bounded counts read to keep every count at or past it.
        """
        counts = self.untrusted_reinvocation_count
        count_output = getattr(counts, "count_output", None)
        if callable(count_output):  # a door run's bounded counts (doors.runs._Counts)
            count_output(tool_name, threshold)
            return
        counts[tool_name] = counts.get(tool_name, 0) + 1

    def to_dict(self) -> dict[str, Any]:
        """Convert to dictionary for serialization/logging."""
        return {
            "agent_id": self.agent_id,
            "session_id": self.session_id,
            "workspace_id": self.workspace_id,
            "user_id": self.user_id,
            "roles": self.roles,
            "metadata": self.metadata,
        }


#: The tool-call id an agent framework gave the call being run (0.17.0): set by an adapter
#: with :func:`tool_call_scope` around the guarded tool, read by ``_call_metadata`` as the
#: ``tool_call_id`` fallback, after any the host set on the call or its context.
_FRAMEWORK_CALL_ID: ContextVar[str | None] = ContextVar("airlock_framework_call_id", default=None)


@contextlib.contextmanager
def tool_call_scope(tool_call_id: str | None) -> Iterator[None]:
    """Run the enclosed tool call under ``tool_call_id``, the framework's own id for it.

    The effect guard (step 6.5) keys at-most-once dispatch on ``tool_call_id``; an adapter
    whose framework names each call (Anthropic ``tool_use.id``) wraps the invocation in this.
    A value the host set on the call wins. Its own context variable, not an ambient
    ``AirlockContext``, so the run's context is never replaced around the call.
    """
    value = tool_call_id if isinstance(tool_call_id, str) and tool_call_id else None
    token = _FRAMEWORK_CALL_ID.set(value)
    try:
        yield
    finally:
        _FRAMEWORK_CALL_ID.reset(token)


def framework_call_id() -> str | None:
    """The id :func:`tool_call_scope` set for the call being run, if any."""
    return _FRAMEWORK_CALL_ID.get()


def _clear_framework_call_id() -> Token[str | None]:
    """Clear the scope's id (``@Airlock`` does, once it has taken it for its own call)."""
    return _FRAMEWORK_CALL_ID.set(None)


def _restore_framework_call_id(token: Token[str | None]) -> None:
    _FRAMEWORK_CALL_ID.reset(token)


def get_current_context() -> AirlockContext[Any] | None:
    """Get the current Airlock context.

    Returns:
        The current context if inside an @Airlock-decorated call, else None.

    Example:
        @Airlock()
        def my_tool(query: str) -> str:
            ctx = get_current_context()
            if ctx:
                print(f"Agent: {ctx.agent_id}")
            return "result"
    """
    return _current_context.get()


def set_current_context(context: AirlockContext[Any]) -> Token[AirlockContext[Any]]:
    """Set the current Airlock context.

    This is primarily used internally by the @Airlock decorator.
    For normal usage, use AirlockContext as a context manager.

    Args:
        context: The context to set.

    Returns:
        Token for resetting the context later.
    """
    return _current_context.set(context)


def reset_context(token: Token[AirlockContext[Any]]) -> None:
    """Reset the context to its previous value.

    Args:
        token: Token from set_current_context.
    """
    _current_context.reset(token)


#: What :func:`_read_attribute` returns for an attribute an object does not have.
_ABSENT = object()


def _read_attribute(obj: Any, name: str) -> Any:
    """``obj.<name>``, or :data:`_ABSENT` when it has none or reading it raised."""
    try:
        return getattr(obj, name)
    except Exception:  # noqa: BLE001 - an attribute that cannot be read is not there
        return _ABSENT


@dataclass(frozen=True)
class RunWrapper:
    """A first positional argument ``@Airlock`` reads as the host's run wrapper.

    Attributes:
        wrapper: The argument itself.
        attribute: The :attr:`ContextExtractor.CONTEXT_ATTRS` name its context is read
            from: the first of them it has.
        context: The value at that attribute. The call's identity, roles and metadata are
            read from it.
        host_object: True when model JSON cannot have built the wrapper itself (an agent
            framework's object, or a plain host object), so steps 2.7, 3 and 5 do not walk
            it. False when only its ``AirlockContext`` vouches for it: a dataclass, model
            or tuple wrapper is walked like any other argument, its ``AirlockContext``
            aside, since its other fields may be the model's.
    """

    wrapper: Any
    attribute: str
    context: Any
    host_object: bool


def _model_json_cannot_build(value: Any) -> bool:
    """Whether ``value`` is a plain host object: one no model JSON can have produced.

    Pydantic builds models, dataclasses (its own and the standard library's), mappings,
    sequences, sets, named tuples, strings, bytes, numbers and enums from JSON, and any
    type that defines ``__get_pydantic_core_schema__`` however that schema says. An
    instance of any other type came from host code.
    """
    if isinstance(value, type):
        return False
    if isinstance(
        value,
        (BaseModel, Mapping, Sequence, Set, str, bytes, bytearray, memoryview, numbers.Number),
    ):
        return False
    if isinstance(value, enum.Enum) or dataclasses.is_dataclass(value):
        return False
    return not hasattr(type(value), "__get_pydantic_core_schema__")


class ContextExtractor:
    """Reads the context the host passed with a call.

    A framework passes the host's run wrapper (the OpenAI Agents SDK's
    ``RunContextWrapper``, say) as a tool's first positional argument, carrying a context
    object at one of :attr:`CONTEXT_ATTRS`; ``@Airlock`` reads the call's identity, roles
    and metadata from that object. Only an argument model JSON cannot have built counts
    as a run wrapper (:meth:`run_wrapper`). Until 0.10.28 any first argument with an
    attribute of one of those names did, so a tool author's own model with a ``context``
    or ``ctx`` field let the model write the call's identity, roles, budget tags and
    access-token claims, and hid that argument from the value gates.
    """

    #: The attribute names a run wrapper carries its context at, in the order they are
    #: read: the first one an object has is the one read. A frozenset until 0.10.28, so
    #: which of two present names won depended on ``PYTHONHASHSEED``.
    CONTEXT_ATTRS: tuple[str, ...] = ("context", "ctx", "request_context", "session_context")

    # The names each id is read from, in order: the first one present wins.
    AGENT_ID_ATTRS: tuple[str, ...] = ("agent_id", "agent", "assistant_id")
    SESSION_ID_ATTRS: tuple[str, ...] = ("session_id", "session", "conversation_id", "thread_id")
    WORKSPACE_ID_ATTRS: tuple[str, ...] = ("workspace_id", "workspace", "tenant_id", "org_id")
    USER_ID_ATTRS: tuple[str, ...] = ("user_id", "user", "end_user_id")

    @classmethod
    def run_wrapper(cls, value: Any, func: Callable[..., Any] | None = None) -> RunWrapper | None:
        """``value`` as the host's run wrapper, or None when it is an ordinary argument.

        ``value`` must carry a context at one of :attr:`CONTEXT_ATTRS`, and model JSON
        must be unable to have built it:

        - it is an agent framework's own object, verified against the framework's
          installed distribution (``_arg_walk.is_framework_object``), and not of a class
          pydantic builds from JSON (``_arg_walk.is_pydantic_class``, ``pydantic.v1``'s
          models included); one of its dataclasses counts only where the tool's annotation
          leaves the parameter to the framework (``_arg_walk.model_wrote``, 1.3.14);
        - or the context it carries is an :class:`AirlockContext`, which pydantic never
          builds from JSON or a dict;
        - or it is a plain host object: not a dataclass, mapping, sequence, set, named
          tuple, string, bytes, number or enum, and of no class pydantic builds.

        Anything else, a tool author's own model, dataclass, TypedDict or named tuple with
        a ``context`` field included, is an ordinary argument: never read for identity or
        metadata, and walked by steps 2.7, 3 and 5.

        Args:
            value: The call's first positional argument.
            func: The tool, whose annotation says who fills that argument. Without it a
                framework's dataclass is taken for the framework's own.

        Returns:
            The :class:`RunWrapper`, or None.
        """
        found = cls._context_attribute(value)
        if found is None:
            return None
        attribute, carried = found
        if not is_pydantic_class(type(value)) and (
            (is_framework_object(value) and not cls._written_for(func, value))
            or _model_json_cannot_build(value)
        ):
            return RunWrapper(value, attribute, carried, host_object=True)
        if isinstance(carried, AirlockContext):
            return RunWrapper(value, attribute, carried, host_object=False)
        return None

    @staticmethod
    def _written_for(func: Callable[..., Any] | None, value: Any) -> bool:
        """Whether the model may have written ``value``, ``func``'s first argument."""
        name = first_positional(func) if func is not None else None
        return name is not None and model_wrote(func, name, value)

    @classmethod
    def _context_attribute(cls, value: Any) -> tuple[str, Any] | None:
        """The first :attr:`CONTEXT_ATTRS` name ``value`` has, and the value there."""
        for attribute in cls.CONTEXT_ATTRS:
            carried = _read_attribute(value, attribute)
            if carried is not _ABSENT:
                return attribute, carried
        return None

    @classmethod
    def extract_from_args(
        cls,
        args: tuple[Any, ...],
        _kwargs: dict[str, Any],
        func: Callable[..., Any] | None = None,
    ) -> AirlockContext[Any]:
        """Read the context the host passed with a call: from its first positional argument.

        Only ``args[0]`` is read, and only when :meth:`run_wrapper` accepts it as the
        host's run wrapper. Keyword arguments are not read (``_kwargs`` is accepted for
        compatibility), so a FastMCP ``ctx``, which arrives by keyword, is not either.
        The identity, roles and metadata come from the context the wrapper carries; when
        that is falsy, nothing is read. Until 0.10.28 the wrapper itself was then read, so
        a model's object with ``context=None`` supplied them.

        Args:
            args: Positional arguments to the function.
            _kwargs: Keyword arguments to the function; not read.
            func: The function, which :meth:`run_wrapper` reads the annotation of.

        Returns:
            The extracted context, with ``user_context`` set to the run wrapper; every
            field empty when the call carries none.
        """
        found = cls.run_wrapper(args[0], func) if args else None
        if found is None:
            return AirlockContext()
        source = found.context
        return AirlockContext(
            agent_id=cls._extract_field(source, cls.AGENT_ID_ATTRS),
            session_id=cls._extract_field(source, cls.SESSION_ID_ATTRS),
            workspace_id=cls._extract_field(source, cls.WORKSPACE_ID_ATTRS),
            user_id=cls._extract_field(source, cls.USER_ID_ATTRS),
            roles=cls._extract_roles(source),
            user_context=found.wrapper,
            metadata=cls._extract_metadata(source),
        )

    @classmethod
    def _extract_field(cls, obj: Any, field_names: Iterable[str]) -> str | None:
        """Extract a field value from an object.

        Args:
            obj: Object to extract from.
            field_names: Possible field names, in the order they are tried.

        Returns:
            Field value as string, or None.
        """
        if obj is None:
            return None

        for name in field_names:
            value = _read_attribute(obj, name)
            if value is not _ABSENT and value is not None:
                return str(value)

        return None

    @classmethod
    def _extract_roles(cls, obj: Any) -> list[str]:
        """Extract roles from an object.

        Args:
            obj: Object to extract from.

        Returns:
            List of role strings.
        """
        if obj is None:
            return []

        for attr in ("roles", "permissions", "scopes"):
            value = _read_attribute(obj, attr)
            if value is not _ABSENT and value is not None:
                if isinstance(value, (list, tuple, set, frozenset)):
                    return [str(r) for r in value]
                return [str(value)]

        return []

    @classmethod
    def _extract_metadata(cls, obj: Any) -> dict[str, Any]:
        """Extract metadata from an object.

        Args:
            obj: Object to extract from.

        Returns:
            Metadata dictionary.
        """
        if obj is None:
            return {}

        for attr in ("metadata", "extra", "context_data"):
            value = _read_attribute(obj, attr)
            if isinstance(value, dict):
                return dict(value)

        return {}


def create_context_from_args(
    args: tuple[Any, ...],
    kwargs: dict[str, Any],
) -> AirlockContext[Any]:
    """Create an AirlockContext from function arguments.

    Convenience function that uses ContextExtractor.

    Args:
        args: Positional arguments.
        kwargs: Keyword arguments.

    Returns:
        Extracted context.
    """
    return ContextExtractor.extract_from_args(args, kwargs)


def _reset_context() -> None:
    """Reset the global context state for testing.

    This function should only be used in tests to ensure isolation
    between test cases. Note that contextvars are automatically
    isolated per asyncio.Task, so this mainly clears any stale state.
    """
    import contextlib

    # ContextVars don't have a global reset, but we can set to None
    # This only affects the current context (thread/task)
    with contextlib.suppress(ValueError):
        _current_context.set(None)  # type: ignore[arg-type]
