"""Policy engine for Agent-Airlock.

Provides RBAC (Role-Based Access Control) for AI agents with:
- Tool allow/deny lists
- Time-based restrictions
- Rate limiting
- Agent identity tracking
- Capability gating (V0.4.0)
"""

from __future__ import annotations

import contextlib
import copy
import fnmatch
import hashlib
import json
import math
import re
import threading
import time
from collections.abc import Mapping, Sequence
from dataclasses import asdict as dc_asdict
from dataclasses import dataclass, field, is_dataclass
from dataclasses import fields as dc_fields
from datetime import datetime
from enum import Enum
from pathlib import PurePath
from typing import TYPE_CHECKING, Any, Literal, NoReturn

from ._log import structlog
from .amplification import AmplificationBudget, AmplificationGuard
from .approvals import StandingGrant, consume_grant
from .exceptions import AirlockError
from .guards import GuardBinding, canonical_configuration, normalize_bindings

if TYPE_CHECKING:
    from .action_contradiction_gate import ActionContradictionGate
    from .approvals import ApprovalLedger
    from .argument_secret_guard import ArgumentSecretGuard
    from .capabilities import CapabilityPolicy
    from .cost_tracking import (
        BudgetEstimate,
        CostTracker,
        ModelTierBudget,
    )
    from .data_flow import DataFlowPolicy
    from .effect_guard import EffectGuard
    from .oversight import Approver
    from .run_guard import RunGuard
    from .safe_types import UnsafeDeserializationGuard
    from .sequence_guard import SequenceGuard
    from .shell_command_policy import ShellCommandPolicy
    from .tool_arg_sink_guard import ToolArgSinkGuard
    from .trace_redaction import TraceRedactionPolicy

logger = structlog.get_logger("agent-airlock.policy")


class PolicyMutationError(AirlockError):
    """Raised when a frozen policy's digest no longer matches its content.

    Introduced 2026-04-24 to close CVE-2026-41349 (OpenClaw agentic
    consent-bypass, CVSS 8.8). The attack mutated ``allowed_tools`` /
    ``denied_tools`` mid-session to add a tool the user hadn't approved.
    :meth:`SecurityPolicy.freeze` records a SHA-256 digest of the
    policy's public fields; :meth:`SecurityPolicy.verify_frozen`
    recomputes the digest and raises this error on drift.

    Attributes:
        stored_digest: Digest recorded by ``freeze()``.
        actual_digest: Digest recomputed at verification time.
    """

    def __init__(
        self,
        message: str,
        *,
        stored_digest: str | None = None,
        actual_digest: str | None = None,
    ) -> None:
        self.stored_digest = stored_digest
        self.actual_digest = actual_digest
        super().__init__(message)


class PolicyViolation(Exception):
    """Raised when a policy check fails."""

    def __init__(
        self,
        message: str,
        violation_type: str,
        details: dict[str, Any] | None = None,
    ) -> None:
        self.message = message
        self.violation_type = violation_type
        self.details = details or {}
        super().__init__(message)


def pattern_specificity(pattern: str) -> tuple[bool, int]:
    """How specific a ``rate_limits`` / ``time_restrictions`` pattern is: the most specific
    pattern matching a tool decides. A pattern without ``*`` comes first, then the one with
    more characters besides ``*``; two with the same key keep their dictionary order."""
    return (pattern.count("*") == 0, len(pattern.replace("*", "")))


class ViolationType(str, Enum):
    """Types of policy violations."""

    TOOL_DENIED = "tool_denied"
    TOOL_NOT_ALLOWED = "tool_not_allowed"
    TIME_RESTRICTED = "time_restricted"
    RATE_LIMITED = "rate_limited"
    REAUTH_REQUIRED = "reauth_required"
    # V0.8.74 third verdict (issue #143). Not a denial — a decision deferred to a human.
    ESCALATION_REQUIRED = "escalation_required"
    # V0.10.29: an empty allowlist under default_deny (the default since 0.20.0). Refused,
    # and logged as policy_indeterminate: the policy names no tool, so it cannot have
    # allowed this one.
    EMPTY_ALLOWLIST = "empty_allowlist"
    # V0.10.29 source-to-sink gate (DataFlowPolicy): a sink called after an untrusted
    # source completed in its run, and a sink called outside any run, whose taint could not
    # be known.
    SINK_AFTER_UNTRUSTED_SOURCE = "sink_after_untrusted_source"
    SINK_OUTSIDE_RUN = "sink_outside_run"
    # V0.10.29 run guard (RunGuard): the call completes a repeated block of calls, or it is
    # under a run guard and belongs to no run.
    LOOP_DETECTED = "loop_detected"
    RUN_GUARD_OUTSIDE_RUN = "run_guard_outside_run"
    # V0.10.29 shell command policy (ShellCommandPolicy): a command a deny rule (or the
    # default) refuses, and one the policy cannot follow to what it runs.
    SHELL_COMMAND_DENIED = "shell_command_denied"
    SHELL_COMMAND_UNANALYZABLE = "shell_command_unanalyzable"
    # V0.11.0 (require_pq_key_exchange): the host declared no post-quantum hybrid key
    # exchange for the call's transport.
    PQ_KEY_EXCHANGE_REQUIRED = "pq_key_exchange_required"
    # 1.4.0 (identity_keys): the call's signed agent identity is missing, unsigned by a
    # trusted key, expired, or names another agent, session or fewer roles.
    IDENTITY_UNVERIFIED = "identity_unverified"


class PolicyEscalation(PolicyViolation):
    """The third verdict (v0.8.74): the policy declines to decide — hold for a human.

    Subclasses :class:`PolicyViolation` **deliberately**. Escalation is a *stricter*
    outcome than allow, so every call site that predates this class and catches
    ``PolicyViolation`` already blocks on it. Deny-by-default is therefore a property of
    the type lattice rather than a runtime branch someone can forget to write: a policy
    that escalates with no approver registered cannot degrade to allow, because allowing
    would require code that does not exist.

    Raised by :meth:`SecurityPolicy.check_escalation`, caught in ``core.py``'s
    ``_check_policy`` *before* the generic ``PolicyViolation`` handler, and routed to the
    operator-supplied :data:`agent_airlock.oversight.Approver`.

    Attributes:
        tool_name: The tool whose call escalated.
        reason: Operator-authored explanation, shown to the human approver.
        rule: The specific ``escalate_tools`` pattern that matched. Distinct from
            ``tool_name`` when the rule is a glob (``"wire_*"`` matching ``wire_transfer``),
            which is what lets an operator find the rule that fired.
    """

    def __init__(
        self,
        message: str,
        *,
        tool_name: str,
        reason: str,
        rule: str,
    ) -> None:
        self.tool_name = tool_name
        self.reason = reason
        self.rule = rule
        # V0.10.29: the rate tokens the call took before it escalated, which a refusal by
        # the approver gives back. Set by SecurityPolicy.check.
        self.rate_charge: RateCharge | None = None
        super().__init__(
            message,
            violation_type=ViolationType.ESCALATION_REQUIRED.value,
            details={"tool_name": tool_name, "reason": reason, "rule": rule},
        )


@dataclass
class TimeWindow:
    """Represents a time window for restrictions.

    Format: "HH:MM-HH:MM" (24-hour format)
    Example: "09:00-17:00" means allowed between 9 AM and 5 PM
    """

    start_hour: int
    start_minute: int
    end_hour: int
    end_minute: int

    @classmethod
    def parse(cls, window_str: str) -> TimeWindow:
        """Parse a time window string.

        Args:
            window_str: Time window in "HH:MM-HH:MM" format.

        Returns:
            TimeWindow instance.

        Raises:
            ValueError: If format is invalid.
        """
        pattern = r"^(\d{2}):(\d{2})-(\d{2}):(\d{2})$"
        match = re.match(pattern, window_str)

        if not match:
            raise ValueError(
                f"Invalid time window format: '{window_str}'. "
                "Expected 'HH:MM-HH:MM' (e.g., '09:00-17:00')"
            )

        start_hour, start_minute, end_hour, end_minute = map(int, match.groups())

        # Validate ranges
        if not (0 <= start_hour <= 23 and 0 <= end_hour <= 23):
            raise ValueError("Hour must be between 00 and 23")
        if not (0 <= start_minute <= 59 and 0 <= end_minute <= 59):
            raise ValueError("Minute must be between 00 and 59")

        return cls(start_hour, start_minute, end_hour, end_minute)

    def is_within(self, dt: datetime | None = None) -> bool:
        """Check if a datetime is within this time window.

        Args:
            dt: Datetime to check. Defaults to now.

        Returns:
            True if within window, False otherwise.
        """
        dt = dt or datetime.now()
        current_minutes = dt.hour * 60 + dt.minute
        start_minutes = self.start_hour * 60 + self.start_minute
        end_minutes = self.end_hour * 60 + self.end_minute

        # Handle overnight windows (e.g., "22:00-06:00")
        if end_minutes < start_minutes:
            return current_minutes >= start_minutes or current_minutes <= end_minutes

        return start_minutes <= current_minutes <= end_minutes


@dataclass
class RateLimit:
    """Rate limit configuration using token bucket algorithm.

    Format: "count/period" where period is hour, minute, or second
    Examples: "100/hour", "10/minute", "1/second"
    """

    max_tokens: int
    refill_period_seconds: float
    tokens: float = field(default=0.0, repr=False)
    last_refill: float = field(default_factory=time.time, repr=False)
    _lock: threading.Lock = field(default_factory=threading.Lock, repr=False)

    def __post_init__(self) -> None:
        """Initialize tokens to max."""
        self.tokens = float(self.max_tokens)

    @classmethod
    def parse(cls, limit_str: str) -> RateLimit:
        """Parse a rate limit string.

        Args:
            limit_str: Rate limit in "count/period" format.

        Returns:
            RateLimit instance.

        Raises:
            ValueError: If format is invalid.
        """
        pattern = r"^(\d+)/(second|minute|hour|day)$"
        match = re.match(pattern, limit_str.lower())

        if not match:
            raise ValueError(
                f"Invalid rate limit format: '{limit_str}'. "
                "Expected 'count/period' (e.g., '100/hour', '10/minute')"
            )

        count = int(match.group(1))
        period = match.group(2)

        period_seconds = {
            "second": 1.0,
            "minute": 60.0,
            "hour": 3600.0,
            "day": 86400.0,
        }

        return cls(max_tokens=count, refill_period_seconds=period_seconds[period])

    def _refill(self) -> None:
        """Refill tokens based on elapsed time."""
        now = time.time()
        elapsed = now - self.last_refill

        # Calculate tokens to add
        tokens_to_add = (elapsed / self.refill_period_seconds) * self.max_tokens
        self.tokens = min(self.max_tokens, self.tokens + tokens_to_add)
        self.last_refill = now

    def acquire(self, tokens: int = 1) -> bool:
        """Try to acquire tokens.

        Args:
            tokens: Number of tokens to acquire.

        Returns:
            True if tokens acquired, False if rate limited.
        """
        with self._lock:
            self._refill()

            if self.tokens >= tokens:
                self.tokens -= tokens
                return True

            return False

    def remaining(self) -> int:
        """Get remaining tokens."""
        with self._lock:
            self._refill()
            return int(self.tokens)

    def release(self, tokens: int = 1) -> None:
        """Give back tokens a call took and did not use, up to the bucket's size (V0.10.29)."""
        with self._lock:
            self._refill()
            self.tokens = min(float(self.max_tokens), self.tokens + tokens)

    def seconds_until_available(self, tokens: int = 1) -> int:
        """Whole seconds until ``tokens`` can be acquired; 0 when they can be now."""
        with self._lock:
            self._refill()
            return _seconds_to_refill(tokens - self.tokens, self)


@dataclass
class RateCharge:
    """The rate tokens one call took, so a call refused after it took them gives them back.

    ``SecurityPolicy.check`` returns one, and a :class:`PolicyEscalation` carries one on
    ``rate_charge``: escalation is checked after the rate limit, so a call the approver
    then refuses has already been charged.
    """

    limiters: list[RateLimit] = field(default_factory=list)
    _refunded: bool = field(default=False, repr=False)

    def refund(self) -> None:
        """Give each token back, once."""
        if self._refunded:
            return
        self._refunded = True
        for limiter in self.limiters:
            limiter.release()


def _timeout_payload(timeout: Any) -> Any:
    """``escalation_timeout_seconds`` as the digest writes it: as given, but an int too long
    for JSON to write as the infinity it stands for (1.4.0). ``__post_init__`` stores such
    an int as infinity; one set later made every escalated call raise ``ValueError`` while
    the policy digest was built."""
    if isinstance(timeout, int) and not isinstance(timeout, bool):
        try:
            str(timeout)
        except ValueError:
            return math.inf if timeout > 0 else -math.inf
    return timeout


def _budget_payload(budget: AmplificationBudget) -> dict[str, Any]:
    """An amplification budget for the policy digest; ``max_wall_seconds`` and
    ``max_sessions`` (V0.10.29) only when changed, so a budget that keeps their defaults
    keeps its 0.10.28 digest."""
    payload = dc_asdict(budget)
    if payload.get("max_wall_seconds") is None:
        payload.pop("max_wall_seconds", None)
    if payload.get("max_sessions") == AmplificationBudget.max_sessions:
        payload.pop("max_sessions", None)
    return payload


def _seconds_to_refill(missing: float, limit: RateLimit) -> int:
    """Whole seconds for ``limit`` to refill ``missing`` tokens, rounded up.

    A zero-capacity bucket ("0/minute") never refills; its period is reported instead.
    """
    if missing <= 0:
        return 0
    if limit.max_tokens <= 0:
        return math.ceil(limit.refill_period_seconds)
    return math.ceil(missing * limit.refill_period_seconds / limit.max_tokens)


@dataclass
class StdioGuardConfig:
    """Config for the Ox MCP STDIO sanitizer (v0.5.1+).

    Applied before any ``subprocess.Popen`` invocation driven by an MCP
    STDIO transport. Mitigates the Ox Security advisory class
    (CVE-2026-30616 and siblings) where MCP clients passed attacker-
    controlled argv straight to ``execve``. See
    ``agent_airlock.mcp_spec.stdio_guard.validate_stdio_command``.

    Attributes:
        allowed_binaries: argv[0] basename must be in this set unless
            the argv[0] starts with one of ``allowed_binary_prefixes``.
        allowed_binary_prefixes: absolute-path prefixes that bypass the
            basename allowlist (e.g. ``/usr/local/bin/``).
        deny_patterns: compiled regex list; an arg matching any is
            rejected. Applied after metachar check.
        allow_shell_metachars: if True, ``metachars`` is ignored.
            Default False — keep False unless you deliberately want to
            spawn a shell from your MCP transport (you don't).
        metachars: the shell metacharacter tokens that cause a reject, each found as a
            substring of any argv element. 0.20.0 added a lone ``&``, ``<(`` and ``>(``, so
            ``validate_stdio_command`` refuses every token ``StdioCommandInjectionGuard``
            does (``DEFAULT_SHELL_METACHARS``), and ``$`` besides, which that guard leaves
            to ordinary text on purpose. ``&&`` is listed before ``&``, so ``a && b`` still
            reports ``&&``.
    """

    allowed_binaries: frozenset[str] = field(default_factory=frozenset)
    allowed_binary_prefixes: tuple[str, ...] = ()
    deny_patterns: tuple[re.Pattern[str], ...] = ()
    allow_shell_metachars: bool = False
    metachars: tuple[str, ...] = (
        ";",
        "&&",
        "||",
        "|",
        "`",
        "$(",
        "$",
        "\n",
        "\r",
        # 0.20.0: the tokens StdioCommandInjectionGuard refused and this set did not.
        "&",
        "<(",
        ">(",
    )


@dataclass
class AgentIdentity:
    """Represents an AI agent's identity for policy enforcement.

    Attributes:
        agent_id: Unique identifier for the agent.
        session_id: Current session identifier.
        roles: List of roles assigned to this agent.
        metadata: Additional agent metadata.
    """

    agent_id: str
    session_id: str | None = None
    roles: list[str] = field(default_factory=list)
    metadata: dict[str, Any] = field(default_factory=dict)

    def has_role(self, role: str) -> bool:
        """Check if agent has a specific role."""
        return role in self.roles


def _identity_keys(keys: object) -> tuple[str, ...]:
    """``SecurityPolicy.identity_keys`` checked and lower-cased (1.4.0).

    Raises:
        TypeError: Not a list or tuple of str.
        ValueError: A key that is not 64 hex characters (a raw 32-byte Ed25519 key).
    """
    if not isinstance(keys, list | tuple):
        raise TypeError("SecurityPolicy.identity_keys must be a list or tuple of hex keys")
    normalized: list[str] = []
    for key in keys:
        if not isinstance(key, str):
            raise TypeError("SecurityPolicy.identity_keys entries must be str")
        text = key.strip().lower()
        if len(text) != 64 or any(c not in "0123456789abcdef" for c in text):
            raise ValueError(
                "SecurityPolicy.identity_keys entries must be raw Ed25519 public keys, "
                "64 hex characters"
            )
        if text not in normalized:
            normalized.append(text)
    return tuple(normalized)


#: Guard fields whose objects hold run state (sequence traces, contradiction signals, an
#: effect store, an amplification budget's identity, which keys the run ledgers), kept
#: across a policy-file reload when every setting is provably the same
#: (``SecurityPolicy._with_guards_of``, 0.13.0). Since 0.17.0 the call guards in
#: ``guards`` carry over the same way, binding by binding; other guards keep no state.
_STATEFUL_FIELDS: tuple[str, ...] = (
    "sequence_guard",
    "action_contradiction_gate",
    "effect_guard",
    "amplification_budget",
)

#: Values compared by equality when deciding whether a guard's settings changed.
_PLAIN = (str, int, float, bool, bytes, type(None), Enum, PurePath)


def _same_settings(mine: Any, theirs: Any) -> bool:
    """Whether two guards are provably configured alike: the same dataclass type and every
    public field the same object or equal plain data. Anything it cannot compare that way
    (a value of another type, a secret it cannot see) counts as changed, so a reload
    builds a fresh guard rather than keep a stale one."""
    if type(mine) is not type(theirs):
        return False
    key = getattr(type(mine), "settings_key", None)
    if callable(key):  # a guard that says what its settings are (0.17.0, QuarantineGuard)
        return bool(mine.settings_key() == theirs.settings_key())
    if not is_dataclass(mine):
        return False
    return all(
        _same_value(getattr(mine, spec.name), getattr(theirs, spec.name))
        for spec in dc_fields(mine)
        if not spec.name.startswith("_")
    )


def _same_value(mine: Any, theirs: Any, depth: int = 0) -> bool:
    if mine is theirs:
        return True
    if depth > 8 or type(mine) is not type(theirs):
        return False
    if isinstance(mine, _PLAIN):
        return bool(mine == theirs)
    if isinstance(mine, re.Pattern):
        return bool(mine.pattern == theirs.pattern and mine.flags == theirs.flags)
    if isinstance(mine, list | tuple):
        return len(mine) == len(theirs) and all(
            _same_value(a, b, depth + 1) for a, b in zip(mine, theirs, strict=True)
        )
    if isinstance(mine, frozenset | set):
        return all(isinstance(item, _PLAIN) for item in mine | theirs) and mine == theirs
    if isinstance(mine, Mapping):
        return mine.keys() == theirs.keys() and all(
            _same_value(mine[key], theirs[key], depth + 1) for key in mine
        )
    return False


#: Guard fields the digest describes through ``guards.canonical_configuration`` (0.13.0). The
#: guards with their own ``canonical()`` (data flow, run guard, shell, effect guard) are
#: written separately and are not listed here.
_DIGESTED_GUARD_FIELDS: tuple[str, ...] = (
    "sequence_guard",
    "action_contradiction_gate",
    "deserialization_guard",
    "tool_arg_sink_guard",
    "argument_secret_guard",
    "trace_redaction",
)


@dataclass
class SecurityPolicy:
    """Security policy for tool access control.

    Example:
        policy = SecurityPolicy(
            allowed_tools=["read_file", "write_file"],
            denied_tools=["delete_database", "rm_*"],
            time_restrictions={"delete_*": "09:00-17:00"},
            rate_limits={"*": "100/hour", "expensive_*": "10/minute"},
        )

    Attributes:
        allowed_tools: List of allowed tool patterns. Supports glob patterns. If empty, no
                       tool is allowed (0.20.0; until then every tool was), unless
                       ``default_deny=False``. ``["*"]`` allows every tool not denied.
        denied_tools: List of denied tool patterns. Takes precedence over allowed.
                      Supports glob patterns.
        time_restrictions: Dict mapping tool patterns to time windows.
                          Tools matching pattern only allowed during window.
        rate_limits: Dict mapping tool patterns to rate limit strings.
                     More specific patterns take precedence.
        require_agent_id: If True, reject calls without agent identity.
        allowed_roles: If set, agent must have at least one of these roles; a call
                       with no agent identity holds none and is rejected.
        capability_policy: V0.4.0 - Capability gating policy for per-tool permissions.
        require_pq_key_exchange: V0.11.0 - If True, refuse a call unless the host declared a
                       post-quantum hybrid key exchange for its transport on the call's
                       context metadata (``transport.key_exchange``; Step 2.2).
        identity_keys: 1.4.0 - Hex raw Ed25519 public keys. When set, refuse a call
                       unless the host's ``signed_identity`` on the call's context metadata
                       is signed by one of them, unexpired, and names the call's agent,
                       session and roles (Step 2, before the roles are read).
    """

    allowed_tools: list[str] = field(default_factory=list)
    denied_tools: list[str] = field(default_factory=list)
    time_restrictions: dict[str, str] = field(default_factory=dict)
    rate_limits: dict[str, str] = field(default_factory=dict)
    # V0.10.29: "most_specific" applies only the most specific matching rate pattern, as
    # before; "all" needs a token from every matching pattern, so a "*" ceiling holds over
    # a tool with its own pattern. "agent" scope keeps a bucket per agent id (one shared
    # bucket for calls with none) instead of one for every agent the policy serves.
    rate_limit_mode: Literal["most_specific", "all"] = "most_specific"
    rate_limit_scope: Literal["policy", "agent"] = "policy"
    require_agent_id: bool = False
    allowed_roles: list[str] = field(default_factory=list)
    # V0.4.0 capability gating
    capability_policy: CapabilityPolicy | None = None
    # V0.8.6 debate-amplification guard (camouflage-resistant preset).
    # When True, any tool reinvocation past the threshold within a context
    # whose origin includes untrusted tool output requires a fresh
    # authorize_once() grant on the AirlockContext. Treats tool output that
    # re-enters the model as potentially camouflage-laden directives
    # (arXiv:2605.22001).
    reauth_on_untrusted_reinvocation: bool = False
    untrusted_reinvocation_threshold: int = 1
    # What an empty ``allowed_tools`` means. True (the default since 0.20.0) refuses every
    # tool; False is the pre-0.20.0 reading, every tool not denied. V0.8.6 added the flag
    # with False as the default, 0.10.29 warned that it would flip, 0.20.0 flipped it.
    # ``allowed_tools=["*"]`` allows every tool whatever this says.
    default_deny: bool = True
    # V0.5.7 STDIO subprocess execution mode. ``"allowlist"`` keeps the
    # v0.5.1 ``validate_stdio_command`` behaviour. ``"manifest_only"``
    # forces all spawns through ``launch_from_manifest`` (signed
    # registry; runtime cannot construct argv). ``"disabled"`` blocks
    # STDIO subprocesses entirely. @Airlock launches no process, so it never reads this:
    # pass the policy to ``validate_stdio_command(..., policy=)`` and
    # ``launch_from_manifest(..., policy=)``, which apply it (V0.10.36).
    stdio_mode: Literal["allowlist", "manifest_only", "disabled"] = "allowlist"
    # V0.8.7 per-model-tier cost budgets. When set, the @Airlock seam
    # runs a worst-case cost estimate against the resolved tier's cap
    # BEFORE execution (block over-budget calls with a structured
    # AirlockBudgetExceeded). Reconciliation of estimated vs actual cost
    # happens AFTER execution. Untagged calls fall back to the budget's
    # ``strict_tier`` (deny-by-default). The check is invoked from
    # ``core.py``'s ``_pre_execution`` rather than ``SecurityPolicy.check()``
    # because it needs runtime args (input token counts) that ``check()``
    # does not see.
    model_tier_budget: ModelTierBudget | None = None
    # V0.8.12 behavioral tool-call sequence guard (arXiv:2605.27901).
    # When set, the @Airlock seam calls ``sequence_guard.record_and_check(...)``
    # after the standard ``check()`` returns, recording per-session ordered
    # tool transitions and flagging divergence from a declared DAG or a
    # learned Markov baseline. Default None preserves v0.8.11 behavior
    # exactly — no recording, no flagging, no on-disk state. See
    # ``agent_airlock.sequence_guard`` for the full contract.
    sequence_guard: SequenceGuard | None = None
    # V0.8.15 action-time contradiction gate (arXiv:2605.27157).
    # When set, the @Airlock seam runs the gate as Step 2.6, right
    # after the v0.8.12 sequence guard. The gate is OFF by default
    # (None preserves v0.8.14 behavior exactly) and even when wired
    # is inert until at least one detector slot is configured — so
    # non-RAG flows pay no false-positive tax. See
    # :mod:`agent_airlock.action_contradiction_gate` for the contract.
    action_contradiction_gate: ActionContradictionGate | None = None
    # V0.8.19 unsafe-deserialization guard (CVE-2026-25874 anchor).
    # When set, the @Airlock seam runs the guard as Step 2.7, right
    # after the v0.8.15 action-contradiction gate. It is a CONTENT gate
    # on argument values (pickle/marshal/dill/jsonpickle payloads), OFF
    # by default (None preserves prior behavior exactly) so tools that
    # never deserialize network payloads pay no cost. See
    # :class:`agent_airlock.safe_types.UnsafeDeserializationGuard`.
    deserialization_guard: UnsafeDeserializationGuard | None = None
    # V0.10.28 shell syntax and package specs in string arguments. When set, the @Airlock
    # seam runs the guard as Step 2.75, right after the deserialization guard: named (or
    # all) string arguments may carry no shell metacharacters, and installer arguments
    # must be a bare version. Nine MCP server CVEs of 27-28 Oct 2026 spliced such an
    # argument into a shell or `pnpm add`. Its dispatch arguments must name a function the
    # tool may call (CVE-2026-119050: a model-chosen name reached `getattr`), and its option
    # arguments may not start with `-` (CVE-2026-114496). OFF by
    # default (None preserves prior behavior exactly). See
    # :class:`agent_airlock.tool_arg_sink_guard.ToolArgSinkGuard`.
    tool_arg_sink_guard: ToolArgSinkGuard | None = None
    # V0.10.29 secrets and personal data in tool arguments. When set, the @Airlock seam
    # runs the guard as Step 2.76, right after the shell-syntax screen: every string
    # argument goes through the sanitizer's secret and PII detectors, and a finding refuses
    # the call (argument_secret) or, in mask mode, masks a top-level keyword string. OFF by
    # default (None preserves prior behavior exactly). See
    # :class:`agent_airlock.argument_secret_guard.ArgumentSecretGuard`.
    argument_secret_guard: ArgumentSecretGuard | None = None
    # V0.8.24 trace-redaction + per-tenant watermark policy (RedAct-style).
    # When set and ``enabled``, traces/receipts emitted to a NON-LOCAL sink
    # are redacted (protected fields localized + rewritten to keep
    # verifier-critical evidence, recipe dropped) and watermarked. OFF by
    # default (None preserves prior behavior exactly); the STRICT preset
    # turns it ON. The local JSON-Lines audit keeps full fidelity. @Airlock exports no
    # traces, so it never reads this: build ``OTelAuditExporter(policy=policy)``, which
    # applies it (V0.10.36). See
    # :class:`agent_airlock.trace_redaction.TraceRedactionPolicy`.
    trace_redaction: TraceRedactionPolicy | None = None
    # V0.8.74 third verdict — escalate to a human (issue #143).
    # ``escalate_tools`` maps a glob pattern to the operator-authored reason the
    # human approver will see: ``{"wire_*": "wires need a second pair of eyes"}``.
    # Checked LAST in ``check()``, so an explicitly denied tool (or one outside a
    # non-empty allowlist) stays denied and never becomes merely askable.
    #
    # ``approver`` is the operator-supplied transport from ``agent_airlock.oversight``
    # (Slack, PagerDuty, a CLI prompt, ...). It is deliberately OPTIONAL and defaults
    # to None — but a matched escalation with no approver BLOCKS. A policy that
    # escalates into a void must never pass; see ``PolicyEscalation``.
    # V0.8.74 per-run resource-amplification budget (issue #142, arXiv:2608.12273).
    # OFF by default: None preserves v0.8.73 behavior exactly. When SET but with no
    # threshold configured, every call BLOCKS — enabling amplification checking and
    # leaving it toothless would reproduce issue #142 in a new location.
    amplification_budget: AmplificationBudget | None = None
    escalate_tools: dict[str, str] = field(default_factory=dict)
    approver: Approver | None = None
    escalation_channel: str = "default"
    escalation_timeout_seconds: float = 300.0
    # V0.10.29 approvals bound to the call. ``standing_grants`` are the operator's
    # standing approvals of one exact tool called with exact target arguments: such an
    # escalated call runs without asking the approver, and its audit record names the
    # grant. ``approval_ledger`` holds approvals recorded ahead of a call
    # (``ledger.grant(tool, binding_digest(arguments), expires_at=...)``), each claimed by
    # exactly one call, across processes with ``SQLiteApprovalLedger``. Both are asked
    # before the approver; neither softens a denial, which is checked first.
    standing_grants: list[StandingGrant] = field(default_factory=list)
    approval_ledger: ApprovalLedger | None = None
    # V0.10.29 source-to-sink gate. When set, a call of a ``@sink`` tool made after an
    # ``@source(trust="untrusted")`` call completed in the same run is refused or
    # escalated (Step 2.4), until the host calls ``clear_taint()`` on the run's context;
    # a sink called outside any run is refused. OFF by default (None preserves prior
    # behavior exactly). See :class:`agent_airlock.data_flow.DataFlowPolicy`.
    data_flow_policy: DataFlowPolicy | None = None
    # V0.10.29 run guard. When set, a refusal whose block reason is in ``halt_on`` (or any
    # refusal of an ``irreversible_tools`` match) halts the run, so every later call in it
    # is refused as ``run_halted``; and a block of calls repeated ``loop_repeats`` times
    # refuses the call that completes it, then halts the run on the next repeat (Step 2.3).
    # A call under a run guard that belongs to no run is refused. OFF by default (None
    # preserves prior behavior exactly). See :class:`agent_airlock.run_guard.RunGuard`.
    run_guard: RunGuard | None = None
    # V0.10.29 shell commands. When set, the command arguments of an agent shell tool are
    # split with a POSIX quoting scanner (never a shell), followed through wrappers (env,
    # xargs, find -exec, sudo, sh -c, ...) and allowed, escalated (rule ``shell_command``)
    # or refused by rule (Step 2.77). OFF by default (None preserves prior behavior
    # exactly). See :class:`agent_airlock.shell_command_policy.ShellCommandPolicy`.
    shell_command_policy: ShellCommandPolicy | None = None
    # V0.10.29 at-most-once dispatch. When set, each call to a tool that is not
    # @reversibility("reversible") is recorded pending before it runs and committed (with
    # the value it returned) or unknown after, keyed on the tool_call_id the host puts on
    # the call's context metadata: a replay of a committed call returns that value without
    # running, and one of a pending or unknown call is refused (effect_status_unknown).
    # OFF by default (None preserves prior behavior exactly). See
    # :class:`agent_airlock.effect_guard.EffectGuard`.
    effect_guard: EffectGuard | None = None
    # V0.11.0 post-quantum key exchange on the call's transport. When True, Step 2.2
    # refuses a call unless the host declared, on the call's context metadata under
    # ``transport``, a ``key_exchange`` naming a post-quantum hybrid group
    # (``agent_airlock._pq.PQ_KEY_EXCHANGE_GROUPS``: X25519MLKEM768,
    # mlkem768x25519-sha256, ...). Airlock sees no TLS or SSH handshake, so it checks the
    # host's declaration; a tool argument never counts. OFF by default (False preserves
    # prior behavior exactly).
    require_pq_key_exchange: bool = False
    # 1.4.0 signed agent identity (OWASP ASI03). Hex raw Ed25519 public keys. When set,
    # step 2 refuses a call unless the host put a SignedAgentIdentity on the call's context
    # metadata under ``signed_identity`` (``identity.SIGNED_IDENTITY_KEY``), signed by one
    # of these keys, unexpired (``sign_identity(..., expires_in=)``), naming the agent the
    # call runs as, its session when it signs one, and at least the roles the call claims.
    # It runs before the roles, rate limits and approver are read. Needs the [crypto] extra
    # at call time; without it every call is refused. EMPTY by default (no check).
    identity_keys: tuple[str, ...] = ()
    # 0.13.0 call guards (``agent_airlock.guards``). Step 2.78 runs each GuardBinding whose
    # ``tools`` match the call over its arguments, in order; the first refusal wins
    # (``guard_denied``), and a guard that raises or returns no GuardResult refuses as
    # ``policy_indeterminate`` when its binding enforces. A bare guard is bound with
    # defaults (id = its class name, every tool, enforce). A tuple, so freeze() and
    # narrow() share it as they share the other guards. EMPTY by default (no step 2.78).
    guards: tuple[GuardBinding, ...] = ()
    # 0.13.0 shadow mode. "shadow" records what this policy's gates would refuse
    # (AuditRecord.shadow_refusals, a "warn" decision entry, on_blocked with
    # info["shadow"]=True) and lets the call run. Never shadowed: the steps before 2, the
    # delegation ceiling (2.1), run-guard loops (2.3), the approval binding, at-most-once
    # dispatch (6.5), a frozen policy that was changed, an approver's denial or timeout,
    # an undecidable gate (policy_indeterminate), validation and the sandbox.
    # "enforce" by default (no change in behaviour).
    enforcement: Literal["enforce", "shadow"] = "enforce"

    # Parsed/cached values
    _time_windows: dict[str, TimeWindow] = field(default_factory=dict, repr=False)
    _rate_limiters: dict[str, RateLimit] = field(default_factory=dict, repr=False)
    _lock: threading.Lock = field(default_factory=threading.Lock, repr=False)
    # V0.5.5: SHA-256 digest recorded by freeze(); None means policy is mutable.
    _frozen_digest: str | None = field(default=None, repr=False)
    # Rebuilt by __post_init__; underscore-prefixed so freeze() skips it.
    _amplification_guard: AmplificationGuard | None = field(default=None, repr=False)
    # V0.10.29: ids of revoked standing grants. Outside the digest, since a revocation
    # only narrows what the policy admits; freeze() carries it over by hand.
    _revoked_grants: set[str] = field(default_factory=set, repr=False)
    # V0.10.29: per-agent buckets under rate_limit_scope="agent", by (pattern, agent id).
    _agent_limiters: dict[tuple[str, str], RateLimit] = field(default_factory=dict, repr=False)
    # 1.3.10: the newest policy of this one's reload lineage (one item, empty until a reload
    # replaces it): one list shared by every policy of the lineage (``_adopt_state``) and
    # a door's copies (``_share_state``). A call that resolved an older policy and reaches
    # the rate check or a revocation after a reload writes to the newest too, or its bucket
    # or revocation would be missing from the policy that replaced the one it holds.
    _successor: list[SecurityPolicy] = field(default_factory=list, repr=False)

    def __post_init__(self) -> None:
        """Check the tool lists, the post-quantum flag and the escalation deadline, then
        parse time restrictions and rate limits.

        Raises:
            TypeError: ``allowed_tools`` or ``denied_tools`` is not a list or tuple of
                strings. ``None`` would read as "no list" and a bare string would iterate
                its characters as patterns, so either is refused, after logging
                ``policy_indeterminate`` (until 0.10.29 ``allowed_tools=None`` with the
                default ``default_deny=False`` admitted every tool). Also when
                ``require_pq_key_exchange`` is not a bool (V0.11.0): the digest and the
                delegation rules read it as one. Also when ``guards`` is not a list or
                tuple, or holds something that is not a call guard (0.13.0). Also when
                ``escalate_tools`` is not a mapping of pattern to reason (0.15.0): a list
                was accepted and raised ``TypeError`` from the first call it matched.
            ValueError: ``escalation_timeout_seconds`` is negative or NaN, two
                ``guards`` bindings share an id, or ``enforcement`` is not ``"enforce"``
                or ``"shadow"``.
        """
        for name in ("allowed_tools", "denied_tools"):
            value = getattr(self, name)
            if not isinstance(value, (list, tuple)) or not all(
                isinstance(item, str) for item in value
            ):
                logger.warning(
                    "policy_indeterminate",
                    source=f"SecurityPolicy.{name}",
                    shape=type(value).__name__,
                )
                raise TypeError(
                    f"SecurityPolicy.{name} must be a list or tuple of str, not "
                    f"{type(value).__name__}"
                )
        escalate = self.escalate_tools
        if not isinstance(escalate, Mapping) or not all(
            isinstance(key, str) and isinstance(value, str) for key, value in escalate.items()
        ):
            raise TypeError(
                "SecurityPolicy.escalate_tools must map a tool pattern to the reason shown "
                f"to the approver (dict[str, str]), not {type(escalate).__name__}"
            )
        # 0.13.0: a bare guard becomes a GuardBinding; an unbindable one raises TypeError.
        self.guards = normalize_bindings(self.guards)
        if self.enforcement not in ("enforce", "shadow"):
            raise ValueError(
                f"SecurityPolicy.enforcement must be 'enforce' or 'shadow', not "
                f"{self.enforcement!r}"
            )
        if not isinstance(self.require_pq_key_exchange, bool):
            raise TypeError(
                "SecurityPolicy.require_pq_key_exchange must be a bool, not "
                f"{type(self.require_pq_key_exchange).__name__}"
            )
        self.identity_keys = _identity_keys(self.identity_keys)
        timeout = self.escalation_timeout_seconds
        if timeout != timeout or timeout < 0:  # timeout != timeout: NaN
            raise ValueError(
                f"SecurityPolicy.escalation_timeout_seconds must be >= 0, got {timeout!r}"
            )
        try:
            float(timeout)
        except OverflowError:
            # (1.4.0) an int no float holds is no deadline; kept as given, it made every
            # escalated call raise while its request or the policy digest was built
            self.escalation_timeout_seconds = math.inf
        # Parse time windows
        for pattern, window_str in self.time_restrictions.items():
            self._time_windows[pattern] = TimeWindow.parse(window_str)

        # Parse rate limits
        for pattern, limit_str in self.rate_limits.items():
            self._rate_limiters[pattern] = RateLimit.parse(limit_str)
        if self.rate_limit_mode not in ("most_specific", "all"):
            raise ValueError(f"unknown rate_limit_mode {self.rate_limit_mode!r}")
        if self.rate_limit_scope not in ("policy", "agent"):
            raise ValueError(f"unknown rate_limit_scope {self.rate_limit_scope!r}")

        # V0.8.74: one guard per policy, holding the per-run ledgers.
        if self.amplification_budget is not None:
            self._amplification_guard = AmplificationGuard(self.amplification_budget)
        self._check_standing_grants()

    def _check_standing_grants(self) -> None:
        """Refuse a standing-grant list that is not one, or that repeats a grant id.

        Raises:
            TypeError: ``standing_grants`` is not a list or tuple of ``StandingGrant``.
            ValueError: Two grants share a ``grant_id``.
        """
        grants = self.standing_grants
        if not isinstance(grants, list | tuple) or not all(
            isinstance(grant, StandingGrant) for grant in grants
        ):
            raise TypeError("SecurityPolicy.standing_grants must be a list of StandingGrant")
        ids = [grant.grant_id for grant in grants]
        if len(ids) != len(set(ids)):
            raise ValueError(f"SecurityPolicy.standing_grants repeats a grant_id: {ids}")

    def standing_grant_for(
        self, tool_name: str, arguments: Mapping[str, Any]
    ) -> StandingGrant | None:
        """The first unrevoked standing grant that admits this call, or None.

        A grant revoked on the policy a reload put in place of this one is revoked here
        too (1.3.10): the operator revokes on the current policy, while a call may still
        hold this one.
        """
        with self._lock:
            revoked = set(self._revoked_grants)
            newest = self._newest()
        if newest is not None:
            with newest._lock:
                revoked |= newest._revoked_grants
        for grant in self.standing_grants:
            if grant.grant_id not in revoked and grant.matches(tool_name, arguments):
                return grant
        return None

    def revoke_standing_grant(self, grant_id: str) -> bool:
        """Stop a standing grant admitting calls, from the next call on.

        Returns:
            True when the policy holds an unrevoked grant with this id.
        """
        with self._lock:
            known = any(grant.grant_id == grant_id for grant in self.standing_grants)
            fresh = known and grant_id not in self._revoked_grants
            self._revoked_grants.add(grant_id)
            newest = self._newest()
        if fresh:
            logger.info("standing_grant_revoked", grant_id=grant_id)
        if newest is not None:
            # 1.3.10: a reload replaced this policy; the revocation holds there too.
            newest.revoke_standing_grant(grant_id)
        return fresh

    def _matches_pattern(self, tool_name: str, pattern: str) -> bool:
        """Check if tool name matches a glob pattern."""
        return fnmatch.fnmatch(tool_name, pattern)

    def _find_matching_patterns(self, tool_name: str, patterns: dict[str, Any]) -> list[str]:
        """Find all patterns that match a tool name, sorted by specificity."""
        matches = [p for p in patterns if self._matches_pattern(tool_name, p)]
        return sorted(matches, key=pattern_specificity, reverse=True)

    def check_tool_allowed(self, tool_name: str) -> None:
        """Check if a tool is allowed by allow/deny lists.

        Args:
            tool_name: Name of the tool to check.

        Raises:
            PolicyViolation: If tool is denied or not in allowed list.
        """
        # Check denied list first (takes precedence)
        for pattern in self.denied_tools:
            if self._matches_pattern(tool_name, pattern):
                raise PolicyViolation(
                    f"Tool '{tool_name}' is denied by policy (matches '{pattern}')",
                    violation_type=ViolationType.TOOL_DENIED.value,
                    details={"tool": tool_name, "pattern": pattern},
                )

        # Check allowed list. An empty allowlist names no tool, so it refuses every tool
        # (0.20.0: default_deny is True unless the caller sets it False, the pre-0.20.0
        # reading that allows every tool not denied).
        if not self.allowed_tools:
            if not self.default_deny:
                return
            logger.warning(
                "policy_indeterminate",
                source="empty_allowlist",
                tool=tool_name,
                fix="name the tools in allowed_tools; ['*'] allows every tool not denied",
            )
            raise PolicyViolation(
                f"Tool '{tool_name}' is refused: the policy's allowlist is empty, so no "
                "tool is allowed",
                violation_type=ViolationType.EMPTY_ALLOWLIST.value,
                details={"tool": tool_name, "allowed": []},
            )
        if not any(self._matches_pattern(tool_name, pattern) for pattern in self.allowed_tools):
            raise PolicyViolation(
                f"Tool '{tool_name}' is not in allowed tools list",
                violation_type=ViolationType.TOOL_NOT_ALLOWED.value,
                details={"tool": tool_name, "allowed": self.allowed_tools},
            )

    def check_time_restriction(self, tool_name: str, dt: datetime | None = None) -> None:
        """Check if a tool call is within allowed time window.

        Args:
            tool_name: Name of the tool to check.
            dt: Datetime to check against. Defaults to now.

        Raises:
            PolicyViolation: If outside allowed time window.
        """
        matching_patterns = self._find_matching_patterns(tool_name, self._time_windows)

        if not matching_patterns:
            return  # No time restriction applies

        # Use most specific matching pattern
        pattern = matching_patterns[0]
        window = self._time_windows[pattern]

        if not window.is_within(dt):
            dt = dt or datetime.now()
            raise PolicyViolation(
                f"Tool '{tool_name}' is time-restricted. "
                f"Allowed: {self.time_restrictions[pattern]}, "
                f"Current: {dt.strftime('%H:%M')}",
                violation_type=ViolationType.TIME_RESTRICTED.value,
                details={
                    "tool": tool_name,
                    "pattern": pattern,
                    "allowed_window": self.time_restrictions[pattern],
                    "current_time": dt.strftime("%H:%M"),
                },
            )

    def check_rate_limit(self, tool_name: str, agent: AgentIdentity | None = None) -> RateCharge:
        """Take a rate token for a tool call, from each bucket that applies.

        Under ``rate_limit_mode="most_specific"`` one bucket applies, the most specific
        pattern's; under ``"all"``, every matching pattern's, all or none. Under
        ``rate_limit_scope="agent"`` each is the agent's own bucket for the pattern.

        Args:
            tool_name: Name of the tool to check.
            agent: The caller, whose bucket ``rate_limit_scope="agent"`` uses.

        Returns:
            The tokens taken, so a call refused later can give them back.

        Raises:
            PolicyViolation: If a bucket has no token; no token is taken then.
        """
        patterns = self._find_matching_patterns(tool_name, self._rate_limiters)
        if self.rate_limit_mode == "most_specific":
            patterns = patterns[:1]
        charge = RateCharge()
        for pattern in patterns:
            limiter = self._limiter_for(pattern, agent)
            if not limiter.acquire():
                charge.refund()
                self._raise_rate_limited(tool_name, pattern, limiter)
            charge.limiters.append(limiter)
        return charge

    def _limiter_for(self, pattern: str, agent: AgentIdentity | None) -> RateLimit:
        """The bucket a call draws on for ``pattern``: the policy's, or its agent's.

        An agent's first bucket on a policy a reload has replaced is the replacement's
        (when it carries the pattern unchanged), so the call is counted where the agent's
        next call looks.
        """
        if self.rate_limit_scope == "policy":
            return self._rate_limiters[pattern]
        key = (pattern, agent.agent_id if agent is not None else "")
        with self._lock:
            limiter = self._agent_limiters.get(key)
            if limiter is not None:
                return limiter
            newest = self._newest()
            if newest is None or not newest._carries_limit(self, pattern):
                limiter = RateLimit.parse(self.rate_limits[pattern])
                self._agent_limiters[key] = limiter
                return limiter
        # Outside this policy's lock: the newest takes its own (one more step only when a
        # reload landed meanwhile).
        limiter = newest._limiter_for(pattern, agent)
        with self._lock:
            return self._agent_limiters.setdefault(key, limiter)

    def _newest(self) -> SecurityPolicy | None:
        """The newest policy of this one's reload lineage, unless it is this one."""
        newest = self._successor[0] if self._successor else None
        return None if newest is None or newest is self else newest

    def _carries_limit(self, previous: SecurityPolicy, pattern: str) -> bool:
        """Whether a reload from ``previous`` carries ``pattern``'s agent buckets here."""
        same_scope = self.rate_limit_scope == previous.rate_limit_scope
        return same_scope and self.rate_limits.get(pattern) == previous.rate_limits.get(pattern)

    def _raise_rate_limited(self, tool_name: str, pattern: str, limiter: RateLimit) -> NoReturn:
        raise PolicyViolation(
            f"Rate limit exceeded for tool '{tool_name}'. Limit: {self.rate_limits[pattern]}",
            violation_type=ViolationType.RATE_LIMITED.value,
            details={
                "tool": tool_name,
                "pattern": pattern,
                "limit": self.rate_limits[pattern],
                "remaining": limiter.remaining(),
                # Until 0.10.18 this was missing, and the refusal told the model to
                # wait a flat 60 seconds whatever the limit ("1/hour" included). At
                # least 1: the acquire above just failed, whatever refilled since.
                "reset_seconds": max(1, limiter.seconds_until_available()),
            },
        )

    def check_agent_identity(self, agent: AgentIdentity | None) -> None:
        """Check if agent identity meets policy requirements.

        Args:
            agent: Agent identity to check.

        Raises:
            PolicyViolation: If agent identity requirements not met.
        """
        if self.require_agent_id and agent is None:
            raise PolicyViolation(
                "Agent identity required but not provided",
                violation_type="agent_required",
                details={},
            )

        # An anonymous caller holds no role. Until 0.10.13 the check was skipped for one,
        # which let every call through a policy restricted to named roles.
        if self.allowed_roles and (
            agent is None or not any(agent.has_role(role) for role in self.allowed_roles)
        ):
            held = agent.roles if agent is not None else []
            raise PolicyViolation(
                f"Agent does not have required role. "
                f"Required: one of {self.allowed_roles}, "
                f"Agent roles: {held if agent is not None else 'none (no agent identity)'}",
                violation_type="role_required",
                details={
                    "required_roles": self.allowed_roles,
                    "agent_roles": held,
                },
            )

    def check_reauthorization(
        self,
        tool_name: str,
        context: Any | None,
        *,
        args_digest: str | None = None,
    ) -> None:
        """V0.8.6 debate-amplification guard.

        When ``reauth_on_untrusted_reinvocation`` is True, this method
        blocks any tool reinvocation past ``untrusted_reinvocation_threshold``
        unless the calling harness has issued ``context.authorize_once(tool_name)``
        on the current ``AirlockContext`` since the last untrusted-marked
        tool output. Threat model: arXiv:2605.22001 ("Blind Spots in the
        Guard", Pai 2026) found Llama Guard 3 IDR drops to 0.000 on
        domain-camouflaged payloads, so any tool output flowing back into
        the model context can carry an undetectable directive that
        amplifies across sub-agents on reinvocation.

        Args:
            tool_name: Tool being invoked.
            context: AirlockContext for the current call (or None — no-op).
            args_digest: The call's :func:`~agent_airlock.approvals.args_digest`, which
                a grant bound to arguments must match (0.10.29).

        Raises:
            PolicyViolation: If reauthorization is required but not granted.
        """
        if not self.reauth_on_untrusted_reinvocation:
            return
        if context is None:
            return
        # Duck-typed: avoid a hard import cycle with context.py
        counts: dict[str, int] = getattr(context, "untrusted_reinvocation_count", {})
        prior = counts.get(tool_name, 0)
        # A door run's counts at their bound, each at or past the threshold, cannot count
        # this tool's output: it needs a grant as a counted one does (doors.runs._Counts).
        full_for = getattr(counts, "full_for", None)
        full = callable(full_for) and full_for(tool_name, self.untrusted_reinvocation_threshold)
        if prior < self.untrusted_reinvocation_threshold and not full:
            return
        # Spend the one-shot grant, under its store's lock (0.10.29; it was checked and
        # then discarded, so two concurrent calls could both pass).
        if consume_grant(context, tool_name, args_digest):
            return
        raise PolicyViolation(
            (
                f"Tool '{tool_name}' reinvocation requires re-authorization "
                f"(camouflage-resistant guard: {prior} prior call(s), "
                f"threshold {self.untrusted_reinvocation_threshold}). "
                "Call context.authorize_once(tool_name) to grant one more invocation. "
                "Rationale: tool output may carry a domain-camouflaged directive "
                "(arXiv:2605.22001)."
            ),
            violation_type=ViolationType.REAUTH_REQUIRED.value,
            details={
                "tool": tool_name,
                "prior_invocations": prior,
                "threshold": self.untrusted_reinvocation_threshold,
                **({"reason": "counts_full"} if full else {}),
            },
        )

    def check(
        self,
        tool_name: str,
        agent: AgentIdentity | None = None,
        dt: datetime | None = None,
    ) -> RateCharge:
        """Run all policy checks for a tool call.

        Args:
            tool_name: Name of the tool to check.
            agent: Agent identity (optional).
            dt: Datetime for time checks (defaults to now).

        Returns:
            The rate tokens the call took (V0.10.29; it returned None), which a caller
            refusing the call afterwards gives back with ``refund()``.

        Raises:
            PolicyViolation: If any policy check fails. A :class:`PolicyEscalation`
                carries the call's tokens on ``rate_charge``.
        """
        logger.debug(
            "policy_check",
            tool=tool_name,
            agent_id=agent.agent_id if agent else None,
        )

        # Check agent identity
        self.check_agent_identity(agent)

        # Check allow/deny lists
        self.check_tool_allowed(tool_name)

        # Check time restrictions
        self.check_time_restriction(tool_name, dt)

        # Check rate limits
        charge = self.check_rate_limit(tool_name, agent)

        # V0.8.74: escalation is checked LAST, on purpose. Everything above is a
        # denial; reaching here means the call would otherwise be allowed. Only an
        # otherwise-allowable call can be escalated, so a denied tool can never be
        # softened into "ask a human".
        try:
            self.check_escalation(tool_name)
        except PolicyEscalation as escalation:
            escalation.rate_charge = charge
            raise

        logger.debug("policy_check_passed", tool=tool_name)
        return charge

    def check_escalation(self, tool_name: str) -> None:
        """Raise :class:`PolicyEscalation` if this tool matches an escalation rule.

        Args:
            tool_name: Name of the tool to check.

        Raises:
            PolicyEscalation: If ``tool_name`` matches an ``escalate_tools`` pattern.
                The caller routes this to the approver; if it does not, the exception
                is a :class:`PolicyViolation` and the call blocks.
        """
        if not self.escalate_tools:
            return

        matching = self._find_matching_patterns(tool_name, self.escalate_tools)
        if not matching:
            return

        # Most specific pattern wins, matching the precedence used by rate_limits.
        rule = max(matching, key=len)
        reason = self.escalate_tools[rule]

        logger.info(
            "policy_escalation_required",
            tool=tool_name,
            rule=rule,
            reason=reason,
            has_approver=self.approver is not None,
        )
        raise PolicyEscalation(
            f"Tool '{tool_name}' requires human approval (rule {rule!r}): {reason}",
            tool_name=tool_name,
            reason=reason,
            rule=rule,
        )

    # -- v0.8.7 per-model-tier cost budget --

    def check_model_tier_budget(
        self,
        *,
        tier_label: str | None,
        input_tokens: int,
        cost_tracker: CostTracker,
        model_id: str | None = None,
    ) -> BudgetEstimate | None:
        """Run the per-model-tier budget pre-execute check.

        No-op when ``model_tier_budget`` is None. When set, resolves the
        tier (caller-supplied ``tier_label`` wins; otherwise the budget's
        ``tier_resolver`` is tried with ``model_id``; otherwise the
        budget's ``strict_tier`` is used) and runs the worst-case cost
        estimate. Raises :class:`AirlockBudgetExceeded` on cap breach.

        Args:
            tier_label: Explicit tier label (e.g. the router's
                ``airlock_tier`` context-metadata tag). May be None — the
                budget will fall back via resolver or to ``strict_tier``.
            input_tokens: Caller's best estimate of input tokens for the
                call. Pass 0 if unknown.
            cost_tracker: Cost tracker carrying the pricing table.
            model_id: Optional model identifier, surfaced in telemetry
                and threaded to the resolver.

        Returns:
            The :class:`BudgetEstimate` to thread into post-execute
            reconciliation, or None when no budget is configured.

        Raises:
            AirlockBudgetExceeded: If the worst-case estimate exceeds
                the resolved tier's cap.
            UnknownTierError: If ``tier_label`` is explicitly supplied
                but not a configured tier.
        """
        if self.model_tier_budget is None:
            return None
        resolved = self.model_tier_budget.resolve_tier(
            explicit=tier_label,
            model_id=model_id,
        )
        return self.model_tier_budget.check_pre_execute(
            tier_label=resolved,
            input_tokens=input_tokens,
            cost_tracker=cost_tracker,
            model_id=model_id,
        )

    def _call_metadata_requirement(self) -> str | None:
        """What this policy reads only from the host's call metadata, or None (1.4.0).

        ``@Airlock`` reads a signed agent identity (``identity_keys``) and the transport's
        key exchange (``require_pq_key_exchange``) from the call's context metadata. A
        caller that runs only :meth:`check` (the permission prompt without input
        screening, ``ManagedAgentToolGate``) has none to read, so it refuses every call
        under such a policy rather than skip the requirement.
        """
        if self.identity_keys:
            return "a signed agent identity (identity_keys)"
        if self.require_pq_key_exchange:
            return "the transport's post-quantum key exchange (require_pq_key_exchange)"
        return None

    def reset_run(self, session_key: str) -> None:
        """Drop one run's entries from the per-run state this policy keeps (V0.10.29).

        That is the amplification ledger, the sequence guard's trace and the
        action-contradiction gate's flag kept under ``session_key``. A trace or flag kept
        under an agent id (``session_key_kind="agent_id"``, the default, when the call
        names an agent) is the agent's rather than one run's, and stays. A host calls this
        when a run ends; ``AirlockAdkPlugin`` does it for each ADK invocation it gave a run
        id.

        Args:
            session_key: The run's ``session_id``.
        """
        for store in (
            self._amplification_guard,
            self.sequence_guard,
            self.action_contradiction_gate,
        ):
            if store is not None:
                store.reset(session_key)

    # -- v0.5.5 policy freezing (CVE-2026-41349 consent-bypass guard) --

    def _canonical_bytes(self) -> bytes:
        """Serialize the public fields into stable bytes for digesting.

        Internal caches (``_time_windows``, ``_rate_limiters``, ``_lock``,
        ``_frozen_digest``) are deliberately excluded so the digest only
        covers user-visible configuration. A ``CapabilityPolicy`` is
        reduced to the integer values of its three ``Capability`` flags.
        A :class:`ModelTierBudget` is serialized via its
        ``canonical_payload()`` (tier_resolver callback is reduced to a
        boolean — callable identity is non-deterministic across processes
        and ``freeze()`` covers config, not behavior).
        """
        cap = self.capability_policy
        cap_tuple: tuple[int, int, int] | None = None
        if cap is not None:
            cap_tuple = (
                int(cap.granted.value),
                int(cap.denied.value),
                int(cap.require_sandbox_for.value),
            )
        tier_budget_payload = (
            self.model_tier_budget.canonical_payload()
            if self.model_tier_budget is not None
            else None
        )
        payload = {
            "allowed_tools": sorted(self.allowed_tools),
            "denied_tools": sorted(self.denied_tools),
            "time_restrictions": dict(sorted(self.time_restrictions.items())),
            "rate_limits": dict(sorted(self.rate_limits.items())),
            "require_agent_id": self.require_agent_id,
            "allowed_roles": sorted(self.allowed_roles),
            "capability_policy": cap_tuple,
            "reauth_on_untrusted_reinvocation": self.reauth_on_untrusted_reinvocation,
            "untrusted_reinvocation_threshold": self.untrusted_reinvocation_threshold,
            "default_deny": self.default_deny,
            "model_tier_budget": tier_budget_payload,
            # V0.8.74: escalation rules are a security decision, so freeze() must
            # cover them — a rule that could be deleted post-freeze without moving
            # the digest would let an operator silently drop a human gate. The
            # approver itself is reduced to a boolean: callable identity is not
            # deterministic across processes, and freeze() covers config, not
            # behavior (same treatment as ModelTierBudget's tier_resolver).
            "amplification_budget": (
                _budget_payload(self.amplification_budget)
                if self.amplification_budget is not None
                else None
            ),
            "escalate_tools": dict(sorted(self.escalate_tools.items())),
            "has_approver": self.approver is not None,
            "escalation_channel": self.escalation_channel,
            "escalation_timeout_seconds": _timeout_payload(self.escalation_timeout_seconds),
        }
        # V0.10.29: a standing grant admits calls without a human, so adding one after
        # freeze() moves the digest. Present only when set, so a policy without them keeps
        # the digest it had in 0.10.28.
        if self.standing_grants:
            payload["standing_grants"] = sorted(g.canonical() for g in self.standing_grants)
        if self.approval_ledger is not None:
            payload["has_approval_ledger"] = True
        # V0.10.29: dropping the source-to-sink gate after freeze() must move the digest.
        if self.data_flow_policy is not None:
            payload["data_flow_policy"] = self.data_flow_policy.canonical()
        if self.run_guard is not None:
            payload["run_guard"] = self.run_guard.canonical()
        if self.shell_command_policy is not None:
            payload["shell_command_policy"] = self.shell_command_policy.canonical()
        if self.effect_guard is not None:
            payload["effect_guard"] = self.effect_guard.canonical()
        # V0.10.29 settings, present only when changed so a policy that keeps the
        # defaults keeps the digest it had in 0.10.28.
        if self.rate_limit_mode != "most_specific":
            payload["rate_limit_mode"] = self.rate_limit_mode
        if self.rate_limit_scope != "policy":
            payload["rate_limit_scope"] = self.rate_limit_scope
        # V0.11.0: dropping the post-quantum transport requirement after freeze() must move
        # the digest. Present only when set, so a policy without it keeps its 0.10.41 one.
        if self.require_pq_key_exchange:
            payload["require_pq_key_exchange"] = True
        # 1.4.0: dropping or swapping a trusted identity key after freeze() must move the
        # digest; present only when set, so a policy without keys keeps its digest.
        if self.identity_keys:
            payload["identity_keys"] = sorted(self.identity_keys)
        # 0.13.0: these guards were outside the digest, so clearing one after freeze() (or
        # changing its settings) still passed verify_frozen(). Each is present only when
        # set, so a policy without them keeps its earlier digest.
        if self.stdio_mode != "allowlist":
            payload["stdio_mode"] = self.stdio_mode
        for name in _DIGESTED_GUARD_FIELDS:
            guard = getattr(self, name)
            if guard is not None:
                payload[name] = canonical_configuration(guard)
        if self.guards:
            payload["guards"] = [canonical_configuration(binding) for binding in self.guards]
        if self.enforcement != "enforce":
            payload["enforcement"] = self.enforcement
        return json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")

    def _compute_policy_digest(self) -> str:
        """Return the canonical SHA-256 hex digest of this policy's public fields."""
        return hashlib.sha256(self._canonical_bytes()).hexdigest()

    def freeze(self) -> SecurityPolicy:
        """Return a frozen copy of this policy with a SHA-256 digest.

        The returned instance will refuse :meth:`verify_frozen` checks
        after any mutation of ``allowed_tools`` / ``denied_tools`` /
        ``time_restrictions`` / ``rate_limits`` / ``require_agent_id``
        / ``allowed_roles`` / ``capability_policy``. The original
        instance is left unchanged.

        Note: ``threading.Lock`` can't be deep-copied, so this method
        rebuilds the ``SecurityPolicy`` from the public fields (which
        is all the digest cares about) and gets a fresh lock / cache
        for free via ``__post_init__``.

        Idempotent: calling ``freeze()`` on an already-frozen policy
        returns another fresh copy with the same canonical digest
        (since the digest is excluded from the canonical-bytes payload).

        Field-completeness (v0.8.74 fix)
        --------------------------------
        Through v0.8.73 this method rebuilt the policy from a hand-maintained
        list of constructor kwargs. Every field added after that list was
        written was therefore **silently dropped on freeze**, which inverted
        the method's purpose: freezing a hardened policy quietly relaxed it.
        Verified dropped before the fix — ``stdio_mode`` (``"disabled"`` reverted
        to ``"allowlist"``), ``sequence_guard``, ``action_contradiction_gate``,
        ``deserialization_guard``, ``trace_redaction``.

        The rebuild now iterates ``dataclasses.fields`` so it is complete by
        construction and a field added tomorrow cannot regress it. Underscore
        fields are skipped on purpose: ``_time_windows`` / ``_rate_limiters``
        are caches ``__post_init__`` rebuilds, ``_lock`` cannot be copied, and
        ``_frozen_digest`` is set below.
        """
        frozen = SecurityPolicy(**self._public_kwargs())
        with self._lock:
            frozen._revoked_grants = set(self._revoked_grants)
        frozen._frozen_digest = frozen._compute_policy_digest()
        return frozen

    def _public_kwargs(self) -> dict[str, Any]:
        """Every public field, ready to build a copy: what :meth:`freeze` and
        :meth:`narrow` rebuild a policy from.

        Containers are copied so the copy cannot be mutated through a reference the caller
        still holds. Guard objects and budgets are shared by reference, matching the
        pre-v0.8.74 treatment of capability_policy / model_tier_budget: they carry their
        own runtime state and must not be duplicated.
        """
        kwargs: dict[str, Any] = {}
        for spec in dc_fields(self):
            if spec.name.startswith("_"):
                continue
            value = getattr(self, spec.name)
            kwargs[spec.name] = (
                copy.deepcopy(value) if isinstance(value, dict | list | set) else value
            )
        return kwargs

    def narrow(
        self,
        *,
        allowed_tools: Sequence[str] | None = None,
        denied_tools: Sequence[str] = (),
        rate_limits: Mapping[str, str] | None = None,
        amplification_budget: AmplificationBudget | None = None,
    ) -> SecurityPolicy:
        """A copy of this policy that can only admit less (V0.10.29): for a delegated agent.

        Args:
            allowed_tools: The tools the copy may call, intersected with this policy's
                allowlist. Omitted, the allowlist is kept. An intersection that comes out
                empty admits no tool.
            denied_tools: Patterns added to this policy's deny list.
            rate_limits: Limits added to this policy's, or put in place of one for the same
                pattern. Each must be lower than every limit of this policy it could
                replace: no more calls at once and no faster.
            amplification_budget: A per-run call budget no looser than this policy's.

        Returns:
            A new, unfrozen policy for which :meth:`is_subset_of` this one is True. Every
            other field is this policy's, shared like :meth:`freeze` shares it.

        Raises:
            TypeError: A tool list is a string rather than a list of patterns.
            ValueError: A rate limit or the budget would admit more than this policy does.
        """
        from .delegation import narrow_policy

        return narrow_policy(
            self,
            allowed_tools=allowed_tools,
            denied_tools=denied_tools,
            rate_limits=rate_limits,
            amplification_budget=amplification_budget,
        )

    def is_subset_of(self, parent: SecurityPolicy) -> bool:
        """Whether this policy admits no call ``parent`` refuses (V0.10.29).

        Sound, not complete: False also when the subset cannot be proven from the
        policies' shape, such as a glob that may overlap another.
        :func:`agent_airlock.delegation.subset_problems` says what was not proven.
        """
        from .delegation import subset_problems

        return not subset_problems(self, parent)

    def _with_guards_of(self, previous: SecurityPolicy) -> SecurityPolicy:
        """Take ``previous``'s stateful guard objects (``_STATEFUL_FIELDS``) wherever their
        settings provably equal this policy's (0.13.0, a policy file reload), so sequence
        traces, contradiction signals and effect stores carry over. A call guard from
        ``refs`` is the same object in both, so its own state carries anyway; a guard built
        from a preset or table keeps none. Returns ``self``, which must not be frozen yet:
        the guards it takes describe the same digest.
        """
        if self.is_frozen():
            raise PolicyMutationError("_with_guards_of runs before freeze()")
        for name in _STATEFUL_FIELDS:
            mine, theirs = getattr(self, name), getattr(previous, name)
            if mine is not None and theirs is not None and _same_settings(mine, theirs):
                setattr(self, name, theirs)
        # 0.17.0: a call guard binding with the same id, tools, mode and settings keeps the
        # previous guard object, so its meters, spend and quarantines survive the reload.
        earlier = {binding.id: binding for binding in previous.guards}
        carried: list[Any] = []
        for binding in self.guards:
            old = earlier.get(binding.id)
            same = (
                old is not None
                and old.tools == binding.tools
                and old.mode == binding.mode
                and (old.guard is binding.guard or _same_settings(binding.guard, old.guard))
            )
            carried.append(old if same else binding)
        self.guards = tuple(carried)
        return self

    def _adopt_state(self, previous: SecurityPolicy, *, replaces: bool = True) -> None:
        """Carry ``previous``'s runtime state into this policy (0.13.0, a reload).

        Rate-limit buckets of every pattern whose limit is unchanged (per agent too),
        every revoked standing grant, and the run ledgers of an unchanged amplification
        budget. None of it is in the digest, so a frozen policy can take it. Without it a
        reload would hand every agent a full rate-limit bucket. Since 1.3.10 a policy that
        ``replaces`` ``previous`` (a policy-file reload) also becomes the newest of
        ``previous``'s lineage, so what a call still holding an older policy takes after
        the reload is carried too: call this last, once the replacement is certain to be
        used.

        Args:
            previous: The policy whose state this one takes.
            replaces: False for a copy that stands beside ``previous`` rather than
                replacing it (a preset attached, ``policy_presets._policy_with``): it takes
                the state as it is now and links to nothing, so neither policy is changed
                by what the other takes afterwards, as in 1.3.9.
        """
        unchanged = {
            pattern
            for pattern, limit in self.rate_limits.items()
            if previous.rate_limits.get(pattern) == limit
        }
        same_scope = self.rate_limit_scope == previous.rate_limit_scope
        if (
            previous._amplification_guard is not None
            and self.amplification_budget is previous.amplification_budget
        ):
            self._amplification_guard = previous._amplification_guard
        # One hold of ``previous``'s lock (1.3.10): its state is copied here first and this
        # policy published as the lineage's newest last, so a call that an older policy
        # forwards (``_limiter_for``, ``revoke_standing_grant``) either reaches ``previous``
        # before the copy, which the copy then carries, or this policy after it, never this
        # policy without ``previous``'s buckets. Older before newer is the only order these
        # two locks are ever held in together.
        # A copy that shares ``previous``'s state (``_share_state``) shares its lock too.
        own = contextlib.nullcontext() if self._lock is previous._lock else self._lock
        with previous._lock:
            with own:
                for pattern in unchanged & set(previous._rate_limiters):
                    self._rate_limiters[pattern] = previous._rate_limiters[pattern]
                if same_scope:
                    for key, bucket in previous._agent_limiters.items():
                        if key[0] in unchanged:
                            self._agent_limiters.setdefault(key, bucket)
                self._revoked_grants |= previous._revoked_grants
            if replaces:
                self._successor = previous._successor
                self._successor[:] = [self]

    def _share_state(self, source: SecurityPolicy) -> None:
        """Use ``source``'s runtime state as this policy's own, by reference (0.14.0).

        A door's copy of a policy with another approver must spend the same rate-limit
        buckets (per agent too), honour the same revoked grants and feed the same
        amplification ledgers as the policy itself, or a copy would start with full
        buckets and a reload of the source would lose what the copy spent. The lock is
        shared too, since it guards those very containers.
        """
        self._lock = source._lock
        self._rate_limiters = source._rate_limiters
        self._agent_limiters = source._agent_limiters
        self._revoked_grants = source._revoked_grants
        self._amplification_guard = source._amplification_guard
        self._successor = source._successor

    def is_frozen(self) -> bool:
        """Whether this policy was produced by :meth:`freeze`."""
        return self._frozen_digest is not None

    def verify_frozen(self, digest: str | None = None) -> None:
        """Raise :class:`PolicyMutationError` if the policy has drifted.

        Args:
            digest: Optional expected digest. If omitted, the digest
                stored on ``freeze()`` is used. Callers that want
                end-to-end custody (freeze in one process, verify in
                another) should pass the explicit value.

        Raises:
            PolicyMutationError: If the policy has not been frozen
                or if the stored / supplied digest does not match
                the recomputed digest of the current public fields.
        """
        if self._frozen_digest is None:
            raise PolicyMutationError(
                "SecurityPolicy.verify_frozen() called on an unfrozen policy — "
                "call freeze() first to lock the digest",
                stored_digest=None,
                actual_digest=None,
            )
        expected = digest if digest is not None else self._frozen_digest
        actual = self._compute_policy_digest()
        if actual != expected:
            raise PolicyMutationError(
                "SecurityPolicy has been mutated after freeze() — "
                f"expected digest {expected!r}, got {actual!r} "
                "(CVE-2026-41349 consent-bypass guard)",
                stored_digest=expected,
                actual_digest=actual,
            )


# Predefined policies for common use cases


PERMISSIVE_POLICY = SecurityPolicy(allowed_tools=["*"])
"""Allows all tools with no restrictions, with ``allowed_tools=["*"]`` (V0.10.29). Since
0.20.0 an empty allowlist refuses every tool, so ``["*"]`` is how a policy allows them all."""


def _get_strict_capability_policy() -> CapabilityPolicy:
    """The capability policy STRICT_POLICY carries.

    ``capabilities`` is a core module, so its import is not guarded: until 0.10.28 an
    ``ImportError`` here returned None and left STRICT_POLICY with no capability gate.
    """
    from .capabilities import Capability, CapabilityPolicy

    return CapabilityPolicy(
        granted=Capability.FILESYSTEM_READ | Capability.NETWORK_HTTPS | Capability.DATABASE_READ,
        denied=Capability.PROCESS_SHELL | Capability.FILESYSTEM_DELETE,
        require_sandbox_for=Capability.DANGEROUS,
    )


def _get_read_only_capability_policy() -> CapabilityPolicy:
    """The capability policy READ_ONLY_POLICY carries (its import unguarded, as above)."""
    from .capabilities import Capability, CapabilityPolicy

    return CapabilityPolicy(
        granted=Capability.FILESYSTEM_READ | Capability.DATABASE_READ | Capability.NETWORK_HTTPS,
        denied=Capability.FILESYSTEM_WRITE
        | Capability.FILESYSTEM_DELETE
        | Capability.DATABASE_WRITE,
        require_sandbox_for=Capability.PROCESS_EXEC | Capability.PROCESS_SHELL,
    )


def _get_strict_trace_redaction() -> TraceRedactionPolicy:
    """Trace-redaction ON for the STRICT preset (RedAct-style, v0.8.24+).

    Enabled with an empty tenant id by default — operators set their own
    ``tenant_id`` / ``watermark_secret`` by constructing a
    :class:`~agent_airlock.trace_redaction.TraceRedactionPolicy` and assigning
    it to their policy's ``trace_redaction`` field. STRICT turning it ON means
    an ``OTelAuditExporter(policy=STRICT_POLICY)`` redacts and watermarks what it sends.
    """
    from .trace_redaction import TraceRedactionPolicy

    return TraceRedactionPolicy(enabled=True)


STRICT_POLICY = SecurityPolicy(
    allowed_tools=["*"],
    require_agent_id=True,
    rate_limits={"*": "100/hour"},
    capability_policy=_get_strict_capability_policy(),
    trace_redaction=_get_strict_trace_redaction(),
)
"""Requires agent identity, applies global rate limit, and enforces strict capabilities.

It does not restrict tool names: ``allowed_tools=["*"]`` (0.20.0, when an empty allowlist
began refusing every tool; the tools it admits are unchanged). Narrow it with
``STRICT_POLICY.narrow(allowed_tools=[...])``.

V0.4.0: Adds capability policy that:
- Grants: FILESYSTEM_READ, NETWORK_HTTPS, DATABASE_READ
- Denies: PROCESS_SHELL, FILESYSTEM_DELETE
- Requires sandbox for: DANGEROUS operations
"""


READ_ONLY_POLICY = SecurityPolicy(
    allowed_tools=["read_*", "get_*", "list_*", "search_*"],
    denied_tools=["write_*", "delete_*", "update_*", "create_*"],
    capability_policy=_get_read_only_capability_policy(),
)
"""Only allows read operations with matching capability policy.

V0.4.0: Adds capability policy that denies write/delete capabilities.
"""


BUSINESS_HOURS_POLICY = SecurityPolicy(
    allowed_tools=["*"],
    time_restrictions={
        "delete_*": "09:00-17:00",
        "drop_*": "09:00-17:00",
        "*_production": "09:00-17:00",
    },
)
"""Restricts dangerous operations to business hours. Every tool name is allowed
(``allowed_tools=["*"]``, 0.20.0)."""


def _get_camouflage_resistant_capability_policy() -> CapabilityPolicy:
    """The capability policy CAMOUFLAGE_RESISTANT_POLICY carries (its import unguarded).

    Denies the long tail of dangerous capabilities outright; granted set
    is empty so the caller must opt in per deployment.
    """
    from .capabilities import Capability, CapabilityPolicy

    return CapabilityPolicy(
        granted=Capability(0),
        denied=Capability.PROCESS_SHELL
        | Capability.PROCESS_EXEC
        | Capability.FILESYSTEM_DELETE
        | Capability.FILESYSTEM_WRITE,
        require_sandbox_for=Capability.DANGEROUS,
    )


CAMOUFLAGE_RESISTANT_POLICY = SecurityPolicy(
    allowed_tools=[],
    require_agent_id=True,
    capability_policy=_get_camouflage_resistant_capability_policy(),
    reauth_on_untrusted_reinvocation=True,
    untrusted_reinvocation_threshold=1,
    default_deny=True,
)
"""V0.8.6 preset: detector-independent defense against camouflaged prompt injection.

Targets the failure mode documented in arXiv:2605.22001 ("Blind Spots in
the Guard", Pai 2026): production detectors including Llama Guard 3 drop
to IDR=0.000 on domain-camouflaged injection payloads. Rather than rely
on payload-content signatures, this preset denies-by-default at every
seam an attacker would need to ride:

- Empty ``allowed_tools`` — caller MUST opt every tool in by name; no
  glob shortcuts. A camouflaged directive targeting an unregistered
  tool is blocked on allowlist grounds regardless of detector score.
- ``require_agent_id=True`` — calls without an attributable agent are
  rejected before any content scan.
- Dangerous capabilities (process exec/shell, filesystem write/delete)
  are denied; ``DANGEROUS`` requires sandbox.
- ``reauth_on_untrusted_reinvocation=True`` with threshold 1 — once a
  tool has run once and its output has flowed into the model context,
  any reinvocation requires an explicit ``context.authorize_once(tool)``
  grant from the harness. This breaks the multi-agent debate
  amplification path: a camouflaged directive embedded in tool output
  cannot fan out into repeated downstream invocations.

This preset is intentionally incomplete on its own: ``AirlockConfig``
also needs ``unknown_args=UnknownArgsMode.BLOCK``, ``sanitize_output=True``,
and a tight ``max_output_chars``. Use ``apply_camouflage_resistant()``
from :mod:`agent_airlock.camouflage_resistant` to compose both.
"""
