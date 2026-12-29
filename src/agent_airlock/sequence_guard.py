"""Behavioral tool-call SEQUENCE anomaly guard (v0.8.12+).

Watches the ordered stream of tool calls within an agent session and flags
divergence from a declared expected ORDER. The guard is intentionally
behavior-only: it never reads the model's reasoning trace.

Why behavior-only
-----------------
Onyame, Zhou, Thopalli, Kailkhura & Agarwal — *The Fragility of
Chain-of-Thought Monitoring Across Typologically Diverse Languages*
(arXiv:2605.27901, May 2026) — report an average **95.9% chain-of-thought
unfaithfulness across 8B–120B-parameter models**, including answer-switching,
post-hoc rationalisation, and procedural exploitation of hints. Trusting the
model's stated *reasoning* to detect misbehavior is therefore not viable.
Trusting the model's *behavior* — the sequence of tools it actually invokes,
in the order it actually invokes them — is.

What this module is
-------------------
A per-session, in-process transition observer with two complementary modes:

- **DECLARED mode** — the operator supplies a permitted-transition DAG
  ``{from_tool: {allowed_next_tools}}`` (plus an entry-tool set keyed by the
  sentinel ``"__entry__"``). Any transition not in the DAG is a
  :class:`SequenceViolation`. This is the deny-by-default deployment
  posture and the easier mode to reason about.
- **BASELINE mode** — the guard maintains a per-session-key Markov transition
  profile in a local JSON file (no cloud, no PII — see below). On each call
  it computes ``P(curr | prev) = count(prev→curr) / Σ count(prev→*)`` for
  the observed transition and, once the sample has at least
  ``min_baseline_samples`` outbound observations from ``prev``, flags
  transitions with ``P < low_probability_threshold``. Under ``action="block"`` a
  flagged transition is refused and not learned (1.3.14), so a tool added after
  the samples are in stays refused however often it is called, a restart
  included, until the operator teaches the baseline. Run the same
  ``baseline_path`` under ``action="warn"``, or the policy in shadow mode, until
  the transition reaches the threshold; or stop the process and, in the file,
  add the tool's count under the session key and previous tool, or delete that
  previous tool's row to sample it anew. :meth:`SequenceGuard.reset` drops the
  traces alone, and a running guard does not read the file again.

What this module is NOT
-----------------------
Not :class:`agent_airlock.anomaly.AnomalyDetector` — which monitors call
**rate**, endpoint **diversity**, **error rate**, and **consecutive blocked**
counts over sliding windows. Those are aggregate per-window signals; this
module is a per-transition ORDER signal. The two are complementary: an
attacker who keeps the rate flat but reorders calls slips past
``AnomalyDetector``; an attacker who hammers a single permitted transition
slips past ``SequenceGuard``. Run both for layered coverage.

Not a chain-of-thought monitor. By construction.

Persisted-state privacy contract
--------------------------------
Only ``tool_name`` strings and SHA-256 *shape* hashes appear in the
baseline JSON. The shape hash is computed from positional-arg **types** and
keyword-arg **names** + **types** — never argument **values**. PII, secrets,
and otherwise sensitive payloads cannot end up on disk via this module.

Failure model
-------------
Deny-by-default. ``action="block"`` (the default) raises
:class:`SequenceViolation` on a flagged transition. ``action="warn"`` logs
via ``structlog``, emits an OTel attribute, and lets the call proceed —
useful for staging the enforcement turn-up against real traffic.

Reference
---------
- Onyame, E., Zhou, R., Thopalli, K., Kailkhura, B., & Agarwal, C.
  *The Fragility of Chain-of-Thought Monitoring Across Typologically
  Diverse Languages.* arXiv:2605.27901 (2026).
  https://arxiv.org/abs/2605.27901
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import os
import tempfile
import threading
from collections import OrderedDict
from collections.abc import Iterable, Iterator, Mapping
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal

from ._log import structlog
from ._owner_only import keep_mode_and_group
from .policy import PolicyViolation, ViolationType

logger = structlog.get_logger("agent-airlock.sequence_guard")


SequenceGuardMode = Literal["declared", "baseline"]
SequenceGuardAction = Literal["block", "warn"]
SessionKeyKind = Literal["agent_id", "session_id"]

ENTRY_SENTINEL = "__entry__"
"""DAG key that lists tool names permitted as the first call in a session."""

PREV_NONE_SENTINEL = "__none__"
"""Baseline-JSON key used for the synthetic ``prev`` of a session's first
call. Without it, the first-call distribution cannot be learned.
"""

#: Set by ``@Airlock`` around a call whose policy is in shadow mode: a violation is raised
#: there and only recorded, and the call goes on, so it is a step of the session (1.3.14).
_REFUSAL_IS_SHADOWED: ContextVar[bool] = ContextVar("airlock_sequence_shadowed", default=False)


@contextmanager
def _refusals_shadowed(shadowed: bool) -> Iterator[None]:
    """Judge a call whose violation the policy's shadow mode only records."""
    token = _REFUSAL_IS_SHADOWED.set(shadowed)
    try:
        yield
    finally:
        _REFUSAL_IS_SHADOWED.reset(token)


# ---------------------------------------------------------------------------
# Exceptions
# ---------------------------------------------------------------------------


class SequenceViolation(PolicyViolation):
    """Raised when a tool-call transition is rejected by the SequenceGuard.

    Subclasses :class:`PolicyViolation` so the existing ``@Airlock`` error
    handler (which already routes ``PolicyViolation`` through
    ``handle_policy_violation``) picks it up unchanged.

    ``fix_hints`` is what the model reads in place of the general policy hints. It is an
    attribute and not part of ``details``, which go to the log.
    """

    def __init__(
        self,
        message: str,
        *,
        mode: SequenceGuardMode,
        from_tool: str | None,
        to_tool: str,
        session_key: str,
        observed_probability: float | None = None,
        fix_hints: Iterable[str] = (),
    ) -> None:
        super().__init__(
            message=message,
            violation_type=ViolationType.TOOL_DENIED,
            details={
                "guard": "sequence_guard",
                "mode": mode,
                "from_tool": from_tool,
                "to_tool": to_tool,
                "session_key": session_key,
                "observed_probability": observed_probability,
            },
        )
        self.mode = mode
        self.from_tool = from_tool
        self.to_tool = to_tool
        self.session_key = session_key
        self.observed_probability = observed_probability
        self.fix_hints = list(fix_hints)


# ---------------------------------------------------------------------------
# Argument-shape hashing (no values on disk)
# ---------------------------------------------------------------------------


def args_shape_hash(args: tuple[Any, ...], kwargs: Mapping[str, Any]) -> str:
    """Return a stable SHA-256 hex of the *shape* of ``(args, kwargs)``.

    Stability rules:

    - Positional args contribute their **type names** in order. Two calls
      with the same arity and matching argument types hash identically
      regardless of value.
    - Keyword args contribute ``(sorted_key, type_name)`` pairs. Two calls
      with the same keyword names and value-types hash identically
      regardless of value or insertion order.
    - Argument **values** are never hashed. This is a deliberate
      privacy guarantee — the baseline JSON cannot leak PII or secrets
      through the shape hash.

    The shape hash is recorded alongside ``tool_name`` in the per-session
    transition history. Operators can use it later (e.g. via
    ``airlock studio``) to spot a "same tool, different argument shape"
    deviation — but the SequenceGuard itself currently only enforces
    against ``tool_name`` transitions.
    """
    arg_types = [type(a).__name__ for a in args]
    kwarg_pairs = sorted((k, type(v).__name__) for k, v in kwargs.items())
    canonical = json.dumps([arg_types, kwarg_pairs], separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


# ---------------------------------------------------------------------------
# Per-session state
# ---------------------------------------------------------------------------


@dataclass
class _SessionTrace:
    """Per-session ordered list of (tool_name, shape_hash) tuples + last tool."""

    history: list[tuple[str, str]] = field(default_factory=list)
    last_tool: str | None = None


# ---------------------------------------------------------------------------
# SequenceGuard
# ---------------------------------------------------------------------------


@dataclass
class SequenceGuard:
    """Behavioral tool-call sequence anomaly guard.

    Attached to a :class:`SecurityPolicy` via the optional ``sequence_guard``
    field. The runtime calls :meth:`record_and_check` from the ``@Airlock``
    seam right after the standard policy check, so the new logic is
    additive and zero-impact for callers who don't set it.

    Attributes:
        mode: ``"declared"`` (DAG-based deny-by-default) or ``"baseline"``
            (Markov-profile low-probability flag).
        action: ``"block"`` (default — raise :class:`SequenceViolation`)
            or ``"warn"`` (log + emit OTel attribute, do not raise).
        dag: Required in ``"declared"`` mode. A mapping
            ``{from_tool: {allowed_next_tools}}``. The key ``ENTRY_SENTINEL``
            (``"__entry__"``) lists tool names permitted as the first call
            in a session. Any transition not listed is a violation.
        baseline_path: Required in ``"baseline"`` mode. Path to a local
            JSON file used to persist the Markov transition counts. The
            file is created with ``{}`` on first use. **Only tool names
            and shape hashes are written — never argument values.**
        low_probability_threshold: ``baseline`` mode only. Transitions
            with ``P(to|from) < threshold`` are flagged. Default ``0.05``.
        min_baseline_samples: ``baseline`` mode only. A transition is
            NOT flagged until the outbound count from ``from`` reaches
            this many samples. Default ``50`` — avoids flagging during
            the cold-start phase before the model has been observed
            enough to be statistically meaningful.
        session_key_kind: ``"agent_id"`` (default) or ``"session_id"``.
            Selects which field of :class:`AirlockContext` keys the
            per-session trace. Falls back to ``"__anonymous__"`` if both
            are absent — and emits a structlog warning so deployments
            without identity don't silently log everything to one bucket.
        max_sessions: How many sessions' traces are kept in memory (V0.10.29).
            A new session past it drops the least recently used session's
            trace, logged as ``sequence_guard.session_evicted``; that
            session's next call is then read as its first. The persisted
            baseline is not trimmed.
    """

    mode: SequenceGuardMode
    action: SequenceGuardAction = "block"
    dag: Mapping[str, Iterable[str]] | None = None
    baseline_path: Path | None = None
    low_probability_threshold: float = 0.05
    min_baseline_samples: int = 50
    session_key_kind: SessionKeyKind = "agent_id"
    max_sessions: int = 10_000

    # --- internal state ---------------------------------------------------

    _traces: OrderedDict[str, _SessionTrace] = field(default_factory=OrderedDict, repr=False)
    _baseline_cache: dict[str, dict[str, dict[str, int]]] | None = field(default=None, repr=False)
    _normalised_dag: dict[str, frozenset[str]] | None = field(default=None, repr=False)
    _lock: threading.Lock = field(default_factory=threading.Lock, repr=False)

    def __post_init__(self) -> None:
        if self.mode == "declared":
            if self.dag is None:
                raise ValueError("SequenceGuard(mode='declared') requires a `dag` mapping")
            self._normalised_dag = {key: frozenset(values) for key, values in self.dag.items()}
            if ENTRY_SENTINEL not in self._normalised_dag:
                raise ValueError(
                    f"SequenceGuard.dag must include the {ENTRY_SENTINEL!r} "
                    "key listing tool names permitted as the first call"
                )
        elif self.mode == "baseline":
            if self.baseline_path is None:
                raise ValueError("SequenceGuard(mode='baseline') requires a `baseline_path`")
            if not (0.0 < self.low_probability_threshold <= 1.0):
                raise ValueError(
                    "low_probability_threshold must be in (0.0, 1.0]; "
                    f"got {self.low_probability_threshold!r}"
                )
            if self.min_baseline_samples < 1:
                raise ValueError(
                    f"min_baseline_samples must be >= 1; got {self.min_baseline_samples!r}"
                )
        else:
            raise ValueError(
                f"SequenceGuard.mode must be 'declared' or 'baseline'; got {self.mode!r}"
            )
        if self.action not in ("block", "warn"):
            raise ValueError(f"SequenceGuard.action must be 'block' or 'warn'; got {self.action!r}")
        sessions = self.max_sessions
        if isinstance(sessions, bool) or not isinstance(sessions, int) or sessions < 1:
            raise ValueError(
                f"SequenceGuard.max_sessions must be a whole number of 1 or more; got {sessions!r}"
            )

    # -- Public API -------------------------------------------------------

    def record_and_check(
        self,
        *,
        session_key: str,
        tool_name: str,
        args: tuple[Any, ...],
        kwargs: Mapping[str, Any],
        keep: bool = True,
    ) -> SequenceViolation | None:
        """Judge the call against its session trace, and append it when it is admitted.

        A call this guard refuses is no step of the session: it is appended to no trace and
        taught to no baseline (1.3.14), so the next call is judged from the last step that
        was admitted. One the guard admits (a clean
        transition, one flagged under ``action="warn"``, or one a shadow-mode policy lets
        through) is recorded even if a later gate refuses it.

        Args:
            session_key: Identifier for this session — typically
                ``context.agent_id`` or ``context.session_id`` depending
                on :attr:`session_key_kind`. The caller resolves the
                identifier; this method does not consult
                ``AirlockContext`` directly so it stays trivially testable.
            tool_name: The tool about to be invoked.
            args: Positional arguments — used only for the shape hash.
                Values are never read.
            kwargs: Keyword arguments — same shape-only treatment.
            keep: False (1.3.11) for a call a door keeps in no run (a LiteLLM call that
                names no caller, a ContextForge call that names no user): it is judged as
                the first call of a new trace, which is never stored, so no other call's
                history refuses it and it evicts no session's trace; in ``"baseline"`` mode
                the stored baseline under ``session_key`` judges it as a first call and is
                not written, so the baseline learns nothing from such calls and judges
                them only by a first-call row another call stored under that key.

        Returns:
            The violation when ``action="warn"`` flagged the transition (0.13.0, so
            ``@Airlock`` records it as a shadow refusal), else None.

        Raises:
            SequenceViolation: ``action="block"`` and the transition is
                flagged. ``action="warn"`` never raises.
        """
        shape = args_shape_hash(args, kwargs)
        with self._lock:
            if not keep:
                if self.mode == "declared":
                    return self._check_declared(
                        session_key=session_key, previous=None, tool_name=tool_name
                    )
                return self._check_baseline(
                    session_key=session_key, previous=None, tool_name=tool_name
                )
            # A refused first call makes no trace, so it evicts no other session's.
            held = self._trace_for(session_key) if session_key in self._traces else None
            previous = held.last_tool if held is not None else None
            judge = self._check_declared if self.mode == "declared" else self._check_baseline
            # Judged first, under the lock that records it: after a refusal the next call is
            # still judged from the last step the guard admitted (1.3.14).
            try:
                flagged = judge(session_key=session_key, previous=previous, tool_name=tool_name)
            except SequenceViolation:
                if _REFUSAL_IS_SHADOWED.get():
                    self._record_step(session_key, previous, tool_name, shape)
                raise
            self._record_step(session_key, previous, tool_name, shape)
            return flagged

    def _record_step(
        self, session_key: str, previous: str | None, tool_name: str, shape: str
    ) -> None:
        """Make the call the session's last step, and teach it to the baseline in
        ``"baseline"`` mode. Held under the lock that judged it."""
        if self.mode == "baseline":
            baseline = self._load_baseline()
            prev_key = previous if previous is not None else PREV_NONE_SENTINEL
            row = baseline.setdefault(session_key, {}).setdefault(prev_key, {})
            row[tool_name] = row.get(tool_name, 0) + 1
            self._persist_baseline(baseline)
        trace = self._trace_for(session_key)
        trace.history.append((tool_name, shape))
        trace.last_tool = tool_name

    def reset(self, session_key: str | None = None) -> None:
        """Drop in-memory trace(s).

        Args:
            session_key: If supplied, only that session's trace is dropped.
                If ``None``, every in-memory trace is dropped. The
                persisted baseline JSON (if any) is NOT touched.
        """
        with self._lock:
            if session_key is None:
                self._traces.clear()
            else:
                self._traces.pop(session_key, None)

    def history(self, session_key: str) -> list[tuple[str, str]]:
        """Return a snapshot copy of ``session_key``'s ordered trace.

        Returned tuples are ``(tool_name, shape_hash)``. The list is a
        copy — mutating it does not affect the guard's state.
        """
        with self._lock:
            trace = self._traces.get(session_key)
            return list(trace.history) if trace is not None else []

    # -- Internals --------------------------------------------------------

    def _trace_for(self, session_key: str) -> _SessionTrace:
        """The session's trace, now its most recently used; the caller holds the lock.

        One created past :attr:`max_sessions` drops the least recently used trace.
        """
        trace = self._traces.get(session_key)
        if trace is not None:
            self._traces.move_to_end(session_key)
            return trace
        trace = self._traces[session_key] = _SessionTrace()
        while len(self._traces) > self.max_sessions:
            evicted, dropped = self._traces.popitem(last=False)
            logger.warning(
                "sequence_guard.session_evicted",
                session_key=evicted,
                calls=len(dropped.history),
                max_sessions=self.max_sessions,
            )
        return trace

    @staticmethod
    def _order_hints(
        dag: Mapping[str, frozenset[str]], previous: str | None, tool_name: str
    ) -> list[str]:
        """What the model may do next, read from the declared order: the general hints send it
        to the administrator, though the refused tool may be permitted one step later."""
        permitted = sorted(dag.get(ENTRY_SENTINEL if previous is None else previous, ()))
        hints = [
            "The refusal is about the order of calls; changing the arguments will not help",
        ]
        if permitted:
            hints.append(f"Tools permitted as the next call: {', '.join(permitted)}")
        elif previous is None:
            hints.append("No tool is permitted as the first call; tell the user")
        else:
            hints.append("No tool is permitted after the last one; tell the user")
        # A step from the tool to itself does not lead to its first call.
        before = sorted(
            step
            for step, following in dag.items()
            if tool_name in following and step not in (ENTRY_SENTINEL, tool_name)
        )
        if before:
            hints.append(f"'{tool_name}' is permitted right after: {', '.join(before)}")
        elif tool_name not in dag.get(ENTRY_SENTINEL, ()):
            hints.append(f"No step leads to '{tool_name}'; continue without it, or tell the user")
        return hints

    def _check_declared(
        self, *, session_key: str, previous: str | None, tool_name: str
    ) -> SequenceViolation | None:
        assert self._normalised_dag is not None  # noqa: S101  # nosec B101 - guarded by __post_init__
        dag = self._normalised_dag

        if previous is None:
            permitted = dag.get(ENTRY_SENTINEL, frozenset())
            if tool_name not in permitted:
                return self._raise_or_warn(
                    SequenceViolation(
                        message=(
                            f"sequence_guard: tool {tool_name!r} is not in the "
                            f"entry set {sorted(permitted)!r}"
                        ),
                        mode="declared",
                        from_tool=None,
                        to_tool=tool_name,
                        session_key=session_key,
                        fix_hints=self._order_hints(dag, None, tool_name),
                    ),
                )
            return None

        permitted_next = dag.get(previous, frozenset())
        if tool_name not in permitted_next:
            return self._raise_or_warn(
                SequenceViolation(
                    message=(
                        f"sequence_guard: transition {previous!r} -> "
                        f"{tool_name!r} is not in the declared DAG "
                        f"(permitted from {previous!r}: {sorted(permitted_next)!r})"
                    ),
                    mode="declared",
                    from_tool=previous,
                    to_tool=tool_name,
                    session_key=session_key,
                    fix_hints=self._order_hints(dag, previous, tool_name),
                ),
            )
        return None

    def _check_baseline(
        self, *, session_key: str, previous: str | None, tool_name: str
    ) -> SequenceViolation | None:
        """Judge ``previous -> tool_name`` against the baseline under ``session_key``. The
        baseline learns it in :meth:`_record_step`, once it is admitted: repeating a refused
        transition does not teach the baseline to allow it (1.3.14)."""
        prev_key = previous if previous is not None else PREV_NONE_SENTINEL
        outbound = self._load_baseline().get(session_key, {}).get(prev_key, {})
        total = sum(outbound.values())

        # Cold-start: do not flag until enough outbound samples exist.
        if total < self.min_baseline_samples:
            return None
        observed_p = outbound.get(tool_name, 0) / total
        if observed_p >= self.low_probability_threshold:
            return None
        return self._raise_or_warn(
            SequenceViolation(
                message=(
                    f"sequence_guard: low-probability transition "
                    f"{previous!r} -> {tool_name!r} "
                    f"(observed P={observed_p:.4f}, threshold="
                    f"{self.low_probability_threshold:.4f}, "
                    f"samples_from_prev={total})"
                ),
                mode="baseline",
                from_tool=previous,
                to_tool=tool_name,
                session_key=session_key,
                observed_probability=observed_p,
            ),
        )

    def _load_baseline(self) -> dict[str, dict[str, dict[str, int]]]:
        """Load (or lazily initialise) the baseline JSON cache.

        Cached after the first read so repeat calls do not re-read disk.
        Caller is expected to hold ``self._lock`` when invoking this.
        """
        if self._baseline_cache is not None:
            return self._baseline_cache
        assert self.baseline_path is not None  # noqa: S101  # nosec B101 - guarded by __post_init__
        if self.baseline_path.exists():
            try:
                raw = json.loads(self.baseline_path.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError) as exc:
                logger.warning(
                    "sequence_guard.baseline_load_failed",
                    path=str(self.baseline_path),
                    error=str(exc),
                )
                raw = {}
        else:
            raw = {}
        # Defensive shape coercion: missing nested dicts become {} on read.
        coerced: dict[str, dict[str, dict[str, int]]] = {}
        if isinstance(raw, dict):
            for sk, prev_map in raw.items():
                if not isinstance(prev_map, dict):
                    continue
                coerced[sk] = {}
                for prev, next_map in prev_map.items():
                    if not isinstance(next_map, dict):
                        continue
                    coerced[sk][prev] = {
                        k: int(v) for k, v in next_map.items() if isinstance(v, int)
                    }
        self._baseline_cache = coerced
        return coerced

    def _persist_baseline(self, baseline: dict[str, dict[str, dict[str, int]]]) -> None:
        """Atomically rewrite the baseline JSON, which names each session's tools in order.

        Written to a fresh file beside it (``tempfile.mkstemp``: owner-only, ``O_EXCL``, no
        fixed name a link could be planted at), given the existing baseline's mode and group
        (``_owner_only.keep_mode_and_group``), then renamed over it, so a process killed
        mid-write leaves no partial file. Caller is expected to hold ``self._lock``.
        """
        assert self.baseline_path is not None  # noqa: S101  # nosec B101 - guarded by __post_init__
        self.baseline_path.parent.mkdir(parents=True, exist_ok=True)
        try:
            held: os.stat_result | None = os.stat(self.baseline_path)
        except FileNotFoundError:
            held = None
        fd, temporary = tempfile.mkstemp(
            dir=self.baseline_path.parent, prefix=f".{self.baseline_path.name}.", suffix=".tmp"
        )
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                if held is not None:
                    keep_mode_and_group(handle.fileno(), held, self.baseline_path)
                handle.write(json.dumps(baseline, separators=(",", ":")))
            os.replace(temporary, self.baseline_path)
        except BaseException:
            with contextlib.suppress(OSError):
                os.unlink(temporary)
            raise

    def _raise_or_warn(self, exc: SequenceViolation) -> SequenceViolation:
        """Emit the OTel attribute, then either raise or log per ``action``.

        The OTel attribute path is best-effort: we only touch the
        provider if a current span exists, so importing this module
        doesn't force OpenTelemetry on environments that don't use it.
        """
        self._emit_otel(exc)
        if self.action == "block":
            logger.warning(
                "sequence_guard.violation_block",
                **{k: v for k, v in exc.details.items() if v is not None},
            )
            raise exc
        logger.warning(
            "sequence_guard.violation_warn",
            **{k: v for k, v in exc.details.items() if v is not None},
        )
        return exc

    @staticmethod
    def _emit_otel(exc: SequenceViolation) -> None:
        """Best-effort OTel span attribute emission.

        Reuses the existing ``observability`` provider — does not import
        ``opentelemetry`` at module import time. Failures here are
        swallowed deliberately: telemetry must never break enforcement.
        """
        try:
            # The current span, whoever started it (the 0.15.0 execute_tool span under
            # AirlockConfig(telemetry="otel"), or the application's). Until 0.15.0 this
            # asked the observability provider's tracer for get_current_span, which no
            # tracer has, so nothing was ever recorded.
            from opentelemetry import trace

            span = trace.get_current_span()
            if not span.is_recording():
                return
            span.set_attribute("airlock.sequence_guard.mode", exc.mode)
            span.set_attribute(
                "airlock.sequence_guard.from_tool",
                exc.from_tool if exc.from_tool is not None else "__entry__",
            )
            span.set_attribute("airlock.sequence_guard.to_tool", exc.to_tool)
            span.set_attribute("airlock.sequence_guard.session_key", exc.session_key)
            if exc.observed_probability is not None:
                span.set_attribute(
                    "airlock.sequence_guard.observed_probability",
                    float(exc.observed_probability),
                )
        except Exception as inner:  # noqa: BLE001 - telemetry must never break the guard
            logger.debug("sequence_guard.otel_emit_failed", error=str(inner))


__all__ = [
    "ENTRY_SENTINEL",
    "PREV_NONE_SENTINEL",
    "SequenceGuard",
    "SequenceGuardAction",
    "SequenceGuardMode",
    "SequenceViolation",
    "SessionKeyKind",
    "args_shape_hash",
]
