"""The runs a ``DecisionEngine`` keeps between calls: one per principal and session.

``@Airlock`` keeps a run's state on the ``AirlockContext`` a host sets around the run: the
halt latch and call history ``RunGuard`` reads, the data-flow taint, the untrusted-output
counts ``reauth_on_untrusted_reinvocation`` reads, the ``authorize_once`` grants. A door
has no such context: each request names a session (``context.session_id``) and the engine
takes the principal from its own configuration or the serve token. :class:`RunStore` keeps
one run context per ``(principal, session_id)``, which every call naming that pair joins
(``core.join_run``), so ``airlock serve``, ``airlock run`` and the gateway doors apply those
settings across calls. (The data-flow taint needs the tool's ``@source`` / ``@sink``
declarations, which only an in-process adapter hands the engine, ``check(tags=)``; a door
request carries none.) A one-shot door (``airlock check``, an in-process ``airlock hook``)
builds a new engine per call and so keeps nothing; it still refuses a policy that needs
state unless ``--stateless-ok``.

A call that names no session belongs to no run, as an ``@Airlock`` call made with no
context around it: ``run_guard`` refuses it, a reauth policy refuses it, and a ``@sink``
under a ``data_flow_policy`` is refused.

The bounds, per engine (a ``without_deferral()`` sibling shares its engine's store):

- :data:`MAX_RUNS_PER_PRINCIPAL` runs per principal. A principal opening one more drops
  its own least recently used run that holds nothing, else its own least recently used run
  that holds only reauth counts. That gives the principal nothing it lacked: it names its
  sessions, so it could have named a new one.
- :data:`MAX_RUNS` runs in all. One more drops the least recently used run that holds
  nothing of the principal holding the most (then the next), never of a principal holding
  fewer runs than the one opening the session, so one principal's sessions cannot push out
  another's while it holds fewer than they do; else, in that order, one that holds only
  reauth counts.
- A count bound never drops a run that holds state that refuses calls (halted, a loop the
  run guard counted, tainted by an untrusted source, a call the reauth guard refused).
  When it would have to, the new session is refused (:class:`RunsFull`): a principal
  whose runs all hold such state gets no new session until one of them expires or the
  host ends it.
- A run that holds untrusted output counted for reauth, with no call refused yet, is
  dropped after every run that holds nothing and before any that holds state that refuses
  calls. Its counts go with it: that session's next call of a counted tool needs no grant,
  as in 1.3.9, where a door kept no run. The counts hold a run only once the reauth guard
  has refused a call in it, so counts cannot fill the store and refuse new sessions.
- An in-process adapter's store (``tenants=False``: its agent id is the application's, not
  a tenant's credential) has no per-principal bound, and at :data:`MAX_RUNS` drops the
  least recently used run holding nothing, else the least recently used holding only reauth
  counts, else the least recently used run, with a warning: an adapter's new session is
  never refused.
- A run keeps reauth counts for at most :data:`MAX_COUNTED_TOOLS` tools; counting one more
  drops the count of the tool counted least recently.
- A run unused for :data:`IDLE_SECONDS` is dropped, reauth counts and all, unless it holds
  state that refuses calls: that run is kept until it has been unused for
  :data:`KEPT_SECONDS`. A model can make a run go
  quiet (one slow tool call), so the state that refuses outlasts any tool's run time a
  host allows; a day is far past every host's tool timeout.
- A halted run is dropped :data:`KEPT_SECONDS` after it was halted, used since or not: a
  halt's lifetime counts from when it was set, so calls that keep arriving in a halted
  session do not keep it halted for ever.

A run is dropped whole: what remains of a session afterwards starts a new run.

A run also keeps the tool calls the engine admitted in it under an effect guard
(:meth:`RunStore.keep_effect`): a retry of one is refused by name (``effect_replayed``),
any other replay of a recorded ``tool_call_id`` as ``door_replay_not_admitted``. A run keeps at
most :data:`MAX_EFFECTS_PER_RUN`; a call that joined no run of the store (it names no
session, or an in-process adapter's call joined its host's run) is kept with its
principal and session among at most :data:`MAX_RUNS` such groups. What the store forgets
(a dropped run, a call past those bounds) is forgotten here only: the effect guard keeps
its record, so a replay is still refused, as ``door_replay_not_admitted``. Only the engine
gives a record back, for a call that did not run.
"""

from __future__ import annotations

import hashlib
import json
import threading
import time
from collections import OrderedDict
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from .._log import structlog
from ..context import AirlockContext
from ..exceptions import AirlockError

logger = structlog.get_logger("agent-airlock.doors.runs")

#: The runs kept per principal: about a busy day of separate agent sessions on one token.
MAX_RUNS_PER_PRINCIPAL = 1024
#: The runs kept in all, four principals' worth. Each is an ``AirlockContext`` with a
#: call history of at most 1,000 entries (``run_guard.RunState``).
MAX_RUNS = 4096
#: A run unused this long is dropped, unless it holds state that refuses calls.
IDLE_SECONDS = 3600.0
#: A run that holds state that refuses calls is dropped once unused this long, and a
#: halted run this long after it was halted.
KEPT_SECONDS = 86400.0
#: The admitted tool calls a run keeps, as many as its call history: past it the oldest is
#: forgotten here (the effect guard keeps its record, so its replay is still refused).
MAX_EFFECTS_PER_RUN = 1000
#: The tools a run keeps a reauth count for: counting one more drops the count of the tool
#: counted least recently, so that tool's next call in the session needs no grant, as in
#: 1.3.9, whose doors kept no count across calls. About 0.3 KiB a count with 256-character
#: tool names, so about 75 KiB a run and 0.3 GiB for :data:`MAX_RUNS` full runs.
MAX_COUNTED_TOOLS = 256
#: How often, at most, the store looks for idle runs to drop. A run is also checked for
#: idleness when a call names it, so this only frees memory sooner.
_SWEEP_SECONDS = 60.0

RunKey = tuple[str | None, str]
EffectKey = tuple[str | None, str | None]


class _Counts(dict[str, int]):
    """A run's reauth counts (``AirlockContext.untrusted_reinvocation_count``, shared by
    reference with each call that joins the run): at most :data:`MAX_COUNTED_TOOLS` tools,
    the one counted least recently dropped past the bound."""

    def __init__(self) -> None:
        super().__init__()
        self._lock = threading.Lock()

    def __setitem__(self, key: str, value: int) -> None:
        with self._lock:
            super().pop(key, None)
            super().__setitem__(key, value)
            while len(self) > MAX_COUNTED_TOOLS:
                super().__delitem__(next(iter(self)))


class RunsFull(AirlockError):
    """A new session would drop a run that holds state that refuses calls.

    Attributes:
        principal: The principal whose session was refused.
    """

    def __init__(self, principal: str | None) -> None:
        self.principal = principal
        super().__init__(
            "every run this session could replace holds state that refuses calls (a halt, a "
            "counted loop, a taint or a reauth refusal), so no new session is opened until "
            "one of them expires or the host ends it"
        )


def holds_refusals(run: AirlockContext[Any]) -> bool:
    """Whether ``run`` holds state that refuses later calls: a halt, a loop its run guard
    counted (the next one halts it), an untrusted source's taint (completed or still
    running), or a call ``reauth_on_untrusted_reinvocation`` refused. Untrusted output
    counted for reauth, with no call refused yet, is :func:`holds_counts`."""
    state = run._run_state
    return (
        run.halted
        or state._trips > 0
        or state.reauth_refused
        or bool(run._flow.sources())
        or run._flow.running() > 0
    )


def holds_counts(run: AirlockContext[Any]) -> bool:
    """Whether ``run`` holds untrusted output counted for ``reauth_on_untrusted_reinvocation``.
    A count bound drops such a run after every run holding nothing and before any that
    :func:`holds_refusals`; the idle hour drops it as it drops a run holding nothing."""
    return any(dict(run.untrusted_reinvocation_count).values())


def _tier(run: AirlockContext[Any]) -> int:
    """The order a count bound drops runs in: 0, a run holding nothing; 1, one holding only
    reauth counts; 2, one that :func:`holds_refusals`, never dropped by a door's bound."""
    if holds_refusals(run):
        return 2
    return 1 if holds_counts(run) else 0


def effect_scope(principal: str | None, session_id: str | None) -> str:
    """The scope a door keeps a call's effect record under: its principal and session, so
    one principal's ``tool_call_id`` never names another's call, nor another session's.
    ``door:`` and the SHA-256 of the pair, 69 characters whatever the pair holds: the record
    is kept under the scope, a colon and the ``tool_call_id`` as sent (``core._admit_effect``),
    which reads one way since the scope's length is fixed."""
    pair = json.dumps([principal, session_id]).encode("ascii")
    return "door:" + hashlib.sha256(pair).hexdigest()


def guard_key(principal: str | None, session_id: str | None) -> str:
    """The key the session-scoped guards keep a door run's trace under: the principal and
    the session together, written so that no two pairs give one key. With no session (a
    door's call that names none, and so joins no run), the principal's own key."""
    return json.dumps(["door-run", principal, session_id])


@dataclass
class _Entry:
    run: AirlockContext[Any]
    used: float
    # The tool calls the engine admitted in this run: tool_call_id to its EffectTicket.
    effects: OrderedDict[str, Any] = field(default_factory=OrderedDict)


class RunStore:
    """One ``AirlockContext`` per ``(principal, session_id)``, within the module's bounds.

    Args:
        guard_keys: Put :func:`guard_key` on each run, so the sequence guard keeps one
            trace per principal and session (a door, whose principal is a credential that
            many sessions share). False keeps the guard's own keying (an in-process
            adapter, whose agent id names one agent).
        tenants: Each principal is a tenant (a door's token): it keeps at most
            ``max_per_principal`` runs, and a new session that would drop a run holding
            state that refuses calls is refused (:class:`RunsFull`). False (an in-process
            adapter, whose agent id is the application's): no per-principal bound, and the
            store-wide bound drops the least recently used run holding no such state, else
            the least recently used run, with a warning. Defaults to ``guard_keys``.
        clock: Seconds, for the idle bounds (tests pass a fake).
    """

    def __init__(
        self,
        *,
        guard_keys: bool = True,
        tenants: bool | None = None,
        max_runs: int = MAX_RUNS,
        max_per_principal: int = MAX_RUNS_PER_PRINCIPAL,
        idle_seconds: float = IDLE_SECONDS,
        kept_seconds: float = KEPT_SECONDS,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        if max_runs < 1 or max_per_principal < 1:
            raise ValueError("a run store keeps at least one run")
        self.guard_keys = guard_keys
        self.tenants = guard_keys if tenants is None else tenants
        self._max_runs = max_runs
        self._max_per_principal = max_per_principal
        self._idle = idle_seconds
        self._kept = kept_seconds
        self._clock = clock
        self._lock = threading.Lock()
        self._order: OrderedDict[RunKey, _Entry] = OrderedDict()
        self._by_principal: dict[str | None, OrderedDict[str, _Entry]] = {}
        # Admitted calls that joined no run of this store, by (principal, session).
        self._loose: OrderedDict[EffectKey, OrderedDict[str, Any]] = OrderedDict()
        self._swept = clock()

    def __len__(self) -> int:
        with self._lock:
            return len(self._order)

    def run(self, principal: str | None, session_id: str) -> AirlockContext[Any]:
        """The run ``(principal, session_id)`` names, made when there is none.

        Raises:
            RunsFull: A new run would drop one that holds state that refuses calls.
        """
        now = self._clock()
        key = (principal, session_id)
        with self._lock:
            if now - self._swept >= _SWEEP_SECONDS:
                self._sweep(now)
            entry = self._order.get(key)
            if entry is not None and self._expired(entry, now):
                self._drop(key)
                entry = None
            if entry is None:
                try:
                    entry = self._add(key, now)
                except RunsFull:
                    self._sweep(now)  # a run past its time makes room before a refusal
                    entry = self._add(key, now)
            entry.used = now
            self._order.move_to_end(key)
            self._by_principal[principal].move_to_end(session_id)
            return entry.run

    def end(self, principal: str | None, session_id: str) -> None:
        """Drop the run, if kept: the host says the session is over."""
        with self._lock:
            if (principal, session_id) in self._order:
                self._drop((principal, session_id))

    def admitted(self, principal: str | None, session_id: str | None, call_id: str) -> bool:
        """Whether the engine admitted a call under ``call_id`` in this principal's session
        that is still kept (:meth:`keep_effect`)."""
        with self._lock:
            entry = self._order.get((principal, session_id)) if session_id is not None else None
            if entry is not None and call_id in entry.effects:
                return True
            group = self._loose.get((principal, session_id))
            return group is not None and call_id in group

    def keep_effect(
        self, principal: str | None, session_id: str | None, call_id: str, ticket: Any
    ) -> None:
        """Keep ``ticket``, the effect guard's ticket of a call the engine admitted, with
        the run ``(principal, session_id)`` names, or, when the call joined no run of this
        store, with its principal and session apart. What falls out of the bounds is
        forgotten here; the effect guard keeps its record."""
        with self._lock:
            entry = self._order.get((principal, session_id)) if session_id is not None else None
            if entry is not None:
                kept = entry.effects
            else:
                key = (principal, session_id)
                kept = self._loose.setdefault(key, OrderedDict())
                self._loose.move_to_end(key)
                while len(self._loose) > self._max_runs:
                    self._loose.popitem(last=False)
            kept[call_id] = ticket
            kept.move_to_end(call_id)
            while len(kept) > MAX_EFFECTS_PER_RUN:
                kept.popitem(last=False)

    def withdraw_effect(
        self, principal: str | None, session_id: str | None, call_id: str
    ) -> Any | None:
        """Forget the admitted call ``call_id`` of this principal's session; return its
        ticket, or None when none is kept."""
        with self._lock:
            entry = self._order.get((principal, session_id)) if session_id is not None else None
            if entry is not None and call_id in entry.effects:
                return entry.effects.pop(call_id)
            group = self._loose.get((principal, session_id))
            return group.pop(call_id, None) if group is not None else None

    def _add(self, key: RunKey, now: float) -> _Entry:
        principal, session_id = key
        own = self._by_principal.get(principal, OrderedDict())
        if not self.tenants:
            if len(self._order) >= self._max_runs:
                self._drop(self._least_recently_used())
        else:
            if len(own) >= self._max_per_principal:
                self._drop((principal, self._droppable(principal, own)))
            if len(self._order) >= self._max_runs:
                self._drop(self._droppable_anywhere(principal, len(own)))
        run: AirlockContext[Any] = AirlockContext(
            agent_id=principal, session_id=session_id, untrusted_reinvocation_count=_Counts()
        )
        run._run_state.clock = self._clock  # a halt is timed as the store times its runs
        if self.guard_keys:
            run._door_session_key = guard_key(principal, session_id)
        entry = _Entry(run=run, used=now)
        self._order[key] = entry
        # _drop may have emptied and removed the principal's map.
        self._by_principal.setdefault(principal, own)[session_id] = entry
        return entry

    @staticmethod
    def _droppable(principal: str | None, own: OrderedDict[str, _Entry]) -> str:
        """The least recently used of ``own``'s runs holding nothing, else the least
        recently used holding only reauth counts (:func:`_tier`)."""
        for tier in (0, 1):
            for session_id, entry in own.items():
                if _tier(entry.run) == tier:
                    return session_id
        raise RunsFull(principal)

    def _droppable_anywhere(self, principal: str | None, holds: int) -> RunKey:
        """The run the store-wide bound drops for ``principal``'s new session, while
        ``principal`` holds ``holds`` runs: the least recently used run holding nothing, of
        the principal holding the most runs (``principal`` first among equals), then the
        next, never of one holding fewer runs than ``principal``; else, in the same order,
        one holding only reauth counts (:func:`_tier`)."""
        ranked = sorted(
            self._by_principal.items(), key=lambda item: (-len(item[1]), item[0] != principal)
        )
        for tier in (0, 1):
            for owner, runs in ranked:
                if len(runs) < holds:
                    break
                for session_id, entry in runs.items():
                    if _tier(entry.run) == tier:
                        return owner, session_id
        raise RunsFull(principal)

    def _least_recently_used(self) -> RunKey:
        """The run an adapter's store drops for a new session: the least recently used
        holding nothing, else the least recently used holding only reauth counts, else the
        least recently used, said in a warning, since an in-process adapter's new session
        is never refused."""
        for tier in (0, 1):
            for key, entry in self._order.items():
                if _tier(entry.run) == tier:
                    return key
        key = next(iter(self._order))
        logger.warning("run_dropped_holding_refusals", principal=key[0], session_id=key[1])
        return key

    def _expired(self, entry: _Entry, now: float) -> bool:
        halted_at = entry.run._run_state.halted_at
        if halted_at is not None and now - halted_at >= self._kept:
            return True  # a halt lasts from when it was set, however the run is used
        idle = now - entry.used
        if idle < self._idle:
            return False
        return idle >= self._kept or not holds_refusals(entry.run)

    def _sweep(self, now: float) -> None:
        # Every run, not only the idle ones: a halted run in use expires too.
        self._swept = now
        for key, entry in list(self._order.items()):
            if self._expired(entry, now):
                self._drop(key)

    def _drop(self, key: RunKey) -> None:
        principal, session_id = key
        self._order.pop(key, None)
        own = self._by_principal.get(principal)
        if own is not None:
            own.pop(session_id, None)
            if not own:
                del self._by_principal[principal]
