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

A run is heavy (a ``RunGuard``'s call history of up to 1,000 calls, ledgers, counts); what
a refusal must keep is small. So a run is always droppable, and when it is dropped its
refusing state goes to the store's holds table, keyed by principal and session: a halt and
when it was set, loop trips, a reauth refusal and the reauth counts, an untrusted source's
taint. The session's next call gets a new run with that state back: a halted session is
refused, its trips and counts stand. A halt is recorded in the table when it is set
(``RunState.on_halt``), so no bound or drop loses it.

The bounds, per engine (a ``without_deferral()`` sibling shares its engine's store):

- Runs: :data:`MAX_RUNS_PER_PRINCIPAL` per principal and :data:`MAX_RUNS` in all. One more
  drops a run of the principal's own (per-principal bound) or of the principal holding the
  most runs, never one holding fewer than the opener (store-wide bound): the least recently
  used of its runs holding nothing, among its :data:`_DROP_SCAN` oldest, else the least
  recently used. A run never refuses a session.
- The holds table: :data:`MAX_HELD_PER_PRINCIPAL` sessions per principal and
  :data:`MAX_HELD` in all, and as many reauth counts. Past either, the oldest entries
  holding no halt are dropped first. A halted session keeps only its halt. A halt is never dropped: a principal whose own halts fill its bound gets no new
  session (:class:`RunsFull`, ``door_runs_full``), and when the whole table holds only
  halts, only the principal holding the most is refused. Another principal is never
  refused for one principal's traffic. An in-process adapter's store (``tenants=False``:
  its agent id is the application's, not a tenant's credential) has no per-principal
  bounds and never refuses a session: a table full of halts drops its oldest, with a
  warning.
- Time: a run unused for :data:`IDLE_SECONDS` is dropped; a halt lasts
  :data:`KEPT_SECONDS` from when it was set, however the session is used since; trips,
  reauth state and counts follow the idle hour from the run's last use, and a taint a day,
  as a tainted run was kept. The store sweeps at most once per :data:`_SWEEP_SECONDS`, and
  checks a run named by a call when the call names it.
- A run keeps reauth counts for at most :data:`MAX_COUNTED_TOOLS` tools; counting one more
  drops the least recently counted one below the policy's threshold, and with none below
  it the new tool stays uncounted and needs a grant.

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

import functools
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
from ..run_guard import RunState

logger = structlog.get_logger("agent-airlock.doors.runs")

#: The runs kept per principal: about a busy day of separate agent sessions on one token.
MAX_RUNS_PER_PRINCIPAL = 1024
#: The runs kept in all, four principals' worth. Each is an ``AirlockContext`` with a
#: call history of at most 1,000 entries (``run_guard.RunState``).
MAX_RUNS = 4096
#: The sessions whose refusing state the holds table keeps per principal, and the reauth
#: counts those entries hold: four times the runs, so a principal's halts fill it only far
#: past a busy day's sessions. An entry is about 1.5 KiB, a count about 0.3 KiB.
MAX_HELD_PER_PRINCIPAL = 4096
#: The sessions, and the counts, the holds table keeps in all: sixteen principals' worth,
#: about 0.1 GiB of entries and 20 MiB of counts at worst.
MAX_HELD = 16 * MAX_HELD_PER_PRINCIPAL
#: A run unused this long is dropped, and what the table holds besides a halt expires.
IDLE_SECONDS = 3600.0
#: A halt lasts this long from when it was set; a taint this long from the run's last use.
KEPT_SECONDS = 86400.0
#: The admitted tool calls a run keeps, as many as its call history: past it the oldest is
#: forgotten here (the effect guard keeps its record, so its replay is still refused).
MAX_EFFECTS_PER_RUN = 1000
#: The tools a run keeps a reauth count for: counting one more drops the least recently
#: counted one below the threshold (whose next call then needs no grant, as in 1.3.9, whose
#: doors kept no count across calls), never one at or past it. About 0.3 KiB a count with
#: 256-character tool names, so about 75 KiB a run and 0.3 GiB for :data:`MAX_RUNS` runs.
MAX_COUNTED_TOOLS = 256
#: How often, at most, the store looks for idle runs to drop. A run is also checked for
#: idleness when a call names it, so this only frees memory sooner.
_SWEEP_SECONDS = 60.0
#: How many of a principal's least recently used runs a bound looks through for one
#: holding nothing before it drops the oldest: a new session costs the same however many
#: runs hold state.
_DROP_SCAN = 64

RunKey = tuple[str | None, str]
EffectKey = tuple[str | None, str | None]


class _Counts(dict[str, int]):
    """A run's reauth counts (``AirlockContext.untrusted_reinvocation_count``, shared by
    reference with each call that joins the run): at most :data:`MAX_COUNTED_TOOLS` tools.
    A count at or past the policy's threshold is never dropped to make room."""

    def __init__(self) -> None:
        super().__init__()
        self._lock = threading.Lock()

    def count_output(self, tool: str, threshold: int | None) -> None:
        """Count one more untrusted output of ``tool`` (``mark_untrusted_output``). At the
        bound, the least recently counted tool whose count is below ``threshold`` makes
        room; when every count is at or past it, nothing is dropped and ``tool`` stays
        uncounted, so its next call needs a grant (:meth:`full_for`)."""
        with self._lock:
            if tool in self:
                super().__setitem__(tool, super().pop(tool) + 1)
                return
            if len(self) >= MAX_COUNTED_TOOLS:
                below = (name for name, n in self.items() if threshold is None or n < threshold)
                victim = next(below, None)
                if victim is None:
                    return
                super().__delitem__(victim)
            super().__setitem__(tool, 1)

    def full_for(self, tool: str, threshold: int) -> bool:
        """Whether ``tool`` is uncounted while the counts are at their bound and each at or
        past ``threshold``: its output could not be counted, so it needs a grant
        (``SecurityPolicy.check_reauthorization``)."""
        with self._lock:
            return (
                tool not in self
                and len(self) >= MAX_COUNTED_TOOLS
                and all(n >= threshold for n in self.values())
            )


class RunsFull(AirlockError):
    """A principal's halted sessions fill the holds table's bound a new session needs.

    Attributes:
        principal: The principal whose session was refused.
    """

    def __init__(self, principal: str | None) -> None:
        self.principal = principal
        super().__init__(
            "this principal's halted sessions fill the bound a new session needs, so no new "
            "session is opened until one of the halts expires, a day after it was set"
        )


def holds_refusals(run: AirlockContext[Any]) -> bool:
    """Whether ``run`` holds state that refuses later calls: a halt, a loop its run guard
    counted (the next one halts it), an untrusted source's taint (completed or still
    running), or a call ``reauth_on_untrusted_reinvocation`` refused. A bound drops a run
    holding none of it, nor :func:`holds_counts`, first; dropped, the state is held."""
    state = run._run_state
    return (
        run.halted
        or state._trips > 0
        or state.reauth_refused
        or bool(run._flow.sources())
        or run._flow.running() > 0
    )


def holds_counts(run: AirlockContext[Any]) -> bool:
    """Whether ``run`` holds untrusted output counted for ``reauth_on_untrusted_reinvocation``."""
    return any(dict(run.untrusted_reinvocation_count).values())


def effect_scope(principal: str | None) -> str:
    """The scope a door keeps a call's effect record under: its principal, so one
    principal's ``tool_call_id`` never names another's call, while a replay of it under
    another session of the same principal (a host resuming its log under a new session) is
    refused, as 1.3.9 refused it. ``door:`` and the SHA-256 of the principal, 69 characters
    whatever it holds: the record is kept under the scope, a colon and the ``tool_call_id``
    as sent (``core._admit_effect``), which reads one way since the scope's length is fixed."""
    named = json.dumps([principal]).encode("ascii")
    return "door:" + hashlib.sha256(named).hexdigest()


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


@dataclass
class _Held:
    """What a session's refusals keep after its run is dropped: one entry of the holds
    table. ``seen`` is the run's last use, from which its trips, reauth state, counts and
    taint expire; a halt expires :data:`KEPT_SECONDS` after ``halted_at``."""

    seen: float
    halted: str | None = None
    halted_at: float | None = None
    trips: int = 0
    reauth_refused: bool = False
    counts: dict[str, int] = field(default_factory=dict)
    taint: tuple[Any, ...] = ()

    def soft(self) -> bool:
        """Whether it holds anything besides a halt."""
        return bool(self.trips or self.reauth_refused or self.counts or self.taint)


def _held_of(run: AirlockContext[Any], seen: float) -> _Held:
    state = run._run_state
    return _Held(
        seen=seen,
        halted=state.halt_reason,
        halted_at=state.halted_at,
        trips=state._trips,
        reauth_refused=state.reauth_refused,
        counts={tool: n for tool, n in dict(run.untrusted_reinvocation_count).items() if n},
        taint=run._flow.sources(),
    )


class RunStore:
    """One ``AirlockContext`` per ``(principal, session_id)``, and the holds table that
    keeps a session's refusing state once its run is dropped, within the module's bounds.

    Args:
        guard_keys: Put :func:`guard_key` on each run, so the sequence guard keeps one
            trace per principal and session (a door, whose principal is a credential that
            many sessions share). False keeps the guard's own keying (an in-process
            adapter, whose agent id names one agent).
        tenants: Each principal is a tenant (a door's token): it keeps at most
            ``max_per_principal`` runs and ``max_held_per_principal`` held sessions, and
            its new session is refused (:class:`RunsFull`) only while its own halts fill
            that bound, or fill the store's while it holds the most. False (an in-process
            adapter, whose agent id is the application's): no per-principal bound, and a
            full table of halts drops its oldest, with a warning, rather than refuse.
            Defaults to ``guard_keys``.
        clock: Seconds, for the idle bounds (tests pass a fake).
    """

    def __init__(
        self,
        *,
        guard_keys: bool = True,
        tenants: bool | None = None,
        max_runs: int = MAX_RUNS,
        max_per_principal: int = MAX_RUNS_PER_PRINCIPAL,
        max_held: int = MAX_HELD,
        max_held_per_principal: int = MAX_HELD_PER_PRINCIPAL,
        idle_seconds: float = IDLE_SECONDS,
        kept_seconds: float = KEPT_SECONDS,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        if min(max_runs, max_per_principal, max_held, max_held_per_principal) < 1:
            raise ValueError("a run store keeps at least one run and one held session")
        self.guard_keys = guard_keys
        self.tenants = guard_keys if tenants is None else tenants
        self._max_runs = max_runs
        self._max_per_principal = max_per_principal
        self._max_held = max_held
        self._max_held_per_principal = max_held_per_principal
        self._idle = idle_seconds
        self._kept = kept_seconds
        self._clock = clock
        # Reentrant: a run's on_halt records into the table from whatever thread halts it.
        self._lock = threading.RLock()
        self._order: OrderedDict[RunKey, _Entry] = OrderedDict()
        self._by_principal: dict[str | None, OrderedDict[str, _Entry]] = {}
        # Admitted calls that joined no run of this store, by (principal, session).
        self._loose: OrderedDict[EffectKey, OrderedDict[str, Any]] = OrderedDict()
        # The holds table: every halted session, and the dropped runs' other state. Each
        # entry is counted as what it was held as (a halt, or the counts it held then), so
        # a later change to the entry's object never puts the counts out of step.
        self._held: dict[RunKey, _Held] = {}
        self._held_as: dict[RunKey, int | None] = {}  # None: a halt; else its count total
        self._soft: OrderedDict[RunKey, None] = OrderedDict()  # entries holding no halt
        self._soft_of: dict[str | None, OrderedDict[str, None]] = {}
        self._halts_of: dict[str | None, int] = {}
        # Reauth counts the soft entries hold, bounded like the entries themselves.
        self._counts_of: dict[str | None, int] = {}
        self._counts = 0
        self._swept = clock()

    def __len__(self) -> int:
        with self._lock:
            return len(self._order)

    def held(self) -> int:
        """How many sessions the holds table keeps."""
        with self._lock:
            return len(self._held)

    def run(self, principal: str | None, session_id: str) -> AirlockContext[Any]:
        """The run ``(principal, session_id)`` names, made when there is none, with any
        state the holds table keeps for the session restored on it.

        Raises:
            RunsFull: The principal's halts fill the bound a new session would need.
        """
        now = self._clock()
        key = (principal, session_id)
        with self._lock:
            if now - self._swept >= _SWEEP_SECONDS:
                self._sweep(now)
            entry = self._order.get(key)
            if entry is not None and self._expired(entry, now):
                self._drop(key, now)
                entry = None
            if entry is None:
                entry = self._add(key, now)
            entry.used = now
            self._order.move_to_end(key)
            self._by_principal[principal].move_to_end(session_id)
            return entry.run

    def end(self, principal: str | None, session_id: str) -> None:
        """Drop the run and what the table holds for it: the host says the session is over."""
        with self._lock:
            key = (principal, session_id)
            self._drop(key, self._clock(), keep=False)
            self._unhold(key)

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

    # Runs: always droppable, their refusing state moved to the holds table.

    def _add(self, key: RunKey, now: float) -> _Entry:
        principal, session_id = key
        if key not in self._held and self._full_of_halts(principal):
            raise RunsFull(principal)
        own = self._by_principal.get(principal, OrderedDict())
        if self.tenants and len(own) >= self._max_per_principal:
            self._drop((principal, _droppable(own)), now)
        if len(self._order) >= self._max_runs:
            # From the principal holding the most runs, the opener first among equals, so
            # one principal's sessions never push out another's while it holds fewer.
            owner = max(
                self._by_principal,
                key=lambda name: (len(self._by_principal[name]), name == principal),
            )
            self._drop((owner, _droppable(self._by_principal[owner])), now)
        run: AirlockContext[Any] = AirlockContext(
            agent_id=principal, session_id=session_id, untrusted_reinvocation_count=_Counts()
        )
        state = run._run_state
        state.clock = self._clock  # a halt is timed as the store times its runs
        state.on_halt = functools.partial(self._halted, key, state)
        if self.guard_keys:
            run._door_session_key = guard_key(principal, session_id)
        self._restore(key, run, now)
        entry = _Entry(run=run, used=now)
        self._order[key] = entry
        # _drop may have emptied and removed the principal's map.
        self._by_principal.setdefault(principal, own)[session_id] = entry
        return entry

    def _drop(self, key: RunKey, now: float, *, keep: bool = True) -> None:
        entry = self._order.pop(key, None)
        principal, session_id = key
        own = self._by_principal.get(principal)
        if own is not None:
            own.pop(session_id, None)
            if not own:
                del self._by_principal[principal]
        if entry is not None and keep:
            self._keep(key, entry, now)

    def _expired(self, entry: _Entry, now: float) -> bool:
        halted_at = entry.run._run_state.halted_at
        if halted_at is not None and now - halted_at >= self._kept:
            return True  # a halt lasts from when it was set, however the run is used
        return now - entry.used >= self._idle

    def _halted(self, key: RunKey, state: RunState) -> None:
        """A run of this store was halted (``RunState.on_halt``): hold the halt, and halt
        the session's live run too when the halted one was dropped meanwhile."""
        with self._lock:
            held = self._held.get(key)
            if held is None or held.halted is None:  # a halted session keeps only its halt
                held = _Held(
                    seen=self._clock(), halted=state.halt_reason, halted_at=state.halted_at
                )
                self._hold(key, held)
            live = self._order.get(key)
            if live is not None and live.run._run_state is not state:
                live.run._run_state.restore(halted=held.halted, halted_at=held.halted_at)

    def _sweep(self, now: float) -> None:
        self._swept = now
        while self._order:  # least recently used first: stop at the first run still in use
            key, entry = next(iter(self._order.items()))
            if now - entry.used < self._idle:
                break
            self._drop(key, now)
        for key, held in list(self._held.items()):
            if held.halted is not None and self._halt_over(held, now):
                if key in self._order:
                    self._drop(key, now)  # its halt is over: the session starts anew
                self._unhold(key)  # a halted entry held only its halt
            elif held.halted is None and self._soft_over(held, now):
                self._unhold(key)

    # The holds table.

    def _halt_over(self, held: _Held, now: float) -> bool:
        """Whether a held halt has lasted its day (a halt with no time has not)."""
        return held.halted_at is not None and now - held.halted_at >= self._kept

    def _soft_over(self, held: _Held, now: float) -> bool:
        """Whether a held entry's state besides a halt has expired: the idle hour, or a
        day for a taint, as a tainted run was kept."""
        return now - held.seen >= (self._kept if held.taint else self._idle)

    def _keep(self, key: RunKey, entry: _Entry, now: float) -> None:
        """A run is dropped: hold its halt for its day, or else its other state for its
        hour. A halted session refuses every call, so its other state is not kept."""
        held = _held_of(entry.run, entry.used)
        if held.halted_at is not None and now - held.halted_at >= self._kept:
            held.halted = held.halted_at = None
        soft = held.halted is None and held.soft() and not self._soft_over(held, now)
        if not soft:
            held.trips, held.reauth_refused, held.counts, held.taint = 0, False, {}, ()
        if held.halted is None and not soft:
            self._unhold(key)
        else:
            self._hold(key, held)

    def _restore(self, key: RunKey, run: AirlockContext[Any], now: float) -> None:
        """Give a new run what the table holds for its session."""
        held = self._held.get(key)
        if held is None:
            return
        halt = held.halted is not None and not self._halt_over(held, now)
        soft = held.soft() and not self._soft_over(held, now)
        run._run_state.restore(
            halted=held.halted if halt else None,
            halted_at=held.halted_at if halt else None,
            trips=held.trips if soft else 0,
            reauth_refused=held.reauth_refused and soft,
        )
        if soft:
            run.untrusted_reinvocation_count.update(held.counts)
            with run._flow._cond:
                run._flow._taint.extend(held.taint)
        if halt:  # the halt stays held; the rest now lives on the run
            self._hold(key, _Held(seen=now, halted=held.halted, halted_at=held.halted_at))
        else:
            self._unhold(key)

    def _full_of_halts(self, principal: str | None) -> bool:
        """Whether the principal's halts fill its bound, or fill the table while it holds
        the most: O(1) from the counts, but for the second test's max over principals."""
        if not self.tenants:
            return False
        halts = self._halts_of.get(principal, 0)
        if halts >= self._max_held_per_principal:
            return True
        return (
            halts > 0
            and not self._soft
            and len(self._held) >= self._max_held
            and halts >= max(self._halts_of.values())
        )

    def _hold(self, key: RunKey, held: _Held) -> None:
        principal, session_id = key
        self._unhold(key)
        self._held[key] = held
        if held.halted is not None:
            self._held_as[key] = None
            self._halts_of[principal] = self._halts_of.get(principal, 0) + 1
        else:
            counted = len(held.counts)
            self._held_as[key] = counted
            self._soft[key] = None
            self._soft_of.setdefault(principal, OrderedDict())[session_id] = None
            self._counts_of[principal] = self._counts_of.get(principal, 0) + counted
            self._counts += counted
        self._make_room(principal)

    def _unhold(self, key: RunKey) -> None:
        if self._held.pop(key, None) is None:
            return
        principal, session_id = key
        counted = self._held_as.pop(key)
        if counted is None:  # held as a halt
            left = self._halts_of.get(principal, 0) - 1
            if left > 0:
                self._halts_of[principal] = left
            else:
                self._halts_of.pop(principal, None)
            return
        self._soft.pop(key, None)
        own = self._soft_of.get(principal)
        if own is not None:
            own.pop(session_id, None)
            if not own:
                del self._soft_of[principal]
        self._counts -= counted
        left = self._counts_of.get(principal, 0) - counted
        if left > 0:
            self._counts_of[principal] = left
        else:
            self._counts_of.pop(principal, None)

    def _make_room(self, principal: str | None) -> None:
        """Past a bound, drop the oldest entries holding no halt: the principal's own past
        its bound, then anyone's past the table's. The bounds count entries and, apart,
        the reauth counts they hold. A door's halts are never dropped (a full table refuses
        new sessions instead); an adapter's oldest is, with a warning."""
        cap = self._max_held_per_principal
        if self.tenants:
            while (own := self._soft_of.get(principal)) and (
                len(own) + self._halts_of.get(principal, 0) > cap
                or self._counts_of.get(principal, 0) > cap
            ):
                self._unhold((principal, next(iter(own))))
        while self._soft and (len(self._held) > self._max_held or self._counts > self._max_held):
            self._unhold(next(iter(self._soft)))
        while not self.tenants and len(self._held) > self._max_held:
            key = next(iter(self._held))
            logger.warning("run_halt_dropped", principal=key[0], session_id=key[1])
            self._unhold(key)


def _droppable(runs: OrderedDict[str, _Entry]) -> str:
    """The run a bound drops from ``runs`` (least recently used first): the first holding
    nothing among the oldest :data:`_DROP_SCAN`, else the first of those with no untrusted
    source running (whose taint would land on the dropped run), else the oldest. Bounded,
    so a new session costs the same however many runs hold state."""
    fallback = None
    for index, (session_id, entry) in enumerate(runs.items()):
        if index >= _DROP_SCAN:
            break
        if not holds_refusals(entry.run) and not holds_counts(entry.run):
            return session_id
        if fallback is None and entry.run._flow.running() == 0:
            fallback = session_id
    return fallback if fallback is not None else next(iter(runs))
