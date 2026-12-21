"""Quarantine an agent, a run or a tool until a person releases it (0.17.0, OWASP ASI10).

The kill switch stops everything; a run's halt latch stops one run from inside it. A
quarantine sits between them: an operator, an alert or an anomaly detector marks one agent
id, one session (run) or one tool name, and every guarded call that matches is refused,
across processes and restarts when the store is a file, until it is released or its time
runs out.

::

    store = QuarantineStore("/var/lib/airlock/quarantine.sqlite")
    policy = SecurityPolicy(
        allowed_tools=["*"], guards=quarantine_defaults(store_path=...).to_guards()
    )
    store.quarantine("agent", "billing-bot", reason="anomaly: 40 refunds in 5 minutes")

or from a shell: ``airlock quarantine add --store FILE --agent billing-bot --reason ...``.
The guard reads the store on every call, so a quarantine takes effect on the next call.

Since 0.18.3 the store keeps a history: every add and release, with its time, its reason
and who ran it (``by``, as the caller names it; nothing here authenticates it), stays in
:meth:`QuarantineStore.history` after the quarantine is lifted. A refusal's audit record
carries the entry that refused it (``guard_note``: kind, value, reason, who set it, since
when), and the model still reads only that it is quarantined.
"""

from __future__ import annotations

import sqlite3
import threading
import time
from collections.abc import Callable, Generator
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Literal

from ._owner_only import create_owner_only
from .guards import GuardCall, GuardResult

__all__ = [
    "KINDS",
    "Action",
    "Kind",
    "QuarantineEntry",
    "QuarantineEvent",
    "QuarantineGuard",
    "QuarantineStore",
]

Kind = Literal["agent", "session", "tool"]
KINDS: tuple[Kind, ...] = ("agent", "session", "tool")
Action = Literal["add", "release"]


def _iso(timestamp: float) -> str:
    return datetime.fromtimestamp(timestamp, UTC).isoformat()


@dataclass(frozen=True)
class QuarantineEntry:
    kind: Kind
    value: str
    reason: str
    created_at: float
    until: float | None = None
    by: str | None = None

    def active(self, now: float) -> bool:
        return self.until is None or now < self.until

    def note(self) -> dict[str, str]:
        """What the audit record of a call this entry refuses carries (``guard_note``)."""
        note = {
            "kind": self.kind,
            "value": self.value,
            "reason": self.reason,
            "since": _iso(self.created_at),
        }
        if self.until is not None:
            note["until"] = _iso(self.until)
        if self.by:
            note["by"] = self.by
        return note


@dataclass(frozen=True)
class QuarantineEvent:
    """One add or release, as the store's history keeps it (0.18.3)."""

    action: Action
    kind: Kind
    value: str
    at: float
    reason: str | None = None
    by: str | None = None
    until: float | None = None

    def note(self) -> dict[str, str]:
        """What the audit record ``airlock quarantine`` writes for it carries."""
        note = {"action": self.action, "kind": self.kind, "value": self.value, "at": _iso(self.at)}
        if self.reason:
            note["reason"] = self.reason
        if self.by:
            note["by"] = self.by
        if self.until is not None:
            note["until"] = _iso(self.until)
        return note


_CREATE_ENTRIES = (
    "CREATE TABLE IF NOT EXISTS quarantine (kind TEXT, value TEXT, reason TEXT, "
    "created_at REAL, until REAL, set_by TEXT, PRIMARY KEY (kind, value))"
)
_CREATE_EVENTS = (
    "CREATE TABLE IF NOT EXISTS quarantine_events (seq INTEGER PRIMARY KEY AUTOINCREMENT, "
    "action TEXT, kind TEXT, value TEXT, at REAL, reason TEXT, actor TEXT, until REAL)"
)
_SELECT_ENTRIES = "SELECT kind, value, reason, created_at, until, set_by FROM quarantine"
_SELECT_OLDER_ENTRIES = "SELECT kind, value, reason, created_at, until FROM quarantine"


def _columns(db: sqlite3.Connection) -> set[str]:
    return {row[1] for row in db.execute("PRAGMA table_info(quarantine)")}


def _migrate(db: sqlite3.Connection) -> None:
    """Create the tables, and add ``set_by`` to a store a 0.17.0 to 0.18.2 release made.

    Raises:
        sqlite3.OperationalError: The file cannot be written.
    """
    db.execute(_CREATE_ENTRIES)
    if "set_by" not in _columns(db):
        try:
            db.execute("ALTER TABLE quarantine ADD COLUMN set_by TEXT")
        except sqlite3.OperationalError:
            if "set_by" not in _columns(db):  # unless another process added it first
                raise
    db.execute(_CREATE_EVENTS)


def _read_only(exc: sqlite3.OperationalError) -> bool:
    code = getattr(exc, "sqlite_errorcode", None)
    return isinstance(code, int) and code & 0xFF == sqlite3.SQLITE_READONLY


def _actor(by: object) -> str | None:
    """``by`` as stored: None for no name.

    Raises:
        ValueError: ``by`` is not a str or None.
    """
    if by is not None and not isinstance(by, str):
        raise ValueError("by must be a str or None")
    return by or None


class QuarantineStore:
    """Quarantined subjects, in memory or in a SQLite file several processes share."""

    def __init__(
        self, path: str | Path | None = None, *, clock: Callable[[], float] = time.time
    ) -> None:
        self._path = Path(path) if path is not None else None
        self._clock = clock
        self._lock = threading.Lock()
        self._memory: dict[tuple[str, str], QuarantineEntry] = {}
        self._events: list[QuarantineEvent] = []
        self._last_event: QuarantineEvent | None = None
        self._has_set_by = True
        if self._path is not None:
            with self._db() as db:
                try:
                    _migrate(db)
                except sqlite3.OperationalError as exc:
                    # A process that may only read the file (agents reading what an
                    # operator writes) reads an older store as it is; one with no table
                    # to read still fails here.
                    if not _read_only(exc) or not _columns(db):
                        raise
                self._has_set_by = "set_by" in _columns(db)

    @contextmanager
    def _db(self) -> Generator[sqlite3.Connection]:
        """A connection that commits on success, rolls back on error and is closed after."""
        assert self._path is not None  # nosec B101 - narrowing for mypy; only called with a path
        # Each call connects: a store file removed under a running process comes back
        # owner-only rather than with the umask's mode.
        create_owner_only(self._path)
        db = sqlite3.connect(self._path, timeout=30.0)
        try:
            with db:
                yield db
        finally:
            db.close()

    @property
    def last_event(self) -> QuarantineEvent | None:
        """The add or release this store object last recorded, whatever other processes
        sharing the file have done since."""
        return self._last_event

    def _record(self, db: sqlite3.Connection | None, event: QuarantineEvent) -> None:
        self._last_event = event
        if db is None:
            self._events.append(event)
            return
        db.execute(
            "INSERT INTO quarantine_events (action, kind, value, at, reason, actor, until) "
            "VALUES (?, ?, ?, ?, ?, ?, ?)",
            (
                event.action,
                event.kind,
                event.value,
                event.at,
                event.reason,
                event.by,
                event.until,
            ),
        )

    def quarantine(
        self,
        kind: Kind,
        value: str,
        *,
        reason: str,
        ttl_seconds: float | None = None,
        by: str | None = None,
    ) -> QuarantineEntry:
        """Quarantine ``value`` of ``kind`` (replacing any entry for it), and record it.

        ``by`` names who did it, as the caller says; it is stored, not verified.

        Raises:
            ValueError: An unknown kind, an empty value or reason, a ttl that is not
                positive, or a ``by`` that is not a str.
        """
        if kind not in KINDS or not value or not reason:
            raise ValueError("quarantine needs a kind (agent, session, tool), a value and a reason")
        if ttl_seconds is not None and ttl_seconds <= 0:
            raise ValueError("ttl_seconds must be positive")
        actor = _actor(by)
        now = self._clock()
        entry = QuarantineEntry(
            kind, value, reason, now, now + ttl_seconds if ttl_seconds else None, actor
        )
        event = QuarantineEvent("add", kind, value, now, reason, actor, entry.until)
        with self._lock:
            if self._path is None:
                self._memory[(kind, value)] = entry
                self._record(None, event)
            else:
                with self._db() as db:
                    _migrate(db)
                    self._has_set_by = True
                    db.execute(
                        "INSERT OR REPLACE INTO quarantine "
                        "(kind, value, reason, created_at, until, set_by) "
                        "VALUES (?, ?, ?, ?, ?, ?)",
                        (kind, value, reason, entry.created_at, entry.until, actor),
                    )
                    self._record(db, event)
        return entry

    def release(
        self, kind: Kind, value: str, *, by: str | None = None, reason: str | None = None
    ) -> bool:
        """Lift a quarantine and record who lifted it and why. True when there was an
        active one; an entry whose ttl ran out is cleared and counts as none, and nothing is
        recorded for none.

        Raises:
            ValueError: A ``by`` that is not a str.
        """
        actor = _actor(by)
        event = QuarantineEvent("release", kind, value, self._clock(), reason or None, actor)
        with self._lock:
            if self._path is None:
                entry = self._memory.pop((kind, value), None)
                released = entry is not None and entry.active(event.at)
                if released:
                    self._record(None, event)
                return released
            with self._db() as db:
                _migrate(db)
                self._has_set_by = True
                row = db.execute(
                    "SELECT until FROM quarantine WHERE kind = ? AND value = ?", (kind, value)
                ).fetchone()
                db.execute("DELETE FROM quarantine WHERE kind = ? AND value = ?", (kind, value))
                released = row is not None and (row[0] is None or event.at < row[0])
                if released:
                    self._record(db, event)
                return released

    def entries(self) -> list[QuarantineEntry]:
        """Every active quarantine."""
        now = self._clock()
        with self._lock:
            if self._path is None:
                found = list(self._memory.values())
            else:
                with self._db() as db:
                    if not self._has_set_by:  # an older store, opened read-only
                        self._has_set_by = "set_by" in _columns(db)
                    query = _SELECT_ENTRIES if self._has_set_by else _SELECT_OLDER_ENTRIES
                    rows = db.execute(query).fetchall()
                found = [QuarantineEntry(*row) for row in rows]
        return [e for e in found if e.active(now)]

    def history(
        self, *, kind: Kind | None = None, value: str | None = None
    ) -> list[QuarantineEvent]:
        """Every add and release, oldest first, of one subject when ``kind`` and ``value``
        are given. A quarantine whose ttl ran out has no release event, and a store no
        0.18.3 release has written to has none at all."""
        with self._lock:
            if self._path is None:
                events = list(self._events)
            else:
                with self._db() as db:
                    kept = db.execute(
                        "SELECT 1 FROM sqlite_master WHERE type = 'table' "
                        "AND name = 'quarantine_events'"
                    ).fetchone()
                    rows = (
                        db.execute(
                            "SELECT action, kind, value, at, reason, actor, until "
                            "FROM quarantine_events ORDER BY seq"
                        ).fetchall()
                        if kept
                        else []
                    )
                events = [QuarantineEvent(*row) for row in rows]
        return [
            e
            for e in events
            if (kind is None or e.kind == kind) and (value is None or e.value == value)
        ]

    def match(self, *, agent: str | None, session: str | None, tool: str) -> QuarantineEntry | None:
        """The active quarantine a call falls under, if any."""
        wanted = {("agent", agent), ("session", session), ("tool", tool)}
        for entry in self.entries():
            if (entry.kind, entry.value) in wanted:
                return entry
        return None


@dataclass
class QuarantineGuard:
    """Refuses every call from a quarantined agent or run, or to a quarantined tool."""

    store: QuarantineStore = field(default_factory=QuarantineStore)

    def settings_key(self) -> tuple[str, str | None]:
        """What makes two guards alike across a policy reload: the store's file (an
        in-memory store is kept by the reload itself, ``SecurityPolicy._with_guards_of``)."""
        path = self.store._path
        return ("quarantine", None if path is None else str(path))

    def check_call(self, call: GuardCall) -> GuardResult:
        entry = self.store.match(agent=call.agent_id, session=call.session_id, tool=call.tool)
        if entry is None:
            return GuardResult.allow()
        return GuardResult.deny(
            "quarantined",
            f"This {entry.kind} is quarantined; a person must release it before it can act.",
            detail=f"{entry.kind}={entry.value} reason={entry.reason}",
            fix_hints=("Stop and report; do not retry until the quarantine is lifted.",),
            retryable=False,
            note=entry.note(),
        )
