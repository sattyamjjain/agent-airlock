"""Quarantine an agent, a run or a tool until a person releases it (0.17.0, OWASP ASI10).

The kill switch stops everything; a run's halt latch stops one run from inside it. A
quarantine sits between them: an operator, an alert or an anomaly detector marks one agent
id, one session (run) or one tool name, and every guarded call that matches is refused,
across processes and restarts when the store is a file, until it is released or its time
runs out.

::

    store = QuarantineStore("/var/lib/airlock/quarantine.sqlite")
    policy = SecurityPolicy(guards=quarantine_defaults(store_path=...).to_guards())
    store.quarantine("agent", "billing-bot", reason="anomaly: 40 refunds in 5 minutes")

or from a shell: ``airlock quarantine add --store FILE --agent billing-bot --reason ...``.
The guard reads the store on every call, so a quarantine takes effect on the next call.
"""

from __future__ import annotations

import sqlite3
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Literal

from .guards import GuardCall, GuardResult

__all__ = ["KINDS", "Kind", "QuarantineEntry", "QuarantineGuard", "QuarantineStore"]

Kind = Literal["agent", "session", "tool"]
KINDS: tuple[Kind, ...] = ("agent", "session", "tool")


@dataclass(frozen=True)
class QuarantineEntry:
    kind: Kind
    value: str
    reason: str
    created_at: float
    until: float | None = None

    def active(self, now: float) -> bool:
        return self.until is None or now < self.until


class QuarantineStore:
    """Quarantined subjects, in memory or in a SQLite file several processes share."""

    def __init__(
        self, path: str | Path | None = None, *, clock: Callable[[], float] = time.time
    ) -> None:
        self._path = Path(path) if path is not None else None
        self._clock = clock
        self._lock = threading.Lock()
        self._memory: dict[tuple[str, str], QuarantineEntry] = {}
        if self._path is not None:
            with self._db() as db:
                db.execute(
                    "CREATE TABLE IF NOT EXISTS quarantine (kind TEXT, value TEXT, reason TEXT, "
                    "created_at REAL, until REAL, PRIMARY KEY (kind, value))"
                )

    def _db(self) -> sqlite3.Connection:
        assert self._path is not None  # nosec B101 - narrowing for mypy; only called with a path
        return sqlite3.connect(self._path, timeout=30.0)

    def quarantine(
        self, kind: Kind, value: str, *, reason: str, ttl_seconds: float | None = None
    ) -> QuarantineEntry:
        """Quarantine ``value`` of ``kind`` (replacing any entry for it).

        Raises:
            ValueError: An unknown kind, an empty value or reason, or a ttl that is not positive.
        """
        if kind not in KINDS or not value or not reason:
            raise ValueError("quarantine needs a kind (agent, session, tool), a value and a reason")
        if ttl_seconds is not None and ttl_seconds <= 0:
            raise ValueError("ttl_seconds must be positive")
        now = self._clock()
        entry = QuarantineEntry(
            kind, value, reason, now, now + ttl_seconds if ttl_seconds else None
        )
        with self._lock:
            if self._path is None:
                self._memory[(kind, value)] = entry
            else:
                with self._db() as db:
                    db.execute(
                        "INSERT OR REPLACE INTO quarantine VALUES (?, ?, ?, ?, ?)",
                        (kind, value, reason, entry.created_at, entry.until),
                    )
        return entry

    def release(self, kind: Kind, value: str) -> bool:
        """Lift a quarantine. True when there was one."""
        with self._lock:
            if self._path is None:
                return self._memory.pop((kind, value), None) is not None
            with self._db() as db:
                return (
                    db.execute(
                        "DELETE FROM quarantine WHERE kind = ? AND value = ?", (kind, value)
                    ).rowcount
                    > 0
                )

    def entries(self) -> list[QuarantineEntry]:
        """Every active quarantine."""
        now = self._clock()
        with self._lock:
            if self._path is None:
                found = list(self._memory.values())
            else:
                with self._db() as db:
                    rows = db.execute(
                        "SELECT kind, value, reason, created_at, until FROM quarantine"
                    ).fetchall()
                found = [QuarantineEntry(*row) for row in rows]
        return [e for e in found if e.active(now)]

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
        )
