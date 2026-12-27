"""Run each side-effecting tool call at most once (V0.10.29).

A tool call whose response is lost after the tool took effect looks, to the caller, like a
call that failed: it times out, and the retry runs the tool again. Nothing on the
``@Airlock`` call path told the two apart. Raised in modelcontextprotocol/
modelcontextprotocol#3394 (arjun2075's reproduction: one logical ``tools/call``, two
external effects), BerriAI/litellm#43153, langchain-ai/langgraph#9185 and
langchain-ai/langchain#40688 (10 of 10 retries wrote twice; 0 of 10 with the call id as
the key).

``SecurityPolicy(effect_guard=EffectGuard())`` keys each call on the ``tool_call_id``
the host or adapter puts on the call's context metadata, never on an argument:

* before the tool runs, the call is recorded ``pending``; when it returns, ``committed``
  with the value it returned; when it raises an error that leaves the effect in doubt
  (a timeout or a connection reset after the request went out), ``unknown``;
* a call whose ``tool_call_id`` is ``committed`` returns the stored value without running,
  after every gate has run again (the first attempt's approval is never reused);
* one whose ``tool_call_id`` is ``pending`` or ``unknown`` is refused with
  ``effect_status_unknown`` unless the tool is tagged ``@reversibility("reversible")``,
  which may run again.

Each call also gets an ``idempotency_key``, the sha256 of the tool's name and its
canonical arguments, which the tool reads from ``get_current_context().idempotency_key``
to send to its backend: it is the same for the same business input whatever the
``tool_call_id``. An object whose value cannot be read (a database session passed as an
argument) is in the key by its type alone, so the key is the same whichever object it is.
The stored result of such a call is never handed to another call under its
``tool_call_id``, which is refused, since nothing shows it is the same call (1.3.14).
"""

from __future__ import annotations

import contextlib
import enum
import hashlib
import json
import re
import sqlite3
import threading
import time
import uuid
from collections.abc import Callable, Iterator, Mapping
from contextvars import ContextVar
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal, Protocol, TypeVar, runtime_checkable

from ._log import structlog
from ._owner_only import create_owner_only
from .approvals import NOT_IN_DIGEST, args_digest, digest_before_1_3_14, read_arguments
from .exceptions import AirlockError

logger = structlog.get_logger("agent-airlock.effect_guard")

__all__ = [
    "EffectGuard",
    "EffectOutcomeUnknown",
    "EffectRecord",
    "EffectStatus",
    "EffectStore",
    "EffectTicket",
    "InMemoryEffectStore",
    "SQLiteEffectStore",
    "Reversibility",
    "get_reversibility",
    "idempotency_key",
    "reversibility",
]

F = TypeVar("F", bound=Callable[..., Any])

Reversibility = Literal["reversible", "costly", "irreversible"]

#: Strictness, so the strictest tag on a tool's decorator chain wins.
_RANK: dict[str, int] = {"reversible": 0, "costly": 1, "irreversible": 2}
_ATTRIBUTE = "__airlock_reversibility__"


def reversibility(kind: Reversibility) -> Callable[[F], F]:
    """Declare how a tool's effect can be undone: static metadata, not inferred intent.

    ``"reversible"`` (re-running is harmless or undoable), ``"costly"`` (undoable at a
    price, such as a refund) or ``"irreversible"``. Read through the ``__wrapped__``
    chain like ``@requires``, above or below ``@Airlock``; the strictest tag found wins,
    and an untagged tool is irreversible to the effect guard. It is separate from the
    capability a tool needs: a refusal from either stands.

    Raises:
        ValueError: ``kind`` is not one of the three.
    """
    if kind not in _RANK:
        raise ValueError(f"reversibility must be one of {sorted(_RANK)}; got {kind!r}")

    def decorator(func: F) -> F:
        setattr(func, _ATTRIBUTE, kind)
        return func

    return decorator


def get_reversibility(func: Callable[..., Any]) -> Reversibility:
    """The strictest reversibility on ``func`` and its ``__wrapped__`` chain.

    Returns:
        ``"irreversible"`` when nothing on the chain is tagged.
    """
    found: list[Reversibility] = []
    seen: set[int] = set()
    current: Any = func
    for _ in range(33):
        tag = getattr(current, _ATTRIBUTE, None)
        if tag in _RANK:
            found.append(tag)
        inner = getattr(current, "__wrapped__", None)
        if inner is None or id(inner) in seen:
            break
        seen.add(id(inner))
        current = inner
    return max(found, key=_RANK.__getitem__) if found else "irreversible"


def idempotency_key(tool_name: str, arguments: Mapping[str, Any]) -> str:
    """The sha256 of ``tool_name`` and the canonical arguments: one per business input. An
    object whose value cannot be read counts by its type alone.

    Raises:
        ValueError: The arguments nest deeper than 32 levels or contain themselves.
    """
    return _key(tool_name, args_digest(arguments))


def _key(*parts: str) -> str:
    return hashlib.sha256("\n".join(parts).encode()).hexdigest()


class EffectOutcomeUnknown(AirlockError):
    """Raise from a tool whose effect may or may not have happened.

    The effect guard records the call ``unknown``, as it does for a timeout or a
    connection reset after the request went out, so a replay of an irreversible call is
    refused instead of run.
    """


class EffectStatus(str, enum.Enum):
    """Where a call's effect stands in the store."""

    PENDING = "pending"
    COMMITTED = "committed"
    UNKNOWN = "unknown"


@dataclass
class EffectRecord:
    """One ``tool_call_id``'s entry in an :class:`EffectStore`."""

    tool_call_id: str
    tool_name: str
    idempotency_key: str
    status: EffectStatus = EffectStatus.PENDING
    result: Any = None
    updated_at: float = field(default_factory=time.time)


@runtime_checkable
class EffectStore(Protocol):
    """Where the effect guard keeps each call's status.

    ``begin`` is the one operation that must be atomic: it records ``record`` as
    pending unless its ``tool_call_id`` is held, and returns None when the caller should
    run the tool. It also returns None, recording ``record`` again, for a held ``pending``
    or ``unknown`` entry with the same ``idempotency_key`` when ``rerun`` is True.
    Otherwise it returns the held entry unchanged.

    A store may also have ``get(tool_call_id)``, which returns the held entry or None. The
    guard asks one that has none, or whose ``get`` does something else, with ``begin`` and
    ``release`` (:func:`held_under`).
    """

    def begin(self, record: EffectRecord, *, rerun: bool) -> EffectRecord | None: ...

    def finish(self, tool_call_id: str, status: EffectStatus, result: Any = None) -> None: ...

    def release(self, tool_call_id: str) -> None: ...


#: The scope every in-process gate (``ToolCallGate``) keeps a call's record under (1.3.14):
#: the check's own record, never the host tool's under the bare ``tool_call_id``, since the
#: tool runs after the check and may be an ``@Airlock`` function on the same guard. One
#: scope for all gates, so a call one of them admitted is a replay to every other.
IN_PROCESS_SCOPE = "gate:in-process"

#: What a check commits as its call's result: it ran no tool. After it, a JSON list of the
#: names of the functions the tool runs, when the adapter saw them (:func:`check_result`).
NOT_RUN = "airlock door: checked, not run"

#: Where a check's stand-in for a tool names those functions (1.3.14): a framework may list
#: a tool under a name of its own.
RUNS_AS_ATTR = "__airlock_runs_as__"


def check_result(runs_as: tuple[str, ...] = ()) -> str:
    """What a check commits for a tool that runs the functions ``runs_as``."""
    return f"{NOT_RUN} {json.dumps(sorted(runs_as))}" if runs_as else NOT_RUN


def is_check_result(result: Any) -> bool:
    """Whether a committed result is a check's (:func:`check_result`), no tool's."""
    return isinstance(result, str) and result.startswith(NOT_RUN)


def checked_another_tool(record: EffectRecord, tool_name: str) -> bool:
    """Whether a gate's ``record`` is of a check of some other tool than ``tool_name``."""
    if record.tool_name == tool_name:
        return False
    try:
        names = json.loads(str(record.result).removeprefix(NOT_RUN))
    except ValueError:
        return True
    return not isinstance(names, list) or tool_name not in names


#: A key a check keeps its record under, spelled as a ``tool_call_id``: a gate's, or a
#: door's (``doors.runs.effect_scope``). No framework sends one.
_SCOPED_ID = re.compile(r"(?:gate:in-process|door:[0-9a-f]{64}):")


def is_scoped_id(call_id: str) -> bool:
    """Whether a bare ``tool_call_id`` is spelled like the key of a check's record."""
    return _SCOPED_ID.match(call_id) is not None


#: The keys of the records that stand for the call a check is about to claim. Set by step
#: 6.5 around a door's or a gate's :meth:`EffectGuard.admit` (1.3.14).
_APART: ContextVar[tuple[str, ...]] = ContextVar("airlock_effect_apart", default=())


def records_apart(scope: str, call_id: str) -> tuple[str, ...]:
    """The keys that stand for ``call_id`` outside ``scope``: the bare id (the host tool's
    own record, or a check's before 1.3.14), and for a door a gate's record. A door's record
    stands for no gate's call: a call a door admitted may pass a gate on its way to the
    tool."""
    if scope == IN_PROCESS_SCOPE:
        return (call_id,)
    return (call_id, f"{IN_PROCESS_SCOPE}:{call_id}")


@contextlib.contextmanager
def held_apart(apart: tuple[str, ...]) -> Iterator[None]:
    """Claim a call only while no record is held under one of ``apart``."""
    token = _APART.set(apart)
    try:
        yield
    finally:
        _APART.reset(token)


def _claim(store: EffectStore, record: EffectRecord, *, rerun: bool) -> EffectRecord | None:
    """``store.begin``, or for a call other keys may stand for, the look at them and the
    claim as one step: the held record under another key is returned and nothing claimed.

    The shipped stores do both under one lock. Any other store claims first and looks
    after (:func:`held_under`), so two checks at once may both be refused but not both
    admitted. A look that fails gives the claim back and raises
    :class:`EffectStoreUnreadable`."""
    apart = _APART.get()
    if not apart:
        return store.begin(record, rerun=rerun)
    if isinstance(store, InMemoryEffectStore | SQLiteEffectStore) and type(store).begin in (
        InMemoryEffectStore.begin,
        SQLiteEffectStore.begin,
    ):
        return store._begin(record, rerun=rerun, apart=apart)
    held = store.begin(record, rerun=rerun)
    if held is not None:
        return held
    try:
        other = next(filter(None, (held_under(store, key) for key in apart)), None)
    except BaseException:
        with contextlib.suppress(Exception):
            store.release(record.tool_call_id)
        raise
    if other is not None:
        _give_back(store, record.tool_call_id)
    return other


class EffectStoreUnreadable(AirlockError):
    """An effect store could not be asked whether it holds a call's record (1.3.14). The
    call is refused: it may have run before.

    Attributes:
        cause: What the store raised, by type, or what it answered with.
    """

    def __init__(self, cause: str) -> None:
        self.cause = cause
        super().__init__(f"the effect store could not be asked for a call's record ({cause})")


#: The tool a look-up's own claim names (:func:`held_under`).
_LOOK_UP = "airlock look-up"


def held_under(store: EffectStore, key: str) -> EffectRecord | None:
    """The record ``store`` holds under ``key``, or None.

    A store whose ``get`` is missing, raises or answers with anything but a record or None
    (a ``get`` of its own, that takes a tenant or returns a row) is asked by claiming the
    key, which is given back at once when it was free. The claim is under an idempotency key
    of its own, so no call can take it over and have it given back under it. Another
    look-up's claim says the key was free too; one the store fails to give back stays, and
    refuses only what would claim that key itself.

    Raises:
        EffectStoreUnreadable: The store can be asked neither way.
    """
    lookup = getattr(store, "get", None)
    if callable(lookup):
        try:
            found = lookup(key)
        except Exception as error:  # noqa: BLE001 - the host's own method: ask by claiming
            logger.debug("effect_store_get_failed", error=type(error).__name__)
        else:
            if found is None or isinstance(found, EffectRecord):
                return found
    try:
        held: Any = store.begin(EffectRecord(key, _LOOK_UP, f"look-up:{uuid.uuid4()}"), rerun=False)
    except Exception as error:
        raise EffectStoreUnreadable(type(error).__name__) from error
    if held is None:
        _give_back(store, key)
        return None
    if not isinstance(held, EffectRecord):
        raise EffectStoreUnreadable(f"begin returned a {type(held).__name__}")
    return None if is_look_up(held) else held


def is_look_up(record: EffectRecord) -> bool:
    """Whether ``record`` is a look-up's own claim, of no call."""
    return record.tool_name == _LOOK_UP and record.idempotency_key.startswith("look-up:")


def _give_back(store: EffectStore, key: str) -> None:
    """Release a claim no tool ran under; a store that raises keeps it, which only refuses."""
    try:
        store.release(key)
    except Exception as error:  # noqa: BLE001 - the host's own method
        logger.warning("effect_store_release_failed", error=type(error).__name__)


class InMemoryEffectStore:
    """An :class:`EffectStore` in this process, guarded by a lock."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._records: dict[str, EffectRecord] = {}

    def begin(self, record: EffectRecord, *, rerun: bool) -> EffectRecord | None:
        return self._begin(record, rerun=rerun)

    def _begin(
        self, record: EffectRecord, *, rerun: bool, apart: tuple[str, ...] = ()
    ) -> EffectRecord | None:
        with self._lock:
            for key in apart:
                if key in self._records:
                    return self._records[key]
            held = self._records.get(record.tool_call_id)
            if held is None or (
                rerun
                and held.status is not EffectStatus.COMMITTED
                and held.idempotency_key == record.idempotency_key
            ):
                self._records[record.tool_call_id] = record
                return None
            return held

    def finish(self, tool_call_id: str, status: EffectStatus, result: Any = None) -> None:
        with self._lock:
            held = self._records.get(tool_call_id)
            if held is not None:
                held.status, held.result, held.updated_at = status, result, time.time()

    def release(self, tool_call_id: str) -> None:
        with self._lock:
            self._records.pop(tool_call_id, None)

    def get(self, tool_call_id: str) -> EffectRecord | None:
        """The held entry for ``tool_call_id``, for inspection."""
        with self._lock:
            return self._records.get(tool_call_id)


#: What a replay returns for a committed call whose result could not be stored as JSON.
UNSTORED_RESULT = {"airlock_effect": "already ran; its result could not be stored"}


class SQLiteEffectStore:
    """An :class:`EffectStore` in a SQLite file (0.17.0): the at-most-once ledger survives a
    restart and is shared by every process on the host that opens the same file.

    ``begin`` runs in an ``IMMEDIATE`` transaction, so two processes cannot both claim one
    ``tool_call_id``. A committed result is stored as JSON; one that is not JSON-serialisable
    replays as :data:`UNSTORED_RESULT` (the call is still never run twice).
    """

    def __init__(self, path: str | Path, *, timeout: float = 30.0) -> None:
        self._path = Path(path)
        self._timeout = timeout
        with self._connect() as db:
            db.execute("PRAGMA journal_mode=WAL")
            db.execute(
                "CREATE TABLE IF NOT EXISTS effects (tool_call_id TEXT PRIMARY KEY, "
                "tool_name TEXT, idempotency_key TEXT, status TEXT, result TEXT, "
                "updated_at REAL)"
            )

    def _connect(self, **options: Any) -> sqlite3.Connection:
        # Each call connects: a store file removed under a running process comes back
        # owner-only rather than with the umask's mode.
        create_owner_only(self._path)
        db: sqlite3.Connection = sqlite3.connect(self._path, timeout=self._timeout, **options)
        return db

    @contextlib.contextmanager
    def _locked(self) -> Iterator[sqlite3.Connection]:
        """One transaction holding SQLite's write lock from its first statement: Python's
        default opens a transaction only before a write, so a read-then-claim would race."""
        db = self._connect(isolation_level=None)
        try:
            db.execute("BEGIN IMMEDIATE")
            try:
                yield db
            except BaseException:
                db.execute("ROLLBACK")
                raise
            db.execute("COMMIT")
        finally:
            db.close()

    @staticmethod
    def _record(row: tuple[Any, ...]) -> EffectRecord:
        tool_call_id, tool_name, key, status, result, updated_at = row
        return EffectRecord(
            tool_call_id=tool_call_id,
            tool_name=tool_name,
            idempotency_key=key,
            status=EffectStatus(status),
            result=json.loads(result) if result is not None else None,
            updated_at=updated_at,
        )

    @classmethod
    def _held_apart(cls, db: sqlite3.Connection, apart: tuple[str, ...]) -> EffectRecord | None:
        for key in apart:
            row = db.execute(
                "SELECT tool_call_id, tool_name, idempotency_key, status, result, updated_at "
                "FROM effects WHERE tool_call_id = ?",
                (key,),
            ).fetchone()
            if row:
                return cls._record(row)
        return None

    def begin(self, record: EffectRecord, *, rerun: bool) -> EffectRecord | None:
        return self._begin(record, rerun=rerun)

    def _begin(
        self, record: EffectRecord, *, rerun: bool, apart: tuple[str, ...] = ()
    ) -> EffectRecord | None:
        with self._locked() as db:
            other = self._held_apart(db, apart)
            if other is not None:
                return other
            row = db.execute(
                "SELECT tool_call_id, tool_name, idempotency_key, status, result, updated_at "
                "FROM effects WHERE tool_call_id = ?",
                (record.tool_call_id,),
            ).fetchone()
            held = self._record(row) if row else None
            if held is None or (
                rerun
                and held.status is not EffectStatus.COMMITTED
                and held.idempotency_key == record.idempotency_key
            ):
                db.execute(
                    "INSERT OR REPLACE INTO effects VALUES (?, ?, ?, ?, NULL, ?)",
                    (
                        record.tool_call_id,
                        record.tool_name,
                        record.idempotency_key,
                        record.status.value,
                        record.updated_at,
                    ),
                )
                return None
            return held

    def finish(self, tool_call_id: str, status: EffectStatus, result: Any = None) -> None:
        try:
            stored = None if result is None else json.dumps(result, allow_nan=False)
        except (TypeError, ValueError):
            stored = json.dumps(UNSTORED_RESULT)
        with self._connect() as db:
            db.execute(
                "UPDATE effects SET status = ?, result = ?, updated_at = ? WHERE tool_call_id = ?",
                (status.value, stored, time.time(), tool_call_id),
            )

    def release(self, tool_call_id: str) -> None:
        with self._connect() as db:
            db.execute("DELETE FROM effects WHERE tool_call_id = ?", (tool_call_id,))

    def get(self, tool_call_id: str) -> EffectRecord | None:
        """The held entry for ``tool_call_id``, for inspection."""
        with self._connect() as db:
            row = db.execute(
                "SELECT tool_call_id, tool_name, idempotency_key, status, result, updated_at "
                "FROM effects WHERE tool_call_id = ?",
                (tool_call_id,),
            ).fetchone()
        return self._record(row) if row else None


#: Errors that leave the effect in doubt: the request may have gone out.
DEFAULT_AMBIGUOUS_ERRORS: tuple[type[BaseException], ...] = (
    TimeoutError,
    ConnectionResetError,
    ConnectionAbortedError,
    BrokenPipeError,
    EffectOutcomeUnknown,
)


@dataclass(frozen=True)
class EffectGuard:
    """At-most-once dispatch for the tools of one policy.

    Attributes:
        store: Where call statuses live. :class:`InMemoryEffectStore` holds one process's;
            pass a shared one to cover replicas.
        require_tool_call_id: Refuse a call to a tool that is not reversible when its
            context carries no ``tool_call_id``, since it cannot be run at most once.
        require_approval_for_irreversible: Escalate every call to an irreversible tool to
            the policy's approver, whatever ``escalate_tools`` says.
        target_args: When set, a call to an irreversible tool must pass at least one of
            these arguments with a value (a ``--project`` that a destructive command
            would otherwise default).
        ambiguous_errors: The errors recorded ``unknown`` rather than released.
    """

    store: EffectStore = field(default_factory=InMemoryEffectStore)
    require_tool_call_id: bool = True
    require_approval_for_irreversible: bool = False
    target_args: tuple[str, ...] = ()
    ambiguous_errors: tuple[type[BaseException], ...] = DEFAULT_AMBIGUOUS_ERRORS
    #: A SQLite file to keep statuses in (0.17.0): a :class:`SQLiteEffectStore` there, so a
    #: policy file (``[effect_guard] store_path = ...``) gets a durable store without code.
    store_path: str | None = None

    def __post_init__(self) -> None:
        if self.store_path is not None:
            if not isinstance(self.store, InMemoryEffectStore):
                raise TypeError("EffectGuard takes a store or a store_path, not both")
            object.__setattr__(self, "store", SQLiteEffectStore(self.store_path))
        if isinstance(self.target_args, str) or not all(
            isinstance(name, str) and name for name in self.target_args
        ):
            raise TypeError("EffectGuard.target_args must be a tuple of argument names")
        object.__setattr__(self, "target_args", tuple(self.target_args))

    def canonical(self) -> dict[str, Any]:
        """The guard's settings, for the policy digest."""
        return {
            "require_tool_call_id": self.require_tool_call_id,
            "require_approval_for_irreversible": self.require_approval_for_irreversible,
            "target_args": sorted(self.target_args),
            "ambiguous_errors": sorted(e.__qualname__ for e in self.ambiguous_errors),
            **({"store_path": self.store_path} if self.store_path is not None else {}),
        }

    def admit(
        self,
        *,
        tool_name: str,
        tool_call_id: str | None,
        arguments: Mapping[str, Any],
        kind: Reversibility,
    ) -> EffectTicket:
        """Decide what this call does: run, return a stored value, or be refused.

        Raises:
            ValueError: The arguments cannot be read to build the idempotency key.
        """
        read = read_arguments(arguments)
        key = _key(tool_name, read.digest)
        ticket = EffectTicket(self, tool_name, tool_call_id, key, kind)
        if (
            kind == "irreversible"
            and self.target_args
            and not _names_a_target(arguments, self.target_args)
        ):
            ticket.refusal = "no_target"
            return ticket
        if tool_call_id is None:
            if self.require_tool_call_id and kind != "reversible":
                ticket.refusal = "no_call_id"
            return ticket
        held = self._claimed(ticket, arguments)
        if held is None:
            return ticket
        ticket.held = held
        if held.tool_call_id != tool_call_id:
            ticket.refusal = "held_apart"
        elif is_look_up(held):
            ticket.refusal = "looked_up"
        elif held.idempotency_key != ticket.idempotency_key or held.tool_name != tool_name:
            ticket.refusal = "call_id_reused"
        elif held.status is not EffectStatus.COMMITTED:
            ticket.refusal = "status_unknown"
        else:
            # Worked out from this call: an equal key means the held one was read no further.
            ticket.unreadable = read.partial
            if ticket.unreadable or ticket.earlier_key:
                ticket.refusal = "result_withheld"
        return ticket

    def _claimed(self, ticket: EffectTicket, arguments: Mapping[str, Any]) -> EffectRecord | None:
        """Claim the ticket's call in the store: None when it may run, else the held record.

        A record a release before 1.3.14 wrote for these arguments may be under the key that
        release gave them (a URL by its type alone). The ticket then takes that key, the one
        the earlier attempt sent to its backend."""
        call_id, rerun = str(ticket.tool_call_id), ticket.kind == "reversible"
        record = EffectRecord(call_id, ticket.tool_name, ticket.idempotency_key)
        held = _claim(self.store, record, rerun=rerun)
        if (
            held is None
            or (held.tool_call_id, held.tool_name) != (call_id, ticket.tool_name)
            or held.idempotency_key == ticket.idempotency_key
            or held.idempotency_key != _key(ticket.tool_name, digest_before_1_3_14(arguments))
        ):
            return held
        ticket.idempotency_key, ticket.earlier_key = held.idempotency_key, True
        if not rerun or held.status is EffectStatus.COMMITTED:
            return held
        record = EffectRecord(call_id, ticket.tool_name, ticket.idempotency_key)
        return _claim(self.store, record, rerun=True)


def _names_a_target(arguments: Mapping[str, Any], names: tuple[str, ...]) -> bool:
    return any(arguments.get(name) not in (None, "") for name in names)


@dataclass
class EffectTicket:
    """One call's place in the effect store, from the gate to its result.

    ``refusal`` names why the call is refused (``no_target``, ``no_call_id``,
    ``call_id_reused``, ``status_unknown``, ``result_withheld``: the call ran, and nothing
    shows its stored result is this call's, or for a check ``held_apart``: the call is
    recorded under another key, :func:`records_apart`, or ``looked_up``: the store kept a
    look-up's claim, :func:`held_under`); ``held`` is the store's entry when the
    ``tool_call_id`` was already known, and a committed one is a replay. ``unreadable`` names
    the arguments a result is withheld for, and ``earlier_key`` says the entry is under the
    key a release before 1.3.14 gave the arguments.
    """

    guard: EffectGuard
    tool_name: str
    tool_call_id: str | None
    idempotency_key: str
    kind: Reversibility
    refusal: str | None = None
    held: EffectRecord | None = None
    unreadable: tuple[str, ...] = field(default=(), metadata=NOT_IN_DIGEST)
    earlier_key: bool = field(default=False, metadata=NOT_IN_DIGEST)

    @property
    def replay(self) -> EffectRecord | None:
        """The committed entry this call returns instead of running, if any."""
        held = self.held
        if self.refusal is None and held is not None and held.status is EffectStatus.COMMITTED:
            return held
        return None

    @property
    def recorded(self) -> bool:
        """Whether the store holds this call as pending, waiting for its outcome."""
        return self.tool_call_id is not None and self.refusal is None and self.held is None

    def committed(self, result: Any, *, deferred: bool = False) -> None:
        """Record the value the call returned; a deferred one leaves the effect unknown."""
        if self.recorded and self.tool_call_id is not None:
            status = EffectStatus.UNKNOWN if deferred else EffectStatus.COMMITTED
            self.guard.store.finish(self.tool_call_id, status, None if deferred else result)

    def released(self) -> None:
        """Give back the entry of a call refused before it ran: a retry is a first attempt."""
        if self.recorded and self.tool_call_id is not None:
            self.guard.store.release(self.tool_call_id)

    def failed(self, error: BaseException) -> None:
        """Record a call that raised: unknown when the error leaves the effect in doubt."""
        if not self.recorded or self.tool_call_id is None:
            return
        if isinstance(error, self.guard.ambiguous_errors):
            self.guard.store.finish(self.tool_call_id, EffectStatus.UNKNOWN)
            logger.warning(
                "effect_status_unknown",
                tool=self.tool_name,
                tool_call_id=self.tool_call_id,
                error_type=type(error).__name__,
            )
        else:
            self.guard.store.release(self.tool_call_id)
