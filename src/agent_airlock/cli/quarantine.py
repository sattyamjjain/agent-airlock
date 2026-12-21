"""``airlock quarantine``: quarantine an agent, a run or a tool, list them, release one (0.17.0).

Writes the SQLite store the ``quarantine_defaults`` guard reads, so a quarantine takes effect
on the next guarded call of every process that shares the file.

Since 0.18.3 ``add`` and ``release`` record who ran them (``--by``, else the login name; it
is not authenticated) in the store's history, which ``history`` prints, and write an audit
record to ``--audit-log`` (default ``$AIRLOCK_AUDIT_LOG_PATH``): tool ``airlock quarantine``,
the subject's agent or session id, and ``guard_note`` with the action, subject, reason, who
and when. Given an audit log it cannot append to, the command changes nothing; if the
record still fails after the store changed, it says so and exits 2.

Exit codes: 0 done, 1 nothing to release (an entry whose ttl ran out counts as none), 2 bad
input, an unreadable store or an audit log that cannot be written.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from collections.abc import Sequence
from datetime import UTC, datetime
from typing import TYPE_CHECKING

from .._owner_only import owner_only

if TYPE_CHECKING:
    from ..quarantine import Kind, QuarantineEvent

_TOOL = "airlock quarantine"


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog=_TOOL, description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest="action", required=True)
    for action in ("add", "release"):
        command = sub.add_parser(action)
        command.add_argument("--store", required=True, help="the SQLite quarantine file")
        subject = command.add_mutually_exclusive_group(required=True)
        subject.add_argument("--agent")
        subject.add_argument("--session")
        subject.add_argument("--tool")
        command.add_argument("--reason", required=action == "add", help="why (required for add)")
        if action == "add":
            command.add_argument("--ttl", type=float, help="seconds until it lifts by itself")
        command.add_argument(
            "--by", help="who is doing it, for the history and audit record (default: login name)"
        )
        command.add_argument(
            "--audit-log",
            default=os.environ.get("AIRLOCK_AUDIT_LOG_PATH") or None,
            help="the audit log to append a record to (default: $AIRLOCK_AUDIT_LOG_PATH)",
        )
    listing = sub.add_parser("list")
    listing.add_argument("--store", required=True)
    listing.add_argument("--json", action="store_true")
    history = sub.add_parser("history", help="every add and release, oldest first")
    history.add_argument("--store", required=True)
    subject = history.add_mutually_exclusive_group()
    subject.add_argument("--agent")
    subject.add_argument("--session")
    subject.add_argument("--tool")
    history.add_argument("--json", action="store_true")
    return parser


def _login_name() -> str | None:
    import getpass

    try:
        return getpass.getuser() or None
    except Exception:  # noqa: BLE001 - no login name (no USER, no passwd entry) is None
        return None


def _subject(args: argparse.Namespace) -> tuple[Kind, str] | None:
    if args.agent:
        return "agent", args.agent
    if args.session:
        return "session", args.session
    if args.tool:
        return "tool", args.tool
    return None


def _check_writable(path: str) -> None:
    """Make sure the audit log can take the record before the store changes: the logger
    creates it (with its header) if it can, then it is opened for appending.

    Raises:
        OSError: The log cannot be created or appended to.
    """
    from ..audit import AuditLogger

    AuditLogger(path)  # reports a log it cannot create, and records nothing
    with open(path, "a", encoding="utf-8", opener=owner_only):
        pass


def _audit(path: str, event: QuarantineEvent) -> None:
    """Append the action's audit record. Written here rather than through
    ``AuditLogger.log``, which logs a failed write and carries on, so a failure reaches
    the operator.

    Raises:
        OSError: The record could not be written.
    """
    from ..audit import AuditRecord

    record = AuditRecord(
        timestamp=datetime.now(UTC).isoformat(),
        tool_name=_TOOL,
        blocked=False,
        agent_id=event.value if event.kind == "agent" else None,
        session_id=event.value if event.kind == "session" else None,
        result_type="None",
        guard_note=event.note(),
    )
    with open(path, "a", encoding="utf-8", opener=owner_only) as log:
        log.write(record.to_json() + "\n")


def _print_history(events: list[QuarantineEvent], as_json: bool) -> None:
    if as_json:
        print(json.dumps([e.__dict__ for e in events], indent=2))
        return
    for e in events:
        at = datetime.fromtimestamp(e.at, UTC).isoformat(timespec="seconds")
        by = f" by {e.by}" if e.by else ""
        reason = f" ({e.reason})" if e.reason else ""
        print(f"{at} {e.action:<7} {e.kind:<8} {e.value}{by}{reason}")


def _change(args: argparse.Namespace, kind: Kind, value: str) -> int:
    from ..quarantine import QuarantineStore

    if args.audit_log:
        _check_writable(args.audit_log)
    else:
        print(
            f"{_TOOL}: no --audit-log or AIRLOCK_AUDIT_LOG_PATH; "
            "this is recorded in the store's history only",
            file=sys.stderr,
        )
    store = QuarantineStore(args.store)
    by = args.by if args.by is not None else _login_name()
    if args.action == "add":
        store.quarantine(kind, value, reason=args.reason, ttl_seconds=args.ttl, by=by)
        verb = "quarantined"
    elif store.release(kind, value, by=by, reason=args.reason):
        verb = "released"
    else:
        print(f"{_TOOL}: no quarantine on {kind} {value}", file=sys.stderr)
        return 1
    print(f"{verb} {kind} {value}")
    if args.audit_log and store.last_event is not None:
        try:
            _audit(args.audit_log, store.last_event)
        except OSError as exc:
            print(
                f"{_TOOL}: {verb} {kind} {value}, but its audit record was not written "
                f"({exc}); the store's history has it",
                file=sys.stderr,
            )
            return 2
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    args = _parser().parse_args(argv)

    import sqlite3

    from ..quarantine import QuarantineStore

    try:
        if args.action == "list":
            entries = QuarantineStore(args.store).entries()
            if args.json:
                print(json.dumps([e.__dict__ for e in entries], indent=2))
            for entry in entries if not args.json else []:
                until = "" if entry.until is None else f" until {entry.until:.0f}"
                by = f" by {entry.by}" if entry.by else ""
                print(f"{entry.kind:<8} {entry.value}  ({entry.reason}){by}{until}")
            return 0
        subject = _subject(args)
        if args.action == "history":
            kind, value = subject if subject is not None else (None, None)
            events = QuarantineStore(args.store).history(kind=kind, value=value)
            _print_history(events, args.json)
            return 0
        assert subject is not None  # nosec B101 - argparse requires one for add and release
        return _change(args, *subject)
    except (ValueError, OSError, sqlite3.Error) as exc:
        print(f"{_TOOL}: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
