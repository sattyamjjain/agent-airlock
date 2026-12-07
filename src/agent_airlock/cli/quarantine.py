"""``airlock quarantine``: quarantine an agent, a run or a tool, list them, release one (0.17.0).

Writes the SQLite store the ``quarantine_defaults`` guard reads, so a quarantine takes effect
on the next guarded call of every process that shares the file.

Exit codes: 0 done, 1 nothing to release, 2 bad input or an unreadable store.
"""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="airlock quarantine", description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest="action", required=True)
    for action in ("add", "release"):
        command = sub.add_parser(action)
        command.add_argument("--store", required=True, help="the SQLite quarantine file")
        subject = command.add_mutually_exclusive_group(required=True)
        subject.add_argument("--agent")
        subject.add_argument("--session")
        subject.add_argument("--tool")
        if action == "add":
            command.add_argument("--reason", required=True)
            command.add_argument("--ttl", type=float, help="seconds until it lifts by itself")
    listing = sub.add_parser("list")
    listing.add_argument("--store", required=True)
    listing.add_argument("--json", action="store_true")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = _parser().parse_args(argv)

    import sqlite3

    from ..quarantine import Kind, QuarantineStore

    try:
        store = QuarantineStore(args.store)
        if args.action == "list":
            entries = store.entries()
            if args.json:
                print(json.dumps([e.__dict__ for e in entries], indent=2))
            for entry in entries if not args.json else []:
                until = "" if entry.until is None else f" until {entry.until:.0f}"
                print(f"{entry.kind:<8} {entry.value}  ({entry.reason}){until}")
            return 0
        kind: Kind = "agent" if args.agent else "session" if args.session else "tool"
        value = args.agent or args.session or args.tool
        if args.action == "add":
            store.quarantine(kind, value, reason=args.reason, ttl_seconds=args.ttl)
            print(f"quarantined {kind} {value}")
            return 0
        if store.release(kind, value):
            print(f"released {kind} {value}")
            return 0
        print(f"airlock quarantine: no quarantine on {kind} {value}", file=sys.stderr)
        return 1
    except (ValueError, OSError, sqlite3.Error) as exc:
        print(f"airlock quarantine: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
