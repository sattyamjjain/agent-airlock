"""``airlock graph`` CLI (v0.5.9+).

Subcommands:

* ``airlock graph serve --audit-log <path> [--port 8765]``  Local UI
* ``airlock graph dump --audit-log <path>``                   JSON dump
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

from ..graph.builder import build_snapshot
from ..graph.server import build_snapshot_for_path, serve


def _cmd_serve(args: argparse.Namespace) -> int:
    # Without --audit-log, read the log @Airlock writes by default (until 0.12.1 the
    # command raised "exactly one of jsonl_path / in_memory must be provided").
    default_log = os.environ.get("AIRLOCK_AUDIT_LOG_PATH") or "airlock_audit.json"
    log_path = Path(args.audit_log or default_log)
    if not log_path.is_file():
        # A missing log served an empty graph with no message (0.12.1).
        print(
            f"airlock graph: no audit log at {log_path}; pass --audit-log PATH",
            file=sys.stderr,
        )
        return 2
    httpd = serve(
        jsonl_path=log_path,
        host=args.host,
        port=args.port,
    )
    host, port = str(httpd.server_address[0]), int(httpd.server_address[1])
    print(f"airlock graph serving on http://{host}:{port}", file=sys.stderr, flush=True)
    # serve_forever() answers requests; until 0.12.1 this loop only slept, so the server
    # accepted connections and never responded. shutdown() from this same thread would
    # deadlock, so a Ctrl-C just leaves the loop and the socket is closed.
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        httpd.server_close()
    return 0


def _cmd_dump(args: argparse.Namespace) -> int:
    snap = build_snapshot_for_path(Path(args.audit_log))
    print(json.dumps(snap.to_dict(), indent=2))
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="airlock graph")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_serve = sub.add_parser("serve")
    p_serve.add_argument(
        "--audit-log",
        default=None,
        help="JSON-Lines audit file (default: $AIRLOCK_AUDIT_LOG_PATH, else ./airlock_audit.json)",
    )
    p_serve.add_argument("--host", default="127.0.0.1")
    p_serve.add_argument("--port", type=int, default=8765)
    p_serve.set_defaults(func=_cmd_serve)

    p_dump = sub.add_parser("dump")
    p_dump.add_argument("--audit-log", required=True)
    p_dump.set_defaults(func=_cmd_dump)

    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())


__all__ = ["build_snapshot", "main"]
