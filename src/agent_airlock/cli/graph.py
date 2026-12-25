"""``airlock graph`` CLI (v0.5.9+).

Subcommands:

* ``airlock graph serve --audit-log <path> [--port 8765]``  Local UI, pushed live over a
  WebSocket since 0.18.0
* ``airlock graph dump --audit-log <path>``                   JSON dump
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

from ..graph.builder import build_snapshot
from ..graph.server import GraphServeError, build_snapshot_for_path, serve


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
    try:
        httpd = serve(
            jsonl_path=log_path,
            host=args.host,
            port=args.port,
            allow_remote=args.allow_remote,
            allowed_hosts=args.allowed_host,
            allowed_origins=args.allowed_origin,
        )
    except (GraphServeError, OSError) as exc:
        print(f"airlock graph: {exc}", file=sys.stderr)
        return 2
    host, port = str(httpd.server_address[0]), int(httpd.server_address[1])
    shown = f"[{host}]" if ":" in host else host
    print(f"airlock graph serving on http://{shown}:{port}", file=sys.stderr, flush=True)
    # serve_forever() answers requests; until 0.12.1 this loop only slept, so the server
    # accepted connections and never responded. shutdown() from this same thread would
    # deadlock, so a Ctrl-C just leaves the loop and the socket is closed (server_close
    # also ends the open streams).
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
    parser = argparse.ArgumentParser(prog="airlock graph", description="airlock graph")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_serve = sub.add_parser(
        "serve",
        help="serve the agent, tool and MCP-server graph of an audit log on loopback, "
        "updated live as records arrive",
    )
    p_serve.add_argument(
        "--audit-log",
        default=None,
        help="JSON-Lines audit file (default: $AIRLOCK_AUDIT_LOG_PATH, else ./airlock_audit.json)",
    )
    p_serve.add_argument("--host", default="127.0.0.1", help="bind address (default 127.0.0.1)")
    p_serve.add_argument("--port", type=int, default=8765)
    p_serve.add_argument(
        "--allow-remote",
        action="store_true",
        help="bind a non-loopback interface's address; the graph has no authentication, and "
        "an every-interface address (0.0.0.0, ::) is refused even with this flag",
    )
    p_serve.add_argument(
        "--allowed-host",
        action="append",
        default=[],
        metavar="HOST[:PORT]",
        help="a Host header to accept besides this server's own (a proxy's name); repeatable",
    )
    p_serve.add_argument(
        "--allowed-origin",
        action="append",
        default=[],
        metavar="SCHEME://HOST[:PORT]",
        help="an Origin to accept besides this server's own; repeatable",
    )
    p_serve.set_defaults(func=_cmd_serve)

    p_dump = sub.add_parser("dump")
    p_dump.add_argument("--audit-log", required=True)
    p_dump.set_defaults(func=_cmd_dump)

    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())


__all__ = ["build_snapshot", "main"]
