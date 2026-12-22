"""``airlock serve``: the decision engine as a local service (0.14.0).

Listens on 127.0.0.1 (``--port``, default 8765) or a Unix socket (``--socket``) and decides
``POST /v1/check`` requests and coding agents' hook payloads (``POST /v1/hooks/<host>``)
under one policy file, which it reloads when the file changes and on SIGHUP. A TCP listener
always needs a bearer token: ``--token-file`` (default ``<state dir>/serve.token``, created
owner-only on first start). Settings that count across calls (rate limits, sequence and run
guards, budgets) hold for the life of the process, which is why hooks should use it.
Exit status: 0 on a clean stop, 2 when it cannot start.
"""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

__all__ = ["main"]


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="airlock serve",
        description="Serve tool-call decisions over loopback HTTP or a Unix socket.",
    )
    parser.add_argument(
        "--policy",
        default=os.environ.get("AIRLOCK_POLICY_FILE"),
        help="the policy file (TOML or JSON); default $AIRLOCK_POLICY_FILE",
    )
    parser.add_argument("--host", default="127.0.0.1", help="TCP address (default 127.0.0.1)")
    parser.add_argument("--port", type=int, default=8765, help="TCP port (default 8765)")
    parser.add_argument("--socket", type=Path, help="listen on this Unix socket instead of TCP")
    parser.add_argument(
        "--token-file",
        type=Path,
        help="TOKEN [PRINCIPAL] per line, mode 0600; default <state dir>/serve.token "
        "(created when missing); on a socket, tokens apply only when this is given",
    )
    parser.add_argument(
        "--agent-id",
        default=os.environ.get("AIRLOCK_AGENT_ID"),
        help="identity for tokens that name no principal; default $AIRLOCK_AGENT_ID",
    )
    parser.add_argument(
        "--allow-remote",
        action="store_true",
        help="allow a non-loopback --host (a token is still required)",
    )
    parser.add_argument(
        "--allowed-host", action="append", default=[], help="another Host header to accept"
    )
    parser.add_argument(
        "--allowed-origin", action="append", default=[], help="an Origin header to accept"
    )
    parser.add_argument("--max-in-flight", type=int, default=32, help="concurrent decisions")
    parser.add_argument(
        "--decision-seconds", type=float, default=5.0, help="time per decision before 503"
    )
    parser.add_argument(
        "--check-interval",
        type=float,
        default=2.0,
        help="seconds between checks of the policy file for changes",
    )
    parser.add_argument(
        "--on-reload-error",
        choices=("keep", "deny"),
        default="keep",
        help="when an edited policy file does not load: keep the last good one, or deny",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    """Run ``airlock serve`` until interrupted. Returns 0, or 2 when it cannot start."""
    args = _parser().parse_args(argv)

    from ..doors.engine import DecisionEngine, DoorPolicyError, default_state_dir
    from ..doors.hosts import HOOK_HANDLERS
    from ..doors.server import DoorServer, ServeError, ServeOptions, install_signals, load_tokens
    from ..doors.wire import logs_to_stderr
    from ..policy_file import PolicyFile, PolicyFileError

    logs_to_stderr()

    def fail(message: str) -> int:
        print(f"airlock serve: {message}", file=sys.stderr)
        return 2

    if not args.policy:
        return fail("no policy: pass --policy FILE or set AIRLOCK_POLICY_FILE")
    if args.max_in_flight < 1 or args.decision_seconds <= 0:
        return fail("--max-in-flight must be at least 1 and --decision-seconds above 0")
    try:
        policy = PolicyFile(
            args.policy, check_interval=args.check_interval, on_reload_error=args.on_reload_error
        )
    except (PolicyFileError, ValueError) as exc:
        return fail(str(exc))
    token_file = args.token_file
    try:
        if args.socket is not None and token_file is None:
            tokens = {}
        else:
            default = token_file is None
            token_file = token_file or default_state_dir() / "serve.token"
            tokens = load_tokens(token_file, create=default)
        engine = DecisionEngine(policy, agent_id=args.agent_id)
        engine.warm()  # before "listening": the first call does not pay the startup-hook walk
        door = DoorServer(
            engine,
            ServeOptions(
                host=args.host,
                port=args.port,
                socket_path=args.socket,
                tokens=tokens,
                allow_remote=args.allow_remote,
                allowed_hosts=tuple(args.allowed_host),
                allowed_origins=tuple(args.allowed_origin),
                max_in_flight=args.max_in_flight,
                decision_seconds=args.decision_seconds,
            ),
            hooks=HOOK_HANDLERS,
            reload=policy.reload,
        )
    except (ServeError, DoorPolicyError, OSError) as exc:
        return fail(str(exc))
    install_signals(door)
    where = f" (token file: {token_file})" if tokens else ""
    print(f"airlock serve: listening on {door.address}{where}", file=sys.stderr, flush=True)
    try:
        door.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        door.shutdown()
    return 0


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
