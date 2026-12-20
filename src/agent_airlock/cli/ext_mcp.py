"""``airlock ext-mcp``: Airlock as agentgateway's remote MCP guardrail (0.16.0).

Serves the ExtMcp gRPC service (``CheckRequest`` / ``CheckResponse``) that agentgateway's
``mcpGuardrails`` ``kind: remote`` processor calls, and decides each ``tools/call`` under a
policy file (``--policy`` or ``$AIRLOCK_POLICY_FILE``), reloaded when it changes. It listens
on a loopback address or a Unix socket only: ExtMcp carries no credential. Needs the
``[grpc]`` extra. Exit status: 0 on SIGTERM or Ctrl-C, 2 when it cannot start.
"""

from __future__ import annotations

import argparse
import ipaddress
import os
import sys

__all__ = ["main"]


def _loopback(listen: str) -> bool:
    if listen.startswith("unix:"):
        return True
    host = listen.rsplit(":", 1)[0].strip("[]")
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def main(argv: list[str] | None = None) -> int:
    """Serve ExtMcp until stopped. Returns 0, or 2 when it cannot start."""
    parser = argparse.ArgumentParser(
        prog="airlock ext-mcp",
        description="Decide agentgateway's MCP tool calls as its remote guardrail (ExtMcp gRPC).",
    )
    parser.add_argument(
        "--policy",
        default=os.environ.get("AIRLOCK_POLICY_FILE"),
        help="the policy file (TOML or JSON); default $AIRLOCK_POLICY_FILE",
    )
    parser.add_argument(
        "--listen",
        default="127.0.0.1:9001",
        help="a loopback host:port or unix:/path (default 127.0.0.1:9001)",
    )
    parser.add_argument(
        "--agent-id",
        default=os.environ.get("AIRLOCK_AGENT_ID", "agentgateway"),
        help="the identity the policy checks; default $AIRLOCK_AGENT_ID, else agentgateway",
    )
    parser.add_argument(
        "--on-reload-error",
        choices=("keep", "deny"),
        default="keep",
        help="when an edited policy file does not load: keep the last good policy (default) "
        "or refuse every call until it loads",
    )
    args = parser.parse_args(argv)

    from ..doors.engine import DecisionEngine, DoorPolicyError
    from ..doors.ext_mcp import ExtMcpPolicy, serve_ext_mcp
    from ..doors.wire import logs_to_stderr
    from ..policy_file import PolicyFile, PolicyFileError

    logs_to_stderr()

    def fail(message: str) -> int:
        print(f"airlock ext-mcp: {message}", file=sys.stderr)
        return 2

    if not args.policy:
        return fail("no policy (--policy or AIRLOCK_POLICY_FILE)")
    if not _loopback(args.listen):
        return fail(f"{args.listen} is not loopback: ExtMcp carries no credential")
    try:
        engine = DecisionEngine(
            PolicyFile(args.policy, on_reload_error=args.on_reload_error),
            agent_id=args.agent_id,
            defer_to_host=False,
        )
        server, port = serve_ext_mcp(ExtMcpPolicy(engine), args.listen)
    except (PolicyFileError, DoorPolicyError, ImportError, RuntimeError) as exc:
        return fail(str(exc))
    where = (
        args.listen
        if args.listen.startswith("unix:")
        else (f"{args.listen.rsplit(':', 1)[0]}:{port}")
    )
    print(f"airlock ext-mcp: listening on {where}", file=sys.stderr, flush=True)
    import signal

    signal.signal(signal.SIGTERM, lambda *_: server.stop(5))
    try:
        server.wait_for_termination()
    except KeyboardInterrupt:
        server.stop(5)
    return 0


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
