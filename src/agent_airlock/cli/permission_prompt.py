"""``airlock permission-prompt``: the ``claude -p --permission-prompt-tool`` server (0.14.0).

Runs :func:`agent_airlock.mcp.permission_prompt.permission_prompt_server` over stdio under
a policy file (``--policy`` or ``$AIRLOCK_POLICY_FILE``), reloaded when it changes. By
default each request's input is screened by the door engine as well as its tool name
(``--no-screen-input`` decides by name only, from the policy as it was at start). Point
Claude Code at it with an MCP config entry running this command and
``--permission-prompt-tool mcp__<name>__permission_prompt``. Needs the ``[mcp]`` extra.
Exit status: 0 when the client closes the session, 2 when it cannot start.
"""

from __future__ import annotations

import argparse
import os
import sys

__all__ = ["main"]


def main(argv: list[str] | None = None) -> int:
    """Serve permission prompts over stdio. Returns 0, or 2 when it cannot start."""
    parser = argparse.ArgumentParser(
        prog="airlock permission-prompt",
        description="Answer claude -p permission prompts from an Airlock policy file (stdio MCP).",
    )
    parser.add_argument(
        "--policy",
        default=os.environ.get("AIRLOCK_POLICY_FILE"),
        help="the policy file (TOML or JSON); default $AIRLOCK_POLICY_FILE",
    )
    parser.add_argument("--name", default="airlock", help="the MCP server's name (default airlock)")
    parser.add_argument(
        "--agent-id",
        default=os.environ.get("AIRLOCK_AGENT_ID"),
        help="the identity the policy checks; default $AIRLOCK_AGENT_ID",
    )
    parser.add_argument(
        "--no-screen-input",
        action="store_true",
        help="decide by tool name only, as before 0.14.0",
    )
    args = parser.parse_args(argv)

    from ..doors.engine import DecisionEngine, DoorPolicyError
    from ..doors.wire import logs_to_stderr
    from ..mcp.permission_prompt import permission_prompt_server
    from ..policy import AgentIdentity
    from ..policy_file import PolicyFile, PolicyFileError

    logs_to_stderr()
    if not args.policy:
        print(
            "airlock permission-prompt: no policy (--policy or AIRLOCK_POLICY_FILE)",
            file=sys.stderr,
        )
        return 2
    try:
        policy = PolicyFile(args.policy)
    except PolicyFileError as exc:
        print(f"airlock permission-prompt: {exc}", file=sys.stderr)
        return 2
    agent = AgentIdentity(agent_id=args.agent_id) if args.agent_id else None
    engine = None
    try:
        if not args.no_screen_input:
            engine = DecisionEngine(policy, agent_id=args.agent_id)
        server = permission_prompt_server(policy.policy, name=args.name, agent=agent, engine=engine)
    except (DoorPolicyError, ImportError) as exc:
        print(f"airlock permission-prompt: {exc}", file=sys.stderr)
        return 2
    server.run()
    return 0


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
