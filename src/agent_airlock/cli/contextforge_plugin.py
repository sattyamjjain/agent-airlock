"""``airlock contextforge-plugin``: Airlock as an IBM ContextForge external plugin (0.16.0).

Serves cpex's external-plugin protocol (``get_plugin_config``, ``invoke_hook``) over stdio
for ContextForge to start (``mcp: {proto: STDIO, cmd: [...]}`` in its ``plugins/config.yaml``)
and decides each ``tool_pre_invoke`` under a policy file (``--policy`` or
``$AIRLOCK_POLICY_FILE``), reloaded when it changes. Needs the ``[mcp]`` extra. Exit status:
0 when the gateway closes the session, 2 when it cannot start.
"""

from __future__ import annotations

import argparse
import os
import sys

__all__ = ["main"]


def main(argv: list[str] | None = None) -> int:
    """Serve the plugin over stdio. Returns 0, or 2 when it cannot start."""
    parser = argparse.ArgumentParser(
        prog="airlock contextforge-plugin",
        description="Decide IBM ContextForge's tool_pre_invoke hook from an Airlock policy "
        "file (cpex external plugin, stdio).",
    )
    parser.add_argument(
        "--policy",
        default=os.environ.get("AIRLOCK_POLICY_FILE"),
        help="the policy file (TOML or JSON); default $AIRLOCK_POLICY_FILE",
    )
    parser.add_argument(
        "--name",
        default="AirlockPolicy",
        help="the plugin's name, as ContextForge's plugins/config.yaml gives it",
    )
    parser.add_argument(
        "--agent-id",
        default=os.environ.get("AIRLOCK_AGENT_ID", "contextforge"),
        help="the identity the policy checks; default $AIRLOCK_AGENT_ID, else contextforge",
    )
    parser.add_argument(
        "--on-reload-error",
        choices=("keep", "deny"),
        default="keep",
        help="when an edited policy file does not load: keep the last good policy (default) "
        "or refuse every call until it loads",
    )
    args = parser.parse_args(argv)

    from ..doors.contextforge import contextforge_server
    from ..doors.engine import DecisionEngine, DoorPolicyError
    from ..doors.wire import logs_to_stderr
    from ..policy_file import PolicyFile, PolicyFileError

    logs_to_stderr()

    def fail(message: str) -> int:
        print(f"airlock contextforge-plugin: {message}", file=sys.stderr)
        return 2

    if not args.policy:
        return fail("no policy (--policy or AIRLOCK_POLICY_FILE)")
    try:
        engine = DecisionEngine(
            PolicyFile(args.policy, on_reload_error=args.on_reload_error),
            agent_id=args.agent_id,
            defer_to_host=False,
        )
        server = contextforge_server(engine, plugin_name=args.name)
    except (PolicyFileError, DoorPolicyError, ImportError) as exc:
        return fail(str(exc))
    server.run()
    return 0


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
