"""``airlock hook``: a coding agent's pre-tool-use hook (0.14.0).

``airlock hook --host claude-code|codex|copilot|cursor|gemini`` reads the host's hook
payload on stdin and answers in that host's shape (exit status, stdout, stderr). With
``--serve URL`` or ``$AIRLOCK_SERVE_URL`` it asks ``airlock serve`` (as the lighter
``airlock-hook`` script does); otherwise it decides in this process under ``--policy`` or
``$AIRLOCK_POLICY_FILE``. One process per call cannot keep counts across calls, so a
policy with rate limits, sequence or run guards, budgets or the effect guard is refused
in-process unless ``--stateless-ok``. Any failure is the host's refusal, never an allow,
and logs go to ``<state dir>/hook.log``, never to the streams the host reads.

``airlock hook pins list|approve|revoke`` manages the shapes pinned for tools the host
snapshot does not describe (MCP tools above all).
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

__all__ = ["main"]

_HOSTS = ("claude-code", "codex", "copilot", "cursor", "gemini", "docker-mcp")


def _pins(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(
        prog="airlock hook pins", description="Manage the argument shapes pinned for tools."
    )
    sub = parser.add_subparsers(dest="action", required=True)
    listing = sub.add_parser("list", help="every pin, with pending shapes")
    listing.add_argument("--json", action="store_true", help="print JSON")
    for action in ("approve", "revoke"):
        one = sub.add_parser(action, help=f"{action} a tool's pin")
        one.add_argument("--host", required=True, choices=_HOSTS)
        one.add_argument("tool", help="the tool's name as the hook reports it")
        if action == "approve":
            one.add_argument("--schema", type=Path, help="pin from this JSON Schema file instead")
    args = parser.parse_args(argv)

    from ..doors.engine import default_state_dir
    from ..doors.pins import PinError, PinStore

    store = PinStore(default_state_dir())
    try:
        if args.action == "list":
            entries = store.entries()
            if args.json:
                print(json.dumps(entries, indent=2, sort_keys=True))
                return 0
            for key, entry in sorted(entries.items()):
                how = "approved" if entry.get("approved") else "first use"
                line = f"{key}: {', '.join(sorted(entry['shape']))} [{how}]"
                if entry.get("pending"):
                    line += f" pending: {', '.join(sorted(entry['pending']))}"
                print(line)
            return 0
        key = f"{args.host}:{args.tool}"
        if args.action == "revoke":
            if not store.revoke(key):
                print(f"airlock hook pins: no pin for {key}", file=sys.stderr)
                return 1
            print(f"revoked {key}")
            return 0
        schema = json.loads(args.schema.read_text("utf-8")) if args.schema else None
        shape = store.approve(key, schema)
        print(f"approved {key}: {', '.join(sorted(shape))}")
        return 0
    except (PinError, OSError, ValueError) as exc:
        print(f"airlock hook pins: {exc}", file=sys.stderr)
        return 2


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="airlock hook",
        description="A coding agent's pre-tool-use hook: its payload on stdin, its answer out. "
        "'airlock hook pins ...' manages pinned tool shapes.",
    )
    parser.add_argument("--host", required=True, choices=_HOSTS, help="the coding agent")
    parser.add_argument(
        "--policy",
        default=os.environ.get("AIRLOCK_POLICY_FILE"),
        help="decide in this process under this policy file; default $AIRLOCK_POLICY_FILE",
    )
    parser.add_argument(
        "--serve",
        default=os.environ.get("AIRLOCK_SERVE_URL"),
        help="ask airlock serve at this URL instead (http://... or unix:/path); "
        "default $AIRLOCK_SERVE_URL",
    )
    parser.add_argument("--token-file", default=os.environ.get("AIRLOCK_SERVE_TOKEN_FILE"))
    parser.add_argument("--timeout", default=os.environ.get("AIRLOCK_HOOK_TIMEOUT"))
    parser.add_argument(
        "--cwd",
        default=os.environ.get("AIRLOCK_HOOK_CWD"),
        help="where relative paths are read from when the payload names no working "
        "directory (an MCP gateway's server); default $AIRLOCK_HOOK_CWD",
    )
    parser.add_argument(
        "--agent-id",
        default=os.environ.get("AIRLOCK_AGENT_ID"),
        help="the caller's identity in-process; default $AIRLOCK_AGENT_ID, else the host name",
    )
    parser.add_argument(
        "--stateless-ok",
        action="store_true",
        help="decide in-process even when the policy counts across calls",
    )
    return parser


def _in_process(args: argparse.Namespace, raw: bytes) -> tuple[int, str, str]:
    from ..doors.engine import DecisionEngine, default_state_dir
    from ..doors.hosts import HOSTS, decide_hook
    from ..doors.wire import DoorInputError, logs_to_file, read_json, stateful_features
    from ..policy_file import PolicyFileError, load_policy_file

    adapter = HOSTS[args.host]
    state = default_state_dir()
    logs_to_file(state / "hook.log")

    def refuse(why: str) -> tuple[int, str, str]:
        answer = adapter.deny(f"AIRLOCK_BLOCK: {why}, so the call is refused.")
        return answer.exit_code, answer.stdout, answer.stderr

    if not args.policy:
        return refuse("Airlock has no policy (set AIRLOCK_POLICY_FILE or AIRLOCK_SERVE_URL)")
    try:
        loaded = load_policy_file(args.policy)
    except PolicyFileError:
        return refuse("Airlock's policy file did not load")
    counted = stateful_features(loaded.policy)
    if counted and not args.stateless_ok:
        return refuse(
            f"Airlock's policy counts across calls ({', '.join(counted)}), which a hook run "
            "once per call cannot do: run airlock serve"
        )
    try:
        document = read_json(raw)
    except DoorInputError:
        return refuse("Airlock could not read this hook payload")
    engine = DecisionEngine(
        loaded.policy, config=loaded.config, agent_id=args.agent_id or args.host, state_dir=state
    )
    answer = decide_hook(engine, adapter, document, cwd=args.cwd)
    return answer.exit_code, answer.stdout, answer.stderr


def _with_deadline(args: argparse.Namespace, raw: bytes, seconds: float) -> tuple[int, str, str]:
    """``_in_process`` within ``seconds``: a decision still running then is a refusal, so
    the hook answers before its host times it out (a timed-out hook runs the call on
    Copilot, and on Cursor without failClosed). A daemon thread, so it cannot hold the
    process open."""
    import threading

    result: list[tuple[int, str, str]] = []
    failure: list[BaseException] = []

    def decide() -> None:
        try:
            result.append(_in_process(args, raw))
        except BaseException as exc:  # noqa: BLE001 - reported to the waiting thread
            failure.append(exc)

    worker = threading.Thread(target=decide, name="airlock-hook", daemon=True)
    worker.start()
    worker.join(seconds)
    if result:
        return result[0]
    why = f"failed ({type(failure[0]).__name__})" if failure else f"took over {seconds:g} seconds"
    return _refusal(args.host, f"AIRLOCK_BLOCK: Airlock's check {why}, so the call is refused.")


def _refusal(host: str, text: str) -> tuple[int, str, str]:
    try:
        from airlock_hook_client import refusal
    except BaseException:  # noqa: BLE001 - without the client, the plain refusal
        return 2, "", text
    return refusal(host, text)


def _decide(args: argparse.Namespace) -> tuple[int, str, str]:
    try:
        from airlock_hook_client import MAX_BYTES, resolve_timeout

        raw = sys.stdin.buffer.read(MAX_BYTES + 1)
        if len(raw) > MAX_BYTES:
            return _refusal(args.host, "AIRLOCK_BLOCK: the hook payload is too large to check.")
        if args.cwd and (not os.path.isabs(args.cwd) or any(ord(c) < 32 for c in args.cwd)):
            # As airlock-hook does: a working directory that cannot be used refuses every
            # call, rather than leaving relative paths to be refused one by one.
            return _refusal(args.host, "AIRLOCK_BLOCK: --cwd must be an absolute path.")
        if args.serve:
            from airlock_hook_client import forward, resolve_token

            token = resolve_token(args.serve, args.token_file)
            return forward(
                args.host, raw, args.serve, token, resolve_timeout(args.timeout), args.cwd
            )
        return _with_deadline(args, raw, resolve_timeout(args.timeout))
    except BaseException as exc:  # noqa: BLE001 - any failure, an interrupt too, refuses
        text = f"AIRLOCK_BLOCK: Airlock could not check this call ({exc}), so it is refused."
        return _refusal(args.host, text)


def main(argv: list[str] | None = None) -> int:
    """Run ``airlock hook``. Exit status is the host's: 0 lets the call go on, 2 blocks."""
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv and argv[0] == "pins":
        return _pins(argv[1:])
    args = _parser().parse_args(argv)
    code, out, err = _decide(args)
    try:
        if out:
            sys.stdout.write(out)
            sys.stdout.flush()
        if err:
            sys.stderr.write(err)
            sys.stderr.flush()
    except OSError:
        return 2
    return code


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
