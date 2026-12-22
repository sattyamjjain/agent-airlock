"""``airlock hook``: a coding agent's pre-tool-use hook (0.14.0).

``airlock hook --host <host>`` reads the host's hook payload on stdin and answers in that
host's shape (exit status, stdout, stderr). The hosts are Claude Code, Codex, Copilot,
Cursor and Gemini CLI (0.14.0), the Docker MCP Gateway (0.16.0), and Kiro, Factory Droid,
Augment, Devin, and through Airlock's plugins Amp, OpenCode and Kilo Code (0.18.0). With
``--serve URL`` or ``$AIRLOCK_SERVE_URL`` it asks ``airlock serve`` (as the lighter
``airlock-hook`` script does); otherwise it decides in this process under ``--policy`` or
``$AIRLOCK_POLICY_FILE``. One process per call cannot keep counts across calls, so a
policy with rate limits, sequence or run guards, budgets or the effect guard is refused
in-process unless ``--stateless-ok``, and one that sets what every door refuses
(``data_flow_policy``) is refused whatever the flags say, here and under ``airlock serve``.
One that sets ``capability_policy``, which no door applies either, is decided as usual, and
``hook.log`` says once per process that it is not applied.
Any failure is the host's refusal, never an allow,
and logs go to ``<state dir>/hook.log``, never to the streams the host reads; a refusal
before the call is decided is logged there with its reason. Either way
``--timeout`` bounds the whole decision, the exchange with ``airlock serve`` included
(0.18.0), so a slow or trickling answer is refused before the host's own hook timeout.

``airlock hook --host <host> --self-test`` (0.18.0) decides no call: it checks that the
policy loads, names at least one tool (0.20.0: an empty allowlist refuses every tool) and
can be decided in-process (or, with a serve URL, that ``airlock serve``
answers ``GET /v1/contract`` with the token and serves the host's route), within the
timeout, and exits 0 with a line on stdout, else 2 with the reason on stderr. Airlock's
plugins run it once when they load. A payload on stdin is answered with the host's
refusal, so a hook command that runs it by mistake blocks every call.

``airlock hook pins list|approve|revoke`` manages the shapes pinned for tools the host
snapshot does not describe (MCP tools above all).
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import threading
from collections.abc import Callable
from pathlib import Path
from typing import TypeVar

from .._log import structlog

__all__ = ["main"]

logger = structlog.get_logger("agent-airlock.cli.hook")

_T = TypeVar("_T")

_HOSTS = (
    "claude-code",
    "codex",
    "copilot",
    "cursor",
    "gemini",
    "docker-mcp",
    "amp",
    "augment",
    "devin",
    "droid",
    "kilo",
    "kiro",
    "opencode",
)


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
    parser.add_argument(
        "--self-test",
        action="store_true",
        help="decide no call: check that the policy loads (or that airlock serve answers), "
        "exit 0 if so (a plugin runs it once when it loads)",
    )
    return parser


def _in_process(args: argparse.Namespace, raw: bytes) -> tuple[int, str, str]:
    from ..doors.engine import DecisionEngine, DoorPolicyError, _unapplied, default_state_dir
    from ..doors.hosts import HOSTS, decide_hook
    from ..doors.wire import DoorInputError, logs_to_file, read_json, stateful_features
    from ..policy_file import PolicyFileError, load_policy_file

    adapter = HOSTS[args.host]
    state = default_state_dir()
    logs_to_file(state / "hook.log")

    def refuse(why: str, **detail: str) -> tuple[int, str, str]:
        # The host shows the model only the refusal: the operator reads why in hook.log.
        logger.warning("hook_refused", host=args.host, why=why, policy=args.policy, **detail)
        answer = adapter.deny(f"AIRLOCK_BLOCK: {why}, so the call is refused.")
        return answer.exit_code, answer.stdout, answer.stderr

    if not args.policy:
        return refuse("Airlock has no policy (set AIRLOCK_POLICY_FILE or AIRLOCK_SERVE_URL)")
    try:
        loaded = load_policy_file(args.policy)
    except PolicyFileError as exc:
        return refuse("Airlock's policy file did not load", error=str(exc))
    unapplied = _unapplied(loaded.policy, loaded.config)
    if unapplied:  # first: no advice to run airlock serve, which refuses it too
        return refuse(f"Airlock's policy sets {', '.join(unapplied)}, which no door applies")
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
    try:
        engine = DecisionEngine(
            loaded.policy,
            config=loaded.config,
            agent_id=args.agent_id or args.host,
            state_dir=state,
        )
    except DoorPolicyError as exc:
        return refuse(f"Airlock's policy sets {', '.join(exc.settings)}, which no door applies")
    answer = decide_hook(engine, adapter, document, cwd=args.cwd)
    return answer.exit_code, answer.stdout, answer.stderr


class _Late(Exception):
    """The work was still running when its time ran out."""


def _within(seconds: float, work: Callable[[], _T]) -> _T:
    """``work()`` within ``seconds``, in a daemon thread so it cannot hold the process open.

    Raises:
        _Late: It was still running after ``seconds``.
        BaseException: Whatever it raised.
    """
    result: list[_T] = []
    failure: list[BaseException] = []

    def run() -> None:
        try:
            result.append(work())
        except BaseException as exc:  # noqa: BLE001 - reported to the waiting thread
            failure.append(exc)

    worker = threading.Thread(target=run, name="airlock-hook", daemon=True)
    worker.start()
    worker.join(seconds)
    if result:
        return result[0]
    if failure:
        raise failure[0]
    raise _Late(f"took over {seconds:g} seconds")


def _with_deadline(args: argparse.Namespace, raw: bytes, seconds: float) -> tuple[int, str, str]:
    """``_in_process`` within ``seconds``: a decision still running then is a refusal, so
    the hook answers before its host times it out (a timed-out hook runs the call on
    Copilot, and on Cursor without failClosed)."""
    try:
        return _within(seconds, lambda: _in_process(args, raw))
    except _Late as exc:
        why = str(exc)
    except BaseException as exc:  # noqa: BLE001 - any failure refuses
        why = f"failed ({type(exc).__name__})"
    return _refusal(args.host, f"AIRLOCK_BLOCK: Airlock's check {why}, so the call is refused.")


class _NotReady(Exception):
    """The self-test found what would refuse every call; the message says what."""


def _ready_in_process(args: argparse.Namespace) -> str:
    """What ``_in_process`` needs before it can decide a call, checked without one.

    Raises:
        _NotReady: A call would be refused before it was decided.
    """
    from ..doors.engine import DecisionEngine, _unapplied, default_state_dir
    from ..doors.hosts import HOSTS
    from ..doors.wire import logs_to_file, stateful_features
    from ..policy_file import PolicyFileError, load_policy_file

    if not args.policy:
        raise _NotReady("Airlock has no policy (set AIRLOCK_POLICY_FILE or AIRLOCK_SERVE_URL)")
    state = default_state_dir()
    logs_to_file(state / "hook.log")
    try:
        loaded = load_policy_file(args.policy)
    except PolicyFileError as exc:
        raise _NotReady(f"the policy file {args.policy} did not load ({exc})") from exc
    unapplied = _unapplied(loaded.policy, loaded.config)
    if unapplied:  # first: no advice to run airlock serve, which refuses it too
        raise _NotReady(f"the policy sets {', '.join(unapplied)}, which no door applies")
    counted = stateful_features(loaded.policy)
    if counted and not args.stateless_ok:
        raise _NotReady(
            f"the policy counts across calls ({', '.join(counted)}), which a hook run once "
            "per call cannot do: run airlock serve"
        )
    if not loaded.policy.allowed_tools and loaded.policy.default_deny:
        raise _NotReady(
            f"the policy file {args.policy} has an empty allowlist, which refuses every tool "
            '(since 0.20.0): name the tools in allowed_tools, or allowed_tools = ["*"]'
        )
    DecisionEngine(
        loaded.policy, config=loaded.config, agent_id=args.agent_id or args.host, state_dir=state
    )
    adapter = HOSTS[args.host]
    return f"airlock hook decides {adapter.name}'s calls in-process under {args.policy}"


def _self_test(args: argparse.Namespace) -> tuple[int, str, str]:
    """``--self-test``: exit 0 and a line on stdout when a call could be decided, exit 2 and
    the reason on stderr when every call would be refused, and the host's refusal when
    stdin holds a payload (a hook command running it by mistake)."""
    try:
        from airlock_hook_client import SelfTestMisuse, read_self_test_stdin, resolve_timeout

        try:
            read_self_test_stdin()
        except SelfTestMisuse as exc:
            return _refusal(args.host, str(exc))
        if args.cwd and (not os.path.isabs(args.cwd) or any(ord(c) < 32 for c in args.cwd)):
            raise _NotReady("--cwd must be an absolute path")
        seconds = resolve_timeout(args.timeout)
        if args.serve:
            from airlock_hook_client import resolve_token, self_test

            token = resolve_token(args.serve, args.token_file)
            line = self_test(args.host, args.serve, token, seconds)
        else:
            line = _within(seconds, lambda: _ready_in_process(args))
    except BaseException as exc:  # noqa: BLE001 - any failure, an interrupt too, fails it
        return 2, "", f"AIRLOCK: the self-test failed: {exc}\n"
    return 0, line + "\n", ""


def _refusal(host: str, text: str) -> tuple[int, str, str]:
    try:
        from airlock_hook_client import refusal
    except BaseException:  # noqa: BLE001 - without the client, the plain refusal
        return 2, "", text
    return refusal(host, text)


def _decide(args: argparse.Namespace) -> tuple[int, str, str]:
    if args.self_test:
        return _self_test(args)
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

            # forward's timeout bounds the whole exchange with the server, not each socket
            # operation, so a server that trickles its answer is refused in time.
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
