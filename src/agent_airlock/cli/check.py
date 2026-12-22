"""``airlock check``: decide one tool call, JSON in and JSON out (0.14.0).

Reads an ``airlock.check/v1`` request on stdin (or ``--input FILE``), decides it under the
policy file given with ``--policy`` (or ``$AIRLOCK_POLICY_FILE``), and prints one
``airlock.verdict/v1`` line. Exit status: 0 allow, 1 deny or ask, 2 the input, the policy
or the command line could not be read.

Each run is one process, so a setting that counts across calls (rate limits, sequence or
run guards, amplification budgets, the effect guard) would reset on every call and never
apply: such a policy is refused unless ``--stateless-ok`` says the caller knows. Use
``airlock serve`` for those. A policy that sets what every door refuses
(``data_flow_policy``) is refused whatever the flags say (``DoorPolicyError``); one that
sets ``capability_policy``, which no door applies either, is decided as usual, and stderr
says once that it is not applied.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

__all__ = ["main"]


def _fail(message: str) -> int:
    print(json.dumps({"error": message}), file=sys.stderr)
    return 2


def main(argv: list[str] | None = None) -> int:
    """Run ``airlock check``. Returns 0 allow, 1 deny or ask, 2 unreadable input."""
    parser = argparse.ArgumentParser(
        prog="airlock check",
        description="Decide one tool call: an airlock.check/v1 request in, a verdict out.",
    )
    parser.add_argument(
        "--policy",
        default=os.environ.get("AIRLOCK_POLICY_FILE"),
        help="the policy file (TOML or JSON); default $AIRLOCK_POLICY_FILE",
    )
    parser.add_argument("--input", default="-", help="the request file; '-' (default) is stdin")
    parser.add_argument(
        "--agent-id",
        default=os.environ.get("AIRLOCK_AGENT_ID"),
        help="the caller's identity; default $AIRLOCK_AGENT_ID (never read from the request)",
    )
    parser.add_argument(
        "--stateless-ok",
        action="store_true",
        help="allow a policy with settings that count across calls (each run starts fresh)",
    )
    args = parser.parse_args(argv)

    from pydantic import ValidationError

    from ..doors.engine import DecisionEngine, DoorPolicyError, _refuse_unapplied
    from ..doors.wire import DoorInputError, logs_to_stderr, read_json, stateful_features
    from ..policy_file import PolicyFileError, load_policy_file

    logs_to_stderr()

    if not args.policy:
        return _fail("no policy: pass --policy FILE or set AIRLOCK_POLICY_FILE")
    try:
        loaded = load_policy_file(args.policy)
    except PolicyFileError as exc:
        return _fail(str(exc))
    try:
        # First: no advice to use airlock serve for a policy serve refuses too.
        _refuse_unapplied(loaded.policy, loaded.config)
    except DoorPolicyError as exc:
        return _fail(str(exc))
    counted = stateful_features(loaded.policy)
    if counted and not args.stateless_ok:
        return _fail(
            f"the policy sets {counted}, which count across calls and would reset on every "
            "airlock check run: use airlock serve, or pass --stateless-ok"
        )
    try:
        raw = sys.stdin.buffer.read() if args.input == "-" else Path(args.input).read_bytes()
        document = read_json(raw)
        engine = DecisionEngine(loaded.policy, config=loaded.config, agent_id=args.agent_id)
        verdict = engine.check(document)
    except (DoorInputError, DoorPolicyError, OSError) as exc:
        return _fail(str(exc))
    except ValidationError as exc:
        return _fail(f"not an airlock.check/v1 request: {exc.errors()[0]['msg']}")
    except Exception as exc:  # noqa: BLE001 - exit 2, never a traceback's exit 1
        return _fail(f"could not decide the call ({type(exc).__name__})")
    print(verdict.to_json())
    return 0 if verdict.decision == "allow" else 1


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
