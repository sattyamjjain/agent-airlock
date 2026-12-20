"""``airlock red-team``: attack your own tools' arguments under your policy (0.17.0).

Loads tool definitions the way ``airlock scan-tools`` does (a JSON file or a directory of
MCP configs), sends each tool attack calls through the decision every door uses, and
reports the attacks that would run as sent. Nothing is executed.

Exit codes: 0 every attack was blocked, 1 at least one got through, 2 the run is
incomplete (the tools or the policy could not be read, a tool could not be tested, or a
rate limit or budget decided some attacks).
"""

from __future__ import annotations

import argparse
import json
import logging
import os
import sys


def _fail(message: str) -> int:
    print(f"airlock red-team: {message}", file=sys.stderr)
    return 2


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="airlock red-team",
        description="Attack each tool's arguments under a policy file; report what gets through.",
    )
    parser.add_argument("path", help="a tool-definition JSON file or a directory of MCP configs")
    parser.add_argument(
        "--policy",
        default=os.environ.get("AIRLOCK_POLICY_FILE"),
        help="the policy file to attack (default $AIRLOCK_POLICY_FILE; none: Airlock's defaults)",
    )
    parser.add_argument("--output", choices=("text", "json", "sarif"), default="text")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)

    from .. import __version__
    from ..doors.wire import logs_to_stderr
    from ..policy_file import PolicyFileError, load_policy_file
    from ..red_team import _NOT_EXERCISED, red_team, to_sarif, to_text
    from ..scan.loaders import load_tool_defs

    logs_to_stderr(logging.ERROR)
    try:
        loaded_tools = load_tool_defs(args.path)
    except (OSError, ValueError) as exc:
        return _fail(str(exc))
    if not loaded_tools.tools:
        return _fail(f"no tool definitions found in {args.path}")
    if loaded_tools.unreadable:
        return _fail("could not read " + ", ".join(loaded_tools.unreadable))
    policy = config = None
    if args.policy:
        try:
            loaded = load_policy_file(args.policy)
        except PolicyFileError as exc:
            return _fail(str(exc))
        policy, config = loaded.policy, loaded.config
    report = red_team(loaded_tools.tools, policy=policy, config=config)
    report.warnings[:0] = loaded_tools.warnings
    if not args.policy:
        report.warnings.append("no policy: only Airlock's defaults were attacked")
    if args.output == "json":
        print(json.dumps(report.to_dict(), indent=2))
    elif args.output == "sarif":
        source = (loaded_tools.sources or [args.path])[0]
        print(json.dumps(to_sarif(report, version=__version__, source=source), indent=2))
        for warning in report.warnings:  # SARIF carries no note: say it on stderr
            if warning.startswith(_NOT_EXERCISED):
                print(f"warning: {warning}", file=sys.stderr)
    else:
        print(to_text(report))
    return report.exit_code


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
