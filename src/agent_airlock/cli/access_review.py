"""``airlock access-review``: what each agent was granted against what it used (0.18.3).

Two subcommands, offline, reading and appending files only::

    airlock access-review report --log AUDIT [--policy FILE] [--since 30d] [--until WHEN]
        [--agent ID ...] [--decision-log FILE] [--format json|markdown] [--output FILE]
    airlock access-review record --agent ID [--by NAME] [--note TEXT] [--report FILE]
        [--audit-log FILE] [--decision-log FILE]

``report`` puts, per agent, the policy file's grants beside the window's calls
(:func:`agent_airlock.access_review.build_access_review`). ``record`` writes that a person
reviewed an agent: an audit record (default log ``$AIRLOCK_AUDIT_LOG_PATH``) and, with
``--decision-log``, a hash-chained ``review`` entry. The next report reads the date back.

Exit codes for ``report``: 0 written (and the decision log, when given, verifies); 1 the
decision log does not verify (the report is still written, without its reviews); 2 bad
arguments, or an input or output that cannot be read or written. For ``record``: 0
recorded; 2 bad arguments, a log that cannot be written or a decision log that does not
verify (nothing is written then). Both logs are checked before either is written; the
decision log is written first, so if the audit log still fails, the decision log has it.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from .._owner_only import owner_only, write_owner_only
from ..access_review import (
    Review,
    build_access_review,
    file_sha256,
    record_review,
    render_markdown,
)
from .audit import _checkpoint_key, _UsageError, _verify_decision_log, parse_since

_PROG = "airlock access-review"


def _login_name() -> str | None:
    import getpass

    try:
        return getpass.getuser() or None
    except Exception:  # noqa: BLE001 - no login name (no USER, no passwd entry) is None
        return None


def _load_policy(path: str) -> tuple[Any, dict[str, str]]:
    """The policy a policy file builds, and where it came from.

    Raises:
        _UsageError: The file cannot be read or built (a file naming ``{ref = ...}``
            objects included: the report has none to give it).
    """
    from ..policy_file import PolicyFileError, load_policy_file

    try:
        loaded = load_policy_file(path)
    except PolicyFileError as exc:
        raise _UsageError(f"policy file {path}: {exc}") from exc
    return loaded.policy, {"path": str(loaded.path), "sha256": loaded.sha256}


def _decision_log(path: str, key: bytes | None) -> tuple[Any, dict[str, Any]]:
    """The decision log to read reviews from (None when its chain fails) and its check."""
    from ..conformance.decision_log import DecisionLog

    check = _verify_decision_log(path, key)
    log = DecisionLog(path, verify_on_load=False, checkpoint_key=key) if check["ok"] else None
    return log, check


def _window(args: argparse.Namespace) -> tuple[datetime | None, datetime | None]:
    try:
        since = parse_since(args.since) if args.since is not None else None
        until = parse_since(args.until) if args.until is not None else None
    except ValueError as exc:
        raise _UsageError(str(exc)) from exc
    if since is not None and until is not None and since >= until:
        raise _UsageError("--since is not before --until: the window is empty")
    return since, until


def _cmd_report(args: argparse.Namespace) -> int:
    try:
        since, until = _window(args)
        key = _checkpoint_key(args.checkpoint_key_env)
        policy, source = _load_policy(args.policy) if args.policy else (None, None)
        log, check = _decision_log(args.decision_log, key) if args.decision_log else (None, None)
        report = build_access_review(
            args.log,
            policy=policy,
            policy_source=source,
            since=since,
            until=until,
            agents=args.agent or None,
            decision_log=log,
        )
    except _UsageError as exc:
        print(f"{_PROG} report: {exc}", file=sys.stderr)
        return 2
    except OSError as exc:
        print(f"{_PROG} report: audit log {args.log} unreadable: {exc}", file=sys.stderr)
        return 2
    if check is not None:
        report["decision_log"] = check
    if args.format == "markdown":
        text = render_markdown(report)
    else:
        text = json.dumps(report, indent=2, sort_keys=True, ensure_ascii=False) + "\n"
    # An audit line may carry an escaped lone surrogate ("\\ud800"), which UTF-8 cannot
    # encode: write it as that escape rather than fail.
    text = text.encode("utf-8", "backslashreplace").decode("utf-8")
    if args.output:
        try:
            write_owner_only(args.output, text)
        except OSError as exc:
            print(f"{_PROG} report: cannot write {args.output}: {exc}", file=sys.stderr)
            return 2
        print(f"wrote access review -> {args.output}", file=sys.stderr)
    else:
        sys.stdout.write(text)
    if check is not None and not check["ok"]:
        print(
            f"{_PROG} report: decision log {args.decision_log} does not verify; "
            "its reviews were not read",
            file=sys.stderr,
        )
        return 1
    return 0


def _cmd_record(args: argparse.Namespace) -> int:
    from ..conformance.decision_log import DecisionLog, DecisionLogError

    by = args.by if args.by is not None else _login_name()
    try:
        if not args.agent.strip():
            raise _UsageError("--agent is empty")
        if not by:
            raise _UsageError("no login name to record; say who reviewed with --by")
        if not args.audit_log and not args.decision_log:
            raise _UsageError(
                "nowhere to record the review: give --audit-log (or set "
                "AIRLOCK_AUDIT_LOG_PATH) or --decision-log"
            )
        digest = file_sha256(args.report) if args.report else None
        key = _checkpoint_key(args.checkpoint_key_env)
        if args.audit_log:
            from ..audit import AuditLogger

            AuditLogger(args.audit_log)  # creates the log with its header if it can
            with open(args.audit_log, "a", encoding="utf-8", opener=owner_only):
                pass
        decision = None
        if args.decision_log:
            decision = DecisionLog(args.decision_log, checkpoint_key=key)  # verifies the chain
            Path(args.decision_log).parent.mkdir(parents=True, exist_ok=True)
            with open(args.decision_log, "a", encoding="utf-8", opener=owner_only):
                pass
    except _UsageError as exc:
        print(f"{_PROG} record: {exc}", file=sys.stderr)
        return 2
    except (OSError, DecisionLogError) as exc:
        print(f"{_PROG} record: nothing recorded: {exc}", file=sys.stderr)
        return 2
    review = Review(
        agent_id=args.agent,
        at=datetime.now(UTC),
        by=by,
        note=args.note or "",
        report_sha256=digest,
    )
    try:
        if decision is not None:
            record_review(review, decision_log=decision)
    except (OSError, ValueError, DecisionLogError) as exc:
        print(f"{_PROG} record: nothing recorded: {exc}", file=sys.stderr)
        return 2
    try:
        if args.audit_log:
            record_review(review, audit_log=args.audit_log)
    except (OSError, ValueError) as exc:
        kept = "the decision log has it" if decision is not None else "nothing was recorded"
        print(
            f"{_PROG} record: the audit record was not written ({exc}); {kept}. "
            "Check both logs before recording it again",
            file=sys.stderr,
        )
        return 2
    print(f"recorded review of agent {args.agent} by {by} at {review.at.isoformat()}")
    return 0


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog=_PROG,
        description="Review each agent's access: what the policy grants against what the "
        "agent used, was refused and had approved over a window; record that a person "
        "reviewed it.",
    )
    sub = parser.add_subparsers(dest="cmd", required=True)
    rep = sub.add_parser(
        "report",
        help="per agent: granted, used, refused, approvals, unused grants, last review",
        description="Report, per agent, the policy file's grants beside the calls the "
        "audit log records over a window. Covers calls that went through Airlock only.",
    )
    rep.add_argument("--log", required=True, help="the @Airlock audit log (JSON Lines)")
    rep.add_argument(
        "--policy",
        default=None,
        help="the policy file (TOML or JSON) whose grants to compare use with; the same "
        "grants are shown for every agent reported",
    )
    rep.add_argument(
        "--since",
        default=None,
        help="count calls at or after this moment: <N>d or <N>h before now, an ISO 8601 "
        "date (midnight UTC) or datetime (UTC unless it names an offset)",
    )
    rep.add_argument("--until", default=None, help="count calls before this moment (as --since)")
    rep.add_argument(
        "--agent",
        action="append",
        default=None,
        help="report this agent only, even with no call in the window (repeatable)",
    )
    rep.add_argument(
        "--decision-log",
        default=None,
        help="also read recorded reviews from this decision log, after verifying its chain "
        "(exit 1 if it does not verify)",
    )
    rep.add_argument(
        "--checkpoint-key-env",
        default=None,
        metavar="VAR",
        help="environment variable holding the decision log's checkpoint key",
    )
    rep.add_argument(
        "--format",
        choices=["json", "markdown"],
        default="json",
        help="json (the default, keys sorted) or markdown, for a person to read",
    )
    rep.add_argument("--output", default=None, help="write the report here, not stdout")
    rep.set_defaults(func=_cmd_report)

    rec = sub.add_parser(
        "record",
        help="record that a person reviewed an agent's access",
        description="Record a review of one agent: an audit record and, with "
        "--decision-log, a hash-chained review entry. The next report shows its date.",
    )
    rec.add_argument("--agent", required=True, help="the agent reviewed")
    rec.add_argument(
        "--by", default=None, help="who reviewed it (default: login name; not authenticated)"
    )
    rec.add_argument("--note", default=None, help="what the reviewer found or decided")
    rec.add_argument(
        "--report", default=None, help="the report file reviewed; its SHA-256 is recorded"
    )
    rec.add_argument(
        "--audit-log",
        default=os.environ.get("AIRLOCK_AUDIT_LOG_PATH") or None,
        help="the audit log to append the review to (default: $AIRLOCK_AUDIT_LOG_PATH)",
    )
    rec.add_argument(
        "--decision-log", default=None, help="also append a review entry to this decision log"
    )
    rec.add_argument(
        "--checkpoint-key-env",
        default=None,
        metavar="VAR",
        help="environment variable holding the decision log's checkpoint key",
    )
    rec.set_defaults(func=_cmd_record)
    return parser


def main(argv: list[str] | None = None) -> int:
    """Run ``airlock access-review``; return its exit code."""
    args = _parser().parse_args(argv)
    from ..doors.wire import logs_to_stderr

    logs_to_stderr()  # stdout carries only the report: loading a policy file logs at info
    return int(args.func(args))


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())


__all__ = ["main"]
