"""``airlock audit`` — read an ``@Airlock`` audit log (V0.12.0).

One subcommand, offline, reading files only::

    airlock audit summarize --log airlock_audit.json [--since 30d]
        [--decision-log decisions.jsonl] [--format json|table] [--output FILE]

``summarize`` counts what the audit log records over a window, as input to a periodic
review (:func:`agent_airlock.audit_summary.summarize_audit_log`), and with
``--decision-log`` verifies that log's hash chain too. It counts; it does not judge.

Exit codes: 0 the summary was written (and the decision log, when given, verifies); 1 the
decision log's chain does not verify (the summary is still written); 2 bad arguments, or
an input or output that cannot be read or written.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
from datetime import UTC, date, datetime, timedelta
from pathlib import Path
from typing import Any

from .._owner_only import write_owner_only
from ..audit_summary import NONE_KEY, parse_timestamp, summarize_audit_log
from ..conformance.decision_log import CHECKPOINT_KEY_MIN_BYTES, DecisionLog, DecisionLogError

#: A relative ``--since``: a whole number of days or hours before now.
_RELATIVE = re.compile(r"(?P<count>\d{1,6})(?P<unit>[dh])")


class _UsageError(Exception):
    """A flag value that cannot be used; exit 2 with its message."""


def parse_since(text: str, *, now: datetime | None = None) -> datetime:
    """``--since`` as an aware UTC datetime.

    Accepts ``<N>d`` or ``<N>h`` (that many days or hours before ``now``), an ISO 8601
    date (midnight UTC that day) or an ISO 8601 datetime (UTC when it names no offset;
    a trailing ``Z`` is UTC).

    Args:
        text: The flag's value.
        now: The moment a relative value counts back from; the current time when None.

    Raises:
        ValueError: ``text`` is none of these.
    """
    value = text.strip()
    relative = _RELATIVE.fullmatch(value)
    if relative is not None:
        count = int(relative["count"])
        delta = timedelta(days=count) if relative["unit"] == "d" else timedelta(hours=count)
        return (now or datetime.now(UTC)).astimezone(UTC) - delta
    if re.fullmatch(r"\d{4}-\d{2}-\d{2}", value):
        day = date.fromisoformat(value)
        return datetime(day.year, day.month, day.day, tzinfo=UTC)
    parsed = parse_timestamp(value)
    if parsed is None:
        raise ValueError(
            f"--since {text!r} is not <N>d, <N>h, an ISO 8601 date or an ISO 8601 datetime"
        )
    return parsed


def _checkpoint_key(variable: str | None) -> bytes | None:
    """The checkpoint key held in the environment variable ``variable``, if one is named.

    Raises:
        _UsageError: The variable is named but unset, or holds fewer than 32 bytes.
    """
    if not variable:
        return None
    value = os.environ.get(variable)
    if not value:
        raise _UsageError(f"--checkpoint-key-env {variable} is not set")
    key = value.encode("utf-8")
    if len(key) < CHECKPOINT_KEY_MIN_BYTES:
        raise _UsageError(
            f"--checkpoint-key-env {variable} is shorter than {CHECKPOINT_KEY_MIN_BYTES} bytes"
        )
    return key


def _verify_decision_log(path: str, key: bytes | None) -> dict[str, Any]:
    """The decision log's chain verification, as the summary's ``decision_log`` entry.

    Raises:
        _UsageError: The log is missing, cannot be read, or holds a line that is not a
            decision record.
    """
    log_path = Path(path)
    checkpoints = log_path.with_name(log_path.name + ".checkpoints")
    if not log_path.is_file() and not checkpoints.is_file():
        raise _UsageError(f"decision log {path} does not exist")
    try:
        result = DecisionLog(log_path, verify_on_load=False, checkpoint_key=key).verify()
    except (DecisionLogError, OSError, UnicodeDecodeError) as exc:
        raise _UsageError(f"decision log {path} unreadable: {exc}") from exc
    return {
        "path": path,
        "ok": result.ok,
        "record_count": result.record_count,
        "head_hash": result.head_hash,
        "first_bad_seq": result.first_bad_seq,
        "detail": result.detail,
    }


def _rows(title: str, counts: dict[str, Any]) -> list[str]:
    """A titled block of ``name  count`` rows, largest first, then by name."""
    if not counts:
        return [f"{title}: none"]
    width = max(len(name) for name in counts)
    ordered = sorted(counts.items(), key=lambda item: (-item[1], item[0]))
    return [f"{title}:"] + [f"  {name.ljust(width)}  {count:>7}" for name, count in ordered]


def _outcome_rows(title: str, table: dict[str, dict[str, int]]) -> list[str]:
    """A titled block of ``name  allowed  blocked`` rows, by name."""
    if not table:
        return [f"{title}: none"]
    width = max(len(title) + 2, *(len(name) + 2 for name in table))
    lines = [f"{title + ':':<{width}}  {'allowed':>7}  {'blocked':>7}"]
    for name in sorted(table):
        row = table[name]
        lines.append(f"  {name.ljust(width - 2)}  {row['allowed']:>7}  {row['blocked']:>7}")
    return lines


def render_table(summary: dict[str, Any]) -> str:
    """The summary as plain text for a person to read."""
    window = summary["window"]
    span = f"{window['first_ts'] or '-'} to {window['last_ts'] or '-'}"
    if window["since"]:
        span += f" (since {window['since']}; {window['before_since']} earlier records left out)"
    approvals = summary["approvals"]
    blocks = [
        [
            f"Audit log: {summary['path']}",
            f"Window: {span}",
            f"Records: {summary['records']} ({summary['allowed']} allowed, "
            f"{summary['blocked']} blocked); malformed lines: {summary['malformed_lines']}",
            f"Delegated calls: {summary['delegated_calls']}; honeypot answers: "
            f"{summary['honeypot']}; replayed results: {summary['replayed']}",
        ],
        _outcome_rows("By tool", summary["by_tool"]),
        _outcome_rows("By agent", summary["by_agent"]),
        _rows("Block reasons", summary["by_block_reason"]),
        _rows("Rules", summary["by_rule"]),
        _rows("Layers", summary["by_layer"]),
        _rows("Approval facts by route", approvals["by_via"]),
        _rows("Approver answers by verdict", approvals["by_verdict"]),
        _rows("Approver answers by approver", approvals["by_approver"]),
        _rows("Tool origins", summary["tool_origins"]),
        [f"Shadow refusals: {summary['shadow']['calls']} calls let through and recorded"],
        _rows("Shadow refusals by reason", summary["shadow"]["by_block_reason"]),
        _rows("Shadow refusals by step", summary["shadow"]["by_layer"]),
    ]
    decision = summary.get("decision_log")
    if decision is not None:
        if decision["ok"]:
            state = f"OK, chain verified ({decision['record_count']} records)"
        else:
            state = f"FAIL at seq {decision['first_bad_seq']}: {decision['detail']}"
        blocks.append([f"Decision log: {decision['path']}: {state}"])
    blocks.append([f"{NONE_KEY} counts records that name nothing there."])
    return "\n\n".join("\n".join(block) for block in blocks)


def _cmd_summarize(args: argparse.Namespace) -> int:
    try:
        since = parse_since(args.since) if args.since is not None else None
        key = _checkpoint_key(args.checkpoint_key_env)
    except (ValueError, _UsageError) as exc:
        print(f"airlock audit summarize: {exc}", file=sys.stderr)
        return 2
    try:
        summary = summarize_audit_log(args.log, since=since)
    except OSError as exc:
        print(f"airlock audit summarize: audit log {args.log} unreadable: {exc}", file=sys.stderr)
        return 2
    if args.decision_log is not None:
        try:
            summary["decision_log"] = _verify_decision_log(args.decision_log, key)
        except _UsageError as exc:
            print(f"airlock audit summarize: {exc}", file=sys.stderr)
            return 2
    if args.format == "table":
        text = render_table(summary)
    else:
        text = json.dumps(summary, indent=2, sort_keys=True, ensure_ascii=False)
    if args.output:
        try:
            write_owner_only(args.output, text + "\n")
        except OSError as exc:
            print(f"airlock audit summarize: cannot write {args.output}: {exc}", file=sys.stderr)
            return 2
        print(f"wrote audit summary -> {args.output}", file=sys.stderr)
    else:
        print(text)
    decision = summary.get("decision_log")
    return 1 if decision is not None and not decision["ok"] else 0


def _cmd_export(args: argparse.Namespace) -> int:
    """Write each record as an OCSF or ASIM event, one JSON object per line."""
    from ..audit_summary import ReadCounts, iter_audit_records
    from ..siem import to_asim, to_ocsf

    convert = to_ocsf if args.format == "ocsf" else to_asim
    counts = ReadCounts()
    undated = unconverted = 0
    try:
        since = parse_since(args.since) if args.since is not None else None
        lines = []
        for record in iter_audit_records(args.log, counts=counts):
            if since is not None:
                after = _at_or_after(record, since)
                if after is None:
                    undated += 1
                    continue
                if not after:
                    continue
            try:
                event = convert(record, host=args.host)
                # allow_nan=False: a bare NaN is not JSON, and a SIEM rejects the line.
                lines.append(json.dumps(event, sort_keys=True, allow_nan=False))
            except Exception as exc:  # noqa: BLE001 - one odd record never ends the export
                unconverted += 1
                print(
                    f"airlock audit export: a record could not be converted "
                    f"({type(exc).__name__}); skipped",
                    file=sys.stderr,
                )
    except (ValueError, _UsageError) as exc:
        print(f"airlock audit export: {exc}", file=sys.stderr)
        return 2
    except OSError as exc:
        print(f"airlock audit export: audit log {args.log} unreadable: {exc}", file=sys.stderr)
        return 2
    text = "".join(line + "\n" for line in lines)
    if args.output:
        try:
            write_owner_only(args.output, text)
        except OSError as exc:
            print(f"airlock audit export: cannot write {args.output}: {exc}", file=sys.stderr)
            return 2
        print(f"wrote {len(lines)} {args.format} events -> {args.output}", file=sys.stderr)
    else:
        sys.stdout.write(text)
    if counts.malformed_lines:
        print(
            f"airlock audit export: skipped {counts.malformed_lines} malformed line(s)",
            file=sys.stderr,
        )
    if undated:
        print(
            f"airlock audit export: skipped {undated} record(s) whose timestamp cannot be "
            "compared with --since",
            file=sys.stderr,
        )
    if unconverted:
        print(
            f"airlock audit export: skipped {unconverted} record(s) that could not be converted",
            file=sys.stderr,
        )
    # A shipper run on a schedule reads the exit code: records left out are not a success.
    return 1 if counts.malformed_lines or undated or unconverted else 0


def _at_or_after(record: dict[str, Any], since: datetime) -> bool | None:
    """Whether the record is at or after ``since``; None when its timestamp does not parse
    (read as ``airlock audit summarize`` reads it)."""
    moment = parse_timestamp(record.get("timestamp"))
    return None if moment is None else moment >= since


def main(argv: list[str] | None = None) -> int:
    """Run ``airlock audit``; return its exit code."""
    parser = argparse.ArgumentParser(
        prog="airlock audit",
        description="Read an @Airlock audit log (offline): summarize it for a periodic review, "
        "or export it as OCSF or Sentinel ASIM events.",
    )
    sub = parser.add_subparsers(dest="cmd", required=False)
    p_sum = sub.add_parser(
        "summarize",
        help="count allowed and blocked calls, rules, approvals and origins over a window",
        description=(
            "Count what an @Airlock audit log records: calls allowed and blocked by tool, "
            "agent, block reason, rule and layer; approval facts; tool origins; delegated, "
            "honeypot and replayed calls. It counts; it does not judge."
        ),
    )
    p_sum.add_argument("--log", required=True, help="the audit log (JSON Lines) to summarize")
    p_sum.add_argument(
        "--since",
        default=None,
        help="count only records at or after this moment: <N>d or <N>h before now, an "
        "ISO 8601 date (midnight UTC) or datetime (UTC unless it names an offset)",
    )
    p_sum.add_argument(
        "--decision-log",
        default=None,
        help="also verify this decision log's hash chain (exit 1 if it does not verify)",
    )
    p_sum.add_argument(
        "--checkpoint-key-env",
        default=None,
        metavar="VAR",
        help="environment variable holding the key the decision log's checkpoints are "
        "signed with (needed once a signed log is pruned)",
    )
    p_sum.add_argument(
        "--format",
        choices=["json", "table"],
        default="json",
        help="json (the default, keys sorted) or table, for a person to read",
    )
    p_sum.add_argument("--output", default=None, help="write the summary here, not stdout")
    p_sum.set_defaults(func=_cmd_summarize)

    p_exp = sub.add_parser(
        "export",
        help="write each record as an OCSF or Microsoft Sentinel ASIM event (JSON Lines)",
        description=(
            "Write each audit record as an OCSF 1.10.0 API Activity event or a Sentinel ASIM "
            "AgentEvent 1.0.0 row, one JSON object per line, for a SIEM to ingest."
        ),
    )
    p_exp.add_argument("--log", required=True, help="the audit log (JSON Lines) to export")
    p_exp.add_argument("--format", choices=["ocsf", "asim"], required=True, help="the schema")
    p_exp.add_argument(
        "--since",
        default=None,
        help="export only records at or after this moment (as for summarize)",
    )
    p_exp.add_argument(
        "--host", default=None, help="the host name to report (default: this machine's)"
    )
    p_exp.add_argument("--output", default=None, help="write the events here, not stdout")
    p_exp.set_defaults(func=_cmd_export)

    args = parser.parse_args(argv)
    if getattr(args, "func", None) is None:
        parser.error("a subcommand is required: summarize or export")
    return int(args.func(args))


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())


__all__ = ["main", "parse_since", "render_table"]
