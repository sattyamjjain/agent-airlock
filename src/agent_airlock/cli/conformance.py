"""``airlock conformance`` — tamper-evident decision log and evidence bundles (v0.8.40+).

Subcommands over an append-only, hash-chained, restart-surviving decision log:

    airlock conformance record --log L --stage policy --tool read_file --decision allow
    airlock conformance verify --log L
    airlock conformance export --log L [--output bundle.json]
    airlock conformance export --profile aiuc-1 [--log L] [--audit-log A] [--since 30d]

``export`` writes the EU AI Act Art. 12 record-keeping bundle by default; ``--profile
aiuc-1`` (V0.12.0) writes the AIUC-1 evidence bundle instead, keyed by the controls in
``aiuc1_coverage.yaml``, from the decision log, the audit log or both.

Everything is offline: no network call, no cloud, no user data leaves the box. It runs as
``airlock conformance`` through the unified dispatcher and keeps the older
``airlock-conformance`` console script as an alias.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from typing import Any

from ..conformance.art12 import export_evidence_bundle, render_coverage_table
from ..conformance.decision_log import CHECKPOINT_KEY_MIN_BYTES, DecisionLog, DecisionLogError
from ..mcp_spec._versions import SUPPORTED_PROTOCOL_VERSIONS
from ..mcp_spec.conformance import format_report, run_conformance


def _cmd_revision(revision: str) -> int:
    """Run airlock's MCP transport-contract conformance for ``revision`` and print it."""
    report = run_conformance(revision)
    print(format_report(report))
    return 0 if report.ok else 1


def _open_log(args: argparse.Namespace, *, verify_on_load: bool) -> DecisionLog:
    """The log at ``--log``, with its checkpoint key read from ``--checkpoint-key-env``.

    The key is read from the environment so it stays out of argv and shell history.

    Raises:
        DecisionLogError: The variable is named but not set, holds fewer than 32 bytes
            (encoded), or the chain does not verify.
    """
    key: bytes | None = None
    if args.checkpoint_key_env:
        value = os.environ.get(args.checkpoint_key_env)
        if not value:
            raise DecisionLogError(f"--checkpoint-key-env {args.checkpoint_key_env} is not set")
        key = value.encode("utf-8")
        if len(key) < CHECKPOINT_KEY_MIN_BYTES:
            raise DecisionLogError(
                f"--checkpoint-key-env {args.checkpoint_key_env} is shorter than "
                f"{CHECKPOINT_KEY_MIN_BYTES} bytes"
            )
    return DecisionLog(args.log, verify_on_load=verify_on_load, checkpoint_key=key)


def _cmd_record(args: argparse.Namespace) -> int:
    try:
        log = _open_log(args, verify_on_load=True)
    except DecisionLogError as exc:
        print(f"decision log unreadable: {exc}", file=sys.stderr)
        return 2
    rec = log.append(
        stage=args.stage,
        tool_name=args.tool,
        decision=args.decision,
        reason=args.reason or "",
        agent_id=args.agent_id,
        session_id=args.session_id,
    )
    print(
        f"recorded seq={rec.seq} stage={rec.stage} {rec.tool_name} -> {rec.decision} "
        f"(hash {rec.record_hash[:12]}…)"
    )
    return 0


def _cmd_verify(args: argparse.Namespace) -> int:
    try:
        result = _open_log(args, verify_on_load=False).verify()
    except DecisionLogError as exc:
        print(f"decision log unreadable: {exc}", file=sys.stderr)
        return 2
    if result.ok:
        print(f"OK — chain verified: {result.record_count} records, head {result.head_hash[:12]}…")
        return 0
    print(f"FAIL — chain broken at seq {result.first_bad_seq}: {result.detail}", file=sys.stderr)
    return 1


def _write_bundle(args: argparse.Namespace, bundle: dict[str, Any]) -> None:
    payload = json.dumps(bundle, indent=2, sort_keys=True)
    if args.output:
        with open(args.output, "w", encoding="utf-8") as fh:
            fh.write(payload + "\n")
        print(f"wrote evidence bundle -> {args.output}")
    else:
        print(payload)


def _cmd_export_aiuc1(args: argparse.Namespace) -> int:
    """The AIUC-1 bundle: from the decision log, the audit log, or both."""
    from ..conformance.aiuc1 import export_aiuc1_bundle, render_aiuc1_summary
    from .audit import parse_since

    if not args.log and not args.audit_log:
        print("--profile aiuc-1 needs --log, --audit-log or both", file=sys.stderr)
        return 2
    try:
        since = parse_since(args.since) if args.since else None
    except ValueError as exc:
        print(f"--since: {exc}", file=sys.stderr)
        return 2
    try:
        log = _open_log(args, verify_on_load=False) if args.log else None
        bundle = export_aiuc1_bundle(decision_log=log, audit_log=args.audit_log, since=since)
    except DecisionLogError as exc:
        print(f"decision log unreadable: {exc}", file=sys.stderr)
        return 2
    except OSError as exc:
        print(f"audit log unreadable: {exc}", file=sys.stderr)
        return 2
    _write_bundle(args, bundle)
    if not args.quiet:
        print("\n" + render_aiuc1_summary(bundle), file=sys.stderr)
    decision = bundle["sources"]["decision_log"]
    return 1 if decision is not None and not decision["chain_verified"] else 0


def _cmd_export(args: argparse.Namespace) -> int:
    if args.profile == "aiuc-1":
        return _cmd_export_aiuc1(args)
    if not args.log:
        print("export needs --log (the decision log)", file=sys.stderr)
        return 2
    if args.audit_log or args.since:
        print("--audit-log and --since apply to --profile aiuc-1 only", file=sys.stderr)
        return 2
    try:
        log = _open_log(args, verify_on_load=False)
    except DecisionLogError as exc:
        print(f"decision log unreadable: {exc}", file=sys.stderr)
        return 2
    bundle: dict[str, Any] = export_evidence_bundle(log)
    _write_bundle(args, bundle)
    if not args.quiet:
        print("\n" + render_coverage_table(bundle), file=sys.stderr)
    # Exit non-zero if the chain does not verify, so export doubles as a gate.
    return 0 if bundle["chain_verified"] else 1


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="airlock-conformance",
        description=(
            "EU AI Act Art. 12-style tamper-evident decision log (offline), plus "
            "--revision for MCP transport-contract conformance."
        ),
    )
    parser.add_argument(
        "--revision",
        choices=list(SUPPORTED_PROTOCOL_VERSIONS),
        default=None,
        help="run airlock's MCP transport-contract conformance for this revision and "
        "print the tally (exit 0 if all cases pass). Independent of the "
        "record/verify/export decision-log subcommands.",
    )
    sub = parser.add_subparsers(dest="cmd", required=False)

    p_rec = sub.add_parser("record", help="append one decision to the log")
    p_rec.add_argument("--log", required=True, help="decision-log JSONL path")
    p_rec.add_argument(
        "--stage", required=True, choices=["validate", "policy", "execute", "sanitize"]
    )
    p_rec.add_argument("--tool", required=True, help="tool name the decision is about")
    p_rec.add_argument("--decision", required=True, choices=["allow", "warn", "block", "error"])
    p_rec.add_argument("--reason", default="", help="short, non-sensitive reason")
    p_rec.add_argument("--agent-id", default=None)
    p_rec.add_argument("--session-id", default=None)
    p_rec.set_defaults(func=_cmd_record)

    p_ver = sub.add_parser("verify", help="verify the hash chain (exit 1 if broken)")
    p_ver.add_argument("--log", required=True)
    p_ver.set_defaults(func=_cmd_verify)

    p_exp = sub.add_parser("export", help="export the Art. 12 (default) or AIUC-1 evidence bundle")
    p_exp.add_argument(
        "--profile",
        choices=["art12", "aiuc-1"],
        default="art12",
        help="art12 (default): EU AI Act Art. 12 record-keeping bundle from --log; "
        "aiuc-1: AIUC-1 evidence keyed by control, from --log, --audit-log or both",
    )
    p_exp.add_argument("--log", default=None, help="decision-log JSONL path")
    p_exp.add_argument(
        "--audit-log", default=None, help="audit JSON Lines path (--profile aiuc-1 only)"
    )
    p_exp.add_argument(
        "--since",
        default=None,
        help="count audit records from this time: <N>d, <N>h, an ISO date or datetime "
        "(--profile aiuc-1 only)",
    )
    p_exp.add_argument("--output", default=None, help="write JSON bundle here (default: stdout)")
    p_exp.add_argument("--quiet", action="store_true", help="suppress the coverage table")
    p_exp.set_defaults(func=_cmd_export)

    for subparser in (p_rec, p_ver, p_exp):
        subparser.add_argument(
            "--checkpoint-key-env",
            default=None,
            metavar="VAR",
            help="environment variable holding the key the log's checkpoints are signed "
            "with (needed once a signed log is pruned)",
        )

    args = parser.parse_args(argv)
    if args.revision is not None:
        return _cmd_revision(args.revision)
    if getattr(args, "func", None) is None:
        parser.error("a subcommand (record/verify/export) or --revision is required")
    return int(args.func(args))


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())


__all__ = ["main"]
