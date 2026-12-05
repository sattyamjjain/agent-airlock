"""AIUC-1 evidence bundle (V0.12.0): Airlock's own records, keyed by AIUC-1 control.

AIUC-1 (https://standard.aiuc-1.com/) certifies an organisation's deployed agent, not a
library. This bundle is input for an adopter's auditor: for each control activity
``aiuc1_coverage.yaml`` maps, the evidence type, where Airlock produces it, and what the
logs it was given show, plus every requirement the matrix marks out of scope and why. It
makes no system compliant or certified, and agent-airlock is not affiliated with AIUC.

The matrix is the single source: the bundle's control list, statuses and out-of-scope list
are read from :func:`agent_airlock.aiuc1_coverage.load_aiuc1_coverage`, so the page and the
bundle cannot disagree. Everything is offline: the bundle reads the decision log and the
audit log it is given and nothing else.
"""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from ..aiuc1_coverage import DISCLAIMER, Aiuc1Coverage, load_aiuc1_coverage
from ..audit_summary import summarize_audit_log
from .decision_log import DECISION_LOG_SCHEMA_VERSION, DecisionLog

AIUC1_EVIDENCE_SCHEMA_VERSION = 1

#: Where each evidence type lives, as the bundle names it.
_ARTIFACTS: dict[str, tuple[str, ...]] = {
    "Logs": ("audit_log", "decision_log"),
    "Config": ("airlock_configuration",),
    "Documentation": ("docs/compliance/aiuc-1.md",),
}


def _now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def _airlock_version() -> str:
    from .. import __version__

    return str(__version__)


def _decision_source(log: DecisionLog) -> dict[str, Any]:
    """The decision log's chain result and per-stage decision counts."""
    verification = log.verify()
    by_stage: dict[str, dict[str, int]] = {}
    for rec in log.records():
        stage_counts = by_stage.setdefault(rec.stage, {})
        stage_counts[rec.decision] = stage_counts.get(rec.decision, 0) + 1
    return {
        "path": str(log.path),
        "schema_version": DECISION_LOG_SCHEMA_VERSION,
        "record_count": verification.record_count,
        "chain_head_hash": verification.head_hash,
        "chain_verified": verification.ok,
        "chain_detail": verification.detail,
        "first_bad_seq": verification.first_bad_seq,
        "decisions_by_stage": by_stage,
    }


def _observed(
    control: str, audit: dict[str, Any] | None, decision: dict[str, Any] | None
) -> dict[str, Any] | None:
    """What the given logs show for the controls whose evidence is a count in them.

    Only four control activities have a count that reads directly off Airlock's records;
    every other control's evidence is configuration or documentation, so it gets None.
    """
    observed: dict[str, Any] = {}
    if control == "D003.1" and audit is not None:
        observed["calls"] = audit["records"]
        observed["refused"] = audit["blocked"]
        observed["refused_by_reason"] = audit["by_block_reason"]
    elif control == "D003.2" and audit is not None:
        observed["refused_by_rate_limit"] = audit["by_block_reason"].get("rate_limit", 0)
    elif control == "D003.3" and audit is not None:
        observed["calls_logged"] = audit["records"]
        observed["calls_with_tool_origin"] = sum(audit["tool_origins"].values())
        observed["tool_origins"] = audit["tool_origins"]
        observed["delegated_calls"] = audit["delegated_calls"]
    elif control == "D003.4" and audit is not None:
        observed["approvals"] = audit["approvals"]
    elif control.startswith("E015") and decision is not None:
        observed["decision_records"] = decision["record_count"]
        observed["decision_chain_verified"] = decision["chain_verified"]
    return observed or None


def export_aiuc1_bundle(
    *,
    decision_log: DecisionLog | None = None,
    audit_log: str | Path | None = None,
    since: datetime | None = None,
    generated_ts: str | None = None,
    coverage: Aiuc1Coverage | None = None,
) -> dict[str, Any]:
    """Build the offline AIUC-1 evidence bundle from Airlock's records.

    Args:
        decision_log: The hash-chained decision log, verified as part of the bundle.
        audit_log: The audit JSON Lines file, summarized with
            :func:`agent_airlock.audit_summary.summarize_audit_log`.
        since: Count only audit records at or after this time.
        generated_ts: The bundle's timestamp; now (UTC) when omitted.
        coverage: The matrix to key the bundle on; the shipped one when omitted.

    Returns:
        A JSON-serializable dict. ``sources.decision_log.chain_verified`` is False when the
        chain does not verify; the CLI exits 1 then.

    Raises:
        ValueError: Neither log was given.
        OSError: The audit log cannot be read.
    """
    if decision_log is None and audit_log is None:
        raise ValueError("export_aiuc1_bundle needs a decision log, an audit log, or both")
    cov = coverage if coverage is not None else load_aiuc1_coverage()
    decision = _decision_source(decision_log) if decision_log is not None else None
    audit = summarize_audit_log(audit_log, since=since) if audit_log is not None else None
    titles = {req.req_id: req.title for req in cov.requirements}

    controls = [
        {
            "control": control.control,
            "requirement": control.req_id,
            "requirement_title": titles.get(control.req_id, ""),
            "status": control.status,
            "evidence_type": control.evidence,
            "artifacts": list(_ARTIFACTS.get(control.evidence, ())),
            "runs": control.runs,
            "modules": list(control.modules),
            "observed": _observed(control.control, audit, decision),
        }
        for control in cov.controls
    ]
    out_of_scope = [
        {"requirement": req.req_id, "title": req.title, "why": req.why}
        for req in cov.requirements
        if req.coverage == "Out of scope"
    ]
    return {
        "schema": "aiuc-1-evidence",
        "schema_version": AIUC1_EVIDENCE_SCHEMA_VERSION,
        "aiuc1_version": cov.spec_version,
        "aiuc1_released": cov.spec_released,
        "aiuc1_url": cov.spec_url,
        "airlock_version": _airlock_version(),
        "generated_ts": generated_ts or _now_iso(),
        "sources": {"decision_log": decision, "audit_log": audit},
        "partly_covered": sorted(
            {req.req_id for req in cov.requirements if req.coverage == "Partly"}
        ),
        "controls": controls,
        "out_of_scope": out_of_scope,
        "disclaimer": DISCLAIMER,
    }


def render_aiuc1_summary(bundle: dict[str, Any]) -> str:
    """A short human-readable summary of the bundle (the CLI prints it to stderr)."""
    lines = [
        f"AIUC-1 {bundle['aiuc1_version']} evidence from agent-airlock "
        f"{bundle['airlock_version']} (tool-call layer)"
    ]
    decision = bundle["sources"]["decision_log"]
    if decision is not None:
        state = "VERIFIED" if decision["chain_verified"] else f"BROKEN ({decision['chain_detail']})"
        lines.append(
            f"  decision log: {decision['path']}  records: {decision['record_count']}"
            f"  chain: {state}"
        )
    audit = bundle["sources"]["audit_log"]
    if audit is not None:
        lines.append(
            f"  audit log: {audit['path']}  records: {audit['records']}"
            f"  refused: {audit['blocked']}  malformed lines: {audit['malformed_lines']}"
        )
    covered = sorted({c["control"] for c in bundle["controls"] if c["status"] == "Covered"})
    lines.append(
        f"  requirements partly covered: {len(bundle['partly_covered'])}"
        f"  controls covered: {', '.join(covered) or 'none'}"
    )
    lines.append(f"  out of scope: {len(bundle['out_of_scope'])} requirements")
    lines.append("")
    lines.append(f"  {bundle['disclaimer']}")
    return "\n".join(lines)


__all__ = [
    "AIUC1_EVIDENCE_SCHEMA_VERSION",
    "export_aiuc1_bundle",
    "render_aiuc1_summary",
]
