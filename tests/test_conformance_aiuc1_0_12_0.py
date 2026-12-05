"""0.12.0: ``airlock conformance export --profile aiuc-1`` keys Airlock's records by AIUC-1 control.

AIUC-1 certifies an organisation's deployed agent, not a library, so the bundle is input for
an adopter's auditor: each control the matrix maps, its evidence type and what the logs show,
the requirements out of scope, and a disclaimer. The matrix is the single source, so the
bundle and ``docs/compliance/aiuc-1.md`` cannot disagree. ``--profile art12`` (the default)
is unchanged apart from the 0.12.0 application dates.
"""

from __future__ import annotations

import io
import json
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from typing import Any

import pytest

from agent_airlock import Airlock, AirlockConfig, AirlockContext, SecurityPolicy, __version__
from agent_airlock.aiuc1_coverage import DISCLAIMER, load_aiuc1_coverage
from agent_airlock.cli.conformance import main
from agent_airlock.conformance.aiuc1 import (
    AIUC1_EVIDENCE_SCHEMA_VERSION,
    export_aiuc1_bundle,
    render_aiuc1_summary,
)
from agent_airlock.conformance.decision_log import DecisionLog
from agent_airlock.oversight import OversightRequest, OversightResponse, OversightVerdict


def _approver(verdict: OversightVerdict, name: str) -> Any:
    def approver(request: OversightRequest) -> OversightResponse:
        return OversightResponse(request.request_id, verdict, approver=name)

    return approver


def _logs(tmp_path: Path) -> tuple[Path, Path]:
    """An audit log and a decision log written by real @Airlock calls."""
    audit = tmp_path / "audit.jsonl"
    decisions = tmp_path / "decisions.jsonl"
    config = AirlockConfig(audit_log_path=audit, decision_log=DecisionLog(decisions))

    @Airlock(config=config, policy=SecurityPolicy(allowed_tools=["read_notes"]))
    def read_notes() -> str:
        return "notes"

    @Airlock(config=config, policy=SecurityPolicy(denied_tools=["drop_*"]))
    def drop_table() -> str:
        return "dropped"

    def pay_tool(verdict: OversightVerdict, name: str) -> Any:
        policy = SecurityPolicy(
            allowed_tools=["pay"],
            escalate_tools={"pay": "moves money"},
            approver=_approver(verdict, name),
        )

        @Airlock(config=config, policy=policy)
        def pay(amount: int) -> str:
            return "paid"

        return pay

    with AirlockContext(agent_id="planner", metadata={"tool_origin": "mcp:notes"}):
        read_notes()
    drop_table()
    pay_tool(OversightVerdict.GRANT, "alice")(amount=1)
    pay_tool(OversightVerdict.DENY, "bob")(amount=2)
    return audit, decisions


def _run(argv: list[str]) -> tuple[int, str, str]:
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = main(argv)
    return code, out.getvalue(), err.getvalue()


def _control(bundle: dict[str, Any], control: str) -> dict[str, Any]:
    rows = [row for row in bundle["controls"] if row["control"] == control]
    assert rows, f"{control} missing from the bundle"
    return rows[0]


class TestTheBundle:
    def test_shape_and_single_source(self, tmp_path: Path) -> None:
        audit, decisions = _logs(tmp_path)
        bundle = export_aiuc1_bundle(
            decision_log=DecisionLog(decisions, verify_on_load=False), audit_log=audit
        )
        coverage = load_aiuc1_coverage()
        assert bundle["schema"] == "aiuc-1-evidence"
        assert bundle["schema_version"] == AIUC1_EVIDENCE_SCHEMA_VERSION
        assert bundle["aiuc1_version"] == coverage.spec_version
        assert bundle["airlock_version"] == __version__
        assert bundle["disclaimer"] == DISCLAIMER
        # Every control the matrix maps, in its order, with its status and evidence type.
        assert [
            (row["control"], row["status"], row["evidence_type"]) for row in bundle["controls"]
        ] == [(c.control, c.status, c.evidence) for c in coverage.controls]
        partly = {r.req_id for r in coverage.requirements if r.coverage == "Partly"}
        out = {r.req_id for r in coverage.requirements if r.coverage == "Out of scope"}
        assert set(bundle["partly_covered"]) == partly
        assert {row["requirement"] for row in bundle["out_of_scope"]} == out
        assert all(row["why"] for row in bundle["out_of_scope"])
        json.dumps(bundle)  # serializable

    def test_observed_counts_read_off_the_logs(self, tmp_path: Path) -> None:
        audit, decisions = _logs(tmp_path)
        bundle = export_aiuc1_bundle(
            decision_log=DecisionLog(decisions, verify_on_load=False), audit_log=audit
        )
        refused = _control(bundle, "D003.1")["observed"]
        assert refused["calls"] == 4
        assert refused["refused"] == 2
        approvals = _control(bundle, "D003.4")["observed"]["approvals"]
        assert approvals["by_approver"] == {"alice": 1, "bob": 1}
        assert approvals["by_verdict"] == {"deny": 1, "grant": 1}
        decision = bundle["sources"]["decision_log"]
        assert decision["chain_verified"] is True
        assert decision["record_count"] > 0

    def test_d003_3_counts_the_attributed_calls(self, tmp_path: Path) -> None:
        audit, _ = _logs(tmp_path)
        bundle = export_aiuc1_bundle(audit_log=audit)
        rows = [row for row in bundle["controls"] if row["control"] == "D003.3"]
        if not rows:
            pytest.skip("the matrix maps no D003.3 control")
        observed = rows[0]["observed"]
        assert observed["calls_with_tool_origin"] == 1
        assert observed["tool_origins"] == {"mcp:notes": 1}

    def test_controls_without_a_log_count_have_no_observed_value(self, tmp_path: Path) -> None:
        audit, _ = _logs(tmp_path)
        bundle = export_aiuc1_bundle(audit_log=audit)
        counted = ("D003.1", "D003.2", "D003.3", "D003.4", "E015")
        for row in bundle["controls"]:
            if not row["control"].startswith(counted):
                assert row["observed"] is None, row["control"]

    def test_either_log_alone_is_enough_and_neither_refuses(self, tmp_path: Path) -> None:
        audit, decisions = _logs(tmp_path)
        only_audit = export_aiuc1_bundle(audit_log=audit)
        assert only_audit["sources"]["decision_log"] is None
        only_decisions = export_aiuc1_bundle(
            decision_log=DecisionLog(decisions, verify_on_load=False)
        )
        assert only_decisions["sources"]["audit_log"] is None
        with pytest.raises(ValueError, match="needs a decision log"):
            export_aiuc1_bundle()

    def test_the_summary_says_what_it_is_not(self, tmp_path: Path) -> None:
        audit, decisions = _logs(tmp_path)
        bundle = export_aiuc1_bundle(
            decision_log=DecisionLog(decisions, verify_on_load=False), audit_log=audit
        )
        text = render_aiuc1_summary(bundle)
        assert "VERIFIED" in text
        assert DISCLAIMER in text


class TestTheCli:
    def test_profile_aiuc1_writes_the_bundle(self, tmp_path: Path) -> None:
        audit, decisions = _logs(tmp_path)
        out_file = tmp_path / "bundle.json"
        code, _, err = _run(
            [
                "export",
                "--profile",
                "aiuc-1",
                "--log",
                str(decisions),
                "--audit-log",
                str(audit),
                "--output",
                str(out_file),
            ]
        )
        assert code == 0, err
        bundle = json.loads(out_file.read_text(encoding="utf-8"))
        assert bundle["schema"] == "aiuc-1-evidence"
        assert "AIUC-1" in err

    def test_a_broken_chain_exits_1(self, tmp_path: Path) -> None:
        audit, decisions = _logs(tmp_path)
        lines = decisions.read_text(encoding="utf-8").splitlines()
        record = json.loads(lines[-1])
        record["reason"] = "tampered"
        lines[-1] = json.dumps(record)
        decisions.write_text("\n".join(lines) + "\n", encoding="utf-8")
        code, _, _ = _run(["export", "--profile", "aiuc-1", "--log", str(decisions), "--quiet"])
        assert code == 1

    def test_no_source_bad_since_and_unreadable_audit_exit_2(self, tmp_path: Path) -> None:
        assert _run(["export", "--profile", "aiuc-1"])[0] == 2
        audit, _ = _logs(tmp_path)
        assert (
            _run(["export", "--profile", "aiuc-1", "--audit-log", str(audit), "--since", "soon"])[0]
            == 2
        )
        missing = tmp_path / "missing.jsonl"
        assert _run(["export", "--profile", "aiuc-1", "--audit-log", str(missing)])[0] == 2

    def test_art12_stays_the_default_and_refuses_aiuc1_flags(self, tmp_path: Path) -> None:
        audit, decisions = _logs(tmp_path)
        code, out, _ = _run(["export", "--log", str(decisions), "--quiet"])
        assert code == 0
        bundle = json.loads(out)
        assert bundle["schema"] == "eu-ai-act-art12-record-keeping-evidence"
        assert _run(["export", "--quiet"])[0] == 2
        assert _run(["export", "--log", str(decisions), "--audit-log", str(audit)])[0] == 2
