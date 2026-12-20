"""`examples/hr_dismissal_escalation.py`: dismissal and discipline wait for a person.

The example ties two escalated tools to Article 4(1) of the European Commission's Quality
Jobs Act proposal (COM(2026) 1190 final, 15 December 2026; a proposal, not law,
https://employment-social-affairs.ec.europa.eu/news/commission-proposes-quality-jobs-act-strengthen-workers-rights-and-give-businesses-clearer-rules-2026-12-15_en):
"any decision to terminate the employment contract or employment relationship or to impose
significant disciplinary measures is not taken by an algorithmic management system but by a
human being."

These tests hold what the example claims: neither tool runs without an approval a person
recorded for that exact call, and an approved call runs once.
"""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from agent_airlock import AirlockConfig
from agent_airlock.approvals import SQLiteApprovalLedger
from agent_airlock.audit_summary import iter_audit_records

_EXAMPLES = Path(__file__).resolve().parents[1] / "examples"
sys.path.insert(0, str(_EXAMPLES))

from hr_dismissal_escalation import (  # noqa: E402 - after the examples/ sys.path insert
    REASON,
    HRReviewQueue,
    HRTools,
    build_policy,
    build_tools,
    record_approval,
)

DISMISSAL = {
    "employee_id": "E-1042",
    "reason": "attendance score below threshold",
    "effective_date": "2027-01-31",
}
WARNING = {"employee_id": "E-2077", "conduct": "missed three deadlines", "level": "written"}


def _block(result: Any) -> str | None:
    return result["block_reason"] if isinstance(result, dict) else None


def _tools(ledger: SQLiteApprovalLedger, queue: HRReviewQueue, audit: Path) -> HRTools:
    return build_tools(
        build_policy(ledger, queue), AirlockConfig(audit_log_path=audit, sanitize_output=False)
    )


@pytest.fixture
def setup(tmp_path: Path) -> Any:
    ledger = SQLiteApprovalLedger(tmp_path / "approvals.db")
    queue = HRReviewQueue()
    audit = tmp_path / "audit.json"
    yield ledger, queue, _tools(ledger, queue, audit), audit
    ledger.close()


class TestNothingRunsWithoutAPerson:
    def test_neither_tool_runs_on_the_agents_word(self, setup: Any) -> None:
        _, queue, tools, _ = setup
        assert _block(tools.terminate_employee(**DISMISSAL)) == "escalation_timeout"
        assert _block(tools.issue_warning(**WARNING)) == "escalation_timeout"
        assert tools.ran == []
        # the queue saw both, with the reason the policy gives
        assert [request.tool_name for request in queue.pending] == [
            "terminate_employee",
            "issue_warning",
        ]
        assert all(request.args["escalation_reason"] == REASON for request in queue.pending)

    def test_an_approval_of_other_arguments_runs_nothing(self, setup: Any) -> None:
        ledger, _, tools, _ = setup
        record_approval(ledger, "issue_warning", WARNING)
        assert _block(tools.issue_warning(**{**WARNING, "level": "final"})) is not None
        record_approval(ledger, "terminate_employee", {**DISMISSAL, "employee_id": "E-9999"})
        assert _block(tools.terminate_employee(**DISMISSAL)) is not None
        assert tools.ran == []

    def test_an_approval_of_another_tool_runs_nothing(self, setup: Any) -> None:
        ledger, _, tools, _ = setup
        record_approval(ledger, "issue_warning", DISMISSAL)  # the dismissal's arguments
        assert _block(tools.terminate_employee(**DISMISSAL)) is not None
        assert tools.ran == []

    def test_an_expired_approval_runs_nothing(self, setup: Any) -> None:
        ledger, _, tools, _ = setup
        record_approval(ledger, "terminate_employee", DISMISSAL, ttl_seconds=-1)
        assert _block(tools.terminate_employee(**DISMISSAL)) is not None
        assert tools.ran == []


class TestAnApprovedCallRunsOnce:
    @pytest.mark.parametrize(
        ("tool", "arguments"),
        [("terminate_employee", DISMISSAL), ("issue_warning", WARNING)],
    )
    def test_it_runs_then_a_replay_is_refused(
        self, setup: Any, tool: str, arguments: dict[str, str]
    ) -> None:
        ledger, _, tools, _ = setup
        record_approval(ledger, tool, arguments)
        call = getattr(tools, tool)
        assert _block(call(**arguments)) is None
        assert _block(call(**arguments)) == "escalation_timeout"
        assert tools.ran == [
            f"{tool} {arguments['employee_id']}"
            + (f" {arguments['level']}" if tool == "issue_warning" else "")
        ]

    def test_two_replicas_sharing_the_ledger_run_it_once(self, tmp_path: Path) -> None:
        path = tmp_path / "approvals.db"
        first, second = SQLiteApprovalLedger(path), SQLiteApprovalLedger(path)
        try:
            queue = HRReviewQueue()
            one = _tools(first, queue, tmp_path / "a.json")
            two = _tools(second, queue, tmp_path / "b.json")
            record_approval(first, "terminate_employee", DISMISSAL)
            results = [one.terminate_employee(**DISMISSAL), two.terminate_employee(**DISMISSAL)]
            assert sorted(_block(result) or "ran" for result in results) == [
                "escalation_timeout",
                "ran",
            ]
            assert len(one.ran) + len(two.ran) == 1
        finally:
            first.close()
            second.close()

    def test_the_audit_record_names_the_ledger_claim(self, setup: Any) -> None:
        ledger, _, tools, audit = setup
        record_approval(ledger, "issue_warning", WARNING)
        tools.issue_warning(**WARNING)
        records = list(iter_audit_records(audit))
        ran = [r for r in records if r.get("tool_name") == "issue_warning" and not r["blocked"]]
        assert len(ran) == 1
        assert [entry["via"] for entry in ran[0]["approvals"]] == ["ledger"]


class TestTheExample:
    def test_it_runs_and_only_the_approved_warning_ran(self, tmp_path: Path) -> None:
        env = {**os.environ, "AIRLOCK_AUDIT_LOG_PATH": str(tmp_path / "audit.json")}
        done = subprocess.run(
            [sys.executable, str(_EXAMPLES / "hr_dismissal_escalation.py")],
            cwd=tmp_path,
            env=env,
            capture_output=True,
            text=True,
            timeout=120,
            check=True,
        )
        assert "What ran: ['issue_warning E-2077 written']" in done.stdout
        assert done.stdout.count("refused: escalation_timeout") == 5
        assert "a proposal, not yet law" in done.stdout
