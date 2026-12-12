"""0.18.3: ``airlock access-review``, a periodic review of what each agent was granted
against what it used.

RBI's model risk guidance (3 December 2026) para 54(ii) asks for a "periodic access review"
of tool-invoking agents. Until 0.18.3 nothing put an agent's grants beside its use over a
period: ``airlock audit summarize`` counts calls, but names no grant and no review. The
audit logs here are written by real ``@Airlock`` calls under the policy file the report
reads.
"""

from __future__ import annotations

import hashlib
import io
import json
import logging
from collections.abc import Iterator
from contextlib import redirect_stderr, redirect_stdout
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

from agent_airlock import Airlock, AirlockConfig, AirlockContext, SecurityPolicy
from agent_airlock import access_review as access_review_module
from agent_airlock.access_review import (
    REVIEW_TOOL,
    SCHEMA,
    SCOPE_NOTE,
    Review,
    build_access_review,
    granted_by,
    record_review,
    render_markdown,
)
from agent_airlock.audit_summary import summarize_audit_log
from agent_airlock.cli import __main__ as dispatcher
from agent_airlock.cli.access_review import main
from agent_airlock.cli.quarantine import main as quarantine_main
from agent_airlock.conformance.art12 import export_evidence_bundle
from agent_airlock.conformance.decision_log import DecisionLog
from agent_airlock.oversight import OversightRequest, OversightResponse, OversightVerdict
from agent_airlock.policy import PERMISSIVE_POLICY, READ_ONLY_POLICY, STRICT_POLICY
from agent_airlock.policy_file import load_policy_file

_POLICY = """\
schema_version = 1
allowed_tools = ["read_invoice", "issue_refund", "send_email"]
denied_tools = ["drop_*"]
default_deny = true
rate_limits = { issue_refund = "5/hour" }

[capability_policy]
granted = ["FILESYSTEM_READ", "NETWORK_HTTPS"]
denied = ["PROCESS_SHELL"]
"""


@pytest.fixture(autouse=True)
def _cli_logging_does_not_leak() -> Iterator[None]:
    """The command sends logs to stderr (``logs_to_stderr``), as a process does once: put
    the ``agent-airlock`` logger back (``tests/conftest.py`` restores structlog's own
    configuration)."""
    logger = logging.getLogger("agent-airlock")
    saved = (list(logger.handlers), logger.propagate, logger.level)
    yield
    logger.handlers, logger.propagate = saved[0], saved[1]
    logger.setLevel(saved[2])


def _run(argv: list[str]) -> tuple[int, str, str]:
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = main(argv)
    return code, out.getvalue(), err.getvalue()


def _policy_file(tmp_path: Path, text: str = _POLICY) -> Path:
    path = tmp_path / "policy.toml"
    path.write_text(text, encoding="utf-8")
    path.chmod(0o600)
    return path


def _calls(tmp_path: Path, policy: SecurityPolicy) -> Path:
    """billing-bot reads two invoices and is refused twice: a denied tool and a tool the
    allowlist does not name. support-bot sends one email."""
    audit = tmp_path / "audit.jsonl"
    config = AirlockConfig(audit_log_path=audit)

    @Airlock(config=config, policy=policy)
    def read_invoice(invoice_id: str) -> str:
        return "invoice"

    @Airlock(config=config, policy=policy)
    def drop_table(name: str) -> str:
        return "dropped"

    @Airlock(config=config, policy=policy)
    def export_ledger() -> str:
        return "ledger"

    @Airlock(config=config, policy=policy)
    def send_email(to: str) -> str:
        return "sent"

    with AirlockContext(agent_id="billing-bot"):
        assert read_invoice(invoice_id="i-1") == "invoice"
        assert read_invoice(invoice_id="i-2") == "invoice"
        assert drop_table(name="ledger")["success"] is False
        assert export_ledger()["success"] is False
    with AirlockContext(agent_id="support-bot"):
        assert send_email(to="a@example.com") == "sent"
    return audit


@pytest.fixture
def setup(tmp_path: Path) -> tuple[Path, Path]:
    policy_path = _policy_file(tmp_path)
    audit = _calls(tmp_path, load_policy_file(policy_path).policy)
    return policy_path, audit


def _agent(report: dict[str, Any], agent_id: str) -> dict[str, Any]:
    (entry,) = [a for a in report["agents"] if a["agent_id"] == agent_id]
    return entry


def _report(audit: Path, policy: Path, *extra: str) -> dict[str, Any]:
    code, out, err = _run(["report", "--log", str(audit), "--policy", str(policy), *extra])
    assert code == 0, err
    result: dict[str, Any] = json.loads(out)
    return result


class TestGrantedAgainstUsed:
    def test_three_tools_granted_one_used_shows_two_unused(self, setup: tuple[Path, Path]) -> None:
        policy, audit = setup
        billing = _agent(_report(audit, policy), "billing-bot")
        assert billing["used"] == {"read_invoice": 2}
        assert billing["unused_grants"] == ["issue_refund", "send_email"]
        assert billing["used_not_granted"] == []
        assert billing["calls"] == 4

    def test_each_agent_is_compared_with_the_same_grants(self, setup: tuple[Path, Path]) -> None:
        policy, audit = setup
        report = _report(audit, policy)
        assert [a["agent_id"] for a in report["agents"]] == ["billing-bot", "support-bot"]
        assert _agent(report, "support-bot")["unused_grants"] == ["issue_refund", "read_invoice"]

    def test_granted_lists_the_policy_file(self, setup: tuple[Path, Path]) -> None:
        policy, audit = setup
        report = _report(audit, policy)
        assert report["schema"] == SCHEMA
        assert report["policy"]["path"] == str(policy)
        assert len(report["policy"]["sha256"]) == 64
        granted = report["policy"]["granted"]
        assert granted["tools_allowed"] == ["issue_refund", "read_invoice", "send_email"]
        assert granted["tools_denied"] == ["drop_*"]
        assert granted["every_tool_allowed"] is False
        assert granted["capabilities_granted"] == ["FILESYSTEM_READ", "NETWORK_HTTPS"]
        assert granted["capabilities_denied"] == ["PROCESS_SHELL"]
        assert granted["rate_limits"] == {"issue_refund": "5/hour"}

    def test_a_glob_grant_counts_as_used_by_any_tool_it_matches(self, tmp_path: Path) -> None:
        policy = SecurityPolicy(allowed_tools=["read_*", "write_*"], default_deny=True)
        audit = tmp_path / "audit.jsonl"

        @Airlock(config=AirlockConfig(audit_log_path=audit), policy=policy)
        def read_notes() -> str:
            return "notes"

        with AirlockContext(agent_id="a"):
            read_notes()
        (entry,) = build_access_review(audit, policy=policy)["agents"]
        assert entry["unused_grants"] == ["write_*"]

    def test_a_call_the_policy_does_not_grant_is_flagged(self, tmp_path: Path) -> None:
        # The call ran under another policy than the one reviewed.
        audit = tmp_path / "audit.jsonl"

        @Airlock(
            config=AirlockConfig(audit_log_path=audit), policy=SecurityPolicy(allowed_tools=["*"])
        )
        def wire_money() -> str:
            return "wired"

        with AirlockContext(agent_id="a"):
            wire_money()
        reviewed = SecurityPolicy(allowed_tools=["read_invoice"], default_deny=True)
        (entry,) = build_access_review(audit, policy=reviewed)["agents"]
        assert entry["used_not_granted"] == ["wire_money"]

    def test_a_policy_that_names_no_tool_has_no_grants_to_compare(
        self, setup: tuple[Path, Path]
    ) -> None:
        _, audit = setup
        report = build_access_review(audit, policy=SecurityPolicy(default_deny=False))
        assert report["policy"]["granted"]["every_tool_allowed"] is True
        assert _agent(report, "billing-bot")["unused_grants"] is None

    def test_an_empty_allowlist_grants_nothing_so_every_use_is_outside_it(
        self, setup: tuple[Path, Path]
    ) -> None:
        """0.20.0: ``SecurityPolicy()`` refuses every tool, so nothing it reviews was granted."""
        _, audit = setup
        report = build_access_review(audit, policy=SecurityPolicy())
        assert report["policy"]["granted"]["every_tool_allowed"] is False
        billing = _agent(report, "billing-bot")
        assert billing["unused_grants"] == []
        assert billing["used_not_granted"] == sorted(billing["used"])

    def test_without_a_policy_use_is_still_reported(self, setup: tuple[Path, Path]) -> None:
        _, audit = setup
        report = build_access_review(audit)
        assert report["policy"] is None
        billing = _agent(report, "billing-bot")
        assert billing["used"] == {"read_invoice": 2}
        assert billing["unused_grants"] is None


class TestRefusedAndApproved:
    def test_refused_calls_are_counted_with_their_rule(self, setup: tuple[Path, Path]) -> None:
        policy, audit = setup
        refused = _agent(_report(audit, policy), "billing-bot")["refused"]
        assert sorted(refused, key=lambda r: r["rule"]) == [
            {"rule": "drop_*", "block_reason": "policy_violation", "count": 1},
            {"rule": "tool_not_allowed", "block_reason": "policy_violation", "count": 1},
        ]

    def test_repeated_refusals_add_up_under_one_rule(self, tmp_path: Path) -> None:
        policy = SecurityPolicy(allowed_tools=["read"], denied_tools=["drop_*"])
        audit = tmp_path / "audit.jsonl"

        @Airlock(config=AirlockConfig(audit_log_path=audit), policy=policy)
        def drop_table() -> str:
            return "dropped"

        with AirlockContext(agent_id="a"):
            for _ in range(3):
                drop_table()
        (entry,) = build_access_review(audit, policy=policy)["agents"]
        assert entry["refused"] == [
            {"rule": "drop_*", "block_reason": "policy_violation", "count": 3}
        ]
        assert entry["used"] == {}

    def test_escalations_count_the_approvers_answers(self, tmp_path: Path) -> None:
        def approver(name: str, verdict: OversightVerdict) -> Any:
            def answer(request: OversightRequest) -> OversightResponse:
                return OversightResponse(request.request_id, verdict, approver=name)

            return answer

        audit = tmp_path / "audit.jsonl"

        def refund(verdict: OversightVerdict, name: str) -> Any:
            policy = SecurityPolicy(
                allowed_tools=["issue_refund"],
                escalate_tools={"issue_refund": "moves money"},
                approver=approver(name, verdict),
            )

            @Airlock(config=AirlockConfig(audit_log_path=audit), policy=policy)
            def issue_refund(amount: int) -> str:
                return "refunded"

            return issue_refund

        with AirlockContext(agent_id="billing-bot"):
            refund(OversightVerdict.GRANT, "alice")(amount=1)
            refund(OversightVerdict.DENY, "bob")(amount=2)
        reviewed = SecurityPolicy(
            allowed_tools=["issue_refund"], escalate_tools={"issue_refund": "moves money"}
        )
        report = build_access_review(audit, policy=reviewed)
        (entry,) = report["agents"]
        assert entry["approvals"]["asked"] == 2
        assert entry["approvals"]["by_verdict"] == {"deny": 1, "grant": 1}
        assert entry["approvals"]["by_approver"] == {"alice": 1, "bob": 1}
        assert entry["used"] == {"issue_refund": 1}
        assert report["policy"]["granted"]["approval_required"] == {"issue_refund": "moves money"}

    def test_operator_records_are_not_counted_as_use(
        self, setup: tuple[Path, Path], tmp_path: Path
    ) -> None:
        policy, audit = setup
        store = tmp_path / "q.sqlite"
        with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            for action in ("add", "release"):
                argv = [action, "--store", str(store), "--agent", "billing-bot"]
                argv += ["--reason", "drill", "--by", "ops", "--audit-log", str(audit)]
                assert quarantine_main(argv) == 0
        billing = _agent(_report(audit, policy), "billing-bot")
        assert billing["calls"] == 4
        assert billing["used"] == {"read_invoice": 2}
        assert billing["last_review"] is None


class TestRecordingAReview:
    def test_recording_a_review_sets_the_last_review_date(self, setup: tuple[Path, Path]) -> None:
        policy, audit = setup
        assert _agent(_report(audit, policy), "billing-bot")["last_review"] is None
        code, out, err = _run(
            ["record", "--agent", "billing-bot", "--by", "asha", "--note", "drop send_email"]
            + ["--audit-log", str(audit)]
        )
        assert code == 0, err
        assert "recorded review of agent billing-bot by asha" in out
        review = _agent(_report(audit, policy), "billing-bot")["last_review"]
        assert review["by"] == "asha"
        assert review["note"] == "drop send_email"
        at = datetime.fromisoformat(review["at"])
        assert abs((datetime.now(UTC) - at).total_seconds()) < 60
        assert _agent(_report(audit, policy), "support-bot")["last_review"] is None

    def test_the_latest_review_wins(self, setup: tuple[Path, Path]) -> None:
        _, audit = setup
        now = datetime.now(UTC)
        for days, name in ((10, "old"), (1, "new"), (5, "middle")):
            at = now - timedelta(days=days)
            record_review(Review("billing-bot", at, name), audit_log=audit)
        report = build_access_review(audit)
        assert _agent(report, "billing-bot")["last_review"]["by"] == "new"

    def test_the_review_record_names_the_report_reviewed(
        self, setup: tuple[Path, Path], tmp_path: Path
    ) -> None:
        policy, audit = setup
        report_file = tmp_path / "review.json"
        code, _, err = _run(
            ["report", "--log", str(audit), "--policy", str(policy)]
            + ["--output", str(report_file)]
        )
        assert code == 0 and "wrote access review" in err
        argv = ["record", "--agent", "billing-bot", "--by", "asha", "--audit-log", str(audit)]
        assert _run([*argv, "--report", str(report_file)])[0] == 0
        digest = hashlib.sha256(report_file.read_bytes()).hexdigest()
        review = _agent(_report(audit, policy), "billing-bot")["last_review"]
        assert review["report_sha256"] == digest
        lines = audit.read_text(encoding="utf-8").splitlines()
        record = json.loads(lines[-1])
        assert record["tool_name"] == REVIEW_TOOL
        assert record["agent_id"] == "billing-bot"
        assert record["guard_note"]["action"] == "review"

    def test_a_review_in_the_decision_log_is_chained_and_read_back(
        self, setup: tuple[Path, Path], tmp_path: Path
    ) -> None:
        policy, audit = setup
        decisions = tmp_path / "decisions.jsonl"
        argv = ["record", "--agent", "support-bot", "--by", "ravi", "--note", "ok"]
        assert _run([*argv, "--decision-log", str(decisions)])[0] == 0
        log = DecisionLog(decisions)
        assert log.verify().ok
        (entry,) = log.records()
        assert (entry.tool_name, entry.decision, entry.agent_id) == (
            REVIEW_TOOL,
            "review",
            "support-bot",
        )
        assert entry.details == {"entry": "access_review", "by": "ravi", "note": "ok"}
        report = _report(audit, policy, "--decision-log", str(decisions))
        assert report["decision_log"]["ok"] is True
        assert _agent(report, "support-bot")["last_review"]["by"] == "ravi"
        # The Art. 12 bundle counts it as what it is.
        bundle = export_evidence_bundle(log)
        assert bundle["decisions_by_stage"] == {"policy": {"review": 1}}

    def test_a_decision_log_that_does_not_verify_is_not_read(
        self, setup: tuple[Path, Path], tmp_path: Path
    ) -> None:
        policy, audit = setup
        decisions = tmp_path / "decisions.jsonl"
        argv = ["record", "--agent", "support-bot", "--by", "ravi"]
        assert _run([*argv, "--decision-log", str(decisions)])[0] == 0
        decisions.write_text(
            decisions.read_text(encoding="utf-8").replace("ravi", "mallory"), encoding="utf-8"
        )
        code, out, err = _run(
            ["report", "--log", str(audit), "--policy", str(policy)]
            + ["--decision-log", str(decisions)]
        )
        assert code == 1
        assert "does not verify" in err
        report = json.loads(out)
        assert report["decision_log"]["ok"] is False
        assert _agent(report, "billing-bot")["last_review"] is None
        assert all(
            a["agent_id"] != "support-bot" or a["last_review"] is None for a in report["agents"]
        )
        # Recording into it is refused, and nothing is written anywhere.
        before = audit.read_bytes()
        code, _, err = _run([*argv, "--decision-log", str(decisions), "--audit-log", str(audit)])
        assert code == 2 and "nothing recorded" in err
        assert audit.read_bytes() == before

    def test_a_reviewed_agent_with_no_calls_is_still_reported(self, tmp_path: Path) -> None:
        audit = tmp_path / "audit.jsonl"
        record_review(Review("idle-bot", datetime.now(UTC), "asha"), audit_log=audit)
        policy = SecurityPolicy(allowed_tools=["read", "write"], default_deny=True)
        (entry,) = build_access_review(audit, policy=policy)["agents"]
        assert entry["agent_id"] == "idle-bot"
        assert entry["calls"] == 0
        assert entry["unused_grants"] == ["read", "write"]
        assert entry["last_review"]["by"] == "asha"

    def test_a_review_needs_somewhere_to_go_and_a_name(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.delenv("AIRLOCK_AUDIT_LOG_PATH", raising=False)
        code, _, err = _run(["record", "--agent", "a", "--by", "asha"])
        assert code == 2 and "nowhere to record" in err
        with pytest.raises(ValueError, match="names the agent"):
            record_review(Review("a", datetime.now(UTC), ""), audit_log=tmp_path / "x.jsonl")
        with pytest.raises(ValueError, match="audit log or a decision log"):
            record_review(Review("a", datetime.now(UTC), "asha"))

    def test_an_unwritable_audit_log_records_nothing(self, tmp_path: Path) -> None:
        target = tmp_path / "dir-not-file"
        target.mkdir()
        code, _, err = _run(["record", "--agent", "a", "--by", "asha", "--audit-log", str(target)])
        assert code == 2
        assert "nothing recorded" in err

    def test_a_long_note_is_cut(self, tmp_path: Path) -> None:
        audit = tmp_path / "audit.jsonl"
        record_review(Review("a", datetime.now(UTC), "asha", note="x" * 5000), audit_log=audit)
        (entry,) = build_access_review(audit)["agents"]
        assert len(entry["last_review"]["note"]) == 1000


class TestTheWindow:
    def test_an_empty_window_works(self, setup: tuple[Path, Path]) -> None:
        policy, audit = setup
        tomorrow = (datetime.now(UTC) + timedelta(days=1)).date().isoformat()
        report = _report(audit, policy, "--since", tomorrow)
        assert report["agents"] == []
        assert report["window"]["first_ts"] is None
        named = _report(audit, policy, "--since", tomorrow, "--agent", "billing-bot")
        (entry,) = named["agents"]
        assert entry["calls"] == 0
        assert entry["used"] == {}
        assert entry["refused"] == []
        assert entry["unused_grants"] == ["issue_refund", "read_invoice", "send_email"]

    def test_an_empty_log_works(self, tmp_path: Path) -> None:
        audit = tmp_path / "audit.jsonl"
        audit.write_text("# Agent-Airlock Audit Log\n", encoding="utf-8")
        code, out, _ = _run(["report", "--log", str(audit), "--format", "markdown"])
        assert code == 0
        assert "No agent made a call in the window." in out

    def test_calls_outside_the_window_are_left_out(self, tmp_path: Path) -> None:
        audit = tmp_path / "audit.jsonl"
        lines = [
            {"timestamp": "2026-10-01T00:00:00+00:00", "tool_name": "old", "blocked": False},
            {"timestamp": "2026-12-01T00:00:00+00:00", "tool_name": "new", "blocked": False},
            {"timestamp": "2026-12-20T00:00:00+00:00", "tool_name": "late", "blocked": False},
        ]
        audit.write_text("".join(json.dumps(dict(r, agent_id="a")) + "\n" for r in lines))
        report = build_access_review(
            audit,
            since=datetime(2026, 11, 1, tzinfo=UTC),
            until=datetime(2026, 12, 15, tzinfo=UTC),
        )
        assert _agent(report, "a")["used"] == {"new": 1}

    def test_the_agent_filter_keeps_only_those_agents(self, setup: tuple[Path, Path]) -> None:
        policy, audit = setup
        report = _report(audit, policy, "--agent", "support-bot")
        assert [a["agent_id"] for a in report["agents"]] == ["support-bot"]

    def test_since_after_until_is_refused(self, setup: tuple[Path, Path]) -> None:
        _, audit = setup
        code, _, err = _run(
            ["report", "--log", str(audit), "--since", "2026-12-10", "--until", "2026-12-01"]
        )
        assert code == 2 and "window is empty" in err


class TestTheCommand:
    def test_markdown_is_for_a_person(self, setup: tuple[Path, Path]) -> None:
        policy, audit = setup
        code, out, _ = _run(
            ["report", "--log", str(audit), "--policy", str(policy), "--format", "markdown"]
        )
        assert code == 0
        assert out.startswith("# Agent access review")
        assert SCOPE_NOTE in out
        assert "## Agent `billing-bot`" in out
        assert "| Time windows | none |" in out
        assert "| Unused grants | `issue_refund`, `send_email` |" in out
        assert "| Refused | `drop_*` (1), `tool_not_allowed` (1) |" in out
        assert "| Last review | never recorded |" in out

    def test_markdown_cells_cannot_break_the_table(self) -> None:
        text = render_markdown(
            {
                "audit_log": "a",
                "generated_at": "now",
                "malformed_lines": 0,
                "scope_note": SCOPE_NOTE,
                "window": {"since": None, "until": None},
                "policy": None,
                "agents": [
                    {
                        "agent_id": "a|b",
                        "calls": 1,
                        "used": {"x|y": 1},
                        "refused": [],
                        "approvals": {"asked": 0, "by_verdict": {}, "pre_approved": {}},
                        "unused_grants": None,
                        "used_not_granted": None,
                        "last_review": {"at": "t", "by": "m|n", "note": "line\nbreak"},
                    }
                ],
            }
        )
        assert "`x\\|y` (1)" in text
        assert "m\\|n: line break" in text
        assert "## Agent `a\\|b`" in text

    def test_json_is_deterministic(self, setup: tuple[Path, Path]) -> None:
        policy, audit = setup
        fixed = datetime(2026, 12, 11, tzinfo=UTC)
        loaded = load_policy_file(policy)
        source = {"path": str(policy), "sha256": loaded.sha256}
        once = build_access_review(audit, policy=loaded.policy, policy_source=source, now=fixed)
        again = build_access_review(audit, policy=loaded.policy, policy_source=source, now=fixed)
        assert json.dumps(once, sort_keys=True) == json.dumps(again, sort_keys=True)
        assert once["generated_at"] == "2026-12-11T00:00:00+00:00"

    def test_a_policy_file_naming_refs_is_refused(
        self, setup: tuple[Path, Path], tmp_path: Path
    ) -> None:
        _, audit = setup
        policy = _policy_file(
            tmp_path, _POLICY.replace("default_deny", 'approver = { ref = "a" }\ndefault_deny')
        )
        code, _, err = _run(["report", "--log", str(audit), "--policy", str(policy)])
        assert code == 2
        assert "policy file" in err

    def test_a_missing_audit_log_is_exit_2(self, tmp_path: Path) -> None:
        code, _, err = _run(["report", "--log", str(tmp_path / "nope.jsonl")])
        assert code == 2 and "unreadable" in err

    def test_the_dispatcher_routes_it(self, setup: tuple[Path, Path]) -> None:
        policy, audit = setup
        out = io.StringIO()
        with redirect_stdout(out):
            code = dispatcher.main(
                ["access-review", "report", "--log", str(audit), "--policy", str(policy)]
            )
        assert code == 0
        assert json.loads(out.getvalue())["schema"] == SCHEMA

    def test_the_summary_still_counts_a_review_as_a_record(self, setup: tuple[Path, Path]) -> None:
        _, audit = setup
        record_review(Review("billing-bot", datetime.now(UTC), "asha"), audit_log=audit)
        summary = summarize_audit_log(audit)
        assert summary["by_tool"][REVIEW_TOOL] == {"allowed": 1, "blocked": 0}


class TestReviewFindings:
    """An independent review of this PR found these; each is pinned here."""

    def test_a_lone_surrogate_in_the_log_does_not_crash_the_report(self, tmp_path: Path) -> None:
        audit = tmp_path / "audit.jsonl"
        audit.write_text(
            '{"timestamp": "2026-12-01T00:00:00+00:00", "tool_name": "\\ud800", '
            '"blocked": false, "agent_id": "a"}\n',
            encoding="utf-8",
        )
        for fmt in ("json", "markdown"):
            out = tmp_path / f"report.{fmt}"
            code, _, err = _run(
                ["report", "--log", str(audit), "--format", fmt, "--output", str(out)]
            )
            assert code == 0, err
            text = out.read_text(encoding="utf-8")
            assert "\\ud800" in text
        assert json.loads((tmp_path / "report.json").read_text())["agents"][0]["used"] == {
            "\ud800": 1
        }

    def test_an_empty_agent_is_a_usage_error(self, tmp_path: Path) -> None:
        audit = tmp_path / "audit.jsonl"
        code, _, err = _run(["record", "--agent", " ", "--by", "asha", "--audit-log", str(audit)])
        assert code == 2 and "--agent is empty" in err
        assert not audit.exists()

    def test_an_unwritable_decision_log_writes_nothing(self, tmp_path: Path) -> None:
        audit = tmp_path / "audit.jsonl"
        decisions = tmp_path / "decisions.jsonl"
        assert (
            _run(["record", "--agent", "a", "--by", "x", "--decision-log", str(decisions)])[0] == 0
        )
        decisions.chmod(0o400)
        try:
            code, _, err = _run(
                ["record", "--agent", "a", "--by", "asha", "--decision-log", str(decisions)]
                + ["--audit-log", str(audit)]
            )
        finally:
            decisions.chmod(0o600)
        assert code == 2 and "nothing recorded" in err
        assert "asha" not in audit.read_text(encoding="utf-8")
        assert len(DecisionLog(decisions).records()) == 1

    def test_reviewer_text_is_shown_not_rendered(self, tmp_path: Path) -> None:
        audit = tmp_path / "audit.jsonl"
        note = "[x](https://example.invalid) <img src=x onerror=alert(1)> **bold** # h"
        record_review(Review("a", datetime.now(UTC), "<b>m</b>", note=note), audit_log=audit)
        text = render_markdown(build_access_review(audit))
        assert "\\[x\\](https://example.invalid)" in text
        assert "&lt;img src=x onerror=alert(1)&gt;" in text
        assert "\\*\\*bold\\*\\*" in text
        assert "&lt;b&gt;m&lt;/b&gt;" in text
        assert "<img" not in text and "<b>" not in text

    def test_time_windows_are_listed_in_markdown(self, tmp_path: Path) -> None:
        audit = tmp_path / "audit.jsonl"
        audit.write_text("# header\n", encoding="utf-8")
        policy = SecurityPolicy(
            allowed_tools=["pay"], default_deny=True, time_restrictions={"pay": "09:00-17:00"}
        )
        text = render_markdown(build_access_review(audit, policy=policy))
        assert "| Time windows | `pay` (09:00-17:00) |" in text

    def test_a_timestamp_before_year_one_in_utc_is_malformed_not_a_crash(
        self, tmp_path: Path
    ) -> None:
        # Pre-existing in audit_summary.parse_timestamp: astimezone raised OverflowError, so
        # airlock audit summarize crashed on this line too.
        audit = tmp_path / "audit.jsonl"
        audit.write_text(
            '{"timestamp": "0001-01-01T00:00:00+05:00", "tool_name": "t", "blocked": false}\n',
            encoding="utf-8",
        )
        assert build_access_review(audit)["malformed_lines"] == 1
        assert summarize_audit_log(audit)["malformed_lines"] == 1


class TestTheCatchAllGrantsEveryTool:
    """0.20.0: ``every_tool_allowed`` reads a bare ``"*"`` as delegation does. ``STRICT_POLICY``
    and ``PERMISSIVE_POLICY`` say ``["*"]`` since 0.20.0, and until this fix the review
    stopped saying they allow every tool (True became False) and listed ``*`` as a grant."""

    @pytest.mark.parametrize(
        "policy",
        [STRICT_POLICY, PERMISSIVE_POLICY, SecurityPolicy(default_deny=False)],
        ids=["strict", "permissive", "default-deny-off"],
    )
    def test_a_catch_all_allows_every_tool(self, policy: SecurityPolicy) -> None:
        assert granted_by(policy)["every_tool_allowed"] is True

    @pytest.mark.parametrize(
        "policy",
        [SecurityPolicy(), SecurityPolicy(allowed_tools=["read_*"]), READ_ONLY_POLICY],
        ids=["empty-deny", "listed", "read-only"],
    )
    def test_a_named_or_empty_allowlist_does_not(self, policy: SecurityPolicy) -> None:
        assert granted_by(policy)["every_tool_allowed"] is False

    def test_the_markdown_says_every_tool(self) -> None:
        text = "\n".join(access_review_module._granted_lines(granted_by(STRICT_POLICY)))
        assert "every tool (allowed_tools is ['*'], or empty with default_deny off)" in text
