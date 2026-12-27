"""0.12.0: ``airlock audit summarize`` counts what an audit log records, for a periodic review.

Until 0.12.0 the audit log could be read only line by line (``jq`` and the like); nothing
counted it over a window, and ``cli/__init__.py`` advertised an ``airlock audit`` command
that did not exist. Input to the periodic review AIUC-1 D003.5 and E009 ask for: the
summary counts, it does not judge.
"""

from __future__ import annotations

import io
import json
from contextlib import redirect_stderr, redirect_stdout
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

from agent_airlock import Airlock, AirlockConfig, AirlockContext, SecurityPolicy
from agent_airlock.audit_summary import (
    NONE_KEY,
    SCHEMA,
    ReadCounts,
    iter_audit_records,
    parse_timestamp,
    summarize_audit_log,
)
from agent_airlock.cli import __main__ as dispatcher
from agent_airlock.cli.audit import main, parse_since
from agent_airlock.conformance.decision_log import DecisionLog
from agent_airlock.mcp_spec.zero_click_config_guard import McpConfigPinSet, McpConfigPinViolation
from agent_airlock.oversight import OversightRequest, OversightResponse, OversightVerdict

_TOP_KEYS = {
    "schema",
    "schema_version",
    "path",
    "window",
    "records",
    "malformed_lines",
    "allowed",
    "blocked",
    "by_tool",
    "by_agent",
    "by_block_reason",
    "by_rule",
    "by_layer",
    "approvals",
    "tool_origins",
    "delegated_calls",
    "honeypot",
    "replayed",
    "shadow",
}


def _line(tool: str = "t", *, blocked: bool = False, ts: str, **fields: Any) -> str:
    return json.dumps({"timestamp": ts, "tool_name": tool, "blocked": blocked, **fields})


def _run(argv: list[str]) -> tuple[int, str, str]:
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = main(argv)
    return code, out.getvalue(), err.getvalue()


def _approver(verdict: OversightVerdict, name: str) -> Any:
    def approver(request: OversightRequest) -> OversightResponse:
        return OversightResponse(request.request_id, verdict, approver=name)

    return approver


def _real_log(tmp_path: Path, decisions: DecisionLog | None = None) -> Path:
    """An audit log written by real @Airlock calls: allowed, blocked, a grant, a denial and
    a delegated call."""
    audit = tmp_path / "audit.jsonl"
    config = AirlockConfig(audit_log_path=audit, decision_log=decisions)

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
    parent = SecurityPolicy(allowed_tools=["read_notes"])
    lease = AirlockContext(agent_id="planner").delegate(
        parent.narrow(), parent_policy=parent, agent_id="reader"
    )
    with lease:
        read_notes()
    return audit


class TestTheReader:
    def test_headers_blanks_and_malformed_lines_are_counted_not_raised(
        self, tmp_path: Path
    ) -> None:
        log = tmp_path / "audit.jsonl"
        good = _line("read", ts="2026-12-01T10:00:00+00:00")
        lines = [
            b"# Agent-Airlock Audit Log",
            b"# ",
            b"",
            good.encode(),
            b"{not json",
            b"[1, 2]",
            json.dumps({"tool_name": "x", "timestamp": "2026-12-01T10:00:00+00:00"}).encode(),
            _line("x", ts="yesterday").encode(),
            b'{"tool_name": "\xff", "blocked": false}',
            b"   ",
        ]
        log.write_bytes(b"\n".join(lines) + b"\n")
        counts = ReadCounts()
        records = list(iter_audit_records(log, counts=counts))
        assert [r["tool_name"] for r in records] == ["read"]
        assert (counts.records, counts.malformed_lines, counts.skipped_lines) == (1, 5, 4)
        assert summarize_audit_log(log)["malformed_lines"] == 5

    def test_the_zero_click_guards_records_are_read(self, tmp_path: Path) -> None:
        audit = tmp_path / "audit.jsonl"
        entry = {"name": "docs", "command": "npx", "args": ["-y", "@acme/docs-mcp"]}
        pins = McpConfigPinSet.from_manifest([entry], audit_path=audit)
        with pytest.raises(McpConfigPinViolation):
            pins.check({**entry, "command": "sh"})
        summary = summarize_audit_log(audit)
        assert summary["malformed_lines"] == 0
        assert summary["by_tool"] == {"mcp_server:docs": {"allowed": 0, "blocked": 1}}
        assert summary["by_block_reason"] == {"mcp_config_pin:mutated": 1}
        assert summary["by_agent"] == {NONE_KEY: {"allowed": 0, "blocked": 1}}

    def test_timestamps_are_read_as_utc(self) -> None:
        utc = datetime(2026, 12, 1, 10, tzinfo=UTC)
        assert parse_timestamp("2026-12-01T10:00:00+00:00") == utc
        assert parse_timestamp("2026-12-01T10:00:00Z") == utc
        assert parse_timestamp("2026-12-01T10:00:00") == utc
        assert parse_timestamp("2026-12-01T15:30:00+05:30") == utc
        for bad in ("", "soon", None, 1733047200):
            assert parse_timestamp(bad) is None

    def test_an_unreadable_log_raises_oserror(self, tmp_path: Path) -> None:
        with pytest.raises(OSError):
            summarize_audit_log(tmp_path / "missing.jsonl")


class TestTheSummary:
    def test_counts_a_log_real_calls_wrote(self, tmp_path: Path) -> None:
        summary = summarize_audit_log(_real_log(tmp_path))
        assert set(summary) == _TOP_KEYS
        assert (summary["schema"], summary["schema_version"]) == (SCHEMA, 1)
        assert (summary["records"], summary["allowed"], summary["blocked"]) == (5, 3, 2)
        assert summary["by_tool"] == {
            "drop_table": {"allowed": 0, "blocked": 1},
            "pay": {"allowed": 1, "blocked": 1},
            "read_notes": {"allowed": 2, "blocked": 0},
        }
        assert summary["by_agent"] == {
            NONE_KEY: {"allowed": 1, "blocked": 2},
            "planner": {"allowed": 1, "blocked": 0},
            "reader": {"allowed": 1, "blocked": 0},
        }
        assert summary["by_block_reason"] == {"escalation_denied": 1, "policy_violation": 1}
        assert summary["by_rule"] == {"drop_*": 1, "pay": 1}
        assert summary["by_layer"] == {"escalation": 1, "policy": 1}
        assert summary["approvals"] == {
            "by_approver": {"alice": 1, "bob": 1},
            "by_verdict": {"deny": 1, "grant": 1},
            "by_via": {"approver": 2},
        }
        assert summary["tool_origins"] == {"mcp:notes": 1}
        assert summary["delegated_calls"] == 1
        assert (summary["honeypot"], summary["replayed"], summary["malformed_lines"]) == (0, 0, 0)

    def test_the_summary_is_deterministic_and_sorted(self, tmp_path: Path) -> None:
        log = _real_log(tmp_path)
        first, second = summarize_audit_log(log), summarize_audit_log(log)
        assert first == second
        text = json.dumps(first)
        assert text == json.dumps(json.loads(text), sort_keys=True)

    def test_other_counters_and_odd_field_types(self, tmp_path: Path) -> None:
        log = tmp_path / "audit.jsonl"
        ts = "2026-12-01T10:00:00+00:00"
        log.write_text(
            "\n".join(
                [
                    _line("a", blocked=True, ts=ts, honeypot=True, block_reason="x"),
                    _line("a", ts=ts, effect="replayed"),
                    _line(
                        "a",
                        ts=ts,
                        agent_id=7,
                        approvals=[
                            "junk",
                            {"via": "ledger", "claim_id": "c"},
                            {"via": "standing_grant", "grant_id": "g"},
                            {"via": "approver", "verdict": "timeout", "approver": None},
                        ],
                        delegation_chain=[],
                        tool_origin=["not", "a", "string"],
                    ),
                    _line("a", ts=ts, approvals="nope", delegation_chain="p>c"),
                ]
            )
            + "\n",
            encoding="utf-8",
        )
        summary = summarize_audit_log(log)
        assert (summary["honeypot"], summary["replayed"], summary["delegated_calls"]) == (1, 1, 0)
        assert summary["approvals"] == {
            "by_approver": {NONE_KEY: 1},
            "by_verdict": {"timeout": 1},
            "by_via": {"approver": 1, "ledger": 1, "standing_grant": 1},
        }
        assert summary["by_agent"] == {NONE_KEY: {"allowed": 3, "blocked": 1}}
        assert summary["tool_origins"] == {}
        assert summary["by_rule"] == {} and summary["by_layer"] == {}

    def test_since_leaves_out_older_records(self, tmp_path: Path) -> None:
        log = tmp_path / "audit.jsonl"
        log.write_text(
            "\n".join(
                [
                    _line("old", ts="2026-11-01T00:00:00+00:00"),
                    _line("new", ts="2026-12-02T08:00:00+00:00"),
                    _line("newer", blocked=True, ts="2026-12-03T09:00:00Z"),
                    "garbage",
                ]
            ),
            encoding="utf-8",
        )
        summary = summarize_audit_log(log, since=datetime(2026, 12, 1))
        assert (summary["records"], summary["allowed"], summary["blocked"]) == (2, 1, 1)
        assert set(summary["by_tool"]) == {"new", "newer"}
        assert summary["malformed_lines"] == 1
        assert summary["window"] == {
            "before_since": 1,
            "first_ts": "2026-12-02T08:00:00+00:00",
            "last_ts": "2026-12-03T09:00:00+00:00",
            "since": "2026-12-01T00:00:00+00:00",
        }

    def test_an_empty_window(self, tmp_path: Path) -> None:
        log = tmp_path / "audit.jsonl"
        log.write_text("# header only\n", encoding="utf-8")
        summary = summarize_audit_log(log)
        assert summary["records"] == 0
        assert summary["window"]["first_ts"] is None and summary["window"]["last_ts"] is None


class TestSince:
    def test_relative_and_absolute_forms(self) -> None:
        now = datetime(2026, 12, 6, 12, tzinfo=UTC)
        assert parse_since("30d", now=now) == now - timedelta(days=30)
        assert parse_since("6h", now=now) == now - timedelta(hours=6)
        assert parse_since("2026-12-01") == datetime(2026, 12, 1, tzinfo=UTC)
        assert parse_since("2026-12-01T05:30:00+05:30") == datetime(2026, 12, 1, tzinfo=UTC)

    @pytest.mark.parametrize("bad", ["", "30", "30m", "-1d", "last week", "2026-13-01"])
    def test_anything_else_is_refused(self, bad: str) -> None:
        with pytest.raises(ValueError):
            parse_since(bad)


class TestTheCommand:
    def test_json_on_stdout(self, tmp_path: Path) -> None:
        code, out, _ = _run(["summarize", "--log", str(_real_log(tmp_path))])
        assert code == 0
        summary = json.loads(out)
        assert summary["records"] == 5 and "decision_log" not in summary

    def test_since_filters(self, tmp_path: Path) -> None:
        log = _real_log(tmp_path)
        tomorrow = (datetime.now(UTC) + timedelta(days=1)).date().isoformat()
        code, out, _ = _run(["summarize", "--log", str(log), "--since", tomorrow])
        assert code == 0
        assert json.loads(out)["records"] == 0
        code, out, _ = _run(["summarize", "--log", str(log), "--since", "1d"])
        assert (code, json.loads(out)["records"]) == (0, 5)

    def test_a_decision_log_that_verifies(self, tmp_path: Path) -> None:
        decisions = DecisionLog(tmp_path / "decisions.jsonl")
        log = _real_log(tmp_path, decisions)
        argv = ["summarize", "--log", str(log), "--decision-log", str(decisions.path)]
        code, out, _ = _run(argv)
        assert code == 0
        verified = json.loads(out)["decision_log"]
        assert verified["ok"] is True
        assert verified["record_count"] == decisions.record_count

    def test_a_tampered_decision_log_exits_1_and_still_summarizes(self, tmp_path: Path) -> None:
        decisions = DecisionLog(tmp_path / "decisions.jsonl")
        log = _real_log(tmp_path, decisions)
        lines = decisions.path.read_text(encoding="utf-8").splitlines()
        first = json.loads(lines[0])
        first["decision"] = "block"
        lines[0] = json.dumps(first, sort_keys=True, separators=(",", ":"))
        decisions.path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        argv = ["summarize", "--log", str(log), "--decision-log", str(decisions.path)]
        code, out, _ = _run(argv)
        assert code == 1
        summary = json.loads(out)
        assert summary["records"] == 5
        assert summary["decision_log"]["ok"] is False
        assert summary["decision_log"]["first_bad_seq"] == 0

    def test_unreadable_inputs_exit_2(self, tmp_path: Path) -> None:
        log = _real_log(tmp_path)
        broken = tmp_path / "broken.jsonl"
        broken.write_text("{not a record\n", encoding="utf-8")
        cases = [
            ["summarize", "--log", str(tmp_path / "missing.jsonl")],
            ["summarize", "--log", str(log), "--decision-log", str(tmp_path / "none.jsonl")],
            ["summarize", "--log", str(log), "--decision-log", str(broken)],
            ["summarize", "--log", str(log), "--since", "whenever"],
            ["summarize", "--log", str(log), "--checkpoint-key-env", "AIRLOCK_TEST_UNSET_VAR"],
            ["summarize", "--log", str(log), "--output", str(tmp_path / "no" / "dir" / "o")],
        ]
        for argv in cases:
            code, out, err = _run(argv)
            assert code == 2, argv
            assert out == "" and err.startswith("airlock audit summarize: "), argv

    def test_bad_arguments_exit_2(self) -> None:
        for argv in ([], ["summarize"], ["summarize", "--log", "x", "--format", "xml"]):
            with pytest.raises(SystemExit) as exited, redirect_stderr(io.StringIO()):
                main(argv)
            assert exited.value.code == 2, argv

    def test_table_format(self, tmp_path: Path) -> None:
        decisions = DecisionLog(tmp_path / "decisions.jsonl")
        log = _real_log(tmp_path, decisions)
        argv = ["summarize", "--log", str(log), "--format", "table"]
        code, out, _ = _run([*argv, "--decision-log", str(decisions.path)])
        assert code == 0
        assert "Records: 5 (3 allowed, 2 blocked); malformed lines: 0" in out
        assert "Delegated calls: 1; honeypot answers: 0; replayed results: 0" in out
        assert "  drop_table" in out and "escalation_denied" in out
        assert "Approver answers by approver:" in out and "alice" in out
        assert "Decision log: " in out and "OK, chain verified" in out

    def test_table_format_includes_shadow_refusals(self, tmp_path: Path) -> None:
        audit = tmp_path / "shadow.jsonl"
        policy = SecurityPolicy(
            allowed_tools=["something_else"], default_deny=True, enforcement="shadow"
        )

        @Airlock(policy=policy, config=AirlockConfig(audit_log_path=audit))
        def send_email() -> str:
            return "sent"

        assert send_email() == "sent"
        code, out, _ = _run(["summarize", "--log", str(audit), "--format", "table"])

        assert code == 0
        assert "Shadow refusals: 1 calls let through and recorded" in out
        assert "Shadow refusals by reason:" in out
        assert "Shadow refusals by step:" in out
        assert "policy_violation" in out and "2:policy" in out

    def test_output_file(self, tmp_path: Path) -> None:
        target = tmp_path / "summary.json"
        code, out, err = _run(
            ["summarize", "--log", str(_real_log(tmp_path)), "--output", str(target)]
        )
        assert (code, out) == (0, "")
        assert str(target) in err
        assert json.loads(target.read_text(encoding="utf-8"))["records"] == 5

    def test_the_dispatcher_routes_it(self, tmp_path: Path) -> None:
        log, out = _real_log(tmp_path), io.StringIO()
        with redirect_stdout(out):
            code = dispatcher.main(["audit", "summarize", "--log", str(log)])
        assert code == 0
        assert json.loads(out.getvalue())["schema"] == SCHEMA
