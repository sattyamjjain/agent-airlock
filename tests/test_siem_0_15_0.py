"""Audit records as OCSF and Sentinel ASIM events (0.15.0).

The mapper follows OCSF 1.10.0 API Activity with the Security Control and Trace profiles
and ASIM AgentEvent 1.0.0; the docs pages list exactly the fields it emits, and
``airlock audit export`` turns a real audit log into one event per line.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

import pytest

from agent_airlock import Airlock, AirlockConfig, AirlockContext, SecurityPolicy
from agent_airlock.cli.audit import main as audit_main
from agent_airlock.siem import ASIM_FIELDS, OCSF_FIELDS, OCSF_VERSION, to_asim, to_ocsf

DOCS = Path(__file__).resolve().parent.parent / "docs" / "observability"

ALLOWED = {
    "timestamp": "2026-12-06T10:00:00.500000+00:00",
    "tool_name": "lookup",
    "blocked": False,
    "agent_id": "agent-7",
    "session_id": "sess-1",
    "duration_ms": 500.0,
    "trace_id": "0af7651916cd43dd8448eb211c80319c",
    "span_id": "b7ad6b7169203331",
}
BLOCKED = {
    "timestamp": "2026-12-06T10:00:01+00:00",
    "tool_name": "Bash",
    "blocked": True,
    "block_reason": "policy_violation",
    "rule_id": "tool_not_allowed",
    "policy_layer": "policy",
    "error": "AIRLOCK_BLOCK: Tool 'Bash' is denied by policy",
}


class TestOcsf:
    def test_an_allowed_call(self) -> None:
        event = to_ocsf(ALLOWED, host="build-01")
        assert (event["class_uid"], event["category_uid"], event["type_uid"]) == (6003, 6, 600399)
        assert (event["activity_id"], event["activity_name"]) == (99, "Tool Execution")
        assert (event["status_id"], event["action_id"], event["disposition_id"]) == (1, 1, 1)
        assert event["severity_id"] == 1 and event["is_alert"] is False
        assert event["actor"]["user"] == {
            "uid": "agent-7",
            "name": "agent-7",
            "type_id": 99,
            "type": "AI Agent",
        }
        assert event["actor"]["session"] == {"uid": "sess-1"}
        assert event["api"] == {"operation": "lookup"}
        assert event["src_endpoint"] == {"hostname": "build-01"}
        assert event["metadata"]["version"] == OCSF_VERSION == "1.10.0"
        assert event["metadata"]["profiles"] == ["security_control", "trace"]
        span = event["trace"]["span"]
        assert event["trace"]["uid"] == ALLOWED["trace_id"]
        assert span["end_time"] - span["start_time"] == 500
        assert event["time"] == span["end_time"]

    def test_a_refused_call(self) -> None:
        event = to_ocsf(BLOCKED, host="h")
        assert (event["status_id"], event["status"]) == (2, "Failure")
        assert (event["action"], event["disposition"]) == ("Denied", "Blocked")
        assert event["status_detail"] == "policy_violation" and event["severity_id"] == 3
        assert event["unmapped"]["airlock"]["rule_id"] == "tool_not_allowed"
        assert event["actor"]["user"]["uid"] == "unknown"
        assert "trace" not in event and event["metadata"]["profiles"] == ["security_control"]

    def test_the_event_id_is_stable(self) -> None:
        assert (
            to_ocsf(BLOCKED, host="a")["metadata"]["uid"]
            == to_ocsf(BLOCKED, host="b")["metadata"]["uid"]
        )

    @pytest.mark.parametrize("record", [ALLOWED, BLOCKED])
    def test_only_listed_fields_are_emitted(self, record: dict[str, Any]) -> None:
        assert set(to_ocsf(record, host="h")) <= set(OCSF_FIELDS)

    def test_no_preview_leaves(self) -> None:
        record = {**ALLOWED, "args_preview": {"password": "hunter2"}, "result_preview": "secret"}
        text = json.dumps(to_ocsf(record, host="h"))
        assert "hunter2" not in text and "secret" not in text


class TestAsim:
    def test_an_allowed_call(self) -> None:
        row = to_asim(ALLOWED, host="build-01")
        assert row["EventSchema"] == "AgentEvent" and row["EventSchemaVersion"] == "1.0.0"
        assert (row["EventResult"], row["EventSeverity"]) == ("Success", "Informational")
        assert (row["SrcAgentId"], row["ToolName"], row["EventSessionId"]) == (
            "agent-7",
            "lookup",
            "sess-1",
        )
        assert row["EventStartTime"] < row["EventEndTime"]
        assert row["AdditionalFields"]["decision"] == "allow"
        assert row["AdditionalFields"]["trace_id"] == ALLOWED["trace_id"]

    def test_a_refused_call(self) -> None:
        row = to_asim(BLOCKED, host="h")
        assert (row["EventResult"], row["EventResultDetails"]) == ("Failure", "policy_violation")
        assert row["EventSeverity"] == "Medium" and "SrcAgentId" not in row
        assert row["AdditionalFields"]["rule_id"] == "tool_not_allowed"

    @pytest.mark.parametrize("record", [ALLOWED, BLOCKED])
    def test_only_listed_fields_are_emitted(self, record: dict[str, Any]) -> None:
        assert set(to_asim(record, host="h")) <= set(ASIM_FIELDS)

    def test_the_mandatory_fields_are_always_there(self) -> None:
        mandatory = {
            "EventCount", "EventStartTime", "EventEndTime", "EventProduct", "EventVendor",
            "EventSchema", "EventSchemaVersion", "EventResult",
        }  # fmt: skip
        minimal = {"tool_name": "t", "blocked": False, "timestamp": "2026-12-06T10:00:00+00:00"}
        for record in (ALLOWED, BLOCKED, minimal):
            assert mandatory <= set(to_asim(record, host="h"))


class TestTheDocsListWhatTheMapperEmits:
    def test_ocsf(self) -> None:
        page = (DOCS / "ocsf.md").read_text()
        rows = set(re.findall(r"^\| `([a-z_]+)`", page, re.M))
        listed = {name for row in rows for name in row.split(" / ")}
        assert set(OCSF_FIELDS) <= listed | {"action", "disposition", "status"}

    def test_asim(self) -> None:
        page = (DOCS / "sentinel-asim.md").read_text()
        for name in ASIM_FIELDS:
            assert f"`{name}`" in page, name


class TestOddRecords:
    @pytest.mark.parametrize(
        "record",
        [
            {**ALLOWED, "duration_ms": float("inf")},
            {**ALLOWED, "duration_ms": -5},
            {**ALLOWED, "duration_ms": True},
            {**ALLOWED, "timestamp": "0001-01-01T00:00:00+00:00", "duration_ms": 10_000},
            {**ALLOWED, "duration_ms": float("nan")},
        ],
    )
    def test_they_convert_to_valid_json(self, record: dict[str, Any]) -> None:
        event = to_ocsf(record, host="h")
        assert event["class_uid"] == 6003
        row = to_asim(record, host="h")
        assert row["EventStartTime"] <= row["EventEndTime"]
        json.dumps(event, allow_nan=False)
        json.dumps(row, allow_nan=False)

    def test_a_lowercase_z_is_utc_not_the_export_time(self) -> None:
        row = to_asim({**BLOCKED, "timestamp": "2026-12-01T10:00:00z"}, host="h")
        assert row["EventEndTime"].startswith("2026-12-01T10:00:00")

    @pytest.mark.parametrize("stamp", [None, "", "yesterday"])
    def test_no_readable_timestamp_is_refused_not_dated_now(self, stamp: Any) -> None:
        with pytest.raises(ValueError, match="timestamp"):
            to_ocsf({**BLOCKED, "timestamp": stamp}, host="h")

    def test_the_export_skips_and_counts_what_it_cannot_date(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        log = tmp_path / "audit.json"
        records = [{**BLOCKED, "timestamp": "not a time"}, BLOCKED]
        log.write_text("".join(json.dumps(r) + "\n" for r in records))
        assert (
            audit_main(["export", "--log", str(log), "--format", "ocsf", "--since", "2026-01-01"])
            == 1  # a record was left out
        )
        captured = capsys.readouterr()
        assert len(captured.out.splitlines()) == 1
        assert "skipped 1" in captured.err  # the reader counts it as malformed


class TestTheExportCommand:
    def test_a_real_log(self, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
        log = tmp_path / "audit.json"
        config = AirlockConfig(audit_log_path=log)

        @Airlock(config=config, policy=SecurityPolicy(allowed_tools=["lookup"], default_deny=True))
        def lookup(city: str) -> str:
            return city

        @Airlock(config=config, policy=SecurityPolicy(allowed_tools=["lookup"], default_deny=True))
        def wipe(path: str) -> str:
            return path

        with AirlockContext(agent_id="a", session_id="s"):
            lookup(city="Pune")
            wipe(path="/")
        out = tmp_path / "events.jsonl"
        assert (
            audit_main(["export", "--log", str(log), "--format", "ocsf", "--output", str(out)]) == 0
        )
        events = [json.loads(line) for line in out.read_text().splitlines()]
        assert [e["disposition"] for e in events] == ["Allowed", "Blocked"]
        capsys.readouterr()  # the guarded calls' own log lines
        assert audit_main(["export", "--log", str(log), "--format", "asim"]) == 0
        rows = [json.loads(line) for line in capsys.readouterr().out.splitlines()]
        assert [r["EventResult"] for r in rows] == ["Success", "Failure"]

    def test_since_and_bad_input(self, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
        log = tmp_path / "audit.json"
        log.write_text(json.dumps(BLOCKED) + "\nnot json\n")
        assert (
            audit_main(["export", "--log", str(log), "--format", "ocsf", "--since", "2030-01-01"])
            == 1  # the malformed line was skipped
        )
        captured = capsys.readouterr()
        assert captured.out == "" and "malformed" in captured.err
        assert audit_main(["export", "--log", str(tmp_path / "missing"), "--format", "asim"]) == 2
