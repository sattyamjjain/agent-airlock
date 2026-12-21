"""A door writes the hash-chained decision log its config names, and its logs are 0600.

``DecisionEngine`` builds each tool's ``@Airlock`` proxy under the engine's own
``AirlockConfig``, so ``AirlockConfig(decision_log=DecisionLog(path))`` reaches the gates a
door runs: every call the proxies decide writes its ``decision`` entry, a refused call
included, in one chain, under the caller the door names. The audit log a door keeps in its
state directory, and a decision log it creates, are owner-only (0600).
"""

from __future__ import annotations

import os
import stat
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

from agent_airlock import AirlockConfig, SecurityPolicy
from agent_airlock.approvals import args_digest
from agent_airlock.conformance.decision_log import DecisionLog, DecisionRecord
from agent_airlock.doors.engine import DecisionEngine
from agent_airlock.policy_file import PolicyFile

SCHEMA = {"type": "object", "properties": {"path": {"type": "string"}}, "required": ["path"]}


def _request(tool: str, path: str = "notes.txt") -> dict[str, Any]:
    return {
        "schema": "airlock.check/v1",
        "tool": {"name": tool, "input_schema": SCHEMA},
        "arguments": {"path": path},
    }


def _decisions(log: DecisionLog) -> list[DecisionRecord]:
    return [r for r in log.records() if (r.details or {}).get("entry") == "decision"]


def _engine(policy: Any, tmp_path: Path, log: DecisionLog, **kwargs: Any) -> DecisionEngine:
    config = AirlockConfig(decision_log=log, audit_log_path=str(tmp_path / "audit.jsonl"))
    return DecisionEngine(policy, config=config, state_dir=tmp_path / "state", **kwargs)


class TestADoorWritesTheDecisionLog:
    def test_each_decided_call_writes_its_decision_entry(self, tmp_path: Path) -> None:
        log = DecisionLog(tmp_path / "decisions.jsonl")
        engine = _engine(SecurityPolicy(allowed_tools=["read_*"]), tmp_path, log, agent_id="bot")
        allowed = engine.check(_request("read_file"))
        refused = engine.check(_request("delete_file"))
        assert (allowed.decision, refused.decision) == ("allow", "deny")
        first, second = _decisions(log)
        assert (first.tool_name, first.decision, first.agent_id) == ("read_file", "allow", "bot")
        assert first.details is not None
        assert first.details["args_digest"] == args_digest({"path": "notes.txt"})
        assert (second.tool_name, second.decision, second.agent_id) == (
            "delete_file",
            "block",
            "bot",
        )
        assert second.details is not None and second.details["verdict"] == "block"
        assert second.details["rule_id"] != "no_refusal"
        assert log.verify().ok

    def test_the_principal_the_door_names_is_the_entry_agent(self, tmp_path: Path) -> None:
        log = DecisionLog(tmp_path / "decisions.jsonl")
        engine = _engine(SecurityPolicy(allowed_tools=["*"]), tmp_path, log, agent_id="bot")
        engine.check(_request("read_file"), principal="ci-runner")
        (entry,) = _decisions(log)
        assert entry.agent_id == "ci-runner"

    def test_a_policy_file_door_given_the_config_writes_it(self, tmp_path: Path) -> None:
        policy = tmp_path / "policy.toml"
        policy.write_text('schema_version = 1\nallowed_tools = ["read_*"]\n', encoding="utf-8")
        policy.chmod(0o600)  # a group-writable policy file is refused (umask 002 makes one)
        log = DecisionLog(tmp_path / "decisions.jsonl")
        engine = _engine(PolicyFile(policy), tmp_path, log)
        engine.check(_request("read_file"))
        engine.check(_request("delete_file"))
        assert [(r.tool_name, r.decision) for r in _decisions(log)] == [
            ("read_file", "allow"),
            ("delete_file", "block"),
        ]

    def test_the_sibling_that_cannot_ask_writes_to_the_same_chain(self, tmp_path: Path) -> None:
        log = DecisionLog(tmp_path / "decisions.jsonl")
        policy = SecurityPolicy(allowed_tools=["*"], escalate_tools={"pay": "moves money"})
        engine = _engine(policy, tmp_path, log)
        engine.check(_request("read_file"))
        refused = engine.without_deferral().check(_request("pay"))
        assert refused.decision == "deny"
        assert [(r.tool_name, r.decision) for r in _decisions(log)] == [
            ("read_file", "allow"),
            ("pay", "block"),
        ]
        assert log.verify().ok


@pytest.mark.skipif(os.name == "nt", reason="POSIX permission bits")
class TestTheDoorsOwnLogs:
    @pytest.fixture(autouse=True)
    def _usual_umask(self) -> Iterator[None]:
        original = os.umask(0o022)
        try:
            yield
        finally:
            os.umask(original)

    def test_the_audit_log_in_the_state_directory_is_owner_only(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.delenv("AIRLOCK_AUDIT_LOG_PATH", raising=False)
        engine = DecisionEngine(SecurityPolicy(allowed_tools=["*"]), state_dir=tmp_path / "state")
        engine.check(_request("read_file"))
        audit = tmp_path / "state" / "audit.jsonl"
        assert stat.S_IMODE(audit.stat().st_mode) == 0o600

    def test_a_decision_log_the_door_creates_is_owner_only(self, tmp_path: Path) -> None:
        log = DecisionLog(tmp_path / "decisions.jsonl")
        _engine(SecurityPolicy(allowed_tools=["*"]), tmp_path, log).check(_request("read_file"))
        assert stat.S_IMODE(log.path.stat().st_mode) == 0o600
