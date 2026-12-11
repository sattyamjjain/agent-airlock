"""Quarantine history and audit records (0.18.3).

``airlock quarantine add`` and ``release`` write an audit record each and the store keeps
every add and release, so a release no longer erases who suspended what and why. A call the
quarantine refuses carries the entry's reason and who set it in its audit record
(``guard_note``), while the model still reads only that it is quarantined.
"""

from __future__ import annotations

import json
import os
import sqlite3
from pathlib import Path
from typing import Any

import pytest

from agent_airlock import Airlock, AirlockConfig, SecurityPolicy
from agent_airlock.alerts import AlertRouter, AlertRule
from agent_airlock.cli import quarantine as cli
from agent_airlock.context import AirlockContext
from agent_airlock.guards import GuardBinding, GuardCall, GuardResult
from agent_airlock.quarantine import QuarantineGuard, QuarantineStore
from agent_airlock.siem import to_ocsf

REASON = "incident 42: refunds above the daily limit"


@pytest.fixture(params=["memory", "file"])
def store(request: pytest.FixtureRequest, tmp_path: Path) -> QuarantineStore:
    return QuarantineStore(None if request.param == "memory" else tmp_path / "q.sqlite")


def _records(path: Path) -> list[dict[str, Any]]:
    if not path.exists():
        return []
    return [json.loads(line) for line in path.read_text().splitlines() if line.startswith("{")]


class TestTheHistory:
    def test_a_release_keeps_the_add(self, store: QuarantineStore) -> None:
        store.quarantine("agent", "bot", reason=REASON, by="asha")
        assert store.release("agent", "bot", by="ravi", reason="refunds reconciled")
        assert store.entries() == []
        add, release = store.history()
        assert (add.action, add.kind, add.value, add.reason, add.by) == (
            "add",
            "agent",
            "bot",
            REASON,
            "asha",
        )
        assert (release.action, release.reason, release.by) == (
            "release",
            "refunds reconciled",
            "ravi",
        )
        assert release.at >= add.at > 0

    def test_releasing_nothing_records_nothing(self, store: QuarantineStore) -> None:
        assert not store.release("agent", "bot", by="ravi")
        assert store.history() == [] and store.last_event is None

    def test_history_of_one_subject(self, store: QuarantineStore) -> None:
        store.quarantine("agent", "bot", reason="a")
        store.quarantine("tool", "refund", reason="b")
        store.quarantine("agent", "bot", reason="c")  # replaces the entry, adds an event
        assert [e.reason for e in store.history(kind="agent", value="bot")] == ["a", "c"]
        assert [e.value for e in store.history(kind="tool")] == ["refund"]
        assert len(store.entries()) == 2

    def test_a_ttl_that_runs_out_has_no_release(self) -> None:
        now = [100.0]
        store = QuarantineStore(clock=lambda: now[0])
        store.quarantine("agent", "bot", reason="cool off", ttl_seconds=60)
        now[0] = 161
        assert store.entries() == []
        assert [e.action for e in store.history()] == ["add"]
        assert store.history()[0].until == 160

    @pytest.mark.parametrize("backend", ["memory", "file"])
    def test_releasing_an_expired_entry_is_releasing_nothing(
        self, tmp_path: Path, backend: str
    ) -> None:
        now = [100.0]
        path = None if backend == "memory" else tmp_path / "q.sqlite"
        store = QuarantineStore(path, clock=lambda: now[0])
        store.quarantine("agent", "bot", reason="cool off", ttl_seconds=60, by="asha")
        now[0] = 161  # it stopped refusing at 160; nobody lifted it
        assert not store.release("agent", "bot", by="ravi")
        assert [e.action for e in store.history()] == ["add"]
        now[0] = 100  # and the expired row is gone, not waiting to count again
        assert store.entries() == []

    def test_the_entry_names_who_set_it(self, store: QuarantineStore) -> None:
        store.quarantine("session", "run-7", reason=REASON, by="asha")
        (entry,) = store.entries()
        assert entry.by == "asha"

    @pytest.mark.parametrize("by", [42, b"asha"])
    def test_a_by_that_is_not_text_is_refused(self, store: QuarantineStore, by: object) -> None:
        with pytest.raises(ValueError):
            store.quarantine("agent", "bot", reason="x", by=by)  # type: ignore[arg-type]
        assert store.history() == []

    def test_the_history_is_shared_through_the_file(self, tmp_path: Path) -> None:
        QuarantineStore(tmp_path / "q.sqlite").quarantine("agent", "bot", reason="x", by="a")
        QuarantineStore(tmp_path / "q.sqlite").release("agent", "bot", by="b")
        assert [(e.action, e.by) for e in QuarantineStore(tmp_path / "q.sqlite").history()] == [
            ("add", "a"),
            ("release", "b"),
        ]


def _older_store(path: Path) -> Path:
    """A store as 0.17.0 to 0.18.2 wrote it: no ``set_by``, no history table."""
    with sqlite3.connect(path) as db:
        db.execute(
            "CREATE TABLE quarantine (kind TEXT, value TEXT, reason TEXT, "
            "created_at REAL, until REAL, PRIMARY KEY (kind, value))"
        )
        db.execute("INSERT INTO quarantine VALUES ('agent', 'bot', 'old', 1.0, NULL)")
    return path


_ROOT = hasattr(os, "geteuid") and os.geteuid() == 0


class TestAnOlderStore:
    def test_a_0_17_store_opens_and_keeps_its_entries(self, tmp_path: Path) -> None:
        store = QuarantineStore(_older_store(tmp_path / "q.sqlite"))
        (entry,) = store.entries()
        assert (entry.value, entry.reason, entry.by) == ("bot", "old", None)
        assert store.history() == []  # nothing was recorded before 0.18.3
        assert store.release("agent", "bot", by="ravi")
        assert [e.action for e in store.history()] == ["release"]

    @pytest.mark.skipif(_ROOT, reason="root writes a file its mode marks read-only")
    def test_a_reader_that_cannot_write_still_refuses(self, tmp_path: Path) -> None:
        path = _older_store(tmp_path / "q.sqlite")
        path.chmod(0o444)  # the agents' processes read what an operator writes
        reader = QuarantineStore(path)
        call = GuardCall(tool="refund", arguments={}, agent_id="bot", session_id=None)
        result = QuarantineGuard(reader).check_call(call)
        assert not result.allowed and dict(result.note)["reason"] == "old"
        assert "by" not in dict(result.note) and reader.history() == []
        with pytest.raises(sqlite3.OperationalError):
            reader.quarantine("agent", "b2", reason="x")

        path.chmod(0o644)  # the operator's 0.18.3 command upgrades the store
        QuarantineStore(path).quarantine("agent", "bot", reason="new", by="asha")
        assert dict(QuarantineGuard(reader).check_call(call).note)["by"] == "asha"

    @pytest.mark.skipif(_ROOT, reason="root writes a file its mode marks read-only")
    def test_a_file_with_no_store_in_it_still_fails(self, tmp_path: Path) -> None:
        path = tmp_path / "q.sqlite"
        sqlite3.connect(path).close()
        path.chmod(0o444)
        with pytest.raises(sqlite3.OperationalError):
            QuarantineStore(path)


class TestTheGuardNote:
    def test_a_mapping_becomes_pairs(self) -> None:
        result = GuardResult.deny("r", "m", note={"kind": "agent", "by": "asha"})
        assert result.note == (("kind", "agent"), ("by", "asha"))
        assert GuardResult.allow().note == ()

    @pytest.mark.parametrize("note", [{"k": 1}, [("k",)], "kv", [("k", None)]])
    def test_a_note_that_is_not_text_is_refused(self, note: object) -> None:
        with pytest.raises(TypeError):
            GuardResult.deny("r", "m", note=note)  # type: ignore[arg-type]

    def test_the_quarantine_refusal_carries_the_entry(self) -> None:
        store = QuarantineStore(clock=lambda: 0.0)
        store.quarantine("agent", "bot", reason=REASON, by="asha", ttl_seconds=60)
        result = QuarantineGuard(store).check_call(
            GuardCall(tool="refund", arguments={}, agent_id="bot", session_id=None)
        )
        assert dict(result.note) == {
            "kind": "agent",
            "value": "bot",
            "reason": REASON,
            "by": "asha",
            "since": "1970-01-01T00:00:00+00:00",
            "until": "1970-01-01T00:01:00+00:00",
        }
        assert REASON not in result.message  # the model is not told why


def _guarded(
    tmp_path: Path, guard: Any, *, enforcement: str = "enforce"
) -> tuple[Any, Path, list[tuple[str, str]]]:
    audit = tmp_path / "audit.json"
    blocked: list[tuple[str, str]] = []
    policy = SecurityPolicy(
        allowed_tools=["*"],
        guards=(GuardBinding(guard, id="quarantine"),),
        enforcement=enforcement,  # type: ignore[arg-type]
    )
    config = AirlockConfig(
        audit_log_path=str(audit),
        startup_hook_check="off",
        on_blocked=lambda name, why, info: blocked.append((name, why)),
    )

    @Airlock(policy=policy, config=config)
    def refund(amount: int) -> str:
        return f"refunded {amount}"

    return refund, audit, blocked


class _NoteFree:
    def check_call(self, call: GuardCall) -> GuardResult:
        return GuardResult.deny("nope", "Refused.", detail="d")


class TestTheRefusalRecord:
    @pytest.mark.parametrize("enforcement", ["enforce", "shadow"])
    def test_one_record_says_why_and_by_whom(self, tmp_path: Path, enforcement: str) -> None:
        store = QuarantineStore(clock=lambda: 0.0)
        refund, audit, _ = _guarded(tmp_path, QuarantineGuard(store), enforcement=enforcement)
        with AirlockContext(agent_id="bot", session_id="run-7") as run:
            assert refund(amount=5) == "refunded 5"
            store.quarantine("agent", "bot", reason=REASON, by="asha")
            refused = refund(amount=5)
        assert run._guard_note is None, "the note belongs to the refused call, not the run"
        assert isinstance(refused, dict) and refused["success"] is False
        assert REASON not in json.dumps(refused) and "asha" not in json.dumps(refused)
        allowed, record = _records(audit)
        assert "guard_note" not in allowed
        assert record["blocked"] is True and record["rule_id"] == "quarantine:quarantined"
        assert record["agent_id"] == "bot"
        note = record["guard_note"]
        assert (note["kind"], note["value"], note["reason"], note["by"]) == (
            "agent",
            "bot",
            REASON,
            "asha",
        )
        assert note["since"] == "1970-01-01T00:00:00+00:00"

    def test_the_next_call_in_the_run_starts_without_it(self, tmp_path: Path) -> None:
        store = QuarantineStore()
        refund, audit, _ = _guarded(tmp_path, QuarantineGuard(store))
        with AirlockContext(agent_id="bot", session_id="run-7"):  # one run, shared state
            store.quarantine("agent", "bot", reason=REASON)
            refund(amount=1)
            store.release("agent", "bot")
            assert refund(amount=1) == "refunded 1"
        refused, allowed = _records(audit)
        assert "guard_note" in refused and "guard_note" not in allowed

    def test_a_guard_with_no_note_writes_none(self, tmp_path: Path) -> None:
        refund, audit, blocked = _guarded(tmp_path, _NoteFree())
        with AirlockContext(agent_id="bot"):
            refund(amount=1)
        (record,) = _records(audit)
        assert record["blocked"] is True and "guard_note" not in record
        assert blocked == [("refund", "d")]

    def test_a_shadowed_refusal_writes_no_note(self, tmp_path: Path) -> None:
        class Noted:
            def check_call(self, call: GuardCall) -> GuardResult:
                return GuardResult.deny("r", "Refused.", note={"why": "operator only"})

        refund, audit, _ = _guarded(tmp_path, Noted(), enforcement="shadow")
        with AirlockContext(agent_id="bot"):
            assert refund(amount=1) == "refunded 1"  # shadow mode let it run
        (record,) = _records(audit)
        assert record["blocked"] is False and record["shadow_refusals"]
        assert "guard_note" not in record

    def test_a_long_reason_is_cut(self, tmp_path: Path) -> None:
        store = QuarantineStore()
        refund, audit, _ = _guarded(tmp_path, QuarantineGuard(store))
        with AirlockContext(agent_id="bot"):
            store.quarantine("agent", "bot", reason="x" * 1000)
            refund(amount=1)
        (record,) = _records(audit)
        assert record["guard_note"]["reason"] == "x" * 200

    def test_the_siem_export_carries_it(self, tmp_path: Path) -> None:
        store = QuarantineStore()
        refund, audit, _ = _guarded(tmp_path, QuarantineGuard(store))
        with AirlockContext(agent_id="bot"):
            store.quarantine("agent", "bot", reason=REASON, by="asha")
            refund(amount=1)
        (record,) = _records(audit)
        event = to_ocsf(record, host="h")
        assert event["unmapped"]["airlock"]["guard_note"]["by"] == "asha"


class TestTheCli:
    @pytest.fixture(autouse=True)
    def _no_env_log(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.delenv("AIRLOCK_AUDIT_LOG_PATH", raising=False)

    def test_add_and_release_each_write_a_record(self, tmp_path: Path) -> None:
        store, audit = str(tmp_path / "q.sqlite"), tmp_path / "ops.json"
        base = ["--store", store, "--agent", "bot", "--audit-log", str(audit)]
        assert cli.main(["add", *base, "--reason", REASON, "--by", "asha"]) == 0
        assert cli.main(["release", *base, "--reason", "reconciled", "--by", "ravi"]) == 0
        added, released = _records(audit)
        for record in (added, released):
            assert record["tool_name"] == "airlock quarantine" and record["blocked"] is False
            assert record["agent_id"] == "bot" and record["timestamp"]
        assert {k: added["guard_note"][k] for k in ("action", "kind", "value", "reason", "by")} == {
            "action": "add",
            "kind": "agent",
            "value": "bot",
            "reason": REASON,
            "by": "asha",
        }
        assert (
            released["guard_note"]["action"],
            released["guard_note"]["reason"],
            released["guard_note"]["by"],
        ) == ("release", "reconciled", "ravi")
        assert audit.read_text().startswith("# Agent-Airlock Audit Log")

    def test_a_session_names_the_session(self, tmp_path: Path) -> None:
        audit = tmp_path / "ops.json"
        args = ["--store", str(tmp_path / "q"), "--session", "run-7", "--audit-log", str(audit)]
        assert cli.main(["add", *args, "--reason", "x"]) == 0
        (record,) = _records(audit)
        assert record["session_id"] == "run-7" and "agent_id" not in record

    def test_the_environment_names_the_log(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        audit = tmp_path / "env.json"
        monkeypatch.setenv("AIRLOCK_AUDIT_LOG_PATH", str(audit))
        assert (
            cli.main(["add", "--store", str(tmp_path / "q"), "--tool", "refund", "--reason", "x"])
            == 0
        )
        assert [r["guard_note"]["value"] for r in _records(audit)] == ["refund"]

    def test_by_defaults_to_the_login_name(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr("getpass.getuser", lambda: "ops-oncall")
        store = tmp_path / "q"
        assert cli.main(["add", "--store", str(store), "--agent", "bot", "--reason", "x"]) == 0
        assert QuarantineStore(store).history()[0].by == "ops-oncall"

    def test_no_login_name_is_no_name(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        def missing() -> str:
            raise OSError("no login")

        monkeypatch.setattr("getpass.getuser", missing)
        store = tmp_path / "q"
        assert cli.main(["add", "--store", str(store), "--agent", "bot", "--reason", "x"]) == 0
        assert QuarantineStore(store).history()[0].by is None

    def test_no_audit_log_is_said(self, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
        store = tmp_path / "q"
        assert cli.main(["add", "--store", str(store), "--agent", "bot", "--reason", "x"]) == 0
        assert "store's history only" in capsys.readouterr().err
        assert len(QuarantineStore(store).history()) == 1

    def test_a_log_it_cannot_write_changes_nothing(self, tmp_path: Path) -> None:
        store, unwritable = tmp_path / "q", tmp_path / "a-directory"
        unwritable.mkdir()
        args = ["--store", str(store), "--agent", "bot", "--audit-log", str(unwritable)]
        assert cli.main(["add", *args, "--reason", "x"]) == 2
        assert QuarantineStore(store).entries() == []
        QuarantineStore(store).quarantine("agent", "bot", reason="x")
        assert cli.main(["release", *args]) == 2
        assert len(QuarantineStore(store).entries()) == 1

    def test_a_record_that_fails_after_the_change_is_said(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        def disk_full(path: str, event: Any) -> None:
            raise OSError(28, "No space left on device")

        monkeypatch.setattr(cli, "_audit", disk_full)
        store = tmp_path / "q"
        args = ["--store", str(store), "--agent", "bot", "--audit-log", str(tmp_path / "a")]
        assert cli.main(["add", *args, "--reason", "x"]) == 2
        err = capsys.readouterr().err
        assert "quarantined agent bot, but its audit record was not written" in err
        assert "No space left on device" in err
        assert [e.action for e in QuarantineStore(store).history()] == ["add"]

    def test_the_record_write_raises(self, tmp_path: Path) -> None:
        store = QuarantineStore()
        store.quarantine("agent", "bot", reason="x")
        assert store.last_event is not None
        with pytest.raises(OSError):
            cli._audit(str(tmp_path), store.last_event)  # a directory

    def test_releasing_nothing_writes_nothing(self, tmp_path: Path) -> None:
        audit = tmp_path / "ops.json"
        args = ["--store", str(tmp_path / "q"), "--agent", "bot", "--audit-log", str(audit)]
        assert cli.main(["release", *args]) == 1
        assert _records(audit) == []

    def test_history(self, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
        store = str(tmp_path / "q")
        cli.main(["add", "--store", store, "--agent", "bot", "--reason", REASON, "--by", "asha"])
        cli.main(["add", "--store", store, "--tool", "refund", "--reason", "x", "--by", "asha"])
        cli.main(["release", "--store", store, "--agent", "bot", "--by", "ravi"])
        capsys.readouterr()
        assert cli.main(["history", "--store", store, "--agent", "bot", "--json"]) == 0
        events = json.loads(capsys.readouterr().out)
        assert [(e["action"], e["by"]) for e in events] == [("add", "asha"), ("release", "ravi")]
        assert cli.main(["history", "--store", store]) == 0
        lines = capsys.readouterr().out.splitlines()
        assert len(lines) == 3 and "by asha" in lines[0] and REASON in lines[0]


class TestTheAlertRouter:
    def test_it_names_the_rule(self) -> None:
        store = QuarantineStore()
        router = AlertRouter(
            [AlertRule("contain", quarantine=True, per="agent")],
            sink=lambda a: None,
            quarantine=store,
        )
        router("refund", "x", {"agent_id": "bot"})
        assert store.history()[0].by == "alert rule contain"

    def test_a_store_of_its_own_still_works(self) -> None:
        calls: list[tuple[str, str, dict[str, Any]]] = []

        class OwnStore:
            def quarantine(self, kind: str, value: str, **kwargs: Any) -> None:
                assert "by" not in kwargs
                calls.append((kind, value, kwargs))

        router = AlertRouter(
            [AlertRule("contain", quarantine=True, per="agent")],
            sink=lambda a: None,
            quarantine=OwnStore(),
        )
        router("refund", "x", {"agent_id": "bot"})
        assert [(k, v) for k, v, _ in calls] == [("agent", "bot")]
