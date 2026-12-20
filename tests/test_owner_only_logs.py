"""Audit logs, decision logs, SQLite stores and ``--output`` reports are created owner-only.

They name tools, agents, sessions and refused argument values, and the decision log is the
tamper evidence. A file the process creates gets mode 0600 (less where the umask takes more
away); a file that already exists keeps the mode it has, so an operator's choice is never
loosened or reset. Rotation's new live log is created the same way; a pruned decision log
keeps the mode and group the log had; the audit header never truncates a log another
process created.
"""

from __future__ import annotations

import io
import os
import stat
from collections.abc import Iterator
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from typing import Any

import pytest

from agent_airlock import Airlock, AirlockConfig
from agent_airlock.audit import AuditLogger
from agent_airlock.cli.access_review import main as access_review_main
from agent_airlock.cli.quarantine import main as quarantine_main
from agent_airlock.conformance.decision_log import DecisionLog

pytestmark = pytest.mark.skipif(os.name == "nt", reason="POSIX permission bits")

KEY = b"k" * 32


def _mode(path: Path) -> int:
    return stat.S_IMODE(path.stat().st_mode)


@pytest.fixture(autouse=True)
def _usual_umask() -> Iterator[None]:
    """The common 022 umask, under which a plain ``open()`` makes a file 0644."""
    original = os.umask(0o022)
    try:
        yield
    finally:
        os.umask(original)


def _append(log: DecisionLog, tool: str = "t") -> None:
    log.append(stage="policy", tool_name=tool, decision="allow")


class TestTheAuditLog:
    def test_a_new_log_is_owner_only(self, tmp_path: Path) -> None:
        path = tmp_path / "audit.jsonl"
        AuditLogger(path).log("read_file", blocked=False)
        assert _mode(path) == 0o600

    def test_a_record_that_creates_the_log_makes_it_owner_only(self, tmp_path: Path) -> None:
        path = tmp_path / "audit.jsonl"
        logger = AuditLogger(path)
        path.unlink()  # removed under a running logger: the next record creates it
        logger.log("read_file", blocked=False)
        assert _mode(path) == 0o600

    @pytest.mark.parametrize("umask", [0o000, 0o002, 0o022, 0o077, 0o277])
    def test_the_umask_only_takes_bits_away(self, tmp_path: Path, umask: int) -> None:
        path = tmp_path / "audit.jsonl"
        os.umask(umask)
        AuditLogger(path)
        assert _mode(path) == 0o600 & ~umask

    @pytest.mark.parametrize("mode", [0o644, 0o640, 0o604])
    def test_an_existing_log_keeps_its_mode(self, tmp_path: Path, mode: int) -> None:
        path = tmp_path / "audit.jsonl"
        path.write_text("# an operator's log\n", encoding="utf-8")
        path.chmod(mode)
        AuditLogger(path).log("read_file", blocked=False)
        assert _mode(path) == mode
        assert '"tool_name": "read_file"' in path.read_text(encoding="utf-8")

    def test_rotation_creates_the_new_log_owner_only(self, tmp_path: Path) -> None:
        path = tmp_path / "audit.jsonl"
        path.write_text("# an operator's log\n" + "x" * 64 + "\n", encoding="utf-8")
        path.chmod(0o644)
        logger = AuditLogger(path)
        logger.set_retention(max_bytes=32, backups=2)
        logger.log("read_file", blocked=False)
        rotated = tmp_path / "audit.jsonl.1"
        assert _mode(rotated) == 0o644, "the rotated file is the old one, moved"
        assert _mode(path) == 0o600
        assert '"tool_name": "read_file"' in path.read_text(encoding="utf-8")

    def test_a_guarded_call_writes_an_owner_only_log(self, tmp_path: Path) -> None:
        path = tmp_path / "calls.jsonl"

        @Airlock(config=AirlockConfig(audit_log_path=str(path)))
        def read_file(name: str) -> str:
            return name

        assert read_file(name="a") == "a"
        assert _mode(path) == 0o600


class TestTheDecisionLog:
    def test_the_first_append_creates_it_owner_only(self, tmp_path: Path) -> None:
        path = tmp_path / "decisions.jsonl"
        _append(DecisionLog(path))
        assert _mode(path) == 0o600

    def test_the_checkpoint_file_is_owner_only(self, tmp_path: Path) -> None:
        log = DecisionLog(tmp_path / "decisions.jsonl", checkpoint_key=KEY)
        _append(log)
        log.checkpoint()
        assert _mode(log.checkpoint_path) == 0o600

    def test_an_existing_log_keeps_its_mode(self, tmp_path: Path) -> None:
        path = tmp_path / "decisions.jsonl"
        _append(DecisionLog(path))
        path.chmod(0o644)
        log = DecisionLog(path)
        _append(log)
        log.checkpoint_path.write_text("", encoding="utf-8")
        log.checkpoint_path.chmod(0o640)
        log.checkpoint()
        assert (_mode(path), _mode(log.checkpoint_path)) == (0o644, 0o640)

    @pytest.mark.parametrize("mode", [0o600, 0o640, 0o644])
    def test_a_pruned_log_keeps_the_mode_it_had(self, tmp_path: Path, mode: int) -> None:
        path = tmp_path / "decisions.jsonl"
        log = DecisionLog(path, checkpoint_key=KEY)
        for tool in ("a", "b", "c"):
            _append(log, tool)
        path.chmod(mode)
        checkpoint = log.checkpoint()
        _append(log, "d")
        assert log.prune(checkpoint) == 3
        assert _mode(path) == mode
        assert [record.tool_name for record in log.records()] == ["d"]
        assert log.verify().ok

    def test_a_leftover_staging_file_does_not_set_the_mode(self, tmp_path: Path) -> None:
        path = tmp_path / "decisions.jsonl"
        log = DecisionLog(path, checkpoint_key=KEY)
        _append(log)
        path.chmod(0o600)
        staging = tmp_path / "decisions.jsonl.pruning"
        staging.write_text("left by a prune that crashed\n", encoding="utf-8")
        staging.chmod(0o666)
        _append(log, "b")
        assert log.prune(log.checkpoint()) == 2
        assert _mode(path) == 0o600
        assert not staging.exists()


class TestTheCommandsThatWriteThem:
    def test_access_review_record_creates_both_logs_owner_only(self, tmp_path: Path) -> None:
        audit, decisions = tmp_path / "audit.jsonl", tmp_path / "decisions.jsonl"
        argv = ["record", "--agent", "billing-bot", "--by", "asha"]
        argv += ["--audit-log", str(audit), "--decision-log", str(decisions)]
        with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            assert access_review_main(argv) == 0
        assert (_mode(audit), _mode(decisions)) == (0o600, 0o600)
        assert DecisionLog(decisions).verify().ok

    def test_quarantine_add_creates_its_audit_log_owner_only(self, tmp_path: Path) -> None:
        audit = tmp_path / "audit.jsonl"
        argv = ["add", "--store", str(tmp_path / "q.sqlite"), "--agent", "billing-bot"]
        argv += ["--reason", "drill", "--by", "ops", "--audit-log", str(audit)]
        with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            assert quarantine_main(argv) == 0
        assert _mode(audit) == 0o600


class TestTheAuditLogIsNeverTruncated:
    """The header goes only into a log this process creates (``open(..., "x")``): a log that
    another process created, or appended to, between a look and the open keeps its records."""

    RECORD = '{"tool_name": "from_another_process"}\n'

    def test_a_log_created_after_this_one_looked_is_kept(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        path = tmp_path / "audit.jsonl"
        path.write_text("# another process's log\n" + self.RECORD, encoding="utf-8")
        looked = Path.exists

        def exists(self: Path, *args: object, **kwargs: object) -> bool:
            # The other process creates the log just after this one looked for it.
            return False if self == path else looked(self, *args, **kwargs)  # type: ignore[arg-type]

        monkeypatch.setattr(Path, "exists", exists)
        AuditLogger(path).log("read_file", blocked=False)
        text = path.read_text(encoding="utf-8")
        assert self.RECORD in text and '"tool_name": "read_file"' in text

    def test_a_record_landing_during_rotation_is_kept(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        path = tmp_path / "audit.jsonl"
        path.write_text("# an operator's log\n" + "x" * 64 + "\n", encoding="utf-8")
        logger = AuditLogger(path)
        logger.set_retention(max_bytes=32, backups=2)
        renamed = Path.rename

        def rename(self: Path, target: Path) -> Path:
            moved = renamed(self, target)
            if self == path:  # another writer appends between the rename and the header
                with open(path, "a", encoding="utf-8") as other:
                    other.write(TestTheAuditLogIsNeverTruncated.RECORD)
            return moved

        monkeypatch.setattr(Path, "rename", rename)
        logger.log("read_file", blocked=False)
        text = path.read_text(encoding="utf-8")
        assert self.RECORD in text and '"tool_name": "read_file"' in text
        assert "x" * 64 in (tmp_path / "audit.jsonl.1").read_text(encoding="utf-8")


def _other_group(path: Path) -> int | None:
    """A group of this user's that ``path`` is not in and that ``chown`` may give it."""
    for gid in os.getgroups():
        if gid == path.stat().st_gid:
            continue
        try:
            os.chown(path, -1, gid)
        except OSError:
            continue
        return gid
    return None


class TestAPrunedLogKeepsItsGroup:
    def test_the_group_survives_a_prune(self, tmp_path: Path) -> None:
        path = tmp_path / "decisions.jsonl"
        log = DecisionLog(path, checkpoint_key=KEY)
        for tool in ("a", "b", "c"):
            _append(log, tool)
        gid = _other_group(path)
        if gid is None:
            pytest.skip("this user can give the log no group but the directory's")
        path.chmod(0o640)
        checkpoint = log.checkpoint()
        _append(log, "d")
        assert log.prune(checkpoint) == 3
        assert (path.stat().st_gid, _mode(path)) == (gid, 0o640)
        assert log.verify().ok


def _stores() -> list[Any]:
    from agent_airlock.ap2_mandate_guard import MandateStore
    from agent_airlock.approvals import SQLiteApprovalLedger
    from agent_airlock.baseline.store import SQLiteBaselineStore
    from agent_airlock.capability_caps.store import SQLiteCapabilityLedgerStore
    from agent_airlock.effect_guard import SQLiteEffectStore
    from agent_airlock.integrations.agent_commerce_caps import SQLiteLedgerStore
    from agent_airlock.mcp.cimd import SQLiteCIMDPinStore
    from agent_airlock.quarantine import QuarantineStore

    return [
        pytest.param(SQLiteEffectStore, id="effects"),
        pytest.param(SQLiteApprovalLedger, id="approvals"),
        pytest.param(QuarantineStore, id="quarantine"),
        pytest.param(MandateStore, id="ap2-mandates"),
        pytest.param(SQLiteBaselineStore, id="baseline"),
        pytest.param(SQLiteCapabilityLedgerStore, id="capability-caps"),
        pytest.param(SQLiteLedgerStore, id="commerce-caps"),
        pytest.param(SQLiteCIMDPinStore, id="cimd-pins"),
    ]


class TestTheSqliteStores:
    """Each SQLite store Airlock opens is created owner-only: they hold who did what (effect
    results, approvals, quarantines, spend, events, pins)."""

    @pytest.mark.parametrize("store", _stores())
    def test_a_new_store_is_owner_only(self, tmp_path: Path, store: Any) -> None:
        path = tmp_path / "store.db"
        store(path)
        assert _mode(path) == 0o600

    @pytest.mark.parametrize("store", _stores())
    def test_an_existing_store_keeps_its_mode(self, tmp_path: Path, store: Any) -> None:
        path = tmp_path / "store.db"
        store(path)
        path.chmod(0o640)
        store(path)
        assert _mode(path) == 0o640

    @pytest.mark.parametrize(
        "store", [p for p in _stores() if p.id not in {"effects", "approvals"}]
    )  # those two take a file only
    def test_in_memory_stays_in_memory(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, store: Any
    ) -> None:
        monkeypatch.chdir(tmp_path)
        store(None if store.__name__ in {"QuarantineStore", "MandateStore"} else ":memory:")
        assert list(tmp_path.iterdir()) == []

    def test_the_wal_and_shm_files_follow_the_database(self, tmp_path: Path) -> None:
        """SQLite creates ``-wal`` and ``-shm`` with the database file's mode."""
        import sqlite3

        from agent_airlock.approvals import SQLiteApprovalLedger
        from agent_airlock.effect_guard import SQLiteEffectStore

        ledger = SQLiteApprovalLedger(tmp_path / "approvals.db")
        ledger.grant("pay", "d" * 64, expires_at=4_102_444_800.0)
        SQLiteEffectStore(tmp_path / "effects.db")
        held = sqlite3.connect(tmp_path / "effects.db")
        try:
            held.execute("INSERT INTO effects (tool_call_id) VALUES ('c1')")
            held.commit()
            for name in ("approvals.db", "effects.db"):
                for suffix in ("-wal", "-shm"):
                    assert _mode(tmp_path / f"{name}{suffix}") == 0o600, name + suffix
        finally:
            held.close()


def _quiet(main: Any, argv: list[str]) -> int:
    with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
        code: int = main(argv)
    return code


def _logs(tmp_path: Path) -> tuple[Path, Path]:
    audit, decisions = tmp_path / "audit.jsonl", tmp_path / "decisions.jsonl"
    config = AirlockConfig(audit_log_path=str(audit), decision_log=DecisionLog(decisions))

    @Airlock(config=config)
    def read_file(name: str) -> str:
        return name

    read_file(name="a")
    return audit, decisions


def _outputs() -> list[Any]:
    from agent_airlock.cli.access_review import main as review
    from agent_airlock.cli.attest import main as attest
    from agent_airlock.cli.audit import main as audit
    from agent_airlock.cli.conformance import main as conformance

    return [
        pytest.param(audit, ["summarize", "--log", "{audit}"], id="audit-summarize"),
        pytest.param(audit, ["export", "--log", "{audit}", "--format", "ocsf"], id="audit-export"),
        pytest.param(review, ["report", "--log", "{audit}"], id="access-review-report"),
        pytest.param(conformance, ["export", "--log", "{decisions}"], id="conformance-export"),
        pytest.param(
            conformance,
            ["export", "--profile", "aiuc-1", "--log", "{decisions}", "--audit-log", "{audit}"],
            id="conformance-export-aiuc-1",
        ),
        pytest.param(
            attest,
            [
                "receipt",
                "emit",
                "--policy-bundle-hash",
                "abc",
                "--inputs-hash",
                "deadbeef",
                "--model-id",
                "m",
                "--kms-stub",
            ],
            id="attest-receipt",
        ),  # fmt: skip
    ]


class TestTheOutputsTheyWrite:
    """What these commands write with ``--output`` is read from the logs (or, for a receipt,
    the run's verdicts), so a file they create is owner-only too; an existing one keeps its
    mode."""

    @pytest.mark.parametrize(("main", "argv"), _outputs())
    @pytest.mark.parametrize("existing", [None, 0o644], ids=["new", "existing-0644"])
    def test_the_output_file(
        self, tmp_path: Path, main: Any, argv: list[str], existing: int | None
    ) -> None:
        audit, decisions = _logs(tmp_path)
        out = tmp_path / "out"
        if existing is not None:
            out.write_text("", encoding="utf-8")
            out.chmod(existing)
        filled = [a.format(audit=audit, decisions=decisions) for a in argv]
        assert _quiet(main, [*filled, "--output", str(out)]) == 0
        assert out.stat().st_size > 0
        assert _mode(out) == (0o600 if existing is None else existing)


class TestASecondAccount:
    """What another account that appends to the same log meets once Airlock created it
    0600, even under a shared-group umask (002): its writes are refused."""

    @pytest.mark.skipif(os.name != "nt" and os.geteuid() == 0, reason="root ignores modes")
    def test_a_refused_write_drops_the_record_with_only_an_error(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import agent_airlock.audit as audit_module

        os.umask(0o002)
        path = tmp_path / "audit.jsonl"
        logger = AuditLogger(path)
        assert _mode(path) == 0o600
        path.chmod(0o400)  # this account may no longer write it, as another account may not
        events: list[tuple[str, dict[str, Any]]] = []

        class _Recorder:
            def __getattr__(self, level: str) -> Any:
                return lambda event, **fields: events.append((event, fields))

        monkeypatch.setattr(audit_module, "logger", _Recorder())
        logger.log("read_file", blocked=False)  # the call it records is not stopped
        assert "read_file" not in path.read_text(encoding="utf-8")
        assert [event for event, _ in events] == ["audit_log_write_failed"]
        assert "Permission denied" in events[0][1]["error"]
