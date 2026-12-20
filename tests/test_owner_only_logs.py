"""Audit logs and decision logs are created owner-only (0600).

They name tools, agents, sessions and refused argument values, and the decision log is the
tamper evidence. A file the process creates gets mode 0600 (less where the umask takes more
away); a file that already exists keeps the mode it has, so an operator's choice is never
loosened or reset. Rotation's new live log is created the same way; a pruned decision log
keeps the mode the log had.
"""

from __future__ import annotations

import io
import os
import stat
from collections.abc import Iterator
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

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
