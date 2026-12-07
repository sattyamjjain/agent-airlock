"""Audit log rotation and retention (AIUC-1 E015.3)."""

from __future__ import annotations

import os
import time
from pathlib import Path

import pytest

from agent_airlock import Airlock
from agent_airlock.audit import AuditLogger
from agent_airlock.config import AirlockConfig


def _logger(path: Path, **kwargs: object) -> AuditLogger:
    AuditLogger._instances.pop(path.resolve(), None)
    logger = AuditLogger(path)
    logger.set_retention(**kwargs)  # type: ignore[arg-type]
    return logger


class TestRotation:
    def test_the_log_rotates_and_keeps_n_backups(self, tmp_path: Path) -> None:
        path = tmp_path / "audit.jsonl"
        logger = _logger(path, max_bytes=300, backups=2)
        for _ in range(40):
            logger.log("tool", blocked=False)
        assert path.exists() and path.stat().st_size < 600
        assert (tmp_path / "audit.jsonl.1").exists() and (tmp_path / "audit.jsonl.2").exists()
        assert not (tmp_path / "audit.jsonl.3").exists()

    def test_rotated_files_past_retention_are_deleted(self, tmp_path: Path) -> None:
        path = tmp_path / "audit.jsonl"
        old = tmp_path / "audit.jsonl.4"
        old.write_text("{}\n")
        stale = time.time() - 10 * 86_400
        os.utime(old, (stale, stale))
        logger = _logger(path, max_bytes=None, retention_days=7)
        logger.log("tool", blocked=False)
        assert not old.exists()

    @pytest.mark.parametrize(
        "kwargs",
        [
            {"max_bytes": 0},
            {"max_bytes": 10, "backups": 0},
            {"max_bytes": None, "retention_days": 0},
        ],
    )
    def test_bad_settings_are_refused(self, tmp_path: Path, kwargs: dict[str, object]) -> None:
        with pytest.raises(ValueError):
            _logger(tmp_path / "a.jsonl", **kwargs)


class TestFailuresNeverStopTheLog:
    """Review findings: one failed rotation stopped every later write, retention could
    delete a live log named ``<log>.<pid>``, and a backup count alone did nothing silently."""

    def test_a_rotation_that_fails_still_writes_every_record(self, tmp_path: Path) -> None:
        path = tmp_path / "audit.jsonl"
        (tmp_path / "audit.jsonl.1").mkdir()  # a slot that cannot be renamed over
        (tmp_path / "audit.jsonl.1" / "x").write_text("x")
        logger = _logger(path, max_bytes=200, backups=1)
        for _ in range(20):
            logger.log("tool", blocked=False)
        records = [line for line in path.read_text().splitlines() if '"tool_name"' in line]
        assert len(records) == 20

    def test_retention_never_deletes_a_name_past_the_backup_count(self, tmp_path: Path) -> None:
        path = tmp_path / "audit.jsonl"
        worker = tmp_path / "audit.jsonl.48213"
        worker.write_text("{}\n")
        stale = time.time() - 30 * 86_400
        os.utime(worker, (stale, stale))
        _logger(path, max_bytes=None, backups=5, retention_days=7).log("tool", blocked=False)
        assert worker.exists()

    def test_a_backup_count_alone_warns(self) -> None:
        with pytest.warns(UserWarning, match="applied only with audit_max_bytes"):
            AirlockConfig(audit_backup_count=3)

    def test_two_settings_on_one_log_are_logged(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        logger = _logger(tmp_path / "a.jsonl", max_bytes=100)
        logger.set_retention(max_bytes=500)
        captured = capsys.readouterr()
        assert "audit_retention_conflict" in captured.out + captured.err


def test_airlock_config_applies_it(tmp_path: Path) -> None:
    path = tmp_path / "audit.jsonl"
    AuditLogger._instances.pop(path.resolve(), None)
    config = AirlockConfig(audit_log_path=path, audit_max_bytes=300, audit_backup_count=1)

    @Airlock(config=config)
    def tool(x: int) -> int:
        return x

    for i in range(40):
        tool(x=i)
    assert (tmp_path / "audit.jsonl.1").exists()
    assert not (tmp_path / "audit.jsonl.2").exists()


def test_a_retention_step_that_keeps_failing_is_logged_once(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Review finding: rotation succeeding on each write reset the flag, so a retention
    failure was logged on every write."""
    from agent_airlock import audit as module

    path = tmp_path / "audit.jsonl"
    stale = tmp_path / "audit.jsonl.1"
    stale.write_text("{}\n")
    old = time.time() - 30 * 86_400
    os.utime(stale, (old, old))
    events: list[str] = []
    monkeypatch.setattr(module.logger, "error", lambda event, **_: events.append(event))
    original = Path.unlink

    def refuse(self: Path, missing_ok: bool = False) -> None:
        if self == stale:
            raise PermissionError("held")
        original(self, missing_ok=missing_ok)

    monkeypatch.setattr(Path, "unlink", refuse)
    logger = _logger(path, max_bytes=None, retention_days=7)
    for _ in range(3):
        logger.log("tool", blocked=False)
    assert events.count("audit_retention_failed") == 1
