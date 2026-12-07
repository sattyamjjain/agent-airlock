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
