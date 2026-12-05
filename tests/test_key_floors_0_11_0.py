"""32-byte HMAC key floors (0.11.0).

``pack/signer.py`` and ``mcp_spec/manifest_only_mode.py`` refused a signing key shorter than
32 bytes from the start, and the kill-switch signer does too. Three other HMAC keys took any
value: ``AIRLOCK_MEMORY_HMAC_KEY`` (Auto Memory provenance) took any non-empty string,
``DecisionLog(checkpoint_key=...)`` took any bytes, ``b""`` included, and the conformance
CLI's ``--checkpoint-key-env`` passed whatever the variable held. Each now refuses a key
shorter than 32 bytes, counted encoded, and says so by naming the floor, never the key.
LangGraph's ``InterruptApprovals`` keeps its 16-byte floor on purpose.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from agent_airlock.cli.conformance import main as conformance_main
from agent_airlock.conformance.decision_log import DecisionLog, DecisionLogError
from agent_airlock.integrations.claude_auto_memory import (
    MemoryEntry,
    MemoryProvenanceError,
    sign_memory_entry,
    verify_memory_entry,
)

_SHORT = "s" * 31
_LONG = "s" * 32


def _entry() -> MemoryEntry:
    return MemoryEntry(tenant_id="acct-42", path="/memory/acct-42/plan.md", content="next")


class TestTheAutoMemoryKeyFloor:
    def test_a_31_byte_key_is_refused_for_signing_and_verifying(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv("AIRLOCK_MEMORY_HMAC_KEY", _LONG)
        signed = _entry()
        sign_memory_entry(signed)
        monkeypatch.setenv("AIRLOCK_MEMORY_HMAC_KEY", _SHORT)

        with pytest.raises(MemoryProvenanceError) as signing:
            sign_memory_entry(_entry())
        with pytest.raises(MemoryProvenanceError) as verifying:
            verify_memory_entry(signed)

        for exc in (signing.value, verifying.value):
            assert "AIRLOCK_MEMORY_HMAC_KEY missing or shorter than 32 bytes" in str(exc)
            assert _SHORT not in str(exc)
            assert exc.reason is not None

    def test_a_32_byte_key_signs_and_verifies(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setenv("AIRLOCK_MEMORY_HMAC_KEY", _LONG)
        entry = _entry()

        sign_memory_entry(entry)
        verify_memory_entry(entry)

        assert len(entry.signature) == 64

    def test_the_floor_counts_encoded_bytes(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setenv("AIRLOCK_MEMORY_HMAC_KEY", "é" * 16)  # 16 characters, 32 bytes
        sign_memory_entry(_entry())

        monkeypatch.setenv("AIRLOCK_MEMORY_HMAC_KEY", "é" * 15 + "s")  # 31 bytes
        with pytest.raises(MemoryProvenanceError, match="shorter than 32 bytes"):
            sign_memory_entry(_entry())

    def test_an_unset_key_names_the_variable_not_a_tampered_entry(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.delenv("AIRLOCK_MEMORY_HMAC_KEY", raising=False)

        with pytest.raises(MemoryProvenanceError) as exc:
            sign_memory_entry(_entry())

        assert "AIRLOCK_MEMORY_HMAC_KEY" in str(exc.value)
        assert "tampered" not in str(exc.value)

    def test_a_signature_mismatch_keeps_its_message(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setenv("AIRLOCK_MEMORY_HMAC_KEY", _LONG)
        entry = _entry()
        sign_memory_entry(entry)
        entry.content = "tampered"

        with pytest.raises(MemoryProvenanceError, match="HMAC mismatch") as exc:
            verify_memory_entry(entry)

        assert exc.value.reason is None


class TestTheDecisionLogKeyFloor:
    @pytest.mark.parametrize("key", [b"", b"k", b"k" * 31])
    def test_a_short_key_is_refused_before_the_log_is_touched(
        self, tmp_path: Path, key: bytes
    ) -> None:
        path = tmp_path / "decisions.jsonl"

        with pytest.raises(DecisionLogError, match="checkpoint_key shorter than 32 bytes"):
            DecisionLog(path, checkpoint_key=key)

        assert not path.exists()

    def test_a_32_byte_key_signs_checkpoints(self, tmp_path: Path) -> None:
        log = DecisionLog(tmp_path / "decisions.jsonl", checkpoint_key=b"k" * 32)
        log.append(stage="policy", tool_name="t", decision="allow")

        checkpoint = log.checkpoint()

        assert checkpoint.mac is not None
        assert log.verify().ok

    def test_no_key_still_records_unsigned_checkpoints(self, tmp_path: Path) -> None:
        log = DecisionLog(tmp_path / "decisions.jsonl")
        log.append(stage="policy", tool_name="t", decision="allow")

        assert log.checkpoint().mac is None


class TestTheConformanceCliKeyFloor:
    def _signed_log(self, tmp_path: Path) -> Path:
        log = DecisionLog(tmp_path / "decisions.jsonl", checkpoint_key=_LONG.encode())
        log.append(stage="policy", tool_name="t", decision="allow")
        log.checkpoint()
        return log.path

    @pytest.mark.parametrize("command", ["verify", "export", "record"])
    def test_a_31_byte_variable_exits_2_with_a_message(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str],
        command: str,
    ) -> None:
        path = self._signed_log(tmp_path)
        monkeypatch.setenv("AIRLOCK_TEST_CHECKPOINT_KEY", _SHORT)
        argv = [command, "--log", str(path), "--checkpoint-key-env", "AIRLOCK_TEST_CHECKPOINT_KEY"]
        if command == "record":
            argv += ["--stage", "policy", "--tool", "t", "--decision", "allow"]
        if command == "export":
            argv.append("--quiet")

        assert conformance_main(argv) == 2

        err = capsys.readouterr().err
        assert "AIRLOCK_TEST_CHECKPOINT_KEY is shorter than 32 bytes" in err
        assert _SHORT not in err
        assert "Traceback" not in err

    def test_a_32_byte_variable_verifies(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        path = self._signed_log(tmp_path)
        monkeypatch.setenv("AIRLOCK_TEST_CHECKPOINT_KEY", _LONG)

        argv = ["verify", "--log", str(path), "--checkpoint-key-env", "AIRLOCK_TEST_CHECKPOINT_KEY"]
        assert conformance_main(argv) == 0
