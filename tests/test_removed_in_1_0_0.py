"""What 1.0.0 removed fails loudly wherever it is still given.

``strict_mode`` and the six ``AirlockConfig`` settings nothing applied were deprecated with
a warning naming 1.0.0. Gone, each must be refused, never read as its default: the
constructor rejects the argument, an ``airlock.toml`` or a policy file's ``[airlock]`` table
naming the key fails to load and says what to use instead, and an environment variable that
is still set fails construction. ``AIRLOCK_STRICT_MODE=true`` read as unset would turn
refusing ghost arguments into stripping them without a word.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from agent_airlock import AirlockConfig, load_policy_file
from agent_airlock.config import _IGNORED_ENV, _REMOVED_ENV, _REMOVED_KEYS
from agent_airlock.policy_file import PolicyFileError

#: Each removed ``[airlock]`` key, a TOML line naming it, and a word its hint must carry.
_TOML_KEYS: list[tuple[str, str, str]] = [
    ("strict_mode", "strict_mode = true", "unknown_args"),
    ("max_output_tokens", "max_output_tokens = 1000", "max_output_chars"),
    ("audit_otel_enabled", "audit_otel_enabled = true", "OTelAuditExporter"),
    ("audit_otel_endpoint", 'audit_otel_endpoint = "http://c:4317"', "OTelAuditExporter"),
    ("audit_include_args_hash", "audit_include_args_hash = false", "OTelAuditExporter"),
    ("require_done_receipt", "require_done_receipt = true", "DoneReceiptGuard"),
]


class TestTheConstructor:
    @pytest.mark.parametrize(
        ("name", "value"),
        [
            ("strict_mode", True),
            ("max_output_tokens", 1000),
            ("audit_otel_enabled", True),
            ("audit_otel_endpoint", "http://collector:4317"),
            ("audit_include_args_hash", False),
            ("anomaly_config", object()),
            ("require_done_receipt", True),
        ],
    )
    def test_a_removed_setting_is_an_unknown_argument(self, name: str, value: Any) -> None:
        assert name not in AirlockConfig.__dataclass_fields__
        with pytest.raises(TypeError, match=name):
            AirlockConfig(**{name: value})


class TestTheTomlFile:
    def test_every_removed_key_has_a_hint(self) -> None:
        assert {key for key, _, _ in _TOML_KEYS} | {"anomaly"} == set(_REMOVED_KEYS)

    @pytest.mark.parametrize(("key", "line", "hint"), _TOML_KEYS)
    def test_a_removed_key_fails_and_names_itself(
        self, tmp_path: Path, key: str, line: str, hint: str
    ) -> None:
        path = tmp_path / "airlock.toml"
        path.write_text(f"[airlock]\n{line}\n", encoding="utf-8")

        with pytest.raises(ValueError) as caught:
            AirlockConfig.from_toml(path)

        message = str(caught.value)
        assert f"unknown key(s) in [airlock]: ['{key}']" in message
        assert f"{key} was removed in 1.0.0" in message
        assert hint in message

    def test_the_anomaly_table_fails(self, tmp_path: Path) -> None:
        path = tmp_path / "airlock.toml"
        path.write_text("[airlock.anomaly]\nenabled = true\n", encoding="utf-8")

        with pytest.raises(ValueError, match="anomaly was removed in 1.0.0"):
            AirlockConfig.from_toml(path)

    def test_a_typo_beside_a_removed_key_is_named_too(self, tmp_path: Path) -> None:
        path = tmp_path / "airlock.toml"
        path.write_text("[airlock]\nstrict_mode = true\nmask_secret = true\n", encoding="utf-8")

        with pytest.raises(ValueError) as caught:
            AirlockConfig.from_toml(path)

        message = str(caught.value)
        assert "['mask_secret', 'strict_mode']" in message
        assert "strict_mode was removed in 1.0.0" in message
        assert "mask_secret was removed" not in message

    def test_a_policy_files_airlock_table_fails_the_same_way(self, tmp_path: Path) -> None:
        path = tmp_path / "policy.toml"
        path.write_text(
            'schema_version = 1\nallowed_tools = ["read_file"]\n\n[airlock]\nstrict_mode = true\n',
            encoding="utf-8",
        )

        with pytest.raises(PolicyFileError, match="strict_mode was removed in 1.0.0"):
            load_policy_file(path)


class TestTheEnvironment:
    def test_the_removed_variables(self) -> None:
        assert set(_REMOVED_ENV) == {"AIRLOCK_STRICT_MODE"}
        assert set(_IGNORED_ENV) == {"AIRLOCK_MAX_OUTPUT_TOKENS"}

    @pytest.mark.parametrize("value", ["true", "false", "1"])
    def test_strict_mode_still_set_fails_construction(
        self, monkeypatch: pytest.MonkeyPatch, value: str
    ) -> None:
        # Read as unset, AIRLOCK_STRICT_MODE=true would turn blocking into stripping.
        monkeypatch.delenv("AIRLOCK_UNKNOWN_ARGS", raising=False)
        monkeypatch.setenv("AIRLOCK_STRICT_MODE", value)

        with pytest.raises(ValueError, match="AIRLOCK_STRICT_MODE was removed in 1.0.0"):
            AirlockConfig()

    def test_max_output_tokens_still_set_warns_and_is_ignored(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.delenv("AIRLOCK_UNKNOWN_ARGS", raising=False)
        monkeypatch.setenv("AIRLOCK_MAX_OUTPUT_TOKENS", "2000")

        with pytest.warns(UserWarning, match="AIRLOCK_MAX_OUTPUT_TOKENS was removed in 1.0.0"):
            config = AirlockConfig()
        assert config.unknown_args.value == "strip_and_log"

    def test_an_empty_value_counts_as_unset(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setenv("AIRLOCK_STRICT_MODE", "")
        monkeypatch.setenv("AIRLOCK_MAX_OUTPUT_TOKENS", "")

        assert AirlockConfig().unknown_args.value == "strip_and_log"
