"""Tests for the config module."""

from pathlib import Path
from tempfile import NamedTemporaryFile

import pytest

from agent_airlock.config import DEFAULT_CONFIG, AirlockConfig
from agent_airlock.unknown_args import UnknownArgsMode


class TestAirlockConfig:
    """Tests for AirlockConfig class."""

    def test_default_values(self) -> None:
        config = AirlockConfig()

        assert config.unknown_args is UnknownArgsMode.STRIP_AND_LOG
        assert config.max_output_chars == 20000
        assert config.mask_pii is True
        assert config.mask_secrets is True
        assert config.enable_audit_log is True
        assert config.sandbox_timeout == 60
        assert config.sandbox_pool_size == 2

    def test_custom_values(self) -> None:
        config = AirlockConfig(
            unknown_args=UnknownArgsMode.BLOCK,
            max_output_chars=1000,
            mask_pii=False,
            sandbox_timeout=120,
        )

        assert config.unknown_args is UnknownArgsMode.BLOCK
        assert config.max_output_chars == 1000
        assert config.mask_pii is False
        assert config.sandbox_timeout == 120

    def test_e2b_api_key_from_env(self, monkeypatch: pytest.MonkeyPatch) -> None:
        # SECURITY: Use obviously fake test keys to prevent accidental use
        monkeypatch.setenv("E2B_API_KEY", "FAKE-KEY-DO-NOT-USE-12345")

        config = AirlockConfig()

        assert config.e2b_api_key == "FAKE-KEY-DO-NOT-USE-12345"

    def test_e2b_api_key_constructor_priority(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setenv("E2B_API_KEY", "env-key")

        # Constructor should be used when provided
        config = AirlockConfig(e2b_api_key="constructor-key")

        # But env var takes priority in __post_init__ if not None
        # Let's check the actual behavior
        assert config.e2b_api_key == "constructor-key"

    def test_env_var_overrides(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setenv("AIRLOCK_UNKNOWN_ARGS", "block")

        config = AirlockConfig()

        assert config.unknown_args is UnknownArgsMode.BLOCK

    def test_env_var_overrides_the_constructor(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setenv("AIRLOCK_UNKNOWN_ARGS", "strip_and_log")

        config = AirlockConfig(unknown_args=UnknownArgsMode.BLOCK)  # Explicit BLOCK

        assert config.unknown_args is UnknownArgsMode.STRIP_AND_LOG  # Env var overrides


class TestConfigFromToml:
    """Tests for loading config from TOML files."""

    def test_from_toml(self) -> None:
        toml_content = """
[airlock]
unknown_args = "block"
max_output_chars = 3000
mask_pii = false
sandbox_timeout = 90
"""
        with NamedTemporaryFile(mode="w", suffix=".toml", delete=False) as f:
            f.write(toml_content)
            f.flush()

            config = AirlockConfig.from_toml(f.name)

            assert config.unknown_args is UnknownArgsMode.BLOCK
            assert config.max_output_chars == 3000
            assert config.mask_pii is False
            assert config.sandbox_timeout == 90

            # Cleanup
            Path(f.name).unlink()

    def test_from_toml_missing_file(self) -> None:
        with pytest.raises(FileNotFoundError):
            AirlockConfig.from_toml("nonexistent.toml")

    def test_from_toml_if_exists_with_file(self) -> None:
        toml_content = """
[airlock]
unknown_args = "block"
"""
        with NamedTemporaryFile(mode="w", suffix=".toml", delete=False) as f:
            f.write(toml_content)
            f.flush()

            config = AirlockConfig.from_toml_if_exists(f.name)

            assert config.unknown_args is UnknownArgsMode.BLOCK

            Path(f.name).unlink()

    def test_from_toml_if_exists_without_file(self) -> None:
        config = AirlockConfig.from_toml_if_exists("nonexistent.toml")

        # Should return default config
        assert config.unknown_args is UnknownArgsMode.STRIP_AND_LOG
        assert config.max_output_chars == 20000


class TestDefaultConfig:
    """Tests for the DEFAULT_CONFIG singleton."""

    def test_default_config_exists(self) -> None:
        assert DEFAULT_CONFIG is not None
        assert isinstance(DEFAULT_CONFIG, AirlockConfig)

    def test_default_config_values(self) -> None:
        assert DEFAULT_CONFIG.unknown_args is UnknownArgsMode.STRIP_AND_LOG
        assert DEFAULT_CONFIG.max_output_chars == 20000
