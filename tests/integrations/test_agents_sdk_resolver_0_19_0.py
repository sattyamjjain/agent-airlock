"""0.19.0: one resolver for the OpenAI Agents SDK, refusing openai-agents 1.x.

openai-agents 1.x (in alpha on GitHub, not on PyPI, as of 2026-12-12) moves the SDK from
``agents`` to ``openai_agents`` (the 0.x API under ``openai_agents.classic``). Both adapters, ``openai_agents`` and ``openai_guardrails``,
read the SDK through ``integrations/_agents_sdk.py``, which refuses an installed 1.x,
pre-releases included, before it imports anything. The ``[openai-agents]`` extra pins
``>=0.24.0,<1.0``.
"""

from __future__ import annotations

import importlib.metadata
import sys
import tomllib
import types
from pathlib import Path
from typing import Any

import pytest

from agent_airlock.integrations import _agents_sdk
from agent_airlock.integrations._agents_sdk import (
    MISSING_MESSAGE,
    REQUIREMENT,
    V1_MESSAGE,
    agents_module,
    agents_sdk,
    check_version,
)

ROOT = Path(__file__).resolve().parents[2]


def _installed(monkeypatch: pytest.MonkeyPatch, version: str | None) -> None:
    """Make ``importlib.metadata`` report ``version`` for openai-agents (None: absent)."""

    def fake(name: str) -> str:
        if name != "openai-agents":
            raise AssertionError(f"asked for {name}")
        if version is None:
            raise importlib.metadata.PackageNotFoundError(name)
        return version

    monkeypatch.setattr(_agents_sdk.importlib.metadata, "version", fake)


def _stub_sdk(monkeypatch: pytest.MonkeyPatch) -> types.ModuleType:
    """A stand-in ``agents`` 0.x package with the names the adapters read."""
    sdk = types.ModuleType("agents")

    class _Named:
        def __init__(self, *args: Any, **kwargs: Any) -> None:
            self.args, self.kwargs = args, kwargs

    for name in (
        "RunContextWrapper",
        "InputGuardrail",
        "OutputGuardrail",
        "GuardrailFunctionOutput",
        "ToolInputGuardrail",
        "ToolGuardrailFunctionOutput",
        "RunHooks",
    ):
        setattr(sdk, name, type(name, (_Named,), {}))
    tool_context = types.ModuleType("agents.tool_context")
    tool_context.ToolContext = type("ToolContext", (), {})  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "agents", sdk)
    monkeypatch.setitem(sys.modules, "agents.tool_context", tool_context)
    return sdk


class TestTheVersionsThatAreRefused:
    @pytest.mark.parametrize("version", ["1.0.0a5", "1.0.0", "1.0.0.dev1", "1.2.3", "2.0.0rc1"])
    def test_a_1x_install_is_refused_before_the_import(
        self, monkeypatch: pytest.MonkeyPatch, version: str
    ) -> None:
        _installed(monkeypatch, version)
        # Even with an importable `agents`, nothing is imported: the version decides first.
        _stub_sdk(monkeypatch)
        with pytest.raises(ImportError) as raised:
            agents_sdk()
        assert str(raised.value) == V1_MESSAGE
        assert "openai_agents.classic" in str(raised.value)
        assert "openai-agents<1.0" in str(raised.value)

    def test_both_adapters_refuse_1x(self, monkeypatch: pytest.MonkeyPatch) -> None:
        from agent_airlock.integrations import openai_agents, openai_guardrails

        _installed(monkeypatch, "1.0.0a5")
        _stub_sdk(monkeypatch)
        with pytest.raises(ImportError, match="supports openai-agents 0.x"):
            openai_agents.airlock_tool_input_guardrail()
        with pytest.raises(ImportError, match="supports openai-agents 0.x"):
            openai_agents._sdk()
        with pytest.raises(ImportError, match="supports openai-agents 0.x"):
            openai_guardrails._agents_sdk()

    def test_the_tool_context_import_goes_through_the_check(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        _installed(monkeypatch, "1.0.0")
        _stub_sdk(monkeypatch)
        with pytest.raises(ImportError, match="supports openai-agents 0.x"):
            agents_module("tool_context")

    @pytest.mark.parametrize("version", ["", "unknown", "x1.0", "..."])
    def test_a_version_that_cannot_be_read_is_refused(self, version: str) -> None:
        with pytest.raises(ImportError, match="cannot read the installed openai-agents version"):
            check_version(version)


class TestTheVersionsThatPass:
    @pytest.mark.parametrize("version", ["0.26.2", "0.24.0", "0.27.0", "0.99.0rc1", "0.13.2"])
    def test_a_0x_install_resolves(self, monkeypatch: pytest.MonkeyPatch, version: str) -> None:
        _installed(monkeypatch, version)
        sdk = _stub_sdk(monkeypatch)
        assert agents_sdk() is sdk
        assert agents_module("tool_context").ToolContext.__name__ == "ToolContext"

    def test_the_adapters_resolve_0x(self, monkeypatch: pytest.MonkeyPatch) -> None:
        from agent_airlock.integrations import openai_agents, openai_guardrails

        _installed(monkeypatch, "0.26.2")
        sdk = _stub_sdk(monkeypatch)
        assert openai_agents._sdk() is sdk
        assert openai_guardrails._agents_sdk() is sdk


class TestAnAbsentSdk:
    def test_absent_says_what_to_install(self, monkeypatch: pytest.MonkeyPatch) -> None:
        _installed(monkeypatch, None)
        monkeypatch.setitem(sys.modules, "agents", None)
        with pytest.raises(ImportError) as raised:
            agents_sdk()
        assert str(raised.value) == MISSING_MESSAGE
        assert "agent-airlock[openai-agents]" in str(raised.value)

    def test_absent_through_each_adapter(self, monkeypatch: pytest.MonkeyPatch) -> None:
        from agent_airlock.integrations import openai_agents, openai_guardrails

        _installed(monkeypatch, None)
        monkeypatch.setitem(sys.modules, "agents", None)
        with pytest.raises(ImportError, match=r"agent-airlock\[openai-agents\]"):
            openai_agents.airlock_tool_input_guardrail()
        with pytest.raises(ImportError, match=r"agent-airlock\[openai-agents\]"):
            openai_guardrails._agents_sdk()

    def test_a_missing_submodule_is_named(self, monkeypatch: pytest.MonkeyPatch) -> None:
        _installed(monkeypatch, "0.26.2")
        _stub_sdk(monkeypatch)
        monkeypatch.setitem(sys.modules, "agents.tool_context", None)
        with pytest.raises(ImportError, match=r"agents\.tool_context is missing"):
            agents_module("tool_context")

    def test_another_package_named_agents_is_refused(self, monkeypatch: pytest.MonkeyPatch) -> None:
        from agent_airlock.integrations import openai_guardrails

        _installed(monkeypatch, None)
        monkeypatch.setitem(sys.modules, "agents", types.ModuleType("agents"))
        with pytest.raises(ImportError, match="has no InputGuardrail"):
            openai_guardrails._agents_sdk()


class TestTheSpecifier:
    def _extras(self) -> dict[str, list[str]]:
        with (ROOT / "pyproject.toml").open("rb") as handle:
            data: dict[str, Any] = tomllib.load(handle)
        return data["project"]["optional-dependencies"]

    def test_the_extra_pins_below_1_0(self) -> None:
        assert self._extras()["openai-agents"] == [REQUIREMENT]
        assert REQUIREMENT == "openai-agents>=0.24.0,<1.0"

    def test_all_installs_it(self) -> None:
        (entry,) = self._extras()["all"]
        assert "openai-agents" in entry.split("[", 1)[1].rstrip("]").split(",")

    def test_the_ci_row_installs_the_extra(self) -> None:
        workflow = (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
        assert 'extras: ".[dev,openai-agents]"' in workflow
        assert "tests/integrations/test_agents_sdk_resolver_0_19_0.py" in workflow

    def test_an_installed_sdk_is_inside_the_pin(self) -> None:
        version = _agents_sdk.installed_version()
        if version is None:
            pytest.skip("openai-agents is not installed (CI's integrations row installs it)")
        major, minor = (int(part) for part in version.split(".")[:2])
        if major == 0 and minor < 24:
            pytest.skip(f"openai-agents {version} predates the extra's floor")
        check_version(version)
        assert agents_sdk() is sys.modules["agents"]
