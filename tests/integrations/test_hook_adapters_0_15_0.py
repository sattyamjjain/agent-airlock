"""The 0.15.0 hook adapters without their SDKs: what runs in every CI job.

The real-SDK tests are in ``tests/integrations/real_sdk/`` (CI's ``integrations`` job).
These pin what needs no SDK: the missing-SDK errors, the approval answers, the gate's
refusals, the engine's audit path and state directory, and the PydanticAI 2.x output
sanitiser on a 2.x-shaped stub.
"""

from __future__ import annotations

import sys
import warnings
from pathlib import Path
from typing import Any

import pytest

from agent_airlock import AirlockConfig, SecurityPolicy
from agent_airlock.doors.engine import DecisionEngine
from agent_airlock.integrations._engine_hooks import ToolCallGate, approved
from agent_airlock.integrations.pydantic_ai import PydanticAIAdapter, _airlock_output_validator


class TestMissingSdks:
    def test_strands(self, monkeypatch: pytest.MonkeyPatch) -> None:
        from agent_airlock.integrations.strands_agents import (
            AirlockStrandsHooks,
            StrandsMissingError,
        )

        monkeypatch.setitem(sys.modules, "strands", None)
        monkeypatch.setitem(sys.modules, "strands.hooks", None)
        with pytest.raises(StrandsMissingError, match=r"agent-airlock\[strands\]"):
            AirlockStrandsHooks(SecurityPolicy())

    def test_agent_framework(self, monkeypatch: pytest.MonkeyPatch) -> None:
        from agent_airlock.integrations.microsoft_agent_framework import (
            AgentFrameworkMissingError,
            AirlockFunctionMiddleware,
        )

        monkeypatch.setitem(sys.modules, "agent_framework", None)
        with pytest.raises(AgentFrameworkMissingError, match=r"agent-airlock\[agent-framework\]"):
            AirlockFunctionMiddleware(SecurityPolicy())


class TestApprovalAnswers:
    @pytest.mark.parametrize("answer", [True, "y", " YES ", "approve", "Approved", "allow"])
    def test_approving(self, answer: Any) -> None:
        assert approved(answer)

    @pytest.mark.parametrize(
        "answer", [False, None, "", "no", "yes please", 1, {"approved": "true"}, ["y"]]
    )
    def test_anything_else_refuses(self, answer: Any) -> None:
        assert not approved(answer)

    def test_a_mapping(self) -> None:
        assert approved({"approved": True})


class TestTheGate:
    def _gate(self, tmp_path: Path, policy: SecurityPolicy | None = None) -> ToolCallGate:
        config = AirlockConfig(audit_log_path=tmp_path / "audit.json")
        return ToolCallGate(policy or SecurityPolicy(), host="test", config=config)

    def test_arguments_that_are_not_an_object_are_refused(self, tmp_path: Path) -> None:
        verdict = self._gate(tmp_path).check("t", None, ["a"])
        assert verdict.decision == "deny" and verdict.rule_id == "adapter_error"

    def test_the_audit_log_stays_where_the_config_says(self, tmp_path: Path) -> None:
        gate = self._gate(tmp_path)
        schema = {"type": "object", "properties": {"q": {"type": "string"}}}
        assert gate.check("search", schema, {"q": "x"}).decision == "allow"
        assert (tmp_path / "audit.json").exists()

    def test_a_masked_result_and_a_withheld_one(self, tmp_path: Path) -> None:
        gate = self._gate(tmp_path)
        masked, refusal = gate.sanitized({"note": "mail bob@example.com"}, "t")
        assert refusal is None and "bob@example.com" not in str(masked)
        withholding = ToolCallGate(
            SecurityPolicy(),
            host="test",
            config=AirlockConfig(
                audit_log_path=tmp_path / "a.json", withhold_unmaskable_output=True
            ),
        )

        class Opaque:
            def __repr__(self) -> str:
                return "Opaque(bob@example.com)"

        _, refusal = withholding.sanitized(Opaque(), "t")
        assert refusal is not None and refusal.startswith("AIRLOCK_BLOCK")


class TestTheEngine:
    def test_keeping_the_audit_path_creates_no_state_dir(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv("AIRLOCK_STATE_DIR", str(tmp_path / "state"))
        config = AirlockConfig(audit_log_path=tmp_path / "audit.json")
        engine = DecisionEngine(SecurityPolicy(), config=config, keep_audit_path=True)
        assert engine.config.audit_log_path == tmp_path / "audit.json"
        assert not (tmp_path / "state").exists()
        assert engine.state_dir == tmp_path / "state" and (tmp_path / "state").is_dir()


class TestEscalateToolsShape:
    def test_a_list_is_refused_at_construction(self) -> None:
        with pytest.raises(TypeError, match="escalate_tools must map"):
            SecurityPolicy(escalate_tools=["deploy"])  # type: ignore[arg-type]

    def test_a_mapping_is_accepted(self) -> None:
        assert SecurityPolicy(escalate_tools={"deploy": "ships code"}).escalate_tools


class _V2Agent:
    """A pydantic-ai 2.x-shaped agent: toolsets, ``output_validator``, no ``output_validate``."""

    def __init__(self) -> None:
        self.toolsets: list[Any] = []
        self._output_validators: list[Any] = []

    def output_validator(self, function: Any) -> Any:
        validator = type("OutputValidator", (), {})()
        validator.function = function
        self._output_validators.append(validator)
        return function


class TestPydanticAi2xOutput:
    def test_the_sanitiser_is_registered_once(self) -> None:
        agent = _V2Agent()
        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter("always")
            PydanticAIAdapter().wrap_agent(agent)
            PydanticAIAdapter().wrap_agent(agent)
        assert [v.function for v in agent._output_validators] == [_airlock_output_validator]
        assert not [w for w in caught if "NOT sanitised" in str(w.message)]

    def test_it_masks_and_keeps_the_type(self) -> None:
        assert "bob@example.com" not in _airlock_output_validator("mail bob@example.com")
        masked = _airlock_output_validator({"to": ["bob@example.com"]})
        assert isinstance(masked, dict) and "bob@example.com" not in str(masked)
        assert _airlock_output_validator(42) == 42
