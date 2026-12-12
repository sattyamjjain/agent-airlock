"""The 0.15.0 hook adapters without their SDKs: what runs in every CI job.

The real-SDK tests are in ``tests/integrations/real_sdk/`` (CI's ``integrations`` job).
These pin what needs no SDK: the missing-SDK errors, the approval answers, the gate's
refusals, the engine's audit path and state directory, and the PydanticAI 2.x output
sanitiser on a 2.x-shaped stub.
"""

from __future__ import annotations

import dataclasses
import sys
import warnings
from pathlib import Path
from typing import Annotated, Any

import pytest
from pydantic import Field
from pydantic.dataclasses import dataclass as pydantic_dataclass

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
        return ToolCallGate(
            policy or SecurityPolicy(allowed_tools=["*"]), host="test", config=config
        )

    def test_arguments_that_are_not_an_object_are_refused(self, tmp_path: Path) -> None:
        verdict = self._gate(tmp_path).check("t", None, ["a"])
        assert verdict.decision == "deny" and verdict.rule_id == "adapter_error"

    @pytest.mark.parametrize("schema", [None])
    def test_a_schema_the_adapter_could_not_read_is_refused(
        self, tmp_path: Path, schema: Any
    ) -> None:
        """Checked against "no arguments", every argument was stripped and the tool ran on
        its defaults (the 0.15.0 review)."""
        verdict = self._gate(tmp_path).check("t", schema, {"city": "Pune"})
        assert verdict.decision == "deny" and verdict.rule_id == "adapter_error"

    def test_an_empty_schema_is_a_tool_that_takes_nothing(self, tmp_path: Path) -> None:
        """``{}`` is read, as a closed object: a key in the call is a ghost argument."""
        from agent_airlock import UnknownArgsMode

        gate = ToolCallGate(
            SecurityPolicy(allowed_tools=["*"]),
            host="test",
            config=AirlockConfig(
                audit_log_path=tmp_path / "a.json", unknown_args=UnknownArgsMode.BLOCK
            ),
        )
        assert gate.check("t", {}, {"city": "Pune"}).decision == "deny"
        assert gate.check("t", {}, {}).decision == "allow"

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


class TestTheAuditTrail:
    """The silent-failure review of 0.15.0: an escalation the adapter refused was audited
    as allowed, and refusals the engine never saw were not audited at all."""

    def _records(self, tmp_path: Path) -> list[dict[str, Any]]:
        from agent_airlock.audit_summary import iter_audit_records

        return list(iter_audit_records(tmp_path / "audit.json"))

    def test_an_escalation_with_no_approver_is_audited_as_a_refusal(self, tmp_path: Path) -> None:
        gate = ToolCallGate(
            SecurityPolicy(allowed_tools=["*"], escalate_tools={"t": "needs a person"}),
            host="test",
            config=AirlockConfig(audit_log_path=tmp_path / "audit.json"),
        )
        verdict = gate.check("t", {"type": "object", "properties": {}}, {})
        assert verdict.decision == "deny" and verdict.block_reason == "escalation_required"
        (record,) = self._records(tmp_path)
        assert record["blocked"] is True and record["block_reason"] == "escalation_required"

    def test_a_door_still_defers_to_its_host(self, tmp_path: Path) -> None:
        gate = ToolCallGate(
            SecurityPolicy(allowed_tools=["*"], escalate_tools={"t": "needs a person"}),
            host="test",
            config=AirlockConfig(audit_log_path=tmp_path / "audit.json"),
            defer_to_host=True,
        )
        assert gate.check("t", {"type": "object", "properties": {}}, {}).decision == "ask"

    def test_a_refusal_the_engine_never_saw_is_audited(self, tmp_path: Path) -> None:
        gate = ToolCallGate(
            SecurityPolicy(),
            host="test",
            config=AirlockConfig(audit_log_path=tmp_path / "audit.json"),
        )
        gate.check("t", None, {})
        gate.check("t", {"type": "object"}, ["not", "an", "object"])
        records = self._records(tmp_path)
        assert [r["blocked"] for r in records] == [True, True]
        assert {r["rule_id"] for r in records} == {"adapter_error"}

    def test_a_withheld_result_is_audited(self, tmp_path: Path) -> None:
        gate = ToolCallGate(
            SecurityPolicy(),
            host="test",
            config=AirlockConfig(
                audit_log_path=tmp_path / "audit.json", withhold_unmaskable_output=True
            ),
        )

        class Opaque:
            def __repr__(self) -> str:
                return "Opaque(bob@example.com)"

        _, refusal = gate.sanitized(Opaque(), "t", session_id="s1")
        assert refusal is not None
        (record,) = self._records(tmp_path)
        assert record["block_reason"] == "output_unreadable" and record["session_id"] == "s1"

    def test_a_persons_answer_is_audited_with_its_approver(self, tmp_path: Path) -> None:
        gate = ToolCallGate(
            SecurityPolicy(),
            host="test",
            config=AirlockConfig(audit_log_path=tmp_path / "audit.json"),
        )
        gate.record(
            "t", blocked=True, reason="refused", block_reason="escalation_denied",
            rule_id="person_refused", session_id=None, approver="strands-interrupt",
        )  # fmt: skip
        (record,) = self._records(tmp_path)
        assert record["approvals"] == [{"verdict": "deny", "approver": "strands-interrupt"}]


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


@pydantic_dataclass
class _Card:
    """A pydantic dataclass: it validates on ``dataclasses.replace``."""

    number: Annotated[str, Field(pattern=r"^[0-9]{1,16}$")]


@dataclasses.dataclass
class _Reply:
    to: str
    count: int
    card: _Card


class TestPydanticAi2xOutput:
    def test_the_sanitiser_is_registered_once(self) -> None:
        agent = _V2Agent()
        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter("always")
            PydanticAIAdapter().wrap_agent(agent)
            PydanticAIAdapter().wrap_agent(agent)
        assert [v.function for v in agent._output_validators] == [_airlock_output_validator]
        assert not [w for w in caught if "NOT sanitised" in str(w.message)]

    def test_a_dataclass_output_is_masked_and_keeps_its_type(self) -> None:
        masked = _airlock_output_validator(
            _Reply(to="bob@example.com", count=2, card=_Card(number="1"))
        )
        assert isinstance(masked, _Reply) and masked.count == 2
        assert isinstance(masked.card, _Card) and "bob@example.com" not in masked.to

    def test_a_dataclass_that_cannot_hold_the_mask_is_withheld(self) -> None:
        from agent_airlock.core import OutputWithheldError

        with pytest.raises(OutputWithheldError):
            _airlock_output_validator(_Card(number="4111111111111111"))

    def test_it_masks_and_keeps_the_type(self) -> None:
        assert "bob@example.com" not in _airlock_output_validator("mail bob@example.com")
        masked = _airlock_output_validator({"to": ["bob@example.com"]})
        assert isinstance(masked, dict) and "bob@example.com" not in str(masked)
        assert _airlock_output_validator(42) == 42
