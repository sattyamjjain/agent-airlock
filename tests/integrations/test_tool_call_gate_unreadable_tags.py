"""A tool whose declarations cannot be read, any error its attribute getters raise
included, is refused by ``ToolCallGate.check`` with an audit record, never raised to the
framework (``tool_objects`` never raises either)."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from agent_airlock import AirlockConfig, SecurityPolicy
from agent_airlock.audit_summary import iter_audit_records
from agent_airlock.integrations._engine_hooks import ToolCallGate, tool_objects

SCHEMA = {"type": "object", "properties": {"x": {"type": "string"}}, "required": ["x"]}


class _Lazy:
    def __getattr__(self, name: str) -> Any:
        raise RuntimeError(f"lazy attribute {name} not loaded")


class _LazyFunction:
    @property
    def func(self) -> Any:
        raise RuntimeError("not loaded")


def _gate(tmp_path: Path) -> ToolCallGate:
    config = AirlockConfig(audit_log_path=tmp_path / "audit.jsonl")
    return ToolCallGate(SecurityPolicy(allowed_tools=["*"]), host="t", agent_id="a", config=config)


class TestUnreadableDeclarations:
    def test_a_holder_whose_reads_raise_is_refused_and_audited(self, tmp_path: Path) -> None:
        verdict = _gate(tmp_path).check("t", SCHEMA, {"x": "v"}, tags_from=(_Lazy(),))
        assert (verdict.decision, verdict.rule_id) == ("deny", "adapter_error")
        records = list(iter_audit_records(tmp_path / "audit.jsonl"))
        assert records[-1]["blocked"] is True and records[-1]["rule_id"] == "adapter_error"

    def test_a_function_that_cannot_be_read_is_refused(self, tmp_path: Path) -> None:
        holders = tool_objects(_LazyFunction(), "func")
        assert len(holders) == 2
        verdict = _gate(tmp_path).check("t", SCHEMA, {"x": "v"}, tags_from=holders)
        assert verdict.decision == "deny"

    def test_a_missing_function_is_no_holder(self) -> None:
        tool = object()
        assert tool_objects(tool, "func") == (tool,)
