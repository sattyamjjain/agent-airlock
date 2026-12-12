"""Shadow mode: a policy that records what it would refuse and lets the call run (0.13.0).

``SecurityPolicy(enforcement="shadow")`` turns each refusal its gates make after step 2
into an entry on the call (``AuditRecord.shadow_refusals``), a ``"warn"`` decision entry
and an ``on_blocked`` call with ``info["shadow"] = True``; the next gate then runs. What
protects the run rather than judges the call is never shadowed.
"""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from typing import Any

import pytest

from agent_airlock import Airlock, AirlockConfig, SecurityPolicy
from agent_airlock.audit_summary import summarize_audit_log
from agent_airlock.conformance.decision_log import DecisionLog
from agent_airlock.delegation import subset_problems
from agent_airlock.guards import GuardBinding, GuardCall, GuardResult
from agent_airlock.oversight import OversightRequest, OversightResponse, OversightVerdict
from agent_airlock.policy import PolicyMutationError
from agent_airlock.tool_arg_sink_guard import ToolArgSinkGuard


class NoDrop:
    def check_call(self, call: GuardCall) -> GuardResult:
        if "drop" in str(call.arguments.get("sql", "")).lower():
            return GuardResult.deny("no_drop", "no DROP here")
        return GuardResult.allow()


def _records(path: Path) -> list[dict[str, Any]]:
    return [json.loads(line) for line in path.read_text().splitlines() if line.startswith("{")]


def _tool(policy: SecurityPolicy, config: AirlockConfig) -> Any:
    @Airlock(policy=policy, config=config)
    def run_sql(sql: str) -> str:
        return "ran"

    return run_sql


SHADOW_DENYING = SecurityPolicy(
    allowed_tools=["something_else"], default_deny=True, enforcement="shadow"
)


class TestTheField:
    def test_an_unknown_mode_is_refused(self) -> None:
        with pytest.raises(ValueError, match="enforcement"):
            SecurityPolicy(enforcement="warn")  # type: ignore[arg-type]

    def test_it_joins_the_digest_only_when_shadow(self) -> None:
        assert "enforcement" not in SecurityPolicy()._canonical_bytes().decode()
        assert '"enforcement":"shadow"' in SHADOW_DENYING._canonical_bytes().decode()

    def test_flipping_a_frozen_policy_to_shadow_is_caught(self) -> None:
        frozen = SecurityPolicy(allowed_tools=["x"], default_deny=True).freeze()
        frozen.enforcement = "shadow"
        with pytest.raises(PolicyMutationError):
            frozen.verify_frozen()

    def test_the_refusal_that_catches_the_flip_is_not_itself_shadowed(self) -> None:
        frozen = SecurityPolicy(allowed_tools=["x"], default_deny=True).freeze()
        frozen.enforcement = "shadow"
        refusal = _tool(frozen, AirlockConfig(enable_audit_log=False))(sql="select 1")
        assert isinstance(refusal, dict) and refusal["success"] is False

    def test_a_shadow_child_of_an_enforcing_parent_is_wider(self) -> None:
        parent = SecurityPolicy(allowed_tools=["*"])
        child = SecurityPolicy(allowed_tools=["*"], enforcement="shadow")
        assert any(p.startswith("enforcement:") for p in subset_problems(child, parent))
        assert not any(p.startswith("enforcement:") for p in subset_problems(parent, child))


class TestShadowedRefusals:
    def test_a_denied_tool_runs_and_is_recorded(self, tmp_path: Path) -> None:
        audit = tmp_path / "audit.jsonl"
        assert _tool(SHADOW_DENYING, AirlockConfig(audit_log_path=audit))(sql="x") == "ran"
        (record,) = _records(audit)
        assert record["blocked"] is False
        (entry,) = record["shadow_refusals"]
        assert entry["layer"] == "2:policy" and entry["block_reason"] == "policy_violation"

    def test_every_later_gate_still_runs_and_records(self, tmp_path: Path) -> None:
        audit = tmp_path / "audit.jsonl"
        policy = SecurityPolicy(
            allowed_tools=["other"],
            default_deny=True,
            guards=(GuardBinding(NoDrop(), id="no_drop"),),
            enforcement="shadow",
        )
        assert _tool(policy, AirlockConfig(audit_log_path=audit))(sql="DROP t") == "ran"
        layers = [e["layer"] for e in _records(audit)[0]["shadow_refusals"]]
        assert layers == ["2:policy", "2.78:guards"]

    def test_the_decision_entry_says_warn(self, tmp_path: Path) -> None:
        log = DecisionLog(tmp_path / "decisions.jsonl")
        config = AirlockConfig(enable_audit_log=False, decision_log=log)
        _tool(SHADOW_DENYING, config)(sql="x")
        decision = log.records()[0].details or {}
        assert decision["verdict"] == "warn" and decision["layer"] == "no_refusal"
        assert decision["shadow_refusals"][0]["layer"] == "2:policy"

    def test_on_blocked_hears_it_flagged(self) -> None:
        heard: list[dict[str, Any]] = []
        config = AirlockConfig(
            enable_audit_log=False, on_blocked=lambda name, why, info: heard.append(info)
        )
        _tool(SHADOW_DENYING, config)(sql="x")
        assert len(heard) == 1 and heard[0]["shadow"] is True

    def test_an_enforcing_policy_is_unchanged(self, tmp_path: Path) -> None:
        heard: list[dict[str, Any]] = []
        audit = tmp_path / "audit.jsonl"
        policy = SecurityPolicy(allowed_tools=["other"], default_deny=True)
        config = AirlockConfig(
            audit_log_path=audit, on_blocked=lambda name, why, info: heard.append(info)
        )
        assert _tool(policy, config)(sql="x")["block_reason"] == "policy_violation"
        assert "shadow_refusals" not in _records(audit)[0]
        assert len(heard) == 1 and "shadow" not in heard[0]

    def test_a_rate_limit_is_shadowed(self, tmp_path: Path) -> None:
        audit = tmp_path / "audit.jsonl"
        policy = SecurityPolicy(
            allowed_tools=["*"], rate_limits={"run_sql": "1/hour"}, enforcement="shadow"
        )
        tool = _tool(policy, AirlockConfig(audit_log_path=audit))
        assert (tool(sql="a"), tool(sql="b")) == ("ran", "ran")
        assert _records(audit)[1]["shadow_refusals"][0]["block_reason"] == "rate_limit"

    def test_the_honeypot_answers_no_shadowed_call(self) -> None:
        from agent_airlock.honeypot import BlockStrategy, HoneypotConfig

        config = AirlockConfig(
            enable_audit_log=False, honeypot_config=HoneypotConfig(strategy=BlockStrategy.HONEYPOT)
        )
        assert _tool(SHADOW_DENYING, config)(sql="x") == "ran"

    def test_the_async_path(self, tmp_path: Path) -> None:
        audit = tmp_path / "audit.jsonl"

        @Airlock(policy=SHADOW_DENYING, config=AirlockConfig(audit_log_path=audit))
        async def run_sql(sql: str) -> str:
            return "ran"

        assert asyncio.run(run_sql(sql="x")) == "ran"
        assert _records(audit)[0]["shadow_refusals"][0]["layer"] == "2:policy"

    def test_the_summary_counts_them(self, tmp_path: Path) -> None:
        audit = tmp_path / "audit.jsonl"
        tool = _tool(SHADOW_DENYING, AirlockConfig(audit_log_path=audit))
        tool(sql="x")
        tool(sql="y")
        shadow = summarize_audit_log(audit)["shadow"]
        assert shadow["calls"] == 2
        assert shadow["by_layer"] == {"2:policy": 2}


class TestNeverShadowed:
    def test_an_approvers_denial_refuses(self) -> None:
        def deny(request: OversightRequest) -> OversightResponse:
            return OversightResponse(request_id=request.request_id, verdict=OversightVerdict.DENY)

        policy = SecurityPolicy(
            allowed_tools=["*"],
            escalate_tools={"run_sql": "needs review"},
            approver=deny,
            enforcement="shadow",
        )
        refusal = _tool(policy, AirlockConfig(enable_audit_log=False))(sql="x")
        assert refusal["block_reason"] == "escalation_denied"

    def test_a_broken_enforcing_guard_refuses(self) -> None:
        class Broken:
            def check_call(self, call: GuardCall) -> GuardResult:
                raise RuntimeError("bug")

        policy = SecurityPolicy(allowed_tools=["*"], guards=(Broken(),), enforcement="shadow")
        refusal = _tool(policy, AirlockConfig(enable_audit_log=False))(sql="x")
        assert refusal["block_reason"] == "policy_indeterminate"

    def test_a_validation_error_refuses(self) -> None:
        policy = SecurityPolicy(allowed_tools=["*"], enforcement="shadow")

        @Airlock(policy=policy, config=AirlockConfig(enable_audit_log=False))
        def count(n: int) -> int:
            return n

        assert count(n="three")["block_reason"] == "validation_error"  # type: ignore[arg-type]


class TestBindingLevelShadow:
    """A shadow guard binding, or a guard configured mode="warn", records under any policy."""

    def test_a_shadow_binding_records(self, tmp_path: Path) -> None:
        audit = tmp_path / "audit.jsonl"
        policy = SecurityPolicy(
            allowed_tools=["*"], guards=(GuardBinding(NoDrop(), id="no_drop", mode="shadow"),)
        )
        assert _tool(policy, AirlockConfig(audit_log_path=audit))(sql="DROP t") == "ran"
        (entry,) = _records(audit)[0]["shadow_refusals"]
        assert (entry["layer"], entry["rule_id"]) == ("2.78:guards", "no_drop:no_drop")

    def test_a_shadow_binding_that_raises_records(self, tmp_path: Path) -> None:
        class Broken:
            def check_call(self, call: GuardCall) -> GuardResult:
                raise RuntimeError("bug")

        audit = tmp_path / "audit.jsonl"
        policy = SecurityPolicy(
            allowed_tools=["*"], guards=(GuardBinding(Broken(), id="b", mode="shadow"),)
        )
        assert _tool(policy, AirlockConfig(audit_log_path=audit))(sql="x") == "ran"
        (entry,) = _records(audit)[0]["shadow_refusals"]
        assert entry["block_reason"] == "policy_indeterminate"
        assert entry["rule_id"] == "guard_error:b"

    def test_a_warn_mode_sink_guard_records(self, tmp_path: Path) -> None:
        audit = tmp_path / "audit.jsonl"
        guard = ToolArgSinkGuard(shell_args=frozenset({"sql"}), mode="warn")
        policy = SecurityPolicy(allowed_tools=["*"], tool_arg_sink_guard=guard)
        assert _tool(policy, AirlockConfig(audit_log_path=audit))(sql="x; id") == "ran"
        (entry,) = _records(audit)[0]["shadow_refusals"]
        assert (entry["layer"], entry["block_reason"]) == ("2.75:tool_arg_sinks", "tool_arg_sink")
