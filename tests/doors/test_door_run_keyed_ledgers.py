"""The per-run state ``@Airlock`` keeps by session outside the run itself, the amplification
budget's ledger (step 2.8) and the action-contradiction gate's trip (step 2.6), is kept by
a door run's key (``doors.runs.guard_key``): two principals naming one session have two
runs, so neither spends nor trips the other's."""

from __future__ import annotations

from typing import Any

from agent_airlock import SecurityPolicy
from agent_airlock.action_contradiction_gate import ActionContradictionGate
from agent_airlock.amplification import AmplificationBudget
from agent_airlock.doors.engine import DecisionEngine

SCHEMA = {"type": "object", "properties": {"x": {"type": "string"}}}


def _says(
    engine: DecisionEngine,
    principal: str,
    tool: str = "read",
    metadata: dict[str, Any] | None = None,
    session: str = "S",
) -> str:
    verdict = engine.check(
        {
            "schema": "airlock.check/v1",
            "tool": {"name": tool, "input_schema": SCHEMA},
            "arguments": {"x": "v"},
            "context": {"session_id": session, "metadata": metadata or {}},
        },
        principal=principal,
    )
    return "allow" if verdict.decision == "allow" else str(verdict.block_reason)


class TestTheAmplificationLedger:
    def test_is_the_principals_session(self) -> None:
        budget = AmplificationBudget(baseline_calls_per_run=1, max_calls_per_run=2)
        engine = DecisionEngine(SecurityPolicy(allowed_tools=["*"], amplification_budget=budget))
        assert [_says(engine, "p2") for _ in range(3)][-1] != "allow"
        assert _says(engine, "p1") == "allow"
        assert _says(engine, "p2", session="T") == "allow"


class TestTheContradictionGate:
    def test_a_trip_is_the_principals_session(self) -> None:
        gate = ActionContradictionGate(
            signal_field_key="contradiction",
            privileged_sinks=("wipe",),
            session_key_kind="session_id",
        )
        engine = DecisionEngine(SecurityPolicy(allowed_tools=["*"], action_contradiction_gate=gate))
        assert _says(engine, "p2", metadata={"contradiction": True}) == "allow"
        assert _says(engine, "p2", tool="wipe") != "allow"
        assert _says(engine, "p1", tool="wipe") == "allow"
