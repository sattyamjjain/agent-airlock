"""The per-run state ``@Airlock`` keeps by session outside the run itself, the amplification
budget's ledger (step 2.8) and the action-contradiction gate's trip (step 2.6), is kept by
a door's key (``doors.runs.guard_key``): two principals naming one session have two runs,
so neither spends nor trips the other's, and a door's calls naming no session are kept
under their principal's own key. An in-process adapter's engine keeps ``@Airlock``'s."""

from __future__ import annotations

from typing import Any

from agent_airlock import AirlockContext, SecurityPolicy
from agent_airlock.action_contradiction_gate import ActionContradictionGate
from agent_airlock.amplification import AmplificationBudget
from agent_airlock.core import _share_run_state
from agent_airlock.doors.engine import DecisionEngine
from agent_airlock.doors.runs import guard_key

SCHEMA = {"type": "object", "properties": {"x": {"type": "string"}}}


def _says(
    engine: DecisionEngine,
    principal: str,
    tool: str = "read",
    metadata: dict[str, Any] | None = None,
    session: str | None = "S",
) -> str:
    context: dict[str, Any] = {"metadata": metadata or {}}
    if session is not None:
        context["session_id"] = session
    verdict = engine.check(
        {
            "schema": "airlock.check/v1",
            "tool": {"name": tool, "input_schema": SCHEMA},
            "arguments": {"x": "v"},
            "context": context,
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


def _seeing_gate(seen: list[str]) -> ActionContradictionGate:
    class _Seeing(ActionContradictionGate):
        def check_action(
            self,
            *,
            context: Any,
            tool_name: str,
            session_key: str,
            args_digest: str | None = None,
        ) -> Any:
            seen.append(session_key)
            return super().check_action(
                context=context,
                tool_name=tool_name,
                session_key=session_key,
                args_digest=args_digest,
            )

    return _Seeing(
        signal_field_key="contradiction",
        privileged_sinks=("wipe",),
        session_key_kind="session_id",
    )


class TestACallNamingNoSession:
    def test_does_not_spend_another_principals_budget(self) -> None:
        budget = AmplificationBudget(baseline_calls_per_run=1, max_calls_per_run=2)
        engine = DecisionEngine(SecurityPolicy(allowed_tools=["*"], amplification_budget=budget))
        assert [_says(engine, "p2", session=None) for _ in range(3)][-1] != "allow"
        assert _says(engine, "p1", session=None) == "allow"
        assert _says(engine, "p2", session="T") == "allow"

    def test_does_not_trip_another_principals_gate(self) -> None:
        gate = ActionContradictionGate(
            signal_field_key="contradiction",
            privileged_sinks=("wipe",),
            session_key_kind="session_id",
        )
        engine = DecisionEngine(SecurityPolicy(allowed_tools=["*"], action_contradiction_gate=gate))
        assert _says(engine, "p2", metadata={"contradiction": True}, session=None) == "allow"
        assert _says(engine, "p2", tool="wipe", session=None) != "allow"
        assert _says(engine, "p1", tool="wipe", session=None) == "allow"

    def test_keys_the_gates_on_the_principals_own_key(self) -> None:
        seen: list[str] = []
        engine = DecisionEngine(
            SecurityPolicy(allowed_tools=["*"], action_contradiction_gate=_seeing_gate(seen))
        )
        assert _says(engine, "p1", session=None) == "allow"
        assert _says(engine, "p2", session=None) == "allow"
        assert seen == [guard_key("p1", None), guard_key("p2", None)]
        assert guard_key("p1", None) not in {guard_key("p1", ""), guard_key(None, "p1")}

    def test_an_adapters_engine_keeps_airlocks_keying(self) -> None:
        seen: list[str] = []
        engine = DecisionEngine(
            SecurityPolicy(allowed_tools=["*"], action_contradiction_gate=_seeing_gate(seen)),
            door_session_guards=False,
        )
        assert _says(engine, "p1", session=None) == "allow"
        assert seen == ["p1"]


def _runless_door_call(principal: str) -> AirlockContext[None]:
    door: AirlockContext[None] = AirlockContext(
        agent_id=principal, metadata={"contradiction": True}
    )
    door._not_a_run = True
    door._door_session_key = guard_key(principal, None)
    return door


class TestARunlessDoorCallContext:
    def test_lends_its_metadata_and_key_and_no_run_state(self) -> None:
        door = _runless_door_call("p1")
        call: AirlockContext[None] = AirlockContext(
            agent_id="p1", metadata={"own": 1, "contradiction": False}
        )
        with door:
            assert _share_run_state(call) is None
        assert call.metadata == {"contradiction": False, "own": 1}
        bare: AirlockContext[None] = AirlockContext(agent_id="p1")
        with door:
            _share_run_state(bare)
        assert bare.metadata == {"contradiction": True}
        assert call._door_session_key == guard_key("p1", None)
        assert call._run_state is not door._run_state

    def test_lends_nothing_to_a_call_naming_another_agent(self) -> None:
        call: AirlockContext[None] = AirlockContext(agent_id="p2")
        with _runless_door_call("p1"):
            assert _share_run_state(call) is None
        assert (call.metadata, call._door_session_key) == ({}, None)
