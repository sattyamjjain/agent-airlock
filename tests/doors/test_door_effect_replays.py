"""A door's effect guard (``SecurityPolicy.effect_guard``) admits a ``tool_call_id`` once
per principal and session, and names a retry a replay only when the engine admitted that
call: a call that was asked about, or that a door refused after the gates, never ran, so
its retry is a first attempt. A refused replay has one audit record, as every refusal.
The engine keeps what it admitted with the run (``doors/runs.py``), and a door gives the
effect guard's records back when the run is dropped."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from agent_airlock import AirlockConfig, SecurityPolicy
from agent_airlock.audit_summary import iter_audit_records
from agent_airlock.doors import runs
from agent_airlock.doors.engine import DecisionEngine
from agent_airlock.doors.hosts import HOSTS, decide_hook
from agent_airlock.effect_guard import EffectGuard, SQLiteEffectStore
from agent_airlock.honeypot import BlockStrategy, HoneypotConfig
from agent_airlock.integrations._engine_hooks import ToolCallGate

SCHEMA = {"type": "object", "properties": {"to": {"type": "string"}}, "required": ["to"]}


def _engine(tmp_path: Path, policy: SecurityPolicy | None = None, **kwargs: Any) -> DecisionEngine:
    return DecisionEngine(
        policy or SecurityPolicy(allowed_tools=["*"], effect_guard=EffectGuard()),
        state_dir=tmp_path / "state",
        **kwargs,
    )


def _says(
    engine: DecisionEngine,
    call_id: str,
    principal: str = "alice",
    session: str | None = "s1",
    schema: dict[str, Any] = SCHEMA,
    arguments: dict[str, Any] | None = None,
) -> str:
    context: dict[str, Any] = {"tool_call_id": call_id}
    if session is not None:
        context["session_id"] = session
    verdict = engine.check(
        {
            "schema": "airlock.check/v1",
            "tool": {"name": "send_email", "input_schema": schema},
            "arguments": arguments or {"to": "x"},
            "context": context,
        },
        principal=principal,
    )
    return verdict.decision if verdict.decision != "deny" else str(verdict.rule_id)


class TestWhoseCallIdItIs:
    def test_another_principals_call_id_is_its_own_first_attempt(self, tmp_path: Path) -> None:
        engine = _engine(tmp_path)
        assert _says(engine, "c1", "alice") == "allow"
        assert _says(engine, "c1", "bob", "s9") == "allow"
        assert _says(engine, "c1", "bob", "s9") == "effect_replayed"
        assert _says(engine, "c1", "alice") == "effect_replayed"

    def test_another_sessions_call_id_is_its_own_first_attempt(self, tmp_path: Path) -> None:
        engine = _engine(tmp_path)
        assert _says(engine, "c1", session="s1") == "allow"
        assert _says(engine, "c1", session="s2") == "allow"
        assert _says(engine, "c1", session=None) == "allow"
        assert _says(engine, "c1", session=None) == "effect_replayed"

    def test_a_record_this_door_did_not_admit_is_not_called_a_replay(self, tmp_path: Path) -> None:
        policy = SecurityPolicy(allowed_tools=["*"], effect_guard=EffectGuard())
        first, restarted = _engine(tmp_path, policy), _engine(tmp_path, policy)
        assert _says(first, "c1") == "allow"
        assert _says(restarted, "c1") == "door_replay_not_admitted"

    def test_the_record_is_kept_under_the_principal_and_session(self, tmp_path: Path) -> None:
        store = SQLiteEffectStore(tmp_path / "effects.db")
        policy = SecurityPolicy(allowed_tools=["*"], effect_guard=EffectGuard(store=store))
        assert _says(_engine(tmp_path, policy), "c1") == "allow"
        assert store.get("c1") is None
        assert store.get(runs_scoped("alice", "s1", "c1")) is not None


def runs_scoped(principal: str, session: str | None, call_id: str) -> str:
    import json

    return json.dumps([runs.effect_scope(principal, session), call_id])


def _verdict(engine: DecisionEngine, call_id: str, tool: str = "send_email") -> Any:
    return engine.check(
        {
            "schema": "airlock.check/v1",
            "tool": {"name": tool, "input_schema": SCHEMA},
            "arguments": {"to": "x"},
            "context": {"tool_call_id": call_id, "session_id": "s1"},
        },
        principal="alice",
    )


class TestTheNotAdmittedAnswers:
    """A replay the effect guard refuses is a policy violation, named for what the door
    knows of the first attempt; ``door_not_admitted`` keeps its own meaning, a call the
    proxy saw neither admitted nor refused."""

    def test_a_replay_this_engine_admitted_is_effect_replayed(self, tmp_path: Path) -> None:
        engine = _engine(tmp_path)
        assert _verdict(engine, "c1").decision == "allow"
        replay = _verdict(engine, "c1")
        assert (replay.rule_id, replay.block_reason) == ("effect_replayed", "policy_violation")
        assert (replay.policy_layer, replay.retryable) == ("6.5:effect_guard", False)

    def test_a_replay_of_a_record_it_did_not_admit_has_its_own_rule(self, tmp_path: Path) -> None:
        policy = SecurityPolicy(allowed_tools=["*"], effect_guard=EffectGuard())
        first, restarted = _engine(tmp_path, policy), _engine(tmp_path, policy)
        assert _verdict(first, "c1").decision == "allow"
        replay = _verdict(restarted, "c1")
        assert replay.rule_id == "door_replay_not_admitted"
        assert replay.block_reason == "policy_violation"
        assert (replay.policy_layer, replay.retryable) == ("6.5:effect_guard", False)

    def test_a_call_answered_by_a_honeypot_is_not_admitted(self, tmp_path: Path) -> None:
        engine = _engine(
            tmp_path,
            SecurityPolicy(allowed_tools=["read"], effect_guard=EffectGuard()),
            config=AirlockConfig(honeypot_config=HoneypotConfig(strategy=BlockStrategy.HONEYPOT)),
        )
        verdict = _verdict(engine, "c1")
        assert verdict.decision == "deny"
        assert (verdict.rule_id, verdict.block_reason) == (
            "door_not_admitted",
            "policy_indeterminate",
        )


class TestACallThatDidNotRun:
    def test_refused_after_the_gates_is_retried_as_a_first_attempt(self, tmp_path: Path) -> None:
        engine = _engine(tmp_path)
        listed = dict(SCHEMA, enum=[{"to": "a"}])
        assert _says(engine, "c7", schema=listed) == "contract"
        assert _says(engine, "c7", schema=listed) == "contract"
        assert _says(engine, "c7", schema=listed, arguments={"to": "a"}) == "allow"

    def test_asked_about_is_asked_again(self, tmp_path: Path) -> None:
        policy = SecurityPolicy(
            allowed_tools=["*"],
            escalate_tools={"send_email": "a person approves sends"},
            effect_guard=EffectGuard(),
        )
        engine = _engine(tmp_path, policy)
        assert _says(engine, "k1") == "ask"
        assert _says(engine, "k1") == "ask"

    def test_asked_about_through_an_adapter_is_asked_again(self) -> None:
        policy = SecurityPolicy(
            allowed_tools=["*"],
            escalate_tools={"send": "a person approves sends"},
            effect_guard=EffectGuard(),
        )
        gate = ToolCallGate(policy, host="strands", agent_id="a", defer_to_host=True)
        first = gate.check("send", SCHEMA, {"to": "x"}, tool_call_id="tu-1", session_id="s")
        again = gate.check("send", SCHEMA, {"to": "x"}, tool_call_id="tu-1", session_id="s")
        assert (first.decision, again.decision) == ("ask", "ask")

    def test_refused_by_the_hook_door_itself_is_retried_as_a_first_attempt(
        self, tmp_path: Path
    ) -> None:
        engine = _engine(tmp_path)
        patch = "*** Begin Patch\n*** Add File: /w/a.txt\n+x\n*** End Patch"

        def hook(tool_input: dict[str, Any]) -> int:
            payload = {
                "hook_event_name": "PreToolUse",
                "tool_name": "apply_patch",
                "tool_input": tool_input,
                "session_id": "S",
                "tool_use_id": "tu-9",
                "cwd": "/w",
            }
            return decide_hook(engine, HOSTS["codex"], payload).exit_code

        assert hook({"command": patch, "files": ["/w/b.txt"]}) == 2  # door_derived_argument
        assert hook({"command": patch}) == 0
        assert hook({"command": patch}) == 2  # now a replay


class TestARefusedReplay:
    def test_has_one_audit_record_that_says_so(self, tmp_path: Path) -> None:
        audit = tmp_path / "audit.jsonl"
        blocked: list[str] = []
        config = AirlockConfig(
            audit_log_path=audit, on_blocked=lambda name, reason, _ctx: blocked.append(name)
        )
        engine = _engine(tmp_path, config=config)
        assert _says(engine, "c1") == "allow"
        before = len(list(iter_audit_records(audit)))
        assert _says(engine, "c1") == "effect_replayed"
        records = list(iter_audit_records(audit))[before:]
        assert len(records) == 1
        record = records[0]
        assert record["blocked"] is True and record["session_id"] == "s1"
        assert (record["rule_id"], record["policy_layer"]) == (
            "effect_replayed",
            "6.5:effect_guard",
        )
        assert blocked == ["send_email"]

    def test_through_an_adapter_is_refused_by_name(self) -> None:
        gate = ToolCallGate(
            SecurityPolicy(allowed_tools=["*"], effect_guard=EffectGuard()), host="t", agent_id="a"
        )
        assert (
            gate.check("send", SCHEMA, {"to": "x"}, tool_call_id="tu-1", session_id="s").decision
            == "allow"
        )
        again = gate.check("send", SCHEMA, {"to": "x"}, tool_call_id="tu-1", session_id="s")
        assert (again.decision, again.rule_id, again.retryable) == (
            "deny",
            "effect_replayed",
            False,
        )


class TestTheRecordsLifetime:
    def test_a_dropped_run_gives_its_records_back(self, tmp_path: Path) -> None:
        guard = EffectGuard()
        engine = _engine(tmp_path, SecurityPolicy(allowed_tools=["*"], effect_guard=guard))
        assert _says(engine, "c1") == "allow" and _says(engine, "c2") == "allow"
        assert len(guard.store._records) == 2  # type: ignore[attr-defined]
        engine.end_run("s1", principal="alice")
        assert len(guard.store._records) == 0  # type: ignore[attr-defined]
        assert _says(engine, "c1") == "allow"  # a new run: a first attempt

    def test_a_run_keeps_at_most_its_bound(self, tmp_path: Path) -> None:
        guard = EffectGuard()
        engine = _engine(tmp_path, SecurityPolicy(allowed_tools=["*"], effect_guard=guard))
        for index in range(runs.MAX_EFFECTS_PER_RUN + 5):
            assert _says(engine, f"c{index}") == "allow"
        assert len(guard.store._records) == runs.MAX_EFFECTS_PER_RUN  # type: ignore[attr-defined]
        assert _says(engine, "c0") == "allow"  # fell out: a first attempt
        assert _says(engine, f"c{runs.MAX_EFFECTS_PER_RUN + 4}") == "effect_replayed"

    def test_calls_in_no_run_are_bounded_too(self, tmp_path: Path) -> None:
        guard = EffectGuard()
        engine = _engine(tmp_path, SecurityPolicy(allowed_tools=["*"], effect_guard=guard))
        for index in range(runs.MAX_EFFECTS_PER_RUN + 5):
            _says(engine, f"c{index}", session=None)
        assert len(guard.store._records) == runs.MAX_EFFECTS_PER_RUN  # type: ignore[attr-defined]

    def test_the_groups_of_calls_in_no_run_are_bounded(self) -> None:
        given_back: list[str] = []

        class Ticket:
            def __init__(self, name: str) -> None:
                self.name = name

            def released(self) -> None:
                given_back.append(self.name)

        store = runs.RunStore(max_runs=1)
        store.keep_effect("alice", None, "c1", Ticket("alice"))
        assert store.admitted("alice", None, "c1") and given_back == []
        store.keep_effect("bob", None, "c1", Ticket("bob"))
        assert not store.admitted("alice", None, "c1") and given_back == ["alice"]

    def test_a_check_that_failed_after_the_call_gives_its_record_back(
        self, tmp_path: Path, monkeypatch: Any
    ) -> None:
        from agent_airlock.doors.contract import ToolContract

        guard = EffectGuard()
        engine = _engine(tmp_path, SecurityPolicy(allowed_tools=["*"], effect_guard=guard))

        def broken(*_args: Any, **_kwargs: Any) -> Any:
            raise RuntimeError("boom")

        with monkeypatch.context() as patched:
            patched.setattr(ToolContract, "to_wire", broken)
            assert _says(engine, "c1") == "door_error"
        assert len(guard.store._records) == 0  # type: ignore[attr-defined]
        assert _says(engine, "c1") == "allow"

    def test_an_adapter_leaves_the_records_as_airlock_does(self) -> None:
        guard = EffectGuard()
        gate = ToolCallGate(
            SecurityPolicy(allowed_tools=["*"], effect_guard=guard), host="t", agent_id="a"
        )
        gate.check("send", SCHEMA, {"to": "x"}, tool_call_id="tu-1", session_id="s")
        gate.engine.end_run("s")
        assert guard.store.get("tu-1") is not None  # type: ignore[attr-defined]
