"""A gateway call whose session names an identity, and how long a halt lasts.

LiteLLM's guardrail names a call's session after its virtual key when the request names no
session of its own, and ContextForge's plugin after the user: an identity that every run
made with it shares. Such a call is decided in a run of its own, as 1.3.9 decided every
door call: nothing it does halts or carries to another call. A request that names its own
session (LiteLLM's ``x-litellm-session-id`` or MCP's ``mcp-session-id``) belongs to that
session's run under its key. A halted run in a door's store is dropped a day after the halt
was set, however often it is used since.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from agent_airlock import SecurityPolicy
from agent_airlock.audit_summary import iter_audit_records
from agent_airlock.config import AirlockConfig
from agent_airlock.doors import runs
from agent_airlock.doors.engine import DecisionEngine
from agent_airlock.doors.runs import RunStore
from agent_airlock.run_guard import RunGuard

from .test_door_refusals_halt_the_run import _caller, _key_tenant, _litellm, _through_litellm

READ = {"type": "object", "properties": {"x": {"type": "string"}}, "required": ["x"]}
GUARDED = SecurityPolicy(
    allowed_tools=["*"],
    denied_tools=["delete_repo"],
    run_guard=RunGuard(irreversible_tools=["delete_repo"]),
)
KEY = "9f2c" + "0" * 36


def _check(engine: DecisionEngine, tool: str, session: str | None, **kwargs: Any) -> str:
    context: dict[str, Any] = {} if session is None else {"session_id": session}
    verdict = engine.check(
        {
            "schema": "airlock.check/v1",
            "tool": {"name": tool, "input_schema": READ},
            "arguments": {"x": "v"},
            "context": context,
        },
        **kwargs,
    )
    return "allow" if verdict.decision == "allow" else str(verdict.rule_id)


class TestASessionNamingAnIdentity:
    def test_is_decided_in_a_run_of_its_own(self, tmp_path: Path) -> None:
        engine = DecisionEngine(GUARDED, state_dir=tmp_path / "s")
        refused = _check(engine, "delete_repo", "litellm-key:k", session_names_identity=True)
        assert refused != "allow"  # refused, and an irreversible tool's refusal halts its run
        assert _check(engine, "read", "litellm-key:k", session_names_identity=True) == "allow"
        assert len(engine._runs) == 0

    def test_a_session_naming_a_run_is_halted_as_before(self, tmp_path: Path) -> None:
        engine = DecisionEngine(GUARDED, state_dir=tmp_path / "s")
        assert _check(engine, "delete_repo", "s1") != "allow"
        assert _check(engine, "read", "s1") == "run_halted"

    def test_still_keys_the_effect_guards_records(self, tmp_path: Path) -> None:
        from agent_airlock.effect_guard import EffectGuard

        engine = DecisionEngine(
            SecurityPolicy(allowed_tools=["*"], effect_guard=EffectGuard()),
            state_dir=tmp_path / "s",
        )

        def send(session: str) -> str:
            verdict = engine.check(
                {
                    "schema": "airlock.check/v1",
                    "tool": {"name": "send", "input_schema": READ},
                    "arguments": {"x": "v"},
                    "context": {"session_id": session, "tool_call_id": "tu-1"},
                },
                session_names_identity=True,
            )
            return "allow" if verdict.decision == "allow" else str(verdict.rule_id)

        assert send("litellm-key:a") == "allow"
        assert send("litellm-key:a") == "effect_replayed"
        # The record is the principal's: another session of it is refused, whatever it names
        # (the LiteLLM guardrail keeps each key apart as a tenant of its own).
        assert send("litellm-key:b") == "door_replay_not_admitted"

    def test_keys_the_session_scoped_guards_per_principal(self, tmp_path: Path) -> None:
        from agent_airlock.sequence_guard import SequenceGuard

        guard = SequenceGuard(
            mode="declared",
            dag={"__entry__": ["read"], "read": ["send"]},
            session_key_kind="session_id",
        )
        engine = DecisionEngine(
            SecurityPolicy(allowed_tools=["*"], sequence_guard=guard), state_dir=tmp_path / "s"
        )

        def call(tool: str, principal: str) -> str:
            return _check(engine, tool, "user:x", principal=principal, session_names_identity=True)

        assert call("read", "alice") == "allow"
        assert call("send", "bob") != "allow"  # bob's trace has no read
        assert call("send", "alice") == "allow"  # the trace carries across alice's calls

    def test_a_refusal_before_the_gates_halts_no_run(self, tmp_path: Path) -> None:
        guard = RunGuard(detect_loops=False, irreversible_tools=["wipe"])
        engine = DecisionEngine(
            SecurityPolicy(allowed_tools=["*"], run_guard=guard), state_dir=tmp_path / "s"
        )
        unreadable = engine.check(
            {
                "schema": "airlock.check/v1",
                "tool": {"name": "wipe", "input_schema": READ},
                "arguments": {"x": "v", "X": "w"},  # two keys equal under casefold
                "context": {"session_id": "user:x"},
            },
            session_names_identity=True,
        )
        assert unreadable.decision == "deny"  # an irreversible tool's refusal halts its run
        assert _check(engine, "wipe", "user:x", session_names_identity=True) == "allow"
        assert len(engine._runs) == 0

    def test_a_request_naming_no_identity_is_decided_in_a_run_of_its_own(
        self, tmp_path: Path
    ) -> None:
        engine = DecisionEngine(GUARDED, state_dir=tmp_path / "s")
        assert _check(engine, "delete_repo", None, session_names_identity=True) == "delete_repo"
        assert _check(engine, "read", None, session_names_identity=True) == "allow"
        assert _check(engine, "read", None) == "policy_violation"  # a door's runless call
        assert len(engine._runs) == 0


class TestLiteLLMsSession:
    def test_a_key_with_no_session_is_never_halted_by_the_engine(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        engine = DecisionEngine(GUARDED, agent_id="litellm", state_dir=tmp_path / "s")
        guardrail = _litellm(engine, monkeypatch)
        assert "AIRLOCK_BLOCK" in _through_litellm(guardrail, "delete_repo", READ, {"x": "v"}, KEY)
        assert _through_litellm(guardrail, "read", READ, {"x": "v"}, KEY) == "allow"
        assert len(engine._runs) == 0

    @pytest.mark.parametrize("header", ["x-litellm-session-id", "mcp-session-id", "MCP-Session-Id"])
    def test_a_session_the_request_names_is_halted(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, header: str
    ) -> None:
        engine = DecisionEngine(GUARDED, agent_id="litellm", state_dir=tmp_path / "s")
        guardrail = _litellm(engine, monkeypatch)
        one = {header: "conv-1"}
        assert "AIRLOCK_BLOCK" in _through_litellm(
            guardrail, "delete_repo", READ, {"x": "v"}, KEY, one
        )
        assert "halted" in _through_litellm(guardrail, "read", READ, {"x": "v"}, KEY, one)
        other = {header: "conv-2"}
        assert _through_litellm(guardrail, "read", READ, {"x": "v"}, KEY, other) == "allow"
        assert _through_litellm(guardrail, "read", READ, {"x": "v"}, KEY) == "allow"
        assert _through_litellm(guardrail, "read", READ, {"x": "v"}, "e" * 40, one) == "allow"

    def test_a_call_with_no_key_is_decided_in_a_run_of_its_own(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        engine = DecisionEngine(
            SecurityPolicy(allowed_tools=["*"], run_guard=RunGuard()),
            agent_id="litellm",
            state_dir=tmp_path / "s",
        )
        guardrail = _litellm(engine, monkeypatch)
        assert _through_litellm(guardrail, "read", READ, {"x": "v"}, "") == "allow"

    def test_one_keys_halts_never_refuse_anothers_session(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        engine = DecisionEngine(
            SecurityPolicy(allowed_tools=["*"], run_guard=RunGuard()),
            agent_id="litellm",
            state_dir=tmp_path / "s",
            _runs=RunStore(max_held_per_principal=2),
        )
        guardrail = _litellm(engine, monkeypatch)
        attacker, victim = "a" * 40, "v" * 40
        for session in ("a-1", "a-2"):  # one unreadable call halts each session
            sent = {"mcp-session-id": session}
            assert "AIRLOCK_BLOCK" in _through_litellm(
                guardrail, "read", READ, ["x"], attacker, sent
            )
        third = _through_litellm(
            guardrail, "read", READ, {"x": "v"}, attacker, {"mcp-session-id": "a-3"}
        )
        assert "no new session" in third  # the attacker's own halts fill its bound
        victims = {"mcp-session-id": "v-1"}
        assert _through_litellm(guardrail, "read", READ, {"x": "v"}, victim, victims) == "allow"
        assert {key[0] for key in engine._runs._order} == {
            _key_tenant(attacker),
            _key_tenant(victim),
        }

    def test_one_keys_session_state_never_reaches_another_keys_session(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from agent_airlock.doors.runs import guard_key

        engine = DecisionEngine(
            SecurityPolicy(
                allowed_tools=["*"], run_guard=RunGuard(loop_repeats=3, max_loop_period=1)
            ),
            agent_id="litellm",
            state_dir=tmp_path / "s",
        )
        guardrail = _litellm(engine, monkeypatch)
        same = {"mcp-session-id": "s"}  # two keys' clients naming one session
        polls = [
            _through_litellm(guardrail, "read", READ, {"x": "v"}, "a" * 40, same) for _ in range(3)
        ]
        assert "AIRLOCK_BLOCK" in polls[-1]  # key a's loop
        assert _through_litellm(guardrail, "read", READ, {"x": "v"}, "b" * 40, same) == "allow"
        for key in ("a" * 40, "b" * 40):
            tenant = _key_tenant(key)
            assert (tenant, "s") in engine._runs._order
            assert engine._runs.run(tenant, "s")._door_session_key == guard_key(tenant, "s")

    def test_each_keys_effect_records_are_its_own(self, tmp_path: Path) -> None:
        from agent_airlock.effect_guard import EffectGuard

        audit = tmp_path / "audit.jsonl"
        engine = DecisionEngine(
            SecurityPolicy(allowed_tools=["*"], effect_guard=EffectGuard()),
            agent_id="litellm",
            state_dir=tmp_path / "s",
            config=AirlockConfig(audit_log_path=audit),
        )

        def send(tenant: str, session: str) -> str:
            verdict = engine.check(
                {
                    "schema": "airlock.check/v1",
                    "tool": {"name": "send", "input_schema": READ},
                    "arguments": {"x": "v"},
                    "context": {"session_id": session, "tool_call_id": "tu-1"},
                },
                tenant=tenant,
            )
            return "allow" if verdict.decision == "allow" else str(verdict.rule_id)

        assert send("litellm-key:a", "s") == "allow"
        assert send("litellm-key:b", "s") == "allow"  # another key's id is its own
        assert send("litellm-key:a", "t") == "door_replay_not_admitted"
        records = [r for r in iter_audit_records(audit) if r.get("tool_name") == "send"]
        assert records and {r["agent_id"] for r in records} == {"litellm"}  # the identity

    def test_litellms_own_session_header_comes_first(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from agent_airlock.integrations.litellm_guardrail import _key_session

        _litellm(
            DecisionEngine(SecurityPolicy(allowed_tools=["*"]), state_dir=tmp_path), monkeypatch
        )
        caller, tenant = _caller(KEY), _key_tenant(KEY)
        headers = {"mcp-session-id": "mcp", "x-litellm-session-id": "own"}
        data = {"metadata": {"headers": headers}}
        assert _key_session(data, caller) == (tenant, "own")
        assert _key_session({}, caller) == (tenant, None)
        # (1.3.11) a call with no caller names no session: it is decided in a run of its own
        assert _key_session(data) == (None, None)
        blank = {"metadata": {"headers": {"mcp-session-id": " "}}}
        assert _key_session(blank, caller) == (tenant, None)

    def test_a_long_session_is_named_by_its_digest(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from agent_airlock.integrations.litellm_guardrail import _key_session

        _litellm(
            DecisionEngine(SecurityPolicy(allowed_tools=["*"]), state_dir=tmp_path), monkeypatch
        )
        caller = _caller(KEY)

        def named(value: str) -> str | None:
            data = {"metadata": {"headers": {"mcp-session-id": value}}}
            return _key_session(data, caller)[1]

        long_one, long_two = "a" * 300, "a" * 299 + "b"
        assert named(long_one) != named(long_two)
        assert all(len(named(value) or "") <= 256 for value in (long_one, "\U0001f600" * 200))


class TestContextForgesUser:
    SCHEMA = {"type": "object", "properties": {"path": {"type": "string"}}, "required": ["path"]}

    def _invoke(self, engine: DecisionEngine, tool: str) -> dict[str, Any]:
        from agent_airlock.doors.contextforge import invoke_hook

        record = {"name": tool, "original_name": tool, "input_schema": self.SCHEMA}
        context = {
            "state": {},
            "global_context": {"request_id": "r", "user": "alice", "metadata": {"tool": record}},
        }
        payload = {"name": tool, "args": {"path": "/srv/a"}}
        return invoke_hook(engine, "tool_pre_invoke", "AirlockPolicy", payload, context)

    def test_a_call_with_no_user_is_decided_in_a_run_of_its_own(self, tmp_path: Path) -> None:
        from agent_airlock.doors.contextforge import invoke_hook

        engine = DecisionEngine(
            SecurityPolicy(allowed_tools=["*"], run_guard=RunGuard()), state_dir=tmp_path / "s"
        )
        record = {"name": "read", "original_name": "read", "input_schema": self.SCHEMA}
        context = {"state": {}, "global_context": {"request_id": "r", "metadata": {"tool": record}}}
        payload = {"name": "read", "args": {"path": "/srv/a"}}
        answer = invoke_hook(engine, "tool_pre_invoke", "AirlockPolicy", payload, context)
        assert answer["result"] == {"continue_processing": True}

    def test_a_users_calls_are_never_halted_by_the_engine(self, tmp_path: Path) -> None:
        engine = DecisionEngine(GUARDED, state_dir=tmp_path / "s")
        refused = self._invoke(engine, "delete_repo")["result"]
        assert refused["continue_processing"] is False
        assert self._invoke(engine, "read")["result"] == {"continue_processing": True}
        assert len(engine._runs) == 0


class TestAHaltsLifetime:
    def test_counts_from_when_it_was_set(self) -> None:
        now = [0.0]
        store = RunStore(clock=lambda: now[0])
        store.run("p", "s").halt("stop")
        for hour in range(1, 24):
            now[0] = hour * 3600.0
            assert store.run("p", "s").halted  # used every hour, still halted
        now[0] = runs.KEPT_SECONDS
        assert not store.run("p", "s").halted  # a day after the halt: a new run

    def test_an_unhalted_run_in_use_is_kept(self) -> None:
        now = [0.0]
        store = RunStore(clock=lambda: now[0])
        first = store.run("p", "s")
        for half_hour in range(1, 60):
            now[0] = half_hour * 1800.0
            assert store.run("p", "s") is first

    def test_a_sweep_drops_a_halted_run_past_its_day(self) -> None:
        now = [0.0]
        store = RunStore(clock=lambda: now[0])
        store.run("p", "s").halt("stop")
        now[0] = runs.KEPT_SECONDS - 1
        store.run("p", "s")  # used a second before the day is out
        now[0] = runs.KEPT_SECONDS + 60
        store.run("p", "other")  # a sweep runs
        assert len(store) == 1

    def test_a_principal_whose_runs_were_all_halted_a_day_ago_gets_a_new_one(self) -> None:
        now = [0.0]
        store = RunStore(clock=lambda: now[0], max_per_principal=2)
        for session in ("a", "b"):
            store.run("p", session).halt("stop")
        now[0] = runs.KEPT_SECONDS - 30
        for session in ("a", "b"):
            store.run("p", session)  # in use, so not idle
        now[0] = runs.KEPT_SECONDS + 1
        assert not store.run("p", "c").halted  # not refused as RunsFull

    def test_a_halt_is_timed_by_the_stores_clock(self) -> None:
        now = [5.0]
        store = RunStore(clock=lambda: now[0])
        run = store.run("p", "s")
        now[0] = 7.0
        run.halt("stop")
        now[0] = 9.0
        run.halt("again")
        assert run._run_state.halted_at == 7.0
