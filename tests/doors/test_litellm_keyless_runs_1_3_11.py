"""1.3.11: a LiteLLM call that names no caller is decided in a run of its own.

The guardrail keeps each virtual key's runs apart (``litellm-key:<hash>``), and a keyed
request that names a session (``x-litellm-session-id``, else ``mcp-session-id``) belongs to
that session's run under its key. A request naming no key, user or team has no tenant
(``test_litellm_caller_identity_1_3_11`` covers a user or team with no key), so its session
header named a run that every such caller naming the same session shared: one caller's
refusal halted another's calls, and their calls counted toward one loop. Such a call now
ignores its session header, as the 1.3.10 notes say: it is decided in a run of its own, its
refusals are recorded and halt nothing, whatever session it names.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from agent_airlock import SecurityPolicy
from agent_airlock.doors.engine import DecisionEngine
from agent_airlock.run_guard import RunGuard

from .test_door_refusals_halt_the_run import _caller, _key_tenant, _litellm, _through_litellm

READ = {"type": "object", "properties": {"x": {"type": "string"}}, "required": ["x"]}
KEY = "9f2c" + "0" * 36
NO_KEY = ""


def _engine(tmp_path: Path, policy: SecurityPolicy) -> DecisionEngine:
    return DecisionEngine(policy, agent_id="litellm", state_dir=tmp_path / "s")


class TestAKeylessCall:
    @pytest.mark.parametrize("header", ["x-litellm-session-id", "mcp-session-id"])
    def test_halts_no_other_keyless_call_naming_its_session(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, header: str
    ) -> None:
        policy = SecurityPolicy(
            allowed_tools=["*"],
            denied_tools=["delete_repo"],
            run_guard=RunGuard(irreversible_tools=["delete_repo"]),
        )
        engine = _engine(tmp_path, policy)
        guardrail = _litellm(engine, monkeypatch)
        one = {header: "conv-1"}
        refused = _through_litellm(guardrail, "delete_repo", READ, {"x": "v"}, NO_KEY, one)
        assert "AIRLOCK_BLOCK" in refused
        assert _through_litellm(guardrail, "read", READ, {"x": "v"}, NO_KEY, one) == "allow"
        assert len(engine._runs) == 0

    def test_its_calls_count_toward_no_shared_loop(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        policy = SecurityPolicy(
            allowed_tools=["*"], run_guard=RunGuard(loop_repeats=3, max_loop_period=1)
        )
        engine = _engine(tmp_path, policy)
        guardrail = _litellm(engine, monkeypatch)
        same = {"mcp-session-id": "s"}
        polls = [
            _through_litellm(guardrail, "read", READ, {"x": "v"}, NO_KEY, same) for _ in range(4)
        ]
        assert polls == ["allow"] * 4
        assert len(engine._runs) == 0

    @pytest.mark.parametrize(
        ("schema", "arguments"),
        [(READ, ["x"]), ({"type": "object", "properties": {}}, {"x": "v"})],
        ids=["litellm_check_failed", "litellm_all_arguments_stripped"],
    )
    def test_the_guardrails_own_refusal_halts_nothing(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, schema: object, arguments: object
    ) -> None:
        policy = SecurityPolicy(
            allowed_tools=["transfer", "read"], run_guard=RunGuard(irreversible_tools=["transfer"])
        )
        engine = _engine(tmp_path, policy)
        guardrail = _litellm(engine, monkeypatch)
        one = {"mcp-session-id": "S1"}
        assert "AIRLOCK_BLOCK" in _through_litellm(
            guardrail, "transfer", schema, arguments, NO_KEY, one
        )
        assert _through_litellm(guardrail, "read", READ, {"x": "v"}, NO_KEY, one) == "allow"
        assert len(engine._runs) == 0

    def test_names_no_session(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        from agent_airlock.integrations.litellm_guardrail import _key_session

        _litellm(_engine(tmp_path, SecurityPolicy(allowed_tools=["*"])), monkeypatch)
        headers = {"mcp-session-id": "mcp", "x-litellm-session-id": "own"}
        assert _key_session({"metadata": {"headers": headers}}) == (None, None)
        assert _key_session({"metadata": {"headers": headers}}, _caller(NO_KEY)) == (None, None)


class TestAKeyedCallIsUnchanged:
    def test_a_session_it_names_is_halted_under_its_key(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        policy = SecurityPolicy(
            allowed_tools=["*"],
            denied_tools=["delete_repo"],
            run_guard=RunGuard(irreversible_tools=["delete_repo"]),
        )
        engine = _engine(tmp_path, policy)
        guardrail = _litellm(engine, monkeypatch)
        one = {"mcp-session-id": "conv-1"}
        assert "AIRLOCK_BLOCK" in _through_litellm(
            guardrail, "delete_repo", READ, {"x": "v"}, KEY, one
        )
        assert "halted" in _through_litellm(guardrail, "read", READ, {"x": "v"}, KEY, one)
        # a keyless call naming the same session is not in that key's run
        assert _through_litellm(guardrail, "read", READ, {"x": "v"}, NO_KEY, one) == "allow"
        assert engine._runs.run(_key_tenant(KEY), "conv-1").halted

    def test_its_calls_count_toward_its_sessions_loop(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        policy = SecurityPolicy(
            allowed_tools=["*"], run_guard=RunGuard(loop_repeats=3, max_loop_period=1)
        )
        engine = _engine(tmp_path, policy)
        guardrail = _litellm(engine, monkeypatch)
        same = {"mcp-session-id": "s"}
        polls = [_through_litellm(guardrail, "read", READ, {"x": "v"}, KEY, same) for _ in range(3)]
        assert "AIRLOCK_BLOCK" in polls[-1]

    def test_it_reads_its_session_header(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from agent_airlock.integrations.litellm_guardrail import _key_session

        _litellm(_engine(tmp_path, SecurityPolicy(allowed_tools=["*"])), monkeypatch)
        headers = {"mcp-session-id": "mcp", "x-litellm-session-id": "own"}
        data = {"metadata": {"headers": headers}}
        assert _key_session(data, _caller(KEY)) == (_key_tenant(KEY), "own")


class _Recorder:
    """Stands in for the engine module's logger (the stdlib shim's methods are read-only),
    keeping each event a method was called with."""

    def __init__(self) -> None:
        self.events: list[tuple[str, str, dict[str, object]]] = []

    def __getattr__(self, level: str) -> object:
        def log(event: str, **kw: object) -> None:
            self.events.append((level, event, kw))

        return log


def _hooked(guardrail: object, tool: str, auth: object, session: str) -> str:
    """One call as LiteLLM's MCP ``tools/call`` path hands it over (1.114.2): the caller on
    ``user_api_key_dict``, ``user_api_key_hash`` empty in the data."""
    import asyncio

    data = {
        "mcp_tool_name": tool,
        "mcp_arguments": {"x": "v"},
        "mcp_input_schema": READ,
        "user_api_key_hash": None,
        "metadata": {"headers": {"mcp-session-id": session}},
    }
    try:
        asyncio.run(guardrail.async_pre_call_hook(auth, None, data, "call_mcp_tool"))  # type: ignore[attr-defined]
    except Exception as exc:  # noqa: BLE001 - LiteLLM's refusal
        return str(exc)
    return "allow"


HASHED = "43b53901e1469bd75268ffbc35c6d9927badb376e0b829975797d34235dbc4a7"


class TestTheKeyOnTheHook:
    """1.3.11: LiteLLM's MCP ``tools/call`` path leaves ``user_api_key_hash`` empty and
    passes the caller on the hook's ``user_api_key_dict``; a userless call made with a key
    LiteLLM issued is kept under that key."""

    def test_the_key_names_the_tenant(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import hashlib

        from agent_airlock.integrations.litellm_guardrail import _tenant

        _litellm(_engine(tmp_path, SecurityPolicy(allowed_tools=["*"])), monkeypatch)
        # a tagged digest of the key whatever its shape (test_litellm_caller_identity_1_3_11)
        tag = b"agent-airlock/litellm-key\0"
        for key in (HASHED, "hashed-jwt-" + HASHED, "litellm-internal-service-key"):
            caller = _caller(key)
            digest = hashlib.sha256(tag + caller.api_key.encode()).hexdigest()[:32]
            assert _tenant(caller) == f"litellm-key:{digest}"

    def test_the_datas_hash_names_no_tenant(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from agent_airlock.integrations.litellm_guardrail import _key_session

        _litellm(_engine(tmp_path, SecurityPolicy(allowed_tools=["*"])), monkeypatch)
        assert _key_session({"user_api_key_hash": KEY}, _caller(HASHED))[0] == _key_tenant(HASHED)
        assert _key_session({"user_api_key_hash": KEY}, _caller(NO_KEY)) == (None, None)
        assert _key_session({"user_api_key_hash": KEY}) == (None, None)

    def test_a_refusal_halts_the_keys_session(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        policy = SecurityPolicy(
            allowed_tools=["*"],
            denied_tools=["delete_repo"],
            run_guard=RunGuard(irreversible_tools=["delete_repo"]),
        )
        guardrail = _litellm(_engine(tmp_path, policy), monkeypatch)
        a, b = _caller(HASHED), _caller("f" * 64)
        assert "AIRLOCK_BLOCK" in _hooked(guardrail, "delete_repo", a, "conv-1")
        assert "halted" in _hooked(guardrail, "read", a, "conv-1")
        # another key naming the same session is in a run of its own
        assert _hooked(guardrail, "read", b, "conv-1") == "allow"

    def test_its_calls_count_toward_its_sessions_loop(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        policy = SecurityPolicy(
            allowed_tools=["*"], run_guard=RunGuard(loop_repeats=3, max_loop_period=1)
        )
        guardrail = _litellm(_engine(tmp_path, policy), monkeypatch)
        polls = [_hooked(guardrail, "read", _caller(HASHED), "s") for _ in range(3)]
        assert polls[:2] == ["allow", "allow"] and "AIRLOCK_BLOCK" in polls[2]

    def test_no_key_is_written_as_sent(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        raw = "plain-master-key-not-hashed"
        audit = tmp_path / "audit.jsonl"
        monkeypatch.setenv("AIRLOCK_AUDIT_LOG_PATH", str(audit))
        policy = SecurityPolicy(
            allowed_tools=["*"],
            denied_tools=["delete_repo"],
            run_guard=RunGuard(irreversible_tools=["delete_repo"]),
        )
        guardrail = _litellm(_engine(tmp_path, policy), monkeypatch)
        _hooked(guardrail, "delete_repo", _caller(raw), "conv-1")
        assert "halted" in _hooked(guardrail, "read", _caller(raw), "conv-1")
        written = "".join(p.read_text() for p in tmp_path.rglob("*") if p.is_file())
        assert raw not in written


class TestAKeylessCallKeepsNoGuardState:
    """1.3.11: a call made with no key has session-scoped guard state of its own (the
    amplification ledger, the sequence trace, the contradiction flag), never stored in the
    stores keyed calls use: no keyless caller's calls count against another's, and a flood
    of keyless calls evicts no keyed run's state."""

    def test_one_callers_budget_refuses_no_other_keyless_caller(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from agent_airlock.amplification import AmplificationBudget

        policy = SecurityPolicy(
            allowed_tools=["*"], amplification_budget=AmplificationBudget(max_calls_per_run=3)
        )
        guardrail = _litellm(_engine(tmp_path, policy), monkeypatch)
        a = [_through_litellm(guardrail, "read", READ, {"x": "v"}, NO_KEY) for _ in range(4)]
        b = _through_litellm(guardrail, "read", READ, {"x": "v"}, NO_KEY, {"mcp-session-id": "B"})
        assert a == ["allow"] * 4 and b == "allow"
        assert len(policy._amplification_guard._ledgers) == 0  # type: ignore[union-attr]

    def test_a_keyed_runs_budget_still_counts(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from agent_airlock.amplification import AmplificationBudget

        policy = SecurityPolicy(
            allowed_tools=["*"], amplification_budget=AmplificationBudget(max_calls_per_run=3)
        )
        guardrail = _litellm(_engine(tmp_path, policy), monkeypatch)
        same = {"mcp-session-id": "s"}
        calls = [_through_litellm(guardrail, "read", READ, {"x": "v"}, KEY, same) for _ in range(4)]
        assert calls[:3] == ["allow"] * 3 and "AIRLOCK_BLOCK" in calls[3]

    def test_keyless_calls_evict_no_keyed_ledger(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from agent_airlock.amplification import AmplificationBudget

        budget = AmplificationBudget(max_calls_per_run=2, max_sessions=1)
        policy = SecurityPolicy(allowed_tools=["*"], amplification_budget=budget)
        guardrail = _litellm(_engine(tmp_path, policy), monkeypatch)
        same = {"mcp-session-id": "s"}
        assert _through_litellm(guardrail, "read", READ, {"x": "v"}, KEY, same) == "allow"
        for _ in range(5):
            _through_litellm(guardrail, "read", READ, {"x": "v"}, NO_KEY)
        assert _through_litellm(guardrail, "read", READ, {"x": "v"}, KEY, same) == "allow"
        third = _through_litellm(guardrail, "read", READ, {"x": "v"}, KEY, same)
        assert "AIRLOCK_BLOCK" in third  # the keyed run's two calls were still counted

    def test_one_callers_sequence_refuses_no_other_keyless_caller(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from agent_airlock.sequence_guard import SequenceGuard

        guard = SequenceGuard(mode="declared", dag={"__entry__": ["read", "send"], "read": []})
        policy = SecurityPolicy(allowed_tools=["*"], sequence_guard=guard)
        guardrail = _litellm(_engine(tmp_path, policy), monkeypatch)
        assert _through_litellm(guardrail, "read", READ, {"x": "v"}, NO_KEY) == "allow"
        # "read" -> "send" is no transition the DAG lists; a second keyless caller's first
        # call is an entry of its own
        assert _through_litellm(guardrail, "send", READ, {"x": "v"}, NO_KEY) == "allow"
        assert guard._traces == {}
        # a keyed run's trace still carries
        same = {"mcp-session-id": "s"}
        assert _through_litellm(guardrail, "read", READ, {"x": "v"}, KEY, same) == "allow"
        assert "AIRLOCK_BLOCK" in _through_litellm(guardrail, "send", READ, {"x": "v"}, KEY, same)

    def test_a_keyless_call_is_still_checked_as_an_entry(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from agent_airlock.sequence_guard import SequenceGuard

        guard = SequenceGuard(mode="declared", dag={"__entry__": ["read"], "read": ["send"]})
        policy = SecurityPolicy(allowed_tools=["*"], sequence_guard=guard)
        guardrail = _litellm(_engine(tmp_path, policy), monkeypatch)
        assert "AIRLOCK_BLOCK" in _through_litellm(guardrail, "send", READ, {"x": "v"}, NO_KEY)

    def test_one_callers_contradiction_refuses_no_other_keyless_caller(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from agent_airlock.action_contradiction_gate import ActionContradictionGate

        trips = iter([True])  # the first call's detector trips, no later one's

        gate = ActionContradictionGate(
            predicate=lambda _context: next(trips, False), privileged_sinks=("transfer",)
        )
        policy = SecurityPolicy(allowed_tools=["*"], action_contradiction_gate=gate)
        guardrail = _litellm(_engine(tmp_path, policy), monkeypatch)
        assert _through_litellm(guardrail, "read", READ, {"x": "v"}, NO_KEY) == "allow"
        assert _through_litellm(guardrail, "transfer", READ, {"x": "v"}, NO_KEY) == "allow"
        assert gate._states == {}
        # nor does it read a flag stored under the door's own key
        from agent_airlock.action_contradiction_gate import _ContradictionState
        from agent_airlock.doors.runs import guard_key

        flag = _ContradictionState(tripped=True, last_detector_kind="predicate")
        gate._states[guard_key("litellm", None)] = flag
        assert _through_litellm(guardrail, "transfer", READ, {"x": "v"}, NO_KEY) == "allow"

    def test_a_keyless_calls_own_contradiction_still_refuses_it(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from agent_airlock.action_contradiction_gate import ActionContradictionGate

        gate = ActionContradictionGate(predicate=lambda _c: True, privileged_sinks=("transfer",))
        policy = SecurityPolicy(allowed_tools=["*"], action_contradiction_gate=gate)
        guardrail = _litellm(_engine(tmp_path, policy), monkeypatch)
        refused = _through_litellm(guardrail, "transfer", READ, {"x": "v"}, NO_KEY)
        assert "AIRLOCK_BLOCK" in refused and gate._states == {}

    def test_warns_once_under_run_scoped_guards(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from agent_airlock.doors import engine as engine_module

        monkeypatch.setattr(engine_module, "_WARNED_UNKEPT", set())
        recorder = _Recorder()
        monkeypatch.setattr(engine_module, "logger", recorder)
        policy = SecurityPolicy(
            allowed_tools=["*"], run_guard=RunGuard(loop_repeats=3, max_loop_period=1)
        )
        guardrail = _litellm(_engine(tmp_path, policy), monkeypatch)
        for _ in range(3):
            _through_litellm(guardrail, "read", READ, {"x": "v"}, NO_KEY)
        _through_litellm(guardrail, "read", READ, {"x": "v"}, KEY)
        warned = [kw for _, e, kw in recorder.events if e == "door_call_in_no_kept_run"]
        assert len(warned) == 1 and warned[0]["guards"] == ["run_guard"]
        assert [level for level, e, _ in recorder.events if e == "door_call_in_no_kept_run"] == [
            "warning"
        ]

    def test_no_warning_without_run_scoped_guards(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from agent_airlock.doors import engine as engine_module

        monkeypatch.setattr(engine_module, "_WARNED_UNKEPT", set())
        recorder = _Recorder()
        monkeypatch.setattr(engine_module, "logger", recorder)
        guardrail = _litellm(_engine(tmp_path, SecurityPolicy(allowed_tools=["*"])), monkeypatch)
        _through_litellm(guardrail, "read", READ, {"x": "v"}, NO_KEY)
        assert "door_call_in_no_kept_run" not in [e for _, e, _ in recorder.events]
