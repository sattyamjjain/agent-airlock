"""1.3.11: a ContextForge call that names no user keeps no session-scoped guard state.

ContextForge's authenticated user names the session a call's guards count in
(``contextforge-user:<user>``). A call with no user named none, so every such call shared
one key: one caller's amplification ledger, sequence trace or contradiction flag refused
every other caller with no user. Such a call is now judged on state of its own that is never
stored, as a LiteLLM call with no virtual key is, so no userless caller's calls count
against another's and a flood of them evicts no user's state. A call that names a user is
unchanged. The engine logs once per host and set of run-scoped guards when such a call
meets them, saying what does not accumulate across such calls and that rate limits count.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from agent_airlock import SecurityPolicy
from agent_airlock.doors.contextforge import invoke_hook
from agent_airlock.doors.engine import DecisionEngine
from agent_airlock.run_guard import RunGuard

READ = {"type": "object", "properties": {"x": {"type": "string"}}, "required": ["x"]}


def _engine(tmp_path: Path, policy: SecurityPolicy) -> DecisionEngine:
    return DecisionEngine(policy, agent_id="contextforge", state_dir=tmp_path / "s")


def _invoke(engine: DecisionEngine, tool: str, user: str | None) -> str:
    """``allow``, or the refusal's reason, for one ``tool_pre_invoke``."""
    global_context: dict[str, Any] = {
        "request_id": "r",
        "metadata": {"tool": {"name": tool, "input_schema": READ}},
    }
    if user is not None:
        global_context["user"] = user
    context = {"state": {}, "global_context": global_context}
    payload = {"name": tool, "args": {"x": "v"}}
    result = invoke_hook(engine, "tool_pre_invoke", "AirlockPolicy", payload, context)["result"]
    return "allow" if result.get("continue_processing") else str(result["violation"]["reason"])


class _Recorder:
    """Stands in for the engine module's logger, keeping each event it was called with."""

    def __init__(self) -> None:
        self.events: list[tuple[str, str, dict[str, object]]] = []

    def __getattr__(self, level: str) -> object:
        def log(event: str, **kw: object) -> None:
            self.events.append((level, event, kw))

        return log


class TestAUserlessCallKeepsNoGuardState:
    def test_one_callers_budget_refuses_no_other(self, tmp_path: Path) -> None:
        from agent_airlock.amplification import AmplificationBudget

        policy = SecurityPolicy(
            allowed_tools=["*"], amplification_budget=AmplificationBudget(max_calls_per_run=3)
        )
        engine = _engine(tmp_path, policy)
        calls = [_invoke(engine, "read", None) for _ in range(5)]
        assert calls == ["allow"] * 5
        assert len(policy._amplification_guard._ledgers) == 0  # type: ignore[union-attr]

    def test_a_users_budget_still_counts(self, tmp_path: Path) -> None:
        from agent_airlock.amplification import AmplificationBudget

        policy = SecurityPolicy(
            allowed_tools=["*"], amplification_budget=AmplificationBudget(max_calls_per_run=3)
        )
        engine = _engine(tmp_path, policy)
        calls = [_invoke(engine, "read", "alice") for _ in range(4)]
        assert calls[:3] == ["allow"] * 3 and "AIRLOCK_BLOCK" in calls[3]
        assert _invoke(engine, "read", "bob") == "allow"

    def test_userless_calls_evict_no_users_ledger(self, tmp_path: Path) -> None:
        from agent_airlock.amplification import AmplificationBudget

        budget = AmplificationBudget(max_calls_per_run=2, max_sessions=1)
        policy = SecurityPolicy(allowed_tools=["*"], amplification_budget=budget)
        engine = _engine(tmp_path, policy)
        assert _invoke(engine, "read", "alice") == "allow"
        for _ in range(5):
            _invoke(engine, "read", None)
        assert _invoke(engine, "read", "alice") == "allow"
        assert "AIRLOCK_BLOCK" in _invoke(engine, "read", "alice")  # both were still counted

    def test_one_callers_sequence_refuses_no_other(self, tmp_path: Path) -> None:
        from agent_airlock.sequence_guard import SequenceGuard

        guard = SequenceGuard(mode="declared", dag={"__entry__": ["read", "send"], "read": []})
        policy = SecurityPolicy(allowed_tools=["*"], sequence_guard=guard)
        engine = _engine(tmp_path, policy)
        assert _invoke(engine, "read", None) == "allow"
        # "read" -> "send" is no transition the DAG lists; another caller's first call is an
        # entry of its own
        assert _invoke(engine, "send", None) == "allow"
        assert guard._traces == {}
        assert _invoke(engine, "read", "alice") == "allow"
        assert "AIRLOCK_BLOCK" in _invoke(engine, "send", "alice")

    def test_a_userless_call_is_still_checked_as_an_entry(self, tmp_path: Path) -> None:
        from agent_airlock.sequence_guard import SequenceGuard

        guard = SequenceGuard(mode="declared", dag={"__entry__": ["read"], "read": ["send"]})
        policy = SecurityPolicy(allowed_tools=["*"], sequence_guard=guard)
        assert "AIRLOCK_BLOCK" in _invoke(_engine(tmp_path, policy), "send", None)

    def test_one_callers_contradiction_refuses_no_other(self, tmp_path: Path) -> None:
        from agent_airlock.action_contradiction_gate import (
            ActionContradictionGate,
            _ContradictionState,
        )
        from agent_airlock.doors.runs import guard_key

        trips = iter([True])  # the first call's detector trips, no later one's
        gate = ActionContradictionGate(
            predicate=lambda _context: next(trips, False), privileged_sinks=("transfer",)
        )
        policy = SecurityPolicy(allowed_tools=["*"], action_contradiction_gate=gate)
        engine = _engine(tmp_path, policy)
        assert _invoke(engine, "read", None) == "allow"
        assert _invoke(engine, "transfer", None) == "allow"
        assert gate._states == {}
        # nor does it read a flag stored under the door's own key
        flag = _ContradictionState(tripped=True, last_detector_kind="predicate")
        gate._states[guard_key("contextforge", None)] = flag
        assert _invoke(engine, "transfer", None) == "allow"

    def test_its_own_contradiction_still_refuses_it(self, tmp_path: Path) -> None:
        from agent_airlock.action_contradiction_gate import ActionContradictionGate

        gate = ActionContradictionGate(predicate=lambda _c: True, privileged_sinks=("transfer",))
        policy = SecurityPolicy(allowed_tools=["*"], action_contradiction_gate=gate)
        assert "AIRLOCK_BLOCK" in _invoke(_engine(tmp_path, policy), "transfer", None)
        assert gate._states == {}

    def test_a_refusal_halts_no_other_call(self, tmp_path: Path) -> None:
        policy = SecurityPolicy(
            allowed_tools=["*"],
            denied_tools=["delete_repo"],
            run_guard=RunGuard(irreversible_tools=["delete_repo"]),
        )
        engine = _engine(tmp_path, policy)
        assert "AIRLOCK_BLOCK" in _invoke(engine, "delete_repo", None)
        assert _invoke(engine, "read", None) == "allow"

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
        engine = _engine(tmp_path, policy)
        for _ in range(3):
            _invoke(engine, "read", None)
        _invoke(engine, "read", "alice")
        warned = [
            (level, kw) for level, e, kw in recorder.events if e == "door_call_in_no_kept_run"
        ]
        assert len(warned) == 1 and warned[0][0] == "warning"
        assert warned[0][1]["guards"] == ["run_guard"]
        assert warned[0][1]["host"] == "contextforge"

    def test_the_warning_says_what_does_not_accumulate(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from agent_airlock.doors import engine as engine_module

        monkeypatch.setattr(engine_module, "_WARNED_UNKEPT", set())
        recorder = _Recorder()
        monkeypatch.setattr(engine_module, "logger", recorder)
        policy = SecurityPolicy(allowed_tools=["*"], run_guard=RunGuard(loop_repeats=3))
        _invoke(_engine(tmp_path, policy), "read", None)
        (note,) = [kw["note"] for _, e, kw in recorder.events if e == "door_call_in_no_kept_run"]
        for named in ("budgets", "loop", "halts", "baseline", "rate limits still count"):
            assert named in str(note)

    def test_a_reload_that_adds_a_guard_warns_again(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from agent_airlock.doors import engine as engine_module
        from agent_airlock.policy_file import PolicyFile

        monkeypatch.setattr(engine_module, "_WARNED_UNKEPT", set())
        recorder = _Recorder()
        monkeypatch.setattr(engine_module, "logger", recorder)
        path = tmp_path / "policy.toml"
        head = 'schema_version = 1\nallowed_tools = ["*"]\n\n[amplification_budget]\n'
        path.write_text(head + "max_calls_per_run = 50\n")
        path.chmod(0o600)
        engine = DecisionEngine(
            PolicyFile(path, check_interval=0), agent_id="contextforge", state_dir=tmp_path / "s"
        )
        for _ in range(2):
            _invoke(engine, "read", None)
        path.write_text(head + "max_calls_per_run = 50\n\n[run_guard]\nloop_repeats = 3\n")
        for _ in range(3):  # a save written a moment ago loads once it settles
            _invoke(engine, "read", None)
        warned = [kw["guards"] for _, e, kw in recorder.events if e == "door_call_in_no_kept_run"]
        assert warned == [["amplification_budget"], ["amplification_budget", "run_guard"]]

    def test_no_warning_without_run_scoped_guards(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from agent_airlock.doors import engine as engine_module

        monkeypatch.setattr(engine_module, "_WARNED_UNKEPT", set())
        recorder = _Recorder()
        monkeypatch.setattr(engine_module, "logger", recorder)
        _invoke(_engine(tmp_path, SecurityPolicy(allowed_tools=["*"])), "read", None)
        assert "door_call_in_no_kept_run" not in [e for _, e, _ in recorder.events]
