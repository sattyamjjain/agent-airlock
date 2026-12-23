"""1.3.11: a guard whose record method takes no ``keep=`` refuses a call kept in no run,
naming the guard and the parameter.

A door keeps a call that names no caller in no run (``DecisionEngine.check(keep_run=False)``),
and the session-scoped guards' record methods take ``keep=False`` for it. A subclass that
overrides one with its pre-1.3.11 signature cannot be called that way, and calling it as it is
would write the call into a run every caller with no identity shares: such a call is refused
as ``policy_indeterminate`` (never shadowed), with a reason that names the method and
``keep=``, logged once per method. Every call a door keeps in a run is unchanged.
"""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from agent_airlock import SecurityPolicy
from agent_airlock.action_contradiction_gate import ActionContradictionGate
from agent_airlock.amplification import AmplificationBudget, AmplificationGuard
from agent_airlock.doors.engine import DecisionEngine
from agent_airlock.sequence_guard import SequenceGuard

from .test_a_call_kept_in_no_run_1_3_11 import DOORS, READ, _through_contextforge

Door = Callable[[DecisionEngine, pytest.MonkeyPatch], Callable[[str], str]]


class OldSequenceGuard(SequenceGuard):
    def record_and_check(  # type: ignore[override] - the pre-1.3.11 signature
        self, *, session_key: str, tool_name: str, args: Any, kwargs: Any
    ) -> Any:
        return super().record_and_check(
            session_key=session_key, tool_name=tool_name, args=args, kwargs=kwargs
        )


class OldContradictionGate(ActionContradictionGate):
    def check_action(  # type: ignore[override] - the pre-1.3.11 signature
        self, *, context: Any, tool_name: str, session_key: str, args_digest: Any = None
    ) -> Any:
        return super().check_action(
            context=context, tool_name=tool_name, session_key=session_key, args_digest=args_digest
        )


class OldAmplificationGuard(AmplificationGuard):
    def record_and_check(  # type: ignore[override] - the pre-1.3.11 signature
        self, *, session_key: str | None, tool_name: str, input_tokens: Any = None
    ) -> Any:
        return super().record_and_check(
            session_key=session_key, tool_name=tool_name, input_tokens=input_tokens
        )


class ForwardingSequenceGuard(SequenceGuard):
    def record_and_check(self, **kwargs: Any) -> Any:  # type: ignore[override]
        return super().record_and_check(**kwargs)


def _sequence(cls: type[SequenceGuard] = OldSequenceGuard) -> SequenceGuard:
    return cls(mode="declared", dag={"__entry__": ["read"], "read": ["read"]})


def _gate() -> ActionContradictionGate:
    return OldContradictionGate(predicate=lambda _c: False, privileged_sinks=("transfer",))


def _engine(tmp_path: Path, agent: str, **fields: Any) -> DecisionEngine:
    policy = SecurityPolicy(allowed_tools=["*"], **fields)
    return DecisionEngine(policy, agent_id=agent, state_dir=tmp_path / "s")


def _with_old_budget(tmp_path: Path, agent: str) -> DecisionEngine:
    budget = AmplificationBudget(max_calls_per_run=5)
    policy = SecurityPolicy(allowed_tools=["*"], amplification_budget=budget)
    policy._amplification_guard = OldAmplificationGuard(budget)
    return DecisionEngine(policy, agent_id=agent, state_dir=tmp_path / "s")


def _user_call(engine: DecisionEngine) -> str:
    """One ContextForge call made as a user: a call the door keeps in a run."""
    from agent_airlock.doors.contextforge import invoke_hook

    context = {"state": {}, "global_context": {
        "request_id": "r", "user": "alice", "metadata": {"tool": {"name": "read",
                                                               "input_schema": READ}}}}  # fmt: skip
    payload = {"name": "read", "args": {"x": "v"}}
    result = invoke_hook(engine, "tool_pre_invoke", "AirlockPolicy", payload, context)["result"]
    return "allow" if result.get("continue_processing") else str(result["violation"]["reason"])


class _Recorder:
    def __init__(self) -> None:
        self.events: list[tuple[str, str, dict[str, object]]] = []

    def __getattr__(self, level: str) -> object:
        def log(event: str, **kw: object) -> None:
            self.events.append((level, event, kw))

        return log


GUARDS = pytest.mark.parametrize(
    ("build", "method"),
    [
        (lambda tmp, agent: _engine(tmp, agent, sequence_guard=_sequence()),
         "OldSequenceGuard.record_and_check"),
        (lambda tmp, agent: _engine(tmp, agent, action_contradiction_gate=_gate()),
         "OldContradictionGate.check_action"),
        (_with_old_budget, "OldAmplificationGuard.record_and_check"),
    ],
    ids=["sequence", "contradiction", "amplification"],
)  # fmt: skip


class TestAGuardWithoutKeep:
    @DOORS
    @GUARDS
    def test_a_call_kept_in_no_run_is_refused_naming_it(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        door: Door,
        agent: str,
        build: Any,
        method: str,
    ) -> None:
        answer = door(build(tmp_path, agent), monkeypatch)("read")
        assert answer.startswith("AIRLOCK_BLOCK") and method in answer and "keep=" in answer

    @GUARDS
    def test_a_call_kept_in_a_run_is_unchanged(
        self, tmp_path: Path, build: Any, method: str
    ) -> None:
        assert _user_call(build(tmp_path, "contextforge")) == "allow"

    @GUARDS
    def test_the_verdict_says_why(self, tmp_path: Path, build: Any, method: str) -> None:
        verdict = build(tmp_path, "serve").check(
            {
                "schema": "airlock.check/v1",
                "tool": {"name": "read", "input_schema": READ},
                "arguments": {"x": "v"},
            },
            session_names_identity=True,
            keep_run=False,
        )
        assert verdict.decision == "deny"
        assert verdict.block_reason == "policy_indeterminate"
        assert verdict.rule_id == f"guard_error:{method}"

    def test_no_run_state_is_written(self, tmp_path: Path) -> None:
        guard = _sequence()
        engine = _engine(tmp_path, "contextforge", sequence_guard=guard)
        assert _through_contextforge(engine, "read").startswith("AIRLOCK_BLOCK")
        assert not guard._traces

    def test_shadow_mode_still_refuses(self, tmp_path: Path) -> None:
        policy = SecurityPolicy(
            allowed_tools=["*"], sequence_guard=_sequence(), enforcement="shadow"
        )
        engine = DecisionEngine(policy, agent_id="contextforge", state_dir=tmp_path / "s")
        assert "keep=" in _through_contextforge(engine, "read")

    def test_a_method_taking_any_keyword_serves_the_call(self, tmp_path: Path) -> None:
        guard = _sequence(ForwardingSequenceGuard)
        engine = _engine(tmp_path, "contextforge", sequence_guard=guard)
        assert _through_contextforge(engine, "read") == "allow"
        assert not guard._traces

    def test_logged_once_per_method(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        import agent_airlock.core as core

        recorder = _Recorder()
        monkeypatch.setattr(core, "logger", recorder)
        monkeypatch.setattr(core, "_KEEPLESS_LOGGED", set())
        engine = _engine(tmp_path, "contextforge", sequence_guard=_sequence())
        for _ in range(3):
            _through_contextforge(engine, "read")
        logged = [kw for _level, event, kw in recorder.events if event == "guard_takes_no_keep"]
        assert len(logged) == 1
        assert str(logged[0]["guard"]).endswith("OldSequenceGuard.record_and_check")
