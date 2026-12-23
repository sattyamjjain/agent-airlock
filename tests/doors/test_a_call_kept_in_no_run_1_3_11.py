"""1.3.11: a call a door keeps in no run meets every check the first call of a new run meets.

A LiteLLM call that names no caller and a ContextForge call that names no user are decided
in a run of their own whose state is never stored (``DecisionEngine.check(keep_run=False)``).
Each is still judged as the first call of a new, empty run: it reads what is stored beyond a
run (a learned sequence baseline under the door's key, the policy's rate buckets) and writes
no run state. Until now a sequence guard in ``"baseline"`` mode skipped such a call
altogether, so a tool the stored baseline had never seen first was admitted.
"""

from __future__ import annotations

import json
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from agent_airlock import SecurityPolicy
from agent_airlock.amplification import AmplificationBudget
from agent_airlock.doors.contextforge import invoke_hook
from agent_airlock.doors.engine import DecisionEngine
from agent_airlock.doors.runs import guard_key
from agent_airlock.run_guard import RunGuard
from agent_airlock.sequence_guard import PREV_NONE_SENTINEL, SequenceGuard

from .test_door_refusals_halt_the_run import _litellm, _through_litellm

READ = {"type": "object", "properties": {"x": {"type": "string"}}, "required": ["x"]}


def _through_contextforge(engine: DecisionEngine, tool: str) -> str:
    context = {
        "state": {},
        "global_context": {
            "request_id": "r",
            "metadata": {"tool": {"name": tool, "input_schema": READ}},
        },
    }
    payload = {"name": tool, "args": {"x": "v"}}
    result = invoke_hook(engine, "tool_pre_invoke", "AirlockPolicy", payload, context)["result"]
    return "allow" if result.get("continue_processing") else str(result["violation"]["reason"])


Door = Callable[[DecisionEngine, pytest.MonkeyPatch], Callable[[str], str]]


def _litellm_door(engine: DecisionEngine, monkeypatch: pytest.MonkeyPatch) -> Callable[[str], str]:
    guardrail = _litellm(engine, monkeypatch)
    return lambda tool: _through_litellm(guardrail, tool, READ, {"x": "v"}, "")


def _contextforge_door(
    engine: DecisionEngine, _monkeypatch: pytest.MonkeyPatch
) -> Callable[[str], str]:
    return lambda tool: _through_contextforge(engine, tool)


DOORS = pytest.mark.parametrize(
    ("door", "agent"),
    [(_litellm_door, "litellm"), (_contextforge_door, "contextforge")],
    ids=["litellm", "contextforge"],
)


def _engine(tmp_path: Path, agent: str, **fields: Any) -> DecisionEngine:
    policy = SecurityPolicy(allowed_tools=["*"], **fields)
    return DecisionEngine(policy, agent_id=agent, state_dir=tmp_path / "s")


def _learned(tmp_path: Path, agent: str) -> tuple[Path, SequenceGuard]:
    """A baseline that has seen 60 runs start with ``read`` under the door's own key."""
    baseline = tmp_path / "baseline.json"
    stored = {guard_key(agent, None): {PREV_NONE_SENTINEL: {"read": 60}}}
    baseline.write_text(json.dumps(stored))
    guard = SequenceGuard(mode="baseline", baseline_path=baseline, min_baseline_samples=50)
    return baseline, guard


class TestTheSequenceBaseline:
    @DOORS
    def test_a_first_tool_it_never_saw_is_refused(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, door: Door, agent: str
    ) -> None:
        _, guard = _learned(tmp_path, agent)
        call = door(_engine(tmp_path, agent, sequence_guard=guard), monkeypatch)
        assert "AIRLOCK_BLOCK" in call("wipe_disk")
        assert call("read") == "allow"

    @DOORS
    def test_it_writes_nothing(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, door: Door, agent: str
    ) -> None:
        baseline, guard = _learned(tmp_path, agent)
        before = baseline.read_bytes()
        call = door(_engine(tmp_path, agent, sequence_guard=guard), monkeypatch)
        for tool in ("read", "wipe_disk", "read"):
            call(tool)
        assert baseline.read_bytes() == before and guard._traces == {}

    @DOORS
    def test_with_nothing_stored_it_is_a_cold_start(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, door: Door, agent: str
    ) -> None:
        baseline = tmp_path / "none.json"
        guard = SequenceGuard(mode="baseline", baseline_path=baseline, min_baseline_samples=1)
        call = door(_engine(tmp_path, agent, sequence_guard=guard), monkeypatch)
        assert call("wipe_disk") == "allow" and call("wipe_disk") == "allow"
        assert not baseline.exists()

    @DOORS
    def test_a_declared_entry_is_checked(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, door: Door, agent: str
    ) -> None:
        guard = SequenceGuard(mode="declared", dag={"__entry__": ["read"], "read": ["send"]})
        call = door(_engine(tmp_path, agent, sequence_guard=guard), monkeypatch)
        assert "AIRLOCK_BLOCK" in call("send") and call("read") == "allow"


class TestTheAmplificationBudget:
    @DOORS
    @pytest.mark.parametrize(
        "budget",
        [
            AmplificationBudget(max_calls_per_run=0),
            AmplificationBudget(baseline_calls_per_run=2, max_amplification_ratio=0.4),
            AmplificationBudget(),
        ],
        ids=["no_calls", "ratio", "unconfigured"],
    )
    def test_a_limit_one_call_is_over_refuses_it(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        door: Door,
        agent: str,
        budget: AmplificationBudget,
    ) -> None:
        call = door(_engine(tmp_path, agent, amplification_budget=budget), monkeypatch)
        assert "AIRLOCK_BLOCK" in call("read")

    @DOORS
    def test_a_limit_one_call_is_under_admits_each(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, door: Door, agent: str
    ) -> None:
        budget = AmplificationBudget(max_calls_per_run=1)
        policy = SecurityPolicy(allowed_tools=["*"], amplification_budget=budget)
        engine = DecisionEngine(policy, agent_id=agent, state_dir=tmp_path / "s")
        call = door(engine, monkeypatch)
        assert [call("read") for _ in range(3)] == ["allow"] * 3
        assert len(policy._amplification_guard._ledgers) == 0  # type: ignore[union-attr]


class TestTheRunGuard:
    @DOORS
    def test_a_refused_irreversible_tool_halts_no_later_call(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, door: Door, agent: str
    ) -> None:
        guard = RunGuard(irreversible_tools=["delete_repo"], loop_repeats=2, max_loop_period=1)
        engine = _engine(tmp_path, agent, denied_tools=["delete_repo"], run_guard=guard)
        call = door(engine, monkeypatch)
        assert "AIRLOCK_BLOCK" in call("delete_repo")
        assert [call("read") for _ in range(3)] == ["allow"] * 3  # no loop, no halt
        assert len(engine._runs) == 0


class TestThePolicysOwnLimits:
    @DOORS
    def test_a_rate_limit_counts_every_call(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, door: Door, agent: str
    ) -> None:
        call = door(_engine(tmp_path, agent, rate_limits={"read": "2/hour"}), monkeypatch)
        calls = [call("read") for _ in range(3)]
        assert calls[:2] == ["allow", "allow"] and "AIRLOCK_BLOCK" in calls[2]
