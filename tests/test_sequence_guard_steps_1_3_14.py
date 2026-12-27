"""The sequence guard records the steps it admits, and no others (1.3.14).

A refused tool never ran, so the next call is judged from the last step that was admitted.
"""

from __future__ import annotations

import asyncio
import json
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

import pytest

from agent_airlock import Airlock, AirlockContext, SecurityPolicy, argument_roles
from agent_airlock.sequence_guard import SequenceGuard, SequenceViolation

DAG = {"__entry__": ["read"], "read": ["transfer"], "transfer": ["wire"]}


def _call(guard: SequenceGuard, tool: str, session: str = "s", **extra: Any) -> bool:
    """Whether the guard admits ``tool``."""
    try:
        guard.record_and_check(session_key=session, tool_name=tool, args=(), kwargs={}, **extra)
    except SequenceViolation:
        return False
    return True


def _tools(policy: SecurityPolicy, ran: list[str], *names: str) -> dict[str, Any]:
    def make(name: str) -> Any:
        def tool(path: str = "") -> str:
            ran.append(name)
            return name

        tool.__name__ = tool.__qualname__ = name
        return Airlock(policy=policy)(tool)

    return {name: make(name) for name in names}


def _refused(result: Any) -> bool:
    return isinstance(result, dict) and result.get("success") is False


class TestDeclared:
    def test_a_refused_entry_opens_no_later_step(self) -> None:
        guard = SequenceGuard(mode="declared", dag=DAG)
        assert not _call(guard, "transfer")
        assert not _call(guard, "wire")
        assert guard.history("s") == []

    def test_the_session_goes_on_from_its_last_admitted_step(self) -> None:
        guard = SequenceGuard(mode="declared", dag=DAG)
        assert _call(guard, "read")
        assert not _call(guard, "wire")
        assert _call(guard, "transfer") and _call(guard, "wire")
        assert [tool for tool, _ in guard.history("s")] == ["read", "transfer", "wire"]

    def test_a_warned_step_is_recorded(self) -> None:
        guard = SequenceGuard(mode="declared", dag=DAG, action="warn")
        assert _call(guard, "transfer")
        assert [tool for tool, _ in guard.history("s")] == ["transfer"]

    def test_a_refused_first_call_evicts_no_other_session(self) -> None:
        guard = SequenceGuard(mode="declared", dag=DAG, max_sessions=1)
        assert _call(guard, "read", "a")
        assert not _call(guard, "wire", "b")
        assert _call(guard, "transfer", "a")

    def test_a_refused_call_keeps_its_session_recent(self) -> None:
        guard = SequenceGuard(mode="declared", dag=DAG, max_sessions=2)
        assert _call(guard, "read", "a") and _call(guard, "read", "b")
        assert not _call(guard, "wire", "a")
        assert _call(guard, "read", "c")  # evicts b, the least recently used
        assert _call(guard, "transfer", "a")

    def test_one_of_many_concurrent_calls_takes_a_step(self) -> None:
        guard = SequenceGuard(mode="declared", dag=DAG)
        with ThreadPoolExecutor(8) as pool:
            admitted = list(pool.map(lambda _: _call(guard, "read"), range(64)))
        assert sum(admitted) == len(guard.history("s")) == 1


class TestBaseline:
    def _guard(self, path: Path, action: Any = "block") -> SequenceGuard:
        path.write_text(json.dumps({"s": {"__none__": {"read": 100}, "read": {"send": 100}}}))
        return SequenceGuard(
            mode="baseline",
            baseline_path=path,
            min_baseline_samples=10,
            low_probability_threshold=0.05,
            action=action,
        )

    def test_repeating_a_refused_transition_teaches_nothing(self, tmp_path: Path) -> None:
        path = tmp_path / "b.json"
        guard = self._guard(path)
        assert not any(_call(guard, "wipe") for _ in range(30))
        assert json.loads(path.read_text())["s"] == {
            "__none__": {"read": 100},
            "read": {"send": 100},
        }
        assert guard.history("s") == []

    def test_admitted_and_warned_transitions_are_learned(self, tmp_path: Path) -> None:
        path = tmp_path / "b.json"
        guard = self._guard(path, "warn")
        assert _call(guard, "read") and _call(guard, "wipe")
        learned = json.loads(path.read_text())["s"]
        assert learned["__none__"] == {"read": 101} and learned["read"]["wipe"] == 1


class TestOnTheCallPath:
    def test_a_refused_step_opens_no_later_one(self) -> None:
        ran: list[str] = []
        guard = SequenceGuard(mode="declared", dag=DAG)
        policy = SecurityPolicy(allowed_tools=["*"], sequence_guard=guard)
        tools = _tools(policy, ran, "read", "transfer", "wire")
        with AirlockContext(agent_id="a", session_id="s"):
            assert _refused(tools["transfer"]()) and _refused(tools["wire"]())
            assert tools["read"]() == "read"
        assert ran == ["read"]

    def test_an_async_tool_is_judged_the_same_way(self) -> None:
        ran: list[str] = []
        policy = SecurityPolicy(
            allowed_tools=["*"], sequence_guard=SequenceGuard(mode="declared", dag=DAG)
        )

        @Airlock(policy=policy)
        async def transfer() -> str:
            ran.append("transfer")
            return "transfer"

        @Airlock(policy=policy)
        async def wire() -> str:
            ran.append("wire")
            return "wire"

        async def run() -> list[Any]:
            with AirlockContext(agent_id="a", session_id="s"):
                return [await transfer(), await wire()]

        assert all(_refused(result) for result in asyncio.run(run()))
        assert ran == []

    def test_a_delegated_run_is_judged_the_same_way(self) -> None:
        ran: list[str] = []
        policy = SecurityPolicy(
            allowed_tools=["*"], sequence_guard=SequenceGuard(mode="declared", dag=DAG)
        )
        tools = _tools(policy, ran, "transfer", "wire")
        with (
            AirlockContext(agent_id="a", session_id="s") as run,
            run.delegate(policy, agent_id="child", parent_policy=policy),
        ):
            assert _refused(tools["transfer"]()) and _refused(tools["wire"]())
        assert ran == []

    @pytest.mark.parametrize("mode", ["declared", "baseline"])
    def test_shadow_mode_records_the_step_it_lets_through(self, mode: Any, tmp_path: Path) -> None:
        ran: list[str] = []
        path = tmp_path / "b.json"
        path.write_text(json.dumps({"a": {"__none__": {"read": 100}}}))
        settings: dict[str, Any] = (
            {"dag": DAG}
            if mode == "declared"
            else {"baseline_path": path, "min_baseline_samples": 5}
        )
        guard = SequenceGuard(mode=mode, **settings)
        policy = SecurityPolicy(allowed_tools=["*"], sequence_guard=guard, enforcement="shadow")
        with AirlockContext(agent_id="a"):
            assert _tools(policy, ran, "transfer")["transfer"]() == "transfer"
        assert [tool for tool, _ in guard.history("a")] == ["transfer"]
        if mode == "baseline":
            assert json.loads(path.read_text())["a"]["__none__"] == {"read": 100, "transfer": 1}
        # The guard refuses on its own again once the shadowed call is over.
        if mode == "declared":
            assert not _call(guard, "transfer", "b") and guard.history("b") == []
        assert ran == ["transfer"]

    def test_a_step_a_later_gate_refuses_stays_recorded(self) -> None:
        ran: list[str] = []
        guard = SequenceGuard(mode="declared", dag=DAG)

        @Airlock(policy=SecurityPolicy(allowed_tools=["*"], sequence_guard=guard))
        @argument_roles(path="path_segment")
        def read(path: str) -> str:
            ran.append(path)
            return path

        with AirlockContext(agent_id="a"):
            assert _refused(read(path="../x"))
        assert ran == []
        assert [tool for tool, _ in guard.history("a")] == ["read"]
