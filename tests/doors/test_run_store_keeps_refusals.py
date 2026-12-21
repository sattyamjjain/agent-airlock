"""A door's run store never drops a run that holds state that refuses calls to make room
(``doors/runs.py``): a count bound drops the least recently used run holding none, and
when every run it could drop holds some, the new session is refused (``door_runs_full``)
rather than a halt, a counted loop, a taint or a reauth count lost."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from agent_airlock import SecurityPolicy
from agent_airlock.audit_summary import iter_audit_records
from agent_airlock.config import AirlockConfig
from agent_airlock.doors import runs
from agent_airlock.doors.engine import DecisionEngine
from agent_airlock.doors.runs import RunStore, holds_refusals
from agent_airlock.run_guard import RunGuard

SCHEMA = {"type": "object", "properties": {"x": {"type": "string"}}}


def _store(**bounds: Any) -> tuple[RunStore, list[float]]:
    now = [0.0]
    return RunStore(clock=lambda: now[0], **bounds), now


class TestTheCountBounds:
    def test_a_principal_past_its_bound_keeps_a_halted_run(self) -> None:
        store, _ = _store(max_per_principal=2)
        halted = store.run("p", "1")
        halted.halt("stop")
        plain = store.run("p", "2")
        store.run("p", "3")
        assert store.run("p", "1") is halted and halted.halted
        assert store.run("p", "2") is not plain  # the run holding nothing was dropped

    def test_a_principal_whose_runs_all_refuse_gets_no_new_session(self) -> None:
        store, _ = _store(max_per_principal=2)
        kept = [store.run("p", "1"), store.run("p", "2")]
        for run in kept:
            run.halt("stop")
        with pytest.raises(runs.RunsFull) as refused:
            store.run("p", "3")
        assert refused.value.principal == "p"
        assert [store.run("p", "1"), store.run("p", "2")] == kept and len(store) == 2
        assert store.run("q", "1") is not None  # another principal is not refused

    def test_the_store_wide_bound_passes_over_runs_that_refuse(self) -> None:
        store, _ = _store(max_runs=3)
        busy = [store.run("p", "1"), store.run("p", "2")]
        for run in busy:
            run.halt("stop")
        quiet = store.run("q", "1")
        store.run("r", "1")
        assert [store.run("p", "1"), store.run("p", "2")] == busy
        assert store.run("q", "1") is not quiet

    def test_the_store_wide_bound_never_takes_from_a_principal_holding_fewer(self) -> None:
        store, _ = _store(max_runs=3)
        quiet = store.run("q", "1")
        for session in ("1", "2"):
            store.run("p", session).halt("stop")
        with pytest.raises(runs.RunsFull):
            store.run("p", "3")
        assert store.run("q", "1") is quiet

    def test_the_store_wide_bound_takes_the_openers_own_run_among_equals(self) -> None:
        store, _ = _store(max_runs=4)
        other = [store.run("q", "1"), store.run("q", "2")]
        own = store.run("p", "1")
        store.run("p", "2")
        store.run("p", "3")
        assert [store.run("q", "1"), store.run("q", "2")] == other
        assert store.run("p", "1") is not own

    def test_a_refused_principal_leaves_nothing_behind(self) -> None:
        store, _ = _store(max_runs=1)
        store.run("p", "1").halt("stop")
        with pytest.raises(runs.RunsFull):
            store.run("q", "1")
        assert len(store) == 1 and set(store._by_principal) == {"p"}

    def test_a_run_past_its_time_makes_room_before_a_refusal(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(runs, "_SWEEP_SECONDS", float("inf"))
        store, now = _store(max_per_principal=1)
        store.run("p", "1").halt("stop")
        now[0] = runs.KEPT_SECONDS + 1
        assert not store.run("p", "2").halted
        assert len(store) == 1


class TestAnAdaptersStore:
    """An in-process adapter's agent id is the application's, not a tenant's credential, so
    its store has no per-principal bound and never refuses a new session."""

    def test_has_no_per_principal_bound(self) -> None:
        store, _ = _store(guard_keys=False, max_per_principal=2, max_runs=8)
        kept = [store.run("app", str(index)) for index in range(5)]
        assert len(store) == 5 and store.run("app", "0") is kept[0]

    def test_drops_a_run_holding_nothing_first(self) -> None:
        store, _ = _store(guard_keys=False, max_runs=3)
        halted = store.run("app", "1")
        halted.halt("stop")
        quiet = store.run("app", "2")
        store.run("app", "3")
        store.run("app", "4")
        assert store.run("app", "1") is halted
        assert store.run("app", "2") is not quiet

    def test_drops_the_least_recently_used_when_every_run_refuses(self) -> None:
        store, _ = _store(guard_keys=False, max_runs=2)
        first, second = store.run("app", "1"), store.run("app", "2")
        for run in (first, second):
            run.halt("stop")
        fresh = store.run("app", "3")
        assert not fresh.halted and len(store) == 2
        assert store.run("app", "2") is second
        assert store.run("app", "1") is not first

    def test_is_the_engine_adapters_build(self, tmp_path: Path) -> None:
        from agent_airlock.integrations._engine_hooks import ToolCallGate

        policy = SecurityPolicy(
            allowed_tools=["read", "wipe"],
            denied_tools=["wipe"],
            run_guard=RunGuard(irreversible_tools=["wipe"]),
        )
        gate = ToolCallGate(policy, host="agno", agent_id="support-bot")
        gate.engine._runs = RunStore(guard_keys=False, max_runs=4)
        for index in range(4):
            gate.check("wipe", SCHEMA, {"x": "v"}, session_id=f"halted-{index}")
        assert gate.check("read", SCHEMA, {"x": "v"}, session_id="new").decision == "allow"
        assert gate.engine._runs.tenants is False
        assert DecisionEngine(policy, state_dir=tmp_path / "door")._runs.tenants is True

    def test_a_door_store_can_be_built_as_one(self) -> None:
        store, _ = _store(guard_keys=False, tenants=True, max_per_principal=1)
        store.run("p", "1").halt("stop")
        with pytest.raises(runs.RunsFull):
            store.run("p", "2")


class TestACountedLoop:
    def test_is_state_that_refuses(self) -> None:
        store, _ = _store()
        run = store.run("p", "s")
        assert not holds_refusals(run)
        run._run_state._trips = 1
        assert holds_refusals(run)

    def test_outlasts_an_idle_hour(self) -> None:
        store, now = _store()
        policy = SecurityPolicy(
            allowed_tools=["*"], run_guard=RunGuard(loop_repeats=3, max_loop_period=1)
        )
        engine = DecisionEngine(policy, _runs=store)

        def check() -> str:
            verdict = engine.check(
                {
                    "schema": "airlock.check/v1",
                    "tool": {"name": "poll", "input_schema": SCHEMA},
                    "arguments": {"x": "v"},
                    "context": {"session_id": "S"},
                },
                principal="p",
            )
            return "allow" if verdict.decision == "allow" else str(verdict.rule_id)

        assert [check() for _ in range(3)] == ["allow", "allow", "policy_violation"]
        now[0] += runs.IDLE_SECONDS + 1  # one slow tool call
        assert [check() for _ in range(3)][-1] == "run_halted"  # the second loop halts it


class TestTheEngine:
    def test_refuses_a_session_it_cannot_keep_by_name(self, tmp_path: Path) -> None:
        audit = tmp_path / "audit.jsonl"
        engine = DecisionEngine(
            SecurityPolicy(allowed_tools=["*"], run_guard=RunGuard()),
            config=AirlockConfig(audit_log_path=audit),
            _runs=RunStore(max_per_principal=1),
        )

        def check(session: str) -> Any:
            return engine.check(
                {
                    "schema": "airlock.check/v1",
                    "tool": {"name": "read", "input_schema": SCHEMA},
                    "arguments": {"x": "v"},
                    "context": {"session_id": session},
                },
                principal="p",
            )

        assert check("s1").decision == "allow"
        engine._runs.run("p", "s1").halt("stop")
        refused = check("s2")
        assert (refused.decision, refused.rule_id, refused.block_reason) == (
            "deny",
            "door_runs_full",
            "rate_limit",
        )
        assert refused.retryable is True and refused.fix_hints
        assert check("s1").rule_id == "run_halted"
        records = list(iter_audit_records(audit))
        full = [r for r in records if r.get("rule_id") == "door_runs_full"]
        assert len(full) == 1 and full[0]["blocked"] is True
