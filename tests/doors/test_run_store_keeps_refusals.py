"""A door's run store never drops a run that holds state that refuses calls to make room
(``doors/runs.py``): a count bound drops the least recently used run holding none, and
when every run it could drop holds some, the new session is refused (``door_runs_full``)
rather than a halt, a counted loop, a taint or a reauth refusal lost. A run holding only
reauth counts is dropped after the runs holding nothing and before any that refuses."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from agent_airlock import Airlock, AirlockContext, SecurityPolicy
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


REAUTH = SecurityPolicy(
    allowed_tools=["*"], reauth_on_untrusted_reinvocation=True, untrusted_reinvocation_threshold=1
)


def _reauth_check(engine: DecisionEngine, session: str, principal: str | None = None) -> str:
    verdict = engine.check(
        {
            "schema": "airlock.check/v1",
            "tool": {"name": "read", "input_schema": SCHEMA},
            "arguments": {"x": "v"},
            "context": {"session_id": session},
        },
        principal=principal,
    )
    return "allow" if verdict.decision == "allow" else str(verdict.rule_id)


def _counted(run: Any) -> Any:
    run.untrusted_reinvocation_count["read"] = 1
    return run


def _kept(store: RunStore) -> set[tuple[str | None, str]]:
    """The runs ``store`` keeps, read without touching them (``run()`` would make one)."""
    return set(store._order)


class TestReauthCounts:
    """A reauth count holds a run only once the reauth guard refused a call in it: until
    then a count bound drops the run after every run holding nothing, and before any run
    that holds refusals, and the idle hour drops it as any other."""

    def test_a_principals_1025th_session_is_admitted(self, tmp_path: Path) -> None:
        engine = DecisionEngine(REAUTH, state_dir=tmp_path)
        assert {_reauth_check(engine, f"s{i}") for i in range(runs.MAX_RUNS_PER_PRINCIPAL)} == {
            "allow"
        }
        first = engine._runs.run(None, "s1")
        assert runs.holds_counts(first) and not holds_refusals(first)
        assert _reauth_check(engine, "s-new") == "allow"
        # The least recently used run, s0, went, and its count with it.
        assert _reauth_check(engine, "s0") == "allow"

    def test_a_fifth_principal_is_admitted(self, tmp_path: Path) -> None:
        engine = DecisionEngine(REAUTH, state_dir=tmp_path, _runs=RunStore(max_runs=4))
        for principal in ("a", "b", "c", "d"):
            assert _reauth_check(engine, "s", principal) == "allow"
        assert _reauth_check(engine, "s", "e") == "allow"
        assert len(engine._runs) == 4

    def test_a_counted_run_goes_after_plain_runs_and_before_refusing_ones(self) -> None:
        store, _ = _store(max_per_principal=3)
        counted = _counted(store.run("p", "1"))
        halted = store.run("p", "2")
        halted.halt("stop")
        store.run("p", "3")
        _counted(store.run("p", "4"))  # drops the plain run, though the counted one is older
        assert _kept(store) == {("p", "1"), ("p", "2"), ("p", "4")}
        store.run("p", "5")  # no plain run left: the least recently used counted one goes
        assert _kept(store) == {("p", "2"), ("p", "4"), ("p", "5")}
        assert store.run("p", "2") is halted and counted is not store.run("p", "4")
        _counted(store.run("p", "5"))._run_state.mark_reauth_refused()
        store.run("p", "4")._run_state.mark_reauth_refused()
        with pytest.raises(runs.RunsFull):  # every run holds refusals
            store.run("p", "6")

    def test_the_store_wide_bound_takes_plain_runs_then_counted_ones(self) -> None:
        store, _ = _store(max_runs=3)
        _counted(store.run("p", "1"))
        store.run("q", "1")
        store.run("r", "1").halt("stop")
        _counted(store.run("s", "1"))  # drops the plain run, though the counted one is older
        assert _kept(store) == {("p", "1"), ("r", "1"), ("s", "1")}
        store.run("t", "1")  # no plain run left: the least recently used counted one goes
        assert _kept(store) == {("r", "1"), ("s", "1"), ("t", "1")}

    def test_an_adapters_store_drops_plain_then_counted_then_refusing(self) -> None:
        store, _ = _store(guard_keys=False, max_runs=3)
        store.run("app", "1").halt("stop")
        _counted(store.run("app", "2"))
        store.run("app", "3")
        _counted(store.run("app", "4"))
        assert _kept(store) == {("app", "1"), ("app", "2"), ("app", "4")}
        store.run("app", "5")  # no plain run left: the least recently used counted one goes
        assert _kept(store) == {("app", "1"), ("app", "4"), ("app", "5")}

    def test_a_run_whose_reauth_guard_refused_is_kept(self, tmp_path: Path) -> None:
        engine = DecisionEngine(REAUTH, state_dir=tmp_path, _runs=RunStore(max_per_principal=1))
        assert [_reauth_check(engine, "s1") for _ in range(2)] == ["allow", "reauth_required"]
        run = engine._runs.run(None, "s1")
        assert run._run_state.reauth_refused and holds_refusals(run)
        assert _reauth_check(engine, "s2") == "door_runs_full"
        assert _reauth_check(engine, "s1") == "reauth_required"

    def test_a_counted_run_dropped_for_another_loses_its_count(self, tmp_path: Path) -> None:
        engine = DecisionEngine(REAUTH, state_dir=tmp_path, _runs=RunStore(max_per_principal=1))
        assert _reauth_check(engine, "s1") == "allow"
        assert _reauth_check(engine, "s2") == "allow"
        assert _reauth_check(engine, "s1") == "allow"  # a new run: the cost of admitting s2

    def test_a_run_counts_at_most_max_counted_tools(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(runs, "MAX_COUNTED_TOOLS", 3)
        engine = DecisionEngine(REAUTH, state_dir=tmp_path)

        def call(tool: str) -> str:
            verdict = engine.check(
                {
                    "schema": "airlock.check/v1",
                    "tool": {"name": tool, "input_schema": SCHEMA},
                    "arguments": {"x": "v"},
                    "context": {"session_id": "s"},
                }
            )
            return "allow" if verdict.decision == "allow" else str(verdict.rule_id)

        assert [call(tool) for tool in ("t0", "t1", "t2", "t3")] == ["allow"] * 4
        run = engine._runs.run(None, "s")
        assert list(run.untrusted_reinvocation_count) == ["t1", "t2", "t3"]
        assert call("t3") == "reauth_required"
        assert call("t0") == "allow"  # its count was the least recently counted, dropped

    def test_a_run_counts_at_most_256_tools(self, tmp_path: Path) -> None:
        assert runs.MAX_COUNTED_TOOLS == 256
        engine = DecisionEngine(REAUTH, state_dir=tmp_path)

        def call(tool: str) -> str:
            verdict = engine.check(
                {
                    "schema": "airlock.check/v1",
                    "tool": {"name": tool, "input_schema": SCHEMA},
                    "arguments": {"x": "v"},
                    "context": {"session_id": "s"},
                }
            )
            return "allow" if verdict.decision == "allow" else str(verdict.rule_id)

        tools = [f"tool-{index}" for index in range(257)]
        assert {call(tool) for tool in tools} == {"allow"}
        counted = engine._runs.run(None, "s").untrusted_reinvocation_count
        assert len(counted) == 256 and list(counted) == tools[1:]
        assert call(tools[-1]) == "reauth_required"
        assert call(tools[0]) == "allow"  # its count was the least recently counted, dropped

    def test_the_guard_marks_the_run_set_around_an_airlock_call(self) -> None:
        @Airlock(policy=REAUTH)
        def read(x: str) -> str:
            return x

        with AirlockContext(agent_id="agent") as run:
            read(x="v")
            assert not run._run_state.reauth_refused
            refused = read(x="v")
        assert isinstance(refused, dict) and refused["success"] is False
        assert run._run_state.reauth_refused
