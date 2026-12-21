"""A door's run store (``doors/runs.py``): a run is always droppable, and the holds table
keeps what its refusals must, keyed by principal and session: a halt for a day from when it
was set, loop trips, a reauth refusal and counts for the idle hour, a taint for a day. A
dropped session's next call gets that state back. Only a principal whose own halts fill its
bound gets no new session (``door_runs_full``); another principal never does for its
traffic, and when the whole table holds halts only the principal holding the most does."""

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
POLL = SecurityPolicy(allowed_tools=["*"], run_guard=RunGuard())
WIPE = SecurityPolicy(
    allowed_tools=["*"], denied_tools=["wipe"], run_guard=RunGuard(irreversible_tools=["wipe"])
)
LOOP = SecurityPolicy(allowed_tools=["*"], run_guard=RunGuard(loop_repeats=3, max_loop_period=1))


def _store(**bounds: Any) -> tuple[RunStore, list[float]]:
    now = [0.0]
    return RunStore(clock=lambda: now[0], **bounds), now


def _check(
    engine: DecisionEngine,
    session: str,
    *,
    tool: str = "read",
    x: str = "v",
    principal: str | None = "p",
    schema: dict[str, Any] | None = None,
) -> str:
    verdict = engine.check(
        {
            "schema": "airlock.check/v1",
            "tool": {"name": tool, "input_schema": schema or SCHEMA},
            "arguments": {"x": x},
            "context": {"session_id": session},
        },
        principal=principal,
    )
    return "allow" if verdict.decision == "allow" else str(verdict.rule_id)


def _recorded_warnings(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    """The events the engine's module logger warns of from now on (Airlock's log does not
    reach caplog: the module logger is recorded)."""
    from agent_airlock.doors import engine as engine_module

    logged: list[str] = []
    real = engine_module.logger

    class Recorder:
        def __getattr__(self, name: str) -> Any:
            return getattr(real, name)

        def warning(self, event: str, **fields: Any) -> None:
            logged.append(event)
            real.warning(event, **fields)

    monkeypatch.setattr(engine_module, "logger", Recorder())
    return logged


class TestARunIsAlwaysDroppable:
    def test_a_principal_past_its_bound_drops_a_run_holding_nothing_first(self) -> None:
        store, _ = _store(max_per_principal=2)
        store.run("p", "1").halt("stop")
        store.run("p", "2")
        store.run("p", "3")
        assert set(store._order) == {("p", "1"), ("p", "3")}

    def test_when_every_run_holds_state_the_oldest_goes_and_its_halt_is_held(self) -> None:
        store, _ = _store(max_per_principal=2)
        for session in ("1", "2"):
            store.run("p", session).halt("stop")
        assert not store.run("p", "3").halted  # admitted: a run never refuses a session
        assert ("p", "1") not in store._order and ("p", "1") in store._held
        assert store.run("p", "1").halted

    def test_the_store_wide_bound_takes_from_the_principal_holding_the_most(self) -> None:
        store, _ = _store(max_runs=3)
        quiet = store.run("q", "1")
        store.run("p", "1")
        store.run("p", "2")
        store.run("r", "1")
        assert store._order[("q", "1")].run is quiet and ("p", "1") not in store._order

    def test_the_store_wide_bound_takes_the_openers_own_run_among_equals(self) -> None:
        store, _ = _store(max_runs=4)
        store.run("q", "1")
        store.run("q", "2")
        store.run("p", "1")
        store.run("p", "2")
        store.run("p", "3")
        assert set(store._order) == {("q", "1"), ("q", "2"), ("p", "2"), ("p", "3")}

    def test_a_new_session_looks_at_no_more_runs_than_the_scan(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        store, _ = _store(max_per_principal=200)
        for index in range(200):
            store.run("p", str(index))._run_state._trips = 1
        looked: list[int] = []
        real = runs.holds_refusals
        monkeypatch.setattr(runs, "holds_refusals", lambda run: looked.append(1) or real(run))
        store.run("p", "new")
        assert len(looked) <= runs._DROP_SCAN

    def test_a_full_principal_costs_no_sweep_per_session(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        store, _ = _store(max_per_principal=4)
        for session in ("1", "2", "3", "4"):
            store.run("p", session).halt("stop")
        swept: list[float] = []
        real = store._sweep
        monkeypatch.setattr(store, "_sweep", lambda now: swept.append(now) or real(now))
        for index in range(30):
            store.run("p", f"new-{index}")
        assert len(swept) <= 1


class TestTheHoldsTable:
    def test_a_dropped_halted_session_is_still_refused(self, tmp_path: Path) -> None:
        engine = DecisionEngine(WIPE, state_dir=tmp_path, _runs=RunStore(max_per_principal=1))
        assert _check(engine, "victim", tool="wipe") == "wipe"
        assert _check(engine, "other") == "allow"  # the victim's run is dropped
        assert ("p", "victim") not in engine._runs._order
        assert _check(engine, "victim") == "run_halted"

    def test_its_loop_trips_come_back(self, tmp_path: Path) -> None:
        engine = DecisionEngine(LOOP, state_dir=tmp_path, _runs=RunStore(max_per_principal=1))
        assert [_check(engine, "S") for _ in range(3)] == ["allow", "allow", "policy_violation"]
        assert _check(engine, "other") == "allow"  # S's run is dropped, its trip held
        assert [_check(engine, "S") for _ in range(3)][-1] == "run_halted"  # the second trip

    def test_its_reauth_counts_come_back(self, tmp_path: Path) -> None:
        engine = DecisionEngine(REAUTH, state_dir=tmp_path, _runs=RunStore(max_per_principal=1))
        assert _reauth_check(engine, "s1") == "allow"
        assert _reauth_check(engine, "s2") == "allow"  # s1's run is dropped, its count held
        assert _reauth_check(engine, "s1") == "reauth_required"

    def test_trips_and_counts_follow_the_idle_hour(self) -> None:
        for wait, kept in ((runs.IDLE_SECONDS - 1, True), (runs.IDLE_SECONDS, False)):
            store, now = _store(max_per_principal=1)
            run = store.run("p", "s")
            run._run_state._trips = 1
            run.untrusted_reinvocation_count["t"] = 1
            store.run("p", "other")
            now[0] = wait
            back = store.run("p", "s")
            assert (back._run_state._trips, dict(back.untrusted_reinvocation_count)) == (
                (1, {"t": 1}) if kept else (0, {})
            )

    def test_a_halt_lasts_its_day_from_when_it_was_set(self) -> None:
        store, now = _store(max_per_principal=1)
        store.run("p", "s").halt("stop")
        store.run("p", "other")
        now[0] = runs.KEPT_SECONDS - 1
        assert store.run("p", "s").halted
        now[0] = runs.KEPT_SECONDS
        assert not store.run("p", "s").halted

    def test_a_halt_on_a_dropped_run_reaches_the_sessions_new_run(self) -> None:
        store, _ = _store(max_per_principal=1)
        old = store.run("p", "s")
        store.run("p", "other")
        new = store.run("p", "s")
        old.halt("late")  # a call still running in the dropped run halts it
        assert new.halted and ("p", "s") in store._held

    def test_past_its_bound_a_principal_loses_entries_holding_no_halt_first(self) -> None:
        store, _ = _store(max_per_principal=1, max_held_per_principal=3)
        store.run("p", "h").halt("stop")
        for session in ("a", "b", "c"):
            store.run("p", session)._run_state._trips = 1
        store.run("p", "last")
        assert set(store._held) == {("p", "h"), ("p", "b"), ("p", "c")}

    def test_its_counts_are_bounded_as_its_entries_are(self) -> None:
        store, _ = _store(max_per_principal=1, max_held_per_principal=4, max_held=6)
        for session in ("a", "b", "c"):
            run = store.run("p", session)
            run.untrusted_reinvocation_count.update({"t1": 1, "t2": 1})
        store.run("p", "last")  # a, b and c dropped: six counts, past the principal's four
        assert set(store._held) == {("p", "b"), ("p", "c")}  # a, the oldest, went
        assert store._counts_of["p"] == store._counts == 4

    def test_a_halted_session_keeps_only_its_halt(self) -> None:
        store, _ = _store(max_per_principal=1)
        run = store.run("p", "s")
        run.untrusted_reinvocation_count["t"] = 1
        run._run_state._trips = 1
        run.halt("stop")
        store.run("p", "other")
        held = store._held[("p", "s")]
        assert held.halted == "stop" and not held.soft()

    def test_a_principal_whose_own_halts_fill_its_bound_gets_no_new_session(
        self, tmp_path: Path
    ) -> None:
        engine = DecisionEngine(
            WIPE, state_dir=tmp_path, _runs=RunStore(max_per_principal=2, max_held_per_principal=2)
        )
        assert [_check(engine, s, tool="wipe") for s in ("1", "2")] == ["wipe", "wipe"]
        assert _check(engine, "3") == "door_runs_full"
        assert _check(engine, "1") == "run_halted"  # a held session is not a new one
        assert _check(engine, "q1", principal="q") == "allow"

    def test_its_counters_stay_in_step_with_its_entries(self) -> None:
        def in_step(store: RunStore) -> None:
            halts: dict[str | None, int] = {}
            counts: dict[str | None, int] = {}
            for (principal, _), held in store._held.items():
                if held.halted is not None:
                    halts[principal] = halts.get(principal, 0) + 1
                else:
                    counts[principal] = counts.get(principal, 0) + len(held.counts)
            assert store._halts_of == halts
            assert store._counts == sum(counts.values())
            assert store._counts_of == {p: n for p, n in counts.items() if n}

        store, now = _store(max_per_principal=1)
        first = store.run("p", "s")
        first.untrusted_reinvocation_count["t"] = 1
        store.run("p", "other")  # s held as counts
        in_step(store)
        first.halt("late")  # the dropped run is halted: its entry becomes a halt
        in_step(store)
        assert store.run("p", "s").halted  # restored
        in_step(store)
        now[0] = runs.KEPT_SECONDS + runs.IDLE_SECONDS
        store.run("p", "fresh")  # a sweep: the halt is over
        in_step(store)
        assert store._halts_of == {} and not store.run("p", "s").halted

    def test_a_principal_at_its_halt_bound_keeps_no_further_halt(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Once a principal's own halts fill its bound, a further session of it gets no
        new run until its oldest halt expires, and that session's own halt is logged
        (``door_halt_not_held``) and not kept past then: the bound stays a bound."""
        logged = _recorded_warnings(monkeypatch)
        now = [0.0]
        engine = DecisionEngine(
            WIPE,
            state_dir=tmp_path,
            _runs=RunStore(max_held_per_principal=2, clock=lambda: now[0]),
        )
        assert [_check(engine, s, tool="wipe") for s in ("1", "2")] == ["wipe", "wipe"]
        limited = {
            "type": "object",
            "properties": {"x": {"type": "string", "x-airlock": {"allow_hosts": ["a.example"]}}},
        }
        now[0] = 3600.0
        refused = _check(engine, "3", tool="wipe", x="https://b.example/", schema=limited)
        assert refused == "x-airlock"  # answered as itself
        assert "door_halt_not_held" in logged  # its halt cannot be held past the bound
        assert _check(engine, "3") == "door_runs_full"  # no new run meanwhile
        now[0] = runs.KEPT_SECONDS + 1  # the oldest halts expire
        assert _check(engine, "3") == "allow"  # and session 3's own halt was not kept

    def test_a_doors_own_refusal_at_the_bound_is_logged_not_held(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The same through ``halt_on_refusal``, the hook and standards doors' path: a
        refusal in a new session of a principal whose own halts fill its bound is logged
        (``door_halt_not_held``), holds nothing, and the session is refused new runs until
        the principal's oldest halt expires, and is not halted after that."""
        logged = _recorded_warnings(monkeypatch)
        now = [0.0]
        engine = DecisionEngine(
            WIPE,
            state_dir=tmp_path,
            _runs=RunStore(max_held_per_principal=2, clock=lambda: now[0]),
        )
        assert [_check(engine, s, tool="wipe") for s in ("1", "2")] == ["wipe", "wipe"]
        engine.halt_on_refusal("wipe", "policy_violation", principal="p", session_id="3")
        assert "door_halt_not_held" in logged
        assert ("p", "3") not in engine._runs._held and ("p", "3") not in engine._runs._order
        assert _check(engine, "3") == "door_runs_full"
        now[0] = runs.KEPT_SECONDS + 1
        assert _check(engine, "3") == "allow"

    def test_a_table_of_halts_refuses_only_the_principal_holding_the_most(self) -> None:
        store, _ = _store(max_held=3, max_held_per_principal=3)
        for session in ("1", "2"):
            store.run("p", session).halt("stop")
        store.run("q", "1").halt("stop")
        with pytest.raises(runs.RunsFull):
            store.run("p", "3")
        assert not store.run("q", "2").halted and not store.run("r", "1").halted

    def test_a_fifth_principal_is_never_refused_for_four_saturated_ones(
        self, tmp_path: Path
    ) -> None:
        for policy, calls, tool in ((POLL, 5, "read"), (WIPE, 1, "wipe")):
            engine = DecisionEngine(
                policy,
                state_dir=tmp_path / tool,
                _runs=RunStore(
                    max_runs=8, max_per_principal=2, max_held=8, max_held_per_principal=2
                ),
            )
            for principal in "abcd":
                for index in range(4):
                    for _ in range(calls):
                        _check(engine, f"s{index}", tool=tool, principal=principal)
            assert _check(engine, "e1", principal="e") == "allow", tool

    def test_a_halt_outside_the_gates_stands_while_other_runs_fill_the_bound(
        self, tmp_path: Path
    ) -> None:
        now = [0.0]
        engine = DecisionEngine(
            WIPE, state_dir=tmp_path, _runs=RunStore(max_per_principal=2, clock=lambda: now[0])
        )
        limited = {"type": "object", "properties": {"x": {"type": "string", "maxLength": 3}}}
        assert [_check(engine, s, tool="wipe") for s in ("s1", "s2")] == ["wipe", "wipe"]
        now[0] = 23 * 3600.0
        assert _check(engine, "s3", tool="wipe", x="toolong", schema=limited) != "allow"
        now[0] = runs.KEPT_SECONDS + 1  # s1's and s2's halts are over; s3's is not
        assert _check(engine, "s3") == "run_halted"


class TestALongSession:
    """A session id the request schema refuses (over 256 characters) names no run: a door's
    own refusal of it makes no run and no held entry, so no request can fill a bound with
    sessions no later call could name."""

    def test_makes_no_run_and_no_entry(self, tmp_path: Path) -> None:
        engine = DecisionEngine(POLL, state_dir=tmp_path)
        engine.halt_on_refusal("read", "policy_indeterminate", principal="p", session_id="L" * 257)
        engine.withdraw_admission("id", principal="p", session_id="L" * 257)
        assert len(engine._runs) == 0 and engine._runs.held() == 0

    def test_the_hook_doors_failed_check_fills_nothing(self, tmp_path: Path) -> None:
        from agent_airlock.doors.hosts import HOSTS, decide_hook

        engine = DecisionEngine(
            POLL, state_dir=tmp_path, _runs=RunStore(max_per_principal=2, max_held_per_principal=2)
        )
        host = HOSTS["claude-code"]
        adapter = host() if callable(host) else host

        def hook(session: str) -> int:
            payload = {
                "hook_event_name": "PreToolUse",
                "tool_name": "Read",
                "tool_input": {"file_path": "/tmp/x"},
                "tool_use_id": "tu-1",
                "session_id": session,
                "cwd": "/tmp",
            }
            return decide_hook(engine, adapter, payload, principal="tok").exit_code

        for index in range(4):
            hook(f"{index:04d}" + "x" * 253)
        assert len(engine._runs) == 0 and engine._runs.held() == 0
        assert hook("a-real-session") == 0


class TestShadowMode:
    def test_a_shadowed_reauth_refusal_marks_nothing(self, tmp_path: Path) -> None:
        policy = SecurityPolicy(
            allowed_tools=["*"], reauth_on_untrusted_reinvocation=True, enforcement="shadow"
        )
        engine = DecisionEngine(policy, state_dir=tmp_path)
        assert [_check(engine, "s") for _ in range(2)] == ["allow", "allow"]
        assert not engine._runs.run("p", "s")._run_state.reauth_refused

    def test_shadow_sessions_never_fill_a_principal(self, tmp_path: Path) -> None:
        for extra, calls in (
            ({"reauth_on_untrusted_reinvocation": True}, 2),
            ({"run_guard": RunGuard()}, 5),
        ):
            policy = SecurityPolicy(allowed_tools=["*"], enforcement="shadow", **extra)
            engine = DecisionEngine(
                policy,
                state_dir=tmp_path / str(calls),
                _runs=RunStore(max_per_principal=2, max_held_per_principal=2),
            )
            for index in range(4):
                for _ in range(calls):
                    _check(engine, f"s{index}")
            assert _check(engine, "new", x="other") == "allow"


class TestAnAdaptersStore:
    """An in-process adapter's agent id is the application's, not a tenant's credential, so
    its store has no per-principal bound and never refuses a new session."""

    def test_has_no_per_principal_bound(self) -> None:
        store, _ = _store(guard_keys=False, max_per_principal=2, max_runs=8)
        kept = [store.run("app", str(index)) for index in range(5)]
        assert len(store) == 5 and store.run("app", "0") is kept[0]

    def test_a_dropped_halted_session_is_still_refused(self, tmp_path: Path) -> None:
        from agent_airlock.integrations._engine_hooks import ToolCallGate

        gate = ToolCallGate(WIPE, host="t", agent_id="app")
        gate.engine._runs = RunStore(guard_keys=False, max_runs=2)

        def call(tool: str, session: str) -> str:
            verdict = gate.check(tool, SCHEMA, {"x": "v"}, session_id=session)
            return "allow" if verdict.decision == "allow" else str(verdict.rule_id)

        assert call("wipe", "victim") == "wipe"
        assert [call("wipe", "u1"), call("wipe", "u2")] == ["wipe", "wipe"]
        assert call("read", "victim") == "run_halted"

    def test_a_table_full_of_halts_drops_its_oldest_rather_than_refuse(
        self, caplog: pytest.LogCaptureFixture
    ) -> None:
        store, _ = _store(guard_keys=False, max_runs=1, max_held=2)
        for session in ("1", "2", "3"):
            store.run("app", session).halt("stop")
        assert store.held() == 2 and ("app", "1") not in store._held
        assert not store.run("app", "4").halted

    def test_is_the_engine_adapters_build(self, tmp_path: Path) -> None:
        from agent_airlock.integrations._engine_hooks import ToolCallGate

        gate = ToolCallGate(WIPE, host="agno", agent_id="support-bot")
        gate.engine._runs = RunStore(guard_keys=False, max_runs=4)
        for index in range(4):
            gate.check("wipe", SCHEMA, {"x": "v"}, session_id=f"halted-{index}")
        assert gate.check("read", SCHEMA, {"x": "v"}, session_id="new").decision == "allow"
        assert gate.engine._runs.tenants is False
        assert DecisionEngine(WIPE, state_dir=tmp_path / "door")._runs.tenants is True

    def test_a_door_store_can_be_built_as_one(self) -> None:
        store, _ = _store(guard_keys=False, tenants=True, max_held_per_principal=1)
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

    def test_follows_the_idle_hour(self, tmp_path: Path) -> None:
        store, now = _store()
        engine = DecisionEngine(LOOP, state_dir=tmp_path, _runs=store)
        assert [_check(engine, "S") for _ in range(3)] == ["allow", "allow", "policy_violation"]
        now[0] += runs.IDLE_SECONDS  # an hour idle: the trip is gone with the run
        assert [_check(engine, "S") for _ in range(3)][-1] == "policy_violation"


class TestTheEngine:
    def test_refuses_a_session_it_cannot_keep_by_name(self, tmp_path: Path) -> None:
        audit = tmp_path / "audit.jsonl"
        engine = DecisionEngine(
            SecurityPolicy(allowed_tools=["*"], run_guard=RunGuard()),
            config=AirlockConfig(audit_log_path=audit),
            _runs=RunStore(max_held_per_principal=1),
        )
        assert _check(engine, "s1") == "allow"
        engine._runs.run("p", "s1").halt("stop")
        verdict = engine.check(
            {
                "schema": "airlock.check/v1",
                "tool": {"name": "read", "input_schema": SCHEMA},
                "arguments": {"x": "v"},
                "context": {"session_id": "s2"},
            },
            principal="p",
        )
        assert (verdict.decision, verdict.rule_id, verdict.block_reason) == (
            "deny",
            "door_runs_full",
            "rate_limit",
        )
        assert verdict.retryable is True and verdict.fix_hints
        # No route ends a session, so the hint names the only way out: a halt's day.
        assert not any("end a session" in hint for hint in verdict.fix_hints)
        assert any("a day from when it was set" in hint for hint in verdict.fix_hints)
        assert _check(engine, "s1") == "run_halted"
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
    """Reauth counts and a reauth refusal never fill a principal: their runs are dropped
    like any other, and the table gives the counts back to the session within its hour."""

    def test_a_principals_1025th_session_is_admitted(self, tmp_path: Path) -> None:
        engine = DecisionEngine(REAUTH, state_dir=tmp_path)
        assert {_reauth_check(engine, f"s{i}") for i in range(runs.MAX_RUNS_PER_PRINCIPAL)} == {
            "allow"
        }
        first = engine._runs.run(None, "s1")
        assert runs.holds_counts(first) and not holds_refusals(first)
        assert _reauth_check(engine, "s-new") == "allow"
        # The least recently used run, s0, went; the table held its count.
        assert (None, "s0") not in engine._runs._order
        assert _reauth_check(engine, "s0") == "reauth_required"

    def test_a_fifth_principal_is_admitted(self, tmp_path: Path) -> None:
        engine = DecisionEngine(REAUTH, state_dir=tmp_path, _runs=RunStore(max_runs=4))
        for principal in ("a", "b", "c", "d"):
            assert _reauth_check(engine, "s", principal) == "allow"
        assert _reauth_check(engine, "s", "e") == "allow"
        assert len(engine._runs) == 4

    @staticmethod
    def _tool_check(engine: DecisionEngine, tool: str, session: str = "s") -> str:
        verdict = engine.check(
            {
                "schema": "airlock.check/v1",
                "tool": {"name": tool, "input_schema": SCHEMA},
                "arguments": {"x": "v"},
                "context": {"session_id": session},
            }
        )
        return "allow" if verdict.decision == "allow" else str(verdict.rule_id)

    def test_a_full_run_drops_no_count_at_the_threshold(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(runs, "MAX_COUNTED_TOOLS", 3)
        engine = DecisionEngine(REAUTH, state_dir=tmp_path)
        assert [self._tool_check(engine, f"t{i}") for i in range(3)] == ["allow"] * 3
        assert self._tool_check(engine, "t3") == "reauth_required"  # uncountable: a grant
        counted = engine._runs.run(None, "s").untrusted_reinvocation_count
        assert list(counted) == ["t0", "t1", "t2"]  # nothing dropped
        assert self._tool_check(engine, "t0") == "reauth_required"

    def test_a_count_below_the_threshold_makes_room(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(runs, "MAX_COUNTED_TOOLS", 3)
        policy = SecurityPolicy(
            allowed_tools=["*"],
            reauth_on_untrusted_reinvocation=True,
            untrusted_reinvocation_threshold=2,
        )
        engine = DecisionEngine(policy, state_dir=tmp_path)
        assert [self._tool_check(engine, f"t{i}") for i in range(4)] == ["allow"] * 4
        counted = engine._runs.run(None, "s").untrusted_reinvocation_count
        assert list(counted) == ["t1", "t2", "t3"]  # t0, counted once, below 2, went

    def test_room_is_made_past_a_count_at_the_threshold(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(runs, "MAX_COUNTED_TOOLS", 3)
        policy = SecurityPolicy(
            allowed_tools=["*"],
            reauth_on_untrusted_reinvocation=True,
            untrusted_reinvocation_threshold=2,
        )
        engine = DecisionEngine(policy, state_dir=tmp_path)
        calls = ["t0", "t0", "t1", "t2", "t3"]  # t0 reaches 2, the threshold, first
        assert [self._tool_check(engine, tool) for tool in calls] == ["allow"] * 5
        counted = engine._runs.run(None, "s").untrusted_reinvocation_count
        assert dict(counted) == {"t0": 2, "t2": 1, "t3": 1}  # t1, below it, went
        assert self._tool_check(engine, "t0") == "reauth_required"

    def test_a_run_counts_at_most_256_tools(self, tmp_path: Path) -> None:
        assert runs.MAX_COUNTED_TOOLS == 256
        engine = DecisionEngine(REAUTH, state_dir=tmp_path)
        tools = [f"tool-{index}" for index in range(256)]
        assert {self._tool_check(engine, tool) for tool in tools} == {"allow"}
        assert self._tool_check(engine, "tool-256") == "reauth_required"
        counted = engine._runs.run(None, "s").untrusted_reinvocation_count
        assert list(counted) == tools

    def test_a_refused_tools_count_outlasts_256_others(self, tmp_path: Path) -> None:
        engine = DecisionEngine(REAUTH, state_dir=tmp_path)
        assert [self._tool_check(engine, "send_email") for _ in range(2)] == [
            "allow",
            "reauth_required",
        ]
        others = [self._tool_check(engine, f"lookup_{index}") for index in range(256)]
        assert others.count("allow") == 255 and others[-1] == "reauth_required"
        assert self._tool_check(engine, "send_email") == "reauth_required"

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
