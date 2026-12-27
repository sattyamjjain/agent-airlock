"""A check's effect record is its own, not the tool's (1.3.14).

An in-process gate (``ToolCallGate``) checks a call that an ``@Airlock`` tool on the same
policy and ``tool_call_id`` may then run, so the gate's record has a key of its own: the tool
runs once, and the check's placeholder result is never returned as the tool's.
"""

from __future__ import annotations

import asyncio
import functools
import threading
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from agent_airlock import Airlock, AirlockContext, SecurityPolicy
from agent_airlock.context import tool_call_scope
from agent_airlock.doors.engine import DecisionEngine
from agent_airlock.doors.runs import effect_scope
from agent_airlock.effect_guard import (
    IN_PROCESS_SCOPE,
    EffectGuard,
    EffectRecord,
    EffectStatus,
    EffectStore,
    EffectStoreUnreadable,
    EffectTicket,
    InMemoryEffectStore,
    SQLiteEffectStore,
    _claim,
    checked_another_tool,
    held_apart,
    held_under,
    idempotency_key,
    is_scoped_id,
)
from agent_airlock.integrations._engine_hooks import ToolCallGate

SCHEMA = {"type": "object", "properties": {"path": {"type": "string"}}, "required": ["path"]}
ARGS = {"path": "a.txt"}


@pytest.fixture(params=["memory", "sqlite"])
def policy(request: pytest.FixtureRequest, tmp_path: Path) -> SecurityPolicy:
    sqlite = request.param == "sqlite"
    guard = EffectGuard(store=SQLiteEffectStore(tmp_path / "e.db")) if sqlite else EffectGuard()
    return SecurityPolicy(allowed_tools=["*"], effect_guard=guard)


def _gate(policy: SecurityPolicy, host: str = "strands") -> ToolCallGate:
    return ToolCallGate(policy, host=host)


def _check(gate: ToolCallGate, call_id: str = "call-1", **extra: Any) -> str:
    return gate.check("write_file", SCHEMA, ARGS, tool_call_id=call_id, **extra).decision


def _tool(policy: SecurityPolicy, ran: list[str]) -> Callable[..., Any]:
    @Airlock(policy=policy)
    def write_file(path: str) -> str:
        ran.append(path)
        return f"wrote {path}"

    return write_file


class TestTheHostsTool:
    @pytest.mark.parametrize("ambient", [True, False])
    def test_runs_once_after_the_check(self, policy: SecurityPolicy, ambient: bool) -> None:
        ran: list[str] = []
        tool, gate = _tool(policy, ran), _gate(policy)

        def dispatch() -> tuple[str, Any]:
            verdict = _check(gate)
            with tool_call_scope("call-1"):
                return verdict, tool(**ARGS)

        if ambient:
            with AirlockContext(agent_id="a", session_id="s"):
                assert dispatch() == ("allow", "wrote a.txt")
                assert _check(gate) == "deny"
        else:
            assert dispatch() == ("allow", "wrote a.txt")
            assert _check(gate) == "deny"
        # Run again under its id without a check, it answers with its own first result.
        with tool_call_scope("call-1"):
            assert tool(**ARGS) == "wrote a.txt"
        assert ran == ["a.txt"]

    def test_an_async_tool_runs_once_after_the_check(self, policy: SecurityPolicy) -> None:
        ran: list[str] = []

        @Airlock(policy=policy)
        async def write_file(path: str) -> str:
            ran.append(path)
            return f"wrote {path}"

        async def dispatch() -> Any:
            assert _check(_gate(policy)) == "allow"
            with tool_call_scope("call-1"):
                return await write_file(**ARGS)

        assert asyncio.run(dispatch()) == "wrote a.txt"
        assert ran == ["a.txt"]


class TestAReplayOfTheCheck:
    def test_is_refused_by_the_same_gate_and_by_another(self, policy: SecurityPolicy) -> None:
        gate = _gate(policy)
        assert _check(gate) == "allow"
        assert _check(gate) == "deny"
        assert _check(gate, session_id="other") == "deny"
        assert _check(_gate(policy, "haystack")) == "deny"
        assert _check(gate, "call-2") == "allow"

    def test_is_refused_once_the_tool_ran_unchecked(self, policy: SecurityPolicy) -> None:
        ran: list[str] = []
        with tool_call_scope("call-1"):
            assert _tool(policy, ran)(**ARGS) == "wrote a.txt"
        assert _check(_gate(policy)) == "deny"

    def test_a_withdrawn_check_leaves_nothing(self, policy: SecurityPolicy) -> None:
        gate = _gate(policy)
        assert _check(gate, session_id="s", resumed=True) == "allow"
        gate.withdraw("call-1", "s")
        assert _check(gate, session_id="s") == "allow"


class TestTheToolThatRunsAfterACheck:
    def _checked(self, policy: SecurityPolicy, name: str, *holders: Any) -> None:
        verdict = _gate(policy).check(name, SCHEMA, ARGS, tool_call_id="call-1", tags_from=holders)
        assert verdict.decision == "allow"

    @pytest.mark.parametrize("holders", [(), (print,), (lambda: 0,)])
    def test_is_the_one_checked(self, policy: SecurityPolicy, holders: tuple[Any, ...]) -> None:
        ran: list[str] = []
        self._checked(policy, "read_file", *holders)
        with tool_call_scope("call-1"):
            assert _tool(policy, ran)(**ARGS)["success"] is False
        with tool_call_scope("call-2"):
            assert _tool(policy, ran)(**ARGS) == "wrote a.txt"
        assert ran == ["a.txt"]

    @pytest.mark.parametrize("held_by", ["function", "partial", "wrapper", "object"])
    def test_may_have_a_name_of_the_frameworks(self, policy: SecurityPolicy, held_by: str) -> None:
        ran: list[str] = []
        tool = _tool(policy, ran)

        @functools.wraps(tool)
        def outer(path: str) -> Any:
            return tool(path=path)

        outer.__name__ = "outer"
        holders = {
            "function": (tool,),
            "partial": (functools.partial(functools.partial(outer)),),
            "wrapper": (outer,),
            "object": (SimpleNamespace(name="files-write"), tool),
        }[held_by]
        self._checked(policy, "files-write", *holders)
        with tool_call_scope("call-1"):
            assert tool(**ARGS) == "wrote a.txt"
            assert tool(**ARGS) == "wrote a.txt"  # its own first result
        assert ran == ["a.txt"]

    def test_is_judged_with_its_own_arguments(self, policy: SecurityPolicy) -> None:
        """A framework fills in defaults and builds types between the check and the run."""
        ran: list[str] = []
        self._checked(policy, "write_file")
        with tool_call_scope("call-1"):
            assert _tool(policy, ran)(path="b.txt") == "wrote b.txt"

    @pytest.mark.parametrize("result", [None, 3, "airlock door: checked, not run {}", "[3"])
    def test_a_record_that_names_no_function_names_none(self, result: Any) -> None:
        record = EffectRecord("k", "read_file", "key", EffectStatus.COMMITTED, result)
        assert checked_another_tool(record, "write_file")
        assert not checked_another_tool(record, "read_file")

    @pytest.mark.parametrize("scope", ["gate:in-process", "door:" + "a" * 64])
    def test_has_no_id_spelled_like_a_checks_record(
        self, policy: SecurityPolicy, scope: str
    ) -> None:
        ran: list[str] = []
        with tool_call_scope(f"{scope}:call-1"):
            assert _tool(policy, ran)(**ARGS)["success"] is False
        with tool_call_scope(f"x{scope}:call-1"):
            assert _tool(policy, ran)(**ARGS) == "wrote a.txt"
        with tool_call_scope("door:front:1"):
            assert _tool(policy, ran)(**ARGS) == "wrote a.txt"
        assert ran == ["a.txt", "a.txt"]

    def test_the_scopes_are_those_the_checks_use(self) -> None:
        assert is_scoped_id(f"{IN_PROCESS_SCOPE}:c") and is_scoped_id(f"{effect_scope('p')}:c")


def _door(policy: SecurityPolicy, tmp_path: Path) -> Callable[..., str]:
    engine = DecisionEngine(policy, agent_id="alice", state_dir=tmp_path)

    def check(call_id: str = "call-1", principal: str | None = None) -> str:
        request = {
            "schema": "airlock.check/v1",
            "tool": {"name": "write_file", "input_schema": SCHEMA},
            "arguments": ARGS,
            "context": {"tool_call_id": call_id},
        }
        return engine.check(request, principal=principal).decision

    return check


class TestADoorOnTheSameStore:
    def test_keeps_its_record_under_its_principal(
        self, policy: SecurityPolicy, tmp_path: Path
    ) -> None:
        door = _door(policy, tmp_path)
        assert door() == "allow"
        assert door() == "deny"
        assert door(principal="bob") == "allow"

    def test_refuses_a_call_a_gate_admitted(self, policy: SecurityPolicy, tmp_path: Path) -> None:
        """The gate may front a tool with no ``@Airlock``: its record is the only sign."""
        door = _door(policy, tmp_path)
        assert _check(_gate(policy)) == "allow"
        assert door() == door(principal="bob") == "deny"
        assert door("call-2") == "allow"

    def test_a_gate_admits_a_call_it_admitted(self, policy: SecurityPolicy, tmp_path: Path) -> None:
        """A door in front, then the gate: the host's tool runs, once."""
        ran: list[str] = []
        door, gate = _door(policy, tmp_path), _gate(policy)
        assert door() == "allow"
        assert _check(gate) == "allow"
        with tool_call_scope("call-1"):
            assert _tool(policy, ran)(**ARGS) == "wrote a.txt"
        assert _check(gate) == door() == "deny"
        assert ran == ["a.txt"]

    @pytest.mark.parametrize("readable", [True, False])
    def test_a_guard_with_its_own_admit_still_refuses(self, tmp_path: Path, readable: bool) -> None:
        """A guard that claims by itself skips the shared step; the look before it stays."""
        store: Any = InMemoryEffectStore() if readable else _ProtocolStore()

        class Guard(EffectGuard):
            def admit(self, **call: Any) -> EffectTicket:
                key = idempotency_key(call["tool_name"], call["arguments"])
                ticket = EffectTicket(
                    self, call["tool_name"], call["tool_call_id"], key, call["kind"]
                )
                record = EffectRecord(call["tool_call_id"], call["tool_name"], key)
                ticket.held = self.store.begin(record, rerun=False)
                return ticket

        policy = SecurityPolicy(allowed_tools=["*"], effect_guard=Guard(store=store))
        assert _check(_gate(policy)) == "allow"
        assert _door(policy, tmp_path)() == "deny"


class TestARecordOfAnOlderRelease:
    """A store file may hold a gate's record under the bare ``tool_call_id``."""

    @pytest.fixture
    def held(self, policy: SecurityPolicy) -> SecurityPolicy:
        store = policy.effect_guard.store  # type: ignore[union-attr]
        store.begin(
            EffectRecord("call-1", "write_file", idempotency_key("write_file", ARGS)), rerun=False
        )
        store.finish("call-1", EffectStatus.COMMITTED, "airlock door: checked, not run")
        return policy

    def test_still_refuses_a_gate_and_a_door(self, held: SecurityPolicy, tmp_path: Path) -> None:
        assert _check(_gate(held)) == "deny"
        assert _door(held, tmp_path)() == "deny"
        assert _check(_gate(held), "call-2") == "allow"

    def test_still_keeps_the_hosts_tool_from_running(self, held: SecurityPolicy) -> None:
        ran: list[str] = []
        with tool_call_scope("call-1"):
            answer = _tool(held, ran)(**ARGS)
        assert ran == []
        assert answer["success"] is False and "ran no tool" in answer["error"]


class _OtherStore:
    """A store of a host's own: ``begin`` is atomic, and it can be read by id."""

    def __init__(self) -> None:
        self._inner = InMemoryEffectStore()
        self.begin, self.finish = self._inner.begin, self._inner.finish
        self.release, self.get = self._inner.release, self._inner.get


class _ProtocolStore:
    """A store with the protocol's three operations and no more."""

    def __init__(self) -> None:
        self.inner = InMemoryEffectStore()
        self.finish, self.release = self.inner.finish, self.inner.release
        self.fails_on: str | None = None

    def begin(self, record: EffectRecord, *, rerun: bool) -> EffectRecord | None:
        if record.tool_call_id == self.fails_on:
            raise ConnectionError("store unreachable")
        return self.inner.begin(record, rerun=rerun)


class TestAStoreThatCannotBeReadById:
    @pytest.fixture
    def store(self) -> _ProtocolStore:
        store = _ProtocolStore()
        assert isinstance(store, EffectStore) and not hasattr(store, "get")
        return store

    @pytest.fixture
    def guarded(self, store: _ProtocolStore) -> SecurityPolicy:
        return SecurityPolicy(allowed_tools=["*"], effect_guard=EffectGuard(store=store))

    def test_a_call_that_ran_is_not_admitted(self, guarded: SecurityPolicy, tmp_path: Path) -> None:
        with tool_call_scope("call-1"):
            assert _tool(guarded, [])(**ARGS) == "wrote a.txt"
        assert _check(_gate(guarded)) == _door(guarded, tmp_path)() == "deny"
        assert _check(_gate(guarded), "call-2") == "allow"

    def test_a_door_refuses_a_call_a_gate_admitted(
        self, guarded: SecurityPolicy, tmp_path: Path
    ) -> None:
        assert _check(_gate(guarded)) == "allow"
        assert _door(guarded, tmp_path)() == "deny"

    def test_a_store_that_can_be_read_is_only_claimed_in(self) -> None:
        inner, claimed = InMemoryEffectStore(), []

        class Store:
            finish, release, get = inner.finish, inner.release, inner.get

            def begin(self, record: EffectRecord, *, rerun: bool) -> EffectRecord | None:
                claimed.append(record.tool_call_id)
                return inner.begin(record, rerun=rerun)

        policy = SecurityPolicy(allowed_tools=["*"], effect_guard=EffectGuard(store=Store()))
        assert _check(_gate(policy)) == "allow"
        assert len(claimed) == 1

    def test_a_look_is_made_once(
        self, guarded: SecurityPolicy, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        looks: list[str] = []
        real = held_under
        for module in ("core", "effect_guard"):
            monkeypatch.setattr(
                f"agent_airlock.{module}.held_under",
                lambda store, key: (looks.append(key), real(store, key))[1],
            )
        assert _check(_gate(guarded)) == "allow"
        assert looks == ["call-1"]

    def test_a_look_leaves_no_record_and_the_tool_runs(
        self, guarded: SecurityPolicy, store: _ProtocolStore
    ) -> None:
        ran: list[str] = []
        assert _check(_gate(guarded)) == "allow"
        assert store.inner.get("call-1") is None
        with tool_call_scope("call-1"):
            assert _tool(guarded, ran)(**ARGS) == "wrote a.txt"
        assert ran == ["a.txt"]

    def test_a_refused_check_leaves_the_calls_own_record(
        self, guarded: SecurityPolicy, store: _ProtocolStore
    ) -> None:
        with tool_call_scope("call-1"):
            _tool(guarded, [])(**ARGS)
        for _ in range(2):
            assert _check(_gate(guarded)) == "deny"
        held = store.inner.get("call-1")
        assert held is not None and held.status is EffectStatus.COMMITTED
        assert set(store.inner._records) == {"call-1"}

    def test_no_call_takes_over_a_look(self, store: _ProtocolStore) -> None:
        """A reversible call may run again under its own key: never under the look's."""
        seen: list[EffectRecord] = []
        begin = store.begin

        def spy(record: EffectRecord, *, rerun: bool) -> EffectRecord | None:
            seen.append(record)
            assert rerun is False
            return begin(record, rerun=rerun)

        store.begin = spy  # type: ignore[method-assign]
        assert held_under(store, "call-1") is held_under(store, "call-1") is None
        assert len({record.idempotency_key for record in seen}) == 2

    def test_a_look_that_fails_refuses_and_gives_the_claim_back(
        self, store: _ProtocolStore, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        store.fails_on = "call-1"
        record = EffectRecord("scoped", "write_file", "k")
        with held_apart(("call-1",)), pytest.raises(EffectStoreUnreadable, match="Connection"):
            _claim(store, record, rerun=False)
        assert store.inner.get("scoped") is None

    def test_a_store_that_fails_admits_nothing(
        self, guarded: SecurityPolicy, store: _ProtocolStore
    ) -> None:
        store.fails_on = "call-1"
        assert _check(_gate(guarded)) == "deny"

    def test_one_of_two_gates_at_once_is_admitted(self, guarded: SecurityPolicy) -> None:
        gates = [_gate(guarded), _gate(guarded, "haystack")]
        with ThreadPoolExecutor(2) as pool:
            for index in range(60):
                start = threading.Barrier(2)

                def run(gate: ToolCallGate, start: threading.Barrier = start) -> str:
                    start.wait()
                    return _check(gate, f"c{index}")  # noqa: B023 - run at once, in this turn

                assert sorted(pool.map(run, gates)) == ["allow", "deny"]


class TestChecksAtTheSameTime:
    def test_one_of_two_gates_is_admitted(self, policy: SecurityPolicy) -> None:
        gates = [_gate(policy), _gate(policy, "haystack")]
        with ThreadPoolExecutor(len(gates)) as pool:
            for index in range(40):
                start = threading.Barrier(len(gates))

                def run(
                    gate: ToolCallGate,
                    call_id: str = f"c{index}",
                    start: threading.Barrier = start,
                ) -> str:
                    start.wait()
                    return _check(gate, call_id)

                assert sorted(pool.map(run, gates)) == ["allow", "deny"]

    @pytest.mark.parametrize("own_store", [False, True])
    @pytest.mark.parametrize("first", ["gate", "host"])
    def test_a_record_made_after_the_first_look_still_refuses(
        self,
        policy: SecurityPolicy,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        own_store: bool,
        first: str,
    ) -> None:
        """The look and the claim are one step: here the early look sees nothing."""
        monkeypatch.setattr("agent_airlock.core._held_unscoped", lambda *_: False)
        if own_store:
            policy = SecurityPolicy(
                allowed_tools=["*"], effect_guard=EffectGuard(store=_OtherStore())
            )
        door, gate = _door(policy, tmp_path), _gate(policy)
        if first == "gate":
            assert _check(gate) == "allow"
        else:
            with tool_call_scope("call-1"):
                _tool(policy, [])(**ARGS)
            assert _check(gate) == "deny"
        assert door() == "deny"

    @pytest.mark.parametrize("early_look", [True, False])
    def test_the_refusal_says_whose_call_it_was(
        self, policy: SecurityPolicy, monkeypatch: pytest.MonkeyPatch, early_look: bool
    ) -> None:
        """Other arguments under an id the host's tool used: not this check's own replay."""
        with tool_call_scope("call-1"):
            _tool(policy, [])(**ARGS)
        if not early_look:
            monkeypatch.setattr("agent_airlock.core._held_unscoped", lambda *_: False)
        verdict = _gate(policy).check("write_file", SCHEMA, {"path": "b"}, tool_call_id="call-1")
        assert verdict.rule_id == "door_replay_not_admitted"
