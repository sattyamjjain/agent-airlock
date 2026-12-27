"""What runs is what the gates read: the arguments are compared again after each wait between
the last gate and the tool (1.3.14)."""

from __future__ import annotations

import asyncio
import dataclasses
import functools
import gc
import inspect
import json
import random
import sys
import types
from collections import UserList
from collections.abc import AsyncIterator, Callable, Iterator, Mapping
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

import agent_airlock
from agent_airlock import (
    Airlock,
    AirlockConfig,
    AirlockContext,
    SecurityPolicy,
    _held_arguments,
    core,
    sandbox,
)
from agent_airlock._arg_walk import BoundArguments
from agent_airlock._held_arguments import ArgumentsChangedError, HeldArguments, set_apart
from agent_airlock.approvals import StandingGrant
from agent_airlock.conformance.decision_log import DecisionLog
from agent_airlock.effect_guard import EffectGuard, InMemoryEffectStore
from agent_airlock.filesystem import FilesystemPolicy
from agent_airlock.integrations import (
    agno,
    dspy,
    llamaindex,
    microsoft_agent_framework,
    semantic_kernel,
)
from agent_airlock.integrations._engine_hooks import ToolCallGate

Edit = Callable[[], None]


@dataclasses.dataclass
class Fields:
    n: int


class EditingLog(DecisionLog):
    """A decision log during whose first write ``edit`` runs, as another task might."""

    edit: Edit | None = None

    def append(self, *args: Any, **kwargs: Any) -> Any:
        edit, self.edit = self.edit, None
        if edit is not None:
            edit()
        return super().append(*args, **kwargs)


@pytest.fixture
def log(tmp_path: Path) -> EditingLog:
    return EditingLog(tmp_path / "decisions.jsonl")


@pytest.fixture
def config(tmp_path: Path, log: EditingLog) -> AirlockConfig:
    root = tmp_path / "root"
    root.mkdir()
    return AirlockConfig(
        decision_log=log,
        filesystem_policy=FilesystemPolicy(allowed_roots=[root]),
        enable_audit_log=True,
        audit_log_path=tmp_path / "audit.jsonl",
    )


@pytest.fixture(params=["sync", "async"])
def run(request: pytest.FixtureRequest) -> Callable[..., Any]:
    """Call ``tool`` under ``@Airlock`` as a sync or an async function."""

    def call(tool: Callable[..., Any], options: dict[str, Any], *args: Any, **kwargs: Any) -> Any:
        if request.param == "sync":
            return Airlock(**options)(tool)(*args, **kwargs)

        async def atool(*args: Any, **kwargs: Any) -> Any:
            return tool(*args, **kwargs)

        atool.__signature__ = inspect.signature(tool)  # type: ignore[attr-defined]
        atool.__annotations__ = tool.__annotations__
        atool.__name__ = tool.__name__
        return asyncio.run(Airlock(**options)(atool)(*args, **kwargs))

    return call


def _open(**fields: Any) -> SecurityPolicy:
    return SecurityPolicy(allowed_tools=["*"], **fields)


def _within_call(run: Callable[..., Any]) -> Callable[..., Any]:
    """``run`` for the framework's tool call ``call-1``."""

    def call(*args: Any, **kwargs: Any) -> Any:
        with AirlockContext(agent_id="a", session_id="s", metadata={"tool_call_id": "call-1"}):
            return run(*args, **kwargs)

    return call


def _blocked(config: AirlockConfig) -> list[dict[str, Any]]:
    lines = Path(str(config.audit_log_path)).read_text().splitlines()
    records = [json.loads(line) for line in lines if line.startswith("{")]
    return [record for record in records if record["blocked"]]


class Tagged(str):
    unit: str


class TestTheDecisionLogsWrite:
    def test_a_methods_own_object_may_change(self, log: EditingLog, config: AirlockConfig) -> None:
        @dataclasses.dataclass
        class Kit:
            calls: int = 0

            @Airlock(policy=_open(), config=config, return_dict=True)
            def pay(self, order: Any) -> str:
                return f"paid {order['to']}"

        kit, order = Kit(), {"to": "alice"}
        log.edit = lambda: setattr(kit, "calls", 1)
        assert kit.pay(order=order)["success"] is True and kit.calls == 1
        log.edit = lambda: order.update(to="bob")
        assert kit.pay(order=order)["success"] is False

    @pytest.mark.parametrize("approved", [True, False])
    def test_what_an_approval_binds_to_is_compared(
        self, log: EditingLog, config: AirlockConfig, approved: bool
    ) -> None:
        amount = Tagged("5")
        amount.unit = "INR"
        grants = [StandingGrant("pay", {"amount": amount})]
        policy = _open(escalate_tools={"pay": "r"}, standing_grants=grants)

        @Airlock(policy=policy if approved else _open(), config=config, return_dict=True)
        def pay(amount: Any) -> str:
            return "paid"

        assert pay(amount=amount)["success"] is True
        log.edit = lambda: setattr(amount, "unit", "USD")
        assert pay(amount=amount)["success"] is not approved

    def test_a_changed_argument_is_refused(
        self, run: Callable[..., Any], log: EditingLog, config: AirlockConfig
    ) -> None:
        order = {"to": "alice"}
        ran: list[Any] = []
        log.edit = lambda: order.update(to="bob")

        def pay(order: Any) -> str:
            ran.append(order)
            return "paid"

        answer = run(pay, {"policy": _open(), "config": config}, order=order)
        assert ran == []
        assert answer["block_reason"] == "policy_indeterminate"
        assert "changed after they were checked" in answer["error"]
        decision, outcome = [record.details or {} for record in log.records()]
        assert decision["verdict"] == "allow"
        assert outcome["outcome"] == "arguments_changed"
        assert log.verify()
        blocked = _blocked(config)
        assert [record["tool_name"] for record in blocked] == ["pay"]

    def test_the_call_gives_back_what_it_took(
        self, run: Callable[..., Any], log: EditingLog, config: AirlockConfig
    ) -> None:
        order = {"to": "alice"}
        seen: list[tuple[str, Any]] = []
        config.on_blocked = lambda tool, _reason, details: seen.append(
            (tool, details["violation_type"])
        )
        policy = _open(
            rate_limits={"pay": "1/hour"}, effect_guard=EffectGuard(store=InMemoryEffectStore())
        )
        options = {"policy": policy, "config": config}

        def pay(order: Any) -> str:
            return f"paid {order['to']}"

        run = _within_call(run)
        log.edit = lambda: order.update(to="bob")
        assert run(pay, options, order=order)["success"] is False
        assert seen == [("pay", "arguments_changed")]
        # The rate token and the call id are free again: the retry is a first attempt.
        assert run(pay, options, order=order) == "paid bob"

    def test_a_replay_runs_nothing_and_is_not_refused(
        self, run: Callable[..., Any], log: EditingLog, config: AirlockConfig
    ) -> None:
        order: dict[str, Any] = {"to": "alice"}
        policy = _open(effect_guard=EffectGuard(store=InMemoryEffectStore()))
        options = {"policy": policy, "config": config}

        def pay(order: Any) -> str:
            return "paid"

        run = _within_call(run)
        first = run(pay, options, order=order)
        log.edit = lambda: order.update(to="bob")
        assert run(pay, options, order=order) == first

    @pytest.mark.parametrize("shape", [UserList, lambda items: {"a": [items]}])
    def test_a_value_the_path_gate_read_is_compared(
        self, run: Callable[..., Any], log: EditingLog, config: AirlockConfig, shape: Any
    ) -> None:
        root = config.filesystem_policy.allowed_roots[0]  # type: ignore[union-attr]
        paths = [str(Path(root) / "a.txt")]
        held = shape(paths)
        target = held.data if isinstance(held, UserList) else paths
        log.edit = lambda: target.__setitem__(0, "/etc/passwd")

        def read(paths: Any) -> str:
            return "read"

        assert run(read, {"policy": _open(), "config": config}, paths=held)["success"] is False

    def test_an_unchanged_call_runs(self, run: Callable[..., Any], config: AirlockConfig) -> None:
        class Rolls(Mapping[str, Any]):
            """A mapping whose value is worked out each time it is read."""

            def __getitem__(self, key: str) -> float:
                return random.random()

            def __iter__(self) -> Iterator[str]:
                return iter(["roll"])

            def __len__(self) -> int:
                return 1

        def tool(value: Any) -> str:
            return "ran"

        options = {"config": AirlockConfig(decision_log=config.decision_log)}
        loop: list[Any] = []
        loop.append(loop)
        values = [Rolls(), {"in": Rolls()}, (n for n in range(2)), object(), loop]
        for value in [*values, float("nan"), {1, 2}, b"x", None]:
            assert run(tool, options, value=value) == "ran"

    def test_only_what_the_model_wrote_is_compared(self, monkeypatch: pytest.MonkeyPatch) -> None:
        class Wrapper:
            pass

        monkeypatch.setattr(
            _held_arguments, "is_framework_object", lambda value: isinstance(value, Wrapper)
        )
        state, order, wrapper = {"n": 1}, {"n": 1}, Wrapper()
        arguments = BoundArguments({"state": state, "order": order, "run": wrapper})
        arguments = arguments.filled_by_host(frozenset({"state"}))
        held = HeldArguments(arguments, walked=True)
        state["n"] = 2
        assert not held.changed(arguments)
        order["n"] = 2
        assert held.changed(arguments)

        arguments = BoundArguments({"run": Fields(1)})
        monkeypatch.setattr(_held_arguments, "is_framework_object", lambda _value: True)
        assert not HeldArguments(arguments, walked=True).changed({"run": Fields(2)})
        arguments.model_written = frozenset({"run"})
        after = BoundArguments({"run": Fields(2)})
        after.model_written = arguments.model_written
        assert HeldArguments(arguments, walked=True).changed(after)

    def test_state_the_host_changes_is_its_own(self) -> None:
        held = {"a": 1}
        arguments = SimpleNamespace(state=held)
        reading = HeldArguments({"host": arguments, "n": 1}, walked=True)
        held["a"] = 2
        assert not reading.changed({"host": arguments, "n": 1})
        assert reading.changed({"host": arguments, "n": 2})


class TestReadings:
    @pytest.mark.parametrize(
        ("before", "after"),
        [
            (1, True),
            ([1], [1, 2]),
            ({"a": 1}, {"b": 1}),
            ({"a": [1]}, {"a": [2]}),
            ("a", ["a"]),
            ({"a": 1}, {"a": 1, "b": 2}),
        ],
    )
    def test_a_change_is_seen(self, before: Any, after: Any) -> None:
        assert HeldArguments({"v": before}, walked=False).changed({"v": after})
        assert not HeldArguments({"v": before}, walked=False).changed({"v": before})

    def test_only_the_part_that_never_reads_twice_alike_is_left_out(self) -> None:
        class Counts(Mapping[str, Any]):
            reads = 0

            def __getitem__(self, key: str) -> int:
                self.reads += 1
                return self.reads

            def __iter__(self) -> Iterator[str]:
                return iter(["n"])

            def __len__(self) -> int:
                return 1

        value = {"counts": Counts(), "to": "alice", "all": [Counts()]}
        held = HeldArguments({"v": value}, walked=False)
        assert not held.changed({"v": value})
        value["to"] = "bob"
        assert held.changed({"v": value})

    def test_a_value_that_can_no_longer_be_read_has_changed(self) -> None:
        class Rows(Mapping[str, Any]):
            failures = 0
            text = "a"

            def __getitem__(self, key: str) -> str:
                return self.text

            def __iter__(self) -> Iterator[str]:
                if self.failures > 0:
                    self.failures -= 1
                    raise RuntimeError("changed size during iteration")
                return iter(["row"])

            def __len__(self) -> int:
                return 1

        rows = Rows()
        held = HeldArguments({"v": rows}, walked=True)
        rows.failures = 1  # the next reading succeeds, and is the one compared
        assert not held.changed({"v": rows})
        rows.failures, rows.text = 1, "b"
        assert held.changed({"v": rows})
        rows.failures = 1_000
        assert held.changed({"v": rows})
        never_read = HeldArguments({"v": rows}, walked=True)
        assert not never_read.changed({"v": rows}) and not never_read.changed({"v": 1})
        by_class = HeldArguments({"v": rows}, walked=False)  # where no gate read the value
        assert not by_class.changed({"v": rows})
        assert all(by_class.changed({"v": other}) for other in (1, {"row": "b"}, Path("b")))

    def test_a_path_object_is_read_by_its_text(self) -> None:
        class Entry:
            path = "/a"

            def __fspath__(self) -> str:
                return self.path

        entry = Entry()
        read = HeldArguments({"v": entry}, walked=True)
        unread = HeldArguments({"v": entry}, walked=False)
        entry.path = "/b"
        assert read.changed({"v": entry}) and not unread.changed({"v": entry})

    def test_a_copy_for_another_thread_shares_no_container(self) -> None:
        thing = object()
        loop: list[Any] = [thing]
        loop.append(loop)
        value = {"a": [1, ({"b": 2},)], "loop": loop}
        copied = set_apart(value)
        assert copied["a"] == value["a"]
        value["a"][1][0]["b"] = 3
        assert copied["a"] == [1, ({"b": 2},)]
        deep: Any = "end"
        for _ in range(5_000):
            deep = [deep]
        assert set_apart(deep)[0][0] == deep[0][0]
        assert copied["loop"][0] is thing and copied["loop"][1] is copied["loop"]


class TestABodyThatStartsLater:
    """A generator tool's body starts when its caller first reads it."""

    def test_a_generator(self, config: AirlockConfig) -> None:
        ran: list[Any] = []

        @Airlock(policy=_open(), config=config)
        def lines(paths: Any, *rest: Any, **more: Any) -> Iterator[str]:
            ran.append((lambda: paths)())
            yield "line"

        root = str(config.filesystem_policy.allowed_roots[0])  # type: ignore[union-attr]
        assert list(lines([root + "/a"])) == ["line"]
        ran.clear()
        paths = [root + "/a"]
        stream = lines(paths)
        paths[0] = "/etc/passwd"
        with pytest.raises(ArgumentsChangedError, match="lines"):
            next(stream)
        assert ran == []
        assert [r["block_reason"] for r in _blocked(config)] == ["policy_indeterminate"]

    def test_a_generator_an_approval_admitted(self) -> None:
        amount = Tagged("5")
        amount.unit = "INR"
        grants = [StandingGrant("pay", {"amount": amount})]

        @Airlock(policy=_open(escalate_tools={"pay": "r"}, standing_grants=grants))
        def pay(amount: Any) -> Iterator[str]:
            yield amount.unit

        assert list(pay(amount)) == ["INR"]
        stream = pay(amount)
        amount.unit = "USD"
        with pytest.raises(ArgumentsChangedError, match="pay"):
            next(stream)

    def test_an_async_generator(self, config: AirlockConfig) -> None:
        @Airlock(policy=_open(), config=config)
        async def lines(paths: Any) -> AsyncIterator[str]:
            yield "line"

        async def main(edited: bool) -> list[str]:
            root = str(config.filesystem_policy.allowed_roots[0])  # type: ignore[union-attr]
            paths = [root + "/a"]
            stream: Any = lines(paths)
            if asyncio.iscoroutine(stream):
                stream = await stream
            if edited:
                paths[0] = "/etc/passwd"
            return [line async for line in stream]

        assert asyncio.run(main(False)) == ["line"]
        with pytest.raises(ArgumentsChangedError):
            asyncio.run(main(True))

    @pytest.mark.parametrize("reader", ["gates", "log"])
    def test_either_reader_of_the_arguments_counts(
        self, config: AirlockConfig, reader: str
    ) -> None:
        if reader == "gates":
            config = AirlockConfig(filesystem_policy=config.filesystem_policy)
        else:
            config = AirlockConfig(decision_log=config.decision_log)

        @Airlock(policy=_open(), config=config)
        def lines(names: Any) -> Iterator[str]:
            yield from names

        names = ["a"]
        stream = lines(names)
        names[0] = "b"
        with pytest.raises(ArgumentsChangedError):
            next(stream)

    def test_a_coroutine(self, config: AirlockConfig) -> None:
        async def body(names: Any) -> str:
            return str(names)

        def tool(names: Any) -> Any:
            return body(names)

        guarded = Airlock(policy=_open(), config=config)(tool)

        async def main(func: Any) -> Any:
            names = ["a"]
            coroutine = func(names)
            names[0] = "b"
            return await coroutine

        assert asyncio.run(main(guarded)) == "['b']"  # another function's body
        tool.__wrapped__ = body  # type: ignore[attr-defined]
        with pytest.raises(ArgumentsChangedError):
            asyncio.run(main(guarded))

    @pytest.mark.parametrize("passes", ["result", "iterates"])
    @pytest.mark.parametrize("edited", [False, True])
    def test_a_body_under_several_decorators(
        self, config: AirlockConfig, passes: str, edited: bool
    ) -> None:
        def plain(func: Any) -> Any:
            @functools.wraps(func)
            def inner(*args: Any, **kwargs: Any) -> Any:
                return func(*args, **kwargs)

            return inner

        def iterates(func: Any) -> Any:
            @functools.wraps(func)
            def inner(*args: Any, **kwargs: Any) -> Any:
                yield from func(*args, **kwargs)

            return inner

        @dataclasses.dataclass
        class Kit:
            calls: int = 0

            @Airlock(policy=_open(), config=config)
            @plain
            @(plain if passes == "result" else iterates)
            @plain
            def lines(self, names: Any) -> Iterator[str]:
                yield from names

        kit, names = Kit(), ["a"]
        stream = kit.lines(names)
        kit.calls += 1  # the method's own object is the host's
        if edited:
            names[0] = "b"
            with pytest.raises(ArgumentsChangedError):
                next(stream)
        else:
            assert list(stream) == ["a"]

    @pytest.mark.parametrize("kind", ["generator", "async generator", "coroutine"])
    def test_its_reading_is_let_go_once_the_body_starts(
        self, config: AirlockConfig, kind: str
    ) -> None:
        def readings() -> int:
            gc.collect()
            return sum(isinstance(each, HeldArguments) for each in gc.get_objects())

        def lines(names: Any) -> Iterator[int]:
            yield readings()

        async def later(names: Any) -> AsyncIterator[int]:
            yield readings()

        async def once(names: Any) -> int:
            return readings()

        def tool(names: Any) -> Any:
            return once(names)

        tool.__wrapped__ = once  # type: ignore[attr-defined]
        body: Any = {"generator": lines, "async generator": later, "coroutine": tool}[kind]
        guarded = Airlock(policy=_open(), config=config)(body)

        async def main() -> tuple[int, int, int]:
            before = readings()
            result = guarded(names=["a"])
            held = readings()
            if kind == "generator":
                return before, held, next(result)
            return before, held, await (anext(result) if kind == "async generator" else result)

        before, held, during = asyncio.run(main())
        assert held == before + 1 and during == before

    def test_the_error_is_public(self) -> None:
        assert agent_airlock.ArgumentsChangedError is ArgumentsChangedError
        assert "ArgumentsChangedError" in agent_airlock.__all__

    def test_an_argument_that_holds_the_hosts_object_too(self) -> None:
        kit = Fields(1)
        call = BoundArguments({"kit": kit, "order": (kit, 1)}).filled_by_host(frozenset({"kit"}))
        held = {"order": (kit, 1), "args": (kit, 1), "kwargs": {"kit": kit, "n": 1}, "func": len}
        beside = core._locals_beside_hosts(held, call)
        assert beside == {"order": (kit, 1), "args": (1,), "kwargs": {"n": 1}, "func": len}

    def test_only_a_call_whose_arguments_were_read_is_compared(self) -> None:
        @Airlock()
        def items(source: Any) -> Iterator[int]:
            yield from source

        source = [1]
        stream = items(source)
        source.append(2)
        assert list(stream) == [1, 2]

    def test_a_generator_the_tool_made_is_its_own(self, config: AirlockConfig) -> None:
        @Airlock(policy=_open(), config=config)
        def items(source: Any) -> Any:
            return (item for item in source)

        source = [1]
        stream = items(source)
        source.append(2)
        assert list(stream) == [1, 2]

        def each(source: Any) -> Iterator[Any]:
            yield from source

        @Airlock(policy=_open(), config=config)
        def through(source: Any) -> Any:
            return each(source)

        source = [1]
        stream = through(source)
        source.append(2)
        assert list(stream) == [1, 2]


class TestTheSandbox:
    def test_it_gets_the_arguments_as_they_were(self, monkeypatch: pytest.MonkeyPatch) -> None:
        pytest.importorskip("cloudpickle")
        codes: list[str] = []
        monkeypatch.setattr(sandbox, "_missing_dependency", lambda: None)
        monkeypatch.setattr(
            sandbox, "serialize_function_call", lambda _f, args, kwargs: repr((args, kwargs))
        )
        monkeypatch.setattr(sandbox, "generate_execution_code", lambda payload: payload)

        def run_in_pool(code: str, *_: Any) -> Any:
            codes.append(code)
            return sandbox.SandboxResult(success=True)

        monkeypatch.setattr(sandbox, "_run_in_pool", run_in_pool)

        async def main() -> None:
            order = {"to": "alice"}
            call = asyncio.create_task(sandbox.execute_in_sandbox_async(print, (order,)))
            await asyncio.sleep(0)
            order["to"] = "bob"
            await call

        asyncio.run(main())
        assert codes == ["(({'to': 'alice'},), {})"]


SCHEMA = {"type": "object", "properties": {"order": {"type": "object"}}, "required": ["order"]}


class TestTheAdapters:
    """Each adapter that decides in a worker thread runs what was decided."""

    @pytest.fixture
    def gate(self) -> ToolCallGate:
        return ToolCallGate(
            _open(), host="test", config=AirlockConfig(enable_audit_log=False), agent_id="a"
        )

    @staticmethod
    def _during(gate: ToolCallGate, edit: Edit | None) -> None:
        check = gate.check

        def checked(*args: Any, **kwargs: Any) -> Any:
            if edit is not None:
                edit()
            return check(*args, **kwargs)

        gate.check = checked  # type: ignore[method-assign]

    @pytest.mark.parametrize("edited", [False, True])
    def test_the_gate(self, gate: ToolCallGate, edited: bool) -> None:
        order = {"to": "alice"}
        withdrawn: list[Any] = []
        gate.withdraw = lambda *ids: withdrawn.append(ids)  # type: ignore[method-assign]
        self._during(gate, (lambda: order.update(to="bob")) if edited else None)
        verdict = asyncio.run(
            gate.acheck("pay", SCHEMA, lambda: {"order": order}, tool_call_id="c", session_id="s")
        )
        assert verdict.decision == ("deny" if edited else "allow")
        assert withdrawn == ([("c", "s")] if edited else [])
        assert not edited or "changed while the call was checked" in str(verdict.reason)

    def test_the_check_reads_one_state(self, gate: ToolCallGate) -> None:
        """The check reads the arguments as they were when it was asked, not as they are."""
        order = {"to": "alice"}
        read: list[Any] = []
        check = gate.check

        def checked(name: str, schema: Any, arguments: Any, **kwargs: Any) -> Any:
            order["to"] = "bob"
            read.append(dict(arguments["order"]))
            order["to"] = "alice"
            return check(name, schema, arguments, **kwargs)

        gate.check = checked  # type: ignore[method-assign]
        verdict = asyncio.run(gate.acheck("pay", SCHEMA, lambda: {"order": order}))
        assert (read, verdict.decision) == ([{"to": "alice"}], "allow")

    def test_arguments_the_gates_changed_are_the_verdicts(
        self, gate: ToolCallGate, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        order = {"to": "alice"}
        check = gate.check

        def checked(*args: Any, **kwargs: Any) -> Any:
            order["to"] = "bob"
            verdict = check(*args, **kwargs)
            return verdict.model_copy(update={"updated_arguments": {"order": {"to": "***"}}})

        monkeypatch.setattr(gate, "check", checked)
        verdict = asyncio.run(gate.acheck("pay", SCHEMA, lambda: {"order": order}))
        assert verdict.decision == "allow"
        assert verdict.updated_arguments == {"order": {"to": "***"}}

    @pytest.mark.parametrize("arguments", [None, "text", ["a"]])
    def test_arguments_that_are_no_object(self, gate: ToolCallGate, arguments: Any) -> None:
        verdict = asyncio.run(gate.acheck("pay", SCHEMA, lambda: arguments))
        assert "are not an object" in str(verdict.reason)

    @pytest.mark.parametrize("edited", [False, True])
    def test_agno(self, gate: ToolCallGate, monkeypatch: pytest.MonkeyPatch, edited: bool) -> None:
        monkeypatch.setattr(agno, "_input_schema", lambda *_: SCHEMA)
        monkeypatch.setattr(agno, "_tool_objects", lambda *_: ())
        monkeypatch.setattr(agno, "_sdk", lambda: (object, object, SimpleNamespace))
        hook = object.__new__(agno.AirlockAgnoHook)
        hook._gate = gate
        order = {"to": "alice"}
        self._during(gate, (lambda: order.update(to="bob")) if edited else None)

        async def pay(order: Any) -> str:
            return f"paid {order['to']}"

        call = hook._acall("pay", pay, {"order": order}, None, None, None)
        if edited:
            with pytest.raises(agno.AgnoToolRefused, match="changed"):
                asyncio.run(call)
        else:
            assert asyncio.run(call) == "paid alice"

    @pytest.mark.parametrize("edited", [False, True])
    def test_dspy(self, gate: ToolCallGate, monkeypatch: pytest.MonkeyPatch, edited: bool) -> None:
        monkeypatch.setattr(dspy, "_input_schema", lambda _tool: SCHEMA)
        owner = object.__new__(dspy.AirlockDSPyTools)
        owner._gate = gate
        order = {"to": "alice"}
        self._during(gate, (lambda: order.update(to="bob")) if edited else None)

        async def acall(order: Any) -> str:
            return f"paid {order['to']}"

        call = owner._acall(SimpleNamespace(name="pay", func=None, acall=acall), {"order": order})
        if edited:
            with pytest.raises(dspy.DSPyToolRefused, match="changed"):
                asyncio.run(call)
        else:
            assert asyncio.run(call) == "paid alice"

    @pytest.mark.parametrize("edited", [False, True])
    def test_llamaindex(self, gate: ToolCallGate, edited: bool) -> None:
        owner = object.__new__(llamaindex.AirlockLlamaIndexTools)
        owner._gate = gate
        order = {"to": "alice"}
        self._during(gate, (lambda: order.update(to="bob")) if edited else None)
        admitted, refusal = asyncio.run(owner._adecide("pay", SCHEMA, {"order": order}))
        assert admitted == (None if edited else {"order": order})
        assert ("changed" in str(refusal)) is edited

    @pytest.mark.parametrize("edited", [False, True])
    def test_agent_framework(
        self, gate: ToolCallGate, monkeypatch: pytest.MonkeyPatch, edited: bool
    ) -> None:
        monkeypatch.setattr(microsoft_agent_framework, "_input_schema", lambda _function: SCHEMA)
        middleware = object.__new__(microsoft_agent_framework.AirlockFunctionMiddleware)
        middleware._gate = gate
        context = SimpleNamespace(
            function=SimpleNamespace(name="pay", func=None),
            arguments={"order": {"to": "alice"}},
            result=None,
        )
        self._during(
            gate, (lambda: context.arguments["order"].update(to="bob")) if edited else None
        )

        async def call_next() -> None:
            context.result = f"paid {context.arguments['order']['to']}"

        asyncio.run(middleware.process(context, call_next))
        assert ("changed" in context.result) is edited
        assert edited or context.result == "paid alice"

    @pytest.mark.parametrize("edited", [False, True])
    def test_semantic_kernel(
        self, gate: ToolCallGate, monkeypatch: pytest.MonkeyPatch, edited: bool
    ) -> None:
        monkeypatch.setattr(semantic_kernel, "_contract", lambda _function: (SCHEMA, ("order",)))
        kernel = object.__new__(semantic_kernel.AirlockKernelFilter)
        kernel._gate = gate
        kernel._sdk = {"FunctionResult": lambda function, value: SimpleNamespace(value=value)}
        monkeypatch.setattr(kernel, "_masked_result", lambda result, _tool: result)
        function = SimpleNamespace(fully_qualified_name="pay", metadata=None, method=None)
        context = SimpleNamespace(
            function=function, arguments={"order": {"to": "alice"}}, result=None
        )
        edit = lambda: context.arguments.update(order={"to": "bob"})  # noqa: E731 - the edit the next call makes
        self._during(gate, edit if edited else None)

        async def following(ctx: Any) -> None:
            ctx.result = SimpleNamespace(value=f"paid {ctx.arguments['order']['to']}")

        asyncio.run(kernel(context, following))
        assert ("changed" in context.result.value) is edited
        assert edited or context.result.value == "paid alice"

    @pytest.mark.parametrize("key", ["mcp_arguments", "modified_arguments"])
    @pytest.mark.parametrize("edited", [False, True])
    def test_litellm(self, monkeypatch: pytest.MonkeyPatch, edited: bool, key: str) -> None:
        from agent_airlock.doors.engine import DecisionEngine
        from agent_airlock.integrations import litellm_guardrail
        from agent_airlock.integrations.litellm_guardrail import AirlockGuardrail

        monkeypatch.setattr(litellm_guardrail, "_litellm_caller", lambda _key: None)
        monkeypatch.setattr(litellm_guardrail, "_key_session", lambda *_: (None, None))
        monkeypatch.setattr(litellm_guardrail, "_call_metadata", lambda *_: {})

        class Refused(Exception):
            def __init__(self, message: str = "", **_: Any) -> None:
                super().__init__(message)

        exceptions = types.ModuleType("litellm.exceptions")
        exceptions.GuardrailRaisedException = Refused  # type: ignore[attr-defined]
        monkeypatch.setitem(sys.modules, "litellm", types.ModuleType("litellm"))
        monkeypatch.setitem(sys.modules, "litellm.exceptions", exceptions)
        guardrail = object.__new__(AirlockGuardrail)
        guardrail.guardrail_name = "airlock"
        guardrail.airlock_engine = DecisionEngine(
            _open(), config=AirlockConfig(enable_audit_log=False), agent_id="a"
        )
        order = {"to": "alice"}
        data = {
            "mcp_tool_name": "pay",
            "mcp_arguments": {"order": {"to": "x"}},
            "mcp_input_schema": SCHEMA,
            key: {"order": order},
        }
        verdict = guardrail._verdict

        def decided(read: Any, caller: Any) -> Any:
            order["to"] = "bob"
            assert read[key] == {"order": {"to": "alice"}}
            if not edited:
                order["to"] = "alice"
            return verdict(read, caller)

        monkeypatch.setattr(guardrail, "_verdict", decided)
        call = guardrail.async_pre_call_hook(None, None, data, "call_mcp_tool")
        if edited:
            with pytest.raises(Refused, match="changed"):
                asyncio.run(call)
        else:
            assert asyncio.run(call) is data
