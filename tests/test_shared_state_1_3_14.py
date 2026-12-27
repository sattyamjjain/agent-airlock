"""Parallel calls that share an object their tools update, beside a decision log (1.3.14).

A call waits while its decision is written, and another call of the batch may run meanwhile.
What that one does to an object no gate read, or to the host's own run context, is no change
of the waiting call's arguments. A value an approval or a value gate read is compared as
before, and so is the JSON the model wrote.
"""

from __future__ import annotations

import asyncio
import dataclasses
import functools
import json
import time
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any, NamedTuple

import pytest
from pydantic import BaseModel, TypeAdapter, ValidationError, create_model
from typing_extensions import TypedDict

from agent_airlock import Airlock, AirlockConfig, AirlockContext, SecurityPolicy, _arg_walk
from agent_airlock._arg_walk import BoundArguments
from agent_airlock._held_arguments import ArgumentsChangedError
from agent_airlock.action_contradiction_gate import ActionContradictionGate
from agent_airlock.approvals import (
    InMemoryApprovalLedger,
    ReadArguments,
    StandingGrant,
    _canonical,
    args_digest,
    binding_digest,
    read_arguments,
)
from agent_airlock.argument_secret_guard import ArgumentSecretGuard
from agent_airlock.conformance.decision_log import DecisionLog
from agent_airlock.context import ContextExtractor
from agent_airlock.data_flow import DataFlowPolicy, sink, source
from agent_airlock.filesystem import FilesystemPolicy
from agent_airlock.integrations._engine_hooks import ToolCallGate
from agent_airlock.oversight import OversightRequest, OversightResponse, OversightVerdict
from agent_airlock.run_guard import RunGuard


@dataclasses.dataclass
class Session:
    calls: int = 0


class Record(BaseModel):
    calls: int = 0


@dataclasses.dataclass
class Priced:
    price: int

    def __post_init__(self) -> None:
        self.total = self.price * 10

    @functools.cached_property
    def double(self) -> int:
        return self.price * 2


@dataclasses.dataclass
class Run:
    context: Any
    calls: int = 0


class EditingLog(DecisionLog):
    """A decision log during whose first write ``edit`` runs, as another task might."""

    edit: Callable[[], Any] | None = None

    def append(self, *args: Any, **kwargs: Any) -> Any:
        edit, self.edit = self.edit, None
        if edit is not None:
            edit()
        return super().append(*args, **kwargs)


def _config(tmp_path: Path, **options: Any) -> AirlockConfig:
    log = EditingLog(tmp_path / "decisions.jsonl")
    return AirlockConfig(decision_log=log, enable_audit_log=False, **options)


def _policy(**options: Any) -> SecurityPolicy:
    return SecurityPolicy(allowed_tools=["*"], run_guard=RunGuard(), **options)


def _in_a_run(call: Callable[[], Any]) -> Any:
    with AirlockContext(agent_id="a", session_id="s"):
        return call()


def _batch(call: Callable[[str], Any]) -> list[bool]:
    """Five calls at once, then one more, in one run."""

    async def go() -> list[bool]:
        with AirlockContext(agent_id="a", session_id="s"):
            results = await asyncio.gather(*[call(f"q{index}") for index in range(5)])
            return [result["success"] for result in [*results, await call("later")]]

    return asyncio.run(go())


class TestASharedObject:
    @pytest.mark.parametrize("make", [Session, Record])
    @pytest.mark.parametrize("annotated", [True, False])
    def test_a_batch_that_updates_it_runs(self, tmp_path: Path, make: Any, annotated: bool) -> None:
        async def look(q: str, session: Any) -> str:
            session.calls += 1
            return q

        if annotated:
            look.__annotations__["session"] = make
        tool = Airlock(policy=_policy(), config=_config(tmp_path), return_dict=True)(look)
        session = make()
        assert _batch(lambda q: tool(q=q, session=session)) == [True] * 6
        assert session.calls == 6

    def test_one_inside_a_dict_is_the_same(self, tmp_path: Path) -> None:
        async def look(q: str, state: Any) -> str:
            state["session"].calls += 1
            return q

        tool = Airlock(policy=_policy(), config=_config(tmp_path), return_dict=True)(look)
        state = {"session": Session()}
        assert _batch(lambda q: tool(q=q, state=state)) == [True] * 6

    def test_a_stream_that_reads_it_later(self, tmp_path: Path) -> None:
        def lines(session: Any, names: Any) -> Any:
            yield f"{names} {session.calls}"

        tool = Airlock(config=_config(tmp_path))(lines)
        session = Session()
        stream = tool(session=session, names=["a"])
        session.calls = 2
        assert list(stream) == ["['a'] 2"]


class TestTheRunContext:
    @pytest.mark.parametrize("annotation", [Run, Any, None])
    @pytest.mark.parametrize("read", [False, True])
    def test_a_batch_that_updates_it_runs(
        self, tmp_path: Path, annotation: Any, read: bool
    ) -> None:
        async def look(run: Any, q: str) -> str:
            run.calls += 1
            return q

        if annotation is None:
            del look.__annotations__["run"]
        else:
            look.__annotations__["run"] = annotation
        gates = {"filesystem_policy": FilesystemPolicy(allowed_roots=[tmp_path])} if read else {}
        tool = Airlock(policy=_policy(), config=_config(tmp_path, **gates), return_dict=True)(look)
        run = Run(AirlockContext(agent_id="a", session_id="s"))
        assert _batch(lambda q: tool(run, q=q)) == [True] * 6

    def test_an_approval_still_binds_to_it(self) -> None:
        def reading(calls: int, amount: int = 1) -> ReadArguments:
            arguments = BoundArguments({"run": Run("c", calls), "amount": amount})
            arguments.run_wrapper = {"run": "context"}
            return read_arguments(arguments)

        first, moved, other = reading(1), reading(2), reading(1, amount=2)
        assert first.binding != moved.binding and first.digest != moved.digest
        assert len({first.given, moved.given, other.given}) == 3

    def test_only_the_context_is_left_out(self, tmp_path: Path) -> None:
        config = _config(tmp_path)

        def pay(run: Run, order: Any) -> str:
            return "paid"

        order = {"to": "alice"}
        config.decision_log.edit = lambda: order.update(to="bob")  # type: ignore[union-attr]
        run = Run(AirlockContext(agent_id="a", session_id="s"))
        tool = Airlock(policy=_policy(), config=config, return_dict=True)(pay)
        assert tool(run, order=order)["success"] is False


def _grant(request: OversightRequest) -> OversightResponse:
    return OversightResponse(request.request_id, OversightVerdict.GRANT)


class RunModel(BaseModel):
    context: Any
    calls: int = 0
    other: Any = None


class RunTuple(NamedTuple):
    context: Any
    calls: int = 0
    other: Any = None


@dataclasses.dataclass
class RunData:
    context: Any
    calls: int = 0
    other: Any = None


@dataclasses.dataclass
class RunSetLater:
    """Its context is an attribute beside its fields."""

    calls: int = 0

    def __post_init__(self) -> None:
        self.context = OwnContext(agent_id="a")


@dataclasses.dataclass
class RunCtx:
    ctx: Any
    context_note: Any = None


@dataclasses.dataclass
class Look:
    agent_id: Any


class RunRecord(TypedDict):
    context: Any
    calls: int


@dataclasses.dataclass
class OwnContext(AirlockContext[Any]):
    held: Any = None


def _context(**fields: Any) -> AirlockContext[Any]:
    return AirlockContext(**{"agent_id": "a", "session_id": "s", **fields})


def _with_attribute(value: Any) -> AirlockContext[Any]:
    context = _context()
    context.roles_held = value  # type: ignore[attr-defined]
    return context


class TestAnApprovalAndTheRunContext:
    """The ``AirlockContext`` an accepted run wrapper carries keeps no approval from binding.
    What it holds by value is bound, and so is the rest of the wrapper."""

    @staticmethod
    def _pay(
        run: Any,
        annotation: Any = Any,
        *,
        is_async: bool = False,
        while_asked: Callable[[], Any] = lambda: None,
        config: AirlockConfig | None = None,
        **options: Any,
    ) -> tuple[bool, list[OversightRequest]]:
        asked: list[OversightRequest] = []

        def approver(request: OversightRequest) -> OversightResponse:
            asked.append(request)
            while_asked()
            return _grant(request)

        def pay(run: Any, amount: int) -> str:
            return "paid"

        async def pay_later(run: Any, amount: int) -> str:
            return "paid"

        chosen: Any = pay_later if is_async else pay
        chosen.__name__ = "pay"
        chosen.__annotations__["run"] = annotation
        options = {"approver": approver, **options}
        policy = SecurityPolicy(allowed_tools=["*"], escalate_tools={"pay": "r"}, **options)
        config = config or AirlockConfig(enable_audit_log=False)
        result = Airlock(policy=policy, config=config, return_dict=True)(chosen)(run, amount=1)
        if is_async:
            result = asyncio.run(result)
        return result["success"], asked

    @pytest.mark.parametrize("annotation", [RunData, Any])
    @pytest.mark.parametrize("is_async", [False, True])
    def test_the_approver_is_asked(self, annotation: Any, is_async: bool) -> None:
        run = RunData(_context())
        ran, asked = self._pay(run, annotation, is_async=is_async)
        assert ran and len(asked) == 1
        assert asked[0].args_digest == args_digest({"run": run, "amount": 1})

    @pytest.mark.parametrize("annotation", [RunData, Any])
    @pytest.mark.parametrize("is_async", [False, True])
    @pytest.mark.parametrize("recorded", ["same", "calls", "agent", "no-context"])
    def test_a_ledger_entry(self, annotation: Any, is_async: bool, recorded: str) -> None:
        def run() -> RunData:
            return RunData(_context())

        given = run()
        if recorded == "calls":
            given.calls = 1
        elif recorded == "agent":
            given.context.agent_id = "b"
        elif recorded == "no-context":
            given.context = None
        _, asked = self._pay(run())
        digest = args_digest({"run": given, "amount": 1})
        assert (digest == asked[0].args_digest) is (recorded == "same")
        ledger = InMemoryApprovalLedger()
        ledger.grant("pay", digest, expires_at=time.time() + 60)
        options: dict[str, Any] = {"approval_ledger": ledger, "approver": None}
        ran, _ = self._pay(run(), annotation, is_async=is_async, **options)
        assert ran is (recorded == "same")
        assert not self._pay(run(), annotation, is_async=is_async, **options)[0]

    @pytest.mark.parametrize("annotation", [RunData, Any])
    @pytest.mark.parametrize("is_async", [False, True])
    def test_a_one_shot_grant_that_names_the_arguments(
        self, annotation: Any, is_async: bool
    ) -> None:
        def pay(run: Any) -> str:
            return "paid"

        async def pay_later(run: Any) -> str:
            return "paid"

        chosen: Any = pay_later if is_async else pay
        chosen.__name__ = "pay"
        chosen.__annotations__["run"] = annotation
        policy = _policy(reauth_on_untrusted_reinvocation=True, untrusted_reinvocation_threshold=1)
        config = AirlockConfig(enable_audit_log=False)
        tool = Airlock(policy=policy, config=config, return_dict=True)(chosen)

        def called(run: RunData) -> bool:
            result = tool(run)
            return bool((asyncio.run(result) if is_async else result)["success"])

        context = _context()
        context.untrusted_reinvocation_count["pay"] = 1
        assert not called(RunData(context))
        context.authorize_once("pay", args_digest=args_digest({"run": RunData(context)}))
        assert not called(RunData(context, calls=1))
        assert called(RunData(context))

    @pytest.mark.parametrize("make", [RunData, RunModel, RunTuple])
    def test_nothing_else_in_the_wrapper_is_left_out(self, make: Any) -> None:
        context = _context()
        assert self._pay(make(context=context))[0]
        assert self._pay(make(context=OwnContext(agent_id="a", held="text")))[0]
        for fields in (
            {"context": context, "other": context},
            {"context": context, "other": _context()},
            {"context": context, "other": [_context()]},
            {"context": context, "other": object()},
            {"context": OwnContext(agent_id="a", held=object())},
            {"context": _with_attribute(object())},
        ):
            ran, asked = self._pay(make(**fields))
            assert not ran and not asked, fields

    def test_another_argument_is_not(self) -> None:
        def pay(run: Any, other: Any) -> str:
            return "paid"

        policy = SecurityPolicy(allowed_tools=["*"], escalate_tools={"pay": "r"}, approver=_grant)
        tool = Airlock(
            policy=policy, config=AirlockConfig(enable_audit_log=False), return_dict=True
        )(pay)
        for other in (_context(), RunData(_context())):
            assert tool(RunData(_context()), other=other)["success"] is False
            assert tool(run=other, other=1)["success"] is False

    def test_the_attribute_it_was_accepted_at(self) -> None:
        assert self._pay(RunCtx(_context()))[0]
        assert not self._pay(RunCtx(_context(), context_note=_context()))[0]

    def test_another_object_at_that_attribute(self) -> None:
        for context, bound in ((_context(), True), (Look(object()), False)):
            arguments = BoundArguments({"run": RunData(context)})
            arguments.run_wrapper = {"run": "context"}
            assert (read_arguments(arguments).binding is not None) is bound

    def test_a_context_beside_the_fields(self) -> None:
        assert self._pay(RunSetLater())[0]
        for held, ran in ((Priced(1), True), (object(), False), (Look(object()), False)):
            run = RunSetLater()
            run.context.held = held
            assert self._pay(run)[0] is ran
        run.context.held = line = Priced(1)
        line.total = object()  # type: ignore[assignment]
        assert not self._pay(run)[0]
        run = RunSetLater()
        assert not self._pay(run, while_asked=lambda: setattr(run.context, "agent_id", "b"))[0]

    def test_what_a_context_holds_is_not_shown_as_state(self) -> None:
        class Label(str):
            pass

        label = Label("x")
        label.mark = 1  # type: ignore[attr-defined]
        ran, asked = self._pay(RunData(_context(metadata={"label": label}), other=Priced(1)))
        assert ran and set(asked[0].args_preview) == {"run", "amount", "run.other.total"}

    @pytest.mark.parametrize("make", [RunData, RunModel])
    @pytest.mark.parametrize("is_async", [False, True])
    @pytest.mark.parametrize("annotated", [False, True])
    def test_a_change_while_the_approver_decides(
        self, make: Any, is_async: bool, annotated: bool
    ) -> None:
        edits: list[Callable[[Any], Any]] = [
            lambda run: setattr(run, "calls", 1),
            lambda run: setattr(run, "other", object()),
            lambda run: setattr(run, "context", None),
            lambda run: setattr(run, "context", _context(agent_id="b")),
            lambda run: setattr(run, "context", _context(session_id="t")),
            lambda run: setattr(run, "context", _context(roles=["admin"])),
            lambda run: setattr(run.context, "agent_id", "b"),
        ]
        for index, edit in enumerate(edits):
            run = make(context=_context(), other=Priced(1) if annotated else None)
            hint = make if annotated else Any
            ran, asked = self._pay(
                run, hint, is_async=is_async, while_asked=functools.partial(edit, run)
            )
            assert not ran and len(asked) == 1, index

    @pytest.mark.parametrize("admitted", ["approver", "ledger"])
    def test_parallel_calls_update_it_once_admitted(self, tmp_path: Path, admitted: str) -> None:
        """A sibling's update while the decision is written is no change of the call's."""
        run, config = RunData(_context()), _config(tmp_path)
        options: dict[str, Any] = {}
        if admitted == "ledger":
            ledger = InMemoryApprovalLedger()
            digest = args_digest({"run": run, "amount": 1})
            ledger.grant("pay", digest, expires_at=time.time() + 60)
            options = {"approval_ledger": ledger, "approver": None}
        config.decision_log.edit = lambda: setattr(run, "calls", 1)  # type: ignore[union-attr]
        assert self._pay(run, config=config, **options)[0]
        assert run.calls == 1

    @pytest.mark.parametrize("kind", [RunData, RunModel, RunRecord])
    def test_json_builds_no_such_wrapper(self, kind: Any) -> None:
        fields = {"agent_id": "a", "session_id": "s", "roles": ["admin"]}
        node = _canonical(_context(), 0, frozenset())
        for context in (fields, node, {"AirlockContext": fields}, [fields], "AirlockContext"):
            text = json.dumps({"context": context, "calls": 0})
            built = TypeAdapter(kind).validate_json(text)
            for value in (built, json.loads(text)):

                def pay(run: Any, amount: int) -> str:
                    return "paid"

                pay.__annotations__["run"] = kind
                assert ContextExtractor.run_wrapper(value, pay) is None
                if not isinstance(value, dict):
                    value.calls = object()
                    ran, asked = self._pay(value, kind)
                    assert not ran and not asked

    @pytest.mark.parametrize("hint", [AirlockContext, AirlockContext[Any], OwnContext])
    def test_json_builds_no_context(self, hint: Any) -> None:
        plain = dataclasses.make_dataclass("Plain", [("context", hint)])
        model = create_model("Model", context=(hint, ...))

        class Record(TypedDict):
            context: hint

        for kind in (plain, model, Record):
            with pytest.raises(ValidationError):
                TypeAdapter(kind).validate_json('{"context": {"agent_id": "a"}}')


class TestWhatWasRead:
    """A value an approval or a gate read is compared whatever it is."""

    @pytest.mark.parametrize("reader", ["approver", "standing-grant", "gate"])
    @pytest.mark.parametrize("make", [Session, Record])
    def test_an_object_that_changed_is_refused(
        self, tmp_path: Path, reader: str, make: Any
    ) -> None:
        session = make()
        options: dict[str, dict[str, Any]] = {
            "approver": {"escalate_tools": {"look": "r"}, "approver": _grant},
            "standing-grant": {
                "escalate_tools": {"look": "r"},
                "standing_grants": [StandingGrant("look", {"session": make()})],
            },
            "gate": {},
        }
        gates: dict[str, Any] = {}
        if reader == "gate":
            gates["filesystem_policy"] = FilesystemPolicy(allowed_roots=[tmp_path])
        config = _config(tmp_path, **gates)
        config.decision_log.edit = lambda: setattr(session, "calls", 9)  # type: ignore[union-attr]

        def look(session: Any) -> str:
            return "looked"

        tool = Airlock(policy=_policy(**options[reader]), config=config, return_dict=True)(look)
        assert _in_a_run(lambda: tool(session=session))["success"] is False
        assert _in_a_run(lambda: tool(session=make()))["success"] is True

    @pytest.mark.parametrize("nested", [False, True])
    def test_json_is_compared_with_no_reader(self, tmp_path: Path, nested: bool) -> None:
        config = _config(tmp_path)
        order: dict[str, Any] = {"to": "alice", "by": Session()}
        config.decision_log.edit = lambda: order.update(to="bob")  # type: ignore[union-attr]

        def pay(order: Any) -> str:
            return "paid"

        tool = Airlock(policy=_policy(), config=config, return_dict=True)(pay)
        refused = _in_a_run(lambda: tool(order=[(order,)] if nested else order))
        assert refused["success"] is False
        assert any("share" in hint for hint in refused["fix_hints"])


class TestWhatWasMatched:
    """What an approval or a grant bound to is compared after every wait of the call."""

    @pytest.mark.parametrize("replaced", ["nothing", "path", "masked"])
    @pytest.mark.parametrize("admitted", ["approver", "ledger", "standing-grant"])
    @pytest.mark.parametrize("edited", [False, True])
    def test_whatever_replaced_the_values_in_between(
        self, tmp_path: Path, replaced: str, admitted: str, edited: bool
    ) -> None:
        text = "key sk-ant-api03-" + "a1B2" * 24 if replaced == "masked" else str(tmp_path / "x")
        given = {"line": Priced(1), "text": text}
        ledger = InMemoryApprovalLedger()
        ledger.grant("pay", binding_digest(given), expires_at=time.time() + 60)
        policy = _policy(
            escalate_tools={"pay": "r"},
            approver=_grant if admitted == "approver" else None,
            approval_ledger=ledger if admitted == "ledger" else None,
            standing_grants=[StandingGrant("pay", given)] if admitted == "standing-grant" else [],
            argument_secret_guard=(
                ArgumentSecretGuard(mode="mask") if replaced == "masked" else None
            ),
        )
        rooted = FilesystemPolicy(allowed_roots=[tmp_path], bind_resolved_paths=True)
        config = _config(tmp_path, **({"filesystem_policy": rooted} if replaced == "path" else {}))
        line = Priced(1)
        # An edit is a change; reading the property for the first time is none.
        config.decision_log.edit = lambda: (  # type: ignore[union-attr]
            setattr(line, "total", 99) if edited else line.double
        )

        def pay(line: Any, text: str) -> str:
            return "paid"

        tool = Airlock(policy=policy, config=config, return_dict=True)(pay)
        result = _in_a_run(lambda: tool(line=line, text=text))
        assert result["success"] is not edited, result

    @pytest.mark.parametrize("gate", ["reauthorization", "contradiction"])
    @pytest.mark.parametrize("named", [True, False])
    def test_a_one_shot_grant_that_names_the_arguments(
        self, tmp_path: Path, named: bool, gate: str
    ) -> None:
        config = _config(tmp_path)
        line = Priced(1)
        reauth = {"reauth_on_untrusted_reinvocation": True, "untrusted_reinvocation_threshold": 1}
        kept = ActionContradictionGate(signal_field_key="conflict", privileged_sinks=("pay",))
        options = reauth if gate == "reauthorization" else {"action_contradiction_gate": kept}

        def pay(line: Any) -> str:
            return "paid"

        tool = Airlock(policy=_policy(**options), config=config, return_dict=True)(pay)
        with AirlockContext(agent_id="a", session_id="s") as context:
            if gate == "reauthorization":
                context.untrusted_reinvocation_count["pay"] = 1
            else:
                context.metadata["conflict"] = True
            assert tool(line=Priced(1))["success"] is False
            digest = binding_digest({"line": Priced(1)}) if named else None
            context.authorize_once("pay", args_digest=digest)
            config.decision_log.edit = lambda: setattr(line, "total", 99)  # type: ignore[union-attr]
            assert tool(line=line)["success"] is not named


class Message(BaseModel):
    text: str


class Document(Message):
    """Stands for a model an installed framework defines."""

    metadata: dict[str, Any] = {}


class TestAFrameworksModel:
    """It is compared where a gate or an approval reads it: a parameter annotated with its
    class, which pydantic builds from the model's JSON. One the host put under ``Any`` is
    read by no gate."""

    @pytest.fixture(autouse=True)
    def _framework(self, monkeypatch: pytest.MonkeyPatch) -> None:
        own = _arg_walk._framework_defines
        monkeypatch.setattr(
            _arg_walk, "_framework_defines", lambda cls: cls is Document or own(cls)
        )

    @pytest.mark.parametrize("reader", ["gate", "approver"])
    @pytest.mark.parametrize("hint", [Document, Document | None, Message, Any])
    @pytest.mark.parametrize("edited", [False, True])
    def test_as_the_gates_read_it(
        self, tmp_path: Path, reader: str, hint: Any, edited: bool
    ) -> None:
        document = Document(text="x", metadata={"path": str(tmp_path)})
        asks = {"escalate_tools": {"read": "r"}, "approver": _grant}
        rooted = {"filesystem_policy": FilesystemPolicy(allowed_roots=[tmp_path])}
        config = _config(tmp_path, **(rooted if reader == "gate" else {}))
        if edited:
            config.decision_log.edit = lambda: document.metadata.update(path="/y")  # type: ignore[union-attr]

        def read(document: Any) -> str:
            return "read"

        read.__annotations__["document"] = hint
        policy = _policy(**(asks if reader == "approver" else {}))
        tool = Airlock(policy=policy, config=config, return_dict=True)(read)
        compared = edited and not (reader == "gate" and hint is Any)
        assert _in_a_run(lambda: tool(document=document))["success"] is not compared

    def test_where_the_annotation_cannot_be_read(self) -> None:
        def read(document: Any, other: Any, run: Any) -> str:
            return "read"

        read.__annotations__.update(document="Document | Missing", other="Any", run="Any")
        given = dict.fromkeys(("document", "other"), Document(text="x")) | {"run": Session()}
        assert _arg_walk.model_written(read, given) == {"document"}

    @pytest.mark.parametrize("edited", [False, True])
    def test_a_stream_that_reads_it_later(self, tmp_path: Path, edited: bool) -> None:
        rooted = FilesystemPolicy(allowed_roots=[tmp_path])
        config = AirlockConfig(filesystem_policy=rooted, enable_audit_log=False)

        @Airlock(policy=_policy(), config=config)
        def read(document: Document) -> Iterator[str]:
            yield str(document.metadata)

        document = Document(text="x", metadata={"path": str(tmp_path)})
        stream = _in_a_run(lambda: read(document=document))
        if edited:
            document.metadata["path"] = "/etc/passwd"
            with pytest.raises(ArgumentsChangedError):
                next(stream)
        else:
            assert len(list(stream)) == 1


class TestTheRunGoesOn:
    @pytest.mark.parametrize("irreversible", [(), ("pay",)])
    def test_a_changed_argument_halts_no_run(
        self, tmp_path: Path, irreversible: tuple[str, ...]
    ) -> None:
        config = _config(tmp_path)
        order = {"to": "alice"}
        config.decision_log.edit = lambda: order.update(to="bob")  # type: ignore[union-attr]

        def pay(order: Any) -> str:
            return "paid"

        policy = SecurityPolicy(
            allowed_tools=["*"], run_guard=RunGuard(irreversible_tools=irreversible)
        )
        tool = Airlock(policy=policy, config=config, return_dict=True)(pay)
        with AirlockContext(agent_id="a", session_id="s") as run:
            assert tool(order=order)["success"] is False
            assert not run.halted
            assert tool(order=order)["success"] is True

    def test_another_unreadable_decision_still_does(self, tmp_path: Path) -> None:
        config = _config(tmp_path)

        def fail() -> None:
            raise OSError("full")

        config.decision_log.edit = fail  # type: ignore[union-attr]
        tool = Airlock(policy=_policy(), config=config, return_dict=True)(lambda order: "paid")
        with AirlockContext(agent_id="a", session_id="s") as run:
            assert tool(order=1)["success"] is False
            assert run.halted

    @pytest.mark.parametrize("irreversible", [(), ("pay",)])
    @pytest.mark.parametrize("around", [True, False])
    def test_an_adapters_check(
        self, tmp_path: Path, irreversible: tuple[str, ...], around: bool
    ) -> None:
        policy = SecurityPolicy(
            allowed_tools=["*"], run_guard=RunGuard(irreversible_tools=irreversible)
        )
        audit = tmp_path / "audit.jsonl"
        config = AirlockConfig(enable_audit_log=True, audit_log_path=audit)
        gate = ToolCallGate(policy, config=config, host="adapter")
        schema = {"type": "object", "properties": {"order": {"type": "object"}}}
        order, reads = {"to": "alice"}, []

        def live() -> dict[str, Any]:
            reads.append(1)
            if len(reads) == 2:
                order["to"] = "bob"
            return {"order": order}

        async def twice() -> list[str]:
            checks = [await gate.acheck("pay", schema, live, session_id="s") for _ in range(2)]
            return [verdict.decision for verdict in checks]

        if around:
            with AirlockContext(agent_id="a", session_id="s"):
                assert asyncio.run(twice()) == ["deny", "allow"]
        else:
            assert asyncio.run(twice()) == ["deny", "allow"]
        records = [json.loads(line) for line in audit.read_text().splitlines() if line[:1] == "{"]
        assert [r["rule_id"] for r in records if r["blocked"]] == ["arguments_changed"]


@source(kind="web")
def fetch(order: Any) -> None:
    """Declared on the adapter's tool."""


@sink(kind="mail")
def send(order: Any) -> None:
    """Declared on the adapter's tool."""


class TestASourceThatNeverRan:
    @pytest.mark.parametrize("around", [True, False])
    def test_it_taints_no_run(self, around: bool) -> None:
        policy = SecurityPolicy(allowed_tools=["*"], data_flow_policy=DataFlowPolicy())
        config = AirlockConfig(enable_audit_log=False)
        gate = ToolCallGate(policy, config=config, host="adapter", agent_id="a")
        schema = {"type": "object", "properties": {"order": {"type": "object"}}}
        order: dict[str, Any] = {"to": "alice"}

        async def check(tool: Any, edited: bool = False) -> str:
            def live() -> dict[str, Any]:
                if edited:
                    order["n"] = order.get("n", 0) + 1
                return {"order": order}

            verdict = await gate.acheck(
                tool.__name__, schema, live, session_id="s", tags_from=(tool,)
            )
            return verdict.decision

        async def go() -> list[str]:
            first = [await check(fetch, edited=True), await check(send)]
            await check(fetch)
            # Only the entry of the call that never ran is taken back.
            return [*first, await check(fetch, edited=True), await check(send)]

        if around:
            with AirlockContext(agent_id="a", session_id="s"):
                decided = asyncio.run(go())
        else:
            decided = asyncio.run(go())
        assert decided == ["deny", "allow", "deny", "deny"]

    def test_a_check_the_approver_makes_keeps_its_taint(self) -> None:
        """The sources another check admitted meanwhile are not this one's."""
        config = AirlockConfig(enable_audit_log=False)
        schema = {"type": "object", "properties": {"order": {"type": "object"}}}

        def approve(request: OversightRequest) -> OversightResponse:
            assert (
                inner.check("fetch", schema, {"order": {}}, tags_from=(fetch,)).decision == "allow"
            )
            return _grant(request)

        inner = ToolCallGate(SecurityPolicy(allowed_tools=["*"]), config=config, host="adapter")
        policy = SecurityPolicy(
            allowed_tools=["*"], escalate_tools={"fetch": "r"}, approver=approve
        )
        gate = ToolCallGate(policy, config=config, host="adapter")
        order: dict[str, Any] = {"n": 0}

        def live() -> dict[str, Any]:
            order["n"] += 1
            return {"order": order}

        with AirlockContext(agent_id="a", session_id="s") as run:
            verdict = asyncio.run(gate.acheck("fetch", schema, live, tags_from=(fetch,)))
            assert verdict.decision == "deny" and len(run._flow.sources()) == 1
