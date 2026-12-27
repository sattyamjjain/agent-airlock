"""The digest of a call whose run wrapper carries an ``AirlockContext`` (1.3.14).

It is the one 1.3.13 wrote, so a ledger entry and an effect record that release left still
match their call: a field a release adds to one of Airlock's own dataclasses is not written.
``@requires_human_oversight`` reads such a wrapper as ``@Airlock`` does.
"""

from __future__ import annotations

import asyncio
import dataclasses
import functools
import hashlib
import json
import sqlite3
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from agent_airlock import Airlock, AirlockConfig, AirlockContext, SecurityPolicy
from agent_airlock.approvals import SQLiteApprovalLedger, args_digest
from agent_airlock.effect_guard import EffectGuard, EffectTicket, SQLiteEffectStore
from agent_airlock.oversight import (
    OversightRequest,
    OversightResponse,
    OversightVerdict,
    requires_human_oversight,
)


@dataclasses.dataclass
class Run:
    context: Any
    calls: int = 0
    other: Any = None


Run.__module__, Run.__qualname__ = "host", "Run"  # the digest names the class

#: ``args_digest`` on 1.3.13 of ``{"run": _run(), "amount": 1}`` and of ``{"ticket": _ticket()}``.
RUN_DIGEST = "ef5e799cb156721d3c96ce83bb0177d5f1a1a9cfb427e3ce2acf47503677b929"
TICKET_DIGEST = "1f591d487333fc32498051a41e74def6f53c4586ede7ae6107b84327c3024f7a"


def _context(**fields: Any) -> AirlockContext[Any]:
    given = {
        "agent_id": "a",
        "session_id": "s",
        "workspace_id": "w",
        "user_id": "u",
        "roles": ["clerk"],
        "metadata": {"tool_call_id": "c1"},
    }
    return AirlockContext(**{**given, **fields})


def _run(**fields: Any) -> Run:
    return Run(_context(**fields))


def _ticket() -> EffectTicket:
    guard: Any = None
    return EffectTicket(guard, "pay", "c1", "key", "irreversible")


def _tool(ran: list[int], **options: Any) -> Any:
    def pay(run: Any, amount: int) -> str:
        ran.append(amount)
        return "paid"

    policy = SecurityPolicy(allowed_tools=["*"], **options)
    return Airlock(policy=policy, config=AirlockConfig(enable_audit_log=False), return_dict=True)(
        pay
    )


class TestTheDigestOfAnEarlierRelease:
    def test_no_added_field_is_written(self) -> None:
        run, ticket = _run(), _ticket()
        assert args_digest({"run": run, "amount": 1}) == RUN_DIGEST
        assert args_digest({"ticket": ticket}) == TICKET_DIGEST
        run.context._door_policy = SecurityPolicy()
        ticket.unreadable, ticket.earlier_key = ("db",), True
        assert args_digest({"run": run, "amount": 1}) == RUN_DIGEST
        assert args_digest({"ticket": ticket}) == TICKET_DIGEST

    def test_a_field_of_a_tools_own_is(self) -> None:
        noted = dataclasses.make_dataclass(
            "Noted", [("a", int, dataclasses.field(metadata={"digest": False}))]
        )
        assert args_digest({"x": noted(1)}) != args_digest({"x": noted(2)})

    def test_a_ledger_entry_admits_its_call_once(self, tmp_path: Path) -> None:
        ledger = SQLiteApprovalLedger(tmp_path / "ledger.db")
        ledger.grant("pay", RUN_DIGEST, expires_at=4e9)
        ran: list[int] = []
        pay = _tool(ran, escalate_tools={"pay": "r"}, approval_ledger=ledger)
        for run in (_run(agent_id="b"), _run(session_id="t"), Run(_context(), calls=1)):
            assert pay(run, amount=1)["success"] is False
        assert pay(_run(), amount=1)["success"] is True
        assert pay(_run(), amount=1)["success"] is False
        assert ran == [1]

    @staticmethod
    def _store(path: Path, digest: str) -> EffectGuard:
        """A store file as 1.3.13 left it, holding one committed call."""
        key = hashlib.sha256(f"pay\n{digest}".encode()).hexdigest()
        db = sqlite3.connect(path)
        with db:
            db.execute(
                "CREATE TABLE effects (tool_call_id TEXT PRIMARY KEY, tool_name TEXT, "
                "idempotency_key TEXT, status TEXT, result TEXT, updated_at REAL)"
            )
            row = ("c1", "pay", key, "committed", json.dumps("paid before"))
            db.execute("INSERT INTO effects VALUES (?, ?, ?, ?, ?, 1.0)", row)
        db.close()
        return EffectGuard(store=SQLiteEffectStore(path))

    def test_an_effect_record_is_replayed(self, tmp_path: Path) -> None:
        ran: list[int] = []
        pay = _tool(ran, effect_guard=self._store(tmp_path / "effects.db", RUN_DIGEST))
        assert pay(_run(), amount=1) == "paid before"
        assert "other arguments" in pay(Run(_context(), calls=1), amount=1)["error"]
        assert "other arguments" in pay(_run(agent_id="b"), amount=1)["error"]
        assert ran == []

    def test_a_result_is_withheld_for_another_object(self, tmp_path: Path) -> None:
        held = Run(_context(), other=object())
        digest = args_digest({"run": held, "amount": 1})
        ran: list[int] = []
        pay = _tool(ran, effect_guard=self._store(tmp_path / "effects.db", digest))
        assert "already ran" in pay(held, amount=1)["error"]
        assert ran == []


class TestTheOversightDecorator:
    @staticmethod
    def _pay(
        run: Any,
        annotation: Any = Any,
        *,
        is_async: bool,
        edit: Callable[[], Any] = lambda: None,
        by_name: bool = False,
        amount: Any = 1,
    ) -> list[OversightRequest]:
        asked: list[OversightRequest] = []

        def approver(request: OversightRequest) -> OversightResponse:
            asked.append(request)
            edit()
            return OversightResponse(request.request_id, OversightVerdict.GRANT)

        def pay(run: Any, amount: Any) -> str:
            return "paid"

        async def pay_later(run: Any, amount: Any) -> str:
            return "paid"

        chosen: Any = pay_later if is_async else pay
        chosen.__annotations__["run"] = annotation
        tool = requires_human_oversight(approver=approver)(chosen)
        try:
            result = tool(run=run, amount=amount) if by_name else tool(run, amount)
        except ValueError as error:
            raise ValueError(f"asked {len(asked)}: {error}") from error
        assert (asyncio.run(result) if is_async else result) == "paid"
        return asked

    @pytest.mark.parametrize("annotation", [Run, Any])
    @pytest.mark.parametrize("is_async", [False, True])
    def test_the_approver_is_asked(self, annotation: Any, is_async: bool) -> None:
        asked = self._pay(_run(), annotation, is_async=is_async)
        assert [request.args_digest for request in asked] == [RUN_DIGEST]

    @pytest.mark.parametrize("is_async", [False, True])
    def test_a_change_while_the_approver_decides(self, is_async: bool) -> None:
        edits: list[Callable[[Run], Any]] = [
            lambda run: setattr(run, "calls", 1),
            lambda run: setattr(run, "context", _context(agent_id="b")),
            lambda run: setattr(run, "context", _context(session_id="t")),
            lambda run: setattr(run, "context", None),
            lambda run: setattr(run.context, "agent_id", "b"),
        ]
        for edit in edits:
            run = _run()
            with pytest.raises(ValueError, match="asked 1: .* changed after"):
                self._pay(run, is_async=is_async, edit=functools.partial(edit, run))

    @pytest.mark.parametrize("is_async", [False, True])
    def test_nothing_else_is_left_out(self, is_async: bool) -> None:
        for run in (Run(_context(), other=_context()), Run(_context(), other=object())):
            with pytest.raises(ValueError, match="asked 0: argument 'run'"):
                self._pay(run, is_async=is_async)
        with pytest.raises(ValueError, match="asked 0: argument 'amount'"):
            self._pay(_run(), is_async=is_async, amount=_run())
        with pytest.raises(ValueError, match="asked 0: argument 'run'"):
            self._pay(_run(), is_async=is_async, by_name=True)
