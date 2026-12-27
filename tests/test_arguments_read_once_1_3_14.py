"""A call's arguments are encoded once while no one else can change them, and again when the
call has waited (1.3.14)."""

from __future__ import annotations

import asyncio
import enum
import threading
import time
from collections.abc import Callable
from typing import Any

import pytest

from agent_airlock import Airlock, AirlockContext, SecurityPolicy, approvals
from agent_airlock.approvals import InMemoryApprovalLedger, StandingGrant, args_digest
from agent_airlock.argument_secret_guard import ArgumentSecretGuard
from agent_airlock.data_flow import DataFlowPolicy, sink
from agent_airlock.effect_guard import EffectGuard, EffectRecord, InMemoryEffectStore
from agent_airlock.guards import GuardBinding, GuardCall, GuardResult
from agent_airlock.oversight import (
    OversightRequest,
    OversightResponse,
    OversightVerdict,
    requires_human_oversight,
)

Order = dict[str, Any]
SECRET = "ghp_" + "a1B2c3D4e5" * 3 + "f6G7h8"


def _order() -> Order:
    return {"lines": [{"sku": "a", "count": 1}]}


def _edit(order: Order) -> None:
    order["lines"][0]["count"] = 1000


def _grant(request: OversightRequest) -> OversightResponse:
    return OversightResponse(request.request_id, OversightVerdict.GRANT)


@pytest.fixture
def encodings(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    """One entry for each time the string ``"counted"`` was encoded."""
    seen: list[str] = []
    real = approvals._canonical

    def canonical(value: Any, depth: int, within: frozenset[int]) -> Any:
        if value == "counted":
            seen.append(value)
        return real(value, depth, within)

    monkeypatch.setattr(approvals, "_canonical", canonical)
    return seen


def _escalating(**options: Any) -> SecurityPolicy:
    return SecurityPolicy(allowed_tools=["*"], escalate_tools={"send": "acts outward"}, **options)


class TestHowOftenTheArgumentsAreEncoded:
    def test_twice_for_a_claim(self, encodings: list[str]) -> None:
        ledger = InMemoryApprovalLedger()
        ledger.grant("send", args_digest({"to": "counted"}), expires_at=time.time() + 60)
        encodings.clear()

        @Airlock(policy=_escalating(approval_ledger=ledger))
        def send(to: str) -> str:
            return "sent"

        assert send(to="counted") == "sent"
        assert len(encodings) == 2

    def test_twice_for_an_approval(self, encodings: list[str]) -> None:
        @Airlock(policy=_escalating(approver=_grant))
        def send(to: str) -> str:
            return "sent"

        assert send(to="counted") == "sent"
        assert len(encodings) == 2

    def test_once_for_an_effect_record(self, encodings: list[str]) -> None:
        policy = SecurityPolicy(allowed_tools=["*"], effect_guard=EffectGuard())

        @Airlock(policy=policy)
        def send(to: str) -> str:
            return "sent"

        with AirlockContext(agent_id="a", session_id="s", metadata={"tool_call_id": "1"}):
            assert send(to="counted") == "sent"
        assert len(encodings) == 1


class TestTheEncodingIsTheSame:
    def test_the_depth_limit(self) -> None:
        def nested(levels: int) -> Any:
            return [nested(levels - 1)] if levels else 1

        assert args_digest({"x": nested(31)})
        with pytest.raises(ValueError, match="deep"):
            args_digest({"x": nested(32)})

    def test_an_enum_of_tuples_is_an_enum(self) -> None:
        class Size(tuple, enum.Enum):
            S = (1, 2)

        assert args_digest({"x": Size.S}) != args_digest({"x": [1, 2]})


class TestAnArgumentChangedWhileTheCallWaits:
    @staticmethod
    def _tool(policy: SecurityPolicy, ran: list[Any]) -> Callable[..., Any]:
        @sink()
        @Airlock(policy=policy, return_dict=True)
        async def send(order: Order) -> str:
            ran.append(order)
            return "sent"

        return send

    @staticmethod
    async def _beside(call: Any, edit: Callable[[], None]) -> Any:
        async def other() -> None:
            edit()

        result, _ = await asyncio.gather(call, other())
        return result

    @pytest.mark.parametrize("changed", [True, False])
    def test_after_a_ledger_approval_was_claimed(self, changed: bool) -> None:
        ledger, ran, order = InMemoryApprovalLedger(), [], _order()
        ledger.grant("send", args_digest({"order": order}), expires_at=time.time() + 60)
        policy = _escalating(
            approval_ledger=ledger, data_flow_policy=DataFlowPolicy(serialize_batch=True)
        )
        send = self._tool(policy, ran)

        async def run() -> Any:
            with AirlockContext(agent_id="a", session_id="s"):
                return await self._beside(
                    send(order=order), lambda: _edit(order) if changed else None
                )

        result = asyncio.run(run())
        assert result["success"] is not changed
        assert len(ran) == (0 if changed else 1)
        if changed:
            assert result["block_reason"] == "policy_indeterminate"
            assert "changed after they were checked" in result["error"]

    def test_and_was_masked_after(self) -> None:
        ledger, ran = InMemoryApprovalLedger(), []
        order: Order = {"count": 1}
        policy = _escalating(
            approval_ledger=ledger,
            data_flow_policy=DataFlowPolicy(serialize_batch=True),
            argument_secret_guard=ArgumentSecretGuard(mode="mask"),
        )

        @sink()
        @Airlock(policy=policy, return_dict=True)
        async def send(note: str, order: Order) -> str:
            ran.append((note, order["count"]))
            return "sent"

        async def run(edit: Callable[[], None]) -> Any:
            with AirlockContext(agent_id="a", session_id="s"):
                return await self._beside(send(note=SECRET, order=order), edit)

        ledger.grant("send", args_digest({"note": SECRET, "order": order}), expires_at=2**40)
        assert asyncio.run(run(lambda: None))["success"] is True
        assert ran[0][1] == 1 and SECRET not in ran[0][0]
        ledger.grant("send", args_digest({"note": SECRET, "order": order}), expires_at=2**40)
        result = asyncio.run(run(lambda: order.update(count=2)))
        assert result["block_reason"] == "policy_indeterminate"
        assert len(ran) == 1

    @pytest.mark.parametrize("name", ["order", "memo"])
    def test_after_a_standing_grant_admitted_it(self, name: str) -> None:
        ran: list[Any] = []
        order, memo = _order(), _order()
        policy = _escalating(
            standing_grants=(StandingGrant("send", {"order": order}),),
            data_flow_policy=DataFlowPolicy(serialize_batch=True),
        )

        @sink()
        @Airlock(policy=policy, return_dict=True)
        async def send(order: Order, memo: Order) -> str:
            ran.append(order)
            return "sent"

        async def run() -> Any:
            with AirlockContext(agent_id="a", session_id="s"):
                call = send(order=order, memo=memo)
                return await self._beside(call, lambda: _edit({"order": order, "memo": memo}[name]))

        assert asyncio.run(run())["block_reason"] == "policy_indeterminate"
        assert ran == []

    def test_after_a_one_shot_grant_was_spent(self) -> None:
        ran: list[Any] = []
        policy = SecurityPolicy(
            allowed_tools=["*"],
            reauth_on_untrusted_reinvocation=True,
            untrusted_reinvocation_threshold=1,
            data_flow_policy=DataFlowPolicy(serialize_batch=True),
        )
        send = self._tool(policy, ran)

        async def run() -> Any:
            with AirlockContext(agent_id="a", session_id="s") as context:
                assert (await send(order={}))["success"]
                order = _order()
                context.authorize_once("send", args_digest=args_digest({"order": order}))
                return await self._beside(send(order=order), lambda: _edit(order))

        assert asyncio.run(run())["block_reason"] == "policy_indeterminate"
        assert ran == [{}]

    def test_from_another_thread_while_the_ledger_claims(self) -> None:
        ran: list[Any] = []
        order = _order()

        class Remote(InMemoryApprovalLedger):
            def claim(self, tool: str, digest: str, call_id: str) -> bool:
                claimed = super().claim(tool, digest, call_id)
                other = threading.Thread(target=_edit, args=(order,))
                other.start()
                other.join()
                return claimed

        ledger = Remote()
        ledger.grant("send", args_digest({"order": order}), expires_at=time.time() + 60)

        @Airlock(policy=_escalating(approval_ledger=ledger), return_dict=True)
        def send(order: Order) -> str:
            ran.append(order)
            return "sent"

        assert send(order=order)["block_reason"] == "policy_indeterminate"
        assert ran == []

    @pytest.mark.parametrize("way", ["ledger", "standing", "approver"])
    @pytest.mark.parametrize("is_async", [True, False])
    def test_while_the_effect_store_claims(self, way: str, is_async: bool) -> None:
        """The call is refused, may be sent again, and spends no second approval."""
        ran: list[Any] = []
        order = _order()
        claims: list[str] = []

        class Remote(InMemoryEffectStore):
            def begin(self, record: EffectRecord, *, rerun: bool) -> EffectRecord | None:
                held = super().begin(record, rerun=rerun)
                if not claims:
                    order["lines"][0]["count"] += 1
                claims.append(record.tool_call_id)
                return held

        class Ledger(InMemoryApprovalLedger):
            asked = 0

            def claim(self, tool: str, digest: str, call_id: str) -> bool:
                self.asked += 1
                return super().claim(tool, digest, call_id)

        ledger = Ledger()
        ledger.grant("send", args_digest({"order": order}), expires_at=time.time() + 60)
        ways: dict[str, dict[str, Any]] = {
            "ledger": {"approval_ledger": ledger},
            "standing": {"standing_grants": (StandingGrant("send", {"order": order}),)},
            "approver": {"approver": _grant},
        }
        store = Remote()
        policy = _escalating(effect_guard=EffectGuard(store=store), **ways[way])

        def body(order: Order) -> str:
            ran.append(order["lines"][0]["count"])
            return "sent"

        async def async_body(order: Order) -> str:
            return body(order)

        async_body.__name__ = body.__name__ = "send"
        send = Airlock(policy=policy, return_dict=True)(async_body if is_async else body)

        def call() -> Any:
            with AirlockContext(agent_id="a", metadata={"tool_call_id": "c1"}):
                return asyncio.run(send(order=order)) if is_async else send(order=order)

        assert call()["block_reason"] == "policy_indeterminate"
        assert ran == [] and store.get("c1") is None
        assert ledger.asked == (1 if way == "ledger" else 0)
        order["lines"][0]["count"] = 1
        if way == "ledger":
            ledger.grant("send", args_digest({"order": order}), expires_at=time.time() + 60)
        assert call()["success"] is True
        assert ran == [1] and claims == ["c1", "c1"]

    def test_by_a_later_gate_after_a_standing_grant(self) -> None:
        ran: list[Any] = []
        order = _order()

        class Slow:
            def check_call(self, call: GuardCall) -> GuardResult:
                _edit(order)
                return GuardResult(allowed=True)

        policy = _escalating(
            standing_grants=(StandingGrant("send", {"order": order}),),
            guards=(GuardBinding(Slow(), id="slow"),),
        )

        @Airlock(policy=policy, return_dict=True)
        def send(order: Order) -> str:
            ran.append(order)
            return "sent"

        assert send(order=order)["block_reason"] == "policy_indeterminate"
        assert ran == []

    def test_while_an_async_approver_decides(self) -> None:
        ran: list[Any] = []
        order = _order()
        asked = threading.Event()

        def approver(request: OversightRequest) -> OversightResponse:
            asked.set()
            time.sleep(0.05)
            return _grant(request)

        send = self._tool(_escalating(approver=approver), ran)

        async def run() -> Any:
            async def other() -> None:
                while not asked.is_set():
                    await asyncio.sleep(0.001)
                _edit(order)

            result, _ = await asyncio.gather(send(order=order), other())
            return result

        assert asyncio.run(run())["block_reason"] == "policy_indeterminate"
        assert ran == []

    @pytest.mark.parametrize("decorator", [True, False])
    def test_from_another_thread_while_the_approver_decides(self, decorator: bool) -> None:
        ran: list[Any] = []
        order = _order()

        def approver(request: OversightRequest) -> OversightResponse:
            other = threading.Thread(target=_edit, args=(order,))
            other.start()
            other.join()
            return _grant(request)

        def send(order: Order) -> str:
            ran.append(order)
            return "sent"

        if decorator:
            with pytest.raises(ValueError, match="changed"):
                requires_human_oversight(approver=approver)(send)(order)
        else:
            guarded: Any = Airlock(policy=_escalating(approver=approver), return_dict=True)(send)
            assert guarded(order=order)["block_reason"] == "policy_indeterminate"
        assert ran == []
