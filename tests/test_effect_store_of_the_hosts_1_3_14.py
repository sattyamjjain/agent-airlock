"""An effect store the host wrote for ``begin``, ``finish`` and ``release`` alone (1.3.14).

Its ``get``, if it has one, is its own: it may raise for an unknown id, take a tenant or
return a row. The guard then asks by claiming the id. A store that can be asked neither way
refuses the call; it never raises out of the tool, and no call runs twice.
"""

from __future__ import annotations

from typing import Any

import pytest

from agent_airlock import Airlock, AirlockContext, SecurityPolicy
from agent_airlock.effect_guard import (
    EffectGuard,
    EffectRecord,
    EffectStoreUnreadable,
    InMemoryEffectStore,
    held_under,
)
from agent_airlock.integrations._engine_hooks import ToolCallGate


class Store:
    """The protocol's three operations over a dict of records."""

    def __init__(self) -> None:
        self.inner = InMemoryEffectStore()
        self.begun: list[str] = []

    def begin(self, record: EffectRecord, *, rerun: bool) -> Any:
        self.begun.append(record.tool_call_id)
        return self.inner.begin(record, rerun=rerun)

    def finish(self, tool_call_id: str, status: Any, result: Any = None) -> None:
        self.inner.finish(tool_call_id, status, result)

    def release(self, tool_call_id: str) -> None:
        self.inner.release(tool_call_id)


class Strict(Store):
    def get(self, tool_call_id: str) -> Any:
        return self.inner._records[tool_call_id]


class Tenants(Store):
    def get(self, tenant: str, tool_call_id: str) -> Any:
        return None


class Rows(Store):
    def get(self, tool_call_id: str) -> Any:
        return {"status": "none"}


class Reader(Store):
    def get(self, tool_call_id: str) -> Any:
        return self.inner.get(tool_call_id)


class Kept(Store):
    def release(self, tool_call_id: str) -> None:
        raise RuntimeError("no release")


class Narrow(Store):
    """It takes the host's own ids alone."""

    def begin(self, record: EffectRecord, *, rerun: bool) -> Any:
        if ":" in record.tool_call_id:
            raise ValueError("id column")
        return super().begin(record, rerun=rerun)


class Truthy(Store):
    def begin(self, record: EffectRecord, *, rerun: bool) -> Any:
        return self.inner.begin(record, rerun=rerun) or True


STORES = [Store, Strict, Tenants, Rows, Reader, Kept]


def _policy(store: Any) -> SecurityPolicy:
    return SecurityPolicy(allowed_tools=["*"], effect_guard=EffectGuard(store=store))


def _pay(policy: SecurityPolicy, runs: list[int], call_id: str = "call-1") -> Any:
    @Airlock(policy=policy)
    def pay(amount: int) -> str:
        runs.append(amount)
        return f"paid {len(runs)}"

    with AirlockContext(agent_id="a", metadata={"tool_call_id": call_id}):
        return pay(amount=1)


@pytest.mark.parametrize("kind", STORES)
def test_a_call_runs_once_and_replays(kind: type[Store]) -> None:
    policy, runs = _policy(kind()), []
    assert [_pay(policy, runs) for _ in range(3)] == ["paid 1"] * 3
    assert _pay(policy, runs, "call-2") == "paid 2"
    assert runs == [1, 1]


@pytest.mark.parametrize("kind", STORES)
def test_what_a_check_recorded_is_found(kind: type[Store]) -> None:
    policy, runs = _policy(kind()), []
    gate = ToolCallGate(policy, host="strands")
    assert gate.check("other", {"type": "object"}, {}, tool_call_id="call-1").decision == "allow"
    refused = _pay(policy, runs)
    assert refused["success"] is False and runs == []


@pytest.mark.parametrize("kind", [Narrow, Truthy])
def test_a_store_that_cannot_be_asked_refuses(kind: type[Store]) -> None:
    runs: list[int] = []
    refused = _pay(_policy(kind()), runs)
    assert refused["success"] is False and runs == []
    assert "could not be asked" in refused["error"] and "get(tool_call_id)" in refused["error"]


def test_a_get_that_works_claims_nothing_beside_the_call() -> None:
    store = Reader()
    _pay(_policy(store), [])
    assert store.begun == ["call-1"]


def test_a_look_up_not_given_back_says_the_id_was_free() -> None:
    store = Kept()
    assert held_under(store, "call-1") is None
    assert held_under(store, "call-1") is None
    refused = _pay(_policy(store), [])
    assert refused["success"] is False and "look-up" in refused["error"]


def test_the_error_names_what_the_store_did() -> None:
    with pytest.raises(EffectStoreUnreadable, match="ValueError") as raised:
        held_under(Narrow(), "gate:1")
    assert raised.value.cause == "ValueError"
    with pytest.raises(EffectStoreUnreadable, match="returned a bool"):
        held_under(Truthy(), "call-1")


@pytest.mark.parametrize("own_admit", [False, True])
def test_a_check_says_the_store_could_not_be_asked(own_admit: bool) -> None:
    class Bare(Store):
        """It takes no id a check does not send itself."""

        def begin(self, record: EffectRecord, *, rerun: bool) -> Any:
            if ":" not in record.tool_call_id:
                raise ConnectionError("away")
            return super().begin(record, rerun=rerun)

    class Guard(EffectGuard):
        def admit(self, **call: Any) -> Any:
            return super().admit(**call)

    store = Bare()
    guard = (Guard if own_admit else EffectGuard)(store=store)
    gate = ToolCallGate(SecurityPolicy(allowed_tools=["*"], effect_guard=guard), host="strands")
    answer = gate.check("pay", {"type": "object"}, {}, tool_call_id="call-1")
    assert answer.decision == "deny" and "could not be asked" in str(answer.reason)
    assert store.inner._records == {}


def test_a_refused_check_whose_claim_the_store_keeps_still_refuses() -> None:
    store = Store()
    policy = _policy(store)
    assert _pay(policy, []) == "paid 1"
    store.release = Kept().release  # type: ignore[method-assign]
    gate = ToolCallGate(policy, host="strands")
    answer = gate.check("pay", {"type": "object"}, {}, tool_call_id="call-1")
    assert answer.decision == "deny" and "did not admit" in str(answer.reason)
