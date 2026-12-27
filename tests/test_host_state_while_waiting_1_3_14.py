"""A method's own object may change while its call waits; the model's arguments may not.

A batch of calls on one toolkit shares that object, and each call may move it. What a call
was checked with is compared after the wait by the arguments the host does not fill (1.3.14).
"""

from __future__ import annotations

import asyncio
import dataclasses
from typing import Any

import pytest

from agent_airlock import Airlock, AirlockContext, SecurityPolicy
from agent_airlock.approvals import StandingGrant
from agent_airlock.argument_secret_guard import ArgumentSecretGuard
from agent_airlock.data_flow import DataFlowPolicy, sink
from agent_airlock.oversight import OversightRequest, OversightResponse, OversightVerdict
from agent_airlock.run_guard import RunGuard


def _grant(request: OversightRequest) -> OversightResponse:
    return OversightResponse(request.request_id, OversightVerdict.GRANT)


async def _grant_late(request: OversightRequest) -> OversightResponse:
    await asyncio.sleep(0.05)
    return _grant(request)


ADMITTED: dict[str, dict[str, Any]] = {
    "standing-grant": {
        "escalate_tools": {"pay": "r"},
        "standing_grants": [StandingGrant("pay", {"order": {"n": 1}})],
    },
    "approver": {"escalate_tools": {"pay": "r"}, "approver": _grant_late},
    "reauthorization": {
        "reauth_on_untrusted_reinvocation": True,
        "untrusted_reinvocation_threshold": 50,
    },
    "nothing": {},
}


def _kit(**options: Any) -> Any:
    policy = SecurityPolicy(
        allowed_tools=["*"],
        data_flow_policy=DataFlowPolicy(serialize_batch=True, batch_wait_seconds=5.0),
        run_guard=RunGuard(halt_on=frozenset({"policy_indeterminate"})),
        **options,
    )

    @dataclasses.dataclass
    class Kit:
        calls: int = 0

        @Airlock(policy=policy, return_dict=True)
        async def note(self, text: str, order: Any = None) -> str:
            self.calls += 1
            if order is not None:
                order["n"] = 2
            await asyncio.sleep(0.01)
            return "noted"

        @sink()
        @Airlock(policy=policy, return_dict=True)
        async def pay(self, order: Any) -> str:
            self.calls += 1
            return "paid"

    return Kit()


def _batch(kit: Any, order: Any, edited: Any = None) -> list[Any]:
    async def run() -> list[Any]:
        with AirlockContext(agent_id="a", session_id="s"):
            calls = (kit.pay(order=order), kit.note(text="x", order=edited), kit.note(text="y"))
            return list(await asyncio.gather(*calls))

    return asyncio.run(run())


@pytest.mark.parametrize("admitted", ADMITTED)
def test_a_sibling_call_that_moves_the_shared_object(admitted: str) -> None:
    kit = _kit(**ADMITTED[admitted])
    results = _batch(kit, {"n": 1})
    assert [result["success"] for result in results] == [True, True, True]
    assert kit.calls == 3


@pytest.mark.parametrize("admitted", [name for name in ADMITTED if name != "nothing"])
def test_one_that_edits_the_models_argument_is_refused(admitted: str) -> None:
    order = {"n": 1}
    refused = _batch(_kit(**ADMITTED[admitted]), order, edited=order)[0]
    assert refused["success"] is False and refused["block_reason"] == "policy_indeterminate"


@pytest.mark.parametrize("masked", [False, True])
@pytest.mark.parametrize("edited", [False, True])
def test_an_object_calls_of_a_batch_share(edited: bool, masked: bool) -> None:
    """With no approval matched on it, a sibling call may update the object, whose JSON
    beside it may not change, a value masked after the wait or not."""

    @dataclasses.dataclass
    class Session:
        calls: int = 0

    guard = ArgumentSecretGuard(mode="mask") if masked else None
    policy = SecurityPolicy(
        allowed_tools=["*"],
        data_flow_policy=DataFlowPolicy(serialize_batch=True, batch_wait_seconds=5.0),
        argument_secret_guard=guard,
        **ADMITTED["reauthorization"],
    )
    text = "key sk-ant-api03-" + "a1B2" * 24
    session, order = Session(), {"n": 1}

    @Airlock(policy=policy, return_dict=True)
    async def note(session: Any) -> str:
        session.calls += 1
        if edited:
            order["n"] = 2
        await asyncio.sleep(0.01)
        return "noted"

    @sink()
    @Airlock(policy=policy, return_dict=True)
    async def pay(session: Any, order: Any, text: str) -> str:
        return "paid"

    async def run() -> list[Any]:
        with AirlockContext(agent_id="a", session_id="s"):
            paying = pay(session=session, order=order, text=text)
            return list(await asyncio.gather(paying, note(session=session)))

    assert [result["success"] for result in asyncio.run(run())] == [not edited, True]


def test_the_refusal_says_what_was_changed_and_names_no_approval() -> None:
    order = {"n": 1}
    refused = _batch(_kit(**ADMITTED["reauthorization"]), order, edited=order)[0]
    said = " ".join([refused["error"], *refused["fix_hints"]])
    assert "changed after they were checked" in said
    assert "approv" not in said and "grant" not in said
