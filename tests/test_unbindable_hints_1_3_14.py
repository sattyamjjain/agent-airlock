"""What a refusal says when no approval can be bound to the call's arguments (1.3.14)."""

from __future__ import annotations

import asyncio
from typing import Any

import pytest

from agent_airlock import Airlock, SecurityPolicy
from agent_airlock.approvals import binding_digest
from agent_airlock.mcp.permission_prompt import decide
from agent_airlock.oversight import (
    OversightRequest,
    OversightResponse,
    OversightVerdict,
    requires_human_oversight,
)


class Session:
    def __repr__(self) -> str:
        return "postgres://user:hunter2@db"


def _grant(request: OversightRequest) -> OversightResponse:
    return OversightResponse(request.request_id, OversightVerdict.GRANT)


def _pay(approver: Any = _grant) -> Any:
    policy = SecurityPolicy(allowed_tools=["*"], escalate_tools={"pay": "x"}, approver=approver)

    @Airlock(policy=policy, return_dict=True)
    def pay(db: Any) -> str:
        return "paid"

    return pay


def _said(result: dict[str, Any]) -> str:
    return " ".join([result["error"], *result["fix_hints"]])


def test_an_unreadable_argument_is_named_with_the_way_out() -> None:
    result = _pay()(db=Session())
    said = _said(result)
    assert result["block_reason"] == "policy_indeterminate"
    assert "'db'" in said and "context or a closure" in said
    assert "approver integration" not in said and "could not be read" not in result["error"]
    assert "hunter2" not in str(result)


def test_arguments_nested_too_deep_are_told_to_be_flatter() -> None:
    loop: list[Any] = []
    loop.append(loop)
    said = _said(_pay()(db=loop))
    assert "nest less deeply" in said and "approver integration" not in said


def test_changed_arguments_are_told_to_be_sent_again() -> None:
    order = {"count": 1}

    def approver(request: OversightRequest) -> OversightResponse:
        order["count"] = 2
        return _grant(request)

    said = _said(_pay(approver)(db=order))
    assert "changed after they were approved" in said and "approver integration" not in said


def test_an_answer_that_is_no_approval_still_names_the_integration() -> None:
    assert "approver integration" in _said(_pay(lambda request: "yes")(db=1))


def test_the_decorator_and_the_digest_name_the_argument_too() -> None:
    @requires_human_oversight(approver=_grant)
    def rotate(db: Any) -> str:
        return "rotated"

    for call in (lambda: rotate(Session()), lambda: binding_digest({"db": Session()})):
        with pytest.raises(ValueError, match="'db'.*closure") as refused:
            call()
        assert "hunter2" not in str(refused.value)


def test_a_permission_prompt_does_not_blame_its_approver() -> None:
    nested: Any = 1
    for _ in range(40):
        nested = [nested]
    policy = SecurityPolicy(allowed_tools=["*"], escalate_tools={"pay": "x"}, approver=_grant)
    answer = asyncio.run(decide(policy, "pay", {"x": nested}, "call-1"))
    assert answer["behavior"] == "deny"
    assert "nest less deeply" in answer["message"]
    assert "approver integration" not in answer["message"]
