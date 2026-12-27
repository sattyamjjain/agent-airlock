"""@requires_human_oversight and arguments no digest can bind.

A call whose arguments ``approvals.args_digest`` cannot read (nested deeper than 32
levels, containing themselves, or holding an int too long to write; since 1.3.14 also an
object it only names by its type) got a request with
``args_digest=None``. The approver was asked anyway, and its grant passed the check that
the arguments had not changed, since ``None == None``: the call ran with whatever the
arguments had become while the person decided. ``@Airlock`` refuses the same call. The
decorator now raises ``ValueError`` before the approver is asked.
"""

from __future__ import annotations

import asyncio
import threading
from typing import Any

import pytest
from pydantic import HttpUrl

from agent_airlock.oversight import (
    OversightRequest,
    OversightResponse,
    OversightVerdict,
    requires_human_oversight,
)


class _Granter:
    """An approver that grants, bound to the digest it was shown, and records each ask."""

    def __init__(self, *, before_answer: Any = None) -> None:
        self.requests: list[OversightRequest] = []
        self.before_answer = before_answer

    def __call__(self, request: OversightRequest) -> OversightResponse:
        self.requests.append(request)
        if self.before_answer is not None:
            self.before_answer()
        return OversightResponse(
            request_id=request.request_id,
            verdict=OversightVerdict.GRANT,
            args_digest=request.args_digest,
        )


def _self_containing() -> list[Any]:
    targets: list[Any] = ["ACME-42"]
    targets.append(targets)
    return targets


class _Session:
    """An object the digest can only name by its type."""


def _too_deep() -> list[Any]:
    value: list[Any] = ["ACME-42"]
    for _ in range(40):
        value = [value]
    return value


UNBINDABLE = [
    pytest.param(_self_containing, id="contains-itself"),
    pytest.param(_too_deep, id="deeper-than-32"),
    pytest.param(lambda: [10**5000], id="int-too-long-to-write"),
    pytest.param(lambda: [_Session()], id="object-with-no-value-to-read"),
]


class TestArgumentsNoDigestCanBind:
    @pytest.mark.parametrize("make", UNBINDABLE)
    def test_the_approver_is_never_asked(self, make: Any) -> None:
        approver = _Granter()
        ran: list[Any] = []

        @requires_human_oversight(approver=approver)
        def pay(targets: list[Any]) -> str:
            ran.append(targets)
            return "paid"

        with pytest.raises(ValueError, match="no approval can be bound"):
            pay(make())
        assert approver.requests == [] and ran == []

    def test_arguments_changed_while_the_person_decided_never_run(self) -> None:
        # the fail-open: the grant bound nothing, so the tool ran with the new target
        targets = _self_containing()
        approver = _Granter(before_answer=lambda: targets.insert(0, "EVIL-1"))
        ran: list[Any] = []

        @requires_human_oversight(approver=approver)
        def pay(items: list[Any]) -> str:
            ran.append([item for item in items if isinstance(item, str)])
            return "paid"

        with pytest.raises(ValueError, match="no approval can be bound"):
            pay(targets)
        assert ran == []

    def test_an_async_tool_is_refused_before_its_coroutine_exists(self) -> None:
        # the decorator gates synchronously; an async function's body never starts
        approver = _Granter()
        started: list[bool] = []

        @requires_human_oversight(approver=approver)
        async def pay(targets: list[Any]) -> str:
            started.append(bool(targets))
            return "paid"

        with pytest.raises(ValueError, match="no approval can be bound"):
            asyncio.run(pay(_self_containing()))
        assert approver.requests == [] and started == []

    def test_a_call_from_another_thread_is_refused_too(self) -> None:
        approver = _Granter()
        errors: list[BaseException] = []

        @requires_human_oversight(approver=approver)
        def pay(targets: list[Any]) -> str:
            return f"paid {len(targets)}"

        def call() -> None:
            try:
                pay(_self_containing())
            except BaseException as exc:  # noqa: BLE001 - handed back to the test thread
                errors.append(exc)

        worker = threading.Thread(target=call)
        worker.start()
        worker.join(10)
        assert len(errors) == 1 and isinstance(errors[0], ValueError)
        assert approver.requests == []

    def test_a_typed_url_is_bound_by_its_value(self) -> None:
        approver = _Granter()

        @requires_human_oversight(approver=approver)
        def fetch(url: HttpUrl) -> str:
            return f"fetched {url}"

        for host in ("a", "b"):
            assert fetch(HttpUrl(f"https://{host}.example/")) == f"fetched https://{host}.example/"
        first, second = approver.requests
        assert first.args_digest != second.args_digest

    def test_a_call_a_digest_binds_still_asks_and_runs(self) -> None:
        approver = _Granter()

        @requires_human_oversight(approver=approver)
        def pay(targets: list[str]) -> str:
            return f"paid {targets}"

        assert pay(["ACME-42"]) == "paid ['ACME-42']"
        assert len(approver.requests) == 1
        assert isinstance(approver.requests[0].args_digest, str)
