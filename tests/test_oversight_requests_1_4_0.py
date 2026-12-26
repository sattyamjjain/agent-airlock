"""An approval request says what its preview cuts, and any timeout builds one (1.4.0).

Two fixes to the ``OversightRequest`` that ``@Airlock``, ``@requires_human_oversight`` and
the permission prompt build:

- ``args_preview_partial`` names the arguments whose preview does not show the whole value
  (replaced because of the parameter's name, or cut to length). Before, a person approving
  a call whose preview cut a list of 31 accounts at 200 characters had no way to know the
  last one was never shown.
- An infinite or very large ``escalation_timeout_seconds`` raised ``OverflowError`` out of
  the guarded call: ``timedelta`` cannot hold infinity, a date cannot pass year 9999, and
  ``Thread.join`` refuses a wait past ``threading.TIMEOUT_MAX``. Such a timeout is now no
  deadline, and ``expires_at`` stops at the last time a datetime holds.
"""

from __future__ import annotations

import asyncio
import datetime as dt
import threading
from typing import Any

import pytest

from agent_airlock import Airlock, SecurityPolicy
from agent_airlock.audit import AuditLogger
from agent_airlock.mcp.permission_prompt import decide
from agent_airlock.oversight import (
    OversightRequest,
    OversightResponse,
    OversightVerdict,
    requires_human_oversight,
)

#: The last time a datetime holds, as ``expires_at`` reads when the timeout passes it.
LAST = dt.datetime.max.replace(tzinfo=dt.UTC).isoformat()
#: Past threading.TIMEOUT_MAX (about 9.2e9 on 64-bit builds), still inside year 9999.
PAST_THREAD_MAX = threading.TIMEOUT_MAX * 1.1
TIMEOUTS = [
    pytest.param(float("inf"), id="infinite"),
    pytest.param(PAST_THREAD_MAX, id="past-thread-max"),
    pytest.param(1e12, id="past-year-9999"),
]


class _Recorder:
    """An approver that records each request and grants it, bound to its digest."""

    def __init__(self, verdict: OversightVerdict = OversightVerdict.GRANT) -> None:
        self.verdict = verdict
        self.requests: list[OversightRequest] = []

    def __call__(self, request: OversightRequest) -> OversightResponse:
        self.requests.append(request)
        return OversightResponse(
            request_id=request.request_id,
            verdict=self.verdict,
            args_digest=request.args_digest,
        )


def _policy(approver: Any, tool: str, **kw: Any) -> SecurityPolicy:
    return SecurityPolicy(
        allowed_tools=["*"], escalate_tools={tool: "needs a person"}, approver=approver, **kw
    )


class TestThePreviewSaysWhatItCuts:
    def test_airlock_names_a_value_cut_at_200_characters(self) -> None:
        approver = _Recorder(OversightVerdict.DENY)

        @Airlock(policy=_policy(approver, "move"))
        def move(targets: list[str], note: str) -> str:
            return "moved"

        targets = [f"ACME-{n:02d}" for n in range(30)] + ["ATTACKER-99"]
        move(targets=targets, note="ok")
        (request,) = approver.requests
        assert "ATTACKER-99" not in request.args_preview["targets"]
        assert request.args_preview_partial == ("targets",)

    def test_airlock_names_a_long_string_and_a_secret_sounding_name(self) -> None:
        approver = _Recorder(OversightVerdict.DENY)

        @Airlock(policy=_policy(approver, "pay"))
        def pay(account: str, amount: int, api_key: str = "none") -> str:
            return "paid"

        pay(account="A" * 150, amount=1, api_key="k")
        pay(account="short", amount=1)
        first, second = approver.requests
        assert set(first.args_preview_partial) == {"account", "api_key"}
        assert set(first.args_preview_partial) <= set(first.args_preview)
        assert second.args_preview_partial == ()  # a default left out is not previewed
        assert "api_key" not in second.args_preview

    def test_a_preview_that_shows_every_value_names_none(self) -> None:
        approver = _Recorder(OversightVerdict.DENY)

        @Airlock(policy=_policy(approver, "pay"))
        def pay(account: str, amount: int) -> str:
            return "paid"

        pay(account="ops", amount=10)
        assert approver.requests[0].args_preview_partial == ()

    def test_the_decorator_names_what_it_cuts(self) -> None:
        approver = _Recorder()

        @requires_human_oversight(approver=approver)
        def move(targets: list[str], note: str, token: str = "") -> str:
            return "moved"

        assert move([f"ACME-{n:02d}" for n in range(30)], "ok") == "moved"
        assert approver.requests[0].args_preview_partial == ("targets",)
        assert move(["ACME-01"], "ok", token="t") == "moved"
        assert approver.requests[1].args_preview_partial == ("token",)
        assert move(["ACME-01"], "ok") == "moved"
        assert approver.requests[2].args_preview_partial == ()

    def test_the_permission_prompt_names_what_it_cuts(self) -> None:
        approver = _Recorder()
        tool_input = {"command": "echo " + "x" * 200, "description": "print"}
        answer = asyncio.run(decide(_policy(approver, "Bash"), "Bash", tool_input, "toolu_1"))
        assert answer["behavior"] == "allow"
        assert approver.requests[0].args_preview_partial == ("command",)

    def test_a_collided_name_is_named_as_the_preview_names_it(self) -> None:
        long = "x" * 150
        preview, partial = AuditLogger._preview_args({"a\x00": long, "a\x01": long})
        assert len(preview) == 2 and set(partial) == set(preview)

    def test_the_audit_preview_is_unchanged(self) -> None:
        args = {"api_key": "k", "account": "A" * 150, "items": list(range(100)), "n": 3}
        preview, _ = AuditLogger._preview_args(args)
        assert preview == AuditLogger._redact_args(args)
        assert preview["api_key"] == "[REDACTED]"
        assert preview["account"] == "A" * 100 + "..."
        assert len(preview["items"]) == 200 and preview["n"] == "3"

    def test_a_value_the_mask_shortens_to_fit_is_shown_whole(self) -> None:
        # a key past 100 characters is masked to a short marker: the marker is all there is
        value = "sk-ant-api03-" + "A" * 120
        preview, partial = AuditLogger._preview_args({"note": value})
        assert value not in preview["note"] and len(preview["note"]) < 100
        assert partial == ()

    def test_a_masked_value_still_cut_is_named(self) -> None:
        value = "write to bob@example.com " + "x" * 90
        preview, partial = AuditLogger._preview_args({"note": value})
        assert "bob@example.com" not in preview["note"]
        assert partial == ("note",)


class TestAnyTimeoutBuildsARequest:
    @pytest.mark.parametrize("timeout", TIMEOUTS)
    def test_a_sync_tool_is_asked_and_runs(self, timeout: float) -> None:
        approver = _Recorder()

        @Airlock(policy=_policy(approver, "pay", escalation_timeout_seconds=timeout))
        def pay(amount: int) -> str:
            return f"paid {amount}"

        assert pay(amount=1) == "paid 1"
        assert approver.requests[0].timeout_seconds == timeout

    @pytest.mark.parametrize("timeout", TIMEOUTS)
    def test_an_async_tool_is_asked_and_runs(self, timeout: float) -> None:
        approver = _Recorder()

        @Airlock(policy=_policy(approver, "pay", escalation_timeout_seconds=timeout))
        async def pay(amount: int) -> str:
            return f"paid {amount}"

        assert asyncio.run(pay(amount=2)) == "paid 2"

    @pytest.mark.parametrize("timeout", TIMEOUTS)
    def test_a_deny_still_refuses(self, timeout: float) -> None:
        approver = _Recorder(OversightVerdict.DENY)

        @Airlock(policy=_policy(approver, "pay", escalation_timeout_seconds=timeout))
        def pay(amount: int) -> str:
            return f"paid {amount}"

        result = pay(amount=1)
        assert isinstance(result, dict) and result["block_reason"] == "escalation_denied"

    @pytest.mark.parametrize("timeout", TIMEOUTS)
    def test_the_decorator_is_asked_and_runs(self, timeout: float) -> None:
        approver = _Recorder()

        @requires_human_oversight(approver=approver, timeout_seconds=timeout)
        def pay(amount: int) -> str:
            return f"paid {amount}"

        assert pay(3) == "paid 3"

    @pytest.mark.parametrize("timeout", TIMEOUTS)
    def test_the_permission_prompt_is_asked(self, timeout: float) -> None:
        approver = _Recorder()
        policy = _policy(approver, "Bash", escalation_timeout_seconds=timeout)
        answer = asyncio.run(decide(policy, "Bash", {"command": "ls"}, "toolu_1"))
        assert answer["behavior"] == "allow"

    @pytest.mark.parametrize("timeout", [float("nan"), -1.0])
    def test_the_decorator_refuses_a_timeout_that_builds_no_request(self, timeout: float) -> None:
        with pytest.raises(ValueError, match="non-negative"):
            requires_human_oversight(approver=_Recorder(), timeout_seconds=timeout)

    def test_expires_at_stops_at_the_last_datetime(self) -> None:
        approver = _Recorder()

        @Airlock(policy=_policy(approver, "pay", escalation_timeout_seconds=1e12))
        def pay(amount: int) -> str:
            return f"paid {amount}"

        pay(amount=1)
        assert approver.requests[0].expires_at == LAST

    def test_a_large_timeout_that_a_date_holds_keeps_its_expiry(self) -> None:
        approver = _Recorder()

        @Airlock(policy=_policy(approver, "pay", escalation_timeout_seconds=PAST_THREAD_MAX))
        def pay(amount: int) -> str:
            return f"paid {amount}"

        pay(amount=1)
        request = approver.requests[0]
        assert request.expires_at is not None
        expires = dt.datetime.fromisoformat(request.expires_at)
        asked = dt.datetime.fromisoformat(request.requested_at)
        assert expires - asked == dt.timedelta(seconds=PAST_THREAD_MAX)
