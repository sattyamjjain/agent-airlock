"""Step 0.6 refuses an access token whose ``exp`` has passed or whose ``nbf`` has not (1.4.0).

Until 1.4.0 the token-audience check read only ``aud``, so claims the host verified once
kept admitting calls after the token expired: OWASP ASI03's "workflow authorization drift".
A token with neither claim is judged by its audience alone, as before.
"""

from __future__ import annotations

import time
from typing import Any

import pytest

from agent_airlock import Airlock, AirlockConfig, AirlockContext


def _refused(result: Any) -> bool:
    return isinstance(result, dict) and result.get("success") is False


class TestTokenTime:
    AUD = "https://tools.example.test/mcp"

    def _tool(self, mode: str = "deny") -> Any:
        config = AirlockConfig(expected_token_audience=self.AUD, token_audience_mode=mode)

        @Airlock(config=config)
        def read(x: int) -> int:
            return x

        return read

    def _call(self, tool: Any, **claims: Any) -> Any:
        with AirlockContext(
            agent_id="a", metadata={"access_token_claims": {"aud": self.AUD, **claims}}
        ):
            return tool(x=1)

    def test_a_current_token_runs(self) -> None:
        now = time.time()
        assert self._call(self._tool(), exp=now + 600, nbf=now - 10) == 1

    def test_a_token_with_no_time_claims_runs_as_before(self) -> None:
        assert self._call(self._tool()) == 1

    def test_an_expired_token_is_refused(self) -> None:
        result = self._call(self._tool(), exp=time.time() - 600)
        assert _refused(result) and "expired" in result["error"]

    def test_a_token_not_yet_valid_is_refused(self) -> None:
        result = self._call(self._tool(), nbf=time.time() + 600)
        assert _refused(result)

    @pytest.mark.parametrize("value", ["tomorrow", True, float("inf"), [1]])
    def test_an_unreadable_time_claim_is_refused(self, value: Any) -> None:
        assert _refused(self._call(self._tool(), exp=value))

    def test_warn_mode_logs_and_runs(self) -> None:
        assert self._call(self._tool("warn"), exp=time.time() - 600) == 1


class TestTheFirstReviews:
    """A JSON integer past float range is legal in a token: it refuses, never raises."""

    AUD = TestTokenTime.AUD

    @pytest.mark.parametrize("claim", ["exp", "nbf"])
    def test_deny_refuses_it(self, claim: str) -> None:
        result = TestTokenTime()._call(TestTokenTime()._tool("deny"), **{claim: 10**400})
        assert _refused(result) and "claims_unreadable" in str(result)

    def test_warn_still_runs(self) -> None:
        assert TestTokenTime()._call(TestTokenTime()._tool("warn"), exp=10**400) == 1

    def test_a_token_that_expires_while_the_approver_decides_is_refused(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import agent_airlock.core as core_module
        from agent_airlock import SecurityPolicy
        from agent_airlock.oversight import OversightResponse, OversightVerdict

        class _Clock:
            shift = 0.0

            def time(self) -> float:
                return time.time() + self.shift

            def __getattr__(self, name: str) -> Any:
                return getattr(time, name)

        clock = _Clock()
        monkeypatch.setattr(core_module, "time", clock)

        def slow_person(request: Any) -> OversightResponse:
            clock.shift += 3600
            return OversightResponse(request.request_id, OversightVerdict.GRANT)

        ran: list[int] = []
        policy = SecurityPolicy(
            allowed_tools=["*"], escalate_tools={"read": "a person decides"}, approver=slow_person
        )
        config = AirlockConfig(expected_token_audience=self.AUD, token_audience_mode="deny")

        @Airlock(config=config, policy=policy)
        def read(x: int) -> int:
            ran.append(x)
            return x

        with AirlockContext(
            agent_id="a",
            metadata={"access_token_claims": {"aud": self.AUD, "exp": time.time() + 600}},
        ):
            result = read(x=1)
        assert _refused(result) and ran == []
