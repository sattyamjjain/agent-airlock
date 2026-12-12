"""An empty allowlist refuses every tool (0.20.0); 0.10.29 announced it.

Raised in DataZooDE/erpl-adt#50 ("Failing closed on an unconfigured deployment is what
protects the self-hosters who never read the flag"), raknor-ai/agent-governance-standard#3
("agent-airlock fails a1 and a2 as it ships today") and langchain-ai/langgraph#8817. Until
0.20.0 ``default_deny`` was False, so an empty ``allowed_tools`` allowed every tool, and
until 0.10.29 nothing said so. 0.10.29 was the non-breaking half: a ``FutureWarning`` once
per policy instance, and ``PERMISSIVE_POLICY = SecurityPolicy(allowed_tools=["*"])``.
0.20.0 is the other half (decision 2026-12-12-empty-allowlist-denies-from-0-20-0): the
default is ``default_deny=True``, the warning is gone, and ``default_deny=False`` is how a
caller opts back. The module keeps its 0.10.29 name because the AIUC-1 and frameworks maps
cite it for the empty allowlist.
"""

from __future__ import annotations

import warnings
from typing import Any

import pytest

from agent_airlock import Airlock
from agent_airlock import policy as policy_module
from agent_airlock.policy import (
    BUSINESS_HOURS_POLICY,
    PERMISSIVE_POLICY,
    STRICT_POLICY,
    PolicyViolation,
    SecurityPolicy,
)


class _Events:
    def __init__(self) -> None:
        self.seen: list[tuple[str, dict[str, Any]]] = []

    def _record(self, event: str, **fields: Any) -> None:
        self.seen.append((event, fields))

    debug = info = warning = error = exception = _record

    def named(self, event: str) -> list[dict[str, Any]]:
        return [fields for name, fields in self.seen if name == event]


@pytest.fixture
def events(monkeypatch: pytest.MonkeyPatch) -> _Events:
    recorder = _Events()
    monkeypatch.setattr(policy_module, "logger", recorder)
    return recorder


def _quiet_check(policy: SecurityPolicy, *tools: str) -> None:
    """Check each tool with every warning raised as an error: 0.20.0 warns about nothing."""
    with warnings.catch_warnings():
        warnings.simplefilter("error")
        for tool in tools:
            policy.check_tool_allowed(tool)


class TestTheDefaultRefuses:
    def test_the_default_is_default_deny(self) -> None:
        assert SecurityPolicy().default_deny is True

    def test_an_empty_allowlist_refuses_every_tool(self, events: _Events) -> None:
        policy = SecurityPolicy()
        for tool in ("read_file", "write_file", "anything"):
            with pytest.raises(PolicyViolation) as raised:
                policy.check_tool_allowed(tool)
            assert raised.value.violation_type == "empty_allowlist"
        logged = events.named("policy_indeterminate")
        assert [entry["source"] for entry in logged] == ["empty_allowlist"] * 3
        assert "allowed_tools" in logged[0]["fix"]

    def test_a_policy_with_other_settings_and_no_allowlist_refuses_too(self) -> None:
        """The case 0.10.29 warned about: rate limits, identity, no tool names."""
        policy = SecurityPolicy(require_agent_id=True, rate_limits={"*": "100/hour"})
        with pytest.raises(PolicyViolation) as raised:
            policy.check_tool_allowed("read_file")
        assert raised.value.violation_type == "empty_allowlist"

    def test_through_the_decorator_the_tool_never_runs(self) -> None:
        ran: list[bool] = []

        @Airlock(policy=SecurityPolicy())
        def tool() -> str:
            ran.append(True)
            return "ran"

        result = tool()
        assert ran == []
        assert isinstance(result, dict) and result["success"] is False
        assert result["block_reason"] == "policy_violation"

    def test_the_refusal_names_no_rule_to_route_around(self) -> None:
        with pytest.raises(PolicyViolation) as raised:
            SecurityPolicy().check_tool_allowed("read_file")
        assert "allowlist is empty" in str(raised.value)
        assert "default_deny" not in str(raised.value)

    def test_a_denied_tool_is_still_refused_as_denied(self) -> None:
        with pytest.raises(PolicyViolation) as raised:
            SecurityPolicy(denied_tools=["rm_*"]).check_tool_allowed("rm_rf")
        assert raised.value.violation_type == "tool_denied"


class TestTheWaysToAllowEveryTool:
    def test_a_wildcard_allows_every_tool_quietly(self) -> None:
        _quiet_check(SecurityPolicy(allowed_tools=["*"]), "read_file", "rm_rf", "anything")

    def test_the_wildcard_allows_whatever_default_deny_says(self) -> None:
        _quiet_check(SecurityPolicy(allowed_tools=["*"], default_deny=True), "read_file")
        _quiet_check(SecurityPolicy(allowed_tools=["*"], default_deny=False), "read_file")

    def test_default_deny_false_opts_back_quietly(self, events: _Events) -> None:
        """The pre-0.20.0 reading, chosen on purpose: no FutureWarning, nothing logged."""
        _quiet_check(SecurityPolicy(default_deny=False), "read_file", "write_file", "x")
        assert events.named("policy_indeterminate") == []

    def test_default_deny_false_still_honours_the_denylist(self) -> None:
        with pytest.raises(PolicyViolation) as raised:
            SecurityPolicy(default_deny=False, denied_tools=["rm_*"]).check_tool_allowed("rm_rf")
        assert raised.value.violation_type == "tool_denied"

    def test_default_deny_false_through_the_decorator(self) -> None:
        @Airlock(policy=SecurityPolicy(default_deny=False))
        def tool() -> str:
            return "ran"

        with warnings.catch_warnings():
            warnings.simplefilter("error", FutureWarning)
            assert tool() == "ran"

    def test_a_listed_tool_is_allowed_and_an_unlisted_one_is_not(self) -> None:
        policy = SecurityPolicy(allowed_tools=["read_*"])
        _quiet_check(policy, "read_file")
        with pytest.raises(PolicyViolation) as raised:
            policy.check_tool_allowed("write_file")
        assert raised.value.violation_type == "tool_not_allowed"


class TestNoPolicy:
    def test_without_a_policy_no_tool_name_is_checked(self) -> None:
        """The README's limitation: the allowlist lives on a policy, so ``@Airlock()`` with
        none checks no tool name."""

        @Airlock()
        def any_tool_name_at_all() -> str:
            return "ran"

        assert any_tool_name_at_all() == "ran"


class TestTheShippedPoliciesKeepTheirTools:
    """The predefined policies that name no tool limit say ``["*"]`` since 0.20.0, so they
    admit the tools they admitted before."""

    @pytest.mark.parametrize(
        "policy",
        [PERMISSIVE_POLICY, STRICT_POLICY, BUSINESS_HOURS_POLICY],
        ids=["permissive", "strict", "business-hours"],
    )
    def test_a_wildcard_allowlist(self, policy: SecurityPolicy) -> None:
        assert policy.allowed_tools == ["*"]
        _quiet_check(policy, "read_file", "anything")

    def test_strict_narrows_to_the_childs_list(self) -> None:
        child = STRICT_POLICY.narrow(allowed_tools=["read_file"])
        assert child.allowed_tools == ["read_file"]
        child.check_tool_allowed("read_file")
        with pytest.raises(PolicyViolation):
            child.check_tool_allowed("write_file")


class TestTheDigest:
    def test_no_private_flag_is_left_on_the_policy(self) -> None:
        """0.10.29's once-per-policy warning flag went with the warning."""
        assert not hasattr(SecurityPolicy(), "_empty_allowlist_warned")

    def test_an_explicit_default_deny_true_has_the_default_digest(self) -> None:
        assert (
            SecurityPolicy()._compute_policy_digest()
            == SecurityPolicy(default_deny=True)._compute_policy_digest()
        )

    def test_opting_back_moves_the_digest(self) -> None:
        assert (
            SecurityPolicy()._compute_policy_digest()
            != SecurityPolicy(default_deny=False)._compute_policy_digest()
        )

    def test_flipping_default_deny_after_freeze_is_drift(self) -> None:
        frozen = SecurityPolicy().freeze()
        frozen.verify_frozen()
        frozen.default_deny = False
        with pytest.raises(policy_module.PolicyMutationError):
            frozen.verify_frozen()
