"""0.11.0: ``openclaw_cve_2026_41349_defaults(base_policy=...)`` keeps every field of the base.

The preset adds three deny patterns to a caller's policy and freezes the result. Until
0.11.0 it rebuilt the policy from a hand-picked list of seven fields, so everything else the
caller set was dropped: ``default_deny`` (a base that denied every unlisted tool came back
admitting all of them), the guards, the escalations, the budgets, revoked standing grants,
and the post-quantum transport requirement that 0.11.0 adds. It now copies every public
field, as ``freeze()`` and ``narrow()`` do.
"""

from __future__ import annotations

import dataclasses
from typing import Any

from agent_airlock import Airlock, AirlockConfig, AirlockContext, SecurityPolicy
from agent_airlock.approvals import StandingGrant
from agent_airlock.policy_presets import openclaw_cve_2026_41349_defaults
from agent_airlock.safe_types import UnsafeDeserializationGuard

QUIET = AirlockConfig(enable_audit_log=False)
CANARIES = {"*config_patch*", "*update_policy*", "*mutate_policy*"}


def _violation(result: Any) -> str | None:
    if isinstance(result, dict) and result.get("success") is False:
        return str(result.get("metadata", {}).get("violation_type") or result["block_reason"])
    return None


class TestTheBaseSurvives:
    def test_every_public_field_but_the_deny_list_is_the_bases(self) -> None:
        base = SecurityPolicy(
            allowed_tools=["read_*"],
            denied_tools=["rm_*"],
            default_deny=True,
            escalate_tools={"read_secret": "secrets"},
            escalation_channel="security",
            deserialization_guard=UnsafeDeserializationGuard(),
            reauth_on_untrusted_reinvocation=True,
            require_pq_key_exchange=True,
            stdio_mode="disabled",
        )
        merged = openclaw_cve_2026_41349_defaults(base_policy=base)
        dropped = [
            spec.name
            for spec in dataclasses.fields(SecurityPolicy)
            if not spec.name.startswith("_")
            and spec.name != "denied_tools"
            and getattr(base, spec.name) != getattr(merged, spec.name)
        ]
        assert dropped == []
        assert set(merged.denied_tools) == {"rm_*"} | CANARIES
        assert merged.is_frozen()

    def test_a_deny_by_default_base_still_denies_unlisted_tools(self) -> None:
        merged = openclaw_cve_2026_41349_defaults(base_policy=SecurityPolicy(default_deny=True))

        @Airlock(policy=merged, config=QUIET)
        def anything() -> str:
            return "ran"

        assert _violation(anything()) == "empty_allowlist"

    def test_the_post_quantum_requirement_is_kept(self) -> None:
        base = SecurityPolicy(allowed_tools=["*"], require_pq_key_exchange=True)
        merged = openclaw_cve_2026_41349_defaults(base_policy=base)

        @Airlock(policy=merged, config=QUIET)
        def send() -> str:
            return "sent"

        assert _violation(send()) == "pq_key_exchange_required"
        with AirlockContext(metadata={"transport": {"key_exchange": "X25519MLKEM768"}}):
            assert send() == "sent"

    def test_a_revoked_standing_grant_stays_revoked(self) -> None:
        grant = StandingGrant(tool="pay", arguments={"to": "alice"})
        base = SecurityPolicy(escalate_tools={"pay": "money"}, standing_grants=[grant])
        assert base.revoke_standing_grant(grant.grant_id)
        merged = openclaw_cve_2026_41349_defaults(base_policy=base)
        assert merged.standing_grant_for("pay", {"to": "alice"}) is None

    def test_no_base_is_the_canaries_alone(self) -> None:
        merged = openclaw_cve_2026_41349_defaults()
        assert set(merged.denied_tools) == CANARIES
        # 0.20.0: the template names every tool (["*"]) rather than leaning on an empty
        # allowlist, which now refuses every tool; the tools it admits are unchanged.
        assert merged.allowed_tools == ["*"] and merged.require_pq_key_exchange is False
