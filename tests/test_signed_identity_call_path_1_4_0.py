"""OWASP ASI03 (Identity and Privilege Abuse): identity and token time on the call path.

Until 1.4.0 ``identity.py`` could sign and verify an ``AgentIdentity``, but nothing on the
``@Airlock`` call path verified one: a policy that required an agent identity accepted any
``agent_id`` a caller set on ``AirlockContext`` (OWASP's "synthetic identity injection" and
"forged agent persona"). And step 0.6 read only a token's ``aud``, so an expired token's
claims still passed (OWASP's "workflow authorization drift").

``SecurityPolicy(identity_keys=...)`` now requires the host to put a signed identity on the
call's context metadata (``signed_identity``), signed by one of those keys, unexpired, and
naming the agent, session and roles the call runs as. The token-time half of this change
is in ``tests/test_token_time_1_4_0.py``, which needs no ``cryptography``.
"""

from __future__ import annotations

import json
import time
from collections.abc import Callable
from typing import Any

import pytest

pytest.importorskip("cryptography")

from cryptography.hazmat.primitives import serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey  # noqa: E402

from agent_airlock import Airlock, AirlockContext, SecurityPolicy  # noqa: E402
from agent_airlock.identity import (  # noqa: E402
    SIGNED_IDENTITY_KEY,
    SignedAgentIdentity,
    sign_identity,
)
from agent_airlock.policy import AgentIdentity  # noqa: E402

KEY = Ed25519PrivateKey.generate()
OTHER_KEY = Ed25519PrivateKey.generate()


def _hex(key: Ed25519PrivateKey) -> str:
    raw = key.public_key().public_bytes(
        encoding=serialization.Encoding.Raw, format=serialization.PublicFormat.Raw
    )
    return raw.hex()


def _signed(
    agent_id: str = "billing-agent",
    *,
    key: Ed25519PrivateKey = KEY,
    session_id: str | None = "s-1",
    roles: tuple[str, ...] = ("reader",),
    expires_in: float | None = 300,
    metadata: dict[str, Any] | None = None,
) -> SignedAgentIdentity:
    identity = AgentIdentity(
        agent_id=agent_id, session_id=session_id, roles=list(roles), metadata=metadata or {}
    )
    return sign_identity(identity, key, expires_in=expires_in)


def _tool(policy: SecurityPolicy, ran: list[str] | None = None) -> Any:
    @Airlock(policy=policy)
    def pay(amount: int) -> str:
        if ran is not None:
            ran.append("ran")
        return f"paid {amount}"

    return pay


def _policy(**kwargs: Any) -> SecurityPolicy:
    return SecurityPolicy(allowed_tools=["*"], identity_keys=(_hex(KEY),), **kwargs)


def _call(
    tool: Any,
    signed: Any,
    *,
    agent_id: str = "billing-agent",
    session_id: str | None = "s-1",
    roles: tuple[str, ...] = ("reader",),
) -> Any:
    metadata = {} if signed is None else {SIGNED_IDENTITY_KEY: signed}
    with AirlockContext(
        agent_id=agent_id, session_id=session_id, roles=list(roles), metadata=metadata
    ):
        return tool(amount=5)


def _refused(result: Any) -> bool:
    return isinstance(result, dict) and result.get("success") is False


class TestAVerifiedIdentityRuns:
    def test_the_signed_identity_of_the_caller_is_admitted(self) -> None:
        ran: list[str] = []
        assert _call(_tool(_policy(), ran), _signed()) == "paid 5"
        assert ran == ["ran"]

    def test_the_wire_form_is_admitted(self) -> None:
        assert _call(_tool(_policy()), _signed().to_dict()) == "paid 5"

    def test_fewer_roles_than_signed_are_admitted(self) -> None:
        signed = _signed(roles=("reader", "payer"))
        assert _call(_tool(_policy()), signed, roles=("reader",)) == "paid 5"

    def test_an_unsigned_session_matches_any_session(self) -> None:
        assert _call(_tool(_policy()), _signed(session_id=None), session_id="s-9") == "paid 5"

    def test_a_policy_without_keys_is_unchanged(self) -> None:
        tool = _tool(SecurityPolicy(allowed_tools=["*"], require_agent_id=True))
        assert _call(tool, None) == "paid 5"


class TestAForgedIdentityIsRefused:
    # Each case builds its envelope when it runs: one signed at collection expired before a
    # slow CI run reached it (300 s), and the expiry check then answered first.
    @pytest.mark.parametrize(
        ("make", "call", "code"),
        [
            (lambda: None, {}, "identity_missing"),
            (lambda: "not an envelope", {}, "identity_malformed"),
            (lambda: {"agent_id": "billing-agent"}, {}, "identity_malformed"),
            (lambda: _signed(key=OTHER_KEY), {}, "identity_unknown_signer"),
            (_signed, {"agent_id": "admin-helper"}, "identity_mismatch"),
            (_signed, {"session_id": "s-2"}, "identity_mismatch"),
            (_signed, {"roles": ("reader", "admin")}, "identity_mismatch"),
            (lambda: _signed(expires_in=None), {}, "identity_no_expiry"),
            (lambda: _signed(expires_in=-120), {}, "identity_expired"),
        ],
    )
    def test_it_is_refused_before_the_tool_runs(
        self, make: Callable[[], Any], call: dict[str, Any], code: str
    ) -> None:
        ran: list[str] = []
        result = _call(_tool(_policy(), ran), make(), **call)
        assert _refused(result), result
        assert ran == []
        assert code in result["error"]
        assert result["retryable"] is False

    def test_a_tampered_envelope_is_refused(self) -> None:
        signed = _signed()
        forged = SignedAgentIdentity(
            agent_id=signed.agent_id,
            canonical_bytes=signed.canonical_bytes.replace(b"reader", b"admin!"),
            signature_hex=signed.signature_hex,
            signer_fingerprint=signed.signer_fingerprint,
        )
        result = _call(_tool(_policy()), forged, roles=("admin!",))
        assert _refused(result) and "identity_bad_signature" in result["error"]

    def test_the_envelope_copy_of_the_agent_id_must_agree(self) -> None:
        signed = _signed()
        relabelled = SignedAgentIdentity(
            agent_id="admin-helper",
            canonical_bytes=signed.canonical_bytes,
            signature_hex=signed.signature_hex,
            signer_fingerprint=signed.signer_fingerprint,
        )
        result = _call(_tool(_policy()), relabelled)
        assert _refused(result) and "identity_mismatch" in result["error"]

    def test_a_not_before_in_the_future_is_refused(self) -> None:
        signed = _signed(metadata={"not_before": time.time() + 3600})
        result = _call(_tool(_policy()), signed)
        assert _refused(result) and "identity_not_yet_valid" in result["error"]

    @pytest.mark.parametrize("value", ["soon", True, float("nan"), None])
    def test_an_unreadable_expiry_is_refused(self, value: Any) -> None:
        signed = _signed(expires_in=None, metadata={"expires_at": value})
        result = _call(_tool(_policy()), signed)
        assert _refused(result)
        assert "identity_no_expiry" in result["error"] or "identity_malformed" in result["error"]

    def test_unreadable_caller_roles_are_refused_not_raised(self) -> None:
        from agent_airlock.identity import call_identity_problem

        caller = AgentIdentity(agent_id="billing-agent", session_id="s-1", roles=[["reader"]])
        assert call_identity_problem(_signed(), (_hex(KEY),), caller) == "identity_mismatch"

    def test_the_refusal_quotes_no_identity_value(self) -> None:
        result = _call(_tool(_policy()), _signed(), agent_id="admin-helper")
        assert "admin-helper" not in result["error"]
        assert "billing-agent" not in result["error"]

    def test_a_second_key_is_trusted(self) -> None:
        policy = SecurityPolicy(allowed_tools=["*"], identity_keys=(_hex(OTHER_KEY), _hex(KEY)))
        assert _call(_tool(policy), _signed()) == "paid 5"

    def test_no_identity_at_all_is_refused(self) -> None:
        tool = _tool(_policy())
        assert _refused(tool(amount=5))

    def test_the_rate_limit_is_not_charged_for_a_forged_call(self) -> None:
        policy = _policy(rate_limits={"*": "1/hour"})
        tool = _tool(policy)
        assert _refused(_call(tool, _signed(), agent_id="admin-helper"))
        assert _call(tool, _signed()) == "paid 5"

    def test_an_async_tool_is_checked(self) -> None:
        import asyncio

        @Airlock(policy=_policy())
        async def pay(amount: int) -> str:
            return "paid"

        async def run(signed: Any, agent_id: str) -> Any:
            with AirlockContext(
                agent_id=agent_id,
                session_id="s-1",
                roles=["reader"],
                metadata={SIGNED_IDENTITY_KEY: signed},
            ):
                return await pay(amount=1)

        assert asyncio.run(run(_signed(), "billing-agent")) == "paid"
        assert _refused(asyncio.run(run(_signed(), "admin-helper")))


class TestThePolicyField:
    @pytest.mark.parametrize(
        "keys",
        [("zz" * 32,), ("ab" * 31,), ("",), (7,), "ab" * 32],
    )
    def test_a_bad_key_is_refused_when_the_policy_is_built(self, keys: Any) -> None:
        with pytest.raises((ValueError, TypeError)):
            SecurityPolicy(allowed_tools=["*"], identity_keys=keys)

    def test_keys_are_kept_lower_case(self) -> None:
        policy = SecurityPolicy(allowed_tools=["*"], identity_keys=(_hex(KEY).upper(),))
        assert policy.identity_keys == (_hex(KEY),)

    def test_the_digest_moves_only_when_set(self) -> None:
        plain = SecurityPolicy(allowed_tools=["*"])
        unset = SecurityPolicy(allowed_tools=["*"], identity_keys=())
        assert plain._compute_policy_digest() == unset._compute_policy_digest()
        assert plain._compute_policy_digest() != _policy()._compute_policy_digest()

    def test_a_shadow_policy_records_and_runs(self) -> None:
        ran: list[str] = []
        policy = _policy(enforcement="shadow")
        assert _call(_tool(policy, ran), _signed(), agent_id="admin-helper") == "paid 5"
        assert ran == ["ran"]

    def test_a_policy_file_sets_the_keys(self, tmp_path: Any) -> None:
        from agent_airlock.policy_file import load_policy_file

        path = tmp_path / "policy.toml"
        path.write_text(
            f'schema_version = 1\nallowed_tools = ["*"]\nidentity_keys = ["{_hex(KEY)}"]\n'
        )
        loaded = load_policy_file(path)
        assert loaded.policy.identity_keys == (_hex(KEY),)


class TestADelegatedRun:
    def test_a_child_cannot_drop_or_widen_the_parents_keys(self) -> None:
        from agent_airlock.delegation import subset_problems

        parent = _policy()
        assert subset_problems(SecurityPolicy(allowed_tools=["*"]), parent)
        wider = SecurityPolicy(allowed_tools=["*"], identity_keys=(_hex(KEY), _hex(OTHER_KEY)))
        assert subset_problems(wider, parent)
        assert not subset_problems(_policy(), parent)


class _Clock:
    """``time`` with a shift a test moves, set on one module at a time."""

    def __init__(self) -> None:
        self.shift = 0.0

    def time(self) -> float:
        return time.time() + self.shift

    def __getattr__(self, name: str) -> Any:
        return getattr(time, name)


class TestTheFirstReviews:
    """Regression tests for the two independent reviews of this change (round 1)."""

    def test_a_lone_surrogate_in_the_wire_form_is_refused_not_raised(self) -> None:
        wire = {**_signed().to_dict(), "canonical_json": '{"agent_id":"\ud800"}'}
        result = _call(_tool(_policy()), wire)
        assert _refused(result) and "identity_malformed" in result["error"]

    def test_an_expiry_past_float_range_is_refused_not_raised(self) -> None:
        signed = _signed(expires_in=None, metadata={"expires_at": 10**400})
        assert _refused(_call(_tool(_policy()), signed))

    def test_the_check_itself_never_raises(self) -> None:
        from agent_airlock.identity import call_identity_problem

        caller = AgentIdentity(agent_id="billing-agent", session_id="s-1", roles=["reader"])
        huge = _signed(expires_in=None, metadata={"expires_at": 10**400})
        assert call_identity_problem(huge, (_hex(KEY),), caller) == "identity_no_expiry"
        wire = {**_signed().to_dict(), "canonical_json": '{"agent_id":"\ud800"}'}
        assert call_identity_problem(wire, (_hex(KEY),), caller) == "identity_malformed"

    def test_roles_signed_as_one_string_are_refused(self) -> None:
        with pytest.raises(TypeError):
            sign_identity(AgentIdentity(agent_id="a", roles="admin"), KEY)  # type: ignore[arg-type]
        payload = {
            "agent_id": "billing-agent",
            "metadata": {"expires_at": time.time() + 300},
            "roles": "admin",
            "session_id": "s-1",
        }
        canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()
        honest = _signed()
        forged = SignedAgentIdentity(
            agent_id="billing-agent",
            canonical_bytes=canonical,
            signature_hex=KEY.sign(canonical).hex(),
            signer_fingerprint=honest.signer_fingerprint,
        )
        result = _call(_tool(_policy()), forged, roles=("m",))
        assert _refused(result) and "identity_malformed" in result["error"]

    def test_an_identity_that_expires_while_the_approver_decides_is_refused(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import agent_airlock.identity as identity_module
        from agent_airlock.oversight import OversightResponse, OversightVerdict

        clock = _Clock()
        monkeypatch.setattr(identity_module, "time", clock)

        def slow_person(request: Any) -> OversightResponse:
            clock.shift += 3600  # an hour passes while the person decides
            return OversightResponse(request.request_id, OversightVerdict.GRANT)

        ran: list[str] = []
        policy = _policy(escalate_tools={"pay": "a person decides"}, approver=slow_person)
        result = _call(_tool(policy, ran), _signed(expires_in=300))
        assert _refused(result) and "identity_expired" in result["error"]
        assert ran == []

    def test_a_call_with_no_approval_is_checked_once(self) -> None:
        assert _call(_tool(_policy()), _signed()) == "paid 5"


class TestWhereOnlyCheckRuns:
    """A caller that runs only ``policy.check()`` has no host metadata to read."""

    @pytest.mark.parametrize(
        "policy",
        [
            pytest.param(_policy(), id="identity_keys"),
            pytest.param(
                SecurityPolicy(allowed_tools=["*"], require_pq_key_exchange=True), id="pq"
            ),
        ],
    )
    def test_the_permission_prompt_refuses(self, policy: SecurityPolicy) -> None:
        import asyncio

        from agent_airlock.mcp.permission_prompt import decide

        answer = asyncio.run(decide(policy, "Bash", {"command": "ls"}, "toolu_1"))
        assert answer["behavior"] == "deny"

    def test_the_managed_agents_gate_refuses(self) -> None:
        from agent_airlock.integrations.claude_managed_agents import (
            ManagedAgentToolGate,
            RemotePathPolicy,
        )

        gate = ManagedAgentToolGate(
            {"read"},
            path_policy=RemotePathPolicy(allowed_roots=("/workspace",)),
            policy=_policy(),
            agent=AgentIdentity(agent_id="billing-agent"),
        )
        event = {
            "type": "agent.tool_use",
            "id": "sevt_01",
            "name": "read",
            "input": {"file_path": "/workspace/notes.txt"},
            "processed_at": "2026-12-20T00:00:00Z",
            "evaluated_permission": "ask",
            "evaluation": {"type": "always_ask"},
        }
        assert not gate.review(event).allowed

    def test_a_policy_without_them_is_unchanged(self) -> None:
        import asyncio

        from agent_airlock.mcp.permission_prompt import decide

        policy = SecurityPolicy(allowed_tools=["*"])
        answer = asyncio.run(decide(policy, "Bash", {"command": "ls"}, "toolu_1"))
        assert answer["behavior"] == "allow"
