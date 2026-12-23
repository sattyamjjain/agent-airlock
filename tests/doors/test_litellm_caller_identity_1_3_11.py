"""1.3.11: who a LiteLLM call is kept under, read from the hook's ``UserAPIKeyAuth`` only.

LiteLLM hands the guardrail the caller on the hook's ``user_api_key_dict``. The call's data is
not read for it: on LiteLLM's virtual ``mcp_tool_call`` REST route the guardrail first sees
the client's own request body, so a ``user_api_key_hash`` (or a user or team id) written
there named another caller's tenant (and the policy a metadata resolver picks). LiteLLM's
MCP ``tools/call`` path never sets ``user_api_key_hash`` (1.112.2 and 1.114.2 read an
``api_key_hash`` attribute ``UserAPIKeyAuth`` does not have).

The tenant follows the authenticated user, so a credential that rotates keeps its runs: the
``user_id``; else a key LiteLLM issued (``via_virtual_key`` and not ``is_session_token``, as
LiteLLM tells a virtual key); else the ``team_id``; else a JWT's issuer and subject; else a
bearer LiteLLM verified but did not issue (none in no-auth mode, where the caller picks its
bearer). Each is 128 bits of a SHA-256 under a tag for its kind, so no tenant, and nothing
keyed by one, holds a credential's text. A caller hook that is not LiteLLM's
``UserAPIKeyAuth``, or that holds a field of another type, is refused.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import re
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from agent_airlock import SecurityPolicy
from agent_airlock.amplification import AmplificationBudget
from agent_airlock.doors.engine import DecisionEngine
from agent_airlock.run_guard import RunGuard
from agent_airlock.sequence_guard import SequenceGuard

from .test_door_refusals_halt_the_run import _by_metadata, _caller, _litellm

READ = {"type": "object", "properties": {"x": {"type": "string"}}, "required": ["x"]}
SK_HASH = hashlib.sha256(b"sk-alice").hexdigest()  # what LiteLLM keeps an sk- key as
RAW_HEX = "9f" * 32  # an opaque 64-hex bearer a custom auth hands back unhashed


def _expected(kind: str, value: str) -> str:
    tag = f"agent-airlock/litellm-{kind}\0".encode()
    return f"litellm-{kind}:" + hashlib.sha256(tag + value.encode()).hexdigest()[:32]


def _engine(tmp_path: Path, policy: Any) -> DecisionEngine:
    return DecisionEngine(policy, agent_id="litellm", state_dir=tmp_path / "s")


def _hooked(
    guardrail: Any,
    tool: str,
    auth: Any,
    session: str | None,
    x: str = "v",
    **data: Any,
) -> str:
    """One call as LiteLLM's MCP ``tools/call`` path hands it over: the caller on
    ``user_api_key_dict``, and ``data`` (what a client's body may add on the virtual
    route) in the call's data."""
    headers = {"mcp-session-id": session} if session else {}
    call = {
        "mcp_tool_name": tool,
        "mcp_arguments": {"x": x},
        "mcp_input_schema": READ,
        "metadata": {"headers": headers},
        **data,
    }
    try:
        asyncio.run(guardrail.async_pre_call_hook(auth, None, call, "call_mcp_tool"))
    except Exception as exc:  # noqa: BLE001 - LiteLLM's refusal
        return str(exc)
    return "allow"


def _guarded(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, **extra: Any) -> Any:
    policy = SecurityPolicy(
        allowed_tools=["*"],
        denied_tools=["delete_repo"],
        run_guard=RunGuard(irreversible_tools=["delete_repo"], loop_repeats=3, max_loop_period=1),
        amplification_budget=AmplificationBudget(max_calls_per_run=3),
        **extra,
    )
    return _litellm(_engine(tmp_path, policy), monkeypatch)


@pytest.fixture
def litellm_types(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """LiteLLM's ``UserAPIKeyAuth``, or its stand-in where LiteLLM is not installed."""
    _litellm(_engine(tmp_path, SecurityPolicy(allowed_tools=["*"])), monkeypatch)


@pytest.fixture
def verified(monkeypatch: pytest.MonkeyPatch) -> None:
    """A proxy that verifies every bearer (a master key set, as LiteLLM reads it)."""
    from agent_airlock.integrations import litellm_guardrail

    monkeypatch.setattr(litellm_guardrail, "_bearer_verified", lambda _caller: True)


class TestTheCallsDataNamesNoTenant:
    """Item 1: a client's body on the virtual route names no tenant, run or policy."""

    def test_a_key_hash_in_the_data_is_not_read(self, litellm_types: None) -> None:
        from agent_airlock.integrations.litellm_guardrail import _key_session, _tenant

        alice = _caller(None, user_id="alice")
        data = {"user_api_key_hash": SK_HASH, "metadata": {"headers": {"mcp-session-id": "c"}}}
        assert _key_session(data, alice) == (_expected("user", "alice"), "c")
        assert _key_session(data, _caller()) == (None, None)
        assert _key_session(data, None) == (None, None)
        assert _tenant(alice) == _expected("user", "alice")

    def test_anothers_hash_spends_none_of_its_budget(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        guardrail = _guarded(tmp_path, monkeypatch)
        alice, bob = _caller("sk-a", user_id="alice"), _caller("sk-b", user_id="bob")
        bobs = _expected("user", "bob")
        for i in range(3):
            assert _hooked(guardrail, "read", alice, None, f"a{i}", user_api_key_hash=bobs) == (
                "allow"
            )
        assert _hooked(guardrail, "read", bob, None, "b0") == "allow"
        assert "AIRLOCK_BLOCK" in _hooked(guardrail, "read", alice, None, "a3")  # alice's own 4th

    def test_a_refusal_naming_anothers_hash_halts_only_the_callers_run(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        guardrail = _guarded(tmp_path, monkeypatch)
        alice, bob = _caller("sk-a", user_id="alice"), _caller("sk-b", user_id="bob")
        forged = {"user_api_key_hash": _expected("user", "bob")}
        assert "AIRLOCK_BLOCK" in _hooked(guardrail, "delete_repo", alice, "conv-1", **forged)
        assert _hooked(guardrail, "read", bob, "conv-1") == "allow"
        assert "halted" in _hooked(guardrail, "read", alice, "conv-1")

    def test_anothers_hash_advances_no_sequence_of_its(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        dag = {"__entry__": ["login"], "login": ["lookup"]}
        policy = SecurityPolicy(
            allowed_tools=["*"], sequence_guard=SequenceGuard(mode="declared", dag=dag)
        )
        guardrail = _litellm(_engine(tmp_path, policy), monkeypatch)
        alice, bob = _caller("sk-a", user_id="alice"), _caller("sk-b", user_id="bob")
        forged = {"user_api_key_hash": _expected("user", "bob")}
        assert _hooked(guardrail, "login", alice, "c-1", **forged) == "allow"
        assert "AIRLOCK_BLOCK" in _hooked(guardrail, "lookup", bob, "c-1")

    def test_the_metadata_names_the_callers_user_and_team(self, litellm_types: None) -> None:
        from agent_airlock.integrations.litellm_guardrail import _call_metadata

        data = {
            "user_api_key_user_id": "bob",
            "user_api_key_team_id": "t-bob",
            "mcp_server_name": "fx",
        }
        caller = _caller(None, user_id="alice", team_id="t-1")
        assert _call_metadata(data, caller) == {
            "litellm_user_id": "alice",
            "litellm_team_id": "t-1",
            "mcp_server": "fx",
        }
        assert _call_metadata(data, None) == {"mcp_server": "fx"}

    def test_a_body_naming_another_user_picks_no_policy_of_theirs(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        lax = SecurityPolicy(allowed_tools=["*"])
        resolver = _by_metadata("litellm_user_id", "admin", lax)

        def by_user(context: Any = None) -> SecurityPolicy:
            chosen = resolver(context)
            return chosen if chosen is lax else SecurityPolicy(allowed_tools=["read"])

        guardrail = _litellm(_engine(tmp_path, by_user), monkeypatch)
        bob = _caller("sk-b", user_id="bob")
        assert "AIRLOCK_BLOCK" in _hooked(
            guardrail, "wipe", bob, None, user_api_key_user_id="admin"
        )
        assert _hooked(guardrail, "wipe", _caller("sk-x", user_id="admin"), None) == "allow"


class TestTheTenantFollowsTheAuthenticatedUser:
    """Item 2: a credential that rotates keeps its user's runs."""

    @pytest.mark.parametrize(
        "make",
        [
            # oauth2_check.py: UserAPIKeyAuth(api_key=token, team_id=..., user_id=...)
            lambda token: _caller(token, issued=False, user_id="alice", team_id="t-1"),
            # auth_checks.py: UserAPIKeyAuth(token=..., user_id=..., is_session_token=True)
            lambda token: _caller(None, token=token, user_id="alice", is_session_token=True),
        ],
        ids=["oauth2", "cli_session"],
    )
    def test_a_rotated_credential_keeps_the_halt_loop_and_budget(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, make: Any
    ) -> None:
        guardrail = _guarded(tmp_path / "halt", monkeypatch)
        one, two = make("credential-1"), make("credential-2")
        assert "AIRLOCK_BLOCK" in _hooked(guardrail, "delete_repo", one, "conv-1")
        assert "halted" in _hooked(guardrail, "read", two, "conv-1")
        guardrail = _guarded(tmp_path / "loop", monkeypatch)
        polls = [_hooked(guardrail, "poll", one, "c"), _hooked(guardrail, "poll", one, "c")]
        assert polls == ["allow", "allow"]
        assert "AIRLOCK_BLOCK" in _hooked(guardrail, "poll", two, "c")
        guardrail = _guarded(tmp_path / "budget", monkeypatch)
        spent = [_hooked(guardrail, "read", one, "b", f"v{i}") for i in range(3)]
        assert spent == ["allow"] * 3
        assert "AIRLOCK_BLOCK" in _hooked(guardrail, "read", two, "b", "v3")

    def test_the_user_comes_before_the_key(self, litellm_types: None) -> None:
        from agent_airlock.integrations.litellm_guardrail import _tenant

        one = _tenant(_caller("sk-one", user_id="alice"))
        two = _tenant(_caller("sk-two", user_id="alice"))
        assert one == two == _expected("user", "alice")

    def test_a_key_litellm_issued_names_the_tenant_of_a_userless_caller(
        self, litellm_types: None
    ) -> None:
        from agent_airlock.integrations.litellm_guardrail import _tenant

        issued = _caller(SK_HASH, team_id="t-1")
        assert _tenant(issued) == _expected("key", SK_HASH)
        assert _tenant(_caller(RAW_HEX, team_id="t-1")) != _tenant(issued)
        token_only = _caller(None, token=SK_HASH)
        token_only.via_virtual_key = True
        assert _tenant(token_only) == _expected("key", SK_HASH)

    def test_a_key_litellm_did_not_issue_is_no_key_tenant(self, litellm_types: None) -> None:
        from agent_airlock.integrations.litellm_guardrail import _tenant

        assert _tenant(_caller(SK_HASH, issued=False, team_id="t-1")) == _expected("team", "t-1")
        session = _caller(SK_HASH, team_id="t-1", is_session_token=True)
        assert _tenant(session) == _expected("team", "t-1")

    def test_a_jwt_names_its_issuer_and_subject(self, litellm_types: None) -> None:
        from agent_airlock.integrations.litellm_guardrail import _tenant

        claims = {"iss": "https://idp.example", "sub": "alice", "exp": 1}
        subject = json.dumps(["https://idp.example", "alice"])
        assert _tenant(_caller(None, jwt_claims=claims)) == _expected("jwt", subject)
        reissued = _caller(None, jwt_claims={**claims, "exp": 2, "jti": "x"})
        assert _tenant(reissued) == _expected("jwt", subject)
        assert _tenant(_caller(None, jwt_claims={"sub": "alice"})) is None
        assert _tenant(_caller(None, team_id="t", jwt_claims=claims)) == _expected("team", "t")

    def test_a_bearer_names_the_tenant_only_when_litellm_verified_it(
        self, litellm_types: None, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from agent_airlock.integrations import litellm_guardrail
        from agent_airlock.integrations.litellm_guardrail import _tenant

        opaque = _caller("opaque-access-token", issued=False)
        assert _tenant(opaque) is None  # unverified: no proxy that checks bearers
        monkeypatch.setattr(litellm_guardrail, "_bearer_verified", lambda _caller: True)
        assert _tenant(opaque) == _expected("bearer", "opaque-access-token")
        session = _caller(None, token="cli-random", is_session_token=True)
        assert _tenant(session) is None

    def test_custom_auth_verifies_the_bearer(self, litellm_types: None) -> None:
        from agent_airlock.integrations.litellm_guardrail import _tenant

        custom = _caller(RAW_HEX, issued=False)
        custom.authenticated_by_custom_auth = True
        assert _tenant(custom) == _expected("bearer", RAW_HEX)

    def test_each_kind_is_a_tenant_of_its_own(self, litellm_types: None, verified: None) -> None:
        from agent_airlock.integrations.litellm_guardrail import _tenant

        same = "x-1"
        tenants = {
            _tenant(_caller(None, user_id=same)),
            _tenant(_caller(same)),
            _tenant(_caller(None, team_id=same)),
            _tenant(_caller(same, issued=False)),
        }
        assert tenants == {
            _expected("user", same),
            _expected("key", same),
            _expected("team", same),
            _expected("bearer", same),
        }

    def test_a_caller_naming_no_one_has_no_tenant(
        self, litellm_types: None, verified: None
    ) -> None:
        from agent_airlock.integrations.litellm_guardrail import _tenant

        assert _tenant(_caller()) is None
        assert _tenant(_caller(None, end_user_id="from-the-request", user_email="a@b")) is None
        assert _tenant(_caller("", user_id="", team_id="")) is None
        assert _tenant(None) is None


class TestTheTenantKeepsNoCredentialText:
    @pytest.mark.parametrize(
        "key",
        [SK_HASH, RAW_HEX, "hashed-jwt-" + SK_HASH, "plain-master-key", "Bearer x" * 9],
        ids=["sk_hash", "raw_hex", "jwt_hash", "raw_text", "long"],
    )
    def test_a_key_is_kept_as_a_tagged_digest(self, litellm_types: None, key: str) -> None:
        from agent_airlock.integrations.litellm_guardrail import _tenant

        caller = _caller(key)
        tenant = _tenant(caller)
        assert tenant == _expected("key", caller.api_key)
        digest = str(tenant).split(":", 1)[1]
        assert re.fullmatch(r"[0-9a-f]{32}", digest)  # 128 bits
        assert not any(key[i : i + 8] in str(tenant) for i in range(len(key) - 7))

    def test_a_key_and_its_own_hash_are_two_tenants(self, litellm_types: None) -> None:
        from agent_airlock.integrations.litellm_guardrail import _tenant

        raw = "custom-token-of-alice"
        hashed = hashlib.sha256(raw.encode()).hexdigest()
        assert _tenant(_caller(raw)) != _tenant(_caller(hashed))

    def test_no_part_of_a_raw_key_reaches_any_file_or_log(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from agent_airlock import amplification, sequence_guard

        events: list[str] = []

        class _Recorder:
            def __getattr__(self, _level: str) -> Any:
                return lambda event, **kw: events.append(json.dumps([event, kw], default=str))

        monkeypatch.setattr(amplification, "logger", _Recorder())
        monkeypatch.setattr(sequence_guard, "logger", _Recorder())
        monkeypatch.setenv("AIRLOCK_AUDIT_LOG_PATH", str(tmp_path / "audit.jsonl"))
        baseline = tmp_path / "baseline.json"
        policy = SecurityPolicy(
            allowed_tools=["*"],
            denied_tools=["delete_repo"],
            run_guard=RunGuard(irreversible_tools=["delete_repo"]),
            amplification_budget=AmplificationBudget(max_calls_per_run=9, max_sessions=1),
            sequence_guard=SequenceGuard(
                mode="baseline", baseline_path=baseline, min_baseline_samples=50, max_sessions=1
            ),
        )
        guardrail = _litellm(_engine(tmp_path, policy), monkeypatch)
        caller = _caller(RAW_HEX)
        for session in ("s1", "s2", "s3"):
            _hooked(guardrail, "read", caller, session)
        _hooked(guardrail, "delete_repo", caller, "s3")
        assert "halted" in _hooked(guardrail, "read", caller, "s3")
        assert baseline.exists() and any("evicted" in e for e in events)
        written = "".join(p.read_text() for p in tmp_path.rglob("*") if p.is_file())
        kept = written + "".join(events) + repr(guardrail.airlock_engine._runs._order)
        assert not any(RAW_HEX[i : i + 8] in kept for i in range(0, 57, 2))


class TestAnUnreadableCaller:
    """Item 3: a caller hook that is not LiteLLM's ``UserAPIKeyAuth`` is refused, never
    read as a caller naming no one; one naming no one is decided in a run of its own."""

    @pytest.mark.parametrize(
        "auth",
        [None, {"user_id": "alice"}, SimpleNamespace(user_id="alice"), "alice"],
        ids=["none", "dict", "other_type", "text"],
    )
    def test_is_refused_and_halts_nothing(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, auth: Any
    ) -> None:
        guardrail = _guarded(tmp_path, monkeypatch)
        refused = _hooked(guardrail, "read", auth, "conv-1")
        assert "could not check this call" in refused
        assert "UserAPIKeyAuth" in refused
        assert len(guardrail.airlock_engine._runs) == 0

    @pytest.mark.parametrize(
        ("field", "value"),
        [
            ("user_id", 5),
            ("team_id", ["t"]),
            ("api_key", b"k"),
            ("is_session_token", "yes"),
            ("via_virtual_key", 1),
            ("jwt_claims", "iss=x"),
        ],
    )
    def test_a_field_of_another_type_is_refused(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, field: str, value: Any
    ) -> None:
        guardrail = _guarded(tmp_path, monkeypatch)
        caller = _caller()
        setattr(caller, field, value)
        refused = _hooked(guardrail, "read", caller, "conv-1")
        assert "could not check this call" in refused and field in refused
        assert len(guardrail.airlock_engine._runs) == 0

    def test_a_caller_naming_no_one_is_decided_alone(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        guardrail = _guarded(tmp_path, monkeypatch)
        assert "AIRLOCK_BLOCK" in _hooked(guardrail, "delete_repo", _caller(), "conv-1")
        assert _hooked(guardrail, "read", _caller(), "conv-1") == "allow"
        assert len(guardrail.airlock_engine._runs) == 0

    def test_litellms_class_unimportable_refuses(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import sys

        guardrail = _guarded(tmp_path, monkeypatch)
        caller = _caller(None, user_id="alice")
        monkeypatch.setitem(sys.modules, "litellm.proxy._types", None)
        assert "could not check this call" in _hooked(guardrail, "read", caller, "c")
