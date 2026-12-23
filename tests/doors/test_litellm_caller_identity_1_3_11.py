"""1.3.11: who a LiteLLM call is kept under, read from the hook's ``UserAPIKeyAuth`` only.

LiteLLM's MCP ``tools/call`` path hands the guardrail no ``user_api_key_hash`` (1.112.2 and
1.114.2 read an ``api_key_hash`` attribute ``UserAPIKeyAuth`` does not have) and passes the
caller on the hook's ``user_api_key_dict``. A JWT caller and a user the MCP gateway admits
carry a ``user_id`` (and maybe a ``team_id``) and no key. The call is kept under the first of
the key (``api_key``, else ``token``), the user and the team, each a tenant of its own kind;
only a call naming none of them is decided alone.

Each tenant is 128 bits of a SHA-256 of the value under a tag for its kind, so no tenant, and
nothing keyed by one (run store, guard keys, logs, the sequence baseline file), holds a
key's text or any part of it, and a key and its own hash are two tenants. A
``user_api_key_hash`` in the call's data is read as in 1.3.10 (``litellm-key:<32>``), so
state stored under it keeps matching.
"""

from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path
from typing import Any

import pytest

from agent_airlock import SecurityPolicy
from agent_airlock.amplification import AmplificationBudget
from agent_airlock.doors.engine import DecisionEngine
from agent_airlock.run_guard import RunGuard
from agent_airlock.sequence_guard import SequenceGuard

from .test_door_refusals_halt_the_run import _litellm

READ = {"type": "object", "properties": {"x": {"type": "string"}}, "required": ["x"]}
SK_HASH = hashlib.sha256(b"sk-alice").hexdigest()  # what LiteLLM keeps an sk- key as
RAW_HEX = "9f" * 32  # an opaque 64-hex bearer a custom auth hands back unhashed


class _Auth:
    """What LiteLLM hands the hook as ``user_api_key_dict``."""

    def __init__(self, api_key: str | None = None, **fields: Any) -> None:
        self.api_key = api_key
        for name, value in fields.items():
            setattr(self, name, value)


def _expected(kind: str, value: str) -> str:
    tag = f"agent-airlock/litellm-{kind}\0".encode()
    return f"litellm-{kind}:" + hashlib.sha256(tag + value.encode()).hexdigest()[:32]


def _engine(tmp_path: Path, policy: SecurityPolicy) -> DecisionEngine:
    return DecisionEngine(policy, agent_id="litellm", state_dir=tmp_path / "s")


def _hooked(guardrail: Any, tool: str, auth: Any, session: str | None, x: str = "v") -> str:
    """One call as LiteLLM's MCP ``tools/call`` path hands it over: the caller on
    ``user_api_key_dict``, no ``user_api_key_hash`` in the data."""
    import asyncio

    headers = {"mcp-session-id": session} if session else {}
    data = {
        "mcp_tool_name": tool,
        "mcp_arguments": {"x": x},
        "mcp_input_schema": READ,
        "user_api_key_hash": None,
        "metadata": {"headers": headers},
    }
    try:
        asyncio.run(guardrail.async_pre_call_hook(auth, None, data, "call_mcp_tool"))
    except Exception as exc:  # noqa: BLE001 - LiteLLM's refusal
        return str(exc)
    return "allow"


def _guarded(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Any:
    policy = SecurityPolicy(
        allowed_tools=["*"],
        denied_tools=["delete_repo"],
        run_guard=RunGuard(irreversible_tools=["delete_repo"], loop_repeats=3, max_loop_period=1),
        amplification_budget=AmplificationBudget(max_calls_per_run=3),
    )
    return _litellm(_engine(tmp_path, policy), monkeypatch)


class TestTheTenantKeepsNoCredentialText:
    @pytest.mark.parametrize(
        "key",
        [SK_HASH, RAW_HEX, "hashed-jwt-" + SK_HASH, "plain-master-key", "Bearer x" * 9],
        ids=["sk_hash", "raw_hex", "jwt_hash", "raw_text", "long"],
    )
    def test_a_key_is_kept_as_a_tagged_digest(self, key: str) -> None:
        from agent_airlock.integrations.litellm_guardrail import _tenant

        tenant = _tenant({}, _Auth(key))
        assert tenant == _expected("key", key)
        digest = str(tenant).split(":", 1)[1]
        assert re.fullmatch(r"[0-9a-f]{32}", digest)  # 128 bits
        assert not any(key[i : i + 8] in str(tenant) for i in range(len(key) - 7))

    def test_a_key_and_its_own_hash_are_two_tenants(self) -> None:
        from agent_airlock.integrations.litellm_guardrail import _tenant

        raw = "custom-token-of-alice"
        hashed = hashlib.sha256(raw.encode()).hexdigest()
        assert _tenant({}, _Auth(raw)) != _tenant({}, _Auth(hashed))

    def test_the_token_names_the_key_when_api_key_is_empty(self) -> None:
        from agent_airlock.integrations.litellm_guardrail import _tenant

        assert _tenant({}, _Auth(None, token=SK_HASH)) == _expected("key", SK_HASH)

    def test_the_datas_hash_is_read_as_in_1_3_10(self) -> None:
        from agent_airlock.integrations.litellm_guardrail import _tenant

        assert _tenant({"user_api_key_hash": SK_HASH}, _Auth(RAW_HEX)) == (
            f"litellm-key:{SK_HASH[:32]}"
        )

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
        for session in ("s1", "s2", "s3"):
            _hooked(guardrail, "read", _Auth(RAW_HEX), session)
        _hooked(guardrail, "delete_repo", _Auth(RAW_HEX), "s3")
        assert "halted" in _hooked(guardrail, "read", _Auth(RAW_HEX), "s3")
        assert baseline.exists() and any("evicted" in e for e in events)
        written = "".join(p.read_text() for p in tmp_path.rglob("*") if p.is_file())
        kept = written + "".join(events) + repr(guardrail.airlock_engine._runs._order)
        assert not any(RAW_HEX[i : i + 8] in kept for i in range(0, 57, 2))


class TestACallerWithNoKey:
    """A JWT caller (``auth_from_result``: ``api_key=None``, ``user_id``, ``team_id``) and a
    user the MCP gateway admits (``UserAPIKeyAuth(user_id=...)``) keep their runs."""

    @pytest.mark.parametrize(
        "auth",
        [_Auth(None, user_id="alice@example.com", team_id="t-1"), _Auth(None, user_id="alice")],
        ids=["jwt", "admitted"],
    )
    def test_a_refusal_halts_its_session(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, auth: _Auth
    ) -> None:
        guardrail = _guarded(tmp_path, monkeypatch)
        assert "AIRLOCK_BLOCK" in _hooked(guardrail, "delete_repo", auth, "conv-1")
        assert "halted" in _hooked(guardrail, "read", auth, "conv-1")
        assert _hooked(guardrail, "read", auth, "conv-2") == "allow"

    def test_its_calls_count_toward_its_sessions_loop(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        guardrail = _guarded(tmp_path, monkeypatch)
        alice = _Auth(None, user_id="alice", team_id="t-1")
        polls = [_hooked(guardrail, "poll", alice, "conv-2") for _ in range(3)]
        assert polls[:2] == ["allow", "allow"] and "AIRLOCK_BLOCK" in polls[2]

    def test_its_calls_count_toward_its_sessions_budget(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        guardrail = _guarded(tmp_path, monkeypatch)
        alice = _Auth(None, user_id="alice", team_id="t-1")
        calls = [_hooked(guardrail, "read", alice, "conv-3", x=f"v{i}") for i in range(4)]
        assert calls[:3] == ["allow"] * 3 and "AIRLOCK_BLOCK" in calls[3]

    def test_another_users_session_is_its_own(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        guardrail = _guarded(tmp_path, monkeypatch)
        alice, bob = _Auth(None, user_id="alice", team_id="t-1"), _Auth(None, user_id="bob")
        assert "AIRLOCK_BLOCK" in _hooked(guardrail, "delete_repo", alice, "conv-1")
        assert _hooked(guardrail, "read", bob, "conv-1") == "allow"

    def test_a_team_with_no_user_shares_its_sessions(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        guardrail = _guarded(tmp_path, monkeypatch)
        first, second = _Auth(None, team_id="t-1"), _Auth(None, team_id="t-1")
        assert "AIRLOCK_BLOCK" in _hooked(guardrail, "delete_repo", first, "conv-1")
        assert "halted" in _hooked(guardrail, "read", second, "conv-1")
        assert _hooked(guardrail, "read", _Auth(None, team_id="t-2"), "conv-1") == "allow"

    def test_each_name_is_a_tenant_of_its_own_kind(self) -> None:
        from agent_airlock.integrations.litellm_guardrail import _tenant

        same = "x-1"
        tenants = {
            _tenant({}, _Auth(same, user_id="u", team_id="t")),
            _tenant({}, _Auth(None, user_id=same, team_id="t")),
            _tenant({}, _Auth(None, team_id=same)),
        }
        assert tenants == {_expected("key", same), _expected("user", same), _expected("team", same)}

    def test_the_key_comes_before_the_user(self) -> None:
        from agent_airlock.integrations.litellm_guardrail import _tenant

        one = _tenant({}, _Auth("sk-one-hash", user_id="alice"))
        two = _tenant({}, _Auth("sk-two-hash", user_id="alice"))
        assert one == _expected("key", "sk-one-hash") and one != two

    def test_nothing_in_the_calls_data_names_a_tenant(self) -> None:
        from agent_airlock.integrations.litellm_guardrail import _tenant

        data = {"user_api_key_user_id": "alice", "user_api_key_team_id": "t-1"}
        assert _tenant(data, _Auth(None, end_user_id="from-the-request")) is None
        assert _tenant(data, None) is None
        assert _tenant({}, _Auth("", user_id="", team_id="")) is None
