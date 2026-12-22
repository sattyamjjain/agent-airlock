"""1.3.11: a LiteLLM call made with no virtual key is decided in a run of its own.

The guardrail keeps each virtual key's runs apart (``litellm-key:<hash>``), and a keyed
request that names a session (``x-litellm-session-id``, else ``mcp-session-id``) belongs to
that session's run under its key. A request with no key has no tenant, so its session header
named a run that every keyless caller naming the same session shared: one caller's refusal
halted another's calls, and their calls counted toward one loop. A keyless call now ignores
its session header, as the 1.3.10 notes say: it is decided in a run of its own, its
refusals are recorded and halt nothing, whatever session it names.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from agent_airlock import SecurityPolicy
from agent_airlock.doors.engine import DecisionEngine
from agent_airlock.run_guard import RunGuard

from .test_door_refusals_halt_the_run import _litellm, _through_litellm

READ = {"type": "object", "properties": {"x": {"type": "string"}}, "required": ["x"]}
KEY = "9f2c" + "0" * 36
NO_KEY = ""


def _engine(tmp_path: Path, policy: SecurityPolicy) -> DecisionEngine:
    return DecisionEngine(policy, agent_id="litellm", state_dir=tmp_path / "s")


class TestAKeylessCall:
    @pytest.mark.parametrize("header", ["x-litellm-session-id", "mcp-session-id"])
    def test_halts_no_other_keyless_call_naming_its_session(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, header: str
    ) -> None:
        policy = SecurityPolicy(
            allowed_tools=["*"],
            denied_tools=["delete_repo"],
            run_guard=RunGuard(irreversible_tools=["delete_repo"]),
        )
        engine = _engine(tmp_path, policy)
        guardrail = _litellm(engine, monkeypatch)
        one = {header: "conv-1"}
        refused = _through_litellm(guardrail, "delete_repo", READ, {"x": "v"}, NO_KEY, one)
        assert "AIRLOCK_BLOCK" in refused
        assert _through_litellm(guardrail, "read", READ, {"x": "v"}, NO_KEY, one) == "allow"
        assert len(engine._runs) == 0

    def test_its_calls_count_toward_no_shared_loop(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        policy = SecurityPolicy(
            allowed_tools=["*"], run_guard=RunGuard(loop_repeats=3, max_loop_period=1)
        )
        engine = _engine(tmp_path, policy)
        guardrail = _litellm(engine, monkeypatch)
        same = {"mcp-session-id": "s"}
        polls = [
            _through_litellm(guardrail, "read", READ, {"x": "v"}, NO_KEY, same) for _ in range(4)
        ]
        assert polls == ["allow"] * 4
        assert len(engine._runs) == 0

    @pytest.mark.parametrize(
        ("schema", "arguments"),
        [(READ, ["x"]), ({"type": "object", "properties": {}}, {"x": "v"})],
        ids=["litellm_check_failed", "litellm_all_arguments_stripped"],
    )
    def test_the_guardrails_own_refusal_halts_nothing(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, schema: object, arguments: object
    ) -> None:
        policy = SecurityPolicy(
            allowed_tools=["transfer", "read"], run_guard=RunGuard(irreversible_tools=["transfer"])
        )
        engine = _engine(tmp_path, policy)
        guardrail = _litellm(engine, monkeypatch)
        one = {"mcp-session-id": "S1"}
        assert "AIRLOCK_BLOCK" in _through_litellm(
            guardrail, "transfer", schema, arguments, NO_KEY, one
        )
        assert _through_litellm(guardrail, "read", READ, {"x": "v"}, NO_KEY, one) == "allow"
        assert len(engine._runs) == 0

    def test_names_no_session(self) -> None:
        from agent_airlock.integrations.litellm_guardrail import _key_session

        headers = {"mcp-session-id": "mcp", "x-litellm-session-id": "own"}
        assert _key_session({"metadata": {"headers": headers}}) == (None, None)
        keyless = {"user_api_key_hash": "", "metadata": {"headers": headers}}
        assert _key_session(keyless) == (None, None)


class TestAKeyedCallIsUnchanged:
    def test_a_session_it_names_is_halted_under_its_key(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        policy = SecurityPolicy(
            allowed_tools=["*"],
            denied_tools=["delete_repo"],
            run_guard=RunGuard(irreversible_tools=["delete_repo"]),
        )
        engine = _engine(tmp_path, policy)
        guardrail = _litellm(engine, monkeypatch)
        one = {"mcp-session-id": "conv-1"}
        assert "AIRLOCK_BLOCK" in _through_litellm(
            guardrail, "delete_repo", READ, {"x": "v"}, KEY, one
        )
        assert "halted" in _through_litellm(guardrail, "read", READ, {"x": "v"}, KEY, one)
        # a keyless call naming the same session is not in that key's run
        assert _through_litellm(guardrail, "read", READ, {"x": "v"}, NO_KEY, one) == "allow"
        assert engine._runs.run(f"litellm-key:{KEY[:32]}", "conv-1").halted

    def test_its_calls_count_toward_its_sessions_loop(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        policy = SecurityPolicy(
            allowed_tools=["*"], run_guard=RunGuard(loop_repeats=3, max_loop_period=1)
        )
        engine = _engine(tmp_path, policy)
        guardrail = _litellm(engine, monkeypatch)
        same = {"mcp-session-id": "s"}
        polls = [_through_litellm(guardrail, "read", READ, {"x": "v"}, KEY, same) for _ in range(3)]
        assert "AIRLOCK_BLOCK" in polls[-1]

    def test_it_reads_its_session_header(self) -> None:
        from agent_airlock.integrations.litellm_guardrail import _key_session

        headers = {"mcp-session-id": "mcp", "x-litellm-session-id": "own"}
        data = {"user_api_key_hash": KEY, "metadata": {"headers": headers}}
        assert _key_session(data) == (f"litellm-key:{KEY[:32]}", "own")


class _Auth:
    """What LiteLLM hands the hook as ``user_api_key_dict``: here only its key."""

    def __init__(self, api_key: str | None) -> None:
        self.api_key = api_key


def _hooked(guardrail: object, tool: str, auth: _Auth | None, session: str) -> str:
    """One call as LiteLLM's MCP ``tools/call`` path hands it over (1.114.2): the key on
    ``user_api_key_dict``, ``user_api_key_hash`` empty in the data."""
    import asyncio

    data = {
        "mcp_tool_name": tool,
        "mcp_arguments": {"x": "v"},
        "mcp_input_schema": READ,
        "user_api_key_hash": None,
        "metadata": {"headers": {"mcp-session-id": session}},
    }
    try:
        asyncio.run(guardrail.async_pre_call_hook(auth, None, data, "call_mcp_tool"))  # type: ignore[attr-defined]
    except Exception as exc:  # noqa: BLE001 - LiteLLM's refusal
        return str(exc)
    return "allow"


HASHED = "43b53901e1469bd75268ffbc35c6d9927badb376e0b829975797d34235dbc4a7"


class TestTheKeyOnTheHook:
    """1.3.11: LiteLLM's MCP ``tools/call`` path leaves ``user_api_key_hash`` empty and
    passes the key on the hook's ``user_api_key_dict``; the call is kept under that key."""

    def test_a_hashed_key_names_the_tenant(self) -> None:
        from agent_airlock.integrations.litellm_guardrail import _tenant

        assert _tenant({}, _Auth(HASHED)) == f"litellm-key:{HASHED[:32]}"
        jwt = "hashed-jwt-" + HASHED
        assert _tenant({}, _Auth(jwt)) == f"litellm-key:{jwt[:32]}"

    def test_a_key_that_may_be_the_key_itself_is_hashed(self) -> None:
        import hashlib

        from agent_airlock.integrations.litellm_guardrail import _tenant

        raw = "litellm-internal-service-key"
        tenant = _tenant({}, _Auth(raw))
        assert tenant == "litellm-key:" + hashlib.sha256(raw.encode()).hexdigest()[:32]
        assert raw not in str(tenant)

    def test_the_datas_hash_comes_first(self) -> None:
        from agent_airlock.integrations.litellm_guardrail import _tenant

        assert _tenant({"user_api_key_hash": KEY}, _Auth(HASHED)) == f"litellm-key:{KEY[:32]}"
        assert _tenant({"user_api_key_hash": None}, _Auth(None)) is None
        assert _tenant({}, None) is None

    def test_a_refusal_halts_the_keys_session(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        policy = SecurityPolicy(
            allowed_tools=["*"],
            denied_tools=["delete_repo"],
            run_guard=RunGuard(irreversible_tools=["delete_repo"]),
        )
        guardrail = _litellm(_engine(tmp_path, policy), monkeypatch)
        a, b = _Auth(HASHED), _Auth("f" * 64)
        assert "AIRLOCK_BLOCK" in _hooked(guardrail, "delete_repo", a, "conv-1")
        assert "halted" in _hooked(guardrail, "read", a, "conv-1")
        # another key naming the same session is in a run of its own
        assert _hooked(guardrail, "read", b, "conv-1") == "allow"

    def test_its_calls_count_toward_its_sessions_loop(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        policy = SecurityPolicy(
            allowed_tools=["*"], run_guard=RunGuard(loop_repeats=3, max_loop_period=1)
        )
        guardrail = _litellm(_engine(tmp_path, policy), monkeypatch)
        polls = [_hooked(guardrail, "read", _Auth(HASHED), "s") for _ in range(3)]
        assert polls[:2] == ["allow", "allow"] and "AIRLOCK_BLOCK" in polls[2]

    def test_no_key_is_written_as_sent(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        raw = "plain-master-key-not-hashed"
        audit = tmp_path / "audit.jsonl"
        monkeypatch.setenv("AIRLOCK_AUDIT_LOG_PATH", str(audit))
        policy = SecurityPolicy(
            allowed_tools=["*"],
            denied_tools=["delete_repo"],
            run_guard=RunGuard(irreversible_tools=["delete_repo"]),
        )
        guardrail = _litellm(_engine(tmp_path, policy), monkeypatch)
        _hooked(guardrail, "delete_repo", _Auth(raw), "conv-1")
        assert "halted" in _hooked(guardrail, "read", _Auth(raw), "conv-1")
        written = "".join(p.read_text() for p in tmp_path.rglob("*") if p.is_file())
        assert raw not in written
