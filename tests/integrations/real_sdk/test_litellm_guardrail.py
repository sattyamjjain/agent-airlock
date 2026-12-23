"""AirlockGuardrail through LiteLLM's own MCP pre-call path (0.16.0).

Each call is decided the way LiteLLM's MCP gateway decides a ``tools/call``: through
``MCPServerManager.pre_call_tool_check`` (1.3.11; until then the test built LiteLLM's
request object itself and put the key's hash in it, which LiteLLM's own path leaves empty),
which runs ``ProxyLogging.pre_call_hook`` with ``call_type="call_mcp_tool"`` and the key's
``UserAPIKeyAuth``, and turns the hook's answer back into the call's arguments. CI's
``integrations`` job installs ``litellm[proxy]`` and fails on a skip.
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any

import pytest

pytest.importorskip("litellm.proxy.utils")

import litellm  # noqa: E402
from litellm.caching.caching import DualCache  # noqa: E402
from litellm.proxy._types import UserAPIKeyAuth  # noqa: E402
from litellm.proxy.utils import ProxyLogging  # noqa: E402

from agent_airlock.audit_summary import iter_audit_records  # noqa: E402
from agent_airlock.integrations.litellm_guardrail import AirlockGuardrail  # noqa: E402

SCHEMA = {
    "type": "object",
    "properties": {"city": {"type": "string"}, "limit": {"type": "integer"}},
    "required": ["city"],
}


def _guardrail(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, rules: str) -> AirlockGuardrail:
    audit = tmp_path / "audit.jsonl"
    policy = tmp_path / "policy.toml"
    policy.write_text(f'schema_version = 1\n{rules}[airlock]\naudit_log_path = "{audit}"\n')
    os.chmod(policy, 0o600)
    monkeypatch.setenv("AIRLOCK_STATE_DIR", str(tmp_path / "state"))
    built = AirlockGuardrail(
        guardrail_name="airlock",
        event_hook="pre_mcp_call",
        default_on=True,
        airlock_policy_file=str(policy),
    )
    monkeypatch.setattr(litellm, "callbacks", [built])
    return built


@pytest.fixture
def guardrail(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> AirlockGuardrail:
    return _guardrail(tmp_path, monkeypatch, 'allowed_tools = ["lookup"]\ndefault_deny = true\n')


@pytest.fixture
def run_guarded(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> AirlockGuardrail:
    """(1.3.11) A policy whose runs carry: a refused irreversible tool halts the session,
    and three like calls in a row are a loop."""
    return _guardrail(
        tmp_path,
        monkeypatch,
        'allowed_tools = ["*"]\ndenied_tools = ["delete_repo"]\n[run_guard]\n'
        'irreversible_tools = ["delete_repo"]\nloop_repeats = 3\nmax_loop_period = 1\n',
    )


KEY = "sk-tenant-a"


async def _call(
    name: str,
    arguments: dict[str, Any],
    schema: dict[str, Any] = SCHEMA,
    headers: dict[str, str] | None = None,
    key: str = KEY,
    auth: UserAPIKeyAuth | None = None,
) -> dict[str, Any]:
    """One MCP ``tools/call`` through LiteLLM's own pre-call check, made with the virtual
    key ``key`` (or as ``auth``, 1.3.11); the arguments it would send. ``headers`` are the
    client's request headers, which LiteLLM passes on without its credentials."""
    from litellm.proxy.mcp_server.mcp_server_manager import MCPServerManager
    from litellm.types.mcp_server.mcp_server_manager import MCPServer
    from mcp.types import Tool as MCPTool

    proxy = ProxyLogging(user_api_key_cache=DualCache())
    if auth is None:
        auth = UserAPIKeyAuth(user_id="u-1", team_id="t-1", api_key=key)
    server = MCPServer(
        server_id="fixture", name="fixture", url="http://127.0.0.1:9/mcp", transport="http"
    )
    tool = MCPTool(name=name, description="Look up a city.", inputSchema=schema)
    answer = await MCPServerManager().pre_call_tool_check(
        name=name, arguments=arguments, server_name="fixture", user_api_key_auth=auth,
        proxy_logging_obj=proxy, server=server, raw_headers=headers or {}, tool=tool,
    )  # fmt: skip
    return dict(answer.get("arguments", arguments))


def _tenant(key: str) -> str:
    """The tenant Airlock keeps ``key``'s calls under (1.3.11): a tagged digest of what
    LiteLLM keeps the key as."""
    import hashlib

    kept = str(UserAPIKeyAuth(api_key=key).api_key).encode()
    return "litellm-key:" + hashlib.sha256(b"agent-airlock/litellm-key\0" + kept).hexdigest()[:32]


class TestAirlockGuardrail:
    async def test_an_allowed_call_runs_unchanged(self, guardrail: AirlockGuardrail) -> None:
        assert await _call("lookup", {"city": "Pune", "limit": 3}) == {"city": "Pune", "limit": 3}

    async def test_a_tool_outside_the_policy_is_refused(self, guardrail: AirlockGuardrail) -> None:
        with pytest.raises(Exception, match="AIRLOCK_BLOCK.*wipe"):
            await _call("wipe", {"city": "x"})

    async def test_a_wrong_type_is_refused(self, guardrail: AirlockGuardrail) -> None:
        with pytest.raises(Exception, match="AIRLOCK_BLOCK"):
            await _call("lookup", {"city": 5})

    async def test_a_ghost_argument_never_reaches_the_server(
        self, guardrail: AirlockGuardrail
    ) -> None:
        assert await _call("lookup", {"city": "Pune", "admin": True}) == {"city": "Pune"}

    async def test_a_call_stripped_of_every_argument_is_refused(
        self, guardrail: AirlockGuardrail
    ) -> None:
        optional = {"type": "object", "properties": {"city": {"type": "string"}}}
        with pytest.raises(Exception, match="every argument"):
            await _call("lookup", {"admin": True}, optional)

    async def test_the_refusal_is_audited_with_the_keys_identity(
        self, guardrail: AirlockGuardrail, tmp_path: Path
    ) -> None:
        with pytest.raises(Exception, match="AIRLOCK_BLOCK"):
            await _call("wipe", {"city": "x"})
        (record,) = [r for r in iter_audit_records(tmp_path / "audit.jsonl") if r["blocked"]]
        assert record["agent_id"] == "litellm" and record["tool_name"] == "wipe"

    async def test_the_session_the_client_names_is_the_run(
        self, guardrail: AirlockGuardrail
    ) -> None:
        runs = guardrail.airlock_engine._runs
        await _call("lookup", {"city": "Pune"})
        assert len(runs) == 0  # the key alone names an identity, not a run
        headers = {"Mcp-Session-Id": "S1", "Authorization": "Bearer sk-not-a-real-key"}
        await _call("lookup", {"city": "Pune"}, headers=headers)
        assert list(runs._order) == [(_tenant(KEY), "S1")]
        assert KEY not in str(list(runs._order))  # kept as LiteLLM hashed it

    async def test_a_tool_name_over_256_characters_is_refused(
        self, guardrail: AirlockGuardrail
    ) -> None:
        with pytest.raises(Exception, match="AIRLOCK_BLOCK"):
            await _call("lookup" + "x" * 300, {"city": "Pune"})

    async def test_an_earlier_guardrails_arguments_are_what_is_checked(
        self, guardrail: AirlockGuardrail
    ) -> None:
        data = {"mcp_tool_name": "lookup", "mcp_arguments": {"city": "Pune"},
                "modified_arguments": {"city": 5}, "mcp_input_schema": SCHEMA}  # fmt: skip
        with pytest.raises(Exception, match="AIRLOCK_BLOCK"):
            await guardrail.async_pre_call_hook(None, None, data, "call_mcp_tool")


class TestARunThroughLiteLLMsOwnPath:
    """(1.3.11) LiteLLM's MCP path hands the hook the key on ``user_api_key_dict`` and no
    ``user_api_key_hash``: a session's run still carries under its key, and no other key's."""

    async def _refused(self, name: str, session: str, key: str = KEY) -> str:
        try:
            await _call(name, {"city": "Pune"}, headers={"mcp-session-id": session}, key=key)
        except Exception as exc:  # noqa: BLE001 - LiteLLM's refusal
            return str(exc)
        return "allow"

    async def test_a_refused_irreversible_tool_halts_the_session(
        self, run_guarded: AirlockGuardrail
    ) -> None:
        assert "AIRLOCK_BLOCK" in await self._refused("delete_repo", "conv-1")
        assert "halted" in await self._refused("lookup", "conv-1")
        assert await self._refused("lookup", "conv-2") == "allow"

    async def test_a_loop_in_the_session_is_refused(self, run_guarded: AirlockGuardrail) -> None:
        polls = [await self._refused("poll", "conv-3") for _ in range(3)]
        assert polls[:2] == ["allow", "allow"] and "AIRLOCK_BLOCK" in polls[2]

    async def test_another_keys_session_is_its_own(self, run_guarded: AirlockGuardrail) -> None:
        assert "AIRLOCK_BLOCK" in await self._refused("delete_repo", "conv-9")
        assert await self._refused("lookup", "conv-9", key="sk-tenant-b") == "allow"
        assert "halted" in await self._refused("lookup", "conv-9")


@pytest.fixture
def bounded(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> AirlockGuardrail:
    """(1.3.11) A halt, a loop and a three-call budget per session, as a caller LiteLLM
    authenticates without a key meets them."""
    from litellm.proxy.mcp_server.mcp_server_manager import MCPServerManager

    async def granted(*_args: Any, **_kwargs: Any) -> None:
        return None  # a user's grant is read from LiteLLM's database, which the test has not

    monkeypatch.setattr(MCPServerManager, "check_tool_permission_for_key_team", granted)
    return _guardrail(
        tmp_path,
        monkeypatch,
        'allowed_tools = ["*"]\ndenied_tools = ["delete_repo"]\n[run_guard]\n'
        'irreversible_tools = ["delete_repo"]\nloop_repeats = 3\nmax_loop_period = 1\n'
        "[amplification_budget]\nmax_calls_per_run = 3\n",
    )


def _jwt_caller(user: str) -> UserAPIKeyAuth:
    """A caller as LiteLLM's JWT auth builds it (``auth_from_result``): no key."""
    return UserAPIKeyAuth(api_key=None, user_id=user, team_id="t-1")


def _admitted(user: str) -> UserAPIKeyAuth:
    """A user LiteLLM's MCP gateway admits (``reload_admitted_user``): no key."""
    auth = UserAPIKeyAuth(user_id=user)
    auth.mcp_admitted_user_subject = True
    return auth


class TestACallerWithNoKey:
    """(1.3.11) A JWT caller and an admitted user carry a user id and no key: their sessions
    are kept under the user, so the halt, the loop and the budget still bound them."""

    async def _answer(self, name: str, session: str, auth: UserAPIKeyAuth, city: str = "P") -> str:
        try:
            await _call(name, {"city": city}, headers={"mcp-session-id": session}, auth=auth)
        except Exception as exc:  # noqa: BLE001 - LiteLLM's refusal
            return str(exc)
        return "allow"

    @pytest.mark.parametrize("caller", [_jwt_caller, _admitted], ids=["jwt", "admitted"])
    async def test_a_refusal_halts_the_users_session(
        self, bounded: AirlockGuardrail, caller: Any
    ) -> None:
        alice = caller("alice@example.com")
        assert alice.api_key is None
        assert "AIRLOCK_BLOCK" in await self._answer("delete_repo", "conv-1", alice)
        assert "halted" in await self._answer("lookup", "conv-1", alice)
        assert await self._answer("lookup", "conv-1", caller("bob@example.com")) == "allow"

    @pytest.mark.parametrize("caller", [_jwt_caller, _admitted], ids=["jwt", "admitted"])
    async def test_a_loop_is_refused(self, bounded: AirlockGuardrail, caller: Any) -> None:
        alice = caller("alice@example.com")
        polls = [await self._answer("poll", "conv-2", alice) for _ in range(3)]
        assert polls[:2] == ["allow", "allow"] and "AIRLOCK_BLOCK" in polls[2]

    @pytest.mark.parametrize("caller", [_jwt_caller, _admitted], ids=["jwt", "admitted"])
    async def test_the_budget_counts(self, bounded: AirlockGuardrail, caller: Any) -> None:
        alice = caller("alice@example.com")
        calls = [await self._answer("lookup", "conv-3", alice, city=f"c{i}") for i in range(4)]
        assert calls[:3] == ["allow"] * 3 and "AIRLOCK_BLOCK" in calls[3]


class TestAKeyLiteLLMLeavesUnhashed:
    """(1.3.11) LiteLLM hashes only ``sk-`` keys and JWTs; a custom auth's opaque 64-hex
    token stays as sent on ``UserAPIKeyAuth.api_key``. No part of it is kept."""

    async def test_no_part_of_it_is_kept(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        raw = "9f" * 32
        assert UserAPIKeyAuth(api_key=raw).api_key == raw
        baseline = tmp_path / "baseline.json"
        built = _guardrail(
            tmp_path,
            monkeypatch,
            'allowed_tools = ["*"]\ndenied_tools = ["delete_repo"]\n[run_guard]\n'
            'irreversible_tools = ["delete_repo"]\n[sequence_guard]\nmode = "baseline"\n'
            f'baseline_path = "{baseline}"\n',
        )
        headers = {"mcp-session-id": "conv-1"}
        auth = UserAPIKeyAuth(api_key=raw)
        await _call("lookup", {"city": "Pune"}, headers=headers, auth=auth)
        with pytest.raises(Exception, match="AIRLOCK_BLOCK"):
            await _call("delete_repo", {"city": "Pune"}, headers=headers, auth=auth)
        assert baseline.exists()
        written = "".join(p.read_text() for p in tmp_path.rglob("*") if p.is_file())
        kept = written + repr(built.airlock_engine._runs._order)
        assert not any(raw[i : i + 8] in kept for i in range(0, 57, 2))


class TestTheConfigLoader:
    """Through LiteLLM's own config loader: a configuration under which Airlock would not
    check calls stops the proxy from starting, never starts it without the guardrail."""

    def _load(self, tmp_path: Path, **params: Any) -> Any:
        from litellm.proxy.guardrails.init_guardrails import init_guardrails_v2

        config = tmp_path / "config.yaml"
        config.write_text("model_list: []\n")
        litellm_params = {
            "guardrail": "agent_airlock.integrations.litellm_guardrail.AirlockGuardrail",
            "mode": "pre_mcp_call",
            "default_on": True,
            **params,
        }
        return init_guardrails_v2(
            [{"guardrail_name": f"airlock-{len(params)}", "litellm_params": litellm_params}],
            config_file_path=str(config),
        )

    @pytest.mark.parametrize(
        "params",
        [
            {},
            {"airlock_policy_path": "p.toml"},
            {"mode": "pre_call", "airlock_policy_file": "p.toml"},
            {"run_in_parallel": True, "airlock_policy_file": "p.toml"},
        ],
    )
    def test_a_config_that_would_check_nothing_stops_startup(
        self, tmp_path: Path, params: dict[str, Any]
    ) -> None:
        from agent_airlock.integrations.litellm_guardrail import GuardrailConfigError

        with pytest.raises(GuardrailConfigError):
            self._load(tmp_path, **params)

    def test_a_good_config_loads(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        policy = tmp_path / "policy.toml"
        policy.write_text('schema_version = 1\nallowed_tools = ["lookup"]\ndefault_deny = true\n')
        os.chmod(policy, 0o600)
        monkeypatch.setenv("AIRLOCK_STATE_DIR", str(tmp_path / "state"))
        self._load(tmp_path, airlock_policy_file=str(policy))

    def test_a_policy_no_door_applies_stops_startup(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A ``data_flow_policy`` the guardrail would never apply stops the proxy, rather
        than starting it with the guardrail and the gate silently off."""
        from agent_airlock.doors import DoorPolicyError

        policy = tmp_path / "policy.toml"
        policy.write_text(
            'schema_version = 1\nallowed_tools = ["lookup"]\n[data_flow_policy]\n'
            'on_sink_after_source = "deny"\n'
        )
        os.chmod(policy, 0o600)
        monkeypatch.setenv("AIRLOCK_STATE_DIR", str(tmp_path / "state"))
        with pytest.raises(DoorPolicyError, match="data_flow_policy"):
            self._load(tmp_path, airlock_policy_file=str(policy))
