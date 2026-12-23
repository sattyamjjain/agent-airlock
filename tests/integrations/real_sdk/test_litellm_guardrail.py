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


def _virtual_key(key: str, user: str | None = None, team: str | None = "t-1") -> UserAPIKeyAuth:
    """A virtual key's caller as LiteLLM's key path builds it (``auth/host/identity.py``
    ``_virtual_key``): ``via_virtual_key`` is set after the object is built, since LiteLLM's
    validator drops it from any input."""
    auth = UserAPIKeyAuth(user_id=user, team_id=team, api_key=key)
    auth.via_virtual_key = True
    return auth


async def _call(
    name: str,
    arguments: dict[str, Any],
    schema: dict[str, Any] = SCHEMA,
    headers: dict[str, str] | None = None,
    key: str = KEY,
    auth: UserAPIKeyAuth | None = None,
) -> dict[str, Any]:
    """One MCP ``tools/call`` through LiteLLM's own pre-call check, made with the virtual
    key ``key`` (a team's key with no user, or as ``auth``, 1.3.11); the arguments it would
    send. ``headers`` are the client's request headers, which LiteLLM passes on without its
    credentials."""
    from litellm.proxy.mcp_server.mcp_server_manager import MCPServerManager
    from litellm.types.mcp_server.mcp_server_manager import MCPServer
    from mcp.types import Tool as MCPTool

    proxy = ProxyLogging(user_api_key_cache=DualCache())
    if auth is None:
        auth = _virtual_key(key)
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
        with pytest.raises(Exception, match="AIRLOCK_BLOCK.*lookup"):
            await guardrail.async_pre_call_hook(_virtual_key(KEY), None, data, "call_mcp_tool")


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
    token stays as sent on ``UserAPIKeyAuth.api_key``. No part of it is kept, and the
    caller custom auth admitted keeps its runs under it (a verified bearer)."""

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
        auth.authenticated_by_custom_auth = True  # as LiteLLM marks a custom auth's caller
        await _call("lookup", {"city": "Pune"}, headers=headers, auth=auth)
        with pytest.raises(Exception, match="AIRLOCK_BLOCK"):
            await _call("delete_repo", {"city": "Pune"}, headers=headers, auth=auth)
        assert baseline.exists()
        written = "".join(p.read_text() for p in tmp_path.rglob("*") if p.is_file())
        kept = written + repr(built.airlock_engine._runs._order)
        assert not any(raw[i : i + 8] in kept for i in range(0, 57, 2))


def _shapes() -> dict[str, tuple[Any, str | None]]:
    """(1.3.11) Every caller shape LiteLLM 1.114.2 builds for an MCP call, as its own code
    builds it, and the tenant kind Airlock keeps it under (None: no tenant)."""
    from litellm.constants import LITELLM_PROXY_MASTER_KEY_ALIAS
    from litellm.proxy._types import LitellmUserRoles
    from litellm.proxy.auth.host.identity import _linked_key, auto_registered_key
    from litellm.proxy.auth.jwt import auth_from_result
    from litellm.types.proxy.auth.user_api_key_auth import MCPUnsignedCaller

    claims = {"iss": "https://idp.example", "sub": "alice"}

    def jwt(user: str | None, team: str | None) -> UserAPIKeyAuth:
        return auth_from_result(
            {"user_object": None, "is_proxy_admin": False, "user_id": user,  # type: ignore[typeddict-item]
             "user_email": None, "team_id": team, "org_id": None, "end_user_id": None,
             "jwt_claims": claims, "team_object": None, "team_membership": None}
        )  # fmt: skip

    def flagged(auth: UserAPIKeyAuth, **flags: bool) -> UserAPIKeyAuth:
        for name, value in flags.items():
            setattr(auth, name, value)  # LiteLLM sets these after building the object
        return auth

    linked = flagged(
        _linked_key(_virtual_key("sk-mapped"), claims, None, None), via_virtual_key=True
    )
    auto = auto_registered_key(UserAPIKeyAuth(token="f" * 64), claims, None, None, None, None)
    return {
        # identity.py _virtual_key: a key with no owner, and one a user owns
        "virtual_key": (_virtual_key("sk-team-key"), "key"),
        "virtual_key_of_a_user": (_virtual_key("sk-users-key", user="alice"), "user"),
        # identity.py _master_key: valid_token_dict={"user_id": litellm_proxy_admin_name}
        "master_key": (
            UserAPIKeyAuth(
                api_key=LITELLM_PROXY_MASTER_KEY_ALIAS,
                user_id="default_user_id",
                user_role=LitellmUserRoles.PROXY_ADMIN,
            ).model_copy(update={"via_virtual_key": True}),
            "user",
        ),
        # jwt.py auth_from_result: api_key=None
        "jwt_user": (jwt("alice", "t-1"), "user"),
        "jwt_team": (jwt(None, "t-1"), "team"),
        "jwt_neither": (jwt(None, None), "jwt"),
        # identity.py MappedJwtKey: _virtual_key(_linked_key(...))
        "jwt_mapped_to_a_key": (linked, "key"),
        # identity.py AutoRegisteredJwt: auto_registered_key(...), no _virtual_key
        "jwt_auto_registered": (auto, "jwt"),
        # oauth2_check.py: UserAPIKeyAuth(api_key=token, team_id=..., user_id=..., user_role=)
        "oauth2_user": (UserAPIKeyAuth(api_key="opaque-1", user_id="alice", team_id="t-1"), "user"),
        "oauth2_team": (UserAPIKeyAuth(api_key="opaque-1", team_id="t-1"), "team"),
        "oauth2_neither": (UserAPIKeyAuth(api_key="opaque-1"), "bearer"),
        "oauth2_jwt_neither": (UserAPIKeyAuth(api_key="a.b.c"), "bearer"),
        # oauth2_proxy_hook.py: header fields, MCPUnsignedCaller when it names no caller
        "oauth2_proxy_user": (UserAPIKeyAuth.model_validate({"user_id": "alice"}), "user"),
        "oauth2_proxy_email_only": (UserAPIKeyAuth.model_validate({"user_email": "a@b"}), None),
        "oauth2_proxy_models_only": (MCPUnsignedCaller.model_validate({"models": ["m"]}), None),
        # auth_checks.py CLI session: token=<prefix>-<random>, is_session_token=True
        "cli_session": (
            UserAPIKeyAuth(token="sk-cli-x", user_id="alice", team_id="t-1", is_session_token=True),
            "user",
        ),
        "session_token_alone": (
            flagged(UserAPIKeyAuth(token="sk-ui-x", is_session_token=True), via_virtual_key=True),
            None,
        ),
        # user_api_key_auth_mcp.py reload_admitted_user
        "admitted_mcp_user": (
            flagged(UserAPIKeyAuth(user_id="alice"), mcp_admitted_user_subject=True),
            "user",
        ),
        # custom auth: authenticated_by_custom_auth set on whatever it returned
        "custom_auth_bearer": (
            flagged(UserAPIKeyAuth(api_key="9f" * 32), authenticated_by_custom_auth=True),
            "bearer",
        ),
        # identity.py NoMasterKey, in no-auth mode: UserAPIKeyAuth(api_key=token, ...)
        "no_auth_mode": (
            UserAPIKeyAuth(api_key="anything", user_role=LitellmUserRoles.INTERNAL_USER),
            None,
        ),
        # identity.py UserAuthRoute
        "public_route": (UserAPIKeyAuth(), None),
        # user_api_key_auth_mcp.py: an MCP request admitted without a LiteLLM sign-in
        "mcp_unsigned": (MCPUnsignedCaller(), None),
        "mcp_unsigned_forwarding": (
            MCPUnsignedCaller().model_copy(update={"mcp_forwards_caller_authorization": True}),
            None,
        ),
        # not built by 1.114.2: whatever an unsigned caller carries, LiteLLM vouched for none
        "mcp_unsigned_naming_a_user": (MCPUnsignedCaller(user_id="alice", team_id="t"), None),
        # user_api_key_auth.py service accounts
        "health_check": (
            UserAPIKeyAuth.get_litellm_internal_health_check_user_api_key_auth(),
            "team",
        ),
        "internal_jobs": (UserAPIKeyAuth.get_litellm_internal_jobs_user_api_key_auth(), "user"),
    }


class TestEveryCallerShapeLiteLLMBuilds:
    """(1.3.11) The tenant follows the authenticated user: the user, else a key LiteLLM
    issued, else the team, else a JWT's subject, else a bearer LiteLLM verified."""

    @pytest.mark.parametrize("shape", sorted(_shapes()))
    def test_each_is_kept_under_its_kind(self, shape: str, monkeypatch: pytest.MonkeyPatch) -> None:
        from litellm.proxy import proxy_server

        from agent_airlock.integrations.litellm_guardrail import _litellm_caller, _tenant

        auth, kind = _shapes()[shape]
        verified = shape != "no_auth_mode"  # every other shape is built with auth on
        monkeypatch.setattr(proxy_server, "master_key", "sk-master" if verified else None)
        monkeypatch.setattr(proxy_server, "general_settings", {})
        tenant = _tenant(_litellm_caller(auth))
        assert (tenant.split(":", 1)[0] if tenant else None) == (
            f"litellm-{kind}" if kind else None
        )

    def test_a_subclass_of_the_unsigned_caller_names_no_one(self) -> None:
        from litellm.types.proxy.auth.user_api_key_auth import MCPUnsignedCaller

        from agent_airlock.integrations.litellm_guardrail import _tenant

        subclass = type("CustomUnsignedCaller", (MCPUnsignedCaller,), {"__module__": __name__})
        assert _tenant(subclass(user_id="alice", api_key="sk-x")) is None

    def test_no_auth_mode_verifies_no_bearer(self, monkeypatch: pytest.MonkeyPatch) -> None:
        from litellm.proxy import proxy_server

        from agent_airlock.integrations.litellm_guardrail import _tenant

        monkeypatch.setattr(proxy_server, "master_key", None)
        bearer = UserAPIKeyAuth(api_key="opaque-1")
        monkeypatch.setattr(proxy_server, "general_settings", {})
        assert _tenant(bearer) is None
        monkeypatch.setattr(proxy_server, "general_settings", {"enable_oauth2_auth": True})
        assert str(_tenant(bearer)).startswith("litellm-bearer:")

    @pytest.mark.parametrize(
        "make",
        [
            lambda token: UserAPIKeyAuth(api_key=token, team_id="t-1", user_id="alice"),
            lambda token: UserAPIKeyAuth(token=token, user_id="alice", is_session_token=True),
        ],
        ids=["oauth2", "cli_session"],
    )
    async def test_a_rotated_credential_keeps_the_users_halt(
        self, bounded: AirlockGuardrail, make: Any
    ) -> None:
        async def answer(name: str, auth: UserAPIKeyAuth, city: str = "P") -> str:
            try:
                await _call(name, {"city": city}, headers={"mcp-session-id": "c"}, auth=auth)
            except Exception as exc:  # noqa: BLE001 - LiteLLM's refusal
                return str(exc)
            return "allow"

        one, two = make("credential-1"), make("credential-2")
        assert "AIRLOCK_BLOCK" in await answer("delete_repo", one)
        assert "halted" in await answer("lookup", two)

    async def test_a_hook_caller_that_is_not_litellms_is_refused(
        self, guardrail: AirlockGuardrail
    ) -> None:
        data = {"mcp_tool_name": "lookup", "mcp_arguments": {"city": "Pune"},
                "mcp_input_schema": SCHEMA}  # fmt: skip
        for caller in (None, {"user_id": "alice"}, _virtual_key(KEY).model_dump()):
            with pytest.raises(Exception, match="could not check this call"):
                await guardrail.async_pre_call_hook(caller, None, dict(data), "call_mcp_tool")


class TestTheVirtualRoute:
    """(1.3.11) LiteLLM's virtual ``mcp_tool_call`` REST route runs the guardrail first on
    the client's own body: what that body names is never the tenant."""

    async def test_a_body_naming_anothers_hash_reaches_none_of_their_state(
        self, bounded: AirlockGuardrail
    ) -> None:
        from agent_airlock.integrations.litellm_guardrail import _tenant

        alice, bob = _virtual_key("sk-alice", user="alice"), _virtual_key("sk-bob", user="bob")
        body = {"mcp_tool_name": "delete_repo", "mcp_arguments": {"city": "P"},
                "mcp_input_schema": SCHEMA, "user_api_key_hash": _tenant(bob),
                "user_api_key_user_id": "bob",
                "metadata": {"headers": {"mcp-session-id": "conv-1"}}}  # fmt: skip
        with pytest.raises(Exception, match="AIRLOCK_BLOCK"):
            await bounded.async_pre_call_hook(alice, None, body, "call_mcp_tool")
        await _call("lookup", {"city": "P"}, headers={"mcp-session-id": "conv-1"}, auth=bob)
        with pytest.raises(Exception, match="halted"):
            await _call("lookup", {"city": "P"}, headers={"mcp-session-id": "conv-1"}, auth=alice)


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
