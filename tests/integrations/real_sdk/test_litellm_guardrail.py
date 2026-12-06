"""AirlockGuardrail through LiteLLM's own MCP pre-call path (0.16.0).

Each call is built and decided the way LiteLLM's MCP gateway does it: the tool call
becomes LiteLLM's MCP request object, then its synthetic guardrail payload, then runs
``ProxyLogging.pre_call_hook`` with ``call_type="call_mcp_tool"``, and the hook's answer
is turned back into the call's arguments by ``convert_mcp_hook_response_to_kwargs``.
CI's ``integrations`` job installs ``litellm[proxy]`` and fails on a skip.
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


@pytest.fixture
def guardrail(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> AirlockGuardrail:
    audit = tmp_path / "audit.jsonl"
    policy = tmp_path / "policy.toml"
    policy.write_text(
        "schema_version = 1\n"
        'allowed_tools = ["lookup"]\n'
        "default_deny = true\n"
        f'[airlock]\naudit_log_path = "{audit}"\n'
    )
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


async def _call(
    name: str, arguments: dict[str, Any], schema: dict[str, Any] = SCHEMA
) -> dict[str, Any]:
    """One MCP tool call through LiteLLM's pre-call path; the arguments it would send."""
    proxy = ProxyLogging(user_api_key_cache=DualCache())
    auth = UserAPIKeyAuth(user_id="u-1", team_id="t-1", api_key="hashed-key")
    kwargs = {
        "name": name, "arguments": arguments, "server_name": "fixture",
        "user_api_key_auth": auth, "user_api_key_user_id": "u-1",
        "user_api_key_team_id": "t-1", "user_api_key_hash": "hashed-key",
        "tool_description": "Look up a city.", "tool_input_schema": schema,
    }  # fmt: skip
    request = proxy.create_mcp_request_object_from_kwargs(kwargs)
    data = proxy.convert_mcp_to_llm_format(request, kwargs)
    answer = await proxy.pre_call_hook(user_api_key_dict=auth, data=data, call_type="call_mcp_tool")
    sent = proxy.convert_mcp_hook_response_to_kwargs(answer, kwargs)
    return dict(sent["arguments"])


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

    async def test_a_tool_name_over_256_characters_is_refused(
        self, guardrail: AirlockGuardrail
    ) -> None:
        with pytest.raises(Exception, match="AIRLOCK_BLOCK"):
            await _call("lookup" + "x" * 300, {"city": "Pune"})

    def test_no_policy_file_is_an_error(self) -> None:
        with pytest.raises(ValueError, match="airlock_policy_file"):
            AirlockGuardrail(guardrail_name="airlock", event_hook="pre_mcp_call")
