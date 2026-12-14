"""LiteLLM Proxy + Agent-Airlock: guard every MCP tool call in pre_mcp_call.

Runnable end to end with **no API key, no proxy server, and no network**. It
registers ``AirlockGuardrail`` on ``litellm.callbacks`` with a temporary
Airlock policy file and runs four MCP tool calls through LiteLLM's own
``ProxyLogging.pre_call_hook`` (``call_type="call_mcp_tool"``) and
``convert_mcp_hook_response_to_kwargs`` path.

Run it:

    pip install "agent-airlock" "litellm[proxy]"
    python examples/litellm_guardrail_integration.py

Expected:
    1. An allowed call passes with its arguments intact.
    2. A ghost argument (not in the tool schema) is stripped before the
       arguments reach the MCP server.
    3. A tool outside the policy (and a wrong argument type) are refused with
       ``AIRLOCK_BLOCK``.

The script exits non-zero if any check stops holding.

References:
    - LiteLLM custom guardrails: https://docs.litellm.ai/docs/proxy/guardrails/custom_guardrail
    - Adapter: ../src/agent_airlock/integrations/litellm_guardrail.py
"""

from __future__ import annotations

import asyncio
import os
import tempfile
from pathlib import Path
from typing import Any

from agent_airlock.integrations.litellm_guardrail import AirlockGuardrail

try:
    import litellm
    from litellm.caching.caching import DualCache
    from litellm.proxy._types import UserAPIKeyAuth
    from litellm.proxy.utils import ProxyLogging
except ImportError:
    print("LiteLLM proxy extras are required for this example.")
    print('Install with: pip install "agent-airlock" "litellm[proxy]"')
    raise SystemExit(1) from None


TOOL_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "city": {"type": "string"},
        "limit": {"type": "integer"},
    },
    "required": ["city"],
}


async def _run_mcp_call(
    name: str,
    arguments: dict[str, Any],
    schema: dict[str, Any] = TOOL_SCHEMA,
) -> dict[str, Any]:
    """Send one MCP tool call through LiteLLM's pre_mcp_call guardrail path."""
    proxy = ProxyLogging(user_api_key_cache=DualCache())
    auth = UserAPIKeyAuth(user_id="user-1", team_id="team-1", api_key="key-hash-1")
    kwargs: dict[str, Any] = {
        "name": name,
        "arguments": arguments,
        "server_name": "crm",
        "user_api_key_auth": auth,
        "user_api_key_user_id": "user-1",
        "user_api_key_team_id": "team-1",
        "user_api_key_hash": "key-hash-1",
        "tool_description": "Look up customer records by city.",
        "tool_input_schema": schema,
    }
    request = proxy.create_mcp_request_object_from_kwargs(kwargs)
    data = proxy.convert_mcp_to_llm_format(request, kwargs)
    answer = await proxy.pre_call_hook(
        user_api_key_dict=auth,
        data=data,
        call_type="call_mcp_tool",
    )
    sent = proxy.convert_mcp_hook_response_to_kwargs(answer, kwargs)
    return dict(sent["arguments"])


async def _run_example() -> int:
    with tempfile.TemporaryDirectory(prefix="airlock-litellm-") as tmp:
        tmp_path = Path(tmp)
        policy_path = tmp_path / "policy.toml"
        policy_path.write_text(
            'schema_version = 1\n'
            'allowed_tools = ["lookup_customers"]\n'
            'default_deny = true\n',
            encoding="utf-8",
        )
        os.chmod(policy_path, 0o600)

        previous_state_dir = os.environ.get("AIRLOCK_STATE_DIR")
        os.environ["AIRLOCK_STATE_DIR"] = str(tmp_path / "state")
        previous_callbacks = list(getattr(litellm, "callbacks", []) or [])

        try:
            guardrail = AirlockGuardrail(
                guardrail_name="airlock",
                event_hook="pre_mcp_call",
                default_on=True,
                airlock_policy_file=str(policy_path),
            )
            litellm.callbacks = [guardrail]

            # 1. Allowed call with valid arguments passes unchanged.
            allowed_args = await _run_mcp_call("lookup_customers", {"city": "Pune", "limit": 2})
            print("1. Allowed call forwarded arguments:", allowed_args)
            if allowed_args != {"city": "Pune", "limit": 2}:
                print("Expected allowed call arguments to pass unchanged.")
                return 1

            # 2. Ghost argument not in the tool schema is stripped before reaching the server.
            stripped_args = await _run_mcp_call(
                "lookup_customers", {"city": "Pune", "admin": True}
            )
            print("2. Ghost-arg call forwarded arguments:", stripped_args)
            if stripped_args != {"city": "Pune"}:
                print("Expected ghost argument 'admin' to be stripped.")
                return 1

            # 3. Denied tool outside policy is refused before reaching the server.
            try:
                await _run_mcp_call("drop_database", {"city": "Pune"})
            except Exception as exc:
                denied_msg = str(exc)
                print("3. Denied tool refused:", denied_msg)
                if "AIRLOCK_BLOCK" not in denied_msg:
                    print("Expected refusal to include AIRLOCK_BLOCK.")
                    return 1
            else:
                print("Expected denied tool 'drop_database' to be refused.")
                return 1

            # 4. Wrong argument type is refused before reaching the server.
            try:
                await _run_mcp_call("lookup_customers", {"city": 123})
            except Exception as exc:
                type_msg = str(exc)
                print("4. Wrong-type call refused:", type_msg)
                if "AIRLOCK_BLOCK" not in type_msg:
                    print("Expected wrong-type refusal to include AIRLOCK_BLOCK.")
                    return 1
            else:
                print("Expected wrong-type call to be refused.")
                return 1

            print("All checks passed.")
            return 0
        finally:
            litellm.callbacks = previous_callbacks
            if previous_state_dir is None:
                os.environ.pop("AIRLOCK_STATE_DIR", None)
            else:
                os.environ["AIRLOCK_STATE_DIR"] = previous_state_dir


def main() -> int:
    return asyncio.run(_run_example())


if __name__ == "__main__":
    raise SystemExit(main())
