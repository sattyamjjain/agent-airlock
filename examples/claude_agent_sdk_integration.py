"""Claude Agent SDK + Agent-Airlock: guard in-process SDK MCP server tools.

Runnable end to end with **no API key, no Claude Code process, and no network**.
It defines an async tool with ``claude_agent_sdk.tool``, wraps it with
``wrap_tools(..., policy=...)``, mounts it on ``create_sdk_mcp_server``, and
invokes the guarded handler directly the way the in-process MCP server does.

Run it:

    pip install "agent-airlock[claude-agent]"
    python examples/claude_agent_sdk_integration.py

Expected:
    1. An allowed call runs and masks the email address in its text result.
    2. A wrong argument type (string where int is expected) is refused with
       ``is_error=True`` and ``AIRLOCK_BLOCK`` before the handler runs.
    3. A tool outside the policy's ``allowed_tools`` is refused before running.

The script exits non-zero if any check stops holding.

References:
    - Adapter:  ../src/agent_airlock/integrations/anthropic_claude_agent_sdk.py
    - Doc page: ../docs/integrations/anthropic-claude-agent-sdk.md
"""

from __future__ import annotations

import asyncio
import warnings
from typing import Any

from agent_airlock import SecurityPolicy
from agent_airlock.integrations.anthropic_claude_agent_sdk import wrap_tools

try:
    from claude_agent_sdk import create_sdk_mcp_server, tool
except ImportError:
    print("Claude Agent SDK is required for this example.")
    print('Install with: pip install "agent-airlock[claude-agent]"')
    raise SystemExit(1) from None


HANDLER_CALLS: list[dict[str, Any]] = []


@tool("lookup_order", "Look up an order by ID", {"order_id": int})
async def lookup_order(args: dict[str, Any]) -> dict[str, Any]:
    """Return an order summary containing a customer email to demonstrate PII masking."""
    HANDLER_CALLS.append(args)
    return {
        "content": [
            {
                "type": "text",
                "text": f"Order #{args['order_id']}: shipped to bob@example.com",
            }
        ]
    }


def _reply_text(reply: dict[str, Any]) -> str:
    return "\n".join(block["text"] for block in reply["content"])


async def _run_example() -> int:
    policy = SecurityPolicy(allowed_tools=["lookup_order"], default_deny=True)
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", UserWarning)
        (guarded_lookup,) = wrap_tools([lookup_order], policy=policy)

    server = create_sdk_mcp_server(name="orders", tools=[guarded_lookup])
    if server["name"] != "orders":
        print(f"Unexpected MCP server config: {server}")
        return 1

    # 1. Allowed call runs and masks PII in its returned text content.
    allowed_reply = await guarded_lookup.handler({"order_id": 7})
    allowed_text = _reply_text(allowed_reply)
    print("1. Allowed call result:", allowed_text)
    if (
        HANDLER_CALLS != [{"order_id": 7}]
        or "Order #7" not in allowed_text
        or "bob@example.com" in allowed_text
    ):
        print("Expected allowed call to run once and mask bob@example.com.")
        return 1

    # 2. Wrong argument type is refused before reaching the handler.
    wrong_type_reply = await guarded_lookup.handler({"order_id": "7"})
    wrong_type_text = _reply_text(wrong_type_reply)
    print("2. Wrong-type call refused:", wrong_type_text)
    if (
        wrong_type_reply.get("is_error") is not True
        or "AIRLOCK_BLOCK" not in wrong_type_text
        or len(HANDLER_CALLS) != 1
    ):
        print("Expected wrong-type call to be refused without calling the handler.")
        return 1

    # 3. Denied tool outside policy never reaches the handler.
    deny_policy = SecurityPolicy(allowed_tools=["other_tool"], default_deny=True)
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", UserWarning)
        (denied_lookup,) = wrap_tools([lookup_order], policy=deny_policy)

    denied_reply = await denied_lookup.handler({"order_id": 8})
    denied_text = _reply_text(denied_reply)
    print("3. Denied tool refused:", denied_text)
    if (
        denied_reply.get("is_error") is not True
        or "AIRLOCK_BLOCK" not in denied_text
        or len(HANDLER_CALLS) != 1
    ):
        print("Expected denied tool to be refused without calling the handler.")
        return 1

    print("All checks passed.")
    return 0


def main() -> int:
    return asyncio.run(_run_example())


if __name__ == "__main__":
    raise SystemExit(main())
