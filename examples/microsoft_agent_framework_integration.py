"""Microsoft Agent Framework + Agent-Airlock: check every tool call an Agent makes.

Runnable end to end with **no API key and no network**. It attaches
``AirlockFunctionMiddleware`` in ``Agent(middleware=[...])`` and uses a minimal
scripted chat client to ask for two tool calls. Agent Framework's own
function-invocation loop and middleware pipeline run everything else, so what
is printed is what a real model would receive back.

Run it:

    pip install "agent-airlock[agent-framework]"
    python examples/microsoft_agent_framework_integration.py

Expected: the first call runs, with the email address in its result masked;
the second call (``delete_records``, which the policy's allowlist does not
name) is refused before the tool runs, and the refusal is printed. The script
exits non-zero if either stops holding.

References:
    - Adapter:  ../src/agent_airlock/integrations/microsoft_agent_framework.py
    - Doc page: ../docs/integrations/microsoft-agent-framework.md
"""

from __future__ import annotations

import asyncio
from typing import Any

from agent_airlock import SecurityPolicy
from agent_airlock.integrations.microsoft_agent_framework import AirlockFunctionMiddleware

try:
    from agent_framework import (
        Agent,
        BaseChatClient,
        ChatMiddlewareLayer,
        ChatResponse,
        Content,
        FunctionInvocationLayer,
        Message,
        tool,
    )
except ImportError:
    print("Microsoft Agent Framework is required for this example.")
    print('Install with: pip install "agent-airlock[agent-framework]"')
    raise SystemExit(1) from None


# =============================================================================
# One @tool function. AirlockFunctionMiddleware checks every call before
# execution and sanitises the returned output.
# =============================================================================


@tool
def lookup_customers(city: str, limit: int = 3) -> str:
    """Look up customer contact details by city."""
    return f"{limit} customers in {city}, first contact: asha@example.com"


@tool
def delete_records(table: str) -> str:
    """Delete records from a table (blocked by SecurityPolicy)."""
    return f"deleted {table}"


class ScriptedClient(FunctionInvocationLayer, ChatMiddlewareLayer, BaseChatClient):  # type: ignore[misc]
    """Asks for two scripted function calls, one per turn, then finishes."""

    def __init__(self, calls: list[tuple[str, dict[str, Any]]]) -> None:
        super().__init__()
        self.calls = list(calls)
        self.results: list[str] = []

    async def _inner_get_response(self, *, messages: Any, stream: bool, **_: Any) -> Any:
        for content in messages[-1].contents:
            if content.type == "function_result":
                self.results.append(str(content.result))
        if self.calls:
            name, arguments = self.calls.pop(0)
            call = Content.from_function_call(
                call_id=f"call-{len(self.results)}",
                name=name,
                arguments=arguments,
            )
            return ChatResponse(messages=[Message(role="assistant", contents=[call])])
        return ChatResponse(messages=[Message(role="assistant", contents=["done"])])


async def _run() -> int:
    # Only lookup_customers may run; anything else is refused.
    airlock = AirlockFunctionMiddleware(
        SecurityPolicy(allowed_tools=["lookup_customers"], default_deny=True),
    )

    client = ScriptedClient(
        calls=[
            ("lookup_customers", {"city": "Pune", "limit": 2}),
            ("delete_records", {"table": "customers"}),
        ]
    )
    agent = Agent(
        client=client,
        tools=[lookup_customers, delete_records],
        middleware=[airlock],
    )
    await agent.run("Look up customers in Pune, then try deleting records.")

    if len(client.results) != 2:
        print(f"Expected 2 tool results, got {len(client.results)}: {client.results}")
        return 1

    first_text, second_text = client.results
    print("1. Allowed call result:", first_text)
    print("2. Refused call result:", second_text)

    if "asha@example.com" in first_text or "2 customers in Pune" not in first_text:
        print("Expected first call to succeed with masked email.")
        return 1

    if "airlock_block" not in second_text.lower():
        print("Expected second call to be refused by AirlockFunctionMiddleware.")
        return 1

    print("All checks passed.")
    return 0


def main() -> int:
    return asyncio.run(_run())


if __name__ == "__main__":
    raise SystemExit(main())
