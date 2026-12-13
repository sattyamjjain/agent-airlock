"""Agno + Agent-Airlock: check every tool call an Agent makes.

Runnable end to end with **no API key and no network**. It attaches
``AirlockAgnoHook`` as the first entry in ``Agent(tool_hooks=[...])`` and uses
a minimal ``agno.models.base.Model`` subclass to ask for two tool calls. Agno's
own run loop, tool-hook chain, and ``@tool`` wrapper do everything else, so
what is printed is what a real model would receive back.

Run it:

    pip install "agent-airlock[agno]"
    python examples/agno_integration.py

Expected: the first call runs, with the email address in its result masked;
the second call (a string where the tool takes an integer) is refused before
the tool runs, and the refusal is printed. The script exits non-zero if
either stops holding.

References:
    - Agno tool hooks: https://docs.agno.com/tools/hooks
    - Adapter:  ../src/agent_airlock/integrations/agno.py
    - Doc page: ../docs/integrations/agno.md
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any

from agent_airlock import SecurityPolicy
from agent_airlock.integrations.agno import AirlockAgnoHook

try:
    from agno.agent import Agent
    from agno.models.base import Model
    from agno.models.response import ModelResponse
    from agno.tools import tool
except ImportError:
    print("Agno is required for this example.")
    print('Install with: pip install "agent-airlock[agno]"')
    raise SystemExit(1) from None


# =============================================================================
# One @tool function. AirlockAgnoHook checks every call in tool_hooks before
# execution and sanitises the returned output.
# =============================================================================


@tool
def lookup_customers(city: str, limit: int = 3) -> str:
    """Look up customer contact details by city."""
    return f"{limit} customers in {city}, first contact: asha@example.com"


@dataclass
class ScriptedModel(Model):
    """Asks for two scripted tool calls, one per turn, then finishes."""

    id: str = "scripted"
    name: str = "Scripted"
    provider: str = "example"
    calls: list[tuple[str, dict[str, Any]]] = field(default_factory=list)
    results: list[tuple[str, bool]] = field(default_factory=list)

    def _turn(self, messages: list[Any]) -> ModelResponse:
        if messages and messages[-1].role == "tool":
            self.results.append((str(messages[-1].content), bool(messages[-1].tool_call_error)))
        if self.calls:
            name, arguments = self.calls.pop(0)
            call = {
                "id": f"call-{len(self.results)}",
                "type": "function",
                "function": {"name": name, "arguments": json.dumps(arguments)},
            }
            return ModelResponse(role="assistant", tool_calls=[call])
        return ModelResponse(role="assistant", content="done")

    def invoke(self, messages: list[Any], assistant_message: Any, **_: Any) -> ModelResponse:
        return self._turn(messages)

    async def ainvoke(self, messages: list[Any], assistant_message: Any, **_: Any) -> Any:
        return self._turn(messages)

    def invoke_stream(self, messages: list[Any], assistant_message: Any, **_: Any) -> Any:
        yield self._turn(messages)

    async def ainvoke_stream(self, messages: list[Any], assistant_message: Any, **_: Any) -> Any:
        yield self._turn(messages)

    def _parse_provider_response(self, response: Any, **_: Any) -> ModelResponse:
        return response

    def _parse_provider_response_delta(self, response: Any) -> ModelResponse:
        return response


def main() -> int:
    # Only lookup_customers may run; anything else is refused.
    airlock = AirlockAgnoHook(
        SecurityPolicy(allowed_tools=["lookup_customers"], default_deny=True),
    )

    model = ScriptedModel(
        calls=[
            ("lookup_customers", {"city": "Pune", "limit": 2}),
            ("lookup_customers", {"city": "Pune", "limit": "2"}),
        ]
    )
    agent = Agent(model=model, tools=[lookup_customers], tool_hooks=[airlock])
    agent.run("Look up customers in Pune, then try with a string limit.")

    if len(model.results) != 2:
        print(f"Expected 2 tool results, got {len(model.results)}: {model.results}")
        return 1

    first_text, first_err = model.results[0]
    second_text, second_err = model.results[1]

    print("1. Allowed call result:", first_text)
    print("2. Refused call result:", second_text)

    if first_err or "asha@example.com" in first_text or "2 customers in Pune" not in first_text:
        print("Expected first call to succeed with masked email.")
        return 1

    if not second_err or "airlock_block" not in second_text.lower():
        print("Expected second call to be refused by AirlockAgnoHook.")
        return 1

    print("All checks passed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
