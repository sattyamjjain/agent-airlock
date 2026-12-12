"""Haystack + Agent-Airlock: check every tool call an Agent makes.

Runnable end to end with **no API key and no network**. It builds a real
Haystack ``Agent``, attaches ``AirlockToolHooks`` via ``airlock.hooks()``, and
uses Haystack's own ``MockChatGenerator`` to ask for two tool calls. Haystack's
own agent loop runs everything else, so what is printed is what a real model
would be sent back.

Run it:

    pip install "agent-airlock[haystack]"
    python examples/haystack_integration.py

Expected: the first call runs, with the email address in its result masked;
the second call (a string where the tool takes an integer) is refused before
the tool runs, and the refusal is printed. The script exits non-zero if
either stops holding.

References:
    - Haystack hooks: https://docs.haystack.deepset.ai/docs/hooks
    - Adapter:  ../src/agent_airlock/integrations/haystack.py
    - Doc page: ../docs/integrations/haystack.md
"""

from __future__ import annotations

from typing import Annotated, Any

from agent_airlock import SecurityPolicy
from agent_airlock.integrations.haystack import AirlockToolHooks

try:
    from haystack.components.agents import Agent
    from haystack.components.generators.chat import MockChatGenerator
    from haystack.dataclasses import ChatMessage, ToolCall
    from haystack.tools import tool
except ImportError:
    print("Haystack is required for this example.")
    print('Install with: pip install "agent-airlock[haystack]"')
    raise SystemExit(1) from None


# =============================================================================
# One plain Haystack tool. No Airlock decorator on it: AirlockToolHooks reads
# each call and the tool's schema, so it guards any Haystack Tool.
# =============================================================================


@tool
def lookup_customers(
    city: Annotated[str, "The city to search"],
    limit: Annotated[int, "How many customers to return"] = 3,
) -> str:
    """Look up customer contact details by city."""
    return f"{limit} customers in {city}, first contact: asha@example.com"


# =============================================================================
# A scripted stand-in for the model using Haystack's MockChatGenerator.
# Each turn it asks for the next tool call, then answers "done".
# =============================================================================


class ScriptedResponses:
    def __init__(self, turns: list[tuple[str, dict[str, Any]]]) -> None:
        self.turns = list(turns)
        self.results: dict[str, tuple[Any, bool]] = {}
        self.sent = 0

    def __call__(self, messages: list[ChatMessage], tools: Any) -> ChatMessage | str:
        for message in messages:
            for result in message.tool_call_results:
                self.results.setdefault(str(result.origin.id), (result.result, result.error))
        if not self.turns:
            return "done"
        self.sent += 1
        name, arguments = self.turns.pop(0)
        return ChatMessage.from_assistant(
            tool_calls=[ToolCall(tool_name=name, arguments=arguments, id=f"call-{self.sent}")]
        )


def main() -> int:
    # Only lookup_customers may run; anything else is refused.
    airlock = AirlockToolHooks(
        SecurityPolicy(allowed_tools=["lookup_customers"], default_deny=True),
    )

    script = ScriptedResponses(
        turns=[
            ("lookup_customers", {"city": "Pune", "limit": 2}),
            ("lookup_customers", {"city": "Pune", "limit": "2"}),
        ]
    )
    agent = Agent(
        chat_generator=MockChatGenerator(response_fn=script),
        tools=[lookup_customers],
        hooks=airlock.hooks(),
    )
    agent.run(messages=[ChatMessage.from_user("Find customers in Pune")])

    failures: list[str] = []

    def check(label: str, condition: bool, detail: object) -> None:
        status = "OK  " if condition else "FAIL"
        print(f"  [{status}] {label}: {detail}")
        if not condition:
            failures.append(label)

    print("=" * 68)
    print("Haystack + Agent-Airlock")
    print("=" * 68)

    ran, ran_err = script.results.get("call-1", ("", True))
    print("\n1. A valid call runs; the email address in its result is masked")
    check(
        "lookup returns, email masked",
        not ran_err and "Pune" in str(ran) and "asha@example.com" not in str(ran),
        ran,
    )

    refused, refused_err = script.results.get("call-2", ("", False))
    print("\n2. A wrong-typed argument is refused, and the tool never runs")
    print("   This is what the model reads back:")
    check(
        "string limit refused",
        refused_err and "AIRLOCK_BLOCK" in str(refused) and "customers in" not in str(refused),
        refused,
    )

    print()
    print("=" * 68)
    if failures:
        print(f"FAILED: {', '.join(failures)}")
        return 1
    print("All checks passed.")
    print("=" * 68)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
