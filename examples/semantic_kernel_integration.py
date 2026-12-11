"""Semantic Kernel + Agent-Airlock: check every function call the model makes.

Runnable end to end with **no API key and no network**. It builds a real
Semantic Kernel ``Kernel`` and ``ChatCompletionAgent``, adds
``AirlockKernelFilter`` to the kernel, and swaps the model for a small
scripted chat service that asks for two function calls. Semantic Kernel's own
function-calling loop runs everything else, so what is printed is what a real
model would be sent back.

Run it:

    pip install "agent-airlock[semantic-kernel]"
    python examples/semantic_kernel_integration.py

Expected: the first call runs, with the email address in its result masked;
the second call (a string where the function takes an integer) is refused
before the function runs, and the refusal is printed. The script exits
non-zero if either stops holding.

References:
    - Semantic Kernel filters: https://learn.microsoft.com/en-us/semantic-kernel/concepts/enterprise-readiness/filters
    - Adapter:  ../src/agent_airlock/integrations/semantic_kernel.py
    - Doc page: ../docs/integrations/semantic-kernel.md
"""

from __future__ import annotations

import asyncio
from typing import Annotated, Any

from agent_airlock import SecurityPolicy
from agent_airlock.integrations.semantic_kernel import AirlockKernelFilter

try:
    from pydantic import Field
    from semantic_kernel import Kernel
    from semantic_kernel.agents import ChatCompletionAgent
    from semantic_kernel.connectors.ai.chat_completion_client_base import (
        ChatCompletionClientBase,
    )
    from semantic_kernel.contents import (
        AuthorRole,
        ChatMessageContent,
        FunctionCallContent,
        FunctionResultContent,
    )
    from semantic_kernel.functions import kernel_function
except ImportError:
    print("Semantic Kernel is required for this example.")
    print('Install with: pip install "agent-airlock[semantic-kernel]"')
    raise SystemExit(1) from None


# =============================================================================
# One plain Semantic Kernel plugin. No Airlock decorator on it: the filter
# reads each call and the function's metadata, so it guards any plugin.
# =============================================================================


class Customers:
    @kernel_function(description="Look up a customer's contact details by city.")
    def lookup(
        self,
        city: Annotated[str, "The city to search"],
        limit: Annotated[int, "How many customers to return"] = 3,
    ) -> str:
        return f"{limit} customers in {city}, first contact: asha@example.com"


# =============================================================================
# A scripted stand-in for the model. Each turn it asks for the next call, then
# answers "done". It also records what Semantic Kernel sends back for each call.
# =============================================================================


class ScriptedService(ChatCompletionClientBase):
    SUPPORTS_FUNCTION_CALLING = True
    calls: list[dict[str, Any]] = Field(default_factory=list)
    results: dict[str, Any] = Field(default_factory=dict)
    sent: int = 0

    async def _inner_get_chat_message_contents(
        self, chat_history: Any, settings: Any
    ) -> list[ChatMessageContent]:
        for message in chat_history.messages:
            for item in message.items:
                if isinstance(item, FunctionResultContent):
                    self.results.setdefault(str(item.id), item.result)
        if not self.calls:
            return [ChatMessageContent(role=AuthorRole.ASSISTANT, content="done")]
        self.sent += 1
        call = FunctionCallContent(
            id=f"call-{self.sent}", name="Customers-lookup", arguments=self.calls.pop(0)
        )
        return [ChatMessageContent(role=AuthorRole.ASSISTANT, items=[call])]


def main() -> int:
    # Only Customers-lookup may run; anything else is refused.
    policy = SecurityPolicy(allowed_tools=["Customers-lookup"], default_deny=True)

    kernel = Kernel()
    kernel.add_plugin(Customers(), "Customers")
    # Add it after your other filters: the last one added is closest to the function.
    AirlockKernelFilter(policy).register(kernel)

    # The model asks for two calls, one turn each: a good one, then one with
    # "limit" as a string, where the function takes an integer.
    service = ScriptedService(
        ai_model_id="scripted",
        calls=[{"city": "Pune", "limit": 2}, {"city": "Pune", "limit": "2"}],
    )
    agent = ChatCompletionAgent(service=service, kernel=kernel, name="support")

    async def run() -> None:
        # Each turn is one model reply; the second reply carries the second call.
        await agent.get_response(messages="Find customers in Pune")
        await agent.get_response(messages="Find them again")

    asyncio.run(run())

    failures: list[str] = []

    def check(label: str, condition: bool, detail: object) -> None:
        status = "OK  " if condition else "FAIL"
        print(f"  [{status}] {label}: {detail}")
        if not condition:
            failures.append(label)

    print("=" * 68)
    print("Semantic Kernel + Agent-Airlock")
    print("=" * 68)

    ran = str(service.results.get("call-1", ""))
    print("\n1. A valid call runs; the email address in its result is masked")
    check(
        "lookup returns, email masked",
        "Pune" in ran and "asha@example.com" not in ran,
        ran,
    )

    refused = str(service.results.get("call-2", ""))
    print("\n2. A wrong-typed argument is refused, and the function never runs")
    print("   This is what the model reads back:")
    check(
        "string limit refused",
        refused.startswith("AIRLOCK_BLOCK") and "customers in" not in refused,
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
