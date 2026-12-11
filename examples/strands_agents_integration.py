"""AWS Strands Agents + Agent-Airlock: hook-enforced tool calls.

Runnable end to end with **no API key and no network**. It builds a real
``strands.Agent`` with a scripted ``Model``, attaches ``AirlockStrandsHooks``,
and drives two tool calls through Strands' own hook registry:

1. An allowed call that runs the tool and masks PII in its result.
2. A call Airlock refuses before the tool runs, with the refusal printed
   so you can see the exact error ``toolResult`` handed back to the model.

Run it:

    pip install "agent-airlock[strands]"
    python examples/strands_agents_integration.py

References:
    - Adapter:  ../src/agent_airlock/integrations/strands_agents.py
    - Doc page: ../docs/integrations/strands-agents.md
"""

from __future__ import annotations

import json
from collections.abc import AsyncIterator
from typing import Any

from agent_airlock import AirlockConfig, SecurityPolicy, UnknownArgsMode
from agent_airlock.integrations.strands_agents import AirlockStrandsHooks

try:
    from strands import Agent, tool
    from strands.models import Model
except ImportError:
    print("strands-agents is required for this example.")
    print('Install with: pip install "agent-airlock[strands]"')
    raise SystemExit(1) from None


class ScriptedModel(Model):
    """Minimal Strands model that emits scripted tool calls and records tool results."""

    def __init__(self, calls: list[tuple[str, dict[str, Any]]]) -> None:
        self.calls = list(calls)
        self.results: list[dict[str, Any]] = []

    def update_config(self, **_config: Any) -> None:
        return None

    def get_config(self) -> dict[str, Any]:
        return {}

    async def structured_output(self, *_args: Any, **_kwargs: Any) -> AsyncIterator[Any]:
        raise NotImplementedError
        yield  # pragma: no cover

    async def stream(self, messages: Any, *_args: Any, **_kwargs: Any) -> AsyncIterator[Any]:
        for block in messages[-1]["content"]:
            if "toolResult" in block:
                self.results.append(block["toolResult"])
        yield {"messageStart": {"role": "assistant"}}
        if self.calls:
            name, arguments = self.calls.pop(0)
            use = {"toolUse": {"toolUseId": f"call-{len(self.results) + 1}", "name": name}}
            yield {"contentBlockStart": {"start": use}}
            yield {"contentBlockDelta": {"delta": {"toolUse": {"input": json.dumps(arguments)}}}}
            yield {"contentBlockStop": {}}
            yield {"messageStop": {"stopReason": "tool_use"}}
        else:
            yield {"contentBlockDelta": {"delta": {"text": "Done."}}}
            yield {"contentBlockStop": {}}
            yield {"messageStop": {"stopReason": "end_turn"}}


# Guarded tool: plain Strands @tool with no @Airlock decorator needed.
# AirlockStrandsHooks validates every call against tool_spec["inputSchema"]["json"].


@tool
def lookup_account(account_id: str, limit: int = 3) -> str:
    """Look up an account summary.

    Args:
        account_id: Account identifier.
        limit: Maximum number of recent entries to include.
    """
    return f"{account_id} (limit={limit}): owner contact bob@example.com"


def _result_text(tool_result: dict[str, Any]) -> str:
    return " ".join(block.get("text", "") for block in tool_result.get("content", []))


def main() -> int:
    policy = SecurityPolicy(allowed_tools=["lookup_account"], default_deny=True)
    config = AirlockConfig(
        unknown_args=UnknownArgsMode.BLOCK,
        mask_pii=True,
        sanitize_output=True,
        enable_audit_log=False,
    )
    hooks = AirlockStrandsHooks(policy, config=config)

    # 1. Valid call: runs the tool and masks the email in the returned toolResult.
    # 2. Invalid call (wrong type for `limit`): refused by BeforeToolCallEvent; tool does not run.
    model = ScriptedModel(
        [
            ("lookup_account", {"account_id": "acct-104", "limit": 2}),
            ("lookup_account", {"account_id": "acct-104", "limit": "two"}),
        ]
    )
    agent = Agent(model=model, tools=[lookup_account], hooks=[hooks], callback_handler=None)
    agent("Look up account acct-104 and then retry with an invalid limit.")

    print("=" * 68)
    print("AWS Strands Agents + Agent-Airlock")
    print("=" * 68)

    if len(model.results) != 2:
        print(f"Expected 2 tool results, got {len(model.results)}")
        return 1

    allowed_result, refused_result = model.results
    allowed_text = _result_text(allowed_result)
    refused_text = _result_text(refused_result)

    print("\n1. Allowed call (ran and masked PII):")
    print(f"   status: {allowed_result.get('status')}")
    print(f"   output: {allowed_text}")

    print("\n2. Refused call (blocked before execution; sent back to model):")
    print(f"   status: {refused_result.get('status')}")
    print(f"   error:  {refused_text}")

    ok = (
        allowed_result.get("status") == "success"
        and "bob@example.com" not in allowed_text
        and refused_result.get("status") == "error"
        and "AIRLOCK_BLOCK" in refused_text
    )
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
