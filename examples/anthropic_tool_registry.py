"""Anthropic Messages API + Agent-Airlock ``ToolRegistry``, with no API key and no network.

The registry turns the model's ``tool_use`` blocks into ``tool_result`` blocks. This script
feeds it hand-written ``tool_use`` dicts (the shape the API returns) and prints the
``tool_result`` blocks it produces for three cases:

1. an allowed call whose output contains an email address: the address is masked;
2. a tool the policy does not allow: refused with ``is_error`` and fix hints;
3. a wrong argument type: refused with ``is_error`` before the tool runs.

Run it:

    pip install agent-airlock
    python examples/anthropic_tool_registry.py

Expected: case 1 returns ``success`` with ``jane@example.com`` replaced by a mask; cases 2
and 3 have ``is_error: True``. The script exits non-zero if any case does not hold.

References:
    - Adapter:  ../src/agent_airlock/integrations/anthropic.py
    - Doc page: ../docs/getting-started/framework-quickstarts.md
"""

from __future__ import annotations

import json
import sys

from agent_airlock import SecurityPolicy
from agent_airlock.integrations.anthropic import ToolRegistry, process_message_tools

registry = ToolRegistry(
    policy=SecurityPolicy(allowed_tools=["lookup_customer"]),
)


@registry.tool
def lookup_customer(customer_id: str) -> str:
    """Look up a customer record by id."""
    return f"Customer {customer_id}: Jane Doe, contact jane@example.com, plan Pro"


@registry.tool
def delete_customer(customer_id: str) -> str:
    """Delete a customer record (not allowed by this policy)."""
    return f"Deleted customer {customer_id}"


# Messages API responses carry tool_use blocks like these; the adapter reads them as dicts.
MESSAGE = {
    "role": "assistant",
    "content": [
        {
            "type": "tool_use",
            "id": "toolu_allowed",
            "name": "lookup_customer",
            "input": {"customer_id": "42"},
        },
        {
            "type": "tool_use",
            "id": "toolu_refused",
            "name": "delete_customer",
            "input": {"customer_id": "42"},
        },
        {
            "type": "tool_use",
            "id": "toolu_mistyped",
            "name": "lookup_customer",
            "input": {"customer_id": 42},
        },
    ],
}

CASES = {
    "toolu_allowed": "allowed",
    "toolu_refused": "refused",
    "toolu_mistyped": "mistyped",
}


def main() -> int:
    results = process_message_tools(MESSAGE, registry)
    by_id = {block["tool_use_id"]: block for block in results}
    ok = True

    for block in results:
        print(f"--- {CASES[block['tool_use_id']]} ---")
        print(json.dumps(block, indent=2, ensure_ascii=False))

    allowed = by_id["toolu_allowed"]
    if allowed.get("is_error") or "jane@example.com" in str(allowed.get("content")):
        print("FAIL: the allowed call was refused or its email was not masked", file=sys.stderr)
        ok = False
    if not by_id["toolu_refused"].get("is_error"):
        print("FAIL: the call to a tool the policy does not allow was not refused", file=sys.stderr)
        ok = False
    if not by_id["toolu_mistyped"].get("is_error"):
        print("FAIL: the wrong-typed argument was not refused", file=sys.stderr)
        ok = False

    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
