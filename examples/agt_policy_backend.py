"""Airlock's argument contract inside Microsoft's Agent Governance Toolkit, as a policy backend.

The toolkit's ``agent_os.policies.PolicyEvaluator`` takes extra policy backends through
``add_backend()`` (tutorial 08 at v5.0.0). ``AirlockPolicyBackend``
(``agent_airlock.integrations.agt``, the ``[agt]`` extra) is one: it holds each tool's input
JSON Schema as its contract and denies a call whose arguments do not meet it. A wrong type, a value outside the declared
bound or an argument the tool does not declare is denied before the toolkit lets the real
tool run.

The evaluator asks a backend only when no YAML rule matches, so this example loads no YAML
rules. ``docs/integrations/agt.md`` says what else that means.

Install the extra (or ``benchmarks/vs_agt/requirements-agt.txt``, which pins the toolkit by
hash, into a throwaway environment with this checkout's ``src`` on ``PYTHONPATH``), then::

    python examples/agt_policy_backend.py
"""

from __future__ import annotations

import sys
from typing import Any

from agent_airlock import AirlockConfig, SecurityPolicy, UnknownArgsMode
from agent_airlock.integrations.agt import AirlockPolicyBackend

try:
    from agent_os.policies import PolicyEvaluator
except ImportError:
    print('This example needs the Agent Governance Toolkit: pip install "agent-airlock[agt]"')
    sys.exit(1)


# Each contract is the tool's input JSON Schema, as an MCP server lists it.
TRANSFER = {
    "type": "object",
    "properties": {
        "account": {"type": "string"},
        "amount": {"type": "integer", "exclusiveMinimum": 0},
    },
    "required": ["account", "amount"],
}
READ_FILE = {
    "type": "object",
    "properties": {"path": {"type": "string", "maxLength": 200}},
    "required": ["path"],
}


def main() -> int:
    backend = AirlockPolicyBackend(
        SecurityPolicy(allowed_tools=["transfer", "read_file"]),
        {"transfer": TRANSFER, "read_file": READ_FILE},
        config=AirlockConfig(unknown_args=UnknownArgsMode.BLOCK, enable_audit_log=False),
    )
    evaluator = PolicyEvaluator()  # no YAML rules, so every call reaches the backend
    evaluator.add_backend(backend)

    calls: list[tuple[str, dict[str, Any], bool]] = [
        ("transfer", {"account": "acct-1", "amount": 100}, True),
        ("transfer", {"account": "acct-1", "amount": "100"}, False),  # a string for an int
        ("transfer", {"account": "acct-1", "amount": -1}, False),  # outside the bound
        ("transfer", {"account": "acct-1", "amount": 5, "force": True}, False),  # undeclared
        ("read_file", {"path": "reports/q3.txt"}, True),
        ("delete_path", {"path": "reports/q3.txt"}, False),  # no contract for the tool
    ]
    wrong = 0
    for tool, arguments, expected in calls:
        # The context the toolkit's own integrations build for a tool call.
        decision = evaluator.evaluate(
            {"action_type": "tool_call", "tool_name": tool, "tool_args": arguments}
        )
        verdict = "allow" if decision.allowed else "deny"
        print(f"{verdict:5}  {tool}({arguments})")
        print(f"       {decision.reason.splitlines()[0]}")
        wrong += decision.allowed is not expected
    print(f"\n{len(calls) - wrong} of {len(calls)} decisions as expected")
    return 1 if wrong else 0


if __name__ == "__main__":
    sys.exit(main())
