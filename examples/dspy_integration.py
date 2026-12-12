"""DSPy + Agent-Airlock: check every tool call a ReAct agent makes.

Runnable end to end with **no API key and no network**. It wraps plain Python
functions with ``AirlockDSPyTools``, passes them to ``dspy.ReAct``, and uses
DSPy's own ``DummyLM`` to ask for two tool calls. DSPy's own tool-calling loop
runs everything else, so what is printed is what a real LM would be sent back.

Run it:

    pip install "agent-airlock[dspy]"
    python examples/dspy_integration.py

Expected: the first call runs, with the email address in its result masked;
the second call (a string where the tool takes an integer) is refused before
the tool runs, and the refusal is printed. The script exits non-zero if
either stops holding.

References:
    - DSPy tools & ReAct: https://dspy.ai/current/getting-started/react-and-tools/
    - Adapter:  ../src/agent_airlock/integrations/dspy.py
    - Doc page: ../docs/integrations/dspy.md
"""

from __future__ import annotations

from agent_airlock import SecurityPolicy
from agent_airlock.integrations.dspy import AirlockDSPyTools

try:
    import dspy
    from dspy.utils import DummyLM
except ImportError:
    print("DSPy is required for this example.")
    print('Install with: pip install "agent-airlock[dspy]"')
    raise SystemExit(1) from None


# =============================================================================
# One plain Python function. AirlockDSPyTools wraps it into a guarded dspy.Tool
# so every ReAct call is decided before execution.
# =============================================================================


def lookup_customers(city: str, limit: int = 3) -> str:
    """Look up customer contact details by city."""
    return f"{limit} customers in {city}, first contact: asha@example.com"


def main() -> int:
    # Only lookup_customers may run; anything else is refused.
    airlock = AirlockDSPyTools(
        SecurityPolicy(allowed_tools=["lookup_customers"], default_deny=True),
    )
    tools = airlock.wrap_tools([lookup_customers])

    turns = [
        {
            "next_thought": "look up customers with valid integer limit",
            "tool_calls": {
                "tool_calls": [
                    {"name": "lookup_customers", "args": {"city": "Pune", "limit": 2}}
                ]
            },
        },
        {
            "next_thought": "try again with wrong-typed string limit",
            "tool_calls": {
                "tool_calls": [
                    {"name": "lookup_customers", "args": {"city": "Pune", "limit": "2"}}
                ]
            },
        },
        {
            "next_thought": "finish",
            "tool_calls": {"tool_calls": [{"name": "submit", "args": {"answer": "done"}}]},
        },
    ]

    react = dspy.ReAct("question -> answer", tools=tools)
    with dspy.context(lm=DummyLM(turns)):
        prediction = react(question="Find customers in Pune")

    results = []
    for event in prediction.history.messages:
        for result in event["tool_calls"].tool_call_results.tool_call_results:
            if result.name != "submit":
                results.append(result)

    failures: list[str] = []

    def check(label: str, condition: bool, detail: object) -> None:
        status = "OK  " if condition else "FAIL"
        print(f"  [{status}] {label}: {detail}")
        if not condition:
            failures.append(label)

    print("=" * 68)
    print("DSPy + Agent-Airlock")
    print("=" * 68)

    ran = str(results[0].value) if len(results) > 0 else ""
    ran_err = results[0].is_error if len(results) > 0 else True
    print("\n1. A valid call runs; the email address in its result is masked")
    check(
        "lookup returns, email masked",
        not ran_err and "Pune" in ran and "asha@example.com" not in ran,
        ran,
    )

    refused = str(results[1].value) if len(results) > 1 else ""
    refused_err = results[1].is_error if len(results) > 1 else False
    print("\n2. A wrong-typed argument is refused, and the tool never runs")
    print("   This is what the model reads back:")
    check(
        "string limit refused",
        refused_err and "AIRLOCK_BLOCK" in refused and "customers in" not in refused,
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
