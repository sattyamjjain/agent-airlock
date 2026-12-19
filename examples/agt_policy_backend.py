"""Airlock's argument contract inside Microsoft's Agent Governance Toolkit, as a policy backend.

An example, not a shipped adapter: nothing under ``src/`` imports the toolkit, and nothing
here is supported beyond running as written.

The toolkit's ``agent_os.policies.PolicyEvaluator`` takes extra policy backends through
``add_backend()``. Tutorial 08 at v5.0.0 documents the shape ("The ExternalPolicyBackend
Protocol"): an object with a ``name`` property and ``evaluate(context) ->
BackendDecision``. The tutorial also says when one runs: backends are consulted when no
YAML rule matches. A YAML rule that matches the call decides it, and this backend is then
never asked.

The backend below holds one typed signature per tool. For each call it sends the call's
``arguments`` through ``@Airlock`` wrapped around that signature, with unknown arguments
refused. A wrong type, a value outside the declared bound or an argument the tool does not
declare is denied before the toolkit lets the real tool run. The stand-in bodies never do
the tool's work: they return a marker, so the backend knows the contract held.

Run it where both are installed. ``benchmarks/vs_agt/requirements-agt.txt`` pins the
toolkit by hash; install that into a throwaway environment, then put this checkout's
``src`` on ``PYTHONPATH``::

    PYTHONPATH=src python examples/agt_policy_backend.py
"""

from __future__ import annotations

import sys
from collections.abc import Callable, Mapping
from typing import Annotated, Any

from pydantic import Field

from agent_airlock import Airlock, AirlockConfig, UnknownArgsMode

try:
    from agent_os.policies import PolicyEvaluator
    from agent_os.policies.backends import BackendDecision
except ImportError:
    print(
        "This example needs agent-governance-toolkit-core 5.0.0: install "
        "benchmarks/vs_agt/requirements-agt.txt into a throwaway environment."
    )
    sys.exit(1)

CONTRACT_HELD = "airlock-contract-held"


# The contract: one typed signature per tool. The bodies only report that they were reached.
def transfer(account: str, amount: Annotated[int, Field(gt=0)]) -> str:
    return CONTRACT_HELD


def read_file(path: str) -> str:
    return CONTRACT_HELD


class AirlockContractBackend:
    """A toolkit policy backend that admits a call only if its arguments meet the contract."""

    def __init__(self, contracts: Mapping[str, Callable[..., str]]) -> None:
        config = AirlockConfig(unknown_args=UnknownArgsMode.BLOCK, enable_audit_log=False)
        self._guarded = {tool: Airlock(config=config)(fn) for tool, fn in contracts.items()}

    @property
    def name(self) -> str:
        return "airlock-contract"

    def _decision(self, allowed: bool, reason: str, error: str | None = None) -> Any:
        return BackendDecision(
            allowed=allowed,
            action="allow" if allowed else "deny",
            reason=reason,
            backend=self.name,
            error=error,
        )

    def evaluate(self, context: dict[str, Any]) -> Any:
        tool = context.get("tool_name")
        guarded = self._guarded.get(str(tool))
        if guarded is None:
            return self._decision(False, f"no argument contract for tool {tool!r}")
        arguments = context.get("arguments", {})
        if not isinstance(arguments, Mapping):
            return self._decision(False, "the call's arguments are not a mapping")
        try:
            result = guarded(**arguments)
        except Exception as exc:  # noqa: BLE001 - an error is reported, and the toolkit denies
            return self._decision(False, "the contract could not be checked", error=repr(exc))
        if result == CONTRACT_HELD:
            return self._decision(True, "the arguments meet the contract")
        reason = result.get("error", "refused") if isinstance(result, dict) else "refused"
        return self._decision(False, str(reason))


def main() -> int:
    evaluator = PolicyEvaluator()  # no YAML rules, so every call reaches the backend
    evaluator.add_backend(AirlockContractBackend({"transfer": transfer, "read_file": read_file}))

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
        decision = evaluator.evaluate({"tool_name": tool, "arguments": arguments})
        verdict = "allow" if decision.allowed else "deny"
        print(f"{verdict:5}  {tool}({arguments})")
        print(f"       {decision.reason}")
        wrong += decision.allowed is not expected
    print(f"\n{len(calls) - wrong} of {len(calls)} decisions as expected")
    return 1 if wrong else 0


if __name__ == "__main__":
    sys.exit(main())
