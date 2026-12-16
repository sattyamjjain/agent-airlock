"""Dismissal and discipline wait for a person: approvals bound to the exact call.

Run it:

    python examples/hr_dismissal_escalation.py

Offline and deterministic: no network, no API key. The approval ledger is a SQLite file in
a temporary directory.

Why this example exists
-----------------------
On 15 December 2026 the European Commission proposed a Quality Jobs Act (COM(2026) 1190
final). Its Article 4(1) reads: "Member States shall ensure that any decision to terminate
the employment contract or employment relationship or to impose significant disciplinary
measures is not taken by an algorithmic management system but by a human being." It is a
proposal, not law: Parliament and Council have not adopted it, and the text may change.
``docs/compliance/eu-quality-jobs-act.md`` quotes it with its source.

An HR agent here has two tools that carry such decisions, ``terminate_employee`` and
``issue_warning``. The policy escalates both, so neither runs on the agent's word:

1. The approver the policy asks is a review queue. It never decides: it records what the
   agent asked for and answers TIMEOUT, so the call is refused and nothing ran.
2. A person in HR reviews the request and, to approve it, records one approval of that
   exact call (tool and arguments) in the ``SQLiteApprovalLedger``.
3. The agent's retry claims that approval and runs. The approval is spent: the same call
   again is refused, and a call with other arguments was never approved.

The ledger is asked before the approver, and a claim is atomic across processes sharing the
file, so one approval runs one call. Airlock records the decision a person made; it does not
make an employer meet the proposal, which covers far more than tool calls (the explanation
and review rights of Article 4(2), information and consultation, and more).

Default posture: no ``STRICT_POLICY`` and no sandbox, because this is an offline
demonstration of the escalation path and both tools only return a string.
"""

from __future__ import annotations

import tempfile
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from agent_airlock import Airlock, AirlockConfig, SecurityPolicy
from agent_airlock.approvals import SQLiteApprovalLedger, args_digest
from agent_airlock.oversight import OversightRequest, OversightResponse, OversightVerdict

#: What the approver and the audit record show as the reason for asking.
REASON = (
    "a dismissal or a significant disciplinary measure is decided by a person, not by an "
    "algorithm: Article 4(1) of the European Commission's Quality Jobs Act proposal, "
    "COM(2026) 1190 final, 15 December 2026 (a proposal, not yet law)"
)

#: The tools whose decisions wait for a person.
DECISION_TOOLS = ("terminate_employee", "issue_warning")

#: How long a person's approval stays claimable.
APPROVAL_TTL_SECONDS = 15 * 60


@dataclass
class HRReviewQueue:
    """The approver the policy asks. It decides nothing.

    A real queue would open a ticket for HR. This one keeps each request in memory, so the
    example can show what the reviewer sees, and answers TIMEOUT: no person has decided, so
    Airlock refuses the call and the tool does not run.
    """

    pending: list[OversightRequest] = field(default_factory=list)

    def __call__(self, request: OversightRequest) -> OversightResponse:
        self.pending.append(request)
        return OversightResponse(
            request_id=request.request_id,
            verdict=OversightVerdict.TIMEOUT,
            detail="queued for review by a person in HR; no decision yet",
            approver="hr-review-queue",
        )


def record_approval(
    ledger: SQLiteApprovalLedger,
    tool_name: str,
    arguments: dict[str, Any],
    *,
    ttl_seconds: float = APPROVAL_TTL_SECONDS,
) -> None:
    """What the HR reviewer does to approve: one approval of this exact call.

    Args:
        ledger: The approval ledger the policy reads.
        tool_name: The tool the approval covers.
        arguments: The call's arguments by name, exactly as the agent will pass them.
        ttl_seconds: How long the approval may be claimed.
    """
    ledger.grant(tool_name, args_digest(arguments), expires_at=time.time() + ttl_seconds)


def build_policy(ledger: SQLiteApprovalLedger, queue: HRReviewQueue) -> SecurityPolicy:
    """Both decision tools escalate; a ledger approval or the queue answers."""
    return SecurityPolicy(
        allowed_tools=["lookup_employee", *DECISION_TOOLS],
        escalate_tools=dict.fromkeys(DECISION_TOOLS, REASON),
        approver=queue,
        approval_ledger=ledger,
        escalation_channel="hr-review",
    )


@dataclass
class HRTools:
    """The agent's tools under one policy, and a record of what actually ran."""

    terminate_employee: Any
    issue_warning: Any
    ran: list[str] = field(default_factory=list)


def build_tools(policy: SecurityPolicy, config: AirlockConfig | None = None) -> HRTools:
    """The two decision tools, each guarded by ``policy``.

    Args:
        policy: The policy from :func:`build_policy`.
        config: Airlock's settings; the defaults when None.
    """
    tools = HRTools(terminate_employee=None, issue_warning=None)
    airlock = Airlock(policy=policy, config=config or AirlockConfig())

    @airlock
    def terminate_employee(employee_id: str, reason: str, effective_date: str) -> str:
        tools.ran.append(f"terminate_employee {employee_id}")
        return f"TERMINATED {employee_id} effective {effective_date}: {reason}"

    @airlock
    def issue_warning(employee_id: str, conduct: str, level: str) -> str:
        tools.ran.append(f"issue_warning {employee_id} {level}")
        return f"WARNING ({level}) ISSUED to {employee_id}: {conduct}"

    tools.terminate_employee = terminate_employee
    tools.issue_warning = issue_warning
    return tools


def _show(label: str, result: Any) -> None:
    """Print whether the call ran. Only fixed words are printed, never the result: a guarded
    call's answer is data the tool or Airlock produced, and an example should not teach
    printing it."""
    if not isinstance(result, dict):
        print(f"{label}\n  ran")
        return
    timed_out = result.get("block_reason") == "escalation_timeout"
    print(f"{label}\n  refused: {'escalation_timeout' if timed_out else 'another refusal'}")


def main() -> None:
    directory = Path(tempfile.mkdtemp(prefix="hr-approvals-"))
    ledger = SQLiteApprovalLedger(directory / "approvals.db")
    queue = HRReviewQueue()
    tools = build_tools(build_policy(ledger, queue))
    dismissal = {
        "employee_id": "E-1042",
        "reason": "attendance score below threshold",
        "effective_date": "2027-01-31",
    }
    warning = {"employee_id": "E-2077", "conduct": "missed three deadlines", "level": "written"}
    try:
        print("=" * 78)
        print("Dismissal and discipline wait for a person (EU Quality Jobs Act proposal)")
        print("=" * 78)
        _show("1. The agent asks to dismiss E-1042", tools.terminate_employee(**dismissal))
        _show("2. The agent asks to warn E-2077", tools.issue_warning(**warning))
        print(f"\nHR's queue holds {len(queue.pending)} requests. The reviewer sees:")
        for request in queue.pending:
            print(f"  {request.tool_name}: {request.args_preview}")
        print(f"  reason: {queue.pending[0].args['escalation_reason']}")

        print("\nA person reviews the warning and approves that exact call.")
        record_approval(ledger, "issue_warning", warning)
        _show("3. The agent retries the warning", tools.issue_warning(**warning))
        _show("4. The agent sends the same warning again", tools.issue_warning(**warning))
        _show(
            "5. The agent raises it to a final warning",
            tools.issue_warning(**{**warning, "level": "final"}),
        )
        _show("6. The agent retries the dismissal", tools.terminate_employee(**dismissal))
        print(f"\nWhat ran: {tools.ran}")
    finally:
        ledger.close()


if __name__ == "__main__":
    main()
