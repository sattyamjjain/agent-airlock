"""Compare a shadow policy with the same policy in enforcing mode.

The allowlist deliberately omits ``send_message``. Shadow mode records the
policy refusal and still runs the tool, while enforcing mode returns the
structured ``policy_violation`` response. The audit log is temporary so the
example works from any working directory without leaving a file behind.
"""

from __future__ import annotations

import tempfile
from pathlib import Path
from typing import Literal

from agent_airlock import Airlock, AirlockConfig, SecurityPolicy
from agent_airlock.audit_summary import iter_audit_records, summarize_audit_log


def send_message(recipient: str, message: str) -> str:
    """Return the result of a tool call that the policy would refuse."""
    return f"sent {message!r} to {recipient}"


def _policy(enforcement: Literal["enforce", "shadow"]) -> SecurityPolicy:
    """Build the same allowlist policy in the requested enforcement mode."""
    return SecurityPolicy(
        allowed_tools=["read_file"],
        default_deny=True,
        enforcement=enforcement,
    )


def main() -> int:
    """Run the shadow and enforcing calls, then print their audit evidence."""
    with tempfile.NamedTemporaryFile(
        prefix="agent-airlock-shadow-", suffix=".jsonl", delete=False
    ) as audit_file:
        path = Path(audit_file.name)

    try:
        config = AirlockConfig(audit_log_path=path)
        shadow_send_message = Airlock(policy=_policy("shadow"), config=config)(send_message)
        enforced_send_message = Airlock(policy=_policy("enforce"), config=config)(send_message)

        shadow_result = shadow_send_message(recipient="Alice", message="hello")
        enforced_result = enforced_send_message(recipient="Alice", message="hello")

        records = list(iter_audit_records(path))
        shadow_record = next(record for record in records if record.get("blocked") is False)
        shadow_refusals = shadow_record["shadow_refusals"]
        shadow_summary = summarize_audit_log(path)["shadow"]

        print(f"shadow result: {shadow_result}")
        print(f"enforced result: {enforced_result}")
        print(f"audit shadow_refusals: {shadow_refusals}")
        print(f"summarize_audit_log(path)['shadow']: {shadow_summary}")

        if shadow_result != "sent 'hello' to Alice":
            return 1
        if not isinstance(enforced_result, dict):
            return 1
        if enforced_result.get("block_reason") != "policy_violation":
            return 1
        if shadow_refusals[0]["layer"] != "2:policy":
            return 1
        if shadow_summary["calls"] != 1 or shadow_summary["by_layer"] != {"2:policy": 1}:
            return 1
        return 0
    finally:
        path.unlink(missing_ok=True)


if __name__ == "__main__":
    raise SystemExit(main())
