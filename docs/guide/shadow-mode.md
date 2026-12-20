# Shadow mode

Shadow mode runs a policy without enforcing it. Each refusal its gates would make is
recorded and the call runs, so you can see what a new policy would block before it blocks
anything.

```python
from agent_airlock import Airlock, AirlockConfig, SecurityPolicy

candidate = SecurityPolicy(
    allowed_tools=["read_file", "search"],
    default_deny=True,
    rate_limits={"search": "100/hour"},
    enforcement="shadow",
)


@Airlock(policy=candidate, config=AirlockConfig(audit_log_path="airlock_audit.json"))
def send_email(to: str, body: str) -> str: ...
```

`send_email` runs, and its audit record says what the policy would have done:

```json
{"tool_name": "send_email", "blocked": false,
 "shadow_refusals": [{"layer": "2:policy", "block_reason": "policy_violation",
                      "rule_id": "tool_not_allowed", "policy_layer": "policy"}]}
```

## Where it shows

- **The audit record**: `shadow_refusals`, one entry per refusal in call-path order, each
  with the step (`layer`), `block_reason`, `rule_id` and `policy_layer`. A call with none
  has no such key, so other records keep their bytes.
- **The decision record**: `verdict` is `"warn"` (not `"allow"` or `"block"`), with the same
  `shadow_refusals`.
- **`on_blocked`**: called for each shadowed refusal with `info["shadow"] = True` and that
  refusal's own `block_reason`. An enforced refusal's call carries no `shadow` key.
- **`airlock audit summarize`**: a `shadow` block counts the calls, and their refusals by
  reason, rule and step.

Each later gate still runs after a shadowed refusal, so one call can record several, and
every call guard runs and records rather than the first that refuses.

## What is never shadowed

Shadow mode does not record these; they refuse as they would under `"enforce"`:

| Step or reason | Why |
| --- | --- |
| Steps 0 to 1 (kill switch, startup hooks, token audience, halt latch, ghost arguments) | they run before there is a policy |
| 2.1 delegation ceiling, and any refusal a delegation chain's policy makes (2.2's post-quantum requirement) | a child's mode cannot relax its parent's policy |
| 2.3 run-guard loops, and a halted run | they stop a runaway run |
| 3 filesystem paths, 4 capabilities and the sandbox requirement, 4.5 argument leases, 5 endpoints | they are the config's gates, not the policy's: a policy cannot waive them |
| the approval binding (arguments changed while the approver decided) | the approval was for other arguments |
| 6.5 at-most-once dispatch | a replayed side effect cannot be undone |
| a frozen policy that was changed | the change could be the switch to shadow mode itself |
| an approver's denial or timeout | a person decided |
| a [quarantine](../cli/quarantine.md) (a call guard's `quarantined` refusal) | it is containment, like the kill switch: the agent, run or tool stays out of service until it is released or the quarantine expires |
| `policy_indeterminate` (a gate that could not decide), and input a gate could not read (nested too deeply, self-containing, an unreadable shape, and since 1.3.8 a URL whose host no check can read) | nothing decided |
| a step-2 denial of a tool an approver would be asked about (`escalate_tools`, or an irreversible tool under `EffectGuard(require_approval_for_irreversible=True)`) | step 2 denies before it weighs the escalation, so shadowing the denial would skip the approver |
| validation errors and sandbox failures | the tool cannot run as called |

An escalation with no approver to ask (`escalation_required`) is shadowed; one with an
approver still asks it.

## Per-guard shadow and warn modes

A single guard can shadow inside an enforcing policy:
`GuardBinding(guard, mode="shadow")`, or a preset's `attach(policy, mode="shadow")`. A gate
configured to warn records its findings the same way under any policy: `ToolArgSinkGuard`
and `SequenceGuard` with `mode="warn"` / `action="warn"`, `ActionContradictionGate` with
`action="warn"`, and an `AmplificationBudget` with `action="warn"`.

## Moving to enforce

`enforcement` joins the frozen policy digest when it is `"shadow"`, so switching a frozen
policy between modes is a policy change. Under delegation, a child of an enforcing parent
must enforce. When the shadow records show only the refusals you expect, set
`enforcement="enforce"` (the default) or drop the field from your
[policy file](policy-file.md).
