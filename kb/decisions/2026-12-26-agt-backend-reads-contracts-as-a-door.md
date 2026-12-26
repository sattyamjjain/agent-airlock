---
date: 2026-12-26
decided_by: Claude session, under Sattyam Jain's ruling to run the backend on 1.3.10's context handling
recorded_by: Sattyam Jain
area: framework-adapters
status: accepted
source: session 2026-12-26, the Agent Governance Toolkit backend rebased onto 1.3.13
---
The Agent Governance Toolkit backend runs `ToolCallGate` as the hook adapters do since
1.3.10, inside the run of the `AirlockContext` around the evaluation, and reads what only a
tool's schema can carry as a door reads it:

- A contract's `pattern` is read as ECMA-262 reads it and as pydantic does, and a value
  must match both (`ToolCallGate(ecma_patterns=True)`). The hook adapters keep pydantic's
  reading only because their schema is the one pydantic made from a Python tool
  ([why](2026-12-21-door-patterns-read-as-ecma-262.md)); the backend's contracts are JSON
  Schemas written for any validator, and the build-time check already read them as
  ECMA-262, so a call could be admitted under a reading the contract was not built under.
- `data_flow_policy` is refused (`DoorPolicyError` at build, `door_policy_unapplied` per
  call from a resolver) and `capability_policy` is logged as not applied
  (`ToolCallGate(sees_declarations=False)`). The backend never holds the tool's function,
  so no `@source`, `@sink` or `@requires` can reach the check: after the rebase, with the
  hook adapters' setting, a `data_flow_policy` admitted every call.
- Every refusal halts the run as the `RunGuard` says, whatever step made it: the
  engine's (`ToolCallGate.halt_on_refusal` after a deny: a refusal at step 0.6 or 1,
  before the policy check resolved a policy, halts as under `@Airlock` with the policy
  given as is, and so does `door_policy_unapplied`, a `policy_indeterminate`) and the
  backend's own. An evaluation that is not
  a tool call (`agt_not_a_tool_call`) halts as `policy_violation`, as an AuthZEN action a
  door does not decide; a context the backend cannot read and a failed check halt as
  `policy_indeterminate`. A honeypot's answer (`door_not_admitted`) does not say which
  refusal it answered: the engine's proxy halted on one made at or after the policy check,
  and the backend halts as for a refusal with no reason, so the run of an
  `irreversible_tools` match halts whatever step refused it, and its record halts nothing
  again (`ToolCallGate.record(halts=False)`): halting it as `policy_indeterminate` would
  halt where `@Airlock` does not.
- The 2026-12-20 refusal of a policy with an `effect_guard` stays (the backend has no
  result to store) and is checked in the engine's own policy resolution
  (`_BackendEngine._resolve`, through `ToolCallGate(engine_type=)`), never by wrapping the
  resolver: a wrapped `PolicyFile` was no longer read one load per check, so a reload
  during a check could pair one load's policy with the next load's `[airlock]` table, and
  a policy given as is that gained an `effect_guard` after the build was never checked
  again. The check raises only inside the backend's check, so a refusal's halt reads the
  policy's `RunGuard`.

The toolkit's context names no session, so a call with no `AirlockContext` around it
belongs to no run and a policy with a `RunGuard` refuses it, as under `@Airlock`.
