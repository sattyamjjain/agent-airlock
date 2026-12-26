---
date: 2026-12-26
decided_by: Claude session
recorded_by: Claude session
area: framework-adapters
status: accepted
source: session 2026-12-26, the Agent Governance Toolkit backend rebased onto 1.3.13 (W5)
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
- The backend's own refusals halt the run as a door's do (1.3.10): an evaluation that is
  not a tool call (`agt_not_a_tool_call`) halts as `policy_violation`, as an AuthZEN action
  a door does not decide; a context the backend cannot read and a failed check halt as
  `policy_indeterminate`. The record of a honeypot's answer (`door_not_admitted`) halts
  nothing again, since the engine's `@Airlock` proxy already halted on the refusal it
  answered (`ToolCallGate.record(halts=False)`). A resolver whose policy sets an
  `effect_guard` raises only inside the backend's check, so the refusal reads that
  policy's `RunGuard`.

The 2026-12-20 refusal of a policy with an `effect_guard` was checked again on 1.3.10's
engine and stays: a `ToolCallGate` check under an explicit `tool_call_id` still commits the
engine's stand-in result under that bare id in the policy's store, and a check under only a
`tool_call_scope` id records nothing, so admitting the policy would give no at-most-once
dispatch through the backend.

The toolkit's context names no session, so a call with no `AirlockContext` around it
belongs to no run and a policy with a `RunGuard` refuses it, as under `@Airlock`.
