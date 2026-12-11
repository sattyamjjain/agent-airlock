# Architecture

agent-airlock sits at the boundary where a model's tool call becomes code that runs. It
checks the call there, in the same process, before the tool runs, and checks the result
after. Everything below is one ordered pipeline; the other surfaces reuse it.

## The call path

`@Airlock` wraps a tool. Each call goes through three stages
(`agent_airlock/core.py`): the gates in `_pre_execution`, the call, then
`_post_execution`. The order is deliberate: the run's own protections first, then what
the arguments say, then what the call would cost.

| Step | What it checks |
| --- | --- |
| 0 | The fleet kill switch; then the interpreter's startup hooks (0.5), the OAuth token audience (0.6, off until set) and the run's halt latch (0.7) |
| 1 | Ghost arguments: parameters the model invented (refuse, or strip and log) |
| 2 | The policy for this caller: allow and deny lists, roles, time windows, rate limits, escalation to an approver. Then, in order: a delegated run's ceiling, the transport's key exchange, loops, source-to-sink data flow, tool-call sequences, contradicted actions, unsafe deserialization, shell syntax and package specs in arguments, secrets in arguments, shell commands by rule, call guards bound to the policy, and the run's amplification budget |
| 3 | Filesystem paths against the allowed roots and deny patterns |
| 4 | Capabilities the tool needs, and argument leases |
| 5 | Endpoints: schemes, private and metadata addresses, host allowlists |
| 6 | The per-model-tier budget, a changed call after approval, and at-most-once dispatch (6.5) |
| 7 | Strict Pydantic validation, then the tool runs, locally or in an E2B sandbox, inside the network airgap when one is set |
| 8 | The result: secrets and personal data masked, untrusted output flagged, the audit record written |

A refusal at any step is an `AirlockResponse` the model can read (`success: false`, a
`block_reason`, `fix_hints`), not an exception. The [policy engine](../guide/policy.md),
[call guards](../guide/guards.md) and [shadow mode](../guide/shadow-mode.md) pages cover
what runs at step 2; [argument roles](../guide/argument-roles.md) cover how steps 2.7 to 5
decide what an argument is.

## The other surfaces

The same pipeline runs behind every way in:

- **Framework adapters** (`agent_airlock/integrations/`) wrap a framework's tool objects
  (LangChain, PydanticAI, CrewAI, Google ADK, the Claude Agent SDK, and others) so the
  framework calls the guarded function.
- **MCP servers** (`agent_airlock/mcp/`): `secure_tool` and `MCPAirlock` guard FastMCP
  tools, and `create_secure_mcp_server` pins the server's own tool definitions.
- **Doors** (`agent_airlock/doors/`) decide a call described in JSON without running it:
  `airlock check`, `airlock serve` and the coding-agent hooks. They build an `@Airlock`
  proxy from the tool's JSON Schema whose body only records the arguments, so the verdict
  is the pipeline's. See [doors](../doors/index.md).

## What stays outside

agent-airlock checks the calls it guards. It does not see prompts, a tool called without
it, what a tool does once it runs (beyond the sandbox and the airgap), or files written
now and run later by something else. [Limits](../security/limits.md) lists each of these,
and the [threat model](threat-model.md) says who is trusted with what.

## Records it keeps

- The **audit log**: one JSON line per call, on by default, with masked argument and result
  previews ([audit summarize](../cli/audit-summarize.md), [export](../cli/audit-export.md),
  [access review](../cli/access-review.md)).
- The **decision log** (opt-in): a hash-chained record written before the tool can run
  ([decision records](../guide/decision-record.md)).
- **Telemetry** (opt-in): an OpenTelemetry span and metrics per call
  ([telemetry](../observability/telemetry.md)).
