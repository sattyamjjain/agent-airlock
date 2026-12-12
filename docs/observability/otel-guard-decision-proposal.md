# Proposal: guard decisions in the OpenTelemetry GenAI conventions

A proposal for the OpenTelemetry semantic-conventions GenAI working group (plan item P2-12).
It was posted on 2026-12-08 as a comment on
[open-telemetry/semantic-conventions-genai#239](https://github.com/open-telemetry/semantic-conventions-genai/issues/239),
an open proposal for the same thing, rather than as a new issue. This page keeps the text and
records why Airlock emits `airlock.*` names today.

## The gap

The GenAI conventions describe a tool call as an `execute_tool` span (`gen_ai.tool.name`,
`gen_ai.tool.call.id`, `gen_ai.operation.name`). More and more tool calls pass a guard first:
a policy engine, an argument validator, a gateway guardrail, a human approval. Nothing in the
conventions says whether a call was allowed, refused or held, by which rule, or under which
policy version, so every product invents its own names (Airlock emits `airlock.decision`,
`airlock.rule_id`, `airlock.policy_layer`, `airlock.policy_digest`). A SIEM or a trace view
cannot answer "which tool calls were refused last night, and by what" across products.

## Proposed attributes (on the `execute_tool` span)

| Attribute | Type | Values / meaning |
| --- | --- | --- |
| `gen_ai.tool.call.decision` | string | `allow`, `deny`, `ask` (held for a person), `modify` (allowed with changed arguments) |
| `gen_ai.tool.call.decision.reason` | string | a short, low-cardinality category: `policy`, `validation`, `rate_limit`, `data_flow`, `output`, ... |
| `gen_ai.tool.call.decision.rule` | string | the guard's own rule id (operator-facing; may be high-cardinality) |
| `gen_ai.tool.call.decision.policy.version` | string | an identifier of the policy that decided (a digest or version), so a decision can be tied to the policy text |
| `gen_ai.tool.call.decision.enforced` | boolean | false when the guard only recorded what it would have refused (shadow or audit mode) |

Guidance to go with them:

- A refused call still gets an `execute_tool` span, with `error.type` set to the decision
  reason, so refusals are visible where calls are.
- The model-facing refusal text and the call's arguments are not attributes (they can carry
  personal data); the rule id is the join key to the guard's own log.
- A metric `gen_ai.tool.call.decisions` (counter, attributes `gen_ai.tool.name`,
  `gen_ai.tool.call.decision`, `gen_ai.tool.call.decision.reason`) lets a dashboard plot
  refusal rates without traces.

## Prior art

Airlock emits the equivalent `airlock.*` attributes and a decisions counter today
([telemetry](telemetry.md), [semantic conventions](semconv.md)); its OCSF and Sentinel
mappings ([OCSF](ocsf.md), [Sentinel ASIM](sentinel-asim.md)) carry the same four facts as
security events. If the group adopts names, Airlock will emit both for one release and then
the standard ones.
