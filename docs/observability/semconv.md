# OpenTelemetry semantic conventions

This page documents the spans, attributes and metrics agent-airlock emits. There are three
sources, all opt-in, and all use the OpenTelemetry API only: your application installs the
SDK and its exporters and sets the global providers (`pip install "agent-airlock[otel]"`
for the API). agent-airlock never sets a global provider.

- **Every guarded call** (`agent_airlock.telemetry`, since 0.15.0), with
  `AirlockConfig(telemetry="otel")`, which is `"off"` by default.
- **The audit exporter** (`OTelAuditExporter` in `agent_airlock.audit_otel`), which you
  construct and call yourself with an `EnhancedAuditRecord` (`create_enhanced_record`).
  `AirlockConfig` had an `audit_otel_enabled` setting that nothing ever applied; 1.0.0
  removed it.
- **The observability provider** (`OpenTelemetryProvider` in `agent_airlock.observability`,
  used through `configure()` and `observe()`), which starts a span for a block of your own
  code.

Treat the names below as a contract: dashboards, saved searches and SIEM rules depend on
them. Tool arguments and results are never attached as attributes; at most the exporter
attaches the arguments' digest.

## Spans of every guarded call

With `AirlockConfig(telemetry="otel")` each call through `@Airlock` is one span, named
`execute_tool {tool}` (for a tool `fetch`: execute_tool fetch), of kind `INTERNAL`,
following the OpenTelemetry GenAI conventions for tool execution, which are still at
Development stability (they now live in the separate `semantic-conventions-genai`
repository). The span is current while the call runs, so spans the tool starts (an HTTP
request it makes) are its children. It ends when the wrapper returns: the items of a
streamed result are not part of it, as they are not part of the audit record.

| Status | Meaning |
| --- | --- |
| unset | The call was admitted. |
| `ERROR` | The call was refused (`error.type` is the block reason) or raised (`error.type` is the exception's type). |

| Attribute | Type | When |
| --- | --- | --- |
| `gen_ai.operation.name` | string | Always: `execute_tool`. |
| `gen_ai.tool.name` | string | Always: the tool's function name. |
| `gen_ai.tool.call.id` | string | When the call's `AirlockContext` metadata has a `tool_call_id`. |
| `gen_ai.conversation.id` | string | When the call's context has a `session_id`. |
| `gen_ai.agent.id` | string | When the call's context has an `agent_id`. |
| `error.type` | string | On a refused or failed call, as above. |
| `airlock.decision` | string | Always: `allow` or `deny` from the call's audit record; `error` for a call that raised before writing one, `unknown` for one that wrote none. |
| `airlock.block_reason` | string | On a refusal: a `BlockReason` value. |
| `airlock.rule_id` | string | On a refusal: the rule that refused. |
| `airlock.policy_layer` | string | On a refusal: the call-path layer that refused. |
| `airlock.policy_digest` | string | When the call's policy is frozen: its digest. |
| `airlock.shadow_refusals` | int | Under a shadow policy: how many refusals were recorded instead of enforced. |
| `airlock.honeypot` | bool | When a honeypot answered the refusal with fake success. |
| `airlock.version` | string | Always: `agent_airlock.__version__`. |

The call's audit record carries `trace_id` and `span_id` (lowercase hex) of this span, and
so does its decision-log entry when a decision log is configured, so a record and its trace
can be joined.

### Metrics

| Metric | Instrument | Unit | Attributes |
| --- | --- | --- | --- |
| `airlock.tool.duration` | histogram | `s` | `gen_ai.tool.name`, `airlock.decision` |
| `airlock.tool.calls` | counter | `{call}` | `gen_ai.tool.name`, `airlock.decision` |
| `airlock.tool.blocks` | counter | `{call}` | `gen_ai.tool.name`, `airlock.block_reason` |

Telemetry never decides a call: when OpenTelemetry fails, the call runs untraced.
`AirlockConfig(telemetry="otel")` without `opentelemetry-api` installed raises at
decoration time, naming the `[otel]` extra.

### The sequence guard

When a `SequenceGuard` finds a violation, it sets these on whatever span is current (the
call's span above, or your own): `airlock.sequence_guard.mode`,
`airlock.sequence_guard.from_tool`, `airlock.sequence_guard.to_tool`,
`airlock.sequence_guard.session_key` and, when it has one,
`airlock.sequence_guard.observed_probability`.

## Exporter spans

One span per `OTelAuditExporter.export(record)` call, named `airlock.tool_call` (since
0.15.0; earlier releases named it `airlock.` and the tool's name, which kept the name out
of the redaction below). The tool is the `airlock.tool_name` attribute.

| Status | Meaning |
| --- | --- |
| `OK` | `record.blocked` is false. |
| `ERROR` | `record.blocked` is true; the status description and `airlock.block_reason` carry the reason. |

### Always set

| Attribute | Type | Notes |
| --- | --- | --- |
| `airlock.tool_name` | string | The record's tool name. |
| `airlock.blocked` | bool | Whether the call was refused. |
| `airlock.agent_id` | string | `"unknown"` when the record has none. |
| `airlock.session_id` | string | `"unknown"` when the record has none. |
| `airlock.duration_ms` | double | `0` when the record has none. |
| `airlock.sanitized_count` | int | Detections the sanitizer masked in the output. |
| `airlock.truncated` | bool | Whether the output was truncated. |

### Set when the record has a value

| Attribute | Type | Notes |
| --- | --- | --- |
| `airlock.block_reason` | string | Set on blocked records: a `BlockReason` value (`validation_error`, `ghost_arguments`, `policy_violation`, `rate_limit`, `sandbox_error`, `path_violation`, `network_blocked`, `capability_denied`, `endpoint_blocked`, `budget_exceeded`, `escalation_required`, `escalation_denied`, `escalation_timeout`, `kill_switch`, `tool_arg_sink`, `path_segment_escape`, `argument_secret`, `policy_indeterminate`, `run_halted`, and the rest of the enum in `agent_airlock.self_heal`), or `"unknown"`. |
| `airlock.error` | string | The record's error message. |
| `airlock.args_hash` | string | `agent_airlock.approvals.args_digest` of the arguments: SHA-256 of their canonical JSON, 64 hex characters, as in a [decision record](../guide/decision-record.md). It leaves out attributes set beside an object's fields, which [an approval binds to as well](../guide/bound-approvals.md). `unreadable` when they nest deeper than 32 levels or contain themselves. Never the argument values. |
| `airlock.policy_id` | string | The policy name the record carries. |
| `airlock.policy_hash` | string | The policy digest the record carries. |
| `airlock.unknown_args_mode` | string | `block`, `strip_and_log` or `strip_silent`. |
| `airlock.unknown_args_stripped` | string | Comma-separated names of the stripped ghost arguments. |
| `airlock.sandbox_backend` | string | The backend named on the record. |
| `airlock.sandbox_id` | string | The backend's sandbox or session id. |
| `airlock.capabilities_required` | string | Comma-separated `Capability` names the tool requires. |
| `airlock.capabilities_granted` | string | Comma-separated capabilities the policy granted. |
| `airlock.capabilities_denied` | string | Comma-separated capabilities the policy denied. |
| `airlock.egress_domains` | string | Comma-separated `egress_domains` from the record. Nothing in agent-airlock fills that field, the network airgap included, so it is set only when your own code records domains. |

### Redaction

When the exporter has a `TraceRedactionPolicy` (passed as `redaction_policy=`, or taken
from `policy.trace_redaction`) that is enabled, the record is run through `trace_redact`
before any attribute is set, and every attribute above is taken from the redacted record:
a field the policy protects is exported as the policy's placeholder. Since 0.12.1; before
that the redacted record was discarded and only the watermark was used. The exporter then
adds:

| Attribute | Type | Notes |
| --- | --- | --- |
| `airlock.trace_redacted` | bool | `true`. |
| `airlock.watermark.scheme` | string | `redact-hmac-v1`. |
| `airlock.watermark.tenant_fp` | string | The tenant fingerprint. |
| `airlock.watermark.token` | string | The per-tenant watermark token. |

### Tracer provider

`OTelAuditExporter(tracer_provider=...)` exports through the provider you give it. Without
one, an `endpoint` gets an SDK provider of the exporter's own, sending to it over OTLP
gRPC (when the SDK and that exporter are installed), and otherwise the global provider is
used. Since 0.15.0 the exporter never sets the global provider; until then its first
export replaced it.

## Provider spans

`OpenTelemetryProvider.start_span(name, tool_name)`, reached through `observe()`, starts a
span named `name` on the global tracer provider (since 0.15.0 it uses the API only and no
longer tries to set the global providers itself) with:

| Attribute | Type | Notes |
| --- | --- | --- |
| `tool.name` | string | The `tool_name` passed in. |
| `airlock.version` | string | `agent_airlock.__version__` (since 0.12.1; earlier releases sent `0.4.0`). |

Attributes you set on the yielded span context are added as given.

## Relationship to upstream conventions

The spans of every guarded call follow the OpenTelemetry GenAI `execute_tool` span and set
only the `gen_ai.*` attributes listed above. Those conventions are at Development
stability: if they rename an attribute, agent-airlock follows in a minor release with a
note in `CHANGELOG.md`. The `airlock.*` names and the metrics are agent-airlock's own.

## Stability

Renaming or removing a name above ships in a minor release with a note in `CHANGELOG.md`.
