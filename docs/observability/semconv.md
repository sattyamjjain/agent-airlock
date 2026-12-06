# OpenTelemetry semantic conventions

This page documents the spans and attributes agent-airlock emits today. There are two
sources, and both are opt-in:

- **The audit exporter** (`OTelAuditExporter` in `agent_airlock.audit_otel`), which you
  construct and call yourself with an `EnhancedAuditRecord` (`create_enhanced_record`).
  No `AirlockConfig` setting turns it on, and `audit_otel_enabled` is deprecated because
  nothing ever applied it. `@Airlock` does not emit spans on its own.
- **The observability provider** (`OpenTelemetryProvider` in `agent_airlock.observability`,
  used through `configure()` and `observe()`), which starts a span for a block of your own
  code.

Treat the names below as a contract: dashboards, saved searches and SIEM rules depend on
them. Tool arguments are never attached as attributes; at most their digest is.

## Exporter spans

One span per `OTelAuditExporter.export(record)` call, named `airlock.` followed by the
record's tool name (for a tool called `fetch`, the span is named airlock.fetch).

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
| `airlock.block_reason` | string | Set on blocked records: a `BlockReason` value (`validation_error`, `ghost_arguments`, `policy_violation`, `rate_limit`, `sandbox_error`, `path_violation`, `network_blocked`, `capability_denied`, `endpoint_blocked`, `budget_exceeded`, `escalation_required`, `escalation_denied`, `escalation_timeout`, `kill_switch`, `tool_arg_sink`, `argument_secret`, `policy_indeterminate`, `run_halted`, and the rest of the enum in `agent_airlock.self_heal`), or `"unknown"`. |
| `airlock.error` | string | The record's error message. |
| `airlock.args_hash` | string | `agent_airlock.approvals.args_digest` of the arguments: SHA-256 of their canonical JSON, 64 hex characters, the digest approvals and [decision records](../guide/decision-record.md) bind to. `unreadable` when they nest deeper than 32 levels or contain themselves. Never the argument values. |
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

The first export builds an SDK `TracerProvider` (with an OTLP gRPC exporter when an
endpoint is given and that package is installed) and installs it as the global provider.
If your application has already set one, construct the exporter before your own setup or
not at all; a later release takes a provider instead of setting the global one.

## Provider spans

`OpenTelemetryProvider.start_span(name, tool_name)`, reached through `observe()`, starts a
span named `name` with:

| Attribute | Type | Notes |
| --- | --- | --- |
| `tool.name` | string | The `tool_name` passed in. |
| `airlock.version` | string | `agent_airlock.__version__` (since 0.12.1; earlier releases sent `0.4.0`). |

Attributes you set on the yielded span context are added as given.

## Relationship to upstream conventions

agent-airlock does not set any `gen_ai.*` attribute today. The OpenTelemetry GenAI
conventions define an `execute_tool` span for tool calls (still at Development stability);
mapping to it is planned, and this page will say so only when the code emits it.

## Stability

Renaming or removing a name above ships in a minor release with a note in `CHANGELOG.md`.
