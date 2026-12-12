---
date: 2026-12-06
decided_by: Sattyam Jain (maintainer), approving completeness plan item 3.1
recorded_by: Sattyam Jain
area: output-audit-telemetry
status: accepted
source: completeness plan approved 2026-12-06; shipped in 0.15.0
---
`AirlockConfig(telemetry="otel")` uses `opentelemetry-api` only, through the application's global providers. Airlock never sets a tracer or meter provider, never records an argument or a result, and never lets telemetry decide a call: a failure is dropped and the first one per process is logged. Nothing runs on the stream-cleanup path. `OTelAuditExporter` takes `tracer_provider=`, exports redacted attributes, and names its span `airlock.tool_call` (a breaking rename).

Why: 0.12.1 found the exporter sending raw values for fields a redaction policy protected. The stream-cleanup path can run inside any code when the garbage collector closes a half-read stream, so nothing on it may log.
