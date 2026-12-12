---
date: 2026-11-25
decided_by: Claude Code session, carrying out Sattyam Jain's "do all ... everything should be 100% complete"
recorded_by: Sattyam Jain
area: policies-and-presets
status: accepted
source: session 2026-11-25; PR #537 (0.10.36)
---
`SecurityPolicy.stdio_mode` and `SecurityPolicy.trace_redaction` stay unread by `@Airlock`, which launches no process and exports no trace. The functions that do apply them when given `policy=`: `validate_stdio_command`, `launch_from_manifest` and `MCPProxyGuard.validate_stdio_spawn` for `stdio_mode`, and `OTelAuditExporter` for `trace_redaction`. Both are documented as carriers for those consumers.

Why: both fields were stored and never read (found 2026-11-14). `stdio_mode="disabled"` was documented as "No STDIO subprocesses, period" while nothing enforced it. That audit ranked the silent no-op its highest-priority finding.
