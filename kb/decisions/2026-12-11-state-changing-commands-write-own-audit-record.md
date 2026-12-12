---
date: 2026-12-11
decided_by: Claude Code session, building #649 as relayed by forme-48 for Sattyam Jain
recorded_by: Sattyam Jain
area: output-audit-telemetry
status: accepted
source: session 2026-12-11; PR #649 (0.18.3)
---
`AuditLogger.log` logs a failed write and carries on. So a CLI command that changes state (`airlock quarantine add` / `release`) appends its `AuditRecord` itself, and refuses to change the store when the log cannot be appended to.

Why: through `AuditLogger` the store changed and a failed write lost the record silently, leaving an operator action with no audit trail.
