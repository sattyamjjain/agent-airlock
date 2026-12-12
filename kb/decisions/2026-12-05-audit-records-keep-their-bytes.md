---
date: 2026-12-05
decided_by: Sattyam Jain (maintainer), approving the 0.12.0 AIUC-1 evidence scope
recorded_by: Sattyam Jain
area: output-audit-telemetry
status: accepted
source: session 2026-12-05; PR #586 (0.12.0)
---
`AuditRecord` gained `approvals`, `tool_origin`, `tool_definition_digest` and `delegation_chain`, each None unless set and mirrored into decision-log details. Every later field follows the same rule: None by default, appended at the end (`shadow_refusals` 0.13.0; `trace_id` and `span_id` 0.15.0, set only when a span exists; `guard_note` 0.18.3). A test pins the order of the last eight fields.

Why: the approver's name was only in a debug log line, so a company could not show an auditor who approved a payment. Old records must keep their exact bytes and decision hashes, so existing readers and hash chains keep working.
