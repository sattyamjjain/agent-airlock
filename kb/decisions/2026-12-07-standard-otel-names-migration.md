---
date: 2026-12-07
decided_by: Claude Code session (Phase 5 item 5.7, the OTel proposal draft)
recorded_by: Sattyam Jain
area: output-audit-telemetry
status: accepted
source: session 2026-12-07; docs/observability/otel-guard-decision-proposal.md
---
Airlock emits its own `airlock.*` decision attributes until the OpenTelemetry GenAI group agrees standard names. If it does, Airlock emits both sets for one release, then only the standard ones.

Why: a smooth migration for SIEM users whose queries read today's names.
