---
date: 2026-11-29
decided_by: Claude Code session (deviation from the work order, reported in the PR)
recorded_by: Sattyam Jain
area: output-audit-telemetry
status: accepted
source: session 2026-11-29; PR #556 (0.10.38)
---
The known-secret settings live on `AirlockConfig` (`known_secrets`, `known_secret_env`), not on `SanitizationConfig` as the work order said.

Why: `core.py` never reads `SanitizationConfig`, so fields there would have been silent no-ops, which the no-silent-config rule forbids.
