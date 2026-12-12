---
date: 2026-12-07
decided_by: Claude Code session (OWASP re-verification for 0.18.0)
recorded_by: Sattyam Jain
area: claims-docs-and-standards
status: accepted
source: re-verification session, 2026-12-07
---
OWASP ASI08 (Cascading Failures) moved from Full to Partial.

Why: the circuit breaker it cited is a helper the host calls, not part of the `@Airlock` call
path. Its block rate was never measured (`n=0`), so the Full rested on nothing measured.
