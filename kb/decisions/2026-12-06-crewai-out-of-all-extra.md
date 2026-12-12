---
date: 2026-12-06
decided_by: Claude Code session, under Sattyam Jain's approved completeness plan
recorded_by: Sattyam Jain
area: framework-adapters
status: accepted
source: Phase 0 (0.12.1) session, 2026-12-06
---
`crewai` is not in the `[all]` extra. Users install `agent-airlock[crewai]` on its own.

Why: every crewai release from 1.14.4 holds a dependency that keeps pydantic-ai below 2.53.0, so `[all]` with both resolved a pydantic-ai with ten known advisories (PYSEC-2026-4275 to -4291).
