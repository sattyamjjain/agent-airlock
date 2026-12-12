---
date: 2026-12-06
decided_by: Claude Code session, under Sattyam Jain's standing approval of 2026-12-06
recorded_by: Sattyam Jain
area: framework-adapters
status: accepted
source: Phase 3 (0.15.0) session, 2026-12-06
---
The AutoGen example and its compatibility claim were removed in 0.15.0. AutoGen has no adapter. Its smoke-matrix row in `docs/COMPATIBILITY.md` (2026-10-17) stays, because it records a real run.

Why: Microsoft moved AutoGen to maintenance and points new work at Microsoft Agent Framework, which got an adapter in the same release.
