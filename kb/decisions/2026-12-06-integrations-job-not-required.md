---
date: 2026-12-06
decided_by: Claude Code session, under Sattyam Jain's standing approval of 2026-12-06
recorded_by: Sattyam Jain
area: framework-adapters
status: accepted
source: Phase 3 (0.15.0) session, 2026-12-06
---
The `integrations` CI job is not a required check on `main`. A red entry names the SDK to look at; it does not block a merge.

Why: an upstream SDK release can break an entry with no change in this repo. As a required check it would block every PR until the adapter caught up.
