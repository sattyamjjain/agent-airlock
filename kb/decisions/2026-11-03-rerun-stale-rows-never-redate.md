---
date: 2026-11-03
decided_by: Sattyam Jain (maintainer)
recorded_by: Sattyam Jain
area: benchmarks-and-red-team
status: accepted
source: benchmark re-verification session, 2026-11-03 (before 0.10.32); procedure from commit 9432d06, 2026-08-31
---
When a benchmark row or a standards map goes stale, re-run or re-verify it. Never move its
date or relabel it "last verified". All five stale rows were re-run for 0.10.32.

Why: the dates gate releases because a stale claim misleads, and a date moved without a run
defeats the gate. The `last verified` marker is age-checked too, so relabelling fails the
same way.
