---
date: 2026-12-13
decided_by: Sattyam Jain (maintainer)
recorded_by: Sattyam Jain
area: benchmarks-and-red-team
status: accepted
source: session 2026-12-13
---
The bridge guard's adaptive red-team seeds 7 to 9 run against 0.21.0, in the separate
session. The SQL guard's seeds 1 to 9 stay not run (`n=0`): its lane stopped at a safety
check and is not retried ([why](2026-12-12-safety-stop-lane-not-run.md)).

Why: seed 7 was stopped by hand so the remaining seeds would meet the fixed code
([why](2026-12-12-red-team-seeds-against-fixed-code.md)), and every finding from seeds 0 to 4
is fixed in 0.21.0.
