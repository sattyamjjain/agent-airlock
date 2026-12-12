---
date: 2026-12-07
decided_by: Claude Code session
recorded_by: Sattyam Jain
area: benchmarks-and-red-team
status: accepted
source: 0.18.0 release session, 2026-12-07
---
Timing benchmarks run only when the 1-minute load average is below 3, and the load is
recorded with the result. On release day (load 4.2) the rows were neither re-run nor
re-dated. They are re-run when they near 30 days, not earlier.

Why: the Mac is shared with other projects' sessions that push load past 30, which distorts
timings. The overhead harness stopped itself at load 36 on 2026-12-06 rather than publish
distorted numbers. Re-dating fresh rows early moves no deadline that matters.
