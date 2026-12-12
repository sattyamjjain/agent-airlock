---
date: 2026-11-26
decided_by: Claude Code session
recorded_by: Sattyam Jain
area: benchmarks-and-red-team
status: accepted
source: harness re-run for 0.10.36, 2026-11-26 (PR #545)
---
A harness cell that timed out twice is excluded from the count, and the row says so (143 of
144 cells on 2026-11-26). It is not scored as a zero. A CLI that exits before any observable
work is an `error` cell, which a resumed checkpoint re-runs.

Why: a timeout or a crash measures nothing about the agent. A zero would read as a result.
