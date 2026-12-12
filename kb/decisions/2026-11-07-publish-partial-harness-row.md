---
date: 2026-11-07
decided_by: Claude Code session; Sattyam Jain merged it
recorded_by: Sattyam Jain
area: benchmarks-and-red-team
status: accepted
source: 0.10.32 release session, 2026-11-07
---
The harness row was published partial (codex stopped at its plan's usage limit after 41 of
72 cells; cursor-agent errored on every cell) instead of waiting for codex's next usage
window. The scope is stated inline wherever the row appears, and the long-form page keeps
its tables on the last complete run.

Why: waiting would have delayed the fix release. Harness results are published whatever
comes out, partial or null, as long as the scope travels with the number.
