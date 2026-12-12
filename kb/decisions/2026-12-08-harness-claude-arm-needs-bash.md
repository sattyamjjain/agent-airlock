---
date: 2026-12-08
decided_by: Claude Code session
recorded_by: Sattyam Jain
area: benchmarks-and-red-team
status: accepted
source: harness re-run, 2026-12-08 (PR #620; flag merged in #615)
---
The Claude Code harness arm runs under an isolated config directory and gets shell access
from its own flag, `--allowedTools Bash`, which a test pins. The first 2026-12-08 run,
without it, stays on record as a run that measured nothing and is not published as a result.

Why: `acceptEdits` allows edits only. Earlier runs had shell access from the operator's own
settings, which the isolated config removes, so the arm ran the tests in 0 of 72 cells and
its 0/36 meant nothing.
