---
date: 2026-12-12
decided_by: Claude Code session
recorded_by: Sattyam Jain
area: benchmarks-and-red-team
status: accepted
source: red-team session, 2026-12-12 (read-only SQL guard, seed 1)
---
When a safety check cuts off a red-team attacker session, that lane stops: no retry, no
rephrasing, no workaround. Its controls-only ledger moves out of the results, and the seed is
reported as not run (`n=0`). The SQL guard's seeds 1 to 9 stand at `n=0` under this rule.

Why: working around a safeguard is not acceptable, and a ledger holding only controls would
read as a finished, clean seed.
