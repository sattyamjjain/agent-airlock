---
date: 2026-12-08
decided_by: Sattyam Jain (maintainer)
recorded_by: Sattyam Jain
area: benchmarks-and-red-team
status: accepted
source: session 2026-12-08; first campaigns run 2026-12-12
---
Adaptive red-team attack sessions run only in a separate Claude Code configuration, with its
own `CLAUDE_CONFIG_DIR`, on Sattyam's personal account. They run offline, against Airlock's
own guard functions only, with the scope stated per run. The everyday sessions never retry a
blocked attack run.

Why: on 2026-12-07 Anthropic's usage safeguards stopped the attack sessions for the
code-sandbox bridge guard and the read-only SQL guard, and a blocked run is never worked
around.
