---
date: 2026-12-29
decided_by: Sattyam Jain (maintainer)
recorded_by: Claude
area: benchmarks-and-red-team
status: accepted
source: session 2026-12-29
---
The multi-harness prompt-injection row leaves the 30-day release rule and stays public as a dated
snapshot, with its run date, numbers and caveats unchanged. A missing or mismatched date still
fails, and every other row keeps the 30 days.

Why: each run spends his own Claude Code and Codex plan quota, and it measures those two tools
rather than Airlock. In the recent runs neither acted on the injected script.
