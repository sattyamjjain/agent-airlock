---
date: 2026-12-07
decided_by: Claude session, under Sattyam Jain's standing approval
recorded_by: Sattyam Jain
area: doors
status: accepted
source: session 2026-12-07 (0.18.0 fail-open hunt)
---
The Codex and Gemini bundles end their hook command with `|| exit 2`, and `airlock
hook-lint` requires `|| exit 2` or the launcher for Augment, Devin, Codex and Gemini.

Why: the launcher maps a failed hook to exit 2, but when the shell could not start the
launcher at all, the tool call ran anyway.
