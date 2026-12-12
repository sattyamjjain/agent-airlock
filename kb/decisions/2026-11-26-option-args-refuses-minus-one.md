---
date: 2026-11-26
decided_by: Claude Code session
recorded_by: Sattyam Jain
area: argument-value-gates
status: accepted
source: session 2026-11-26; PR #546 (0.10.37)
---
`option_args` keeps refusing the string `"-1"`. The docstring says so and a test pins it. An `int` value is not read.

Why: `git log -1` reads `-1` as an option, so a ref argument holding `"-1"` is an option, not a ref. It looks like a false positive and is not one.
