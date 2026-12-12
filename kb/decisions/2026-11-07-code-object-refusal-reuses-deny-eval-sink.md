---
date: 2026-11-07
decided_by: Claude (maintainer session)
recorded_by: Sattyam Jain
area: mcp-spec-and-cve-guards
status: accepted
source: session 2026-11-07 (0.10.32)
---
A code-object refusal from `EvalRCEGuard` returns the existing `DENY_EVAL_SINK` verdict with
`matched_sink="code_object"`. No new `EvalRCEVerdict` value was added.

Why: a caller that refuses on `DENY_EVAL_SINK`, the red-team `ForbiddenEffect` included,
would let an unknown new verdict through. Reusing the verdict keeps every existing caller
fail-closed. The same reasoning applies to any guard: add a detail field, not a verdict an
old caller does not know.
