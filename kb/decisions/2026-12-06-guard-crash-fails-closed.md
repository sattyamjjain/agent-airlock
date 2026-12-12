---
date: 2026-12-06
decided_by: Claude Code session (design choice, flagged to Sattyam Jain), under his standing approval
recorded_by: Sattyam Jain
area: call-path
status: accepted
source: session 2026-12-06; PR #593 (0.13.0)
---
A call guard that raises, or returns no `GuardResult`, refuses the call as `policy_indeterminate` (`rule_id` `guard_error:<id>`) when its binding enforces. A binding in shadow mode logs the crash and lets the call run. A policy-wide `enforcement="shadow"` never hides a crash: `policy_indeterminate` is never shadowed.

Why: a guard that cannot decide never allows. Per-binding shadow means "do not enforce this guard", so its crash is not enforced either; policy-wide shadow is about waiving the policy's verdicts, not about running past a check that never reached one.
