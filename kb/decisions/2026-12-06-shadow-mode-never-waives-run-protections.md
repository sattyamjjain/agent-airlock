---
date: 2026-12-06
decided_by: Claude Code session (Phase 1 review fix), under Sattyam Jain's standing approval
recorded_by: Sattyam Jain
area: call-path
status: accepted
source: session 2026-12-06; PR #593 (0.13.0)
---
`SecurityPolicy(enforcement="shadow")` records a refusal and runs the next gate, except refusals that protect the run or that the policy does not own: steps 0 to 1, 2.1, 2.3, 3, 4 (the sandbox requirement), 4.5, 5 and 6.5; the approval binding; an approver's deny or timeout; `policy_indeterminate`; validation and sandbox errors; a changed frozen policy or a failed resolver; a delegation chain's own refusal, an inherited post-quantum requirement included; unreadable input; and a step-2 denial of a tool that would escalate. A shadow child under an enforcing parent is refused.

Why: step 2 denies before it weighs the escalation, so shadowing that denial let `pay` run with no approval. The rest protect the run or are the config's gates, not the policy's to waive; a changed frozen policy could be the very change that turned shadow on.
