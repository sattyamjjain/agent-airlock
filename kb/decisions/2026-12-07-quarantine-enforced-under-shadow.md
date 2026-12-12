---
date: 2026-12-07
decided_by: Claude Code session (Phase 5 review fix), under Sattyam Jain's standing approval
recorded_by: Sattyam Jain
area: call-path
status: accepted
source: session 2026-12-07; PR #611 (0.17.0)
---
A quarantine refusal (guard rule `quarantined`) is enforced under a shadow-mode policy. It is exempt in two places: the step-2.78 guard loop's own shadow branch and the caller's `_shadowed` check (`_NEVER_SHADOWED_GUARD_RULES`).

Why: a quarantine is a person's containment decision, like the kill switch and the halt latch. Shadow mode exists to trial a policy's verdicts, not to override an operator who has pulled an agent, run or tool out of service. Exempting it in only one place would have left the other path open.
