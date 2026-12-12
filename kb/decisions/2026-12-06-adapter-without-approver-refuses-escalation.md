---
date: 2026-12-06
decided_by: Claude Code session (0.15.0 adapter review), under Sattyam Jain's standing approval
recorded_by: Sattyam Jain
area: framework-adapters
status: accepted
source: 0.15.0 adapter review fixes, session 2026-12-06
---
A hook or middleware adapter refuses an escalation that has no approver, and audits it as a refusal. Only an adapter that can ask a person defers (`defer_to_host=True`; today Strands with `on_ask="interrupt"`). An approval covers only the exact input the person saw, and an interrupt does not reset the run's sequence or budget tracking. A schema the adapter cannot read refuses the call; `{}` still means "no arguments".

Why: the review found a refused "ask" audited as allowed, an interrupt that reset tracking, and an unreadable schema that ran the tool with its arguments stripped. A provisional grant with nobody to ask reads as protection that is not there.
