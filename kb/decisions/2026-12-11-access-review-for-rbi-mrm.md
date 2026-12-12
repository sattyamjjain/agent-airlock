---
date: 2026-12-11
decided_by: Sattyam Jain (maintainer), relayed by a peer session
recorded_by: Sattyam Jain
area: output-audit-telemetry
status: accepted
source: session 2026-12-11; PR #651 (0.18.3)
---
`airlock access-review report` puts, per agent, what the policy file grants beside what the audit log shows it used in a window, including grants it never used. `record` writes a person's review as an audit record (tool `airlock access-review`) and a decision-log `review` entry. Records of operator tools never count as an agent's use or refusal.

Why: RBI's model risk management direction, para 54(ii), asks for periodic access review, and the review itself must be on record.
