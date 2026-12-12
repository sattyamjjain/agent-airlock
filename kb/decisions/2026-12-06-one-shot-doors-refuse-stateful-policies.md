---
date: 2026-12-06
decided_by: Sattyam Jain (maintainer), approving the completeness plan
recorded_by: Sattyam Jain
area: doors
status: accepted
source: completeness plan item 2.5; shipped in 0.14.0
---
`airlock check` and in-process `airlock hook` refuse a policy with settings that count
across calls (rate limits, sequence or run guards, amplification budgets, the effect guard)
unless `--stateless-ok`. `airlock serve` holds that state for the life of the process.

Why: each one-shot run starts fresh, so such a setting would reset on every call and never
apply, while the operator believed it did.
