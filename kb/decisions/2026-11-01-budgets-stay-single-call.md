---
date: 2026-11-01
decided_by: Sattyam Jain (maintainer)
recorded_by: Sattyam Jain
area: policies-and-presets
status: accepted
source: session 2026-11-01, outside-feedback work order, decision D4
---
Cost budgets in Airlock stay per call: a `ModelTierBudget` checks one call's worst-case cost against its tier's cap. The cross-call spend ledger (work-order items P2-3 b and c) is not built in Airlock.

Why: D4 asked where a cross-call ledger should live, and Sattyam took the recommendation to keep it out of Airlock. The per-run limit Airlock does keep is the amplification budget, which counts calls.
