---
date: 2026-10-10
decided_by: Sattyam Jain (maintainer), approving PR #313 and release 0.10.24
recorded_by: Sattyam Jain
area: policies-and-presets
status: accepted
source: /init re-run #2 session, 2026-10-10; PR #313 (0.10.24)
---
A per-model-tier budget prices a call's worst case at the pricing row of the call's `model_id`. A `model_id` the table does not list, or one that is not a string, is priced at the table's dearest row. A call with no `model_id` is priced at the tracker's own model.

Why: until 0.10.24 every call was priced at the tracker's default row, whatever model it ran on, so a call on a dearer model passed a cap it should have failed. Pricing an unknown model at the top of the table fails closed.
