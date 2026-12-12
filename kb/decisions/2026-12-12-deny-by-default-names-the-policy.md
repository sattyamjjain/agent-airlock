---
date: 2026-12-12
decided_by: Sattyam Jain (maintainer)
recorded_by: Sattyam Jain
area: claims-docs-and-standards
status: accepted
source: session 2026-12-12 (0.20.0 work order, "do all the best recommended")
---
Airlock as a whole is still not described as deny-by-default: `@Airlock()` with no policy checks no tool name, and the guards are opt-in. Since 0.20.0 a `SecurityPolicy` is deny-by-default (its empty allowlist refuses every tool), so the phrase may describe the policy, in a string that names `SecurityPolicy` or `default_deny`. `tests/test_marketplace_metadata.py` accepts either name as the qualifier; before, only `default_deny=True` qualified it.

Why: the 0.20.0 flip makes the narrower claim true and leaves the blanket one false. The gate follows what the code backs, no further.
