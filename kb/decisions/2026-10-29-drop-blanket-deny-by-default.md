---
date: 2026-10-29
decided_by: Sattyam Jain (maintainer), relayed by a peer session (ForMe)
recorded_by: Sattyam Jain
area: claims-docs-and-standards
status: superseded-by 2026-12-12-deny-by-default-names-the-policy.md
source: session 2026-10-29; gate added in #415 (2026-11-01); outside lists corrected 2026-12-09
---
Airlock is not described as deny-by-default. The phrase stays only where
`SecurityPolicy(default_deny=True)` is named. It left the one-line summary, the plugin and
marketplace copy, `README-WEDGE.md`, `SECURITY.md` and the listing drafts, and outside lists
that quoted it got correction comments or PRs.

Why: as shipped, tool allowlists are opt-in and an empty allowlist lets every tool through,
so the claim was false. `tests/test_marketplace_metadata.py` now fails an unqualified
self-description.
