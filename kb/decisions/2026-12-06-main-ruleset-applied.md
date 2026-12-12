---
date: 2026-12-06
decided_by: Sattyam Jain (maintainer), after seeing the exact settings
recorded_by: Sattyam Jain
area: releases-and-distribution
status: accepted
source: Phase 0 session, 2026-12-06 ("Approved on all three")
---
The `main` ruleset is active: pull requests required, squash merge only, the listed checks
required, owner bypass through a pull request only, branches not required to be up to date.
Claude may change it with `gh` only after he approves the exact settings. Since then
`test (3.10)` was removed (his yes, 2026-12-06) and both TypeScript jobs were added
(2026-12-07).

Why: a branch-protection rule had existed switched off, with no required checks.
