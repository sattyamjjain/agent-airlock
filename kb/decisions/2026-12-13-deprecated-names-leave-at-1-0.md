---
date: 2026-12-13
decided_by: Sattyam Jain (maintainer), under the plan that removes deprecated paths with 1.0
recorded_by: Sattyam Jain
area: releases-and-distribution
status: accepted
source: 0.20.0 release PR #676 (CI: test_the_removal_release_has_not_shipped)
---
The 26 package-root names deprecated in 0.18.0 stay in 0.20.0 and leave with 1.0.0:
`_api_status.REMOVED_IN` is "1.0.0", and their `FutureWarning` says "no earlier than 1.0.0".

Why: the completeness plan removes deprecated paths in the 1.0 release, and 0.20.0 already
changes a default (an empty allowlist refuses every tool); one breaking change at a time.
RELEASES.md's two-minor minimum is still met.
