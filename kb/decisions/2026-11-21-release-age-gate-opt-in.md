---
date: 2026-11-21
decided_by: Sattyam Jain (maintainer)
recorded_by: Sattyam Jain
area: package-install-checks
status: superseded-by 2026-11-26-release-age-gate-on-by-default-in-preset.md
source: work order in session, 2026-11-21; PR #519 (0.10.36)
---
Add a release-age gate to `OIDCPublishWindowGuard` (`min_release_age`,
`release_time_lookup`, `unknown_release_age`, `release_age_allow`; verdicts
`DENY_RELEASE_TOO_NEW` and `DENY_RELEASE_AGE_UNKNOWN`), off by default because it calls
the registry, with 168 hours recommended in the docs. Unknown age defaults to `deny`. No
snapshot age check or scheduled refresh in this PR ("a separate pending item").

Why: GHSA-h82f-cjm4-g22r (`@guicai777/mcp-doctor` 1.0.1) was installable for four days
before its advisory existed, so no list could have refused it.
