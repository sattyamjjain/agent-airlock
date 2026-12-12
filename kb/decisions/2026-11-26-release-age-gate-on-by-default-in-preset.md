---
date: 2026-11-26
decided_by: Sattyam Jain (maintainer)
recorded_by: Sattyam Jain
area: package-install-checks
status: accepted
source: work order in session, 2026-11-26 ("merge all open prs"); PR #546, shipped in 0.10.37
---
`npm_oidc_publish_window_guard_defaults()` turns the release-age gate on by default at
`DEFAULT_MIN_RELEASE_AGE_HOURS` = 168; `min_release_age_hours=None` opts out. A guard built
by hand keeps its own default (off) and logs `oidc_publish_window_release_age_off` once per
process. Offline hosts pass their own lookup, list names in `release_age_allow`, or turn
the gate off.

Why: five malware packages published on 2026-11-25 (four on PyPI, one on npm) were in no
snapshot. With 168 hours all five are refused, and the same names 200 days old are allowed.
Sattyam called it "class control": age, not a name list, decides.
