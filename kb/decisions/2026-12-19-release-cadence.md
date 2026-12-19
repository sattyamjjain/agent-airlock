---
date: 2026-12-19
decided_by: Sattyam Jain (maintainer)
recorded_by: Sattyam Jain
area: releases-and-distribution
status: accepted
source: programme order of 19 Dec 2026 (R2)
---
At most one minor release per calendar month. A patch release ships only for a private
advisory fix, a correctness bug, or a CVE fixture that changes no default; no feature rides a
patch. Advisory fixes ship as soon as they are ready, as before. `RELEASES.md` states this
cadence under "Cadence".

The 30-day benchmark freshness gate is unchanged. If a release is blocked on a row that
needs his plan quota, the release is parked for him; a row is never re-dated.

Why: 1.0.0 and three minors shipped in one week of December 2026. Someone adopting Airlock
needs a line that holds still long enough to evaluate. This narrows the
[patch-vs-minor rule](2026-12-11-patch-vs-minor-rule.md) without replacing it.
