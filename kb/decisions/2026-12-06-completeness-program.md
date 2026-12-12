---
date: 2026-12-06
decided_by: Sattyam Jain (maintainer)
recorded_by: Sattyam Jain
area: domain
status: accepted
source: session 2026-12-06 (gap analysis, then the approved plan)
---
Close every one of the 45 gaps the completeness report found, P0 to the end, one at a time,
in eight phases. Each phase ships as one PR and one release (0.12.1, 0.13.0 ... 1.0.0); a
phase too large to review splits into two or three PRs shipped in one release. The engine
(guard protocol, policy file, shadow mode, 0.13.0) comes before the doors (0.14.0), which
reverses the report's proposed order. "Complete" means three tests: every surface a
reasonable adopter expects is present or scoped out in public docs; every threat class is
handled at the call boundary or has a written limit; every public claim matches the code.

Why: he wants Airlock to be the complete answer for any adopter, not a niche Python package.
Engine first means every door loads the same declarative policy instead of a stopgap flag.
