---
date: 2026-12-25
decided_by: Sattyam Jain (maintainer)
recorded_by: Sattyam Jain
area: releases-and-distribution
status: accepted
source: his answer of 25 Dec 2026 to the cadence proposal
---
Patch releases ship once a week, on Friday (UTC), and every fix ready by then rides that
release. Only a high or critical advisory, or one that is already public or exploited, ships
outside it. A medium or low advisory waits for the Friday release, and its GHSA is published
with it. The clients move with each release, Homebrew and conda-forge a day after PyPI. The
rest of the [19 December cadence](2026-12-19-release-cadence.md) stands: at most one minor a
month, no feature in a patch, benchmark rows re-run and never re-dated.

Why: the 19 December rule let every advisory fix ship as soon as it was ready, and five
patch releases (1.3.5 to 1.3.9) shipped in about 20 hours. Each one asks downstream users,
the client registries and the Homebrew and conda packages to move again. Under this rule
the eight patches from 19 to 24 December would have shipped as one release on 25 December.
Friday is the weekday the first weekly release (1.3.13) ships on.
