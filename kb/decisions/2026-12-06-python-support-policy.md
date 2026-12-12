---
date: 2026-12-06
decided_by: Sattyam Jain (maintainer)
recorded_by: Sattyam Jain
area: releases-and-distribution
status: accepted
source: completeness session, 2026-12-06 ("always the latest, nothing outdated, compatible with all")
---
Support every CPython that has not reached end of life, plus the newest. A new CPython joins
CI and the classifiers within one release of its final. An end-of-life version is announced
in one release and dropped at the next minor: 3.10 was warned in 0.12.1 and dropped in
0.13.0. 3.14 and 3.15 joined in 0.12.1 after checking Pydantic ships wheels for both. If a
dependency lacks wheels for the newest Python, report it and pin a tracking issue rather than
skip silently.

Why: users get current Pythons, and 3.10 users were not broken without notice.
