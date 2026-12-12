---
date: 2026-12-11
decided_by: Claude Code session (release practice, under the standing approval)
recorded_by: Sattyam Jain
area: releases-and-distribution
status: accepted
source: 0.18.3 release, 2026-12-11; applied for 0.19.2 (CITATION at 0.19.1) and 0.19.3
---
A patch release PR moves CITATION.cff to the newest version already on PyPI, with that
version's CHANGELOG date, so CITATION sits exactly one patch behind. No citation PR follows.

Why: the version-consistency test allows exactly one patch behind, and the newest published
version is one a reader can install. Doing it in the release PR saves a PR per release.
