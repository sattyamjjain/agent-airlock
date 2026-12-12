---
date: 2026-12-05
decided_by: Claude Code session (forced by the version-consistency test)
recorded_by: Sattyam Jain
area: releases-and-distribution
status: accepted
source: 0.11.0 release, 2026-12-05; applied again for 0.13.0 and 0.16.0
---
An X.Y.0 release moves CITATION.cff to X.Y.0 in its own release PR. No citation PR follows.

Why: `tests/test_version_consistency.py` lets CITATION trail pyproject by exactly one patch.
A new minor has no earlier patch in its line, so a CITATION left on the old minor fails.
