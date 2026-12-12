---
date: 2026-12-08
decided_by: Claude Code session, following Homebrew's own tooling
recorded_by: Sattyam Jain
area: releases-and-distribution
status: accepted
source: 0.17.0 and 0.18.0 packaging, 2026-12-08; applied 2026-12-11 and in #663 (2026-12-12)
---
The Homebrew formula and the conda-forge recipe move to a new version only after it has been
on PyPI for a day. A version superseded the same day is skipped, as 0.18.3 was.

Why: `brew update-python-resources` resolves with pip's `--uploaded-prior-to=P1D` and refused
0.17.0 on its first day, and the tap's daily autobump leaves a release alone for its first day
("release cooldown").
