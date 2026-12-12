---
date: 2026-10-21
decided_by: Claude Code session (release practice)
recorded_by: Sattyam Jain
area: releases-and-distribution
status: superseded-by 2026-12-11-patch-release-pr-moves-citation.md
source: 0.10.26 release session, 2026-10-21
---
CITATION.cff cites the newest published version. It is not bumped in the release PR; a
separate `docs(citation)` PR follows once PyPI shows the new version.

Why: a citation must point at a version people can install, and the release PR merges before
PyPI has it.
