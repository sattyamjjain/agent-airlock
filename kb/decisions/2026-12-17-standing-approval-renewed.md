---
date: 2026-12-17
decided_by: Sattyam Jain (maintainer)
recorded_by: Sattyam Jain
area: releases-and-distribution
status: accepted
source: session 2026-12-17, after the 1.3.1 release ("dont wait for my word, you always do things, already given approval for all")
---
Claude no longer waits for his yes on a merge, tag, release, packaging move (Homebrew tap,
conda recipe) or repository settings change. It does the work and reports what it did. This
approval has no end date, unlike the one of 2026-12-06 that ended at 1.0.

Still his: anything that needs his accounts or credentials (registry accounts, trusted
publishers, tokens), spending his Claude Code or Codex quota on benchmark runs, and text
posted under his name outside the repository. The release rules themselves do not change:
review rounds stay capped at three, a gap stays out of public text until its fix is on PyPI,
and tags go one per push.

Why: asking before each merge, tag and release made him the step everything waited on.
