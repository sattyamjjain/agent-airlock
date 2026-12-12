---
date: 2026-11-20
decided_by: Sattyam Jain (work orders)
recorded_by: Sattyam Jain
area: releases-and-distribution
status: accepted
source: 0.10.36 work orders, 2026-11-20 ("Do not bump the version in this PR", "No [Unreleased] entries"); restated for 0.18.3 by forme-48, 2026-12-11
---
A feature PR does not bump the version and writes no CHANGELOG entry. Its release-note lines
go in the PR body. The next release PR collects every owed line, from all PRs since the last
tag, under the new dated heading, in that one PR.

Why: `check_changelog.py` fails any `[Unreleased]` entry while the declared version is a
released one, and the repo never uses `.dev` versions, so the release PR is the only place
the notes can land.
