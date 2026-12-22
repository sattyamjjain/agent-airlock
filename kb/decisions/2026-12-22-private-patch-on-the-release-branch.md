---
date: 2026-12-22
decided_by: Sattyam Jain
recorded_by: Claude session
area: releases-and-distribution
status: accepted
source: 'work order 2026-12-21 for the scheme-shaped path fix: "work on a local branch, do not push it, open no public issue or pull request that describes it", and "The release PR opens once PyPI serves it"; applied for 1.3.10'
---
A patch that carries a private security fix skips the pull requests the release-branch flow
([2026-12-21](2026-12-21-patch-from-a-release-branch.md)) uses. The fixes are reviewed and
tested on local branches. The release commit, with the version bump and the CHANGELOG
section in neutral words, is pushed straight to `release/X.Y.x`, where `ci.yml` and
`codeql.yml` run on the push. `vX.Y.Z` is tagged on that commit and published. Only when
PyPI serves the version do the advisories go public and a pull request titled
`chore(release): X.Y.Z` merge the release branch into `main`. The client tags stay out of
such a patch, since each client's publish workflow refuses a tag that is not on `main`.

A docs pull request follows the release PR. It adds the `SECURITY.md` rows and `vex/`
documents for the advisories, moves `CITATION.cff`, adds any CVE fixture, and carries the
guide and kb text that would have described a fix before it shipped.

Why: a pull request against the public repository describes its fix before a user can
install it, and the release branch is public too. The push carries the code but no
description beyond the CHANGELOG lines, and CI still runs on it.
