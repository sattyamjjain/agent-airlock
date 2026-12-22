---
date: 2026-12-21
decided_by: Sattyam Jain
recorded_by: Claude session
area: releases-and-distribution
status: accepted
source: 'session 2026-12-21: "yes" to whether a patch ships from release/1.3.x cut at the last tag (asked first, recommended) or waits for the next minor from main'
---
When `main` holds unreleased features and the current minor needs a patch, the patch is cut
from a maintenance branch, not from `main`. The branch is `release/X.Y.x`, created at the
minor's last tag (`release/1.3.x` at `v1.3.9`). The fixes are cherry-picked onto it through
pull requests, the release PR bumps the version there, and `vX.Y.Z` is tagged on that
branch's squash-merge commit. The same fixes then reach `main` in a pull request of their
own, so the next minor carries them.

`ci.yml` and `codeql.yml` run on pushes and pull requests to `release/**` as well as `main`.
`docs.yml` does not: the site is built from `main` only, so a maintenance branch never
publishes older docs over newer ones. The docs for a patch reach `main` with the fixes.

Why: `RELEASES.md` gives the current minor every fix and puts no feature in a patch. A patch
tagged on `main` while `main` holds features would ship those features under a patch
version. Holding the fixes for the next minor would delay them by up to a month, since the
programme allows one minor release a month.
