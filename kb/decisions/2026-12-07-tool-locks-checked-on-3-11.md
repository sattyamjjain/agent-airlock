---
date: 2026-12-07
decided_by: Claude Code session
recorded_by: Sattyam Jain
area: releases-and-distribution
status: accepted
source: session 2026-12-07 (#613; Dependabot PRs #606, #607 and #610 closed)
---
CI's `security` job dry-run installs every `requirements/*.txt` lock on Python 3.11.
Dependabot no longer bumps a Docker base image's Python version or the `@types/node` major.

Why: Dependabot recompiled a lock without its Python 3.11 setting and dropped a pin that only
`publish.yml` needs, which would have broken the next release's SBOM step. Another of its PRs
moved every image to Python 3.15 at once.
