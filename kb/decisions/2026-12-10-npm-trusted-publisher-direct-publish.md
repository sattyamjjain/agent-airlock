---
date: 2026-12-10
decided_by: Sattyam Jain (maintainer), on Claude's recommendation
recorded_by: Sattyam Jain
area: releases-and-distribution
status: accepted
source: session 2026-12-10
---
The npm trusted publisher for `@agent-airlock/client` allows a direct `npm publish`, which
npm marks "Not recommended". The package requires two-factor authentication and disallows
tokens. The alternative, `npm stage publish` with a manual approval per release, was not
taken.

Why: the workflow runs `npm publish`, releases ship several times a week, a publish still
needs a tag on the ruleset-protected `main`, and every version carries provenance. A trusted
publisher's fields cannot be changed after creation.
