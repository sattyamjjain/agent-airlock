---
date: 2026-12-11
decided_by: Claude Code session
recorded_by: Sattyam Jain
area: releases-and-distribution
status: accepted
source: 0.18.3 and 0.19.0 releases, 2026-12-11; checklist line added in #659
---
Push `vX.Y.Z` and each client tag (`clients/go/`, `clients/rust/`, `clients/dotnet/`,
`clients/java/`, `ts-client-`) in its own `git push`, then check that each registry workflow
has a run for the new tag. If one fired nothing, delete the remote tag and push the same local
tag object back alone.

Why: GitHub creates no push event when more than three tags arrive in one push, and the
registry workflows have no manual trigger. 0.18.3's five tags in one push started none of the
three client publishes.
