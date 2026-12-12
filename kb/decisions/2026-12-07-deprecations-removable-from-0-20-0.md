---
date: 2026-12-07
decided_by: Claude Code session (public API review, under the standing approval)
recorded_by: Sattyam Jain
area: releases-and-distribution
status: accepted
source: 0.18.0 session, 2026-12-07
---
The public API review deprecated 26 internal names in 0.18.0. They keep resolving with a
`FutureWarning` and may be removed from 0.20.0, no earlier. The planned versions moved from
0.19.0 and 0.21.0 to 0.18.0 and 0.20.0.

Why: everything planned shipped together as 0.18.0, and RELEASES.md requires two minors
between deprecation and removal.
