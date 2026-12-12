---
date: 2026-10-28
decided_by: Sattyam Jain (maintainer); the scope reading is Claude's, applied since and never overruled
recorded_by: Sattyam Jain
area: domain
status: accepted
source: session 2026-10-28 (CITATION #392); applied 2026-11-10, 2026-11-14, 2026-11-25, 2026-12-02, 2026-12-05
---
Outside the standing approval, merges are the maintainer's. His short words ("merge",
"merge all", "merge all open prs", typos included) authorize Claude, but only for the PRs
open and named at that moment. A PR opened afterwards (the CITATION bump once PyPI shows a
release, a release PR) waits for a fresh yes. A go-ahead to "do all" covers fixes and merges,
not tagging or publishing: those need their own yes. A work order that lets Claude merge one
PR does not cover another he said he merges himself.

Why: tags and PyPI uploads cannot be undone, and a blanket word given for one set of PRs
should not reach work he has not seen. The auto-mode safety check enforces the same line.
Inside the completeness program, see 2026-12-06-standing-approval-completeness-program.md.
