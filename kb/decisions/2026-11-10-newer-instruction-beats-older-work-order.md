---
date: 2026-11-10
decided_by: Claude session, as process; accepted by Sattyam Jain (maintainer)
recorded_by: Sattyam Jain
area: domain
status: accepted
source: session 2026-11-10 (fold into #458); applied 2026-11-28, 2026-11-29, 2026-12-02
---
A newer instruction from the maintainer beats an older pasted work order, and Claude says
so. Of two pasted versions of the same order, do the later one. Where an order conflicts
with the repo's rules (for example it asks for `[Unreleased]` CHANGELOG entries), follow the
repo and list each deviation in the PR body. Re-measure the order's CONTEXT and "before"
figures on current `main` instead of copying them, drop items already fixed, and check a
duplicate order against `main` rather than redoing it.

Why: orders are often written against an older commit ("main moves"), and the repo's gates
fail on what an order sometimes asks for.
