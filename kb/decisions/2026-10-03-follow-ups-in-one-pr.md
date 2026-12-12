---
date: 2026-10-03
decided_by: Sattyam Jain (maintainer)
recorded_by: Sattyam Jain
area: domain
status: accepted
source: session 2026-10-03; reaffirmed 2026-11-10 ("Lets complete everything in one pr", #458 fold) and 2026-12-12
---
When Claude finds issues along the way, all of them go into one PR with the work at hand,
root causes chased, "make it hundred percent complete". A gap found in the guard being
fixed goes in the same PR even if this change did not cause it. Pending work orders fold
into the open PR at one version instead of a stack of PRs. The version bump the release
needs goes in too. Merge, tag and release still follow the approval rules.

Why: he would rather review one complete change than several partial ones, and expects the
root cause fixed, not the first symptom. Three PRs mean three release cycles.
