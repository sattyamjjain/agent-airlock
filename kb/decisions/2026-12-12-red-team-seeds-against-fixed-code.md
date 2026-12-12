---
date: 2026-12-12
decided_by: Sattyam Jain, on Claude's recommendation
recorded_by: Sattyam Jain
area: benchmarks-and-red-team
status: accepted
source: red-team session, 2026-12-12 (seeds 1 to 9 approved once seed 0's fixes had merged)
---
More red-team seeds run only against a release that contains the fixes for the previous
seed's findings. A replay of old candidates against a fix is reported as a replay, not as a
fresh seed.

Why: a seed run against unfixed code finds the same gaps again. Against fixed code, any
finding is new.
