---
date: 2026-07-06
decided_by: Sattyam Jain (maintainer)
recorded_by: Sattyam Jain
area: benchmarks-and-red-team
status: accepted
source: v0.8.43 session, 2026-07-06 (maintainer memory notes)
---
With no API key for a model-in-the-loop run, AgentDojo is reported as a deterministic
block-coverage bound (an upper bound on the attack-success reduction), not as an
attack-success rate. The general rule: never fabricate a benchmark number; report the run
you got, zero included.

Why: an invented rate is a claim nothing backs. The bound is free and reproducible.
Model-in-the-loop rows were added later only where they actually ran (gpt-4o-mini; Claude
5.5, a near-null).
