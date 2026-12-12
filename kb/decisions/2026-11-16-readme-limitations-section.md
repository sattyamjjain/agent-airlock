---
date: 2026-11-16
decided_by: Sattyam Jain (maintainer), asked for through a peer session (forme-82); he merged it himself
recorded_by: Sattyam Jain
area: claims-docs-and-standards
status: accepted
source: session 2026-11-16, PR #499
---
The README carries a `## Limitations` section stating what Airlock does not do: it checks
before a call and cannot undo one, ships no approval channel, lets every tool through with an
empty allowlist by default, has EffectGuard and ledger-approval limits, and has no benchmark
row with an adaptive attacker. It links the roadmap. The challenge that prompted it is not
named in the README.

Why: an outside AI safety challenge's jury reads the live README and its organiser asked
for limitations. Stating limits is also the repo's claims culture.
