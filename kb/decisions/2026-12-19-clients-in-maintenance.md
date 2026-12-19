---
date: 2026-12-19
decided_by: Sattyam Jain (maintainer)
recorded_by: Sattyam Jain
area: doors
status: accepted
source: programme order of 19 Dec 2026 (R3)
---
The Go, Java, .NET and Rust clients are in maintenance: they get fixes and move with the
wire schema, and get no new features. The docs label them so. The TypeScript client stays
active. The version and tag mechanics of a release do not change: every client still takes
the release's version and its own tag.

Why: part of putting proof and stability before breadth
([R1](2026-12-19-proof-and-stability-before-breadth.md)). The order names TypeScript as the
one client that stays active.
