---
date: 2026-12-11
decided_by: Sattyam Jain (work orders)
recorded_by: Sattyam Jain
area: releases-and-distribution
status: accepted
source: work orders, 2026-12-11 (0.18.3 and 0.19.0)
---
A patch release carries bug and security fixes: the pydantic-ai floor shipped as 0.18.3. New
public API, a new default network call, a new verdict or a new default refusal in a preset
makes a minor release: the malware lookup and the non-registry refusal shipped as 0.19.0.

Why: RELEASES.md's versioning promise. Someone pinned to a minor line should not get new
network calls or new default refusals in a patch.
