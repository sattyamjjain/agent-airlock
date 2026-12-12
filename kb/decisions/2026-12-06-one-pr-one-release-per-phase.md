---
date: 2026-12-06
decided_by: Sattyam Jain (maintainer)
recorded_by: Sattyam Jain
area: releases-and-distribution
status: accepted
source: completeness plan approval, 2026-12-06
---
Each phase of the completeness program ships as one PR and one release (0.12.1, 0.13.0, and
on to 1.0.0). A phase too large to review splits into two or three PRs that ship in one
release. Engine work (0.13.0) came before the doors (0.14.0), reversing the gap report's
proposed order.

Why: each phase stays reviewable and shippable. Every door loads the same policy file, so the
engine had to exist first.
