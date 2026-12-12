---
date: 2026-12-06
decided_by: Sattyam Jain (maintainer)
recorded_by: Sattyam Jain
area: releases-and-distribution
status: accepted
source: Phase 0 session, 2026-12-06 ("Approved on all three")
---
The unused `PYPI_API_TOKEN` repository secret was deleted. PyPI uploads go only through
Trusted Publishing from `publish.yml`, with PEP 740 attestations. A PyPI token is never added
back.

Why: Trusted Publishing has made every upload since 0.10.20. A stored token is a credential
that can leak and is not needed.
