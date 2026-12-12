---
date: 2026-11-01
decided_by: Sattyam Jain (maintainer), decisions D1 and D2 of the 2026-11-01 work order
recorded_by: Sattyam Jain
area: cve-triage-and-fixtures
status: accepted
source: session 2026-11-01 (memory notes); fixes released in 0.10.29
---
A bypass of Airlock itself, reported or found by us, goes through a private GitHub security
advisory before its fix ships. The first three: GHSA-52hc-jp32-qrr3 (a reporter's, fixed in a
private fork), GHSA-x5gw-p3qx-957x and GHSA-frh2-wmph-r344. Once fixed, each is a row in
SECURITY.md's "Fixed security issues" table, from which `scripts/gen_vex.py` writes `vex/`.

Why: coordinated disclosure. The bypass stays private until users can upgrade to the fix.
