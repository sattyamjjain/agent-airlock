---
date: 2026-12-24
decided_by: Sattyam Jain (planning question for 1.3.12)
recorded_by: Claude session
area: releases-and-distribution
status: accepted
source: 1.3.12 planning question of 2026-12-24, answered "Ship on what's done"; applied to 1.3.12 only
---
1.3.12's two fixes (MCP member names in `airlock run` and `airlock ext-mcp`, FastMCP tool
versions under `pin_guard`) shipped on one independent review each, the bug review, with
its findings fixed and re-tested. The second review, which looks for ways around a fix,
could not be run. The release rested on that review plus the session's own checks: a
mutant run per fix, the pin tests on nine FastMCP setups (2.14.7 to 4.2.11), failing-first
runs against the 1.3.11 code, and a Go MCP server run behind `airlock run`.

This is a one-off, as the same call was for 1.3.11's shell and `scan-skills` fixes. A
private fix still gets both reviews by default.

Why: the second review could not be run, and Sattyam chose to release on the work done
rather than hold both fixes for it.
