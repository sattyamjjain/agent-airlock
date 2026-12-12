---
date: 2026-11-07
decided_by: Claude (maintainer session)
recorded_by: Sattyam Jain
area: mcp-spec-and-cve-guards
status: accepted
source: session 2026-11-07 (parse_expr fix, 0.10.32); reaffirmed in the bridge guard sessions of 2026-12-12 (0.19.2, 0.19.3)
---
Every guard rule runs in time linear in its input. No two unbounded runs meet in one
pattern, long readers only move forward, and linear-time tests pin the worst shapes. Getting
linear time by capping how far a rule reads is not allowed: a cap is a bypass one past it
(red-team seed 1 on 0.19.1). New shapes are also checked for growth when the input doubles.

Why: these guards sit on the call path. One pinned `parse_expr(` used to exempt the whole
string, and 1 MB took about 6 minutes on 0.10.31. On 2026-12-12 a draft bridge rule took 3
to 4 seconds on ordinary 50 to 100 KB files, which Claude judged far too slow for a guard on
the call path and reworked before release.
