---
date: 2026-12-06
decided_by: Sattyam Jain (maintainer), approving the completeness plan
recorded_by: Sattyam Jain
area: doors
status: accepted
source: completeness plan item 2.5 and the 2026-12-06 gap analysis; shipped in 0.14.0
---
The hook a coding agent runs per tool call is `airlock-hook`, a separate stdlib-only
package (`airlock_hook_client`) that never imports `agent_airlock`. It forwards the payload
to a resident `airlock serve`. The full `airlock hook` can decide in-process, at the cost of
an import per call.

Why: importing `agent_airlock` cold took 0.26 to 0.29 s, against about 134 microseconds
p50 for a guarded call once loaded. A fresh Python per hook call would add a quarter of a
second to every tool call.
