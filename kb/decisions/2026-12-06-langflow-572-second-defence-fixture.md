---
date: 2026-12-06
decided_by: Claude (maintainer session), settling the disposition under Sattyam Jain's "complete all"
recorded_by: Sattyam Jain
area: cve-triage-and-fixtures
status: accepted
source: session 2026-12-06 afternoon; issue #572 closed 2026-12-06
---
#572 gets a second-defence fixture, `test_cve_2026_128867_langflow_mcp_extra_argument.py`,
with placeholder argument names. The unexpected argument is a ghost argument: stripped under
the default `unknown_args` mode and refused under `BLOCK`, whatever its name. The
authorization order is Langflow's own defect and stays out of scope. The fixture quotes the
NVD text the watcher copies into the issue.

Why: the refusal does not depend on the name the advisory withheld, so no payload had to be
invented after all. Sattyam had asked for every pending disposition to be settled.
