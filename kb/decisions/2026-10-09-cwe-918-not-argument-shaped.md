---
date: 2026-10-09
decided_by: Claude (maintainer session)
recorded_by: Sattyam Jain
area: cve-triage-and-fixtures
status: accepted
source: #302 triage session, 2026-10-09 (memory notes); scripts/cve_watcher.py comment
---
CWE-918 (SSRF) stays out of the watcher's `ARGUMENT_SHAPED_CWES`. Argument-shaped SSRF is
admitted by the sink phrase "manipulation of the argument" instead. That is how #302
(mcp-server-fetch `url`) was filed and became a second-defence fixture against
`SSRFEgressGuard`. `TestSsrfArgumentShape` pins both directions.

Why: the two CWE-918 records in the first queue (CVE-2026-18905, CVE-2026-77822) are DNS
rebinding inside another process. A human ruled both out of scope, rightly, and promoting
the CWE wholesale would overturn those rulings.
