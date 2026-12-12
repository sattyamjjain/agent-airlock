---
date: 2026-12-12
decided_by: Sattyam Jain (maintainer)
recorded_by: Sattyam Jain
area: package-install-checks
status: accepted
source: work order in session, 2026-12-12 ("do these"); PR #670, for 0.19.3
---
The same OSV answer the malware lookup reads also reports published advisories. The preset
warns by default (`vulnerable_versions="warn"`: the call is allowed and the decision carries
a note); `"deny"` refuses with `DENY_KNOWN_VULNERABLE_VERSION`. The floor is
`vulnerable_min_severity="HIGH"`; `vulnerable_allow` takes a name or `name@version`. A
malware hit still wins. A record with no severity, or no answer, is a note and never
refuses.

Why: `@circleci/mcp-server-circleci` 0.19.1 (CVE-2026-95858, CRITICAL, fixed in 0.19.2) was
admitted with no note. Warn, not deny, because an OSV outage or a noisy advisory must not
stop installs that were allowed before 0.19.3.
