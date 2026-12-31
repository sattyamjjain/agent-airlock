---
date: 2026-12-31
decided_by: Sattyam Jain
recorded_by: Claude (maintainer session)
area: cve-triage-and-fixtures
status: accepted
source: work order of 2026-12-31
---
The CVE watcher opens an issue only for an argument-shaped record that scores 7.0 or more, or
that NVD has not scored yet (`MIN_FILED_CVSS`). The cap of 3 per run and the backlog limit
count only those records.

Why: the cap was applied before the shape was read, so high-scored records that never get an
issue came back every run and used the places. CVE-2026-160654, CVE-2026-160584,
CVE-2026-161875 and CVE-2026-159269 got no issue. Every issue opened since 10 October 2026
scores 7.5 or more, so 7.0 keeps the queue as it was; with no minimum it would be about nine a
week.
