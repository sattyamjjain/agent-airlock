---
date: 2026-10-05
decided_by: Claude (maintainer session)
recorded_by: Sattyam Jain
area: cve-triage-and-fixtures
status: accepted
source: #284 triage session, 2026-10-05 (memory notes)
---
The CVE watcher's classifier stayed unchanged after #284 (CVE-2026-55176, Soft Machine) was
filed on the sink word `shell` alone. Its `candidate` label is a triage prior: a human
disposition decides, and out of scope is a valid answer for something it filed.

Why: its result is a prior, not a verdict. In #284 the word `shell` described where the
attacker sits, and CWE-863 is not argument-shaped; the out-of-scope row is the cheap,
checkable answer. `tests/test_cve_watcher.py` pins the first queue's split (4 issues, not 10).
