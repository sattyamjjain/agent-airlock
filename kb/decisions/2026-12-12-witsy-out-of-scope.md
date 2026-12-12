---
date: 2026-12-12
decided_by: Sattyam Jain (maintainer), work order ("do these")
recorded_by: Sattyam Jain
area: cve-triage-and-fixtures
status: accepted
source: work order 2026-12-12; issue #668 closed 2026-12-12
---
CVE-2026-149091 (Witsy through 3.5.2) is out of scope:
out-of-scope-because Witsy runs model-written artifact HTML in a same-origin iframe that
reaches its preload API. It has a row in the out-of-scope table and no module.

Why: that path is the app's own renderer and IPC. No tool-call argument Airlock checks
carries it.
