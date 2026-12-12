---
date: 2026-10-10
decided_by: Sattyam Jain (maintainer)
recorded_by: Sattyam Jain
area: cve-triage-and-fixtures
status: accepted
source: #311 Astron triage, 2026-10-10 (PR #312; memory notes)
---
When no guard refuses a CVE's realistic escape, the CVE gets only a row in the out-of-scope
table in `tests/cves/README.md`: no module and no count bump. #311 (CVE-2026-108263, Astron)
closed that way instead of as a partial `EvalRCEGuard` fixture with a documented limit. Since
applied to #348 (Heym) and #349 (flyto-core).

Why: a fixture would over-claim coverage. `EvalRCEGuard` denies eval-family sinks but allows
plain `import os; os.system(...)`, which was Astron's realistic escape. Contrast
CVE-2026-53710: its payload had to spell `getattr(`, so the guard caught the only viable
escape and a fixture was honest.
