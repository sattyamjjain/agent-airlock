---
date: 2026-09-27
decided_by: Sattyam Jain (maintainer)
recorded_by: Sattyam Jain
area: output-audit-telemetry
status: accepted
source: maintainer session, 2026-09-27 ("deliberately kept" list)
---
Audit logging stays on by default, writing `./airlock_audit.json` in the working directory. `AIRLOCK_AUDIT_LOG_PATH` (0.10.20) moves the default path; `enable_audit_log=False` turns the log off.

Why: moving or silently disabling a security log in a patch release would cut off whoever reads it.
