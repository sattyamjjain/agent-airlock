---
date: 2026-12-06
decided_by: Sattyam Jain (maintainer), approving completeness plan item 3.2
recorded_by: Sattyam Jain
area: output-audit-telemetry
status: accepted
source: completeness plan approved 2026-12-06; shipped in 0.15.0
---
`airlock audit export --format ocsf|asim` maps audit records to OCSF API Activity (class 6003) and Sentinel ASIM AgentEvent 1.0.0, with the versions pinned in `siem.py` (OCSF 1.10.0 at 2026-12-12). Previews are never carried. Records the mapper cannot convert are skipped and counted, and the command then exits 1. Tests hold `docs/observability/ocsf.md` and `sentinel-asim.md` to exactly the fields the mapper emits.

Why: on 2026-12-06 there was no ready-made SIEM format. A shipper run on a schedule reads the exit code, so records left out must not look like success.
