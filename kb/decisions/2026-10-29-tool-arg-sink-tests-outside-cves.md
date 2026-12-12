---
date: 2026-10-29
decided_by: Sattyam Jain (maintainer), in his spec for #396
recorded_by: Sattyam Jain
area: cve-triage-and-fixtures
status: superseded-by 2026-11-10-cve-modules-for-feature-tested-cves.md
source: spec for PR #396 (ToolArgSinkGuard), 2026-10-29 (memory notes)
---
The tests for `ToolArgSinkGuard` and the October CVEs it answers go in
`tests/test_tool_arg_sink_guard.py`, not in `tests/cves/`.

Why: his spec for the guard's first release kept them beside the feature. (The same spec's
other rule, that the refusal names the offending token, still holds.)
