---
date: 2026-11-01
decided_by: Sattyam Jain (maintainer)
recorded_by: Sattyam Jain
area: policies-and-presets
status: superseded-by 2026-12-12-empty-allowlist-denies-from-0-20-0.md
source: session 2026-11-01, outside-feedback work order, decision D3
---
The default for an empty `allowed_tools` (every tool allowed unless `default_deny=True`) changes to deny only in a minor release, planned for 0.11.0, not in the 0.10.29 patch. 0.10.29 adds a once-per-policy `FutureWarning` that says the default will change, and `PERMISSIVE_POLICY` becomes `allowed_tools=["*"]` so it keeps allowing every tool on purpose.

Why: the flip changes which calls are refused for every policy that leaves the allowlist empty. A behaviour change of that size belongs in a minor release, with notice first.
