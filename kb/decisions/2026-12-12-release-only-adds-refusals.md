---
date: 2026-12-12
decided_by: Claude (maintainer session), under Sattyam Jain's standing approval of 2026-12-06
recorded_by: Sattyam Jain
area: mcp-spec-and-cve-guards
status: accepted
source: bridge guard sessions, 2026-12-12 (0.19.1 to 0.19.3); benchmarks/adaptive_redteam/RESULTS.md F25 and F26
---
A guard release may only add refusals. Alternative readings of an input form a union: a new
reading or rule goes beside the old one, never in its place. Before release, a differential
against the previous release must find no input it refused that the new code admits. A known
false refusal from an older rule is reported, not removed: seed 2's benign control
`require = make_loader()` then `x = require` stays refused.

Why: 0.19.3's first round of review fixes replaced readings and admitted inputs 0.19.1 had
refused; a differential of 1,680,000 generated inputs found them
(`TestWhat0191RefusedStaysRefused`). Readings that only add cannot reopen a closed bypass.
