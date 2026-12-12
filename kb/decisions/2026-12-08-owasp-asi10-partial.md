---
date: 2026-12-08
decided_by: Claude Code session (row-by-row re-verification of all three OWASP matrices)
recorded_by: Sattyam Jain
area: claims-docs-and-standards
status: accepted
source: re-verification for 0.18.0, 2026-12-07 and 2026-12-08; stale pages fixed in PR #634
---
OWASP ASI10 (Rogue Agents) is Partial, citing `agent_airlock.quarantine` and the
`quarantine_defaults` preset. Its block rate is not measured (`n=0`). Pages that still called
it monitor-only were corrected.

Why: the re-verification credited quarantine as partial coverage. The previous day's point
still keeps it short of Full: quarantine contains an agent, it does not detect one. On
2026-12-12 the maintainer confirmed that reason: containing a rogue agent is partial
coverage of ASI10.
