---
date: 2026-11-11
decided_by: Claude (maintainer session)
recorded_by: Sattyam Jain
area: mcp-spec-and-cve-guards
status: accepted
source: session 2026-11-11 (0.10.34)
---
With `dialect="generic"`, the default, `ReadOnlySQLGuard` reads each value as MySQL,
PostgreSQL and SQLite and refuses when any reading refuses. Keep the union; never merge the
dialects into one ruleset.

Why: a single generic ruleset fails open. `SELECT 1 # 2; DROP TABLE t` is one statement on
MySQL, where `#` starts a comment, and two on PostgreSQL.
