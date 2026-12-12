---
date: 2026-11-29
decided_by: Sattyam Jain (maintainer), work order
recorded_by: Sattyam Jain
area: mcp-spec-and-cve-guards
status: accepted
source: work order 2026-11-29 (PR #556); released in 0.10.38
---
`ReadOnlySQLGuard` refuses a quoted identifier at a table's place that reads as a path or
carries a DuckDB file suffix, each part of a dotted name included. Its docstring and docs page
point first at DuckDB's own engine control (`enable_external_access=false` with
`lock_configuration=true`), pinned by a test against a real DuckDB, so CI installs `duckdb`.

Why: DuckDB's replacement scan reads a file from a quoted name it cannot match to a table. A
word list alone stays lexical, so engine control is the first line and the guard the second.
