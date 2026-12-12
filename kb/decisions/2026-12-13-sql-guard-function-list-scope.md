---
date: 2026-12-13
decided_by: Sattyam Jain (maintainer)
recorded_by: Sattyam Jain
area: mcp-spec-and-cve-guards
status: accepted
source: session 2026-12-12 and 2026-12-13 (0.20.0 work order and two independent reviews); shipped in 0.20.0
---
`ReadOnlySQLGuard`'s function list covers functions that read or write server files or read
their metadata, run commands, connect to another server, or run SQL held in a string. The
guard does not read inside string literals, so every function of core PostgreSQL, dblink,
tablefunc, xml2, Citus and pg_background that runs SQL held in a string is on the list,
whatever that SQL says. Families are refused by name prefix where `(` follows (`dblink_`,
`pg_ls_`, `pg_file_`, `crosstab`, `run_command_on_`, `pg_background_`), so names a later
release adds are covered and a column so named passes. `set_config` and the large-object
writers (`lo_put`, `lo_from_bytea`, `lo_create`) stay outside the list, and the docstring says
so: row-level security setups call `set_config` in read queries, and the large-object
writers write database rows, not server files. A name from another extension is added only
after it is checked against that extension's own documentation.

Why: until 0.20.0 the list named part of each family (`dblink` and `dblink_exec` only, no
`pg_stat_file`, no query-text functions beyond `query_to_xml` and `ts_stat`), which is the
incomplete-denylist defect CWE-184 describes. Prefixes close a family, and naming the sources
keeps the docstring's claim true. The 0.20.0 triage and two independent reviews each found
names the list still missed.
