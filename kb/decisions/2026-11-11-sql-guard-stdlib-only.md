---
date: 2026-11-11
decided_by: Sattyam Jain (maintainer)
recorded_by: Sattyam Jain
area: mcp-spec-and-cve-guards
status: accepted
source: session 2026-11-11 (PR #466, CVE-2026-125322 class); released in 0.10.34
---
`ReadOnlySQLGuard` is a stdlib-only tokenizer, one per dialect. No `sqlparse` and no other
parser dependency.

Why: the installed core is Pydantic-only (`scripts/check_core_deps.py` enforces it), and the
guard must work on a bare install. The consequence is stated in its docstring: it refuses on
a keyword's presence, so a column named like a write keyword (`copy`, `call`) must be quoted,
and the docs pair it with a read-only database role.
