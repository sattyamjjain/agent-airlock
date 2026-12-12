---
date: 2026-12-12
decided_by: Claude (maintainer session), under Sattyam Jain's standing approval of 2026-12-06
recorded_by: Sattyam Jain
area: mcp-spec-and-cve-guards
status: accepted
source: adaptive red-team seed 0 session, 2026-12-12 (PR #664); released in 0.19.1
---
Plain text in a row field (`data`, `values`, `rows`), or as a list item there, is read as SQL
under every dialect, bare and after a quote a server may add. It is refused when it starts
with a statement word or puts one after `;`. So `{"data": "Update address"}` is refused, and
the docs tell users to put such a value under a column key: `{"data": {"note": "Update
address"}}`. Of unreadable text, only a quote left open at the end (`O'Brien`) is tolerated.

Why: seed 0 sent statements as plain text in a row field, which the guard used to pass as
data. The statement-word list errs wide on purpose: every statement word of the four databases.
