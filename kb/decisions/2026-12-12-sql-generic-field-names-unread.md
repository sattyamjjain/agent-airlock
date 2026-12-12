---
date: 2026-12-12
decided_by: Claude (maintainer session), under Sattyam Jain's standing approval of 2026-12-06
recorded_by: Sattyam Jain
area: mcp-spec-and-cve-guards
status: accepted
source: adaptive red-team seed 0 session, 2026-12-12 (0.19.1)
---
`ReadOnlySQLGuard` leaves generic argument names unread: `expression`, `queryString`,
`command`, `script`, `body`, `note`. A server that runs SQL from one of them names it in
`statement_fields` or `fragment_fields`.

Why: those names usually hold ordinary text, and reading them as SQL would refuse everyday
calls. The cost is known and published: red-team seed 0 still had 6 writing attacks admitted
through these names.
