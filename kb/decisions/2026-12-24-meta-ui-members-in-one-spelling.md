---
date: 2026-12-24
decided_by: Sattyam Jain (planning question for 1.3.12)
recorded_by: Claude session
area: doors
status: accepted
source: 1.3.12 planning question of 2026-12-24, answered "Yes, in 1.3.12"; shipped in 1.3.12
---
`airlock run` reads the MCP Apps `_meta.ui` of a `ui://` resource, its `csp`, and a tool's
`_meta.ui` in one spelling, like the members the MCP schema defines: a key there that is an
MCP Apps member spelled in another case (`Csp` beside `csp`, `ConnectDomains`) withholds the
resource or the tool. The rest of `_meta` stays open, as the 1.3.12 work order set it.
`tests/doors/test_member_names_1_3_12.py` holds both sides.

Why: `airlock run` decides on `_meta.ui` (the CSP domains a UI may load from, whether a tool
is app-only), so it is a member Airlock reads, not an open field it passes on. A `ui://`
resource whose `_meta.ui` held both `csp` and `Csp` passed the CSP check on `csp`, while a
host that decodes `_meta.ui` into a Go struct could read `Csp`, the last key it sees.
