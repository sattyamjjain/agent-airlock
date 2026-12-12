---
date: 2026-11-10
decided_by: Claude Code session, accepting an audit agent's finding after spot-checking it
recorded_by: Sattyam Jain
area: claims-docs-and-standards
status: accepted
source: 0.10.33 session, 2026-11-10
---
OWASP MCP Top-10 rows MCP02, MCP03, MCP04, MCP08 and MCP10 moved from Full to Partial, and
the table got a generated evidence page with tests.

Why: those Full rows rested on helpers `@Airlock` never calls on the call path. A coverage
label is a public claim, so the evidence was checked before the downgrade was accepted.
