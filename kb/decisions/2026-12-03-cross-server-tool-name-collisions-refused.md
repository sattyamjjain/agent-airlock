---
date: 2026-12-03
decided_by: Sattyam Jain (maintainer), work order
recorded_by: Sattyam Jain
area: mcp-spec-and-cve-guards
status: accepted
source: work order 2026-12-03 (PR #573); released in 0.10.41; CVE-2026-76097
---
`check_tool_name_collisions` and `validate_tool_name_collisions` refuse every copy of a tool
name that two MCP servers both list, naming both servers. Names are compared after NFKC, case
folding and reading `-` as `_`, so `Read-File` collides with `read_file`. A name listed twice
by one server is still judged by `ToolDefinitionPinGuard.check_listing`, as before.

Why: Docker MCP Gateway before 0.43.1 merged servers into one namespace without scoping
names, so one server answered for another's tool (CVE-2026-76097). Which copy a client would
keep is not something to guess, so every copy is refused.
