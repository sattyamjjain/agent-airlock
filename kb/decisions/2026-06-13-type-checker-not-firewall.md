---
date: 2026-06-13
decided_by: Sattyam Jain (maintainer)
recorded_by: Sattyam Jain
area: domain
status: accepted
source: maintainer session 2026-06-13 (positioning review)
---
Lead with "a type-checker (contract layer) for AI tool calls". Never call Airlock a
"firewall". It is a library, not an MCP server: submit it to security and tooling lists, and
put awesome-list entries in tools sections, not the MCP server registry.

Why: the firewall space is crowded, and the name "Airlock" already collides with a WAF
vendor, several other agent and MCP projects called airlock, and PydanticAI's built-in
validation. The type-checker framing names the wedge (argument validation) directly.
