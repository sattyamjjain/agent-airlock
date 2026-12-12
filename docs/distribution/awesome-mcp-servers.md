# Draft: awesome-mcp-servers (do not submit)

> **Status: do not submit.** Nothing here is auto-submitted.

Both candidate repositories were checked on 2026-09-15, and the reason still holds on
2026-12-08:

- `punkpeye/awesome-mcp-servers` scopes itself in `CONTRIBUTING.md` to servers,
  "something you install and run yourself". agent-airlock is a library that guards tool
  calls; it is not an MCP server. `airlock run` (0.16.0) starts a server you name and checks
  its calls, but it is a proxy in front of a server, not a server with tools of its own.
- `wong2/awesome-mcp-servers` does not take pull requests and redirects to the mcpservers.org
  server index, which indexes runnable servers.

The right home in the punkpeye family is
[`punkpeye/awesome-mcp-devtools`](https://github.com/punkpeye/awesome-mcp-devtools) under
`## Libraries`: see [`awesome-mcp-devtools.md`](awesome-mcp-devtools.md).

If a test count is ever needed for a list in this family, use the README TEST-BADGE value at
submission time (v0.19.1 = 16,943).
