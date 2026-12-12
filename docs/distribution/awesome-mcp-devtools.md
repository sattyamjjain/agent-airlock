# Draft: awesome-mcp-devtools

> **Status: submitted 2026-12-09 as [punkpeye/awesome-mcp-devtools#542](https://github.com/punkpeye/awesome-mcp-devtools/pull/542).** The entry and body below are what the pull request carries.

- **Target list:** [`punkpeye/awesome-mcp-devtools`](https://github.com/punkpeye/awesome-mcp-devtools)
  (read 2026-12-08; last push 2026-08-04). Its sibling, `punkpeye/awesome-mcp-servers`,
  takes servers only and points libraries here.
- **Section:** `## Libraries`, "Reusable code libraries and components for MCP servers".
- **Contribution guide:** `CONTRIBUTING.md` asks for one entry per line, the tool name linked
  to its repository, a brief description, the existing format, and alphabetical order within
  the category. The in-file format is `owner/repo`, then the language emoji from the
  Legend (🐍 for Python), then a dash and the description. The `## Libraries` entries are
  not in alphabetical order today; put the line where alphabetical order would place it, as
  the guide asks.
- **Test count:** the format has no room for one. If a count goes in the pull request body,
  use the README TEST-BADGE value at submission time (v0.19.2 = 17,216).

## Entry

```markdown
- [sattyamjjain/agent-airlock](https://github.com/sattyamjjain/agent-airlock) 🐍 - Argument contract for MCP tool calls, in-process: Pydantic strict validation against each tool's signature, undeclared arguments stripped or refused, and fix hints the model can retry against. Works with FastMCP through `@secure_tool`, and `airlock run` puts the same check in front of any stdio MCP server.
```

## PR title

```text
Add sattyamjjain/agent-airlock to Libraries
```

## PR body

```text
Adds agent-airlock to Libraries. I'm its author and maintainer.

It's a Python library that checks the arguments an MCP client or agent passes to a tool before the tool runs: Pydantic strict validation, arguments the tool never declared stripped or refused, and a refusal with fix hints the model can retry against. FastMCP servers use it through @secure_tool, and airlock run starts any stdio MCP server and checks each tools/call against the inputSchema the server listed. Apache-2.0, Pydantic-only core.

Repo: https://github.com/sattyamjjain/agent-airlock
PyPI: https://pypi.org/project/agent-airlock/
```
