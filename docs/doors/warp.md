# Warp

Warp documents no hook that runs before an agent's tool call or command, and no
permission an external program decides. Its own controls are agent profile permissions: a
command allowlist and a denylist of regular expressions (the denylist wins over both the
allowlist and "Agent decides"), and an MCP allowlist and denylist
([agent profiles and permissions](https://docs.warp.dev/agents/capabilities/agent-profiles-permissions)).
Its rules are guidelines the agent reads ([rules](https://docs.warp.dev/agents/capabilities/rules)),
not a check. Read on 8 December 2026.

## MCP servers through `airlock run`

Warp's command-based MCP servers can run behind [`airlock run`](mcp-run.md). In
`~/.warp/.mcp.json` (every project) or `.warp/.mcp.json` at a project's root
([MCP](https://docs.warp.dev/agents/capabilities/mcp)):

```json
{
  "mcpServers": {
    "filesystem": {
      "command": "airlock",
      "args": ["run", "--policy", "/etc/airlock/policy.toml", "--",
               "npx", "-y", "@modelcontextprotocol/server-filesystem", "/path/to/allowed/files"]
    }
  }
}
```

Project-scoped servers need explicit approval, never start on their own, and need
approving again after Warp restarts.

## Rules

Warp reads a project's `AGENTS.md` (or `WARP.md`, which wins when both exist) and global
rules from `~/.agents/AGENTS.md`. A rule can tell the agent how to treat Airlock's
refusals from those MCP servers, which is all it can do:

```markdown
## Airlock refusals

A tool result that starts with `AIRLOCK_BLOCK:` is a policy refusal, not an error to
work around. Do not retry the call with the same arguments, and do not reach the same
effect through another tool or a shell command. Follow its fix hints (the lines after
"Fix hints:") if there are any; otherwise tell the user what was refused and why.
```

The agent can ignore it. For shell commands, Warp's command denylist is the control that
holds; Airlock does not see them.
