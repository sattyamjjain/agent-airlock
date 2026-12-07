# JetBrains Junie

Junie documents no hook that runs before a tool call and no way for an external program
to allow or deny one. Its guidelines are context the agent reads
([guidelines and memory](https://junie.jetbrains.com/docs/guidelines-and-memory.html)),
not a check, so nothing below makes Junie refuse a call. Read on 8 December 2026.

## MCP servers through `airlock run`

Junie CLI's MCP servers can run behind [`airlock run`](mcp-run.md). In `.junie/mcp/mcp.json`
(project) or `~/.junie/mcp/mcp.json` (every project)
([Junie CLI MCP configuration](https://junie.jetbrains.com/docs/junie-cli-mcp-configuration.html)):

```json
{
  "mcpServers": {
    "Context7": {
      "command": "airlock",
      "args": ["run", "--policy", "/etc/airlock/policy.toml", "--", "npx", "-y", "@upstash/context7-mcp"],
      "env": {"ENV_VAR": "value"}
    }
  }
}
```

A project's server waits in "Approval required" until you approve it in `/mcp`, and again
after its command changes. That page covers Junie CLI; it does not say whether the IDE
plugin reads the same file.

## Guidelines

Junie reads `.junie/AGENTS.md`, else `AGENTS.md` with `.junie/playbook.md` and
`.junie/rules/*.md`, else the legacy `.junie/guidelines.md`, and `~/.junie/AGENTS.md` for
every project. A guideline can tell the agent how to treat Airlock's refusals from those
MCP servers, which is all it can do:

```markdown
## Airlock refusals

A tool result that starts with `AIRLOCK_BLOCK:` is a policy refusal, not an error to
work around. Do not retry the call with the same arguments, and do not reach the same
effect through another tool or a shell command. Follow its fix hints (the lines after
"Fix hints:") if there are any; otherwise tell the user what was refused and why.
```

The agent can ignore it. Only the MCP calls that pass through `airlock run` are checked.
