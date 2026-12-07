# Cline

Cline's hooks page now says only "See details under SDK Plugins page"
([hooks](https://docs.cline.bot/customization/hooks)). An SDK plugin's `beforeTool` hook
can block a call by returning `skip` and a `reason`, but each hook call has a 3-second
timeout and the default `hookErrorMode` is `"ignore"`: a failing hook is recorded and the
run continues as if it returned nothing ([SDK plugins](https://docs.cline.bot/sdk/plugins)).
A check that fails open on a slow answer is not one Airlock builds on, and the page names
the CLI, the hub and the desktop app but not the VS Code extension. So Airlock has no
Cline adapter. Contracts read on 8 December 2026.

## MCP servers through `airlock run`

What Airlock can guard in Cline is its MCP servers. Start each stdio server through
[`airlock run`](mcp-run.md) in `cline_mcp_settings.json` (the CLI's is
`~/.cline/data/settings/cline_mcp_settings.json`, or `$CLINE_MCP_SETTINGS_PATH`; in the
extension, MCP Servers, Configure, Configure MCP Servers):

```json
{
  "mcpServers": {
    "local-server": {
      "command": "airlock",
      "args": ["run", "--policy", "/etc/airlock/policy.toml", "--", "node", "/path/to/server.js"],
      "env": {"API_KEY": "your_api_key"},
      "disabled": false,
      "autoApprove": []
    }
  }
}
```

The fields are Cline's own
([adding and configuring servers](https://docs.cline.bot/mcp/adding-and-configuring-servers));
only `command` and `args` change. Keep `autoApprove` empty for servers whose tools act.

## What this does not cover

Cline's own tools (reading and writing files, running commands) do not go through an MCP
server, so `airlock run` never sees them. Neither does a server reached over HTTP.
