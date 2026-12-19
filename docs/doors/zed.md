# Zed

Zed's agent has no hook that runs a command before a tool call; its documentation offers
tool approval instead (`agent.tool_permissions.default`, whose default, `"confirm"`,
prompts before any tool action, MCP tool calls included, from Zed v0.224.0)
([MCP in Zed](https://zed.dev/docs/ai/mcp)). Airlock guards what Zed reaches through MCP:
start each local server through [`airlock run`](mcp-run.md). Read on 8 December 2026.

## Install

In Zed's `settings.json` (`zed: open settings file`; `~/.config/zed/settings.json`,
[configuring Zed](https://zed.dev/docs/configuring-zed)), the custom server entry under
`context_servers`, with `command` and `args` wrapped:

```json
{
  "context_servers": {
    "local-mcp-server": {
      "command": "airlock",
      "args": ["run", "--policy", "/etc/airlock/policy.toml", "--allow-binary", "some-command",
               "--", "some-command", "arg-1", "arg-2"],
      "env": {}
    }
  }
}
```

`airlock run` starts only a known launcher (`npx`, `uvx`, `node`, `python3`, ...) unless
`--allow-binary` names the server's own binary, as above for Zed's placeholder
`some-command`. `airlock` must be on the `PATH` Zed starts servers with, or give its
absolute path as `command`.

## What this does not cover

The tools Zed's agent provides itself do not go through an MCP server, so `airlock run`
never sees them; keep Zed's tool approval on for those. A remote (HTTP) server is not
covered either.
