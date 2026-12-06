# `airlock run`

```text
airlock run [--policy FILE] [--agent-id ID] [--pins tofu|off] [--pin-file PATH]
            [--allow-binary NAME]... [--container IMAGE] [--container-network NAME]
            -- COMMAND [ARGS...]
```

Starts a stdio MCP server and checks every tool call to it ([what it checks](../doors/mcp-run.md)).
Logs go to stderr; stdout is the MCP transport.

| Option | |
|---|---|
| `--policy FILE` | the policy file (TOML or JSON); default `$AIRLOCK_POLICY_FILE`. Required |
| `--agent-id ID` | the caller's identity; default `$AIRLOCK_AGENT_ID` |
| `--pins tofu\|off` | `tofu` (default) pins the first tool listing and refuses tools that change later |
| `--pin-file PATH` | where the pins persist; default `<state dir>/run-pins/<server>.json` |
| `--allow-binary NAME` | another launcher name to accept as the server's `argv[0]` |
| `--container IMAGE` | run the server in this Docker image, with no network and no capabilities |
| `--container-network NAME` | the container's network (default `none`) |

The state directory is `$AIRLOCK_STATE_DIR`, else `$XDG_STATE_HOME/agent-airlock`, else
`~/.local/state/agent-airlock`; the audit log is there too.

## Exit codes

| Code | |
|---|---|
| the server's | the server exited |
| 2 | no policy, a policy that does not load, a refused server command, or a server that cannot start |
