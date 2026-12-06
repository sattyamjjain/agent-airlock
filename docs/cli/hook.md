# `airlock hook`: a coding agent's pre-tool-use hook

`airlock hook --host claude-code|codex|copilot|cursor|gemini|docker-mcp` reads the host's hook
payload on stdin and answers in that host's shape (`docker-mcp` is the Docker MCP Gateway's
`before` interceptor: [doors: gateways](../doors/gateways.md)). With a serve URL it asks
[`airlock serve`](serve.md); otherwise it decides in-process under the policy file. Which
host can do what: [doors: hooks](../doors/hooks.md).

```console
$ echo '{"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": {"command": "ls"}}' \
    | airlock hook --host claude-code --policy policy.toml
$ echo $?
0
```

`airlock-hook --host <host>` is the same hook through `airlock serve` only, in a script
that imports nothing from `agent_airlock`, which is what a host should run per call.

## Options

| Option | |
| --- | --- |
| `--host HOST` | the coding agent, or `docker-mcp` |
| `--policy FILE` | decide in-process under this policy; default `$AIRLOCK_POLICY_FILE` |
| `--serve URL` | ask `airlock serve` here (`http://...` or `unix:/path`); default `$AIRLOCK_SERVE_URL` |
| `--token-file FILE` | default `$AIRLOCK_SERVE_TOKEN_FILE`, else `serve.token` in the state directory |
| `--timeout S` | seconds to wait for `airlock serve`; default `$AIRLOCK_HOOK_TIMEOUT`, else 10 |
| `--cwd DIR` | where relative paths are read from when the payload names no working directory (an MCP gateway sends none: give the server's); default `$AIRLOCK_HOOK_CWD`. A payload's own wins |
| `--agent-id ID` | the identity in-process; default `$AIRLOCK_AGENT_ID`, else the host's name |
| `--stateless-ok` | decide in-process under a policy with cross-call settings anyway |

## Pins

```console
$ airlock hook pins list [--json]
$ airlock hook pins approve --host HOST TOOL [--schema FILE]
$ airlock hook pins revoke --host HOST TOOL
```

`approve` widens a tool's pin by the shape it was refused for, or sets it from a JSON
Schema's top-level properties (an empty `properties` pins a tool that takes no arguments); `revoke` forgets it, so the next call pins afresh.

## Exit codes

The host's own: 0 lets the call go on to the host's permission rules, 2 blocks it (with
the reason where the host reads one). `airlock hook pins` exits 0 on success, 1 when
`revoke` finds no pin, 2 on an error.
