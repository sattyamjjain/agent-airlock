# `airlock permission-prompt`: answer `claude -p` permission prompts

In non-interactive mode Claude Code can hand each permission prompt to an MCP tool.
`airlock permission-prompt` serves that tool over stdio under a policy file, reloaded when
it changes:

```json
{"mcpServers": {"airlock": {"command": "airlock", "args": ["permission-prompt", "--policy", "/etc/airlock/policy.toml"]}}}
```

```console
$ claude -p --mcp-config airlock.json --permission-prompt-tool mcp__airlock__permission_prompt "..."
```

By default each request's input is screened by the door engine as well as its tool name,
as the [Claude Code hook](../doors/hooks.md) does: `Write` to a path outside the policy's
roots is denied even where `Write` is allowed. One admitted request charges one rate
token; a refused one gives it back. The command loads the policy without refs, so the
policy names no approver and an escalated tool is denied; to have a person decide, build
the server in Python, `permission_prompt_server(policy, screen_input=True)` with a policy
whose `approver` asks them. A masked secret comes back as `updatedInput`. Filesystem roots
come from the file's `[airlock.filesystem]` table. A relative path is read in the server's
working directory, the one `claude -p` started it in, where Claude Code's tools open it.
Needs the `[mcp]` extra.

## Options

| Option | |
| --- | --- |
| `--policy FILE` | the policy file; default `$AIRLOCK_POLICY_FILE` |
| `--name NAME` | the MCP server's name, the middle of the tool's name (default `airlock`) |
| `--agent-id ID` | the identity the policy checks; default `$AIRLOCK_AGENT_ID` |
| `--no-screen-input` | decide by tool name only, from the policy as it was at start (as before 0.14.0) |

## Exit codes

| Code | |
| --- | --- |
| 0 | the client closed the session |
| 2 | no policy, a policy that does not load, or FastMCP missing |
