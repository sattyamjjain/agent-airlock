# Kiro

Kiro's Pre Tool Use hook runs a shell command before the agent invokes a tool, in the IDE,
the CLI and Kiro Web ([hook triggers](https://kiro.dev/docs/hooks/types/)). The command
gets the session context as JSON on stdin ([hooks](https://kiro.dev/docs/hooks/)), and a
non-zero exit blocks the call and sends stderr to the agent
([hook actions](https://kiro.dev/docs/hooks/actions/)). Contracts read on 8 December 2026.

## Install

A V3 hook file, `.kiro/hooks/airlock.json` in a workspace (Kiro CLI V3 also loads
`~/.kiro/hooks/` for every workspace):

```json
{
  "version": "v1",
  "hooks": [
    {
      "name": "agent-airlock",
      "trigger": "PreToolUse",
      "action": {"type": "command", "command": "airlock-hook --host kiro || exit 2"},
      "timeout": 30
    }
  ]
}
```

With no `matcher` the hook runs for every tool. `timeout` is in seconds (the default is
60). `airlock-hook` asks [`airlock serve`](serve.md); `airlock hook --host kiro --policy
FILE` decides in-process instead. Kiro CLI 2.x agent configurations take the older
`"preToolUse": [{"command": ...}]` form (see Kiro's
[hooks migration](https://kiro.dev/docs/cli/v3/hooks-migration/)).

## What Airlock reads and answers

| | |
| --- | --- |
| Reads | `hook_event_name`, `cwd`, `session_id`, `tool_name`, `tool_input` |
| MCP tools | named by Kiro's internal id, `mcp_<server>_<tool>` |
| Allow | exit 0, nothing printed |
| Refusal | exit 2, the reason on stderr |
| Ask, changed arguments | refused: Airlock does not use Kiro's `updatedInput` or the separate `PermissionRequest` trigger |

A payload with no `tool_input`, or with it null, is refused. Read as a call with no
arguments, a payload that carried its arguments under another key was allowed while Kiro
ran them. Kiro's documentation shows `tool_input` as an object and does not say it is
ever left out or null.

Relative paths are checked against the payload's `cwd`. Kiro's tools are not in Airlock's
dated snapshot, so each tool is
[pinned](hooks.md#which-schema-a-call-is-checked-against) to its first call's shape.

## Gaps

Kiro's documentation does not say what a hook that times out does to the call, so keep
`timeout` above `airlock-hook`'s own deadline (10 seconds by default) and the hook answers
first. `|| exit 2` turns a missing `airlock-hook` (exit 127) into a refusal on any Kiro
version that reads only exit 2 as a block.
