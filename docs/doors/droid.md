# Factory Droid

Droid's `PreToolUse` hook takes Claude Code's shape: the payload on stdin, exit 2 to
block with the reason on stderr
([hooks reference](https://docs.factory.com/reference/hooks-reference)). Contracts read on
8 December 2026.

## Install

`~/.factory/hooks.json` (every project) or `.factory/hooks.json` at a project's git root,
keyed by event name:

```json
{
  "PreToolUse": [
    {
      "matcher": "*",
      "hooks": [
        {"type": "command", "command": "airlock-hook --host droid", "timeout": 30, "onFailure": "block"}
      ]
    }
  ]
}
```

In `settings.json` or `settings.local.json` the same object goes under a `"hooks"` key.
`"*"` matches every tool, built-in and MCP; `timeout` is in whole seconds (default 60).
`onFailure: "block"` matters: without it a hook that times out, cannot start or exits
anything but 2 lets the call run.

For an organization, put the hook in Enterprise Controls' managed settings, whose hooks
lower levels cannot remove, and set `allowManagedHooksOnly: true` so that only org-managed
hooks (and those of org-enabled plugins) load.

## What Airlock reads and answers

| | |
| --- | --- |
| Reads | `hook_event_name`, `session_id`, `cwd`, `tool_name`, `tool_input` |
| MCP tools | `mcp__<server>__<tool>` |
| Allow | exit 0, nothing printed: the call goes on to Droid's own permission rules |
| Refusal | exit 2, the reason on stderr |
| Ask, changed arguments | refused: Droid's `ask` leaves its normal permissions in place rather than asking the person, and Airlock does not use `updatedInput` |

A payload with no `tool_input`, or with it null, is refused. Read as a call with no
arguments, a payload that carried its arguments under another key was allowed while Droid
ran them. Droid's reference lists `tool_input` for `PreToolUse` and does not say it is
ever left out or null.

Relative paths are checked against `cwd`. Droid's built-in tools (`Execute`, `Read`,
`Edit`, `Create`, `ApplyPatch`, ...) are not in Airlock's dated snapshot, so each is
[pinned](hooks.md#which-schema-a-call-is-checked-against) to its first call's shape; a
policy written for Claude Code's `Bash` does not match Droid's `Execute`.

## Gaps

Droid's reference does not say whether `PreToolUse` fires for the tool calls of a `Task`
subagent.
