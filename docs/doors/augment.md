# Augment (Auggie CLI)

Auggie's `PreToolUse` hook gets the call as JSON on stdin and blocks it on exit 2, with
stderr shown to the agent ([hooks](https://docs.augmentcode.com/cli/hooks)). It also runs
for the tool calls a sub-agent makes. Contracts read on 8 December 2026.

## Install

In `/etc/augment/settings.json` (system-wide, the highest precedence; administrators'
policy), `~/.augment/settings.json`, or a workspace's `.augment/settings.json`:

```json
{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": ".*",
        "hooks": [{"type": "command", "command": "airlock-hook --host augment || exit 2", "timeout": 30000}]
      }
    ]
  }
}
```

`".*"` (or no matcher) is what also matches MCP tools; a plain name or regex without the
`mcp:` prefix does not. `timeout` is in milliseconds. `|| exit 2` matters: any exit but 2,
a timeout or a crash lets the call run. Auggie runs every matching hook from every
settings file, so a user's own hooks run beside the system one; its documentation
describes no way to turn them off.

The workspace files are CLI-only; the system and user files are read by the CLI, VS Code
and IntelliJ, but Augment's page does not say whether hooks run inside the IDE extensions.
Test there before relying on it.

## What Airlock reads and answers

| | |
| --- | --- |
| Reads | `hook_event_name`, `cwd`, `conversation_id` (the session), `tool_name`, `tool_input` |
| MCP tools | `{toolName}_{serverName}`, as Auggie names them (both halves can contain `_`) |
| Allow | exit 0, nothing printed |
| Refusal | exit 2, the reason on stderr |
| Ask, changed arguments | refused: `deny` is the only JSON decision Auggie supports |

A payload with no `tool_input`, or with it null, is refused. Read as a call with no
arguments, a payload that carried its arguments under another key was allowed while Auggie
ran them. Augment's reference marks `tool_input` as always sent, an `object`.

Relative paths are checked against `cwd`. Auggie's tools (`bash`, `read`, `edit`,
`write`, ...) are not in Airlock's dated snapshot, so each is
[pinned](hooks.md#which-schema-a-call-is-checked-against) to its first call's shape.
