# Devin (Devin CLI, Devin Desktop and Windsurf)

Windsurf's Cascade hooks page (`docs.windsurf.com/windsurf/cascade/hooks`) now redirects
to Devin Desktop's documentation, which configures hooks in `.devin/hooks.v1.json`
([Devin Desktop](https://docs.devin.ai/desktop/cascade/hooks)). Those are the Devin CLI's
hooks: the same events fire in the Devin CLI, Devin Desktop and cloud sessions
([lifecycle hooks](https://docs.devin.ai/cli/extensibility/hooks/lifecycle-hooks)). The
older Windsurf events (`pre_run_command` and the rest) are no longer documented, and
Airlock has no adapter for them. Contracts read on 8 December 2026.

## Install

`.devin/hooks.v1.json` in a project (the file is the hooks object itself, with no
`"hooks"` wrapper):

```json
{
  "PreToolUse": [
    {
      "matcher": "",
      "hooks": [{"type": "command", "command": "airlock-hook --host devin || exit 2", "timeout": 30}]
    }
  ]
}
```

An empty `matcher` matches every tool; `timeout` is in seconds
([hooks overview](https://docs.devin.ai/cli/extensibility/hooks/overview)). `|| exit 2`
matters: Devin logs any exit other than 2, a timeout or unreadable output as an error and
lets the call run. Devin Desktop neither loads nor runs hooks while a workspace is in
Restricted Mode.

The Devin CLI also reads Claude Code's settings files (`.claude/settings.json` and the
rest) by default (`read_config_from.claude`). A project whose `.claude/settings.json` runs
`airlock-hook --host claude-code` therefore runs it under Devin too, with Devin's tool
names; give Devin its own `--host devin` entry rather than relying on that.

## What Airlock reads and answers

| | |
| --- | --- |
| Reads | `hook_event_name`, `tool_name`, `tool_input`, `session_id` (`prompt_id` is not a call id: every call of one prompt shares it) |
| MCP tools | `mcp__<server>__<tool>` |
| Allow | exit 0, nothing printed |
| Refusal | exit 2, `{"decision": "block", "reason": ...}` on stdout and the reason on stderr |
| Ask, changed arguments | refused: Devin's hooks have no ask, and Airlock does not use `updatedInput` |

A payload with no `tool_input`, or with it null, is refused. Read as a call with no
arguments, a payload that carried its arguments under another key was allowed while Devin
ran them. Devin's documentation lists `tool_input` as the tool's arguments and does not
say it is ever left out or null.

Exit 2 denies the call. Devin's documentation names a JSON decision's `reason` as the
explanation shown to the agent and does not say whether stderr is shown on exit 2, so
Airlock prints both.

## Gaps

- **No working directory.** Devin documents none in the payload (it sets
  `DEVIN_PROJECT_DIR` for the hook). Under a filesystem policy a relative path is refused
  unless the hook is given `--cwd` (or `AIRLOCK_HOOK_CWD`).
- **Built-in tools are pinned.** Devin's tools (`exec`, `read`, `edit`, `write`,
  `apply_patch`, ...) are not in Airlock's dated snapshot, so each is
  [pinned](hooks.md#which-schema-a-call-is-checked-against) to its first call's shape.
