# Rolling the hook out with managed settings

Every host below has a hooks location an administrator controls. Run `airlock serve` on
each machine (or as a service) and point the hook at it; `airlock-hook` defaults to
`http://127.0.0.1:8765` and the token in Airlock's state directory. Each snippet runs the
hook on every tool and refuses the call when the hook fails. Field names follow each
host's reference as read on 6 December 2026; where a reference did not show a field
verbatim, the snippet says so. Check them against your host's version before rollout.

## Claude Code

In managed settings (`managed-settings.json`):

```json
{
  "allowManagedHooksOnly": true,
  "env": {"AIRLOCK_SERVE_URL": "http://127.0.0.1:8765"},
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "*",
        "hooks": [
          {"type": "command", "command": "airlock-hook --host claude-code", "timeout": 30, "onFailure": "block"}
        ]
      }
    ]
  }
}
```

`allowManagedHooksOnly` stops user, project and plugin hooks from running beside it
(plugins your managed `enabledPlugins` force on still run). To deploy the
[plugin](plugins.md) instead, register the marketplace in `extraKnownMarketplaces` and
force it on in `enabledPlugins`. `allowedHttpHookUrls` limits what HTTP hooks may call, if
you use any.

## Codex

A system hooks file, `/etc/codex/hooks.json`:

```json
{
  "hooks": {
    "PreToolUse": [
      {"matcher": "*", "hooks": [{"type": "command", "command": "airlock-hook --host codex || exit 2", "timeout": 30}]}
    ]
  }
}
```

`|| exit 2` matters: Codex lets the call run when a hook fails any other way, and a
missing `airlock-hook` exits 127. To stop users adding hooks of their own, managed
`requirements.toml` takes `allow_managed_hooks_only = true` (from Codex's hooks
documentation; not shown verbatim on its managed-configuration page).

## Copilot

A hooks file Copilot CLI reads, `.github/hooks/airlock.json` in a repository (the cloud
agent reads only this location, on the default branch) or a policy directory such as
`/etc/github-copilot/policy.d/airlock.json`:

```json
{
  "version": 1,
  "hooks": {
    "preToolUse": [{"type": "command", "bash": "airlock-hook --host copilot", "timeoutSec": 30}]
  }
}
```

Copilot denies on any non-zero exit. A hook that times out lets the call run, so keep
`timeoutSec` above `airlock-hook`'s own deadline (10 seconds by default).

## Cursor

An enterprise hooks file (`/Library/Application Support/Cursor/hooks.json` on macOS,
`/etc/cursor/hooks.json` on Linux):

```json
{
  "version": 1,
  "hooks": {
    "preToolUse": [{"command": "airlock-hook --host cursor", "failClosed": true, "timeout": 30}]
  }
}
```

Without `failClosed: true` a hook that crashes or times out lets the call run.
`preToolUse` covers shell and MCP tools too; adding `beforeShellExecution` or
`beforeMCPExecution` entries as well would check those calls twice, spending two rate
tokens.

## Gemini CLI

Gemini has no administrator-only hooks location in its reference. In a project's or the
user's `settings.json`:

```json
{
  "hooks": {
    "BeforeTool": [
      {"matcher": ".*", "hooks": [{"type": "command", "command": "airlock-hook --host gemini || exit 2", "timeout": 30000}]}
    ]
  }
}
```

The timeout is in milliseconds. Gemini lets the call run on any exit but 2, hence
`|| exit 2`.
