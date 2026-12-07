# Amp

Amp has no command hook. Its manual says it does not ask before running tools by default
and points to a plugin to control tool use ([manual](https://ampcode.com/manual)). Airlock
ships that plugin: it handles Amp's `tool.call` event, hands the call to
[`airlock hook --host amp`](hooks.md), and rejects the call unless the hook allows it.
Contracts read on 8 December 2026.

## Install

Save [`amp-plugin.ts`](amp-plugin.ts) as `.amp/plugins/agent-airlock.ts` in a project, or
as `~/.config/amp/plugins/agent-airlock.ts` (`$XDG_CONFIG_HOME/amp/plugins/` when that is
set) for every project ([plugins](https://ampcode.com/docs/customize/plugins)). Workspace
admins can add it as a workspace plugin, which applies to everyone in the workspace. Amp
runs plugins with Bun; the plugin uses only `node:child_process`.

```console
$ pip install agent-airlock
$ airlock serve --policy ~/.config/airlock/policy.toml &
$ export AIRLOCK_SERVE_URL=http://127.0.0.1:8765
$ mkdir -p .amp/plugins
$ cp agent-airlock/docs/doors/amp-plugin.ts .amp/plugins/agent-airlock.ts   # from a clone
```

Without `AIRLOCK_SERVE_URL` the plugin runs `airlock hook --host amp`, which decides in
its own process under `AIRLOCK_POLICY_FILE` (see [hooks](hooks.md) for what that cannot
do).

```ts
--8<-- "docs/doors/amp-plugin.ts"
```

## What Airlock reads and answers

The event Amp passes to `tool.call` carries `tool`, `input`, `toolUseID` and `thread`, and
the handler must return a result ([plugin API](https://ampcode.com/docs/plugin-api)). The
plugin writes `{"hook_event_name": "tool.call", "tool", "input", "toolUseID", "thread":
{"id"}}` to the hook's stdin and returns:

| Hook answer | Plugin returns |
| --- | --- |
| exit 0 | `{action: "allow"}` |
| exit 2 | `{action: "reject-and-continue", message}`, the message being the hook's stderr |
| anything else: no agent-airlock, a crash, another exit status, no answer in 30 seconds | `reject-and-continue` with an `AIRLOCK_BLOCK` reason |

An escalation and a call Airlock would change (a secret masked, a path resolved) are
refused: the plugin does not use Amp's `modify` result.

The plugin API types `input` as `Record<string, unknown>`, not optional. An `input` that
is not a plain object (missing, null, an array, a string) is rejected before the hook
runs, and `airlock hook --host amp` refuses a payload with no `input` or a null one, so a
call whose arguments Airlock did not see is never read as a call with none.

## The self-test when the plugin loads

When Amp loads the plugin, it runs the same command once with `--self-test`
(`airlock-hook --host amp --self-test`, else `airlock hook --host amp --self-test`). That
decides no call: in-process it checks that `AIRLOCK_POLICY_FILE` loads and could be
decided by a hook run once per call; through `airlock serve` it checks that the server
answers `GET /v1/contract` with the token and serves the `amp` hook route. If the
self-test fails, the plugin writes one line starting `AIRLOCK:` with the reason to the
console (`console.error`, and `amp.logger` when Amp passes one) and rejects every call,
even after the cause is fixed, until Amp loads the plugin again. Run the self-test by hand
to check a setup:

```console
$ airlock hook --host amp --self-test
airlock hook decides amp's calls in-process under /home/me/.config/airlock/policy.toml
```

It exits 0 when ready and 2 with the reason on stderr when not. Given a hook payload on
stdin it refuses, so a hook command that runs it by mistake blocks every call.

## What never reaches the plugin

- **Tools Amp runs on its servers.** `tool.call` does not fire for `Task` itself,
  `code_exec` or `skill`. It does fire for the tool calls a `Task` subagent makes.
- **Tools of MCP servers connected in Amp's settings.** `tool.call` does not fire for
  them. Put those servers behind [`airlock run`](mcp-run.md) instead.
- **A plugin that is not active.** Amp's plugin activation settings apply to interactive
  sessions and `amp --execute` runs alike; a plugin that is not active checks nothing and
  runs no self-test, so it reports nothing either. Check that it loaded before relying on
  it.

The plugin sends no working directory. Under a filesystem policy a relative path is
refused unless `AIRLOCK_HOOK_CWD` names the directory Amp resolves it from. Amp's tools
are not in Airlock's dated snapshot, so each tool is [pinned](hooks.md#which-schema-a-call-is-checked-against)
to the shape of its first call; approve a widened shape with
`airlock hook pins approve --host amp TOOL`.
