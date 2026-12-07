# OpenCode and Kilo Code

Neither runs a command hook. Both load JavaScript plugins in-process, and a plugin's
before-tool hook can stop a call by throwing. Airlock ships one plugin for both,
`plugins/agent-airlock-opencode/index.js`: it hands each call to
[`airlock hook --host opencode`](hooks.md) (or `--host kilo`) and throws unless the hook
allows it. Contracts read on 8 December 2026.

| | OpenCode 2 | OpenCode 1 (the object form, documented for 1.18.29) | Kilo Code (CLI and VS Code extension) |
| --- | --- | --- | --- |
| Hook | `ctx.tool.hook("execute.before", event => ...)` | `"tool.execute.before": (input, output)` from `server()` | the same as OpenCode 1 |
| Arguments | `event.input` | `output.args` | `output.args` |
| A thrown error | rejects that call with the error's message | blocks the call | blocks the call |
| Source | [server plugins](https://opencode.ai/docs/build/plugins/server); `packages/plugin/src/promise/adapter.ts` at v2.4.5 | [migrating from V1](https://opencode.ai/docs/build/plugins/migrate-v1) | [plugins](https://kilo.ai/docs/automate/extending/plugins) |

The plugin default-exports one object with `id`, OpenCode 2's `setup` and OpenCode 1's
and Kilo's `server`, the layout OpenCode documents for a plugin that supports both
versions.

## Install

```console
$ pip install agent-airlock
$ airlock serve --policy ~/.config/airlock/policy.toml &
$ export AIRLOCK_SERVE_URL=http://127.0.0.1:8765
```

**OpenCode 2** loads every plugin under `.opencode/plugins/` and any directory listed in
`plugins` in `opencode.json(c)`; a directory with a `package.json` loads through its
`exports`:

```jsonc
{
  "$schema": "https://opencode.ai/config.json",
  "plugins": ["/path/to/agent-airlock/plugins/agent-airlock-opencode"]
}
```

Or copy the directory (`index.js` and `package.json`) to `.opencode/plugins/agent-airlock/`.
Global plugins go under `~/.config/opencode/plugins/`.

**Kilo Code** loads plugin files from `.kilo/plugin/` (or the legacy `.kilocode/plugin/`)
and `~/.config/kilo/plugin/`, and plugins listed in `plugin` in `kilo.json`. Copy
`index.js` to `.kilo/plugin/agent-airlock.js` and tell the plugin which host it is in:

```console
$ export AIRLOCK_HOOK_HOST=kilo
```

The plugin also reads a `host` option where Kilo passes plugin options (its
`["package", {options}]` form). Without either, it reports `opencode`: the call is read the
same way, but its pins and audit records carry the other host's name.

## What Airlock reads and answers

The plugin writes `{"hook_event_name": "tool.execute.before", "tool", "args",
"sessionID", "callID", "agent", "cwd"}` to the hook's stdin (fields the host does not
give are left out) and:

| Hook answer | The plugin |
| --- | --- |
| exit 0 | returns, and the call runs |
| exit 2 | throws an error whose message is the hook's stderr (`AIRLOCK_BLOCK: ...` and its fix hints) |
| anything else: no agent-airlock, a crash, another exit status, no answer in 30 seconds, arguments that are not JSON | throws an `AIRLOCK_BLOCK` error |

Arguments that are not a plain object (missing, null, an array, a string) are refused
before the hook runs, and `airlock hook --host opencode` (or `kilo`) refuses a payload
with no `args` or a null one, so a call whose arguments Airlock did not see is never read
as a call with none.

With `AIRLOCK_SERVE_URL` set it runs `airlock-hook`, falling back to `airlock hook` when
`airlock-hook` is not on `PATH`. An escalation and a call Airlock would change are
refused: the plugin does not rewrite arguments.

When the host loads the plugin, it runs the same command once with `--self-test`
(`airlock-hook --host HOST --self-test`, else `airlock hook --host HOST --self-test`),
which decides no call: in-process it checks that `AIRLOCK_POLICY_FILE` loads and could be
decided by a hook run once per call; through `airlock serve` it checks that the server
answers `GET /v1/contract` with the token and serves the host's hook route. If the
self-test fails, the plugin writes one line starting `AIRLOCK:` with the reason to the
console (`console.error`) and refuses every call, even after the cause is fixed, until the
host loads the plugin again. `airlock hook --host opencode --self-test` checks a setup by
hand: exit 0 and a line on stdout when ready, exit 2 and the reason on stderr when not.

`cwd` is sent from OpenCode 1's and Kilo's `directory`, which Kilo documents as the
session's working directory. OpenCode 2's `ctx.location` is documented as the plugin's
location, not every session's, so on OpenCode 2 no `cwd` is sent and, under a filesystem
policy, a relative path is refused unless `AIRLOCK_HOOK_CWD` names the directory.

An MCP tool is named `<server>_<tool>` on OpenCode
([MCP servers](https://opencode.ai/docs/mcp-servers)). The hosts' tools are not in
Airlock's dated snapshot, so each tool is
[pinned](hooks.md#which-schema-a-call-is-checked-against) to its first call's shape.

## What it does not cover

- **A plugin that fails to load guards nothing.** The host runs its tools without it, and
  a plugin that never loads runs no self-test, so it reports nothing either. Check that the
  plugin loaded before relying on it.
- **Kilo's `KILO_PURE=1`** skips every external plugin, this one included.
- **Subagents.** OpenCode's plugin documentation does not say whether `execute.before`
  runs for calls a subagent makes. A report that it did not (anomalyco/opencode#5894)
  drew a maintainer's reply that it could not be reproduced and was closed for
  inactivity, so test it on the version you run.
- **What a tool does once it runs.** A `bash` call is checked by its command string.
