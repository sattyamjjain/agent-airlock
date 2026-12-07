# `airlock hook-lint`: does each Airlock hook fail closed?

A [coding-agent hook](../doors/hooks.md) only protects a tool call if the host refuses the
call when the hook itself fails. Most hosts do the opposite by default: a hook that is not
installed, crashes or times out lets the call run. `airlock hook-lint` reads hook files,
finds every hook that runs Airlock (`airlock-hook`, `airlock hook`, or the plugin launcher
`airlock-pre-tool-use.sh`) and reports each one a failure or a timeout would let a call
past. It runs nothing.

```console
$ airlock hook-lint .claude/settings.json .codex/hooks.json .cursor/hooks.json
FAIL  .claude/settings.json hooks.PreToolUse[0].hooks[0] (claude-code) claude-code-on-failure: Claude Code runs the call when this hook fails, cannot start or times out; set "onFailure": "block" on the handler (Claude Code 2.1.295 or later).
FAIL  .codex/hooks.json hooks.PreToolUse[0].hooks[0] (codex) exit-2-on-failure: Codex blocks only on exit status 2, so the hook must exit 2 whenever Airlock refuses the call or cannot run; end the command with '|| exit 2' straight after the Airlock command or the bundled airlock-pre-tool-use.sh launcher, with no pipe, '&' or later command that can exit 0 ('; true', '|| true', 'exit 0') and no 'exec', whose failure '|| exit 2' never sees.
OK    .cursor/hooks.json (1 Airlock hook)
3 file(s): 2 finding(s), 0 unreadable
$ echo $?
1
```

## The files it reads

The files the [managed-settings](../doors/managed-settings.md) page, the
[plugin bundles](../doors/plugins.md) and each host's doors page use:

| Shape | Files |
| --- | --- |
| a `hooks` object keyed by event | Claude Code `settings.json`, `managed-settings.json` and plugin `hooks/hooks.json`; Codex `hooks.json`; Copilot `.github/hooks/*.json` and `.github/copilot/settings.json`; Cursor `hooks.json`; Gemini CLI `settings.json` and extension `hooks/hooks.json`; Augment `settings.json`; Droid `settings.json` |
| the hooks object itself, keyed by event with no `hooks` key | [Devin](../doors/devin.md) `.devin/hooks.v1.json`; [Droid](../doors/droid.md) `.factory/hooks.json` |
| a `hooks` list of `trigger` and `action` entries | [Kiro](../doors/kiro.md) V3 hook files (`.kiro/hooks/*.json`) and agent profiles |

A file with none of these (no `hooks` key, no pre-tool event key such as `PreToolUse`, and
no hooks switch such as `disableAllHooks`) is an unknown format and exits 2: the lint
cannot tell which hooks it holds, so it does not pass it. Events beside a `hooks` key are
read too, since Devin reads a `hooks.v1.json`'s top-level events whatever else it holds. A
handler whose `type` is not `command` (an `http` or `prompt` hook) runs no command and is
not read. Codex hooks written inline in `config.toml` are not read.

## Rules

Which host a hook is for comes from the hook itself: `--host` on `airlock-hook` or
`airlock hook`, or the launcher's argument. Each rule follows the host contract recorded in
[Coding-agent hooks](../doors/hooks.md), re-read from each host's documentation on
8 December 2026; a host can change it.

| Rule | Host | Finding |
| --- | --- | --- |
| `claude-code-on-failure` | Claude Code | the handler does not set `"onFailure": "block"`. Without it, a `PreToolUse` hook that fails, cannot start or times out lets the call run. The field needs Claude Code 2.1.295 or later. |
| `claude-code-async` | Claude Code | the handler sets `async` or `asyncRewake`: it runs in the background, cannot block, and `onFailure` has no effect on it |
| `droid-on-failure` | Factory Droid | the handler does not set `"onFailure": "block"` |
| `exit-2-on-failure` | Codex, Gemini CLI, Augment, Devin | the hook does not exit 2 every time Airlock refuses the call or cannot run (below). Only exit status 2 blocks; a missing `airlock-hook` exits 127 and the call runs. |
| `exit-status-masked` | Claude Code, Droid, Copilot, Cursor, Kiro | the hook can exit 0 when Airlock refuses or cannot run (below), so the host never sees a failure |
| `cursor-fail-closed` | Cursor | the entry does not set `"failClosed": true` (the boolean). Without it a hook that crashes or times out lets the call run. |
| `copilot-timeout` | Copilot | `timeoutSec` (or its alias `timeout`, default 30) is not longer than Airlock's own deadline. Copilot denies on any non-zero exit but runs the call when a hook times out, so Airlock has to answer first. |
| `kiro-timeout` | Kiro | `timeout` (seconds, default 60) is neither 0 (no timeout) nor longer than Airlock's own deadline. Kiro's documentation does not say what a timeout does to the call, so Airlock has to answer first. |
| `hooks-disabled` | all | a switch turns the hook off: `disableAllHooks: true` (Claude Code; Copilot reads the same key in a hook file and in its `settings.json`), Gemini CLI's `hooksConfig.enabled: false` or a `hooksConfig.disabled` entry naming the hook's `name` or `command`, Droid's `hooksDisabled: true`, or Kiro's `enabled: false` on the entry |
| `not-pre-tool-event` | all | the hook sits under an event that is not its host's pre-tool event (`PostToolUse`, say), so it cannot refuse the call |
| `unknown-host` | all | the hook names no host, a host this lint has no rules for (`docker-mcp`), `kiro` outside a Kiro V3 hook file, or another host inside one: it cannot show such a hook fails closed, so it does not pass it |
| `unreadable-command` | all | the command runs airlock but the lint cannot read it (below) |
| `no-airlock-hook` | all | the file runs no Airlock hook at all; `--allow-none` accepts such a file |

Airlock's deadline is the `--timeout` on the hook's command, else an
`AIRLOCK_HOOK_TIMEOUT` in the Copilot entry's `env`, else 25 seconds: the most
`AIRLOCK_HOOK_TIMEOUT` can set, since the lint cannot see the environment the hook will
run in. Pass `--timeout` to state a shorter deadline.

### How a command's exit status is read

The lint reads each shell command as `sh` reads it (quotes, operators, newlines,
comments) and follows every path through it to the exit status it ends with, once for an
Airlock that refuses (exit 2) and once for one that cannot run (127: not installed,
crashed, killed). When Airlock refuses, every path that ran it must exit 2. A path that
never ran it, and every path when it cannot run, must exit 2 on a host that blocks only on
2, and must not exit 0 elsewhere. A condition is taken both ways, and a command the lint
does not know may exit 0 or not.

So `airlock-hook --host codex || exit 2` passes, and so does
`cd "$PROJECT" && airlock-hook --host codex || exit 2`. Each of these is a finding:

| Command | Why |
| --- | --- |
| `airlock-hook --host codex \|\| exit 2 &` | a background job: the hook exits 0 at once |
| `airlock-hook --host codex; true \|\| exit 2` | `true` decides the status |
| `airlock-hook --host augment \| tee log \|\| exit 2` | a pipe's status is `tee`'s |
| `airlock-hook --host claude-code \|\| true` | a refusal exits 0, so `onFailure: "block"` never sees a failure |
| `sh -c 'airlock-hook --host codex \|\| true' \|\| exit 2` | the script inside exits 0 |
| `exec airlock-hook --host codex \|\| exit 2` | a failed `exec` ends the shell with 127 before `\|\| exit 2` runs (sh, bash, dash and zsh alike) |
| `if [ -n "$X" ]; then airlock-hook --host claude-code; fi` | with `X` unset the hook exits 0 and Airlock never runs |
| `sh "$ROOT/airlock-pre-tool-use.sh" codex` | if `sh` cannot open the launcher, it exits 127 and Codex runs the call |
| `airlock-hook --host codex '\|\|' exit 2` | the quoted `\|\|` is an argument, not an operator |

A command the lint cannot follow is `unreadable-command`, never a pass: an unbalanced
quote, a loop or `case`, a function, a here-document, Airlock inside a command
substitution, an unquoted glob (zsh ends the whole command with status 1 when one matches
nothing), and commands that change what later words run or how the shell exits (`trap`,
`alias`, `eval`, `.` and `source`, `hash -p`). An exec-form command (`exec`, or `command`
with `args`) runs no shell, so it cannot end in `|| exit 2`.

`tests/test_hook_lint_0_18_0.py` runs a corpus of commands under `/bin/sh` (and dash and zsh where installed)
with a stub `airlock-hook` and checks that each exit status the shell ends with is one the
lint predicts.

### The launcher

The launcher passes on only exit status 0 or 2 and turns every other failure it sees into
the host's refusal; it accepts Claude Code, Codex, Copilot, Cursor, Gemini CLI, Augment,
Devin, Droid and Kiro. If `sh` cannot start the launcher at all (the file was removed from
the bundle), it exits 127, so on Codex, Gemini CLI, Augment and Devin the launcher needs
`|| exit 2` after it too, as the bundled Codex and Gemini hook files have.

## Options and exit codes

| Option | |
| --- | --- |
| `FILE ...` | one or more hook files |
| `--output` | `text` (default) or `json`: `{"files": [{"path", "airlock_hooks", "findings", "error"}], "exit_code"}`, each finding `{"rule", "host", "location", "message"}`; a finding about the whole file has the location `(file)` |
| `--allow-none` | accept a file that runs no Airlock hook (by default a `no-airlock-hook` finding) |

| Code | |
| --- | --- |
| 0 | every file was read, and every Airlock hook in them fails closed |
| 1 | at least one finding, a file with no Airlock hook included unless `--allow-none` |
| 2 | a file could not be read: missing, over 1 MiB, not strict JSON (a repeated key included), a hooks section of the wrong shape, or an unknown format |

With several files, the worst result sets the exit code. The pre-commit hook
`airlock-hook-config-lint` runs it on every hook file a commit touches
([pre-commit](../distribution/pre-commit.md)).

## What it does not check

It reads the files you name, not what the host will merge from other locations: a user
or project file can add hooks of its own, or switch hooks off from a file you did not name
(Claude Code's `disableAllHooks` in another settings file, Codex's `[features] hooks =
false` in `config.toml`, Gemini CLI's `/hooks disable`), and only the host's managed
settings (for example Claude Code's `allowManagedHooksOnly`) stop that. It does not check a
hook's `matcher`, so a hook scoped to some tools passes; the timeout of a Codex, Gemini
CLI, Augment or Devin hook (Codex's and Gemini CLI's pages do not say what a timeout does
to the call, and Augment's and Devin's defaults are not recorded here), so keep it above
Airlock's own deadline yourself; that Airlock is installed where the agent runs; or the
policy the hook decides under (use [`airlock policy check`](policy-check.md) for that).
