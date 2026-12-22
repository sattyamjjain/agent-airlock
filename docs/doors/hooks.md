# Coding-agent hooks

`airlock hook --host <host>` is a pre-tool-use hook: the host writes its hook payload to
stdin before a tool runs, and the hook answers in that host's own shape. Command-line
reference: [`airlock hook`](../cli/hook.md). Install it as a [plugin](plugins.md), or
roll it out with [managed settings](managed-settings.md). Amp, OpenCode and Kilo Code run
no command hook; Airlock's plugin for each runs it ([Amp](amp.md),
[OpenCode and Kilo Code](opencode.md)). Each 0.18.0 host has its own page:
[Kiro](kiro.md), [Factory Droid](droid.md), [Augment](augment.md), [Devin](devin.md).

There are two ways to run it:

- **Through `airlock serve`** (recommended): set `AIRLOCK_SERVE_URL` and the hook runs
  `airlock-hook`, a standard-library client that posts the payload to
  `/v1/hooks/<host>` and replays the answer. Rate limits and other cross-call state hold,
  and a call costs about 40 ms ([latency](#latency)).
- **In-process**: with no serve URL, `airlock hook` decides under `AIRLOCK_POLICY_FILE` in
  its own process. Each call starts fresh, so a policy with rate limits, sequence or run
  guards, budgets or the effect guard is refused unless `--stateless-ok`.

Either way a hook that cannot decide refuses the call: no policy, no server, a bad answer,
a crash in the engine, no answer within `--timeout` (`$AIRLOCK_HOOK_TIMEOUT`, 10 seconds
by default, at most 25). Since 0.18.0 that timeout bounds the whole exchange with
`airlock serve`, not each socket read, so a server that sends its answer a byte at a time
is refused in time rather than outlasting the host's own hook timeout (on hosts where a
hook that times out lets the call run). `airlock hook` and `airlock-hook` answer with exit
status 0 or 2; an interpreter that cannot start or a killed process exits otherwise, so
the plugin launcher passes on only 0 or 2 and turns anything else into the host's refusal,
as the [managed-settings](managed-settings.md) snippets do with `|| exit 2`. Logs go to
`<state dir>/hook.log`, never to the streams the host reads.
[`airlock hook-lint`](../cli/hook-lint.md) checks a hook file for each host's fail-closed
setting.

`--self-test` (0.18.0) checks a setup without deciding a call: `airlock hook --host HOST
--self-test` checks that the policy loads, has a non-empty allowlist (since 0.20.0 an
empty one refuses every tool) and could be decided in-process, and with a
serve URL (or `airlock-hook --host HOST --self-test`) that `airlock serve` answers
`GET /v1/contract` with the token and serves the host's route. It pins nothing and writes
no audit record, exits 0 with a line on stdout when ready and 2 with the reason on stderr
when not, and refuses in the host's shape when stdin holds a hook payload, so a hook
command that runs it by mistake blocks every call. The Amp, OpenCode and Kilo Code plugins
run it once when they load and report a failure on the console.

## What each host can and cannot do

Hosts differ in what a hook can say and in what happens when it fails. A claim that Airlock
"blocks" a call must name the host and its mode.

| Host | Payload Airlock reads | Refusal | Ask the person | Changed arguments | When the hook itself fails | Never reaches the hook |
| --- | --- | --- | --- | --- | --- | --- |
| Claude Code | `PreToolUse` | exit 2, reason on stderr | yes (`permissionDecision: "ask"`) | yes (`updatedInput`, shown to the person with an ask) | blocks with `onFailure: "block"` (set by the plugin, Claude Code 2.1.295+); runs the call otherwise | |
| Codex | `PreToolUse` | exit 2, reason on stderr | no: refused | no: refused | the call runs, so the launcher exits 2 on every failure it can see | hosted tools such as web search |
| Copilot (CLI, cloud agent, VS Code) | `preToolUse` (camelCase or Claude-compatible) | exit 2 and `permissionDecision: "deny"` | no: refused (a denial under the cloud agent and autopilot) | no: refused | any non-zero exit denies; a timeout runs the call | |
| Cursor | `preToolUse`, `beforeShellExecution`, `beforeMCPExecution` | exit 2 and `permission: "deny"` | no: refused (`ask` is not enforced for `preToolUse`) | no: refused | the call runs unless the hook entry sets `failClosed: true` | MCP hooks in cloud agents |
| Gemini CLI | `BeforeTool` | exit 2, reason on stderr | no: refused | no: refused | any exit but 2 runs the call, so the launcher exits 2 on every failure it can see | |
| [Kiro](kiro.md) (IDE, CLI, Web) | `PreToolUse` | exit 2, reason on stderr | no: refused | no: refused | a non-zero exit blocks; what a timeout does is not documented | |
| [Factory Droid](droid.md) | `PreToolUse` | exit 2, reason on stderr | no: refused (Droid's `ask` keeps its normal permissions) | no: refused | the call runs unless the entry sets `onFailure: "block"` | a `Task` subagent's calls: not documented |
| [Augment](augment.md) (Auggie CLI) | `PreToolUse` | exit 2, reason on stderr | no: refused | no: refused | any exit but 2, a timeout or a crash runs the call, so the command ends in `\|\| exit 2` | MCP tools, unless the matcher is `.*` or omitted |
| [Devin](devin.md) (CLI and Desktop; Windsurf's hooks page redirects here) | `PreToolUse` | exit 2, `{"decision": "block", "reason"}` on stdout and the reason on stderr | no: refused | no: refused | any exit but 2, a timeout or unreadable output runs the call, so the command ends in `\|\| exit 2` | a Devin Desktop workspace in Restricted Mode |
| [Amp](amp.md) | `tool.call`, through Airlock's plugin | the plugin returns `reject-and-continue` with the reason | no: refused | no: refused | the plugin rejects on every failure it sees, and after a failed self-test at load it logs an `AIRLOCK:` line and rejects every call; a plugin that is not active checks nothing | tools Amp runs on its servers (`Task` itself, `code_exec`, `skill`) and MCP servers connected in Amp's settings |
| [OpenCode](opencode.md) | `execute.before` (OpenCode 2) or `tool.execute.before` (1), through Airlock's plugin | the plugin throws with the reason | no: refused | no: refused | the plugin throws on every failure it sees, and after a failed self-test at load it logs an `AIRLOCK:` line and refuses every call; a plugin that fails to load checks nothing | a subagent's calls: not documented |
| [Kilo Code](opencode.md) (CLI, VS Code) | `tool.execute.before`, through Airlock's plugin | the plugin throws with the reason | no: refused | no: refused | as OpenCode; `KILO_PURE=1` skips every external plugin | |

Each adapter's module docstring (`agent_airlock/doors/hosts/`) cites the host documentation
it follows. The first five hosts' contracts were read on 6 December 2026 and the 0.18.0
hosts' on 8 December 2026; a host can change them.

Checked in a real session, not only against recorded input: Codex on 8 December 2026
(codex-cli 0.154.0, model gpt-6-astra, `codex exec` with the hook given as a `PreToolUse`
entry and a policy that refuses every tool). Asked to run `echo hello > out.txt`, Codex called
the hook, which refused the `Bash` call with exit 2; Codex logged "Command blocked by
PreToolUse hook" with Airlock's reason, retried once and was refused again, told the user the
command was blocked, and no file was written. The check passed the hook in on the command line
with `--dangerously-bypass-hook-trust`; in normal use you trust the hook once in Codex's `/hooks`
review, and Codex runs no untrusted hook.

An allowed call goes on to the host's own permission rules where the host lets a hook say
nothing: Airlock never answers Claude Code's `allow`, which would skip them. Cursor needs a
decision from a permission hook (an answer without one blocks), so an allowed call is
answered `permission: "allow"`; Cursor's documentation does not say whether that also
skips its own approval prompt, and it has not been checked in a live Cursor session. The
Copilot CLI and Gemini CLI bundles have not been run under their real hosts either: they
are tested against each host's documented hook contract. Claude Code (2026-12-06) and Codex
(2026-12-08) were checked live.

## Which schema a call is checked against

A hook payload names the tool and its arguments but not its schema:

- **Built-in tools** take a schema and [argument roles](../guide/argument-roles.md) from a
  dated snapshot (`agent_airlock/data/host_tool_schemas_2026_12_06.json`): `Write`'s
  `content` is free text, its `file_path` a path, `Bash`'s `command` a command, and so on.
  Each schema admits keys it does not list, so a host that adds a parameter is not refused.
  Copilot's Claude-compatible payloads use Claude Code's table.
- **Every other tool** (an MCP tool above all) is pinned the first time it is called: each
  argument's name and JSON type, in `<state dir>/pins.json`. A later call with a new
  argument or a changed type is refused until the operator approves the new shape:

```console
$ airlock hook pins list
claude-code:mcp__github__create_issue: body, repo, title [first use] pending: labels
$ airlock hook pins approve --host claude-code mcp__github__create_issue
approved claude-code:mcp__github__create_issue: body, labels, repo, title
$ airlock hook pins approve --host codex mcp__db__query --schema query.schema.json
$ airlock hook pins revoke --host claude-code mcp__github__create_issue
```

Every argument reaches the checks as the host sent it. Whatever reads a path (the
filesystem policy, `[airlock.filesystem]`, or a policy engine's `paths`) reads a relative
one where the host will resolve it: under the hook's `cwd` (Cursor's first workspace root
when it sends none). That covers an argument with the `path` role and, at any depth (nested
objects and lists, mapping keys, an argument's own name), a value shaped like a path under
any role but `free_text` and `command`. With no usable `cwd` (an absolute path with no
control character and no `..` segment) such a call is refused. A `~` path is read as a home
path and under `cwd`, a string led or ended by whitespace or U+FEFF also trimmed, and a
`file:` URI as the path it names and, as a tool that opens it as a path would, as written
under `cwd` (a `url` role keeps only the first reading); a relative `file:` URI is refused,
and so is one no URL parser reads (`file://[x`): the engine's filesystem step refuses it
with rule `uninspectable_argument` (1.3.9 answered `door_error`), the door's own reading
with `door_relative_uri` or `door_path_unreadable`. These readings of the door's own refuse
only a call the engine admits, so a refusal the engine makes keeps its reason and its
records (alerts, quarantine, run budget, sequence history, decision log). The host gets
back the path as it sent it, except under `bind_resolved_paths`: there a top-level path
that resolves to something other than what was sent (written with `./`, `//`, `..`, `.`, a
trailing `/` or `~`, or reached through a link) comes back as the absolute path it
resolved to, so Claude Code asks with the changed call and every other host refuses it.
A string holding `://` is a path where the text before its first `/` names a directory or
link under `cwd` (`xy://creds` beside a directory `xy:`), and a URL otherwise
([a string holding `://`](../guide/concepts.md#a-string-holding)).
A Codex `apply_patch` is checked by the files its headers name (`*** Add File:`,
`Update File:`, `Delete File:`, `Move to:`, read after trimming the line), and so is a
patch Codex's shell hands to `apply_patch` (argv or heredoc); a patch with a `***` line
that is no known marker, or that names no file, is refused, and so is a call that carries
an argument of its own named `files`, the name the door gives the files a patch names.

Copilot's camelCase payloads name tools in lower case (`bash`, `edit`); those are not in
the snapshot, so they are pinned and read by shape, and a policy written for `Bash` does not
match `bash`.

A 0.18.0 host's payload must carry the call's arguments under its own key (`tool_input`,
or `input` for Amp and `args` for OpenCode and Kilo Code): a payload without it, or with
it null, is refused, since none of those hosts' documentation says it sends one. The first
five hosts still read a missing key as a call with no arguments: their references do not
say the key is always sent.

The 0.18.0 hosts (Kiro, Factory Droid, Augment, Devin, Amp, OpenCode, Kilo Code) have no
snapshot table yet, so their built-in tools are pinned too: a later call that adds an
optional argument the first call did not pass is refused until the operator approves the
wider shape. Each names its tools its own way (Droid's `Execute`, Devin's `exec`,
Auggie's `bash`), so write the policy in the names the host sends.

## Latency

Measured on 6 December 2026 on an Apple Silicon Mac (10 cores, macOS 27.2, Python 3.12,
load average 4), each call a new process, as a host runs a hook:

| | p50 | p99 |
| --- | --- | --- |
| `airlock-hook` through `airlock serve` (100 calls) | 39 ms | 67 ms |
| `airlock hook` in-process (30 calls) | 297 ms | 383 ms |

Most of the first row is the interpreter starting. The in-process figure is mostly
importing `agent_airlock`.

## Door vectors

`conformance/door_vectors/v1/` holds 121 tool calls from ten CVE regression fixtures, each
with the policy its test builds, the verdict `/v1/check` must give and the exit status each
host's hook must give. A client in any language can replay them against `airlock serve`;
`tests/doors/test_door_vectors_0_14_0.py` does on every CI run, and
`python3 scripts/export_door_vectors.py --write` regenerates them. The committed files
carry the payloads of the first five hosts; `tests/doors/test_hook_hosts_0_18_0.py`
replays every vector through the Kiro, Droid, Augment, Devin, Amp, OpenCode and Kilo Code
routes as well, each tool named as that host names an MCP tool.

## Coding agents with no hook Airlock can use

Read on 8 December 2026. Where an agent has no documented way for a command or plugin to
refuse a call before it runs, Airlock guards what it can reach and says what it cannot.

| Agent | What there is | What Airlock does |
| --- | --- | --- |
| [Cline](cline.md) | file hooks now point to SDK plugins, whose `beforeTool` has a 3-second timeout and ignores a failing hook by default | MCP servers through [`airlock run`](mcp-run.md); its own tools are not covered |
| [Zed](zed.md) | tool approval (`agent.tool_permissions`), no hook | MCP servers through `airlock run` |
| [Goose](goose.md) | `GOOSE_MODE` and permission levels, no hook | stdio extensions through `airlock run` |
| [JetBrains Junie](junie.md) | guidelines the agent reads, no hook | Junie CLI's MCP servers through `airlock run`; a guideline on reading refusals |
| [Warp](warp.md) | agent profile allow and deny lists, rules, no hook | MCP servers through `airlock run`; a rule on reading refusals |
| Roo Code | shut down: its repository, `RooCodeInc/Roo-Code`, is archived (last push 15 May 2026) | nothing |
