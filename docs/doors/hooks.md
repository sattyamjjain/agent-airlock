# Coding-agent hooks

`airlock hook --host <host>` is a pre-tool-use hook: the host writes its hook payload to
stdin before a tool runs, and the hook answers in that host's own shape. Command-line
reference: [`airlock hook`](../cli/hook.md). Install it as a [plugin](plugins.md), or
roll it out with [managed settings](managed-settings.md).

There are two ways to run it:

- **Through `airlock serve`** (recommended): set `AIRLOCK_SERVE_URL` and the hook runs
  `airlock-hook`, a standard-library client that posts the payload to
  `/v1/hooks/<host>` and replays the answer. Rate limits and other cross-call state hold,
  and a call costs about 40 ms ([latency](#latency)).
- **In-process**: with no serve URL, `airlock hook` decides under `AIRLOCK_POLICY_FILE` in
  its own process. Each call starts fresh, so a policy with rate limits, sequence or run
  guards, budgets or the effect guard is refused unless `--stateless-ok`.

Either way a hook that cannot decide refuses the call: no policy, no server, a bad answer,
a crash in the engine. `airlock hook` and `airlock-hook` answer with exit status 0 or 2;
an interpreter that cannot start or a killed process exits otherwise, so the plugin
launcher passes on only 0 or 2 and turns anything else into the host's refusal, as the
[managed-settings](managed-settings.md) snippets do with `|| exit 2`. Logs go to
`<state dir>/hook.log`, never to the streams the host reads.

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

Each adapter's module docstring (`agent_airlock/doors/hosts/`) cites the host documentation
it follows. The host contracts were read on 6 December 2026; a host can change them.

An allowed call goes on to the host's own permission rules where the host lets a hook say
nothing: Airlock never answers Claude Code's `allow`, which would skip them. Cursor needs a
decision from a permission hook (an answer without one blocks), so an allowed call is
answered `permission: "allow"`; Cursor's documentation does not say whether that also
skips its own approval prompt.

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

When the policy checks filesystem paths (`[airlock.filesystem]`), a relative path is
checked where the host will resolve it: against the hook's `cwd` (Cursor's first workspace
root when it sends none). That covers an argument with the `path` role and, in an argument
with no role (a pinned tool's), any value shaped like a path; with no absolute `cwd` such a
call is refused. The host gets back the path as it sent it. A Codex `apply_patch` is
checked by the files its headers name (`*** Add File:`, `Update File:`, `Delete File:`,
`Move to:`, read after trimming the line), and so is a patch Codex's shell hands to
`apply_patch` (argv or heredoc); a patch with a `***` line that is no known marker, or that
names no file, is refused.

Copilot's camelCase payloads name tools in lower case (`bash`, `edit`); those are not in
the snapshot, so they are pinned and read by shape, and a policy written for `Bash` does not
match `bash`.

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
`python3 scripts/export_door_vectors.py --write` regenerates them.
