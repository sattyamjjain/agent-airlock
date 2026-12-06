# `airlock console` — interactive policy-rehearsal TUI

**Landed in v0.6.0.** Implementation `src/agent_airlock/cli/console.py`.

A three-pane [Textual](https://textual.textualize.io/) app that shows the verdicts an
audit log records.

| pane | shows |
|---|---|
| left | the newest 25 verdicts from the audit log: `block`, `warn` or `allow`, the layer or rule that decided, and the tool |
| top-right | a preset list you can toggle |
| bottom-right | how many verdicts are buffered (the last 50) |

Re-evaluating buffered verdicts against an edited preset chain is not implemented: the
bottom-right pane shows a count, and toggling a preset changes only the list. Since
0.12.1 the console reads the fields `@Airlock` audit records carry (`timestamp`,
`blocked`, `block_reason`, `policy_layer`, `rule_id`) and reads only lines written since
the last refresh; before that it looked for keys no record has, so every call showed as
`allow`.

## Install

```bash
pip install "agent-airlock[console]"
```

Textual is behind the extra so the base install stays Pydantic-only. Running the
command without it prints an install hint rather than a traceback.

## Usage

```console
$ airlock console --audit-log ./airlock_audit.jsonl
```

| flag | meaning |
|---|---|
| `--audit-log PATH` | JSON-Lines audit log to stream verdicts from |
| `--no-tui` | emit a single JSON snapshot to stdout and exit |

## `--no-tui` for CI

`--no-tui` skips Textual entirely and prints one JSON object, which is what you want
in a pipeline or when you just need the current state:

```console
$ airlock console --no-tui
{
  "active_presets": [],
  "verdicts": []
}
```

Empty output like that is the honest answer for a process with no presets registered
and no audit log — not an error. Point `--audit-log` at a real file to get content.

## Honest scope

- It is a **viewer**. Toggling a preset changes the console's list only; it does not
  reconfigure a running agent or replay anything. Nothing here writes policy.
- Verdicts come from an audit log, so the console shows what `@Airlock` already
  decided. It is not an interceptor and cannot show a call that was never made.
- `--no-tui` does not need the `[console]` extra to produce its snapshot, but the
  interactive path does.

## See also

- [`airlock graph serve`](graph-serve.md) — the topology view over the same audit log
- [`airlock studio`](studio.md) — paste-a-transcript rehearsal in a browser
