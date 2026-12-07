# `airlock studio` — paste-a-transcript rehearsal sandbox

**Landed in v0.6.0.** Implementation `src/agent_airlock/studio/`; CLI
`src/agent_airlock/cli/studio.py`.

A local HTTP page for rehearsing a verdict function against an agent transcript. Paste
a transcript into the form, and each line is passed to the evaluator, with inline
verdicts plus a diff against the previous run.

**The `airlock studio` command loads no policy.** Its evaluator is a no-op that answers
`allow` (guard `noop`) for every line, so the page shows only the transcript's shape. To
rehearse a real policy, call the Python API with your own evaluator:
`rehearse_transcript(transcript, verdict_fn=...)` from `agent_airlock.studio`, or
`StudioApp(StudioState(verdict_fn=...))`. Loading a policy file from the command is
planned with the declarative policy file (see the [roadmap](https://github.com/sattyamjjain/agent-airlock/blob/main/ROADMAP.md)).

Stdlib `http.server` renders it, so the default path needs **no extra**.

## Usage

```console
$ airlock studio
$ airlock studio --host 0.0.0.0 --port 9001
```

| flag | default |
|---|---|
| `--host HOST` | `127.0.0.1` |
| `--port PORT` | `8765` (`0` picks a free port and prints it) |

## Why it exists

Reading a policy and knowing what it will do to a real transcript are different
skills. The diff-against-previous-run is the part that matters: tightening a rule
usually changes more verdicts than the author expects, and this shows which.

Positioning anchor: Microsoft's
[Agent Governance Toolkit](https://opensource.microsoft.com/blog/2026/04/02/introducing-the-agent-governance-toolkit-open-source-runtime-security-for-ai-agents/).

## Honest scope

- **Rehearsal only.** Studio evaluates a transcript you paste. It does not sit in a
  request path, does not gate a live agent, and writes no policy.
- The transcript is **text you supply**, so fidelity is your responsibility — a
  hand-written transcript rehearses the policy against what you imagine an agent
  sends, not against what it sends.
- It has **no authentication**. Since 0.18.0 it binds loopback unless you pass
  `--allow-remote` (one interface's address), and refuses `0.0.0.0` and `::` always. It
  answers only a `Host` that names it (so a DNS-rebinding page cannot read it) and refuses
  an `Origin` other than its own (so another site cannot post a transcript into it). A
  body over 1 MiB is a 413 and malformed JSON a 400.
- The server is stdlib-only (`http.server`); there is no extra to install and no FastAPI
  variant.

## See also

- [`airlock console`](console.md) — the terminal equivalent, over an audit log
- [`airlock policy compile / explain`](policy-compile-explain.md) — authoring the bundle
