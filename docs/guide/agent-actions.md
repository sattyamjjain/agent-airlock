# Agent actions: computer use, memory, egress volume, payments, MCP Apps

Five controls added in 0.17.0 for what an agent does beyond calling an API: typing into a
desktop, writing to memory, sending data out, paying, and running a server's UI. The first
four are call guards (step 2.78): attach each by its preset, in Python or in a
[policy file](policy-file.md). The fifth is part of [`airlock run`](../doors/mcp-run.md).

```toml
[[guards]]
preset = "computer_use_defaults"
args = { region = [0, 0, 1920, 1080] }

[[guards]]
preset = "memory_write_defaults"

[[guards]]
preset = "egress_volume_defaults"
args = { max_bytes_per_call = 16384, max_hosts_per_run = 10 }

[[guards]]
preset = "ap2_mandate_defaults"
args = { verifier = { ref = "ap2_verifier" }, store_path = "/var/lib/airlock/ap2.sqlite" }
```

## Computer use

`computer_use_defaults` checks each action before the host performs it. It reads Anthropic's
`computer` tool (`{"action": "type", "text": ...}`), Anthropic's computer toolset (one tool
per action; list the tool names your host reports in `tools`), and OpenAI's computer-use
action object (`{"type": "keypress", "keys": [...]}`).

| Rule | Refuses |
| --- | --- |
| `computer_action_unknown` | an action that is not one of the documented ones, or none |
| `computer_action_denied` | an action in `denied_actions` |
| `computer_shell_typed` | typed text that downloads and runs code, decodes and runs it, opens a reverse shell, installs persistence or destroys data |
| `computer_secret_typed` | typed text holding a live-looking credential |
| `computer_key_denied` | a key combination in `denied_keys` (default: `super+r`, `ctrl+alt+t`, `ctrl+alt+delete`), modifiers in any order |
| `computer_outside_region` | a coordinate, drag point or zoom region outside `region` |
| `computer_hold_too_long` | `hold_key` longer than `max_hold_seconds` |

It cannot see the screen: a click on "Delete" is a click at a coordinate. Narrow `region`, or
escalate the tool for a person to approve.

## Memory writes

`memory_write_defaults` applies to memory-write tools (`*memory*`, `remember*`, `save_*`,
`add_memories` by default) and reads every string in the call, nested ones included.

| Rule | Refuses |
| --- | --- |
| `memory_hidden` | invisible characters |
| `memory_directive` | an override or concealment directive, or text the tool-output trust detectors flag as injected instructions (quoted text too: every later run reads it back) |
| `memory_too_large` | more than `max_bytes` of text in one write |
| `memory_unprovenanced` / `memory_untrusted_source` | with `require_provenance`, a write the host did not tag with call metadata `memory_provenance`, or tagged with a source outside `trusted_provenance` |

Secrets in memory writes are [`argument_secret_defaults`](argument-secrets.md)' job; attach
both.

## Egress volume

`egress_volume_defaults` meters what a run sends to each destination host: the host of an
http(s) URL in an argument the tool declares a URL (`x-airlock-role: url`) or names like one.

| Rule | Refuses |
| --- | --- |
| `egress_call_bytes` | a call carrying more than `max_bytes_per_call` (every argument but the URL, as UTF-8 JSON) |
| `egress_bytes` | a run passing `max_bytes_per_window` to one host within `window_seconds` |
| `egress_calls` | a run passing `max_calls_per_window` to one host |
| `egress_spread` | a run reaching more than `max_hosts_per_run` distinct hosts |

A run is the call's session id, else its agent id. `exempt_hosts` are not metered. The meter
is per process, like rate limits, and a call another gate then refuses still counts.

## AP2 payment mandates

`ap2_mandate_defaults` holds payment calls (`*pay*`, `*checkout*`, `*purchase*`,
`*transfer*`) to the [AP2](https://ap2-protocol.org) Payment Mandate in their
`payment_mandate` argument. Mandates are SD-JWT credentials whose trust anchors only the host
knows, so the host passes a `verifier(mandate) -> claims` (by `ref` in a policy file);
without one every payment is refused.

- `exp` passed or `iat` in the future: refused.
- A closed mandate (`mandate.payment.1`): the call's `amount` (an integer in minor units),
  `currency` and `payee_id` must equal the mandate's, and it pays once (`ap2_reused`).
- An open mandate (`mandate.payment.open.1`): `amount_range`, `allowed_payees`,
  `allowed_payment_instruments`, `allowed_pisps`, `execution_date` and the cumulative
  `budget` are enforced. A constraint it does not read (`agent_recurrence`, `reference`)
  refuses the payment unless listed in `unchecked_constraints`.

Spend is recorded when the call is admitted. `store_path` keeps it in a SQLite file, so a
restart cannot reset single use or a budget.

## MCP Apps in `airlock run`

[MCP Apps](https://github.com/modelcontextprotocol/ext-apps) (`io.modelcontextprotocol/ui`)
let a server ship an HTML UI that the host renders and that calls the server's tools.
`airlock run` applies two rules from the spec (2026-01-26):

- A tool listed with `_meta.ui.visibility: ["app"]` is for the UI only. The proxy cannot
  tell a UI's call from the model's, so it refuses calls to such tools unless run with
  `--allow-app-only-tools`.
- A `resources/read` of a `ui://` resource must answer with `text/html;profile=mcp-app` and
  `ui://` URIs, and every domain its `_meta.ui.csp` declares must be one https or wss origin
  (never `*`). With `--ui-domain GLOB` (repeatable), each declared domain must also match one
  of the globs. A resource that breaks this is refused with an error and audited.

The host still builds and enforces the iframe's CSP; the proxy refuses a resource that asks
for more than it may.
