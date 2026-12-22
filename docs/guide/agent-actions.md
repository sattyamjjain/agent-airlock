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
| `computer_key_denied` | a key combination in `denied_keys` (default: `super+r`, `ctrl+alt+t`, `ctrl+alt+delete`): modifiers in any order, in any step of a key sequence (`"super+r Return"`), with extra keys held (`ctrl+shift+alt+t`), under any common key name (`Super_L`, `cmd`, `Control_R`) |
| `computer_outside_region` | a coordinate, drag point or zoom region outside `region` |
| `computer_point_unreadable` | with `region` set, a coordinate it cannot read (a string, a mapping without numbers) |
| `computer_hold_too_long` | `hold_key` longer than `max_hold_seconds` |

It cannot see the screen: a click on "Delete" is a click at a coordinate. It checks one
action at a time: a command typed a few letters per `type` action passes each check alone.
Narrow `region`, set `denied_actions` to `["type"]`, or escalate the tool for a person to
approve.

## Memory writes

`memory_write_defaults` applies to memory-write tools (`*memory*`, `remember*`, `save_*`,
`add_memories` by default, matched in any case) and reads every string in the call:
mapping keys and values, lists, tuples, sets, bytes (decoded), the fields of pydantic models
and dataclasses, and any other object as its `str()`.

| Rule | Refuses |
| --- | --- |
| `memory_hidden` | invisible characters |
| `memory_directive` | an override or concealment directive, quoted or not (every later run reads a stored quote back), or text the tool-output trust detectors flag as injected instructions |
| `memory_too_large` | more than `max_bytes` of text in one write |
| `memory_unreadable` | input nested deeper than 32 levels, or holding itself |
| `memory_unprovenanced` / `memory_untrusted_source` | with `require_provenance`, a write the host did not tag with call metadata `memory_provenance`, or tagged with a source outside `trusted_provenance` (setting `trusted_provenance` turns `require_provenance` on) |

Secrets in memory writes are [`argument_secret_defaults`](argument-secrets.md)' job; attach
both.

## Egress volume

`egress_volume_defaults` meters what a run sends to each destination host: the host of an
http(s) URL anywhere in an argument the tool declares a URL (`x-airlock-role: url`) or names
like one, nested values and URL objects included, and of any string that starts with
`http://` or `https://`.

| Rule | Refuses |
| --- | --- |
| `egress_call_bytes` | a call carrying more than `max_bytes_per_call` (every argument, the URL included, as UTF-8 JSON: data in a query string is data sent; since 1.3.10 a buffer such as a `memoryview`, `mmap` or `array.array` also counts its bytes, when it is an argument or sits in a mapping, sequence, set, named tuple, dataclass or pydantic model an argument holds, sized from the bytes it holds) |
| `egress_bytes` | a run passing `max_bytes_per_window` to one host within `window_seconds` |
| `egress_calls` | a run passing `max_calls_per_window` to one host |
| `egress_spread` | a run reaching more than `max_hosts_per_run` distinct hosts |
| `egress_unreadable` | a URL whose host parsers could read differently (a backslash, `%5c` or user information in its authority, no `//` before the host), input nested too deep to read, a value it cannot measure as UTF-8 (a lone surrogate, a value that holds itself, one whose `str()` raises), or (since 1.3.10) a buffer it cannot read: a released `memoryview`, a closed `mmap`, an object whose own `__buffer__` raises, returns no view or exports a different size to a plain request than to `memoryview()`, input the buffer reading cannot walk again, a buffer over 64 KiB whose text starts with `http:` or `https:`, or a URL in a ctypes unicode buffer (which ends in NUL) |

A run is the call's session id, else its agent id. `exempt_hosts` are not metered. The meter
is per process, like rate limits, and a call another gate then refuses still counts (see
[guard state](#guard-state-reloads-and-one-shot-doors) for reloads and one-shot doors).

## AP2 payment mandates

`ap2_mandate_defaults` holds payment calls (`*pay*`, `*checkout*`, `*purchase*`,
`*transfer*`, matched in any case) to the [AP2](https://ap2-protocol.org) Payment Mandate
in their `payment_mandate` argument. Mandates are SD-JWT credentials whose trust anchors
only the host knows, so the host passes a `verifier(mandate) -> claims` (by `ref` in a
policy file); without one every payment is refused.

- A mandate needs a numeric `exp`: one with none, or an `exp` or `iat` that is not a
  finite number, is `ap2_malformed`. An `exp` passed or an `iat` in the future is refused.
- A shape the guard cannot read refuses as `ap2_malformed` too, among them `constraints`
  that are not an object, an `amount_range`, `execution_date` or `budget` that is not an
  object, a `budget` with no numeric `max`, an `allowed_*` constraint that is not a list,
  and a payee with no string `id`.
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
  `--allow-app-only-tools`. A visibility it cannot read (anything but a non-empty list of
  `"model"` and `"app"`) is read as app-only.
- A `resources/read` of a `ui://` resource (the scheme in any case) must answer with
  `text/html;profile=mcp-app` and `ui://` URIs. Its `_meta.ui.csp` may hold only the spec's
  four keys (`connectDomains`, `resourceDomains`, `frameDomains`, `baseUriDomains`), and
  each source in them must be one https or wss origin or a bare host, with an optional
  leading `*.` and port and nothing else: no path, `;` or space, never `*`, and no wildcard
  over a top-level domain (`*.com`). With `--ui-domain GLOB` (repeatable), each declared
  host must also match one of the globs. A resource that breaks this is refused with an
  error and audited.

The host still builds and enforces the iframe's CSP; the proxy refuses a resource that asks
for more than it may.

## Guard state, reloads and one-shot doors

The egress meter, and AP2 spend and [quarantines](../cli/quarantine.md) kept without a
`store_path`, live in the guard object. When a [policy file](policy-file.md) reloads, a
binding with the same id, tools, mode and settings keeps its guard object, so that state
carries over; a changed binding starts fresh. A one-shot door (`airlock check`,
`airlock hook`) keeps no in-memory state between calls: give AP2 and the quarantine a
`store_path`, and meter egress behind a long-running `airlock serve`.

A `GuardBinding` that names a tool (not a glob) the guard's own tool filter misses
(`MemoryWriteGate`, `AP2MandateGuard`) raises `ValueError` when it is built, since the guard
would check nothing there: set the guard's `tools` too. A quarantine refusal is enforced
under `enforcement="shadow"` ([shadow mode](shadow-mode.md#what-is-never-shadowed)).
