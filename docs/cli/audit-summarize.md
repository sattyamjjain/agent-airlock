# `airlock audit summarize`: count what an audit log records

`airlock audit summarize` reads the JSON Lines audit log `@Airlock` writes and counts what it
holds over a window: calls allowed and blocked, by tool, agent, block reason, rule and
call-path layer; approval facts by route, verdict and approver; tool origins; delegated,
honeypot, replayed and shadowed calls. With `--decision-log` it also verifies that log's hash chain.
Use it as the input to a periodic review of what your agents did. It counts what the log
says; it does not judge whether any decision was right, and it reads nothing but the files
you name.

```console
$ airlock audit summarize --log airlock_audit.json --since 30d --format table
Audit log: airlock_audit.json
Window: 2026-12-05T20:50:18.344687+00:00 to 2026-12-05T20:50:18.347888+00:00 (since 2026-11-06T12:00:00+00:00; 0 earlier records left out)
Records: 6 (4 allowed, 2 blocked); malformed lines: 0
Delegated calls: 1; honeypot answers: 0; replayed results: 0

By tool:      allowed  blocked
  drop_table        0        1
  pay               1        1
  read_notes        2        0
  send_email        1        0

By agent:   allowed  blocked
  (none)          2        2
  planner         1        0
  reader          1        0

Block reasons:
  escalation_denied        1
  policy_violation         1

Rules:
  drop_*        1
  pay           1

Layers:
  escalation        1
  policy            1

Approval facts by route:
  approver        2

Approver answers by verdict:
  deny         1
  grant        1

Approver answers by approver:
  alice        1
  bob          1

Tool origins:
  mcp:notes        1

Shadow refusals: 1 calls let through and recorded

Shadow refusals by reason:
  policy_violation  1

Shadow refusals by step:
  2:policy  1

(none) counts records that name nothing there.
```

## What it reads

The audit log is the file `AirlockConfig.audit_log_path` names (or `AIRLOCK_AUDIT_LOG_PATH`;
`airlock_audit.json` in the working directory by default): a `#` header, then one JSON
record per call. Header lines and blank lines are skipped. A line counts as a record when it
is a JSON object with a string `tool_name`, a boolean `blocked` and a `timestamp` that reads
as ISO 8601; every other line is counted under `malformed_lines` and skipped, never fatal.
Records other writers put in the same log, such as the zero-click config guard's
`mcp_server:<name>` refusals, are counted like any other.

Since 0.12.0 a call's record can carry four attribution fields, each only when the call has
it. The summary counts them:

| Field | What it holds |
| --- | --- |
| `approvals` | one entry per approval fact: an approver's answer (`via: approver`, with `verdict` `grant`, `deny`, `timeout` or `indeterminate`, the `approver` the answer named, its `request_id`, the `args_digest` the approver was shown and the `rule`), a ledger claim (`via: ledger`, `claim_id`, `rule`) or a standing grant (`via: standing_grant`, `grant_id`, `rule`) |
| `tool_origin` | where the tool came from: the host's `tool_origin` on the call's context metadata, else `mcp:<server name>` for a tool registered through `secure_tool` or `create_secure_mcp_server` |
| `tool_definition_digest` | the definition the tool was pinned at: the host's `tool_definition_digest` on context metadata, else `v<pin version>:<digest>` from the server's `pin_guard` |
| `delegation_chain` | the agent ids of the delegation chain the call came through, root to leaf, on a call in a delegated run |

An approver answer is `timeout` when the approver's deadline passed (with no approver named)
or when it answered `TIMEOUT`, and `indeterminate` when its answer could not be read as a
decision about the call: it raised, returned something other than an `OversightResponse`, or
named another request or other arguments.

Since 0.13.0 a record can carry `shadow_refusals` when a policy or guard lets a refusal
through in shadow or warn mode. Those calls ran, so they count as allowed, and the summary
counts their refusals under `shadow`.

## Options

| Option | |
| --- | --- |
| `--log` | the audit log to summarize (required) |
| `--since` | count only records at or after this moment: `<N>d` or `<N>h` before now, an ISO 8601 date (midnight UTC that day) or an ISO 8601 datetime (UTC unless it names an offset; a trailing `Z` is UTC) |
| `--decision-log` | also verify this [decision log](../guide/decision-record.md)'s hash chain, and put the result under `decision_log` |
| `--checkpoint-key-env` | the environment variable holding the key the decision log's checkpoints are signed with, needed once a signed log has been pruned |
| `--format` | `json` (the default, keys sorted) or `table` |
| `--output` | write the summary to this file instead of stdout |

A record whose timestamp is older than `--since` is left out and counted under
`window.before_since`. Malformed lines are counted whatever `--since` says, since a line with
no readable timestamp has no place in time.

## The JSON summary

```json
{
  "allowed": 4,
  "approvals": {
    "by_approver": {"alice": 1, "bob": 1},
    "by_verdict": {"deny": 1, "grant": 1},
    "by_via": {"approver": 2}
  },
  "blocked": 2,
  "by_agent": {
    "(none)": {"allowed": 2, "blocked": 2},
    "planner": {"allowed": 1, "blocked": 0},
    "reader": {"allowed": 1, "blocked": 0}
  },
  "by_block_reason": {"escalation_denied": 1, "policy_violation": 1},
  "by_layer": {"escalation": 1, "policy": 1},
  "by_rule": {"drop_*": 1, "pay": 1},
  "by_tool": {
    "drop_table": {"allowed": 0, "blocked": 1},
    "pay": {"allowed": 1, "blocked": 1},
    "read_notes": {"allowed": 2, "blocked": 0},
    "send_email": {"allowed": 1, "blocked": 0}
  },
  "delegated_calls": 1,
  "honeypot": 0,
  "malformed_lines": 0,
  "path": "airlock_audit.json",
  "records": 6,
  "replayed": 0,
  "schema": "airlock-audit-summary",
  "schema_version": 1,
  "shadow": {
    "by_block_reason": {"policy_violation": 1},
    "by_layer": {"2:policy": 1},
    "by_rule": {"tool_not_allowed": 1},
    "calls": 1
  },
  "tool_origins": {"mcp:notes": 1},
  "window": {
    "before_since": 0,
    "first_ts": "2026-12-05T20:50:18.344687+00:00",
    "last_ts": "2026-12-05T20:50:18.347888+00:00",
    "since": "2026-12-01T00:00:00+00:00"
  }
}
```

| Key | |
| --- | --- |
| `schema`, `schema_version` | `airlock-audit-summary`, 1; the version moves when a key or its meaning changes |
| `path` | the `--log` value |
| `window` | `first_ts` and `last_ts`, the earliest and latest record counted (UTC; `null` when none was), `since` (UTC, or `null`) and `before_since` |
| `records`, `allowed`, `blocked` | records counted, and how many were allowed and blocked |
| `malformed_lines` | lines that are not a record |
| `by_tool`, `by_agent` | `{name: {"allowed": n, "blocked": n}}`; a record with no agent id counts under `(none)` |
| `by_block_reason` | blocked records by `block_reason` (`(none)` when a record has none) |
| `by_rule`, `by_layer` | blocked records by `rule_id` and `policy_layer`, counting only records that name one |
| `approvals` | `by_via` over every approval entry; `by_verdict` and `by_approver` over approver answers (`(none)` for an answer that named no approver) |
| `tool_origins` | records by `tool_origin` |
| `delegated_calls` | records with a non-empty `delegation_chain` |
| `honeypot` | refusals answered with honeypot data |
| `replayed` | calls the effect guard answered with a stored result |
| `shadow` | `calls` whose refusals were let through and recorded, plus `by_block_reason`, `by_rule` and `by_layer` over their `shadow_refusals` entries |
| `decision_log` | with `--decision-log` only: `path`, `ok`, `record_count`, `head_hash`, `first_bad_seq` and `detail` |

The same log and `--since` give the same summary, keys sorted at every level, so two runs can
be compared with `diff`. A relative `--since` counts back from the moment the command runs.

## Exit codes

| Code | |
| --- | --- |
| 0 | the summary was written, and the decision log, when given, verifies |
| 1 | the decision log's chain does not verify; the summary is still written, with `decision_log.ok` false |
| 2 | bad arguments, an audit log or decision log that is missing or cannot be read, a decision log holding a line that is not a decision record, an unset or short `--checkpoint-key-env`, or an `--output` that cannot be written |

The same summary is available in code:

```python
from agent_airlock.audit_summary import summarize_audit_log

summary = summarize_audit_log("airlock_audit.json")
```
