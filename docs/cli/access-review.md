# `airlock access-review`: what each agent was granted against what it used

`airlock access-review report` puts, for each agent, what the policy file grants beside what
the audit log records over a window: the tools it called and how often, the calls refused
and the rule that refused each, the calls sent to an approver or pre-approved, the grants it
never used, and when a person last reviewed it. `airlock access-review record` writes that a
person reviewed an agent, so the next report shows the date. Both read and append files
only, and need no running service.

Since 0.18.3. For RBI's model risk guidance, see
[periodic access review](../compliance/rbi-mrm-access-review.md).

```console
$ airlock access-review report --log audit.jsonl --policy policy.toml --since 30d --format markdown --output review.md
wrote access review -> review.md
$ airlock access-review record --agent billing-bot --by asha --note "issue_refund and send_email unused: remove them" --report review.md --audit-log audit.jsonl --decision-log decisions.jsonl
recorded review of agent billing-bot by asha at 2026-12-11T07:28:47.802815+00:00
```

For the policy below, an agent that read two invoices and had two calls refused gets this
entry in the markdown report:

```toml
schema_version = 1
allowed_tools = ["read_invoice", "issue_refund", "send_email"]
denied_tools = ["drop_*"]
default_deny = true
rate_limits = { issue_refund = "5/hour" }
```

```text
## billing-bot

| | |
| --- | --- |
| Calls in window | 4 |
| Used | `read_invoice` (2) |
| Refused | `drop_*` (1), `tool_not_allowed` (1) |
| Sent to an approver | 0 |
| Pre-approved | none |
| Unused grants | `issue_refund`, `send_email` |
| Used but not granted | none |
| Last review | 2026-12-11T07:28:47.802815+00:00 by asha: issue_refund and send_email unused: remove them |
```

Above the agents, the report lists the policy file's path and SHA-256 and what it grants,
and says what it cannot see.

## `report`

| Option | |
| --- | --- |
| `--log` | the `@Airlock` audit log (required) |
| `--policy` | the policy file (TOML or JSON, as [`airlock policy check`](policy-check.md) reads it) whose grants the report compares use with. Without it the report still counts use, refusals, approvals and reviews, and lists no grants |
| `--since` | count calls at or after this moment: `<N>d` or `<N>h` before now, an ISO 8601 date (midnight UTC) or datetime (UTC unless it names an offset) |
| `--until` | count calls before this moment, read as `--since` is |
| `--agent` | report this agent only, even with no call in the window; repeat it for more |
| `--decision-log` | also read reviews from this [decision log](../guide/decision-record.md), after verifying its hash chain |
| `--checkpoint-key-env` | the environment variable holding the decision log's checkpoint key |
| `--format` | `json` (the default, keys sorted) or `markdown` |
| `--output` | write the report to this file instead of stdout |

Without `--agent`, the report lists every agent with a call in the window and every agent
with a recorded review, so an agent that went quiet still shows, with every grant unused.
A call that names no agent counts under `(none)`.

What it reads:

- **Granted** comes from the policy file: allowed and denied tools, `default_deny`, the tools
  that need approval (`escalate_tools`), roles required, capabilities granted and denied,
  rate limits, time windows, standing grants, call guards and the enforcement mode. One
  policy file covers every agent in the report. Where agents run under different policies,
  run the report once per policy with `--agent`. A policy file that names `{ ref = ... }`
  objects cannot be read here (exit 2): the command has no objects to give it.
- **Used** counts allowed calls by tool. A call that shadow mode let through counts as used,
  and also under `shadow_refused_calls`.
- **Refused** counts refused calls by `rule_id` and `block_reason`, most first.
- **Approvals** counts the answers an approver gave (`asked`, by verdict and by approver)
  and the calls admitted by a ledger claim or a standing grant (`pre_approved`).
- **Unused grants** are the allowlist patterns that no allowed call in the window matched,
  read with the same glob rules as the policy (`read_*` is used by `read_notes`). They are
  the least-privilege signal: a grant no call needed is a candidate for removal.
- **Used but not granted** are the tools called and allowed that this policy's allowlist
  does not admit, or its denylist refuses. Such calls ran under another policy, or under an
  older version of this one.
- **Last review** is the latest review recorded for the agent, whatever the window.

Both grant lists are `null` without `--policy`, and when the policy admits every tool by a
catch-all (`allowed_tools = ["*"]`, or an empty allowlist with `default_deny = false`), so
there is no list to compare. An empty allowlist under the default `default_deny` grants nothing: every tool
used is listed as used but not granted.

Records that `airlock access-review record` and `airlock quarantine` write are an
operator's records about an agent, not calls the agent made: they never count as use or
refusal.

## `record`

| Option | |
| --- | --- |
| `--agent` | the agent reviewed (required) |
| `--by` | who reviewed it; the login name by default |
| `--note` | what the reviewer found or decided; kept to 1,000 characters |
| `--report` | the report file reviewed; its SHA-256 goes into the record |
| `--audit-log` | the audit log to append the review to; `$AIRLOCK_AUDIT_LOG_PATH` by default |
| `--decision-log` | also append a `review` entry to this decision log |
| `--checkpoint-key-env` | the environment variable holding the decision log's checkpoint key |

The audit record has `tool_name` `airlock access-review`, the agent's id, and a
`guard_note` with `action: review`, the agent, the time, the reviewer, the note and the
report's SHA-256:

```json
{"timestamp": "2026-12-11T07:28:47.802815+00:00", "tool_name": "airlock access-review", "blocked": false, "agent_id": "billing-bot", "result_type": "None", "guard_note": {"action": "review", "agent": "billing-bot", "at": "2026-12-11T07:28:47.802815+00:00", "by": "asha", "note": "issue_refund and send_email unused: remove them", "report_sha256": "b3e64551d87674594acb8c409e7ee1c6bb264c0a9b418a8d06d63b5f989714ae"}}
```

The decision log entry is hash-chained like every other entry: `stage` `policy`, `decision`
`review`, `reason` `access_review` and `details` holding `entry: access_review`, the
reviewer, the note and the report's SHA-256. An edit to the review, or to any entry before
it, breaks the chain, and the report then refuses to read reviews from that log.

`record` needs at least one of the two logs. It checks that each one it was given can be
written, and that the decision log verifies, before it writes anything. It writes the
decision log first. If the audit log still fails after that, the command says so and exits
2, and the decision log keeps the review: check both logs before recording it again.

Airlock creates both logs owner-only (0600), so `record` exits 2 and writes nothing when the
audit log was created by another account. Create a log that several accounts share
yourself, with the mode and group you want; Airlock keeps an existing file's mode
([file modes](../guide/results-alerts-retention.md#files-several-accounts-share)).

## What it does not show

- Only calls that went through Airlock and reached this audit log. A tool the agent called
  outside Airlock is not seen. Neither is a call whose record is in another file: a log
  rotated by `audit_max_bytes`, or the log of another process or door.
- Which capability a call used. The audit record names the tool, not the capability, so
  capabilities are reported as granted only.
- Whether a grant should exist. The report counts; the reviewer decides.
- Who the reviewer is. `--by` is recorded as given and not authenticated.

## Exit codes

| Code | `report` | `record` |
| --- | --- | --- |
| 0 | written, and the decision log, when given, verifies | recorded |
| 1 | the decision log does not verify: the report is still written, without that log's reviews | |
| 2 | bad arguments, an audit log, policy file or decision log that cannot be read, or an output that cannot be written | bad arguments, no log to write to, no reviewer name, a log that cannot be written, or a decision log that does not verify (nothing is written) |

The same report is available in code:

```python
from agent_airlock import SecurityPolicy
from agent_airlock.access_review import build_access_review

policy = SecurityPolicy(allowed_tools=["read_invoice", "send_email"], default_deny=True)
report = build_access_review("audit.jsonl", policy=policy, since=None)
```
