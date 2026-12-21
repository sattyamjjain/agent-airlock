# `airlock quarantine`

Quarantines one agent id, one session (run) or one tool name until a person releases it
(OWASP ASI10, rogue agents). Between the kill switch, which stops everything, and a run's
halt latch, which a run trips from inside: an operator, an alert or an anomaly detector
marks a subject, and every guarded call that matches is refused on its next call.

```console
$ export AIRLOCK_AUDIT_LOG_PATH=/var/log/airlock/audit.jsonl
$ airlock quarantine add --store /var/lib/airlock/q.sqlite --agent billing-bot --reason "40 refunds in 5 minutes"
$ airlock quarantine list --store /var/lib/airlock/q.sqlite
$ airlock quarantine release --store /var/lib/airlock/q.sqlite --agent billing-bot --reason "refunds reconciled"
$ airlock quarantine history --store /var/lib/airlock/q.sqlite --agent billing-bot
```

`add` takes one of `--agent`, `--session` or `--tool`, a `--reason`, and an optional
`--ttl` in seconds after which the quarantine lifts by itself. `release` takes the same
subject and an optional `--reason`; releasing an entry whose ttl already ran out releases
nothing. `list --json` prints the active ones as JSON. Exit codes: 0 done, 1 nothing to
release, 2 bad input, a store that cannot be read, or an audit log that cannot be written.

## Who did it, and the record it leaves

Since 0.18.3 `add` and `release` record who ran them: the name given with `--by`, else the
login name of the account that ran the command. Airlock does not authenticate that name;
it records what it was told, so restrict who can write the store file if the name has to
mean something.

Each `add` and `release` appends one record to the audit log named by `--audit-log`, or by
`AIRLOCK_AUDIT_LOG_PATH` when the flag is left out, the same log your guarded calls write
to. The record's `tool_name` is `airlock quarantine`, `blocked` is false, `agent_id` or
`session_id` is the subject when it is an agent or a session, and `guard_note` holds the
`action` (`add` or `release`), `kind`, `value`, `reason`, `by`, `at` and, for a quarantine
with a ttl, `until`. When the log cannot be appended to, the command exits 2 and leaves the
store as it was. If the record still fails after the store changed (a full disk), the
command says so on stderr and exits 2, and the store's history has the action. With no audit log named, the command says so on stderr and the action is
recorded in the store's history only. `airlock audit summarize` counts these records under
the tool `airlock quarantine`.

The store keeps every `add` and `release` after the quarantine is lifted. `history` prints
them oldest first, for one subject when you name one; `history --json` prints them as JSON.
A quarantine whose ttl ran out has no `release` entry. A store written by 0.17.0 to 0.18.2
gains the new column and history table the first time a 0.18.3 process that can write the
file opens it, and its history starts there. A guarded process that may only read the file still reads an older
store and refuses its quarantined calls; until an operator's command upgrades the file,
those refusals' notes carry no `by`.

The store is a SQLite file. Attach the guard that reads it, in a policy file or in Python:

```toml
[[guards]]
preset = "quarantine_defaults"
args = { store_path = "/var/lib/airlock/q.sqlite" }
```

```python
from agent_airlock.quarantine import QuarantineStore
store = QuarantineStore("/var/lib/airlock/q.sqlite")
store.quarantine("agent", "billing-bot", reason="anomaly", ttl_seconds=3600)
```

A refused call reads "quarantined; a person must release it", is not retryable, and is
audited with rule `quarantine:quarantined`. Its audit record's `guard_note` names the
entry that refused it: `kind`, `value`, `reason`, `by`, `since` and, with a ttl, `until`
(each value cut to 200 characters). The agent's own message does not carry the reason or
the name; they are for the operator. Unlike other call guards it is enforced under
a policy's `enforcement = "shadow"` too, since a quarantine is containment, like the kill
switch; only a binding of its own with `mode = "shadow"` records it instead.

## A store and log several accounts share

Airlock creates the store and the audit log owner-only (0600). A guarded process that runs
as another account cannot open a store the operator's command created: the store raises
when it opens the file, so `quarantine_defaults` cannot build the guard. `add` and `release`
exit 2 and change nothing when the audit log was created by another account. Create a store
or log that several accounts share yourself, with the mode and group you want; Airlock keeps
an existing file's mode ([file modes](../guide/results-alerts-retention.md#files-several-accounts-share)).

The [suspension drill](../compliance/rbi-mrm-suspension.md) tests a quarantine end to end:
allowed, suspended, refused and recorded, released.
