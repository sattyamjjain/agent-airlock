# `airlock quarantine`

Quarantines one agent id, one session (run) or one tool name until a person releases it
(OWASP ASI10, rogue agents). Between the kill switch, which stops everything, and a run's
halt latch, which a run trips from inside: an operator, an alert or an anomaly detector
marks a subject, and every guarded call that matches is refused on its next call.

```console
$ airlock quarantine add --store /var/lib/airlock/q.sqlite --agent billing-bot --reason "40 refunds in 5 minutes"
$ airlock quarantine list --store /var/lib/airlock/q.sqlite
$ airlock quarantine release --store /var/lib/airlock/q.sqlite --agent billing-bot
```

`add` takes one of `--agent`, `--session` or `--tool`, a `--reason`, and an optional
`--ttl` in seconds after which the quarantine lifts by itself. `list --json` prints the
active ones as JSON. Exit codes: 0 done, 1 nothing to release, 2 bad input or a store that
cannot be read.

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
audited with rule `quarantine:quarantined`. Unlike other call guards it is enforced under
a policy's `enforcement = "shadow"` too, since a quarantine is containment, like the kill
switch; only a binding of its own with `mode = "shadow"` records it instead.

The [suspension drill](../compliance/rbi-mrm-suspension.md) tests a quarantine end to end:
allowed, suspended, refused and recorded, released.
