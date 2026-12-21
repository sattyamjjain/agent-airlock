# Results, alerts and audit retention

Three opt-in settings from 0.17.0 that cover the far side of a call: what a result may be,
who hears about refusals, and how long the audit log keeps them.

## Output policy

```python
from agent_airlock import AirlockConfig
from agent_airlock.output_policy import OutputPolicy

config = AirlockConfig(output_policy=OutputPolicy(
    max_structured_chars=50_000,             # a dict/list result longer than this as JSON
    check_return_type=True,                  # the result must match the tool's return annotation
    confidential_markers=("CONFIDENTIAL", "INTERNAL ONLY"),
))
```

or in a policy file, `[airlock.output_policy]` with the same keys. It runs after masking
and the tool-output trust guard. A result it refuses is withheld, since the tool has already
run, and the caller gets a refusal with `block_reason` `output_refused` and a fix hint.

- `max_structured_chars`: `max_output_chars` truncates a string, but a structured result
  (a dict, list, tuple, set, pydantic model, dataclass or MCP tool result) cannot be cut
  without changing its type, so one past this limit is withheld instead.
- `check_return_type`: the result is validated (pydantic, lax) against the tool's return
  annotation. A tool with no return annotation, or one that cannot be read, is refused
  rather than skipped; annotate it `Any` to opt that tool out.
- `confidential_markers`: whole words or phrases, any case, matched after invisible
  characters are dropped, in every string of the result: mapping keys and values, lists,
  sets, bytes (decoded), pydantic models (an MCP tool result's text blocks and structured
  content among them), dataclasses, and any other object through its `str()`.

A result nested deeper than 32 levels, or one that holds itself, is withheld rather than
passed, and so is one a check fails to run on: the policy never raises. A deferred result
(a generator, a coroutine, a lazy iterator) is checked value by value as it produces them,
for size and markers; the return type is the whole result's, so it is not checked per
value. A streamed value the policy refuses reaches the consumer as an error and is audited
as `output_refused`.

## Alerts

`on_blocked(tool_name, reason, info)` is called on every refusal. Since 0.17.0 `info`
carries the caller's `agent_id` and `session_id` and the refusal's `block_reason` (the
value the caller reads: `policy_violation`, `guard_denied`, ...) beside the gate's own
`violation_type`. A result refused after the tool ran (`output_refused`,
`output_untrusted`, `output_unreadable`) reaches it too, with `after_run: True`.
`AlertRouter` is a ready one:

```python
from agent_airlock.alerts import AlertRouter, AlertRule, log_sink, webhook_sink

config = AirlockConfig(on_blocked=AlertRouter(
    [
        AlertRule("refusal-burst", threshold=10, window_seconds=300, per="agent"),
        AlertRule("secrets", block_reasons=frozenset({"argument_secret"}), threshold=1),
    ],
    sink=webhook_sink("https://alerts.example.com/airlock"),
))
```

Each rule counts the refusals it matches (by `block_reasons`, each matched against the
block reason or the violation type; by tool globs; and per tool, per agent or overall) in
a sliding window, sends one alert at its threshold, and starts counting again. A refusal
with no agent id counts under `-`. `quarantine=True` on a rule also
[quarantines](../cli/quarantine.md) the agent it fired on (pass the router a
`QuarantineStore`), but never for a refusal with no agent id (logged
`alert_quarantine_skipped`) or a shadow refusal: one shadow mode let through
(`info["shadow"]`) is alerted on, marked `"shadow": true`, and quarantines nothing. A sink
that raises is logged and never stops a call. Counts are per process, and a key whose
window has emptied is dropped.

`webhook_sink` sends from a background thread by default (`background=True`), so a slow
endpoint never holds the refused call. At most `max_pending` (1000) alerts wait; one past
that is dropped and logged (`alert_dropped`), a send that fails is logged
(`alert_send_failed`), and alerts still queued when the process exits are lost.
`background=False` sends inline, in the refused call.

## Audit retention

```python
AirlockConfig(audit_max_bytes=50_000_000, audit_backup_count=10, audit_retention_days=90)
```

`audit_max_bytes` rotates the log into `<log>.1` .. `<log>.<audit_backup_count>`;
`audit_backup_count` set without `audit_max_bytes` rotates nothing and issues a
`UserWarning`. `audit_retention_days` deletes rotated files older than that, and only
`<log>.1` to `<log>.<audit_backup_count>`: no other file beside the log. A rotation or
retention step that fails is logged (`audit_rotation_failed`, `audit_retention_failed`)
and the record is still written. One log path has one logger, so two decorators that give
it different settings log `audit_retention_conflict` and the last setting wins. All three
are `[airlock]` keys in a policy file. Rotation is for a log one process owns; when several
processes write one file, rotate it with an external tool (`logrotate`) instead.

### File modes

A log file the process creates is owner-only: mode 0600, or less when the umask takes more
away. A log that already exists keeps its mode. At a rotation the rotated file keeps the
mode it had and the new live log takes that mode and group, so an operator's 0640 log stays
0640. Where the account that rotates it may not give the new file that group, the group's
bits are dropped (0640 becomes 0600) and the process logs `owner_only_group_not_kept`
naming the file. The new file's owner always keeps read and write, even when the old file
was another account's that this one wrote through its group bits (0460 becomes 0660).
The header goes only into a log this process creates, after anything
another process appended to it first, so a log another process created first, or appended
to just after a rotation, keeps its records.

A file an earlier release created keeps its mode through rotation, prune and the baseline
rewrite, and under the usual umask (022) that was 0644. After upgrading, run `chmod 600`
once on existing audit and decision logs (with `.checkpoints`), the SQLite stores (with
their `-wal` and `-shm` files) and the sequence guard's baseline, unless you chose their
mode yourself.

The same holds for these other files Airlock writes about calls:

- the SQLite stores: the effect guard's, the approval ledger, the quarantine store, and the
  AP2 mandate, baseline, capability-cap, commerce-cap and CIMD pin stores. SQLite gives their
  `-wal` and `-shm` files the database's mode. The effect, quarantine and AP2 mandate stores
  connect on every call, so one removed under a running process is created again
  owner-only, but empty: calls that need it fail (`no such table`) until it is restored;
- the sequence guard's baseline, rewritten through a fresh owner-only file that takes the
  old one's mode and group;
- what `airlock audit summarize`, `airlock audit export`, `airlock access-review report`,
  `airlock-conformance export` and `airlock attest receipt emit` write with `--output`.

### Files several accounts share

Create a store or log that several accounts share yourself, with the mode and group you
want; Airlock keeps an existing file's mode. A file Airlock creates is 0600 even under a
shared-group umask (002), where it used to be 0664, so another account cannot use it.
What that account sees:

- a second account's appends to the audit log fail with `EACCES`: each failed record is
  dropped, with only an `audit_log_write_failed` error in that process's log;
- [`airlock quarantine`](../cli/quarantine.md) `add` and `release`, and
  [`airlock access-review record`](../cli/access-review.md), exit 2 and change nothing;
- a SQLite store raises `sqlite3.OperationalError` when it is opened, so nothing that needs
  it is built (`quarantine_defaults(store_path=...)` raises).

For several writers, create the log group-writable (`logrotate`'s
`create 0660 <owner> <group>`); for a reader in another account (a log shipper), create it
with the mode the reader needs (`create 0640 <owner> <group>`). Airlock appends to it and
leaves its mode alone. Under a Linux default ACL, a file created 0600 gets an ACL mask with
no permissions, which masks the named entries: a shipper given access with `setfacl -d`
loses it on every file Airlock creates. Pre-create the file, or use `logrotate`'s `create`.
