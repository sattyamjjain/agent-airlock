---
date: 2026-12-20
decided_by: Sattyam Jain
recorded_by: Claude session
area: output-audit-telemetry
status: accepted
source: session 2026-12-20, LFD126 Phase 1; session 2026-12-21 (review round 2)
---
Airlock creates every audit log and decision log file owner-only. Each writer opens the file
with `opener=_owner_only.owner_only`, which calls `os.open` with mode 0600, so a file the
process creates gets 0600, or less when the umask takes more away. That covers the
`AuditLogger` header and record writes, the decision log, its `.checkpoints` file, and the
logs `airlock quarantine` and `airlock access-review record` create. A file that already
exists keeps its mode: Airlock never calls chmod on a log it did not just create.

A file that takes another's place gets that file's mode and group, so a rotation, a prune or
a rewrite never changes what an operator chose. That covers rotation's new live log (the
rotated file keeps its own mode), the pruned log `prune()` writes to a fresh staging file,
and the sequence guard's baseline, rewritten through `tempfile.mkstemp`. The mode and group
are set through the open descriptor (`fchown`, `fchmod`), never by path, so a link swapped
in after the close is not followed. Where the group cannot be kept (no `os.fchown`, or it
raises because the account is not a member), the group bits are dropped and a warning
(`owner_only_group_not_kept`) names the file, since they would go to whatever group the new
file got. The audit header goes only into a log this process creates (`open(..., "x")`), and
that create appends (`O_APPEND`). An exists-then-"w" check truncated a log another process
created first, or appended to right after a rotation's rename, and without `O_APPEND` a
record appended between the create and the header was overwritten.

These other files that hold call data are created owner-only too. Every SQLite store (the
effect guard's, the approval ledger, quarantine, AP2 mandates, baseline, capability caps,
commerce caps, CIMD pins) is pre-created empty and 0600 before `sqlite3.connect`, after a
link at the path is resolved, and SQLite gives its `-wal` and `-shm` files the database's
mode. A name that starts with `file:` is a path, since no store opens with `uri=True`. The
stores that connect per call (effect guard, quarantine, AP2 mandates) pre-create before
every connect, so one removed under a running process comes back 0600. The reports
`airlock audit summarize` and `export`, `airlock access-review report`,
`airlock-conformance export` and `airlock attest receipt emit` write with `--output` are
created 0600 too. An existing file keeps its mode in every case.

A file several accounts share stays 0600 when Airlock creates it, decided on 2026-12-21,
because each way that shows fails closed. Under a shared-group umask (002) Airlock used to
create a log 0664. Now another account's appends fail with `EACCES`, each record dropped
with only `audit_log_write_failed`; `airlock quarantine add` / `release` and `airlock
access-review record` exit 2 and change nothing; and a SQLite store raises when that account
opens it, so nothing that needs it is built. The rule the docs state: create a store or log that
several accounts share yourself, with the mode and group you want; Airlock keeps an
existing file's mode. Under a Linux default ACL a 0600 create masks the named entries, so
the retention guide says to pre-create the file or use `logrotate`'s `create`.

Why: an audit record names the tool, the agent, the session and refused argument values,
and the decision log is the tamper evidence. Under the usual 022 umask both were created
0644, readable by every local account the directory lets in (a door's default state
directory is 0700; `@Airlock`'s default log sits in the working directory). Setting the mode
at creation, and only then, keeps an operator's own choice (a group-readable log for a
shipper) and never loosens a file.

Signing and exporting the current chain head with its checkpoint MAC through `airlock
audit`, the SIEM export or OpenTelemetry is not built. It needs a new flag or output field
on the export side and a way to verify a head held off the machine, which is new surface
for the maintainer to decide.
