---
date: 2026-12-20
decided_by: Sattyam Jain
recorded_by: Claude session
area: output-audit-telemetry
status: accepted
source: session 2026-12-20, LFD126 Phase 1
---
Airlock creates every audit log and decision log file owner-only. Each writer opens the file
with `opener=_owner_only.owner_only`, which calls `os.open` with mode 0600, so a file the
process creates gets 0600, or less when the umask takes more away. That covers the
`AuditLogger` header and record writes, the decision log, its `.checkpoints` file, and the
logs `airlock quarantine` and `airlock access-review record` create. A file that already
exists keeps its mode: Airlock never calls chmod on a log it did not just create. Rotation's
new live log is created 0600, and the rotated file keeps the mode it had. `prune()` writes
the pruned log to a fresh staging file and gives it the mode the log had, and its group
where the pruning account may (best effort), before it replaces the log, so pruning never
changes the mode or group an operator chose. The audit header goes only into a log this
process creates (`open(..., "x")`): an exists-then-"w" check truncated a log another process
created first, or appended to right after a rotation's rename.

The same rule covers the other files that hold call data. Every SQLite store (the effect
guard's, the approval ledger, quarantine, AP2 mandates, baseline, capability caps, commerce
caps, CIMD pins) is pre-created empty and 0600 before `sqlite3.connect`, and SQLite gives
its `-wal` and `-shm` files the database's mode. The reports `airlock audit summarize` and
`export`, `airlock access-review report`, `airlock-conformance export` and `airlock attest
receipt emit` write with `--output` are created 0600 too. An existing file keeps its mode
in every case.

The cost: several accounts that append to one audit log now need a
log the operator created writable for them all. Under a shared-group umask (002) Airlock used
to create it 0664; now it is 0600, and another account's appends fail with `EACCES`, each
record dropped with only `audit_log_write_failed`. The retention guide says so.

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
