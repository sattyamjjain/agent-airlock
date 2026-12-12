---
date: 2026-12-11
decided_by: Sattyam Jain (maintainer), relayed by forme-48; he approved the merge
recorded_by: Sattyam Jain
area: policies-and-presets
status: accepted
source: session 2026-12-11; PR #649 (0.18.3)
---
A quarantine store keeps every add and release (`quarantine_events`, `airlock quarantine history`) instead of deleting the row on release. `airlock quarantine add` and `release` record who ran them (`--by`, defaulting to the login name; recorded, not authenticated) and `release` takes an optional `--reason`. Releasing an entry whose time already ran out counts as nothing to release, not as a release by whoever ran it.

Why: found on 2026-12-11, add and release left no trace: no audit record, and a release deleted the row, so an operator's suspension could not be audited afterwards.
