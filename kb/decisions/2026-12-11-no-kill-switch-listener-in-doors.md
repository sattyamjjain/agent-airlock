---
date: 2026-12-11
decided_by: Sattyam Jain (maintainer), relayed by the peer session forme-48
recorded_by: Sattyam Jain
area: sandbox-and-execution
status: accepted
source: session 2026-12-11; quarantine history PR #649 (shipped in 0.18.3); suspension drill PR #648
---
`airlock serve` and the coding-agent hook installs get no kill-switch listener. The quarantine follow-up (#649: audit records and a history for `airlock quarantine add` / `release`) was built; the listener was left out as asked. For hook users, quarantine is the way to suspend an agent. The RBI suspension drill (#648) stays tests and docs only.

Why: Sattyam scoped the work that way through forme-48. The kill switch and quarantine already cover suspension in process, and the drill's brief asked for tests only. Adding a listener to the doors reverses this; ask him first.
