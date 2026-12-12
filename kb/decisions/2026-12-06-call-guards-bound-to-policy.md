---
date: 2026-12-06
decided_by: Sattyam Jain (maintainer), approving the completeness plan's Phase 1 (engine before doors)
recorded_by: Sattyam Jain
area: call-path
status: accepted
source: session 2026-12-06; completeness plan Phase 1; PR #593 (0.13.0)
---
Every guard that reads a call's arguments runs from `@Airlock` through one protocol: a `CallGuard` with `check_call()`, attached by a `GuardBinding` in `SecurityPolicy.guards` and run at step 2.78. Older guards are adapted through `as_call_guard`'s registry. The first enforcing refusal wins (`guard_denied`).

Why: the 6 Dec gap analysis found `core.py` imported 1 of the 52 guard modules, only about 20 of 84 presets ran when attached, and about 60 guards (`ReadOnlySQLGuard` among them) ran only where a host called them by hand. Sattyam ordered this engine work before the doors so every hook and server loads the same declarative policy and guard list.
