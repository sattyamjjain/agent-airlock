---
date: 2026-10-03
decided_by: Sattyam Jain (maintainer)
recorded_by: Sattyam Jain
area: call-path
status: accepted
source: maintainer session 2026-10-03; PR #276 (0.10.23), listed under CHANGELOG "Changed"
---
Each call's fresh `AirlockContext` is pointed at the run's shared state (`core._share_run_state`). A policy with `reauth_on_untrusted_reinvocation` refuses a call that belongs to no run.

Why: before 0.10.23 every call got its own context and nothing shared it, so the re-authorization rule never fired through `@Airlock`, and the action-contradiction gate never saw run metadata or `authorize_once` grants. A call with no run context cannot be checked against the run's untrusted outputs, so it fails closed. This was recorded as a behaviour change.
