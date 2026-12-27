---
date: 2026-12-26
decided_by: Sattyam Jain (maintainer)
recorded_by: Sattyam Jain
area: policies-and-presets
status: accepted
source: his ruling of 26 Dec 2026 on the unpushed feat/webhook-approver branch
---
The webhook approver is an example, `examples/webhook_approver.py`, built on the approver
hook that `SecurityPolicy(approver=...)` and `@requires_human_oversight(approver=...)`
already take. No `agent_airlock` module ships it. The branch's two library fixes ship in
1.4.0: `OversightRequest.args_preview_partial`, and no `OverflowError` for an infinite or
very large escalation timeout.

Why: Airlock ships no approval channel; the host owns it
([non-goals](2026-12-12-non-goals-accepted.md)). A module would put a transport, its wire
format and a shared secret inside the library, the same reason the request/response channel
on the audit emitter was turned down. An example shows the hook used end to end, signed
both ways and failing closed, and leaves the transport to whoever copies it.
