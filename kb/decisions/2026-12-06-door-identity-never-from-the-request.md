---
date: 2026-12-06
decided_by: Sattyam Jain (maintainer), approving the completeness plan; review fix by the Claude session
recorded_by: Sattyam Jain
area: doors
status: accepted
source: completeness plan item 2.1; 0.14.0 review, session 2026-12-06
---
A door's caller identity comes from configuration or the serve token's principal
(`--agent-id` for tokens that name none), never from the request body. Under `airlock serve`
the host in the hook URL is never a fallback identity. In-process `airlock hook` defaults to
`--agent-id`, else the host name given on its own command line.

Why: the model or any local caller writes the payload, and a request picks its own URL, so
either would let a caller choose the identity a policy is decided for.
