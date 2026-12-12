---
date: 2026-12-03
decided_by: Sattyam Jain (maintainer), work order; the ws/wss default is Claude's
recorded_by: Sattyam Jain
area: argument-value-gates
status: accepted
source: session 2026-12-03; PR #573 (0.10.41); CVE-2026-75519
---
`SSRFEgressGuard` refuses a URL whose scheme is not http, https, ws or wss (`DENY_SCHEME`) before resolving its host. `allow_schemes` replaces the whole set, and a bare string raises `TypeError`. An allowed decision lists the addresses it checked in `checked_ips`; the caller must connect to one of them. `EndpointPolicy` gained the same check (`allowed_schemes`, same default). No pinned transport was invented in the same PR; the order said to document the `checked_ips` contract instead.

Why: anymd's `read_pdf` checked neither address nor scheme, and `gopher://` reaches services an address check knows nothing about. ws and wss are allowed because a WebSocket opens as an HTTP request. A client that resolves the host again after an allow reopens DNS rebinding.
