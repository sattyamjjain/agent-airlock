---
date: 2026-12-06
decided_by: Sattyam Jain (approved completeness plan)
recorded_by: Sattyam Jain
area: benchmarks-and-red-team
status: accepted
source: completeness plan, "Decisions already made", 2026-12-06
---
The MCPTox and Docker MCP Gateway rows are re-run the canonical way, with Docker Desktop
running: the MCPTox replay inside a Linux container, the gateway live through
`benchmarks/vs_gateway/gateway_harness/regen.py`. Replaying a recorded fixture does not
refresh their dates.

Why: real runs only. The replay's provenance names a Linux host, and a gateway result is
only current if the gateway itself ran.
