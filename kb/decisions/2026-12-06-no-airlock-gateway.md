---
date: 2026-12-06
decided_by: Claude session, under Sattyam Jain's standing approval (following the gap analysis)
recorded_by: Sattyam Jain
area: doors
status: accepted
source: session 2026-12-06 (Phase 4); the 2026-12-06 gap analysis
---
Airlock does not ship an HTTP gateway of its own. It plugs into existing gateways: Docker
MCP Gateway (`airlock hook --host docker-mcp`), LiteLLM (`pre_mcp_call` guardrail), IBM
ContextForge (`airlock contextforge-plugin`) and agentgateway (`airlock ext-mcp`).

Why: the research said to plug into the gateways teams already run rather than build one.
The decorator's README line, "not a proxy, a gateway or a sidecar", stays true.
