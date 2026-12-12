---
date: 2026-12-06
decided_by: Claude session, under Sattyam Jain's standing approval
recorded_by: Sattyam Jain
area: doors
status: accepted
source: session 2026-12-06 (Phase 4, 0.16.0)
---
`airlock ext-mcp` encodes agentgateway's few ExtMcp protobuf messages by hand (checked
byte for byte against protoc) instead of shipping generated protobuf code. The `[grpc]`
extra is grpcio only. The server listens on loopback or a Unix socket only.

Why: avoid shipping generated protobuf code for a few small messages, so the extra needs
grpcio alone. ExtMcp carries no credential of its own, so on a wider bind anyone who can
reach the port could ask for decisions.
