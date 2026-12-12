---
date: 2026-12-07
decided_by: Claude Code session, under Sattyam Jain's 2026-12-07 order to complete Phase 6
recorded_by: Sattyam Jain
area: policies-and-presets
status: accepted
source: session 2026-12-07; Phase 6 item "finish or retire"; 0.18.0
---
`airlock policy compile` (`policy_compiler/`) stays, marked experimental: `PolicyCompiler()` issues a `FutureWarning`, and the loader refuses an unknown condition or action (`PolicyCompileError`).

Why: Phase 6 required every half-built feature to be finished or retired. The compiler was kept, with a warning that it is not yet a stable surface.
