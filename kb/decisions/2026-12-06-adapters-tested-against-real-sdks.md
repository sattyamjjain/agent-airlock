---
date: 2026-12-06
decided_by: Sattyam Jain (maintainer)
recorded_by: Sattyam Jain
area: framework-adapters
status: accepted
source: completeness plan items 3.4 and 6.2, approved in session on 2026-12-06; built in 0.15.0, extended in 0.18.0 and 0.18.3
---
Every framework adapter is tested against its real SDK in CI's `integrations` job: one matrix entry per SDK, at the newest release its pin allows. The step fails on any skip. A new adapter's real-SDK test joins the matrix in the same PR. Supported versions move to the latest release.

Why: until 0.15.0 CI installed no agent SDK, so every real-SDK test skipped and passed. The 2026-10-16 smoke run found three SDKs past their supported versions, a PydanticAI 2.x output hook that could not attach (model output went out unmasked) and an AutoGen error. Stub tests showed none of it.
