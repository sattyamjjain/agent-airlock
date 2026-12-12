---
date: 2026-12-12
decided_by: Sattyam Jain (maintainer)
recorded_by: Sattyam Jain
area: framework-adapters
status: accepted
source: session 2026-12-12 (0.20.0 work order, "do all the best recommended")
---
Four integrations stay without a real-SDK test in CI, as a known limit and an exception to
the real-SDK rule: the Managed Agents gate (`claude_managed_agents.py`), the Gemini 3 and
GPT-5.5 tool-call shape adapters, and Model Armor. Each needs a paid API key or cloud
credentials to run for real: Managed Agents runs on Anthropic's hosted service and is
exercised only by `tests/live/`, which spends credit; the shape adapters translate the
payloads a live Gemini or GPT model returns and import no SDK; Model Armor calls a Google
Cloud API. Their stub and payload tests stay, and they are not counted as real-SDK proof.

Why: CI holds no model API key or cloud credentials, and the credits plan keeps paid runs to
API-only work done by hand ([credits](2026-10-11-api-credits-only-for-api-only-work.md)).
The [real-SDK rule](2026-12-06-adapters-tested-against-real-sdks.md) still applies to every
adapter whose SDK runs locally.
