---
paths:
  - "src/agent_airlock/integrations/**"
  - "src/agent_airlock/mcp/**"
  - "tests/integrations/**"
---
# Framework adapters: read before changing
- Every adapter whose SDK runs locally has a real-SDK test in CI's `integrations` job that fails on any skip; a new adapter or SDK joins the matrix in the same PR. Keep that job out of the required checks. The Managed Agents gate, the Gemini and GPT shape adapters and Model Armor need paid keys or cloud credentials: a recorded known limit.
- Add a version to `SUPPORTED_*_VERSIONS` only after a real run through the SDK's own call path; introspection and stubs are not proof. Keep older entries.
- SDK imports stay function-local and a missing SDK raises an error naming the extra; `bare-install` imports every module.
- An adapter that cannot ask a person refuses an escalation and audits it as a refusal; an unreadable tool schema refuses the call.
- Mask every field the framework hands back (structured content, metadata, non-text items); withhold what cannot be masked, never return it raw.
- Airlock never adds arguments: PydanticAI's wrapped toolset gets the same `tool_args` object (CVE-2026-148142).
- openai-agents stays `<1.0` and is imported only through `_agents_sdk.py`; no 1.x adapter until 1.0 is on PyPI (kb/decisions/2026-12-12-openai-agents-1x-waits-for-pypi.md).
- LiteLLM guardrail config errors subclass `AirlockError`, never `ValueError` or `TypeError`: LiteLLM starts without a guardrail whose constructor raised those.
Full context: kb/areas/framework-adapters.md
