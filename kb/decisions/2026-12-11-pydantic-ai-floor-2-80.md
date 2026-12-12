---
date: 2026-12-11
decided_by: Sattyam Jain (maintainer)
recorded_by: Sattyam Jain
area: framework-adapters
status: accepted
source: work order "do all of these", session 2026-12-11; shipped as patch 0.18.3
---
The `[pydantic-ai]` extra requires `pydantic-ai>=2.80.0`, shipped as a patch release. `SUPPORTED_PYDANTIC_AI_VERSIONS` keeps its older entries, with a docstring note that the extra no longer installs them. A test pins that `AirlockRunToolset.call_tool` hands the wrapped toolset the same `tool_args` object.

Why: CVE-2026-148142 / GHSA-h696-j8vf-685g (2.57.0 to 2.79.0): arguments added by hooks or a WrapperToolset reached the chat frontend as MCP App tool input. Airlock must never become a toolset that adds arguments. The old tuple entries record what was verified. `RELEASES.md` makes a security floor a patch.
