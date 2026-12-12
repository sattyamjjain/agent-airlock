---
date: 2026-12-11
decided_by: Sattyam Jain (maintainer)
recorded_by: Sattyam Jain
area: framework-adapters
status: accepted
source: work order, session 2026-12-11; shipped in 0.19.0
---
The `[openai-agents]` extra pins `openai-agents>=0.24.0,<1.0`. An installed 1.x (pre-releases included) or an unreadable version raises a plain `ImportError` telling the user to install `openai-agents<1.0`. The adapters are not ported to the v1 API.

Why: 1.0 moved the SDK to `openai_agents`, with the v0 API under `openai_agents.classic`. Whether to add a v1 adapter is still the maintainer's open decision. On 2026-12-11 no 1.x was on PyPI (latest 0.27.0), so the cap changed nothing for current installs.
