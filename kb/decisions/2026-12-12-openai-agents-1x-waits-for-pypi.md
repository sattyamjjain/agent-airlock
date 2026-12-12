---
date: 2026-12-12
decided_by: Sattyam Jain (maintainer)
recorded_by: Sattyam Jain
area: framework-adapters
status: accepted
source: session 2026-12-12 (0.20.0 work order, "do all the best recommended")
---
No adapter for openai-agents 1.x until openai-agents 1.0 is released on PyPI. The 0.x adapters stay as they are, and the `[openai-agents]` extra stays capped below 1.0. A prototype built against 1.0.0a6 on 2026-12-12 (15 real-SDK tests passed) is kept outside the repository as the starting point for the 1.x adapter; it is not shipped.

Why: as of 2026-12-12, 1.x exists only as GitHub alpha pre-releases (v1.0.0-alpha.1 to alpha.6, alpha.6 on 2026-12-09), shipped as wheels with an embedded native Codex runtime and a different API (`openai_agents.codex`). PyPI's newest release is 0.27.0 (2026-12-09), so an extra pinned to 1.x cannot install from PyPI, and PyPI metadata cannot carry a URL dependency to the GitHub wheel. A version enters `SUPPORTED_*_VERSIONS` only from a real run of a released version, and alpha.6 already changed alpha.5's defaults (the model-call limit).
