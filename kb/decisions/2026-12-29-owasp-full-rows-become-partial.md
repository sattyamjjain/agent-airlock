---
date: 2026-12-29
decided_by: Sattyam Jain (maintainer)
recorded_by: Sattyam Jain
area: claims-docs-and-standards
status: accepted
source: session 2026-12-29, wording corrections
---
The three OWASP rows rated Full (ASI02, ASI05, MCP05) become Partial, and no row says Full.
The two Agentic rows list what they leave out.

Why: most of the controls behind them are opt-in, and misuse that stays within policy, code run
outside a guarded tool and a command built from other data are out of reach
(`docs/security/limits.md`). "Full" said more than that.
