---
date: 2026-12-13
decided_by: Sattyam Jain (maintainer), taking the recommended option
recorded_by: Sattyam Jain
area: framework-adapters
status: accepted
source: session 2026-12-13
---
`[all]` keeps its current framework list. The strands, agent-framework, agno, dspy,
llama-index and haystack extras stay out of it; users install each one by name (for example
`agent-airlock[dspy]`).

Why: each of the six resolved next to `[all]` with no downgrade on 2026-12-12, so nothing
blocks them today. Adding them would grow every `[all]` install by six framework SDKs that
most users do not run, and a bad pin in any one of them would break `pip install
agent-airlock[all]` for everyone, as crewai's did
([crewai](2026-12-06-crewai-out-of-all-extra.md)).
