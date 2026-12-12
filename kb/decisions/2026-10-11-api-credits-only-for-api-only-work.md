---
date: 2026-10-11
decided_by: Sattyam Jain (maintainer)
recorded_by: Sattyam Jain
area: domain
status: accepted
source: session 2026-10-11 (API credits plan)
---
Claude Code on the maintainer's subscription does all agent work. Paid Anthropic API credits
are spent only where the subscription cannot legitimately do the job: running third-party
code that needs a raw API key, or a claim about the raw model. Each paid workstream gets its
own Console workspace with a spend limit, and a pilot before it scales. Never export the API
key globally.

Why: he wants credits used only for API-only items and every published number verified. An
exported key overrides the plan in every `claude -p` run and bills the credits silently.
