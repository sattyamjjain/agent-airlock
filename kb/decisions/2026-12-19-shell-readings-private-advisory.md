---
date: 2026-12-19
decided_by: Sattyam Jain (maintainer)
recorded_by: Sattyam Jain
area: argument-value-gates
status: accepted
source: session 2026-12-18/19, the 1.3.3 release; standing approval of 2026-12-17
---
The 1.3.3 reviews found lines the shell policy allowed although a check it states refuses
them: inline code an interpreter compiles from an option the policy read wrongly (perl's
`-l`, ruby's `--disable`, node's `--stack-size`, perl's `-M` / `-F`, node's `data:`
preloads, a `$` option word, versioned interpreter names and PyPy), a `~` write target after
the line moves `HOME`, a glob bracket the read check misread, and setters of the refused
variables other than `NAME=value`. These went to GHSA-635f-24x3-fh6p, published after 1.3.3
reached PyPI.

Why: each one gets past a check the guide states (inline code is refused whatever the rules
say; `redirect_deny` reads `~` as the read check does; the read check reads globs; the listed
variables are refused). That is a bypass, which goes through a private advisory first (the
2026-11-01 ruling), unlike the documented limits 1.3.3 closed in public
([2026-12-19-writer-limits-closed-as-hardening.md](2026-12-19-writer-limits-closed-as-hardening.md)).

How it shipped: the public fix PR held only the hardening; the private fixes sat on a local
branch, went into the release PR under neutral wording (its CHANGELOG line says the policy
reads these in more of the ways the programs and the shell do) with tests under neutral
names, and the guide, `src/agent_airlock/CLAUDE.md` and this page described them only after
PyPI served 1.3.3, as the 2026-12-16 split did.
