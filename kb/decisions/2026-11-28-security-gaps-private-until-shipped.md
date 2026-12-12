---
date: 2026-11-28
decided_by: Sattyam Jain (maintainer), on the reporter's request relayed by a peer session (forme-82)
recorded_by: Sattyam Jain
area: claims-docs-and-standards
status: accepted
source: session 2026-11-28 (tool-poisoning gaps, fixed in 0.10.38)
---
A gap in Airlock stays out of public text until its fix is on PyPI: no public issue, and PR
titles and bodies use neutral wording (no "probe", "gap" or "bypass"). The hold ends when the
fixed version is on PyPI. This extends the private-advisory rule of
`2026-11-01-bypasses-handled-as-private-advisories.md` to gaps fixed without an advisory.

Why: the reporter asked for quiet disclosure. Announcing a gap before its fix ships hands it
to attackers.
