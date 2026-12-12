---
date: 2026-12-06
decided_by: Sattyam Jain (maintainer, approved program plan)
recorded_by: Sattyam Jain
area: claims-docs-and-standards
status: accepted
source: completeness plan, ground rule 5, 2026-12-06; "quantum-safe" rejected in the PQC plan, 2026-12-05
---
No capability claim without code and a test behind it: README, docs, preset descriptions,
plugin and listing copy. Standards are described with "maps to" or "produces evidence for";
never "compliant", "certified" or "quantum-safe".

Why: Airlock produces evidence; it cannot make a deployed system compliant, and it encrypts
nothing, so "quantum-safe" would be false. The 2026-12-06 audit found 18 public statements
that contradicted the code, all in prose no gate read, so the gates were extended to
SECURITY.md, ROADMAP.md, plugin metadata and the docs nav.
