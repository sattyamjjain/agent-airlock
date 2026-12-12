---
paths:
  - "README.md"
  - "docs/**"
  - "mkdocs.yml"
  - "scripts/check_*.py"
  - "src/agent_airlock/owasp_agentic_coverage/**"
  - "src/agent_airlock/aiuc1_coverage/**"
  - "src/agent_airlock/frameworks_coverage/**"
  - "SECURITY.md"
  - "ROADMAP.md"
  - "GOVERNANCE.md"
  - "AGENTS.md"
---
# Claims, docs and standards maps: read before changing
- No capability claim without code and a test behind it. If there is no test, add one or drop the sentence.
- Say "maps to" or "produces evidence for"; never "compliant", "certified", "quantum-safe" or "firewall"; "deny-by-default" only where the `SecurityPolicy` (or `default_deny`) is named, never for the library as a whole.
- README: at most 3,000 words and 400 lines; the ceiling is never raised. New material goes to `docs/`; grep the tests before cutting a phrase (MCP Top-10 cells are pinned verbatim).
- Never move a `last_verified` date without re-reading every row against the code and the source; OWASP staleness fails every PR, so re-verify by 2027-01-07.
- Partials stay Partial; a Full/Partial change is a public claim you check yourself first.
- SECURITY.md names only the current minor line; ROADMAP.md states no issue counts; every docs page is in the nav or `not_in_nav`.
- A security gap stays out of public text until its fix is on PyPI.
- `docs/legal/cra.md` rests on nobody paying for the software or support: no paid offer anywhere while it stands.
Full context: kb/areas/claims-docs-and-standards.md
