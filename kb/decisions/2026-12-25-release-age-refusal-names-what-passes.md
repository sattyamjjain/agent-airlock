---
date: 2026-12-25
decided_by: Sattyam Jain (maintainer)
recorded_by: Sattyam Jain
area: package-install-checks
status: accepted
source: request in session, 2026-12-25; branch fix/release-age-hint
---
Keep the 7-day (168 h) release-age default in the preset. When `airlock run` refuses a
launch for release age, it prints the exact override and the newest version that passes:
the newest stable release published by the time the policy allows, the binding's
`release_age_allow`, and `--no-package-check`.

Why: `npx -y @modelcontextprotocol/server-filesystem` was refused on 2026-12-25 at
6 d 20 h old with only "the policy requires 7 d" to go on, so the user had to find a
version and the override by hand. The default protects against a malicious release that
no list knows yet (GHSA-h82f-cjm4-g22r), so lowering it was not the fix.
