---
date: 2026-12-06
decided_by: Sattyam Jain (maintainer), approving the completeness plan
recorded_by: Sattyam Jain
area: doors
status: accepted
source: completeness plan item 2.5; host research of 2026-12-06; shipped in 0.14.0
---
Only the Claude Code hook answers "ask" (with `updatedInput` for changed arguments). Every
other host maps an "ask" verdict, and a call Airlock would change, to a refusal that says
why. "Ask" itself is returned only when every deterministic gate passed.

Why: only Claude Code's hook contract supports both. Codex has no "ask", Cursor's is
unreliable for `preToolUse`, and a host that cannot apply changed arguments would run the
call unmasked.
