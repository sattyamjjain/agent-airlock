---
date: 2026-12-06
decided_by: Sattyam Jain (maintainer), approving the completeness plan; review fixes by the Claude session
recorded_by: Sattyam Jain
area: doors
status: accepted
source: completeness plan items 2.5 and 2.7; 0.14.0 review fixes, session 2026-12-06
---
Every door turns any failure into its host's refusal: no policy, no server, a non-200 or
malformed answer, a crash, a timeout, an unreadable payload or schema. Every hook in the
plugin manifests is fail-closed (Claude: `"onFailure": "block"`), and a test checks it. The
plugin launcher passes on only exit 0 or 2 and maps anything else to 2; it must not `exec`
the hook. `airlock-hook`'s `main` cannot raise.

Why: on most hosts a hook that crashes or times out lets the call run. Claude Code and
Cursor do unless told otherwise, Copilot allows on timeout, and Codex and Gemini run the
call on any exit other than 2. Exit 1 is non-blocking in Claude Code and Gemini.
