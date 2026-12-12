---
date: 2026-12-12
decided_by: Sattyam Jain (maintainer)
recorded_by: Sattyam Jain
area: doors
status: accepted
source: session 2026-12-12 (closing the open questions, "do all the best recommended")
---
Four things that need the maintainer's accounts stay unverified and are documented as known limits instead: the E2B sandbox leg in CI (no E2B key; Modal is tested against a mock), whether Cursor's hook `allow` also skips Cursor's own approval prompt, and the Copilot CLI and Gemini CLI hook bundles under their real hosts. `docs/security/limits.md` and `docs/doors/hooks.md` say so. Claude Code and Codex remain the hosts checked in live sessions.

Why: each check needs a paid key or a signed-in host the project does not hold; stating the gap is the claims rule's answer when there is no test.
