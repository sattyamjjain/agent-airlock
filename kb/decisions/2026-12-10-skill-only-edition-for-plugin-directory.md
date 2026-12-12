---
date: 2026-12-10
decided_by: Sattyam Jain (maintainer), on the Claude session's recommendation
recorded_by: Sattyam Jain
area: doors
status: accepted
source: session 2026-12-10; PR #634 (edition), PR #644 (listing links)
---
List a hook-free edition, `plugins/agent-airlock-skill` (the `airlock` skill, an icon, a
README and directory-allowed manifest fields only), in Anthropic's Claude plugin directory.
The full plugin with its `PreToolUse` hook stays in the repository's own marketplace. A
test keeps the edition's skill identical to the full plugin's.

Why: the directory accepts command hooks, scripts and fields outside its allow-lists only
from Verified organizations. Sattyam's personal org is not Verified, and appealing would not
change the rule.
