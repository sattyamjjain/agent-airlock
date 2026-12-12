---
date: 2026-12-06
decided_by: Claude session, under Sattyam Jain's standing approval
recorded_by: Sattyam Jain
area: doors
status: accepted
source: 0.14.0 review, session 2026-12-06
---
The Cursor hook answers an allowed call with `{"permission": "allow"}`, and the docs state
plainly that Cursor's docs do not say whether `allow` also skips Cursor's own approval
prompt.

Why: the upstream behaviour is undocumented, and an answer with no decision probably
blocks the call, so printing nothing was not an option.
