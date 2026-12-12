---
date: 2026-12-06
decided_by: Sattyam Jain (maintainer), approving the completeness plan
recorded_by: Sattyam Jain
area: doors
status: accepted
source: 2026-12-06 gap analysis ("One Python door"); completeness plan Phase 2 exit bar
---
A door must not claim more than the host's hook gives. Any "blocks" claim names the host
and the mode, a per-host bypass table is published (`docs/doors/hooks.md`), and a docs
page states what each door loses against in-process `@Airlock`.

Why: hosts differ. Claude Code and Cursor run the call when a hook crashes unless
configured otherwise, Copilot allows on timeout, Codex's hosted tools skip hooks, and
OpenCode plugins miss subagent calls.
