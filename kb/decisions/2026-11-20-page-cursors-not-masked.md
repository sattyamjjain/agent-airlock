---
date: 2026-11-20
decided_by: Claude Code session
recorded_by: Sattyam Jain
area: output-audit-telemetry
status: accepted
source: session 2026-11-20; PR #513 (0.10.36)
---
A token after page, next, continuation, sync or skip (`nextPageToken`, `continuation_token`, AWS's `NextToken`) is not masked, in text or under a mapping key (`sanitizer._PAGE_CURSOR_WORDS`).

Why: masking a page cursor would stop every MCP list tool from fetching page two.
