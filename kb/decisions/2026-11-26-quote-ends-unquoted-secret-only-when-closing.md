---
date: 2026-11-26
decided_by: Claude Code session
recorded_by: Sattyam Jain
area: output-audit-telemetry
status: accepted
source: session 2026-11-26; PR #546 (0.10.37)
---
An unquoted secret value runs past a double quote to its end, so a value that contains a quote no longer leaks its tail. A quote still ends the value when it closes a string: followed by whitespace, the end, or `, ; ) ] } >`. BEARER_TOKEN keeps its pattern, since RFC 6750's b64token has no quote character.

Why: masking literally "to the next whitespace" would break JSON text that already masked cleanly.
