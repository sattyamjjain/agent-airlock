---
date: 2026-12-08
decided_by: Claude Code session
recorded_by: Sattyam Jain
area: output-audit-telemetry
status: accepted
source: session 2026-12-08; PR #619
---
The stdlib logging shim (`_log.py`) escapes CR and LF in the whole finished line: event text, keys and values. `tests/test_log_shim.py` pins it.

Why: the shim escaped values but not the event text, so a newline could start a fake log line. The first fix escaped only the event text; CodeQL did not accept it as closing the log-injection alert, and a line break in a key was still missed.
