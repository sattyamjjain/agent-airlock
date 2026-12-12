---
date: 2026-10-17
decided_by: Sattyam Jain (maintainer)
recorded_by: Sattyam Jain
area: call-path
status: accepted
source: 0.10.25 release (CHANGELOG 2026-10-17); carried into the guard protocol on 2026-12-06 (0.13.0)
---
Text the model reads in a refusal (`error`, `fix_hints`, model-visible metadata) names what is allowed, never the deny glob, deny pattern, symlink location or the detector that matched. Since 0.13.0 a call guard's `GuardResult` carries two texts: `message` for the model, `detail` for the log and `on_blocked` only. `tests/test_fix_hints_0_10_25.py` holds every refusal to it. `ToolArgSinkGuard` is the one exception: it names the token to drop (2026-10-29-tool-arg-sink-refusal-names-the-token.md).

Why: the model only needs the positive space to retry correctly. Quoting the negative space hands a probing caller the exact rule to route around.
