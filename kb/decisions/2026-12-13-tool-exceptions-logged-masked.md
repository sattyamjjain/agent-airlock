---
date: 2026-12-13
decided_by: Sattyam Jain (maintainer)
recorded_by: Sattyam Jain
area: output-audit-telemetry
status: accepted
source: second fail-open review of feat/0.20.0, 2026-12-13 (0.20.0 work order, "do all the best recommended")
---
An exception a tool raised, or a sandbox or callback error, is logged as `audit.masked_exception` fields on `logger.error`: the type, the message masked like an audit preview, and a traceback formatted without frame locals and masked. Not with `logger.exception`.

Why: a tool's exception can quote its arguments, and `logger.exception` hands the traceback to the host's renderer, which may print each frame's locals: the second review saw a known secret in the `unexpected_error` line and in the wrapper's `kwargs` in a rich traceback. The traceback text is kept, masked, so an operator can still debug.
