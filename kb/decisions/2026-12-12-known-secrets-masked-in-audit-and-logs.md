---
date: 2026-12-12
decided_by: Sattyam Jain (maintainer)
recorded_by: Sattyam Jain
area: output-audit-telemetry
status: accepted
source: session 2026-12-12 (0.20.0 work order, "do all the best recommended")
---
From 0.20.0 `AirlockConfig.known_secrets` and `known_secret_env` values are masked in the audit log and in log lines, not only in results: the argument, ghost-argument and result previews, the record's `error`, `@Airlock`'s `airlock_blocked` line, and every log line that quotes an argument through `audit.masked_for_log` (the refused-path and refused-URL lines, the eval and stdio guards' snippets). They are matched by exact value, URL-encoded or base64-encoded, as the output sanitizer matches them, and masked whatever `mask_secrets` says, as the default detectors already ran on previews whatever it said. `@Airlock` sets them per call through a context variable (`audit.known_secrets_scope`); a nested call masks the outer call's values too. No value is ever logged.

Why: a known secret has no label or shape the default detectors know, so one passed as an argument reached `args_preview` as given, the gap documented in 0.10.38 and offered as a follow-up on 2026-11-29. The record's `error` and the refusal log line joined because a refusal can quote the argument it refused (a path), which the 0.20.0 tests found.
