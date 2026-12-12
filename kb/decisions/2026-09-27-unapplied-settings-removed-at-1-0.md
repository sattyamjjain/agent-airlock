---
date: 2026-09-27
decided_by: Sattyam Jain (maintainer)
recorded_by: Sattyam Jain
area: call-path
status: accepted
source: maintainer session 2026-09-27 ("deliberately kept" list); deprecations shipped in 0.10.20
---
The six `AirlockConfig` settings that nothing ever applied (`max_output_tokens`, `audit_otel_enabled`, `audit_otel_endpoint`, `audit_include_args_hash`, `anomaly_config`, `require_done_receipt`) stay, listed in `config._NOT_APPLIED`, and warn with a `FutureWarning` when set. They are removed in v1.0.0, not earlier. Any future setting nothing applies joins that list rather than being stored silently.

Why: a deployment could believe a guard was active that never ran, so each must warn; removing a public field is a breaking change, and a patch or minor release must not break callers. `FutureWarning`, because Python hides `DeprecationWarning` outside `__main__`.
