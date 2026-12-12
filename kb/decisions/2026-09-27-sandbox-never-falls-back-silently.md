---
date: 2026-09-27
decided_by: Sattyam Jain (maintainer)
recorded_by: Sattyam Jain
area: sandbox-and-execution
status: accepted
source: maintainer sessions 2026-09-26/27; 0.10.17 and 0.10.20 (CHANGELOG)
---
A sandboxed tool never runs in-process because a sandbox was unavailable. `@Airlock(sandbox=True)` refuses as `sandbox_error` when E2B is missing or fails; its only local fallback is `agent_airlock.sandbox` failing to import, and `sandbox_required=True` refuses that too. `get_default_backend()` raises `SandboxNotAvailableError` when neither E2B nor Docker is available, and returns the unisolated `LocalBackend` only with `allow_unsafe_local=True`.

Why: a caller who asked for a sandbox and silently got none has no isolation and no error. Until 0.10.20 `get_default_backend()` did exactly that with a log warning, and until 0.10.17 the local fallback also caught import errors raised while the tool ran.
