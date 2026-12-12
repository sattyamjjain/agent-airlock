---
paths:
  - "src/agent_airlock/sandbox.py"
  - "src/agent_airlock/sandbox_backend.py"
  - "src/agent_airlock/_sandbox_errors.py"
  - "src/agent_airlock/streaming.py"
  - "src/agent_airlock/circuit_breaker.py"
  - "src/agent_airlock/retry.py"
  - "src/agent_airlock/runtime/**"
  - "src/agent_airlock/kill_switch/**"
  - "Dockerfile"
---
# Sandbox and execution: read before changing
- Never unpickle anything a sandbox printed: outcomes come back as JSON (the 0.10.17 Modal host escape).
- `sandbox=True` dispatches only to E2B and never runs a tool locally when the sandbox fails (`sandbox_error`); `get_default_backend()` raises unless `allow_unsafe_local=True`.
- One E2B pool per key, timeout and pool size; each sandbox runs one call and is killed after it.
- Startup-hook check: `warn` by default, `deny` opt-in. A hook is benign only by content, place, module resolution and `RECORD` ownership, never by file name; an unreadable `RECORD` fails closed, a `RECORD` is parsed whole, and a `.dist-info` owns only when its name is `NAME-VERSION` and its `METADATA` agrees. Read file lists and metadata with `_read_regular` (a FIFO blocks the walk forever). coverage's hook must also be claimed in coverage's `RECORD`, with exactly a shipped line and no extension module beside its package. coloredlogs and `*-nspkg` hooks stay findings (users allowlist them by name and SHA-256); do not add recognizers for hooks that import further packages or fill `sys.modules`. The check cannot stop a hook; never claim it does.
- Kill switch: a trigger always freezes; a reset vote counts under the key that verified it, only while frozen and after the active freeze; replays are caught by signature; stamps are clamped to the listener's clock.
- Deferred results run each step inside the call's airgap and context and are sanitized as produced. Keep `network._patch_lock` an `RLock`, its section re-entrant and that path free of logging.
- The circuit breaker and retry are host-called helpers, not on the call path; never cite them as call-path controls.
- The `docker-sandbox` CI job requires an exact count of docker-marked tests to pass; change the count with the tests.
Full context: kb/areas/sandbox-and-execution.md
