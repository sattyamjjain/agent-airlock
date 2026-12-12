---
paths:
  - "src/agent_airlock/core.py"
  - "src/agent_airlock/context.py"
  - "src/agent_airlock/validator.py"
  - "src/agent_airlock/unknown_args.py"
  - "src/agent_airlock/self_heal.py"
  - "src/agent_airlock/_arg_walk.py"
  - "src/agent_airlock/roles.py"
  - "src/agent_airlock/guards.py"
  - "src/agent_airlock/config.py"
  - "src/agent_airlock/handles.py"
  - "src/agent_airlock/conversation.py"
  - "src/agent_airlock/honeypot.py"
  - "src/agent_airlock/exceptions.py"
  - "src/agent_airlock/_text_fold.py"
  - "src/agent_airlock/_nesting.py"
  - "src/agent_airlock/_coro.py"
---
# Call path: read before changing
- Nothing that steers a gate (budget tier, tokens, model id, token claims, transport, call id, argument roles, identity) is read from the tool's arguments; the model writes those. The host puts it on context metadata.
- The gate order is a ruling: operational stops before any argument is read; the approval binding and the halt latch re-checked after the gates; at-most-once dispatch last.
- Every refusal return in `_pre_execution` sets `context._refused_at`; a new `BlockReason` needs a `_REFUSALS` row in `tests/test_fix_hints_0_10_25.py`.
- Shadow mode never waives the run's protections (steps 0 to 1, 2.1, 2.3, 3 to 5, 6.5, approvals, unreadable input, a tool that would escalate, quarantine). A new gate becomes shadowable only through `_shadowed`.
- A guard that raises or returns no result refuses (`policy_indeterminate`) when enforcing, and policy-wide shadow never hides it. Text the model reads never names a deny list, pattern or matched token; the one exception is `ToolArgSinkGuard`, whose adapter sets `share_detail=True` so the model learns which token to drop.
- Value gates read every argument (positional, nested, the author's own models) through `_arg_walk`; a gate that reads only keyword arguments or top-level strings is a fail-open.
- `SecurityPolicy.guards` stays a tuple. A new `AirlockConfig` setting is applied by core or listed in `config._NOT_APPLIED`; never add options to `SanitizationConfig`, which nothing reads.
- Defaults (ghost arguments `strip_and_log`, strict validation, sanitising, audit log, startup hooks `warn`) and the never-shadowed list change only in a minor release, on Sattyam's say-so.
Full context: kb/areas/call-path.md
