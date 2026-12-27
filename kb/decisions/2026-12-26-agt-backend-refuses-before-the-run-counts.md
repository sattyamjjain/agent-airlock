---
date: 2026-12-26
decided_by: the session's lead agent, for Sattyam Jain, on the 1.4.0 reviews of the backend
recorded_by: Sattyam Jain
area: framework-adapters
status: accepted
source: session 2026-12-26, rulings on the Agent Governance Toolkit backend's review findings
---
The Agent Governance Toolkit backend refuses what it cannot apply before the run records
the call, and says what it cannot see:

- A call whose arguments the gates would change is refused before any run state counts it
  (a sequence guard's trace, an amplification budget's ledger, a `RunGuard`'s loop
  history, rate buckets), never admitted by the engine and then refused. The engine the
  backend builds (`_BackendEngine`) reads ghost arguments as `UnknownArgsMode.BLOCK` on its
  own copy of every config (made again when the host changes the config it gave, which
  `@Airlock` would follow), refuses at the policy check (step 2) a value an
  `argument_secret_guard` in `mask` mode would mask (reading the arguments step 2.76
  reads, without the `secret_ok` ones), refuses a filesystem policy that sets
  `bind_resolved_paths` (at build, and per call when a policy file's `[airlock]` table
  sets it later), and refuses arguments that are not a JSON value. The host's policy and
  config are never changed. Calls with nothing to
  change are decided as before, as `@Airlock` decides them. This replaces the
  [2026-12-20](2026-12-20-agt-backend-ships.md) reading that such a call is refused after
  the check, with the engine's not-blocked record of it left before the refusal; that
  refusal stays only as a backstop.
- `require_run=True` (keyword-only, False by default) refuses a call with no run of the
  backend's agent visible (`agt_no_run`). The docs say plainly that without it such a call
  is decided in no run, so the halt latch, loop history and delegation ceiling do not
  apply, and that a policy relying on run state or delegation should set it. A backend's
  own `agent_id` gives a call an identity, never a run.
- Each `AirlockConfig` setting that acts on a tool's result warns when the backend is
  built, one warning per setting set away from its default, and so does each setting
  that acts on the execution the backend never runs (the airgap, the sandbox); the docs
  list them. Every `SecurityPolicy` and `AirlockConfig` field is classified as applied,
  warned of or refused, and a test fails on a field nobody classified.
  `known_secrets` and `known_secret_env` still mask the audit previews, and the warning
  says so.
- A call the kernel refuses after the backend admitted it still counts in the run: the
  evaluator never tells a backend, so that stays a documented limit.

Why: the toolkit runs a call with the arguments as they were sent and hands a backend
nothing back, so a refusal after the engine counted the call left the run holding a step
the host never ran, and a setting that cannot apply here must refuse or warn, never pass
in silence.
