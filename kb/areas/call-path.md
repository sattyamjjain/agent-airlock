---
owners: [Sattyam Jain]
last_verified: 2026-12-12
---
# Call path

`@Airlock` wraps a tool function. Before the tool runs, a fixed series of gates checks the
call; after it runs, the result is cleaned and recorded. This is the product's wedge:
checking the arguments an agent passes at the call boundary (ghost-argument stripping,
strict no-coercion validation, and `fix_hints` the model can retry against). Every other
layer, the doors included, wraps this same decision.

Code: `src/agent_airlock/{core,context,validator,unknown_args,self_heal,_arg_walk,roles,guards,config,handles,conversation}.py`.
What each step reads, step by step, is in `src/agent_airlock/CLAUDE.md` under "Call flow
through `@Airlock`", "Decision record", "Shadow mode", "`on_blocked` info" and
"Attribution". The `# Step N` comments in `core.py` match those numbers. This page carries
the rulings, the reasons and the traps behind them.

## The order, and why

0 kill switch, 0.5 startup hooks, 0.6 token audience, 0.7 halt latch, 1 ghost arguments,
2 policy and caller identity, 2.1 to 2.8 (delegation ceiling, post-quantum transport, loops,
data flow, sequence, contradiction, deserialization, string sinks, secrets, shell, call
guards, amplification), 3 paths, 4 capabilities, 4.5 leases, 5 endpoints, 6 tier budget,
then the approval binding and 0.7 again, 6.5 at-most-once dispatch. Step 7 (strict
validation, then execute) and step 8 (`_post_execution`) carry no step comment.

The order is a set of rulings, not an accident:

- **Operational stops come before anything reads the arguments.** A fleet freeze means
  stop, not "stop after checking the arguments are well formed". The kill switch, the
  startup-hook check and the halt latch live on the
  [sandbox and execution](sandbox-and-execution.md) page.
- **Who calls before what is asked.** The token audience (0.6) is checked before the
  arguments, as a server checks the caller before the request.
- **A denied tool never enters run state.** The sequence guard (2.5) runs after the policy,
  and the contradiction gate (2.6) after the sequence guard, so a refused call advances
  neither. Nor does one the sequence guard itself refuses (1.3.14): the next call is judged
  from the last step it admitted, and a baseline does not learn a refused transition. A step
  a warning or shadow mode lets through is recorded, and so is one a later gate refuses.
- **A refused call is never charged.** The amplification budget (2.8) counts after the other
  step-2 gates.
- **An approval binds to what the approver saw.** A call whose arguments changed while the
  approver decided, or after a ledger claim, a standing grant or a one-shot grant that names
  its arguments admitted it, is refused, also when a later gate replaced a value (layer `2:approval_binding`). What the host fills is never compared: calls of one batch
  share a toolkit's object, and each may move it (1.3.14). The run wrapper
  is compared with what an approval bound to, its `AirlockContext`'s ids included, until the
  gates are done, and not after the decision log's write (`BoundArguments.not_compared`).
  What that context cannot give by value stops no approval, only at the attribute it was
  accepted from (`approvals._RunContext`): one anywhere else refuses it as any object does.
  After the decision log's write, objects are compared only where a value gate or an approval
  read them, and rule `arguments_changed` never halts a run: parallel calls may share an object
  their tools update. The
  halt latch is checked again after the wait, so a run halted meanwhile refuses the call.
- **A person is only asked about a call every check passed.** In the doors, an escalation
  with no approver becomes "ask" only after every later gate passed; otherwise a person
  would approve a call that was never screened. Since 0.14.0 more escalations reach "ask"
  (a shell `ask` rule, a data-flow or irreversible-action approval). See [doors](doors.md).
- **At-most-once dispatch (6.5) is last**, so a replay meets every gate, the policy and an
  approval included, before it gets a stored result.

## Facts that steer a gate come from the host, never from the arguments

The model writes the arguments. So nothing that changes how a gate decides may be read from
them. This is the rule most past fail-opens broke.

- **Budget tags** (tier, token count, model id) come from context metadata
  (`_call_metadata`). Until 0.10.14, `_airlock_tier` and `_airlock_input_tokens` were popped
  from the keyword arguments, before the ghost check, so a model could lower its own budget
  estimate ([why](../decisions/2026-09-26-budget-tags-from-host-metadata.md)). They are now
  ordinary arguments, stripped or refused as ghosts.
- **Token claims (0.6), the transport declaration (2.2, 2.7) and `tool_call_id` (6.5)** also
  come from context metadata.
- **The framework call id** comes from `tool_call_scope` or from a verified framework object;
  a model-built pydantic model in the arguments can never name the call, and the id does not
  leak into guarded calls nested inside the tool
  ([why](../decisions/2026-12-07-call-id-never-from-model-arguments.md)).
- **Argument roles** belong to the tool (`@argument_roles`, or `x-airlock-role` in a door's
  schema), never to the model ([why](../decisions/2026-12-06-argument-roles-from-the-tool.md)).
- **Caller identity** comes from a run wrapper that `ContextExtractor.run_wrapper` accepts, or
  from the `AirlockContext` set around the call. A bare `AirlockContext` passed as the first
  argument is not read. `STRICT_POLICY` requires an identity.
- **A signed identity** (`SecurityPolicy.identity_keys`, 1.4.0) comes from context metadata
  under `signed_identity`, never an argument, and is checked in `_check_resolved_policy`
  before reauth and `policy.check()`, so a forged call spends no rate token and reaches no
  approver; every delegation-chain policy is checked the same way. It refuses a missing
  expiry rather than reading it as "never expires", and the refusal names the problem, never
  an identity value ([why](../decisions/2026-12-20-signed-identity-on-the-call-path.md)).
  A call that collected an approval is checked again beside the late 0.7 check, token time
  too, since a person can take longer than an identity lives.
- **Token time (0.6, 1.4.0)**: `exp` and `nbf` are read beside `aud`, with 30 seconds of
  leeway; a token with neither is judged by its audience alone, so a host that sends only
  `aud` keeps working.
- **A framework's run-context dataclass is judged by the tool's annotation**, never by its
  class (1.3.14): pydantic builds one from JSON where the annotation puts the parameter in
  the schema (`RunContextWrapper | None`), and the object looks the same. It is the host's
  under the class alone (for the classes in `_framework_state._INJECTED`), `Any`, `object`
  or no annotation, or when it needs a value JSON cannot give; else it is an argument: the
  value gates read it, an approval binds to it, and it names no caller and no call. An
  `AirlockContext` it carries still counts, since pydantic never builds one, and dropping it
  would lose the run's halt and delegation ceiling.

## Run state and identity

- Every call gets a fresh `AirlockContext`, and `_share_run_state` points it at the run's
  shared state. Until 0.10.23 nothing shared it, so `reauth_on_untrusted_reinvocation`
  never fired through `@Airlock`, and the contradiction gate never saw run metadata or
  `authorize_once` grants. Since then a reauth policy refuses a call that belongs to no run
  ([why](../decisions/2026-10-03-reauth-refuses-call-outside-run.md)).
- Older identity traps, all fixed: caller identity never reached `policy.check()` (0.10.13);
  session-only ambient contexts fell into the anonymous amplification ledger (0.10.26).
- Since 0.17.0 every `on_blocked` info dict carries `agent_id`, `session_id` and
  `block_reason`, and a refusal after the tool ran reaches `on_blocked` with
  `after_run: True`. Before, per-agent alerts and auto-quarantine could not work. Tests that
  compare the whole info dict break when a field is added; that is expected.

## Value gates read every argument

Steps 2.7, 2.74, 2.75, 2.76, 3 and 5 read argument values. Step 2.74 (1.3.0) reads only
the arguments a tool marks `path_segment`, and binds the call's arguments by name whenever
a tool declares one, so a positional ID is read with no other value gate on. A role must
reach `@Airlock` wherever it was declared (above, below, above a `functools.wraps`
decorator or `MCPAirlock`, under a `__wrapped__`-only decorator, set after decoration, on
an adapter's proxy or in the tool's own schema, through a door schema's `$ref`, `items` or
union members): two review rounds found each of those dropping it silently, which for a
role that refuses is a fail-open. So roles are read per call, and no other role can drop
a `path_segment` one (`roles.merge_roles`).

- They read every argument the call passes: positional ones by parameter name, down through
  containers (keys too) and into the tool author's own models and dataclasses. Until 0.10.24
  they read only keyword arguments and only top-level `str`, so a positional argument, a
  list of paths, a `Path`, an `AnyUrl` or a nested pickle walked past all of them
  ([why](../decisions/2026-10-10-value-gates-read-every-argument.md)).
- A framework's own pydantic model is walked only where the tool's annotations name its
  class (0.10.28, `_arg_walk.NamedModels`): pydantic builds one from model JSON only there,
  and one under `Any` or `dict` is host state such as chat history. An annotation that cannot
  be read names every model (fail closed).
- Input nested deeper than 32 levels, or a container that contains itself, is refused.
- A `free_text` argument (a file's content, an edit's old and new text) is never read as a
  path, URL, shell input or payload. Before 0.14.0 a Write tool's `content` and an Edit's
  `old_string` were path-checked by shape. An argument with no role is still read by shape.
- What each gate does with a value is on [argument value gates](argument-value-gates.md).

## Call guards bound to the policy (step 2.78)

- Every guard runs from `@Airlock` through `SecurityPolicy.guards`, never only by hand
  ([why](../decisions/2026-12-06-call-guards-bound-to-policy.md)). The 6 Dec audit found
  `core.py` imported 1 of the 52 guard modules and only about 20 of 84 presets ran when
  attached. About 60 guards, `ReadOnlySQLGuard` among them, ran only where a host called them.
- The first enforcing refusal wins: `guard_denied`, `rule_id` `<binding id>:<rule>`.
- A refusal has two texts. The model reads `message` and `fix_hints`, which never name a deny
  list, pattern or matched token a model could probe around; `detail` goes only to the log
  and `on_blocked` ([why](../decisions/2026-10-17-refusals-show-only-the-positive-space.md)).
  One exception: `ToolArgSinkGuard` writes its `detail` for the model (it names the shell
  token or option to drop, `';'`, `'--output'`), so its adapter passes `share_detail=True`
  (`guards.py`; [why](../decisions/2026-10-29-tool-arg-sink-refusal-names-the-token.md)).
- A guard that raises or returns no `GuardResult` refuses as `policy_indeterminate`
  (`guard_error:<id>`) when its binding enforces. A shadow binding records it and lets the
  call run. Policy-wide shadow mode never hides a crash
  ([why](../decisions/2026-12-06-guard-crash-fails-closed.md)).
- `SecurityPolicy.guards` is a tuple. `_public_kwargs` deep-copies lists, and tuples are
  shared by reference through `freeze()` and `narrow()`, which keeps delegation's identity
  check working. Turning it into a list breaks that check.
- A `GuardBinding` naming a literal tool that its guard's own filter misses raises when built.
  A guard that checks something other than arguments (output, a listing, a spawn) raises
  `TypeError` naming where it plugs in, so it is never attached where it checks nothing.
- A policy-file reload keeps unchanged bindings, so a stateful guard keeps its meters, spend
  and quarantines. Shipped guards keep settings in private attributes, so the digest uses a
  one-time SHA-256 per guard (`settings_digest`, about 0.02 ms per call). How guard fields
  enter the policy digest is on [policies and presets](policies-and-presets.md).
- `guards.py` imports no guard module: the adapter registry is keyed by qualified class name.

## Shadow mode

`SecurityPolicy(enforcement="shadow")` (0.13.0) records a refusal from step 2 on and lets the
next gate run. The record shows up as `shadow_refusals` on the audit record, `verdict: "warn"`
in the decision log and `info["shadow"] = True` on `on_blocked`. Before 0.13.0 Airlock had no
warn-only mode beyond the token-audience and startup-hook checks.

Shadow mode never waives a refusal that protects the run or that the policy does not own
([why](../decisions/2026-12-06-shadow-mode-never-waives-run-protections.md)):

- steps 0 to 1, 2.1 (delegation ceiling), 2.3 (loops), 3, 4 (the sandbox requirement among
  them), 4.5, 5 and 6.5;
- the approval binding, an approver's deny or timeout, `policy_indeterminate`, validation and
  sandbox errors;
- a changed frozen policy and a resolver that failed or returned nothing (the change could be
  the very one that turned shadow on);
- a refusal from a delegation chain's own policy, an inherited post-quantum requirement
  included;
- input a gate could not read (`guards.UNDECIDABLE_REASONS`: `deny_uninspectable`,
  `uninspectable_argument` and, since 1.3.8, a URL host no check can read, such as
  `malformed_authority` and the shell's `unreadable_host`). A guard that refuses several
  values reports one of these first, so a waived refusal never stands in front of it;
- a step-2 denial of a tool that would escalate (otherwise `pay` ran with no approval);
- a quarantine ([why](../decisions/2026-12-07-quarantine-enforced-under-shadow.md)).

Also: delegation refuses a shadow child under an enforcing parent. A gate configured to warn
(`ToolArgSinkGuard`, `SequenceGuard`, `ActionContradictionGate`, `AmplificationBudget`)
records its finding the same way, as a shadow refusal (`_record_warning` / `_shadow_guard`),
so warn-mode findings and shadow-mode refusals land in one place.

## Refusals, fix hints and the decision record

- A blocked call returns `AirlockResponse.to_dict()` (`success: False`, `block_reason`,
  `error`, `fix_hints`); it does not raise. The documented exceptions: the startup-hook
  `RuntimeWarning` when warnings are errors (`-W error`), and a root's `hard_stop` on a run
  budget, raised after its audit record.
- A tool that raises comes back as a blocked `validation_error` response with an audit
  record, and its span reports a deny. A sandbox that fails is `sandbox_error` instead.
- A new `BlockReason` fails `test_every_block_reason_is_covered` until
  `tests/test_fix_hints_0_10_25.py` has a `_REFUSALS` row refused with it, or lists it in
  `_NOT_ON_THE_CALL_PATH` with a reason. Every refusal carries `fix_hints`.
- Every refusal return in `_pre_execution` sets `context._refused_at`. The decision record's
  `layer` reads it, and `tests/test_decision_record_0_10_29.py` fails when a gate forgets.
- With a decision log on, an admitted call whose entry cannot be written is refused as
  `policy_indeterminate`: the record comes before the tool runs.
- **What runs is what the gates read** (1.3.14). A wait between the last gate and the tool
  compares the arguments across it (`_held_arguments.HeldArguments`) and refuses a change:
  the decision log's write, an adapter's check in a worker thread, a generator tool whose
  body starts when it is first read. The async sandbox serializes before it waits. Values
  the host or framework fills are left out, since the host may change its own state; so is a
  value that never reads twice alike. An object no gate can read counts as unchanged.
- Attribution fields (approvals, tool origin, definition digest, delegation chain, guard
  note, shadow refusals) are added only when set, so a call without them keeps its old record
  bytes and decision hash ([why](../decisions/2026-12-05-audit-records-keep-their-bytes.md)).
  A new `audit_logger.log(` call site passes `**self._attribution(context)`. The record
  itself is on [output, audit and telemetry](output-audit-telemetry.md).
- A honeypot may answer a refusal with fake success; its audit record still says
  `blocked: true` and `honeypot: true`. Until 0.10.24 `BlockStrategy.HONEYPOT` turned path
  enforcement off and honeypot replies wrote no record, and a resolver that returned `None`
  ran the call with no policy. A resolver returning `None` now refuses.

## Ghost arguments and strict validation

- Arguments the tool does not declare are stripped and logged by default
  (`unknown_args="strip_and_log"`); the audit record names them (`stripped_args`).
  `unknown_args="block"` refuses them.
- 1.0.0 removed `strict_mode` and `AIRLOCK_STRICT_MODE`: the variable still set fails
  building an `AirlockConfig`, since read as unset `true` would turn blocking into stripping.
  (Until 0.10.16 `AIRLOCK_STRICT_MODE=false` silently turned `AIRLOCK_UNKNOWN_ARGS=block` into
  stripping.)
- Validation is Pydantic strict with no coercion, and reaches into model, dataclass and
  TypedDict arguments passed as dicts. Under `sandbox=True` the arguments are validated in the
  parent before dispatch, so both paths fail the same way.

## Configuration (`AirlockConfig`)

- On by default: ghost-argument stripping, strict validation, output sanitising, the audit
  log and the startup-hook warning. The rest is opt-in. A `SecurityPolicy` is opt-in, but
  its empty allowlist refuses every tool since 0.20.0
  ([policies and presets](policies-and-presets.md)).
- **No silent no-ops.** A stored setting nothing applies is listed in `config._NOT_APPLIED`
  and warns (`FutureWarning`) when set. The six it listed were removed in 1.0.0
  ([why](../decisions/2026-09-27-unapplied-settings-removed-at-1-0.md)); the map is empty,
  and a removed `airlock.toml` key fails to load with its replacement named.
- **A new setting goes where `core.py` reads it**, on `AirlockConfig`. Nothing in `src/` reads
  `SanitizationConfig`, so a field added there does nothing. Found on 29 Nov when a work
  order put the known-secret settings there
  ([why](../decisions/2026-11-29-known-secrets-on-airlockconfig.md)).
- `airlock.toml` is read only by the explicit `from_toml()`. Since 0.12.1 it is strict: an
  unknown key, a wrong type, an unknown capability name or a bad `unknown_args` raises
  `ValueError` naming the key. Before, a typo like `allow_egres = false` was ignored and egress
  stayed allowed. Whole-number floats such as `30.0` are still accepted for integers.
- A mode typo (`token_audience_mode="dney"`) raises rather than weakening a check.

## Capabilities and the sandbox requirement (step 4)

- A tool granted a capability that `require_sandbox_for` names (`Capability.DANGEROUS` by
  default) is refused unless decorated `sandbox=True`. Enforced since 0.10.33; before, only
  `scan-tools` read it.
- `@requires` and `@lease_scoped` count above or below `@Airlock`. Until 0.10.26 `@requires`
  above `@Airlock` enforced nothing. A decorator that neither keeps `__wrapped__` nor copies
  attributes hides the wrapper.

## If you are changing this

- **Adding a gate:** give it a step number and a `# Step N` comment, set `_refused_at` on its
  refusal, decide whether shadow mode may waive it (wrap the return in `_shadowed`, or add it
  to a never-shadowed set with a reason), add a `_REFUSALS` row, pass attribution, and update
  the call flow in `src/agent_airlock/CLAUDE.md` and the root `CLAUDE.md`.
- **Never read a control value from tool arguments.** If a gate needs a fact, the host puts
  it on context metadata.
- **A gate that reads only keyword arguments or top-level strings is a fail-open.** Read
  through `_arg_walk`.
- **Defaults are behaviour changes.** Changing a default (ghost mode, startup-hook mode,
  sanitising, audit log) or what shadow mode may waive ships only in a minor release
  (`RELEASES.md`) and needs Sattyam's say-so.
- Public text about the call path (README, docs, presets) is gated: no capability claim
  without code and a test behind it.
