---
owners: [Sattyam Jain]
last_verified: 2026-12-12
---
# Policies and presets

A `SecurityPolicy` says which tools an agent may call, how often, after whose approval, and
which guards read each call. Presets are named, ready-made pieces of policy. A policy file
builds one policy that `@Airlock` and every door load. This page also covers the controls a
policy carries across calls: delegation, the run guard, at-most-once dispatch, budgets,
leases, quarantine and alert rules.

The mechanics are in `src/agent_airlock/CLAUDE.md` ("Call flow" steps 2 to 6.5, "Preset
surfaces", "Declarative presets", "No silent config no-ops, in detail") and in
`docs/api/policy.md`, `docs/guide/policy-file.md` and `docs/guide/guards.md`. This page
carries the rulings, the reasons and the traps. What each value gate does with an argument
is on [argument value gates](argument-value-gates.md); the order of the steps, shadow mode
and the guard protocol are on [call path](call-path.md).

## What a policy does by default

- An empty `allowed_tools` refuses every tool, as `empty_allowlist`, since 0.20.0:
  `default_deny` defaults to `True`
  ([why](../decisions/2026-12-12-empty-allowlist-denies-from-0-20-0.md)). `default_deny=False`
  is the opt-out to the older reading (every tool not denied), with no warning.
  `allowed_tools=["*"]` allows every tool whatever `default_deny` says. 0.10.29's
  `FutureWarning` went with the flip.
- With no policy, `@Airlock()` checks no tool name, so the library as a whole is still not
  deny-by-default; a `SecurityPolicy` is ([claims](claims-docs-and-standards.md)).
- `PERMISSIVE_POLICY` is `allowed_tools=["*"]`: every tool, on purpose.
- `identity_keys` (1.4.0) makes a policy judge a call only by a host-signed, unexpired
  identity ([why](../decisions/2026-12-20-signed-identity-on-the-call-path.md)); delegation
  compares it (a child keeps it and trusts no key its parent does not). A caller that runs
  only `policy.check()` (the unscreened permission prompt, `ManagedAgentToolGate`) refuses
  every call under it or `require_pq_key_exchange` (`_call_metadata_requirement`): it has no
  host metadata to read, and skipping the check would be a silent no-op.
- `STRICT_POLICY` requires an agent identity and limits rates. It does not restrict tool
  names: its allowlist is `["*"]` (an empty one until 0.20.0). `BUSINESS_HOURS_POLICY` too.
- Trap: a policy the library builds whose purpose is not tool naming must say
  `allowed_tools=["*"]`, or it refuses every tool.
- A bare `"*"` is the catch-all, read as an empty allowlist under `default_deny=False` is:
  by delegation, by `airlock policy coverage` / `assert_policy_covers` (a tool only `"*"`
  admits is `admitted_by_default`, so it is uncovered) and by `airlock access-review`
  (`every_tool_allowed`). A narrower pattern beside `"*"` still names its tools
  ([why](../decisions/2026-12-13-bare-wildcard-is-the-catch-all.md)). That covers the guard-carrying presets
  and settings bundles and the default bases of `compose_policy`, `InstalledPack.attach`,
  `red_team` and `openclaw_cve_2026_41349_defaults`.
- Inside `SecurityPolicy.check`, escalation is checked last, so a denied tool is never
  softened into "ask a human".
- `escalate_tools` must map a tool pattern to the reason the approver sees. A list raises
  at construction (0.15.0); before, it crashed on the first matching call.

## Approvals

- The operator supplies the approval channel (`approver`, `oversight.py`). Airlock ships no
  Slack, PagerDuty, CLI or webhook approver. A request/response channel grafted onto the
  audit emitter was proposed and rejected: it would have put a transport inside Airlock.
- `examples/webhook_approver.py` is a webhook approver on that hook (HMAC-SHA256 both ways,
  poll on 202, no redirects, 64 KiB strict-JSON answers, a request with no `args_digest`
  or anything unreadable refuses), kept an example, never an `agent_airlock` module
  ([why](../decisions/2026-12-26-webhook-approver-is-an-example.md)). Its tests are
  `tests/test_example_webhook_approver.py`.
- The request names the arguments its preview does not show whole
  (`args_preview_partial`, 1.4.0: replaced by name, cut to length, masked, a `repr` of
  anything but plain data (`audit._plain_data`: exact types only, since a subclass writes
  any `repr` it likes, and no string holding a character that draws as nothing), or a
  type name for a `repr` that raised, and any name `audit._shown_as_passed` refuses:
  masked, numbered, a label beside a shadowed name, or one a terminal would not draw as
  written; a mask counts as not shown, since it can cover more than a secret, and a
  model's `repr` can leave a field out). An infinite or very large escalation timeout is
  no deadline, and `expires_at` stops at `datetime.max`: until 1.4.0 it raised
  `OverflowError` out of the call. Only positive infinity is no deadline; zero, a
  negative timeout, minus infinity and a NaN set on a policy after it was built are no
  time at all, so the sync path takes no answer in them either (`_call_with_deadline`),
  as the async path and the permission prompt never did. `SecurityPolicy` stores an int
  no float holds as infinity, and its digest writes one too long for JSON, set later, as
  infinity (`_timeout_payload`). All three
  request builders (`core._oversight_request`, `oversight._decorator_request`, the
  permission prompt's `_escalate`) share `AuditLogger._preview_args`, `oversight._seconds`
  and `oversight._expires_at`, and every wait reads its bound through
  `oversight._deadline`; a fourth must too. A sync wait is joined in pieces of at most
  `threading.TIMEOUT_MAX` (`_join_within`), never read as no deadline: Windows' limit is
  about 49.7 days. `@requires_human_oversight` refuses arguments it cannot digest before
  it asks, since a grant with no digest binds nothing.
- In process, a matched escalation with no approver refuses. The doors answer "ask"
  instead ([doors](doors.md)).
- An approval binds to the call it approves. The request carries `args_digest`, one-shot
  grants are consumed under a lock, and a call whose arguments changed while the approver
  decided is refused. Raised by agno#10600 (an approved call ran with other arguments) and
  crewAI#6859 / adk-python#7148 (two replicas both ran one in-memory claim).
  `SQLiteApprovalLedger` holds claims across processes.
- No approval, grant or effect-guard replay may rest on a value the digest only marks by its
  type (1.3.14). PydanticAI, LangChain's `wrap_langchain_tool` and an `@Airlock` function
  under OpenAI Agents hand the tool typed values (`HttpUrl`) built from the model's JSON, so
  a type alone does not tell one call from another. State the digest leaves out
  (`_unread_state.py`: an attribute `__post_init__` or a `Decimal` subclass sets, a private
  attribute set beside its default) is bound beside it (`ReadArguments.binding`), and only
  because every approver is shown it (`approvals.shown_arguments`): a new way to ask a person
  must show it too. State that cannot be read, and a dataclass's extra keys, which an
  adapter's own prompt may not show as such, refuse the approval. A
  `cached_property`'s kept value is exempt only where JSON cannot have written it: pydantic
  writes a dataclass's extra keys into `__dict__`, a model's apart, and builds a dataclass
  with no configuration under that of whatever holds it. There the value is state, and one
  that first appears while the call waits is no change (`_State.kept`). `args_digest` and
  the effect key do not grow to hold any of it, so a stored result is never replayed for it.
  Nor do they grow with Airlock: a field added to a dataclass of its own that an argument may
  hold (`AirlockContext`, `EffectTicket`) takes `metadata=approvals.NOT_IN_DIGEST`, or the
  ledger entries and effect records of earlier releases stop matching their calls. New admitting code uses
  `approvals.binding_digest`; `args_digest` is for records. A new value type is encoded by
  value in `approvals._canonical`, and an existing encoding never changes, since ledgers and
  effect stores hold old digests.
- The host's own objects are exempt, by position and not by looks: a method's `self`, a
  parameter an adapter or LangChain marks as injected, the one LangChain writes its
  `RunnableConfig` over, one annotated with a framework's run context that holds one, and one
  annotated `Any` or not at all that holds Strands' or Google ADK's per-call context
  (`_arg_walk._CALL_CONTEXTS`; never an agent or another object a caller can pick). A class
  pydantic builds, `pydantic.v1`'s too, is never such a context. A FastMCP `Depends` is exempt only for
  the very object the resolver's own record of the call holds, since under another host the
  same declaration puts the parameter in the model's schema. A name or a look-alike type
  never exempts a parameter. An adapter
  whose framework fills a parameter must name it (`HOST_PARAMS_ATTR` or `relaxed_params`), or
  every approval of that tool is refused.
- Airlock cannot undo a call that ran, and says so in the README ("Irreversible actions",
  "Limitations").

## Policy files

The rules are in [the policy-file decision](../decisions/2026-12-06-declarative-policy-file.md).
Every door loads the same file; no door has a `--preset` flag of its own
([why](../decisions/2026-12-06-doors-share-one-engine-and-policy-file.md)). The traps:

- A scalar written as `null` is refused ("leave the key out to use the default"). Before
  the fix it crashed the builder with an `AttributeError` that looked like an ordinary
  refusal.
- `{ env = "NAME" }` inside a preset's `args` is resolved, not taken literally. A rotated
  secret rebuilds its guard. Both were fixed in the 0.13.0 review.
- A file writable by group or others is refused: whoever can write it sets the policy.
- A failed reload keeps the last good policy. Under `on_reload_error="deny"` a broken file
  refuses every call, and the model is told "the policy resolver failed". An unexpected
  error once bypassed `deny`; now every error goes through it.
- A reload carries rate buckets, revoked grants and every guard whose settings did not
  change: egress meters, AP2 spend, quarantines. A guard can define `settings_key()` for
  that comparison (`QuarantineGuard` does). A reload that dropped state would reset meters
  and revive revoked grants, which fails open.
- A call can hold the policy it resolved while a reload replaces it. Every policy of a
  reload lineage shares one `_successor` cell naming the newest. `_adopt_state` copies the
  old policy's buckets and revocations and only then publishes itself in that cell, in one
  hold of the old policy's lock (old before new is the only order the two locks are held
  in), so a new agent's bucket or a revocation taken on an older policy lands on the
  newest too and never meets a bucket the copy has not carried yet. `standing_grant_for`
  also reads the newest policy's revocations. State a policy creates lazily must forward
  the same way. Door copies share the cell (`_share_state`). Only a reload joins a
  lineage: a preset copy passes `_adopt_state(replaces=False)` and links to nothing
  ([why](../decisions/2026-12-21-preset-copies-stay-out-of-reload-lineage.md)).
- A policy file is read twice through a descriptor opened without blocking (a FIFO or
  device in its place does not load) and stat'ed again; one that changed while it was read
  is not loaded and is read again at the next check (`_ChangedWhileRead`). The stamp a
  check compares holds the file's ctime and SHA-256 too, is taken before the first load,
  and hashes again unless the stat is unchanged and the last hash was taken three seconds
  or more after the file's ctime (a hash taken inside a write's tick may have missed a
  same-size rewrite in that tick: 1 s on HFS+ and ext3). A
  changed file loads only once it has settled (the same bytes and mode at two checks, or an
  mtime two seconds old), or after ten seconds pending, so a fresh change takes one more
  `check_interval`; do not drop that wait to cut the latency, and do not compare whole
  stamps (a file rewritten before every check never settles that way)
  ([why](../decisions/2026-12-21-policy-file-loads-a-settled-change.md)). A reload loads
  only the bytes the settled check saw. A failed reload is tried again at every check.
  Writers should still rename a complete file into place.
- `schemas/policy_v1.json` is generated from guard constructors (`airlock policy check
  --schema`) and byte-diffed by a test. Regenerate it whenever a guard's constructor
  changes; that is how it gained `store_path`.
- `PolicyFile.policy` is a property, not a method.
- `airlock.toml` (`AirlockConfig.from_toml`) has been strict too since 0.12.1. Before, a
  typo like `allow_egres = false` was ignored and egress stayed allowed. That reader is on
  [call path](call-path.md).

## Presets

- Every preset declares its surface, and only `call` presets attach
  ([why](../decisions/2026-12-06-presets-declare-a-surface.md)). On 2026-12-12 there were
  92 presets, 27 of them attachable. Counts rot; recount with
  `python3 -W ignore -c "from agent_airlock import policy_presets as p; m=p.list_active(); print(len(m), sum(x.attaches for x in m))"`.
- `build_preset` is the only route to a factory. The YAML loader (`presets/*.yaml`) and
  packs (`packs/`) refuse what they used to skip silently: a factory missing a required
  argument, `factory: SecurityPolicy` (a bare policy), duplicate entry ids, `args` nested
  too deep, unknown keys in an entry or a pack manifest, and `allowlist_fallback`, a key
  that nothing ever read.
- The preset JSON schema ships in the wheel (`schemas/preset_v1.json`), and the hand
  validator gives the schema's verdicts. Before 0.13.0 the docs cited a schema nothing read.
- `attach()` returns a copy that keeps the policy's runtime state: revoked grants, rate
  buckets, amplification ledgers. Before the fix a revoked standing grant came back to life
  in the copy. It refuses to replace a field the policy already sets. The copy takes the
  state as it is when the preset attaches; after that each keeps its own, and the policy
  it was made from is not changed (no reload lineage link).
- A new guard preset ships in `warn` mode (`tool_arg_sink_defaults`,
  `reflection_sink_defaults`), so adopting it cannot break a host on day one. A preset
  denies from the start only where legitimate use never trips it, as
  `code_sandbox_bridge_defaults` does
  ([why](../decisions/2026-11-02-bridge-preset-denies-every-group.md)).
- `shell_command_defaults()` is the coding-agent preset: allow read-only commands, ask
  before publishing, deny destruction, and since 0.18.3 deny every git remote but `origin`
  ([why](../decisions/2026-12-10-coding-agent-preset-allows-only-origin.md)). Since 0.21.0
  the policy also refuses reading credential files and naming internal hosts, and the
  preset admits loopback to the host check. Its rules are on
  [argument value gates](argument-value-gates.md).
- Trap: `shell_command_defaults()` and the install-call preset return a settings bundle (a
  dict with `policy`, `shell_policy` and so on), not a guard object.
- The install and publish-window presets live in `policy_presets.py`, but their rules belong
  to [package install checks](package-install-checks.md).
- `docs/presets/attach.md` is generated (`scripts/gen_preset_surfaces.py --write`).
  `docs/distribution/listing.json` states the preset count, and a test holds it to
  `list_active()`.

## Frozen policies and the digest

- `freeze()` records a SHA-256 of the policy's canonical fields; `verify_frozen()` fails
  when any of them changed.
- A new field joins the digest only when it is set, so existing frozen policies keep
  verifying ([why](../decisions/2026-12-06-new-fields-join-the-digest-when-set.md)). How a
  guard's own settings are digested is on [call path](call-path.md).
- Some changes move digests anyway, and each was listed as a behaviour change: the shell
  policy's canonical form gained `redirect_deny` and `redirect_allow` (0.10.35), the default
  redirect deny list grew (0.10.36, 0.10.41), `shell_command_defaults()` gained
  `git_remotes` (0.18.3), and 0.20.0 moved every policy that leaves `default_deny` unset
  (its payload now says `true`) plus those that gained `allowed_tools=["*"]`. A policy that
  sets `default_deny` either way and kept its allowlist kept its digest. In 0.21.0
  `shell_command_defaults()` gained `allow_internal_hosts`, and the shell policy's 0.21.0
  fields (`read_deny`, `read_allow`, `internal_urls`, `allow_internal_hosts`) join its
  canonical form only away from their defaults.

## Runs, delegation and at-most-once

The mechanics are steps 0.7, 2.1, 2.3, 2.4 and 6.5 in `src/agent_airlock/CLAUDE.md`. The rules
that break easily:

- Delegation reads `["*"]` as admitting every tool, as it reads an empty allowlist under
  `default_deny=False` (`_admits_every_tool`). Without that, a child under `STRICT_POLICY`
  that admits every tool was refused once `STRICT_POLICY` said `["*"]`.
- Delegation: a child policy can only admit less. `subset_problems` sorts every public
  `SecurityPolicy` field into compared (`_COMPARED`), carried as the parent's own object
  (`_CARRIED`) or ignored (`_IGNORED`, one field that cannot widen a policy). A field in
  none of them is refused, so a new field breaks delegation until it is sorted. A
  shadow-mode child under an enforcing parent is refused.
- The run guard halts a run on a refusal named in `halt_on`, or any refusal of an
  irreversible tool, and refuses loops. Strict validation (step 7) halts only when `halt_on`
  names `validation_error`; the refusals of arguments a door or adapter makes itself halt an
  irreversible tool unlisted, and a patch release does not take a halt away. A door halts for the same refusals, whichever step made them, except
  the kill switch and a policy no door can apply: those refuse each call while they last and
  latch nothing, since a door's session outlives them
  ([why](../decisions/2026-12-26-what-latches-a-halted-run.md)). A call under a run guard
  that belongs to no run is refused.
- A reauth policy refuses a call that belongs to no run
  ([why](../decisions/2026-10-03-reauth-refuses-call-outside-run.md)).
- At-most-once dispatch keys on the `tool_call_id` the host puts in context metadata, never
  an argument. Until 0.17.0 the ledger lived in memory only. `SQLiteEffectStore` survives
  restarts, and each claim takes `BEGIN IMMEDIATE` to close a race between processes.
- An idempotency key is the same for the same readable arguments, whatever object sits beside
  them: a key of its own per attempt would hide an unknown outcome from the retry and let a
  backend carry out the call twice. Not being able to read an argument withholds one thing,
  the stored result.
- A check's own record is never the tool's. A door keeps its record under its principal, and
  the in-process gates (`ToolCallGate`) under one scope they share (1.3.14), so an `@Airlock`
  tool on the same policy runs once after the gate allowed it. Only the tool's own call is
  kept under the bare `tool_call_id`. A tool may run under an id a gate recorded only when the
  gate checked that tool; its arguments are not compared, because frameworks fill defaults
  and build types after the check. What a check recorded is never returned as a result.
- Every check refuses a call held under the bare id, a gate one another gate admitted, and a
  door one a gate admitted: a gate may front a tool with no `@Airlock`, and its record is then
  the only sign of the call. A gate admits a call a door admitted, since a door in front of a
  gate on one store is a working setup. The shipped stores look and claim under one lock. A
  host's own store claims, then looks. A host may have written its store for 1.3.13, where
  only `begin`, `finish` and `release` counted: its own `get` may raise, take other
  arguments or return a row. `held_under` then asks by claiming, and a store that cannot be
  asked is a refusal, never an exception out of the tool.

## Budgets

- Cost budgets are per call: a `ModelTierBudget` checks one call's worst case against its
  tier's cap. No cross-call spend ledger lives in Airlock
  ([why](../decisions/2026-11-01-budgets-stay-single-call.md)).
- The per-run limit is the amplification budget, and its unit is calls. Airlock does not
  see tokens or model latency for every call, so it never estimates them; tokens count only
  when the host tags them.
- The tier, token count and model id come from host context metadata, never from tool
  arguments ([why](../decisions/2026-09-26-budget-tags-from-host-metadata.md)).
- An unlisted model is priced at the table's dearest row
  ([why](../decisions/2026-10-10-unlisted-model-priced-at-dearest-row.md)).
- Float budgets were silently unenforced until 0.10.19.
- The pricing table is a dated snapshot, `data/anthropic_pricing_2026_10.json`, read from
  the official pricing page on 2026-10-10. A refresh is a new dated file plus
  `cost_tracking.DEFAULT_PRICING` ("Dated snapshots" in `src/agent_airlock/CLAUDE.md`).

## Capabilities and leases

- `require_sandbox_for` is enforced at step 4: a tool that needs a capability it names
  (`Capability.DANGEROUS` by default) is refused unless decorated `sandbox=True`
  ([why](../decisions/2026-11-10-require-sandbox-for-enforced.md)).
- `@requires` and `@lease_scoped` count above or below `@Airlock`. A lease refusal names no
  lease target.

## Quarantine, alerts and suspension

- A quarantine refuses one agent, session or tool until released or expired, across
  processes when the store is a file. It is containment, not detection. OWASP ASI10 stayed
  monitor-only when it shipped in 0.17.0 and moved to Partial at the 2026-12-08
  re-verification ([claims](claims-docs-and-standards.md)).
- A quarantine refusal is enforced under shadow mode
  ([why](../decisions/2026-12-07-quarantine-enforced-under-shadow.md)).
- The store must open read-only: agents read it while an operator writes it. An older
  store gains its `set_by` column on open and tolerates a read-only file.
- The store keeps its history ([why](../decisions/2026-12-11-quarantine-keeps-its-history.md)).
  `airlock quarantine add` and `release` append their own audit record and change nothing
  when the log cannot be written first
  ([why](../decisions/2026-12-11-state-changing-commands-write-own-audit-record.md)). If the
  write fails after the store changed, the command says so on stderr and exits 2.
- The model reads only that it is quarantined. The operator's reason, name and start time
  go to the audit record, the decision log and SIEM exports.
- Alert rules (`alerts.py`, `AlertRouter`) sit on `on_blocked`: each rule counts matching
  refusals in a sliding window and alerts once at its threshold. A rule may quarantine the
  agent it fired on. A refusal with no agent id never quarantines, and neither does a
  shadow refusal: shadow mode observes. A sink that raises never stops the call. Counters
  are per process.
- Per-agent alerts and auto-quarantine could not fire before 0.17.0, because refusals never
  named the agent.
- Quarantine and the kill switch already cover suspending an agent. The suspension drill
  (#648) added tests and docs, no feature. Rerun it after any policy change: a policy that
  drops the quarantine guard fails it. No kill-switch listener in the doors
  ([why](../decisions/2026-12-11-no-kill-switch-listener-in-doors.md)); the kill switch is on
  [sandbox and execution](sandbox-and-execution.md).
- `airlock access-review` reads the grants of one policy file; agents under different
  policies need one run each ([output, audit and telemetry](output-audit-telemetry.md)).

## External policy engines

- Cedar, Rego (OPA) and CEL decide over facts Airlock has checked, never raw argument
  strings: paths resolved, hosts read with `_url_host`, schemes listed.
- A value Airlock cannot normalise refuses the call. `paths.all(p, ...)` is true of an empty
  list, so a dropped fact would be an allowed fact.
- An evaluator that raises, answers anything but allow, or cannot reach its engine refuses.
  So does a missing extra.
- `[cel]` installs on Python 3.15 since 0.18.2
  ([why](../decisions/2026-12-09-cel-extra-on-python-3-15.md); the earlier limit:
  [why](../decisions/2026-12-07-cel-extra-below-python-3-15.md)).

## Settings stored for someone else

- No setting may be a silent no-op
  ([why](../decisions/2026-09-27-unapplied-settings-removed-at-1-0.md)). `stdio_mode` and
  `trace_redaction` are stored on the policy and applied by the functions that launch or
  export ([why](../decisions/2026-11-25-stdio-mode-and-trace-redaction-carriers.md)).
- The rule covers guard settings too. The #670 review flagged `advisory_lookup=` set on its
  own, and vulnerability settings set while the lookup is off, as silent no-ops; both were
  fixed before merge ([package install checks](package-install-checks.md)).
- `airlock policy compile` is experimental
  ([why](../decisions/2026-12-07-policy-compile-experimental.md)).

## If you are changing this

- A new `SecurityPolicy` field touches five places: the policy file or `_NOT_IN_FILE` with a
  reason (`tests/test_policy_file_0_13_0.py`), delegation's three sets, the digest (only
  when set), `airlock policy check --schema`, and, if `@Airlock` does not apply it, a named
  consumer that does.
- A new preset: `@preset(surface=..., attaches=True` or `use_instead=...)`, an entry in
  `policy_presets.__all__`, a regenerated `docs/presets/attach.md`, and the count in
  `docs/distribution/listing.json`.
- A new stateful guard must survive a policy-file reload (`_with_guards_of`,
  `settings_key()`), or a reload resets it.
- A change that moves a policy digest, or turns a preset's ask into a deny, is a behaviour
  change: list it under CHANGELOG "Changed" and check patch versus minor in `RELEASES.md`
  ([releases](releases-and-distribution.md)).
- Turning `default_deny` back to `False` by default, or softening an empty allowlist
  anywhere, needs Sattyam's yes and a minor release. A new library-built policy that is not
  about tool names says `allowed_tools=["*"]`.
