# Module: agent_airlock

<!-- AUTO-MANAGED: module-description -->
## Purpose

The installed package: `@Airlock` (`core.py`, sync and async) and every layer it runs.
`mcp_spec/` and `integrations/` carry their own `CLAUDE.md`. What ships:

- Ghost-argument stripping/rejection (parameters the LLM invented)
- Pydantic V2 strict validation, no type coercion; self-healing errors carrying `fix_hints`
- Policy engine: RBAC, token-bucket rate limits, time windows, per-model-tier cost budgets,
  per-run resource-amplification budgets
- PII/secret detection and masking; the Indic types are opt-in (`pii_locales=["in"]`), though
  a `+91` mobile written in groups is masked as `PHONE` by default since 0.10.36
- Sandboxed execution: `@Airlock(sandbox=True)` dispatches only to E2B Firecracker. The
  Docker, Modal and local backends in `sandbox_backend.py` are used directly:
  `get_default_backend()` picks E2B, then Docker, and returns the local backend only with
  `allow_unsafe_local=True`; `ModalBackend` is only ever constructed by the caller. The
  beta, opt-in Anthropic Managed Agents backend runs nothing: its `execute()` returns a
  failed `SandboxResult` by design
- `mcp_spec/` guards mapped to specific named CVEs and MCP spec clauses — stdio injection,
  OAuth, DNS rebinding, SSRF (`$ref` / `$dynamicRef` / `$recursiveRef` dereference, through
  `ssrf_egress_guard`), eval-RCE,
  WebSocket origin hijack, task lifecycle, handle trust
- Framework adapters (the README's gated list, `_ADAPTER_SHIPPED_MODULES` in
  `tests/test_readme_framework_claims.py`): FastMCP, LangChain/LangGraph, Anthropic Messages
  and Claude Agent SDK, OpenAI, Gemini, PydanticAI, CrewAI, smolagents, Google ADK, and
  (0.15.0, hook and middleware adapters that wrap no tool) Strands Agents and Microsoft
  Agent Framework, and (0.18.0, the same kind) Haystack and Semantic Kernel; plus two
  user-invoked gates that wrap no tool, the Managed Agents `ManagedAgentToolGate` and the
  Model Armor scanner
- Fleet-wide kill switch, checked before any other gate: one signed broadcast freezes; a
  reset needs votes from an M-of-N quorum of signer keys (`kill_switch/broadcast.py`)
- Three checks before the arguments: the OAuth token audience of each call
  (`expected_token_audience`, CVE-2026-115413) and a run's halt latch (`RunGuard`,
  `run_guard.py`), both inert until configured, and a startup-hook self-check of the
  interpreter (`startup_hook_check`, `runtime/startup_hooks.py`), `warn` by default since
  0.10.36
- `airlock` CLI — one dispatcher fronting every `cli/<name>.py`; the `_COMMANDS` table in
  `cli/__main__.py` (or `airlock --help`) is the authoritative subcommand list. It
  dispatches in space-form (`airlock scan-tools`), so flags are identical to the
  `python -m agent_airlock.cli.<name>` long form; three pre-dispatcher scripts
  (`airlock-explain`, `airlock-conformance`, `airlock-scan-tools`) survive as stable aliases
- The decision as a service (0.14.0, `doors/`): `airlock check` (one `airlock.check/v1`
  request in, a verdict out), `airlock serve` (loopback HTTP or Unix socket), `airlock hook`
  (a coding agent's pre-tool-use hook; the stdlib-only `airlock_hook_client` is the
  `airlock-hook` script) and `airlock permission-prompt` (the `claude -p
  --permission-prompt-tool` server, `mcp/permission_prompt.py`). All four run `DecisionEngine`
  Since 0.16.0 (`doors/standards.py`) `airlock serve` also answers AuthZEN 1.0
  (`/access/v1/evaluation(s)`, `/.well-known/authzen-configuration`) and the OWASP ACS v0.1.0
  guardian (`/v1/acs`), and `airlock run` (`cli/run.py`, `doors/stdio_proxy.py`) starts any
  stdio MCP server with every `tools/call` checked. The same decision also runs in front of
  four MCP gateways (0.16.0): Docker MCP Gateway's `before` interceptor
  (`airlock hook --host docker-mcp`, `doors/hosts/docker_mcp.py`; `decide_hook(cwd=)` /
  `--cwd` / `AIRLOCK_HOOK_CWD` / `X-Airlock-Cwd` name the directory relative paths are read
  under, since the gateway sends no working directory), LiteLLM's `pre_mcp_call` guardrail
  (`integrations/litellm_guardrail.py`), IBM ContextForge's `tool_pre_invoke` as a cpex
  external plugin over stdio (`airlock contextforge-plugin`, `doors/contextforge.py`) and
  agentgateway's remote MCP guardrail over gRPC (`airlock ext-mcp`, `doors/ext_mcp.py`; the
  protobuf messages are encoded by hand, so the new `[grpc]` extra, in `[all]` and `[dev]`,
  is grpcio only). Each refuses what it cannot read or check, and an escalation too.
- Phase 5 threat coverage (0.17.0, each opt-in): call guards for computer-use actions
  (`computer_use_guard.py`), memory writes (`memory_write_gate.py`), per-destination egress
  volume (`egress_volume_guard.py`) and AP2 payment mandates (`ap2_mandate_guard.py`);
  `quarantine.py` (an agent, run or tool refused until released; since 0.18.3 the store
  keeps every add and release in a `quarantine_events` table, an older store gains the
  `set_by` column on open, and `airlock quarantine add` / `release` write an audit record
  when given `--audit-log` or `AIRLOCK_AUDIT_LOG_PATH`, refusing to change the store when
  that log cannot be appended to), `alerts.py` (rules on
  `on_blocked`), `output_policy.py` (result size, type and confidentiality, withheld as
  `output_refused`), `pinned_dns.py` (connect to the addresses the SSRF guard checked),
  `policy_engines.py` (Cedar, Rego and CEL over checked facts), `attest/keyring.py`
  (Ed25519 receipt keys, a JWKS, rotation and revocation), and the new CLI subcommands
  `red-team` (attack your own tools under a policy), `scan-skills` (static checks of
  `SKILL.md` bundles), `quarantine` and `attest keys`

<!-- END AUTO-MANAGED -->

<!-- AUTO-MANAGED: architecture -->
## Module Architecture

```
src/agent_airlock/
├── core.py            @Airlock decorator — the entrypoint; sync + async
├── __init__.py        public API surface (large, explicit __all__)
├── config.py          AirlockConfig; some env vars override the constructor, others only
│                      fill gaps (see its docstring); airlock.toml is read only by the
│                      explicit from_toml() / from_toml_if_exists(), never implicitly;
│                      the TOML read is strict (an unknown key in any table, a wrong type,
│                      an unknown capability name or `unknown_args` mode raises ValueError,
│                      as does a bad AIRLOCK_UNKNOWN_ARGS)
├── exceptions.py      AirlockError base only; exception classes live where they're raised
├── testing.py         state-reset helpers for test isolation, and `assert_policy_covers`
├── _log.py            structlog-or-stdlib logging shim (the shim escapes CR/LF in the whole finished line: event, keys and repr()d values, then the rest `escaped_for_terminal` escapes; `tests/test_log_shim.py` pins it), `escaped_for_terminal` (Cc, Cf, Cs, Zl and Zp as Python escapes, a bounded `str.translate` table), `indented_lines` and `TerminalFormatter` (a traceback's lines escaped and indented), which `cli/run.py` and the doors' log config share
├── _sandbox_errors.py sandbox exception classes shared by core.py, sandbox.py and
│                      sandbox_backend.py, so core.py can raise them without importing
│                      agent_airlock.sandbox
├── _nesting.py        stdlib-only `encode_problem` / `nesting_exceeds` with explicit
│                      MAX_ENCODE_DEPTH and MAX_ENCODE_VALUES; mcp_spec's
│                      tool_definition_pin_guard, supply_chain and meta_trust call it before
│                      `json.dumps`, so Python 3.14+ refuses at the same depth as 3.13
├── _owner_only.py     the `open(..., opener=owner_only)` every audit and decision log
│                      writer passes: a file it creates is 0600 (the umask may take more),
│                      an existing one keeps its mode; `create_owner_only` (an empty 0600
│                      file, link resolved, before every SQLite store connect),
│                      `write_owner_only` (the `--output` reports), `owner_only_append`
│                      (the audit header's create) and `keep_mode_and_group` (a file that
│                      replaces another takes its mode and group through the descriptor;
│                      a group it cannot keep loses the group bits, with a warning);
│                      imports `os`, `stat` and the log shim, no other Airlock module
├── _coro.py           stdlib-only `is_coroutine_function`, used by core.py and retry.py in
│                      place of the deprecated `asyncio.iscoroutinefunction`
├── _arg_walk.py       names positional arguments by parameter and walks what they hold
│                      (containers, the tool's own models) for the value gates
│                      (2.7, 2.75, 2.76, 3, 5)
├── _base_dir.py       the call's base directory (1.3.10): a context variable a door sets
│                      around `DecisionEngine.check` (`reading_under`; `check(base_dir=)` too)
│                      to the directory its host opens paths in, `""` when it names none
│                      (`airlock check`, `airlock run` and the in-process adapters set none).
│                      `usable_directory` names none for a relative path, a control character
│                      (Cc: C0, DEL, C1) or a `..` segment. `under_base` reads a relative
│                      path there for `policy_engines.checked_facts`, a `WRITE_FILE` lease and
│                      the GitPilot preset (`current_base` for `StdioCommandInjectionGuard`'s
│                      `cwd_allowlist`); step 3 and `bind_resolved_paths` read it through
│                      `core._path_base` (`validate_path(base=)`). Set but `""`, a relative
│                      path is refused (`NoBaseDirectory`, rule `relative_path`); unset, the
│                      process's cwd is read. Also the one reader of the other forms a tool
│                      opens a path in, which step 3 (selection and forms), the hook door's
│                      own readings, a policy engine's `paths` and a lease all call:
│                      `path_texts` (as sent, `trimmed` by `TRIM`, prepared as a WHATWG URL
│                      parser prepares one, each after the other, and both stripped to the
│                      end) and `file_uri_paths` (each of those that is a `file:` URI read as
│                      `urlsplit` and as a WHATWG client reads it; one naming no single
│                      absolute path, relative or empty, a host, a drive letter, a bad escape
│                      or two readings that differ, raises `UnreadableFileURI`, held to Node
│                      22's answers in `tests/fixtures/base_dir/`); `file_uri_prose` (text
│                      with whitespace right after `file:`, which step 3 and a policy engine's
│                      `paths` read as prose outside a path argument); `names_a_local_entry`
│                      (whether a string's first part names a directory or link where the
│                      tool opens it, None where nothing can be looked in; one lookup per
│                      door call, `remembering_entries`); `resolved_under_base` (refuses a
│                      relative path under a base it cannot search or resolve,
│                      `UnsearchableBase`); and `RELATIVE_PATH_HINT`.
│                      Stdlib only (it imports `_url_host`, which imports nothing)
├── _framework_state.py  whether a framework or the model fills a parameter typed as a
│                      framework's dataclass (1.3.14); asked by _arg_walk.py
├── _held_arguments.py  what a call's arguments held before a wait, and whether they still
│                      do after it (1.3.14); used by core.py and the engine adapters
├── _unread_state.py   the state a value holds that the approval digest leaves out (an
│                      attribute on a scalar subclass, a set private attribute); asked by
│                      approvals.py
├── _url_paths.py      `normalize_url_path`: resolves `.` / `..` segments (and `%2e`
│                      spellings, `;` path parameters when asked); imports nothing, shared
│                      by `network.py` (step 5), `mcp_spec/oidc_publish_window_guard.py` and
│                      `mcp_spec/oauth.py`
├── _path_segment.py   `segment_problem` (1.3.0): why a value is not one URL path segment,
│                      read as written, percent-decoded (up to `_ROUNDS` steps; still encoded
│                      past them is a problem) and NFKC-folded; a `..` before a `;` path
│                      parameter counts. Its reasons name a kind, never a character, since
│                      step 2.74 hands them to the model. Imports only `_url_paths`
├── _url_host.py       `http_host` (0.17.0): an http(s) URL's host, read only where Python and
│                      WHATWG parsers agree (`UnreadableURL` on `\`, `%5c`, userinfo,
│                      whitespace or no `//` in the authority); imports nothing, shared by
│                      `doors/contract.py` (`allow_hosts`), `policy_engines.py` and
│                      `egress_volume_guard.py`; and (1.2.0) `host_spellings`, every name a
│                      client could connect to for a host, which deny lists read (`SafeURL`,
│                      `network.validate_endpoint`, `mcp_spec.supply_chain`)
├── _text_fold.py      `_lenient_forms` / `_visible` (V0.10.39): text as a lenient reader sees
│                      it (NFKC, invisibles dropped or spaced); imports nothing, shared by
│                      `tool_output_trust_guard.py` and `mcp_spec/oauth_state_entropy_guard.py`
├── _filter_scripts.py `sed_commands` / `awk_effects` / `substitution_replacements`
│                      (V0.10.40): what a sed script or awk program runs, writes or reads,
│                      and a tar renaming's replacements; imports nothing, read by
│                      `shell_command_policy.py`; an unreadable script raises `ValueError`
├── _git_remotes.py    `git_remote_finding` (0.18.3): what a git command names for git to
│                      contact or record (push / fetch / pull / ls-remote repositories,
│                      `remote` names and URLs, clone and submodule sources, `archive
│                      --remote`, `git config` writes of `_REFUSED_KEYS`), read with option
│                      tables copied from git 2.56; an unknown option, a `$` / glob / brace
│                      before the repository, xargs input or a subcommand outside
│                      `_LOCAL_SUBCOMMANDS` (aliases, `send-pack`, `lfs push`) is a finding.
│                      Also holds `GIT_COMMAND_KEYS` (the shell policy's `git -c` list) and
│                      `git_config_commands`, which `_git_subcommand` follows for a
│                      `git config` write; imports nothing, read by `shell_command_policy.py`
├── _shell_words.py    `read_script` (1.3.15): shell text as words whose quotes, blanks and
│                      expansions are kept apart, with where each stands (blocks, loops,
│                      subshells, functions); decides nothing
├── _shell_patterns.py what `${X#q}`, `${X/a/b}`, `${X:1}`, `${X^^}` and `$X:t` make of a known
│                      text in bash, zsh and dash, linear in the pattern, and `Work`, the one
│                      budget a decision has
├── _shell_values.py   `LineValues`: the values a line gives its names and parameters, and each
│                      text rewritten with what its expansions give, or a mark for one that is
│                      not computed. All three are read by `shell_command_policy.py` only
├── _pq.py             post-quantum names (V0.11.0): RFC 9964 ML-DSA names and FIPS 204
│                      sizes, the PQ key-exchange groups (RFC 10024 and OpenSSH names), and
│                      the cached `mldsa_available()` probe every ML-DSA path asks first (a
│                      `cryptography` version floor is not proof: a build against OpenSSL
│                      older than 3.5 lacks it); imports nothing at module level. Read by
│                      attested admission, `attest/signer.py`, step 2.2, `self_heal` and
│                      `cli/doctor.py`; callers use `_pq.mldsa_available()`, so a test
│                      patches the module attribute (doctor imports the name: patch it there)
│
├── VALIDATION   validator.py, unknown_args.py, safe_types.py, self_heal.py, handles.py
├── guards.py      the call-guard protocol (0.13.0): GuardCall, GuardResult, CallGuard,
│                  GuardBinding, and as_call_guard's adapter registry (keyed by qualified
│                  class name, so it imports no guard module); stdlib-only at import.
│                  canonical_configuration describes a guard for the digest: its
│                  canonical(), a dataclass's public fields, or a memoized SHA-256 of
│                  private settings (settings_digest)
├── policy_file.py a SecurityPolicy / AirlockConfig from a TOML or JSON file (0.13.0):
│                  values converted by exact type hint, refs only through refs=, PolicyFile
│                  resolver reloads (state carried by SecurityPolicy._with_guards_of and
│                  _adopt_state; since 1.3.10 a change loads once its bytes settle or after
│                  10 s pending, a reload loads only the bytes its check saw, the stamp
│                  holds the file's ctime and SHA-256 (a hash is reused only while the stat
│                  is unchanged and it was taken 3 s after the ctime), a FIFO in its place
│                  does not load, a check finding no file loads nothing unsettled,
│                  and a failed reload is tried at every check)
├── schemas/       preset_v1.json and policy_v1.json (0.13.0), shipped in the wheel; the
│                  hand validators are held to them (policy_v1 is generated:
│                  `airlock policy check --schema`); door/v1/ (0.14.0) the wire schemas,
│                  generated from doors/schema.py and byte-diffed
├── roles.py       argument roles (0.14.0): `@argument_roles(name="path"|"url"|"command"|
│                  "free_text"|"secret_ok"|"path_segment")` sets
│                  `__airlock_argument_roles__` (`path_segment`, 1.3.0, is held to one URL
│                  path segment at step 2.74 and skips no gate); core reads
│                  it once per tool (`roles_of`) and passes each value gate its role or
│                  `_arg_walk.without_arguments`; adapted call guards read
│                  `GuardCall.screened_arguments()`; `role_for` reads the walked value's
│                  `ArgumentValue.argument` (its top-level argument), splitting `path` only
│                  for a value that carries none
├── doors/         the decision as a service (0.14.0): contract.py (JSON Schema to the
│                  signature @Airlock checks; a non-identifier property travels through
│                  **extra under its own name and is checked in the proxy body; since
│                  1.3.10 a string `pattern` is also read as ECMA-262 reads it,
│                  `_ecma_pattern.py`: translated for pydantic-core's linear-time engine
│                  and matched over UTF-16 code units, an untranslatable construct refused
│                  at build; `DecisionEngine._ecma_patterns`, which `ToolCallGate` sets
│                  False, keeps the in-process adapters on pydantic's reading), engine.py
│                  (DecisionEngine: one @Airlock proxy per contract whose body records the
│                  arguments and never runs a tool; refusals reach it through
│                  core._REFUSAL_OBSERVER, set only around one check, in _log_blocked; an
│                  escalation with no approver is granted provisionally by _DeferToHost and
│                  becomes "ask" only when every later gate passed; a door's policy copy
│                  shares the source's lock, rate buckets, revoked grants and amplification
│                  guard by reference, `SecurityPolicy._share_state`; it follows a
│                  `PolicyFile`'s `[airlock]` table across reloads (since 1.3.10 one load per
│                  check, `_one_reading()` over `PolicyFile._current_load()`, both private
│                  in 1.3.x, for a `PolicyFile` or a subclass overriding neither `__call__`
│                  nor `config`, `_reads_one_load`; `config` is a property giving that
│                  reading's, and assigning it sets the one the engine follows, as in
│                  1.3.9), `_refresh_config`, and
│                  `checks_paths()` tells the hook adapters whether to read paths
│                  themselves; the hook routes, serve and the gateway plug-ins set the call's
│                  base directory (`_base_dir`, 1.3.10) around `check` (the hook's cwd,
│                  `X-Airlock-Cwd`, else `""`), so a subclass overriding `check` reads under
│                  it, while `airlock check`, `airlock run`, `permission-prompt` (its own
│                  cwd) and the in-process adapters read the process's; a hook adapter
│                  leaves to step 3 a path string step 3 reads as written, and the arguments
│                  go to the engine as sent; `keep_audit_path=True` (0.15.0) keeps the
│                  config's audit path for the in-process adapters, `defer_to_host=False`
│                  (0.15.0) refuses an escalation with no approver instead of answering
│                  ask, and `state_dir`
│                  is created only when read; `warm()` (0.18.1) runs the startup-hook walk now, and
│                  `airlock serve` calls it before it prints "listening", so no call pays it),
│                  schema.py (wire models),
│                  wire.py (strict JSON, log redirection; 1.3.12: the MCP member lists and
│                  `misspelled_member`, a member key in another case), server.py (airlock serve),
│                  standards.py (0.16.0: AuthZEN 1.0 evaluation(s) + metadata and the OWASP
│                  ACS v0.1.0 guardian at /v1/acs, run by `standards_engine`, the
│                  `without_deferral()` sibling: an escalation is refused, not ask),
│                  contextforge.py (0.16.0: IBM ContextForge cpex external plugin, stdio),
│                  ext_mcp.py (0.16.0: agentgateway ExtMcp gRPC service, hand-written
│                  protobuf codec, `[grpc]`; loopback or Unix socket only),
│                  pins.py (first-use argument shapes), runs.py (1.3.10: `RunStore`, one
│                  run per principal and `session_id` for long-lived doors, a holds table
│                  that keeps a dropped run's halt, trips and counts, the bounds and
│                  `RunsFull`, and the door's effect keys), stdio_proxy.py (0.16.0, `airlock
│                  run`; 0.17.0 adds MCP Apps rules: a line handler between an MCP client and a stdio server it starts;
│                  strict parse and re-serialise, `tools/call` decided against the listed
│                  `inputSchema`, a tool no listing showed refused, TOFU tool-definition
│                  pins in `PinFile`, results masked; the process loop is in cli/run.py),
│                  hosts/ (one adapter per coding
│                  agent; each docstring cites the host docs it follows; built-in tool
│                  schemas and roles come from data/host_tool_schemas_<date>.json; 0.18.0:
│                  Kiro, Droid, Augment and Devin subclass `_claude_shape.ClaudeShapedHost`,
│                  and Amp, OpenCode and Kilo read the payload Airlock's own plugins write
│                  (`docs/doors/amp-plugin.ts`, `plugins/agent-airlock-opencode/index.js`);
│                  those hosts set `snapshot = None`, so every tool is pinned on first use;
│                  `airlock_hook_client.HOSTS` / `refusal()` and `cli/hook._HOSTS` must list
│                  every host, `TestTheRegistry` checks it; 0.18.0 hosts read arguments
│                  through `_base.required_object_argument` (a missing or null key is
│                  refused), the 0.14.0 hosts keep `object_argument`, where None reads as
│                  {}; `airlock_hook_client._exchange` bounds the whole serve exchange in a
│                  daemon thread and shuts the socket at the deadline; `airlock hook
│                  --self-test` checks readiness without deciding a call, and the
│                  OpenCode / Kilo and Amp plugins run it at load and refuse every call
│                  after a failure). Every
│                  door turns a failure into its host's refusal, never an allow
├── POLICY       policy.py, policy_presets.py, preset_loader.py, capabilities.py,
│                oversight.py, approvals.py, identity.py, redis_rate_limit.py,
│                amplification.py, delegation.py, lease_scope.py, nested_runs.py,
│                run_guard.py, data_flow.py, effect_guard.py (0.17.0: `SQLiteEffectStore`,
│                `BEGIN IMMEDIATE` per claim), policy_coverage.py, quarantine.py,
│                alerts.py, policy_engines.py (0.17.0: Cedar / Rego / CEL, the `[cedar]`
│                and `[cel]` extras), capability_caps/, policy_compiler/, budget/
├── EXECUTION    sandbox.py, sandbox_backend.py, streaming.py, context.py,
│                conversation.py (context.py's `tool_call_scope(id)` sets the framework's
│                call id, read by `core._framework_call_id` for step 6.5), runtime/;
│                circuit_breaker.py and retry.py are
│                exported helpers, not part of the @Airlock call path. In runtime/, only
│                startup_hooks.py is on it (step 0.5)
├── telemetry.py   OpenTelemetry for every call (0.15.0, AirlockConfig(telemetry="otel")):
│                  the decorator's outer shell opens an `execute_tool {tool}` span around
│                  the call body (_sync_call / _async_call), note_call reads identity after
│                  step 2, and AuditLogger.log reports the outcome (note_record, before its
│                  enabled check) and writes trace_id / span_id into the record;
│                  `DURATION_BUCKETS` is the advisory histogram for `airlock.tool.duration`
│                  (seconds); `deploy/dashboards/` and `deploy/sentinel/` may use only
│                  names in `METRICS` / `ATTRIBUTES` (`tests/test_dashboards_0_18_0.py`);
│                  current_trace_ids() gives the span in progress, and core._decision_details
│                  puts the same two ids in a decision-log entry (an untraced entry is
│                  unchanged). Only the logger of the call that opened the span reports to
│                  it (`tool_call(owner=audit_logger)`), and an untraced guarded call nested
│                  in a traced one runs `shielded()`, so neither writes into the outer span;
│                  `airlock.decision` is `error` / `unknown` when the call wrote no record.
│                  API only; never sets a provider; every failure is suppressed (telemetry
│                  never decides a call) and the first one per process logged
│                  (`telemetry_failed`). ATTRIBUTES / METRICS are what docs/observability/
│                  semconv.md must list (a test holds them together)
├── SANITIZE     sanitizer.py, hidden_html.py, audit.py, audit_otel.py, observability.py,
│                cost_tracking.py, trace_redaction.py, output_policy.py (0.17.0, via
│                `AirlockConfig(output_policy=)`; audit rotation is `audit_max_bytes` /
│                `audit_backup_count`), audit_summary.py (0.12.0: the
│                tolerant audit-log reader behind `airlock audit summarize`),
│                access_review.py (0.18.3: per agent, the policy file's grants beside
│                the window's calls, `airlock access-review report`; `record` writes a
│                person's review as an audit record, tool `airlock access-review`, and a
│                decision-log entry with decision `review`; records of tools in
│                `OPERATOR_TOOLS` never count as an agent's use or refusal),
│                siem.py (0.15.0: OCSF 1.10.0 / ASIM AgentEvent mapper behind
│                `airlock audit export --format ocsf|asim`)
├── VACCINE      filesystem.py, network.py, honeypot.py, vaccine.py,
│                camouflage_resistant.py, ssrf_egress_guard.py, sequence_guard.py,
│                action_contradiction_gate.py, tool_output_trust_guard.py,
│                done_receipt_guard.py, tool_arg_sink_guard.py, argument_secret_guard.py,
│                shell_command_policy.py, pinned_dns.py (0.17.0); call guards for step
│                2.78 (0.17.0): computer_use_guard.py, memory_write_gate.py,
│                egress_volume_guard.py, ap2_mandate_guard.py; their shared text patterns
│                live in `_risky_text.py`, also read by `scan/skills.py`
├── mcp_spec/    per-CVE / per-spec-revision MCP guards — largest subpackage, own CLAUDE.md
├── mcp/         FastMCP integration (MCPAirlock, secure_tool, create_secure_mcp_server,
│                whose `pin_guard` checks the server's own tools at startup and on every
│                tools/list and tools/call, a call at the version it names (1.3.12); `MCPAirlock(tool_origin=)` sets the call's
│                attribution origin, 0.12.0) —
│                a refusal raises FastMCP's ToolError (error result whatever the return
│                type); plus cimd.py — pinned CIMD trust anchor, denies on drift — and
│                permission_prompt.py, the `claude -p --permission-prompt-tool` server
│                (one text block of JSON, no output schema: structuredContent is refused)
├── kill_switch/ fleet freeze: one signed broadcast freezes, an M-of-N quorum of signer keys
│                resets — registry, signer, quorum, broadcast, transports/
├── data/        dated snapshots (model pricing, advisory blast radius)
├── fixtures/    dated pattern files (redaction patterns)
├── ADVERSARIAL  anomaly.py, regression_corpus.py, sdk_provenance.py, a2a.py,
│                mcp_proxy_guard.py, negotiation_bench.py, corpus/wild_payload_corpus/
├── ATTEST       attest/ (0.17.0: keyring.py), red_team.py (0.17.0, `airlock red-team`),
│                conformance/ (decision log, the Art. 12 bundle, and since 0.12.0
│                `aiuc1.py`, the AIUC-1 bundle), baseline/, pack/, packs/, scan/ (0.17.0: skills.py), graph/,
│                studio/, owasp_agentic_coverage/ (OWASP Agentic, MCP and LLM matrices) and
│                aiuc1_coverage/ (0.12.0) and frameworks_coverage/ (0.18.0: MITRE ATLAS,
│                the Five Eyes agentic-adoption guidance, CSA AICM and the AI-CAIQ answers,
│                one YAML): standards maps as YAML, rendered to docs pages
│                that tests byte-diff; edit the YAML, never the page
├── _api_status.py (0.18.0) the status of every root export (stable / provisional /
│                internal), `DEPRECATED` (names the root still resolves through
│                `__getattr__` with a `FutureWarning`; empty since 1.0.0), `REMOVED` (the
│                26 names 1.0.0 took out of the root; the `AttributeError` names each one's
│                import path) and `SUBMODULES`. A new root export needs a row there and
│                `python3 scripts/gen_public_api.py --write`; a name leaves the root only by
│                `DEPRECATED` (`tests/test_public_api_status_0_18_0.py`). `RELEASES.md`
│                holds the semantic-versioning promise, which applies from 1.0.0
├── graph/, studio/  (0.18.0) local servers: `GraphServer` applies the `McpOriginHostGuard` /
│                `WebSocketOriginGuard` Host and Origin checks and `_check_bind` (never
│                `0.0.0.0` / `::`; a non-loopback bind only with `--allow-remote`);
│                `/api/stream` pushes over `graph/websocket.py` (stdlib RFC 6455; its SHA-1
│                accept key has a line in `scripts/gen_crypto_inventory.py` `PURPOSE`);
│                `studio/app.py` reuses `_check_bind`, the same Host and Origin rules and a
│                1 MiB body cap. `policy_compiler` / `airlock policy compile` is
│                experimental: `PolicyCompiler()` issues a `FutureWarning` and the loader
│                refuses an unknown condition or action (`PolicyCompileError`)
├── integrations/  every other framework adapter, plus adapters/ (commerce caps) and
│                  scanners/ (pluggable IDE-scanner protocol) — own CLAUDE.md
└── cli/           subcommands behind the unified dispatcher; a new one needs a row in
                   `_COMMANDS` (`cli/__main__.py`) and in the `EXPECTED` map in
                   `tests/test_cli_dispatcher.py`, and an argparse `main(argv) -> int` so
                   `--help` parity holds. `egress-bench` needs a source checkout;
                   `check`, `serve`, `hook`, `run`, `permission-prompt`, `ext-mcp` and
                   `contextforge-plugin` are the doors (`doors/`). `hook-lint`
                   (0.18.0, `cli/hook_lint.py`) checks a host's hook config: its
                   `PRE_TOOL_EVENTS` and `_EXIT_2_HOSTS` tables must list a new host; Droid
                   needs `onFailure: block`, and Augment, Devin, Codex and Gemini need
                   `|| exit 2` or the launcher (the Codex and Gemini bundles end their
                   commands with `|| exit 2` since 0.18.0: a launcher `sh` cannot start
                   ran the call). Each command's exit status is walked as `sh` runs it
                   (`_Eval`; tests replay a corpus under /bin/sh, dash and zsh). Kiro is
                   linted only in its V3 list shape (`_lint_kiro`). A file with no
                   recognisable hooks exits 2 (unknown format); one with no Airlock hook is
                   rule `no-airlock-hook` unless `--allow-none`; a switch that disables
                   hooks is rule `hooks-disabled`. `scan-tools` exits 2 on unreadable
                   input or a path with no tool (`--allow-empty` excuses only the latter);
                   its SARIF carries `properties.toolsScanned` and `invocations[0]`
                   notifications, which `actions/scan` reads to fail a scan that read
                   nothing. `scan-skills` grades an unread script or executable FAIL;
                   `red-team` exits 2 when a tools file is unreadable

Root-level trust files (0.18.0): `security-insights.yml` (OpenSSF Security Insights 2.2.0;
the CUE schema is vendored under `tests/fixtures/security_insights/`),
`docs/.well-known/security.txt` (RFC 9116; `mkdocs.yml` `exclude_docs` re-includes
`.well-known`) and `vex/` (OpenVEX, one file per GHSA; `scripts/CLAUDE.md`).
```

**Call flow through `@Airlock`** — `_pre_execution` gates, then execute, then
`_post_execution`. Steps 0–6.5 match the `# Step N` comments in `core.py`:

0. Kill switch — a fleet freeze refuses before any gate looks at the arguments (the call's
   context is extracted and the call logged first; no gate runs)
   - 0.5 startup-hook self-check (`startup_hook_check`, `warn` by default since 0.10.36,
     `off` before): the walk (`runtime/startup_hooks.py`) runs once per process, on the
     first call admitted with it on. `_recognize` sets apart setuptools'
     `distutils-precedence.pth` (content in `SETUPTOOLS_DISTUTILS_PRECEDENCE_LINES`),
     virtualenv's, a setuptools editable install's and a customize module in the stdlib
     directory as `benign`, by content and place, the imported module resolving beside the
     hook, and `_claimants` (every `RECORD` in the walked directories) naming no other owner;
     since 0.21.0 also coverage's `a1_coverage.pth` (`COVERAGE_PTH_LINES`, claimed by
     coverage's `RECORD`: `_Candidate.claimed`; no extension module beside the package,
     `_has_extension`); coloredlogs' hook and `*-nspkg.pth` stay findings. An owner is a
     `.dist-info` named `NAME-VERSION` whose `METADATA` agrees (`_distribution`), its
     `RECORD` read whole and case-folded;
     a finding named in `KNOWN_INCIDENT_HOOKS` carries its advisory and logs at error level.
     Since 1.1.0 the same walk locates `EXPECTED_IMPORT_OWNERS` (`anthropic`, `openai`,
     `mcp`, `agent_airlock`) with `PathFinder` (`_import_targets`, never importing them),
     keys every importable file and reads its claimants in the one `_claimants` pass; a
     claimant other than the expected owner (`startup_hook_import_owners` overrides, `""`
     stops a module; another key raises) or an unreadable list is a `SHADOWED_IMPORT`
     finding (MAL-2026-21797), judged in `_split` by owner only, never dropped by the
     allowlist. A `.dist-info` with no `RECORD` (`_NO_FILE_LIST`) names no owner there but
     still keeps a hook unrecognised. `_Keys` resolves each directory once (one `lstat` per
     file, a file link followed through the same cache, iteratively) and must raise on a
     NUL, as `realpath` does, or an unreadable list claims nothing; its known-path shortcut
     is exact, never case-folded. An import's files are matched by module name as a whole
     path part (`_Tokens`: a bare `mcp` is in base64 hashes), not by their resolved
     basenames, and its home directory's `RECORD`s are read (`_with_homes`). `__pycache__`
     is walked; a directory link out of the package makes it unread. uv copies only a
     wheel's own `RECORD` rows, so an unlisted file is not seen (documented).
     `tests/conftest.py` replaces `_import_path` too.
     Both modes log each finding once and issue one `RuntimeWarning` per process, raised from
     the first guarded call under `-W error` (under `deny` that call raises instead of
     returning its refusal); `deny` refuses every call guarded by a config that sets it while
     a hook is neither benign nor on `startup_hook_allowlist`, whose entries pin a hook
     file's bytes, not the modules its `import` lines load. `tests/conftest.py` keeps the
     host interpreter's own directories out of the walk (its limits are in `tests/CLAUDE.md`)
   - 0.6 OAuth token audience (`expected_token_audience`, inert until set, `warn` by
     default): the `aud` of the claims the host put on context metadata under
     `access_token_claims` (`_call_metadata`), never a tool argument; `deny` also refuses a
     call with no claims, and a malformed `aud` (port out of range, unclosed bracket) is
     refused under `deny` and logged under `warn`. The comparison reads a scheme's default
     port and a root `/` as absent. Since 1.4.0 an `exp` past or an `nbf` ahead (30 s of
     leeway, `_token_time_problem`) refuses as `token_expired` / `token_not_yet_valid`, and
     a non-numeric or non-finite one as `claims_unreadable`; a token with neither is judged
     by `aud` alone
   - 0.7 the run's halt latch (V0.10.29, `run_guard.py`): a run a `RunGuard` halted refuses
     every later call as `run_halted`, whatever its policy (`context._run_state`, shared by
     `_share_run_state`); checked again at the end of `_pre_execution`, so a call that waited
     on an approver is refused too. The wrapper's refusal branch halts the run
     (`_halt_on_refusal`) on a block reason in `halt_on` or any refusal of an
     `irreversible_tools` match. A refusal before step 2 is judged by the static policy, or
     through a door by the policy the engine resolved for the call (`_door_policy`, 1.3.14),
     except that a door latches no halt for the kill switch or `door_policy_unapplied`;
     an `@Airlock(policy=<resolver>)` has none there, so it does not halt
1. Ghost arguments (BLOCK / STRIP_AND_LOG / STRIP_SILENT)
2. Resolve policy (static, or `Callable[[AirlockContext], SecurityPolicy | None]`; a
   resolver that returns None refuses the call) and check it against the caller's identity
   (the context a run wrapper carries at a `ContextExtractor.CONTEXT_ATTRS` name such as
   `.context` / `.ctx`, else the one set around the call). Only a first positional argument
   `ContextExtractor.run_wrapper` accepts is a run wrapper: a verified agent-framework object
   that is not a pydantic model nor a dataclass the tool's annotation puts in its schema
   (`RunContextWrapper | None`, 1.3.14, `_arg_walk.model_wrote`), an object whose context is an `AirlockContext` (pydantic
   cannot build one from JSON), or a plain host class. The tool's own model, dataclass,
   mapping or named tuple counts only through its `AirlockContext` (and is still walked),
   since the model writes the rest, and nothing is read from a wrapper whose context is
   empty. Every call gets a fresh `AirlockContext`: it takes the
   agent id and roles of the context set around the call when it has none of its own, and
   that context's session, workspace and user ids whenever it lacks them, unless that
   context names a different agent (`_inherit_ambient_identity`). `_share_run_state` points
   its untrusted-output counts and `authorize_once` grants at the run's context (an
   `AirlockContext` an accepted run wrapper carries, else the one set around the call unless
   it names a different agent than the call does) and merges that context's metadata under
   its own, so a policy with `reauth_on_untrusted_reinvocation` refuses a call that belongs
   to no run. Since 1.4.0 a policy with `identity_keys` first requires the host's
   `signed_identity` on context metadata (`_identity_refusal`, in `_check_resolved_policy`
   after the frozen-drift check, before reauth and `check()`, so the tool's policy and every
   chain policy): `identity.call_identity_problem` refuses a missing, unreadable,
   unknown-key, bad-signature, expiry-less or expired identity, or one naming another
   agent, a signed session the call is not in, or roles beyond those signed, as
   `policy_violation` (`identity_unverified`, rule `identity_unverified:<problem>`, not
   retryable), naming no identity value
   - 2.1 the delegation ceiling (V0.10.29, `delegation.py`): a run started from a
     `DelegationLease` carries its delegation chain (`context._ceiling`, outermost first,
     shared by `_share_run_state`; `ceiling_chain` adds the one set around the call). Each
     policy on it is checked as step 2 checks the tool's (`_check_resolved_policy`, an
     escalation to that policy's approver), then its `amplification_budget` counted; the
     tool's own policy is skipped when it is on the chain. `subset_problems` compares the
     fields a ceiling applies by rule (`_COMPARED`) and requires the rest (`_CARRIED`) to be
     the parent's own object; a public field in none of them (`_IGNORED` holds the one
     that cannot widen a policy) is refused
   - 2.2 post-quantum key exchange on the call's transport (V0.11.0, off until the tool's
     policy or one on the run's delegation chain sets `require_pq_key_exchange`; a chain-only
     requirement refuses as `DelegationCeiling`): the host's `transport` mapping on context
     metadata (`_call_metadata`, as 2.7 reads it; a tool argument never counts) must carry a
     `key_exchange` string `_pq.is_pq_key_exchange` accepts (`PQ_KEY_EXCHANGE_GROUPS`,
     case-folded). No declaration, a non-mapping, an unreadable mapping, a missing, empty or
     non-string value and a classical group are refused as `policy_violation`
     (`pq_key_exchange_required`, `retryable: false`); the refusal and log quote the declared
     group, cut to 64 characters, and no other metadata value. Airlock sees no handshake: it
     checks the host's declaration. Only when True does the field join the policy digest
   - Approvals and grants match on `binding_digest` (1.3.14), never on `args_digest` alone:
     that one marks an object it cannot read by its type, for records, and leaves out state a
     value holds beside its fields, items or text (`_unread_state`). The binding holds that
     state as well (`approvals._read_state`: its place and value) and the approver is shown it
     (`shown_arguments`: the first 50, the rest counted by name). A `cached_property`'s kept
     value is state on a dataclass with no configuration of its own, and one first read while
     the call waits is no change (`ReadArguments.kept`). What was matched stays compared when a
     gate replaces a value (`_BoundCall.grant_matched`). `_BoundCall.binding` is None when an object or such state cannot be
     read, or may be a dataclass's extra key, so nothing bound to arguments admits it: ledger approval, digest-bound
     `authorize_once`, the approver (not asked). Exempt: `BoundArguments.host_params` (a
     method's `self`, LangChain's injected parameters and its `RunnableConfig`,
     `HOST_PARAMS_ATTR`, and per call what FastMCP resolved from a `Depends`,
     `resolved_params`, and what holds the run context its annotation names, `host_types` and
     `held_state`; under `Any` or no annotation, only a class of `_CALL_CONTEXTS`), and the own fields of the `AirlockContext` an accepted run
     wrapper carries, at that attribute alone (`approvals._RunContext`; the digest still holds
     its ids). No value is exempt by its look. The effect guard keys such a
     call on `args_digest`, as any other, and withholds only a stored result (`result_withheld`);
     nothing about it is stored, since an equal key means the held call was read no further.
     A record a release before 1.3.14 wrote is found by `digest_before_1_3_14`
   - 2.3 loops in the run (V0.10.29, `run_guard`): `(tool, args digest)` history on the run;
     a block of 1 to `max_loop_period` calls repeated `loop_repeats` times refuses the call
     completing it (`loop_detected`), and the run's next trip halts it. A call under a run
     guard in no run is refused (`run_guard_outside_run`)
   - 2.4 source-to-sink data flow (V0.10.29, `data_flow.py`, off until the sink's policy
     sets `data_flow_policy`): a `@sink` call in a run that an `@source(trust="untrusted")`
     call has tainted is refused or escalated (rule `data_flow`), and one in no run is
     refused. The taint is `context._flow`, shared by `_share_run_state`: a source taints
     whatever policy guards it, counted as running from the end of `_pre_execution`
     (`_begin_source`) until the wrapper's execution `finally` or refusal branch
     (`_end_source`). `serialize_batch` waits through a yielded `_ApprovalAsk`, so an async
     sink never blocks the loop
   - 2.5 behavioral tool-call sequence guard; it records a step only once it admits it (1.3.14)
   - 2.6 action-time contradiction gate
   - 2.7 unsafe-deserialization content guard; its `require_authenticated_transport` reads
     the transport declaration from context metadata, never from an argument
   - 2.74 one URL path segment (1.3.0, CVE-2026-152952): every argument the tool's roles
     mark `path_segment` (`names_with(roles, "path_segment")`, worked out once) is read by
     `_path_segment.segment_problem`, a list or tuple item by item; another value or a
     non-string item is refused. Runs whatever the policy, and a tool with such a role binds
     its arguments (`bind_arguments`) even with no other value gate on, so a positional ID
     is read. A refusal is `path_segment_escape` (retryable; layer `2.74:path_segment`,
     shadowable), naming the argument and the kind of problem, never the value. Roles are
     read from the wrapper's whole `__wrapped__` chain per call (`_call_roles`, worked out
     again only when `_role_snapshot` changes; `_chain_roles` merges with
     `roles.merge_roles`: outer wins, a `path_segment` anywhere stands). `@argument_roles`
     also sets its roles on every `@Airlock` wrapper whose `__airlock_wrapper__` mark it
     finds beneath (`roles._airlock_wrappers_beneath`, as `@requires` does, following a
     FastMCP tool's `.fn` too), warns on a non-function with none beneath, and
     `MCPAirlock` marks its wrapper with the `@Airlock` one beneath. A role on the
     `**kwargs` parameter covers every bound name that is no parameter
     (`_segment_arguments`, which step 3 reads too, so it never rebinds one). Adapters copy
     `ROLES_ATTRIBUTE` onto their proxies (`_tool_proxy`, `google_adk`,
     `langgraph._tool_roles`); the Claude SDK and LangGraph adapters also read the tool
     schema's roles (`doors.contract.schema_roles`). A door contract reads roles with
     `_schema_roles`: a walk of schema positions, each a node with the top-level property
     it belongs to (`$ref`, `items` / `prefixItems` and `anyOf` / `oneOf` / `allOf` keep it;
     nested properties, the root's own keywords and the like lose it), so a `path_segment`
     role reached where no check reads it is refused even through a `$defs` entry also
     used at the top level; `_refuse_unreached_segments` then walks the whole tree and
     refuses one on any node no property reached (an unused def, a `$dynamicRef` anchor);
     another role there is ignored, and `_NOT_SCHEMAS` values are never read
   - 2.75 shell syntax and package specs in string arguments (`tool_arg_sink_guard`, off
     until set): `shell_args` (or every argument with `screen_all_str_args`, bar
     `free_text_args`, and then `**kwargs` names too) carry no `DEFAULT_SHELL_METACHARS`
     token, and `installer_args` are a bare PEP 440 or npm semver version. Names are
     parameters: a value is screened by the argument it sits in, not by the nearest key,
     and a positional argument the call cannot bind is screened. The refusal
     (`tool_arg_sink`) names the argument and token, never the value, and a mapping key
     only by its argument. `dispatch_args` (`{argument: allowed names}`, CVE-2026-119050)
     are read first, top level only, as one `str` holding one ASCII identifier
     (`fullmatch`, so a trailing newline fails): in the allowlist exactly (a dotted path
     only so), or with an empty allowlist not matched case-folded by
     `DEFAULT_DISPATCH_DENY`; the refusal shows the name, never the deny pattern. The field
     is stored as a hashable read-only `_DispatchNames`, so the frozen guard stays hashable.
     `option_args` (0.10.36, CVE-2026-114496, CWE-88) refuse a string whose first non-space
     character is `-` (`deny_option_injection`, the token the option up to `=`); with
     `screen_all_str_args` so does every argument whose `_NOT_ALNUM`-stripped name ends in a
     `_REF_SHAPED_SUFFIXES` word (`base_branch`, `gitRef`), bar `free_text_args`. The option
     test runs before the shell test on the same leaf
   - 2.76 secrets and personal data in arguments (V0.10.29, `argument_secret_guard.py`, off
     until the policy sets `argument_secret_guard`): the detectors in
     `DEFAULT_ARGUMENT_SECRET_TYPES` (no `IP_ADDRESS`, no Indic types) over every string
     argument, nested ones and mapping keys included, then `_labelled`: a string under a
     mapping key that names a secret (`sanitizer._SECRET_KEY`), never the argument's own name.
     `block` refuses
     (`argument_secret`, naming the argument and the kind of data, never the value);
     `mask` masks a top-level keyword string in place through `_BoundCall.replace`, so the
     later steps, the decision record and an approval read the masked value, and refuses
     what it cannot mask (a positional or nested value)
   - 2.77 shell commands (V0.10.29, `shell_command_policy.py`, off until the policy sets
     `shell_command_policy`): `command_args` split by a POSIX quoting scanner (`_Line`;
     shlex returns a quoted `';'` and the operator alike; a run of operator characters is
     split as bash's lexer splits it, `_OPERATORS`), each command followed through
     the wrappers in `_WRAPPERS` / `_shell` / `_Interpreter`, git's `-c` keys and (0.10.39,
     CVE-2026-138028) the options that name a program, `_LAUNCHING_OPTIONS` (rsync `-e`,
     ssh / scp / sftp `-o ProxyCommand`, tar `-I`, zip `-TT` ...; read in `_normalized`, so
     the outer command stays a leaf, never in `_Rule._matches_at`, which uses `_rule_words`
     to drop git's global options only), and (0.10.40, CVE-2026-114496) a git subcommand's
     own options (`_git_subcommand`: `--upload-pack`, `rebase --exec`, `bisect run`, ...),
     sed / awk scripts, `man -P`, `tcpdump -z`, vim's `-c` and tar's `-P` (readers return a
     `_Found`, whose `writes`, `--output` and `print >` targets, join `_Walk.writes`), and
     (1.3.1, CVE-2026-152905 class) `sort --compress-program`, `split --filter`, `sdiff` /
     `diff3 --diff-program`, `cpio --rsh-command`, dpkg's `--pre-invoke` / `--post-invoke` /
     `--status-logger`, apt's `-o` keys (`_apt_setting`: hooks, `DPkg::Options` read as
     dpkg's, `Dir::Bin::*`; `-c` and a `Dir` / `Dir::Etc` / `RootDir` key refused),
     `strace` / `ltrace -o '|cmd'`, `psql -o '|cmd'`, `mysql --pager`, `rpm --pipe`, (1.3.2)
     `install --strip-program` (`_install`; BSD's `STRIPBIN` is a `_FOLLOWED_ENV_VARS`
     name), and the
     refusing readers `_gdb` (an allowlist, `_gdb_command_allowed`: gdb has too many ways
     to start a shell to list them; the program `run` starts is followed), `_psql`,
     `_mysql` (`_mysql_long` reads `--loose-` and `_`; `_mysql_statements` finds client
     commands at any statement start), `_sqlite3` (dot-commands read as sqlite3 tokenises
     them; `_SQLITE_FUNCTIONS`), `_rpm` (macro code in any option), `_make` (follows
     `_MAKE_PROGRAMS` such as `CC=`; refuses `$(`, `!=`, `-f -`); a `$` expansion in a value
     they read whole is refused (`_unreadable`, not for gdb). A program value
     (`_as_program`) is judged as its argv and as a line, so `'rm -rf /tmp/x'` meets the rm
     rule; the new readers read one-letter long-option prefixes (`_long_option(shortest=1)`,
     the old readers keep 2). Their programs are in `_READ_AS_BEFORE`: their lines stay out
     of `_Walk.lines`, so the command's own words are still read-checked (round 1 of the
     reviews found a glob after `sort --compress-program` dropping a 1.3.0 refusal), and a
     command they start that reads its commands from stdin is refused (`_refuse_stdin_tool`,
     `_reads_tool_commands`; the same test refuses sqlite3, psql, mysql and gdb on a fed line
     in `_su_commands`, `_runs_a_stdin_tool` inside `_SHELL_RUNNERS` / `_STDIN_RUNNERS`,
     and `_marker_in_commands` when xargs or find fills a command slot). `_tool_name` reads
     a 1.3.1 tool at a non-system path by its base name (for these checks only; `_program`
     keeps the path). `_command_words` also refuses setters of `_SETTER_GUARDED` (prompts,
     `HOME`, `XDG_CONFIG_HOME`, `SHELL`: `_refuse_prompt_setters`, `_SUBSCRIPTED`), a
     declared name that is a `$` value, `HOME=` before `_RC_FILE_TOOLS` and `SHELL=` before
     `_SHELL_PREFIX_PROGRAMS` (the walk's `values` too, so `export` and `env` count), and
     follows an `export` of a pager and make's program variables with their flags
     (`_make_program_lines`); `_Walk.make_risky` is set as values are recorded. A
     `_FOLLOWED_ENV_VARS` assignment (`PAGER=`, `EDITOR=`, 1.3.1 `SYSTEMD_PAGER=`) is
     followed to its program, and `_dangerous_assignment` counts a `_PROMPT_VARIABLES` value
     holding `$(`, a backtick or `${`, and a make flags variable carrying `--eval` (so
     `_segments` keeps leading assignments and `_Walk.command` strips them); deny or
     ask rules match anywhere, allow rules only an innermost command; what cannot be
     followed (substitution where a shell performs it, single-quoted text being text, but
     any marker in a heredoc line or the words of a `_RUNS_ARGUMENTS_AS_SHELL` program;
     inline code, stdin programs, unknown wrapper options, dangerous `NAME=` assignments)
     is denied. Order in `_judge`: deny rules, then where the line writes (V0.10.35:
     `_segments` records each writing redirection on `_Walk.writes`, wrapper lines
     included; since 1.3.2 `_Walk.command` adds the paths a `_WRITERS` program names in
     its arguments (`_writer_writes`: cp, mv, install, ln / link, ditto, rsync, scp, tee,
     dd `of=`, `sed -i`, tar `-x -C` and the archive `-c` / `-r` / `-u` write, `unzip -d`,
     `7z x -o` and `a` / `u` / `d` / `rn`; `_side_writes` adds backups, `install -M`,
     `--exchange` and ditto `--outBom`; `_tar_reading` joins a renaming's text,
     `_renamed_text`; `_coreutils_argvs` reads `coreutils cp` and `--coreutils-prog=`;
     each under GNU's, GNU's with `POSIXLY_CORRECT` and BSD's getopt readings, `_Getopt` /
     `_readings`; an option no reading knows widens to every word; the words as the shell
     makes them, brace words by `_braced_argvs` (bash's order, `_ordered_expansions`; past
     `_MAX_EXPANSIONS` a held target) and zsh's `=cp` by `_writer_name`, for writers only:
     deny rules keep 1.2.0's reading of a word the shell makes, which a 1.2.0 test pins;
     a program an array gives, `_array_program`, and a `~+` / `~-` / `~N` word whose
     variable the line may set, `_tilde_set`, held; `changed_names()` is worked out only for
     a writer's command, since it is O(line) and a per-command call made the 1.3.1 timing
     test quadratic), marked `_Write.writer` and read also as a directory when the command
     may fill it (`_Destination.directory`: mv, ln, ditto, an extraction, a
     `_FILLING_OPTIONS` copy, an option no reading knows, or a source name the shell or find
     decides; `_directory_glob`, deny globs cut at each `/` by `_glob_cuts`, a root `/` cut
     too); a plain copy of named files is read by those names, and a destination named as a
     backup of its source (`_backup_of`, `_BACKUP_SUFFIX`) as that file; a source's name
     inside a copier's
     destination (`_Destination.joined`, glob and brace names read as patterns by
     `_glob_written`, wildcard-led ones only under dot globbing and then only as the dot
     files they match, `_dot_names`; find's `{}` as the patterns of the name tests in each
     action's own `-and` chain, `_find_names` / `_chain_names` (`_FIND_NAME_TESTS`:
     `-name`, the `-path` family through `_path_name`, a `-regex`'s literal end through
     `_regex_name`, each read with find's escapes, `_find_unescaped`; a test's value is
     skipped, `_find_values`), none under a negation, a group only when each branch names
     one, and with none the destination read as a directory, `_Walk.find_named`,
     `_with_marker`; find's
     actions also end where find ends them, `;` or `{} +`, `_exec_blocks(real=True)`, read
     beside the first reading in `_find` and `_find_elsewhere`; a value the line gives a
     writer's `$` word put in whole and split, `_operand_values`, and any `$` word of a
     writer an undecided target (a `_PATH_VALUED` one, `$HOME/...` or `$PWD/...`, is no
     option, but as a target it stays undecided, as `> "$HOME/x"` was in 1.3.1: deciding
     it would lower that verdict), except for `_SSH_ONLY` (ssh,
     slogin, sftp: `_ssh_writes` reads `-E` and `UserKnownHostsFile` where the line spells
     them, and holding their `$` words held `ssh "$HOST" uptime`, which tests pin); scp and
     rsync to a loopback host write here, `_loopback_path`; ditto joins a source's name
     always; `scp -t` adds an undecided target; zsh's `-4` and a `BASHOPTS` the line sets
     are dot globbing, `_zsh_glob_dots`, `_dot_globbing`; a glob past `_MAX_GLOB` is held) is judged in a second `_redirect`
     pass after the reads, and every relative write target also under
     `_working_directories`, held when it holds an undecided directory or runs under
     `-execdir` (`_Write.elsewhere`). Each text is read by `_write_paths` (`_read_path`,
     `$HOME` as `~`, a climb out of a home also from `/root`, a relative climb from `~`,
     and from `/` only at three levels) against the compiled `_write_lower` /
     `_write_folded` / `_write_allowed` patterns; a target
     `redirect_deny` names and `redirect_allow` does not is denied
     whatever `default` is (the default list is system paths plus every
     `safe_types.PERSISTENCE_DENY_PATTERNS` entry, matched whatever the case since 0.10.36,
     and since 0.10.41 every `AGENT_CONFIG_DENY_PATTERNS` one, `.git/hooks/*`, `.git/config`
     and `.husky/*` among them (1.3.5 added the door hosts' hook, plugin and MCP files, VS
     Code's settings and Airlock's own directories, so `mv x .github/` is refused as a
     directory it may fill), and
     since 1.3.2 `_GIT_METADATA`, each through
     `_anywhere`, and `_GIT_SYSTEM_CONFIGS`, listed whole: `*/etc/gitconfig` would cut
     at `*/etc` and refuse every project `etc/`), an
     undecided one, `$` / glob / brace / `~user`, asked about
     with an ask rule else denied (a writer's undecided path follows `_held`, so
     `default="ask"` asks too) (a `$` one is denied under `default="deny"` even with an ask
     rule, since no allow rule admits an expanded line); `redirect_deny=()` turns it off),
     then (0.21.0) what it reads and the hosts it names (`_reads`, `_urls`: every `_Walk.raw`
     word, a wrapper's own words only (`_Walk.own`), lines an option runs left out
     (`_Walk.lines`), `<` targets (`_Walk.reads`); `read_deny` globs from `SafePath`'s lists,
     `_NON_READERS` / copiers' destinations / grep patterns / ssh `-i` unread unless the line
     feeds paths (`xargs`, `find -exec`, `_LINE_FEEDERS`); globs and braces by `_globs_meet`
     with the dot rule (`_dot_globbing` drops it); line values by `_with_values` (`${Q:-x}`,
     `$X"v"`; computed forms and arrays held), `$'...'` via `_Line.decoded`, unfollowed shell
     text by `_shell_text_words`, path aliases by `_read_path` before `..`; hosts by
     `ssrf_egress_guard._blocked_reason`, never looked up; denied before any approver; a `$`
     word matched as written, held only for `_FILE_READERS` and split shell text, like a
     reader `xargs` hands unseen paths and an embedded replace string; `tree -o` is a
     write, `_tree`), then ask rules, then `_worst`, then
     (0.10.37) a shell running a script file
     (`_Walk.scripts`, `sh FILE`): asked about with an ask rule else denied, like an
     undecided target, unless an allow rule names that exact path with no glob.
     `_innermost_argvs` hands the walk's leaves (with `_Walk.fed`: words `xargs` /
     `find -exec` add; among them what a path-named interpreter, or a Python spelled any way
     `mcp_spec.install_command._python_name` folds, runs: `PYTHON3`,
     `C:\Python312\python.exe`, `python3-dbg`, `py -3.12` through `_launcher_words`) to
     `OIDCPublishWindowGuard`'s install reading. A command carrying a
     `_ACTION_OPTIONS` option
     (`find -delete`, `-fprint*`, `-fls`) is admitted only by an allow rule naming it, a wrapper
     `find` too. Ask escalates (rule `shell_command`). `quantum_vulnerable` (0.11.0, `"ask"` / `"deny"`,
     off by default, in `canonical()` only when set) runs `_quantum_finding` over each
     `walk.everything` first word by file name (`_QUANTUM_READERS`): ssh-keygen generating a
     classical key, openssl `genrsa` / `gendsa` / `dhparam` / `-genkey` / `genpkey` / `req`
     without ML-DSA, ML-KEM or SLH-DSA, and ssh / scp / sftp `-o KexAlgorithms` whose first entry
     is classical or that removes a post-quantum one; a `$`, glob or brace where options or the
     algorithm are read, and xargs input (`_Walk.extended`), count. Its deny comes after the
     deny rules and the redirect deny; its ask only raises a final allow. `git_remotes` (0.18.3,
     off until set, `("origin",)` in `shell_command_defaults()`, in `canonical()` only when
     set) runs `_git_remotes.git_remote_finding` over each `walk.everything` git command
     right after the redirect deny, before the quantum check and the ask rules (Unit 42's
     2026-12-05 `/index.md` "backup" remote): a name, URL or path no glob lists, or a git
     subcommand not known to stay local, is denied as rule `git_remotes` (a `git-<name>`
     program is read as `git <name>`). Since 0.18.3, whatever `git_remotes` says,
     `_refuse_declared` gives `export` / `declare` / `typeset` / `local` / `readonly` (after
     `builtin` or `command` too) and `NAME+=` the `_dangerous_assignment` check, and a
     `git config` write of a `GIT_COMMAND_KEYS` key is followed like `git -c`. Since 0.11.0 an
     `-o` setting is read as ssh reads it (`_ssh_config_line`, `_ssh_words`: OpenSSH's strdelim
     and argv_split), so a quoted or `=`-led `ProxyCommand` is followed (until then it ran unread).
     Since 1.2.0 `decide` judges a line again in further readings (`_further_readings`):
     `_Walk(decode=1)` and, when zsh reads a word differently, `decode=2` re-scan the line
     with `_Line(mode=...)` putting bash's or zsh's text of each `$'...'` / `$"..."` word in
     its place, one occurrence at a time (a map keyed by spelling mixed a decoy's meaning
     into the real word's; `_ansi_c_text` stops bash's text at a NUL, wraps octal, and reads
     zsh's escapes; zsh's word ends at a NUL), and drop keywords and precommand words
     (`_without_prefixes`, `_COMMAND_PREFIXES`); it keeps the worse verdict, so the further
     readings only add refusals. The read checks read every text a spelling has
     (`_Line.meanings`, keyed by the written text, so `$"rm"` and the variable `$rm` collide
     there: `_known_text`); `_innermost_argvs` returns all
     readings' leaves (best effort, so they never raise where the first did not). `su` and
     `runuser` stay leaves in `_RUNS_ARGUMENTS_AS_SHELL` (a test holds that no entry there is
     a wrapper): walking su's line inside the outer one let its assignments lift holds outside
     it and stopped su's words being read, so `decide` judges the argv `_su_like` gives
     (`sh -c LINE ...`; getopt rules, read with and without permutation: options after the
     user, long-name prefixes, bundles; `-` a login only as the first operand; `-s` names
     the program, refused when the shell decides it or it is no shell `_wrapper` knows; `-m` /
     `-p` without `-s` refused; the reading without permutation follows only a line the shell
     takes with `-c`, `_shell_takes_c`; `runuser -u USER CMD`) on its own and keeps the worse
     verdict; without a command an unknown option keeps the old
     verdict. `_shell` walks both the word after `-c` and the operand the shell runs after
     its options (`_shell_operand`), and the read check reads a spelling that is also a plain
     `$` word (`_Line.plain`) as the variable (`_known_text`). Since 1.3.0 deny and ask rules
     `_decide` also decides every reading's `_Walk.known_argvs()` (`ShellCommandPolicy._known`:
     a further reading drops `then` / `command` / `!` and decodes `$'rm'`), each as a
     command of its own (`_decide` recursion, so su, further readings and its own values
     apply; the worse verdict stands; only characters count against the budget, so 70
     `$CC -c` uses are not refused): each command whose program word is a
     `$` value the line surely gives at that command (`_unknown_value` with its place in
     `everything_at`) with that word replaced by each value (and split, as an unquoted word
     is), so `X=rm; $X -rf /tmp/x` meets the rm rule; an allow there cannot lower the
     line's verdict. `_known_forms` reads every bare-name prefix that is surely set
     (`_name_lengths`, a skipped unsure one never drops the word), braced `${X}`, and
     `_GIVING`'s value-giving operators (`-`, `=`, `?`, and `+` as its word); a computed
     form of a known value is not read here: since 1.3.15 `decide` judges the line a second
     time (`_computed`) with every text a walk scans rewritten by `LineValues.rewritten`
     (`_shell_values.py`), each expansion of a value the line gives replaced by what bash,
     zsh and dash make of it, or by `UNCOMPUTED_TEXT`, which `_refuse_uncomputed` refuses
     (`_COMPUTED_RUN`) where a program's name stands; the worse verdict stands. One work
     budget (`_shell_patterns.Work`) covers all of a decision's expansions. At most
     `_MAX_KNOWN_FORMS` forms, built lazily (`itertools.islice`).
     The value is `_values_at`: the one `value_places` holds at `_Walk._latest_sure` (the
     latest `assign_places` entry before the command in a scope that reaches it, from a
     `_Segment.loose` segment, with no `reset_places` / `reset_all_places` entry between,
     `_a_place_between`, bisect; the command whose own text a reset is, `eval $X`, is
     skipped) plus any assignment's between them; past `4 * _MAX_VARIANTS` entries, or with
     no value at that place, or in a `_Walk.body_line` walk (a heredoc body, scanned as
     commands though bash never runs it: no reset counts there), every value
     (`_usable`, at most `_MAX_VARIANTS`). Resets are recorded only from loose
     segments, so a subshell's, a background job's, a function body's or a `||` branch's
     cannot unsure. `sure_of` stays as it was: the read check's holds depend on its
     conservatism, and loosening it lowers verdicts. Since 1.2.1 every change here
     only adds refusals, held by a differential against the last release (40,000 generated
     lines, five policies, plus every decision the shell and install tests make; the
     reviews' 38,000 more found three drops in the first reviewed commit): run one before
     shipping a change. `_Rule._first_start` reads every later `git`'s global options before
     it checks the rule's program, as main's `_matches_at` did, so a bad option there still
     refuses whatever the rule. `_reset_variables` (`read`, `vared`, `nameref`, after
     keywords and prefixes) only unsures a value; `_unread_variables` (main's list) holds it
     as an array, which hides a `${F:-WORD}` default, so never move a name into it.
     `_split_place` places a word split out of shell text: eval's after its text, trap's and
     alias's at the command, another shell's nowhere. After a compound command, a function or
     a parenthesis nothing in the line is plain (`_opens_compound`); counting openers against
     closers was fooled by quoting and case arms. Text only 1.2.1 walks (`_NEW_READERS`,
     the other shells) passes `beside_walk` / `_segments(beside=)`, so its
     `_unread_variables` and scanned `NAME=(` arrays go to `reset`, never `arrays` (an array
     hides a `${F:-WORD}` default main read: two review rounds found that drop). `reset_all`
     marks a sourced file, an `eval` / `trap` of a `walk.dollar` word, or a setter naming its
     variable with a `$` (`_NAMING_PROGRAMS`). `_SHELL_RUNNERS` is a list by design: counting
     any shell-named word refused `grep bash`. `_shell_reads_stdin` memoises per option word,
     as `_git_globals` does. `_Walk.input_program` (xargs or find naming the program) makes
     `_innermost_argvs(strict=True)` raise, and `cli/run.py` reads past only an `env` /
     `sudo` prefix whose loader variables are in `_FOLLOWED_VARIABLES`. A system directory spelled another way (`//`, `/./`, `..`) is
     read in its own further reading, `_ALIAS_READING` (3, scanned as 1), never in
     `_program` or readings 1 and 2: rewriting `/./bin/cd` to `cd` made its operand unread
     and dropped a hold. `time`, `toybox`, `eval`, `trap`, `alias` and `_OTHER_SHELLS` (plus
     versioned names, `_is_shell`) are `_LAUNCHING_OPTIONS` readers, not `_WRAPPERS`: the
     command stays a leaf an allow rule must name, its text is walked beside it, and those
     lines are left out of `_Walk.lines` (`_WALKED_BESIDE`) so its own words are still read
     as before. `_Segment` carries each command's place (`at`), whether it surely runs in the
     line's shell before what follows (`plain`) and its `scope`; `_Walk.sure_of` counts a
     value only after a plain assignment in the same scope (eval's text shares the line's,
     trap / alias text has its own), and `_unknown_value` / `_follow_directories` read it, so a
     prefix, piped, subshell, conditional or later assignment no longer lifts a hold; `read`
     joins `_unread_variables`. `_working_directories` returns `_Directories` (known places
     plus `undecided`), never dropping what it followed. `find -exec` / `xargs -I` pass a
     `marker` down the walk and a shell line holding it is refused; `_su_commands` refuses a
     shell `_opens_a_shell` names on a line with `stdin_fed` (a `_StdinScript` since 1.4.0,
     unless ssh opens it). `_Rule._first_start` matches in
     linear time (`_git_globals` in place, each option part's last match once).
     `_innermost_argvs(strict=True)` raises where a further reading fails or the budget runs
     out; the install checks (`OIDCPublishWindowGuard`, `cli/run.py` `_installs`,
     `installed_command`) pass it, while the default stays best effort (1.2.0 tests pin it).
     `_InlineCode` and `_SetsVariable` subclass `_Unanalyzable` so `airlock run` keeps reading
     `python -c` / `node -e` servers and `env PATH=...` as before
     Since 1.3.3: `_NEW_WRITERS` (curl, wget, sort, uniq, perl / ruby `-i`, patch, split,
     csplit, base64, iconv, truncate, sponge, xxd, openssl, ssh-keygen, `_PACKERS`) join
     `_WRITERS`; every destination of theirs is `late` (`_DESTINATIONS_ONLY`), judged by the
     `_redirect(late=True)` pass in the held list after the URL, git-remote and quantum
     checks, so a 1.3.2 rule keeps naming its line (the URL and quantum tests pin it).
     `_DECIDED_ONLY` (ssh-keygen, openssl) drops their `$` paths (a glob or tilde form stays) and `_UNHELD_WORDS`
     skips the blanket `$` hold for them, as for ssh, since the quantum tests pin those lines
     to the quantum check; `-A` is read only with `-f`. `_links_made` reads links a command
     makes (ln, link, `cp -s` / `-l`, and a cp or mv carrying one, `_Link.carried`) into
     `_Walk.links`; `_WritePlaces.links` joins each under the line's working directories and
     `_write_text` reads every place again through them (`_through_links`, up to
     `_MAX_LINK_STEPS`, any order; a command's own link skipped for its own writes, `_Link.at`;
     a `$` target held). `_planted_globs` records an unquoted glob before `--` that may expand
     to an option (`_PLANTED_HELD` programs held on any; `_PLANTED_PATHS` only when a
     `_planted_values` form meets `redirect_deny`), judged by `ShellCommandPolicy._planted`
     as rule `option (undecided glob)` in the held list; since 1.3.4 `_valued_globs` reads
     a `$` word among an interpreter's options with each glob value the line gives it
     (`for f in *.js; do node "$f"; done`, `X=*.js; node $X`) the same way. `_RUNNERS` (unshare, flock,
     systemd-run, ...) are `_LAUNCHING_OPTIONS` readers (`_run_command`, a `_Runner` option
     table each; an unknown option refuses; `bare` ones refuse with no command, as `script`
     does, `_script_runs`). `_ssh_sockets` adds control and forwarded sockets; `_backup_of`
     no longer drops the directory reading for a filling command. `_Interpreter.grammar`
     (`_Grammar`, perl / ruby / node / python) finds inline code in every reading of the
     options first; the old reading stays, since it refused some lines the grammar would not.
     perl's `-M` / `-m` / `-d:` and `-F` values and a node `data:` preload are inline code
     (`_Cluster`). `_interpreter_values` reads a `$` option word with each value the line
     assigns it, several words together (past `_MAX_VARIANTS` combinations refused), and
     `_Walk._interpreter_values_again` reads it again after the walk with the values set in
     compound commands, loops, functions and by `_GIVING_EXPANSION`. `_versioned` reads
     `perl5.34`, `ruby3.3`, `node22` and PyPy as the interpreter. A `~` write target is read
     with each value the line gives `HOME` (`_tilde_set`, `may_set()`), held where it is not
     sure. `_bracket` reads a class under negation as any character, and `_Line` refuses a
     quoted, escaped or `$` bracket member. `_refuse_set_otherwise` refuses a loop, `read`,
     `printf -v`, `mapfile`, `getopts` or `${NAME:=WORD}` that sets a refused variable, and
     `_option_variables_set` holds a writer whose option variable the line may set anywhere.
     A `_Packer` names what it strips (`unpacking`, `suffixes`, `forms`, compared by
     `_same_text`, case-folded: folding only adds names), lzop's `-p` directory (`path`) and
     lzip's volumes; `_through_links` stops at `_MAX_LINK_PATHS` new paths and holds the
     write past it (a 200-link line took minutes before). An unknown option word holding `$`
     puts `_INPUT_TARGET` in `reading.loose`, which holds every destination. A `_Runner` may
     add `places` (bwrap / firejail binds and made paths; `_Found.filled` is a destination
     read as a directory it fills, `_same_place` skips an identity bind) and `programs`
     (option values judged through `_as_program`). `_NO_OPTION_END` (unzip) reads a glob
     after `--` as before it. `_SSH_NOT_MASTERS` is the whole list of values that make no
     master. The second review round added: `_cpio_writes` / `_pax_writes` (an extraction
     that may write absolute paths holds); `_carried_links` (links `_LINK_SYNCERS` carry are
     followed, ones `_LINK_COPIERS` or an archive may carry are `_ANY_LINK` /
     `_ARCHIVED_LINK`, and a write through them holds); `_option_variables_set`
     (`_WRITER_OPTION_VARIABLES`, `_RUNNER_OPTION_VARIABLES`: a line that may set one holds);
     `_WritePlaces.firejail` and `.valgrind` (a write into `~/.config/firejail` on a line
     running firejail without `--noprofile`, or into a `.valgrindrc`, holds); `_SshNames`
     (`%k` / `%r` from the line's `-o` settings); `_interpreter_options_end` (an
     interpreter's planted glob counts only before its script); openssl's `$HOME` / `$PWD`
     paths in their tilde form (`_tilde_form`). The third round (not reviewed again) added:
     `_double_dash_ends` (a `--` that an option of the program's tables takes as its value,
     `_OPTION_END_TABLES`, ends no options for `_planted_globs`; a program with no table
     ends there only when the word before is no option); `_OPTION_LIST_VARIABLES` (a value
     the walk holds for `GZIP`, `UNZIP`, `XZ_OPT` ... is spliced before the command's words
     in `_writer_writes`; the hold in `_option_variables_set` stays); `_file_url_path` reads
     a path without its `?` query and `#` fragment; `_bracket_end` closes `[=c=]` and
     `[.c.]` as `[:class:]`; `_planted_values` finds the last wildcard with a bracket as one
     span; `_links_made` gives a glob or brace source a carried `_ANY_LINK` into its
     destination, and `_LinkIndex` queues a carried link whose source is `.` itself;
     `_tool_name` drops zsh's `=` and reads `_TOOL_ALIASES`. A reading past its budget
     (`_MAX_VARIANTS`, `_MAX_GLOB` names by curl's output directories) holds the write; it
     is never cut short.
     Since 1.3.4: `_Walk.of` runs, after the segments, `_refuse_descriptor_links` (a word
     read through a link the line makes toward a descriptor, `_descriptor_tail` for an
     undecided chain), `_interpreter_values_again`, `_interpreter_run_time_words` (`_RunTime`:
     `$_`, positionals and run-time setters whose values may come from the line's words;
     `_may_be_option`, where `_PATTERN_SYNTAX` counts as the shell deciding the word; since
     1.3.15 also for rg, fd, ag, `git grep`, `git difftool` and git's `--output` commands),
     `_refuse_re_evaluated` (arithmetic, `_math_texts` with `_MODULE_MATH` for zsh/system,
     subscripts, `${X@P}`, `compgen -W`, quoted compound values) and
     `_hold_shifting_words` (`_shifting_words`: words `nullglob` or `{,}` removes, held).
     Since 1.3.10 the two interpreter passes run in `_read_interpreters`, which also walks
     the commands each reading's modules run (`_ModuleReading`) inside the outer walk at the
     interpreter's place (`_InterpreterPlace`, `_walk_readings`: once per place, refused past
     a budget of readings and of `4 * len(line) + 1024` walked characters, commands already
     walked skipped by `_module_key`, variable state restored after), repeats for
     interpreters those commands hold, and runs `_refuse_descriptor_links` again when they
     add links; `_read_unset` passes over only a stdin program with no fed stdin and
     Python's `-m` naming no module (`_NamesNoModule`), recording what runs first. What a
     command runs is walked item by item (`_Walk._walk_item`): a refusal, or a reader's
     exception (`_READER_ERRORS`, refused as "it cannot be read", an `_Unreadable` since
     1.4.0), leaves the rest walked and the first is raised after, as `_Walk.of` does for
     the line's segments; a read-past walk (1.4.0, shadow mode's read-on) raises an
     `_Unreadable` or `_ReadUpTo` at once. Since 1.3.11 `_commands_of` also walks the line
     as the shells read it where they part from the scanner (`_joined` / `_Joiner`: `_JOINED_BASH` with backslash-newlines deleted and
     a lone carriage return a word character, `_JOINED_DASH` with dash's `$'` and `&>`,
     `_BLANK_BASH` / `_BLANK_DASH` with heredoc bodies blanked where a quote follows a
     body's first line break; a delimiter they cannot end is `_UNREAD_DELIMITER`, an
     `_Unreadable` since 1.4.0), each made only where it differs; `_STARTERS` (`_Starter`)
     walks the command a package or environment runner starts beside it, refused past
     `_MAX_STARTS` places (`_ManyStarts`, which shadow mode's read-on reads again at every
     place) or past one `_start_budget` per decision (`_TOO_MANY_STARTS`, an `_Unreadable`
     since 1.4.0; shadow mode's read-on spends a larger budget of its own, and a cell spent
     below zero marks the line). Since 1.3.13 `at`, `batch`, `crontab`, the nix-shell
     family and GNU `parallel` / `sem` are read with their own option tables, the input
     `xargs`, `find`, `parallel` and `sem` hand on is marked through every wrapper to the
     program that runs it (`_shell_runs_marked`), and each command is judged past its
     builtin prefixes too (`_past_precommands`); `_may_rename_builtins` keeps the plain
     refusal where `export` may not be the builtin (kb/areas/argument-value-gates.md has
     the rules). `_FOLLOWED_ENV_VARS` holds each tool's own pager, editor
     and browser variables, `_FOLLOWED_PROGRAM_VARS` the password commands, and
     `_NPM_LINE_SETTINGS` and `SHELL=` before a `_SHELL_PREFIX_PROGRAMS` name are refused. An
     interpreter's script or preload matching `_STDIN_FILE` is refused; `_python_module`
     follows `runpy`, `trace --module` and the profilers, and `_python_stdin_scripts` refuses
     `-` or a descriptor as their script. `_dangerous_assignment` refuses `_CODE_TABLES`
     elements and arrays, `_SHELL_LOADER_VARIABLES` and `STTY` (in `_LAUNCH_ENV_VARS`);
     `_named_by_command` reads the zsh builtins in `_NAME_PLACES` by their name positions
     (`_placed_names`), so `strftime '%Y' $EPOCHSECONDS` stays allowed. `_sqlite_files`
     reads sqlite3's database and dot-command files after each `.cd`, in sqlite3's order and
     the line's; `_sysopen_writes` and `_PYTHON_CLIS` `uu` / `json` add writers. Nested
     expansions, keys and subscripts are read within a work budget of `4 * len(word) + 4096`
     characters, refused past it, and `((` counts its parentheses
     Since 1.3.5 a removal is read as a write: `_REMOVERS` (rm, unlink, shred and their `g`
     names, `_REMOVER_READINGS`, GNU's and BSD's getopt) are `_NEW_WRITERS` whose paths are
     `quiet` `_Destination`s, and so are mv's sources and `rsync --remove-source-files`'s
     (`_copier_writes`, `late`, a loopback source through `_loopback_path`) and what find's
     `-delete` removes (`_find_action_writes`, which also reads `-fprint*` / `-fls` files as
     writes; a root start is skipped, since the write-action tests pin `find / -delete`). A
     quiet write is read against `redirect_deny` in every form the line gives it but never
     held for a value the shell decides (`_redirect`), so `rm -f "$tmp"` stays allowed; the
     removers are in `_UNHELD_WORDS` for the same reason. It is held only where it was
     not read whole (`_write_text` returns `""` for a quiet write only then: a glob past
     `_MAX_GLOB`, `_INPUT_TARGET` from `_through_links`, a link whose target holds a `$`;
     `_write_texts`' fourth value, `lost`, for brace forms `_brace_glob` cannot read, which
     the walk's brace hold misses for find's starts and names). `_judged_once` puts quiet
     writes and find's action writes (`_Write.added`) after the others and each only once,
     so they never spend the link budget the other writes were read with in 1.3.4 (the
     round-2 and round-3 fail-open reviews each found that lowering a deny) and a name find
     gives every remover in its chain is read once (reading it per remover was quadratic:
     300 `-name n -exec rm {} +` pairs ran past two minutes); `_name_written` reads the
     globs `_name_parts` works out once per policy, each find name once per line
     (`_WritePlaces.names`), holds one past `_MAX_GLOB`, and `_globs_meet` keeps a deny
     glob's tokens (`_deny_tokens`). `_write_texts` reads a quiet `$` value as the plain
     name `x` and as empty (`_UNDECIDED_VALUE`: `rm ".github/hooks/$f"` and `rm
     ".codex/hooks.json$x"` are refused, `rm "$f"` is not; no empty reading that leaves no
     path or makes a relative word absolute, so `rm -rf "$d"/*` keeps rm's verdict) and a
     brace word past `_MAX_EXPANSIONS` as a glob (`_brace_glob`, None for an empty or
     dot-led alternative; the walk's blanket hold is skipped when every writer is a remover,
     `_brace_removals_read`). A quiet glob whose name starts with a wildcard is read whole
     against the globs whose cuts its directory meets (`_holding`, `_swept`: `rm .codex/*`
     refused, `rm .github/*.md` not), else only for its dot files under dot globbing, the
     line's own directory included (`rm -f *.json` beside an `opencode.json` is a
     documented limit). A wildcard-led directory part does not reach a plain-named directory
     a glob holds whole anywhere (`_plain_directory`, `_swept_past`: only sshd's
     `authorized_keys/*` and `*/authorized_keys/*`) unless the path spells it, so `rm -f
     */*.o` stays allowed, as 1.3.4 left it. find's `{}` given to a remover (`_with_marker`,
     `_Walk.find_starts` from `_find_starts`: GNU's and BSD's leading options together; a
     lone `-` and a leading `,` or `)` are starts, `_expression_start`; None for
     `-files0-from`) is read as find's start directories and, with `anywhere`, as each name
     test that starts with no wildcard meeting a relative deny glob's last part or a
     dot-led directory (`_name_written`); xargs input to a remover is held (`_INPUT_TARGET`,
     not quiet), and so is a find that xargs runs or that holds the input marker in its
     words (an `added` `_INPUT_TARGET` write). A link to `$PWD/...` / `$HOME/...` is read
     through `_tilde_form`. An rsync or scp source on a bracketed host (`[::1]:`,
     `_BRACKETED_HOST`) is read as remote only where it is removed: a destination keeps
     1.3.4's undecided reading. rm keeps `/` unless the reading carries
     `--no-preserve-root` (`_is_root`), as GNU and BSD rm do; a pinned `sh -c 'rm -rf /'`
     verdict depends on it. `_directory_glob` first tries `_cuts_pattern`, every cut as one
     compiled pattern: reading each removed operand cut by cut made `rm` with 20,000
     operands ten times slower
   - 2.78 call guards (0.13.0, `guards.py`, inert while `SecurityPolicy.guards` is empty;
     0.17.0 adds `ComputerUseGuard`, `MemoryWriteGate`, `EgressVolumeGuard` and
     `AP2MandateGuard`, bound the same way; their text patterns come from
     `_risky_text.py`, never a copy):
     each `GuardBinding` whose `tools` fnmatch the call runs `check_call(GuardCall)` in
     order; the first enforcing refusal is `guard_denied` (`rule_id` `<id>:<rule>`, also in
     the decision record through `_refusal_rule`); its `message` reaches the model, its
     `detail` only the log and `on_blocked`, and its `note` (0.18.3, str pairs, each cut to
     `_ATTRIBUTION_CHARS`) the audit record and decision entry as `guard_note`, through
     the per-call `context._guard_note` and `_attribution`. A `GuardBinding` naming a literal tool (no
     wildcard) that its guard's own `applies_to` filter misses raises `ValueError` when built.
     A policy-file reload carries unchanged bindings across (`SecurityPolicy._with_guards_of`);
     a guard may define `settings_key()` for that comparison (`QuarantineGuard` does). A guard that raises or returns no
     `GuardResult` (a coroutine is closed) refuses as `policy_indeterminate`
     (`guard_error:<id>`) when its binding enforces, whatever the policy's mode; a shadow
     binding, or an adapted guard configured `mode="warn"`, records a shadow refusal
   - 2.8 per-run resource-amplification budget, keyed by the call's `session_id` (one
     anonymous ledger when there is none) — after the gates above, so a call they refuse
     is never charged to the run's ledger (one that steps 3–7 refuse already has been)
3. Filesystem path validation. A violation is refused under `BlockStrategy.HONEYPOT` too
   (the wrapper then answers with honeypot data); only `SOFT_BLOCK` logs and proceeds.
   With `FilesystemPolicy(bind_resolved_paths=True)` a top-level str / pathlib argument is
   rebound (`_BoundCall.replace`) to the absolute path it resolved to, so later steps, the
   decision record and an approval read what the tool will open; nested values pass as given.
   Since 1.3.10 a relative path is read under the call's base directory when a door set one
   (`_base_dir`, `_path_base`), refused as `relative_path` when it is set but names none,
   and not rebound when it resolves to the place its host opens as sent (`_opened_as_sent`).
   It also reads each other form a tool may open the path in (`_other_forms`, built from
   the text as sent: `_base_dir.path_texts` and each path `file_uri_paths` names), a
   relative one under the same base; a refusal names the path as sent. A `file:` URI that
   names no single absolute path is refused, in process too, and so is any value whose
   path step 3 cannot read (a `ValueError` or `UnicodeError` from reading it): a refusal
   (`uninspectable_argument`, naming the argument), never an exception out of the call
4. Capability requirements, read from the wrapper `@Airlock` returned and the
   `__wrapped__` chain beneath it and combined, so `@requires` counts above or below
   `@Airlock`, through any decorator that keeps `__wrapped__` or copies attributes (one
   that does neither hides the wrapper). The capability policy is the resolved policy's,
   else the config's; a required capability its `require_sandbox_for` names
   (`Capability.DANGEROUS` by default) refuses (`capability_denied`) a tool not decorated
   `sandbox=True`
   - 4.5 argument leases (V0.10.29, `lease_scope.py`): each `@lease_scoped(arg=...)`
     argument (found like `@requires`, above or below `@Airlock`; its default when the call
     leaves it out) must match, with `fnmatchcase`, the target of a lease the caller holds
     in the scope's `CapabilityCapEngine` for the capability's value; a `..` segment, a NUL
     or a call with no agent id is refused. With a base directory set (a door's call,
     1.3.10) a `WRITE_FILE` target is read under it in each text `_base_dir.path_texts`
     gives, and as each path `file_uri_paths` names, and each form must match; a `~` target
     and a `file:` URI that names no single absolute path are refused there (a tool may
     write either in more than one place). Only then is
     each use metered (`check_and_use`). A refusal is `capability_denied` with
     `violation_type` `lease_scope`, and names no lease target
5. Endpoint policy validation: since 0.10.41 a scheme `EndpointPolicy.allowed_schemes` does
   not name (default `network._WEB_SCHEMES`: http, https, ws, wss, which `SSRFEgressGuard`
   shares) is refused first (`scheme_not_allowed`); then every IP a host stands for (`metadata_ip_candidates`:
   decimal, hex, octal, short and IPv6-transition forms) meets the private and metadata
   checks (`_is_private_ip` counts `100.64.0.0/10`, multicast and IPv6 site-local as private
   since 0.10.36, and `SafeURL`'s literal and post-resolution checks count site-local since
   0.10.37 and the shared space and multicast since 1.2.1, as the LAN guard does, mapped
   addresses included: four predicates, `network._is_private_ip`, `ssrf_egress_guard._blocked_reason`,
   `safe_types._resolved_ip_is_internal` and the LAN guard's `_is_lan_bound`, so a range
   added to one goes into each;
   the metadata set is `safe_types._CANONICAL_METADATA_IPS`, which `SSRFEgressGuard` reads
   too (for an allowlisted name's answer also in the IPv4-mapped, NAT64 and zoned forms,
   since 1.3.15), and the metadata host names are `safe_types._METADATA_HOSTNAMES`, which `SafeURL` and
   `supply_chain` read too), and a hostname that passes `allowed_endpoints` is then resolved
   (`resolve_hostnames`, `resolver`) and refused on an internal or missing answer; a name
   the allowlist refuses is never looked up. Since 1.2.0 the deny checks (blocked patterns,
   metadata names, the private and localhost checks) read every spelling
   `_url_host.host_spellings` gives (lower case, trailing dots dropped, NFKC and case
   folded with IDNA's dots and ignored characters, percent-decoded; `*.localhost` is
   localhost), and so do `SafeURL`'s (its private check decodes each through
   `metadata_ip_candidates`) and the MCP bridge's metadata names; allowlists match the host
   as written. `_url_host.DOTS` is the one table, shared with `shell_command_policy`. Since
   1.2.1 the deny checks also read `safe_types._transition_candidates` (the IPv4 a NAT64 or
   SIIT address carries) and `_url_host.decimal_ipv4` (a leading-zero part read as decimal,
   as macOS and Java read it); allowlists and the airgap's `allowed_private_ips` read only
   `metadata_ip_candidates`, so neither widens one. A resolver answer counts only as
   `safe_types._answer_address` reads it (canonical, IPv6 zone dropped; anything else is
   refused), and `_check_answers` serves both the rebinding check and `resolve_and_pin`. `EndpointPolicy.allowed_url_prefixes` (empty
   means no path scope) adds a last check on scheme, host, port and the path resolved by
   `_url_paths`, and refuses `%2f`, `%5c`, `\` and `%00` in the path, and a
   raw control character anywhere in the URL (0.10.36). Redirects and rebinds
   inside the tool are the airgap's, with `NetworkPolicy(block_private_ips=True)`

   Steps 2.7, 2.74, 2.75, 2.76, 3 and 5 read every argument the call passes (`_arg_walk`): positional ones
   by parameter name (`*args` under the parameter's own name; a `**kwargs` key never hides
   a same-named positional-only or `*args` value), down through mappings (every key too,
   URL objects, tuples and frozensets included), sequences, sets and mapping views, and into
   pydantic models and dataclasses the tool's author defined; memoryview reads as bytes and
   `UserString` as text. A framework's own pydantic model is walked only where the tool's
   annotations name its class (`_arg_walk.NamedModels`, which `bind_arguments` carries on
   its `BoundArguments`; models are read with `BaseModel.__iter__`, never a subclass
   override): pydantic builds one from JSON only there, and one under `Any` or `dict` is
   host state (chat history, RAG documents). `_collect_models` reads through `NewType`,
   type aliases, TypeVar bounds and nested fields; anything it cannot read, or a validator,
   names every model (fail closed), and a LangChain `InjectedToolArg` marker names none. An accepted run wrapper is not walked (one accepted only for its `AirlockContext`
   still is, apart from that context), nor is any other agent-framework object, its
   dataclasses (run contexts) included: one whose top-level package is in
   `_arg_walk.FRAMEWORK_PACKAGES` and whose defining file that framework's installed
   distribution lists in its RECORD, each listed file resolved through symlinks
   (`_arg_walk.is_framework_object`), so a look-alike package named `agents` or `mcp` is
   walked. A framework dataclass the tool's annotation lets the model write is the exception
   (1.3.14, `_arg_walk.model_wrote`): `bind_arguments(named=...)` binds it as a dict of its
   fields, so the gates and call guards read it. `_framework_state._INJECTED` lists the
   classes a framework passes to a parameter annotated with the class alone; any other
   annotation naming a framework dataclass JSON can build puts it in the tool's schema.
   Generator arguments are not walked: model JSON cannot produce one. A top-level string is
   a path by `_looks_like_path`: a path-named key, the absolute / drive-rooted / home-relative /
   traversing shape (`_is_absolute_or_escaping`, shared with the nested test), a separator,
   or a file extension; a nested one (`_looks_like_nested_path`) only by that shape or by a
   separator and a file extension, either one being enough under a path-named key, so a
   MIME type is not; bytes only under a path-named key and shaped like a path; a `file:`
   URI always, as a string or a URL object. Since 1.3.10 each of these tests reads every
   text `_base_dir.path_texts` gives (trimmed, WHATWG-prepared), so a value a host trims
   into a path is one. To step 5 a URL is any `scheme://` in any case, or a value under a
   URL-named key. Since 1.3.10 step 3 reads a string holding `://` as a path too when its
   first part (to the first `/`, and to the first `/` or `\`) names a directory or a link
   where the tool opens it (`_base_dir.names_a_local_entry`; no scheme list, a regular file
   does not count), else as a URL; where nothing can be looked in (None) the nearest key
   decides in a door with no directory, a missing or unsearchable base leaves it a URL under
   a key naming no path, and in process an unsearchable cwd leaves it a URL
   (`_nested_path_text`, `_shaped_like_a_path`). `bind_resolved_paths` passes an `http(s)`
   value as sent (`_WEB_URL`). Under a `path` role step 3 reads the argument's string, its
   bytes and its list items as paths whatever their shape, and a mapping key or an object's
   property by the nested rule under a path-named key (`ArgumentValue.in_object`).
   Input nested deeper than 32 levels, or a container that contains itself, is refused by
   whichever of those value gates reads it, in words that say so
6. Per-model-tier budget check — the tier, token count and model id come from context
   metadata (`_call_metadata`), never from the tool's arguments, which the model writes.
   The worst case is priced at `model_id`'s row (a dated snapshot, `<key>-YYYYMMDD`, at
   its model's), an unlisted or non-string model id at the table's dearest row, and no
   `model_id` at the tracker's own model. A tag that cannot be read (a tier that is not a
   string, a token count that is not an integer of at least 0) refuses as
   `budget_exceeded`. Then an approved call whose arguments changed while the approver
   decided, or whose digest no longer holds after a ledger claim, a standing grant or a
   `serialize_batch` wait, is refused (`_changed_since_approval`, layer `2:approval_binding`, and once more after 6.5 has claimed
   the call in its store, which gets the claim back; `_BoundCall`
   reads the arguments once, `approvals.read_arguments`, so a step that yields to other
   tasks calls `call.waiting()`); since 1.4.0 a
   call that collected an approval (`context._approvals`) has step 0.6 and the signed
   identity of step 2 and 2.1 checked again (`_late_ceiling_identity_refusal` for 2.1), since a person can
   take longer than a token or identity lives; then 0.7 is checked again
   - 6.5 at-most-once dispatch (V0.10.29, `effect_guard.py`, inert until the policy sets
     `effect_guard`), the last gate, so a replay meets every gate first. Keyed on the
     `tool_call_id` in context metadata (or the id `tool_call_scope` set), never an argument: a committed id returns its
     stored result without running (audited `effect="replayed"`); a `pending` / `unknown`
     one refuses as `effect_status_unknown` unless the tool is reversible; a non-reversible
     call with no id (`require_tool_call_id`), a reused id, or an irreversible call naming
     none of `target_args` is refused. A tool under an id a gate (`ToolCallGate`) recorded for
     another tool is refused (`_not_the_checked_call`; the gate names the functions its tool
     runs, `_tool_tags.runs_as`). `require_approval_for_irreversible` makes step 2
     escalate an irreversible or untagged tool
7. Execute (unnumbered in code) — Pydantic strict validation, reaching inside model,
   dataclass and TypedDict arguments passed as dicts, `*args` / `**kwargs` items annotated
   with one included (`validator._nested_strict_check`; an instance the caller already built
   is accepted as-is), then run locally or in the sandbox, inside the network airgap
   whenever a `NetworkPolicy` is set (until 0.10.28 only `allow_egress=False` was applied).
   The airgap is a per-call `ContextVar`: concurrent tasks each keep their own, nested
   airgaps intersect, and tasks the tool creates and `asyncio.to_thread` inherit it; threads
   it starts itself, subprocesses and raw `_socket` sockets are outside it. It checks
   connect, `sendto` / `sendmsg`, `getaddrinfo` and the `gethostbyname*` / `gethostbyaddr` /
   `getnameinfo` lookups, asyncio's included; a host allowlist admits only the addresses
   its own lookups of a listed host returned in that call, and refuses an empty host (this
   machine); `block_dns` lets a forward lookup of an IP literal through (it asks no DNS
   server); `block_private_ips` refuses an internal address at connect and `sendto`, a name
   passed to `connect` resolved first, whatever the allowlist admitted (`allowed_private_ips`
   exempts); a Unix-domain socket meets only `allow_egress=False`. Sandbox mode validates in
   the parent (`validate_sandbox_args`) before dispatch, so both paths fail the same way, and a
   tool that raises in the sandbox gets the answer it gets locally; a sandbox that fails is
   refused as `sandbox_error`. E2B, Docker and Modal run one payload (`generate_execution_code`)
   whose outcome comes back as JSON: never unpickle anything a sandbox printed. A tool that
   raises `nested_runs.RunBudgetExhausted` (a `nested_run()` or `spend_turn()` the run tree's
   ContextVar budget has no room for) returns `run_budget_exhausted` to the agent that
   called it; one the root set `hard_stop` on is raised on after its audit record
8. `_post_execution` — when `sanitize_output` is on, sanitize output via
   `_sanitize_tool_output` (a string is masked and truncated; a dict, list, tuple, set or
   frozenset is masked value by value, keys included, and keeps its type, masked keys that
   collide getting a ` (2)` suffix, and since 0.10.36 a string of 8+ characters under a key
   ending with a `sanitizer._SECRET_LABEL` label masked whole (`_labelled_secret`), since
   value-by-value reading never sees the key (page cursors such as `nextPageToken` are
   excluded, `_PAGE_CURSOR_WORDS`; a PASSWORD or BEARER_TOKEN detection's span is the value
   alone, `_LABELLED_TYPES`, so the label stays; since 0.10.38 `AirlockConfig.known_secrets`
   and the values of `known_secret_env` variables, prepared once per call by
   `sanitizer._config_known_secrets`, are masked as PASSWORD wherever they appear exactly,
   URL- or base64-encoded, with `mask_secrets` on; their detections carry no value); an MCP
   tool result (a pydantic model with `content` and
   `structured_content` / `structuredContent`) is rebuilt with `model_copy`, its text
   blocks, structured content and `_meta` masked (`_mask_mcp_result`); any other object,
   top-level or nested, is returned as-is and its detections reported as not masked, or
   refused as `output_unreadable` under `withhold_unmaskable_output`; with
   `strip_hidden_html` each string loses its hidden HTML (`hidden_html.py`) before it is
   masked; numbers no detector matches
   unread, bytes decoded and each value's first 100,000 characters read, a value whose
   `str()` raises reported as unreadable; a result too deep to
   rebuild is refused as `output_unreadable`, after the tool ran) → the tool-output trust
   guard, when `AirlockConfig(output_trust_guard=...)` sets one (V0.10.29, `_output_checked`, inside
   `_guard_result`, so each streamed value is checked as it is produced): its `on_flag`
   returns a flagged output enveloped, refuses it as `output_untrusted`, or halts the run and
   refuses it as `run_halted`; `None` is not checked, and a container rebuilt around a
   deferred value keeps its shape (the guard's `tool_poisoning` verdict, since 0.10.38: two
   different cues in one text, one of them a marker; the server-card check and scan-tools'
   SCAN002 read the same detectors; since 0.10.39 every pattern reads each
   `_text_fold._lenient_forms` form, and `hidden_characters`, a marker, reads the raw
   text) → audit log (`result_preview`
   masked like `args_preview`, whatever `sanitize_output` says; an argument whose `repr()` raises
   (`audit._safe_repr`) or a result whose `str()` raises is previewed as `<TypeName>`, since an
   exception there would escape a call that already ran) → mark untrusted output
   (when the resolved policy sets `reauth_on_untrusted_reinvocation`) → reconcile actual vs
   estimated cost against the resolved policy's budget (it records nothing on the
   `CostTracker`). A deferred result (a generator, a coroutine a sync tool returns, a lazy
   iterator or async iterator that is not a context manager, a database cursor included)
   is wrapped instead (`_guard_result`, `_guard_stream` and its siblings), and so is one
   inside a returned dict, list, tuple, set, pydantic model or dataclass
   (`_guard_nested_deferred` rebuilds them around it: `model_copy`, a shallow copy): its body runs after the call returns, so each step
   re-enters the call's airgap and context and each value is sanitized as it is produced;
   the call's audit record, written at return, counts none of its items, and a refusal
   raised while it runs is audited as a block before it reaches the consumer. A deferred
   result that is the tool's own body raises `ArgumentsChangedError` at its first step when
   its arguments changed after the call returned (1.3.14, `_own_body_check`), if a gate or
   the decision record had read them

**Decision record** (V0.10.29, off by default): with
`AirlockConfig(decision_log=DecisionLog(path))` set, the wrapper writes each call's `decision`
entry after `_pre_execution`, refused calls included, before the tool can run, and an
`outcome` entry naming its `record_hash` after
(`_decide` / `_settle` in `core.py`; the async path awaits both through `asyncio.to_thread`).
An admitted call whose entry cannot be written is refused as `policy_indeterminate`, and so is
one whose arguments changed during the write (1.3.14, `_held_arguments.HeldArguments`, outcome
and rule `arguments_changed`, which halts no run; without a value gate or a matched approval only
JSON is compared, `_json_part`, and `BoundArguments.not_compared`, the host's parameters and the
run wrapper, never is): any new wait between the last gate and the tool must compare them too.
The async sandbox serializes the call before its thread hop for the same reason. The
entry's `layer` is `context._refused_at`, which every refusal return in `_pre_execution`
sets: a new gate's return must set it too, or `tests/test_decision_record_0_10_29.py` fails.

**Shadow mode** (0.13.0): under `SecurityPolicy(enforcement="shadow")` every refusal return
from step 2 on is wrapped in `if not self._shadowed(func_name, context, resolved_policy, X):`;
`_shadowed` records `{layer, block_reason, rule_id, policy_layer}` on
`context._shadow_refusals`, clears `_refused_at` and lets the next gate run, except
`_NEVER_SHADOWED_STEPS` (0 to 1, 2.1, 2.3, 3, 4, 4.5, 5 and 6.5: the run's protections and
the config's own gates), `_NEVER_SHADOWED_LAYERS` (`2:approval_binding`),
`_NEVER_SHADOWED_REASONS`, `_NEVER_SHADOWED_RULES` (a changed frozen policy, a resolver
that failed), `_NEVER_SHADOWED_POLICIES` (a delegation chain's own refusal, `DelegationCeiling`),
`_UNDECIDABLE` (unreadable input: `deny_uninspectable` / `uninspectable_argument` in a
verdict, violation type or rule; since 1.4.0 a shell command the policy could not read at all,
`ShellCommandDecision.unreadable`: an `_Unreadable` raise, a reader failure, a URL host no
reading can decide, or such a part `_unreadable_part` finds after a refusal (only under
shadow mode, `evaluate(shadow=True)`, within the `_Work` budget, which counts what is read
and grows with the line: a read-past scan that steps over substitutions to the end bash
gives them (`_SpanReader`) and reads their text, places heredocs and reads their bodies as
bash does, and reads an unsure text a second way too (`_Walk.unsure_reading`, bash 3.2's
span ends and unsure heredocs as commands), and raises `_Unreadable` on a construct bash 5.3,
bash 3.2, dash and zsh read differently (a heredoc left due, `EOF)`, `_comment_is_text`, an
unpaired paren in `${`, `_GROUP_CODE`, `_qualifier_runs`, `=(`, a zsh range,
any `((` command bar `for ((` and `_Arithmetic` texts, `_SUBSCRIPT_SPLITS`), a read-past walk, `_Walk.read_past`, of the
text as written and of each shell's text where it differs (1.3.11's `_JOINED_BASH` and
`_JOINED_DASH`, `_read_on_reads`), that reads
on into what a stopped command launches and counts a script the line feeds a shell on stdin
(`_StdinScript`, raised again as `_Unreadable` by `_Walk._command` on a fed line, and raised
by a bare `_Starter` and by parallel, at, batch and crontab reading stdin,
`_parallel_fed_files` (a `--retry-failed` joblog too, whatever parallel's reader refused
first) / `_queue_files`, `crontab -e` included, and on any line when one of
those files is a process substitution, `_SubstitutedScript`; a heredoc delimiter
written with `$'...'` or `$"..."` makes the read-past scan unsure, since dash ends it
elsewhere; a shell ssh opens, `_runs_through_ssh`, stays
plain) or reads from a descriptor or a process substitution
(`_feeds_a_script`), a shell's `-c` program a substitution builds, fed or not
(`_Walk._refuse_built_program`), eval, trap or alias run on what a command printed unless
it is one of `_SHELL_SETUP_PRINTERS` (`_Walk._refuse_evaluated_output`), a value the shell
evaluates again that holds a command
(`_Walk._runs_values`), eval's text and a `!` git alias's line, each command 1.3.14 decides on its own
(`_read_on_commands`: add a new reader there too), and the whole earlier lines
before a line it cannot split), which step 2.77
gives the rule id `shell_command:uninspectable_argument` unless the host's own
`unreadable_host` decides) and a step-2 denial of a tool `_would_escalate` (step 2
denies before it weighs the escalation). `_shadowed`'s test is `_shadow_waives` (1.4.0):
step 2.77 reads it before it returns a deny and, when the policy names an approver
(`_names_approver`: not the `_DeferToHost` object a door installs, which `_stand_in` records by
identity), asks it (`_resolve_escalation`) about a refusal shadow mode would waive, as about an
`ask` verdict, recording the refusal with `_note_shadowed` only on a grant (a denial is an
enforced refusal). A new shadowable gate uses the same wrapper; the
decision-record test's regex reads it. The gates' `on_blocked` calls are held while
`_pre_execution`'s own code runs (`_HeldCallbacks.holding()`: active, on the owning thread,
not yet released; `_drive` / `_drive_async` clear `active` while an approver decides, so a
call the approver makes reports at once) and released after through
`_invoke_callback_now`, tagged `info["shadow"] = True` for a shadowed refusal. A gate
configured to warn (`ToolArgSinkGuard`, `SequenceGuard`, `ActionContradictionGate`,
`AmplificationBudget`) records its finding through `_record_warning` / `_shadow_guard`;
`SequenceGuard.record_and_check` and `ActionContradictionGate.check_action` return the
violation in warn mode for this. The entries reach the
audit record (`shadow_refusals`, through `_attribution`) and the decision entry
(`verdict: "warn"`).

**`on_blocked` info** (0.17.0): `_safe_invoke_callback` adds the caller's `agent_id` and
`session_id` (`_with_identity`, from the call's context the wrapper's `_identity_scope`
cell holds) to every info dict, and `_release_held` adds `block_reason` (a shadowed
refusal's own, else that of the refusal `_pre_execution` returned); a result refused after
the tool ran calls `on_blocked` with `after_run: True`. `_identity_scope` also takes the
framework call id `tool_call_scope` set and clears the scope for the call's duration, so a
guarded call inside the tool does not inherit it. A quarantine (`_NEVER_SHADOWED_GUARD_RULES`)
is enforced under shadow mode.

**Attribution** (0.12.0): `Airlock._attribution(context)` builds four fields every
`audit_logger.log(` call site passes and `_decision_details` mirrors (each only when set, so a
call with none keeps its old record bytes and decision hash): `approvals` (one entry per
approval fact, collected on `context._approvals` by `_admitted_without_asking`,
`_read_approval` and `_read_verdict`: an approver's verdict `grant` / `deny` / `timeout` /
`indeterminate`, the name its answer gave and the `args_digest` it saw, a ledger claim or a
standing grant), `tool_origin` and `tool_definition_digest` (host context metadata first,
through `_call_metadata`, else what `MCPAirlock(tool_origin=)`, `secure_tool` and
`create_secure_mcp_server(pin_guard=)` set), and `delegation_chain`
(`context._delegation_agents`, set by `DelegationLease._child_context` and shared like
`_ceiling`). A new `audit_logger.log(` site passes them too.

The order is defense-in-depth — kill switch → startup hooks → token audience → halt latch →
ghost arguments → policy (and the 2.1–2.8 gates) → filesystem → capability and leases →
network → budget → at-most-once dispatch → strict validation and sandbox at execute. Most
guard layers trace to a named advisory; the kill switch, the startup-hook check and the
budgets are operational controls.

<!-- END AUTO-MANAGED -->

<!-- AUTO-MANAGED: conventions -->
## Module-Specific Conventions

- **Decorator entrypoint.** `@Airlock()` wraps a function with the full layer stack and
  preserves `__signature__` / `__annotations__` so framework introspection still works.
- **Caller identity.** `STRICT_POLICY` requires an agent identity: a run wrapper passed as
  the first positional argument (`ContextExtractor.run_wrapper` decides; the tool's own
  model or dataclass counts only when the context it carries is an `AirlockContext`, and a
  bare `AirlockContext` passed as the first argument is not read), or
  `with AirlockContext(agent_id=...)` around the call (`_caller_identity` in `core.py`).
- **Context propagation.** `contextvars`-backed `AirlockContext`; `get_current_context()` is
  available inside the wrapped tool, and a policy may be a callable over that context for
  per-tenant / per-workspace rules.
- **A stream's cleanup can run inside any other code.** The garbage collector closes an
  abandoned half-read guarded stream wherever it runs, and `_call_scope` then opens and closes
  an airgap on that thread. So `network._patch_lock` is an `RLock`, the section it guards can
  be entered again part-way, and nothing on that path logs (structlog's `PrintLogger` writes
  under a plain `Lock`): keep all three (`tests/test_network_patch_reentry.py`).
- **A new `BlockReason`** (`self_heal.py`) fails `test_every_block_reason_is_covered` until
  `tests/test_fix_hints_0_10_25.py` has a `_REFUSALS` row whose call is refused with it
  (each row is checked for the `AIRLOCK_BLOCK` prefix and non-empty `fix_hints`), or lists
  it in `_NOT_ON_THE_CALL_PATH` with a reason. `OUTPUT_REFUSED` (0.17.0) is raised after the
  tool ran, by `output_policy`.
- **Deny-by-default, in detail.** Unknown tier, unregistered manifest and unpinned spec
  revision fail closed, and so does an input shape a guard cannot read, such as a list where
  a string was expected: it is refused rather than skipped (see `mcp_spec/CLAUDE.md`). The
  core value-reading gates, when one of them is on (`_reads_argument_values`), refuse input
  too deep or self-containing to read, and a resolver that returns no policy refuses the
  call.
- **Path deny lists.** In `SafePathValidator` only the entries of `PERSISTENCE_DENY_PATTERNS`
  and `AGENT_CONFIG_DENY_PATTERNS` match whatever the case (`_CASELESS_PATTERNS`); the older
  ones stay case-sensitive, or `SYSTEM` would refuse a file named `system`. An
  `AGENT_CONFIG_DENY_PATTERNS` entry with a directory in it starts with a dot, or with `*/`
  when its first directory has a plain name (`*/AppData/...`, `*/Library/Application
  Support/...`): the writers' check cuts an entry at each `/`, and a cut at a plain name
  held a project's own directory of that name (`cp -r assets AppData/`). A
  `_SECRET_AGENT_CONFIG` entry starts with a dot: `read_deny` meets globs with globs, and a
  plain-named entry met `cat *` (goose's Windows path there broke 73 tests).
  A new door host's file joins the list, and its MCP file `_SECRET_AGENT_CONFIG` too
  (`tests/test_agent_config_door_hosts_1_3_5.py` fails until it does). It and
  `FilesystemPolicy` also match the path with each component's trailing dots and spaces
  dropped (`filesystem._fold_trailing_dots`), and since 1.3.5 in every spelling a file
  system opens as the same file: `safe_types._opened_forms` (separators collapsed, `.`
  dropped, `filesystem._windows_form` dropping an NTFS stream suffix, and
  `filesystem.short_name_forms` reading each 8.3 short name as each listed name it may
  stand for; past `_MAX_SHORT_FORMS` the path is refused as `SHORT_NAME_LIMIT`); the shell's
  read and write checks read the same forms within the line's budget, and
  `shell_command_policy._holds_nul` refuses a line or argv holding a NUL character.
  `DEFAULT_PATH_DENY_PATTERNS` guards `SafePath`
  arguments (step 7); step 3 reads only `FilesystemPolicy.deny_patterns`, empty by default.
- **Preset surfaces** (0.13.0). Every `@preset` declares
  `surface=` (`call`, `output`, `manifest`, `spawn`, `transport`, `config`, `policy`) and
  either `attaches=True` (a `call` preset returning a `PresetBundle`: its dict plus
  `to_guards()` / `attach(policy)`) or a `use_instead` saying where it plugs in;
  `tests/presets/test_preset_surfaces_0_13_0.py` fails on an unclassified preset and checks
  each `bundle['key']` a pointer names. `build_preset` is the only way the YAML loader, packs
  and policy files reach a factory (registry names only, args bound to the signature).
  `docs/presets/attach.md` is generated (`scripts/gen_preset_surfaces.py --write`).
- **Guard + preset pairs.** `mcp_spec/` guards come in three shapes (see
  `mcp_spec/CLAUDE.md`); a guard's preset factory, usually `*_defaults()`, lives in
  `policy_presets.py`. Register it with `@preset` **and** list it in
  `policy_presets.__all__`, and any `policy_presets.<name>` named in README or `docs/` must
  resolve to a registered factory (`tests/presets/test_registry_parity.py`). An
  unregistered preset never shows up in `list_active()`. Many guards are re-exported from
  the package root (`agent_airlock.__all__`); `mcp_spec/__init__.py` exports no per-CVE
  guard — its `__all__` is the protocol surface only.
  `npm_oidc_publish_window_guard_defaults()` builds a lookup that makes registry requests at
  call time: since 0.10.37 its release-age check is on by default
  (`DEFAULT_MIN_RELEASE_AGE_HOURS`, 168), `min_release_age_hours=None` turns it off, and a
  test that builds a guard from it passes a stub `release_time_lookup` or that None. Since
  0.19.0 it also refuses non-registry sources and, with a `RegistryLookup`, npm dependencies
  from outside a registry (`refuse_non_registry_*`, `allowed_source_hosts`; the guard keys
  are in `_OIDC_GUARD_ARGS`), and builds the OSV malware lookup alongside it (`malware_lookup="off"` stops
  it, and logs `oidc_publish_window_malware_lookup_off` once when `"osv"` builds none), and
  `airlock run` (`cli/run.py` `_package_refusal`) runs every `OIDCPublishWindowGuard` the
  policy binds, whatever its `tools`, or the preset's, over the server command before
  `Popen`, reading it through `_innermost_argvs` and `install_specs` as the guard does (no
  launcher table of its own); since 0.19.3 a command that fetches nothing is judged by the
  installed packages it runs (`installed_owners`, `judge_installed` on each, `_installed_refusal`);
  `--no-package-check` skips both.
- **Declarative presets.** `presets/*.yaml` use a restricted YAML dialect
  (`schema_version: 1`) that `preset_loader` parses without PyYAML. Every `factory:` value,
  even on an `enabled: false` entry, must name a preset registered in
  `policy_presets.list_active()` — `tests/presets/test_ox_mcp_yaml.py` checks this against
  every file under `presets/`, not just the one it's named for.
- **No silent config no-ops, in detail.** A stored `AirlockConfig` field that nothing applies
  must be listed in `config._NOT_APPLIED` (field name → what to use instead), or documented
  in its field comment as a carrier for a named consumer (`credential_scopes` →
  `MCPProxyConfig(tool_scopes=...)` is the one such field), so
  `_warn_on_settings_not_applied` emits a `FutureWarning` when it's set away from its
  default. `FutureWarning`, because Python hides `DeprecationWarning` outside `__main__`.
  The map is empty since 1.0.0 removed the six it listed and `strict_mode`; a removed
  `[airlock]` key is named, with its replacement, in `config._REMOVED_KEYS` (the TOML
  error) a removed variable in `_REMOVED_ENV` (refused while set) or `_IGNORED_ENV` (warned about, it
  never changed anything). Two `SecurityPolicy`
  fields are carriers too:
  `stdio_mode`, applied by `validate_stdio_command` / `launch_from_manifest` /
  `MCPProxyGuard.validate_stdio_spawn` given `policy=`, and `trace_redaction`, by
  `OTelAuditExporter(policy=)`. Nothing read either before 0.10.36.
- **Dated snapshots.** Pricing tables, advisory blast-radius data and redaction patterns
  ship as dated files under `data/` and `fixtures/`; a refresh is a new dated file, not an
  edit to the old one, plus a repoint of the one constant naming the current file
  (`grep -rnE '_20[0-9]{2}_[0-9]{2}[^"]*\.(json|txt)"' src/agent_airlock`; the grep also
  lists the kept June pricing loader and one preset's provenance path). Superseded
  snapshots stay in `data/`: the 2026-06 pricing one with a loader, the 2026-09 one without,
  and the 2026-05-11 OIDC blast list, superseded in 0.10.28 by a snapshot copied from
  GHSA-g7cv-rxg3-hmpx. The malware advisory snapshot is the exception: `scripts/refresh_malware_blast.py`
  writes `data/malware_blast_<YYYY_MM_DD>.json` and `load_malware_blast_snapshot` reads the
  newest by name, so a refresh adds a file and repoints nothing; delete the previous one
  only after the new one has shipped, and never one a test or fixture loads by name
  (`grep -rnE 'malware_blast_[0-9_]+\.json' tests` lists them, comments included).
  `cost_tracking.DEFAULT_PRICING` is the undated in-process fallback, so a price refresh
  edits it too; `tests/test_budget_pricing_0_10_24.py` fails when it lacks a model the
  current snapshot prices.
- **Exceptions with other bases on purpose.** Pre-v0.5.1 exceptions keep their `Exception` /
  `ValueError` bases (`exceptions.py` docstring), and so do later families:
  `OversightDeniedError` / `OversightTimeoutError`, `OpenAPIDriftViolation`,
  `HandleRejection`, `PolicyEscalation` and the `mcp_spec` `ValueError` family (`oauth`,
  `transport` and the 2026-07-28 spec validators); `SequenceViolation` /
  `ActionContradictionViolation` subclass `PolicyViolation` by design. So
  `except AirlockError` does not catch `PolicyViolation`, `PathValidationError` and the
  like (`grep -rnE 'class \w+\((ValueError|TypeError|RuntimeError|TimeoutError|Exception|PolicyViolation)\)' src/agent_airlock`
  lists the candidates); do not rebase any of them in a patch release.
- **A new `SensitiveDataType`** joins these by hand: `PATTERNS` (a test checks it),
  `DEFAULT_MASK_CONFIG`, `_types_to_mask`
  and, for a secret, `argument_secret_guard.DEFAULT_ARGUMENT_SECRET_TYPES`
  (`test_a_new_type_joins_every_list`). `docs/distribution/listing.json` states the count
  (`tests/test_marketplace_metadata.py`), so it moves in the same PR.
- **Logger names.** `from .._log import structlog` one package down; `core.py` alone uses the
  bare root name (`tests/test_tooling_honesty_0_10_28.py` checks every `get_logger` call). In
  `src/` the shim is the only module that imports `structlog`.
- **Forbidden-pattern greps.** `mcp_spec/manifest_only_mode.py` and (0.16.0) `cli/run.py`
  (`airlock run`, which starts the MCP server after the stdio command guard) are the only
  `subprocess` importers in `src/`, and neither uses `shell=True`; the `shell=True` grep hits in
  `capabilities.py`, `tool_arg_sink_guard.py`, `policy_presets.py` (docstrings) and
  `cli/doctor.py` (its detection rules) are text, not calls.
- **New text-pattern checks** (injected directives, dangerous shell shapes) extend
  `_risky_text.py` so the skill scanner, the computer-use guard and the memory-write gate
  agree; `policy_engines` imports `cedarpy` / `cel-python` inside the function and refuses
  when the extra is missing.
- **Also by name** — `airlock attest` receipts (identity plus assume/guarantee
  `LayerContract`; HMAC signers with a 32-byte floor and, since 0.11.0, `MLDSASigner` /
  `MLDSAVerifier`, which verifies with the public key alone; `verify_envelope(require="all")`
  needs every configured verifier's signature; the CLI has no default key, so no key flag
  exits 2, and malformed input exits 1 with `FAIL:`; nothing on the call path builds them); `SandboxPool` of single-use sandboxes, one pool per E2B key, timeout
  and pool size, hiding cold starts; `vaccinate()` monkeypatching third-party `@tool`
  decorators; honeypot deception returning plausible fake success.
- New modules follow the layered structure: validation → policy → execution → sanitization.
  Keep security-relevant decisions observable via structured logging.

- A change to a security control gets two independent reviews before commit: a bug and bypass
  review, and a fail-open hunt. Each reviewer gets the diff and files, never the author's
  conclusions, and must be able to run code. Check each finding against the code; fix it with a
  regression test that fails on the pre-fix commit. Stop at three review rounds per PR; later
  findings go to the next release.
- `shell_command_defaults()` and the install-call preset return settings bundles (`PresetBundle`),
  not guard objects; `PolicyFile.policy` is a property.
- Fetch and record the primary spec text (Agent Skills, MCP Apps, AP2) before writing checks against
  that surface; read the installed SDK's signature before coding against it (`cursor=` versus
  `params=`).
- `openssl genpkey` writes ML-DSA keys `cryptography` cannot load; add `-provparam
  ml-dsa.output_formats=seed-only`.

<!-- END AUTO-MANAGED -->

<!-- AUTO-MANAGED: dependencies -->
## Key Dependencies

**External: Pydantic only** (root `CLAUDE.md`). Anything from an
extra (`e2b`, `redis`, `cryptography`, framework SDKs) is imported inside the function that
needs it, behind `try/except ImportError`: an entry point raises an error that names the
extra to install, and an availability probe returns False so its caller refuses —
`pip install -e ".[sandbox]"` for E2B Firecracker micro-VM execution, `pip install -e
.[redis]"` for the distributed rate limiter, `".[cedar]"` and `".[cel]"` (0.17.0, both in
`[all]` and `[dev]`) for `policy_engines`, `".[crypto]"` for Ed25519 receipt keys. `structlog` is the exception: `_log.py` tries it
once at import and falls back to the stdlib shim instead of raising.

**Enforced by `bare-install`:** `check_core_deps.py` fails on a new core dependency, its
import step fails on a module-level import of an extra in the modules it loads (the package
root, `audit`, `policy_presets` and what they import: about three fifths of the package, not
`sequence_guard`, `action_contradiction_gate`, `sandbox`, `cli/` or most of
`integrations/`), and since 0.10.26 `check_bare_imports.py` imports every module under the
package, so such an import anywhere fails there.

<!-- END AUTO-MANAGED -->

<!-- MANUAL -->
## Notes

Add module-specific notes here — this section is never auto-modified.

<!-- END MANUAL -->
