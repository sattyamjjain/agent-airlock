# Module: integrations

<!-- AUTO-MANAGED: module-description -->
## Purpose

Adapters that put `@Airlock` in front of third-party agent SDKs' tools and normalise vendor
tool-call payloads, plus helpers that sit beside them: the Managed Agents tool gate (reviews
session events, wraps nothing) and Outcomes-rubric gate (`managed_agents_outcomes_guard`),
Messages API task budgets, Claude runtime hooks, model-tier classification (`model_tier`),
commerce caps, log redaction, an IDE-scanner bridge, a Cloudflare Mesh header probe
(`cloudflare_mesh_probe`) and a LangChain `tool_call_id` fixture migration
(`lc_040_fixture_migration`). The FastMCP integration lives in `../mcp/` (with `cimd.py`
and the `claude -p --permission-prompt-tool` server, `permission_prompt.py`) and framework
vaccination in `../vaccine.py`; neither imports from here.

<!-- END AUTO-MANAGED -->

<!-- AUTO-MANAGED: architecture -->
## Module Architecture

- **Walkers** (`crewai`, `pydantic_ai`, `google_adk`, `anthropic_claude_agent_sdk`) take an
  agent, find its tools, and replace in place the callable the framework actually invokes,
  which is not always the obvious attribute: PydanticAI runs
  `tool.function_schema.function`, and a CrewAI `@tool` runs `func`, not `_run`. Prove
  interception with a stub that mirrors the SDK's real call path. Every walker is idempotent
  per tool: a shim carries `_tool_proxy.GUARDED_MARKER` with every setting its `Airlock` was
  built from (`mark_guarded(shim, policy[, config, sandbox])`), and a walk skips a tool whose
  call path carries the same settings (`already_guarded`; `guarded_with` asks without
  warning). Other settings get a second layer and a `UserWarning`, so nothing either wrap
  asked for is dropped: until the 0.10.28 review only the policy was compared, and a
  LangChain re-wrap asking for a sandbox or masking was skipped. Pass a new walker's every
  `Airlock` argument to both, and the callable the shim wraps as `mark_guarded(...,
  beneath=forward)`: a stack records every layer's settings, and a walk that finds its own
  in any layer leaves it alone. Until 0.10.29 only the outermost was read, so an agent or
  crew wrapped twice with different settings grew a layer on every run, each wrap's
  run-time walk finding the other's outside its own. `crewai` double-wrapped until 0.10.25 (`Task(agent=a)` shares the
  agent's `tools` list and `wrap_crew` walks it twice), the other walkers until 0.10.28; use
  the marker in a new walker. Tools that appear at run time are walked too: `pydantic_ai`
  follows wrapper, combined and dynamic toolsets and wraps the agent's `_get_toolset`, and
  `crewai` hooks `Crew._prepare_tools`, `Crew.copy` and `Agent._add_skill_loader_tool`. A
  PydanticAI MCP or external toolset has no local function to wrap and gets a warning
  (`warn_on_unwrappable`), not a guard; an output function (`output_type=[fn]`) is guarded
  through its output processor's `_function_schema.function`. `pydantic_ai_approvals`
  (V0.10.29) turns an escalation into pydantic-ai's `ApprovalRequired` under
  `defer_escalations=True` (a shim outside the `Airlock`, reading the call's `RunContext`,
  or for a `tool_plain` tool the run's, which the run toolset hands over), records a
  resumed approval in the policy's `approval_ledger` for step 2 to claim, and logs the calls
  pydantic-ai rejects before any tool runs (`unknown_tool`, `unavailable_tool`). The Claude SDK adapter's
  `wrap_tools` returns guarded copies instead (only `wrap_agent` mutates in place), so wrap
  before `create_sdk_mcp_server`, which keeps its own references. `anthropic` and
  `openai_guardrails` are the older decorator style (`AirlockGuardrails.wrap_agent` adds only
  the PII `OutputGuardrail`: the policy applies per call through `secure_tool`, since an SDK
  input guardrail runs once per run, before any tool is chosen); `langchain` rewrites a tool's `func` /
  `coroutine` / `_run` / `_arun` through `named_tool_proxy`, so async calls are guarded too
  and policy lists match the tool's `name` (both since 0.10.28). `smolagents_wrapper` runs
  caller-supplied `PolicyBundle` guards and never builds an `Airlock`. The `gpt5_5_*` /
  `gemini3_*` shape adapters normalise vendor payloads. `langgraph` (V0.10.29) is not a
  walker: `airlock_wrap_tool_call` / `airlock_awrap_tool_call` are ToolNode `wrap_tool_call`
  hooks (and `airlock_middleware` a `create_agent` middleware) that run each call through an
  `Airlock` built from `tool.tool_call_schema` (`_spread`, reusing
  `_claude_sdk_tools._schema_fields`), whose body is the node's `execute`; a refusal or an
  unknown tool is an error `ToolMessage`. `_Gate` caches that `Airlock` by tool name, kind
  and schema digest, never by the tool object (0.18.3): `ToolSearchMiddleware`'s dispatch
  mode hands every call a fresh `model_copy`, and an `id(tool)` key built one per call and
  kept each copy alive. An entry is reused only when the stored schema is the call's or equal
  to it; a schema `json.dumps` cannot key is checked and never cached. `InterruptApprovals` puts an escalation to
  `interrupt()` and admits the resumed call only on an HMAC token over its re-derived
  binding (thread, `checkpoint_ns`, `checkpoint_map`, tool call id, args digest), spent once
  from a ledger outside the checkpoint store. `langgraph_toolnode_compat` only unwraps
  ToolNode output, and `model_armor`'s `ModelArmorScanner` is called by the user, never by
  `@Airlock`; neither wraps tools. `openai_agents` (0.10.29) wraps no tool either:
  it approves a paused run's interruptions into the policy's `approval_ledger`, wraps the
  SDK's own `Agent.as_tool` invoker in a nested run of the budget (each model call a turn,
  through `RunHooks.on_llm_start`), and maps a halted run to a tool guardrail's
  `raise_exception`. The digest it records is of the SDK's own `prepare_arguments`, bound
  to the tool's signature: the model's JSON leaves defaults out, the call does not.
  `litellm_guardrail` (0.16.0) is not a tool wrapper: `AirlockGuardrail` is a LiteLLM
  `CustomGuardrail` on `pre_mcp_call` that decides each MCP `tools/call` through
  `doors.engine.DecisionEngine` against the schema LiteLLM passes (`mcp_input_schema`),
  returns changed arguments as `modified_arguments` (so a call the checks would strip bare
  is refused), and raises `GuardrailRaisedException` to refuse. It imports without LiteLLM
  and refuses to be built without it.
- **`agt` (1.4.0) is a policy backend, not an adapter.** `AirlockPolicyBackend` implements the
  Agent Governance Toolkit's `ExternalPolicyBackend` protocol (`name`,
  `evaluate(context) -> BackendDecision`) for `PolicyEvaluator.add_backend()`
  (`agent_os.policies`) and decides each evaluation through `ToolCallGate`
  (`defer_to_host=False`) against each tool's input JSON Schema, built at construction as
  the engine builds it (`engine._tool`), so a contract the check cannot build (an
  uncompilable `pattern`) raises then, as does a key that is not a string anywhere in it.
  A function, a class or any other non-mapping is refused as a contract, the error naming
  it: a schema made from one drops validators, format types (`SafePath`, `HttpUrl`), roles
  and `@requires`, and a class becomes all-`Any` (both 1.4.0 reviews). A policy with an
  `effect_guard` is refused at build, and each call whose policy has one at step 2
  (`policy_resolver_error`, then the backend's `agt_effect_guard`) before step 6.5 could
  store the engine's stand-in under its call id: `_BackendEngine` (`ToolCallGate(
  engine_type=)`) checks in `_resolve`, which the proxy asks for every call, a policy given
  as is included. Never wrap the resolver for this: a wrapped `PolicyFile` is no longer read
  one load per check (`doors.engine._reads_one_load`). The check raises only inside the
  backend's check, so a refusal's halt reads the policy's `RunGuard`. Its `ToolCallGate` is built with
  `sees_declarations=False` (`data_flow_policy` refused, `capability_policy` warned, as a
  door: no tool function ever reaches it) and `ecma_patterns=True` (a `pattern` read as a
  door reads it). A call is decided in the run of the `AirlockContext` around the
  evaluation (the toolkit's context names no session); every engine deny halts it as the
  `RunGuard` says (`ToolCallGate.halt_on_refusal`, idempotent, so a refusal before step 2
  resolved a policy halts too), a honeypot's `door_not_admitted` as a refusal with no
  reason (only an `irreversible_tools` match halts: the answer hides which refusal it
  was); `agt_not_a_tool_call` halts as `policy_violation` (`_engine_hooks._HALTS_AS`), and
  the `door_not_admitted` record halts nothing (`record(halts=False)`).
  It reads `tool_name`, `tool_args` or `arguments` (both present must be the same JSON
  value, `_same_arguments`: Python's `==` equates `1` and `True`, and `0.0` and `-0.0`)
  and `action_type` (absent or `tool_call`); never the context's `agent_id`. Every refusal
  the engine did not audit is recorded through `ToolCallGate.record` (rules `agt_*`, and
  `door_not_admitted`, a honeypot's answer), its log line unable to raise and its tool name
  read apart from the record; an exception is a deny through `allowed=False` alone, `error`
  left empty (before toolkit #2992 an errored backend was skipped), and a call the gates
  would change is denied, since the evaluator drops `raw_result`, before the run counts it:
  `_BackendEngine._placed` reads every config's ghost arguments as `BLOCK` (always a
  copy; the host's config is untouched, and `_BackendEngine.check` copies it again when a
  field of the host's config changed, `_settings` by identity), and `_resolve` refuses a
  value a `mask`-mode `argument_secret_guard` would mask (`_would_mask`, the guard's own
  `evaluate` on the call's arguments less the contract's `secret_ok` ones, set in
  `_CHECKING`) and a config whose filesystem policy sets `bind_resolved_paths` (also
  refused at build). Arguments that are not a JSON value (`_not_json`: the engine compares
  sent and received as JSON) are refused before the check. The refusal after an allow carrying
  `updated_arguments` stays as a backstop, after the engine's not-blocked "checked, not
  run" record. `require_run=True` refuses a call `ToolCallGate.host_run()` finds no run for
  (`agt_no_run`), and each `_OUTPUT_SETTINGS` and `_EXECUTION_SETTINGS` field set away
  from its default (`_set_away`; `e2b_api_key` read from `E2B_API_KEY` does not count)
  warns at build, since no result reaches the backend and it never runs the tool. A new
  `SecurityPolicy` or `AirlockConfig` field fails `TestEveryFieldIsClassified` until the
  stub test's `_POLICY_FIELDS` / `_CONFIG_FIELDS` name it applied, warned or refused. The toolkit's evaluator asks a
  backend only when no YAML rule matches and asks only the first one (5.0.0 source); a
  kernel's `pre_execute` and `LangGraphKernel.before_tool_call` hand it a tool call's
  arguments when the host calls them, while the toolkit's own integrations do not (a
  wrapped graph asks per node, CrewAI's crew at kickoff with no tool name, the Agent
  Framework middleware per run with no tool name, OpenAI Agents' run hook with `{}`). The
  real-SDK test pins each; its CI entry installs `langgraph`.
  `BackendDecision` is imported when the backend is built (`AgtMissingError`, `[agt]`); the
  toolkit is in `_NOT_FRAMEWORK_ADAPTERS`, not the README count, and not in
  `_FRAMEWORK_DISTRIBUTIONS`.
- **`haystack` and `semantic_kernel` (0.18.0) wrap no tool.** `AirlockToolHooks` sets
  Haystack's Agent `before_tool` / `after_tool` hooks (Haystack 3.0 removed `ToolInvoker`);
  `AirlockKernelFilter` is a Semantic Kernel auto function invocation filter, and
  `register(kernel, every_function=True)` adds a function invocation filter that dedupes
  against the first. Both decide through `ToolCallGate`. Extras `[haystack]` and
  `[semantic-kernel]` are not in `[all]` (semantic-kernel pins `pydantic<2.14` and
  `mcp<2.0`). Neither SDK is in `_arg_walk._FRAMEWORK_DISTRIBUTIONS`, on purpose: it would
  stop the walk of Haystack dataclasses such as `Document` passed to `@Airlock` tools.
- **`@Airlock` enforces only the signature it is handed.** Re-tag a tool with
  `_tool_proxy.named_tool_proxy`, which carries the tool's signature (annotations resolved)
  and is async when the tool is; pass framework-injected context parameters as
  `relaxed_params`, as `pydantic_ai._run_context_params` does for a `RunContext`;
  `google_adk` predates the proxy and relaxes ADK's with its own `_relax_injected_params`.
  A Claude SDK `SdkMcpTool` handler takes one `args` dict, so `_claude_sdk_tools` builds the
  signature from its `input_schema` instead and spreads the dict into it; the per-field
  contract (strict types, ghost arguments) would otherwise see one opaque parameter. Test
  every walker with a
  wrong-typed and a ghost argument through the SDK's real call path; async handling is
  pinned once, in `tests/integrations/test_tool_proxy.py`.
- **`claude_managed_agents` reviews, it does not wrap.** A Managed Agents built-in tool runs
  in Anthropic's container; the client sees a call before it runs only when the tool is
  `always_ask`. `ManagedAgentToolGate.review()` checks, in order, the kill switch, that the
  tool is known (an MCP tool by its allowlisted `(server, tool)` pair), `allowed_tools`, the
  input (`RemotePathPolicy`: lexical `normpath` / `commonpath`, never `realpath`; `~`,
  `$var`, `\`, NUL and non-strings refused; `glob` patterns checked on their static prefix
  and full path; `web_fetch` through `validate_endpoint`; `bash` refused unless a
  `command_check` returns True), then `policy.check`; a check that raises refuses.
  `ToolUseDecision.confirmation` is the `user.tool_confirmation` to send (`result`
  allow / deny, `deny_message` = `refusal_text`, capped) and is None for an event the server
  already allowed, which logs `managed_agent_tool_not_enforced` with `enforced=False`.
  `build_agent_toolset()` lists every toolset tool under `always_ask`;
  `check_agent_toolset()` refuses `auto` / `always_allow`, the API's bare-toolset default
  and an unpinned toolset type, and passes `custom` entries (the client runs those: guard
  them with `@Airlock`). The deny message reaches the model, so it carries the refusal's
  error and hints, never its metadata.
- **The Messages adapter's schema is the contract.** `anthropic.ToolRegistry` builds each
  `input_schema` from resolved type hints through `TypeAdapter(TypedDict)`, so `int` is
  `integer`, a `Literal` an `enum`, an `Optional` an `anyOf`, a nested model lands in
  `$defs`, and `additionalProperties` is false unless the tool takes `**kwargs`; an
  annotation that cannot be resolved, or a positional-only parameter, raises `AirlockError`
  at registration. `process_tool_use` returns `is_error: True` for a refusal
  (`refusal_text`), an unknown tool, unreadable input, a tool that raised (its message stays
  in the log) and an async tool on the sync path (closed, never run);
  `aprocess_tool_use` / `aprocess_message_tools` await. The `anthropic` package is never
  imported: blocks are read by attribute or key.
- **`claude_task_budget`** builds the `output_config.task_budget` object the Messages API
  reads: `{"type": "tokens", "total": N[, "remaining": M]}`, `total` at least
  `MIN_TASK_BUDGET_TOKENS`, `InvalidTaskBudgetError` for anything the API would reject,
  `TaskBudgetExhausted` only under `soft=False` (a client-side stop; the API has no hard
  mode). `CostTracker.to_task_budget` and the SDK adapter's `task_budget_request_kit`
  delegate to it. Not the Managed Agents session budget, a dollar cap set at session
  creation.
- **`google_adk_plugin` (0.10.29) wraps no tool.** `AirlockAdkPlugin.__new__` builds a
  subclass on the installed ADK's `BasePlugin` (once per base), since ADK's `App` validates
  `isinstance` and its plugin manager `getattr`s every callback. When nothing around the run
  names a `session_id`, it names each invocation's run
  (`AirlockContext(session_id="adk-invocation:<id>")`, set in `before_run_callback` and
  unset in `after_run_callback` or `on_run_error_callback`) and drops that run's entries
  through `SecurityPolicy.reset_run`; a run the host named is left to the host. ADK
  reports a non-abort `CancelledError` to no hook (google/adk-python#7770), so `close()` and the
  guards' `max_sessions` LRUs are the backstop; test a hook ordering ADK cannot be made to
  produce on demand with a runner stand-in that calls the hooks as `_exec_with_plugin` does, and
  the rest on ADK's own `Runner` (`tests/integrations/real_sdk/test_google_adk_plugin.py`, 0.20.0).
  ADK's `FunctionTool` drops undeclared argument keys before the guarded callable, so a ghost
  argument through ADK is dropped, never refused or audited.
- **Hook adapters** (0.15.0, `strands_agents`, `microsoft_agent_framework`) wrap no tool.
  A Strands hook provider (`AirlockStrandsHooks`, a duck-typed `HookProvider`) and Agent
  Framework function middleware (`AirlockFunctionMiddleware`, built on the installed
  `FunctionMiddleware` by the `__new__` trick `google_adk_plugin` uses, since the framework
  categorises middleware by `isinstance`) see every call, MCP tools included, and decide it
  through `_engine_hooks.ToolCallGate`: a `doors.engine.DecisionEngine` built with
  `keep_audit_path=True` (the config's audit path; no state directory is created) and
  `defer_to_host=False` unless the adapter can ask a person (Strands' `on_ask="interrupt"`),
  so an escalation with no approver is refused and audited as a refusal rather than
  recorded as a provisional grant. The tool's own JSON Schema is the contract (a key it
  does not name is a ghost argument); a schema the adapter cannot read (`None`) refuses.
  An async path decides through `ToolCallGate.acheck`, never `to_thread(gate.check, ...)`: it
  refuses a call whose live arguments changed while the thread decided (1.3.14).
  `ToolCallGate.record` audits what the engine's record does not show: a refusal the engine
  never saw, a result withheld after the tool ran, a person's answer (approver
  `strands-interrupt`). Strands binds an approval to the input digest it asked about (a
  call changed while it waited is refused), keeps one run across an interrupt or a hook's
  `resume` (`reset_run` only at a terminal end, a resolver asked with the run's context),
  and masks a result's `content`, `structuredContent` and `metadata`. Agent Framework masks
  a text item's text and `additional_properties` and any other item through its own
  `to_dict` / `from_dict` (a `data` item's base64 left as is); it coerces arguments (lax
  pydantic) before any middleware runs, and keeps an MCP tool's `CallToolResult` as an
  unmasked host payload: the docs page says both. Order matters: Strands runs before-tool
  callbacks in registration order and Agent Framework runs middleware outside in, so the
  adapter goes after (inside) anything that changes a call. Real-SDK tests drive both
  through a scripted model or chat client (`tests/integrations/real_sdk/`).
- **`adapters/`** holds the commerce adapters, which satisfy the `CommerceAdapter` Protocol in
  `agent_commerce_caps.py` (contract in `docs/adapters.md`). **`scanners/`** defines a
  `Scanner` Protocol and registry; nothing under `src/` registers a scanner.
- **Exports.** `__init__.py` imports nothing, and its `__all__` is a partial list, not an
  index. The package root imports several modules here eagerly
  (`grep -n 'from .integrations' src/agent_airlock/__init__.py`), and they pull in
  `_claude_sdk_tools`, `_tool_proxy`, `claude_task_budget` and `pydantic_ai_approvals`; the
  rest (`anthropic`, `langchain`, `langgraph`, `openai_agents`, `openai_guardrails`,
  `google_adk_plugin`, `model_armor`, the shape adapters, ...) load only when
  a test imports them. A module-level SDK import anywhere here fails the `bare-install`
  job, which imports every module (`scripts/check_bare_imports.py`, 0.10.26).

<!-- END AUTO-MANAGED -->

<!-- AUTO-MANAGED: conventions -->
## Module-Specific Conventions

- **SDK imports are function-local** — none is at module level. CI's `test` job installs
  `.[dev,redis,mcp,crypto]`. That brings no agent SDK, but `[mcp]`'s FastMCP pulls in
  `opentelemetry-api` on the 4.x line CI resolves to (the 2.x line the pin also allows does
  not), so `claude_auto_memory`'s OTel span path runs in CI. `bare-install` imports every
  module.
- **Missing SDK.** Each walker raises a `<X>MissingError(AirlockError)` built from a module
  `_INSTALL_HINT` that names the `agent-airlock[<extra>]` to install. Its `_maybe_check_sdk`
  imports the SDK only when `type(obj).__module__` belongs to it — local stubs never trigger
  the import — and warns on versions outside `SUPPORTED_*_VERSIONS` (the Claude SDK adapter
  does both in a module-level `_check_sdk`, shared with `wrap_tools`). `langchain` differs:
  one entry point returns the tool unwrapped when `langchain_core` is missing, another
  raises `ImportError`. So do the adapters that wrap no tool: `google_adk_plugin` raises
  `GoogleADKMissingError`, and `langgraph`, which has no extra, raises a plain `ImportError`
  when a helper runs without the SDK. `openai_agents` and `openai_guardrails` read the SDK
  only through `_agents_sdk.agents_sdk()` / `agents_module()` (0.19.0, the
  `[openai-agents]` extra, `openai-agents>=0.24.0,<1.0`): a missing SDK, an installed 1.x
  (pre-releases included; 1.x, in alpha on GitHub and not on PyPI as of 2026-12-12, moves
  the package to `openai_agents`) or an unreadable version
  is a plain `ImportError` naming what to install, raised before anything is imported. A new
  import of `agents` goes through that module too. No 1.x adapter until 1.0 is on PyPI
  (`kb/decisions/2026-12-12-openai-agents-1x-waits-for-pypi.md`; the design is on the kb's
  framework-adapters page).
- **`claude_auto_memory`'s signing key has a 32-byte floor** (0.11.0): `AIRLOCK_MEMORY_HMAC_KEY`
  shorter than 32 bytes, UTF-8 encoded, raises `MemoryProvenanceError` with a `reason` naming the
  floor, never the key; until then any non-empty value signed and verified entries.
- **`claude_auto_memory` refuses a tenant id that is not one directory under `/memory/`.**
  `_require_tenant_id` raises `AutoMemoryTenantIdError` at `AutoMemoryAccessPolicy`
  construction, in `consolidate_memory`, and again in `_check_scope`, because the dataclass is
  mutable. `consolidate_memory` also refuses a path outside the tenant's root. Memory paths
  are read percent-decoded too (up to `_MAX_DECODE_ROUNDS`), and an encoded `/` or `\` is
  refused.
- **A setting nothing reads warns, then goes.** The SDK adapter's `managed_audit` /
  `auto_memory_policy`, `SecureAnthropicClient(auto_process_tools=...)` and
  `audit_managed_agent_invocation` (with `ManagedAgentsAuditConfig` and
  `ManagedAgentSession`) each warned with a `FutureWarning` and were removed in 1.0.0; the
  three exceptions that function raised still import, and nothing raises them. The rule is
  `config._NOT_APPLIED`'s: a setting that quietly does nothing reads as protection. Apply a
  new field, or warn when it is set and deprecate it.
- **Typing and lint.** mypy runs with no SDK installed, so each imported SDK needs an
  `ignore_missing_imports` entry in `pyproject.toml`; the `disallow_untyped_calls = false`
  override for `integrations.langchain` is load-bearing. The ruff `ARG001`/`ARG002` ignore
  exists for callback-interface signatures;
  `ruff check --isolated --select ARG src/agent_airlock/integrations/` lists what it hides.
- **Tests** live in `tests/integrations/test_<module>*.py`, with these exceptions:
  `langchain` / `anthropic` / `openai_guardrails` in `tests/test_new_features.py` (and
  `tests/integrations/test_openai_guardrails.py`), `_claude_sdk_tools` in
  `tests/integrations/test_anthropic_claude_agent_sdk_tools.py`, the 0.10.28 adapter pins in
  `tests/test_adapters_0_10_28.py`, Model
  Armor in `tests/test_model_armor_integration.py`, `agent_commerce_caps` also in
  `tests/capability_caps/`, and the 0.10.25 contract pins in
  `tests/test_anthropic_contracts_0_10_25.py` (Messages adapter, SDK tools, auto-memory,
  the gate) and `tests/test_crewai_double_wrap_0_10_25.py`. `tests/live/` drives the
  Messages, Agent SDK and Managed Agents paths against the real API (`AIRLOCK_LIVE=1`; the
  default `addopts` ignore it).
  Drive adapters with stub objects instead of installing the SDK; simulate a missing SDK by
  setting its `sys.modules` entry to `None`, and fake an installed one with stub modules,
  seeding the parent of a dotted package (`google`) as well. A real-SDK test goes under
  `tests/integrations/real_sdk/` and into the matrix of CI's `integrations` job (0.15.0),
  which installs that SDK and fails on a skip; the `test` job installs no agent SDK.
- **A new framework adapter** also needs a row in `_ADAPTER_SHIPPED_MODULES`
  (`tests/test_readme_framework_claims.py`, kept by hand), the module named in the README's
  `Adapter-shipped (N)` paragraph with N bumped, and its doc page added to the `mkdocs.yml`
  nav by hand — only `docs/benchmarks/` has a nav gate. A framework not yet in
  `_arg_walk._FRAMEWORK_DISTRIBUTIONS` needs its top-level package and distribution names
  there too: `is_framework_object` verifies a class against that distribution's RECORD, and
  without the entry the value gates walk the framework's run-context dataclasses and
  `ContextExtractor.run_wrapper` does not take them as a run wrapper. A run context that is a
  dataclass the framework passes by its annotation needs its class in
  `_framework_state._INJECTED` too (1.3.14), or it is read as an argument the model wrote.

<!-- END AUTO-MANAGED -->

<!-- AUTO-MANAGED: dependencies -->
## Key Dependencies

**External:** `claude_agent_sdk`, `crewai`, `pydantic_ai`, `google.adk`, `google.cloud`
(Model Armor), `strands` (`[strands]`), `agent_framework` (`[agent-framework]`, 0.15.0)
and `agent_os` (`[agt]`, 1.4.0) each have a pyproject extra; `langchain_core` and `opentelemetry` have no
extra of their own (`opentelemetry-api` arrives transitively through `[mcp]`'s FastMCP).
`anthropic` and `smolagents` are never imported: those modules use duck typing,
`importlib.util.find_spec` or `importlib.metadata` probes instead. `langgraph` (`interrupt`),
`langchain` (`AgentMiddleware`) and `langchain_core.messages` (`ToolMessage`) are imported
inside `langgraph.py`'s functions only. The OpenAI Agents SDK is
imported only through `importlib.import_module`: inside `AirlockGuardrails.wrap_agent`, to
build a real `OutputGuardrail` (the PII check), and by `openai_agents._sdk()` when
one of its helpers is called.
The grep hits for `from anthropic import` and `from agents import` in this tree are
`Usage:` docstrings; the one real lazy `import anthropic` in the package is
`sandbox_backend.ManagedSandboxBackend.is_available`.

**Internal:** `.._log` and `..exceptions` almost everywhere; `..core` / `..policy` wherever
an `Airlock` is built (the decorator-style adapters import them as `agent_airlock.*`), and
`..core` again in `claude_managed_agents` for `PATH_PARAM_NAMES` / `URL_PARAM_NAMES`;
`..self_heal` in the modules that render a refusal for a model (`anthropic`,
`_claude_sdk_tools`, `claude_managed_agents`, `langgraph`, `openai_agents`); `..approvals`
in the three approval paths (`langgraph`, `openai_agents`, `pydantic_ai_approvals`),
`.._arg_walk` in those last two and `_tool_proxy`, `..context` in `openai_agents` and
`google_adk_plugin`, `..nested_runs` in `openai_agents`; `..filesystem`,
`..kill_switch.registry` and `..network` only in `claude_managed_agents`, whose `..observability`
import is function-local; `..sanitizer` and `..config` in a few modules each, `..capabilities` in
`model_tier` (`grep -rnE 'from (\.\.|agent_airlock\.)[a-z_]+' src/agent_airlock/integrations/*.py`
recounts). `../policy_presets.py` imports from here only inside preset factories. Sibling
imports are acyclic (`grep -rn '^\s*from \.[a-z_]' src/agent_airlock/integrations/`).

<!-- END AUTO-MANAGED -->

<!-- MANUAL -->
## Notes

Add module-specific notes here — this section is never auto-modified.

<!-- END MANUAL -->
