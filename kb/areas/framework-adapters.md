---
owners: [Sattyam Jain]
last_verified: 2026-12-12
---
# Framework adapters

Adapters put Airlock's decision in front of the tools an agent framework runs: LangChain
and LangGraph, PydanticAI, the OpenAI Agents SDK, the Anthropic Messages API and Claude
Agent SDK, CrewAI, Google ADK, smolagents, Strands, Microsoft Agent Framework, Haystack,
Semantic Kernel, agno, DSPy, LlamaIndex, the LiteLLM proxy, and FastMCP servers, plus a
policy backend for Microsoft's Agent Governance Toolkit. This page
holds the rulings, reasons and traps. How each adapter works, module by module, is in
`src/agent_airlock/integrations/CLAUDE.md` ("Module Architecture"); read it before
changing an adapter.

## Two kinds of adapter

- **Walkers** (PydanticAI, CrewAI, Google ADK, Claude Agent SDK, LangChain, and FastMCP's
  decorator) replace the callable the framework really invokes with one guarded by
  `@Airlock`. That callable is not always the obvious attribute: PydanticAI runs
  `tool.function_schema.function`, a CrewAI `@tool` runs `func`. Until 0.10.9 the walkers
  replaced an attribute the framework never called, so calls bypassed Airlock.
- **Engine adapters** decide each call through the doors' `DecisionEngine`
  (`_engine_hooks.ToolCallGate`, 0.15.0). Strands, Agent Framework, Haystack, Semantic
  Kernel and agno use the framework's hook, filter or middleware and wrap no tool, so they
  see MCP tools and built-ins too. DSPy and LlamaIndex hand back guarded tool copies. The
  LiteLLM guardrail calls the engine on each MCP `tools/call`, and the Agent Governance
  Toolkit backend (1.4.0) on each evaluation its `PolicyEvaluator` hands it. For all of
  them the tool's own JSON Schema is the contract: a key it does not name is a ghost
  argument. The `ToolCallGate` adapters read a `pattern` there as pydantic does only, as in
  1.3.9 (a Python tool's schema is pydantic's own), an MCP server's schema they hand on
  (Strands' hooks, Agno's MCP toolkit, Haystack's `MCPTool`, DSPy's `Tool.from_mcp_tool`)
  included, until 1.4.0 reads those as ECMA-262; the LiteLLM guardrail and the Agent
  Governance Toolkit backend, like the doors, also read it as ECMA-262
  ([why](../decisions/2026-12-21-door-patterns-read-as-ecma-262.md)). An async one
  uses `ToolCallGate.acheck`, which refuses arguments changed while the check ran (1.3.14).
- **The rest** fit neither shape. LangGraph's ToolNode hooks and `create_agent` middleware
  build an `@Airlock` from each tool's `tool_call_schema`. The OpenAI Agents adapter and
  `google_adk_plugin` wrap no tool (approvals, run budgets, run naming). smolagents runs
  caller-supplied guards and never builds an `Airlock`. The Managed Agents
  `ManagedAgentToolGate` and the Model Armor scanner are called by the user.

The doors themselves (`airlock serve`, hooks, gateways other than LiteLLM, the
`permission-prompt` server in `mcp/permission_prompt.py`) are on the
[doors page](doors.md).

## What ships and how it is tested (2026-12-12, release 0.19.2)

| Framework | Module | Extra, in `[all]`? | Real SDK in CI |
|---|---|---|---|
| FastMCP | `mcp/__init__.py` | `[mcp]`, yes | `test` job installs `[mcp]` |
| LangChain, LangGraph | `langchain.py`, `langgraph.py`, `langgraph_toolnode_compat.py` | none | `langchain` entry |
| PydanticAI | `pydantic_ai.py`, `pydantic_ai_approvals.py` | `[pydantic-ai]`, yes | yes |
| OpenAI Agents SDK | `openai_agents.py`, `openai_guardrails.py` | `[openai-agents]`, yes | yes |
| Anthropic Messages | `anthropic.py` | none | `anthropic` entry |
| Claude Agent SDK | `anthropic_claude_agent_sdk.py` | `[claude-agent]`, yes | yes |
| CrewAI | `crewai.py` | `[crewai]`, no | yes |
| Google ADK | `google_adk.py`, `google_adk_plugin.py` | `[google-adk]`, yes | yes, walker and plugin |
| smolagents | `smolagents_wrapper.py` | none | yes |
| Strands | `strands_agents.py` | `[strands]`, no | yes |
| Microsoft Agent Framework | `microsoft_agent_framework.py` | `[agent-framework]`, no | yes |
| Haystack | `haystack.py` | `[haystack]`, no | yes |
| Semantic Kernel | `semantic_kernel.py` | `[semantic-kernel]`, no | yes |
| agno, DSPy, LlamaIndex | `agno.py`, `dspy.py`, `llamaindex.py` | own extras, no | yes |
| LiteLLM proxy | `litellm_guardrail.py` | none (`litellm[proxy]`) | yes |
| Agent Governance Toolkit (1.4.0) | `agt.py` | `[agt]`, no | yes, its evaluators and its LangGraph kernel |

No real-SDK test in CI, a known limit: the Managed Agents gate (only `tests/live/`, which
spends API credit), the Gemini 3 and GPT-5.5 payload shape adapters (no SDK; the real shape
comes from a paid model call) and Model Armor (Google Cloud credentials)
([why](../decisions/2026-12-12-adapters-without-real-sdk-ci-known-limit.md)). `google_adk_plugin`
runs on ADK's own `Runner` with ADK's `MockModel`
([why](../decisions/2026-12-12-adk-plugin-on-the-real-runner.md)). The README's "Adapter-shipped (23) modules for 19
frameworks" line is gated by `_ADAPTER_SHIPPED_MODULES` in
`tests/test_readme_framework_claims.py`.

## Real-SDK tests are the proof

- Every adapter whose SDK runs locally is tested against it in CI's `integrations` job, one
  entry per SDK at the newest release its pin allows; the step fails on any skip
  ([why](../decisions/2026-12-06-adapters-tested-against-real-sdks.md)). The four that need
  a paid key or cloud credentials are the recorded exception above. A new adapter's
  real-SDK test joins the matrix in the same PR. Layout and the no-skip step are in
  `tests/CLAUDE.md` ("Key Dependencies").
- The job is not a required check
  ([why](../decisions/2026-12-06-integrations-job-not-required.md)). A PR runs it only when it
  changes an adapter or the call path they run through; `main` and the nightly run always do
  ([why](../decisions/2026-12-20-ci-runner-budget.md)). A red entry after an
  upstream release means: look at that SDK and fix the adapter. Do not skip the test and do
  not make the job required.
- Stub tests do not count as proof. LangChain and openai-agents got real entries in 0.18.3
  because their stub suites never ran Airlock under the real SDKs. Introspection does not
  count either: PydanticAI 2.43.0 looked fine by introspection, and only a real run showed
  the replaced `tool.function` was never called.
- A version goes into an adapter's `SUPPORTED_*_VERSIONS` tuple only after a real run.
  Older entries stay when the extra stops installing them, because they record what was
  verified. A version outside the tuple warns; it does not fail. Sattyam's standing rule
  is "always the latest": supported versions move to the newest release.

## Versions, floors and extras

- `[pydantic-ai]` requires `pydantic-ai>=2.80.0` for CVE-2026-148142
  ([why](../decisions/2026-12-11-pydantic-ai-floor-2-80.md)). Verified: 2.71.0, 2.80.0,
  2.81.0, 2.84.0 (the last two needed no adapter change).
- `[openai-agents]` is `openai-agents>=0.24.0,<1.0`; an installed 1.x raises an
  `ImportError` that says what to install. Do not port to the v1 API
  ([why](../decisions/2026-12-11-openai-agents-capped-below-1.md)), and add no 1.x adapter
  until openai-agents 1.0 is on PyPI
  ([why](../decisions/2026-12-12-openai-agents-1x-waits-for-pypi.md)). Every import of the
  SDK goes through `integrations/_agents_sdk.py`.
- **openai-agents 1.x, when 1.0 is on PyPI.** 1.x is in alpha on GitHub (not on PyPI) as of
  2026-12-12. Read from alpha.6: it imports as `openai_agents`; the SDK is
  `openai_agents.codex`, an embedded Codex engine, with the 0.x API under
  `openai_agents.classic`. Every `FunctionTool` (`@function_tool`, `Agent.as_tool`,
  `mcp_tools()`) has policy slots the engine runs in order: `input_transform`, approval,
  `input_guardrail`, the handler, `output_transform`, `output_guardrail`. The adapter
  would return copies with Airlock in `input_guardrail` (decided through `ToolCallGate`;
  a guardrail can refuse a call but not change it, so a call the gates would change is
  refused) and `output_transform` (mask the text). Never replace the handler: the SDK
  reads an MCP tool's Guardian binding and an agent tool's provider binding from it.
  `DecisionEngine` does not see the run's halt latch, so the adapter reads `run.halted`.
  The engine's own tools (shell, file changes, Code Mode `exec`) bypass those slots; their
  hook is `Agent.hooks` (`Hook(event="PreToolUse", on_failure="block")` or
  `Hook.mcp_tool()`). `RunHooks.on_tool_start` only observes. The SDK's offline harness,
  `openai_agents.codex.testing.mock_responses`, drives a real run with no key. Packaging:
  its own module and extra (`[openai-agents-v1]`, floor from the first PyPI release's real
  run), out of `[all]`, since both lines are the one `openai-agents` distribution. A
  prototype that passed 15 real-SDK tests on alpha.6 is kept outside the repository as the starting point.
- `[mcp]` is `mcp>=1.30.0,!=2.0.*,!=2.1.*` and `fastmcp>=2.0,<5.0` (0.10.28,
  CVE-2026-116684: the SDK's bearer auth accepted a token issued for another resource
  server). FastMCP 2.x and 3.x resolve to mcp 1.30.0; CI resolves mcp 2.x with FastMCP 4.x.
- `crewai` is out of `[all]` ([why](../decisions/2026-12-06-crewai-out-of-all-extra.md)).
  `semantic-kernel` is out because it pins `pydantic<2.14` and `mcp<2.0` (still true on
  1.48.0). Strands, Agent Framework, agno, DSPy, LlamaIndex, Haystack and `[agt]` are out
  of `[all]` too and install by name
  ([why](../decisions/2026-12-13-all-extra-keeps-its-framework-list.md)).
- Other floors are recorded in each extra's comment in `pyproject.toml`.

## Rules every adapter keeps

- **SDK imports are function-local.** A missing SDK raises an error naming the extra to
  install; `bare-install` imports every module. The one exception is
  `wrap_langchain_tool`, which returns the tool unwrapped with a warning when
  `langchain_core` is missing (LangChain cannot run it then). Do not copy that pattern.
- **Escalations.** An adapter that cannot ask a person refuses an escalation and audits it
  as a refusal; an approval binds to the exact input shown; an unreadable schema refuses
  ([why](../decisions/2026-12-06-adapter-without-approver-refuses-escalation.md)). The
  adapter writes its own audit record for what the engine never saw: a refusal before the
  engine ran, a result withheld after the tool ran, a person's answer.
- **Mask everything the framework hands back.** The 0.15.0 and 0.18.0 reviews found raw
  fields in Strands MCP `structuredContent` and `metadata`, Agent Framework non-text items
  (a URI content item holding an email), and Semantic Kernel metadata. Haystack must
  handle a message holding several results. What an adapter cannot read or mask is
  withheld, not passed raw.
- **PydanticAI 2.x final output** is masked through `Agent.output_validator`, keeping its
  type; output that no longer validates after masking is withheld
  ([why](../decisions/2026-12-06-pydantic-ai-output-withheld-if-unmaskable.md)).
- **Airlock never adds arguments.** A test pins that `AirlockRunToolset.call_tool` hands
  the wrapped toolset the same `tool_args` object, so Airlock never becomes "a
  WrapperToolset that adds arguments", the shape CVE-2026-148142 was about.
- **Order.** `@Airlock` sits closest to the function (the "Golden Rule" in
  `docs/COMPATIBILITY.md`); smolagents stacks `@tool` on `@Airlock()`. A hook or
  middleware adapter goes after (inside) anything that changes a call: Strands runs
  before-tool hooks in registration order, Agent Framework runs middleware outside in.
- **Idempotent wrapping.** A walker skips a tool already guarded with the same settings
  and adds a layer, with a warning, for different ones. Since 0.10.28 the marker records
  every setting, not only the policy. Detail in the integrations `CLAUDE.md`.

## Framework-specific traps

- **Agent Framework** converts arguments before any middleware sees them (`"2"` becomes
  `2`, unknown keys dropped), so strict type checking there catches only values it cannot
  convert. It also keeps an MCP tool's whole `CallToolResult` as an unmasked host payload.
  Both are documented on `docs/integrations/microsoft-agent-framework.md`; the adapter
  cannot fix them.
- **Semantic Kernel:** a parameter hidden from the model used to reach the function if the
  model sent it anyway; fixed in 0.18.0. SK 1.48.0 also refuses it itself, so the test
  accepts either refusal as long as the tool did not run.
- **LangChain `ToolSearchMiddleware`** (langchain 1.6.0): Airlock checks a searched tool
  like any other, in bind and dispatch mode and in either middleware order. An allowlist
  must name `tool_search`. A callable catalog that returns tools not registered on the
  agent is refused, unless an outer middleware supplies `request.tool` with
  `airlock_middleware` after it. LangChain's own docs say "Hiding a tool is not access
  control", so never treat deferred loading as a control. Detail:
  `docs/integrations/langgraph.md`.
- **LangGraph gate cache** is keyed by tool name, async-ness and schema digest, never by
  `id(tool)`. Dispatch mode hands each call a fresh `model_copy`, and an `id` key grew
  without bound until 0.18.3.
- **OpenAI Agents SDK:** `AirlockGuardrails.wrap_agent` adds only the PII
  `OutputGuardrail`, no input guardrail. An SDK input guardrail runs once per run, before
  any tool is chosen, so the policy applies per call through `secure_tool`. Do not "add" an
  input guardrail.
- **LiteLLM:** configuration errors must subclass `AirlockError`
  (`GuardrailConfigError`). LiteLLM catches `ValueError` and `TypeError` from a
  guardrail's constructor and starts the proxy without the guardrail. LiteLLM also ignores
  an empty `modified_arguments`, so a call the checks would strip bare is refused.
- **Claude Agent SDK:** from Python 3.11 the SDK advertises a `typing_extensions.TypedDict`
  schema with no properties (upstream quirk, open as of 2026-11). The adapter builds the
  signature from the tool's `input_schema` instead.
- **Managed Agents:** the harness tool names match `agent_toolset_20260401` since 0.10.25.
  Older notes saying they did not are stale.
- **Google ADK drops a ghost argument before Airlock sees it.** `FunctionTool` passes the
  callable only the keys it declares (google-adk 2.16.1), so a key the model invented is
  dropped, never refused or audited, even under `unknown_args=BLOCK`; the real-SDK test pins
  it ([why](../decisions/2026-12-12-adk-plugin-on-the-real-runner.md)). The walker builds
  `Airlock(policy=...)` with `DEFAULT_CONFIG`, read from the environment once at import, so
  `AIRLOCK_UNKNOWN_ARGS` counts only when set before the process imports `agent_airlock`.
  ADK's own argument validation is an experimental flag, off by default, so a wrong-typed
  value reaches Airlock and is refused.
- **Agent Governance Toolkit** ([why it ships](../decisions/2026-12-20-agt-backend-ships.md)).
  Its evaluator asks a backend only when no YAML rule matches, so a YAML allow rule
  switches the argument checks off for that tool; only the first registered backend is
  ever asked; and once one is registered the YAML default action no longer applies. Two
  kernel methods hand the evaluator a tool call's arguments when the host calls them: a
  kernel's `pre_execute` (its input's `tool_args` only) and
  `LangGraphKernel.before_tool_call`, which nothing in the toolkit calls. The toolkit's own
  integrations do not: a graph the LangGraph kernel wraps asks only about its nodes
  (refused, and once a YAML rule admits them its `ToolNode` runs tool calls unasked),
  CrewAI's wrapped crew asks at kickoff with no tool name, the Agent Framework middleware
  asks per run with no tool name, and the OpenAI Agents run hook hands on `{}`. Contracts
  are JSON Schemas only, built when the backend is built (an uncompilable `pattern` or a
  key that is not a string raises then): a function's or a class's validators, format
  types, roles and `@requires` do not survive a schema. The check reads `oneOf` as `anyOf`
  and refuses `5.0` for an `integer`; a nested object with no `properties` takes any key.
  A policy with an `effect_guard` is refused (at build, or per call from a resolver): the
  backend never runs the tool, so it has no result to store; each call's policy is read
  again, a policy given as is included. A `PolicyFile` stays the engine's own source, read
  one load per check (the effect-guard check sits in `_BackendEngine._resolve`, never in a
  resolver wrapper). A contract is read as a door reads it: a
  `pattern` as ECMA-262 and pydantic, `data_flow_policy` refused, `capability_policy` not
  applied; a call is decided in the run of the `AirlockContext` around the evaluation, and
  every refusal halts it as the `RunGuard` says, whatever step made it
  ([why](../decisions/2026-12-26-agt-backend-reads-contracts-as-a-door.md)). The backend denies a call the
  gates would change, since the evaluator drops `raw_result`, and before the run counts it
  ([why](../decisions/2026-12-26-agt-backend-refuses-before-the-run-counts.md)): its
  engine reads every config's ghost arguments as `BLOCK` on a copy (`_placed`, made again
  when the host changes a field of the config it gave), refuses at the policy check a
  value a `mask`-mode `argument_secret_guard` would mask (the `secret_ok` arguments left
  out, as step 2.76 leaves them), refuses a config that sets `bind_resolved_paths` (at
  build, and per call from a policy file's table) and arguments that are not a JSON value;
  the refusal after an allow with changed arguments stays as a backstop. Its deny
  never rests on `BackendDecision.error`; each output setting and each execution setting
  (the airgap, the sandbox) set away from its default warns at build (`_OUTPUT_SETTINGS`,
  `_EXECUTION_SETTINGS`), and `_POLICY_FIELDS` / `_CONFIG_FIELDS` in the stub test hold
  every field to applied, warned or refused, so a new field fails until it is classified;
  and it does not read the context's `agent_id`
  ([open question](../open-questions.md)). Where no run of its agent is visible
  (`AsyncPolicyEvaluator.evaluate`'s executor thread, a thread the host starts, a context
  naming another agent) a call is decided in no run: the halt latch, loop history and
  delegation ceiling do not apply. `require_run=True` refuses it (`agt_no_run`), and
  `asyncio.to_thread` with `evaluate_sync` carries the run. `govern()` runs a different
  engine and never asks it. Not an agent framework, so it is in `_NOT_FRAMEWORK_ADAPTERS`, not
  the README count, and needs no `_FRAMEWORK_DISTRIBUTIONS` entry (no toolkit object reaches a
  guarded tool).
- **Haystack and Semantic Kernel** are deliberately absent from
  `_arg_walk._FRAMEWORK_DISTRIBUTIONS`: listing them would stop the walk of Haystack
  dataclasses such as `Document` passed to `@Airlock` tools. Every other new framework
  needs an entry there.

## FastMCP layer

- A refused call raises FastMCP's `ToolError` (since 0.10.18), so the client gets an error
  result whatever the tool's return type.
- `create_secure_mcp_server(pin_guard=)` checks the server's own tools at startup and on
  every `tools/list` and `tools/call`. On FastMCP 2.x it reads tools through `get_tools`;
  until 0.10.33 it raised `AttributeError` there. A call is checked against the definition
  FastMCP will run: the version named in `_meta.fastmcp.version` (read as FastMCP reads it,
  a non-empty string; any other value there is refused, since a proxied tool forwards it
  raw), an app tool by its hashed name, a tool `ToolInjectionMiddleware` answers with. A
  name it cannot look up is refused. FastMCP 3 before `fastmcp-slim` 3.4.3 shows middleware
  no version, so there every version of a name has to match the pin.
- `MCPAirlock(tool_origin=)` and `secure_tool` set the audit record's tool origin
  (`mcp:<server name>`); see the [output and audit page](output-audit-telemetry.md).
- mcp 2.x has `next_cursor` and no `nextCursor`; FastMCP 4 adds a warning shim for the old
  name. mcp 2.3.0 moved its protocol types into a separate `mcp-types` distribution, so
  `_FRAMEWORK_DISTRIBUTIONS` lists `mcp_types`. A long-lived local environment (mcp
  1.26.0) hid that break; only CI caught it.

## Claims and examples

- A framework is claimed only when a module handles its glue. The marketplace listing once
  claimed AutoGen and LlamaIndex adapters that were only examples (contradiction 9 in the
  2026-12-06 gap report). `_EXAMPLE_ONLY_FRAMEWORKS` is empty today. Claims rules are on
  the [claims page](claims-docs-and-standards.md).
- AutoGen has no example and no claim since 0.15.0
  ([why](../decisions/2026-12-06-retire-autogen-example.md)).
- As of 2026-12-12, `examples/` has no script for agno, DSPy, Haystack or Agent Framework.
  Good-first issues #637 to #641 asked for five; the Strands (#642) and Semantic Kernel
  (#645) examples came from the project's first outside contributors.
- An outside example's own test may use a stand-in for the SDK. The real-SDK CI entry is
  what covers the adapter. Auto mode blocks Claude from running fork code locally, so #642
  was merged on green CI without a local run.

## If you are changing this

- A new adapter needs, in one PR: a real-SDK test under `tests/integrations/real_sdk/` and
  its matrix entry; a `SUPPORTED_*_VERSIONS` tuple from a real run; an extra with a
  function-local import; a row in `_ADAPTER_SHIPPED_MODULES` and the README count; the
  docs page in the `mkdocs.yml` nav by hand; and a `_FRAMEWORK_DISTRIBUTIONS` entry
  unless the Haystack reason applies. The checklist is in the integrations `CLAUDE.md`
  ("A new framework adapter").
- Locally, fastmcp 2.14.7 with mcp 1.26.0 failed `tests/test_result_masking_0_10_29.py`
  and the tool-pin tests on unchanged main while CI was green (2026-11). Check
  SDK-layout behaviour in a fresh venv before calling it a regression.
- A README or marketplace framework claim, and any change to what `[all]` installs, need
  Sattyam's decision. A 1.x openai-agents adapter waits for 1.0 on PyPI
  ([why](../decisions/2026-12-12-openai-agents-1x-waits-for-pypi.md)).
- Prove interception through the SDK's real call path with a wrong-typed and a ghost
  argument. Count layers by audit records or a one-call rate limit, never by walking
  `__wrapped__` (`tests/CLAUDE.md`).
