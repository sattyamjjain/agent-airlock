# Roadmap

This file is the public plan for agent-airlock. Everything on it comes from a gap the
project has found in itself and states in public: the README's limitations, the
benchmarks' own caveats, and the completeness audit of December 2026.

**Where the plan comes from.** In December 2026 the project was audited against one
question: if a person or company adopts agent-airlock to secure their agents' tool calls,
will they find everything they reasonably expect, or have to look elsewhere? The answer
was "about half". The checks themselves are strong, but agent-airlock only works as a
Python decorator; most of its standalone guards have to be wired by hand; it ships no
coding-agent hook, server, MCP wrapper or client for another language; and 18 public
statements contradicted the code. The audit listed 45 gaps. This plan closes all of them.

**How it is tracked.** Each phase ships as one release, and this file is updated when a
phase ships. It states no issue counts: the issue tracker is the place to read those.
Dates are targets for a project with one maintainer, not commitments.

## After 1.0: proof and stability (Q1 2027)

The completeness program below ended at 1.0. From 19 December 2026 to 31 March 2027 the
project works on proof, stability and adoption instead of breadth: no new door, adapter,
client, preset, coverage map, CLI subcommand or guard family unless an item here names it, a
published CVE needs it, or an adopter or outside contributor asks for it in an issue.
Nothing already shipped is removed. Releases follow the cadence in
[RELEASES.md](RELEASES.md#cadence), and most of this work ships no package change.

| Item | What it delivers | The check that proves it |
| --- | --- | --- |
| Truth pass | Every outward surface no gate reads (plugin and marketplace manifests, client READMEs and registry descriptions, packaging, distribution and launch pages) checked against the code; each claim that had rotted fixed and given a gate | The suite and every claims gate pass; the pull request lists each surface and what now guards it |
| Cadence and client status | The release cadence stated in `RELEASES.md`; the Go, Java, .NET and Rust clients labelled as in maintenance (fixes and wire-schema moves, no new features) | `make check-docs` and `make check-links` pass |
| The five parser areas | A property suite and a fuzz harness each for URL and endpoint parsing, the shell command policy, the code-sandbox bridge guard, the read-only SQL guard and path validation; a test of whether every door applies its verdict to the same bytes the tool receives; a page saying where outside review is wanted | Five property suites and five harnesses run in CI; the door test is merged; the page is live |
| What the presets cost | The share of benign ground-truth tool calls each preset refuses on an outside task suite, as a deterministic bound, or the reason it cannot be computed without a model | A dated row with its freshness entry, or the reason on the [limits page](docs/security/limits.md) |
| Agent Governance Toolkit comparison | A pre-registered, deterministic comparison with Microsoft's Agent Governance Toolkit: the same corpus through both, per-call overhead on one machine, and a capability matrix; a page that leads with what the toolkit does better | `benchmarks/vs_agt/RESULTS.md` dated and gated like every other benchmark; the page is live |
| Where Airlock fits | A dated table of what each platform control covers and where it stops, and the case Airlock is for | Every row carries a link and a reviewed date that a check ages |
| Scan, then enforce | A guide from an agent-audit-kit scan to a policy run in shadow mode, then enforced | The page is live; `tests/test_scan_then_enforce_page.py` runs `airlock policy check` on agent-audit-kit's exported example policy |
| A way in for a second person | Small, scoped `good first issue` issues and a review-wanted pointer in `GOVERNANCE.md` | The issues exist and each fits an evening |

## The plan

| Phase | Release | What it delivers | Status |
| --- | --- | --- | --- |
| 0. Truth and trust | 0.12.1 | Fresh benchmark runs; every statement that contradicted the code corrected and pinned by a test; a Claude Code plugin that installs, with an `airlock` skill; branch protection, OpenSSF Scorecard, CodeQL and an SBOM on each release; response targets in SECURITY.md; a limits page; Python 3.14 and 3.15 | Shipped |
| 1. Engine foundations | 0.13.0 | Every guard and preset runs from `@Airlock` through one guard protocol; a declarative policy file with live reload; a warn-only shadow mode for rollout; Python 3.10 dropped (end of life) | Shipped |
| 2. Coding-agent doors | 0.14.0 | `airlock check` and `airlock serve` (JSON in, JSON out); `airlock hook` for Claude Code, Codex, Copilot CLI, Cursor and Gemini CLI; the plugin's hooks; a signed container image; shared test vectors | Shipped |
| 3. Observability and adoption | 0.15.0 | OpenTelemetry spans on every guarded call with the GenAI names; OCSF and Microsoft Sentinel mappings; an architecture page, threat model and generated API reference; adapters tested against the real SDKs in CI; AWS Strands and Microsoft Agent Framework adapters; a per-call overhead benchmark | Shipped |
| 4. MCP, gateways and TypeScript | 0.16.0 | `airlock run` to wrap any stdio MCP server; a TypeScript client and adapters; plug-ins for existing MCP gateways; OpenID AuthZEN and OWASP Agent Control Standard endpoints | Shipped |
| 5. New threat surfaces | 0.17.0 | A red-team command over your own tools; Agent Skills scanning; agent-payment mandates, computer-use, memory-write, egress-volume and MCP Apps controls; at-most-once dispatch across restarts; DNS pinning; quarantine; Cedar, Rego and CEL policies; publishable receipt keys; the deferred AIUC-1 items | Shipped |
| 6. Ecosystem breadth | 0.18.0 | MITRE ATLAS, Five Eyes and CSA AICM maps; more Python adapters; thin .NET, Go, Java and Rust clients; a GitHub Action, pre-commit hooks, Homebrew and conda-forge | Shipped |
| 7. Community and 1.0 | 1.0.0 | A reviewed public API, a semantic-versioning promise and the deprecated names removed; then a second maintainer and adopters | Shipped in 1.0.0 (2026-12-13): public API review and deprecations in 0.18.0, the deprecated names removed and the semver promise in force in 1.0.0. A second maintainer and adopters are the goal after 1.0 |

What agent-airlock will not do, and why, is on the [limits page](docs/security/limits.md).

## Open measurement questions

**AgentDojo across model families.** The deterministic bound is **86.0% (524/609)**. The
model-in-the-loop runs now cover two families: OpenAI (`gpt-4o-mini`, 2026-07-31) and
Anthropic (Claude 5.5 Haiku and Sonnet, 2026-10-16, a near-null because both resist this
fixed-template attack unaided). An open-weights family has not run and will not: the
maintainer dropped it on 2026-12-12 rather than spend API budget on it. Numbers and the arms that did not run:
[`benchmarks/agentdojo/RESULTS.md`](benchmarks/agentdojo/RESULTS.md).

**Rare behaviour in the multi-harness injection run.** At n = 36 per arm, a true 2% action
rate escapes the run about half the time; bounding it needs n ≈ 74 (`--trials 37`). Gated
on agent-CLI plan quota, not code. Numbers:
[`benchmarks/harness_injection/RESULTS.md`](benchmarks/harness_injection/RESULTS.md).

## Closed items from earlier versions of this file

### Closed: OWASP ASI04, answered rather than raised

- **OWASP ASI04 answered rather than raised (v0.8.84).** The question was whether ASI04 is
  Partial because coverage is incomplete or because part of it is out of scope for an
  in-process argument validator. Enumerated against the codebase, the answer is both.

  Uncovered but in scope, now implemented: **tool-definition rug-pull**. A tool approved once
  could be re-served under the same name with a changed description or `inputSchema`.
  `attested_admission` gates on tool *names*, so nothing refused that call.
  `mcp_spec/tool_definition_pin_guard.py` pins the contract and denies on drift.

  Out of scope by architecture, now stated in the legend rather than left as an open gap:
  model checkpoint compromise, on-disk package compromise, and AIBOM/SCA inventory. Each names
  the layer that covers it.

  The row also under-credited three guards already in the tree
  (`description_manifest_guard`, `schema_ref_guard`, `attested_admission`). The coverage label
  is still Partial. Issue [#124](https://github.com/sattyamjjain/agent-airlock/issues/124) was
  closed 2026-08-06 without the coverage being raised, and this is the work that closed it.

- **The `sandbox=True` validation gap is closed (v0.10.6).** The README's first line
  promises a deny-by-default contract layer; on the sandbox dispatch path that contract did
  not run at all. With a real backend available, `@Airlock` serialised the *undecorated*
  function into the micro-VM instead of calling the Pydantic-validated wrapper, so no
  `Annotated` validator ran: `SafePath`, `SafeURL` and `HandleField` alike. Ghost-argument
  stripping was the only part still in effect, because `cleaned_kwargs` is computed upstream
  of the branch. An operator who wrote `@Airlock(sandbox=True)` for a *dangerous* tool, which
  is exactly when the sandbox is reached for, got isolation and no argument contract.

  The wrapper could not simply be shipped into the VM: it is a closure, the backend is not
  assumed to carry it, and the handle ledger is in-process by design. So validation is split
  from execution. All four dispatch sites (sync and async, airgapped and not) now validate in
  the parent through `validator.create_argument_validator` and hand the sandbox the
  already-validated values. A refusal returns the same `AirlockResponse`, `BlockReason` and
  `fix_hints` as the local path, so audit records from the two paths agree.

  **What still does not hold:** the ledger is still in-process and still does not travel into
  the VM. Validation happens on the parent side of the boundary, before dispatch. Nothing
  inside the sandbox can consult the ledger, mint a handle, or observe a rejection, and a
  tool that needs to issue handles from inside the sandbox remains outside what this
  expresses. `TestSandboxDispatchSkipsTheCheck` is now
  `TestSandboxDispatchValidatesFirst` and pins the fix, one case per annotated type and one
  per dispatch site.

- **An MCP conformance suite is run and the result is published.**
  ([#122](https://github.com/sattyamjjain/agent-airlock/issues/122), closed 2026-08-05.)
  The README no longer says "no MCP conformance suite has been run against this package";
  `@modelcontextprotocol/conformance@0.1.16` runs against the wire-path validators and the
  outcome is published in
  [`benchmarks/mcp_conformance/RESULTS.md`](benchmarks/mcp_conformance/RESULTS.md), with the
  date owned by `scripts/check_benchmark_freshness.py` so it cannot silently rot.
- **A second AgentDojo model was added.**
  ([#123](https://github.com/sattyamjjain/agent-airlock/issues/123), closed 2026-08-12.)
  The 2026-08-08 run put gpt-4o-2024-05-13 (ASR 72% → 22%) next to gpt-4o-mini
  (42% → 12%). This closed the *narrowest* reading of that issue and **not** the gap the
  README still describes — see Now, below.

### Write the seven missing feature doc pages. Done 2026-09-12 (v0.10.2).

Fixing the README's dead links in v0.8.80 surfaced this rather than created it: shipped
features with no documentation page at all, whose README rows pointed at files that had
never been written.

The count was wrong twice, in both directions, which is its own small lesson about
untracked prose. It said **seven**; two of those (`policy_bundle.lock`, `kill-switch`)
already had real pages written on 2026-09-04, five days before this file was last edited,
so it was **five**. All five are now written:

| Feature | Code | Doc |
|---|---|---|
| `airlock attest receipt` | `attest/` | `docs/cli/attest-receipt.md` |
| `airlock console` | `cli/console.py` | `docs/cli/console.md` |
| `policy_bundle.lock` | `pack/` | `docs/cli/policy-bundle-lock.md` |
| `airlock studio` | `studio/` | `docs/cli/studio.md` |
| `airlock graph serve` | `cli/graph.py` | `docs/cli/graph-serve.md` |
| `airlock policy compile / explain` | `policy_compiler/` | `docs/cli/policy-compile-explain.md` |
| `airlock kill-switch` | `kill_switch/` | `docs/cli/kill-switch.md` |

Each was written by running the command and documenting what it did, not by reading the
source and describing what it should do. That surfaced a defect in the process:
`airlock policy compile` defaults to a keyword-matching stub and printed authoritative
YAML unrelated to the request, with no indication. It now says so. Each page also carries
an "Honest scope" section naming what the feature does **not** do — the HMAC-only signers
behind `attest receipt`, the 5-second poll behind `graph serve`, the unauthenticated bind
on `studio` and `graph serve`.

`scripts/check_links.py` prevents the 404s from coming back; writing the pages is what
this item was actually for.

## Shipped history

Moved verbatim from the MANUAL section of `CLAUDE.md` on 2026-10-28 (UTC), where it had grown
into a record of shipped work rather than instructions; "this line" and "the checklist
below" inside it refer to that file's layout.

### Phase 1: Core Validator
- [x] Ghost argument stripping
- [x] Pydantic strict validation
- [x] Self-healing responses
- [x] Configuration system

### Phase 2: E2B Sandbox
- [x] Warm sandbox pool (SandboxPool class)
- [x] Function serialization (cloudpickle)
- [x] E2B integration (execute_in_sandbox)
- [x] File mounting (`sandbox.mount_files()`)

### Phase 3: Policy Engine
- [x] SecurityPolicy class with allow/deny lists
- [x] Time-based restrictions (TimeWindow)
- [x] Rate limiting (token bucket algorithm)
- [x] Agent identity and role-based access control
- [x] Predefined policies (PERMISSIVE, STRICT, READ_ONLY, BUSINESS_HOURS)

### Phase 4: Output Sanitization
- [x] PII detection and masking (email, phone, SSN, credit card, IP)
- [x] Secret detection and masking (API keys, passwords, AWS keys, JWT, connection strings)
- [x] Token/character truncation with configurable limits
- [x] Masking strategies (FULL, PARTIAL, TYPE_ONLY, HASH)
- [x] Audit logging (JSON Lines format, thread-safe)

### Phase 5: FastMCP Integration
- [x] MCPAirlock decorator for MCP-specific features
- [x] secure_tool convenience decorator
- [x] create_secure_mcp_server factory function
- [x] MCP context extraction utilities
- [x] Progress reporting support
- [x] Comprehensive example (fastmcp_integration.py)

### Phase 0: Production Readiness (Added 2026-01-31)
- [x] Audit logging implementation (was config-only, now fully working)
- [x] Async function support (proper async/await wrapper)
- [x] Coverage verification (99%, enforced 80% in CI)
- [x] 647 tests total (includes context, streaming, audit, async, edge cases)

### Production Phase 1: Core Missing Features (Added 2026-01-31)
- [x] P1.1: Streaming/generator support (StreamingAirlock class)
  - Per-chunk PII/secret sanitization
  - Cumulative output truncation
  - Sync and async generator wrapping
- [x] P1.2: RunContext preservation (AirlockContext)
  - contextvars for request-scoped state
  - ContextExtractor for RunContextWrapper pattern
  - get_current_context() available inside tools
- [x] P1.3: Dynamic policy resolution
  - Policy can be SecurityPolicy or Callable[[AirlockContext], SecurityPolicy]
  - Enables workspace/tenant-specific policies
  - Context extracted from first arg with .context/.ctx attribute

### Phase 6: Launch
- [x] PyPI release v0.1.3, v0.1.4
- [x] README with manifesto-style copy
- [x] Security scan and fixes
- [ ] Outreach

### Framework Integrations (Tested 2026-02-01)
All major AI frameworks tested and working:
- [x] LangChain - `@tool` + `@Airlock()` pattern, `.invoke()` for tool calls
- [x] LangGraph - ToolNode integration, state graphs with security
- [x] PydanticAI - `output_type` param, RunContext preservation
- [x] OpenAI Agents SDK - `@function_tool` + `@Airlock()`, Agent.run()
- [x] Anthropic - `@Airlock()` with tool_use blocks, Messages API
- [x] AutoGen - FunctionTool with airlocked functions
- [x] CrewAI - `@tool` decorator pattern (Tool object wrapper)
- [x] LlamaIndex - FunctionTool.from_defaults(), ToolOutput.raw_output
- [x] smolagents - `@tool` + `@Airlock()` with proper Args docstrings

### Enterprise Production Roadmap (Added 2026-02-01)

The `PRODUCTION_ROADMAP.md` this line used to point at was deleted in v0.4.0 (8a3939e;
`git show 4b5fe16:PRODUCTION_ROADMAP.md` recovers it). The live plan is
[`ROADMAP.md`](ROADMAP.md); the checklist below is a record of what shipped, not a
tracker.

**Already Implemented (v0.1.5):**
- [x] Async function support (proper async/await)
- [x] Streaming support (StreamingAirlock)
- [x] Context propagation (AirlockContext)
- [x] Dynamic policy resolution (PolicyResolver callable)
- [x] Audit logging (JSON Lines, thread-safe)
- [x] Workspace PII config (per-tenant rules)
- [x] Conversation tracking (multi-turn state)

**V0.3.0 "Vaccine" Features (COMPLETED):**
- [x] Filesystem path validation (CVE-resistant)
- [x] Network egress control (socket monkeypatch)
- [x] Honeypot deception protocol
- [x] Framework vaccination (LangChain, OpenAI SDK auto-wrap)

**V0.4.0 "Enterprise" Features (COMPLETED):**
- [x] UnknownArgsMode (BLOCK/STRIP_AND_LOG/STRIP_SILENT)
- [x] SafePath/SafeURL safe types
- [x] Capability gating (@requires decorator)
- [x] Pluggable sandbox backends (E2B/Docker/Local)
- [x] OpenTelemetry observability
- [x] Circuit breaker pattern
- [x] Cost tracking with budget limits
- [x] Retry policies with exponential backoff
- [x] MCP Proxy Guard
- [x] India-specific PII (Aadhaar, PAN, UPI, IFSC)

**Future Roadmap:**
- [x] Redis-backed distributed rate limiting (`redis_rate_limit.py`, `[redis]` extra)
- [x] Performance benchmarks in CI (smoke run, not a latency gate — v0.8.80)
- [ ] Additional framework integrations

**Current Version:** see `pyproject.toml` / `agent_airlock.__version__` — this line is
not gated, so it is a pointer rather than a number that can rot (it read v0.5.0 while
the package was v0.8.79).

---

Have a gap we should be honest about that is not on this list?
[Open an issue.](https://github.com/sattyamjjain/agent-airlock/issues/new)
