# Overview

agent-airlock checks the arguments an AI agent passes to a tool before the tool runs. It
is a free, open-source Python library (Apache-2.0) maintained by one person, Sattyam
Jain. It runs inside the process that executes the tool, gives the same answer every time,
needs no model call, and its installed core depends only on Pydantic.

## Who it is for

Until 31 March 2027 the goal is proof, stability and adoption before breadth: no new door,
adapter, client, preset, coverage map, CLI subcommand or guard family unless a programme
work item names it, a published CVE needs it, or an adopter or outside contributor asks in
an issue. Nothing shipped is removed
([why](../decisions/2026-12-19-proof-and-stability-before-breadth.md)). The work is listed
in `ROADMAP.md` under "After 1.0".

The goal set on 2026-12-06, which the completeness program pursued until 1.0, was that
anyone adopting Airlock finds what they need, whatever their stack, language or agent. "Anyone" means individual developers,
coding-agent users (Claude Code, Codex, Cursor, Copilot CLI, Gemini CLI and others),
framework users in any language, platform teams, and enterprise intake reviewers. It is not
meant to stay a niche Python package. The program that pursued this is in
[the completeness program decision](../decisions/2026-12-06-completeness-program.md).

## The wedge

The one capability Airlock leads with is argument validation at the call boundary:
ghost-argument stripping, strict Pydantic validation with no type coercion, and `fix_hints`
the model can retry against. Every other layer (policy, per-CVE guards, sandbox, audit)
wraps that same decision. How the call path runs is in
[call-path](../areas/call-path.md).

Argument-level checks are no longer unique: by December 2026 several products check tool
parameters (AWS AgentCore Policy, NeMo Guardrails, Pydantic AI, the OpenAI Agents SDK, and
Microsoft's Agent Governance Toolkit, the closest open-source rival). Airlock's case rests
on depth: strict typed validation, guards written for specific published CVEs, no tie to
one cloud, and it sees calls a gateway never routes. Present it as narrower and deeper on
the argument contract, never as the only in-process tool.

Describe it as "a type-checker and contract layer for AI agent tool calls", never as a
"firewall" ([why](../decisions/2026-06-13-type-checker-not-firewall.md)). It is a library,
not an MCP server: it belongs in security and tooling lists, not the MCP server registry.

## The engine and the doors

The maintainer splits the product in two:

- **The engine**: the guards, the declarative policy file and shadow mode, inside the
  library. It was built first (0.13.0), so every door reads the same policy.
- **The doors** (0.14.0 on): ways to reach the same decision from outside Python.
  `airlock check` and `airlock serve` (with TypeScript, Go, Rust, Java and .NET clients),
  `airlock hook` for coding agents, `airlock run` around any stdio MCP server, and plug-ins
  for existing MCP gateways. See [doors](../areas/doors.md).

The idea is one typed tool contract enforced in several places, rather than a separate
product per language. Every Python guardrail project that reached other languages did it
with a server, which is why Airlock ships `serve` plus thin clients instead of native ports.

## Why a bug here matters

Airlock sits on the path between an agent and its tools. A fail-open lets a call run that
should have been refused. The coding-agent hooks are the sharpest case: a refused command
would run on a developer's machine. So every hook and door refuses when it cannot decide,
and new branches in a guard keep that direction (unknown input fails closed).

## Open source and honest claims

- **Free, no paid offer.** Apache-2.0 since 2026-09-06 (relicensed from MIT to add an
  explicit patent grant). There is no paid edition, no paid support and no hosted service
  ([why](../decisions/2026-06-13-stay-open-source-no-paid-product.md)). The project's
  position under the EU Cyber Resilience Act, published at `docs/legal/cra.md`, rests on
  that: anything paid needs that page changed first
  ([why](../decisions/2026-12-10-no-paid-offer-while-cra-page-stands.md)).
- **One maintainer, said openly.** `GOVERNANCE.md` states it and sets the path for a second
  maintainer. Version 1.0.0 shipped on 2026-12-13 without waiting for that maintainer or
  three public adopters, who are the goal after it
  ([why](../decisions/2026-12-13-1-0-ships-after-0-21-2.md)).
- **Every public claim is backed by code and a test, or it is not made.** Benchmark numbers
  report the run that happened, nulls included. Competitor numbers are never invented.
  Standards are "mapped to", never "complied with". The rules and gates are in
  [claims-docs-and-standards](../areas/claims-docs-and-standards.md) and
  [benchmarks-and-red-team](../areas/benchmarks-and-red-team.md).
- **Limits are published.** The README's Limitations section and `docs/security/limits.md`
  say what Airlock does not stop, one attack class at a time.

## What it deliberately does not do

- **Detect prompt injection.** It bounds what an injected agent can do through guarded
  calls. No one has a fix for injection, so the docs never claim to stop it.
- **Undo a call.** It checks before a call runs. It ships no approval channel; the host
  wires one.
- **Deny by default without a policy.** `@Airlock()` with no `SecurityPolicy` checks no
  tool name. A policy is deny-by-default since 0.20.0: its empty allowlist refuses every
  tool.
- **Isolate processes itself.** `sandbox=True` dispatches to a backend (E2B, Docker, Modal)
  for a tool the user decorates. It cannot be fitted onto someone else's container.
- **See inside a library or a callee.** Bugs inside a dependency, a server's own
  authorization or its route auth are out of a tool-call guard's view. CVE triage scopes on
  this line: see [cve-triage-and-fixtures](../areas/cve-triage-and-fixtures.md).
- **Encrypt anything.** So "harvest now, decrypt later" does not reach it. Its
  quantum-exposed signatures were Ed25519 agent identity and the checks in attested
  admission; 0.11.0 added ML-DSA to attested admission and `airlock attest`. It makes no
  "quantum-safe" claim and builds no post-quantum TLS of its own (OpenSSL 3.5 does that).
- **Run its own HTTP gateway.** It ships plug-ins for existing gateways instead.
- **Watch the market for you.** Airlock must keep pace with agent-security standards and
  practice, but the maintainer runs his own schedulers for that; the repo carries no
  standards-watch tooling ([why](../decisions/2026-12-05-track-the-market-no-watch-tooling.md)).

Four more non-goals were accepted on 2026-12-12: no injection classifier of its own, no
approval UI, no fleet dashboard, no SOC 2 or ISO 27001 for the project
([why](../decisions/2026-12-12-non-goals-accepted.md)).

## Rules from outside that shape it

- **EU Cyber Resilience Act.** Out of scope today: the software is free, published by one
  person, and nothing is sold. Re-check before 11 December 2027, or sooner if anything paid
  is planned, funding goes well past costs, control of the repo moves, or the rules change.
  EU companies that build Airlock in still do their own due diligence, which is why releases
  carry an SBOM, attestations and VEX files.
- **AIUC-1.** It certifies a deployed agent, never a library. Airlock "maps to" it or
  "produces evidence for" it.
- **RBI Model Risk Management direction.** Its paragraphs on testing suspension and on
  periodic access review drove the suspension drill and `airlock access-review`.

## Where it stands (as of 2026-12-19)

- 1.3.4 is the latest release on PyPI (2026-12-19). 1.0.0 (2026-12-13) was followed by
  1.1.0, 1.2.0 and 1.3.0 within three days, which the release cadence of 2026-12-19 now
  bounds ([why](../decisions/2026-12-19-release-cadence.md)). Clients are on npm, crates.io,
  nuget.org and Maven Central; there is a Homebrew tap, a conda-forge recipe in review, a
  Claude Code plugin (and a skill-only edition submitted to the Claude plugin directory),
  and a signed `airlock serve` image.
- The completeness program's code side was done on 2026-12-10, and 1.0.0 shipped on
  2026-12-13 with the deprecated names removed and the semantic-versioning promise in force.
  A second maintainer and three public adopters are the goal after 1.0.
- `ADOPTERS.md` lists nobody yet. The first outside pull requests (runnable framework
  examples) arrived in December 2026.

Who decides what is in [people](people.md). The maintainer's terms are in
[glossary](glossary.md).
