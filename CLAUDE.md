# agent-airlock

<!-- AUTO-MANAGED: project-description -->
## Overview

**agent-airlock** — an in-process contract layer and type-checker for AI agent tool calls.
It intercepts calls into MCP (Model Context Protocol) servers and agent frameworks,
validates arguments strictly, applies policy, and sandboxes dangerous execution. The wedge
is argument validation at the call boundary; every other layer wraps it. Since 0.14.0 the
same decision also runs in front of calls Airlock does not own ("doors": `airlock serve`,
`airlock check`, coding-agent hooks; `src/agent_airlock/doors/`). Output sanitising,
the audit log and (since 0.10.36, as `warn`) the startup-hook check are on by default
(`AirlockConfig` defaults); the rest is opt-in. A `SecurityPolicy` is opt-in too, but since
0.20.0 its empty allowlist denies every tool (`default_deny` is `True` by default;
`allowed_tools=["*"]` allows all, `default_deny=False` restores the old reading).

**The installed core is Pydantic-only**; everything else,
structlog included, is an extra (`src/agent_airlock/_log.py` falls back to a stdlib shim).
`scripts/check_core_deps.py` enforces it as an exhaustive allowlist: add no core dependency.

**Detail lives next to the code** and loads when you touch that tree; read the one for an
area before changing it. `src/agent_airlock/CLAUDE.md`: what ships, the module map, every
step of the call path, package patterns. `src/agent_airlock/mcp_spec/` and
`src/agent_airlock/integrations/`: guards and adapters. `tests/`: test layout and the CI jobs
that couple to tests. `tests/cves/`: the signed CVE suite and triage. `scripts/`: claim gates,
CI jobs, the release checklist. `benchmarks/` and, hand-written to extend it,
`benchmarks/adaptive_redteam/`. `**/CLAUDE.md` is excluded from the sdist and wheel
(`[tool.hatch.build.targets.*]`), so the ones under `src/` never reach site-packages.

<!-- END AUTO-MANAGED -->

<!-- AUTO-MANAGED: build-commands -->
## Build & Development Commands

```bash
pip install -e ".[dev,redis,mcp,crypto]"  # editable install, CI's test-job extras
# Optional extras — install only what you need. Full set:
#   logging otel bench sandbox modal mcp claude-agent model-armor console
#   redis crypto attested pydantic-ai openai-agents crewai google-adk strands
#   agent-framework agno dspy llama-index haystack semantic-kernel agt grpc cedar
#   cel all dev docs
pip install -e ".[all]"            # runtime extras EXCEPT modal, bench, attested, crewai,
                                   # strands, agent-framework, agno, dspy, llama-index,
                                   # haystack, semantic-kernel, agt (and dev/docs)

make test          # pytest tests/ -v --no-cov
make lint          # ruff check + ruff format --check + mypy src/
make format        # ruff format + ruff check --fix
make coverage      # pytest with coverage (floor enforced; see [tool.coverage.report])
make bench         # pytest-benchmark suite (tests/benchmarks/, --ignore'd by default addopts)
make test-live     # tests/live against the real API: needs ANTHROPIC_API_KEY, spends credit
make help          # every target, the claim gates included (scripts/CLAUDE.md)
```

Docker integration tests are **opt-in** (default `addopts` carries `-m 'not docker'`; run
them with `pytest -m docker`). CI is `ci.yml` (`test`, `lint`, `docs`, `bare-install`,
`docker-sandbox`, `security`, `plugin-validate`, `version-tag-guard`, and since 0.15.0
`integrations`, one entry per agent SDK, not required) on PRs, pushes to `main` and nightly
(a PR runs `integrations` and the client jobs only when it changes their paths, the `changes`
job; a newer push cancels the run it replaces), plus `publish.yml` on a published release (PyPI, release assets and, since 0.14.0,
the signed `serve` image), and `codeql.yml` / `scorecard.yml` (0.12.1). The `main` ruleset
is active and requires `test (3.x)`, `lint`, `docs`, `bare-install`, `security`,
`docker-sandbox`, `typescript (node 20/22)` and CodeQL's `Analyze` jobs (`gh api repos/sattyamjjain/agent-airlock/rulesets`
lists them); the owner's bypass is pull-request only.

<!-- END AUTO-MANAGED -->

<!-- AUTO-MANAGED: architecture -->
## Architecture

`src/` layout, hatchling build: the `agent_airlock` package plus, since 0.14.0, the
stdlib-only `airlock_hook_client` (the `airlock-hook` script a coding agent runs per tool
call; it never imports `agent_airlock`). The `airlock` console script is one dispatcher over
every `agent_airlock.cli.<name>:main(argv)`. Repo-level directories outside the package:
`tests/`, `benchmarks/`, `scripts/`, `docs/` (mkdocs source), `examples/`, `demo/` (runnable
live demo), `presets/`, `tools/`, `conformance/door_vectors/` (generated, 0.14.0),
`deploy/serve/` (the `airlock serve` image), `.claude-plugin/` (the Claude Code marketplace
manifest), `plugins/agent-airlock/` (the plugin it lists: the `airlock` skill and a
`PreToolUse` hook; `claude plugin validate --strict` passes on both, in CI), and the
Codex, Copilot and Gemini bundles beside it (and, since 0.18.0, `plugins/agent-airlock-opencode/`)
with their marketplace files under `.agents/plugins/` and `.github/plugin/`. Also since 0.18.0:
`clients/` (Go, Rust, Java and .NET clients for `airlock serve`, beside the TypeScript one),
`actions/scan/` (a composite GitHub Action), `.pre-commit-hooks.yaml`, `packaging/` (Homebrew
and conda-forge), `deploy/dashboards/` and `deploy/sentinel/`, and `vex/` (OpenVEX).

**Call flow through `@Airlock`** (`core.py`): `_pre_execution` gates, then execute, then
`_post_execution`. Steps 0 to 6.5 match the `# Step N` comments in `core.py`; 7 and 8 have none:

0. Kill switch → 0.5 startup-hook self-check (`warn` by default since 0.10.36) → 0.6 OAuth
   token audience (off until configured) → 0.7 the run's halt latch
1. Ghost arguments (BLOCK / STRIP_AND_LOG / STRIP_SILENT)
2. Policy and caller identity → 2.1 a delegated run's ceiling → 2.2 the transport's
   post-quantum key exchange, as the host declares it → 2.3 loops in the run → 2.4
   source-to-sink data flow → 2.5 tool-call sequence guard → 2.6 action-time contradiction
   gate → 2.7 unsafe-deserialization guard → 2.74 one URL path segment for an argument with
   the `path_segment` role (1.3.0) → 2.75 shell syntax, option-shaped values, package
   specs and function names in string arguments → 2.76 secrets and personal data in arguments
   → 2.77 shell commands by rule → 2.78 call guards bound to the policy
   (`SecurityPolicy.guards`, `guards.py`, 0.13.0) → 2.8 per-run amplification budget
3. Filesystem paths → 4. capability requirements → 4.5 argument leases → 5. endpoint policy
   → 6. per-model-tier budget → 0.7 again (a halt while the call waited) → 6.5 at-most-once
   dispatch (`effect_guard`), last, so a replay meets every gate before a stored result
7. Execute: Pydantic strict validation, then run locally or in the sandbox
8. `_post_execution`: sanitize output, check it with the tool-output trust guard (when
   configured), audit log, mark untrusted output, reconcile cost

A blocked call, validation failures included, returns `AirlockResponse.to_dict()` rather than
raising: a plain dict (`success: False`, `block_reason`, `error`, `fix_hints` for the model
to retry against). A configured honeypot may answer with fake success instead; its audit
record still says `blocked: true` and `honeypot: true`. Under `SecurityPolicy(enforcement=
"shadow")` (0.13.0) a refusal from step 2 on is recorded (`shadow_refusals` on the audit
record, a `warn` decision entry) and the next gate runs, except the refusals that protect the
run (`_NEVER_SHADOWED_*` in `core.py`). A policy can come from a TOML or JSON file
(`policy_file.py`, `airlock policy check`). Every step's reads and refusals, and every CI job
and gate, are in `src/agent_airlock/CLAUDE.md` and `scripts/CLAUDE.md`.

**There is no committed `site/`**: `docs.yml` rebuilds the `gh-pages` branch; `site/` is
gitignored, do not add it back. `BENCHMARK.md` and four benchmark `RESULTS.md` files reach the
site through `pymdownx.snippets` includes under `docs/benchmarks/`: never copy them into `docs/`.

<!-- END AUTO-MANAGED -->

<!-- AUTO-MANAGED: conventions -->
## Code Conventions

- **Python 3.11+** (3.10 left in 0.13.0; `RELEASES.md` has the policy), `from __future__ import annotations` first (every module but the
  `__init__.py` files). Use `X | Y`, not `Optional`.
- **mypy strict** (`disallow_untyped_defs`, `warn_return_any`, pydantic plugin): type every
  signature; `TypeVar` / `ParamSpec` / `@overload` for generics; `TYPE_CHECKING` guards for
  type-only imports.
- **ruff**, line length 100, target `py311` (selected E, W, F, I, B, C4, UP, ARG, SIM;
  ignored E501, SIM102, SIM103, B027 and UP042: a `StrEnum` would change `str()` of members
  that serialized values depend on, so enums stay `str, Enum`). When a Python version leaves
  (`RELEASES.md`), move `target-version`, mypy's `python_version` and `requires-python`
  together and apply the pyupgrade fixes that become safe. Per-file
  `ARG` ignores (top-level `integrations/*.py`, `cli/*.py`, `anomaly.py`, tests with
  `SIM117`, examples with `F841`) cover interface signatures (callbacks, test stubs, demo
  tools, a reserved `anomaly.py` parameter): do not "fix" them.
- **bandit** reads `[tool.bandit]` in `pyproject.toml` (CI passes `-c pyproject.toml`).
  B101 (`assert`) is deliberately not skipped — it caught narrowing asserts on a security
  path. Where an assert is genuinely fine, use a scoped `# nosec B101 - <reason>`.
- **Every suppression says why**: `# noqa: CODE - <reason>`, `# nosec BXXX - <reason>`, in
  every Python tree (`tests/test_suppression_reasons.py`). A `# noqa` for a selected rule
  that never fires there (RUF100's "unused") or a `# nosec` bandit no longer needs is removed;
  one naming a rule ruff does not select (`BLE001`, `S603`) stays as a marker, with a reason.
- **Pydantic V2 strict mode** for validation; `@dataclass` with `field(default_factory=...)`
  for structured data over plain dicts. **Enums** extend `str, Enum` so they serialize to
  JSON (`Capability` is a `Flag`, the one exception).
- **Logging** through `agent_airlock._log`: `from ._log import structlog`, then
  `logger = structlog.get_logger("agent-airlock.<dotted.module.path>")`. Never
  `import structlog` directly. Structured kwargs, never f-strings.
- **Exceptions** live in the module that raises them; new ones subclass
  `exceptions.AirlockError`, store details as attributes and call `super().__init__()`.
  Several keep other bases on purpose; do not rebase any in a patch release (the list is in
  `src/agent_airlock/CLAUDE.md`).
- Imports stdlib → third-party → first-party (`known-first-party = ["agent_airlock"]`).
  snake_case functions, PascalCase classes, UPPER_SNAKE constants, `_` private. Google-style
  docstrings (Args / Returns / Raises).
- **Tests**: almost all are `Test<Feature>` classes with `test_<scenario>` methods; keep
  each under ~5s.
- **Commits**: conventional — `feat:` `fix:` `docs:` `chore:` `ci:` `security:` `bench:`
  `test:` (`test(cves):` for a second-defence CVE fixture); branches `<type>/<short>`;
  squash-merge into `main`, which stays tag-able. GitHub's squash subject defaults to the PR
  title (multi-commit PR) or the commit's own message (single commit): write both that way.

<!-- END AUTO-MANAGED -->

<!-- AUTO-MANAGED: patterns -->
## Detected Patterns

- **Deny-by-default** — unknown tier, unregistered manifest, unpinned spec revision and an
  input shape a guard cannot read all fail closed: refused rather than skipped. New
  branches should preserve that direction.
- **Lazy optional imports** — anything from an extra is imported inside the function that
  needs it, behind `try/except ImportError`: an entry point raises an error naming the extra,
  a probe returns False so its caller refuses. `bare-install` imports every module bare.
- **No silent config no-ops** — a stored `AirlockConfig` field that nothing applies is listed
  in `config._NOT_APPLIED` and warns when set. Never add a setting that quietly does nothing.
- The decorator entrypoint, guard + preset pairs, context propagation, declarative presets
  and dated snapshots are described in `src/agent_airlock/CLAUDE.md`.

<!-- END AUTO-MANAGED -->

<!-- AUTO-MANAGED: git-insights -->
## Git Insights

History is dominated by `feat:` and `fix:`, with steady `docs:`, `chore:` and `bench:` work
(`git log --format=%s | sed -E 's/^([a-z]+)[(!:].*/\1/' | sort | uniq -c | sort -rn`
recounts it with scopes folded in). Four themes drive it: per-CVE guards and CVE triage
(`tests/cves/CLAUDE.md`), claims integrity, benchmark honesty (`benchmarks/CLAUDE.md`), and
fail-closed fixes on the call path, tested in modules named for the release or in the touched
area's own (`tests/CLAUDE.md`).

**Claims integrity** is a commit class of its own: `fix(meta):` / `fix:` commits that stop
the README/docs/registry over-claiming ("ten places the repo claimed something the code
contradicted", #175; #215 extended it to the version `SECURITY.md` and `CITATION.cff`
state), and machine-checked gates (`scripts/check_*.py`, the badge, changelog, version and
README-shape tests) so drift fails CI instead of shipping. **Do not add a capability claim to
README, docs, or a preset description unless code and a test back it.** A benchmark number
is a claim too: report the run you got, zero included. Counts in these CLAUDE.md files rot
and nothing gates them, so prefer the structural fact plus the command that recounts it.

<!-- END AUTO-MANAGED -->

<!-- AUTO-MANAGED: best-practices -->
## Best Practices

- Read `AGENTS.md` first — it holds the load-bearing contributor contract.
- Default safety posture:
  `@Airlock(policy=STRICT_POLICY, sandbox=True, sandbox_required=True)`. Anything weaker
  needs a one-line justification in the docstring. `STRICT_POLICY` requires an agent
  identity (`src/agent_airlock/CLAUDE.md` says where one is read from).
- **Forbidden:** `subprocess.run(..., shell=True)` anywhere in `src/`; raw `eval()` /
  `exec()`; mocking fixtures in CVE regression tests.
- **CVE fixtures are signed history.** A commit touching `corpus/wild_payload_corpus/` or
  `tests/cves/` names a primary-source URL in its message (AGENTS.md's rule; no gate checks
  it, and history is uneven), and the same PR regenerates `docs/cves/index.md` with
  `python3 scripts/gen_cve_catalog.py --write` (with no flag it only prints) — never
  hand-edit it. Never remove a check without naming the CVE that motivated it.
- Every `feat:` needs at least one regression test. Run `make lint` and
  `pytest -m "not docker"` before committing.
- **`[Unreleased]` in `CHANGELOG.md` stays the placeholder between releases.** The `docs`
  job's default-mode `check_changelog.py` fails any PR that adds an entry there while the
  version is a released one; the release PR writes its notes under the new dated heading.
- A snippet or subprocess run from the checkout writes `airlock_audit.json` into its cwd: set
  `AIRLOCK_AUDIT_LOG_PATH` (or run it from a temp dir) to keep the log out of the tree.
- The README is gated (shape, framework and version-pin claims): do not grow it; use `docs/`.
- Before a version bump, read the release checklist in `scripts/CLAUDE.md`: every surface a
  test pins moves together, and the tag follows the merge at once.

<!-- END AUTO-MANAGED -->

<!-- MANUAL -->
## Knowledge base

`kb/` holds the maintainer's rulings and the reasons behind the gates, one page per area plus
dated decisions; `.claude/rules/areas/` loads an area's must-not-break rules when you touch its
files. Keep it current as `kb/INDEX.md` says.

@kb/INDEX.md

## Custom Notes

Add project-specific notes here. This section is never auto-modified. The shipped-phase
checklist that used to live here is in `ROADMAP.md` under "Shipped history".

Standards maps (OWASP Agentic, MCP and LLM Top 10s; AIUC-1 since 0.12.0) are YAML under
`src/agent_airlock/owasp_agentic_coverage/` and `aiuc1_coverage/`, rendered to `docs/` pages
that tests byte-diff and date-gate (`tests/CLAUDE.md`). When a source publishes a new
edition, re-map to it and re-verify each row before moving a date; never re-date unread.
AIUC-1 certifies a deployed agent, not a library: say "maps to" or "produces evidence for",
never "compliant" or "certified".

<!-- END MANUAL -->
