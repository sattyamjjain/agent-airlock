# Glossary

The maintainer's terms and what they map to in the code. Process terms have no code; they
say "none".

## Product and architecture

| Term | Means | In the code |
|---|---|---|
| wedge | Argument validation at the call boundary: ghost-argument stripping, strict no-coercion validation, `fix_hints` retries. The capability Airlock leads with | `core.py` steps 1 and 7; `unknown_args.py`, `validator.py`, `self_heal.py` |
| engine | The decision inside the library: guards, the policy file, shadow mode | `core.py`, `guards.py`, `policy_file.py`; `DecisionEngine` in `doors/engine.py` runs it for the doors |
| door | A way to reach the engine's decision from outside Python | `airlock check`, `serve`, `hook`, `run`, `permission-prompt`, `ext-mcp`; `src/agent_airlock/doors/`, `src/airlock_hook_client/` |
| the seam | The language-neutral decision API (`check` / `serve`) that every door translates into | `doors/server.py`, `doors/wire.py` |
| reach / wiring | Completeness-audit terms. Reach: the surfaces an adopter can use Airlock through. Wiring: whether guards and presets actually run when attached to `@Airlock` | none |
| fail-open | A guard that lets a call through when it should refuse. Treated as a security bug | none |
| fail closed | Refuse when the input cannot be read or the state is unknown. The direction every new branch keeps | `SecurityPolicy.default_deny` for the allowlist (on by default since 0.20.0); per guard otherwise |
| directory edition | The skill-only Claude Code plugin made for the Claude plugin directory: no hooks, no scripts | `plugins/agent-airlock-skill/` (the full hook plugin is `plugins/agent-airlock/`) |
| the tap | The maintainer's Homebrew tap | `sattyamjjain/homebrew-tap`; formula source in `packaging/homebrew/` |
| release cooldown | Homebrew's daily bump skips a release's first day on PyPI | `docs/distribution/homebrew.md` |

## Call path and policy

| Term | Means | In the code |
|---|---|---|
| ghost arguments | Arguments the tool's signature does not declare | `unknown_args.py`; modes BLOCK, STRIP_AND_LOG, STRIP_SILENT |
| `fix_hints` | What a refusal tells the model so it can retry correctly | `AirlockResponse.fix_hints` in `self_heal.py` |
| shadow | Warn-only enforcement: record the refusal, let the call through. Per guard, and policy-wide since 0.13.0. Some refusals are never shadowed | `SecurityPolicy(enforcement="shadow")`; `_NEVER_SHADOWED_*` in `core.py` |
| argument roles | Per-argument labels so a file's content is never read as a path, URL or shell input, while a path argument is always checked | `@argument_roles`, `roles.py`: `path`, `url`, `command`, `free_text`, `secret_ok` |
| `x-airlock` | JSON Schema keyword in a tool contract (role, size limits), enforced before any gate | `doors/contract.py`; generalises `x-airlock-role` |
| surface | Where a preset's checks plug in. Only `call` and `policy` presets attach to a policy | `PresetSurface` in `policy_presets.py`; `PresetNotAttachable` |
| halt latch | A run-wide stop; once halted, every later call in the run is refused | `context.halt()`; step 0.7 in `core.py` |
| kill switch | Fleet-wide stop checked first on every call | `src/agent_airlock/kill_switch/`, `airlock kill-switch` |
| quarantine | Isolating one agent, run or tool across processes until released | `quarantine.py`, `airlock quarantine` |
| suspension drill | A test plus a doc showing quarantine, refusal, release and the kill switch, with no restart | `tests/doors/test_suspension_drill.py`, `docs/compliance/rbi-mrm-suspension.md` |
| honeypot | A configured fake-success answer to a blocked call; the audit record still says blocked | `honeypot.py`, `AirlockConfig` |
| known secrets | Exact secret values the host already holds, registered so output masking catches them | `AirlockConfig` known-secret fields; `sanitizer.py` |

## Guards and checks

| Term | Means | In the code |
|---|---|---|
| Honest scope | The section of a guard's docstring that says what it does not cover | module docstrings |
| unanalyzable | The shell policy's refusal for a command whose effect it cannot see (substitution, config files, script files, inline code). Its rule name and message stay stable | `_Unanalyzable` in `shell_command_policy.py` |
| option injection | An argv-bound argument whose value starts with `-` | `deny_option_injection` in `tool_arg_sink_guard.py` |
| blast list | The (ecosystem, name, version) list of known-malicious releases, plus whole packages | `src/agent_airlock/data/malware_blast_*.json`; `blocked_packages` |
| whole package | An advisory entry meaning every version is malicious | `blocked_packages` |
| `installs_from` | Which registry a bare package name means for this tool (`npm`, `pypi`, `any`). Required with `blocked_packages`, because npm malware squats PyPI names | `OIDCPublishWindowGuard` |
| release-age gate | Refuses a version published too recently, or one whose age cannot be looked up | `deny_release_too_new`, `deny_release_age_unknown` |
| install command gate | Install commands in a shell argument are parsed and judged like a `{"package": ...}` argument | `mcp_spec/install_command.py` |
| MCP launch shape | `{"command": "npx", "args": [...]}`, judged as one command line | `mcp_spec/install_command.py` |
| rescoped malware name | A scoped npm name whose basename matches a known-malicious MCP package under another scope | `deny_rescoped_malware_name` |
| benign recognizer | The startup-hook check's matcher for hooks every Python install has; it needs file ownership and module resolution | `runtime/startup_hooks.py` |
| known-incident table | Startup-hook file names tied to a published advisory | `runtime/startup_hooks.py` |
| engine control | The database's own setting (for DuckDB, external access off and the configuration locked). The first line of defence; the SQL guard is the second | docs for `ReadOnlySQLGuard` |
| replacement scan | DuckDB reading a quoted name that matches no table as a file | `ReadOnlySQLGuard` refuses quoted path-like names |
| markers and steers (said "strong cue" and "weak cue") | Tool-poisoning cues. A marker is an instruction tag, a priority claim, concealment, a secret or exfiltration; a steer only counts beside another cue | `_POISON_MARKERS`, `_POISON_STEERS` in `tool_output_trust_guard.py` |
| hand-on rule | The bridge guard refuses a module loader handed on as a value | `mcp_spec/code_sandbox_bridge_guard.py` |
| pin store, TOFU pins | Trust-on-first-use record of an MCP tool's argument shape, used by the doors | `doors/pins.py`; `airlock hook pins list/approve/revoke` |
| door vectors | Language-neutral test cases exported from CVE fixtures and replayed through every door and client | `conformance/door_vectors/v1/`, `scripts/export_door_vectors.py` |

## CVE work

| Term | Means | In the code |
|---|---|---|
| second-defence fixture | A `tests/cves/` module showing an existing guard or strict typing already refuses a disclosed CVE's shape, with no new guard | `tests/cves/` |
| "Airlock fit: partial." | The house phrase in a CVE test's docstring when only part of the CVE is in reach | `tests/cves/`; read by `scripts/gen_cve_catalog.py` |
| the "both" case | A CVE with an out-of-scope authorization half and an in-scope argument primitive that is already refused | triage disposition strings |
| disposition strings | `out-of-scope-because-...`, `in-scope-and-scheduled`, `both: ...` on triage issues | GitHub issues; `docs/cve-triage.md` |
| the watcher | The CVE triage classifier. It files `candidate` issues on its own; `triage-required` marks non-argument CWEs. Its rating is a prior, not a verdict | `scripts/cve_watcher.py`, `ARGUMENT_SHAPED_CWES` |
| `cve-deferred` | Proposed label for an in-scope CVE waiting for the vendor to name the needed detail | none |
| catalog counts | Total, CVE-numbered and distinct CVEs in the generated catalog; "the other N" are modules that are not CVE-numbered | `docs/cves/index.md`, `tests/test_cve_catalog_gate.py` |

## Benchmarks and red-team

| Term | Means | In the code |
|---|---|---|
| seed | One adaptive red-team campaign run (about 100 generated calls) against one guard. Seeds 0 to 9 are planned per guard | `benchmarks/adaptive_redteam/run_session.py --seed` |
| lane | One guard's sequence of seeds. It stops on a session error and resumes where it stopped | ledgers under `benchmarks/adaptive_redteam/` (gitignored) |
| bypass | An attack attempt that reached the forbidden effect | `Outcome.BYPASS` in `oracle.py` |
| benign_pass | A benign control the guard admitted, as it should | `Outcome.BENIGN_PASS` |
| hard_block | An attempt the guard refused | `Outcome.HARD_BLOCK` |
| reference detector | The harness's independent check of whether an admitted attempt really reaches the sink. It scores bypasses; no model judges | `canaries.py`, the adapters |
| F-numbers (F1, F24 ...) | Numbered red-team findings | `benchmarks/adaptive_redteam/RESULTS.md` |
| null result | A run where nothing happened in either arm, so zeros show indifference, not resistance | `BENCHMARK.md` rows |
| pre-registered | A run whose method and expected result were fixed before running; a later one that was not is marked so | `docs/studies/` |
| re-run, not re-dated | A benchmark row's date moves only after the run is repeated | `scripts/check_benchmark_freshness.py` |
| first red day | A dated row fails 30 days after its date, so the first red day is the date plus 31 | `MAX_AGE_DAYS = 30` in `check_benchmark_freshness.py` |
| Partial, Monitor only | OWASP coverage levels: Partial means only the tool-call part of the risk is handled; Monitor only means Airlock can alert but not act | `owasp_agentic_coverage/*.yaml` |
| maps to | The only wording for standards (AIUC-1, OWASP, MITRE ATLAS ...). Never "compliant" or "certified" | `aiuc1_coverage/`, `frameworks_coverage/` |
| scope-claimed, not re-run | How a competitor appears in a comparison: its published scope, no invented numbers | `PRIOR_ART.md`, README |

## Releases and CI

| Term | Means | In the code |
|---|---|---|
| fully shipped | Tagged, GitHub-released, on PyPI with attestations, and cited (`CITATION.cff` moved once PyPI shows the version) | `scripts/CLAUDE.md` release checklist |
| owed CHANGELOG lines | The CHANGELOG text a feature PR parks in its PR body ("Release notes for the next version"), because `[Unreleased]` stays empty; the release PR places it | `CHANGELOG.md`, `scripts/check_changelog.py` |
| merge-before-tag race | `version-tag-guard` on `main` fails when the merge's run starts before the tag exists; re-run that job after tagging | `scripts/check_registry_parity.py`, `check_version_tagged.py` |
| claims gate | A test or script that fails CI when a public claim drifts from the code (counts, versions, dates, README shape) | `scripts/check_*.py`, `tests/test_numeric_claim_parity.py` and siblings |
| by-design code-scanning alerts | CodeQL or Scorecard alerts that are intentional, each with its reason | `docs/security/code-scanning.md` |

## Process

| Term | Means | In the code |
|---|---|---|
| work order | A pasted, structured task list from the maintainer: CONTEXT measured on a fresh clone, existing API, STEP 0, numbered items, a class check, a tail with release steps. Often generated from his scheduled "Opportunities" brief | none |
| WO1, WO2 ... | The numbered work orders of one paste | none |
| re-emit limit | A work-order item is emitted at most twice; after that it is "rostered" and must not be folded into another PR | none |
| class control | A fix that closes a whole class of attack rather than one advisory | none |
| fold | Putting follow-up work into one open PR at one version, closing the separate PRs as superseded | none |
| noticed, not fixed | Defects found while working, reported but kept out of the current PR, then fixed together | none |
| merge all | The maintainer's go-ahead for the PRs open at that moment | none |
| standing approval | His 2026-12-06 blanket approval, within the completeness program, to merge green PRs, tag, release and change settings without asking | none |
| both reviews | The two independent reviews before a security release: a bug and bypass review, and a fail-open hunt | none |
| /init re-run | A periodic audit of every CLAUDE.md against the code by parallel read-only agents | none |
| ForMe, forme-xx | The maintainer's other Claude workspace and its peer sessions, which relay work and his answers | none |
| Stack Watch | A pasted prompt or peer hand-off that brings CVE triage work; can be stale against the tree | none |
| completeness program | The approved eight-phase plan (2026-12-06) to close 45 gaps, one PR and release per phase, ending at 1.0 | none |
| Phase N | One block of that program (Phase 5 = 0.17.0, Phase 6 = 0.18.0, Phase 7 = 1.0.0) | none |
| P0-1 ... P3-9, Y-1 ... | Gap and item IDs from the completeness report and tracking page | none |
| threat families A to L | The completeness report's grouping of about 50 attack classes | none |
| Needs you, section 1, section 2 | Tracking-page tags: items only the maintainer can do; items Claude does alone; items done with him live | none |
