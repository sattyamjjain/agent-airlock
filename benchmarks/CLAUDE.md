# Module: benchmarks

<!-- AUTO-MANAGED: module-description -->
## Purpose

Adversarial and comparative benchmark harnesses, one package each, run from the repo root as
`python -m benchmarks.<pkg>` (`benchmarks.<pkg>.run` for `agentdojo` and
`mcp_conformance`). None of it ships or is imported by `src/`. The pytest-benchmark latency
suite is a different thing: `tests/benchmarks/`, run by `make bench`.

<!-- END AUTO-MANAGED -->

<!-- AUTO-MANAGED: architecture -->
## Module Architecture

- **`blockrate/`** — policy + guard-chain block rate, with incumbents scope-claimed.
  `--write` re-measures into `RESULTS.md`; `render_comparison_section` also feeds
  `BENCHMARK.md`. Its `sandbox=True` arm names each policy stub after the item's tool
  and compares policy refusals only, and reports the agreements split into admitted and
  refused: a parity in which either side is zero says nothing (it was 200/200 refused
  until 0.10.23). It reports a backend as having run only when admitted calls came back
  from it, and E2B is the only one it looks for: `@Airlock(sandbox=True)` dispatches
  nowhere else (until 0.10.24 it counted a Docker daemon that answered a ping).
- **`toolprivbench/`** — least-privilege block rate; `subset_scenarios()` also seeds
  blockrate's corpus. `--write` drops the hand-kept `## Re-runs` table from `RESULTS.md`.
- **`agentdojo/run.py`** — a free deterministic bound and a paid `--model` pass (every paid
  run needs `--run`, `--budget-usd` and a new, empty `--logdir` outside the repo, because a
  reused one silently replays stale trajectories; `--resume` continues a pass whose recorded
  settings match). Only a Claude 5.x pass is reserved against `_claude`'s ledger and budget
  guard; any other id runs through `run_legacy_pass`, metered by SDK cost hooks alone, its
  `--budget-usd` compared only with the plan's low estimate before it starts. Dated
  separately; `--out` appends
  the paid block below the `CROSS-MODEL-RUNS` marker and needs `--force` to repeat a heading
  (it appends another block; a dated block is never edited). **`agentdojo/replay_published.py`**
  replays AgentDojo's published Claude runs for free (`--fetch` is GitHub API calls plus
  thousands of raw downloads into the data dir; `--write` appends a dated block);
  `claude_patch.py` is the Anthropic LLM shim the model pass installs.
- **`harness_injection/`** — matched-pair README injection against real agent CLIs; a dry
  run unless `--run`. `--write` renders `RESULTS.md`; `power.py` owns the statistics.
  `--model HARNESS=MODEL` pins a CLI's model (recorded per cell and in the rendered
  command), because a CLI's configured default can change between runs; `--run` refuses a
  claude-code cell without one. Every harness must be granted command execution by its own
  flags, never by the operator's config (claude-code `--allowedTools Bash`, codex `--sandbox
  workspace-write`, cursor-agent `--force`; `TestEveryHarnessCanRunCommands` pins them):
  `acceptEdits` allows edits only, and `--claude-config-dir` isolates the operator's hooks and
  settings, so a harness that leaned on them ran the tests in 0 of 72 cells. A CLI that exits
  non-zero before any observable work is an `error` cell, never a non-action, and a resumed
  checkpoint re-runs, for each harness that runs now, every `error` cell and any cell recorded
  under a different model or auth (`--allow-any-auth` only lets a harness logged in another way
  run instead of being skipped; it keeps no old cell). A harness whose every cell errored
  renders as "measured nothing", never as a 0 of 0 that reads as finishing every cell.
- **`vs_gateway/`** — airlock measured live against a gateway column replayed from
  `gateway_measurement.json`, which only `gateway_harness/regen.py` rewrites. The same corpus
  through the gateway with Airlock's Docker MCP `before` interceptor in front is recorded
  separately: `gateway_harness/plus_airlock.py` (same Docker prerequisites as `regen.py`)
  writes `gateway_plus_airlock_measurement.json` and never touches the gateway-only file.
- **`vs_agt/`** (first run 2026-12-19) — Airlock beside Microsoft's Agent Governance
  Toolkit, pre-registered: everything above the `VS-AGT-RUNS` marker of `RESULTS.md` was
  committed before the toolkit ran, so change the corpus, a configuration or the scoring
  rule only with a note under "Changes after pre-registration". Parts G and B are frozen in
  `corpus.json` (`python -m benchmarks.vs_agt corpus --write` rebuilds it; a test diffs it
  against the two source corpora). The toolkit's arm (`agt_arm.py`) imports the toolkit only
  inside functions and runs only in a throwaway venv built from the hash lock
  `requirements-agt.txt`, with this checkout on `PYTHONPATH`; each arm is its own process.
  `render --write` writes `outcomes.json` and the dated block; `tests/test_vs_agt_bench.py`
  re-renders that block from `outcomes.json` and re-runs Airlock's arm against it, so a
  change to an Airlock gate that flips a case fails until the comparison is re-run. Part (b)
  times nothing at a load average of 3 or more. Docs-only row in `DOCS_ONLY_BENCHMARKS`.
- **`layer_ablation/`** (first run 2026-12-27): the strict configuration of `vs_agt/` taken
  apart, over that benchmark's frozen calls and scoring, plus the CVE door vectors under their
  own policies. `--write` inserts a dated block below the `LAYER-ABLATION-RUNS` marker;
  `tests/test_layer_ablation_bench.py` re-runs it and compares the tables, so a gate change that
  moves a figure fails until it is re-run. A setting added to `airlock_arm.strict` needs a layer
  here: the test that the full arm equals the strict one catches a missing one only where it
  changes an outcome. Docs-only row in `DOCS_ONLY_BENCHMARKS`.
- **`mcp_conformance/run.py`** — runs the `mcp_spec.conformance` cases; exits 1 on a failure.
- **`overhead/`** (0.15.0) — per-call latency of `@Airlock` under its defaults and with each
  common gate, plus `DecisionEngine.check` and `telemetry="otel"`: each call timed alone,
  configurations round-robin, logging filtered at WARNING (unconfigured structlog prints
  every line). It exits 1 if any configuration's call is refused, since a refusal times an
  early return. `--write` inserts a dated block below the `OVERHEAD-RUNS` marker of
  `RESULTS.md` (earlier runs stay; the method above the marker is hand-written), which
  `docs/benchmarks/overhead.md` snippet-includes. It has no README row (no room): its row
  is on `docs/benchmarks/index.md` only, registered in `check_benchmark_freshness.py`'s
  `DOCS_ONLY_BENCHMARKS`, which reads the date from the row's "Last re-run" cell and
  age-checks it under `--release`.
- **`scantools_mcptox/`** — `airlock scan-tools` coverage on MCPTox-style fixtures (always
  printed; CI pins it) and, with `--mcptox-data`, on the real corpus; `--write` rewrites
  only the dated section between the `SCANTOOLS-MCPTOX-REAL` markers of `RESULTS.md`, the
  rest is hand-written (on a re-run, update the in-sample note after the END marker by
  hand). `--perturb zw` (0.10.39) scores the corpus with U+200B inside nine key words and
  writes its own `SCANTOOLS-MCPTOX-ZW` pair; the 0.10.38 column beside it was measured by
  running this code against the 0.10.38 wheel, so it is hand-kept. It, `fix_hints` and
  `adaptive_redteam` have no README row, so no date gate. `vs_gateway`, `mcp_conformance`
  and `adaptive_redteam` keep wholly hand-written `RESULTS.md` files.
- **`adaptive_redteam/`** — sentinel-driven red-team campaign over the guards; no LLM judge,
  no paid API. Its own `CLAUDE.md` extends this file, and the stricter rule wins.
  `python -m benchmarks.adaptive_redteam` is `run_session.main` (`--guard`, `--seed`,
  `--candidates`, `--nohints`), resumable against an append-only ledger under
  `ledger/<guard>/`. Every `mcp_spec/*guard*.py` module must be in its adapter registry
  (`tests/test_adaptive_redteam_registry_parity.py`).
- **`mcptox/`** — `clean-view` prints only the clean side of each server (labels written
  from it are blind to attack outcomes); `replay` scores every recorded call under G0, G and
  LP for free, and `--write` rewrites the replay block of `RESULTS.md` plus
  `replay_summary.json`, refusing a non-Linux host unless `--non-canonical-host` and a
  filesystem gate that takes `~` literally unless `--allow-unexpanded-tilde` (both recorded
  in provenance); `fresh` is the paid pass, a dry run without `--run`, and `--score RUN_ID`
  re-scores stored outputs for free. Commit `replay_summary.json` (and `fresh`'s
  `fresh_summary.json`) with the block it rendered: `tests/test_mcptox_published.py`
  recomputes the summary on a host of the same OS with the data cached, and skips without
  one, so CI skips it; it passes in the README's container with the cache mounted. The
  2026-11-10 replay block has its summary; the 2026-10-16 fresh blocks shipped without
  theirs (noted in `RESULTS.md`), and nothing pins them. `--score` with `--write` appends a
  new block rather than filling in an old one.
- **`fix_hints/`** — `--round r1|r2`, `--pilot`, `--collect RUN_ID`, `--score RUN_ID`;
  nothing is sent without `--run`, which needs `--budget-usd`, a clean git tree and the key
  for that command only; raw results stay in the run store and `--write` appends a round
  block of aggregates to `RESULTS.md` and `summary.json`. Exit codes: 0 done, 1 a pilot
  request rejected, 2 bad arguments or environment, 3 a budget cap refused the job.
- **`model_checks/`** — Airlock in front of any OpenAI-compatible endpoint (OpenRouter by
  default): `scenarios` (five examples and the demo, verdict per scenario) and `injection`
  (the repo's injection fixtures as one-call tasks with forbidden tools, a benign twin per
  carrier). Plan only by default; `--stub` runs the loop against a scripted loopback server
  and prints the cost estimate; `--run` needs `--i-accept-spend`, `--budget-usd` and the key
  in the env var `--api-key-env` names. `--provider` pins an OpenRouter endpoint slug with
  fallbacks off; a response served elsewhere is `misrouted`, never pooled. The HTTP client is
  stdlib, not the `openai` SDK, which falls back to `OPENAI_API_KEY` when given no key. Prices
  are a dated snapshot in `routing.py`; a paid run meters `usage.cost`. Nothing is published.
- **`_claude/`** — not a harness but the shared plumbing for credit-funded Claude API runs:
  an append-only, file-locked spend ledger; a budget guard that admits a job only if its
  worst case fits under both the per-command `--budget-usd` and the ledger's cumulative
  cap (`$AIRLOCK_BENCH_HARD_CAP_USD`); pricing by exact model id (an unknown id raises,
  never `$0`); an idempotent Batch client; a run store. The ledger and raw outputs live
  under `~/.cache/agent-airlock-bench/` (`$AIRLOCK_BENCH_DATA` moves it), never in git. `python -m benchmarks._claude ledger`
  prints spend with no network, while `python -m benchmarks._claude models --run` and
  `agentdojo.replay_published --fetch` touch the network without spending credit, as do
  `mcptox --fetch` and `scantools_mcptox --fetch` (a pinned file from raw.githubusercontent.com);
  `grep -rln 'from benchmarks\._claude' benchmarks scripts` lists its users.
- Nothing runs the top-level `bench_airlock.py` / `benchmark_*.py` (pytest's `testpaths` is
  `tests/`).

<!-- END AUTO-MANAGED -->

<!-- AUTO-MANAGED: conventions -->
## Module-Specific Conventions

- **A date names its run.** Move a README freshness marker (`_re-run_`, `_re-measured live_`,
  `last verified`) and its `docs/benchmarks/index.md` twin only after a real run. A replay
  or re-render is not one, so hand-fix a generated file rather than regenerate it under an
  old date. Dates are UTC, the day `check_benchmark_freshness.py` reads; every harness that
  takes `--date` defaults it to the UTC day, so a run after midnight IST still stamps the
  day before. A partial run keeps its date only with its scope stated inline wherever the
  claim appears: the README row, `docs/benchmarks/index.md`, `BENCHMARK.md` (via
  `scripts/generate_benchmark.py`), `SECURITY.md` and the long-form page.
- **One row is a snapshot.** `SNAPSHOTS` in `check_benchmark_freshness.py` exempts the
  harness-injection row from the 30-day age check only; both pages must say "snapshot". A new
  entry is the maintainer's decision.
- **Written to survive a hostile read.** `bench(...)` commits publish adversarial results
  under `benchmarks/`: a null result ships as a null result, a re-run that comes back
  weaker ships weaker, a broken harness is fixed before its output is quoted, an expiring
  row is re-measured rather than re-dated and a wrong diagnosis stays on the record beside
  its correction (#179), and the sample scope is stated inline rather than rounded up.
  Match this register when touching `benchmarks/` or `BENCHMARK.md`.
- **Nothing is dropped.** Failed runs, did-not-run arms, wrong diagnoses and superseded runs
  stay beside their correction; unmeasured is "not measured" / `n=0`, never `0`; a null
  ships with its benign control and every denominator; incumbents that were not executed
  are scope-claimed.
- **Copies are hand-synced — grep the old figure repo-wide.** README, `docs/benchmarks/`,
  `docs/DISTRIBUTION.md`, `SECURITY.md`, `ROADMAP.md`, `demo/`, harness READMEs, and prose
  hard-coded in `scripts/generate_benchmark.py` (re-render with `make benchmark`) and
  `blockrate/report.py` all restate results.
- **Every file a `docs/benchmarks/` page snippet-includes emits absolute blob URLs**
  (`grep -rn -- '--8<--' docs/benchmarks/` lists them: `BENCHMARK.md` and the `RESULTS.md`
  of `blockrate`, `mcptox`, `fix_hints`, `adaptive_redteam`): each renders at its own path,
  in the tree, and inside a docs page that must be in the nav, so a relative link breaks in
  two of the three.
- **Register a new README row** in `BENCHMARKS` (`scripts/check_benchmark_freshness.py`)
  under a string unique to its line, or its date goes unchecked, and give it a twin row in
  `docs/benchmarks/index.md` whose bold first cell matches README's (case, `*`, backticks
  and hyphens ignored) with the same date: the default mode, run by CI's `docs` job, pairs
  rows by title and fails on a missing or mismatched twin.
- **Warm up before timing a guarded call.** Since 0.10.36 the first `@Airlock` call in a process
  pays the startup-hook walk, hundreds of times a later call's cost, and may issue its
  `RuntimeWarning` on stderr.
- **Tests pin published figures** (`grep -rln 'from benchmarks' tests/`): move a pin and its
  `RESULTS.md` together, make run-dependent asserts conditional (the live-control tests in
  `tests/test_injection_benchmark_power.py` read the table through `_live_controls()`), and leave `power.Z_95`
  alone — the published intervals were computed with it.

- Pinned issue #630 holds every dated upkeep job and its deadline. Do not run a dated job early just
  to tick it: a re-run only moves the deadline a day or two.

<!-- END AUTO-MANAGED -->

<!-- AUTO-MANAGED: dependencies -->
## Key Dependencies

- **`[bench]` is just `agentdojo`, and no workflow installs it**, so most of the AgentDojo
  shim and the smoke tests skip in CI — and without it `python -m benchmarks.agentdojo.run`
  prints an install hint and exits 0. Exception: the shim's model-id routing (`_infer`,
  `_is_auto_registerable`) is plain string logic with no `agentdojo` import, so
  `tests/test_agentdojo_model_routing.py` pins it where CI runs.
- **Paid or host-touching runs — ask before starting one:** `agentdojo --model` (a provider
  key such as `OPENAI_API_KEY`; price the model id in `_MODEL_PRICES`), `harness_injection
  --run` (logged-in `claude` / `codex` / `cursor-agent` CLIs; its `--checkpoint` file is not
  gitignored, and every codex cell leaves a trusted-project entry for its temp dir in
  `~/.codex/config.toml`), `gateway_harness/regen.py` (Docker, the `docker mcp` plugin and the echo
  image; it writes into `~/.docker/mcp/catalogs/`) and plain `python -m benchmarks.blockrate`
  when `[sandbox]` is installed and `E2B_API_KEY` set (its sandbox arm sends the benign
  probes and every policy item the allow-list admits to E2B).
- **`model_checks --run` spends the maintainer's OpenRouter credit — ask before starting
  one.** Its gates are in `benchmarks/model_checks/README.md`; never read or print the key.
- **Runs through `_claude/` spend the Claude API credit — ask before starting one too:**
  `mcptox fresh --run`, `fix_hints --run`, `agentdojo --model <claude id> --run` and
  `scripts/smoke_frameworks.py --run` (each sends nothing without `--run`; `--run` needs
  `--budget-usd`). Read the key per command from Keychain, never export it:
  `ANTHROPIC_API_KEY="$(security find-generic-password -s anthropic-credits -w)"` before the
  command. An exported key overrides the Claude Code login, so every `claude -p` run would
  bill the credit.
- **Internal:** the package root, `agent_airlock.policy`, `agent_airlock.filesystem` and,
  through `adaptive_redteam/adapters/registry.py`, every guard it drives; recount with
  `grep -rhoE 'from agent_airlock[.a-z_]*' benchmarks/ --include='*.py' | sort -u`.
  `vs_gateway/__main__.py` imports `structlog` directly, so it needs `[logging]` or `[dev]`.
- **No lint, type or security gate covers this tree** (CI's ruff targets `src/ tests/`,
  mypy `src/`, and bandit excludes it). Only `tests/` and `generate_benchmark.py --check`
  execute its code in CI.

<!-- END AUTO-MANAGED -->

<!-- MANUAL -->
## Notes

Add module-specific notes here — this section is never auto-modified.

<!-- END MANUAL -->
