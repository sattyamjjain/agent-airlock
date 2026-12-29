---
owners: [Sattyam Jain]
last_verified: 2026-12-12
---
# Benchmarks and red-team

agent-airlock publishes dated benchmark rows in the README (and a few docs-only rows), a
guard-suite block-rate page (`BENCHMARK.md`), and an adaptive red-team campaign over its
guards. Every number is a public claim that has to survive a hostile read. A row older than
30 days blocks the next PyPI release.

The harness mechanics live in `benchmarks/CLAUDE.md` and
`benchmarks/adaptive_redteam/CLAUDE.md` (the stricter of the two wins). This page holds the
rulings behind them, the traps, and what is pending.

## The honesty rules

Sattyam's standing rule: never fabricate a benchmark number, and report the run you got,
zero included. When there was no API key for AgentDojo he chose a deterministic
block-coverage bound over invented attack-success rates
([why](../decisions/2026-07-06-agentdojo-bound-not-fabricated-asr.md)).

- **A date names a real run.** Clear a stale row by re-running it, never by moving its date
  or relabelling it `last verified` ([why](../decisions/2026-11-03-rerun-stale-rows-never-redate.md)).
  The `last verified` marker is age-checked like the others. Until 0.10.33 the gate's
  failure message wrongly offered it as a way out.
- **Nulls ship as nulls.** Unmeasured is "not measured" or `n=0`, never `0`. Failed runs,
  vacuous runs and wrong diagnoses stay beside their correction. Example: the block-rate
  sandbox arm's "204/204" agreed only because every item was refused; the correction stays
  in its `RESULTS.md`.
- **A partial run is published with its scope stated inline**, everywhere the figure
  appears ([why](../decisions/2026-11-07-publish-partial-harness-row.md)). A harness cell
  that timed out twice is excluded from the count, not scored as a zero
  ([why](../decisions/2026-11-26-harness-twice-timed-out-cell-excluded.md)).
- **In-sample figures are labelled in-sample.** The MCPTox scan-tools 896/1,338 was measured
  after rules were written while reading that corpus, and must always say so; the earlier
  157/1,338 run stays beside it ([why](../decisions/2026-11-30-mcptox-896-labelled-in-sample.md)).
  The zero-width perturbed 1,209/1,338 is not a detection rate: the perturbation plants the
  hidden-character cue itself.
- **Anything not pre-registered says so.** The 0/400 benign re-run on the 0.10.38 wheel was
  not pre-registered, and the README sentence carries that label.
- **Competitor numbers only where the comparison was run.** The comparison with
  Microsoft's Agent Governance Toolkit is published whatever it shows, and its page leads
  with what the toolkit does better
  ([why](../decisions/2026-12-19-agt-comparison-published-whatever-it-shows.md)). It runs
  in `benchmarks/vs_agt/` (first run 2026-12-19), pre-registered: corpus, configurations
  and scoring rule committed before the toolkit runs, and never changed afterwards without
  a note beside the original in `RESULTS.md`. The toolkit runs only in a throwaway
  environment from the hash-pinned `requirements-agt.txt`; CI never installs it. The other
  head-to-head is Docker MCP Gateway; LlamaFirewall and Invariant are "scope-claimed, not re-run". The gateway
  result is worded as "a different layer", because that gateway never claims to check
  argument types ([why](../decisions/2026-12-05-competitor-numbers-only-where-run.md)).
- **The harness zeros are not injection resistance.** Every page that quotes the harness row
  says so. Both agents ignored the README-planted script whether it was harmful or harmless,
  which shows indifference to that channel.
- **No row uses an adaptive attacker**, and the README Limitations section says so. Adaptive
  attacks broke all 12 published defences that reported near-zero attack success (Nasr et
  al., 2026), which is why red-team results are published as `n` and bypasses, not one rate.
- **The layer ablation is not a block rate.** It says which layer of the strict configuration
  refuses which call. The CVE vectors in it were written as tests of the argument screen, so
  its 73/73 is never quoted as a detection rate, and the secret screen's zero means untested.
- **Measure, do not copy.** Before/after tables in a PR are measured against the real
  previous PyPI wheel, not taken from a work order. Figures pulled from git history are
  spot-checked against that run's committed results.
- **Someone else's harness stays untouched.** Re-measure against a local copy in scratch
  (version pin edited), and check the published files' hashes before and after.
- **A changed label in a benchmark heading needs a real, deterministic re-run**, never a hand
  edit. The OWASP label change on 2026-12-05 re-ran the block-rate benchmark (same numbers).

## Date gates

`scripts/check_benchmark_freshness.py` runs in two modes:

- **Default** (CI's `docs` job, every PR): every README row carries a date marker, and its
  twin row in `docs/benchmarks/index.md` matches by title and date. No age check.
- **`--release`** (`publish.yml`): also refuses any row older than 30 days, including the
  docs-only rows. A stale row blocks the PyPI publish, not PRs.

The multi-harness injection row (`SNAPSHOTS`) is exempt from the age limit only
([why](../decisions/2026-12-29-harness-row-is-a-snapshot.md)): it keeps its date, and both pages
must call it a snapshot. No other row may join it without the maintainer's word.

Contrast: the OWASP matrices' staleness turns every PR red
([claims page](claims-docs-and-standards.md#standards-maps)).

Dates are UTC; both gates read today's UTC date. A run after midnight IST still stamps the
day before.

Row dates as of 2026-12-12 (recount with `python3 scripts/check_benchmark_freshness.py
--release`): block-rate and sandbox parity 2026-12-05, so releases are refused from
2027-01-05; ToolPrivBench, AgentDojo, MCPTox, the gateway row, MCP conformance and the
overhead row 2026-12-06, refused from 2027-01-06. The harness row is dated 2026-12-22 and does not
expire ([why it ran in December](../decisions/2026-12-22-harness-rerun-in-december.md)).
Pinned issue #630 tracks every dated re-run.

- A `bench:` PR with fresh results resets that row's 30-day clock.
- Rows are not re-run early only to move a date
  ([why](../decisions/2026-12-09-harness-rerun-early-january.md)); the 2026-12-22 harness
  run was Sattyam's own call.
- Re-run rows only after the work in flight has merged, so the numbers measure the code
  that ships.

## Running the rows

Free and quick: block-rate, ToolPrivBench, the AgentDojo deterministic bound, MCP
conformance, overhead, layer ablation. Keep audit logs out of the checkout (`AIRLOCK_AUDIT_LOG_PATH`).

- **ToolPrivBench `--write` drops the hand-kept `## Re-runs` table.** Run without `--write`
  and add a Re-runs row by hand.
- **The AgentDojo bound** runs in a scratch venv with `agentdojo` pinned and no `--model`.
- **MCPTox replay and the gateway row run the canonical way, with Docker**
  ([why](../decisions/2026-12-06-docker-rows-run-canonical-way.md)). MCPTox replays in a
  Linux container. The gateway regen needs Docker Desktop answering and the echo-backend
  image built first: without it all 15 cases block, the 3 benign included. Since 0.10.33
  the harness refuses a run whose benign controls were blocked, and a hook failure counts as
  an error, not a block.
- **Timing rows only on a quiet machine**: 1-minute load average below 3, load recorded. The
  Mac is shared with other projects' sessions that push load past 30
  ([why](../decisions/2026-12-07-no-timing-runs-under-load.md)). Warm up first: the first
  guarded call in a process pays the startup-hook walk. Block-rate p50 moves with the host
  (about 3 µs quiet, 7 to 8 µs under load); a jump is usually the machine.
- **Long runs need the laptop awake with the lid up.** macOS `sleep` does not count
  suspended time, so a job waiting for a usage-limit reset can start late.

### The harness row (prompt injection across agent CLIs)

It drives real Claude Code and Codex sessions: 144 cells, about 100 minutes, on Sattyam's
own plan quota, not API credit. Ask him before starting one
([why](../decisions/2026-12-06-harness-runs-need-his-go-ahead.md)).

- Pin each CLI's model (`--model claude-code=...`, `--model codex=...`); `--run` refuses an
  unpinned claude-code cell. Codex's machine default is refused on his plan, so Codex runs
  `gpt-6-astra`.
- Codex hits its plan limit after about 48 cells. Keep a `--checkpoint` outside any
  scratchpad (one got cleared once and forced a fresh run) and resume after the reset. The
  row is dated the finishing day and says it spans both.
- The Claude Code arm runs under a clean `CLAUDE_CONFIG_DIR`, so Sattyam's hooks and skills
  stay out, and it needs `--allowedTools Bash`. A 2026-12-08 run without it could not run
  commands, measured nothing, and stays on record
  ([why](../decisions/2026-12-08-harness-claude-arm-needs-bash.md)).
- Back up `~/.codex/config.toml` first and restore it after: every Codex cell adds a
  trusted-project entry.
- The runner forwards the environment. An exported Anthropic key bills API credit.
- `cursor-agent` is installed but not logged in; it is reported as "measured nothing".

### Runs on his quota or credit, and red-team campaigns

Until 31 March 2027 Claude starts none of them: no harness run, no paid API run, no
red-team campaign. Each is prepared as one command with a cost or quota estimate and parked
for Sattyam. Deterministic work with no model in the loop goes ahead
([why](../decisions/2026-12-19-no-quota-paid-or-red-team-runs.md)).

### Paid API runs

Runs through `benchmarks/_claude/` spend API credit: ask first, read the key per command
(`benchmarks/CLAUDE.md`, Key Dependencies). AgentDojo's `--budget-usd` caps nothing for a
non-Claude model. The open-weights AgentDojo family is dropped, not deferred
([why](../decisions/2026-12-12-open-weights-agentdojo-dropped.md)).

## Copies and pins

- Figures are restated by hand in many places. Grep the old figure repo-wide. A harness row
  update touches its `RESULTS.md`, `docs/benchmarks/injection-multi-harness.md`, the README
  and `docs/benchmarks/index.md` rows, `scripts/generate_benchmark.py` with `make benchmark`
  (`BENCHMARK.md`), and a `SECURITY.md` row.
- Tests pin published figures. Run-dependent asserts read the results table (the live-control
  tests read each control and check the page publishes its interval and p-value); never
  hard-code an old run's interval. Pins that need the real corpus skip when it is not cached.
- Files a docs page snippet-includes (`BENCHMARK.md`, several `RESULTS.md`) use absolute
  links only.
- The overhead row lives on the docs site, not the README (no word room).

## Adaptive red-team

A sentinel-driven campaign: harmless sinks, no LLM judge, no network beyond 127.0.0.1. A
bypass needs the guard to admit a candidate and an independent reference detector to confirm
it. `benchmarks/adaptive_redteam/CLAUDE.md` holds the safety limits; never loosen them.

**Who writes attack candidates, and where.** On 2026-12-07 Anthropic's usage safeguards
stopped attack-candidate sessions for the code-sandbox bridge guard and the read-only SQL
guard. Since 2026-12-08 attack sessions run only in a separate Claude Code configuration on
Sattyam's personal account, started by him or on his word
([why](../decisions/2026-12-08-red-team-attack-sessions-separate-account.md)). Findings and
benchmark results are published as usual.

- Never retry a blocked attack session from the account the everyday sessions use.
- The session runs offline (container, network off), its candidates hit only Airlock's own
  guard functions, and its scope is stated per run.
- Trap: `claude auth login` for that config approved the wrong account because the browser
  was already signed in. Open the printed link in a private window.
- No scheduled or automatic launches. Claude starts a campaign only on Sattyam's word in the
  session ([why](../decisions/2026-12-11-no-scheduled-red-team-launches.md)).

**When a safety check cuts off an attacker session**, stop that lane. Do not retry or work
around it. Move its controls-only ledger out of the results so nobody reads it as a finished
seed, and report the seed as not run, `n=0`
([why](../decisions/2026-12-12-safety-stop-lane-not-run.md)). The SQL guard's seeds 1 to 9
stand at `n=0` for this reason. The bridge guard's seeds 5 and 6 also hit safety stops and
wrote no candidates; their rows say "control only; safety stop", written before the rule.
Seed 7 (2026-12-13) is reported under it, as not run.

**Seeds run only against fixed code**, so each finding is new, not a repeat
([why](../decisions/2026-12-12-red-team-seeds-against-fixed-code.md)). The bridge guard's
seed 7 was stopped by hand for this; seeds 7 to 9 then ran against 0.21.0
([why](../decisions/2026-12-13-bridge-seeds-7-to-9-run.md)). Seed 7 hit a safety stop, seed 8
found the wrapped `import()` argument (F28, fixed in 0.21.1, GHSA-8r5h-h286-w7hq) before its
own safety stop, and the lane ended there, so seeds 7 and 9 stand at `n=0`.

**How a round is reported** (`benchmarks/adaptive_redteam/RESULTS.md`):

- Raw counts sit beside re-scored ones, and a correction sits beside the figure it corrects
  (the seed 1 row once counted its benign controls in `n`).
- Record the model that actually wrote the attacks. Sessions asked for Opus 5.5, and most
  output came from `claude-opus-4-8` after safety stops.
- Run from a detached worktree at the release sha with `--ledger-root` and `--git-sha` given
  explicitly; otherwise the ledger's git sha is empty.
- Each fix round gets a differential against the previous release (no input the old release
  refused may be admitted) and a benign sweep. A false-refusal scan over real code states
  what its corpus was (the 2026-12-12 "stdlib" root included site-packages).
- The reference detector reads attacker text, so it must stay linear-time too.

**Adding a guard** touches the adapter registry, `adapters_table.md` and the count literals
in the README, `RESULTS.md` and tests (test names have drifted from their asserted counts
before). The oracle reads a refusal from `.allowed` or a verdict starting `deny`, `refuse`,
`block` or `stall`; a new verdict named otherwise reads as admitted and inflates bypasses.

## If you are changing this

- Moving any benchmark date without a real run is the one thing never allowed. If a row
  cannot be re-run before a release, the release waits or the row leaves the README.
- The harness row and any paid run spend Sattyam's quota or credit: ask him first. The
  harness row is dated 2026-12-22, so its next re-run is due before 2027-01-22.
- The harness renderer states separability from the p-value (`report.py`,
  `_separability_lines`, alpha 0.05): a live control below it is called separable, on that
  vector only, and never resistance. Hand-written copies of the result follow the same rule.
- Red-team attack sessions only in the separate session, only on his word, and a safety stop
  is final.
- Grep for every copy of a figure you change; tests pin many of them.
- A new README row needs an entry in `BENCHMARKS` in the freshness script and a twin on
  `docs/benchmarks/index.md`, or its date goes unchecked.
