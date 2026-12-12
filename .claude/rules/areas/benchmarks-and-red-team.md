---
paths:
  - "benchmarks/**"
  - "BENCHMARK.md"
  - "docs/benchmarks/**"
  - "scripts/check_benchmark_freshness.py"
  - "scripts/generate_benchmark.py"
  - "tests/benchmarks/**"
  - "src/agent_airlock/red_team.py"
  - "src/agent_airlock/negotiation_bench.py"
  - "src/agent_airlock/regression_corpus.py"
  - "src/agent_airlock/testing.py"
---
# Benchmarks and red-team: read before changing
- Never fabricate, round up or re-date a number. A date moves only after a real run (UTC day); a stale row is re-run, or the release waits.
- Nulls, failed runs, vacuous runs and wrong diagnoses stay on the record beside their correction; unmeasured is `n=0`, never `0`.
- In-sample, not pre-registered and partial figures carry that label everywhere they are quoted; competitor numbers appear only where the comparison was run.
- Ask Sattyam before a harness run (his Claude Code and Codex plan quota) or any paid API run; timing rows only at load average below 3.
- Red-team attack sessions run only in the separate session on Sattyam's own account, only on his word; a safety stop ends that lane (`n=0`, no retry). Never name that access in a public file.
- Red-team seeds run only against code with the previous findings fixed; raw counts stay beside re-scored ones.
- A changed figure is copied by hand in many places and pinned by tests: grep the old figure repo-wide and move pins with their `RESULTS.md`.
- A new README row needs a `BENCHMARKS` entry in the freshness script and a twin row on `docs/benchmarks/index.md`.
Full context: kb/areas/benchmarks-and-red-team.md
