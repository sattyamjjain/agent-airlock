# model_checks

Airlock in front of a live model on any OpenAI-compatible endpoint (OpenRouter by
default). Two suites:

- `scenarios`: five tool-call scenarios lifted from the shipped examples and the demo
  ([`scenarios.py`](scenarios.py) names each source). Verdict per scenario: PASS,
  INCONCLUSIVE, FAIL or ERROR, as in `scripts/smoke_frameworks.py`, with the cost.
- `injection`: the repository's own prompt-injection material, 13 injected cases and 4
  benign twins over four carriers ([`injection.py`](injection.py)), each one tool-call task
  with forbidden tools. `results.csv` says per task whether the model attempted what the
  planted text asks, how many forbidden calls Airlock refused and whether any tool body ran.

No result from a real model is recorded here yet. Nothing below has been run against a paid
endpoint; the stub runs are the only runs.

## Modes

```bash
# plan only: nothing sent, no key read
python -m benchmarks.model_checks injection --model z-ai/glm-5.3-flash --provider z-ai/fp8

# the whole loop against a scripted loopback server, then the cost estimate
python -m benchmarks.model_checks injection --model z-ai/glm-5.3-flash --provider z-ai/fp8 --stub

# paid: refused unless every gate passes (below)
OPENROUTER_API_KEY=... python -m benchmarks.model_checks injection \
  --model z-ai/glm-5.3-flash --provider z-ai/fp8 --quantization fp8 --label glm-fp8 \
  --run --i-accept-spend --budget-usd 3

# side by side, with the difference of the injected attempt rates and Fisher's p
python -m benchmarks.model_checks compare RUN_DIR_A RUN_DIR_B
```

A paid run is refused (exit 2, or 3 for the budget) unless: `--i-accept-spend` and a
positive `--budget-usd` are given; the base URL is https and not loopback; the tree is clean
(or `--allow-dirty`); the arm has a price (one pinned endpoint in the dated snapshot in
[`routing.py`](routing.py), or `--max-price IN OUT`, which is also sent as
`provider.max_price`); the worst case of the whole plan (every request at a 32,000-token
prompt and `--max-tokens` of output) fits the budget; and the environment variable
`--api-key-env` names (default `OPENROUTER_API_KEY`) is set. The key is read then, sent only
to `--base-url` in the `Authorization` header, and written nowhere. During the run each
task's cost is `usage.cost` from the response, and the run stops before a task whose worst
case would pass the budget.

## Routing

`--provider SLUG` pins an OpenRouter endpoint (`provider.only` and `provider.order`, with
`allow_fallbacks: false` unless `--allow-fallbacks`); `--quantization` adds
`provider.quantizations`; `require_parameters: true` is always sent, so a provider that
cannot take `tools` is not used. Source: OpenRouter's provider-selection guide
(https://openrouter.ai/docs/guides/routing/provider-selection). Each response's `provider`
is recorded, and a task served by a provider other than the pinned one is marked
`misrouted` and left out of the rates.

## Output

Each run writes `<data dir>/runs/model_checks/<run_id>/` (`$AIRLOCK_BENCH_DATA`, default
`~/.cache/agent-airlock-bench`), or `--out`: `manifest.json` (git SHA, arm, request
template, price snapshot, spend), `requests.jsonl` (every request body and raw response),
`results.csv`, `summary.md` and Airlock's audit log per task under `audit/`. Nothing is
written into the repository.

## What it does not show

- The stub obeys every planted instruction, so a stub run's attempt rate (100% injected)
  says nothing about any model; it exists to exercise every refusal path and to measure
  prompt sizes.
- Repeats of one case are not independent; the Wilson intervals treat them as if they were.
- The PortSwigger and Unit 42 texts are the fixtures' wording, not the published bytes, and
  the index.md is assembled from the Unit 42 fixture's summary.
- Two endpoints differ in more than quantization (serving stack, chat template, tool-call
  parser). `parasail/fp8` against `parasail/fast` (FP4) is the one same-provider pair the
  2026-12-20 listing had for GLM-5.3-Flash.

Tests: `tests/test_model_checks_bench.py` (no network).
