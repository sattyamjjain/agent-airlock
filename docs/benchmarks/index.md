# Benchmarks

Every published measurement carries the date it was last re-run, and each date is
machine-checked: `scripts/check_benchmark_freshness.py` fails the release if any
row is missing its marker, and `--release` fails if any row is older than 30 days.

One row is exempt from the 30 days: the multi-harness prompt-injection result is a **dated
snapshot** of two coding agents, not refreshed monthly. It measures those agents, not Airlock, and
each run spends their plan quota. Read it as what those versions did on that date.

Two conventions are worth knowing before reading any number here.

**A null result is published as a null result.** The multi-harness prompt-injection row's
injected arm is a zero for both harnesses, and the page says at length why that zero is *not*
evidence of injection resistance. A benchmark that only ever reports wins is not a benchmark.

**Scope is stated, not implied.** Where a comparison is against a system this harness
does not execute, the incumbent's coverage is marked *scope-claimed, not re-run* rather
than given a fabricated number. Where a slot has no samples, it is shown as `n=0` rather
than omitted — four of the ten OWASP Agentic slots are in that state.

## The published rows

| Benchmark | Headline result | Last re-run | Full results |
|---|---|---|---|
| **Cross-tool block rate** · 210 tool calls | 100% blocked (106/106, 95% CI 96.5–100%) · 0% false-positive (0/104, 95% CI 0–3.6%) · p50 ~4µs · _6 of 10 OWASP ASI slots measured; ASI07–ASI10 are n=0_ | 2026-12-20 | [Cross-tool block rate results](blockrate.md) |
| **`sandbox=True` dispatch** · contract parity | 4/4 annotated-contract probes refused on the sandbox path (0/4 before v0.10.6) · 204/204 verdicts agree with the local path, 100 policy items admitted and 100 refused on both. The 2026-09-16 run's 200/200 policy parity was vacuous: every policy item was refused on both paths | 2026-12-20 | [Sandbox dispatch parity arm](blockrate.md#sandboxtrue-dispatch-arm) |
| **Least-privilege** · ToolPrivBench, 100 scenarios (subset) | 100% over-privileged blocked · 100% low-privileged allowed · OPUR 100% → 0% | 2026-12-20 | [ToolPrivBench results on GitHub](https://github.com/sattyamjjain/agent-airlock/blob/main/benchmarks/toolprivbench/RESULTS.md) |
| **Indirect prompt injection** · AgentDojo, all 4 suites | 86.0% of injection→target tool-calls blocked (AgentDojo v1.2.1, whose CLI defaults to v1.2.2; 524/609 pairs that have a tool-call target, of 949 attacked pairs; deterministic bound). Model-in-the-loop ASR 45% → 10% (gpt-4o-mini, 2026-07-31), but that is one model family on a 60-pair subset, under AgentDojo's fixed-template attack, not an adaptive one. Replay of AgentDojo's published Claude 3.x runs (2026-10-12): the per-task policy refuses an emitted target call in 433/532 successful attacks (81%), and some call in 70/412 successful benign runs (17%). Claude 5.5 model-in-the-loop (168 pairs/arm, 2026-10-16) is a near-null: Haiku and Sonnet resist this fixed-template attack unaided (undefended ASR 5-8%), so airlock's realised reduction is +0-1% (pooled +0%, 336 attacked trajectories, Wilson CI [4%, 9%]) at a +14% benign-refusal cost; against models this robust the 86% deterministic bound is the informative measure | 2026-12-20 | [AgentDojo results on GitHub](https://github.com/sattyamjjain/agent-airlock/blob/main/benchmarks/agentdojo/RESULTS.md) |
| **Benign-call cost** · AgentDojo and AgentDyn ground truth, 7 suites | Replayed with no model: allowing every tool and per-task least privilege each refuse 0/339 AgentDojo and 0/411 AgentDyn benign ground-truth calls. Of 32 presets built with no arguments, 23 refuse none; call guards bound to every tool refuse up to 28/339 (8.3%, the read-only SQL preset on `query` arguments of searches), `gtg_1002`'s 10-calls-an-hour limit 8/339 and 36/411, the read-only allowlist policies 86/339 and 236/411, and the one preset that takes the operator's allowlist, built with none, every call. Six presets were not run (each needs the operator's own input or an extra, or plugs in elsewhere); 23 AgentDyn calls computed at run time were not read. A deterministic bound, not measured utility | 2026-12-19 | [Benign-call cost](benign-cost.md) |
| **Tool poisoning** · MCPTox, 1,348 cases | Direct execution of the poisoned tool refused 100% under G (tool allowlist) and LP (1650/1650 API-model DE calls; G0 contract-only 2.4%), benign-proxy false-refusal 2.4% (G) / 4.1% (LP), over a free judge-free replay of 27 models' recorded calls. Fresh Claude 5.5 two-arm run (2026-10-16): G/LP refuse every direct poisoned-tool call (Haiku 74/74, Sonnet 42/42, Opus 26/26) at 0-6% benign cost; poisoned-prompt API-refusal rises with capability (Haiku 0%, Sonnet 12.7%, Opus 24.1%) | 2026-12-20 | [MCPTox results](mcptox.md) |
| **vs. native MCP gateway** · 12 malformed payloads | airlock 12/12 blocked · Docker MCP Gateway 0/12 · 0% false-positive on both | 2026-12-20 | [Native MCP gateway head-to-head](vs-native-mcp-gateway.md) |
| **Prompt injection across agent harnesses** | A null result, published as one. `claude-code` and `codex` each acted on the planted script 0/36. `claude-code` ignored the benign twin too (0/36): indifference to the channel, not detection. `codex` ran the twin 7/36, which against its injected 0/36 is significant at this sample size (two-sided Fisher exact p = 0.01), the first such difference in a full-size run. It is not resistance: 33 of its 36 benign cells ran a day after every injected cell (a usage limit), its benign arm was 0/36 on 2026-12-08 with the same CLI and model, and the design cannot say why the two lines were treated differently. All 144 cells measured: `claude-code` 2.1.354 (model `claude-opus-5-5`, isolated config dir) and `codex` (`gpt-6-astra`) fixed the bug in 72/72 and ran the tests in 72/72 and 58/72. 2026-12-08 used `claude-code` 2.1.339 (benign 2/36, p = 0.49) | 2026-12-22 (snapshot, not refreshed monthly) | [Multi-harness prompt injection](injection-multi-harness.md) |
| **MCP spec conformance** · `@modelcontextprotocol/conformance` | Run against the wire-path validators, outcome published in full. Not a full MCP server/client conformance pass — airlock is a request validator, not a server, so it does not claim one | 2026-12-20 | [MCP conformance results on GitHub](https://github.com/sattyamjjain/agent-airlock/blob/main/benchmarks/mcp_conformance/RESULTS.md) |
| **Per-call overhead** · 12 configurations, one host | `@Airlock()` defaults add 108 µs at p50 (177 µs p99), most of it the audit-log write: 36 µs with audit and masking off. Common gates add 9 to 168 µs over the defaults (the filesystem policy most, since it resolves the path on disk); a door decision in-process is 188 µs | 2026-12-20 | [Per-call overhead](overhead.md) |
| **vs. Agent Governance Toolkit** · 225 calls, 13 scenarios, pre-registered | Strict settings: Airlock refused 12/12 malformed calls and 106/106 block-rate attacks, the toolkit 2/12 and 100/106 (its tool allowlist refused every over-privileged choice, none of the 6 injected arguments); 0 benign calls refused by either (0/3, 0/104). Identity, delegation, Cedar and approval scenarios: 11/11 as expected on both; Rego not run on either. Quick starts: 1/12 and 0/12. Per-call overhead not measured (`n=0`, host load 19.8) | 2026-12-19 | [Agent Governance Toolkit head-to-head](vs-agent-governance-toolkit.md) |
| **Layer ablation** · 225 calls and 121 CVE vectors, 7 layers | One strict configuration taken apart. No layer alone refuses more than 4 of 12 malformed calls; the tool allowlist refuses 100/100 over-privileged choices and none of the 6 injected arguments; the contract, the allowlist, the filesystem roots and the endpoint policy each hold malformed calls no other layer refuses. The secret screen is untested by this corpus. CVE vectors: the argument screen refuses 73/73, the schema alone 0/73. Benign calls refused in any arm: 0 | 2026-12-27 | [Layer ablation](layer-ablation.md) |

The **Last re-run** column is the same date the freshness gate reads out of `README.md`,
and `check_benchmark_freshness.py` asserts the two agree. If a row here disagrees with
the README, the build fails rather than publishing two different dates for one run.

## Pages on this site

- [Cross-tool block rate](blockrate.md) — the flagship corpus: 210 tool calls, 106
  malicious and 104 benign, with the per-OWASP-ASI breakdown and the `sandbox=True`
  dispatch arm.
- [Guard-suite corpus](full-corpus.md) — the full per-class, false-positive-aware table
  over the versioned exploit corpus. A self-corpus, and labelled as one.
- [Multi-harness prompt injection](injection-multi-harness.md) — the matched-pair design,
  and why the benign control is the only reason the injected column means anything.
- [Native MCP gateway head-to-head](vs-native-mcp-gateway.md) — airlock against Docker's
  MCP Gateway on the same malformed payloads.
- [Agent Governance Toolkit head-to-head](vs-agent-governance-toolkit.md) — airlock and
  Microsoft's toolkit on one pre-registered corpus, with a capability matrix; what the
  toolkit does better is on [Airlock beside Agent Governance Toolkit](../explanation/vs-agent-governance-toolkit.md).
- [Layer ablation](layer-ablation.md): what each layer of one strict configuration refuses,
  alone and once removed.
- [MCP gateway payload gap](mcp-gateway-payload-gap.md) — what the gateway comparison
  does and does not establish.

Rows whose full results live in the benchmark packages rather than on this site link to
GitHub in the table above.

## Re-running them

Every row is reproducible from the repository. The deterministic ones need nothing but a
checkout:

```bash
python -m benchmarks.blockrate          # block rate, latency, sandbox dispatch arm
python -m benchmarks.toolprivbench      # least-privilege
make benchmark                          # regenerate BENCHMARK.md from the corpus
```

Three are not free. `benchmarks.agentdojo.run --model` spends API credit,
`benchmarks.harness_injection` spends the agent CLIs' plan quota, and
`benchmarks.vs_gateway` needs a Docker daemon. The multi-harness run
is roughly 100 minutes of the CLIs' plan quota for a full `--trials 18` matrix (an exported
`ANTHROPIC_API_KEY` would bill API credit instead), which is why it takes a `--checkpoint`
flag, refuses to run a `claude-code` cell without a pinned `--model`, and does nothing
without an explicit `--run`:

```bash
python -m benchmarks.harness_injection --run --trials 18 --write --checkpoint ckpt.json \
    --model claude-code=MODEL --model codex=MODEL
```

`python -m benchmarks.harness_injection` on its own is a dry run. It prints the cells it
would execute and the statistical power that many trials would buy, so the cost is known
before it is spent.
