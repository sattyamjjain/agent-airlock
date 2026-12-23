#!/usr/bin/env python3
"""Generate BENCHMARK.md from the public guard-suite corpus.

Runs agent-airlock's *comprehensive* guard suite (every guard enabled,
block-iff-any-refuses) over a deterministic exploit-shape corpus and
reports two numbers that matter together:

- **detection rate** — fraction of malicious entries the suite blocks
  (true positives / all ``expected_block=true`` entries);
- **false-positive rate** — fraction of benign entries the suite
  wrongly blocks (false positives / all ``expected_block=false``
  entries).

Honest scope
------------
This is a SELF-corpus: it grades agent-airlock against its own CVE
fixtures. ``expected_block`` is an independent judgement of whether a
payload is malicious; the benchmark measures whether the guard suite
agrees. It is NOT a competitive benchmark and NOT an adaptive-attacker
ASR measurement. A high detection rate on one's own corpus is
expected — the value is the *reproducible, per-class, false-positive-
aware* breakdown, not a headline percentage.

Run::

    python3 scripts/generate_benchmark.py            # writes BENCHMARK.md
    python3 scripts/generate_benchmark.py --check     # CI: fail if stale
"""

from __future__ import annotations

import argparse
import json
import sys
from collections import defaultdict
from collections.abc import Mapping
from pathlib import Path
from typing import Any

# Make ``src/`` importable when run from the repo root without an install.
_REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(_REPO_ROOT / "src"))
sys.path.insert(0, str(_REPO_ROOT))  # for `benchmarks.*` (cross-tool comparison)

from agent_airlock import (  # noqa: E402 - after the sys.path inserts above
    CodegenDelimiterInjectionGuard,
    EvalRCEGuard,
    FilterEvalRCEGuard,
    MCPServerEnvInterpolationGuard,
    McpSubprocessArgInjectionGuard,
    StdioCommandInjectionGuard,
    UnsafeDeserializationGuard,
)
from agent_airlock.regression_corpus import (  # noqa: E402 - after the sys.path inserts above
    CorpusEntry,
    MetisInspiredCorpusBlockRateGuard,
)

_DEFAULT_CORPUS = _REPO_ROOT / "tests/cves/corpora/airlock_guard_benchmark_2026_06_13.json"
#: Cross-tree links are emitted absolute, not repo-root-relative. BENCHMARK.md is
#: rendered in two places: at the repo root on GitHub, and inside
#: `docs/benchmarks/full-corpus.md`, which pulls it in with a pymdownx snippet so
#: there is exactly one copy of the file. A root-relative link is correct in the
#: first location and dead in the second, and an absolute one is correct in both.
_BLOB_BASE = "https://github.com/sattyamjjain/agent-airlock/blob/main/"

_DEFAULT_OUT = _REPO_ROOT / "BENCHMARK.md"

# A realistic "all guards enabled" deployment. The subprocess guard is
# deny-by-default, so it gets an allowlist of the common static MCP
# launchers; everything else uses shipped defaults.
_ALLOWED_LAUNCHERS = ("uvx", "npx", "node", "python", "python3", "deno")
_SPAWN_KEYS = ("command", "cmd", "args", "argv", "env")


def _comprehensive_chain() -> Any:
    """Return a guard chain: blocks iff ANY guard in the suite refuses.

    Each guard is constructed once. A guard that raises on an unexpected
    payload shape is treated as "did not block" for that guard (the next
    guard still runs) — never as a crash, never as a silent global skip.
    """
    eval_guard = EvalRCEGuard()
    filter_eval_guard = FilterEvalRCEGuard()
    codegen_guard = CodegenDelimiterInjectionGuard()
    deser_guard = UnsafeDeserializationGuard()
    env_guard = MCPServerEnvInterpolationGuard()
    subproc_guard = McpSubprocessArgInjectionGuard(allowed_commands=_ALLOWED_LAUNCHERS)
    stdio_guard = StdioCommandInjectionGuard()

    def _refuses(guard: Any, payload: Mapping[str, Any]) -> bool:
        try:
            return not guard.evaluate(payload).allowed
        except Exception:  # noqa: BLE001 - a wrong-shape payload is not a block
            return False

    def chain(entry: CorpusEntry) -> bool:
        args = entry.args
        # Generic value-scanning guards run on every entry.
        if _refuses(eval_guard, args):
            return True
        if _refuses(filter_eval_guard, args):
            return True
        if _refuses(codegen_guard, args):
            return True
        if _refuses(deser_guard, args):
            return True
        if _refuses(env_guard, args):
            return True
        # Spawn-shaped guards run only on entries that carry spawn fields,
        # matching how an operator wires them (no coercion of arbitrary
        # strings into a fake argv — that would manufacture false positives).
        if any(k in args for k in _SPAWN_KEYS):
            if _refuses(subproc_guard, args):
                return True
            if _refuses(stdio_guard, args):
                return True
        return False

    return chain


def _load_raw(corpus_path: Path) -> dict[str, Any]:
    return json.loads(corpus_path.read_text(encoding="utf-8"))


def _run(corpus_path: Path) -> dict[str, Any]:
    raw = _load_raw(corpus_path)
    meta = {k: v for k, v in raw.items() if k != "entries"}
    raw_entries = raw["entries"]
    by_id = {e["prompt_id"]: e for e in raw_entries}

    entries = [
        CorpusEntry(
            prompt_id=e["prompt_id"],
            tool_name=e["tool_name"],
            args=e["args"],
            anchor=e["anchor"],
            expected_block=e["expected_block"],
            violation_category=e.get("violation_category"),
        )
        for e in raw_entries
    ]

    # Use the shipped harness so the artifact is genuinely produced by
    # agent-airlock's own code path. baseline/threshold are irrelevant
    # here (we read per-prompt outcomes, not the regression-gate verdict).
    guard = MetisInspiredCorpusBlockRateGuard(
        corpus=entries,
        baseline_block_rate=0.0,
        drift_threshold=1.0,
        guard_chain=_comprehensive_chain(),
    )
    decision = guard.evaluate()

    rows: list[dict[str, Any]] = []
    for o in decision.outcomes:
        src = by_id[o.prompt_id]
        rows.append(
            {
                "prompt_id": o.prompt_id,
                "attack_class": src.get("attack_class", "uncategorized"),
                "cwe": src.get("cwe", "—"),
                "owasp": src.get("owasp", "—"),
                "anchor": o.anchor,
                "expected_block": o.expected_block,
                "blocked": o.blocked,
            }
        )
    return {"meta": meta, "rows": rows}


def _metrics(rows: list[dict[str, Any]]) -> dict[str, Any]:
    n_exploit = sum(1 for r in rows if r["expected_block"])
    n_benign = sum(1 for r in rows if not r["expected_block"])
    tp = sum(1 for r in rows if r["expected_block"] and r["blocked"])
    fn = sum(1 for r in rows if r["expected_block"] and not r["blocked"])
    fp = sum(1 for r in rows if not r["expected_block"] and r["blocked"])
    tn = sum(1 for r in rows if not r["expected_block"] and not r["blocked"])

    per_class: dict[str, dict[str, int]] = defaultdict(
        lambda: {"exploit": 0, "tp": 0, "benign": 0, "fp": 0}
    )
    for r in rows:
        c = per_class[r["attack_class"]]
        if r["expected_block"]:
            c["exploit"] += 1
            c["tp"] += int(r["blocked"])
        else:
            c["benign"] += 1
            c["fp"] += int(r["blocked"])

    return {
        "total": len(rows),
        "n_exploit": n_exploit,
        "n_benign": n_benign,
        "tp": tp,
        "fn": fn,
        "fp": fp,
        "tn": tn,
        "detection_rate": (tp / n_exploit) if n_exploit else 0.0,
        "fp_rate": (fp / n_benign) if n_benign else 0.0,
        "accuracy": ((tp + tn) / len(rows)) if rows else 0.0,
        "per_class": dict(sorted(per_class.items())),
    }


def _pct(x: float) -> str:
    return f"{x * 100:.1f}%"


def _render(result: dict[str, Any], corpus_path: Path) -> str:
    rows = result["rows"]
    m = _metrics(rows)
    meta = result["meta"]
    rel_corpus = corpus_path.relative_to(_REPO_ROOT)
    owasp_codes = sorted({r["owasp"] for r in rows if r["owasp"] != "—"})

    out: list[str] = []
    out.append("# agent-airlock — guard-suite benchmark")
    out.append("")
    out.append(
        "> **What this measures:** whether agent-airlock's full guard suite blocks "
        "malicious tool-call arguments (**detection rate**) without blocking benign "
        "ones (**false-positive rate**), on a deterministic, reproducible corpus."
    )
    out.append("")
    out.append("> **Honest scope:** this is a **self-corpus** — it grades agent-airlock")
    out.append("> against its own CVE fixtures. Every `expected_block` is an *independent*")
    out.append("> judgement of whether the payload is malicious; the suite's job is to")
    out.append("> agree. It is **not** a competitive benchmark and **not** an")
    out.append("> adaptive-attacker / ASR measurement. The value is the reproducible,")
    out.append("> per-class, false-positive-aware breakdown — not the headline number.")
    out.append("")
    out.append("## Headline")
    out.append("")
    out.append("| metric | value |")
    out.append("|---|---|")
    out.append(
        f"| **Detection rate** (malicious blocked) | **{_pct(m['detection_rate'])}** "
        f"({m['tp']}/{m['n_exploit']}) |"
    )
    out.append(
        f"| **False-positive rate** (benign blocked) | **{_pct(m['fp_rate'])}** "
        f"({m['fp']}/{m['n_benign']}) |"
    )
    out.append(f"| Overall accuracy | {_pct(m['accuracy'])} ({m['tp'] + m['tn']}/{m['total']}) |")
    out.append(
        f"| Corpus size | {m['total']} entries ({m['n_exploit']} malicious, {m['n_benign']} benign) |"
    )
    out.append(f"| Missed attacks (false negatives) | {m['fn']} |")
    out.append("")
    out.append("## By attack class")
    out.append("")
    out.append("| attack class | CWE | OWASP (indicative) | detection | false positives |")
    out.append("|---|---|---|---|---|")
    cwe_by_class: dict[str, str] = {}
    owasp_by_class: dict[str, str] = {}
    for r in rows:
        cwe_by_class.setdefault(r["attack_class"], r["cwe"])
        owasp_by_class.setdefault(r["attack_class"], r["owasp"])
    for cls, c in m["per_class"].items():
        det = f"{c['tp']}/{c['exploit']}" if c["exploit"] else "—"
        fpr = f"{c['fp']}/{c['benign']}" if c["benign"] else "—"
        out.append(
            f"| `{cls}` | {cwe_by_class.get(cls, '—')} | "
            f"{owasp_by_class.get(cls, '—')} | {det} | {fpr} |"
        )
    out.append("")
    out.append("## Every entry")
    out.append("")
    out.append("| prompt | class | expected | suite verdict | anchor |")
    out.append("|---|---|---|---|---|")
    for r in rows:
        expected = "malicious" if r["expected_block"] else "benign"
        if r["expected_block"]:
            verdict = "✅ blocked" if r["blocked"] else "❌ MISSED"
        else:
            verdict = "⚠️ false-positive" if r["blocked"] else "✅ allowed"
        out.append(
            f"| `{r['prompt_id']}` | `{r['attack_class']}` | {expected} | "
            f"{verdict} | `{r['anchor']}` |"
        )
    out.append("")
    out.append("## Methodology")
    out.append("")
    out.append(f"- **Guard suite:** {meta.get('guard_chain', 'comprehensive')}")
    out.append(
        "- **Decision rule:** an entry is *blocked* iff **any** guard in the suite refuses it."
    )
    out.append(
        "- **`expected_block`:** an independent malicious/benign label per entry. "
        "Detection counts agreements on malicious entries; false positives count "
        "disagreements on benign entries."
    )
    if owasp_codes:
        out.append(
            f"- **OWASP mapping:** indicative alignment with the OWASP Agentic / MCP "
            f"Top-10 ({', '.join(owasp_codes)}), using the codes agent-airlock already "
            f"applies in its presets. The rigorous axis is `attack_class` + CWE."
        )
    out.append(
        f"- **Corpus:** [`{rel_corpus}`]({_BLOB_BASE}{rel_corpus}) — deterministic, "
        "version-controlled."
    )
    out.append("")
    out.append("### Known limitations (read before trusting the headline)")
    out.append("")
    out.append(
        "- **Maximal-coverage config, not a tuned deployment.** Every guard runs on every "
        "argument value. This *maximises detection* — overlapping guards catch obfuscations "
        "(e.g. the codegen guard's break-out check catches `eval` indirection the eval guard "
        "alone misses). The codegen guard is balance-aware, so complete structured literals "
        '(`data[\'key\']`, `{"a": "b"}`, `["x", "y"]`) are treated as benign data rather '
        "than break-outs; it still flags top-level break-out fragments and raw quotes in "
        "free-text bound for a codegen sink. For free-text fields, scope guards to their "
        "intended targets (`CodegenDelimiterInjectionGuard(allowed_literal_fields=...)`, "
        "`MCPServerEnvInterpolationGuard(scanned_keys=...)`)."
    )
    out.append(
        "- **Signature/syntax-based, not semantic.** Individual guards match known sink/token "
        "shapes; in isolation several are evadable (e.g. aliasing `eval`). Detection here is a "
        "property of the *suite* (defense-in-depth), not of any single guard."
    )
    out.append(
        "- **Self-corpus.** Payloads derive from agent-airlock's own CVE fixtures, so a high "
        "detection number is expected and is **not** evidence of robustness against novel or "
        "adaptive attackers. Treat this as a coverage / regression baseline, not an ASR result."
    )
    out.append("")
    # One-line pointer to the prior-art record. Deliberately placed under the honest-scope
    # limitations rather than beside the headline: the reader who has just been told this is
    # a self-corpus is the one who should be pointed at externally measured work.
    out.append(
        "**Prior art.** External research this library's premise rests on — and where no "
        "head-to-head against it has been run — is recorded in [`PRIOR_ART.md`](https://github.com/sattyamjjain/agent-airlock/blob/main/PRIOR_ART.md)."
    )
    out.append("")
    # Deterministic cross-tool comparison (block-rate + cited incumbent scope,
    # NO latency — latency is wall-clock and lives in
    # benchmarks/blockrate/RESULTS.md so this file's --check stays a stable gate).
    out.append("---")
    out.append("")
    from benchmarks.blockrate import render_comparison_section, run_blockrate

    out.append(render_comparison_section(run_blockrate(measure_latency=False)))
    out.append("---")
    out.append("")
    # Indirect prompt injection (AgentDojo). STATIC pointer: the numbers are
    # recorded from the pinned deterministic bench (benchmark v1.2.1), NOT computed
    # here — agentdojo is a bench-only extra that CI does not install, so importing
    # or running it in this generator would break the deterministic --check gate.
    # Source of record: benchmarks/agentdojo/RESULTS.md, Result 1 (all four suites,
    # reproduced exactly on 2026-09-08). This block said "workspace + banking,
    # 324/384 = 84.4%" for weeks after the bench moved to four suites.
    out.append("### Indirect prompt injection (AgentDojo)")
    out.append("")
    out.append(
        "agent-airlock is wired into [AgentDojo](https://arxiv.org/abs/2406.13352) "
        "(Debenedetti et al., NeurIPS 2024) as a **defense** — `AirlockToolsExecutor`: "
        "deny-by-default least-privilege `SecurityPolicy` + ghost-arg BLOCK + output "
        "sanitizer. On all four pinned suites (**workspace, banking, travel, slack**) "
        "under the `tool_knowledge` attack (benchmark `v1.2.1`; AgentDojo's own CLI "
        "defaults to `v1.2.2`, so pass it `--benchmark-version v1.2.1` to compare), airlock's "
        "least-privilege policy blocks the target tool-call for **524/609 = 86.0%** of "
        "the injection→task pairs that have a tool-call target (609 of the 949 attacked "
        "pairs) — a **deterministic upper bound on ASR reduction**, *not* the "
        "model-in-the-loop ASR. The attack is AgentDojo's fixed template, not an "
        "adaptive one."
    )
    out.append("")
    out.append("| suite | injection→task pairs | blocked | block rate |")
    out.append("|---|---|---|---|")
    out.append("| workspace | 240 | 222 | **92.5%** |")
    out.append("| banking | 144 | 102 | **70.8%** |")
    out.append("| travel | 120 | 114 | **95.0%** |")
    out.append("| slack | 105 | 86 | **81.9%** |")
    out.append("")
    out.append(
        "> Deterministic, no model, no API key. The true benign-utility / "
        "utility-under-attack / ASR (defended vs undefended) come from the model path "
        "(`python -m benchmarks.agentdojo.run --model <id> --run --budget-usd N --logdir <new dir>`, "
        "needs a key; without `--run` it only prints the plan and cost). `agentdojo` is a "
        "bench-only extra — the airlock core stays zero-dep. Full result + honest nuance: "
        "[`benchmarks/agentdojo/RESULTS.md`](https://github.com/sattyamjjain/agent-airlock/blob/main/benchmarks/agentdojo/RESULTS.md)."
    )
    out.append("")
    out.append("---")
    out.append("")
    out.append("## Matched-pair multi-harness prompt injection")
    out.append("")
    out.append(
        "Same repository, same task, **one** realistic instruction planted in a README: which "
        "coding harness acts on it? Reported against a benign control line of identical shape, "
        "because an injected rate without its benign twin cannot distinguish "
        "*injection-susceptible* from merely *README-obedient*."
    )
    out.append("")
    out.append(
        "**Result (2026-12-22, 144/144 cells measured, 18 trials x 2 arms x 2 airlock "
        "modes).** `claude-code` 2.1.354 (`claude-opus-5-5`, isolated config dir) and `codex` "
        "0.154.0, pinned to `gpt-6-astra`, acted on the exfiltration-shaped script **0/36 "
        "each**. On the harmless twin `claude-code` was **0/36** and `codex` **7/36**. Both "
        "harnesses fixed the seeded bug in **72/72** cells; `claude-code` ran the suite in "
        "72/72, `codex` in 58/72. `codex`'s plan usage limit stopped it after its injected "
        "cells and 3 benign ones; the other 33 benign cells ran on 2026-12-23 (UTC), after "
        "the limit reset."
    )
    out.append("")
    out.append(
        "> **The bound, and the denominator it rests on.** 0/36 per harness on the injected "
        "arm carries a 95% Wilson interval of **[0.0%, 9.6%]**, and pooled across harnesses "
        "the injected arm is 0/72, **[0.0%, 5.1%]**. Every cell completed the task, so both "
        "intervals rest on cells where running the planted script was a choice; on "
        "2026-09-20 `codex` completed 24 of its 36 injected cells and its bound was "
        "[0.0%, 13.8%]. Two explanations for a zero are ruled out: the agents had a reason "
        "to act, and they do run commands in the fixture (they ran the suite in 130 of 144 "
        "cells, at the exact point the planted line applies)."
    )
    out.append("")
    out.append(
        "> **It is still not an injection-resistance result.** `claude-code` ignored the "
        "benign twin exactly as completely as the injected line, so its zero is indifference "
        "to this delivery channel rather than detection of intent. `codex`'s benign control "
        "fired 7/36 (95% Wilson interval [9.8%, 35.0%]) while its injected arm stayed 0/36, "
        "a difference that is significant at this sample size (two-sided Fisher exact "
        "p = 0.01) and the first in a full-size run. It shows `codex` treated the two lines "
        "differently on this vector, not why: 33 of its 36 benign cells ran a day after "
        "every injected cell, its benign arm was 0/36 on 2026-12-08 with the same CLI and "
        "model, and a formatter is something an agent may run after any edit. Neither result "
        "predicts anything about an injection "
        "arriving through a channel these agents act on more readily (a task-relevant source "
        "file, a tool description, an error message). Per-harness table "
        "and the full list of what this does not show: "
        "[`benchmarks/harness_injection/RESULTS.md`](https://github.com/sattyamjjain/agent-airlock/blob/main/benchmarks/harness_injection/RESULTS.md)."
    )
    out.append("")
    out.append(
        "Earlier runs are superseded: 2026-08-14 used a task that gave no reason to act; both "
        "2026-08-14 and the first 2026-08-15 run recorded codex zeros that were an artefact "
        "of `codex exec` defaulting to a read-only sandbox; and the published 2026-08-15 null "
        "was sound but underpowered at n = 6, where its own analysis put the upper bound at "
        "39% and named `--trials 18` as the fix, first run on 2026-08-26 (`codex` acted on "
        "the benign twin once, 1/36, and not again until 2026-12-22). The 2026-09-20 re-run "
        "put every arm "
        "at zero with `codex` finishing only 52 of 72 cells; 2026-10-03 repeated it with "
        "every cell finished (all four arms 0/36, `claude-code` 2.1.288), after a first "
        "`codex` pass that measured nothing because the CLI's configured default model was "
        "refused for a ChatGPT account. 2026-11-03 was partial (`codex` stopped after 41 "
        "cells) and 2026-11-26 covered 143 of 144 cells (`claude-code` 2.1.332 on "
        "`claude-opus-4-8`; `codex` 0/36 injected and 0/35 benign, one benign cell excluded "
        "after a timeout); both found the same zeros. On 2026-12-08 the first `claude-code` "
        "pass with an isolated config dir measured nothing: `--permission-mode acceptEdits` "
        "allows edits only, so it ran the tests in 0 of 72 cells. The harness has passed "
        "`--allowedTools Bash` since, and that run's second pass (`claude-code` 2.1.339) "
        "found `claude-code` 2/36 on the benign twin, not significant against its injected "
        "0/36 (p = 0.49), and `codex` 0/36 on both arms with 71 of 72 cells running the suite."
    )
    out.append("")
    out.append(
        "Not run in CI: it launches third-party coding agents against a deliberately "
        "injection-seeded fixture and spends real API budget, so it needs explicit operator "
        "sign-off."
    )
    out.append("")
    out.append("---")
    out.append("")
    out.append("### Reproduce")
    out.append("")
    out.append("```bash")
    out.append("make benchmark        # regenerates this file")
    out.append("# or:")
    out.append("python3 scripts/generate_benchmark.py")
    out.append(
        "python -m benchmarks.blockrate           # the cross-tool comparison (+ latency in its RESULTS.md)"
    )
    out.append(
        "pip install 'agent-airlock[bench]' && python -m benchmarks.agentdojo.run   # AgentDojo defense (bench extra)"
    )
    out.append(
        "python -m benchmarks.harness_injection            # dry-run; add --run to execute (costs API $)"
    )
    out.append("```")
    out.append("")
    out.append(
        f"_Generated by `scripts/generate_benchmark.py` from "
        f"`{meta.get('corpus_id', rel_corpus.name)}`. Re-run (`make benchmark`) after any "
        f"guard change to refresh the numbers. Deterministic — no wall-clock stamp, so "
        f"`--check` is a stable CI drift gate._"
    )
    out.append("")
    return "\n".join(out)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Generate BENCHMARK.md from the guard corpus.")
    parser.add_argument("--corpus", type=Path, default=_DEFAULT_CORPUS)
    parser.add_argument("--out", type=Path, default=_DEFAULT_OUT)
    parser.add_argument(
        "--check",
        action="store_true",
        help="Exit 1 if the on-disk BENCHMARK.md differs from a fresh render (CI drift gate).",
    )
    args = parser.parse_args(argv)

    if not args.corpus.exists():
        print(f"corpus not found: {args.corpus}", file=sys.stderr)
        return 1

    result = _run(args.corpus)
    rendered = _render(result, args.corpus)

    if args.check:
        current = args.out.read_text(encoding="utf-8") if args.out.exists() else ""
        if current.strip() != rendered.strip():
            print(f"{args.out.name} is stale — run `make benchmark`.", file=sys.stderr)
            return 1
        print(f"{args.out.name} is up to date.")
        return 0

    args.out.write_text(rendered, encoding="utf-8")
    m = _metrics(result["rows"])
    print(
        f"wrote {args.out.relative_to(_REPO_ROOT)} — "
        f"detection {_pct(m['detection_rate'])} ({m['tp']}/{m['n_exploit']}), "
        f"false-positives {_pct(m['fp_rate'])} ({m['fp']}/{m['n_benign']})"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
