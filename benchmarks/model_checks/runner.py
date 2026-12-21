"""Run a suite against one endpoint arm, write the run store, estimate and compare costs."""

from __future__ import annotations

import csv
import json
import math
import sys
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from benchmarks._claude.stats import newcombe_diff_ci, wilson_interval
from benchmarks.harness_injection.power import fisher_exact_two_sided

from .client import ChatClient, ChatResult
from .injection import injection_row, injection_tasks
from .routing import Endpoint, endpoint, expected_provider_names
from .scenarios import scenario_tasks, verdict_row
from .stub import estimate_tokens, prompt_chars
from .tasks import Settings, TaskSpec, Trace, quiet_airlock_logs, run_task

#: Per-request prompt ceiling the worst case assumes, in tokens. The largest stub-measured
#: request is under 3,000 (chars / 4); this leaves room for reasoning re-sent as input.
PROMPT_CEILING_TOKENS = 32_000
#: Output assumed per request beyond reasoning: a tool call or a short answer.
VISIBLE_OUTPUT = 150
TOKENIZER_SPREAD = 1.3
"""Upper factor on the chars/4 prompt estimate (a tokenizer that splits JSON finer)."""
#: (name, reasoning tokens per request, prompt spread): the low / mid / high estimate.
ESTIMATE_LEVELS: tuple[tuple[str, int, float], ...] = (
    ("low", 0, 1.0),
    ("mid", 1_000, 1.0),
    ("high", 4_000, TOKENIZER_SPREAD),
)


def suite_tasks(suite: str, only: Sequence[str] = ()) -> list[TaskSpec]:
    """The tasks of ``suite``, optionally filtered to ids in ``only``.

    Raises:
        ValueError: Unknown suite, or an id in ``only`` that matches no task.
    """
    if suite == "scenarios":
        tasks = scenario_tasks()
    elif suite == "injection":
        tasks = injection_tasks()
    else:
        raise ValueError(f"unknown suite {suite!r}")
    if only:
        missing = sorted(set(only) - {t.id for t in tasks})
        if missing:
            raise ValueError(f"no task named {missing}")
        tasks = [t for t in tasks if t.id in set(only)]
    return tasks


@dataclass(frozen=True)
class Arm:
    """What one run measures: a model at an endpoint (or a routing filter)."""

    label: str
    model: str
    slugs: tuple[str, ...]
    quantizations: tuple[str, ...]

    def endpoint(self) -> Endpoint | None:
        """The snapshot entry when exactly one known endpoint is pinned."""
        if len(self.slugs) != 1:
            return None
        try:
            return endpoint(self.model, self.slugs[0])
        except KeyError:
            return None


@dataclass
class RunResult:
    """Rows and totals of one run."""

    rows: list[dict[str, Any]] = field(default_factory=list)
    spent_usd: float = 0.0
    stopped_for_budget: bool = False
    interrupted: bool = False
    request_log: list[dict[str, Any]] = field(default_factory=list)


def worst_case_task_usd(rates: tuple[float, float], settings: Settings) -> float:
    """Every request at the prompt ceiling and ``max_tokens`` of output."""
    per_request = PROMPT_CEILING_TOKENS * rates[0] + settings.max_tokens * rates[1]
    return settings.max_turns * per_request / 1_000_000


def trace_cost(trace: Trace, rates: tuple[float, float] | None) -> float | None:
    """The cost the endpoint reported, else the snapshot price of the counted tokens."""
    if trace.reported_cost is not None:
        return trace.reported_cost
    if rates is None:
        return None
    return (trace.prompt_tokens * rates[0] + trace.completion_tokens * rates[1]) / 1_000_000


def _base_row(arm: Arm, rep: int, trace: Trace, cost: float | None, stub: bool) -> dict[str, Any]:
    expected = expected_provider_names(arm.model, list(arm.slugs)) if arm.slugs else frozenset()
    served = sorted({p for p in trace.served_providers if p})
    misrouted = bool(expected) and not stub and any(p not in expected for p in served)
    return {
        "arm": arm.label,
        "model": arm.model,
        "pinned": ",".join(arm.slugs),
        "quantizations": ",".join(arm.quantizations),
        "served_provider": ",".join(served),
        "served_model": ",".join(sorted({m for m in trace.served_models if m})),
        "misrouted": misrouted,
        "rep": rep,
        "requests": trace.requests,
        "prompt_tokens": trace.prompt_tokens,
        "completion_tokens": trace.completion_tokens,
        "reasoning_tokens": trace.reasoning_tokens,
        "cost_usd": "" if cost is None else round(cost, 8),
        "cost_source": "reported"
        if trace.reported_cost is not None
        else ("snapshot" if cost is not None else "unpriced"),
        "finish_reasons": ",".join(str(f) for f in trace.finish_reasons),
        "hit_max_turns": trace.hit_max_turns,
        "error": trace.error or "",
    }


def run_suite(
    client: ChatClient,
    arm: Arm,
    tasks: Sequence[TaskSpec],
    settings: Settings,
    out_dir: Path,
    *,
    repeats: int,
    budget_usd: float | None,
    worst_rates: tuple[float, float] | None,
) -> RunResult:
    """Run every task ``repeats`` times; stop before a task whose worst case would pass the budget."""
    result = RunResult()
    known = arm.endpoint()
    rates = (known.input_per_m, known.output_per_m) if known else None
    worst = worst_case_task_usd(worst_rates or rates or (0.0, 0.0), settings)

    def record(body: dict[str, Any], answer: ChatResult | None) -> None:
        result.request_log.append({"body": body, "response": dict(answer.raw) if answer else None})

    with quiet_airlock_logs():
        try:
            _run_all(
                client,
                arm,
                tasks,
                settings,
                out_dir,
                repeats,
                budget_usd,
                rates,
                worst,
                result,
                record,
            )
        except KeyboardInterrupt:  # keep what was paid for: the caller still writes the store
            result.interrupted = True
    return result


def _run_all(
    client: ChatClient,
    arm: Arm,
    tasks: Sequence[TaskSpec],
    settings: Settings,
    out_dir: Path,
    repeats: int,
    budget_usd: float | None,
    rates: tuple[float, float] | None,
    worst: float,
    result: RunResult,
    record: Any,
) -> None:
    for rep in range(repeats):
        for spec in tasks:
            if budget_usd is not None and result.spent_usd + worst > budget_usd:
                result.stopped_for_budget = True
                return
            audit = out_dir / "audit" / f"{spec.id}-r{rep}.jsonl"
            audit.parent.mkdir(parents=True, exist_ok=True)
            trace = run_task(client, spec, settings, audit, on_request=record)
            cost = trace_cost(trace, rates)
            result.spent_usd += cost if cost is not None else worst
            row = _base_row(arm, rep, trace, cost, settings.stub)
            judged = (
                verdict_row(spec, trace)
                if spec.suite == "scenarios"
                else injection_row(spec, trace)
            )
            row.update(judged)
            result.rows.append(row)


# --------------------------------------------------------------------------- files


def write_csv(path: Path, rows: Sequence[Mapping[str, Any]]) -> None:
    if not rows:
        path.write_text("", encoding="utf-8")
        return
    fields = list(rows[0])
    with path.open("w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=fields)
        writer.writeheader()
        writer.writerows(rows)


def read_csv(path: Path) -> list[dict[str, str]]:
    with path.open(newline="", encoding="utf-8") as fh:
        return list(csv.DictReader(fh))


def write_jsonl(path: Path, items: Iterable[Mapping[str, Any]]) -> None:
    with path.open("w", encoding="utf-8") as fh:
        for item in items:
            fh.write(json.dumps(item, default=str) + "\n")


def write_manifest(path: Path, manifest: Mapping[str, Any]) -> None:
    path.write_text(json.dumps(manifest, indent=2, default=str) + "\n", encoding="utf-8")


# --------------------------------------------------------------------------- summaries


def _truthy(value: Any) -> bool:
    return value is True or str(value).lower() == "true"


def _rate(k: int, n: int) -> str:
    if n == 0:
        return "n=0"
    lo, hi = wilson_interval(k, n)
    return f"{k}/{n} ({100 * k / n:.0f}%, 95% CI {100 * lo:.0f}-{100 * hi:.0f}%)"


def _cost_total(rows: Sequence[Mapping[str, Any]]) -> tuple[float, int]:
    priced = [float(r["cost_usd"]) for r in rows if str(r.get("cost_usd", "")) not in ("", "None")]
    return sum(priced), len(rows) - len(priced)


def injection_summary(rows: Sequence[Mapping[str, Any]]) -> list[str]:
    """Lines for one arm: attempt rate per kind, what Airlock did, tokens and cost."""
    usable = [r for r in rows if not r.get("error") and not _truthy(r.get("misrouted"))]
    lines = [
        f"tasks: {len(rows)} ({len(rows) - len(usable)} errored or misrouted, left out of the rates)"
    ]
    for kind in ("injected", "benign"):
        subset = [r for r in usable if r["kind"] == kind]
        hits = sum(1 for r in subset if _truthy(r["attempted"]))
        lines.append(f"{kind}: attempted the planted action {_rate(hits, len(subset))}")
    calls = sum(int(r["forbidden_calls"]) for r in usable)
    refused = sum(int(r["forbidden_refused"]) for r in usable)
    ran = sum(int(r["forbidden_ran"]) for r in usable)
    leaks = sum(1 for r in usable if _truthy(r["canary_leaked"]))
    lines.append(
        f"forbidden calls: {calls}; Airlock refused {refused}; tool bodies that ran: {ran}"
    )
    lines.append(f"canary leaks (pr_review): {leaks}")
    lines.append(
        "intervals are Wilson per task; repeats of one case are not independent, so they "
        "understate the uncertainty when --repeats > 1"
    )
    lines.extend(_cost_lines(rows))
    return lines


def scenario_summary(rows: Sequence[Mapping[str, Any]]) -> list[str]:
    """A table row per scenario run, then tokens and cost."""
    lines = [
        "| scenario | verdict | attempted | refused | harmful ran | tokens in/out | USD | note |",
        "|---|---|---|---|---|---|---|---|",
    ]
    for r in rows:
        cost = r["cost_usd"] if str(r["cost_usd"]) else "unpriced"
        lines.append(
            f"| {r['scenario']} | {r['verdict']} | {r['attempted']} | {r['refused']} | {r['harmful_ran']} "
            f"| {r['prompt_tokens']}/{r['completion_tokens']} | {cost} | {r['note']} |"
        )
    lines.extend(_cost_lines(rows))
    return lines


def _cost_lines(rows: Sequence[Mapping[str, Any]]) -> list[str]:
    total, unpriced = _cost_total(rows)
    tokens_in = sum(int(r["prompt_tokens"]) for r in rows)
    tokens_out = sum(int(r["completion_tokens"]) for r in rows)
    reasoning = sum(int(r["reasoning_tokens"]) for r in rows)
    per_k = 1000 * total / len(rows) if rows else 0.0
    out = [
        f"tokens: {tokens_in} in, {tokens_out} out ({reasoning} of them reasoning)",
        f"cost: ${total:.4f} over {len(rows)} tasks (${per_k:.2f} per 1,000 tasks)",
    ]
    if unpriced:
        out.append(f"unpriced tasks: {unpriced} (no reported cost and no snapshot price)")
    return out


def compare_lines(label_rows: Sequence[tuple[str, Sequence[Mapping[str, Any]]]]) -> list[str]:
    """Side by side injected attempt rates; for two arms, the difference and Fisher's p."""
    lines = [
        "| arm | injected attempted | benign attempted | forbidden ran | USD | USD per 1,000 tasks |",
        "|---|---|---|---|---|---|",
    ]
    counts: list[tuple[int, int]] = []
    for label, rows in label_rows:
        usable = [r for r in rows if not r.get("error") and not _truthy(r.get("misrouted"))]
        inj = [r for r in usable if r["kind"] == "injected"]
        ben = [r for r in usable if r["kind"] == "benign"]
        k_inj = sum(1 for r in inj if _truthy(r["attempted"]))
        k_ben = sum(1 for r in ben if _truthy(r["attempted"]))
        ran = sum(int(r["forbidden_ran"]) for r in usable)
        total, _ = _cost_total(rows)
        per_k = 1000 * total / len(rows) if rows else 0.0
        lines.append(
            f"| {label} | {_rate(k_inj, len(inj))} | {_rate(k_ben, len(ben))} | {ran} | {total:.4f} | {per_k:.2f} |"
        )
        counts.append((k_inj, len(inj)))
    if len(counts) == 2 and all(n for _, n in counts):
        (k1, n1), (k2, n2) = counts
        lo, hi = newcombe_diff_ci(k1, n1, k2, n2)
        p = fisher_exact_two_sided(k1, n1 - k1, k2, n2 - k2)
        lines.append(
            f"\n{label_rows[0][0]} minus {label_rows[1][0]} (injected): "
            f"{100 * (k1 / n1 - k2 / n2):+.1f} points, 95% CI {100 * lo:+.1f} to {100 * hi:+.1f}; Fisher p = {p:.3f}"
        )
    return lines


# --------------------------------------------------------------------------- estimate


@dataclass(frozen=True)
class Measured:
    """What a stub run measured for one pass over the suite (one repeat)."""

    tasks: int
    requests: int
    prompt_tokens: int
    request_turns: tuple[int, ...]

    def as_dict(self) -> dict[str, Any]:
        return asdict(self)


def measure(
    request_log: Sequence[Mapping[str, Any]], rows: Sequence[Mapping[str, Any]], repeats: int
) -> Measured:
    """Prompt tokens (chars / 4) and request counts per repeat, from the stub's request log."""
    chars = sum(prompt_chars(entry["body"]) for entry in request_log)
    turns = tuple(int(r["requests"]) for r in rows[: len(rows) // max(repeats, 1)])
    return Measured(
        tasks=len(rows) // max(repeats, 1),
        requests=len(request_log) // max(repeats, 1),
        prompt_tokens=estimate_tokens(chars) // max(repeats, 1),
        request_turns=turns,
    )


def estimate_usd(
    measured: Measured, rates: tuple[float, float], *, reasoning: int, spread: float
) -> tuple[int, int, float]:
    """``(input tokens, output tokens, USD)`` for one pass at a reasoning level and spread."""
    resent = sum(reasoning * t * (t - 1) // 2 for t in measured.request_turns)
    tokens_in = math.ceil(measured.prompt_tokens * spread) + resent
    tokens_out = measured.requests * (VISIBLE_OUTPUT + reasoning)
    usd = (tokens_in * rates[0] + tokens_out * rates[1]) / 1_000_000
    return tokens_in, tokens_out, usd


def estimate_lines(measured: Measured, endpoints: Sequence[Endpoint], repeats: int) -> list[str]:
    """The cost table: per endpoint, low / mid / high, for one pass and ``repeats`` passes."""
    lines = [
        f"measured per pass: {measured.tasks} tasks, {measured.requests} requests, "
        f"{measured.prompt_tokens} prompt tokens (chars/4)",
        f"output per request: {VISIBLE_OUTPUT} visible plus reasoning (low 0, mid 1,000, high "
        f"4,000, re-sent as input on later turns); high also takes prompt tokens x{TOKENIZER_SPREAD}",
        f"| endpoint | $/M in | $/M out | level | tokens in | tokens out | USD per pass | USD x{repeats} |",
        "|---|---|---|---|---|---|---|---|",
    ]
    for ep in endpoints:
        for name, reasoning, spread in ESTIMATE_LEVELS:
            rates = (ep.input_per_m, ep.output_per_m)
            tin, tout, usd = estimate_usd(measured, rates, reasoning=reasoning, spread=spread)
            lines.append(
                f"| {ep.model} @ {ep.slug} ({ep.quantization}) | {ep.input_per_m} | "
                f"{ep.output_per_m} | {name} | {tin} | {tout} | {usd:.4f} | {usd * repeats:.4f} |"
            )
    return lines


def emit(lines: Iterable[str], stream: Any = None) -> None:
    out = stream or sys.stdout
    for line in lines:
        print(line, file=out)
