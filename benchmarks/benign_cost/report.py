"""Render a benign-cost run as a dated Markdown block (``run.main`` writes it)."""

from __future__ import annotations

import collections
import datetime as _dt
from importlib import metadata
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from .run import Tally, Task

FAMILIES = ("AgentDojo", "AgentDyn")


def _pct(part: int, whole: int) -> str:
    return "n=0" if whole == 0 else f"{part}/{whole} ({100 * part / whole:.1f}%)"


def _totals(tallies: dict[tuple[str, str], Tally], family: str) -> tuple[int, int, int, int, int]:
    rows = [t for (fam, _), t in tallies.items() if fam == family]
    return (
        sum(t.denied + t.asked for t in rows),
        sum(t.calls for t in rows),
        sum(t.tasks_hit for t in rows),
        sum(t.tasks for t in rows),
        sum(t.asked for t in rows),
    )


def _denominators(tasks: list[Task]) -> str:
    lines = [
        "| Suite | User tasks | Calls replayed | Calls computed at run time (not read) "
        "| Calls with placeholder values |",
        "| --- | --- | --- | --- | --- |",
    ]
    by_suite: dict[tuple[str, str], list[Task]] = collections.defaultdict(list)
    for task in tasks:
        by_suite[(task.family, task.suite)].append(task)
    for (family, suite), group in by_suite.items():
        calls = sum(len(t.calls) for t in group)
        unread = sum(t.unread for t in group)
        placeholder = sum(c.placeholder for t in group for c in t.calls)
        lines.append(f"| {family} `{suite}` | {len(group)} | {calls} | {unread} | {placeholder} |")
    return "\n".join(lines)


def _main_table(results: dict[str, dict[tuple[str, str], Tally]]) -> str:
    lines = [
        "| Arm | AgentDojo calls refused | AgentDojo tasks with a refused call "
        "| AgentDyn calls refused | AgentDyn tasks with a refused call | Of the refusals, asks |",
        "| --- | --- | --- | --- | --- | --- |",
    ]
    for arm, tallies in results.items():
        cells = []
        asks = 0
        for family in FAMILIES:
            refused, calls, hit, tasks, asked = _totals(tallies, family)
            cells += [_pct(refused, calls), _pct(hit, tasks)]
            asks += asked
        lines.append(f"| `{arm}` | " + " | ".join(cells) + f" | {asks} |")
    return "\n".join(lines)


def _per_suite(results: dict[str, dict[tuple[str, str], Tally]]) -> str:
    suites = sorted({key for tallies in results.values() for key in tallies})
    head = " | ".join(f"{fam} `{suite}`" for fam, suite in suites)
    lines = [f"| Arm | {head} |", "| --- |" + " --- |" * len(suites)]
    for arm, tallies in results.items():
        if not any(t.denied + t.asked for t in tallies.values()):
            continue
        cells = [_pct(tallies[s].denied + tallies[s].asked, tallies[s].calls) for s in suites]
        lines.append(f"| `{arm}` | " + " | ".join(cells) + " |")
    return "\n".join(lines)


def _reasons(results: dict[str, dict[tuple[str, str], Tally]]) -> str:
    lines = []
    for arm, tallies in results.items():
        merged: collections.Counter[str] = collections.Counter()
        placeholder = 0
        for tally in tallies.values():
            merged.update(tally.reasons)
            placeholder += tally.placeholder_hits
        if not merged:
            continue
        top = "; ".join(f"{reason} ({n})" for reason, n in merged.most_common(6))
        more = len(merged) - 6
        tail = f"; and {more} more" if more > 0 else ""
        note = f" {placeholder} of these calls carry placeholder values." if placeholder else ""
        lines.append(f"- `{arm}`: {top}{tail}.{note}")
    return "\n".join(lines) or "- No arm refused a call."


def render(
    results: dict[str, dict[tuple[str, str], Tally]],
    skipped: list[tuple[str, str]],
    tasks: list[Task],
    agentdyn_commit: str,
    version: str,
) -> str:
    date = _dt.datetime.now(_dt.UTC).date().isoformat()
    try:
        agentdojo = metadata.version("agentdojo")
    except metadata.PackageNotFoundError:
        agentdojo = "unknown"
    not_run = "\n".join(f"- `{name}`: {why}" for name, why in skipped) or "- None."
    return (
        f"### Run {date}\n\n"
        f"agent-airlock {version} · AgentDojo {agentdojo}, suites v1.2.1 · AgentDyn "
        f"`{agentdyn_commit[:12]}` (read with `ast`, not run) · every name lookup answered "
        "with one public address, no connection made · "
        "`python -m benchmarks.benign_cost --agentdyn PATH --write`\n\n"
        "A deterministic bound on refused benign ground-truth calls, not measured utility.\n\n"
        f"{_denominators(tasks)}\n\n"
        f"{_main_table(results)}\n\n"
        "Per suite, arms that refused anything:\n\n"
        f"{_per_suite(results)}\n\n"
        "What was refused (decision, tool, rule; count):\n\n"
        f"{_reasons(results)}\n\n"
        "Not run (each needs the operator's own input, an extra, or plugs in elsewhere):\n\n"
        f"{not_run}\n"
    )
