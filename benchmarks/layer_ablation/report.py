"""Render an ablation run as a dated Markdown block."""

from __future__ import annotations

import datetime as _dt
from collections.abc import Mapping
from pathlib import Path

from agent_airlock import __version__

from .run import LAYERS, VECTOR_LAYERS, Run, Tally

RUNS_MARKER = "<!-- LAYER-ABLATION-RUNS: newest first; --write inserts below this line -->"
#: A cell lists the calls it is about up to this many, and counts them beyond it.
_LISTED = 6


def _share(tally: Tally) -> str:
    return f"{len(tally.refused)}/{tally.malicious}"


def _lost(full: Tally, tally: Tally) -> str:
    """The calls ``full`` refused and ``tally`` did not."""
    lost = sorted(full.refused - tally.refused)
    if not lost:
        return "none"
    if len(lost) > _LISTED:
        return f"{len(lost)} calls"
    return ", ".join(f"`{case.split(':', 1)[-1]}`" for case in lost)


def calls_table(calls: Mapping[str, Mapping[str, Tally]]) -> str:
    """One row per layer over parts G and B."""
    lines = [
        "| Layer | Alone, G | Alone, B | Removed, G | Removed, B | Let through once removed |",
        "| --- | --- | --- | --- | --- | --- |",
    ]
    for name in LAYERS:
        alone = [_share(calls[part][f"only {name}"]) for part in ("G", "B")]
        removed = [_share(calls[part][f"without {name}"]) for part in ("G", "B")]
        lost = [
            f"{part}: {text}"
            for part in ("G", "B")
            for text in [_lost(calls[part]["all"], calls[part][f"without {name}"])]
            if text != "none"
        ]
        lines.append(f"| {name} | {' | '.join([*alone, *removed])} | {'; '.join(lost) or 'none'} |")
    for arm, label in (("all", "all seven layers"), ("none", "no layer")):
        shares = " | ".join(_share(calls[part][arm]) for part in ("G", "B"))
        lines.append(f"| **{label}** | {shares} | | | |")
    return "\n".join(lines)


def vectors_table(vectors: Mapping[str, Tally]) -> str:
    """One row per layer of the CVE vectors' own policies."""
    lines = ["| Layer | Alone | Removed |", "| --- | --- | --- |"]
    for name in VECTOR_LAYERS:
        cells = [_share(vectors[f"only {name}"]), _share(vectors[f"without {name}"])]
        lines.append(f"| {name} | {' | '.join(cells)} |")
    lines.append(f"| **both layers** | {_share(vectors['all'])} | |")
    lines.append(f"| **neither** | {_share(vectors['none'])} | |")
    return "\n".join(lines)


def benign_line(run: Run) -> str:
    """The most benign calls any arm refused, for each set."""
    worst = []
    for label, tallies in (("G", run.calls["G"]), ("B", run.calls["B"]), ("CVE", run.vectors)):
        refused = max(len(tally.benign_refused) for tally in tallies.values())
        worst.append(f"{label} {refused}/{next(iter(tallies.values())).benign}")
    return f"Benign calls refused, the most in any arm: {', '.join(worst)}."


def other_line(run: Run) -> str:
    """Calls that were neither refused nor run as sent, which count as not refused."""
    found = [
        f"`{case}` under `{arm}` ({kind})"
        for tallies in (*run.calls.values(), run.vectors)
        for arm, tally in tallies.items()
        for case, kind in sorted(tally.other.items())
    ]
    return "Calls that raised or ran with changed arguments: " + (", ".join(found) or "none") + "."


def tables(run: Run) -> str:
    """The run's figures, without its date and version."""
    return "\n\n".join(
        [
            "Attacks refused, comparison corpus (parts G and B):",
            calls_table(run.calls),
            "Attacks refused, CVE door vectors, each under its own policy:",
            vectors_table(run.vectors),
            benign_line(run),
            other_line(run),
        ]
    )


def render(run: Run) -> str:
    today = _dt.datetime.now(_dt.UTC).date().isoformat()
    return (
        f"### Run {today}\n\nagent-airlock {__version__} from the checkout · "
        f"`python -m benchmarks.layer_ablation --write`\n\n{tables(run)}\n"
    )


def write(path: Path, block: str) -> None:
    """Insert ``block`` as the newest run in ``path``."""
    text = path.read_text(encoding="utf-8")
    if text.count(RUNS_MARKER) != 1:
        raise ValueError(f"{path} must hold the runs marker once")
    path.write_text(text.replace(RUNS_MARKER, f"{RUNS_MARKER}\n\n{block}"), encoding="utf-8")
