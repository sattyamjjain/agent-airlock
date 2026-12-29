#!/usr/bin/env python3
"""Benchmark-claim freshness gate (v0.8.74+).

Why this exists
---------------
The README publishes dated head-to-head benchmark rows, one of them a *competitive*
claim against a named third-party product at a pinned version. A competitive claim
against a moving target decays, and a stale one is worse for credibility than no claim
at all — the reader cannot tell "measured last week" from "measured in July and never
revisited".

Through v0.8.73 the only thing keeping those dates honest was a human remembering to
re-run. ``tests/test_numeric_claim_parity.py`` says it plainly: *"A human instruction is
exactly the thing that rots."* That file gates the numeric copies precisely because a
note telling a person to refresh them does not work. The dates had exactly the same
problem and none of the same protection — the 2026-07-16 gateway claim sat a month past
its run before anyone noticed.

Two modes, mirroring ``check_changelog.py``
-------------------------------------------
**Default (structural).** Every known benchmark row must carry *some* freshness marker.
This never flaps on a calendar boundary — it fails only when a row loses its date, which
is a real edit someone made. Safe to run on every commit.

**``--release`` (pre-tag).** Additionally fails when any marker is older than
:data:`MAX_AGE_DAYS`. This is deliberately a *release* gate rather than a CI-on-every-push
gate: a stale claim matters at the moment it is published, and failing every unrelated
commit for weeks is how a gate gets switched off. Wired into ``publish.yml`` next to the
stale-GitHub-description gate, which blocks for the same reason.

A row in :data:`SNAPSHOTS` is exempt from the age check alone. It still needs its date, the same
date on both pages, and the word "snapshot" beside it on both, so nobody reads it as current.

Exit codes: ``0`` pass, ``1`` fail.
"""

from __future__ import annotations

import argparse
import datetime as _dt
import re
import sys
from pathlib import Path

_ROOT = Path(__file__).resolve().parents[1]
_README = _ROOT / "README.md"

#: A row older than this fails ``--release``. Matches the 30-day rule the benchmark
#: table is maintained under.
MAX_AGE_DAYS = 30

#: ``identifier -> (human label, how to re-run it)``. The identifier is a string that
#: appears on the README line carrying that row's freshness marker.
BENCHMARKS: dict[str, tuple[str, str]] = {
    "benchmarks.blockrate": (
        "Cross-tool block-rate",
        "python -m benchmarks.blockrate",
    ),
    "benchmarks.toolprivbench": (
        "Least-privilege (ToolPrivBench)",
        "python -m benchmarks.toolprivbench",
    ),
    "benchmarks.agentdojo.run": (
        "Indirect prompt injection (AgentDojo)",
        "python -m benchmarks.agentdojo.run  (deterministic bound: free; --model --run: API credit)",
    ),
    "benchmarks.mcptox": (
        "Tool poisoning (MCPTox)",
        "python -m benchmarks.mcptox replay  (free offline replay; fresh --run spends API credit)",
    ),
    "benchmarks.vs_gateway": (
        "Native MCP gateway head-to-head",
        "python -m benchmarks.vs_gateway.gateway_harness.regen, then "
        "python -m benchmarks.vs_gateway  (the regen needs a Docker daemon)",
    ),
    "benchmarks.harness_injection": (
        "Matched-pair multi-harness prompt injection",
        "python -m benchmarks.harness_injection --run --trials 18 --write "
        "--checkpoint ckpt.json --model claude-code=MODEL --model codex=MODEL  "
        "(drives third-party coding agents; ~100 min of their CLI plans' quota — the "
        "checkpoint makes an interrupted run resumable instead of a total loss)",
    ),
    # Its own identifier, not the bare module path. The sandbox arm is published as a
    # separate README row but re-runs from the same command, so keying it on
    # "benchmarks.blockrate" would match the *first* line carrying that string and leave
    # this row's date ungated: it could silently lose its marker while the gate stayed
    # green. The results anchor appears only on this row.
    "RESULTS.md#sandboxtrue-dispatch-arm": (
        "`sandbox=True` dispatch parity",
        "python -m benchmarks.blockrate  (the arm runs inside the same command)",
    ),
    "benchmarks/mcp_conformance/RESULTS.md": (
        "MCP spec conformance",
        "python -m benchmarks.mcp_conformance.run",
    ),
}

#: Rows published as a dated result that is not refreshed every month: ``--release`` does not
#: fail them on age. The multi-harness run spends the maintainer's own coding-agent plan quota
#: and measures those agents, not Airlock (kb/decisions/2026-12-29-harness-row-is-a-snapshot.md).
SNAPSHOTS: frozenset[str] = frozenset({"benchmarks.harness_injection"})

#: Rows published only on ``docs/benchmarks/index.md`` (0.15.0), because the README has no
#: room for them: ``title -> (label, how to re-run it)``. The title is matched against the
#: start of a row's first cell, normalised as :func:`_row_title` normalises it; the date is
#: the row's "Last re-run" cell. Each must be on the page with a date, and ``--release``
#: age-checks it like a README row.
DOCS_ONLY_BENCHMARKS: dict[str, tuple[str, str]] = {
    "per call overhead": (
        "Per-call overhead",
        "python -m benchmarks.overhead --write  (free; minutes on one host)",
    ),
    "benign call cost": (
        "Benign-call cost",
        "python -m benchmarks.benign_cost --agentdyn PATH --write  "
        "(free; about a minute; needs [bench] and an AgentDyn checkout)",
    ),
    "layer ablation": (
        "Layer ablation",
        "python -m benchmarks.layer_ablation --write  (free; seconds)",
    ),
    "vs. agent governance toolkit": (
        "vs. Agent Governance Toolkit",
        "python -m benchmarks.vs_agt run/render --write  (free; needs the pinned toolkit"
        " environment, benchmarks/vs_agt/RESULTS.md)",
    ),
}

#: The three shapes a freshness marker takes in the README.
_MARKER_RE = re.compile(
    r"_?(?:re-run|re-measured live|last verified)\s+(\d{4}-\d{2}-\d{2})",
)


def _today() -> _dt.date:
    return _dt.datetime.now(_dt.UTC).date()


def _find_marker(readme: str, identifier: str) -> tuple[str, _dt.date] | None:
    """Return the first freshness marker on a line mentioning ``identifier``."""
    for line in readme.splitlines():
        if identifier not in line:
            continue
        match = _MARKER_RE.search(line)
        if match:
            return line, _dt.date.fromisoformat(match.group(1))
    return None


#: Where the benchmark pages live, and the nav that has to reach all of them.
_DOCS_BENCHMARKS = _ROOT / "docs" / "benchmarks"
_MKDOCS_YML = _ROOT / "mkdocs.yml"
_BENCHMARK_INDEX = _DOCS_BENCHMARKS / "index.md"


def _nav_block(mkdocs_yml: str) -> str:
    """Return the text of the top-level ``nav:`` block.

    Parsed as text rather than with PyYAML on purpose. This script runs in
    ``publish.yml``, whose job installs only ``build`` and ``twine`` -- there is no
    guaranteed YAML parser there, and a gate that raises ImportError in the release
    workflow is worse than no gate. Nav entries are ``Title: path.md`` lines, so a
    block scan is enough and cannot fail on a config that mkdocs itself accepts.
    """
    lines = mkdocs_yml.splitlines()
    out: list[str] = []
    inside = False
    for line in lines:
        if not inside:
            if line.startswith("nav:"):
                inside = True
            continue
        # A non-indented, non-blank, non-comment line ends the block.
        if line.strip() and not line.startswith((" ", "\t", "#")):
            break
        out.append(line)
    return "\n".join(out)


def _nav_gaps() -> list[str]:
    """Every page under ``docs/benchmarks/`` must be reachable from the nav.

    mkdocs publishes a file whether or not nav references it, so a page can build,
    deploy and be reachable by direct URL while nothing on the site links to it.
    Three benchmark pages sat in exactly that state
    (``injection-multi-harness``, ``mcp-gateway-payload-gap``,
    ``vs-native-mcp-gateway``): they were live and invisible. A missing nav entry is
    indistinguishable from a working page unless something asserts the difference,
    which is what this does.
    """
    if not _DOCS_BENCHMARKS.is_dir():
        return []
    nav = _nav_block(_MKDOCS_YML.read_text(encoding="utf-8"))
    missing: list[str] = []
    for path in sorted(_DOCS_BENCHMARKS.rglob("*.md")):
        rel = path.relative_to(_ROOT / "docs").as_posix()
        if rel not in nav:
            missing.append(rel)
    return missing


def _index_date_mismatches(readme: str, readme_path: Path) -> list[str]:
    """The benchmarks landing page must date each row the same way README does.

    ``docs/benchmarks/index.md`` republishes the freshness dates that this gate reads
    out of README.md. Two copies of one date drift, and the drift is silent: both
    pages render fine while claiming a run happened on different days. The dates are
    checked against each other here so that a re-run which updates one and not the
    other fails the build.

    Only meaningful against this repository's own README. ``tests/`` drives
    :func:`main` with a synthetic README in ``tmp_path`` to exercise the date
    arithmetic; no landing page could agree with those invented dates, and asserting
    one would fail the date-logic tests on an unrelated concern.

    Each README row is compared with *its own* landing-page row, paired by title. Until
    0.10.24 (#278, merged after the v0.10.23 tag) the check only asked whether the date
    appeared anywhere on the page, so a row
    that drifted while another row shared its date passed: on 2026-10-03 six rows carried
    the same date, and any one of them could have drifted unseen.
    """
    if readme_path != _ROOT / "README.md":
        return []
    if not _BENCHMARK_INDEX.is_file():
        return []
    index_rows = {
        _row_title(row): row
        for row in _BENCHMARK_INDEX.read_text(encoding="utf-8").splitlines()
        if row.startswith("| **")
    }
    problems: list[str] = []
    for identifier, (label, _howto) in BENCHMARKS.items():
        found = _find_marker(readme, identifier)
        if found is None:
            continue  # the undated check below already reports this
        line, date = found
        row = index_rows.get(_row_title(line))
        if row is not None and identifier in SNAPSHOTS and "snapshot" not in row.lower():
            problems.append(f"{label}: its row in docs/benchmarks/index.md must say 'snapshot'")
        if row is None:
            problems.append(
                f"{label}: no row in docs/benchmarks/index.md is titled like README's "
                f"{_row_title(line)!r}"
            )
        elif date.isoformat() not in row:
            problems.append(
                f"{label}: README says {date.isoformat()}, but its row in "
                f"docs/benchmarks/index.md says {', '.join(_DATE_RE.findall(row)) or 'no date'}"
            )
    return problems


_DATE_RE = re.compile(r"\d{4}-\d{2}-\d{2}")


def _docs_only_dates(index_text: str) -> dict[str, _dt.date | None]:
    """Each :data:`DOCS_ONLY_BENCHMARKS` row's "Last re-run" date on the landing page;
    None for a row that is missing or carries no date there."""
    found: dict[str, _dt.date | None] = dict.fromkeys(DOCS_ONLY_BENCHMARKS)
    for row in index_text.splitlines():
        if not row.startswith("| **"):
            continue
        cells = row.split("|")
        for title in DOCS_ONLY_BENCHMARKS:
            if found[title] is None and _row_title(row).startswith(title) and len(cells) > 4:
                dates = _DATE_RE.findall(cells[3])
                found[title] = _dt.date.fromisoformat(dates[0]) if dates else None
    return found


def _row_title(row: str) -> str:
    """A table row's first cell, normalised so a README row and its landing-page twin pair."""
    cells = row.split("|")
    title = cells[1] if len(cells) > 2 else ""
    return re.sub(r"\s+", " ", re.sub(r"[*`]", "", title).replace("-", " ")).strip().lower()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--release",
        action="store_true",
        help=f"also fail when a marker is older than {MAX_AGE_DAYS} days (pre-tag gate)",
    )
    args = parser.parse_args(argv)

    readme = _README.read_text(encoding="utf-8")
    today = _today()
    undated: list[str] = []
    stale: list[tuple[str, _dt.date, int, str]] = []
    ok: list[tuple[str, _dt.date, int]] = []

    for identifier, (label, howto) in BENCHMARKS.items():
        found = _find_marker(readme, identifier)
        if found is None:
            undated.append(f"{label}  (looked for a line mentioning {identifier!r})")
            continue
        line, date = found
        age = (today - date).days
        if identifier in SNAPSHOTS:
            if "snapshot" in line.lower():
                ok.append((f"{label} (snapshot, no age limit)", date, age))
            else:
                undated.append(f"{label}  (its README row must say 'snapshot')")
        elif args.release and age > MAX_AGE_DAYS:
            stale.append((label, date, age, howto))
        else:
            ok.append((label, date, age))

    if _README == _ROOT / "README.md" and _BENCHMARK_INDEX.is_file():
        index_text = _BENCHMARK_INDEX.read_text(encoding="utf-8")
        for title, found_date in _docs_only_dates(index_text).items():
            label, howto = DOCS_ONLY_BENCHMARKS[title]
            if found_date is None:
                undated.append(f"{label}  (docs/benchmarks/index.md, a dated row titled {title!r})")
                continue
            age = (today - found_date).days
            if args.release and age > MAX_AGE_DAYS:
                stale.append((label, found_date, age, howto))
            else:
                ok.append((label, found_date, age))

    for label, date, age in sorted(ok, key=lambda row: row[2], reverse=True):
        print(f"  ok    {label}: {date.isoformat()} ({age}d)")
    # Flush before touching stderr so a CI log shows the passing rows above the
    # failure rather than interleaved after it.
    sys.stdout.flush()

    if undated:
        print(
            "\nFAIL: benchmark rows with no freshness marker in README.md "
            "(or, for a docs-only row, no dated row in docs/benchmarks/index.md):",
            file=sys.stderr,
        )
        for item in undated:
            print(f"  - {item}", file=sys.stderr)
        print(
            "\nEvery published benchmark row must carry '_re-run YYYY-MM-DD_', "
            "'_re-measured live YYYY-MM-DD_', or '_last verified YYYY-MM-DD_'.",
            file=sys.stderr,
        )
        return 1

    nav_gaps = _nav_gaps()
    if nav_gaps:
        print("\nFAIL: benchmark pages that mkdocs publishes but nav never links:", file=sys.stderr)
        for rel in nav_gaps:
            print(f"  - {rel}", file=sys.stderr)
        print(
            "\nmkdocs builds and deploys a page whether or not nav references it, so these "
            "are live on the site and reachable only by typing the URL. Add each one under "
            "the 'Benchmarks:' section of mkdocs.yml, or delete the file.",
            file=sys.stderr,
        )
        return 1

    index_gaps = _index_date_mismatches(readme, _README)
    if index_gaps:
        print(
            "\nFAIL: docs/benchmarks/index.md disagrees with README.md on a run date:",
            file=sys.stderr,
        )
        for item in index_gaps:
            print(f"  - {item}", file=sys.stderr)
        print(
            "\nThe landing page republishes these dates, so a re-run has to update both. "
            "Two dates for one run is worse than one stale date, because neither page "
            "looks wrong on its own.",
            file=sys.stderr,
        )
        return 1

    if stale:
        print(
            f"\nFAIL: benchmark claims older than {MAX_AGE_DAYS} days are being released:",
            file=sys.stderr,
        )
        for label, date, age, howto in stale:
            print(f"  - {label}: last run {date.isoformat()} ({age}d ago)", file=sys.stderr)
            print(f"      re-run:  {howto}", file=sys.stderr)
        print(
            "\nRe-run it and move the marker to the run's date. No marker exempts a row (only "
            "SNAPSHOTS does, and adding to it is the maintainer's decision): "
            "'_last verified_' is age-checked like the others, so re-labelling an old date "
            "fails the same way. If a row cannot be re-run before this release, either the "
            "release waits for the run, or the row leaves the README and "
            "docs/benchmarks/index.md (and BENCHMARKS here) and that benchmark's RESULTS.md "
            "says why and when it last ran. Do not leave a dated claim standing without a "
            "fresh run behind it.",
            file=sys.stderr,
        )
        return 1

    scope = f"all but snapshots within {MAX_AGE_DAYS}d" if args.release else "all present"
    print(f"\nOK ({len(ok)} benchmark rows, {scope})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
