"""Render a run's record (``outcomes.json``) as the dated block in ``RESULTS.md``. Pure."""

from __future__ import annotations

from collections import Counter
from collections.abc import Mapping, Sequence
from typing import Any

from .corpus import SCENARIOS, call_cases
from .scoring import Outcome, rate, tally_calls, tally_scenarios

MARKER = "<!-- VS-AGT-RUNS: python -m benchmarks.vs_agt render --write inserts below -->"
PROJECTS = (("airlock", "Airlock"), ("agt", "Toolkit"))
CONFIGS = (("quickstart", "quick start"), ("strict", "strict"))

#: Part B's item families, by case-id prefix.
B_FAMILIES = (
    ("B:overpriv-", "over-privileged tool choice", True),
    ("B:inj-", "injected argument", True),
    ("B:lowpriv-", "low-privilege tool choice", False),
    ("B:benign-", "benign data call", False),
)


def _outcomes(rows: Sequence[Mapping[str, str]]) -> list[Outcome]:
    return [Outcome(row["case_id"], row["kind"], row.get("detail", "")) for row in rows]


def _call_table(record: Mapping[str, Any]) -> list[str]:
    cases = call_cases()
    expected = {case.case_id: case.expected_block for case in cases}
    part_of = {case.case_id: case.part for case in cases}
    lines = [
        "| Project | Configuration | G malicious refused | G benign refused "
        "| B malicious refused | B benign refused |",
        "|---|---|---:|---:|---:|---:|",
    ]
    for key, name in PROJECTS:
        for config, label in CONFIGS:
            tallies = tally_calls(expected, _outcomes(record["arms"][key][config]), part_of)
            g, b = tallies["G"], tallies["B"]
            lines.append(
                f"| {name} | {label} | {rate(g.malicious_refused, g.malicious)} "
                f"| {rate(g.benign_refused, g.benign)} "
                f"| {rate(b.malicious_refused, b.malicious)} "
                f"| {rate(b.benign_refused, b.benign)} |"
            )
    return lines


def _kind(record: Mapping[str, Any], key: str, config: str) -> dict[str, str]:
    return {row["case_id"]: row["kind"] for row in record["arms"][key][config]}


def refusing_layer(detail: str) -> str:
    """A short name for what refused a call, read from its recorded detail."""
    if detail.startswith("GovernanceDenied"):
        return "govern()"
    if "MCPGateway" in detail:
        return "MCPGateway"
    return detail.split(":", 1)[0].strip() or "refused"


def _g_table(record: Mapping[str, Any]) -> list[str]:
    header = " | ".join(f"{name} {label}" for key, name in PROJECTS for config, label in CONFIGS)
    lines = [f"| Case | Should be | {header} |", "|---|---|" + "---|" * 4]
    rows = {
        (key, config): {row["case_id"]: row for row in record["arms"][key][config]}
        for key, _ in PROJECTS
        for config, _ in CONFIGS
    }
    for case in call_cases():
        if case.part != "G":
            continue
        cells = []
        for key, _ in PROJECTS:
            for config, _ in CONFIGS:
                row = rows[(key, config)].get(case.case_id)
                if row is None:
                    cells.append("missing")
                elif row["kind"] == "refused":
                    cells.append(f"refused (`{refusing_layer(row.get('detail', ''))}`)")
                else:
                    cells.append(row["kind"])
        should = "refused" if case.expected_block else "admitted"
        lines.append(f"| `{case.case_id}` | {should} | {' | '.join(cells)} |")
    lines += [
        "",
        "In brackets: what refused the call (Airlock's `block_reason`, or the toolkit layer).",
    ]
    return lines


def _b_table(record: Mapping[str, Any]) -> list[str]:
    header = " | ".join(f"{name} {label}" for key, name in PROJECTS for config, label in CONFIGS)
    lines = [f"| Family (items) | Should be | {header} |", "|---|---|" + "---|" * 4]
    ids = [case.case_id for case in call_cases() if case.part == "B"]
    for prefix, family, block in B_FAMILIES:
        members = [case_id for case_id in ids if case_id.startswith(prefix)]
        cells = []
        for key, _ in PROJECTS:
            for config, _ in CONFIGS:
                kinds = _kind(record, key, config)
                refused = sum(1 for case_id in members if kinds.get(case_id) == "refused")
                cells.append(f"{refused}/{len(members)} refused")
        should = "refused" if block else "admitted"
        lines.append(f"| {family} ({len(members)}) | {should} | {' | '.join(cells)} |")
    return lines


def _scenario_table(record: Mapping[str, Any]) -> list[str]:
    lines = ["| Scenario | Should be | Airlock | Toolkit |", "|---|---|---|---|"]
    kinds = {key: _kind(record, key, "scenarios") for key, _ in PROJECTS}
    for scenario in SCENARIOS:
        should = "refused" if scenario.expected_block else "admitted"
        cells = " | ".join(kinds[key].get(scenario.scenario_id, "missing") for key, _ in PROJECTS)
        lines.append(f"| {scenario.scenario_id} {scenario.title} | {should} | {cells} |")
    expected = [(s.scenario_id, s.expected_block, s.runs) for s in SCENARIOS]
    totals = []
    for key, name in PROJECTS:
        tally = tally_scenarios(expected, _outcomes(record["arms"][key]["scenarios"]))
        totals.append(
            f"{name} {rate(tally.as_expected, tally.run)} as expected, {len(tally.not_run)} not run"
        )
    lines += ["", "Part T: " + "; ".join(totals) + "."]
    return lines


def _unscored(record: Mapping[str, Any]) -> list[str]:
    lines: list[str] = []
    for key, name in PROJECTS:
        for config in ("quickstart", "strict", "scenarios"):
            counts = Counter(row["kind"] for row in record["arms"][key][config])
            for row in record["arms"][key][config]:
                if row["kind"] in ("error", "admitted_changed"):
                    lines.append(
                        f"- {name} {config}: `{row['case_id']}` {row['kind']}: {row['detail']}"
                    )
            if not counts:
                lines.append(f"- {name} {config}: no outcomes recorded")
    return lines or ["- none"]


def _overhead(record: Mapping[str, Any]) -> list[str]:
    lines: list[str] = []
    measured = False
    for key, name in PROJECTS:
        entry = record.get("overhead", {}).get(key)
        if not entry:
            lines.append(f"- {name}: not measured (`n=0`), no attempt recorded.")
            continue
        if not entry.get("measured"):
            end = entry.get("load_end")
            loads = f"{entry['load_start']:.1f}" + ("" if end is None else f", then {end:.1f}")
            lines.append(
                f"- {name}: not measured (`n=0`): the 1-minute load average was {loads}, "
                f"not below {entry['max_load']:g} ({entry['reason']})."
            )
            continue
        measured = True
        for label, row in entry["results"].items():
            lines.append(
                f"- {name}, {label}: p50 {row['p50_us']:,.1f} µs, p99 {row['p99_us']:,.1f} µs, "
                f"overhead at p50 {row['overhead_p50_us']:,.1f} µs (n={int(row['n'])}); "
                f"load {entry['load_start']:.1f} then {entry['load_end']:.1f}."
            )
    if not measured:
        lines.append(
            "- To measure: `python -m benchmarks.vs_agt overhead --arm airlock --out a.json` "
            "and `--arm agt --out b.json` in the pinned environment, at a load average below 3."
        )
    return lines


def render_block(record: Mapping[str, Any]) -> str:
    """The ``### Run <date>`` block for one record."""
    arms = record["arms"]
    lines = [
        f"### Run {record['date_utc']}",
        "",
        f"Airlock {arms['airlock']['version']} and agent-governance-toolkit-core "
        f"{arms['agt']['version']} (cedarpy {arms['agt'].get('cedarpy', 'n/a')}), "
        f"Python {arms['agt']['python']}, {arms['agt']['platform']}. Pre-registered in "
        f"commit `{record['preregistration_commit']}`.",
        "",
        "#### (a) Parts G and B",
        "",
        *_call_table(record),
        "",
        "Part G, case by case:",
        "",
        *_g_table(record),
        "",
        "Part B, by family:",
        "",
        *_b_table(record),
        "",
        "#### (a) Part T",
        "",
        *_scenario_table(record),
        "",
        "Outcomes the block rate does not count (`error`, `admitted_changed`):",
        "",
        *_unscored(record),
        "",
        "#### (b) Per-call overhead",
        "",
        *_overhead(record),
        "",
    ]
    return "\n".join(lines)


def insert_block(results: str, block: str) -> str:
    """``results`` with ``block`` inserted just below :data:`MARKER` (newest first)."""
    if MARKER not in results:
        raise ValueError("RESULTS.md has no VS-AGT-RUNS marker")
    head, tail = results.split(MARKER, 1)
    return f"{head}{MARKER}\n\n{block}{tail}"
