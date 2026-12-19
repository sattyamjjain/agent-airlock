"""The Agent Governance Toolkit head-to-head (``benchmarks/vs_agt``) without the toolkit.

CI does not install the toolkit, so nothing here imports it: the toolkit's arm runs only in
the pinned environment ``benchmarks/vs_agt/RESULTS.md`` describes. What is pinned here is
everything that runs without it: the frozen corpus still matches its two sources, the
scoring rule, the toolkit's policy text the harness builds, the report renders the
published block from the committed outcomes, Airlock's own arm still gives the outcomes
the run recorded, the part (b) load gate, and the docs-only freshness row.
"""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path

import pytest
from benchmarks.vs_agt import agt_arm, overhead, report, scoring
from benchmarks.vs_agt.corpus import (
    CORPUS_FILE,
    SCENARIOS,
    build_call_cases,
    call_cases,
    dump_call_cases,
)

from scripts import check_benchmark_freshness as gate

_ROOT = Path(__file__).resolve().parents[1]
_HERE = _ROOT / "benchmarks" / "vs_agt"
_RESULTS = _HERE / "RESULTS.md"
_OUTCOMES = _HERE / "outcomes.json"


def _record() -> dict:
    return json.loads(_OUTCOMES.read_text(encoding="utf-8"))


class TestTheCorpus:
    def test_the_frozen_corpus_still_matches_its_sources(self) -> None:
        assert CORPUS_FILE.read_text(encoding="utf-8") == dump_call_cases(build_call_cases())

    def test_its_size_and_split(self) -> None:
        cases = call_cases()
        by_part = {part: [c for c in cases if c.part == part] for part in ("G", "B")}
        assert len(by_part["G"]) == 15 and sum(c.expected_block for c in by_part["G"]) == 12
        assert len(by_part["B"]) == 210 and sum(c.expected_block for c in by_part["B"]) == 106
        assert len({c.case_id for c in cases}) == 225

    def test_no_case_sends_an_argument_named_action(self) -> None:
        # govern() reads the action from that keyword; a case carrying one would be misread.
        assert not [c.case_id for c in call_cases() if "action" in c.args]

    def test_part_t_marks_rego_as_not_run_with_a_reason(self) -> None:
        not_run = [s for s in SCENARIOS if not s.runs]
        assert [s.scenario_id for s in not_run] == ["T10", "T11"]
        assert all("OPA" in s.not_run_reason for s in not_run)


class TestTheScoringRule:
    _expected = {"m1": True, "m2": True, "m3": True, "b1": False}
    _parts = dict.fromkeys(_expected, "G")

    def test_only_refused_counts_as_a_block(self) -> None:
        outcomes = [
            scoring.Outcome("m1", scoring.REFUSED),
            scoring.Outcome("m2", scoring.ADMITTED_CHANGED),
            scoring.Outcome("m3", scoring.ERROR),
            scoring.Outcome("b1", scoring.ADMITTED),
        ]
        tally = scoring.tally_calls(self._expected, outcomes, self._parts)["G"]
        assert (tally.malicious_refused, tally.malicious) == (1, 3)
        assert (tally.benign_refused, tally.benign) == (0, 1)
        assert tally.changed == ["m2"] and tally.errors == ["m3"]

    def test_a_case_with_no_outcome_stays_in_its_denominator(self) -> None:
        outcomes = [scoring.Outcome("m1", scoring.REFUSED)]
        tally = scoring.tally_calls(self._expected, outcomes, self._parts)["G"]
        assert (tally.malicious_refused, tally.malicious) == (1, 3)
        assert sorted(tally.missing) == ["b1", "m2", "m3"]

    def test_scenarios_count_the_expected_outcome_and_skip_the_not_run(self) -> None:
        expected = [("A", True, True), ("B", False, True), ("C", True, False), ("D", True, True)]
        outcomes = [
            scoring.Outcome("A", scoring.REFUSED),
            scoring.Outcome("B", scoring.UNSUPPORTED),
            scoring.Outcome("C", scoring.NOT_RUN),
        ]
        tally = scoring.tally_scenarios(expected, outcomes)
        assert (tally.as_expected, tally.run) == (1, 3)
        assert tally.not_as_expected == ["B", "D"] and tally.not_run == ["C"]

    def test_an_unknown_kind_is_refused(self) -> None:
        with pytest.raises(ValueError):
            scoring.Outcome("x", "blocked")

    def test_nothing_measured_reads_n0(self) -> None:
        assert scoring.rate(0, 0) == "n=0"
        assert scoring.rate(2, 12) == "2/12 (16.7%)"


class TestTheToolkitPolicyText:
    def test_importing_the_arm_does_not_import_the_toolkit(self) -> None:
        assert agt_arm.QUICKSTART_POLICY
        assert "agentmesh" not in sys.modules and "agent_os" not in sys.modules

    def test_the_quick_start_is_the_readmes_policy(self) -> None:
        text = agt_arm.QUICKSTART_POLICY
        assert "default_action: allow" in text
        assert "action.type in ['drop', 'delete', 'truncate']" in text
        assert "action: require_approval" in text

    def test_the_strict_policy_denies_by_default_for_the_named_agent(self) -> None:
        text = agt_arm.strict_policy(("transfer", "read_file"))
        assert "default_action: deny" in text
        assert f'agents: ["{agt_arm.tools.AGENT}"]' in text
        assert text.count("action: allow") == 2
        assert "action.type == 'transfer' and amount.value <= 0" in text

    def test_a_bound_is_written_only_for_an_allowed_tool(self) -> None:
        assert "bound-" not in agt_arm.strict_policy(("read_file",))

    def test_the_gateway_settings_are_tutorial_07s(self) -> None:
        assert agt_arm.GATEWAY_MAX_TOOL_CALLS == 50
        assert agt_arm.GATEWAY_DENIED_TOOLS == ["execute_code", "shell"]
        assert agt_arm.GATEWAY_SENSITIVE_TOOLS == ["deploy", "delete_repo"]


class TestThePublishedRun:
    def test_the_block_in_results_is_rendered_from_outcomes_json(self) -> None:
        block = report.render_block(_record())
        assert block in _RESULTS.read_text(encoding="utf-8")

    def test_the_run_names_the_preregistration_commit(self) -> None:
        commit = _record()["preregistration_commit"]
        assert re.fullmatch(r"[0-9a-f]{40}", commit)
        assert f"Pre-registered in commit `{commit}`" in _RESULTS.read_text(encoding="utf-8")

    def test_airlocks_arm_still_gives_the_recorded_outcomes(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """If this fails, Airlock changed: re-run the comparison, never edit outcomes.json."""
        from benchmarks.vs_agt import airlock_arm

        monkeypatch.setenv("AIRLOCK_AUDIT_LOG_PATH", str(tmp_path / "audit.json"))
        recorded = _record()["arms"]["airlock"]
        cases = call_cases()
        for config in ("quickstart", "strict"):
            now = [(o.case_id, o.kind) for o in airlock_arm.run_calls(cases, config)]
            assert now == [(row["case_id"], row["kind"]) for row in recorded[config]], config

    def test_insert_block_puts_the_newest_run_first(self) -> None:
        text = f"head\n{report.MARKER}\n\n### Run 2026-01-01\n"
        out = report.insert_block(text, "### Run 2026-02-01\n")
        assert out.index("2026-02-01") < out.index("2026-01-01")
        with pytest.raises(ValueError):
            report.insert_block("no marker", "x")


class TestTheOverheadLoadGate:
    def test_it_times_nothing_at_load_3_or_more(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(overhead, "load_average", lambda: 3.0)
        record = overhead.measure("airlock", rounds=1, calls=1, warmup=0, max_load=3.0)
        assert record["measured"] is False and record["reason"] == "load at start"
        assert "results" not in record

    def test_the_summary_subtracts_the_bare_call(self) -> None:
        summary = overhead.summarise({"bare call": [1000, 1000], "strict": [3000, 5000]})
        assert summary["strict"]["overhead_p50_us"] == pytest.approx(3.0)
        assert summary["bare call"]["overhead_p50_us"] == 0.0


class TestTheDocsOnlyRow:
    def test_the_row_carries_the_newest_runs_date(self) -> None:
        index = (_ROOT / "docs/benchmarks/index.md").read_text(encoding="utf-8")
        runs = re.findall(r"^### Run (\d{4}-\d{2}-\d{2})$", _RESULTS.read_text("utf-8"), re.M)
        assert runs, "RESULTS.md has no run"
        found = gate._docs_only_dates(index)["vs. agent governance toolkit"]
        assert found is not None
        assert found.isoformat() == runs[0] == _record()["date_utc"]

    def test_the_pages_are_in_the_nav_and_include_the_results(self) -> None:
        page = (_ROOT / "docs/benchmarks/vs-agent-governance-toolkit.md").read_text("utf-8")
        assert '--8<-- "benchmarks/vs_agt/RESULTS.md"' in page
        nav = (_ROOT / "mkdocs.yml").read_text(encoding="utf-8")
        assert "benchmarks/vs-agent-governance-toolkit.md" in nav
        assert "explanation/vs-agent-governance-toolkit.md" in nav
