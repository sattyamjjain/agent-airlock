"""The layer ablation (``benchmarks/layer_ablation``) and its docs-only row."""

from __future__ import annotations

import dataclasses
import re
from pathlib import Path

import pytest
from benchmarks.layer_ablation import report, run
from benchmarks.vs_agt import airlock_arm
from benchmarks.vs_agt.corpus import call_cases
from benchmarks.vs_agt.scoring import REFUSED

from agent_airlock import McpSubprocessArgInjectionGuard, StdioCommandInjectionGuard
from scripts import check_benchmark_freshness as gate

_ROOT = Path(__file__).resolve().parents[1]
_RESULTS = _ROOT / "benchmarks/layer_ablation/RESULTS.md"


@pytest.fixture(scope="module")
def result() -> run.Run:
    return run.run()


class TestTheArms:
    def test_every_layer_is_removed_once_and_run_alone_once(self) -> None:
        arms = run.arms(run.LAYERS)
        assert len(arms) == 2 + 2 * len(run.LAYERS)
        for name in run.LAYERS:
            assert arms["all"] - arms[f"without {name}"] == {name}
            assert arms[f"only {name}"] == {name}

    def test_the_full_arm_decides_as_the_strict_configuration_does(self, result: run.Run) -> None:
        strict = {
            o.case_id for o in airlock_arm.run_calls(call_cases(), "strict") if o.kind == REFUSED
        }
        ours = {
            case
            for part in ("G", "B")
            for case in (
                result.calls[part]["all"].refused | result.calls[part]["all"].benign_refused
            )
        }
        assert ours == strict

    def test_no_layer_refuses_nothing(self, result: run.Run) -> None:
        for tally in (*(arms["none"] for arms in result.calls.values()), result.vectors["none"]):
            assert tally.malicious and not tally.refused and not tally.benign_refused

    def test_every_layer_but_the_secret_screen_refuses_something_alone(
        self, result: run.Run
    ) -> None:
        idle = {
            name
            for name in run.LAYERS
            if not any(result.calls[part][f"only {name}"].refused for part in ("G", "B"))
        }
        assert idle == {"secret screen"}

    def test_the_secret_screen_is_on_though_the_corpus_never_meets_it(self) -> None:
        """Its zero means untested, which holds only if the arm really has the layer."""
        benign = next(c for c in call_cases() if c.tool == "run_query" and not c.expected_block)
        key = "AKIA" + "Z7QH2M4KX9PLRT5B"
        call = dataclasses.replace(benign, args={**benign.args, "table": key}, expected_block=True)
        assert run.run_cases([call], frozenset({"secret screen"})).refused
        assert not run.run_cases([call], frozenset()).refused


class TestThePublishedRun:
    def test_the_newest_run_is_what_the_checkout_gives(self, result: run.Run) -> None:
        newest = _RESULTS.read_text(encoding="utf-8").split("### Run ")[1]
        assert report.tables(result) in newest, (
            "re-run: python -m benchmarks.layer_ablation --write"
        )

    def test_what_the_page_says_of_the_environment(self) -> None:
        launch = {"command": "uvx", "env": {"LD_PRELOAD": "evil.so"}}
        assert StdioCommandInjectionGuard().evaluate(launch).allowed
        guard = McpSubprocessArgInjectionGuard(allowed_commands={"uvx"})
        assert not guard.evaluate(launch).allowed
        assert guard.evaluate({"command": "uvx", "env": {"TZ": "UTC"}}).allowed

    def test_the_row_carries_the_newest_runs_date(self) -> None:
        runs = re.findall(
            r"^### Run (\d{4}-\d{2}-\d{2})$", _RESULTS.read_text(encoding="utf-8"), re.MULTILINE
        )
        index = (_ROOT / "docs/benchmarks/index.md").read_text(encoding="utf-8")
        found = gate._docs_only_dates(index)["layer ablation"]
        assert runs and found is not None and found.isoformat() == runs[0]

    def test_a_new_run_goes_above_the_older_ones(self, tmp_path: Path) -> None:
        path = tmp_path / "RESULTS.md"
        path.write_text(f"{report.RUNS_MARKER}\n\n### Run old\n", encoding="utf-8")
        report.write(path, "### Run new\n")
        text = path.read_text(encoding="utf-8")
        assert text.index("Run new") < text.index("Run old")
        path.write_text("no marker", encoding="utf-8")
        with pytest.raises(ValueError, match="marker"):
            report.write(path, "x")

    def test_the_page_is_in_the_nav_and_includes_the_results(self) -> None:
        page = (_ROOT / "docs/benchmarks/layer-ablation.md").read_text(encoding="utf-8")
        assert '--8<-- "benchmarks/layer_ablation/RESULTS.md"' in page
        assert "benchmarks/layer-ablation.md" in (_ROOT / "mkdocs.yml").read_text(encoding="utf-8")
