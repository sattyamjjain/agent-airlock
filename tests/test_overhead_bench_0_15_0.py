"""The per-call overhead harness (0.15.0) and its docs-only freshness row.

The harness is run with a handful of calls: what is pinned is that every configuration is
admitted (a refused call would time an early return) and that ``--write`` adds a run
without touching the ones before it. The published numbers come from a real run only.
"""

from __future__ import annotations

import datetime as dt
from pathlib import Path

import pytest
from benchmarks.overhead import run

from scripts import check_benchmark_freshness as gate


@pytest.fixture
def no_global_otel(monkeypatch: pytest.MonkeyPatch) -> None:
    """The telemetry row sets OpenTelemetry's global providers, which a process sets once;
    tests/test_telemetry_0_15_0.py owns them."""
    monkeypatch.setattr(run, "_telemetry_case", lambda *_args: None)


class TestTheHarness:
    def test_every_configuration_is_admitted_and_reported(
        self, no_global_otel: None, capsys: pytest.CaptureFixture[str]
    ) -> None:
        assert run.main(["--calls", "3", "--rounds", "1", "--warmup", "1"]) == 0
        out = capsys.readouterr().out
        rows = [line for line in out.splitlines() if line.startswith("| ") and "---" not in line]
        assert len(rows) == 13  # header, the baseline and eleven configurations
        assert "Door decision" in out and "logging at WARNING" in out

    def test_write_adds_a_run_above_the_earlier_ones(
        self,
        no_global_otel: None,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        results = tmp_path / "RESULTS.md"
        results.write_text(f"# Overhead\n\n{run.RUNS_MARKER}\n\n### Run 2026-01-01\n\nold\n")
        monkeypatch.setattr(run, "RESULTS", results)
        assert run.main(["--calls", "2", "--rounds", "1", "--warmup", "0", "--write"]) == 0
        capsys.readouterr()
        text = results.read_text()
        assert text.index("### Run 20") < text.index("### Run 2026-01-01")
        assert "old" in text

    def test_bad_counts_are_refused(self) -> None:
        with pytest.raises(SystemExit):
            run.main(["--calls", "0"])


class TestTheDocsOnlyRow:
    def test_its_date_is_read_from_the_last_rerun_cell(self) -> None:
        index = (
            "| **Per-call overhead** · 12 configurations | p50 2025-01-01 is not it | "
            "2026-12-06 | [x](overhead.md) |\n"
        )
        assert gate._docs_only_dates(index) == {"per call overhead": dt.date(2026, 12, 6)}

    def test_a_missing_or_undated_row_reads_as_none(self) -> None:
        assert gate._docs_only_dates("") == {"per call overhead": None}
        undated = "| **Per-call overhead** | p50 | not yet | [x](overhead.md) |\n"
        assert gate._docs_only_dates(undated) == {"per call overhead": None}

    def test_the_published_row_is_on_the_landing_page(self) -> None:
        text = (Path(gate.__file__).resolve().parents[1] / "docs/benchmarks/index.md").read_text()
        assert gate._docs_only_dates(text)["per call overhead"] is not None
