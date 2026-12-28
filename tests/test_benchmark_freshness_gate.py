"""The benchmark-freshness gate must actually fire.

`scripts/check_benchmark_freshness.py` exists because the README's dated benchmark rows —
one of them a competitive claim against a named third-party product at a pinned version —
were kept honest only by a human remembering to re-run. The 2026-07-16 gateway claim sat a
month past its run before anyone noticed.

A gate nobody has watched fail is the same failure class it was built to prevent, so these
tests drive it against synthetic READMEs rather than only asserting that today's real one
passes.

The two modes are tested separately because the split is the design:

* **default** is structural — a row must carry *some* date. It never flaps on a calendar
  boundary, so it is safe on every commit.
* **``--release``** additionally enforces the 30-day window. It is a pre-tag gate because a
  stale claim matters when it is published, and failing unrelated commits for weeks is how
  a gate gets switched off.
"""

from __future__ import annotations

import datetime as _dt
import re
from pathlib import Path

import pytest
from scripts.check_benchmark_freshness import (
    BENCHMARKS,
    MAX_AGE_DAYS,
    SNAPSHOTS,
    _index_date_mismatches,
    _nav_block,
    _nav_gaps,
    main,
)

_ROOT = Path(__file__).resolve().parents[1]


def _today() -> _dt.date:
    return _dt.datetime.now(_dt.UTC).date()


def _readme_with(
    gateway_date: _dt.date,
    *,
    drop_marker_for: str | None = None,
    dates: dict[str, _dt.date] | None = None,
    snapshot_word: str = "snapshot",
) -> str:
    """A synthetic README carrying one line per identifier the gate knows about.

    Derived from ``BENCHMARKS`` rather than hardcoding today's rows, so adding a seventh
    benchmark cannot silently break these tests — which is exactly what happened when the
    injection row became the sixth.

    Args:
        gateway_date: Date to stamp on the gateway row (the one aged in staleness tests).
        drop_marker_for: Identifier to emit *without* a date, for the structural test.
        dates: Dates for other rows, by identifier.
        snapshot_word: What a :data:`SNAPSHOTS` row calls itself.
    """
    fresh = _today().isoformat()
    lines = []
    for identifier in BENCHMARKS:
        if identifier == drop_marker_for:
            lines.append(f"| row for `{identifier}` with no date |")
            continue
        date = gateway_date if "vs_gateway" in identifier else _today()
        date = (dates or {}).get(identifier, date)
        note = f", {snapshot_word}" if identifier in SNAPSHOTS else ""
        marker = "re-measured live" if "vs_gateway" in identifier else "last verified"
        lines.append(f"| row · _{marker} {date.isoformat()}{note}_ · `{identifier}` |")
    assert fresh  # keeps the helper honest if BENCHMARKS is ever emptied
    return "\n".join(lines)


@pytest.fixture
def patched_readme(monkeypatch: pytest.MonkeyPatch, tmp_path: Path):
    """Point the gate at a synthetic README."""

    def _install(content: str) -> None:
        path = tmp_path / "README.md"
        path.write_text(content, encoding="utf-8")
        monkeypatch.setattr("scripts.check_benchmark_freshness._README", path)

    return _install


class TestTheHarnessRowIsASnapshot:
    """One row does not expire. Everything else about it is still checked."""

    HARNESS = "benchmarks.harness_injection"
    OLD = _dt.timedelta(days=400)

    def test_it_is_the_only_one(self) -> None:
        assert {self.HARNESS} == SNAPSHOTS

    def test_its_age_does_not_block_a_release(self, patched_readme, capsys) -> None:
        patched_readme(_readme_with(_today(), dates={self.HARNESS: _today() - self.OLD}))
        assert main(["--release"]) == 0
        assert "(snapshot, no age limit)" in capsys.readouterr().out

    @pytest.mark.parametrize("identifier", sorted(set(BENCHMARKS) - SNAPSHOTS))
    def test_any_other_row_over_30_days_still_does(self, patched_readme, capsys, identifier):
        old = _today() - _dt.timedelta(days=MAX_AGE_DAYS + 1)
        patched_readme(
            _readme_with(_today(), dates={identifier: old, self.HARNESS: _today() - self.OLD})
        )
        assert main(["--release"]) == 1
        err = capsys.readouterr().err
        assert BENCHMARKS[identifier][0] in err
        assert BENCHMARKS[self.HARNESS][0] not in err

    @pytest.mark.parametrize("argv", [[], ["--release"]])
    def test_it_still_needs_its_date(self, patched_readme, capsys, argv) -> None:
        patched_readme(_readme_with(_today(), drop_marker_for=self.HARNESS))
        assert main(argv) == 1
        assert BENCHMARKS[self.HARNESS][0] in capsys.readouterr().err

    @pytest.mark.parametrize("argv", [[], ["--release"]])
    def test_the_readme_has_to_call_it_a_snapshot(self, patched_readme, capsys, argv) -> None:
        patched_readme(_readme_with(_today(), snapshot_word="current"))
        assert main(argv) == 1
        assert "must say 'snapshot'" in capsys.readouterr().err

    @pytest.mark.parametrize(
        ("old", "new", "problem"),
        [
            ("(snapshot, not refreshed monthly)", "", "must say 'snapshot'"),
            ("| 2026-12-22 (snapshot", "| 2026-12-21 (snapshot", "README says"),
        ],
    )
    def test_the_landing_page_row_has_to_agree(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path, old: str, new: str, problem: str
    ) -> None:
        text = (_ROOT / "docs" / "benchmarks" / "index.md").read_text(encoding="utf-8")
        assert text.count(old) == 1
        page = tmp_path / "index.md"
        page.write_text(text.replace(old, new), encoding="utf-8")
        monkeypatch.setattr("scripts.check_benchmark_freshness._BENCHMARK_INDEX", page)
        readme = _ROOT / "README.md"
        problems = _index_date_mismatches(readme.read_text(encoding="utf-8"), readme)
        assert len(problems) == 1
        assert problem in problems[0]


class TestTheGateFiresWhenItShould:
    """The assertions that matter. Each one is a way the claim could go stale."""

    def test_release_mode_fails_on_a_stale_claim(self, patched_readme, capsys) -> None:
        stale = _today() - _dt.timedelta(days=MAX_AGE_DAYS + 1)
        patched_readme(_readme_with(stale))

        assert main(["--release"]) == 1
        err = capsys.readouterr().err
        assert "older than 30 days" in err
        assert "Gateway" in err or "gateway" in err.lower()

    def test_the_failure_names_how_to_re_run_it(self, patched_readme, capsys) -> None:
        """An actionable failure. 'Something is stale' with no next step gets ignored."""
        patched_readme(_readme_with(_today() - _dt.timedelta(days=90)))

        main(["--release"])
        assert "regen" in capsys.readouterr().err, "the failure did not say how to re-run"

    def test_the_failure_offers_no_marker_as_a_way_out(self, patched_readme, capsys) -> None:
        """Until 0.10.33 it said to move a stale row to '_last verified <old date>_', which the
        gate then refused again: every marker is age-checked."""
        patched_readme(_readme_with(_today() - _dt.timedelta(days=90)))

        main(["--release"])
        err = capsys.readouterr().err
        assert "No marker exempts a row" in err
        assert "move the README marker to '_last verified" not in err

    def test_default_mode_fails_on_a_missing_date(self, patched_readme, capsys) -> None:
        patched_readme(_readme_with(_today(), drop_marker_for="benchmarks.blockrate"))

        assert main([]) == 1
        assert "no freshness marker" in capsys.readouterr().err


class TestTheGateStaysQuietWhenItShould:
    """A gate that cries wolf gets switched off, which is worse than not having one."""

    def test_fresh_rows_pass_both_modes(self, patched_readme) -> None:
        patched_readme(_readme_with(_today()))
        assert main([]) == 0
        assert main(["--release"]) == 0

    def test_default_mode_does_not_flap_on_a_stale_date(self, patched_readme) -> None:
        """The load-bearing distinction: staleness is a *release* concern, not a push one.

        Without this, the gate would turn CI red on a calendar boundary with no code
        change, on every unrelated commit, until someone re-ran a benchmark that may need
        API keys and real money. That is the shape of a gate people delete.
        """
        patched_readme(_readme_with(_today() - _dt.timedelta(days=365)))
        assert main([]) == 0, "default mode flapped on an old date"
        assert main(["--release"]) == 1, "release mode missed a year-old claim"

    def test_a_row_exactly_at_the_boundary_passes(self, patched_readme) -> None:
        patched_readme(_readme_with(_today() - _dt.timedelta(days=MAX_AGE_DAYS)))
        assert main(["--release"]) == 0


class TestTheGateCoversTheRealReadme:
    """Structural checks against the shipped README, not a synthetic one."""

    def test_every_known_benchmark_is_found_in_the_readme(self) -> None:
        """Guards against a row being renamed and quietly dropping out of coverage."""
        readme = (_ROOT / "README.md").read_text(encoding="utf-8")
        missing = [ident for ident in BENCHMARKS if ident not in readme]
        assert missing == [], f"gate identifiers no longer present in README.md: {missing}"

    def test_the_shipped_readme_passes_the_structural_gate(self) -> None:
        assert main([]) == 0


class TestTheNavGapIsABuildFailure:
    """A benchmark page mkdocs publishes but nav never links.

    mkdocs renders and deploys every file under ``docs/``, whether or not the nav
    references it. Three pages lived in exactly that state — ``injection-multi-harness``,
    ``mcp-gateway-payload-gap`` and ``vs-native-mcp-gateway`` — built, deployed, and
    reachable only by typing the URL, with nothing on the site linking to them.

    Nothing distinguishes that from a working page except an assertion, which is what
    :func:`_nav_gaps` is. These tests drive it in both directions so the gate cannot
    quietly stop firing.
    """

    def test_the_shipped_tree_has_no_nav_gap(self) -> None:
        assert _nav_gaps() == []

    def test_a_page_missing_from_nav_is_reported(self, tmp_path, monkeypatch) -> None:
        docs = tmp_path / "docs"
        (docs / "benchmarks").mkdir(parents=True)
        (docs / "benchmarks" / "index.md").write_text("# i", encoding="utf-8")
        (docs / "benchmarks" / "orphan.md").write_text("# o", encoding="utf-8")
        mkdocs = tmp_path / "mkdocs.yml"
        mkdocs.write_text(
            "nav:\n  - Benchmarks:\n    - Overview: benchmarks/index.md\n",
            encoding="utf-8",
        )
        monkeypatch.setattr("scripts.check_benchmark_freshness._ROOT", tmp_path)
        monkeypatch.setattr(
            "scripts.check_benchmark_freshness._DOCS_BENCHMARKS", docs / "benchmarks"
        )
        monkeypatch.setattr("scripts.check_benchmark_freshness._MKDOCS_YML", mkdocs)
        assert _nav_gaps() == ["benchmarks/orphan.md"]

    def test_the_nav_block_stops_at_the_next_top_level_key(self) -> None:
        """A path named only outside nav must not count as navigable."""
        block = _nav_block(
            "nav:\n  - Overview: benchmarks/index.md\n"
            "plugins:\n  - search   # benchmarks/orphan.md\n"
        )
        assert "benchmarks/index.md" in block
        assert "benchmarks/orphan.md" not in block


class TestTheLandingPageAndReadmeAgreeOnDates:
    """One run, one date. Two copies of it drift silently.

    ``docs/benchmarks/index.md`` republishes the same freshness dates the gate reads
    out of README.md. If a re-run updates one and not the other, both pages still
    render correctly while claiming the measurement happened on different days, and
    neither looks wrong on its own.
    """

    def test_the_shipped_pages_agree(self) -> None:
        readme = (_ROOT / "README.md").read_text(encoding="utf-8")
        assert _index_date_mismatches(readme, _ROOT / "README.md") == []

    def test_a_drifted_date_is_reported(self, tmp_path, monkeypatch) -> None:
        readme = (_ROOT / "README.md").read_text(encoding="utf-8")
        index = (_ROOT / "docs" / "benchmarks" / "index.md").read_text(encoding="utf-8")
        # Break exactly one date on the landing page. Taken from the page rather than
        # hardcoded: a literal row date went stale the day that row was re-run, and the
        # replacement then broke nothing. Several rows can share a date, so only the
        # first occurrence moves.
        real = re.search(r"\| (\d{4}-\d{2}-\d{2}) \|", index)
        assert real, "no dated row on the landing page"
        day = real.group(1)
        moved = (_dt.date.fromisoformat(day) - _dt.timedelta(days=1)).isoformat()
        drifted = tmp_path / "index.md"
        drifted.write_text(index.replace(day, moved, 1), encoding="utf-8")
        monkeypatch.setattr("scripts.check_benchmark_freshness._BENCHMARK_INDEX", drifted)
        problems = _index_date_mismatches(readme, _ROOT / "README.md")
        assert len(problems) == 1
        assert day in problems[0]

    def test_a_drift_hidden_by_a_shared_date_is_reported(self, tmp_path, monkeypatch) -> None:
        """Regression (0.10.23): the check asked only whether a date appeared on the page.

        With several rows on one date, one row could drift and the date still appear.
        """
        readme = (_ROOT / "README.md").read_text(encoding="utf-8")
        index = (_ROOT / "docs" / "benchmarks" / "index.md").read_text(encoding="utf-8")
        days = re.findall(r"\| (\d{4}-\d{2}-\d{2}) \|", index)
        shared = next((d for d in days if days.count(d) > 1), None)
        if shared is None:
            pytest.skip("no two landing-page rows share a date today")
        drifted = tmp_path / "index.md"
        drifted.write_text(index.replace(f"| {shared} |", "| 2000-01-01 |", 1), encoding="utf-8")
        monkeypatch.setattr("scripts.check_benchmark_freshness._BENCHMARK_INDEX", drifted)
        problems = _index_date_mismatches(readme, _ROOT / "README.md")
        assert len(problems) == 1
        assert "2000-01-01" in problems[0]

    def test_a_row_missing_from_the_landing_page_is_reported(self, tmp_path, monkeypatch) -> None:
        readme = (_ROOT / "README.md").read_text(encoding="utf-8")
        index = (_ROOT / "docs" / "benchmarks" / "index.md").read_text(encoding="utf-8")
        kept = [row for row in index.splitlines() if "MCP spec conformance" not in row]
        drifted = tmp_path / "index.md"
        drifted.write_text("\n".join(kept), encoding="utf-8")
        monkeypatch.setattr("scripts.check_benchmark_freshness._BENCHMARK_INDEX", drifted)
        problems = _index_date_mismatches(readme, _ROOT / "README.md")
        assert len(problems) == 1
        assert "no row" in problems[0]

    def test_a_synthetic_readme_is_not_cross_checked(self, tmp_path) -> None:
        """The date-arithmetic tests above drive main() with an invented README.

        No landing page could agree with those dates, so the cross-check must stand
        down rather than fail them on an unrelated concern.
        """
        assert _index_date_mismatches("anything at all", tmp_path / "README.md") == []
