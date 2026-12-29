"""Statements the README, the policies and the docs site make about the project itself."""

from __future__ import annotations

import re
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent


def _flat(path: str) -> str:
    return " ".join((ROOT / path).read_text(encoding="utf-8").split())


class TestTheReadme:
    def test_the_whole_call_figure_is_the_measured_one(self) -> None:
        results = (ROOT / "benchmarks/overhead/RESULTS.md").read_text(encoding="utf-8")
        row = re.search(r"\| `@Airlock\(\)` defaults \|[^|]*\| ([\d.]+) \|", results)
        assert row is not None
        assert f"| **Whole call** | +{float(row.group(1)):.0f} µs p50 |" in _flat("README.md")

    def test_it_does_not_say_that_nothing_checks_arguments(self) -> None:
        assert "Nothing checks the arguments" not in _flat("README.md")


class TestThePolicies:
    def test_support_times_are_targets(self) -> None:
        releases = _flat("RELEASES.md")
        assert "These are targets for a project with one maintainer, not a contract" in releases
        assert "commitments" not in releases

    def test_the_security_policy_says_who_holds_the_data(self) -> None:
        policy = _flat("SECURITY.md")
        assert "Airlock sends the maintainer nothing" in policy
        assert "Whoever runs Airlock is responsible for what those files hold" in policy

    def test_the_export_page_covers_the_indian_list(self) -> None:
        page = _flat("docs/legal/export-control.md")
        assert "SCOMET-List-2025.pdf" in page
        assert "This is not a ruling from an Indian authority" in page


class TestTheDocsSite:
    def test_it_loads_no_font_from_google(self) -> None:
        config = (ROOT / "mkdocs.yml").read_text(encoding="utf-8")
        assert re.search(r"(?m)^  font: false$", config)
        assert "  - stylesheets/extra.css" in config

    @pytest.mark.parametrize(
        "page",
        ["index.md", "api/airlock.md", "getting-started/configuration.md", "guide/concepts.md"],
    )
    def test_no_heading_carries_an_early_version_label(self, page: str) -> None:
        text = (ROOT / "docs" / page).read_text(encoding="utf-8")
        assert not re.findall(r"(?m)^#+ .*\(V0\.[0-5]\.\d\+?\)$", text)

    def test_the_name_has_one_spelling(self) -> None:
        listed = subprocess.run(
            ["git", "ls-files", "docs", "README.md", "CITATION.cff", "mkdocs.yml"],
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=True,
        ).stdout.split()
        text = [p for p in listed if p.endswith((".md", ".json", ".yml", ".cff"))]
        assert len(text) > 100
        assert [p for p in text if "Agent-Airlock" in (ROOT / p).read_text(encoding="utf-8")] == []
