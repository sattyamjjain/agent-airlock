"""A Partial row can say what it leaves out (1.4.0), and ASI03 does.

Until 1.4.0 ``docs/owasp-agentic-2026-coverage.md`` marked ASI03 "(Partial)" with no word on
what was missing, so a reader could not tell which part of the risk Airlock does not reach.
"""

from __future__ import annotations

import json

from agent_airlock.owasp_agentic_coverage.render import (
    COVERAGE_PATH,
    Coverage,
    CoverageEntry,
    load_coverage,
    render_json,
    render_markdown,
)

AGENTIC = COVERAGE_PATH.parent / "agentic_coverage.yaml"


def _entry(**overrides: str) -> CoverageEntry:
    fields = {
        "risk_id": "ASI99",
        "risk_name": "Example (Partial)",
        "guard_module": "agent_airlock.policy",
        "preset": "p",
        "test_path": "tests/x.py",
        "last_verified": "2026-12-20",
        "advisory_url": "https://example.test/",
    }
    fields.update(overrides)
    return CoverageEntry(**fields)


def _coverage(*entries: CoverageEntry) -> Coverage:
    return Coverage(
        spec_version="2026", spec_url="u", last_verified_global="2026-12-20", entries=entries
    )


class TestNotCovered:
    def test_asi03_says_what_it_leaves_out(self) -> None:
        asi03 = next(e for e in load_coverage(AGENTIC).entries if e.risk_id == "ASI03")
        assert asi03.risk_name.endswith("(Partial)")
        items = [i.strip() for i in asi03.not_covered.split(";") if i.strip()]
        assert len(items) >= 3
        page = render_markdown(load_coverage(AGENTIC))
        assert "## What a Partial row leaves out" in page
        assert "ASI03 Identity and Privilege Abuse:" in page
        for item in items:
            assert f"- {item}" in page

    def test_rows_without_it_render_no_section(self) -> None:
        page = render_markdown(_coverage(_entry()))
        assert "leaves out" not in page

    def test_items_split_on_semicolons_and_reach_the_json(self) -> None:
        cov = _coverage(_entry(not_covered="one thing; another thing ;"))
        assert "- one thing\n- another thing\n" in render_markdown(cov)
        assert json.loads(render_json(cov))["entries"][0]["not_covered"] == [
            "one thing",
            "another thing",
        ]
