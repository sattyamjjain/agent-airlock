"""``docs/explanation/where-airlock-fits.md``: every platform row is sourced and kept fresh.

The page quotes four vendors on what their controls cover. Vendors change their products
and their pages, so each row carries a link and the day it was read, and this test fails
once any row has gone unreviewed for more than ``MAX_AGE_DAYS`` (UTC). Re-read the source,
update the row, then move its date; never move a date without the read.
"""

from __future__ import annotations

import datetime as dt
import re
from pathlib import Path

_ROOT = Path(__file__).resolve().parents[1]
_PAGE = _ROOT / "docs/explanation/where-airlock-fits.md"
MAX_AGE_DAYS = 92
_LINK = re.compile(r"\]\((https://[^)\s]+)\)")
_DATE = re.compile(r"^\d{4}-\d{2}-\d{2}$")


def _rows() -> list[list[str]]:
    """The platform table's body rows, as their cells."""
    text = _PAGE.read_text(encoding="utf-8")
    table = text.split("## What the platform controls cover", 1)[1].split("\n## ", 1)[0]
    lines = [line for line in table.splitlines() if line.startswith("| ")]
    header, _rule, *body = lines
    assert [c.strip() for c in header.strip("|").split("|")] == [
        "Control",
        "What it checks",
        "Where it stops",
        "Source",
        "Reviewed",
    ]
    return [[c.strip() for c in row.strip("|").split("|")] for row in body]


class TestThePlatformTable:
    def test_it_names_the_four_controls(self) -> None:
        assert [row[0] for row in _rows()] == [
            "OpenAI Agents SDK guardrails and approvals",
            "Codex auto-review",
            "Policy in Amazon Bedrock AgentCore",
            "Claude Code auto mode",
        ]

    def test_every_row_links_its_source(self) -> None:
        for row in _rows():
            assert _LINK.search(row[3]), f"{row[0]}: no https source link"

    def test_every_row_was_reviewed_within_the_window(self) -> None:
        today = dt.datetime.now(dt.UTC).date()
        for row in _rows():
            assert _DATE.match(row[4]), f"{row[0]}: reviewed date {row[4]!r} is not YYYY-MM-DD"
            age = (today - dt.date.fromisoformat(row[4])).days
            assert 0 <= age <= MAX_AGE_DAYS, (
                f"{row[0]}: reviewed {row[4]}, {age} days ago. Re-read {row[3]} and update the "
                f"row before moving its date."
            )


class TestThePage:
    def test_it_is_in_the_nav_and_linked_from_the_docs_index(self) -> None:
        assert "explanation/where-airlock-fits.md" in (_ROOT / "mkdocs.yml").read_text("utf-8")
        assert "(explanation/where-airlock-fits.md)" in (_ROOT / "docs/index.md").read_text("utf-8")

    def test_it_makes_no_claim_the_project_rules_out(self) -> None:
        text = _PAGE.read_text(encoding="utf-8").lower()
        for word in ("firewall", "compliant", "certified", "the only in-process"):
            assert word not in text, word
