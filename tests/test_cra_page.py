"""The EU Cyber Resilience Act page states a position and claims no conformity.

It cites the Commission's guidance (OJ C/2026/6013) by example and paragraph, checked
against the EUR-Lex text on 2026-12-08; the files it names must exist, and it must stay in
the docs nav.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
PAGE = ROOT / "docs" / "legal" / "cra.md"


class TestTheCraPage:
    def test_it_is_in_the_nav(self) -> None:
        assert "legal/cra.md" in (ROOT / "mkdocs.yml").read_text(encoding="utf-8")

    @pytest.mark.parametrize("word", ["compliant", "compliance", "certified", "certification"])
    def test_it_claims_no_conformity(self, word: str) -> None:
        page = PAGE.read_text(encoding="utf-8").lower()
        assert not re.search(rf"\b{word}\b", page), word

    def test_it_says_it_is_not_legal_advice_and_claims_nothing(self) -> None:
        page = PAGE.read_text(encoding="utf-8")
        assert "It is not legal advice." in page
        assert "It does not say agent-airlock meets the Cyber Resilience Act." in page

    def test_it_names_the_paid_work_and_keeps_the_software_free(self) -> None:
        page = " ".join(PAGE.read_text(encoding="utf-8").split())
        assert "I do not sell it or support for it" not in page
        assert "its updates and its security fixes are free for everyone" in page
        assert "Paying for that gets nobody a different version, an earlier fix" in page

    @pytest.mark.parametrize(
        "path", ["LICENSE", "SECURITY.md", "RELEASES.md", "vex", "docs/.well-known/security.txt"]
    )
    def test_what_it_names_exists(self, path: str) -> None:
        assert (ROOT / path).exists(), path
