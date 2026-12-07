"""ADOPTERS.md stays a list of public, checkable claims (0.19.0).

An adopters list is a claim the project makes about other people. Every row must name its
evidence: a link, over https, to a public page that shows the use. The table ships empty;
these tests hold any row added later to that rule, and the checker is exercised on rows
built here so it cannot pass vacuously while the table is empty.
"""

from __future__ import annotations

import ipaddress
import re
from pathlib import Path
from urllib.parse import urlsplit

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
ADOPTERS = REPO_ROOT / "ADOPTERS.md"

HEADER = ("Organization or project", "How it uses agent-airlock", "Since", "Public source")
_LINK = re.compile(r"\[[^\]]+\]\(([^)\s]+)\)")
_RESERVED_SUFFIXES = (".localhost", ".local", ".internal", ".test", ".example", ".invalid")
_RESERVED_HOSTS = {"localhost", "example.com", "example.net", "example.org"}


def _cells(line: str) -> list[str]:
    return [cell.strip() for cell in line.strip().strip("|").split("|")]


def _table(text: str) -> tuple[tuple[str, ...], list[list[str]]]:
    """The header and data rows of the table under ``## Adopters``."""
    section = text.split("\n## Adopters\n", 1)
    assert len(section) == 2, "ADOPTERS.md has no '## Adopters' section"
    lines = [line for line in section[1].splitlines() if line.strip().startswith("|")]
    assert len(lines) >= 2, "the Adopters section has no table"
    header = tuple(_cells(lines[0]))
    assert all(set(cell) <= {"-", ":", " "} for cell in _cells(lines[1])), "no separator row"
    return header, [_cells(line) for line in lines[2:]]


def _public_https(url: str) -> bool:
    parts = urlsplit(url)
    host = (parts.hostname or "").lower().rstrip(".")
    if parts.scheme != "https" or not host:
        return False
    try:
        return ipaddress.ip_address(host).is_global
    except ValueError:
        pass
    return not (host in _RESERVED_HOSTS or host.endswith(_RESERVED_SUFFIXES) or "." not in host)


def _row_problem(row: list[str]) -> str | None:
    """Why ``row`` cannot be listed, or None when it can."""
    if len(row) != len(HEADER):
        return f"expected {len(HEADER)} cells, found {len(row)}"
    if not row[0] or not row[1]:
        return "the name and the description are required"
    links = _LINK.findall(row[3])
    if not links:
        return "the public source cell holds no markdown link"
    private = [url for url in links if not _public_https(url)]
    if private:
        return f"not a public https source: {', '.join(private)}"
    return None


class TestTheAdoptersFile:
    def test_it_exists_with_the_expected_table(self) -> None:
        assert ADOPTERS.is_file(), "ADOPTERS.md is missing"
        header, _rows = _table(ADOPTERS.read_text(encoding="utf-8"))
        assert header == HEADER

    def test_it_says_how_to_be_added(self) -> None:
        text = ADOPTERS.read_text(encoding="utf-8")
        assert "pull request" in text
        assert "public source" in text.lower()

    def test_every_row_links_a_public_source(self) -> None:
        _header, rows = _table(ADOPTERS.read_text(encoding="utf-8"))
        problems = {row[0] if row else "?": _row_problem(row) for row in rows}
        offenders = {name: why for name, why in problems.items() if why}
        assert not offenders, f"ADOPTERS.md rows without a public source: {offenders}"


class TestTheRowChecker:
    """The checker refuses what the file's rule refuses, so an empty table is not a pass."""

    @pytest.mark.parametrize(
        "source",
        [
            "[repo](https://github.com/example-org/agent)",
            "[post](https://blog.example-org.dev/2027/airlock)",
        ],
    )
    def test_a_public_https_link_is_accepted(self, source: str) -> None:
        assert _row_problem(["Org", "Guards MCP tool calls", "2027-01", source]) is None

    @pytest.mark.parametrize(
        "source",
        [
            "",
            "see our blog",
            "https://github.com/example-org/agent",
            "[repo](http://github.com/example-org/agent)",
            "[local](https://localhost/agent)",
            "[lan](https://10.0.0.5/agent)",
            "[metadata](https://169.254.169.254/latest)",
            "[intranet](https://wiki.corp.internal/airlock)",
            "[placeholder](https://example.com/airlock)",
            "[bare](https://intranet/airlock)",
        ],
    )
    def test_a_row_without_a_public_source_is_refused(self, source: str) -> None:
        assert _row_problem(["Org", "Guards MCP tool calls", "2027-01", source]) is not None

    def test_a_row_needs_every_cell(self) -> None:
        assert _row_problem(["Org", "", "2027-01", "[r](https://github.com/o/r)"]) is not None
        assert _row_problem(["Org", "Guards tool calls", "[r](https://github.com/o/r)"]) is not None

    def test_the_table_reader_finds_rows(self) -> None:
        text = (
            "# Adopters\n\n## Adopters\n\n| "
            + " | ".join(HEADER)
            + " |\n| --- | --- | --- | --- |\n"
            "| Org | Guards tool calls | 2027-01 | [repo](https://github.com/o/r) |\n"
        )
        header, rows = _table(text)
        assert header == HEADER and len(rows) == 1 and _row_problem(rows[0]) is None
