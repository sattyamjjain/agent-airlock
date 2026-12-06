"""Claims gates for prose no earlier gate read (0.12.1).

The December 2026 audit found 18 public statements that contradicted the code, every
one of them in prose no test read: SECURITY.md, ROADMAP.md, the plugin JSON, the
observability page and docstrings. These pin the corrected statements so they cannot
drift back silently.
"""

from __future__ import annotations

import importlib.util
import re
from pathlib import Path
from types import ModuleType

import pytest

ROOT = Path(__file__).resolve().parent.parent
DOCS = ROOT / "docs"
SECURITY_MD = ROOT / "SECURITY.md"
SEMCONV = DOCS / "observability" / "semconv.md"
SRC = ROOT / "src" / "agent_airlock"


def _flat(text: str) -> str:
    return re.sub(r"\s+", " ", text)


def _load_script(name: str) -> ModuleType:
    path = ROOT / "scripts" / f"{name}.py"
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class TestEveryDocsPageIsReachable:
    """Until 0.12.1, 46 of 124 docs pages were published but in no nav entry."""

    @staticmethod
    def _nav_and_excluded() -> tuple[set[str], list[str]]:
        text = (ROOT / "mkdocs.yml").read_text(encoding="utf-8")
        section = re.search(r"^nav:\n((?:[ #].*\n|\n)+)", text, re.MULTILINE)
        assert section, "mkdocs.yml has no nav section"
        nav = {
            entry
            for entry in re.findall(r':\s*"?([\w./:-]+\.md)"?\s*$', section.group(1), re.M)
            if "://" not in entry and not entry.startswith("//")
        }
        block = re.search(r"^not_in_nav: \|\n((?:  .+\n)+)", text, re.MULTILINE)
        excluded = [line.strip() for line in block.group(1).splitlines()] if block else []
        return nav, excluded

    def test_every_page_is_in_nav_or_deliberately_excluded(self) -> None:
        nav, excluded = self._nav_and_excluded()
        orphans = []
        for page in sorted(DOCS.rglob("*.md")):
            rel = page.relative_to(DOCS).as_posix()
            if rel in nav:
                continue
            if any(
                ("/" + rel) == pattern or ("/" + rel).startswith(pattern)
                for pattern in excluded
                if pattern
            ):
                continue
            orphans.append(rel)
        assert not orphans, (
            f"docs pages in neither mkdocs nav nor not_in_nav: {orphans}. Add each to nav, "
            "or to not_in_nav with a reason in the comment above it."
        )

    def test_every_nav_entry_exists(self) -> None:
        nav, _ = self._nav_and_excluded()
        missing = sorted(entry for entry in nav if not (DOCS / entry).is_file())
        assert not missing, missing


class TestTheSemconvPageNamesWhatTheCodeEmits:
    """The page promised airlock.tool_call spans and attributes nothing set (0.12.0)."""

    def test_every_documented_attribute_is_a_literal_in_the_emitters(self) -> None:
        documented = set(
            re.findall(r"`(airlock\.[a-z_][a-z0-9_.]*[a-z0-9_])`", SEMCONV.read_text())
        )
        emitted = "".join(
            (SRC / name).read_text()
            for name in ("audit_otel.py", "observability.py", "telemetry.py", "sequence_guard.py")
        )
        missing = sorted(name for name in documented if f'"{name}"' not in emitted)
        assert documented, "the page documents no airlock.* attribute"
        assert not missing, f"semconv.md documents names no emitter sets: {missing}"

    def test_it_promises_no_gen_ai_attribute_the_code_does_not_set(self) -> None:
        # 0.15.0: the page lists exactly the attributes agent_airlock.telemetry sets.
        from agent_airlock.telemetry import ATTRIBUTES, METRICS

        page = SEMCONV.read_text()
        documented = set(re.findall(r"`((?:gen_ai|error)\.[a-z_.]+[a-z_])`", page))
        assert documented == {name for name in ATTRIBUTES if name.startswith(("gen_ai.", "error."))}
        for name in ATTRIBUTES:
            assert f"`{name}`" in page, name
        for name, _, _ in METRICS:
            assert f"`{name}`" in page, name


class TestSecurityMdStatesWhatTheCodeDoes:
    def test_sandbox_dispatch_is_described_as_e2b_only(self) -> None:
        text = _flat(SECURITY_MD.read_text(encoding="utf-8"))
        assert "E2B, Modal, or Docker" not in text
        assert "`@Airlock(sandbox=True)` dispatches to E2B only" in text

    def test_approval_ledgers_are_not_denied(self) -> None:
        text = _flat(SECURITY_MD.read_text(encoding="utf-8"))
        assert "no approval store" not in text
        assert "`SQLiteApprovalLedger`" in text

    def test_response_targets_are_stated(self) -> None:
        text = _flat(SECURITY_MD.read_text(encoding="utf-8"))
        assert "48 hours" not in text
        for target in ("within 3 business days", "within 7 days", "within 30 days"):
            assert target in text, target

    def test_no_link_to_a_readme_section_that_does_not_exist(self) -> None:
        readme = (ROOT / "README.md").read_text(encoding="utf-8").lower()
        for anchor in re.findall(r"README\.md#([a-z0-9-]+)", SECURITY_MD.read_text()):
            words = anchor.split("-")[:2]
            assert all(word in readme for word in words), anchor


class TestTheAdvisoryParityGate:
    """scripts/check_security_advisories.py, run with a stub instead of the API."""

    def test_a_published_advisory_missing_from_security_md_fails(self) -> None:
        gate = _load_script("check_security_advisories")
        text = "| v0.10.29 | GHSA-2222-3333-4444 |"
        published = [
            {"ghsa_id": "GHSA-2222-3333-4444", "state": "published"},
            {"ghsa_id": "GHSA-5555-6666-7777", "state": "published"},
        ]
        assert gate.missing_advisories(text, published) == ["GHSA-5555-6666-7777"]

    def test_the_shipped_security_md_lists_the_known_advisories(self) -> None:
        gate = _load_script("check_security_advisories")
        known = [
            {"ghsa_id": ghsa, "state": "published"}
            for ghsa in ("GHSA-52hc-jp32-qrr3", "GHSA-frh2-wmph-r344", "GHSA-x5gw-p3qx-957x")
        ]
        assert gate.missing_advisories(SECURITY_MD.read_text(), known) == []

    def test_an_unreachable_api_is_lenient(self, capsys) -> None:  # type: ignore[no-untyped-def]
        gate = _load_script("check_security_advisories")

        def offline() -> list[dict[str, object]]:
            raise gate.Unreachable("no network")

        assert gate.main([], fetch=offline) == 0
        assert "SKIP" in capsys.readouterr().out

    def test_an_answer_it_cannot_trust_fails(self, capsys) -> None:  # type: ignore[no-untyped-def]
        gate = _load_script("check_security_advisories")

        def refused() -> list[dict[str, object]]:
            raise gate.Untrusted("HTTP 403 from the advisories API")

        assert gate.main([], fetch=refused) == 1
        assert "FAIL" in capsys.readouterr().out

    def test_an_advisory_without_an_id_fails(self) -> None:
        gate = _load_script("check_security_advisories")
        with pytest.raises(gate.Untrusted):
            gate.missing_advisories("", [{"id": "renamed-key", "state": "published"}])

    def test_an_empty_list_while_security_md_names_ids_fails(self) -> None:
        gate = _load_script("check_security_advisories")
        with pytest.raises(gate.Untrusted):
            gate.missing_advisories(SECURITY_MD.read_text(), [])


class TestTheRoadmapStatesNoIssueCount:
    """ROADMAP.md said "zero open issues" while three were open (0.12.0)."""

    def test_no_count_of_open_issues(self) -> None:
        text = (ROOT / "ROADMAP.md").read_text(encoding="utf-8")
        assert not re.search(
            r"\b(?:zero|no|one|two|three|\d+)\s+open\s+issues?\b", text, re.IGNORECASE
        )

    def test_it_links_the_limits_page(self) -> None:
        text = (ROOT / "ROADMAP.md").read_text(encoding="utf-8")
        assert "docs/security/limits.md" in text
        assert (DOCS / "security" / "limits.md").is_file()
