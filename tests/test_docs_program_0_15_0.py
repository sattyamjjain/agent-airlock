"""The 0.15.0 docs program: llms.txt points at pages that exist, and the generated API
reference is used instead of hand-written signatures that drift."""

from __future__ import annotations

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DOCS = ROOT / "docs"
SITE = "https://sattyamjjain.github.io/agent-airlock/"


def test_every_llms_txt_link_is_a_page() -> None:
    text = (DOCS / "llms.txt").read_text(encoding="utf-8")
    assert text.startswith("# agent-airlock\n\n> ")
    links = re.findall(r"\]\((https://[^)]+)\)", text)
    assert len(links) > 20
    missing = []
    for link in links:
        assert link.startswith(SITE), link
        path = link[len(SITE) :].rstrip("/")
        candidates = (
            [DOCS / f"{path}.md", DOCS / path / "index.md"] if path else [DOCS / "index.md"]
        )
        if not any(candidate.is_file() for candidate in candidates):
            missing.append(link)
    assert not missing, missing


def test_api_pages_render_signatures_from_the_source() -> None:
    for page in sorted((DOCS / "api").glob("*.md")):
        text = page.read_text(encoding="utf-8")
        signatures = text.count("### Signature")
        assert signatures == text.count("\n::: agent_airlock."), page.name
