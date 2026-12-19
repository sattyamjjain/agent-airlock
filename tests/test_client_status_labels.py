"""The client pages and READMEs say which clients are in maintenance (decision 2026-12-19).

The Go, Java, .NET and Rust clients get fixes and wire-schema moves and no new features; the
TypeScript client stays active (`kb/decisions/2026-12-19-clients-in-maintenance.md`). A
label that drifts from that ruling is a claim the code no longer backs.
"""

from __future__ import annotations

from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
MAINTENANCE = ("go", "rust", "java", "dotnet")


def _flat(path: Path) -> str:
    return " ".join(path.read_text(encoding="utf-8").split())


class TestClientStatusLabels:
    @pytest.mark.parametrize("client", MAINTENANCE)
    @pytest.mark.parametrize("where", ["docs", "readme"])
    def test_a_maintenance_client_says_so(self, client: str, where: str) -> None:
        path = (
            ROOT / "docs" / "clients" / f"{client}.md"
            if where == "docs"
            else ROOT / "clients" / client / "README.md"
        )
        text = _flat(path)
        assert "Status: maintenance." in text
        assert "it gets no new features" in text
        assert "TypeScript client" in text

    @pytest.mark.parametrize("path", ["docs/clients/typescript.md", "clients/typescript/README.md"])
    def test_the_typescript_client_says_it_is_active(self, path: str) -> None:
        text = _flat(ROOT / path)
        assert "Status: active." in text
        assert "Status: maintenance." not in text

    def test_every_client_has_a_label(self) -> None:
        clients = {p.name for p in (ROOT / "clients").iterdir() if p.is_dir()}
        assert clients == {*MAINTENANCE, "typescript"}
