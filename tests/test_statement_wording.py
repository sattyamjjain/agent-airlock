"""What the project says about its own assurance, and the licence files its packages carry."""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
DATA = ROOT / "src" / "agent_airlock" / "data"


def _text(path: str) -> str:
    return (ROOT / path).read_text(encoding="utf-8")


class TestAssuranceWording:
    def test_no_coverage_row_is_rated_full(self) -> None:
        """Most controls are opt-in, so no row covers its whole risk (kb decision 2026-12-29)."""
        for path in (
            "README.md",
            "docs/owasp-agentic-2026-coverage.md",
            "docs/owasp-mcp-top-10-coverage.md",
        ):
            rows = [
                line
                for line in _text(path).splitlines()
                if re.match(r"\| (\*\*)?(ASI|MCP)\d\d", line)
            ]
            assert rows, path
            assert not [row for row in rows if re.search(r"\(Full\)|\| Full \|", row)], path

    def test_the_security_policy_claims_no_audit_and_no_conformity(self) -> None:
        policy = _text("SECURITY.md")
        assert "No independent security audit has been done yet." in policy
        assert "Using this software does not\nmake you compliant" in policy
        assert not re.search(r"(helps with|supports) (GDPR|CCPA|SOC 2|HIPAA) compliance", policy)

    def test_the_readme_names_the_npm_package_and_its_independence(self) -> None:
        readme = " ".join(_text("README.md").split())
        assert "On npm the only official package is `@agent-airlock/client`" in readme
        assert "Independent project, not affiliated with or endorsed by" in readme


class TestLicenceFiles:
    @pytest.mark.parametrize("client", ["typescript", "rust", "java", "dotnet"])
    def test_each_client_carries_the_licence(self, client: str) -> None:
        assert _text(f"clients/{client}/LICENSE") == _text("LICENSE")

    def test_each_client_package_lists_it(self) -> None:
        assert "LICENSE" in json.loads(_text("clients/typescript/package.json"))["files"]
        assert '"LICENSE"' in _text("clients/rust/Cargo.toml")
        assert "<include>LICENSE</include>" in _text("clients/java/pom.xml")
        project = "clients/dotnet/src/AgentAirlock.Client/AgentAirlock.Client.csproj"
        assert 'Include="../../LICENSE" Pack="true"' in _text(project)

    def test_the_notice_names_every_advisory_data_file(self) -> None:
        notice = _text("NOTICE")
        assert "CC BY 4.0" in notice
        for path in DATA.glob("*.json"):
            source = json.loads(path.read_text(encoding="utf-8")).get("source", "")
            if "GitHub Advisory Database" in source or "github.com/advisories" in source:
                assert path.name.startswith("malware_blast_") or path.name in notice, path.name
