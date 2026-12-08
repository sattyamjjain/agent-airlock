"""The Java and .NET clients (0.18.0): versions and wiring.

Their own tests (``clients/java``, ``clients/dotnet``) run in CI's ``java`` and ``dotnet``
jobs against a real ``airlock serve``; these pin what Python can see: each version moves
with the release, and neither ships a runtime dependency.
"""

from __future__ import annotations

import re
from pathlib import Path

import agent_airlock

ROOT = Path(__file__).resolve().parent.parent
POM = ROOT / "clients" / "java" / "pom.xml"
CSPROJ = ROOT / "clients" / "dotnet" / "src" / "AgentAirlock.Client" / "AgentAirlock.Client.csproj"


_COMMENT = re.compile(r"<!--.*?-->", re.S)
# Comments are removed first: a pattern that also skipped them, (?:<!--.*?-->\s*)*, nested
# quantifiers and could backtrack exponentially (CodeQL py/redos).
_PROJECT_VERSION = re.compile(
    r"<artifactId>agent-airlock-client</artifactId>\s*<version>([^<]+)</version>"
)
_DEPENDENCIES = re.compile(r"</dependencyManagement>.*?<dependencies>(.*?)</dependencies>", re.S)


def _project_version(pom: str) -> str:
    """The project's own ``<version>``, the one after its ``<artifactId>``."""
    match = _PROJECT_VERSION.search(_COMMENT.sub("", pom))
    assert match, "pom.xml has no project version"
    return match.group(1)


class TestTheJavaClient:
    def test_its_version_is_the_release(self) -> None:
        assert _project_version(POM.read_text(encoding="utf-8")) == agent_airlock.__version__

    def test_it_has_no_runtime_dependency(self) -> None:
        pom = POM.read_text(encoding="utf-8")
        block = _DEPENDENCIES.search(pom)
        assert block, "pom.xml lists no dependencies"
        scopes = re.findall(r"<scope>([^<]+)</scope>", block.group(1))
        assert scopes and set(scopes) == {"test"}
        assert block.group(1).count("<dependency>") == len(scopes)


class TestTheDotnetClient:
    def test_its_version_is_the_release(self) -> None:
        match = re.search(r"<Version>([^<]+)</Version>", CSPROJ.read_text(encoding="utf-8"))
        assert match and match.group(1) == agent_airlock.__version__

    def test_it_has_no_package_reference(self) -> None:
        assert "<PackageReference" not in CSPROJ.read_text(encoding="utf-8")

    def test_the_test_lockfile_is_committed(self) -> None:
        tests = ROOT / "clients" / "dotnet" / "test" / "AgentAirlock.Client.Tests"
        assert (tests / "packages.lock.json").is_file()
