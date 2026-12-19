"""Outward surfaces that repeat a list the code owns are held to that list (W1, Q1 2027).

The survey of 19 December 2026 found the skill, the marketplace listing and an awesome-list
draft naming five of the thirteen ``airlock hook`` hosts, client READMEs that never said
which registry carries the client (the Rust one still installed from git), and
compatibility floors three majors behind the extras. Each test here reads the owner of the
list rather than a copy of it.
"""

from __future__ import annotations

import json
import re
import tomllib
from pathlib import Path

import pytest

from agent_airlock.cli.hook import _HOSTS

_REPO = Path(__file__).resolve().parents[1]

# The name each surface uses for an ``airlock hook --host`` value. A new host fails
# test_every_host_has_a_name until it gets one, and then every surface below must name it.
_HOST_NAMES: dict[str, str] = {
    "claude-code": "Claude Code",
    "codex": "Codex",
    "copilot": "Copilot",
    "cursor": "Cursor",
    "gemini": "Gemini",
    "docker-mcp": "Docker MCP Gateway",
    "amp": "Amp",
    "augment": "Augment",
    "devin": "Devin",
    "droid": "Droid",
    "kilo": "Kilo",
    "kiro": "Kiro",
    "opencode": "OpenCode",
}

# Docker MCP Gateway is an MCP gateway, not a coding agent: the drafts that list coding
# agents name it separately or describe it as "in front of MCP servers".
_CODING_AGENTS = tuple(h for h in _HOSTS if h != "docker-mcp")

_SKILLS = (
    _REPO / "plugins" / "agent-airlock" / "skills" / "airlock" / "SKILL.md",
    _REPO / "plugins" / "agent-airlock-skill" / "skills" / "airlock" / "SKILL.md",
)


def _flat(path: Path) -> str:
    return " ".join(path.read_text(encoding="utf-8").split())


class TestHookHostLists:
    def test_every_host_has_a_name(self) -> None:
        assert set(_HOST_NAMES) == set(_HOSTS)

    @pytest.mark.parametrize("skill", _SKILLS, ids=lambda p: p.parent.parent.parent.name)
    def test_the_skill_lists_every_host_value(self, skill: Path) -> None:
        row = next(
            line
            for line in skill.read_text(encoding="utf-8").splitlines()
            if line.startswith("| `airlock hook --host")
        )
        missing = [host for host in _HOSTS if f"`{host}`" not in row]
        assert not missing, f"{skill.relative_to(_REPO)} hook row lacks {missing}"

    def test_the_listing_names_every_host(self) -> None:
        listing = json.loads((_REPO / "docs/distribution/listing.json").read_text("utf-8"))
        text = " ".join(listing["listing"]["feature_bullets"])
        missing = [_HOST_NAMES[h] for h in _HOSTS if _HOST_NAMES[h] not in text]
        assert not missing, f"listing.json feature bullets do not name {missing}"

    def test_the_awesome_draft_names_every_coding_agent(self) -> None:
        text = _flat(_REPO / "docs/distribution/awesome-agent-security.md")
        missing = [_HOST_NAMES[h] for h in _CODING_AGENTS if _HOST_NAMES[h] not in text]
        assert not missing, f"awesome-agent-security.md does not name {missing}"


# Each client's registry install line, as its docs page gives it.
_INSTALL_LINES: dict[str, str] = {
    "typescript": "npm install @agent-airlock/client",
    "go": "go get github.com/sattyamjjain/agent-airlock/clients/go",
    "rust": "cargo add agent-airlock-client",
    "java": "<artifactId>agent-airlock-client</artifactId>",
    "dotnet": "dotnet add package AgentAirlock.Client",
}


class TestClientInstallLines:
    def test_every_client_is_listed(self) -> None:
        on_disk = {p.parent.name for p in (_REPO / "clients").glob("*/README.md")}
        assert on_disk == set(_INSTALL_LINES)

    @pytest.mark.parametrize("client", sorted(_INSTALL_LINES))
    def test_readme_and_docs_page_give_the_registry_install(self, client: str) -> None:
        line = _INSTALL_LINES[client]
        readme = (_REPO / "clients" / client / "README.md").read_text(encoding="utf-8")
        page = (_REPO / "docs" / "clients" / f"{client}.md").read_text(encoding="utf-8")
        assert line in readme, f"clients/{client}/README.md lacks `{line}`"
        assert line in page, f"docs/clients/{client}.md lacks `{line}`"

    @pytest.mark.parametrize("client", sorted(_INSTALL_LINES))
    def test_no_readme_installs_from_git(self, client: str) -> None:
        readme = (_REPO / "clients" / client / "README.md").read_text(encoding="utf-8")
        assert 'git = "https://github.com' not in readme


def _extra_floors() -> dict[str, set[str]]:
    pyproject = tomllib.loads((_REPO / "pyproject.toml").read_text(encoding="utf-8"))
    floors: dict[str, set[str]] = {}
    for extra, requirements in pyproject["project"]["optional-dependencies"].items():
        floors[extra] = {m.group(1) for r in requirements for m in re.finditer(r">=([\w.]+)", r)}
    return floors


class TestCompatibilityFloors:
    def test_each_matrix_floor_is_its_extras_floor(self) -> None:
        """A matrix row naming an extra states that extra's lower bound: CrewAI said 0.50+,
        the OpenAI Agents SDK 0.7+ and PydanticAI 0.3+ while the extras required 1.14.4,
        0.24.0 and 2.80.0."""
        text = (_REPO / "docs" / "COMPATIBILITY.md").read_text(encoding="utf-8")
        matrix = text.split("## Framework Support Matrix", 1)[1].split("\n## ", 1)[0]
        floors = _extra_floors()
        rows = re.findall(r"^\| ([^|]+) \| ([\d.]+)\+ \(`\[([\w-]+)\]`\) \|", matrix, re.M)
        assert len(rows) >= 10, rows
        wrong = [
            f"{name.strip()}: {floor}+ but [{extra}] needs {sorted(floors.get(extra, ()))}"
            for name, floor, extra in rows
            if floor not in floors.get(extra, set())
        ]
        assert not wrong, wrong
