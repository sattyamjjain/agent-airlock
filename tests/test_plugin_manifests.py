"""The Claude Code marketplace and plugin manifests load (0.12.1).

Until 0.12.1 ``.claude-plugin/`` held a store listing shaped like a manifest: the
marketplace file had no ``name``, ``owner`` or ``plugins`` and the plugin file a
``repository`` object and seven unknown keys, so ``claude plugin validate`` rejected
both and ``/plugin marketplace add`` could not install anything. These checks run
offline in CI; ``claude plugin validate --strict . && claude plugin validate --strict
plugins/agent-airlock`` is the full check, run before a release.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

import agent_airlock
from agent_airlock.mcp_spec._versions import PROTOCOL_VERSION

REPO_ROOT = Path(__file__).resolve().parent.parent
MARKETPLACE = REPO_ROOT / ".claude-plugin" / "marketplace.json"
PLUGIN_DIR = REPO_ROOT / "plugins" / "agent-airlock"
PLUGIN = PLUGIN_DIR / ".claude-plugin" / "plugin.json"
LISTING = REPO_ROOT / "docs" / "distribution" / "listing.json"

# Keys Claude Code's plugin manifest schema defines (plugins reference, December 2026).
_PLUGIN_KEYS = {
    "name",
    "version",
    "description",
    "author",
    "homepage",
    "repository",
    "license",
    "keywords",
    "commands",
    "agents",
    "skills",
    "hooks",
    "mcpServers",
    "outputStyles",
    "lspServers",
    "userConfig",
    "icon",
    "network",
}
_MARKETPLACE_KEYS = {"$schema", "name", "owner", "metadata", "plugins"}
_ENTRY_KEYS = {
    "name",
    "source",
    "description",
    "version",
    "author",
    "homepage",
    "repository",
    "license",
    "keywords",
    "category",
    "tags",
    "strict",
}


def _json(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


class TestTheMarketplaceManifest:
    def test_it_has_the_required_fields_and_no_others(self) -> None:
        data = _json(MARKETPLACE)
        assert isinstance(data.get("name"), str) and data["name"]
        assert isinstance(data.get("owner"), dict) and data["owner"].get("name")
        assert isinstance(data.get("plugins"), list) and data["plugins"]
        assert set(data) <= _MARKETPLACE_KEYS, set(data) - _MARKETPLACE_KEYS

    def test_each_entry_points_at_a_plugin_that_exists(self) -> None:
        for entry in _json(MARKETPLACE)["plugins"]:
            assert set(entry) <= _ENTRY_KEYS, set(entry) - _ENTRY_KEYS
            source = entry["source"]
            assert isinstance(source, str) and source.startswith("./"), source
            plugin_json = REPO_ROOT / source / ".claude-plugin" / "plugin.json"
            assert plugin_json.is_file(), plugin_json
            assert _json(plugin_json)["name"] == entry["name"]


class TestThePluginManifest:
    def test_it_uses_only_schema_keys(self) -> None:
        data = _json(PLUGIN)
        assert set(data) <= _PLUGIN_KEYS, set(data) - _PLUGIN_KEYS
        assert isinstance(data.get("repository", ""), str)

    def test_its_version_is_the_package_version(self) -> None:
        assert _json(PLUGIN)["version"] == agent_airlock.__version__

    def test_no_plugin_root_carries_a_claude_md(self) -> None:
        """A CLAUDE.md at a plugin root is not loaded and fails ``validate --strict``."""
        assert not (PLUGIN_DIR / "CLAUDE.md").exists()

    def test_its_icon_is_the_directory_editions(self) -> None:
        """Without ``.claude-plugin/icon.png`` the directory profile warns ICON_MISSING.

        ``tests/test_claude_directory_edition.py`` checks that icon's size and format.
        """
        icon = PLUGIN_DIR / ".claude-plugin" / "icon.png"
        edition = REPO_ROOT / "plugins" / "agent-airlock-skill" / ".claude-plugin" / "icon.png"
        assert icon.read_bytes() == edition.read_bytes()


class TestTheSkill:
    def test_every_skill_has_name_and_description_frontmatter(self) -> None:
        skills = sorted((PLUGIN_DIR / "skills").glob("*/SKILL.md"))
        assert skills, "the plugin ships no skill"
        for skill in skills:
            text = skill.read_text(encoding="utf-8")
            match = re.match(r"^---\n(.*?)\n---\n", text, re.DOTALL)
            assert match, f"{skill} has no frontmatter"
            front = dict(line.split(":", 1) for line in match.group(1).splitlines() if ":" in line)
            assert front.get("name", "").strip() == skill.parent.name
            description = front.get("description", "").strip()
            assert 20 <= len(description) <= 1024, description

    def test_the_skill_states_the_limits(self) -> None:
        text = (PLUGIN_DIR / "skills" / "airlock" / "SKILL.md").read_text(encoding="utf-8")
        assert "Prompt injection is not detected" in text
        assert "dispatches to E2B" in text


class TestTheListingCopy:
    def test_it_names_the_current_mcp_revision(self) -> None:
        bullets = " ".join(_json(LISTING)["listing"]["feature_bullets"])
        assert f"MCP {PROTOCOL_VERSION}" in bullets

    def test_it_does_not_claim_docker_or_local_sandbox_dispatch(self) -> None:
        """AutoGen has no adapter (its example left in 0.15.0). LlamaIndex was checked here
        too while it was example-only; it has had an adapter since 0.18.0
        (``integrations/llamaindex.py``), and ``TestOneFrameworkSource`` now requires the
        listing to name it."""
        text = LISTING.read_text(encoding="utf-8")
        assert "E2B, Docker, or local" not in text
        assert "AutoGen" not in text
