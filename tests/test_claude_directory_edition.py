"""The Claude plugin directory edition stays directory-shaped (0.18.3).

The Claude plugin directory accepts command hooks, scripts and fields outside its allowed
lists only from Verified organizations (its validator, read 2026-12-10). So the directory
lists ``plugins/agent-airlock-skill``: the ``airlock`` skill alone, with an icon. The full
plugin, hook included, stays in ``plugins/agent-airlock`` and installs from this
repository's marketplace. These checks keep the edition free of anything the directory
refuses and its skill identical to the full plugin's.
"""

from __future__ import annotations

import json
import re
import struct
from pathlib import Path

import agent_airlock

REPO_ROOT = Path(__file__).resolve().parent.parent
EDITION = REPO_ROOT / "plugins" / "agent-airlock-skill"
FULL = REPO_ROOT / "plugins" / "agent-airlock"
MANIFEST = EDITION / ".claude-plugin" / "plugin.json"
ICON = EDITION / ".claude-plugin" / "icon.png"

# The top-level fields the directory takes from an organization that is not Verified:
# the ones Claude Code reads that apply to a skill-only plugin, categories and tags, and the
# listing fields the submission form reads (its Listing step, 2026-12-10).
_LINK_KEYS = {"documentationUrl", "supportUrl", "privacyPolicyUrl", "termsOfServiceUrl"}
_ALLOWED_KEYS = {
    "name",
    "version",
    "description",
    "author",
    "homepage",
    "repository",
    "license",
    "keywords",
    "categories",
    "tags",
    "displayName",
    *_LINK_KEYS,
}
_DOCS_SITE = "https://sattyamjjain.github.io/agent-airlock/"
_REPO = "https://github.com/sattyamjjain/agent-airlock"


def _files() -> list[str]:
    return sorted(str(p.relative_to(EDITION)) for p in EDITION.rglob("*") if p.is_file())


class TestTheDirectoryEdition:
    def test_it_holds_only_a_manifest_an_icon_a_readme_and_skills(self) -> None:
        for name in _files():
            assert name in {
                ".claude-plugin/plugin.json",
                ".claude-plugin/icon.png",
                "README.md",
            } or (name.startswith("skills/") and name.endswith("/SKILL.md")), name

    def test_it_has_no_hook_command_or_server(self) -> None:
        data = json.loads(MANIFEST.read_text(encoding="utf-8"))
        assert set(data) <= _ALLOWED_KEYS, set(data) - _ALLOWED_KEYS
        for path in ("hooks", "commands", "agents", ".mcp.json", "monitors"):
            assert not (EDITION / path).exists(), path

    def test_its_text_installs_nothing_and_points_at_no_other_plugin(self) -> None:
        """The directory needs a person's approval for a plugin that has Claude or the user
        install another plugin, or that has Claude install a package (read 2026-12-29)."""
        texts = {
            name: (EDITION / name).read_text(encoding="utf-8")
            for name in _files()
            if not name.endswith(".png")
        }
        command = re.compile(
            r"/plugin\b|marketplace|plugins/agent-airlock\b"
            r"|\b(pip3?|pipx|uv|uvx|npm|npx|brew|conda)\s+(install|add|run|tool)\b"
            r"|\b(uvx|npx)\s",
            re.IGNORECASE,
        )
        found = {name: m.group(0) for name, text in texts.items() if (m := command.search(text))}
        assert not found, found
        assert "do not install it" in texts["skills/airlock/SKILL.md"]

    def test_its_version_is_the_package_version(self) -> None:
        data = json.loads(MANIFEST.read_text(encoding="utf-8"))
        assert data["version"] == agent_airlock.__version__

    def test_its_skill_is_the_full_plugins_skill(self) -> None:
        skills = sorted(p.relative_to(EDITION) for p in (EDITION / "skills").glob("*/SKILL.md"))
        assert skills == sorted(p.relative_to(FULL) for p in (FULL / "skills").glob("*/SKILL.md"))
        for rel in skills:
            assert (EDITION / rel).read_bytes() == (FULL / rel).read_bytes(), rel

    def test_its_icon_is_a_square_png_the_directory_accepts(self) -> None:
        raw = ICON.read_bytes()
        assert raw[:8] == b"\x89PNG\r\n\x1a\n"
        assert raw[12:16] == b"IHDR"
        width, height = struct.unpack(">II", raw[16:24])
        assert width == height and 512 <= width <= 2048, (width, height)
        assert len(raw) < 2 * 1024 * 1024

    def test_its_listing_links_point_at_pages_that_exist(self) -> None:
        data = json.loads(MANIFEST.read_text(encoding="utf-8"))
        assert set(data) >= _LINK_KEYS, _LINK_KEYS - set(data)
        assert data["documentationUrl"] == _DOCS_SITE
        assert data["supportUrl"] == f"{_REPO}/issues"
        assert data["termsOfServiceUrl"] == f"{_REPO}/blob/main/LICENSE"
        assert (REPO_ROOT / "LICENSE").is_file()
        # The privacy link is the FAQ's answer on what the library sends; mkdocs builds the
        # anchor from that heading, so renaming the heading breaks the link.
        assert data["privacyPolicyUrl"] == f"{_DOCS_SITE}faq/#does-it-send-data-anywhere"
        faq = (REPO_ROOT / "docs" / "faq.md").read_text(encoding="utf-8")
        assert "\n## Does it send data anywhere?\n" in faq

    def test_no_plugin_root_carries_a_claude_md(self) -> None:
        assert not (EDITION / "CLAUDE.md").exists()
