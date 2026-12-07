"""``.pre-commit-hooks.yaml`` (0.18.0): each hook's entry runs, per file, as pre-commit runs it.

pre-commit runs ``entry`` split as a shell would, then the hook's ``args``, then the file
names. Each entry here is run that way with this interpreter (the hook environment's
``python``), so an entry that stops parsing, imports a name that moved or drops a file
fails here. ``files`` is matched the way pre-commit matches it (``re.search`` on the path).
"""

from __future__ import annotations

import json
import re
import shlex
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest
import yaml

_ROOT = Path(__file__).resolve().parents[1]
_HOOKS: dict[str, dict[str, Any]] = {
    hook["id"]: hook
    for hook in yaml.safe_load((_ROOT / ".pre-commit-hooks.yaml").read_text(encoding="utf-8"))
}

_TOOL = {
    "name": "read_record",
    "description": "Read a single record by id.",
    "inputSchema": {
        "type": "object",
        "properties": {"id": {"type": "string", "maxLength": 64}},
        "additionalProperties": False,
    },
}
_SKILL = "---\nname: {name}\ndescription: Extract tables from PDF files.\n---\n\n# Use\n"


def _run(hook_id: str, args: list[str], cwd: Path) -> subprocess.CompletedProcess[str]:
    entry = shlex.split(_HOOKS[hook_id]["entry"])
    assert entry[0] == "python"
    return subprocess.run(  # the hook's own entry, no shell
        [sys.executable, *entry[1:], *args],
        cwd=cwd,
        capture_output=True,
        text=True,
        check=False,
    )


@pytest.fixture
def repo(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    monkeypatch.setenv("AIRLOCK_AUDIT_LOG_PATH", str(tmp_path / "audit.json"))
    return tmp_path


class TestTheManifest:
    def test_the_hooks(self) -> None:
        assert set(_HOOKS) == {
            "airlock-scan-tools",
            "airlock-scan-skills",
            "airlock-policy-check",
            "airlock-hook-config-lint",
        }
        for hook in _HOOKS.values():
            assert hook["language"] == "python"
            assert hook["name"] and hook["description"] and hook["files"]

    @pytest.mark.parametrize(
        ("hook_id", "matched", "skipped"),
        [
            (
                "airlock-scan-tools",
                ["mcp.json", ".mcp.json", "cfg/claude_desktop_config.json"],
                ["package.json", "tools/mcp.json.bak", "notmcp.json"],
            ),
            ("airlock-scan-skills", ["SKILL.md", "skills/pdf/SKILL.md"], ["README.md", "skill.md"]),
            (
                "airlock-policy-check",
                ["policy.toml", "airlock-policy.json", "config/policies.toml"],
                ["pyproject.toml", "policy.yaml", "airlock_audit.json"],
            ),
            (
                "airlock-hook-config-lint",
                [
                    ".claude/settings.json",
                    ".claude/settings.local.json",
                    "managed-settings.json",
                    "plugins/x/hooks/hooks.json",
                    ".codex/hooks.json",
                    ".cursor/hooks.json",
                    ".github/hooks/airlock.json",
                    ".github/copilot/settings.json",
                    ".gemini/settings.json",
                    # 0.18.0 review: the Droid, Augment, Devin and Kiro files matched nothing.
                    ".factory/hooks.json",
                    ".factory/settings.json",
                    ".factory/settings.local.json",
                    ".factory/hooks/hooks.json",
                    ".augment/settings.json",
                    ".augment/settings.local.json",
                    ".devin/hooks.v1.json",
                    ".kiro/hooks/airlock.json",
                    "app/.kiro/hooks/lint.json",
                ],
                [
                    ".vscode/settings.json",
                    "settings.json",
                    "package.json",
                    "hooks.json",
                    ".devin/config.json",
                    ".kiro/hooks/old/airlock.json",
                    "factory/hooks.json",
                ],
            ),
        ],
    )
    def test_files(self, hook_id: str, matched: list[str], skipped: list[str]) -> None:
        pattern = re.compile(_HOOKS[hook_id]["files"])
        assert [path for path in matched if not pattern.search(path)] == []
        assert [path for path in skipped if pattern.search(path)] == []


class TestTheEntries:
    def test_scan_tools_runs_each_file_and_takes_options(self, repo: Path) -> None:
        (repo / "a.json").write_text(json.dumps({"tools": [_TOOL]}), encoding="utf-8")
        (repo / "b.json").write_text(json.dumps({"tools": [_TOOL]}), encoding="utf-8")
        failed = _run("airlock-scan-tools", ["a.json", "b.json"], repo)
        assert failed.returncode == 2  # strict: an unannotated tool is read as destructive
        assert failed.stdout.count("Tools scanned: 1") == 2
        passed = _run("airlock-scan-tools", ["--policy", "permissive", "--", "a.json"], repo)
        assert passed.returncode == 0, passed.stdout + passed.stderr

    def test_scan_tools_fails_a_file_it_could_not_check(self, repo: Path) -> None:
        """0.18.0: a config with no inlined tool schema (server commands only) and a file
        that is not JSON exited 0, so the hook passed on input it never checked.
        ``--allow-empty`` (in ``args``, before the ``--``) accepts the first, never the second."""
        config = {"mcpServers": {"fs": {"command": "npx", "args": ["-y", "server"]}}}
        (repo / ".mcp.json").write_text(json.dumps(config), encoding="utf-8")
        (repo / "mcp.json").write_text("{not json", encoding="utf-8")
        done = _run("airlock-scan-tools", [".mcp.json"], repo)
        assert done.returncode == 2 and "no tool declarations found" in done.stdout
        assert (
            _run("airlock-scan-tools", ["--allow-empty", "--", ".mcp.json"], repo).returncode == 0
        )
        done = _run("airlock-scan-tools", ["--allow-empty", "--", ".mcp.json", "mcp.json"], repo)
        assert done.returncode == 2 and "could not parse JSON" in done.stdout

    def test_scan_skills_runs_each_file(self, repo: Path) -> None:
        for name in ("pdf-tables", "csv-tables"):
            (repo / name).mkdir()
            (repo / name / "SKILL.md").write_text(_SKILL.format(name=name), encoding="utf-8")
        done = _run("airlock-scan-skills", ["pdf-tables/SKILL.md", "csv-tables/SKILL.md"], repo)
        assert done.returncode == 0, done.stdout + done.stderr
        assert done.stdout.count("1 skill(s) scanned: PASSED") == 2

    def test_policy_check_reports_the_worst_file(self, repo: Path) -> None:
        (repo / "policy.toml").write_text("schema_version = 1\n", encoding="utf-8")
        (repo / "bad-policy.toml").write_text("schema_version = 1\nfreeze = 3\n", "utf-8")
        assert _run("airlock-policy-check", ["policy.toml"], repo).returncode == 0
        done = _run("airlock-policy-check", ["policy.toml", "bad-policy.toml"], repo)
        assert done.returncode == 1
        assert "OK policy.toml" in done.stdout and "FAIL bad-policy.toml" in done.stdout
        assert _run("airlock-policy-check", ["--json", "--", "policy.toml"], repo).returncode == 0

    def test_no_file_passes(self, repo: Path) -> None:
        for hook_id in ("airlock-scan-tools", "airlock-scan-skills", "airlock-policy-check"):
            assert _run(hook_id, [], repo).returncode == 0

    def test_hook_lint_reads_the_0_18_0_hosts_files(self, repo: Path) -> None:
        """Devin's and Droid's hooks.json are the hooks object itself and Kiro's is a list;
        each is read as such, not passed as a file with no hooks."""
        devin = {"PreToolUse": [{"hooks": [{"command": "airlock-hook --host devin"}]}]}
        droid = {"PreToolUse": [{"hooks": [{"command": "airlock-hook --host droid"}]}]}
        kiro = {
            "version": "v1",
            "hooks": [
                {
                    "name": "agent-airlock",
                    "trigger": "PreToolUse",
                    "action": {"type": "command", "command": "airlock-hook --host kiro || exit 2"},
                }
            ],
        }
        for directory, name, document in (
            (".devin", "hooks.v1.json", devin),
            (".factory", "hooks.json", droid),
            (".kiro/hooks", "airlock.json", kiro),
        ):
            (repo / directory).mkdir(parents=True)
            (repo / directory / name).write_text(json.dumps(document), encoding="utf-8")
        files = [".devin/hooks.v1.json", ".factory/hooks.json", ".kiro/hooks/airlock.json"]
        done = _run("airlock-hook-config-lint", files, repo)
        assert done.returncode == 1, done.stdout + done.stderr
        assert "(devin) exit-2-on-failure" in done.stdout
        assert "(droid) droid-on-failure" in done.stdout
        assert "OK    .kiro/hooks/airlock.json (1 Airlock hook)" in done.stdout

    def test_hook_lint_takes_allow_none(self, repo: Path) -> None:
        format_only = {"hooks": {"PreToolUse": [{"hooks": [{"command": "./format.sh"}]}]}}
        (repo / "settings.json").write_text(json.dumps(format_only), encoding="utf-8")
        done = _run("airlock-hook-config-lint", ["settings.json"], repo)
        assert done.returncode == 1 and "no-airlock-hook" in done.stdout
        assert (
            _run("airlock-hook-config-lint", ["--allow-none", "settings.json"], repo).returncode
            == 0
        )

    def test_hook_lint_runs_on_many_files(self, repo: Path) -> None:
        handler = {"type": "command", "command": "airlock-hook --host claude-code"}
        settings = {"hooks": {"PreToolUse": [{"matcher": "*", "hooks": [handler]}]}}
        (repo / "open.json").write_text(json.dumps(settings), encoding="utf-8")
        handler["onFailure"] = "block"
        (repo / "closed.json").write_text(json.dumps(settings), encoding="utf-8")
        assert _run("airlock-hook-config-lint", ["closed.json"], repo).returncode == 0
        done = _run("airlock-hook-config-lint", ["closed.json", "open.json"], repo)
        assert done.returncode == 1 and "claude-code-on-failure" in done.stdout
