"""The hook bundles for Claude Code, Codex, Copilot and Gemini CLI (0.14.0).

Each host runs Airlock's pre-tool-use hook from its own plugin or extension. A hook that
fails must block: Claude Code's sets ``onFailure: "block"``, Copilot fails closed on any
non-zero exit, and on Codex and Gemini, where any exit but 2 lets the call run, the shared
launcher exits 2 on every failure path. Each hook passes its host as an argument in shell
form, so a host that ignored exec-form ``args`` could not feed the payload to ``sh``.
"""

from __future__ import annotations

import json
import os
import re
import stat
import subprocess
from pathlib import Path
from typing import Any

import pytest

import agent_airlock
from airlock_hook_client import HOSTS, refusal

ROOT = Path(__file__).resolve().parent.parent
PLUGINS = ROOT / "plugins"
SCRIPT = PLUGINS / "agent-airlock" / "hooks" / "airlock-pre-tool-use.sh"
COPIES = [
    PLUGINS / "agent-airlock-codex" / "hooks" / "airlock-pre-tool-use.sh",
    PLUGINS / "agent-airlock-gemini" / "hooks" / "airlock-pre-tool-use.sh",
]
#: The hosts the launcher accepts, in the order its `case` lists them.
LAUNCHER_HOSTS = (
    *("claude-code", "codex", "copilot", "cursor", "gemini"),
    *("augment", "devin", "droid", "kiro"),
)
HOOK_FILES = {
    "claude-code": PLUGINS / "agent-airlock" / "hooks" / "hooks.json",
    "codex": PLUGINS / "agent-airlock-codex" / "hooks" / "hooks.json",
    "copilot": PLUGINS / "agent-airlock-copilot" / "com.github.copilot" / "hooks" / "hooks.json",
    "gemini": PLUGINS / "agent-airlock-gemini" / "hooks" / "hooks.json",
}


def _json(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def _entries(host: str) -> list[dict[str, Any]]:
    hooks = _json(HOOK_FILES[host])["hooks"]
    if host == "copilot":
        return list(hooks["preToolUse"])
    event = "BeforeTool" if host == "gemini" else "PreToolUse"
    return [entry for group in hooks[event] for entry in group["hooks"]]


class TestTheHookFiles:
    @pytest.mark.parametrize("host", sorted(HOOK_FILES))
    def test_each_runs_the_hook_for_its_own_host(self, host: str) -> None:
        entries = _entries(host)
        assert entries
        for entry in entries:
            command = entry.get("bash") if host == "copilot" else entry["command"]
            assert entry.get("type", "command") == "command"
            assert (
                f"--host {host}" in command
                or command.endswith(f" {host}")
                or command.endswith(f" {host} || exit 2")
            )
            assert "args" not in entry, "shell form only: the host is an argument"

    def test_claude_code_blocks_on_any_failure(self) -> None:
        groups = _json(HOOK_FILES["claude-code"])["hooks"]["PreToolUse"]
        assert all(group["matcher"] == "*" for group in groups)
        assert all(entry["onFailure"] == "block" for entry in _entries("claude-code"))

    @pytest.mark.parametrize("host", ["codex", "gemini"])
    def test_hosts_that_fail_open_go_through_the_launcher(self, host: str) -> None:
        assert all("airlock-pre-tool-use.sh" in entry["command"] for entry in _entries(host))

    @pytest.mark.parametrize("host", ["codex", "gemini"])
    def test_a_launcher_that_cannot_start_still_refuses(self, host: str) -> None:
        """0.18.0: Codex and Gemini run the call on any exit but 2, so a launcher `sh`
        could not start (missing, unreadable) let it through until `|| exit 2` was added."""
        assert all(entry["command"].endswith("|| exit 2") for entry in _entries(host))

    def test_every_copy_of_the_launcher_is_identical(self) -> None:
        for copy in COPIES:
            assert copy.read_bytes() == SCRIPT.read_bytes(), copy

    @pytest.mark.parametrize(
        "manifest",
        [
            PLUGINS / "agent-airlock-codex" / "plugin.json",
            PLUGINS / "agent-airlock-copilot" / "plugin.json",
            PLUGINS / "agent-airlock-gemini" / "gemini-extension.json",
        ],
    )
    def test_every_manifest_carries_the_package_version(self, manifest: Path) -> None:
        data = _json(manifest)
        assert data["version"] == agent_airlock.__version__
        assert data["name"] == manifest.parent.name

    def test_the_copilot_readme_pins_the_package_version(self) -> None:
        """The hook runs whichever ``airlock`` is on PATH, so the README's install line pins it."""
        text = (PLUGINS / "agent-airlock-copilot" / "README.md").read_text(encoding="utf-8")
        assert re.findall(r"agent-airlock==([0-9][^\"\s]*)", text) == [agent_airlock.__version__]

    def test_the_marketplaces_point_at_plugins_that_exist(self) -> None:
        codex = _json(ROOT / ".agents" / "plugins" / "marketplace.json")
        copilot = _json(ROOT / ".github" / "plugin" / "marketplace.json")
        for entry in codex["plugins"]:
            assert (ROOT / entry["source"]["path"] / "plugin.json").exists()
        for entry in copilot["plugins"]:
            assert (ROOT / entry["source"] / "plugin.json").exists()


def _stub(directory: Path, name: str) -> None:
    path = directory / name
    path.write_text(f'#!/bin/sh\necho "{name} $*"\ncat >/dev/null\n')
    path.chmod(path.stat().st_mode | stat.S_IXUSR)


def _launch(
    host: str, tmp_path: Path, stubs: tuple[str, ...] = (), **env: str
) -> subprocess.CompletedProcess[str]:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir(exist_ok=True)
    for name in stubs:
        _stub(bin_dir, name)
    return subprocess.run(
        ["/bin/sh", str(SCRIPT), host],
        input='{"tool_name": "Bash", "tool_input": {"command": "ls"}}',
        capture_output=True,
        text=True,
        env={"PATH": f"{bin_dir}:/usr/bin:/bin", "HOME": str(tmp_path), **env},
        check=False,
    )


@pytest.mark.skipif(os.name != "posix", reason="the launcher is a POSIX shell script")
class TestTheLauncher:
    @pytest.mark.parametrize("host", ["", "claude", "nobody; id"])
    def test_an_unknown_host_is_refused(self, tmp_path: Path, host: str) -> None:
        result = _launch(host, tmp_path, stubs=("airlock",))
        assert result.returncode == 2 and result.stderr.startswith("AIRLOCK_BLOCK")

    @pytest.mark.parametrize("host", LAUNCHER_HOSTS)
    def test_without_agent_airlock_every_host_is_refused(self, tmp_path: Path, host: str) -> None:
        """Each host's own refusal, as airlock_hook_client.refusal() renders it."""
        result = _launch(host, tmp_path)
        assert result.returncode == 2 and "pip install agent-airlock" in result.stderr
        code, stdout, _ = refusal(host, result.stderr.strip())
        assert code == result.returncode
        assert (json.loads(result.stdout) if stdout else "") == (
            json.loads(stdout) if stdout else ""
        )
        if host == "copilot":
            assert json.loads(result.stdout)["permissionDecision"] == "deny"
        if host == "cursor":
            assert json.loads(result.stdout)["permission"] == "deny"
        if host == "devin":
            assert json.loads(result.stdout)["decision"] == "block"

    @pytest.mark.parametrize("host", LAUNCHER_HOSTS)
    def test_a_failing_hook_becomes_the_hosts_refusal(self, tmp_path: Path, host: str) -> None:
        """0.18.0: Augment, Devin, Droid and Kiro were refused as unknown hosts, though
        hook-lint told Augment and Devin users to run the launcher."""
        bin_dir = tmp_path / "bin"
        bin_dir.mkdir()
        crash = bin_dir / "airlock"
        crash.write_text('#!/bin/sh\necho "$*" >&2\nexit 70\n')
        crash.chmod(0o755)
        result = _launch(host, tmp_path)
        assert result.returncode == 2
        assert f"hook --host {host}" in result.stderr
        assert "the Airlock hook failed (exit status 70)" in result.stderr
        assert bool(result.stdout) == (host in ("copilot", "cursor", "devin"))

    @pytest.mark.parametrize("host", LAUNCHER_HOSTS)
    def test_a_refusal_passes_through_unchanged(self, tmp_path: Path, host: str) -> None:
        bin_dir = tmp_path / "bin"
        bin_dir.mkdir()
        refusing = bin_dir / "airlock"
        refusing.write_text('#!/bin/sh\necho \'{"from": "airlock"}\'\necho no >&2\nexit 2\n')
        refusing.chmod(0o755)
        result = _launch(host, tmp_path)
        assert (result.returncode, result.stdout, result.stderr) == (
            2,
            '{"from": "airlock"}\n',
            "no\n",
        )

    def test_the_launcher_accepts_every_host_with_a_command_hook(self) -> None:
        """Every host airlock-hook serves through a pre-tool command hook, the plugin-driven
        ones (Amp, OpenCode, Kilo) and the MCP gateway aside."""
        plugin_driven = {"amp", "opencode", "kilo", "docker-mcp"}
        assert set(LAUNCHER_HOSTS) == set(HOSTS) - plugin_driven
        text = SCRIPT.read_text(encoding="utf-8")
        assert f"    {' | '.join(LAUNCHER_HOSTS)}) ;;\n" in text

    def test_it_runs_airlock_hook_in_process(self, tmp_path: Path) -> None:
        result = _launch("codex", tmp_path, stubs=("airlock", "airlock-hook"))
        assert result.stdout.strip() == "airlock hook --host codex"

    def test_with_a_serve_url_it_runs_the_thin_client(self, tmp_path: Path) -> None:
        result = _launch(
            "gemini",
            tmp_path,
            stubs=("airlock", "airlock-hook"),
            AIRLOCK_SERVE_URL="http://127.0.0.1:8765",
        )
        assert result.stdout.strip() == "airlock-hook --host gemini"

    def test_claude_code_plugin_options_become_airlock_settings(self, tmp_path: Path) -> None:
        bin_dir = tmp_path / "bin"
        bin_dir.mkdir()
        probe = bin_dir / "airlock-hook"
        probe.write_text('#!/bin/sh\necho "$AIRLOCK_SERVE_URL|$AIRLOCK_SERVE_TOKEN_FILE"\n')
        probe.chmod(0o755)
        result = _launch(
            "claude-code",
            tmp_path,
            CLAUDE_PLUGIN_OPTION_SERVE_URL="unix:/run/airlock.sock",
            CLAUDE_PLUGIN_OPTION_TOKEN_FILE="/etc/airlock/token",
        )
        assert result.stdout.strip() == "unix:/run/airlock.sock|/etc/airlock/token"
