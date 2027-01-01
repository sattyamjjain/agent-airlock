"""CVE-2026-161875 — Skyphone: ``launch_app`` formats the app name into an adb shell command.

Vulnerability (from NVD, CNA VulnCheck):
    "Skyphone before 0.3.5 contains an OS command injection vulnerability in launch_app() that
    allows attackers to run shell commands by supplying unsanitized app names interpolated into
    an adb monkey command. Attackers steering the AI agent through screen content,
    notifications, or web pages can inject shell metacharacters via the MCP launch_app tool to
    grant permissions, install packages, and read shared storage on the connected Android
    device." Fixed in 0.3.5.

Advisory: https://github.com/qybaihe/skyphone/security/advisories/GHSA-xr88-pvc9-wm6q
NVD:      https://nvd.nist.gov/vuln/detail/CVE-2026-161875
CVSS:     7.5 (HIGH) — CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:H/I:H/A:H, CWE-78

Airlock fit: partial.
    **In scope:** ``build_launch_command()`` at v0.3.4 formats ``app`` into
    ``monkey -p {pkg} -c ...`` for the device's shell, the "Command / argument injection into a
    spawn" shape of ``docs/cve-triage.md``. ``ToolArgSinkGuard(shell_args={"app"})`` refuses
    shell syntax in it before the tool runs. No new guard, no preset.

    **Not covered.** Another ``monkey`` option after a space and a ``>`` in the name both pass:
    neither is in the default token set. **Out of scope:** the command line Skyphone builds,
    which is upstream's to fix, and what the screen says to the agent. Triage: #859.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from scripts.cve_watcher import classify_shape

import agent_airlock.policy_presets as policy_presets
from agent_airlock import Airlock, SecurityPolicy, ToolArgSinkGuard

CVE = "CVE-2026-161875"

NVD_DESCRIPTION = (
    "Skyphone before 0.3.5 contains an OS command injection vulnerability in launch_app() that "
    "allows attackers to run shell commands by supplying unsanitized app names interpolated into "
    "an adb monkey command. Attackers steering the AI agent through screen content, "
    "notifications, or web pages can inject shell metacharacters via the MCP launch_app tool to "
    "grant permissions, install packages, and read shared storage on the connected Android "
    "device."
)

_FIXTURE: dict[str, Any] = json.loads(
    (Path(__file__).parent / "fixtures" / "cve_2026_161875_skyphone_launch_app.json").read_text(
        encoding="utf-8"
    )
)
PAYLOADS = [pytest.param(entry, id=entry["id"]) for entry in _FIXTURE["payloads"]]


def _launch(app: str, guard: ToolArgSinkGuard | None) -> tuple[Any, list[str]]:
    """Call a stub of Skyphone's tool. It reaches no device: it records the name it was given."""
    ran: list[str] = []

    @Airlock(policy=SecurityPolicy(allowed_tools=["*"], tool_arg_sink_guard=guard))
    def launch_app(app: str) -> str:
        ran.append(app)
        return "ok"

    return launch_app(app=app), ran


class TestTheAppNameIsScreened:
    @pytest.mark.parametrize("entry", PAYLOADS)
    def test_shell_syntax_is_refused_before_the_tool_runs(self, entry: dict[str, str]) -> None:
        result, ran = _launch(entry["value"], ToolArgSinkGuard(shell_args={"app"}))
        assert isinstance(result, dict), f"the call ran and returned {result!r}"
        assert result["success"] is False
        assert result["block_reason"] == "tool_arg_sink"
        assert result["metadata"]["argument"] == "app"
        assert ran == []

    @pytest.mark.parametrize("app", _FIXTURE["benign"])
    def test_an_ordinary_name_runs(self, app: str) -> None:
        assert _launch(app, ToolArgSinkGuard(shell_args={"app"})) == ("ok", [app])


class TestDocumentedLimits:
    @pytest.mark.parametrize("app", _FIXTURE["passes_by_design"])
    def test_another_option_or_a_redirection_passes(self, app: str) -> None:
        assert _launch(app, ToolArgSinkGuard(shell_args={"app"})) == ("ok", [app])

    @pytest.mark.parametrize("entry", PAYLOADS)
    def test_without_the_guard_it_runs(self, entry: dict[str, str]) -> None:
        assert _launch(entry["value"], None) == ("ok", [entry["value"]])


class TestScopeBoundary:
    def test_no_preset_claims_this_cve(self) -> None:
        assert CVE not in Path(policy_presets.__file__).read_text(encoding="utf-8")


class TestWatcherAdmittedThisOnBothSignals:
    """Filed as #859."""

    def test_the_text_alone_files_it(self) -> None:
        assert classify_shape(NVD_DESCRIPTION, []) == "candidate"

    def test_the_cwe_alone_files_it(self) -> None:
        assert classify_shape("", ["CWE-78"]) == "candidate"
