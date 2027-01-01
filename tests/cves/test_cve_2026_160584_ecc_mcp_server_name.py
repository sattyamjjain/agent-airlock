"""CVE-2026-160584 — ECC: an MCP server's name is put into a reconnect command and run in a shell.

Vulnerability (from NVD, CNA VulnCheck):
    "ECC (ecc-universal) 1.9.0 before 2.2.2 contains an OS command injection vulnerability in
    scripts/hooks/mcp-health-check.js that allows attackers to run shell commands via
    unsanitized MCP server names. Attackers using prompt injection can trigger a failing MCP
    call whose server name contains shell metacharacters, which reconnectCommand() inserts into
    ECC_MCP_RECONNECT_COMMAND for spawnSync execution as the user." Fixed in 2.2.2.

Advisory: https://www.vulncheck.com/advisories/ecc-1.10.0-before-2.2.2-os-command-injection-via-mcp-health-check-hook
NVD:      https://nvd.nist.gov/vuln/detail/CVE-2026-160584
CVSS:     7.5 (HIGH) — CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:H/I:H/A:H, CWE-78

Airlock fit: partial.
    **In scope:** at v2.2.1 the hook takes the name from the payload's own ``server`` or
    ``mcp_server``, then from ``tool_input.server``, ``.mcp_server`` or ``.connector``, then from
    an ``mcp__<server>__`` tool name. Through ``airlock hook``, a policy file with
    ``shell_args = ["server", "mcp_server", "connector"]`` refuses shell syntax in the three
    ``tool_input`` fields. No new guard, no preset.

    **Not covered.** The guard reads ``tool_input``, so the payload's own two fields are not
    screened. A name inside the tool name needs an allowlist such as ``mcp__github__*``; with
    ``["*"]`` it passes. ``>`` passes, because the default token set leaves it out.

    ECC reconnects after a failed call, and Claude Code's documentation says
    ``PostToolUseFailure`` "Runs when a tool that started executing fails" and does not fire for
    a call rejected before it runs (https://code.claude.com/docs/en/hooks). By that text, a call
    this hook refuses does not reach the step; it was not tried in a real session. Matching hooks
    run in parallel, so ECC's own ``PreToolUse`` step still runs on a refused call. It can
    reconnect too, but only for a name it finds in an MCP config, and Airlock does not stop it.

    **Out of scope:** the command line ECC builds, which is upstream's to fix. The hole exists
    only once the operator sets a reconnect command that holds ``{server}``. Triage: #858.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from scripts.cve_watcher import classify_shape

import agent_airlock.policy_presets as policy_presets
from agent_airlock.doors.engine import DecisionEngine
from agent_airlock.doors.hosts import HOSTS, decide_hook
from agent_airlock.policy_file import load_policy_file

CVE = "CVE-2026-160584"

NVD_DESCRIPTION = (
    "ECC (ecc-universal) 1.9.0 before 2.2.2 contains an OS command injection vulnerability in "
    "scripts/hooks/mcp-health-check.js that allows attackers to run shell commands via "
    "unsanitized MCP server names. Attackers using prompt injection can trigger a failing MCP "
    "call whose server name contains shell metacharacters, which reconnectCommand() inserts into "
    "ECC_MCP_RECONNECT_COMMAND for spawnSync execution as the user."
)

_FIXTURE: dict[str, Any] = json.loads(
    (Path(__file__).parent / "fixtures" / "cve_2026_160584_ecc_mcp_server_name.json").read_text(
        encoding="utf-8"
    )
)
ARGUMENTS: list[str] = _FIXTURE["arguments"]
PAYLOADS = [pytest.param(entry["value"], id=entry["id"]) for entry in _FIXTURE["payloads"]]
NAME_IN_THE_TOOL: str = _FIXTURE["tool_name_payload"]

GUARD = '\n[tool_arg_sink_guard]\nshell_args = ["server", "mcp_server", "connector"]\n'


def _exit_code(
    tmp_path: Path,
    tool_input: dict[str, str],
    *,
    tool_name: str = "call_mcp",
    allowed: str = "*",
    guard: str = GUARD,
    **payload_fields: str,
) -> int:
    """What ``airlock hook --host claude-code`` exits with: 2 refuses the call, 0 lets it run."""
    policy_file = tmp_path / "policy.toml"
    policy_file.write_text(
        f'schema_version = 1\nallowed_tools = ["{allowed}"]\n{guard}', encoding="utf-8"
    )
    loaded = load_policy_file(policy_file)
    engine = DecisionEngine(loaded.policy, config=loaded.config, state_dir=tmp_path / "state")
    payload = {
        "hook_event_name": "PreToolUse",
        "tool_name": tool_name,
        "tool_input": tool_input,
        "cwd": "/workspace/project",
        **payload_fields,
    }
    return decide_hook(engine, HOSTS["claude-code"], payload).exit_code


@pytest.mark.parametrize("argument", ARGUMENTS)
class TestTheThreeInputFields:
    @pytest.mark.parametrize("value", PAYLOADS)
    def test_shell_syntax_is_refused(self, tmp_path: Path, argument: str, value: str) -> None:
        assert _exit_code(tmp_path, {argument: value}) == 2

    @pytest.mark.parametrize("value", _FIXTURE["benign"])
    def test_an_ordinary_name_runs(self, tmp_path: Path, argument: str, value: str) -> None:
        assert _exit_code(tmp_path, {argument: value}) == 0

    @pytest.mark.parametrize("value", PAYLOADS)
    def test_without_the_guard_it_runs(self, tmp_path: Path, argument: str, value: str) -> None:
        assert _exit_code(tmp_path, {argument: value}, guard="") == 0


class TestANameInsideTheToolName:
    def test_the_guard_does_not_read_it(self, tmp_path: Path) -> None:
        assert _exit_code(tmp_path, {}, tool_name=NAME_IN_THE_TOOL) == 0

    def test_an_allowlist_refuses_it(self, tmp_path: Path) -> None:
        code = _exit_code(tmp_path, {}, tool_name=NAME_IN_THE_TOOL, allowed="mcp__github__*")
        assert code == 2

    def test_the_allowlist_admits_the_listed_server(self, tmp_path: Path) -> None:
        name = _FIXTURE["tool_name_benign"]
        assert _exit_code(tmp_path, {}, tool_name=name, allowed="mcp__github__*") == 0


class TestDocumentedLimits:
    @pytest.mark.parametrize("argument", ARGUMENTS)
    @pytest.mark.parametrize("value", _FIXTURE["passes_by_design"])
    def test_a_redirection_passes(self, tmp_path: Path, argument: str, value: str) -> None:
        assert _exit_code(tmp_path, {argument: value}) == 0

    @pytest.mark.parametrize("field", ["server", "mcp_server"])
    def test_the_payloads_own_fields_are_not_read(self, tmp_path: Path, field: str) -> None:
        assert _exit_code(tmp_path, {}, **{field: "x; id"}) == 0


class TestScopeBoundary:
    def test_no_preset_claims_this_cve(self) -> None:
        # The argument names are the operator's to set; no preset knows them.
        assert CVE not in Path(policy_presets.__file__).read_text(encoding="utf-8")


class TestWatcherAdmittedThisOnBothSignals:
    """Filed as #858."""

    def test_the_text_alone_files_it(self) -> None:
        assert classify_shape(NVD_DESCRIPTION, []) == "candidate"

    def test_the_cwe_alone_files_it(self) -> None:
        assert classify_shape("", ["CWE-78"]) == "candidate"
