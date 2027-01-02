"""CVE-2026-163973 — Data-Analysis-Agent: a request with no login registers a stdio MCP server.

Vulnerability (from NVD, CNA VulnCheck):
    "Data-Analysis-Agent before 1.7.2 contains an unauthenticated remote code execution
    vulnerability that allows network attackers to launch stdio MCP servers via POST
    /api/mcp/servers without credentials. Attackers can register an allowlisted interpreter like
    python3 -m webbrowser with a malicious BROWSER environment variable to execute shell commands
    as the application user." Fixed in 1.7.2.

Advisory: https://www.vulncheck.com/advisories/CVE-2026-163973
NVD:      https://nvd.nist.gov/vuln/detail/CVE-2026-163973
CVSS:     9.8 (CRITICAL) — CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H, CWE-306

Airlock fit: partial.
    **Out of scope:** the missing login. Airlock does not see the HTTP request.

    **In scope:** the stdio config the request registers, the same split as CVE-2026-147689. At
    v1.7.1 ``add_server()`` in ``api/mcp.py`` takes ``command``, ``args`` and ``env`` from the
    JSON body, and the app's own allowlist holds ``python3``. ``McpSubprocessArgInjectionGuard``
    refuses that command when the host checks the config before it spawns and its allowlist does
    not hold ``python3``. No new guard, and the preset does not claim this CVE.

    **Not covered.** An interpreter on the allowlist runs whatever its arguments name.
    Triage: #869.
"""

from __future__ import annotations

from typing import Any

import pytest
from scripts.cve_watcher import classify_shape

from agent_airlock import (
    McpSubprocessArgInjectionError,
    mcp_subprocess_arg_injection_guard_defaults,
)

CVE = "CVE-2026-163973"

NVD_DESCRIPTION = (
    "Data-Analysis-Agent before 1.7.2 contains an unauthenticated remote code execution "
    "vulnerability that allows network attackers to launch stdio MCP servers via POST "
    "/api/mcp/servers without credentials. Attackers can register an allowlisted interpreter "
    "like python3 -m webbrowser with a malicious BROWSER environment variable to execute shell "
    "commands as the application user."
)

LAUNCHERS = frozenset({"npx", "uvx"})


def _body(command: str, *args: str, **env: str) -> dict[str, Any]:
    """A ``POST /api/mcp/servers`` body with the field names ``add_server()`` reads."""
    return {
        "server_id": "docs",
        "label": "docs",
        "transport": "stdio",
        "command": command,
        "args": list(args),
        "env": env,
    }


# The advisory's shape with an inert value. Nothing here is launched.
ADVISORY_ARGS = ("-m", "webbrowser", "https://example.com")
ADVISORY_ENV = {"BROWSER": "echo inert"}


def _check(body: dict[str, Any], *, allowed: frozenset[str] = LAUNCHERS) -> None:
    mcp_subprocess_arg_injection_guard_defaults(allowed_commands=set(allowed))["check"](body)


class TestTheRegisteredInterpreterIsRefused:
    def test_the_advisory_config_is_refused_with_no_allowlist(self) -> None:
        with pytest.raises(McpSubprocessArgInjectionError) as exc:
            mcp_subprocess_arg_injection_guard_defaults()["check"](
                _body("python3", *ADVISORY_ARGS, **ADVISORY_ENV)
            )
        assert exc.value.decision.matched_field == "command"

    def test_the_advisory_config_is_refused_when_only_launchers_are_allowed(self) -> None:
        with pytest.raises(McpSubprocessArgInjectionError) as exc:
            _check(_body("python3", *ADVISORY_ARGS, **ADVISORY_ENV))
        assert exc.value.decision.matched_field == "command"
        assert exc.value.decision.matched_command == "python3"

    def test_the_interpreter_by_path_is_refused(self) -> None:
        # Upstream compares the basename, so a full path passes its allowlist too.
        with pytest.raises(McpSubprocessArgInjectionError) as exc:
            _check(_body("/usr/bin/python3", *ADVISORY_ARGS, **ADVISORY_ENV))
        assert exc.value.decision.matched_field == "command"

    def test_an_ordinary_server_registers(self) -> None:
        _check(_body("uvx", "mcp-server-fetch"))


class TestDocumentedLimits:
    @pytest.mark.parametrize("args", [("-c", "print(1)"), ("-m", "webbrowser")])
    def test_an_allowed_interpreter_runs_what_its_arguments_name(
        self, args: tuple[str, ...]
    ) -> None:
        # The launcher is what the guard judges, so a host that allows python3 allows this.
        _check(_body("python3", *args), allowed=frozenset({"python3"}))


class TestScopeBoundary:
    def test_the_preset_does_not_claim_this_cve(self) -> None:
        assert CVE not in mcp_subprocess_arg_injection_guard_defaults()["cves"]


class TestWatcherAdmittedThisOnTheText:
    """Filed as #869 on its text. CWE-306 is not an argument-shaped weakness."""

    def test_the_cwe_alone_does_not_file_it(self) -> None:
        assert classify_shape("", ["CWE-306"]) == "triage-required"

    def test_the_text_files_it(self) -> None:
        assert classify_shape(NVD_DESCRIPTION, ["CWE-306"]) == "candidate"
