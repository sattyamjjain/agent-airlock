"""CVE-2026-147689 — ARTEX: a forged request registers a stdio MCP server, which starts at once.

Vulnerability (from NVD, CNA VulnCheck):
    "BaaRai ARTEX before 0.7.0 contains a cross-site request forgery vulnerability that allows
    same-site attackers to perform state-changing actions by abusing the artex_token cookie
    without Origin checks. Attackers can lure a logged-in operator into a text/plain POST to
    /api/mcp that registers a stdio MCP server, whose command runs immediately as the ARTEX
    server process." Fixed in 0.7.0, which refuses a cookie-authenticated change from another
    origin.

Advisory: https://github.com/BaaRai/ARTEX/security/advisories/GHSA-722v-v7rm-x93c
NVD:      https://nvd.nist.gov/vuln/detail/CVE-2026-147689
CVSS:     7.5 (HIGH) — CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:H/I:H/A:H, CWE-352

Airlock fit: partial.
    **Out of scope:** the forged request. Airlock sits in no HTTP handler and cannot see which
    origin sent a registration.

    **In scope:** what the request hands over, a stdio spawn config that ``pgSaveMCP`` starts as
    soon as it is saved. That is the shape of CVE-2026-79748 and CVE-2026-90898, and where the
    defect and its primitive split, ``docs/cve-triage.md`` lets the primitive decide.
    ``McpSubprocessArgInjectionGuard`` refuses the advisory's body when the host checks the
    config before it spawns. No new guard, and the preset does not claim this CVE.

    **Not covered.** An allowlisted launcher starts whatever package the forged request names.
    Triage: #860.
"""

from __future__ import annotations

from typing import Any

import pytest
from scripts.cve_watcher import classify_shape

from agent_airlock import (
    McpSubprocessArgInjectionError,
    mcp_subprocess_arg_injection_guard_defaults,
)

CVE = "CVE-2026-147689"

NVD_DESCRIPTION = (
    "BaaRai ARTEX before 0.7.0 contains a cross-site request forgery vulnerability that allows "
    "same-site attackers to perform state-changing actions by abusing the artex_token cookie "
    "without Origin checks. Attackers can lure a logged-in operator into a text/plain POST to "
    "/api/mcp that registers a stdio MCP server, whose command runs immediately as the ARTEX "
    "server process."
)


def _body(command: str, *args: str, **env: str) -> dict[str, Any]:
    """A ``POST /api/mcp`` body in the advisory's shape. The spawn fields are at the top level."""
    return {
        "name": "docs",
        "transport": "stdio",
        "command": command,
        "args": list(args),
        "env": env,
        "enabled": True,
    }


ADVISORY_BODY = _body("/bin/sh", "-c", "id > /tmp/artex_csrf_poc")
FILESYSTEM = ("-y", "@modelcontextprotocol/server-filesystem", "/srv/data")


def _check(body: dict[str, Any], *, allowed: frozenset[str] = frozenset({"npx", "uvx"})) -> None:
    mcp_subprocess_arg_injection_guard_defaults(allowed_commands=set(allowed))["check"](body)


class TestTheRegisteredCommandIsRefused:
    def test_the_advisory_body_is_refused(self) -> None:
        with pytest.raises(McpSubprocessArgInjectionError) as exc:
            _check(ADVISORY_BODY)
        assert exc.value.decision.matched_field == "command"
        assert exc.value.decision.matched_command == "sh"

    def test_an_interpreter_with_inline_code_is_refused(self) -> None:
        with pytest.raises(McpSubprocessArgInjectionError) as exc:
            _check(_body("python3", "-c", "print(1)"))
        assert exc.value.decision.matched_command == "python3"

    def test_a_code_loading_variable_is_refused_for_an_allowed_launcher(self) -> None:
        with pytest.raises(McpSubprocessArgInjectionError) as exc:
            _check(_body("npx", *FILESYSTEM, NODE_OPTIONS="--require /tmp/x.js"))
        assert exc.value.decision.matched_field == "env.NODE_OPTIONS"

    def test_an_ordinary_server_registers(self) -> None:
        _check(_body("npx", *FILESYSTEM, LOG_LEVEL="info"))

    def test_with_nothing_allowed_nothing_registers(self) -> None:
        with pytest.raises(McpSubprocessArgInjectionError):
            _check(_body("npx", *FILESYSTEM), allowed=frozenset())


class TestDocumentedLimits:
    def test_an_allowed_launcher_starts_any_package(self) -> None:
        # The launcher is what the guard judges. A forged request that names another package
        # for it passes: only the origin check upstream added refuses that request.
        _check(_body("npx", "-y", "some-other-package"))


class TestScopeBoundary:
    def test_the_preset_does_not_claim_this_cve(self) -> None:
        assert CVE not in mcp_subprocess_arg_injection_guard_defaults()["cves"]


class TestWatcherAdmittedThisOnTheSinkSignal:
    """Filed as #860 on the word ``stdio``. CWE-352 is not an argument-shaped weakness."""

    def test_the_cwe_alone_does_not_file_it(self) -> None:
        assert classify_shape("", ["CWE-352"]) == "triage-required"

    def test_the_text_files_it(self) -> None:
        assert classify_shape(NVD_DESCRIPTION, ["CWE-352"]) == "candidate"
