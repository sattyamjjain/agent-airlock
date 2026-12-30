"""CVE-2026-82515 — Pulumi MCP Server: the caller's ``provider`` picks the code ``get-schema`` runs.

Vulnerability (from NVD, CNA VulnCheck):
    "Pulumi MCP Server (@pulumi/mcp-server) from 0.1.6 and prior to 0.3.0 contains a missing
    authentication vulnerability in its HTTP transport, which binds to all interfaces by
    default and mints MCP sessions without any credential, combined with registry tools that
    pass a caller-supplied provider value to 'pulumi package get-schema', which fetches and
    runs the named provider. Unauthenticated remote attackers can make the server load and
    execute a provider of their choosing, achieving code execution as the server process with
    access to the operator's Pulumi access token and cloud credentials." Fixed in 0.3.0.

Advisory: https://www.vulncheck.com/advisories/pulumi-mcp-server-0.3.0-unauthenticated-remote-code-execution-via-http-transport
NVD:      https://nvd.nist.gov/vuln/detail/CVE-2026-82515
CVSS:     9.8 (CRITICAL) — CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H, CWE-306, CWE-94

Airlock fit: partial.
    **In scope:** the ``provider`` argument of an MCP tool decides which code is fetched and
    run, the "carried in an argument" shape of ``docs/cve-triage.md``. In 0.2.0 it is a plain
    ``z.string()`` handed to ``spawn("pulumi", ["package", "get-schema", ...])``. The
    strict-validation contract, the CVE-2025-68144 and CVE-2026-118378 primitive, refuses it:
    a tool that declares ``provider`` as a registry name, with the pattern 0.3.0 itself added,
    has every payload in the fixture refused under ``@Airlock`` as ``validation_error`` before
    the tool runs, while ``aws`` is admitted. ``version``, joined to it with an ``@``, is held
    the same way. No guard, no preset.

    The same fixture covers CVE-2026-82516 (6.5, same package and argument): a ``provider``
    that starts with ``-`` is read as a pulumi option, and is not a registry name either.

    **Not covered.** A tool that declares ``provider: str`` gets no protection: every payload
    runs, and ``tool_arg_sink_defaults(mode="deny")`` refuses only the line break, as shell
    syntax (``TestABareStrIsOutOfReach``). The declared shape also refuses ``github.com/org/repo``, which 0.2.0's own tool text offers
    for Git-hosted components. A registry name is still a provider that pulumi fetches and
    runs: the shape does not say which names to trust. **Out of scope:** the HTTP transport
    that asks for no login is Pulumi's own.
    Triage: #850.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Annotated, Any

import pytest
from pydantic import StringConstraints
from scripts.cve_watcher import classify_shape

import agent_airlock.policy_presets as policy_presets
from agent_airlock.core import Airlock
from agent_airlock.policy import SecurityPolicy
from agent_airlock.policy_presets import tool_arg_sink_defaults

CVE = "CVE-2026-82515"

NVD_DESCRIPTION = (
    "Pulumi MCP Server (@pulumi/mcp-server) from 0.1.6 and prior to 0.3.0 contains a missing "
    "authentication vulnerability in its HTTP transport, which binds to all interfaces by "
    "default and mints MCP sessions without any credential, combined with registry tools that "
    "pass a caller-supplied provider value to 'pulumi package get-schema', which fetches and "
    "runs the named provider. Unauthenticated remote attackers can make the server load and "
    "execute a provider of their choosing, achieving code execution as the server process with "
    "access to the operator's Pulumi access token and cloud credentials."
)
NVD_CWES = ["CWE-306", "CWE-94"]

_FIXTURE: dict[str, Any] = json.loads(
    (
        Path(__file__).parent / "fixtures" / "cve_2026_82515_pulumi_get_schema_provider.json"
    ).read_text(encoding="utf-8")
)
PAYLOADS = [pytest.param(entry["provider"], id=entry["id"]) for entry in _FIXTURE["payloads"]]
VERSION_PAYLOADS = [
    pytest.param(entry["version"], id=entry["id"]) for entry in _FIXTURE["version_payloads"]
]
BENIGN = _FIXTURE["benign"]
BENIGN_VERSIONS = _FIXTURE["benign_versions"]
REFUSED_BY_THE_SHAPE = _FIXTURE["refused_by_the_declared_shape"]

#: ``provider``'s and ``version``'s declared shapes: the name rules Pulumi added in 0.3.0.
Provider = Annotated[str, StringConstraints(pattern=_FIXTURE["provider_pattern"])]
Version = Annotated[str, StringConstraints(pattern=_FIXTURE["version_pattern"])]


def _get_schema(ran: list[list[str]]) -> Any:
    """A stub of Pulumi's registry tools with the declared shapes. It never starts pulumi and
    only builds 0.2.0's argument list, so a test can show what would have reached it."""

    @Airlock(return_dict=True)
    def get_schema(provider: Provider, version: Version | None = None) -> str:
        argv = _argv(provider, version)
        ran.append(argv)
        return argv[-1]

    return get_schema


def _argv(provider: str, version: str | None = None) -> list[str]:
    return ["package", "get-schema", f"{provider}@{version}" if version else provider]


def _assert_validation_block(result: Any, *, names: str = "provider") -> None:
    assert isinstance(result, dict), f"the call ran and returned {result!r}"
    assert result["success"] is False
    assert result["status"] == "blocked"
    assert result["block_reason"] == "validation_error"
    assert result["error"].startswith("AIRLOCK_BLOCK")
    assert names in result["error"]
    assert "String should match pattern" in result["error"]


class TestTheDeclaredShapeRefusesWhatIsNotARegistryName:
    @pytest.mark.parametrize("provider", PAYLOADS)
    def test_the_provider_is_refused_before_the_tool_runs(self, provider: str) -> None:
        ran: list[list[str]] = []
        _assert_validation_block(_get_schema(ran)(provider=provider))
        assert ran == []

    @pytest.mark.parametrize("version", VERSION_PAYLOADS)
    def test_the_version_is_refused_before_the_tool_runs(self, version: str) -> None:
        ran: list[list[str]] = []
        result = _get_schema(ran)(provider="aws", version=version)
        _assert_validation_block(result, names="version")
        assert ran == []


class TestRegistryNamesRun:
    @pytest.mark.parametrize("provider", BENIGN)
    def test_it_runs(self, provider: str) -> None:
        ran: list[list[str]] = []
        result = _get_schema(ran)(provider=provider)
        assert isinstance(result, dict)
        assert result["success"] is True
        assert ran == [["package", "get-schema", provider]]

    @pytest.mark.parametrize("version", BENIGN_VERSIONS)
    def test_it_runs_with_a_version(self, version: str) -> None:
        ran: list[list[str]] = []
        result = _get_schema(ran)(provider="aws", version=version)
        assert isinstance(result, dict)
        assert result["success"] is True
        assert ran == [["package", "get-schema", f"aws@{version}"]]


class TestDocumentedLimit:
    @pytest.mark.parametrize("provider", REFUSED_BY_THE_SHAPE)
    def test_a_git_hosted_component_is_refused_too(self, provider: str) -> None:
        # The trade: 0.2.0's tool text offers this form, and a registry name cannot spell it.
        _assert_validation_block(_get_schema([])(provider=provider))


def _bare_str_call(policy: SecurityPolicy, provider: str) -> tuple[Any, list[list[str]]]:
    ran: list[list[str]] = []

    @Airlock(policy=policy, return_dict=True)
    def get_schema_free(provider: str) -> str:
        ran.append(_argv(provider))
        return provider

    return get_schema_free(provider=provider), ran


class TestABareStrIsOutOfReach:
    """The vulnerable tool's own shape: ``provider`` as free text."""

    @pytest.mark.parametrize("provider", PAYLOADS)
    def test_every_payload_reaches_the_argument_list(self, provider: str) -> None:
        result, ran = _bare_str_call(SecurityPolicy(allowed_tools=["*"]), provider)
        assert result["success"] is True
        assert ran == [["package", "get-schema", provider]]

    @pytest.mark.parametrize("provider", [p for p in PAYLOADS if p.id != "trailing-newline"])
    def test_the_sink_preset_in_deny_mode_lets_them_through(self, provider: str) -> None:
        # None of them is shell syntax, and the preset does not read ``provider`` for options.
        result, ran = _bare_str_call(tool_arg_sink_defaults(mode="deny")["policy"], provider)
        assert result["success"] is True
        assert ran == [["package", "get-schema", provider]]

    def test_the_sink_preset_refuses_only_the_line_break(self) -> None:
        result, ran = _bare_str_call(tool_arg_sink_defaults(mode="deny")["policy"], "aws\n")
        assert result["success"] is False
        assert "shell syntax" in result["error"]
        assert ran == []


class TestScopeBoundary:
    def test_no_preset_claims_this_cve(self) -> None:
        # The defence is the tool's own declaration; no preset turns it on or names it.
        assert CVE not in Path(policy_presets.__file__).read_text(encoding="utf-8")


class TestWatcherAdmittedThisOnTheCwe:
    """Filed as #850 on CWE-94: the text holds no sink word."""

    def test_it_is_a_candidate_on_the_full_record(self) -> None:
        assert classify_shape(NVD_DESCRIPTION, NVD_CWES) == "candidate"

    def test_the_text_alone_would_only_ask_for_triage(self) -> None:
        assert classify_shape(NVD_DESCRIPTION, []) == "triage-required"
