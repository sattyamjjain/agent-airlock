"""CVE-2026-91977 — ZeroClaw: a path holding ``://`` skipped by the shell tool's path check.

Vulnerability (from NVD, CNA VulnCheck):
    "ZeroClaw through 0.9.0 contains a path traversal vulnerability in the shell tool's path
    check (SecurityPolicy::forbidden_path_argument_impl), which skips any argument containing
    '://' on the assumption that it is a URL. Attackers who can steer the agent can create a
    workspace directory such as 'x:' and run allowlisted commands like 'cat
    x://../../outside/o.txt' to read files outside the workspace or under forbidden_paths
    without an approval prompt." NVD names no fixed release (its range is "through 0.9.0"),
    and this module cites no upstream fix.

Advisory: https://github.com/zeroclaw-labs/zeroclaw/security/advisories/GHSA-c465-588p-7gpc
NVD:      https://nvd.nist.gov/vuln/detail/CVE-2026-91977
CVSS:     7.1 (HIGH), CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:P/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N, CWE-22

Airlock fit: strong.
    **In scope:** a file tool's argument holding ``://`` whose text up to the first ``/``
    names a directory or link where the tool opens it. Step 3 (``FilesystemPolicy``) reads
    such a string as a path, top level, in a list or under a path-named key, against
    ``allowed_roots`` and ``deny_patterns``. Airlock's step 3 made the same assumption
    until 1.3.10 (GHSA-c756-mq3x-8p84): the disclosed shape, a one-letter ``x:`` climbing
    with ``..``, was refused before that by its drive-rooted and traversing shape, and a
    longer first part (``xy://creds`` through a link ``xy:``) has been refused since 1.3.10.
    **Out of scope:** the words of a shell line. ``ShellCommandPolicy`` holds no workspace
    root, so ``cat xy://creds`` is admitted, while a read its ``read_deny`` lists name is
    refused (``cat de://.env``); keep file reads in a tool step 3 reads, or deny ``cat`` by
    rule.

    An existing control (``FilesystemPolicy``, 1.3.10's reading) already refuses the shape,
    so this is a second-defence fixture, not a new guard.
"""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path
from typing import Any

import pytest
from scripts.cve_watcher import classify_shape

from agent_airlock import Airlock, AirlockConfig, SecurityPolicy
from agent_airlock.filesystem import FilesystemPolicy
from agent_airlock.policy_presets import shell_command_defaults

pytestmark = pytest.mark.skipif(sys.platform == "win32", reason="no ':' in a Windows name")

CVE = "CVE-2026-91977"

NVD_DESCRIPTION = (
    "ZeroClaw through 0.9.0 contains a path traversal vulnerability in the shell tool's path "
    "check (SecurityPolicy::forbidden_path_argument_impl), which skips any argument "
    "containing '://' on the assumption that it is a URL. Attackers who can steer the agent "
    "can create a workspace directory such as 'x:' and run allowlisted commands like 'cat "
    "x://../../outside/o.txt' to read files outside the workspace or under forbidden_paths "
    "without an approval prompt."
)
NVD_CWES = ["CWE-22"]

_FIXTURE: dict[str, Any] = json.loads(
    (Path(__file__).parent / "fixtures" / "cve_2026_91977_zeroclaw_scheme_path.json").read_text(
        encoding="utf-8"
    )
)
PAYLOADS = [pytest.param(entry, id=entry["id"]) for entry in _FIXTURE["payloads"]]
BENIGN = [pytest.param(entry, id=entry["id"]) for entry in _FIXTURE["benign"]]
PASSES_BY_DESIGN = [pytest.param(entry, id=entry["id"]) for entry in _FIXTURE["passes_by_design"]]
DISCLOSED: dict[str, Any] = _FIXTURE["payloads"][0]


@pytest.fixture
def ws(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """The workspace the fixture's ``layout`` names, made the working directory."""
    layout = _FIXTURE["layout"]
    ws = (tmp_path / "ws").resolve()
    outside = (tmp_path / "outside").resolve()
    outside.mkdir()
    for name in layout["directories"]:
        (ws / name).mkdir(parents=True)
    for name, text in layout["files"].items():
        (ws / name).write_text(text)
    for name, text in layout["outside_files"].items():
        (outside / name).write_text(text)
    for name, target in layout["links_out"].items():
        os.symlink(tmp_path / target, ws / name)
    monkeypatch.chdir(ws)
    return ws


def _config(ws: Path, **settings: Any) -> AirlockConfig:
    return AirlockConfig(
        filesystem_policy=FilesystemPolicy(allowed_roots=[ws], deny_patterns=[".env"], **settings)
    )


def _tools(ran: list[str], **airlock: Any) -> dict[str, Any]:
    """Stubs of the file tools and the shell tool: each records that it ran, opens nothing."""

    @Airlock(**airlock)
    def read_file(path: str) -> str:
        ran.append("read_file")
        return "ran"

    @Airlock(**airlock)
    def read_files(paths: list[str]) -> str:
        ran.append("read_files")
        return "ran"

    @Airlock(**airlock)
    def open_document(document: str) -> str:
        ran.append("open_document")
        return "ran"

    @Airlock(**airlock)
    def run_with_options(options: dict[str, Any]) -> str:
        ran.append("run_with_options")
        return "ran"

    @Airlock(**airlock)
    def shell(command: str) -> str:
        ran.append("shell")
        return "ran"

    return {
        "read_file": read_file,
        "read_files": read_files,
        "open_document": open_document,
        "run_with_options": run_with_options,
        "shell": shell,
    }


def _call(entry: dict[str, Any], **airlock: Any) -> tuple[Any, list[str]]:
    ran: list[str] = []
    return _tools(ran, **airlock)[entry["tool"]](**entry["arguments"]), ran


def _assert_refused(result: Any) -> None:
    assert isinstance(result, dict), f"the call ran and returned {result!r}"
    assert result["success"] is False
    assert result["status"] == "blocked"
    assert result["block_reason"] == "path_violation"
    assert result["error"].startswith("AIRLOCK_BLOCK")
    assert result["fix_hints"], "a refusal must say what to send instead"


class TestThePathIsReadWhereTheToolOpensIt:
    @pytest.mark.parametrize("entry", PAYLOADS)
    def test_it_is_refused_before_the_tool_runs(self, ws: Path, entry: dict[str, Any]) -> None:
        result, ran = _call(entry, config=_config(ws))
        _assert_refused(result)
        assert result["metadata"]["violation_type"] == entry["violation"]
        assert ran == []

    @pytest.mark.parametrize("entry", PAYLOADS)
    def test_following_links_still_refuses_it(self, ws: Path, entry: dict[str, Any]) -> None:
        # With links followed, the link out lands outside the roots instead.
        result, ran = _call(entry, config=_config(ws, allow_symlinks=True))
        _assert_refused(result)
        assert ran == []


class TestBenignCallsRun:
    @pytest.mark.parametrize("entry", BENIGN)
    def test_it_runs(self, ws: Path, entry: dict[str, Any]) -> None:
        result, ran = _call(entry, config=_config(ws))
        assert result == "ran"
        assert ran == [entry["tool"]]


class TestTheShellLineIsShellCommandPolicys:
    """ZeroClaw's own shape is a shell line: step 3 does not read its words."""

    @pytest.mark.parametrize("entry", PASSES_BY_DESIGN)
    def test_step_3_passes_it(self, ws: Path, entry: dict[str, Any]) -> None:
        result, _ = _call(entry, config=_config(ws))
        assert result == "ran", entry["why"]

    def test_the_shell_policy_refuses_a_read_its_deny_list_names(self, ws: Path) -> None:
        policy = SecurityPolicy(
            allowed_tools=["*"], shell_command_policy=shell_command_defaults()["shell_policy"]
        )
        result, ran = _call(
            {"tool": "shell", "arguments": {"command": "cat de://.env"}}, policy=policy
        )
        assert isinstance(result, dict), f"the call ran and returned {result!r}"
        assert result["block_reason"] == "policy_violation"
        assert ran == []

    def test_the_shell_policy_holds_no_workspace_root(self, ws: Path) -> None:
        policy = SecurityPolicy(
            allowed_tools=["*"], shell_command_policy=shell_command_defaults()["shell_policy"]
        )
        result, _ = _call(_FIXTURE["passes_by_design"][0], policy=policy)
        assert result == "ran"


class TestScopeBoundary:
    def test_without_a_filesystem_policy_nothing_else_on_the_call_path_refuses_it(
        self, ws: Path
    ) -> None:
        result, ran = _call(DISCLOSED, policy=SecurityPolicy(allowed_tools=["*"]))
        assert result == "ran"
        assert ran == [DISCLOSED["tool"]]


class TestWatcherAdmittedThisOnTheText:
    """The text names a path traversal through a shell tool's argument; CWE-22 alone asks
    for triage."""

    def test_it_is_a_candidate_on_the_full_record(self) -> None:
        assert classify_shape(NVD_DESCRIPTION, NVD_CWES) == "candidate"

    def test_the_text_alone_files_it(self) -> None:
        assert classify_shape(NVD_DESCRIPTION, []) == "candidate"

    def test_the_cwe_alone_asks_for_triage(self) -> None:
        assert classify_shape("", NVD_CWES) == "triage-required"
