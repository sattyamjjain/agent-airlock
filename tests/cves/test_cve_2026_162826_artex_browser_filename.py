"""CVE-2026-162826 — BaaRai ARTEX: a browser tool's ``filename`` is written without a check.

Vulnerability (from NVD, CNA VulnCheck):
    "BaaRai ARTEX 0.7.2 contains a remote code execution vulnerability because
    sandboxCheckBrowserInput inspects only URL arguments and ignores the filename argument of
    shared-browser MCP tools. A malicious scanned page can steer the agent into
    browser_network_request writing attacker bytes into the panel, planting a PKCS#11 module
    that Chromium loads to run code as the executor." Fixed in 0.7.3. The shared browser is
    off by default.

Advisory: https://github.com/BaaRai/ARTEX/security/advisories/GHSA-pvm4-cqq9-43gf
NVD:      https://nvd.nist.gov/vuln/detail/CVE-2026-162826
CVSS:     9.3 (CRITICAL) — CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:H/I:H/A:N, CWE-73

Airlock fit: partial.
    **In scope:** the file is named by a tool argument, the "path traversal / arbitrary write
    via a path argument" shape of ``docs/cve-triage.md``. ``filename`` is one of the argument
    names ``@Airlock`` reads as a path, so ``FilesystemPolicy(allowed_roots=[workspace])``
    refuses a name outside the workspace as ``path_violation`` before the tool runs. No new
    guard, no preset.

    The same release fixes CVE-2026-162819 (9.3, CWE-749): the agent was offered
    ``browser_run_code_unsafe``, ``browser_file_upload`` and ``browser_drop`` with no filter.
    ``SecurityPolicy(allowed_tools=[...])`` naming the read tools refuses all three; the
    pattern ``browser_*`` admits them.

    **Not covered.** Without a ``FilesystemPolicy`` every ``filename`` runs. A relative name is
    resolved where ``@Airlock`` runs. If the browser server runs in another directory, as it
    does in ARTEX (``/app`` on the panel), a name that is inside the workspace for Airlock can
    pass and land in that other directory. ``bind_resolved_paths=True`` closes that: the tool
    is handed the absolute path that was checked. **Out of scope:** what the page says to the
    agent, and the browser loading a module from a home the tools can write to.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

import agent_airlock.policy_presets as policy_presets
from agent_airlock.config import AirlockConfig
from agent_airlock.core import Airlock
from agent_airlock.filesystem import FilesystemPolicy
from agent_airlock.policy import SecurityPolicy

CVE = "CVE-2026-162826"

_FIXTURE: dict[str, Any] = json.loads(
    (Path(__file__).parent / "fixtures" / "cve_2026_162826_artex_browser_filename.json").read_text(
        encoding="utf-8"
    )
)
OUTSIDE = [pytest.param(entry["filename"], id=entry["id"]) for entry in _FIXTURE["outside"]]
RELATIVE_NAMES = _FIXTURE["relative_names"]
LEAVES_FROM_INSIDE = _FIXTURE["leaves_the_workspace_from_inside"]
READ_TOOLS = _FIXTURE["read_tools"]
UNFILTERED_TOOLS = _FIXTURE["unfiltered_tools"]


@pytest.fixture
def workspace(tmp_path: Path) -> Path:
    # Resolved: on macOS the temporary directory sits behind a symlink.
    folder = tmp_path.resolve() / "workspace"
    folder.mkdir()
    return folder


@pytest.fixture
def started_outside(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """The process runs in a directory that is not the workspace."""
    elsewhere = tmp_path.resolve() / "elsewhere"
    elsewhere.mkdir()
    monkeypatch.chdir(elsewhere)


@pytest.fixture
def started_inside(workspace: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(workspace)


def _call(files: FilesystemPolicy | None, **arguments: Any) -> tuple[Any, list[str | None]]:
    """Call a stub of Playwright's ``browser_network_request``. It opens nothing: it records
    the ``filename`` that would have reached the browser server."""
    ran: list[str | None] = []

    @Airlock(
        policy=SecurityPolicy(allowed_tools=["*"]),
        config=AirlockConfig(filesystem_policy=files),
        return_dict=True,
    )
    def browser_network_request(index: int, filename: str | None = None) -> str:
        ran.append(filename)
        return "ok"

    return browser_network_request(index=1, **arguments), ran


def _assert_path_block(result: Any) -> None:
    assert isinstance(result, dict), f"the call ran and returned {result!r}"
    assert result["success"] is False
    assert result["status"] == "blocked"
    assert result["block_reason"] == "path_violation"


@pytest.mark.usefixtures("started_outside")
class TestAWorkspacePolicyRefusesAFilenameOutsideIt:
    @pytest.mark.parametrize("filename", OUTSIDE)
    def test_it_is_refused_before_the_tool_runs(self, workspace: Path, filename: str) -> None:
        result, ran = _call(FilesystemPolicy(allowed_roots=[workspace]), filename=filename)
        _assert_path_block(result)
        assert ran == []

    def test_a_file_in_the_workspace_runs(self, workspace: Path) -> None:
        inside = str(workspace / "page.bin")
        result, ran = _call(FilesystemPolicy(allowed_roots=[workspace]), filename=inside)
        assert result["success"] is True
        assert ran == [inside]

    def test_a_call_with_no_filename_runs(self, workspace: Path) -> None:
        result, ran = _call(FilesystemPolicy(allowed_roots=[workspace]))
        assert result["success"] is True
        assert ran == [None]


@pytest.mark.usefixtures("started_inside")
class TestARelativeNameIsReadWhereAirlockRuns:
    """The limit, and the setting that closes it."""

    @pytest.mark.parametrize("filename", RELATIVE_NAMES)
    def test_it_passes_as_given(self, workspace: Path, filename: str) -> None:
        # A browser server running in another directory would write it there.
        result, ran = _call(FilesystemPolicy(allowed_roots=[workspace]), filename=filename)
        assert result["success"] is True
        assert ran == [filename]

    @pytest.mark.parametrize("filename", RELATIVE_NAMES)
    def test_binding_hands_over_the_path_that_was_checked(
        self, workspace: Path, filename: str
    ) -> None:
        files = FilesystemPolicy(allowed_roots=[workspace], bind_resolved_paths=True)
        result, ran = _call(files, filename=filename)
        assert result["success"] is True
        assert ran == [str(workspace / filename)]

    @pytest.mark.parametrize("bind", [False, True])
    @pytest.mark.parametrize("filename", LEAVES_FROM_INSIDE)
    def test_a_name_that_leaves_the_workspace_is_still_refused(
        self, workspace: Path, filename: str, bind: bool
    ) -> None:
        files = FilesystemPolicy(allowed_roots=[workspace], bind_resolved_paths=bind)
        result, ran = _call(files, filename=filename)
        _assert_path_block(result)
        assert ran == []


@pytest.mark.usefixtures("started_outside")
class TestWithoutAFilesystemPolicyEveryFilenameRuns:
    @pytest.mark.parametrize("filename", OUTSIDE)
    def test_it_reaches_the_tool_as_given(self, filename: str) -> None:
        result, ran = _call(None, filename=filename)
        assert result["success"] is True
        assert ran == [filename]


def _call_named(name: str, allowed_tools: list[str]) -> tuple[Any, list[str]]:
    ran: list[str] = []

    def tool() -> str:
        ran.append(name)
        return "ok"

    tool.__name__ = name
    guarded = Airlock(policy=SecurityPolicy(allowed_tools=allowed_tools), return_dict=True)(tool)
    return guarded(), ran


class TestTheThreeToolsOfferedWithNoFilter:
    """CVE-2026-162819's half: which browser tools the agent may call at all."""

    @pytest.mark.parametrize("name", UNFILTERED_TOOLS)
    def test_an_allowlist_of_read_tools_refuses_them(self, name: str) -> None:
        result, ran = _call_named(name, READ_TOOLS)
        assert result["success"] is False
        assert result["block_reason"] == "policy_violation"
        assert ran == []

    @pytest.mark.parametrize("name", READ_TOOLS)
    def test_the_read_tools_run(self, name: str) -> None:
        result, ran = _call_named(name, READ_TOOLS)
        assert result["success"] is True
        assert ran == [name]

    @pytest.mark.parametrize("name", UNFILTERED_TOOLS)
    def test_a_wildcard_over_the_browser_tools_admits_them(self, name: str) -> None:
        result, ran = _call_named(name, ["browser_*"])
        assert result["success"] is True
        assert ran == [name]


class TestScopeBoundary:
    def test_no_preset_claims_this_cve(self) -> None:
        # The defence is the caller's own workspace; no preset can know it.
        assert CVE not in Path(policy_presets.__file__).read_text(encoding="utf-8")
