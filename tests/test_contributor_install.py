"""The contributor install lines install what CI's ``test`` job installs.

README.md and AGENTS.md said ``pip install -e ".[dev]"`` then ``make test``. On a fresh
Python 3.12 venv that install ran the suite to seven failures (2026-12-25): the stdio
server fixture under ``tests/fixtures/mcp_run/`` and three tests in
``tests/test_argument_role_path_segment_1_3_0.py`` import ``fastmcp``, which only the
``[mcp]`` extra brings. CI's ``test`` job installs ``.[dev,redis,mcp,crypto]``, so it never
saw them. Each line a contributor is told to run must name every extra that job installs,
directly or through an extra that includes it (``[all]``).
"""

from __future__ import annotations

import re
import tomllib
from pathlib import Path
from typing import Any

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
CI = ROOT / ".github" / "workflows" / "ci.yml"

#: Every file that tells a contributor how to install the checkout.
CONTRIBUTOR_DOCS = (
    "README.md",
    "AGENTS.md",
    "CONTRIBUTING.md",
    "CLAUDE.md",
    "docs/getting-started/installation.md",
)

_EDITABLE_INSTALL = re.compile(r'pip install -e "\.\[([^\]]*)\]"')


def _extras_of(text: str) -> list[set[str]]:
    return [
        {part.strip() for part in match.group(1).split(",") if part.strip()}
        for match in _EDITABLE_INSTALL.finditer(text)
    ]


def _optional_dependencies() -> dict[str, list[str]]:
    with (ROOT / "pyproject.toml").open("rb") as handle:
        project: dict[str, Any] = tomllib.load(handle)["project"]
    extras: dict[str, list[str]] = project["optional-dependencies"]
    return extras


def _expanded(extras: set[str]) -> set[str]:
    """``extras`` plus every extra they pull in through ``agent-airlock[...]``."""
    table = _optional_dependencies()
    seen: set[str] = set()
    pending = list(extras)
    while pending:
        name = pending.pop()
        if name in seen:
            continue
        seen.add(name)
        for requirement in table.get(name, []):
            nested = re.match(r"agent-airlock\[([^\]]*)\]", requirement)
            if nested:
                pending.extend(part.strip() for part in nested.group(1).split(","))
    return seen


def _ci_test_extras() -> set[str]:
    workflow = yaml.safe_load(CI.read_text(encoding="utf-8"))
    found = [
        extras
        for step in workflow["jobs"]["test"]["steps"]
        for extras in _extras_of(str(step.get("run", "")))
    ]
    assert len(found) == 1, f"ci.yml's test job has {len(found)} editable installs, not one"
    return found[0]


class TestTheContributorInstallLine:
    def test_ci_installs_the_mcp_extra(self) -> None:
        # The premise: the FastMCP-backed tests fail, rather than skip, without it.
        assert {"dev", "mcp"} <= _ci_test_extras()

    @pytest.mark.parametrize("name", CONTRIBUTOR_DOCS)
    def test_each_line_names_what_ci_installs(self, name: str) -> None:
        lines = [
            extras
            for extras in _extras_of((ROOT / name).read_text(encoding="utf-8"))
            if "dev" in extras
        ]
        assert lines, f"{name} no longer tells a contributor what to install"
        wanted = _ci_test_extras()
        for extras in lines:
            missing = wanted - _expanded(extras)
            assert not missing, (
                f'{name} says pip install -e ".[{",".join(sorted(extras))}]", which leaves out '
                f"{sorted(missing)} that CI's test job installs: the suite fails or skips there"
            )

    def test_all_reaches_every_extra_ci_installs(self) -> None:
        # CONTRIBUTING.md and the installation page say .[dev,all]; that passes only
        # while [all] keeps carrying CI's extras.
        assert _ci_test_extras() - {"dev"} <= _expanded({"all"})
