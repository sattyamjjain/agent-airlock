"""CVE-2026-163505 — ripgrepy: a search pattern that starts with a dash is read as an option.

Vulnerability (from NVD, CNA VulnCheck):
    "ripgrepy before 2.3.0 contains an argument injection vulnerability in Ripgrepy.run() that
    lets attackers inject ripgrep options by supplying a search pattern starting with a dash.
    Attackers controlling the pattern, such as through an agent or MCP grep tool, can pass
    --pre=sh and plant a file to execute commands as the calling process." Fixed in 2.3.0.

Advisory: https://www.vulncheck.com/advisories/ripgrepy-before-2.3.0-argument-injection-via-search-pattern-in-ripgrepy-run
NVD:      https://nvd.nist.gov/vuln/detail/CVE-2026-163505
CVSS:     7.0 (HIGH) — CVSS:3.1/AV:L/AC:H/PR:N/UI:R/S:U/C:H/I:H/A:H, CWE-88

Airlock fit: partial.
    **In scope:** ``Ripgrepy.run()`` at 2.2.0 appends the pattern to ripgrep's argv with no
    ``--`` before it, the "Command / argument injection into a spawn" shape of
    ``docs/cve-triage.md``. ``ToolArgSinkGuard(option_args={"pattern"})`` refuses a pattern whose
    first non-space character is a dash, before the tool runs. No new guard, no preset.

    **Not covered.** The name has to be in ``option_args``: ``shell_args={"pattern"}`` and
    ``screen_all_str_args=True`` both let ``--pre=sh`` run, because it holds no shell syntax and
    ``pattern`` is not a branch or ref name. The setting also refuses a harmless search for
    ``->next``; ``[-]>next`` matches the same text and runs. **Out of scope:** the missing
    ``--``, which is upstream's to fix, and who can plant the file ripgrep would hand to ``sh``.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from scripts.cve_watcher import classify_shape

import agent_airlock.policy_presets as policy_presets
from agent_airlock import Airlock, SecurityPolicy, ToolArgSinkGuard

CVE = "CVE-2026-163505"

NVD_DESCRIPTION = (
    "ripgrepy before 2.3.0 contains an argument injection vulnerability in Ripgrepy.run() that "
    "lets attackers inject ripgrep options by supplying a search pattern starting with a dash. "
    "Attackers controlling the pattern, such as through an agent or MCP grep tool, can pass "
    "--pre=sh and plant a file to execute commands as the calling process."
)

_FIXTURE: dict[str, Any] = json.loads(
    (Path(__file__).parent / "fixtures" / "cve_2026_163505_ripgrepy_pattern.json").read_text(
        encoding="utf-8"
    )
)
DISCLOSED: str = _FIXTURE["payloads"][0]


def _search(pattern: str, guard: ToolArgSinkGuard | None) -> tuple[Any, list[str]]:
    """Call a stub search tool. It starts no ripgrep: it records the pattern it was given."""
    ran: list[str] = []

    @Airlock(policy=SecurityPolicy(allowed_tools=["*"], tool_arg_sink_guard=guard))
    def search(pattern: str) -> str:
        ran.append(pattern)
        return "ok"

    return search(pattern=pattern), ran


class TestAPatternThatStartsWithADash:
    @pytest.mark.parametrize("pattern", _FIXTURE["payloads"] + _FIXTURE["refused_though_harmless"])
    def test_it_is_refused_before_the_tool_runs(self, pattern: str) -> None:
        result, ran = _search(pattern, ToolArgSinkGuard(option_args={"pattern"}))
        assert isinstance(result, dict), f"the call ran and returned {result!r}"
        assert result["success"] is False
        assert result["block_reason"] == "tool_arg_sink"
        assert result["metadata"]["verdict"] == "deny_option_injection"
        assert result["metadata"]["argument"] == "pattern"
        assert ran == []

    @pytest.mark.parametrize("pattern", _FIXTURE["benign"])
    def test_an_ordinary_pattern_runs(self, pattern: str) -> None:
        assert _search(pattern, ToolArgSinkGuard(option_args={"pattern"})) == ("ok", [pattern])


class TestTheNameHasToBeInOptionArgs:
    @pytest.mark.parametrize(
        "guard",
        [
            None,
            ToolArgSinkGuard(shell_args={"pattern"}),
            ToolArgSinkGuard(screen_all_str_args=True),
        ],
        ids=["no-guard", "shell-args", "screen-all"],
    )
    def test_another_setting_lets_it_run(self, guard: ToolArgSinkGuard | None) -> None:
        assert _search(DISCLOSED, guard) == ("ok", [DISCLOSED])


class TestScopeBoundary:
    def test_no_preset_claims_this_cve(self) -> None:
        assert CVE not in Path(policy_presets.__file__).read_text(encoding="utf-8")


class TestTheWatcherWouldFileThis:
    def test_it_is_a_candidate_on_the_full_record(self) -> None:
        assert classify_shape(NVD_DESCRIPTION, ["CWE-88"]) == "candidate"
