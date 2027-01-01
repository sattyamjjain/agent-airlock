"""CVE-2026-163493 — mcp-server-starrocks: ``query_and_plotly_chart`` evaluates ``plotly_expr``.

Vulnerability (from NVD, CNA VulnCheck):
    "StarRocks mcp-server-starrocks before 0.5.0 contains an eval injection vulnerability in the
    query_and_plotly_chart tool that allows attackers to execute code by supplying a crafted
    plotly_expr argument. Attackers can bypass validate_plotly_expr() by passing pandas
    DataFrame.eval by reference in trendline_options, including via prompt injection, to execute
    OS commands as the MCP server user." 0.5.0 removes the tool.

Advisory: https://github.com/StarRocks/mcp-server-starrocks/issues/63
NVD:      https://nvd.nist.gov/vuln/detail/CVE-2026-163493
CVSS:     7.5 (HIGH) — CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:H/I:H/A:H, CWE-95

Airlock fit: partial.
    **In scope:** the code is the tool's own argument, the "Code injection into an interpreter
    sink" shape of ``docs/cve-triage.md``. ``plotly_expr`` is documented as one Plotly Express
    call, and its documented example passes only plain values. A tool that declares that shape
    refuses every expression that names an object, called or not, at strict validation. No new
    guard, no preset.

    **Not covered.** A tool that declares ``plotly_expr: str`` runs the expression, and the
    declared shape also refuses honest charts that pass a list or a dict. **Out of scope:**
    evaluating model-written text at all, which upstream fixed by removing the tool.
    Triage: #861.
"""

from __future__ import annotations

import ast
import json
from pathlib import Path
from typing import Annotated, Any

import pytest
from pydantic import Field
from scripts.cve_watcher import classify_shape

import agent_airlock.policy_presets as policy_presets
from agent_airlock import Airlock

CVE = "CVE-2026-163493"

NVD_DESCRIPTION = (
    "StarRocks mcp-server-starrocks before 0.5.0 contains an eval injection vulnerability in the "
    "query_and_plotly_chart tool that allows attackers to execute code by supplying a crafted "
    "plotly_expr argument. Attackers can bypass validate_plotly_expr() by passing pandas "
    "DataFrame.eval by reference in trendline_options, including via prompt injection, to "
    "execute OS commands as the MCP server user."
)

_FIXTURE: dict[str, Any] = json.loads(
    (Path(__file__).parent / "fixtures" / "cve_2026_163493_starrocks_plotly_expr.json").read_text(
        encoding="utf-8"
    )
)
PAYLOADS = [pytest.param(entry["value"], id=entry["id"]) for entry in _FIXTURE["payloads"]]

# One chart function, the data frame, then keywords whose values are a string without escapes, a
# number, True, False or None. No value can name an object, so there is nothing to hand over.
_VALUE = r"""(?:"[^"\\\r\n]*"|'[^'\\\r\n]*'|-?[0-9]+(?:\.[0-9]+)?|True|False|None)"""
_CHARTS = "scatter|line|bar|area|histogram|box|violin|pie"
ChartCall = Annotated[
    str, Field(pattern=rf"^px\.(?:{_CHARTS})\(df(?:, ?[a-z][a-z_]*={_VALUE})*\)$", max_length=2000)
]


def _chart(plotly_expr: str, *, declared: bool) -> tuple[Any, list[str]]:
    """Call a stub of the tool. It evaluates nothing: it records the expression it was given."""
    ran: list[str] = []

    @Airlock(return_dict=True)
    def declared_shape(plotly_expr: ChartCall) -> str:
        ran.append(plotly_expr)
        return "ok"

    @Airlock(return_dict=True)
    def bare_string(plotly_expr: str) -> str:
        ran.append(plotly_expr)
        return "ok"

    tool = declared_shape if declared else bare_string
    return tool(plotly_expr=plotly_expr), ran


def _upstream_admits(expr: str) -> bool:
    """``validate_plotly_expr()`` at v0.4.0 (server.py:256-315): one ``px.`` call, and no
    ``ast.Call`` inside an argument. An attribute is not a call, so a reference passes."""
    body = ast.parse(expr).body
    if len(body) != 1 or not isinstance(body[0], ast.Expr):
        return False
    call = body[0].value
    if not (
        isinstance(call, ast.Call)
        and isinstance(call.func, ast.Attribute)
        and isinstance(call.func.value, ast.Name)
        and call.func.value.id == "px"
    ):
        return False
    given = [*call.args, *(keyword.value for keyword in call.keywords)]
    return not any(isinstance(node, ast.Call) for value in given for node in ast.walk(value))


class TestTheDeclaredShapeRefusesIt:
    @pytest.mark.parametrize("expr", PAYLOADS)
    def test_a_method_passed_by_reference_is_refused(self, expr: str) -> None:
        assert _upstream_admits(expr), "the payload must be one the upstream check let through"
        result, ran = _chart(expr, declared=True)
        assert result["success"] is False
        assert result["block_reason"] == "validation_error"
        assert ran == []

    @pytest.mark.parametrize("expr", _FIXTURE["refused_by_both"])
    def test_what_upstream_already_refused_is_refused(self, expr: str) -> None:
        assert not _upstream_admits(expr)
        result, ran = _chart(expr, declared=True)
        assert result["block_reason"] == "validation_error"
        assert ran == []

    @pytest.mark.parametrize("expr", _FIXTURE["benign"])
    def test_an_ordinary_chart_runs(self, expr: str) -> None:
        result, ran = _chart(expr, declared=True)
        assert result["success"] is True
        assert ran == [expr]

    @pytest.mark.parametrize("expr", _FIXTURE["benign"])
    def test_an_admitted_expression_names_only_px_and_df(self, expr: str) -> None:
        tree = ast.parse(expr, mode="eval")
        assert {n.id for n in ast.walk(tree) if isinstance(n, ast.Name)} == {"px", "df"}
        assert len([n for n in ast.walk(tree) if isinstance(n, ast.Attribute)]) == 1


class TestDocumentedLimits:
    @pytest.mark.parametrize("expr", PAYLOADS)
    def test_a_bare_string_parameter_runs_it(self, expr: str) -> None:
        result, ran = _chart(expr, declared=False)
        assert result["success"] is True
        assert ran == [expr]

    @pytest.mark.parametrize("expr", _FIXTURE["refused_by_design"])
    def test_a_list_or_dict_value_is_refused_too(self, expr: str) -> None:
        result, ran = _chart(expr, declared=True)
        assert result["block_reason"] == "validation_error"
        assert ran == []


class TestScopeBoundary:
    def test_no_preset_claims_this_cve(self) -> None:
        assert CVE not in Path(policy_presets.__file__).read_text(encoding="utf-8")


class TestWatcherAdmittedThisOnBothSignals:
    """Filed as #861."""

    def test_the_text_alone_files_it(self) -> None:
        assert classify_shape(NVD_DESCRIPTION, []) == "candidate"

    def test_the_cwe_alone_files_it(self) -> None:
        assert classify_shape("", ["CWE-95"]) == "candidate"
