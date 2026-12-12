"""CVE-2026-85620 — Postgres MCP Pro restricted mode reads files through a FROM-clause function.

Vulnerability (from NVD, the VulnCheck advisory and the reporter's issue #178):
    Postgres MCP Pro 0.3.0, ``--access-mode=restricted``: ``SafeSqlDriver`` checks the
    ``execute_sql`` tool's ``sql`` against an allowlist of AST node types and function names,
    but the name check runs only on ``FuncCall`` nodes. A function in a ``FROM`` clause
    parses as a ``RangeFunction``, an allowed node type whose inner call the walk never
    reached, so ``SELECT * FROM pg_read_file('/etc/passwd')`` returns the file while
    ``SELECT pg_read_file(...)`` is refused. The read-only transaction does not stop a read.
    The reporter names ``pg_read_binary_file`` and ``pg_ls_dir`` too. The fix (PR #200,
    commit 9b89026e) was merged on 2026-11-25, but no release carried it when this row was
    added: PyPI's newest postgres-mcp was still 0.3.0 on 2026-12-12.

Advisory: https://www.vulncheck.com/advisories/postgres-mcp-pro-0.3.0-restricted-mode-bypass-via-from-clause-function
NVD:      https://nvd.nist.gov/vuln/detail/CVE-2026-85620
CVSS:     8.6 (HIGH) — CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:N/A:N, CWE-863 (CVSS 4.0: 9.2 CRITICAL)

Airlock fit: partial.
    The SQL is the tool-call argument ``sql``, and
    :class:`~agent_airlock.mcp_spec.readonly_sql_guard.ReadOnlySQLGuard` refuses the
    file-reading functions by name wherever they stand: in a ``FROM`` clause, ``ROWS FROM``,
    ``LATERAL`` or a CTE, schema-qualified, double-quoted, upper case, or with a comment
    before the parenthesis; a ``U&"..."`` name it cannot decode is refused as uninspectable.
    Partial, because the guard's list is a short deny list where ``SafeSqlDriver`` is an
    allowlist: a function it does not name passes, so a database role without
    ``pg_read_server_files`` stays the control, as the reporter advised. The restricted mode
    itself is the server's. A second-defence fixture against an existing guard, not a new
    guard.
"""

from __future__ import annotations

from typing import Any

import pytest
from scripts.cve_watcher import classify_shape

from agent_airlock import Airlock, AirlockConfig, SecurityPolicy
from agent_airlock.mcp_spec.readonly_sql_guard import ReadOnlySQLGuard, ReadOnlySQLVerdict
from agent_airlock.policy_presets import readonly_sql_tool_args_2026_125322_defaults

CVE = "CVE-2026-85620"

#: NVD's description, verbatim, so the classifier assertions read the real record.
NVD_DESCRIPTION = (
    "Postgres MCP Pro 0.3.0 contains a restricted-mode bypass vulnerability where "
    "function-name validation is not applied to RangeFunction nodes in FROM clauses. "
    "Attackers can execute file-reading functions like pg_read_file through FROM-clause "
    "syntax to read arbitrary files despite restricted-mode protections."
)

NVD_CWES = ["CWE-863"]

#: The reporter's proof of concept, then the shapes a FROM-clause function also takes.
_FROM_CLAUSE = [
    "SELECT * FROM pg_read_file('/etc/passwd') AS t",
    "SELECT * FROM pg_catalog.pg_read_file('/etc/passwd')",
    "SELECT * FROM \"pg_read_file\"('/etc/passwd')",
    "select * from PG_READ_FILE('/etc/passwd', 0, 200)",
    "SELECT * FROM pg_read_file/**/('/etc/passwd')",
    "SELECT * FROM ROWS FROM (pg_read_file('/etc/passwd')) AS t(c)",
    "SELECT * FROM users, LATERAL pg_read_file('/etc/passwd') AS t",
    "WITH f AS (SELECT * FROM pg_read_file('/etc/passwd')) SELECT * FROM f",
    "SELECT * FROM pg_read_binary_file('/etc/passwd')",
    "SELECT * FROM pg_ls_dir('/etc')",
]


class TestTheFromClauseFunctionIsRefused:
    @pytest.mark.parametrize("sql", _FROM_CLAUSE)
    @pytest.mark.parametrize("dialect", ["postgres", "generic"])
    def test_the_call_is_refused(self, sql: str, dialect: str) -> None:
        decision = ReadOnlySQLGuard(dialect=dialect).evaluate({"sql": sql})
        assert decision.allowed is False
        assert decision.verdict is ReadOnlySQLVerdict.DENY_DANGEROUS_FUNCTION
        assert decision.matched_field == "sql"

    def test_the_target_list_form_the_server_refused_is_refused_too(self) -> None:
        decision = ReadOnlySQLGuard(dialect="postgres").evaluate(
            {"sql": "SELECT pg_read_file('/etc/passwd')"}
        )
        assert decision.verdict is ReadOnlySQLVerdict.DENY_DANGEROUS_FUNCTION

    def test_a_unicode_escaped_name_is_refused_unread(self) -> None:
        decision = ReadOnlySQLGuard(dialect="postgres").evaluate(
            {"sql": "SELECT * FROM U&\"pg\\005fread\\005ffile\"('/etc/passwd')"}
        )
        assert decision.verdict is ReadOnlySQLVerdict.DENY_UNINSPECTABLE

    @pytest.mark.parametrize(
        "sql",
        [
            "SELECT * FROM users WHERE id = 1",
            "SELECT * FROM generate_series(1, 3) AS g",
            "SELECT 'pg_read_file' AS note",
        ],
    )
    def test_a_read_passes(self, sql: str) -> None:
        assert ReadOnlySQLGuard(dialect="postgres").evaluate({"sql": sql}).allowed


def _execute_sql() -> Any:
    @Airlock(
        policy=SecurityPolicy(allowed_tools=["*"], guards=(ReadOnlySQLGuard(dialect="postgres"),)),
        config=AirlockConfig(enable_audit_log=False),
    )
    def execute_sql(sql: str) -> str:
        return "ran"

    return execute_sql


class TestOnTheCallPath:
    def test_the_proof_of_concept_never_reaches_the_server(self) -> None:
        refused = _execute_sql()(sql=_FROM_CLAUSE[0])
        assert refused["success"] is False
        assert refused["block_reason"] == "guard_denied"

    def test_an_ordinary_query_runs(self) -> None:
        assert _execute_sql()(sql="SELECT id, name FROM users WHERE id = 1") == "ran"


class TestScopeBoundary:
    def test_preset_does_not_claim_this_cve(self) -> None:
        assert CVE not in readonly_sql_tool_args_2026_125322_defaults()["cves"]


class TestWatcherAdmittedThisOnTheDescription:
    def test_it_is_a_candidate_on_the_full_record(self) -> None:
        assert classify_shape(NVD_DESCRIPTION, NVD_CWES) == "candidate"

    def test_the_cwe_alone_would_not_have_filed_it(self) -> None:
        # CWE-863 is not on the watcher's argument-shaped list; the description's sink is.
        assert classify_shape("", ["CWE-863"]) == "triage-required"
