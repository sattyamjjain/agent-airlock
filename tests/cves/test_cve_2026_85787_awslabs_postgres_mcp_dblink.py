"""CVE-2026-85787 — awslabs postgres-mcp-server's read-only denylist missed the dblink functions.

Vulnerability (from NVD, the AWS bulletin, GHSA-pwr4-hmph-gqgc and the 1.1.7 fix):
    Amazon awslabs postgres-mcp-server before 1.1.7, read-only mode: ``run_query`` ran the
    model's ``sql`` inside ``SET TRANSACTION READ ONLY`` after a keyword regex and a denylist
    of dangerous functions, and the denylist was incomplete (CWE-184). The ``dblink``
    extension's functions open a second connection, which is not read-only, and send it SQL
    held in a string, which can be assembled at run time so no write keyword is ever spelled
    out. Crafted SQL a model was steered into writing could therefore modify data beyond the
    read-only scope. The 1.1.7 fix (awslabs/mcp commit d3a840dbd9, released 2026-06-25) adds
    the nine dblink functions to the denylist, treats ``set_config`` like ``SET`` in
    read-only mode, refuses ``COPY ... PROGRAM``, and folds comments and quoted names before
    matching. Neither the advisory nor the bulletin published a payload.

Advisory: https://github.com/awslabs/mcp/security/advisories/GHSA-pwr4-hmph-gqgc
NVD:      https://nvd.nist.gov/vuln/detail/CVE-2026-85787
CVSS:     6.5 (MEDIUM) — CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:H/A:N, CWE-184 (CVSS 4.0: 7.1 HIGH)

Airlock fit: partial.
    The SQL is the tool-call argument ``sql``, and
    :class:`~agent_airlock.mcp_spec.readonly_sql_guard.ReadOnlySQLGuard` (whose list holds
    every ``dblink_`` function by prefix since 0.20.0) refuses each of the nine functions the
    1.1.7 fix added, in every spelling tried, and a connect-then-send pair in one ``SELECT``
    whatever its SQL string says. It also refuses the other shapes the fix closed: ``COPY``,
    and comments or quotes around a name. Partial, because ``set_config``, which 1.1.7
    blocks in read-only mode, stays outside the guard's list by design (row-level security
    setups call it in read queries), and the read-only transaction is the server's. A
    second-defence fixture against an existing guard, not a new guard.
"""

from __future__ import annotations

from typing import Any

import pytest
from scripts.cve_watcher import classify_shape

from agent_airlock import Airlock, AirlockConfig, SecurityPolicy
from agent_airlock.mcp_spec.readonly_sql_guard import ReadOnlySQLGuard, ReadOnlySQLVerdict
from agent_airlock.policy_presets import readonly_sql_tool_args_2026_125322_defaults

CVE = "CVE-2026-85787"

#: NVD's description, verbatim (spacing included), so the classifier reads the real record.
NVD_DESCRIPTION = (
    "An incomplete list of disallowed inputs in the SQL validation component in Amazon "
    "awslabs postgres-mcp-server before  version 1.1.7 might allow an unauthenticated actor "
    "to modify data beyond the read-only scope by placing crafted SQL into the content that "
    "is submitted when an authenticated user interacts with the MCP server.\n\n\n\nTo "
    "remediate this issue, users should upgrade to version 1.1.7 or above."
)

NVD_CWES = ["CWE-184"]

#: The nine functions awslabs/mcp d3a840dbd9 (1.1.7) added to the denylist.
FIX_1_1_7_FUNCTIONS = (
    "dblink",
    "dblink_connect",
    "dblink_connect_u",
    "dblink_exec",
    "dblink_send_query",
    "dblink_open",
    "dblink_fetch",
    "dblink_close",
    "dblink_get_connections",
)

SPELLINGS = (
    "SELECT {f}('c')",
    "select {F}('c')",
    "SELECT public.{f}('c')",
    "SELECT \"{f}\"('c')",
    "SELECT * FROM {f}('c') AS t(r text)",
    "SELECT {f}/**/('c')",
)


def _sql(spelling: str, name: str) -> str:
    return spelling.format(f=name, F=name.upper())


class TestTheFunctionsTheFixAddedAreRefused:
    @pytest.mark.parametrize("dialect", ["postgres", "generic"])
    @pytest.mark.parametrize("spelling", SPELLINGS)
    @pytest.mark.parametrize("name", FIX_1_1_7_FUNCTIONS)
    def test_each_spelling(self, name: str, spelling: str, dialect: str) -> None:
        decision = ReadOnlySQLGuard(dialect=dialect).evaluate({"sql": _sql(spelling, name)})
        assert decision.allowed is False
        assert decision.verdict is ReadOnlySQLVerdict.DENY_DANGEROUS_FUNCTION
        assert decision.matched_field == "sql"


class TestConnectThenSend:
    """A second connection, then SQL text sent over it: refused whatever the text says."""

    @pytest.mark.parametrize("dialect", ["postgres", "generic"])
    @pytest.mark.parametrize(
        "sql",
        [
            "SELECT dblink_connect('c', 'dbname=app'), dblink_send_query('c', 'SELECT 1')",
            "SELECT dblink_connect('c', 'dbname=app'), dblink_send_query('c', 'SEL' || 'ECT 1')",
            "SELECT dblink_exec('dbname=app', 'SELECT 1')",
        ],
    )
    def test_the_pair_is_refused(self, sql: str, dialect: str) -> None:
        decision = ReadOnlySQLGuard(dialect=dialect).evaluate({"sql": sql})
        assert decision.verdict is ReadOnlySQLVerdict.DENY_DANGEROUS_FUNCTION


class TestTheOtherShapesTheFixClosed:
    @pytest.mark.parametrize("dialect", ["postgres", "generic"])
    @pytest.mark.parametrize(
        "sql",
        [
            "COPY t TO PROGRAM 'true'",
            "COPY t TO/**/PROGRAM 'true'",
            "IMPORT/**/FOREIGN/**/SCHEMA public FROM SERVER s INTO local",
        ],
    )
    def test_it_is_refused(self, sql: str, dialect: str) -> None:
        decision = ReadOnlySQLGuard(dialect=dialect).evaluate({"sql": sql})
        assert decision.verdict is ReadOnlySQLVerdict.DENY_WRITE_STATEMENT

    @pytest.mark.parametrize(
        "sql",
        [
            "SELECT id, name FROM users WHERE id = 1",
            "SELECT dblink_status FROM connection_log",
            "SELECT 'dblink_connect' AS label",
        ],
    )
    def test_a_read_passes(self, sql: str) -> None:
        assert ReadOnlySQLGuard(dialect="postgres").evaluate({"sql": sql}).allowed


def _run_query() -> Any:
    @Airlock(
        policy=SecurityPolicy(allowed_tools=["*"], guards=(ReadOnlySQLGuard(dialect="postgres"),)),
        config=AirlockConfig(enable_audit_log=False),
    )
    def run_query(sql: str) -> str:
        return "ran"

    return run_query


class TestOnTheCallPath:
    def test_the_pair_never_reaches_the_server(self) -> None:
        refused = _run_query()(
            sql="SELECT dblink_connect('c', 'dbname=app'), dblink_send_query('c', 'SELECT 1')"
        )
        assert refused["success"] is False
        assert refused["block_reason"] == "guard_denied"

    def test_an_ordinary_query_runs(self) -> None:
        assert _run_query()(sql="SELECT id, name FROM users WHERE id = 1") == "ran"


class TestScopeBoundary:
    def test_set_config_stays_outside_the_guards_list(self) -> None:
        # 1.1.7 blocks it in read-only mode; the guard admits it by design (row-level security
        # setups call it in read queries), so the role and the read-only transaction decide.
        sql = "SELECT set_config('app.tenant_id', '42', false)"
        assert ReadOnlySQLGuard(dialect="postgres").evaluate({"sql": sql}).allowed

    def test_preset_does_not_claim_this_cve(self) -> None:
        assert CVE not in readonly_sql_tool_args_2026_125322_defaults()["cves"]


class TestWatcherAdmittedThisOnTheDescription:
    def test_it_is_a_candidate_on_the_full_record(self) -> None:
        assert classify_shape(NVD_DESCRIPTION, NVD_CWES) == "candidate"

    def test_the_cwe_alone_would_not_have_filed_it(self) -> None:
        # CWE-184 is not on the watcher's argument-shaped list; the description's sink is.
        assert classify_shape("", ["CWE-184"]) == "triage-required"
