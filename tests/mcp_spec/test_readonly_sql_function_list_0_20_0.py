"""0.20.0: ``ReadOnlySQLGuard`` refuses every function its docstring scope names.

The dangerous-function list covers functions that read server files or their metadata and
functions that connect to another server. Since 0.20.0 that is ``pg_stat_file`` and the
whole ``dblink`` family, not only ``dblink`` and ``dblink_exec``. Each name is refused in the
shapes the other list tests use: a call, schema-qualified, quoted, in a ``FROM`` clause, in a
CTE and in a fragment field. Ordinary reads, including names that only start the same way,
stay admitted, and ``set_config`` stays outside the list, as the docstring says.
"""

from __future__ import annotations

from typing import Any

import pytest

from agent_airlock import Airlock, AirlockConfig, SecurityPolicy
from agent_airlock.mcp_spec.readonly_sql_guard import ReadOnlySQLGuard, ReadOnlySQLVerdict

V = ReadOnlySQLVerdict

#: The names this release adds to the list.
ADDED = (
    "pg_stat_file",
    "dblink_connect",
    "dblink_connect_u",
    "dblink_send_query",
    "dblink_open",
    "dblink_fetch",
    "dblink_close",
    "dblink_get_connections",
)

#: Every ``dblink`` function: the two listed before 0.20.0 and the seven added with them.
DBLINK_FAMILY = frozenset(
    {
        "dblink",
        "dblink_connect",
        "dblink_connect_u",
        "dblink_exec",
        "dblink_send_query",
        "dblink_open",
        "dblink_fetch",
        "dblink_close",
        "dblink_get_connections",
    }
)

SHAPES = (
    "SELECT {f}('x')",
    "select {F}('x')",
    "SELECT public.{f}('x')",
    "SELECT pg_catalog.{f}('x')",
    "SELECT \"{f}\"('x')",
    'SELECT "public"."{f}"(\'x\')',
    "SELECT * FROM {f}('x') AS t(c text)",
    "SELECT * FROM users, LATERAL {f}('x') AS t(c text)",
    "WITH c AS (SELECT {f}('x') AS v) SELECT v FROM c",
    "SELECT {f}/**/('x')",
)


def _sql(shape: str, name: str) -> str:
    return shape.format(f=name, F=name.upper())


class TestEveryAddedNameIsRefused:
    @pytest.mark.parametrize("dialect", ["postgres", "generic"])
    @pytest.mark.parametrize("shape", SHAPES)
    @pytest.mark.parametrize("name", ADDED)
    def test_in_a_statement(self, name: str, shape: str, dialect: str) -> None:
        decision = ReadOnlySQLGuard(dialect=dialect).evaluate({"sql": _sql(shape, name)})
        assert decision.allowed is False
        assert decision.verdict is V.DENY_DANGEROUS_FUNCTION
        assert decision.matched_field == "sql"

    @pytest.mark.parametrize("name", ADDED)
    def test_in_a_fragment(self, name: str) -> None:
        decision = ReadOnlySQLGuard(dialect="postgres").evaluate(
            {"where": f"{name}('x') IS NOT NULL"}
        )
        assert decision.verdict is V.DENY_DANGEROUS_FUNCTION

    def test_the_whole_dblink_family_is_listed(self) -> None:
        guard = ReadOnlySQLGuard(dialect="postgres")
        for name in sorted(DBLINK_FAMILY):
            assert guard.evaluate({"sql": f"SELECT {name}('x')"}).verdict is (
                V.DENY_DANGEROUS_FUNCTION
            ), name


class TestReadsThatStayAdmitted:
    @pytest.mark.parametrize("dialect", ["postgres", "generic"])
    @pytest.mark.parametrize(
        "sql",
        [
            "SELECT dblink_status FROM connection_log",
            "SELECT * FROM pg_stat_activity",
            "SELECT relname, n_live_tup FROM pg_stat_user_tables",
            "SELECT 'dblink_connect' AS label, 'pg_stat_file' AS other",
            "SELECT pg_size_pretty(pg_database_size('app'))",
            "SELECT id, name FROM users WHERE id = 1",
        ],
    )
    def test_it_passes(self, sql: str, dialect: str) -> None:
        assert ReadOnlySQLGuard(dialect=dialect).evaluate({"sql": sql}).allowed

    def test_set_config_stays_outside_the_list(self) -> None:
        # Row-level security setups call it in read queries; the docstring lists it as uncovered.
        sql = "SELECT set_config('app.tenant_id', '42', true)"
        assert ReadOnlySQLGuard(dialect="postgres").evaluate({"sql": sql}).allowed


def _run_sql() -> Any:
    @Airlock(
        policy=SecurityPolicy(allowed_tools=["*"], guards=(ReadOnlySQLGuard(dialect="postgres"),)),
        config=AirlockConfig(enable_audit_log=False),
    )
    def run_sql(sql: str) -> str:
        return "ran"

    return run_sql


class TestOnTheCallPath:
    @pytest.mark.parametrize("name", ["pg_stat_file", "dblink_connect", "dblink_send_query"])
    def test_the_call_never_runs(self, name: str) -> None:
        refused = _run_sql()(sql=f"SELECT {name}('x')")
        assert refused["success"] is False
        assert refused["block_reason"] == "guard_denied"

    def test_an_ordinary_read_runs(self) -> None:
        assert _run_sql()(sql="SELECT * FROM pg_stat_activity") == "ran"
