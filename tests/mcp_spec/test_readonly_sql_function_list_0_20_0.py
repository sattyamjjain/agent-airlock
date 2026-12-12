"""0.20.0: ``ReadOnlySQLGuard`` refuses every function its docstring scope names.

The dangerous-function list covers functions that read or write server files or read their
metadata, and functions that connect to another server. Since 0.20.0 that is
``pg_stat_file``, ``pg_current_logfile``, adminpack's ``pg_logdir_ls``, and every call whose
name starts with ``dblink_``, ``pg_ls_`` or ``pg_file_``, so a name a later release adds to
one of those families is refused too. Each name is refused in the shapes the other list
tests use: a call, schema-qualified, quoted, in a ``FROM`` clause, ``LATERAL``, in a CTE, after
a comment and in a fragment field. Ordinary reads stay admitted, columns named with one of
the prefixes included, and ``set_config`` and the large-object writers stay outside the list,
as the docstring says.
"""

from __future__ import annotations

from typing import Any

import pytest

from agent_airlock import Airlock, AirlockConfig, SecurityPolicy
from agent_airlock.mcp_spec.readonly_sql_guard import ReadOnlySQLGuard, ReadOnlySQLVerdict

V = ReadOnlySQLVerdict

#: Every ``dblink`` extension function (``dblink`` and ``dblink_exec`` were listed before).
DBLINK_FAMILY = (
    "dblink",
    "dblink_connect",
    "dblink_connect_u",
    "dblink_disconnect",
    "dblink_exec",
    "dblink_open",
    "dblink_fetch",
    "dblink_close",
    "dblink_send_query",
    "dblink_is_busy",
    "dblink_get_result",
    "dblink_get_notify",
    "dblink_cancel_query",
    "dblink_error_message",
    "dblink_get_connections",
    "dblink_get_pkey",
    "dblink_build_sql_insert",
    "dblink_build_sql_delete",
    "dblink_build_sql_update",
)

#: PostgreSQL's server directory listers (``pg_ls_dir`` was listed before).
PG_LS_FAMILY = (
    "pg_ls_dir",
    "pg_ls_logdir",
    "pg_ls_waldir",
    "pg_ls_tmpdir",
    "pg_ls_archive_statusdir",
    "pg_ls_logicalsnapdir",
    "pg_ls_logicalmapdir",
    "pg_ls_replslotdir",
    "pg_ls_summariesdir",
)

#: adminpack's file functions, writers and readers.
PG_FILE_FAMILY = (
    "pg_file_write",
    "pg_file_unlink",
    "pg_file_rename",
    "pg_file_sync",
    "pg_file_read",
    "pg_file_length",
)

#: Every name this release refuses that 0.19.3 admitted.
ADDED = (
    "pg_stat_file",
    "pg_current_logfile",
    "pg_logdir_ls",
    *(name for name in DBLINK_FAMILY if name not in ("dblink", "dblink_exec")),
    *(name for name in PG_LS_FAMILY if name != "pg_ls_dir"),
    *PG_FILE_FAMILY,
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

    @pytest.mark.parametrize("name", [*DBLINK_FAMILY, *PG_LS_FAMILY, *PG_FILE_FAMILY])
    def test_every_member_of_each_family(self, name: str) -> None:
        decision = ReadOnlySQLGuard(dialect="postgres").evaluate({"sql": f"SELECT {name}('x')"})
        assert decision.verdict is V.DENY_DANGEROUS_FUNCTION

    @pytest.mark.parametrize("dialect", ["postgres", "generic"])
    @pytest.mark.parametrize("name", ["dblink_next_call", "pg_ls_newdir", "pg_file_copy"])
    def test_a_name_a_later_release_adds_to_a_family(self, name: str, dialect: str) -> None:
        for shape in SHAPES:
            decision = ReadOnlySQLGuard(dialect=dialect).evaluate({"sql": _sql(shape, name)})
            assert decision.verdict is V.DENY_DANGEROUS_FUNCTION, shape


class TestReadsThatStayAdmitted:
    @pytest.mark.parametrize("dialect", ["postgres", "generic"])
    @pytest.mark.parametrize(
        "sql",
        [
            "SELECT dblink_status FROM connection_log",
            "SELECT dblink_status, pg_ls_note, pg_file_label FROM connection_log",
            "SELECT * FROM t ORDER BY pg_ls_rank, pg_file_size",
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

    @pytest.mark.parametrize(
        "sql",
        ["SELECT lo_put(1, 0, 'x')", "SELECT lo_from_bytea(0, 'x')", "SELECT lo_create(0)"],
    )
    def test_large_object_writers_stay_outside_the_list(self, sql: str) -> None:
        # Rows in the database, not server files: the docstring lists them as uncovered.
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
    @pytest.mark.parametrize(
        "name",
        ["pg_stat_file", "dblink_connect", "dblink_get_result", "pg_ls_waldir", "pg_file_write"],
    )
    def test_the_call_never_runs(self, name: str) -> None:
        refused = _run_sql()(sql=f"SELECT {name}('x')")
        assert refused["success"] is False
        assert refused["block_reason"] == "guard_denied"

    def test_an_ordinary_read_runs(self) -> None:
        assert _run_sql()(sql="SELECT * FROM pg_stat_activity") == "ran"
