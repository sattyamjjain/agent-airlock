"""0.20.0: ``ReadOnlySQLGuard`` refuses every function its docstring scope names.

The dangerous-function list covers functions that read or write server files or read their
metadata, functions that connect to another server, and functions that run SQL held in a
string argument (the guard does not read inside literals). Since 0.20.0 that is
``pg_stat_file``, ``pg_current_logfile``, adminpack's ``pg_logdir_ls``, ``ts_rewrite``,
tablefunc's ``connectby``, xml2's ``xpath_table``, and every call whose name starts with
``dblink_``, ``pg_ls_``, ``pg_file_``, ``crosstab``, ``run_command_on_`` (Citus) or
``pg_background_``, so a name a later release adds to one of those families is refused
too. Each name is refused in the shapes the other list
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

#: tablefunc's ``crosstab`` family: the predefined functions and the ``crosstabN`` wrappers
#: its documentation has users create.
CROSSTAB_FAMILY = ("crosstab", "crosstab2", "crosstab3", "crosstab4", "crosstab5", "crosstab_hash")

#: Citus's ``run_command_on_*`` functions, as its Manual Query Propagation page names them.
CITUS_FAMILY = (
    "run_command_on_workers",
    "run_command_on_all_nodes",
    "run_command_on_shards",
    "run_command_on_colocated_placements",
)

#: pg_background's functions, as its README names them; the first four take SQL text.
PG_BACKGROUND_FAMILY = (
    "pg_background_launch",
    "pg_background_submit",
    "pg_background_run",
    "pg_background_run_query",
    "pg_background_result",
    "pg_background_detach",
    "pg_background_cancel",
    "pg_background_wait",
    "pg_background_list",
)

#: Functions that run SQL held in a string argument, by name (``query_to_xml``, its two
#: variants and ``ts_stat`` were listed before).
QUERY_TEXT_FUNCTIONS = (
    "query_to_xml",
    "query_to_xmlschema",
    "query_to_xml_and_xmlschema",
    "ts_stat",
    "ts_rewrite",
    "connectby",
    "xpath_table",
)

#: Every name this release refuses that 0.19.3 admitted.
ADDED = (
    "pg_stat_file",
    "pg_current_logfile",
    "pg_logdir_ls",
    "ts_rewrite",
    "connectby",
    "xpath_table",
    *(name for name in DBLINK_FAMILY if name not in ("dblink", "dblink_exec")),
    *(name for name in PG_LS_FAMILY if name != "pg_ls_dir"),
    *PG_FILE_FAMILY,
    *CROSSTAB_FAMILY,
    *CITUS_FAMILY,
    *PG_BACKGROUND_FAMILY,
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

    @pytest.mark.parametrize(
        "name",
        [
            *(*DBLINK_FAMILY, *PG_LS_FAMILY, *PG_FILE_FAMILY, *CROSSTAB_FAMILY),
            *(*CITUS_FAMILY, *PG_BACKGROUND_FAMILY, *QUERY_TEXT_FUNCTIONS),
        ],
    )
    def test_every_member_of_each_family(self, name: str) -> None:
        decision = ReadOnlySQLGuard(dialect="postgres").evaluate({"sql": f"SELECT {name}('x')"})
        assert decision.verdict is V.DENY_DANGEROUS_FUNCTION

    @pytest.mark.parametrize("dialect", ["postgres", "generic"])
    @pytest.mark.parametrize(
        "name",
        [
            *("dblink_next_call", "pg_ls_newdir", "pg_file_copy", "crosstab7"),
            *("run_command_on_new_scope", "pg_background_next_call"),
        ],
    )
    def test_a_name_a_later_release_adds_to_a_family(self, name: str, dialect: str) -> None:
        for shape in SHAPES:
            decision = ReadOnlySQLGuard(dialect=dialect).evaluate({"sql": _sql(shape, name)})
            assert decision.verdict is V.DENY_DANGEROUS_FUNCTION, shape


class TestAQueryTextFunctionIsRefusedWhateverItsText:
    @pytest.mark.parametrize("dialect", ["postgres", "generic"])
    @pytest.mark.parametrize(
        "sql",
        [
            "SELECT ts_rewrite('a & b'::tsquery, 'SELECT t, s FROM aliases')",
            "SELECT ts_rewrite('a & b'::tsquery, 'a'::tsquery, 'c'::tsquery)",
            "SELECT * FROM crosstab('SELECT rowid, attribute, value FROM ct ORDER BY 1, 2')"
            " AS ct(row_name text, category_1 text, category_2 text)",
            "SELECT * FROM crosstab3('SELECT rowid, attribute, value FROM ct ORDER BY 1, 2')",
            "SELECT * FROM connectby('connectby_tree', 'keyid', 'parent_keyid', 'row2', 0)"
            " AS t(keyid text, parent_keyid text, level int)",
            "SELECT * FROM xpath_table('id', 'xml', 'docs', '/doc/title', 'true')"
            " AS t(id int, title text)",
            "SELECT run_command_on_workers('SHOW work_mem')",
            "SELECT * FROM run_command_on_shards('events', 'SELECT count(*) FROM %s')",
            "SELECT * FROM pg_background_run('SELECT 1')",
            "SELECT * FROM pg_background_launch('SELECT 42') AS h",
        ],
    )
    def test_the_call_is_refused(self, sql: str, dialect: str) -> None:
        decision = ReadOnlySQLGuard(dialect=dialect).evaluate({"sql": sql})
        assert decision.verdict is V.DENY_DANGEROUS_FUNCTION


class TestReadsThatStayAdmitted:
    @pytest.mark.parametrize("dialect", ["postgres", "generic"])
    @pytest.mark.parametrize(
        "sql",
        [
            "SELECT dblink_status FROM connection_log",
            "SELECT dblink_status, pg_ls_note, pg_file_label FROM connection_log",
            "SELECT * FROM t ORDER BY pg_ls_rank, pg_file_size",
            "SELECT crosstab_total, ts_rewrite_count FROM report_stats",
            "SELECT run_command_on_total, pg_background_jobs FROM ops_stats",
            "SELECT ts_rank(v, to_tsquery('english', 'a & b')) FROM docs",
            "SELECT to_tsquery('english', 'cat & rat')",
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
        [
            *("pg_stat_file", "dblink_connect", "dblink_get_result", "pg_ls_waldir"),
            *("pg_file_write", "ts_rewrite", "crosstab", "connectby", "xpath_table"),
            *("run_command_on_workers", "pg_background_launch", "pg_background_run"),
        ],
    )
    def test_the_call_never_runs(self, name: str) -> None:
        refused = _run_sql()(sql=f"SELECT {name}('x')")
        assert refused["success"] is False
        assert refused["block_reason"] == "guard_denied"

    def test_an_ordinary_read_runs(self) -> None:
        assert _run_sql()(sql="SELECT * FROM pg_stat_activity") == "ran"
