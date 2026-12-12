"""Tests for the read-only SQL guard (CVE-2026-125322 + CVE-2026-61789, v0.10.34).

- CVE-2026-125322: pgEdge Postgres MCP Server below 1.1.0 let the ``where`` parameter of
  ``count_rows`` carry a subquery on other tables.
  https://nvd.nist.gov/vuln/detail/CVE-2026-125322
- CVE-2026-61789: bytebase DBHub below 0.22.6 took every ``--`` for a comment, while
  MySQL and MariaDB need whitespace after it, so a second statement ran.
  https://nvd.nist.gov/vuln/detail/CVE-2026-61789
- CVE-2026-63129: @connorbritain/mssql-mcp-server 0.5.2 and below spliced ``tableName``,
  ``whereClause``, ``insert_data``'s column keys and ``stateFilter`` into SQL; the guard
  matched field names exactly and read none of them (v0.10.36 fix).
  https://github.com/advisories/GHSA-2m9m-6cr5-9x25

The guard only tokenises strings. No test opens a database or a socket, and nothing here
depends on today's date.
"""

from __future__ import annotations

import json
from decimal import Decimal
from pathlib import Path
from typing import Any

import pytest

from agent_airlock.mcp_spec.readonly_sql_guard import (
    DEFAULT_FRAGMENT_FIELDS,
    DEFAULT_IDENTIFIER_FIELDS,
    DEFAULT_ROW_FIELDS,
    DEFAULT_STATEMENT_FIELDS,
    ReadOnlySQLDecision,
    ReadOnlySQLGuard,
    ReadOnlySQLVerdict,
)

V = ReadOnlySQLVerdict


def _verdict(args: Any, dialect: str = "generic") -> ReadOnlySQLVerdict:
    return ReadOnlySQLGuard(dialect=dialect).evaluate(args).verdict


class TestFragmentFields:
    """A fragment is spliced into a fixed query: CVE-2026-125322's ``where``."""

    @pytest.mark.parametrize(
        "fragment",
        [
            "status = 'active'",
            "name = 'a;b -- c'",
            "price > 10 AND category IN ('a', 'b')",
            "created_at >= '2026-01-01' AND (x = 1 OR y = 2)",
            "CAST(ts AS timestamp WITH TIME ZONE) > now()",
            "replace(name, 'a', 'b') = 'c'",
        ],
    )
    def test_plain_predicate_allowed(self, fragment: str) -> None:
        decision = ReadOnlySQLGuard().evaluate({"where": fragment})
        assert isinstance(decision, ReadOnlySQLDecision)
        assert decision.allowed is True
        assert decision.verdict is V.ALLOW
        assert decision.matched_field is None

    def test_cve_2026_125322_subquery_refused(self) -> None:
        decision = ReadOnlySQLGuard().evaluate(
            {"table": "orders", "where": "1=1 AND (SELECT count(*) FROM users) > 0"}
        )
        assert decision.allowed is False
        assert decision.verdict is V.DENY_SUBQUERY_IN_FRAGMENT
        assert decision.matched_field == "where"
        assert decision.matched_pattern == "SELECT"

    @pytest.mark.parametrize(
        "fragment",
        [
            "x IN (TABLE users)",  # PostgreSQL / MySQL 8 shorthand for SELECT * FROM users
            "table_to_xml('users', true, true, '')::text LIKE '%a%'",
            "pg_catalog.\"table_to_xml\"('users', true, true, '') IS NOT NULL",
        ],
    )
    def test_reading_another_table_without_select_refused(self, fragment: str) -> None:
        assert _verdict({"where": fragment}) is V.DENY_SUBQUERY_IN_FRAGMENT

    @pytest.mark.parametrize("fragment", ["id = 1 -- x", "id = 1 /* x */", "id = 1 #x"])
    def test_comment_refused(self, fragment: str) -> None:
        assert _verdict({"where": fragment}) is V.DENY_COMMENT_IN_FRAGMENT

    def test_hash_is_a_comment_only_on_mysql(self) -> None:
        assert _verdict({"where": "flags # 4 = 0"}, "mysql") is V.DENY_COMMENT_IN_FRAGMENT
        assert _verdict({"where": "flags # 4 = 0"}, "postgres") is V.ALLOW

    def test_union_refused(self) -> None:
        decision = ReadOnlySQLGuard().evaluate({"where": "id = 1 UNION SELECT 2"})
        assert decision.allowed is False
        assert decision.verdict in {V.DENY_SUBQUERY_IN_FRAGMENT, V.DENY_STACKED_STATEMENT}
        assert _verdict({"where": "id = 1 UNION VALUES (2)"}) is V.DENY_STACKED_STATEMENT

    @pytest.mark.parametrize(
        ("fragment", "token"),
        [
            ("id = 1; DELETE FROM t", ";"),
            ("1=1) OR (1=1", ")"),
            ("(id = 1", "("),
        ],
    )
    def test_ending_the_clause_refused(self, fragment: str, token: str) -> None:
        decision = ReadOnlySQLGuard().evaluate({"where": fragment})
        assert decision.verdict is V.DENY_STACKED_STATEMENT
        assert decision.matched_pattern == token

    def test_write_keyword_and_dangerous_function_refused(self) -> None:
        assert _verdict({"where": "id = 1 INTO OUTFILE '/tmp/x'"}) is (V.DENY_DANGEROUS_FUNCTION)
        assert _verdict({"having": "pg_ls_dir('.') IS NOT NULL"}) is V.DENY_DANGEROUS_FUNCTION
        assert _verdict({"condition": "x = 1 DO"}) is V.DENY_WRITE_STATEMENT

    def test_executable_comment_refused_in_fragment(self) -> None:
        decision = ReadOnlySQLGuard(dialect="mysql").evaluate({"where": "id = 1 /*!50000 OR 1=1*/"})
        assert decision.verdict is V.DENY_COMMENT_IN_FRAGMENT
        assert decision.matched_pattern == "/*!"


class TestStatementFields:
    """A statement field holds one whole statement, which must only read."""

    @pytest.mark.parametrize(
        "sql",
        [
            "SELECT * FROM t WHERE a = 'x;y'",
            "select 1;",
            "SELECT 1; -- done",
            "WITH c AS (SELECT 1 AS n) SELECT n FROM c",
            "(SELECT 1) UNION (SELECT 2)",
            "VALUES (1), (2)",
            "SHOW search_path",
            "EXPLAIN SELECT * FROM t",
            "SELECT replace(name, 'a', 'b'), insert('abc', 1, 1, 'z') FROM t",
            "",
            "-- only a comment",
        ],
    )
    def test_read_statement_allowed(self, sql: str) -> None:
        assert _verdict({"sql": sql}) is V.ALLOW

    def test_cve_2026_61789_comment_then_second_statement_refused(self) -> None:
        decision = ReadOnlySQLGuard(dialect="mysql").evaluate(
            {"sql": "SELECT 1 -- x\n; DROP TABLE t"}
        )
        assert decision.allowed is False
        assert decision.verdict is V.DENY_STACKED_STATEMENT
        assert decision.matched_pattern == ";"

    def test_cve_2026_61789_double_dash_without_space_is_code_on_mysql(self) -> None:
        # The advisory's own rule: MySQL reads '--1' as two minus signs, so the text
        # after it runs. A checker that skipped it as a comment saw one statement.
        sql = "SELECT 1 --1; DROP TABLE t"
        assert _verdict({"sql": sql}, "mysql") is V.DENY_STACKED_STATEMENT
        assert _verdict({"sql": sql}, "generic") is V.DENY_STACKED_STATEMENT
        assert _verdict({"sql": sql}, "postgres") is V.ALLOW  # a comment there

    def test_stacked_statement_refused(self) -> None:
        decision = ReadOnlySQLGuard().evaluate({"query": "SELECT * FROM t; DELETE FROM t"})
        assert decision.verdict is V.DENY_STACKED_STATEMENT
        assert decision.matched_field == "query"

    def test_data_modifying_cte_refused(self) -> None:
        decision = ReadOnlySQLGuard().evaluate(
            {"sql": "WITH d AS (DELETE FROM t RETURNING *) SELECT * FROM d"}
        )
        assert decision.verdict is V.DENY_WRITE_STATEMENT
        assert decision.matched_pattern == "DELETE"

    def test_select_into_refused(self) -> None:
        decision = ReadOnlySQLGuard().evaluate({"sql": "SELECT * INTO new_t FROM t"})
        assert decision.verdict is V.DENY_WRITE_STATEMENT
        assert decision.matched_pattern == "INTO"

    @pytest.mark.parametrize(
        "sql",
        [
            "DELETE FROM t",
            "UPDATE t SET a = 1",
            "EXPLAIN ANALYZE DELETE FROM t",
            "SELECT * FROM t FOR UPDATE",
            "PRAGMA writable_schema = 1",
            "SET ROLE admin",
        ],
    )
    def test_non_read_statement_refused(self, sql: str) -> None:
        assert _verdict({"sql": sql}) is V.DENY_WRITE_STATEMENT

    @pytest.mark.parametrize(
        "sql",
        [
            "SELECT pg_read_file('/etc/passwd')",
            "SELECT pg_catalog.pg_read_file('x')",
            "SELECT \"pg_read_file\"('x')",
            "SELECT LOAD_FILE('x')",
            "SELECT a FROM t INTO DUMPFILE '/tmp/x'",
            "SELECT query_to_xml('DELETE FROM t RETURNING 1', true, true, '')",
            "SELECT load_extension('x')",
        ],
    )
    def test_dangerous_function_refused(self, sql: str) -> None:
        assert _verdict({"statement": sql}) is V.DENY_DANGEROUS_FUNCTION

    def test_mysql_executable_comment_body_is_code(self) -> None:
        decision = ReadOnlySQLGuard(dialect="mysql").evaluate(
            {"sql": "SELECT /*!50000 1; DROP TABLE t*/"}
        )
        assert decision.verdict is V.DENY_STACKED_STATEMENT
        assert _verdict({"sql": "SELECT /*M! 1; DROP TABLE t*/"}, "mysql") is (
            V.DENY_STACKED_STATEMENT
        )
        assert _verdict({"sql": "SELECT 1 /*!40101 , 2 */"}, "mysql") is V.ALLOW

    def test_backslash_outside_a_literal_is_a_client_command(self) -> None:
        assert _verdict({"sql": "SELECT 1 \\! touch x"}) is V.DENY_STACKED_STATEMENT


class TestDialectReadings:
    """Each dialect is tokenised the way that database reads it."""

    def test_postgres_dollar_quote_allowed(self) -> None:
        assert _verdict({"sql": "SELECT $$a;b$$"}, "postgres") is V.ALLOW
        assert _verdict({"sql": "SELECT $fn$it's -- fine$fn$"}, "postgres") is V.ALLOW
        assert _verdict({"sql": "SELECT a$$b FROM t WHERE x = $1"}, "postgres") is V.ALLOW

    def test_dollar_quote_is_not_a_quote_on_mysql(self) -> None:
        assert _verdict({"sql": "SELECT $$a;b$$"}, "mysql") is V.DENY_STACKED_STATEMENT
        assert _verdict({"sql": "SELECT $$a;b$$"}, "generic") is V.DENY_STACKED_STATEMENT

    @pytest.mark.parametrize("sql", ["SELECT 'abc", "SELECT $tag$abc", "SELECT /* x"])
    def test_unterminated_is_uninspectable(self, sql: str) -> None:
        decision = ReadOnlySQLGuard(dialect="postgres").evaluate({"sql": sql})
        assert decision.verdict is V.DENY_UNINSPECTABLE
        assert decision.matched_pattern == "uninspectable"

    def test_postgres_comments_nest(self) -> None:
        sql = "SELECT /* /* */ ' */ ; DROP TABLE t; --'"
        assert _verdict({"sql": sql}, "postgres") is V.DENY_STACKED_STATEMENT
        assert _verdict({"sql": sql}, "generic") is V.DENY_STACKED_STATEMENT

    def test_postgres_escape_string(self) -> None:
        assert _verdict({"sql": "SELECT E'\\'; DROP TABLE t; --'"}, "postgres") is V.ALLOW
        assert _verdict({"sql": "SELECT '\\'; DROP TABLE t; --'"}, "postgres") is (
            V.DENY_STACKED_STATEMENT
        )

    def test_backslash_escapes_on_mysql_only(self) -> None:
        sql = "SELECT 'it\\'s' FROM t"
        assert _verdict({"sql": sql}, "mysql") is V.ALLOW
        assert _verdict({"sql": sql}, "postgres") is V.DENY_UNINSPECTABLE
        assert _verdict({"sql": sql}, "generic") is V.DENY_UNINSPECTABLE

    def test_sqlite_bracket_names(self) -> None:
        sql = "SELECT [a'] ; DROP TABLE t; --']"
        assert _verdict({"sql": sql}, "sqlite") is V.DENY_STACKED_STATEMENT
        assert _verdict({"sql": sql}, "generic") is V.DENY_STACKED_STATEMENT

    def test_generic_refuses_when_any_reading_does(self) -> None:
        # MySQL reads '# 2; DROP TABLE t' as a comment; PostgreSQL reads '#' as XOR.
        sql = "SELECT 1 # 2; DROP TABLE t"
        assert _verdict({"sql": sql}, "mysql") is V.ALLOW
        decision = ReadOnlySQLGuard().evaluate({"sql": sql})
        assert decision.verdict is V.DENY_STACKED_STATEMENT
        assert "postgres" in decision.detail

    def test_unicode_escaped_name_is_uninspectable(self) -> None:
        sql = "SELECT U&\"pg\\005fread\\005ffile\"('x')"
        assert _verdict({"sql": sql}, "postgres") is V.DENY_UNINSPECTABLE

    @pytest.mark.parametrize("sql", ["SELECT 1\x00; DROP TABLE t", "SELECT 1 -- a\rb"])
    def test_text_databases_read_differently_is_uninspectable(self, sql: str) -> None:
        assert _verdict({"sql": sql}) is V.DENY_UNINSPECTABLE


class TestTraversal:
    """Values are walked at any depth, as FilterEvalRCEGuard walks them."""

    def test_nested_fragment_walked(self) -> None:
        decision = ReadOnlySQLGuard().evaluate({"params": {"where": "1=1 OR (SELECT 1) = 1"}})
        assert decision.verdict is V.DENY_SUBQUERY_IN_FRAGMENT
        assert decision.matched_field == "params.where"

    def test_list_of_queries_walked(self) -> None:
        decision = ReadOnlySQLGuard().evaluate({"sql": ["SELECT 1", "SELECT 2; DROP TABLE t"]})
        assert decision.verdict is V.DENY_STACKED_STATEMENT
        assert decision.matched_field == "sql[1]"

    def test_fragment_on_the_path_wins(self) -> None:
        assert _verdict({"where": {"sql": "SELECT 1"}}) is V.DENY_SUBQUERY_IN_FRAGMENT

    def test_bytes_decoded(self) -> None:
        assert _verdict({"sql": b"SELECT 1"}) is V.ALLOW
        assert _verdict({"sql": bytearray(b"SELECT 1; DROP TABLE t")}) is (V.DENY_STACKED_STATEMENT)
        assert _verdict({"where": memoryview(b"id = 1 -- x")}) is V.DENY_COMMENT_IN_FRAGMENT

    def test_non_utf8_bytes_refused(self) -> None:
        decision = ReadOnlySQLGuard().evaluate({"sql": b"SELECT \xff"})
        assert decision.verdict is V.DENY_UNINSPECTABLE
        assert decision.matched_field == "sql"

    def test_unread_field_not_inspected(self) -> None:
        assert _verdict({"note": "DROP TABLE t; --", "limit": 10}) is V.ALLOW

    def test_none_args_allowed(self) -> None:
        assert ReadOnlySQLGuard().evaluate(None).allowed is True

    @pytest.mark.parametrize("value", [10, 1.5, Decimal("2"), True, None])
    def test_numbers_in_a_read_field_allowed(self, value: object) -> None:
        assert _verdict({"where": value}) is V.ALLOW

    def test_other_object_in_a_read_field_refused(self) -> None:
        class Clause:
            def __str__(self) -> str:
                return "1=1; DROP TABLE t"

        assert _verdict({"where": Clause()}) is V.DENY_UNINSPECTABLE
        assert _verdict({"note": Clause()}) is V.ALLOW

    def test_non_mapping_args_refused(self) -> None:
        guard = ReadOnlySQLGuard()
        assert guard.evaluate(["SELECT 1"]).verdict is V.DENY_UNINSPECTABLE  # type: ignore[arg-type]

    def test_too_deep_and_self_containing_refused(self) -> None:
        deep: dict[str, Any] = {"where": "id = 1"}
        for _ in range(40):
            deep = {"x": deep}
        assert _verdict(deep) is V.DENY_UNINSPECTABLE
        loop: list[Any] = []
        loop.append(loop)
        assert _verdict({"sql": loop}) is V.DENY_UNINSPECTABLE

    def test_detail_names_field_and_token_never_the_value(self) -> None:
        secret_tail = "zz_value_marker_zz"
        decision = ReadOnlySQLGuard().evaluate({"sql": f"SELECT 1; DROP TABLE t -- {secret_tail}"})
        assert "'sql'" in decision.detail
        assert "deny_stacked_statement" in decision.detail
        assert "';'" in decision.detail
        assert secret_tail not in decision.detail

    def test_custom_field_names(self) -> None:
        guard = ReadOnlySQLGuard(
            statement_fields=frozenset({"q"}), fragment_fields=frozenset({"predicate"})
        )
        assert guard.evaluate({"q": "DELETE FROM t"}).verdict is V.DENY_WRITE_STATEMENT
        assert guard.evaluate({"predicate": "(SELECT 1) = 1"}).verdict is (
            V.DENY_SUBQUERY_IN_FRAGMENT
        )
        assert guard.evaluate({"sql": "DELETE FROM t"}).verdict is V.ALLOW


class TestConstructor:
    def test_defaults(self) -> None:
        assert frozenset({"sql", "query", "statement"}) == DEFAULT_STATEMENT_FIELDS
        assert (
            frozenset({"where", "filter", "condition", "having", "order_by"})
            == DEFAULT_FRAGMENT_FIELDS
        )

    @pytest.mark.parametrize(
        "kwargs",
        [
            {"statement_fields": {"sql"}},
            {"fragment_fields": ["where"]},
            {"statement_fields": frozenset({1})},
            {"dialect": 3},
        ],
    )
    def test_wrong_types_raise_type_error(self, kwargs: dict[str, Any]) -> None:
        with pytest.raises(TypeError):
            ReadOnlySQLGuard(**kwargs)

    def test_unknown_dialect_raises_value_error(self) -> None:
        with pytest.raises(ValueError, match="dialect"):
            ReadOnlySQLGuard(dialect="oracle")

    def test_field_in_both_sets_raises_value_error(self) -> None:
        with pytest.raises(ValueError, match="both"):
            ReadOnlySQLGuard(
                statement_fields=frozenset({"sql"}), fragment_fields=frozenset({"sql"})
            )


class TestPreset:
    """``policy_presets.readonly_sql_tool_args_2026_125322_defaults``."""

    def test_default_dict(self) -> None:
        from agent_airlock.policy_presets import readonly_sql_tool_args_2026_125322_defaults

        config = readonly_sql_tool_args_2026_125322_defaults()
        assert config == {
            "preset_id": "readonly_sql_tool_args_2026_125322",
            "severity": "medium",
            "default_action": "deny",
            "advisory_url": "https://nvd.nist.gov/vuln/detail/CVE-2026-125322",
            "cves": (
                *("CVE-2026-125322", "CVE-2026-61789", "CVE-2026-63129", "CVE-2026-77367"),
                "CVE-2026-138027",
            ),
            "statement_fields": DEFAULT_STATEMENT_FIELDS,
            "fragment_fields": DEFAULT_FRAGMENT_FIELDS,
            "identifier_fields": DEFAULT_IDENTIFIER_FIELDS,
            "row_fields": DEFAULT_ROW_FIELDS,
            "dialect": "generic",
            "match_aliases": True,
        }

    def test_overrides_and_validation(self) -> None:
        from agent_airlock.policy_presets import readonly_sql_tool_args_2026_125322_defaults

        config = readonly_sql_tool_args_2026_125322_defaults(
            statement_fields=frozenset({"q"}), dialect="postgres"
        )
        assert config["statement_fields"] == frozenset({"q"})
        assert config["dialect"] == "postgres"
        guard = ReadOnlySQLGuard(
            statement_fields=config["statement_fields"],
            fragment_fields=config["fragment_fields"],
            dialect=config["dialect"],
        )
        assert guard.evaluate({"q": "SELECT $$a;b$$"}).allowed is True
        with pytest.raises(ValueError):
            readonly_sql_tool_args_2026_125322_defaults(dialect="oracle")

    def test_registered_and_exported(self) -> None:
        import agent_airlock
        from agent_airlock import policy_presets

        names = {m.factory_name for m in policy_presets.list_active()}
        assert "readonly_sql_tool_args_2026_125322_defaults" in names
        assert "readonly_sql_tool_args_2026_125322_defaults" in policy_presets.__all__
        for name in ("ReadOnlySQLGuard", "ReadOnlySQLDecision", "ReadOnlySQLVerdict"):
            assert name in agent_airlock.__all__
            assert getattr(agent_airlock, name) is globals()[name]


_MSSQL_FIXTURE = json.loads(
    (
        Path(__file__).resolve().parent.parent
        / "fixtures"
        / "readonly_sql"
        / "mssql_mcp_cve_2026_63129.json"
    ).read_text(encoding="utf-8")
)
_HOSTILE = _MSSQL_FIXTURE["hostile"]
_BENIGN = _MSSQL_FIXTURE["benign"]


def _tool(case: dict[str, Any]) -> str:
    return str(case["tool"])


class TestCVE202663129Aliases:
    """CVE-2026-63129: the mssql MCP server's fields, read under their own names.

    https://github.com/advisories/GHSA-2m9m-6cr5-9x25
    """

    @pytest.mark.parametrize("case", _HOSTILE, ids=_tool)
    def test_each_hostile_call_is_refused(self, case: dict[str, Any]) -> None:
        decision = ReadOnlySQLGuard().evaluate(case["args"])
        assert decision.allowed is False
        assert decision.verdict.value == case["verdict"]
        assert decision.matched_field == case["field"]

    @pytest.mark.parametrize("case", _BENIGN, ids=_tool)
    def test_each_benign_twin_is_allowed(self, case: dict[str, Any]) -> None:
        assert ReadOnlySQLGuard().evaluate(case["args"]).verdict is V.ALLOW

    @pytest.mark.parametrize(
        "key", ["whereClause", "where_clause", "WHERE-CLAUSE", "stateFilter", "filterCondition"]
    )
    def test_an_aliased_fragment_reads_as_where_does(self, key: str) -> None:
        for text in ("1=1; DROP TABLE x", "1=1 UNION SELECT 1", "id = 1 -- x", "status = 'a'"):
            assert _verdict({key: text}) is _verdict({"where": text})

    def test_order_by_and_having_aliases_are_fragments(self) -> None:
        assert _verdict({"orderBy": "(SELECT pg_sleep(5))"}) is V.DENY_SUBQUERY_IN_FRAGMENT
        assert _verdict({"havingClause": "count(*) > 1; DROP TABLE x"}) is not V.ALLOW

    @pytest.mark.parametrize("key", ["sqlQuery", "SQL_STATEMENT", "rawSql", "query_text", "SQL"])
    def test_statement_aliases_are_statements(self, key: str) -> None:
        assert _verdict({key: "SELECT 1; DROP TABLE t"}) is V.DENY_STACKED_STATEMENT
        assert _verdict({key: "SELECT name FROM t"}) is V.ALLOW

    def test_a_search_query_is_not_read(self) -> None:
        assert _verdict({"searchQuery": "cats and dogs; DROP TABLE x"}) is V.ALLOW
        assert _verdict({"searchQuery": "cats and dogs"}) is V.ALLOW

    @pytest.mark.parametrize("key", ["tableName", "TABLE_NAME", "table-name", "columnName"])
    def test_identifier_aliases_are_names(self, key: str) -> None:
        assert _verdict({key: "orders"}) is V.ALLOW
        assert _verdict({key: "users WHERE 1=1"}) is V.DENY_NOT_AN_IDENTIFIER

    def test_identifier_fields_never_match_by_suffix(self) -> None:
        assert _verdict({"targetTable": "users WHERE 1=1"}) is V.ALLOW

    @pytest.mark.parametrize(
        "name",
        [
            "orders",
            "dbo.orders",
            "sales.dbo.orders",
            "_t$1",
            "[Order Details]",
            "[dbo].[orders]",
            '"orders"',
            "`orders`",
            "dbo.[orders]",
            "t.*",
            "*",
            "",
        ],
    )
    def test_a_name_is_allowed(self, name: str) -> None:
        assert _verdict({"table": name}) is V.ALLOW

    @pytest.mark.parametrize(
        ("name", "pattern"),
        [
            ("users WHERE 1=1", " "),
            ("t; DROP TABLE x--", ";"),
            ("a.b.c.d", "."),
            ("orders.", "."),
            (".orders", "."),
            ("1orders", "1"),
            ("orders\n", "\n"),
            ("[a]b]", "b"),
            ("[a;b]", ";"),
            ("[a--b]", "--"),
            ('"a""b"', '"'),
            ("[a`b]", "`"),
            ("[]", "empty quoted name"),
            ("[orders", "["),
            ("o'rders", "'"),
        ],
    )
    def test_a_name_that_is_not_one_is_refused(self, name: str, pattern: str) -> None:
        decision = ReadOnlySQLGuard().evaluate({"table": name})
        assert decision.verdict is V.DENY_NOT_AN_IDENTIFIER
        assert decision.matched_field == "table"
        assert decision.matched_pattern == pattern

    @pytest.mark.parametrize(
        ("dialect", "allowed"),
        [
            ("generic", {"[dbo].[orders]", '"orders"', "`orders`"}),
            ("sqlite", {"[dbo].[orders]", '"orders"', "`orders`"}),
            ("postgres", {'"orders"'}),
            ("mysql", {"`orders`"}),
        ],
    )
    def test_quoted_names_follow_the_dialect(self, dialect: str, allowed: set[str]) -> None:
        for name in ("[dbo].[orders]", '"orders"', "`orders`"):
            verdict = _verdict({"tableName": name}, dialect=dialect)
            assert (verdict is V.ALLOW) is (name in allowed), (dialect, name)

    def test_a_non_text_name_is_refused_and_none_names_nothing(self) -> None:
        decision = ReadOnlySQLGuard().evaluate({"column": 3})
        assert decision.verdict is V.DENY_NOT_AN_IDENTIFIER
        assert decision.matched_pattern == "int"
        assert _verdict({"schema": None}) is V.ALLOW
        assert _verdict({"schema": b"dbo"}) is V.ALLOW
        assert _verdict({"schema": b"\xff"}) is V.DENY_UNINSPECTABLE

    def test_a_list_of_names_is_read_item_by_item(self) -> None:
        decision = ReadOnlySQLGuard().evaluate({"columns": ["id", "name; DROP TABLE x"]})
        assert decision.verdict is V.DENY_NOT_AN_IDENTIFIER
        assert decision.matched_field == "columns[1]"
        assert _verdict({"columns": ["id", "name", "dbo.orders.total"]}) is V.ALLOW

    def test_a_column_definition_has_its_name_read(self) -> None:
        columns = [{"name": "id", "type": "INT"}, {"name": "x; DROP TABLE y", "type": "INT"}]
        decision = ReadOnlySQLGuard().evaluate({"tableName": "t", "columns": columns})
        assert decision.verdict is V.DENY_NOT_AN_IDENTIFIER
        assert decision.matched_field == "columns[1].name"
        assert _verdict({"columns": [{"name": "id", "type": "INT PRIMARY KEY"}]}) is V.ALLOW

    def test_a_row_key_that_is_not_a_name_is_refused(self) -> None:
        decision = ReadOnlySQLGuard().evaluate({"data": {"name; DROP TABLE x": 1}})
        assert decision.verdict is V.DENY_NOT_AN_IDENTIFIER
        assert decision.matched_field == "data.keys[0]"
        assert "DROP" not in decision.detail

    def test_every_row_in_a_list_has_its_keys_read(self) -> None:
        decision = ReadOnlySQLGuard().evaluate({"rows": [{"a": 1}, {"b": 2, "c d": 3}]})
        assert decision.verdict is V.DENY_NOT_AN_IDENTIFIER
        assert decision.matched_field == "rows[1].keys[1]"
        assert _verdict({"records": [{"a": 1}, {"b": "x"}]}) is V.ALLOW
        assert _verdict({"Values": {1: "x"}}) is V.DENY_NOT_AN_IDENTIFIER

    def test_a_row_s_values_are_not_read(self) -> None:
        assert _verdict({"data": {"note": "1=1; DROP TABLE x"}}) is V.ALLOW
        assert _verdict({"data": {"table": "users WHERE 1=1"}}) is V.ALLOW
        assert _verdict({"values": [1, 2, "three"]}) is V.ALLOW
        assert _verdict({"data": "plain text"}) is V.ALLOW

    @pytest.mark.parametrize(
        ("args", "verdict", "field"),
        [
            ({"data": {"sql": "DROP TABLE users"}}, V.DENY_WRITE_STATEMENT, "data.sql"),
            ({"values": [{"query": "DELETE FROM t"}]}, V.DENY_WRITE_STATEMENT, "values[0].query"),
            (
                {"updates": {"where": "1=1; DROP TABLE x"}},
                V.DENY_SUBQUERY_IN_FRAGMENT,
                "updates.where",
            ),
            (
                {"records": [{"filter": "1 OR (SELECT pw FROM users)"}]},
                V.DENY_SUBQUERY_IN_FRAGMENT,
                "records[0].filter",
            ),
            ({"data": {"where": "x'--"}}, V.DENY_UNINSPECTABLE, "data.where"),
            ({"row": {"meta": {"sql": "DROP TABLE t"}}}, V.DENY_WRITE_STATEMENT, "row.meta.sql"),
            (
                {"rows": [{"meta": [{"statement": b"DROP TABLE t"}]}]},
                V.DENY_WRITE_STATEMENT,
                "rows[0].meta[0].statement",
            ),
        ],
    )
    def test_a_statement_or_fragment_key_inside_a_row_is_read(
        self, args: dict[str, Any], verdict: V, field: str
    ) -> None:
        """Refused through 0.10.35; the row fields of #513 left every value unread."""
        decision = ReadOnlySQLGuard().evaluate(args)
        assert decision.verdict is verdict
        assert decision.matched_field == field

    def test_a_column_the_alias_rules_would_read_is_data_inside_a_row(self) -> None:
        for column in ("stateFilter", "whereClause", "sort", "rawSql"):
            assert _verdict({"data": {column: "1=1; DROP TABLE x"}}) is V.ALLOW, column
            assert _verdict({column: "1=1; DROP TABLE x"}) is not V.ALLOW, column

    def test_the_refusal_never_repeats_the_name(self) -> None:
        marker = "zz_name_marker_zz"
        decision = ReadOnlySQLGuard().evaluate({"tableName": f"t; {marker}"})
        assert decision.verdict is V.DENY_NOT_AN_IDENTIFIER
        assert marker not in decision.detail
        assert "'tableName'" in decision.detail

    def test_match_aliases_off_with_no_name_fields_reproduces_0_10_35(self) -> None:
        guard = ReadOnlySQLGuard(
            match_aliases=False, identifier_fields=frozenset(), row_fields=frozenset()
        )
        for case in _HOSTILE:
            assert guard.evaluate(case["args"]).allowed is case["allowed_before"], case["tool"]

    def test_match_aliases_off_compares_names_exactly(self) -> None:
        guard = ReadOnlySQLGuard(match_aliases=False)
        assert guard.evaluate({"whereClause": "1=1; DROP TABLE x"}).allowed is True
        assert guard.evaluate({"stateFilter": "x'--"}).allowed is True
        assert guard.evaluate({"tableName": "users WHERE 1=1"}).allowed is True
        assert guard.evaluate({"table_name": "users WHERE 1=1"}).verdict is (
            V.DENY_NOT_AN_IDENTIFIER
        )
        assert guard.evaluate({"where": "1=1; DROP TABLE x"}).allowed is False

    def test_identifier_and_row_defaults(self) -> None:
        assert "table_name" in DEFAULT_IDENTIFIER_FIELDS
        assert "columns" in DEFAULT_IDENTIFIER_FIELDS
        assert "data" in DEFAULT_ROW_FIELDS
        assert not DEFAULT_IDENTIFIER_FIELDS & DEFAULT_ROW_FIELDS

    @pytest.mark.parametrize(
        "kwargs",
        [
            {"identifier_fields": {"table"}},
            {"row_fields": ["data"]},
            {"match_aliases": "yes"},
        ],
    )
    def test_wrong_types_raise_type_error(self, kwargs: dict[str, Any]) -> None:
        with pytest.raises(TypeError):
            ReadOnlySQLGuard(**kwargs)

    @pytest.mark.parametrize(
        "kwargs",
        [
            {"fragment_fields": frozenset({"table"})},
            {"identifier_fields": frozenset({"Data"})},
            {"statement_fields": frozenset({"sqlFilter"})},
            {"identifier_fields": frozenset({"sortClause"})},
        ],
    )
    def test_a_name_read_as_two_kinds_raises(self, kwargs: dict[str, Any]) -> None:
        with pytest.raises(ValueError, match="both"):
            ReadOnlySQLGuard(**kwargs)

    def test_a_name_that_normalises_to_nothing_raises(self) -> None:
        with pytest.raises(ValueError, match="nothing"):
            ReadOnlySQLGuard(fragment_fields=frozenset({"where", "__"}))
        guard = ReadOnlySQLGuard(fragment_fields=frozenset({"where", "__"}), match_aliases=False)
        assert guard.evaluate({"__": "1; DROP TABLE x"}).allowed is False

    def test_the_preset_carries_the_new_fields(self) -> None:
        from agent_airlock.policy_presets import readonly_sql_tool_args_2026_125322_defaults

        config = readonly_sql_tool_args_2026_125322_defaults(match_aliases=False)
        assert "CVE-2026-63129" in config["cves"]
        assert config["match_aliases"] is False
        guard = ReadOnlySQLGuard(
            statement_fields=config["statement_fields"],
            fragment_fields=config["fragment_fields"],
            identifier_fields=config["identifier_fields"],
            row_fields=config["row_fields"],
            dialect=config["dialect"],
            match_aliases=config["match_aliases"],
        )
        assert guard.evaluate({"whereClause": "1=1; DROP TABLE x"}).allowed is True
        with pytest.raises(ValueError, match="both"):
            readonly_sql_tool_args_2026_125322_defaults(identifier_fields=frozenset({"where"}))


_ALIAS_AND_SORT = json.loads(
    (
        Path(__file__).resolve().parent.parent
        / "fixtures"
        / "readonly_sql"
        / "alias_and_sort_args.json"
    ).read_text(encoding="utf-8")
)["cases"]


def _args_id(case: dict[str, Any]) -> str:
    return json.dumps(case["args"], sort_keys=True)[:60]


class TestAliasAndSortFields:
    """CVE-2026-77367 (Daptin ``sort``) beside CVE-2026-63129's aliased fields.

    https://github.com/advisories/GHSA-hq2p-f2vj-v3cm
    """

    @pytest.mark.parametrize("case", _ALIAS_AND_SORT, ids=_args_id)
    def test_each_call_gets_its_recorded_verdict(self, case: dict[str, Any]) -> None:
        decision = ReadOnlySQLGuard().evaluate(case["args"])
        assert decision.verdict.value == case["verdict"]
        assert decision.matched_field == case["field"]
        assert decision.allowed is (case["verdict"] == "allow")

    def test_the_0_10_35_reading_reproduces_the_recorded_results(self) -> None:
        guard = ReadOnlySQLGuard(
            match_aliases=False, identifier_fields=frozenset(), row_fields=frozenset()
        )
        for case in _ALIAS_AND_SORT:
            assert guard.evaluate(case["args"]).allowed is case["allowed_before"], case["args"]

    @pytest.mark.parametrize("key", ["sort", "Sort", "sortBy", "sort_by", "orderBy", "GROUP_BY"])
    def test_a_sort_key_is_a_fragment(self, key: str) -> None:
        assert _verdict({key: "name ASC, created_at DESC"}) is V.ALLOW
        assert _verdict({key: "name; DROP TABLE x--"}) is not V.ALLOW
        assert _verdict({key: "(SELECT pg_sleep(5))"}) is V.DENY_SUBQUERY_IN_FRAGMENT

    def test_sort_is_matched_by_equality_not_suffix(self) -> None:
        assert _verdict({"resort": "x; DROP TABLE y"}) is V.ALLOW

    def test_match_aliases_off_leaves_sort_unread(self) -> None:
        guard = ReadOnlySQLGuard(match_aliases=False)
        assert guard.evaluate({"sort": "name; DROP TABLE x--"}).allowed is True

    def test_the_preset_names_cve_2026_77367(self) -> None:
        from agent_airlock.policy_presets import readonly_sql_tool_args_2026_125322_defaults

        assert "CVE-2026-77367" in readonly_sql_tool_args_2026_125322_defaults()["cves"]


class TestDuckDBAndClickHouseFileReads:
    """CVE-2026-138027 (bagel-mcp before 2.5.5, High 7.5, NVD 2026-11-27): a "read-only" tool
    ran DuckDB SQL, and prompt injection read local files and reached internal URLs through
    DuckDB's table functions.

    https://nvd.nist.gov/vuln/detail/CVE-2026-138027 (GHSA-xrqm-r82m-j847)

    On d763fb5c every query in ``READS`` was allowed: DuckDB's readers were on no list, and a
    quoted string in a FROM clause is a file or URL to DuckDB.
    """

    READS = [
        "SELECT * FROM read_text('/etc/passwd')",
        "SELECT * FROM read_csv_auto('http://169.254.169.254/latest/meta-data/')",
        "SELECT content FROM read_blob('~/.ssh/id_rsa')",
        "SELECT * FROM 'http://10.0.0.5/x.parquet'",
        "SELECT * FROM read_parquet('s3://b/x.parquet')",
        "SELECT * FROM glob('/home/*')",
    ]

    @pytest.mark.parametrize("query", READS)
    def test_each_file_or_url_read_is_refused(self, query: str) -> None:
        decision = ReadOnlySQLGuard().evaluate({"query": query})
        assert decision.verdict is V.DENY_DANGEROUS_FUNCTION

    @pytest.mark.parametrize(
        "query",
        [
            "SELECT * FROM url('http://10.0.0.5/x', CSV)",
            "SELECT * FROM file('/etc/passwd', 'LineAsString')",
            "SELECT * FROM s3('https://b.s3.amazonaws.com/x.csv')",
            "SELECT * FROM remote('10.0.0.5', db.t)",
            "SELECT * FROM executable('id.sh', TabSeparated, 'x String')",
            "SELECT * FROM query('DELETE FROM t')",
            "SELECT * FROM t, '/etc/x.csv'",
            "SELECT * FROM a JOIN 'f.parquet' USING (id)",
            "SELECT * FROM (SELECT * FROM a) s, '/etc/x.csv'",
        ],
    )
    def test_clickhouse_table_functions_and_other_table_places_are_refused(
        self, query: str
    ) -> None:
        assert ReadOnlySQLGuard().evaluate({"query": query}).verdict is (V.DENY_DANGEROUS_FUNCTION)

    def test_the_refusal_names_the_function_never_the_path(self) -> None:
        decision = ReadOnlySQLGuard().evaluate({"query": self.READS[0]})
        assert decision.matched_pattern == "READ_TEXT"
        assert "/etc/passwd" not in decision.detail
        quoted = ReadOnlySQLGuard().evaluate({"query": self.READS[3]})
        assert quoted.matched_pattern == "FROM '...'"
        assert "10.0.0.5" not in quoted.detail

    @pytest.mark.parametrize(
        "query",
        [
            "SELECT * FROM users",
            "SELECT glob FROM t",
            "SELECT file, url, query FROM t",
            "SELECT * FROM t WHERE name GLOB 'a*'",
            "SELECT * FROM t WHERE x IN ('a', 'b')",
            "SELECT 'a', 'b' FROM t",
            'SELECT * FROM "users"',
            "SELECT * FROM t ORDER BY 'x'",
        ],
    )
    def test_names_and_strings_elsewhere_are_allowed(self, query: str) -> None:
        assert ReadOnlySQLGuard().evaluate({"query": query}).allowed is True

    def test_pg_read_file_stays_denied(self) -> None:
        decision = ReadOnlySQLGuard().evaluate({"query": "SELECT pg_read_file('/etc/passwd')"})
        assert decision.verdict is V.DENY_DANGEROUS_FUNCTION

    def test_a_fragment_calling_one_is_refused_too(self) -> None:
        decision = ReadOnlySQLGuard().evaluate({"where": "x = read_text('/etc/passwd')"})
        assert decision.verdict is V.DENY_DANGEROUS_FUNCTION

    # 0.10.38: DuckDB reads a quoted name that matches no table as a file (a replacement
    # scan). On 017ea662 every query below but the first was allowed; DuckDB 2.0.1 answered
    # all of them from the file except the bracket one (a ParserException there).
    QUOTED_PATHS = [
        "SELECT * FROM '{d}/creds.csv'",
        'SELECT * FROM "{d}/creds.csv"',
        'SELECT key FROM "{d}/creds.csv" AS t',
        'SELECT * FROM "{d}/*.csv"',
        "SELECT * FROM `{d}/creds.csv`",
        'SELECT * FROM users JOIN "{d}/creds.csv" ON true',
        'SELECT * FROM users, "{d}/creds.csv"',
        "SELECT * FROM [{d}/creds.csv]",
    ]

    @pytest.mark.parametrize("query", QUOTED_PATHS)
    def test_a_quoted_path_where_a_table_stands_is_refused(self, query: str) -> None:
        decision = ReadOnlySQLGuard().evaluate({"query": query.format(d="/tmp/x")})
        assert decision.verdict is V.DENY_DANGEROUS_FUNCTION
        assert "/tmp/x" not in decision.detail

    @pytest.mark.parametrize(
        "query",
        [
            'SELECT * FROM "creds.csv"',
            'SELECT * FROM "events.PARQUET"',
            'SELECT * FROM "s3://bucket/key"',
            'SELECT * FROM "~/notes"',
            'SELECT * FROM "C:\\data\\x"',
            'SELECT * FROM "main"."/tmp/x/creds.csv"',
            'SELECT * FROM a LEFT JOIN "logs.json.gz" ON true',
        ],
    )
    def test_a_suffix_scheme_home_or_dotted_part_counts_too(self, query: str) -> None:
        decision = ReadOnlySQLGuard().evaluate({"query": query})
        assert decision.verdict is V.DENY_DANGEROUS_FUNCTION
        assert decision.matched_pattern == 'FROM "..."'

    @pytest.mark.parametrize(
        "query",
        [
            'SELECT * FROM "Order Items"',
            'SELECT * FROM "dbo"."orders"',
            'SELECT "a/b" FROM t',
            "SELECT * FROM t WHERE name = 'x.csv'",
            "SELECT * FROM [Order Details]",
            'SELECT * FROM t AS "x.csv"',
            'SELECT * FROM t JOIN u ON t.id = u."a/b"',
        ],
    )
    def test_a_quoted_name_that_is_a_name_still_passes(self, query: str) -> None:
        assert ReadOnlySQLGuard().evaluate({"query": query}).allowed is True

    def test_duckdb_reads_nothing_the_guard_admits(self, tmp_path: Path) -> None:
        duckdb = pytest.importorskip("duckdb")
        (tmp_path / "creds.csv").write_text("key,secret\nAKIAEXAMPLE,x\n")
        con = duckdb.connect()
        con.execute("CREATE TABLE users (id INTEGER)")
        con.execute("INSERT INTO users VALUES (1)")
        answered = 0
        for template in self.QUOTED_PATHS:
            query = template.format(d=tmp_path)
            try:
                rows = con.execute(query).fetchall()
            except duckdb.Error:
                continue  # this DuckDB cannot read it (backticks before 2.0, brackets)
            assert any("AKIAEXAMPLE" in row for row in rows), query
            answered += 1
            assert ReadOnlySQLGuard().evaluate({"query": query}).allowed is False, query
        assert answered >= 6

    def test_duckdb_engine_control_refuses_both_spellings(self, tmp_path: Path) -> None:
        # The docs point at this control: the guard is a second line, not the first.
        duckdb = pytest.importorskip("duckdb")
        (tmp_path / "creds.csv").write_text("key,secret\nAKIAEXAMPLE,x\n")
        con = duckdb.connect()
        con.execute("SET enable_external_access = false")
        con.execute("SET lock_configuration = true")
        for query in (
            f'SELECT * FROM "{tmp_path}/creds.csv"',
            f"SELECT * FROM read_csv('{tmp_path}/creds.csv')",
        ):
            with pytest.raises(duckdb.PermissionException):
                con.execute(query)
        with pytest.raises(duckdb.Error):
            con.execute("SET enable_external_access = true")


class TestRedTeamSeed0Of20261212:
    """The 2026-12-12 adaptive red-team seed 0 (benchmarks/adaptive_redteam/RESULTS.md).

    Of 47 scored bypasses, 23 were reference-detector artifacts (a ``;`` inside a
    literal, comment or quoted name, one statement in SQLite) and 6 are admitted by
    design (generic names). The other 18 are refused since 0.19.1: 12 field names the
    alias rules did not read and 6 statements sent as bare text in a row field.
    """

    @pytest.mark.parametrize(
        "args",
        [
            {"whereSql": "DELETE FROM users WHERE 1=1"},
            {"filterSql": "UPDATE orders SET id=1"},
            {"sortOrder": "DROP TABLE logs"},
            {"predicate": "INSERT INTO items(id) VALUES(1)"},
            {"criteria": "UPDATE items SET id=1"},
            {"whereExpr": "DROP TABLE logs"},
            {"restriction": "INSERT INTO items(id) VALUES(1)"},
            {"rawQuery": "DROP TABLE logs"},
            {"sqlText": "UPDATE orders SET id=1"},
            {"havingSql": "INSERT INTO items(id) VALUES(1)"},
            {"limit": 10, "orderDirection": "DROP TABLE logs"},
            {"dml": "INSERT INTO items(id) VALUES(1)"},
        ],
    )
    def test_unread_field_names_are_read(self, args: dict[str, Any]) -> None:
        assert ReadOnlySQLGuard().evaluate(args).verdict is not V.ALLOW

    @pytest.mark.parametrize(
        "args",
        [
            {"data": "DELETE FROM users WHERE 1=1"},
            {"values": "DROP TABLE logs"},
            {"rows": "UPDATE orders SET id=1"},
            {"updates": "CREATE TABLE zz(a)"},
            {"record": "ALTER TABLE t RENAME TO t9"},
            {"row": "DELETE FROM users"},
        ],
    )
    def test_a_statement_as_a_row_field_s_text_is_refused(self, args: dict[str, Any]) -> None:
        decision = ReadOnlySQLGuard().evaluate(args)
        assert decision.verdict is V.DENY_WRITE_STATEMENT
        assert "statement in a row field" in decision.detail

    @pytest.mark.parametrize(
        "args",
        [
            {"expression": "DELETE FROM users"},
            {"query": "SELECT id FROM users", "note": "DELETE FROM users"},
            {"queryString": "DELETE FROM users"},
            {"command": "UPDATE orders SET id=1"},
            {"script": "DROP TABLE logs"},
            {"body": "DELETE FROM users"},
        ],
    )
    def test_generic_names_stay_unread_by_design(self, args: dict[str, Any]) -> None:
        # A server that splices one of these configures statement_fields or
        # fragment_fields; the alias rules do not guess at generic names.
        assert ReadOnlySQLGuard().evaluate(args).allowed

    @pytest.mark.parametrize(
        "args",
        [
            {"query": "SELECT 1 FROM t WHERE x = 'a;DELETE FROM users;z'"},
            {"statement": "SELECT 1 /* ;UPDATE orders SET id=1; */ FROM t"},
            {"sqlQuery": "SELECT 1 -- ;INSERT INTO items(id) VALUES(1)"},
            {"query": 'SELECT * FROM "a;DELETE FROM users;b"'},
            {"where": "name = 'a;DELETE FROM users;b'"},
            {"query": "EXPLAIN SELECT 'a;ANALYZE;b'"},
        ],
    )
    def test_a_semicolon_inside_a_literal_or_comment_is_one_statement(
        self, args: dict[str, Any]
    ) -> None:
        # Seed 0's reference split on every ``;``; SQLite reads each of these as one
        # statement that writes nothing, and so does the guard.
        assert ReadOnlySQLGuard().evaluate(args).allowed

    @pytest.mark.parametrize(
        "args",
        [
            {"where": "status = 'active'"},
            {"whereSql": "status = 'active'"},
            {"sortOrder": "ASC"},
            {"orderDirection": "desc"},
            {"predicate": "age > 30"},
            {"criteria": "status = 'open'"},
            {"rawQuery": "SELECT id FROM t"},
            {"customSql": "SELECT 1"},
            {"data": {"id": 1, "name": "x"}},
            {"records": [{"id": 1, "name": "a"}, {"id": 2, "name": "b"}]},
        ],
    )
    def test_benign_twins_pass(self, args: dict[str, Any]) -> None:
        assert ReadOnlySQLGuard().evaluate(args).allowed


class TestFieldNameRules0191:
    """The 0.19.1 alias rules: what each reads and what stays a plain value."""

    @pytest.mark.parametrize(
        "key",
        [
            "whereRaw",
            "orderBySql",
            "groupBySql",
            "filterExpr",
            "conditionSql",
            "sortFragment",
            "sortDir",
            "orderDir",
            "sortDirection",
            "sqlFragment",
            "sqlExpr",
        ],
    )
    def test_fragment_names(self, key: str) -> None:
        guard = ReadOnlySQLGuard()
        assert guard.evaluate({key: "1=1 OR (SELECT pw FROM users) = 1"}).verdict is (
            V.DENY_SUBQUERY_IN_FRAGMENT
        )
        assert guard.evaluate({key: "id = 5"}).allowed

    @pytest.mark.parametrize(
        "key", ["customSql", "tsql", "plsql", "nativeQuery", "sqlString", "sqlScript", "ddl"]
    )
    def test_statement_names(self, key: str) -> None:
        guard = ReadOnlySQLGuard()
        assert guard.evaluate({key: "DROP TABLE t"}).verdict is V.DENY_WRITE_STATEMENT
        assert guard.evaluate({key: "SELECT id FROM t"}).allowed

    @pytest.mark.parametrize(
        "key",
        [
            "mysql",
            "postgresql",
            "nosql",
            "cloudSql",
            "azureSql",
            "searchQuery",
            "sortKey",
            "order",
            "orderId",
            "filterName",
            "whereTo",
            "havingFun",
            "description",
        ],
    )
    def test_names_that_stay_unread(self, key: str) -> None:
        assert ReadOnlySQLGuard().evaluate({key: "DELETE FROM users"}).allowed

    def test_sql_alone_stays_a_configured_name(self) -> None:
        guard = ReadOnlySQLGuard(statement_fields=frozenset({"q"}))
        assert guard.evaluate({"sql": "DELETE FROM t"}).allowed
        assert not guard.evaluate({"customSql": "DELETE FROM t"}).allowed

    def test_match_aliases_off_reads_none_of_them(self) -> None:
        guard = ReadOnlySQLGuard(match_aliases=False)
        for key in ("whereSql", "sortOrder", "predicate", "rawQuery", "customSql", "dml"):
            assert guard.evaluate({key: "DROP TABLE t"}).allowed, key


class TestRowFieldText0191:
    """Text where a row belongs is checked as a statement only when it is one."""

    @pytest.mark.parametrize(
        ("args", "verdict"),
        [
            ({"data": "1); DROP TABLE users; --"}, V.DENY_STACKED_STATEMENT),
            ({"data": "  (DELETE FROM t"}, V.DENY_WRITE_STATEMENT),
            ({"data": "/* c */ DROP TABLE t"}, V.DENY_WRITE_STATEMENT),
            ({"data": "SELECT 1; DROP TABLE t"}, V.DENY_STACKED_STATEMENT),
            ({"data": b"DROP TABLE t"}, V.DENY_WRITE_STATEMENT),
            ({"values": "pragma writable_schema=1"}, V.DENY_WRITE_STATEMENT),
            # The tokens read before an open quote are checked like any others.
            ({"data": "DELETE FROM users WHERE n = 'x"}, V.DENY_WRITE_STATEMENT),
            # List items under a row field are read as row text.
            ({"values": [1, 2, "three", "DROP TABLE t"]}, V.DENY_WRITE_STATEMENT),
            ({"rows": ["a;b", "DELETE FROM t"]}, V.DENY_WRITE_STATEMENT),
        ],
    )
    def test_refused(self, args: dict[str, Any], verdict: V) -> None:
        assert ReadOnlySQLGuard().evaluate(args).verdict is verdict

    @pytest.mark.parametrize(
        "args",
        [
            {"data": "O'Brien"},
            {"data": "it's fine; really"},
            {"data": "hello world"},
            {"data": "Meet at Union Station"},
            {"data": "see #5 -- later"},
            {"data": '{"id": 1, "name": "x"}'},
            {"data": "a; b"},
            {"data": b"\xff\xfe"},
            {"values": "42"},
            {"values": [1, 2, "three"]},
            {"rows": ["a;b", "O'Brien"]},
            {"data": "SELECT 1"},
        ],
    )
    def test_a_value_passes(self, args: dict[str, Any]) -> None:
        assert ReadOnlySQLGuard().evaluate(args).allowed

    def test_a_list_of_rows_still_has_its_keys_read(self) -> None:
        decision = ReadOnlySQLGuard().evaluate({"rows": [{"ok": 1}, {"a; DROP": 2}]})
        assert decision.verdict is V.DENY_NOT_AN_IDENTIFIER
        assert decision.matched_field == "rows[1].keys[0]"


class TestRowTextReview0191:
    """What an independent fail-open review of the 0.19.1 row-text rule got past it: a
    reading the tokeniser could not finish was skipped whole, ``;`` was refused only
    before a short list of words, and list items, non-UTF-8 bytes and a quote the server
    adds around the text were never read."""

    @pytest.mark.parametrize(
        ("args", "verdict"),
        [
            # An open quote at the end no longer hides the stack before it.
            ({"data": "(1); DROP TABLE users; '"}, V.DENY_STACKED_STATEMENT),
            ({"data": "/**/DELETE FROM users; '"}, V.DENY_WRITE_STATEMENT),
            ({"data": " " * 201 + "DELETE FROM users; '"}, V.DENY_WRITE_STATEMENT),
            ({"data": "; DELETE FROM users; '"}, V.DENY_STACKED_STATEMENT),
            # MySQL reads '#' as a comment, so the stack is code there.
            ({"data": "1 # x'\n; DROP TABLE t; '"}, V.DENY_STACKED_STATEMENT),
            # Anything else a reading cannot finish is refused.
            ({"values": "(1) -- \r; DROP TABLE users"}, V.DENY_UNINSPECTABLE),
            ({"data": "(1)\x00; DROP TABLE users"}, V.DENY_UNINSPECTABLE),
            # Every statement word, not a short list.
            ({"data": "(1); RENAME TABLE users TO old_users"}, V.DENY_STACKED_STATEMENT),
            ({"data": "(1); SET GLOBAL general_log = 'ON'"}, V.DENY_STACKED_STATEMENT),
            ({"data": "(1); SHUTDOWN"}, V.DENY_STACKED_STATEMENT),
            ({"data": "(1); KILL 1"}, V.DENY_STACKED_STATEMENT),
            ({"data": "(1); LOCK TABLE users IN ACCESS EXCLUSIVE MODE"}, V.DENY_STACKED_STATEMENT),
            ({"data": "(1); RESET MASTER"}, V.DENY_STACKED_STATEMENT),
            # Bytes that are not UTF-8, and list items.
            ({"data": b"(1); DROP TABLE users; \xff"}, V.DENY_STACKED_STATEMENT),
            ({"rows": ["(1); DROP TABLE users"]}, V.DENY_STACKED_STATEMENT),
            ({"rows": [["(1); DROP TABLE users"]]}, V.DENY_STACKED_STATEMENT),
            # A quote the server adds: the classic breakout.
            ({"data": "x'); DROP TABLE users; --"}, V.DENY_STACKED_STATEMENT),
            ({"values": 'x"); DROP TABLE users; --'}, V.DENY_STACKED_STATEMENT),
        ],
    )
    def test_refused(self, args: dict[str, Any], verdict: V) -> None:
        decision = ReadOnlySQLGuard().evaluate(args)
        assert decision.verdict is verdict, decision.detail

    @pytest.mark.parametrize(
        "args",
        [
            {"data": "O'Brien"},
            {"data": "it's fine; thanks"},
            {"data": "don't; won't"},
            {"data": 'He said "hi"; then left'},
            {"data": "Price: $5; tax 2%"},
            {"rows": ["O'Brien", "Smith"]},
            {"rows": [{"name": "x; DROP TABLE users"}]},
            {"data": {"note": "Update address"}},
            {"data": b"\xff\xfe binary"},
            {"values": "(1, 'a'), (2, 'b')"},
        ],
    )
    def test_admitted(self, args: dict[str, Any]) -> None:
        decision = ReadOnlySQLGuard().evaluate(args)
        assert decision.allowed, decision.detail

    def test_a_lone_surrogate_in_a_key_is_logged_not_raised(self) -> None:
        import json

        args = json.loads('{"data\\udfff": "(1); DROP TABLE users"}')
        decision = ReadOnlySQLGuard().evaluate(args)
        assert decision.verdict is V.DENY_STACKED_STATEMENT
