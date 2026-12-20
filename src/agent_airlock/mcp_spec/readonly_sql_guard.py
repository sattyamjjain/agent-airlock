"""Read-only SQL guard for tool arguments (v0.10.34+, CVE-2026-125322 + CVE-2026-61789).

Three advisories against MCP database servers, one class: a tool runs SQL text a model
wrote, or splices a model's text into SQL it builds.

- **CVE-2026-125322** (pgEdge Postgres MCP Server below 1.1.0, CWE-89, NVD 2026-11-10):
  the ``where`` parameter of ``count_rows`` accepted subqueries against tables other than
  the one named in the call, so the row count became an oracle over any table the
  database role could read.
  https://nvd.nist.gov/vuln/detail/CVE-2026-125322 (GHSA-fhv3-x3jh-grj7)
- **CVE-2026-61789** (bytebase DBHub below 0.22.6, CWE-436, NVD 2026-10-30): the
  read-only check treated every ``--`` as a comment, while MySQL and MariaDB need
  whitespace, a control character or the end of the line after it, so text the check
  skipped as a comment ran as a second statement.
  https://nvd.nist.gov/vuln/detail/CVE-2026-61789 (GHSA-j656-3hf2-fvjc)
- **CVE-2026-63129** (``@connorbritain/mssql-mcp-server`` 0.5.2 and below, the ``-core``,
  ``-reader`` and ``-writer`` packages too, CWE-89, NVD 2026-11-18): ``tableName`` and
  ``whereClause`` in ``update_data`` and ``delete_data``, the column keys of
  ``insert_data``, the DDL tools' table, column, index and schema names and the reader's
  ``list_databases`` ``stateFilter`` were spliced into SQL, so a stacked statement (and
  ``xp_cmdshell`` where it is enabled) ran. The guard matched field names exactly before
  0.10.36, so ``whereClause`` and ``stateFilter`` were never read and a table name was
  never checked as a name.
  https://github.com/advisories/GHSA-2m9m-6cr5-9x25
- **CVE-2026-77367** (Daptin, GHSA-hq2p-f2vj-v3cm, 2026-11-20): unauthenticated SQL
  injection through the ``sort`` parameter. A sort key is a fragment too: ``name ASC``
  passes, ``name; DROP TABLE x--`` does not.
  https://github.com/advisories/GHSA-hq2p-f2vj-v3cm

What it does
------------
:class:`ReadOnlySQLGuard` reads four kinds of argument, named by field:

- **Statement fields** (``sql``, ``query``, ``statement``) hold a whole statement. It
  must be one statement, start with ``SELECT``, ``WITH``, ``VALUES``, ``SHOW``,
  ``DESCRIBE`` / ``DESC`` or ``EXPLAIN``, and contain no data-changing keyword
  (``EXPLAIN ANALYZE DELETE`` runs the ``DELETE``, so the whole text is read), no
  ``SELECT ... INTO`` and no function from a short list that reads or writes server files
  or reads their metadata, runs commands, connects to another server or runs SQL held in a
  string. Since 0.20.0 that includes PostgreSQL's ``pg_stat_file`` and
  ``pg_current_logfile``, adminpack's ``pg_logdir_ls``, and any call whose name starts with
  ``dblink_``, ``pg_ls_``, ``pg_file_``, ``crosstab``, ``run_command_on_`` or
  ``pg_background_`` (the ``dblink`` extension, the server directory listers, adminpack's
  file functions, tablefunc's ``crosstab`` family, Citus's ``run_command_on_*`` family and
  pg_background's functions), so a later release's additions to those families are refused
  too; a column so named, with no ``(`` after it, passes. The guard does not read inside
  string literals, so every function of core PostgreSQL, dblink, tablefunc, xml2, Citus and
  pg_background that runs SQL held in a string argument is on the list whatever that SQL
  says: core's ``query_to_xml`` and its schema variants, ``ts_stat`` and ``ts_rewrite`` (its
  three-``tsquery`` form too, since the name is refused); the ``dblink`` family; tablefunc's
  ``crosstab`` family and ``connectby``; xml2's ``xpath_table``; Citus's
  ``run_command_on_workers``, ``run_command_on_all_nodes``, ``run_command_on_shards`` and
  ``run_command_on_colocated_placements``; pg_background's ``pg_background_launch``,
  ``pg_background_submit``, ``pg_background_run`` and ``pg_background_run_query``. Since
  0.10.37 that
  list holds DuckDB's file and URL readers (``read_text``, ``read_csv_auto``,
  ``read_parquet``, ``glob`` ...) and
  ClickHouse's ``url``, ``file``, ``s3``, ``hdfs``, ``remote`` and ``executable`` table
  functions, each refused only where ``(`` follows it, and a single-quoted string where a
  table stands (``FROM 'http://...'``), which DuckDB reads as a file or URL
  (CVE-2026-138027, bagel-mcp). Since 0.10.38 so is a double-quoted, backtick or bracket
  name there that reads as a path, glob or URL (``FROM "/tmp/creds.csv"``, any of
  ``/ \\ : * ? ~`` or a file suffix DuckDB reads), each part of a dotted name included:
  DuckDB reads a name that matches no table as a file (a replacement scan).
  ``"Order Items"`` and ``"dbo"."orders"`` pass. SQLite's ``glob()`` function is refused
  with them; its ``GLOB`` operator is not, and SQLite's legacy ``FROM 'table'`` must use a
  name's quotes. A word list stays lexical: for DuckDB, the engine control comes first
  (see :class:`ReadOnlySQLGuard`).
- **Fragment fields** (``where``, ``filter``, ``condition``, ``having``, ``order_by``)
  hold a piece the server splices into a fixed query. A fragment may not read another
  table (``SELECT``, PostgreSQL and MySQL's ``TABLE name`` shorthand, PostgreSQL's
  ``table_to_xml`` family), carry a comment, end the clause (``;``, ``UNION``,
  parentheses that do not balance) or hold anything a statement may not. Since 1.3.7 a
  condition (a field the name rules read as ``where``, ``filter``, ``having`` and the like,
  at any depth, and not an ordering alone such as ``order_by``, ``sort`` or ``groupBy``)
  that starts with a statement word of any of the four databases is read as a statement
  field reads it, unless what follows makes the word a column: an operator with its operand
  (``end > 5``, ``commit IS NULL``, ``source MEMBER OF ('[1]')``), never a continuation of
  that statement's own grammar (``COMMIT AND NO CHAIN``, ``BEGIN NOT DEFERRABLE``,
  ``ANALYZE (VERBOSE)``, ``SET @a = 1``, ``SAVEPOINT like``, ``LOAD glob FROM c``). It errs
  wide on purpose: a bare ``end``, ``begin`` or ``analyze`` runs alone as a statement and is
  refused though it may name a boolean column, and so is plain text that starts with a
  statement word (``Install guide``, ``Reset password requests``, ``Start date this
  week``), since a fragment field holds SQL.
- **Identifier fields** (:data:`DEFAULT_IDENTIFIER_FIELDS`: ``table``, ``table_name``,
  ``column``, ``schema``, ``database`` and the like) hold a name. The value must be a
  bare name (``[A-Za-z_][A-Za-z0-9_$]*``) or one quoted name in a quote style the
  dialect reads as a name, up to three dotted parts (``dbo.orders``, ``[dbo].[orders]``),
  or ``*`` as the last part. A quoted name may not hold a quote of any style, ``'``,
  ``\\``, ``;``, ``#``, ``--``, ``/*``, ``*/`` or a control character, so no dialect
  reads code in it. A list is read item by item; a mapping is read as a definition
  (``{"name": ..., "type": ...}``), its ``name`` key holding a name. ``None`` and ``""``
  name nothing and pass. Anything else is ``DENY_NOT_AN_IDENTIFIER``: a fragment check is
  the wrong test for a name, since ``users WHERE 1=1`` is a valid fragment.
- **Row fields** (:data:`DEFAULT_ROW_FIELDS`: ``data``, ``values``, ``rows`` and the
  like) hold a row as a mapping, or a list of them, whose keys a server splices in as
  column names. Each key must pass the identifier test; the values are data a server
  binds as parameters and are not read. Text in a row field's place (0.19.1), or as an
  item of a list there, is no row: it is read bare and after a ``'`` and a ``"`` (the
  quotes a server may add), checked as a statement when it starts like one
  (``DELETE FROM users``) and refused when it puts a statement word after a ``;``. Other
  text passes as a bound value; a string left open at the end (``O'Brien``) is
  tolerated once the text before it passes, and anything else unreadable is refused. A
  word that is also a statement (``Update address``) is refused there too.

With ``match_aliases=True`` (the default) a field name matches whatever its case and
separators: ``whereClause``, ``where_clause`` and ``WHERE-CLAUSE`` all normalise to
``whereclause`` (lower case, everything but ``a-z`` and ``0-9`` dropped). A name is then a
fragment field when it equals a configured fragment name so normalised or ends with
``where``, ``clause``, ``filter``, ``condition``, ``having`` or ``orderby``
(``stateFilter``, ``filterCondition``, ``orderBy``), or is ``sort``, ``sortby``,
``orderby`` or ``groupby`` (CVE-2026-77367's ``sort``). Since 0.19.1 also a sort direction
(``sortOrder``, ``orderDirection``), ``predicate``, ``criteria``, ``restriction``, and a
fragment root followed by ``sql``, ``expr``, ``fragment``, ``predicate`` or ``raw``
(``whereSql``, ``havingSql``, ``whereExpr``, ``whereRaw``). A name is a statement field when
it equals a configured statement name or ``sqlquery``, ``sqlstatement``, ``rawsql``,
``querytext`` and, since 0.19.1, ``rawQuery``, ``nativeQuery``, ``sqlText``, ``dml`` and
the like, or ends with ``sql`` (``customSql``) and not with a product name such as
``mysql``; there is no ``query`` suffix rule (``searchQuery`` is not SQL). An identifier
or row field only when it equals a configured one (``tableName``, ``TABLE_NAME``,
``table-name``).
``match_aliases=False`` compares names exactly, as every release before 0.10.36 did.

The text is tokenised once per dialect the way that database reads it: comments
(``--``, ``/* */``, MySQL's ``#``), string literals and quoted identifiers are told apart
from code, so ``name = 'a;b -- c'`` passes and a ``--`` that MySQL runs as two minus signs
is read as code. A MySQL executable comment (``/*!`` with an optional version, and
MariaDB's ``/*M!``) is code: its body is inspected, and in a fragment it is refused as a
comment. ``dialect="generic"`` (the default) reads the value as MySQL, PostgreSQL and
SQLite in turn and refuses it when any reading does, since a text can hide a statement
from one database's rules and not another's. Anything the tokeniser cannot read to the
end (an unterminated literal, comment or dollar quote, a NUL, a bare carriage return
inside a line comment) is ``DENY_UNINSPECTABLE``.

What it does not cover
----------------------
- Other query languages (DQL, Cypher, GraphQL, MongoDB filters, Elasticsearch DSL). The
  guard reads SQL only; a field holding another language is read as SQL and will
  usually be refused as not a read statement.
- A server that builds SQL from arguments the guard is not told about. Only the named
  fields (and their aliases) are read; mapping keys are read under a row field as column
  names and, since 1.3.7, under a fragment or name field as its values are. Generic names (``expression``, ``queryString``,
  ``command``, ``script``, ``body``, ``note``) are not read: configure
  ``statement_fields`` or ``fragment_fields`` for a server that splices one.
- A column definition's type (``{"name": "id", "type": "INT"}``): only its name is
  checked.
- A key of a mapping under a condition is read as a fragment, never as a statement of its
  own (a server that builds a condition from a mapping puts an operator after the key):
  ``{"where": {"ROLLBACK": 1}}`` passes.
- SQL Server and Oracle quoting (``[name]`` is read only as SQLite reads it, Oracle's
  ``q'[...]'`` not at all), MySQL in ``ANSI_QUOTES`` or ``NO_BACKSLASH_ESCAPES`` mode and
  PostgreSQL with ``standard_conforming_strings`` off: use ``generic`` for those, whose
  PostgreSQL and MySQL readings cover them.
- Functions that write or leak outside the short list: user-defined functions,
  ``nextval``, ``set_config`` (row-level security setups call it in read queries), the
  large-object writers ``lo_put``, ``lo_from_bytea`` and ``lo_create`` (rows in the
  database, not server files), ``pg_relation_size`` and the like. Run the server's role
  read-only too; the guard narrows what reaches the database, it does not replace that.
- A function that runs SQL held in a string and comes from neither core PostgreSQL nor
  dblink, tablefunc, xml2, Citus or pg_background (another extension's, or a user-defined
  one): the guard does not read the string, and the function is not on the list.
- A container whose ``__iter__``, ``items()`` or ``values()`` hides the items it holds (a
  list subclass that iterates as empty) is read as what those give.
- The guard is a tokeniser, not a parser. It refuses on a keyword's presence, so a
  column named like a write keyword (``copy``, ``call``) must be quoted, and
  ``SELECT ... FOR UPDATE`` is refused (PostgreSQL refuses it in a read-only
  transaction too).

Companion preset
----------------
:func:`agent_airlock.policy_presets.readonly_sql_tool_args_2026_125322_defaults`
returns the recommended config dict.
"""

from __future__ import annotations

import enum
import re
from collections import UserString
from collections.abc import Mapping, Sequence, Set, ValuesView
from dataclasses import dataclass
from decimal import Decimal
from fractions import Fraction
from typing import Any

from .._arg_walk import object_fields, own_bytes
from .._log import structlog

logger = structlog.get_logger("agent-airlock.mcp_spec.readonly_sql_guard")


#: Argument names whose value is a whole SQL statement.
DEFAULT_STATEMENT_FIELDS: frozenset[str] = frozenset({"sql", "query", "statement"})

#: Argument names whose value is a piece spliced into a fixed query.
DEFAULT_FRAGMENT_FIELDS: frozenset[str] = frozenset(
    {"where", "filter", "condition", "having", "order_by"}
)

#: Argument names whose value is a table, column, schema, view, index or database name
#: (CVE-2026-63129's ``tableName``). Matched by equality after normalisation, never by
#: suffix.
DEFAULT_IDENTIFIER_FIELDS: frozenset[str] = frozenset(
    {
        "table",
        "table_name",
        "column",
        "columns",
        "schema",
        "database",
        "db",
        "view",
        "index_name",
        "column_name",
        "schema_name",
        "database_name",
    }
)

#: Argument names whose value is a row (a mapping, or a list of them) whose keys a
#: server splices in as column names (CVE-2026-63129's ``insert_data``).
DEFAULT_ROW_FIELDS: frozenset[str] = frozenset(
    {"data", "values", "row", "rows", "record", "records", "updates"}
)

# With match_aliases on, a normalised name ending with one of these is a fragment field
# (whereClause, stateFilter, filterCondition, orderBy).
# With match_aliases on, these normalised names are fragment fields too (equality, not a
# suffix: ``resort`` is not a sort key). CVE-2026-77367's ``sort``; since 0.19.1 the sort
# direction names a server splices after ``ORDER BY`` and the words SQL and ORM APIs use
# for a WHERE condition, each admitted unread by the 2026-12-12 red-team seed.
_FRAGMENT_NAMES: frozenset[str] = frozenset(
    {
        "sort",
        "sortby",
        "orderby",
        "groupby",
        "sortorder",
        "sortdirection",
        "sortdir",
        "orderdirection",
        "orderdir",
        "predicate",
        "criteria",
        "restriction",
        "sqlfragment",
        "sqlexpr",
        "sqlexpression",
        "sqlpredicate",
    }
)

# With match_aliases on (0.19.1), a fragment root followed by one of these words is a
# fragment field: ``whereSql``, ``filterSql``, ``havingSql``, ``whereExpr``,
# ``orderBySql``, Laravel's ``whereRaw``. ``expression`` is left out: DynamoDB's
# ``FilterExpression`` and calculator tools use it for text that is not SQL.
_FRAGMENT_ROOTS: tuple[str, ...] = (
    "where",
    "filter",
    "condition",
    "having",
    "orderby",
    "sortby",
    "groupby",
    "sort",
)
_SQL_TEXT_WORDS: frozenset[str] = frozenset({"sql", "expr", "fragment", "predicate", "raw"})

_FRAGMENT_SUFFIXES: tuple[str, ...] = (
    "where",
    "clause",
    "filter",
    "condition",
    "having",
    "orderby",
)

# With match_aliases on, these normalised names are statement fields too. Equality only:
# ``searchQuery`` ends with ``query`` and holds plain text. Since 0.19.1 also Android's
# ``rawQuery``, JPA's native query, the ``sql<text>`` spellings and the DML / DDL names.
_STATEMENT_ALIASES: frozenset[str] = frozenset(
    {
        "sqlquery",
        "sqlstatement",
        "rawsql",
        "querytext",
        "rawquery",
        "rawstatement",
        "nativequery",
        "sqltext",
        "sqlstring",
        "sqlcode",
        "sqlscript",
        "dml",
        "ddl",
    }
)

# With match_aliases on (0.19.1), a normalised name ending with ``sql`` after a prefix is
# a statement field (``customSql``, ``tsql``, ``plsql``) unless a fragment rule read it
# first or it ends with a database product's name, which is a connection or a setting, not
# SQL. ``sql`` alone stays a configured name, so ``statement_fields`` still replaces it.
_SQL_PRODUCT_NAMES: tuple[str, ...] = (
    "mysql",
    "postgresql",
    "mssql",
    "nosql",
    "cloudsql",
    "azuresql",
)

_NOT_ALNUM_RE = re.compile(r"[^a-z0-9]+")

#: Accepted ``dialect`` values. ``generic`` reads every value as each of the other three.
DIALECTS: frozenset[str] = frozenset({"postgres", "mysql", "sqlite", "generic"})

# Leading keywords of a statement that only reads. ``DESC`` is MySQL's short DESCRIBE.
_READ_STATEMENT_KEYWORDS: frozenset[str] = frozenset(
    {"SELECT", "WITH", "VALUES", "SHOW", "DESCRIBE", "DESC", "EXPLAIN"}
)

# Keywords that change data, schema or permissions, refused anywhere outside literals:
# inside a WITH clause (PostgreSQL's data-modifying CTEs) and after EXPLAIN as well.
# PRAGMA is refused only when it sets a value (``=`` or the call form), and INTO only
# after a read keyword (``SELECT ... INTO``); both are handled in ``_write_hit``.
_WRITE_KEYWORDS: frozenset[str] = frozenset(
    {
        "INSERT",
        "UPDATE",
        "DELETE",
        "MERGE",
        "UPSERT",
        "REPLACE",
        "TRUNCATE",
        "DROP",
        "ALTER",
        "CREATE",
        "GRANT",
        "REVOKE",
        "COPY",
        "CALL",
        "EXEC",
        "EXECUTE",
        "DO",
        "VACUUM",
        "ATTACH",
    }
)

# Write keywords that are also read-only string or number functions (MySQL's INSERT()
# and TRUNCATE(), everyone's REPLACE()). Followed by ``(`` they are the function: no
# dialect accepts a statement of that shape.
_WRITE_KEYWORDS_ALSO_FUNCTIONS: frozenset[str] = frozenset({"INSERT", "REPLACE", "TRUNCATE"})

# Functions that read or write server files or read their metadata, run commands, connect to
# other servers or run SQL held in a string literal the guard does not read, plus MySQL's
# ``INTO OUTFILE / DUMPFILE``. Matched case-insensitively as a bare word or a quoted
# identifier. The ``dblink``, ``pg_ls_``, ``pg_file_``, ``crosstab``, ``run_command_on_`` and
# ``pg_background_`` families are refused by prefix as well (``_DANGEROUS_FUNCTION_PREFIXES``).
# Literals are not read, so a function of core PostgreSQL, dblink, tablefunc, xml2, Citus or
# pg_background that runs SQL held in a string argument is listed here by name or covered by a
# prefix: ``query_to_xml`` and its variants, ``ts_stat``, ``ts_rewrite``, ``connectby`` and
# ``xpath_table`` (``connectby`` and ``xpath_table`` splice their text arguments into a SELECT
# they run).
_DANGEROUS_FUNCTIONS: frozenset[str] = frozenset(
    {
        "pg_read_file",
        "pg_read_binary_file",
        "pg_ls_dir",
        "pg_stat_file",
        "pg_current_logfile",
        "pg_logdir_ls",
        "lo_import",
        "lo_export",
        "dblink",
        "dblink_connect",
        "dblink_connect_u",
        "dblink_exec",
        "dblink_send_query",
        "dblink_open",
        "dblink_fetch",
        "dblink_close",
        "dblink_get_connections",
        "query_to_xml",
        "query_to_xmlschema",
        "query_to_xml_and_xmlschema",
        "ts_stat",
        "ts_rewrite",
        "connectby",
        "xpath_table",
        "load_file",
        "sys_exec",
        "sys_eval",
        "xp_cmdshell",
        "load_extension",
        "readfile",
        "writefile",
        "outfile",
        "dumpfile",
    }
)

# Function families refused by name prefix where ``(`` follows (0.20.0): every ``dblink``
# extension function (each opens, uses or reports on a connection to another server), the
# ``pg_ls_*`` server directory listers, adminpack's ``pg_file_*`` file functions, and
# tablefunc's ``crosstab`` family (``crosstab``, ``crosstab2`` to ``crosstab4`` and the
# ``crosstabN`` wrappers its documentation has users create), Citus's ``run_command_on_*``
# family (``run_command_on_workers``, ``_all_nodes``, ``_shards``,
# ``_colocated_placements``: each runs a command string on other nodes) and pg_background's
# functions (``pg_background_launch``, ``_submit``, ``_run`` and ``_run_query`` run SQL text
# in a background worker, outside the caller's transaction). A prefix covers the names a
# later PostgreSQL or extension release adds; a column named with one of these prefixes, with
# no ``(`` after it, is not a call and passes.
_DANGEROUS_FUNCTION_PREFIXES: tuple[str, ...] = (
    "dblink_",
    "pg_ls_",
    "pg_file_",
    "crosstab",
    "run_command_on_",
    "pg_background_",
)

# Table functions that read a file or URL, or run SQL held in a string: DuckDB's readers
# (CVE-2026-138027: bagel-mcp's "read-only" tool ran DuckDB SQL, and ``read_text`` /
# ``read_csv_auto`` read local files and reached internal URLs) and ClickHouse's
# ``url`` / ``file`` / ``s3`` / ``hdfs`` / ``remote`` family. Matched only when ``(``
# follows, so a column named ``glob`` or ``file`` is not refused (0.10.37).
_FILE_TABLE_FUNCTIONS: frozenset[str] = frozenset(
    {
        # DuckDB
        *("read_text", "read_blob", "read_csv", "read_csv_auto", "read_json", "read_json_auto"),
        *("read_json_objects", "read_json_objects_auto", "read_ndjson", "read_ndjson_auto"),
        *("read_ndjson_objects", "read_parquet", "parquet_scan", "parquet_metadata"),
        *("parquet_schema", "parquet_file_metadata", "parquet_kv_metadata", "read_xlsx"),
        *("glob", "sniff_csv", "iceberg_scan", "iceberg_metadata", "iceberg_snapshots"),
        *("delta_scan", "sqlite_scan", "postgres_scan", "postgres_query", "mysql_query"),
        *("query", "query_table"),
        # ClickHouse
        *("url", "urlcluster", "file", "filecluster", "s3", "s3cluster", "gcs", "hdfs"),
        *("hdfscluster", "azureblobstorage", "azureblobstoragecluster", "remote"),
        *("remotesecure", "executable", "mysql", "postgresql", "mongodb", "redis", "jdbc"),
        *("odbc", "sqlite", "iceberg", "deltalake", "hudi"),
    }
)

# A FROM list: a single-quoted string at a table's place there is a file or URL DuckDB
# reads (``FROM 'http://...'``, ``FROM '/etc/x.csv'``). These words end the list.
_FROM_LIST_ENDS: frozenset[str] = frozenset(
    {
        *("WHERE", "GROUP", "ORDER", "HAVING", "LIMIT", "OFFSET", "FETCH", "WINDOW"),
        *("QUALIFY", "UNION", "EXCEPT", "INTERSECT", "ON", "USING", "SELECT", "RETURNING"),
    }
)
# Literal openers that are strings in every reading (``"`` is a name outside MySQL).
_STRING_OPENERS: frozenset[str] = frozenset({"'", "E'", "$"})
# A quoted name at a table's place that reads as a path, glob or URL: DuckDB answers a name
# that matches no table by reading it as a file (a replacement scan), so
# ``FROM "/tmp/creds.csv"``, ``FROM "/tmp/*.csv"`` and ``JOIN `x.parquet` `` read files.
# ``"Order Items"`` and ``"dbo"."orders"`` are still names (0.10.38).
_PATH_NAME_CHARS: frozenset[str] = frozenset("/\\:*?~")
_FILE_NAME_SUFFIXES: tuple[str, ...] = (
    *(".csv", ".tsv", ".json", ".jsonl", ".ndjson", ".parquet", ".arrow", ".xlsx"),
    *(".db", ".duckdb", ".sqlite", ".txt", ".gz", ".zst"),
)

# What reads another table from inside a fragment: a SELECT, the ``TABLE name`` shorthand
# (PostgreSQL, MySQL 8), and PostgreSQL functions that return a table's rows by name.
_SUBQUERY_KEYWORDS: frozenset[str] = frozenset({"SELECT", "TABLE"})
_TABLE_READING_FUNCTIONS: frozenset[str] = frozenset(
    {
        "table_to_xml",
        "table_to_xmlschema",
        "table_to_xml_and_xmlschema",
        "schema_to_xml",
        "schema_to_xmlschema",
        "schema_to_xml_and_xmlschema",
        "database_to_xml",
        "database_to_xmlschema",
        "database_to_xml_and_xmlschema",
    }
)

#: Nesting deeper than this is refused rather than walked, as in ``FilterEvalRCEGuard``.
_MAX_DEPTH = 32

# A shown token is cut to this many characters: the detail never repeats the value.
_TOKEN_SHOWN = 40

_SPACE = frozenset(" \t\n\r\f\v")
_DOLLAR_TAG_RE = re.compile(r"\$(?:[A-Za-z_\x80-\U0010ffff][A-Za-z0-9_\x80-\U0010ffff]*)?\$")
_STATEMENT = "statement"
_FRAGMENT = "fragment"
_IDENTIFIER = "identifier"
_ROW = "row"
_ROW_VALUE = "row value"
# (1.3.7) A key of a mapping under a fragment field: read as a fragment is, but never as a
# statement of its own, since a server puts it before an operator (``rollback = 1``).
_FRAGMENT_KEY = "fragment key"
# An item of a list under a row field: a mapping there is a row, text read as row text.
_ROW_ITEM = "row item"
_GENERIC_READINGS: tuple[str, ...] = ("mysql", "postgres", "sqlite")


class ReadOnlySQLVerdict(str, enum.Enum):
    """Stable reason codes for :class:`ReadOnlySQLDecision`."""

    ALLOW = "allow"
    DENY_STACKED_STATEMENT = "deny_stacked_statement"
    DENY_WRITE_STATEMENT = "deny_write_statement"
    DENY_SUBQUERY_IN_FRAGMENT = "deny_subquery_in_fragment"
    DENY_COMMENT_IN_FRAGMENT = "deny_comment_in_fragment"
    DENY_DANGEROUS_FUNCTION = "deny_dangerous_function"
    DENY_NOT_AN_IDENTIFIER = "deny_not_an_identifier"
    DENY_UNINSPECTABLE = "deny_uninspectable"


@dataclass(frozen=True)
class ReadOnlySQLDecision:
    """Outcome of a single :meth:`ReadOnlySQLGuard.evaluate` call.

    Same five fields as ``FilterEvalRCEDecision``, so guards chain on ``allowed``.

    Attributes:
        allowed: True iff no argument the guard reads broke a rule.
        verdict: A stable :class:`ReadOnlySQLVerdict` value.
        detail: The field, whether it was read as a statement or a fragment, the verdict,
            the token that decided it and the dialect reading that saw it. Never the value.
        matched_field: The field path that was refused (``"where"``,
            ``"params.where"``, ``"sql[1]"``; ``"data.keys[0]"`` for a row's first
            column key, by position, since the key is the refused text), or ``None``
            when ``allowed=True``.
        matched_pattern: The deciding token (``"SELECT"``, ``";"``, ``"--"``); for a
            name, the first character that cannot stand there (``" "``, ``";"``) or the
            type of a value that is not text; or ``"uninspectable"``. ``None`` when
            ``allowed=True``.
    """

    allowed: bool
    verdict: ReadOnlySQLVerdict
    detail: str
    matched_field: str | None
    matched_pattern: str | None


@dataclass(frozen=True)
class _Rules:
    """How one database tokenises SQL text: only the differences the guard needs."""

    name: str
    backslash_escapes: bool  # '\' escapes inside '...' (and "..." when it is a string)
    double_quote_string: bool  # "..." is a string literal, not an identifier
    hash_comment: bool  # '#' starts a comment to the end of the line
    dash_comment_needs_space: bool  # '--' is a comment only before whitespace or the end
    nested_comments: bool  # '/* /* */ */' is one comment
    dollar_quotes: bool  # $tag$...$tag$ strings; '$' continues but never starts a name
    escape_strings: bool  # E'...' strings with backslash escapes
    backtick_identifiers: bool
    bracket_identifiers: bool  # [name] (SQLite, after SQL Server)
    executable_comments: bool  # /*! ... */ and /*M! ... */ run their body


_RULES: dict[str, _Rules] = {
    "postgres": _Rules(
        name="postgres",
        backslash_escapes=False,
        double_quote_string=False,
        hash_comment=False,
        dash_comment_needs_space=False,
        nested_comments=True,
        dollar_quotes=True,
        escape_strings=True,
        backtick_identifiers=False,
        bracket_identifiers=False,
        executable_comments=False,
    ),
    "mysql": _Rules(
        name="mysql",
        backslash_escapes=True,
        double_quote_string=True,
        hash_comment=True,
        dash_comment_needs_space=True,
        nested_comments=False,
        dollar_quotes=False,
        escape_strings=False,
        backtick_identifiers=True,
        bracket_identifiers=False,
        executable_comments=True,
    ),
    "sqlite": _Rules(
        name="sqlite",
        backslash_escapes=False,
        double_quote_string=False,
        hash_comment=False,
        dash_comment_needs_space=False,
        nested_comments=False,
        dollar_quotes=False,
        escape_strings=False,
        backtick_identifiers=True,
        bracket_identifiers=True,
        executable_comments=False,
    ),
}

# A token is ``(kind, text)``: ``word`` (upper-cased), ``punct`` (one character),
# ``literal`` (its opening quote), ``qident`` (the quoted name, unescaped) or ``comment``
# (its opener; ``/*!`` for a MySQL executable comment, whose body follows as code).
_Token = tuple[str, str]


def _loggable(text: str) -> str:
    """``text`` with any lone surrogate escaped: a JSON key such as ``"data\\udfff"``
    decodes to one, and a logger that writes UTF-8 strictly would raise on it."""
    return text.encode("utf-8", "backslashreplace").decode("utf-8")


_NUL_WHY = "holds a NUL character, which databases read differently"
# (1.3.7) A mapping key whose ``str()`` raises names no field: the call is refused.
_KEY_TEXT_WHY = "has a key whose text cannot be read"


def _key_text(key: object) -> str | None:
    """A mapping key's text for a field path, or ``None`` when its ``str()`` raises."""
    try:
        return str(key)
    except Exception:
        return None


# (1.3.7) Text whose ``str()`` says something other than the text it holds is not read by
# either: a server may splice in one, and the guard would read the other.
_OWN_TEXT_WHY = "is text whose str() differs from the text it holds"


def _own_text(value: str | UserString) -> str | None:
    """The text a ``str`` or ``UserString`` holds, or ``None`` when its ``str()`` raises or
    gives other text (1.3.7). Both are copied to exact strings with ``str.__str__`` (a
    ``UserString``'s ``.data`` too, which must be a ``str``) and compared with
    ``str.__eq__``, so a subclass's ``__eq__`` or ``__str__`` decides nothing; only the
    exact copy is read after."""
    try:
        data = value if isinstance(value, str) else value.data
        if not isinstance(data, str):
            return None
        own = str.__str__(data)
        shown = str(value)
        if not isinstance(shown, str):  # pragma: no cover - str() checks it
            return None
        shown = str.__str__(shown)
    except Exception:  # noqa: BLE001 - text the guard cannot read
        return None
    return own if str.__eq__(own, shown) is True else None


# (1.3.7) Bytes whose own storage, or whose ``bytes()``, cannot be read.
_BYTES_WHY = "is bytes whose contents cannot be read"


_SURROGATE_WHY = "holds an unpaired surrogate, which no encoding a database reads can carry"
#: (1.3.7) What no SQL text a driver sends holds: a NUL, or an unpaired surrogate.
_NOT_SQL_TEXT = re.compile("[\x00\ud800-\udfff]")


class _Unreadable(Exception):
    """The tokeniser could not read the value to its end (private; never leaves evaluate())."""

    def __init__(self, why: str, *, open_quote: bool = False) -> None:
        super().__init__(why)
        self.why = why
        # True when the only problem is a string or quoted name left open at the end
        # (``O'Brien`` in a row field): the tokens read before it are still meaningful.
        self.open_quote = open_quote


def _is_word_char(ch: str, *, dollar: bool) -> bool:
    # Every database here reads any non-ASCII character as part of a name.
    if ord(ch) >= 128:
        return True
    return ch.isalnum() or ch == "_" or (dollar and ch == "$")


class _Lexer:
    """One pass over ``text`` under one dialect's rules."""

    def __init__(self, text: str, rules: _Rules) -> None:
        self._s = text
        self._n = len(text)
        self._i = 0
        self._r = rules
        self._in_executable = False
        self.tokens: list[_Token] = []

    def run(self) -> list[_Token]:
        s = self._s
        while self._i < self._n:
            ch = s[self._i]
            if ch in _SPACE:
                self._i += 1
            elif ch == "\x00":
                raise _Unreadable(_NUL_WHY)
            elif self._comment():
                continue
            elif self._in_executable and s.startswith("*/", self._i):
                self._in_executable = False
                self._i += 2
            elif ch == "'":
                self._literal("'", backslash=self._r.backslash_escapes)
            elif ch == '"':
                self._double_quote()
            elif ch == "`" and self._r.backtick_identifiers:
                self._quoted_name("`")
            elif ch == "[" and self._r.bracket_identifiers:
                self._bracket_name()
            elif ch == "$" and self._r.dollar_quotes and (tag := _DOLLAR_TAG_RE.match(s, self._i)):
                self._dollar_quote(tag)
            elif ch.isascii() and ch.isdigit():
                self._number()
            elif _is_word_char(ch, dollar=not self._r.dollar_quotes):
                self._word()
            else:
                self.tokens.append(("punct", ch))
                self._i += 1
        if self._in_executable:
            raise _Unreadable("opens a MySQL executable comment it never closes")
        return self.tokens

    # -- comments ----------------------------------------------------------------------

    def _comment(self) -> bool:
        s, i = self._s, self._i
        if s.startswith("--", i):
            after = s[i + 2] if i + 2 < self._n else ""
            if self._r.dash_comment_needs_space and after and after not in _SPACE:
                if ord(after) < 32 or after == "\x7f":
                    raise _Unreadable("puts a control character after '--'")
                return False  # MySQL reads '--1' as two minus signs: code
            self._line_comment("--")
            return True
        if s[i] == "#" and self._r.hash_comment:
            self._line_comment("#")
            return True
        if s.startswith("/*", i):
            self._block_comment()
            return True
        return False

    def _line_comment(self, opener: str) -> None:
        if self._in_executable:
            raise _Unreadable("nests a comment inside a MySQL executable comment")
        s, i = self._s, self._i
        newline = s.find("\n", i)
        stop = self._n if newline < 0 else newline
        body = s[i:stop]
        # PostgreSQL ends a line comment at '\r', SQLite and MySQL only at '\n'. A CRLF
        # ending reads alike everywhere; any other '\r' does not.
        inner = body[:-1] if newline >= 0 and body.endswith("\r") else body
        if "\r" in inner:
            raise _Unreadable("puts a bare carriage return in a line comment")
        self.tokens.append(("comment", opener))
        self._i = stop

    def _block_comment(self) -> None:
        s, i = self._s, self._i
        if self._in_executable:
            raise _Unreadable("nests a comment inside a MySQL executable comment")
        if self._r.executable_comments and (s.startswith("/*!", i) or s.startswith("/*M!", i)):
            j = i + (3 if s.startswith("/*!", i) else 4)
            while j < self._n and s[j].isascii() and s[j].isdigit():
                j += 1  # the optional server version: the body runs on any version here
            self.tokens.append(("comment", "/*!"))
            self._in_executable = True
            self._i = j
            return
        depth, j = 1, i + 2
        while j < self._n:
            if s.startswith("*/", j):
                depth -= 1
                j += 2
                if depth == 0:
                    break
            elif self._r.nested_comments and s.startswith("/*", j):
                depth += 1
                j += 2
            else:
                j += 1
        if depth:
            raise _Unreadable("opens a block comment it never closes")
        self.tokens.append(("comment", "/*"))
        self._i = j

    # -- literals and quoted names -----------------------------------------------------

    def _literal(self, quote: str, *, backslash: bool, opener: str | None = None) -> None:
        s, j = self._s, self._i + 1
        while j < self._n:
            c = s[j]
            if backslash and c == "\\":
                j += 2
            elif c == quote:
                if j + 1 < self._n and s[j + 1] == quote:
                    j += 2
                else:
                    self.tokens.append(("literal", opener or quote))
                    self._i = j + 1
                    return
            else:
                j += 1
        raise _Unreadable(f"opens a {quote} quote it never closes", open_quote=True)

    def _double_quote(self) -> None:
        if self._r.double_quote_string:
            self._literal('"', backslash=self._r.backslash_escapes)
            return
        i = self._i
        if self._r.dollar_quotes and i >= 2 and self._s[i - 2 : i].upper() == "U&":
            # PostgreSQL's U&"..." spells a name with escapes ('pg\005fread\005ffile').
            raise _Unreadable('uses a Unicode-escaped name (U&"...") the guard does not decode')
        self._quoted_name('"')

    def _quoted_name(self, quote: str) -> None:
        s, j = self._s, self._i + 1
        parts: list[str] = []
        while j < self._n:
            c = s[j]
            if c == quote:
                if j + 1 < self._n and s[j + 1] == quote:
                    parts.append(quote)
                    j += 2
                    continue
                self.tokens.append(("qident", "".join(parts)))
                self._i = j + 1
                return
            parts.append(c)
            j += 1
        raise _Unreadable(f"opens a {quote} quoted name it never closes", open_quote=True)

    def _bracket_name(self) -> None:
        end = self._s.find("]", self._i + 1)
        if end < 0:
            raise _Unreadable("opens a [ quoted name it never closes", open_quote=True)
        self.tokens.append(("qident", self._s[self._i + 1 : end]))
        self._i = end + 1

    def _dollar_quote(self, match: re.Match[str]) -> None:
        tag = match.group(0)
        end = self._s.find(tag, match.end())
        if end < 0:
            raise _Unreadable("opens a dollar quote it never closes")
        self.tokens.append(("literal", "$"))
        self._i = end + len(tag)

    # -- words and numbers -------------------------------------------------------------

    def _number(self) -> None:
        # Never absorb '$': PostgreSQL before 15 reads '1$$x$$' as 1 then a dollar quote.
        s, j = self._s, self._i + 1
        while j < self._n and (_is_word_char(s[j], dollar=False) or s[j] == "."):
            j += 1
        self.tokens.append(("word", s[self._i : j].upper()))
        self._i = j

    def _word(self) -> None:
        s, j = self._s, self._i + 1
        while j < self._n and _is_word_char(s[j], dollar=True):
            j += 1
        word = s[self._i : j].upper()
        self._i = j
        if self._r.escape_strings and word == "E" and s.startswith("'", j):
            self._literal("'", backslash=True, opener="E'")
            return
        self.tokens.append(("word", word))


# -- rules over the token stream --------------------------------------------------------

_Hit = tuple[ReadOnlySQLVerdict, str]


def _code(tokens: list[_Token]) -> list[_Token]:
    return [token for token in tokens if token[0] != "comment"]


def _named(token: _Token, names: frozenset[str]) -> bool:
    kind, text = token
    return kind in ("word", "qident") and text.lower() in names


def _prefixed(token: _Token, prefixes: tuple[str, ...]) -> bool:
    kind, text = token
    return kind in ("word", "qident") and text.lower().startswith(prefixes)


def _reads_as_path(name: str) -> bool:
    """A quoted name DuckDB would read as a file, glob or URL (``_PATH_NAME_CHARS``)."""
    return any(ch in _PATH_NAME_CHARS for ch in name) or name.strip().lower().endswith(
        _FILE_NAME_SUFFIXES
    )


def _dangerous_hit(code: list[_Token]) -> _Hit | None:
    in_from_list = False  # between FROM / JOIN and the clause after the list
    table_next = False  # the next token stands where a table does
    dotted = False  # a name at a table's place goes on past the next "." ("main"."x.csv")
    for idx, token in enumerate(code):
        if _named(token, _DANGEROUS_FUNCTIONS):
            return ReadOnlySQLVerdict.DENY_DANGEROUS_FUNCTION, token[1]
        called = code[idx + 1 : idx + 2] == [("punct", "(")]
        if called and _named(token, _FILE_TABLE_FUNCTIONS):
            return ReadOnlySQLVerdict.DENY_DANGEROUS_FUNCTION, token[1]
        if called and _prefixed(token, _DANGEROUS_FUNCTION_PREFIXES):
            return ReadOnlySQLVerdict.DENY_DANGEROUS_FUNCTION, token[1]
        kind, text = token
        if table_next and kind == "literal" and text in _STRING_OPENERS:
            return ReadOnlySQLVerdict.DENY_DANGEROUS_FUNCTION, "FROM '...'"
        if table_next and kind == "qident" and _reads_as_path(text):
            return ReadOnlySQLVerdict.DENY_DANGEROUS_FUNCTION, 'FROM "..."'
        if dotted and token == ("punct", "."):
            dotted, table_next = False, True
            continue
        dotted = (
            table_next
            and kind in ("word", "qident")
            and code[idx + 1 : idx + 2] == [("punct", ".")]
        )
        table_next = False
        if kind == "word" and text in ("FROM", "JOIN"):
            in_from_list = table_next = True
        elif kind == "word" and text in _FROM_LIST_ENDS:
            in_from_list = False
        elif in_from_list and token == ("punct", ","):
            table_next = True
    return None


def _write_hit(code: list[_Token]) -> _Hit | None:
    # 1.3.7: where the last "=" and the last "(" stand, worked out once. Until then each
    # word copied the tokens after it to ask whether one follows, which made the work grow
    # with the square of the text; the answers are the same.
    last_equals = last_open = -1
    for idx, token in enumerate(code):
        if token == ("punct", "="):
            last_equals = idx
        elif token == ("punct", "("):
            last_open = idx
    for idx, (kind, text) in enumerate(code):
        if kind != "word":
            continue
        if text in _WRITE_KEYWORDS:
            called = code[idx + 1 : idx + 2] == [("punct", "(")]
            if text in _WRITE_KEYWORDS_ALSO_FUNCTIONS and called:
                continue
            return ReadOnlySQLVerdict.DENY_WRITE_STATEMENT, text
        if text == "INTO":
            return ReadOnlySQLVerdict.DENY_WRITE_STATEMENT, text
        if text == "PRAGMA" and (last_equals > idx or last_open > idx):
            return ReadOnlySQLVerdict.DENY_WRITE_STATEMENT, text
    return None


# 1.3.7: operator words that may follow a word that names a column, so the word is no
# statement's start. ``end > 5`` and ``commit IS NULL`` compare columns; ``ROLLBACK``,
# ``SET ROLE x``, ``LOAD 'x'`` and ``KILL 1`` do not. Since round 2 also MySQL's ``MEMBER
# OF`` and PostgreSQL's ``OPERATOR(...)``. What may follow each one is read too
# (:func:`_names_a_column`).
_COLUMN_OPERATOR_WORDS: frozenset[str] = frozenset(
    {
        *("AND", "OR", "NOT", "IS", "IN", "LIKE", "ILIKE", "BETWEEN", "GLOB", "REGEXP"),
        *("RLIKE", "MATCH", "SIMILAR", "COLLATE", "ESCAPE", "DIV", "MOD", "XOR", "ISNULL"),
        *("NOTNULL", "SOUNDS", "OVERLAPS", "AT", "MEMBER", "OPERATOR"),
    }
)
# Operator words that end a condition on a column with nothing after them (SQLite's and
# PostgreSQL's ``x ISNULL``). Every other one needs an operand after it: ``LISTEN glob``,
# ``SAVEPOINT at`` and ``PRAGMA like`` are statements whose name is that word.
_POSTFIX_OPERATOR_WORDS: frozenset[str] = frozenset({"ISNULL", "NOTNULL"})
# What ``NOT`` after a column leads into: ``end NOT LIKE 'x'``, ``commit NOT IN (1)``.
# PostgreSQL's ``BEGIN NOT DEFERRABLE`` is a statement.
_AFTER_COLUMN_NOT: frozenset[str] = frozenset(
    {"LIKE", "ILIKE", "IN", "BETWEEN", "SIMILAR", "REGEXP", "RLIKE", "GLOB", "MATCH", "NULL"}
)
# What ``AND`` leads into after ``COMMIT``, ``ROLLBACK``, ``END`` or ``ABORT`` as a statement
# (``COMMIT AND NO CHAIN``, ``ABORT AND CHAIN``); after a column it leads into a condition.
_AFTER_STATEMENT_AND: frozenset[str] = frozenset({"NO", "CHAIN"})
# (1.3.7) What ``AND`` leads into after one statement word only: DuckDB's ``INSTALL AND LOAD
# httpfs`` installs and loads an extension.
_AFTER_WORD_AND: dict[str, frozenset[str]] = {"INSTALL": frozenset({"LOAD"})}
# Punctuation that may start the operand an operator word takes. A word, a number, a
# literal or a quoted name may too; ``,``, ``)``, ``=`` and the like may not, so
# ``NOTIFY glob, 'x'`` is a statement.
_OPERAND_START: frozenset[str] = frozenset({"(", "-", "+", "~", "!", "?", "$", ":", "@"})
# Words that cannot start the operand an operator word takes: ``LOAD like FROM c``,
# ``SET between TO s`` and ``CLUSTER match USING i`` are statements. ``SIMILAR TO`` is the
# one pair where such a word follows a column's operator.
_NOT_AN_OPERAND: frozenset[str] = frozenset(
    {
        *("FROM", "TO", "AS", "ON", "USING", "INTO", "WHERE", "GROUP", "ORDER", "HAVING"),
        *("LIMIT", "OFFSET", "UNION", "EXCEPT", "INTERSECT", "WINDOW", "RETURNING", "FOR"),
    }
)
# Statement words whose grammar reads whatever follows them: SQLite's ``DETACH expr``,
# MySQL's ``KILL expr`` and ``SET @a = 1`` (``SET`` takes a name an operator word may be,
# ``SET isnull = 1``), DuckDB's ``FROM t`` and ``SUMMARIZE DESC t``, and ``PRAGMA``, whose
# name SQLite reads as any word. Nothing after them makes them a column.
_TAKES_ANYTHING: frozenset[str] = frozenset(
    {"DETACH", "KILL", "SET", "FROM", "SUMMARIZE", "PRAGMA"}
)
# Statement words that take a name next, which SQLite, DuckDB, PostgreSQL or MySQL read
# even when it is an operator word (``SAVEPOINT like``, ``DEALLOCATE match``, ``LISTEN
# glob``, MySQL's ``SAVEPOINT isnull``), each with what its grammar takes after that name.
# Such a word with an operator word and nothing after it, or with one of these after it, is
# the statement: ``ANALYZE between (x)``, ``LOCK match IN ACCESS SHARE MODE``.
_AFTER_NAME: dict[str, frozenset[str]] = {
    **dict.fromkeys(
        ("SAVEPOINT", "RELEASE", "DEALLOCATE", "LISTEN", "UNLISTEN", "CLOSE", "USE"),
        frozenset(),
    ),
    **dict.fromkeys(("CHECKPOINT", "REINDEX", "RESET", "UNINSTALL", "TABLE"), frozenset()),
    "ANALYZE": frozenset({"("}),
    "CLUSTER": frozenset({"USING"}),
    "LOCK": frozenset({"IN", "NOWAIT", "READ", "WRITE"}),
    "DECLARE": frozenset(
        {"CURSOR", "BINARY", "INSENSITIVE", "ASENSITIVE", "NO", "SCROLL", "WITH", "WITHOUT"}
    ),
    "HANDLER": frozenset({"OPEN", "READ", "CLOSE"}),
    "PIVOT": frozenset({"ON", "USING", "GROUP", "INTO", "ORDER", "LIMIT"}),
    "UNPIVOT": frozenset({"ON", "INTO", "ORDER", "LIMIT"}),
    "PREPARE": frozenset({"AS", "FROM", "("}),
    "INSTALL": frozenset({"FROM", "VERSION"}),
    "LOAD": frozenset({"FROM"}),
    "FETCH": frozenset({"FROM", "IN"}),
    "MOVE": frozenset({"FROM", "IN"}),
    "NOTIFY": frozenset({","}),
}
# Punctuation a statement word's own grammar takes next: PostgreSQL's ``FETCH -1 FROM c``.
# A ``(`` after any statement word but a function's name is read as the statement's
# (``ANALYZE (VERBOSE)``).
_STATEMENT_PUNCT: dict[str, frozenset[str]] = {
    "FETCH": frozenset({"-", "+"}),
    "MOVE": frozenset({"-", "+"}),
}


# 1.3.7: the statement words that run with nothing after them in SQLite, PostgreSQL,
# MySQL or DuckDB. Any other word alone (``DETACH``, ``RESET``, ``LOAD``) is a syntax error
# as a statement, and as a condition a boolean column of that name. DuckDB's ``START`` and
# MySQL's ``RESTART`` joined in round 2.
_RUNS_ALONE_WORDS: frozenset[str] = frozenset(
    {
        *("ABORT", "ANALYZE", "BEGIN", "CHECKPOINT", "CLUSTER", "COMMIT", "END"),
        *("REINDEX", "RESTART", "ROLLBACK", "SHUTDOWN", "START", "VACUUM"),
    }
)


def _names_a_column(code: list[_Token]) -> bool:
    """Whether a statement word that starts a condition names a column there (1.3.7): what
    follows it continues an expression on a column and no statement word's own grammar.
    ``end > 5``, ``commit IS NULL``, ``source MEMBER OF ('[1]')``, ``close BETWEEN 1 AND
    2`` and ``replace(a, 'b', 'c')`` are columns or calls; ``COMMIT AND NO CHAIN``, ``BEGIN
    NOT DEFERRABLE``, ``ANALYZE (VERBOSE)``, ``SET @a = 1``, ``SAVEPOINT like``, ``LOAD glob
    FROM c`` and ``UNLISTEN *`` are statements. An operator word with no operand after it
    makes no condition (``LISTEN glob``)."""
    word = code[0][1]
    if len(code) == 1:
        return word not in _RUNS_ALONE_WORDS
    if word in _TAKES_ANYTHING:
        return False
    kind, text = code[1]
    after = code[2] if len(code) > 2 else None
    if kind == "punct":
        if text == "(":
            return word in _WRITE_KEYWORDS_ALSO_FUNCTIONS
        if text == "*" and after is None:
            return False  # UNLISTEN *
        return text not in _STATEMENT_PUNCT.get(word, frozenset())
    if kind != "word" or text not in _COLUMN_OPERATOR_WORDS:
        return False
    if after is None:
        return word not in _AFTER_NAME and text in _POSTFIX_OPERATOR_WORDS
    shown = after[1] if after[0] in ("word", "punct") else ""
    if shown in _AFTER_NAME.get(word, frozenset()):
        return False
    return _operator_continues(text, after, word)


def _operator_continues(text: str, after: _Token, word: str = "") -> bool:
    """Whether ``after`` continues an expression after the operator word ``text`` that
    follows a column (1.3.7), the statement word ``word`` before it."""
    kind, shown = after
    if text == "AND" and kind == "word" and shown in _AFTER_STATEMENT_AND:
        return False
    if text == "AND" and kind == "word" and shown in _AFTER_WORD_AND.get(word, ()):
        return False
    if text == "NOT":
        return kind == "word" and shown in _AFTER_COLUMN_NOT
    if text == "IN" and after != ("punct", "("):
        return False  # PostgreSQL's FETCH IN c, MOVE IN c
    if text == "MEMBER":
        return after == ("word", "OF")  # MySQL's MEMBER OF (json) and nothing else
    if text == "OPERATOR":
        return after == ("punct", "(")  # PostgreSQL's OPERATOR(schema.op)
    if text in _POSTFIX_OPERATOR_WORDS:
        return True
    if kind == "word":
        return shown not in _NOT_AN_OPERAND or (text, shown) == ("SIMILAR", "TO")
    return kind != "punct" or shown in _OPERAND_START


def _statement_led_hit(tokens: list[_Token]) -> _Hit | None:
    """A condition fragment that starts a statement of its own (1.3.7), read as a statement
    field is read: its first word is a statement word of PostgreSQL, MySQL, SQLite or
    DuckDB (:data:`_ROW_TEXT_STATEMENTS`), and what follows does not make it a column
    (:func:`_names_a_column`). ``CHECKPOINT``, ``SET ROLE x``, ``LOAD 'x'``, ``EXPORT
    DATABASE 'd'`` and ``ROLLBACK`` are refused as the statement field refuses them; ``SHOW
    TABLES`` passes as it does there. A word alone counts only when it runs alone
    (:data:`_RUNS_ALONE_WORDS`)."""
    code = _code(tokens)
    if not code or code[0][0] != "word" or code[0][1] not in _ROW_TEXT_STATEMENTS:
        return None
    if _names_a_column(code):
        return None
    return _check_statement(tokens)


# Normalised fragment names that make a field an ordering, never a condition: a term after
# ``ORDER BY`` or ``GROUP BY`` is a column or an expression, and no statement starts there.
# Decided by the name rules' own reading of the key (:func:`_ordering_name`), never by a word
# inside a key: ``recorder``, ``ordersFilter`` and ``sortedWhere`` are no orderings.
_ORDERING_NAMES: frozenset[str] = frozenset(
    {
        *("sort", "sortby", "orderby", "groupby", "sortorder", "sortdirection", "sortdir"),
        *("orderdirection", "orderdir"),
    }
)
_ORDERING_ROOTS: tuple[str, ...] = ("orderby", "sortby", "groupby", "sort")


def _ordering_name(name: str) -> bool:
    """Whether a normalised fragment name names an ordering (1.3.7): one of
    :data:`_ORDERING_NAMES`, a name the ``orderby`` suffix rule reads (``customOrderBy``), or
    an ordering root followed by a SQL text word (``orderBySql``, ``sortRaw``)."""
    if name in _ORDERING_NAMES or name.endswith("orderby"):
        return True
    return any(
        name.startswith(root) and name[len(root) :] in _SQL_TEXT_WORDS for root in _ORDERING_ROOTS
    )


def _check_statement(tokens: list[_Token]) -> _Hit | None:
    code = _code(tokens)
    for idx, (kind, text) in enumerate(code):
        if kind == "punct" and text == "\\":
            # Outside a literal a backslash is a client command (psql's \!, mysql's \g).
            return ReadOnlySQLVerdict.DENY_STACKED_STATEMENT, text
        if kind == "punct" and text == ";" and idx + 1 < len(code):
            return ReadOnlySQLVerdict.DENY_STACKED_STATEMENT, text
    hit = _dangerous_hit(code) or _write_hit(code)
    if hit is not None:
        return hit
    lead = next((token for token in code if token != ("punct", "(")), None)
    if lead is None:
        return None  # nothing but comments and parentheses: nothing runs
    if lead[0] != "word" or lead[1] not in _READ_STATEMENT_KEYWORDS:
        return ReadOnlySQLVerdict.DENY_WRITE_STATEMENT, lead[1]
    return None


# Words that start a statement in PostgreSQL, MySQL, SQLite or DuckDB (0.19.1): text in a
# row field's place that starts with one, or puts one after a ``;``, is a statement. A list
# of words to refuse, so it errs wide: an English word that is also a statement
# (``Update address``, ``Thanks; start Monday``) is refused in a row field too.
_ROW_TEXT_STATEMENTS: frozenset[str] = (
    _READ_STATEMENT_KEYWORDS
    | _WRITE_KEYWORDS
    | frozenset(
        {
            "ABORT",
            "ANALYZE",
            "BEGIN",
            "BINLOG",
            "CACHE",
            "CHANGE",
            "CHECK",
            "CHECKPOINT",
            "CHECKSUM",
            "CLONE",
            "CLOSE",
            "CLUSTER",
            "COMMENT",
            "COMMIT",
            "DEALLOCATE",
            "DECLARE",
            "DETACH",
            "DISCARD",
            "END",
            "EXPORT",
            "FETCH",
            "FLUSH",
            "FORCE",
            "FROM",
            "HANDLER",
            "HELP",
            "IMPORT",
            "INSTALL",
            "KILL",
            "LISTEN",
            "LOAD",
            "LOCK",
            "MOVE",
            "NOTIFY",
            "OPTIMIZE",
            "PIVOT",
            "PRAGMA",
            "PREPARE",
            "PURGE",
            "REASSIGN",
            "REFRESH",
            "REINDEX",
            "RELEASE",
            "RENAME",
            "REPAIR",
            "RESET",
            "RESTART",
            "ROLLBACK",
            "SAVEPOINT",
            "SECURITY",
            "SET",
            "SHUTDOWN",
            "SOURCE",
            "START",
            "STOP",
            "SUMMARIZE",
            "SYSTEM",
            "TABLE",
            "UNINSTALL",
            "UNLISTEN",
            "UNLOCK",
            "UNPIVOT",
            "USE",
            "XA",
        }
    )
)
# A server may splice row text bare (``VALUES <text>``) or inside quotes it adds
# (``VALUES ('<text>')``), so it is read three ways: as written, after a ``'`` and after a
# ``"``. ``x'); DROP TABLE users; --`` stacks a statement only in the second.
_ROW_TEXT_PREFIXES: tuple[str, ...] = ("", "'", '"')


def _check_row_text(tokens: list[_Token]) -> _Hit | None:
    code = [token for token in _code(tokens) if token != ("punct", "(")]
    if code and code[0][0] == "word" and code[0][1] in _ROW_TEXT_STATEMENTS:
        return _check_statement(tokens)
    for idx, (kind, text) in enumerate(code[:-1]):
        after = code[idx + 1]
        if (kind, text) == ("punct", ";") and after[0] == "word":
            if after[1] in _ROW_TEXT_STATEMENTS:
                return ReadOnlySQLVerdict.DENY_STACKED_STATEMENT, text
    return None


def _check_fragment(tokens: list[_Token]) -> _Hit | None:
    code = _code(tokens)
    for token in code:
        if (token[0] == "word" and token[1] in _SUBQUERY_KEYWORDS) or _named(
            token, _TABLE_READING_FUNCTIONS
        ):
            return ReadOnlySQLVerdict.DENY_SUBQUERY_IN_FRAGMENT, token[1]
    for kind, text in tokens:
        if kind == "comment":
            return ReadOnlySQLVerdict.DENY_COMMENT_IN_FRAGMENT, text
    depth = 0
    for kind, text in code:
        if kind == "word" and text == "UNION":
            return ReadOnlySQLVerdict.DENY_STACKED_STATEMENT, text
        if kind != "punct":
            continue
        if text in (";", "\\"):
            return ReadOnlySQLVerdict.DENY_STACKED_STATEMENT, text
        if text == "(":
            depth += 1
        elif text == ")":
            depth -= 1
            if depth < 0:
                return ReadOnlySQLVerdict.DENY_STACKED_STATEMENT, text
    if depth:
        return ReadOnlySQLVerdict.DENY_STACKED_STATEMENT, "("
    return _dangerous_hit(code) or _write_hit(code)


# -- names -------------------------------------------------------------------------------

_BARE_NAME_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_$]*")
_NAME_QUOTES: dict[str, str] = {'"': '"', "`": "`", "[": "]"}
_MAX_NAME_PARTS = 3
# Refused inside a quoted name, so the text reads as one name under every dialect, even
# one that does not take that quote for a name (PostgreSQL reads ``[`` as code).
_NOT_IN_QUOTED_NAME: frozenset[str] = frozenset("\"`[]'\\;#")
_COMMENT_MARKS: tuple[str, ...] = ("--", "/*", "*/")


def _name_quotes(readings: tuple[str, ...]) -> frozenset[str]:
    """Opening quotes any of ``readings`` reads as a quoted name."""
    quotes: set[str] = set()
    for reading in readings:
        rules = _RULES[reading]
        if not rules.double_quote_string:
            quotes.add('"')
        if rules.backtick_identifiers:
            quotes.add("`")
        if rules.bracket_identifiers:
            quotes.add("[")
    return frozenset(quotes)


def _quoted_body_problem(body: str) -> str | None:
    if not body:
        return "empty quoted name"
    for ch in body:
        if ch in _NOT_IN_QUOTED_NAME or ord(ch) < 32 or ch == "\x7f":
            return ch
    for mark in _COMMENT_MARKS:
        if mark in body:
            return mark
    return None


def _name_problem(text: str, quotes: frozenset[str]) -> str | None:
    """``None`` when ``text`` is a name; else what stops it being one (never the text)."""
    if text == "":
        return None  # names nothing; the server's own default applies
    i, n = 0, len(text)
    for _part in range(_MAX_NAME_PARTS):
        ch = text[i]
        if ch in _NAME_QUOTES:
            if ch not in quotes:
                return ch
            end = text.find(_NAME_QUOTES[ch], i + 1)
            if end < 0:
                return ch
            problem = _quoted_body_problem(text[i + 1 : end])
            if problem is not None:
                return problem
            i = end + 1
        elif ch == "*" and i + 1 == n:
            return None  # ``*`` or ``t.*``: every column
        else:
            match = _BARE_NAME_RE.match(text, i)
            if match is None:
                return ch
            i = match.end()
        if i == n:
            return None
        if text[i] != ".":
            return text[i]
        i += 1
        if i == n:
            return "."
    return "."  # a fourth dotted part


def _require_str_frozenset(name: str, value: object) -> frozenset[str]:
    if not isinstance(value, frozenset):
        raise TypeError(f"{name} must be a frozenset[str]; got {type(value).__name__}")
    for member in value:
        if not isinstance(member, str):
            raise TypeError(f"{name} members must be str; got {type(member).__name__}")
    return value


def _norm(name: str) -> str:
    """``whereClause``, ``where_clause`` and ``WHERE-CLAUSE`` all become ``whereclause``."""
    return _NOT_ALNUM_RE.sub("", name.lower())


class ReadOnlySQLGuard:
    """Refuse SQL in tool arguments that does more than one read.

    Anchors CVE-2026-125322 (a subquery in a ``where`` fragment), CVE-2026-61789 (a
    second statement hidden from a read-only check by MySQL's ``--`` rule) and
    CVE-2026-63129 (``whereClause``, ``stateFilter``, ``tableName`` and ``insert_data``'s
    column keys spliced into SQL) and CVE-2026-77367 (Daptin's ``sort``). The guard tokenises; it never runs, parses into a plan
    or rewrites the SQL.

    Engine control: the guard is a second line, not the first. For DuckDB, run tool SQL on
    a connection after ``SET enable_external_access = false`` and
    ``SET lock_configuration = true``. There a quoted path name and ``read_csv(...)`` both
    raise ``PermissionException``, and ``SET enable_external_access = true`` then fails, so
    no spelling the guard has not listed reads a file (bagel-mcp's own fix for
    CVE-2026-138027 runs each SELECT that way).

    Args:
        statement_fields: Argument names whose value is a whole statement. Defaults to
            :data:`DEFAULT_STATEMENT_FIELDS`.
        fragment_fields: Argument names whose value is spliced into a fixed query.
            Defaults to :data:`DEFAULT_FRAGMENT_FIELDS`.
        identifier_fields: Argument names whose value is a table, column, schema or
            database name. Defaults to :data:`DEFAULT_IDENTIFIER_FIELDS`.
        row_fields: Argument names whose value is a row (or a list of rows) whose keys
            are column names. Defaults to :data:`DEFAULT_ROW_FIELDS`.
        dialect: ``"postgres"``, ``"mysql"``, ``"sqlite"`` or ``"generic"`` (every one of
            the three; the default, and the right choice when the database is unknown).
        match_aliases: Match field names after normalisation, with the fragment suffix
            rule and the statement aliases (see the module docstring). ``False``
            compares names exactly, as before 0.10.36; the identifier and row fields
            still apply, by exact name. Pass ``identifier_fields=frozenset()`` and
            ``row_fields=frozenset()`` too for the 0.10.35 reading.

    Raises:
        TypeError: A field set is not a frozenset of str, ``dialect`` is not a str or
            ``match_aliases`` is not a bool.
        ValueError: ``dialect`` is not one of :data:`DIALECTS`, a name normalises to
            nothing, or a name would be read as two kinds of field (in two sets, or in
            one set while the alias rules read it as another kind).
    """

    def __init__(
        self,
        *,
        statement_fields: frozenset[str] = DEFAULT_STATEMENT_FIELDS,
        fragment_fields: frozenset[str] = DEFAULT_FRAGMENT_FIELDS,
        identifier_fields: frozenset[str] = DEFAULT_IDENTIFIER_FIELDS,
        row_fields: frozenset[str] = DEFAULT_ROW_FIELDS,
        dialect: str = "generic",
        match_aliases: bool = True,
    ) -> None:
        sets = {
            _STATEMENT: _require_str_frozenset("statement_fields", statement_fields),
            _FRAGMENT: _require_str_frozenset("fragment_fields", fragment_fields),
            _IDENTIFIER: _require_str_frozenset("identifier_fields", identifier_fields),
            _ROW: _require_str_frozenset("row_fields", row_fields),
        }
        if not isinstance(dialect, str):
            raise TypeError(f"dialect must be a str; got {type(dialect).__name__}")
        if dialect not in DIALECTS:
            raise ValueError(f"dialect must be one of {sorted(DIALECTS)}; got {dialect!r}")
        if not isinstance(match_aliases, bool):
            raise TypeError(f"match_aliases must be a bool; got {type(match_aliases).__name__}")
        self._match_aliases = match_aliases
        if match_aliases:
            for kind, names in sets.items():
                empty = sorted(name for name in names if not _norm(name))
                if empty:
                    raise ValueError(f"{kind} field names normalise to nothing: {empty}")
        self._names = {
            kind: frozenset(_norm(n) for n in names) if match_aliases else names
            for kind, names in sets.items()
        }
        for kind, names in sets.items():
            for name in sorted(names):
                read_as = self._role(name, None)
                if read_as != kind:
                    raise ValueError(
                        f"field {name!r} would be read as both {kind} and {read_as} "
                        "(it is in two sets, or the alias rules read it as another kind); "
                        "a name may sit in one set only"
                    )
        self._readings = _GENERIC_READINGS if dialect == "generic" else (dialect,)
        self._quotes = _name_quotes(self._readings)

    def evaluate(self, args: Mapping[str, Any] | None) -> ReadOnlySQLDecision:
        """Decide whether the SQL in the call's arguments only reads.

        Values are walked at any depth, as ``FilterEvalRCEGuard`` walks them: inside
        mappings, lists, tuples and sets, with ``bytes`` decoded as strict UTF-8. A string
        is read as a fragment when a key on its path is a fragment field, otherwise as a
        statement when one is a statement field, otherwise as a name when its own key is
        an identifier field (or ``name`` inside a mapping under one); other strings are
        not read. A row field's mapping has its keys read as names, and its values left
        unread except under a key that is itself a statement or fragment field
        (``data.sql``). Since 1.3.7 a mapping's keys under a fragment or identifier field
        are read as that field's values are, and text is read as it is held: a ``str`` or a
        ``UserString``'s ``.data`` copied to an exact ``str`` (``str.__str__``) and
        compared with ``str()`` of it as exact copies, so a subclass's ``__eq__`` decides
        nothing, and bytes from their own storage (``bytes.__bytes__``, bytearray's own
        copy) and also as ``bytes()`` gives them. A pydantic model, a dataclass or a named
        tuple is read by its fields, as a mapping. Refused as ``DENY_UNINSPECTABLE``:
        arguments
        that are not a mapping, nesting deeper than 32 levels, a container that contains
        itself, bytes that are not UTF-8 or whose reading fails, text whose ``str()`` raises
        or differs from the text it holds, text any reading cannot tokenise or that holds a
        NUL or an unpaired surrogate, and any object in a statement or fragment field that
        is not text, a number, a bool or ``None``. In an identifier field anything but
        text, ``None`` or a container is ``DENY_NOT_AN_IDENTIFIER``.

        Since 1.3.7 the whole call is first read for what cannot be read, in every field and
        every reading, and only then for what the SQL does: a refusal of unreadable input
        is the one returned whatever another field holds, so shadow enforcement, which
        never waives it, never runs a call the guard could not read.

        Args:
            args: The tool call's argument dict. ``None`` (no args) is allowed.

        Returns:
            :class:`ReadOnlySQLDecision`. Callers map ``allowed=False`` to a refusal.
        """
        if args is None:
            return self._allow("no args to inspect")
        if not isinstance(args, Mapping):
            return self._deny_uninspectable(
                "args", "is not a mapping, so no field name says how to read it", None
            )
        try:
            return self._evaluate(args)
        except Exception:  # a guard never raises: what it cannot read is refused
            return self._deny_uninspectable(
                "args", "raised an error while it was read, so it cannot be read", None
            )

    def _evaluate(self, args: Mapping[str, Any]) -> ReadOnlySQLDecision:
        top = frozenset({id(args)})
        for unreadable in (True, False):
            for key, value in args.items():
                field = _key_text(key)
                if field is None:
                    return self._deny_uninspectable("args", _KEY_TEXT_WHY, None)
                role = self._role(key, None)
                decision = self._scan_value(
                    field,
                    value,
                    role=role,
                    led=self._led(key, role, led=False),
                    depth=1,
                    ancestors=top,
                    unreadable=unreadable,
                )
                if decision is not None:
                    return decision
        return self._allow("no read-only SQL rule broken")

    def _key(self, key: object) -> object:
        if self._match_aliases and isinstance(key, str):
            return _norm(key)
        return key

    def _role(self, key: object, inherited: str | None) -> str | None:
        # A fragment anywhere on the path wins: it is the stricter reading. A statement
        # then wins over a name; the identifier and row roles are a key's own, never
        # inherited through a mapping (a list keeps its field's role).
        name = self._key(key)
        if inherited == _ROW_VALUE:
            # Inside a row a key is a column, so only the configured names count, never the
            # alias rules: a ``stateFilter`` column is data. Until 0.10.36 every key was
            # read this way at any depth, and 0.10.36's row fields must not read less.
            for role in (_FRAGMENT, _STATEMENT):
                if name in self._names[role]:
                    return role
            return _ROW_VALUE
        alias = name if self._match_aliases and isinstance(name, str) else ""
        if inherited == _FRAGMENT or name in self._names[_FRAGMENT]:
            return _FRAGMENT
        if alias and (
            alias.endswith(_FRAGMENT_SUFFIXES)
            or alias in _FRAGMENT_NAMES
            or any(
                alias.startswith(root) and alias[len(root) :] in _SQL_TEXT_WORDS
                for root in _FRAGMENT_ROOTS
            )
        ):
            return _FRAGMENT
        if inherited == _STATEMENT or name in self._names[_STATEMENT]:
            return _STATEMENT
        if alias in _STATEMENT_ALIASES or (
            len(alias) > 3 and alias.endswith("sql") and not alias.endswith(_SQL_PRODUCT_NAMES)
        ):
            return _STATEMENT
        if name in self._names[_IDENTIFIER] or (inherited == _IDENTIFIER and name == "name"):
            return _IDENTIFIER
        if name in self._names[_ROW]:
            return _ROW
        return None

    def _led(self, key: object, role: str | None, *, led: bool) -> bool:
        """Whether a fragment under ``key`` is read for a statement it starts (1.3.7): once a
        key on its path that the name rules read as a fragment names a condition (``where``,
        ``filter``, ``stateFilter``, ``having``), never under orderings alone (``order_by``,
        ``sort``, ``groupBy``), whose terms are columns: ``ORDER BY end`` and ``commit DESC``
        name columns. A key under a fragment that no name rule reads as one (``recorder``,
        ``border``) keeps what its field says."""
        if led or role != _FRAGMENT or self._role(key, None) != _FRAGMENT:
            return led
        return not (isinstance(key, str) and _ordering_name(_norm(key)))

    def _scan_value(
        self,
        field: str,
        value: Any,
        *,
        role: str | None,
        led: bool,
        depth: int,
        ancestors: frozenset[int],
        unreadable: bool,
    ) -> ReadOnlySQLDecision | None:
        """Inspect a str or bytes value, or walk a container; ``None`` when nothing fires.
        With ``unreadable`` only what cannot be read is refused (the first pass); ``led``
        says whether a fragment here is read for a statement it starts (:meth:`_led`)."""
        if isinstance(value, (str, bytes, bytearray, memoryview, UserString)):
            if role in (None, _ROW_VALUE):
                return None  # a column's value inside a row is data a server binds
            if isinstance(value, (str, UserString)):
                own = _own_text(value)
                if own is None:
                    return self._deny_uninspectable(field, _OWN_TEXT_WHY, None)
                texts = [own]
            else:
                # (1.3.7) from the value's own storage, and as bytes() gives it too
                raws = own_bytes(value)
                if raws is None:
                    return self._deny_uninspectable(field, _BYTES_WHY, None)
                texts = []
                for raw in raws:
                    try:
                        texts.append(raw.decode("utf-8"))
                    except UnicodeDecodeError:
                        if role not in (_ROW, _ROW_ITEM):
                            return self._deny_uninspectable(
                                field, "is bytes that are not valid UTF-8", None
                            )
                        # A server that splices row text may decode it leniently: the
                        # ASCII ``;`` and keywords survive, so read it that way.
                        texts.append(raw.decode("utf-8", errors="replace"))
            for text in texts:
                decision = self._text_decision(field, text, role, led=led, unreadable=unreadable)
                if decision is not None:
                    return decision
            return None
        children: list[tuple[str, Any, str | None, bool]]
        named = value if isinstance(value, Mapping) else None
        if named is None and role in (None, _ROW, _ROW_ITEM, _ROW_VALUE):
            named = object_fields(value)
        if named is not None:
            if role in (_ROW, _ROW_ITEM) and not unreadable:
                decision = self._check_row_keys(field, named)
                if decision is not None:
                    return decision
            inherited = _ROW_VALUE if role in (_ROW, _ROW_ITEM) else role
            children = []
            if role in (_ROW, _ROW_ITEM, _FRAGMENT, _IDENTIFIER):
                # 1.3.7: a key is text a server splices in as well (a row's column, the
                # condition or ORDER BY term an ORM builds from a mapping's key), read in
                # the place it stands: as a name in a row or under a name, as a fragment
                # under a fragment
                key_role = _IDENTIFIER if role in (_ROW, _ROW_ITEM) else role
                key_role = _FRAGMENT_KEY if key_role == _FRAGMENT else key_role
                keys = [
                    (f"{field}.keys[{idx}]", key, key_role, False)
                    for idx, key in enumerate(named)
                    if isinstance(key, (str, bytes, bytearray, UserString))
                ]
                if role not in (_ROW, _ROW_ITEM) or unreadable:
                    children += keys
            for key, item in named.items():
                key_text = _key_text(key)
                if key_text is None:
                    return self._deny_uninspectable(field, _KEY_TEXT_WHY, None)
                child_role = self._role(key, inherited)
                led_here = self._led(key, child_role, led=led)
                children.append((f"{field}.{key_text}", item, child_role, led_here))
        elif isinstance(value, (Sequence, Set, ValuesView)):
            item_role = _ROW_ITEM if role in (_ROW, _ROW_ITEM) else role
            children = [(f"{field}[{idx}]", item, item_role, led) for idx, item in enumerate(value)]
        elif role == _IDENTIFIER and value is not None:
            if unreadable:
                return None  # not text: the second pass refuses it as no name
            return self._deny_not_a_name(field, type(value).__name__, "is not text")
        elif (
            role in (None, _ROW, _ROW_ITEM, _ROW_VALUE)
            or value is None
            or isinstance(value, (int, float, Decimal, Fraction))
        ):
            return None  # bool is an int; numbers render as numbers; None names nothing
        else:
            return self._deny_uninspectable(
                field, f"holds a {type(value).__name__}, which the guard cannot read as SQL", None
            )
        if depth >= _MAX_DEPTH:
            return self._deny_uninspectable(field, f"nests deeper than {_MAX_DEPTH} levels", None)
        if id(value) in ancestors:
            return self._deny_uninspectable(field, "contains itself", None)
        inner = ancestors | {id(value)}
        for child_field, child, child_role, child_led in children:
            decision = self._scan_value(
                child_field,
                child,
                role=child_role,
                led=child_led,
                depth=depth + 1,
                ancestors=inner,
                unreadable=unreadable,
            )
            if decision is not None:
                return decision
        return None

    def _text_decision(
        self, field: str, text: str, role: str, *, led: bool, unreadable: bool
    ) -> ReadOnlySQLDecision | None:
        """Inspect one reading of a text value, by its role (the first pass only for what
        cannot be read)."""
        if unreadable:
            return self._unreadable_text(field, text, role)
        if role == _IDENTIFIER:
            return self._check_name(field, text)
        if role in (_ROW, _ROW_ITEM):
            return self._inspect_row_text(field, text)
        return self._inspect(field, text, role, led=led)

    def _unreadable_text(self, field: str, text: str, role: str) -> ReadOnlySQLDecision | None:
        """The first pass over one text (1.3.7): refused as ``DENY_UNINSPECTABLE`` when it
        holds a NUL or an unpaired surrogate, or when a reading cannot tokenise it (for row
        text, other than a string left open at the end, which row text tolerates)."""
        found = _NOT_SQL_TEXT.search(text)
        if found is not None:
            why = _NUL_WHY if found.group() == "\x00" else _SURROGATE_WHY
            return self._deny_uninspectable(field, why, None)
        if role == _IDENTIFIER:
            return None
        prefixes = _ROW_TEXT_PREFIXES if role in (_ROW, _ROW_ITEM) else ("",)
        for reading in self._readings:
            for prefix in prefixes:
                try:
                    _Lexer(prefix + text, _RULES[reading]).run()
                except _Unreadable as exc:
                    if exc.open_quote and role in (_ROW, _ROW_ITEM):
                        continue
                    return self._deny_uninspectable(field, exc.why, reading)
        return None

    def _inspect(
        self, field: str, text: str, role: str, *, led: bool
    ) -> ReadOnlySQLDecision | None:
        check = _check_fragment if role in (_FRAGMENT, _FRAGMENT_KEY) else _check_statement
        led = role == _FRAGMENT and led
        for reading in self._readings:
            try:
                tokens = _Lexer(text, _RULES[reading]).run()
            except _Unreadable as exc:
                return self._deny_uninspectable(field, exc.why, reading)
            hit = check(tokens) or (_statement_led_hit(tokens) if led else None)
            if hit is not None:
                return self._deny(field, role, reading, *hit)
        return self._refuse_nul(field, text)

    def _refuse_nul(self, field: str, text: str) -> ReadOnlySQLDecision | None:
        """Refuse text holding a NUL anywhere (1.3.7). The tokeniser refused one in code,
        but one inside a literal, a comment or a quoted name passed: a C driver stops at
        it, so the server runs other SQL than the guard read (``SELECT 'a`` then more).
        The first pass (:meth:`_unreadable_text`) refuses it before any other rule; this
        stays as the second pass's own check."""
        if "\x00" not in text:
            return None
        return self._deny_uninspectable(field, _NUL_WHY, None)

    def _inspect_row_text(self, field: str, text: str) -> ReadOnlySQLDecision | None:
        """Text where a row belongs (0.19.1): no row, so one bound value or SQL a server
        splices in, bare or inside quotes it adds (``_ROW_TEXT_PREFIXES``). Under every
        dialect and both splices it is checked as a statement when it starts like one
        (``DELETE FROM users``) and refused when it stacks one after a ``;``; any other text
        is a value and passes. A string or quoted name left open at the end (``O'Brien``)
        is tolerated once the tokens before it pass the same check; anything else the
        tokeniser cannot read (a NUL, a carriage return in a line comment, a comment left
        open) is refused."""
        for reading in self._readings:
            for prefix in _ROW_TEXT_PREFIXES:
                lexer = _Lexer(prefix + text, _RULES[reading])
                try:
                    tokens = lexer.run()
                except _Unreadable as exc:
                    hit = _check_row_text(lexer.tokens)
                    if hit is not None:
                        return self._deny(field, "statement in a row field", reading, *hit)
                    if not exc.open_quote:
                        return self._deny_uninspectable(field, exc.why, reading)
                    continue
                hit = _check_row_text(tokens)
                if hit is not None:
                    return self._deny(field, "statement in a row field", reading, *hit)
        return self._refuse_nul(field, text)

    def _check_name(self, field: str, text: str) -> ReadOnlySQLDecision | None:
        problem = _name_problem(text, self._quotes)
        if problem is None:
            return None
        return self._deny_not_a_name(field, problem, "is not a bare or quoted name")

    def _check_row_keys(self, field: str, row: Mapping[Any, Any]) -> ReadOnlySQLDecision | None:
        # The keys are column names a server splices in; the values are data it binds.
        for idx, key in enumerate(row):
            where = f"{field}.keys[{idx}]"
            if isinstance(key, str):
                decision = self._check_name(where, key)
            else:
                decision = self._deny_not_a_name(where, type(key).__name__, "is not text")
            if decision is not None:
                return decision
        return None

    def _deny_not_a_name(self, field: str, problem: str, why: str) -> ReadOnlySQLDecision:
        verdict = ReadOnlySQLVerdict.DENY_NOT_AN_IDENTIFIER
        shown = problem if len(problem) <= _TOKEN_SHOWN else problem[:_TOKEN_SHOWN] + "..."
        logger.warning(
            "readonly_sql_refused",
            matched_field=_loggable(field),
            verdict=verdict.value,
            token=_loggable(shown),
        )
        return ReadOnlySQLDecision(
            allowed=False,
            verdict=verdict,
            detail=(
                f"field {field!r} read as a name {why}: {verdict.value} at {shown!r} "
                "(a name is up to three dotted parts, each bare or quoted; the value is "
                "not repeated here)"
            ),
            matched_field=field,
            matched_pattern=shown,
        )

    def _allow(self, reason: str) -> ReadOnlySQLDecision:
        return ReadOnlySQLDecision(
            allowed=True,
            verdict=ReadOnlySQLVerdict.ALLOW,
            detail=reason,
            matched_field=None,
            matched_pattern=None,
        )

    def _deny(
        self, field: str, role: str, reading: str, verdict: ReadOnlySQLVerdict, token: str
    ) -> ReadOnlySQLDecision:
        shown = token if len(token) <= _TOKEN_SHOWN else token[:_TOKEN_SHOWN] + "..."
        logger.warning(
            "readonly_sql_refused",
            matched_field=_loggable(field),
            verdict=verdict.value,
            token=_loggable(shown),
            dialect=reading,
        )
        return ReadOnlySQLDecision(
            allowed=False,
            verdict=verdict,
            detail=(
                f"field {field!r} read as a {role}: {verdict.value} at token {shown!r} "
                f"(read as {reading} SQL)"
            ),
            matched_field=field,
            matched_pattern=shown,
        )

    def _deny_uninspectable(self, field: str, why: str, reading: str | None) -> ReadOnlySQLDecision:
        logger.warning(
            "readonly_sql_uninspectable",
            matched_field=_loggable(field),
            reason=why,
            dialect=reading,
        )
        where = f" when read as {reading} SQL" if reading else ""
        return ReadOnlySQLDecision(
            allowed=False,
            verdict=ReadOnlySQLVerdict.DENY_UNINSPECTABLE,
            detail=(
                f"field {field!r} {why}{where}, so the guard cannot inspect all of it; "
                "refused rather than skipped"
            ),
            matched_field=field,
            matched_pattern="uninspectable",
        )


__all__ = [
    "DEFAULT_FRAGMENT_FIELDS",
    "DEFAULT_IDENTIFIER_FIELDS",
    "DEFAULT_ROW_FIELDS",
    "DEFAULT_STATEMENT_FIELDS",
    "DIALECTS",
    "ReadOnlySQLDecision",
    "ReadOnlySQLGuard",
    "ReadOnlySQLVerdict",
]
