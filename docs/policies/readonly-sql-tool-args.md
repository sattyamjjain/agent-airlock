# Read-only SQL guard for tool arguments (CVE-2026-125322, CVE-2026-61789, CVE-2026-63129, CVE-2026-77367)

`agent_airlock.mcp_spec.readonly_sql_guard.ReadOnlySQLGuard` checks the SQL a model puts
in a database tool's arguments before the tool runs it. Put it in front of any tool that
promises read-only access.

## Why

Database servers ran model-written SQL, or spliced a model's text into SQL they built:

| CVE | Server | What got through |
|---|---|---|
| [CVE-2026-125322](https://nvd.nist.gov/vuln/detail/CVE-2026-125322) (CWE-89) | pgEdge Postgres MCP Server below 1.1.0 | The `where` parameter of `count_rows` took a subquery on another table, so the row count leaked that table's contents one predicate at a time |
| [CVE-2026-61789](https://nvd.nist.gov/vuln/detail/CVE-2026-61789) (CWE-436) | bytebase DBHub below 0.22.6 | The read-only check treated every `--` as a comment. MySQL and MariaDB need whitespace after it, so `--1` is two minus signs to them, and a second statement after it ran |
| [CVE-2026-63129](https://github.com/advisories/GHSA-2m9m-6cr5-9x25) (CWE-89) | `@connorbritain/mssql-mcp-server` 0.5.2 and below (`-core` 0.5.0, `-reader` and `-writer` 0.4.2 and below; fixed in 0.6.0 / 0.5.0) | `tableName` and `whereClause` in `update_data` and `delete_data`, `insert_data`'s column keys, the DDL tools' names and the reader's `list_databases` `stateFilter` (reachable with `READONLY=true`) were spliced into SQL: stacked statements, and `xp_cmdshell` where it is enabled. Before 0.10.36 the guard matched field names exactly, so it read none of them |
| [CVE-2026-77367](https://github.com/advisories/GHSA-hq2p-f2vj-v3cm) (CWE-89) | Daptin | Unauthenticated SQL injection through the `sort` parameter. `sort` was no field the guard read |

The same two shapes apply to any server that splices a model's text into SQL or trusts a
"read-only" check that tokenises differently from its database.

## What it refuses

The guard reads four kinds of argument, chosen by the argument's name: statements,
fragments, names and rows.

**Statement fields** hold one whole statement (`sql`, `query`, `statement` by default).

| Verdict | When |
|---|---|
| `DENY_STACKED_STATEMENT` | A `;` followed by anything but whitespace or comments, or a backslash outside a literal (a client command such as psql's `\!`) |
| `DENY_WRITE_STATEMENT` | The statement does not start with `SELECT`, `WITH`, `VALUES`, `SHOW`, `DESCRIBE` / `DESC` or `EXPLAIN`; or a data-changing keyword appears anywhere outside a literal (`INSERT`, `UPDATE`, `DELETE`, `MERGE`, `UPSERT`, `REPLACE`, `TRUNCATE`, `DROP`, `ALTER`, `CREATE`, `GRANT`, `REVOKE`, `COPY`, `CALL`, `EXEC`, `EXECUTE`, `DO`, `VACUUM`, `ATTACH`, a `PRAGMA` that sets a value, `SELECT ... INTO`) |
| `DENY_DANGEROUS_FUNCTION` | A call that reads or writes server files or reads their metadata, runs commands, connects to another server or runs SQL held in a string: `pg_read_file`, `pg_read_binary_file`, `pg_ls_dir`, `pg_stat_file`, `pg_current_logfile`, adminpack's `pg_logdir_ls`, `lo_import`, `lo_export`, `dblink`, and since 0.20.0 any call whose name starts with `dblink_` (the whole `dblink` extension), `pg_ls_` (the server directory listers), `pg_file_` (adminpack's file functions), `crosstab` (tablefunc's `crosstab` family), `run_command_on_` (Citus's `run_command_on_*` family) or `pg_background_` (pg_background's functions), so names a later release adds to those families are refused too, while a column so named, with no `(` after it, passes. The guard does not read inside string literals, so every function of core PostgreSQL, dblink, tablefunc, xml2, Citus and pg_background that runs SQL held in a string argument is refused whatever that SQL says: core's `query_to_xml` (and its two schema variants), `ts_stat` and `ts_rewrite` (its three-`tsquery` form too); the `dblink` family; tablefunc's `crosstab` family and `connectby`; xml2's `xpath_table`; Citus's `run_command_on_workers`, `run_command_on_all_nodes`, `run_command_on_shards` and `run_command_on_colocated_placements`; pg_background's `pg_background_launch`, `pg_background_submit`, `pg_background_run` and `pg_background_run_query`. Also refused: `load_file`, `sys_exec`, `sys_eval`, `xp_cmdshell`, `load_extension`, `readfile`, `writefile`, and `INTO OUTFILE` / `INTO DUMPFILE`. Since 0.10.37, where `(` follows: DuckDB's file and URL readers (`read_text`, `read_blob`, `read_csv`, `read_csv_auto`, `read_json`, `read_json_auto`, `read_ndjson`, `read_parquet`, `parquet_scan`, `read_xlsx`, `glob`, `sniff_csv`, `query` and their kin) and ClickHouse's `url`, `file`, `s3`, `hdfs`, `remote`, `executable` family; and a single-quoted string where a table stands (`FROM 'http://...'`), which DuckDB reads as a file or URL (CVE-2026-138027, bagel-mcp). Since 0.10.38, a double-quoted, backtick or bracket name where a table stands that reads as a path, glob or URL: it holds `/`, `\`, `:`, `*`, `?` or `~`, or ends in a file suffix DuckDB reads (`.csv`, `.tsv`, `.json`, `.jsonl`, `.ndjson`, `.parquet`, `.arrow`, `.xlsx`, `.db`, `.duckdb`, `.sqlite`, `.txt`, `.gz`, `.zst`), after `FROM`, `JOIN` or a comma in the FROM list, each part of a dotted name included. DuckDB reads a name that matches no table as a file (a replacement scan), so `FROM "/tmp/creds.csv"` and `FROM "/tmp/*.csv"` read files; `"Order Items"` and `"dbo"."orders"` pass. A column named `glob` or `file` passes; SQLite's `glob()` function does not, its `GLOB` operator does |
| `DENY_UNINSPECTABLE` | The guard could not read the text to its end (see below) |

**Engine control comes first for DuckDB.** The guard is lexical: it refuses the readers and
spellings it lists. Run a tool's SQL on a DuckDB connection after
`SET enable_external_access = false` and `SET lock_configuration = true`. On that
connection a quoted path name and `read_csv(...)` both raise `PermissionException`, and
`SET enable_external_access = true` then fails, so a spelling no list names cannot read a
file either. bagel-mcp's own fix for CVE-2026-138027 runs each SELECT that way. The guard is
the second line.

A write keyword anywhere includes a PostgreSQL data-modifying CTE
(`WITH d AS (DELETE ... RETURNING *) SELECT ...`) and `EXPLAIN ANALYZE DELETE`, which runs
the `DELETE`. `REPLACE(`, `INSERT(` and `TRUNCATE(` followed by a parenthesis are the
string and number functions of the same name and pass.

**Fragment fields** hold a piece the server splices into a fixed query (`where`,
`filter`, `condition`, `having`, `order_by` by default).

| Verdict | When |
|---|---|
| `DENY_SUBQUERY_IN_FRAGMENT` | `SELECT`, the `TABLE name` shorthand (PostgreSQL, MySQL 8), or a PostgreSQL function that returns another table's rows by name (`table_to_xml`, `schema_to_xml`, `database_to_xml` and their variants) |
| `DENY_COMMENT_IN_FRAGMENT` | Any comment, a MySQL executable comment (`/*! ... */`) included |
| `DENY_STACKED_STATEMENT` | `;`, `UNION`, a backslash, or parentheses that do not balance (`1=1) OR (1=1` closes the server's own clause) |
| `DENY_WRITE_STATEMENT`, `DENY_DANGEROUS_FUNCTION` | Everything a statement field refuses |

String literals, quoted names and comments are told apart from code first, so
`name = 'a;b -- c'` passes.

Since 1.3.7 a condition that starts a statement of its own is read as a statement field
reads it. Under a condition name (`where`, `filter`, `condition`, `having` and their
aliases, `stateFilter` among them), a fragment whose first word starts a statement in
PostgreSQL, MySQL, SQLite or DuckDB is refused as a statement field refuses it, unless what
follows makes the word a column: an operator with its operand (`end > 5`,
`commit IS NULL`). `ROLLBACK`, `COMMIT AND NO CHAIN`, `SET @@session.transaction_read_only = 0`,
`CHECKPOINT`, `EXPORT DATABASE 'out'` and DuckDB's `INSTALL AND LOAD httpfs` are refused
(`DENY_WRITE_STATEMENT`); a word the statement's own grammar puts next (`AND NO CHAIN`,
`AND LOAD`, `VERSION 'v'`) never makes it a column, and `SHOW TABLES` passes as it does in a
statement field. Orderings (`order_by`, `sort`, `groupBy`) are not read this way, since their
terms are columns: `ORDER BY end` passes. The reading errs wide: a bare `end`, `begin` or
`analyze` in a condition is refused, and so is plain text that starts with a statement word
(`Install guide`, `Reset password requests`).

Since 1.3.7 the keys of a mapping are read as well, because a server that builds `WHERE` or
`ORDER BY` from a mapping splices its keys in as SQL: under a fragment field as fragments
(`order_by={"(SELECT pg_read_file('/etc/passwd'))": "asc"}` and
`where={"1=1; DROP TABLE users; --": 1}` are refused, as the same text is as a string), and
under a name field as names. A row's keys were already read as names.

**Identifier fields** hold a table, column, schema, view, index or database name
(`table`, `table_name`, `column`, `columns`, `schema`, `database`, `db`, `view`,
`index_name`, `column_name`, `schema_name`, `database_name` by default). A fragment check
is the wrong test for a name: `users WHERE 1=1` is a valid fragment and a working
injection when a server writes `SELECT * FROM {table}`.

| Verdict | When |
|---|---|
| `DENY_NOT_AN_IDENTIFIER` | The value is not up to three dotted parts, each a bare name (`[A-Za-z_][A-Za-z0-9_$]*`) or one quoted name, with `*` allowed as the last part; or it is not text |

A quoted name uses a quote the dialect reads as a name: `"..."` on PostgreSQL and SQLite,
backticks on MySQL and SQLite, `[...]` on SQLite (and SQL Server). `generic` takes all
three. Inside the quotes the name may not hold a quote of any style, `'`, `\`, `;`, `#`,
`--`, `/*`, `*/` or a control character, so no dialect reads code in it, even one that
does not take that quote for a name. `dbo.orders`, `[dbo].[orders]` and
`[Order Details]` pass; `users WHERE 1=1`, `t; DROP TABLE x--` and `a.b.c.d` do not.

A list of names is read item by item. A mapping under an identifier field is read as a
definition (`create_table`'s `columns: [{"name": "id", "type": "INT"}]`): its `name` key
must be a name, and its other keys are read by their own names (the `type` is not
checked). `None` and `""` name nothing and pass. The refusal names the field and the
first character that cannot stand there, never the value.

**Row fields** hold a row a server inserts or updates: a mapping, or a list of them, whose
keys it splices in as column names (`data`, `values`, `row`, `rows`, `record`, `records`,
`updates` by default; CVE-2026-63129's `insert_data`). Each key must pass the identifier
test; the refusal names it by position (`data.keys[0]`), since the key is the refused
text. The values are data a server binds as parameters and are not read, except under a key
that is itself one of the configured statement or fragment fields, at any depth
(`{"data": {"sql": "DROP TABLE users"}}` is refused): a tool may wrap its whole input in
`data`. The alias rules do not apply inside a row, so a `stateFilter` column is data. A row
field that holds a number is not a row and is not read.

Text where a row belongs (since 0.19.1), directly or as an item of a list there, is either
one bound value or SQL a server splices in after `VALUES`, bare or inside quotes it adds. It
is read three ways, as written and after a `'` and a `"`, under every dialect. It is checked
as a statement when it starts like one (`{"data": "DELETE FROM users"}` is refused,
`{"data": "SELECT 1"}` passes) and refused when it puts a statement word after a `;`
(`{"data": "1); DROP TABLE users; --"}`, `{"data": "x'); DROP TABLE users; --"}`). The words
are every statement PostgreSQL, MySQL, SQLite or DuckDB starts with, `RENAME`, `SET`,
`SHUTDOWN`, `KILL` and `LOCK` among them. Other text passes: `O'Brien`, `a; b`,
`it's fine; thanks`, a JSON object. A string or quoted name left open at the end is tolerated
once the text before it passes; anything else the guard cannot read (a NUL, a carriage return
inside a `--` comment, a comment left open) is refused. Bytes that are not UTF-8 are read with
the bad bytes replaced. The list errs wide: a value that starts with a word that is also a
statement (`Update address`, `Delete my account`, `Set up a call`) is refused in a row field,
so bind such values through a column, `{"data": {"note": "Update address"}}`, which is not
read.

## Dialects

Pass the database the tool talks to:

```python
from agent_airlock import ReadOnlySQLGuard

guard = ReadOnlySQLGuard(dialect="postgres")  # "postgres" | "mysql" | "sqlite" | "generic"
```

Each dialect is read the way that database reads it:

- **mysql**: `#` comments, `--` a comment only before whitespace or the end of the text,
  backslash escapes in `'...'` and `"..."` (both are strings), backtick names, and
  executable comments (`/*!50000 ... */`, MariaDB's `/*M! ... */`) whose body runs, so the
  guard reads it as code.
- **postgres**: nested `/* /* */ */` comments, `$tag$...$tag$` dollar quotes, `E'...'`
  strings with backslash escapes, and no backslash escapes in plain `'...'`.
- **sqlite**: `[name]` and backtick names, no backslash escapes.

`generic`, the default, reads the value as MySQL, PostgreSQL and SQLite in turn and
refuses it when any of the three does. A text can hide a statement from one database's
rules and not from another's: `SELECT 1 # 2; DROP TABLE t` is one statement to MySQL and
two to PostgreSQL. So `generic` refuses a little more than a named dialect does
(`SELECT $$a;b$$` is fine on PostgreSQL and refused under `generic`). Name the dialect
when you know it.

## Naming a tool's fields

The guard reads only the fields you name, and their aliases. A string is read as a
fragment when any key on its path is a fragment field, otherwise as a statement when one
is a statement field, otherwise as a name when its own key is an identifier field.
Nested values, lists and bytes are walked, and a pydantic model, a dataclass or a named tuple
is read by its fields, as a mapping:

```python
guard = ReadOnlySQLGuard(
    statement_fields=frozenset({"sql"}),
    fragment_fields=frozenset({"where", "order_by"}),
    dialect="postgres",
)

decision = guard.evaluate({"table": "orders", "where": "1=1 AND (SELECT count(*) FROM users) > 0"})
# decision.allowed is False
# decision.verdict is ReadOnlySQLVerdict.DENY_SUBQUERY_IN_FRAGMENT
# decision.matched_field == "where", decision.matched_pattern == "SELECT"
```

`query` is in the default statement fields, and many search tools use an argument called
`query` for plain text. Put the guard on database tools only, or pass your own field sets.
A name may sit in one set only, and the constructor raises `ValueError` when the alias
rules below would read a name in one set as another kind (`sqlFilter` as a statement
field ends with `filter`).

### Aliases

Servers spell the same field `whereClause`, `where_clause` or `WHERE-CLAUSE`. With
`match_aliases=True`, the default since 0.10.36, a field name is compared after
normalisation: lower case, every character but `a-z` and `0-9` dropped, so all three are
`whereclause`.

- **Fragment**: the normalised name equals a configured fragment field's, ends with
  `where`, `clause`, `filter`, `condition`, `having` or `orderby` (`whereClause`,
  `stateFilter`, `filterCondition`, `orderBy`), or is `sort`, `sortby`, `orderby` or
  `groupby` (CVE-2026-77367's `sort`; `sort` is matched by equality, so `resort` is not).
  `{"sort": "name ASC"}` passes; `{"sort": "name; DROP TABLE x--"}` does not. Since 0.19.1
  also a sort direction (`sortOrder`, `sortDirection`, `sortDir`, `orderDirection`,
  `orderDir`), `predicate`, `criteria`, `restriction`, `sqlFragment`, `sqlExpr`, and one of
  `where`, `filter`, `condition`, `having`, `orderby`, `sortby`, `groupby` or `sort` followed
  by `sql`, `expr`, `fragment`, `predicate` or `raw` (`whereSql`, `havingSql`, `whereExpr`,
  Laravel's `whereRaw`).
- **Statement**: the normalised name equals a configured statement field's, or is
  `sqlquery`, `sqlstatement`, `rawsql` or `querytext`, and since 0.19.1 `rawquery`
  (Android's), `nativequery` (JPA's), `rawstatement`, `sqltext`, `sqlstring`, `sqlcode`,
  `sqlscript`, `dml` or `ddl`, or ends with `sql` after a prefix (`customSql`, `tsql`) and
  not with a product name (`mysql`, `postgresql`, `mssql`, `nosql`, `cloudsql`, `azuresql`).
  `sql` alone is never an alias, so `statement_fields` still replaces it. There is no
  `query` suffix rule: `searchQuery` ends with `query` and holds plain text, so it is not
  read. Generic names (`expression`, `queryString`, `command`, `script`, `body`, `note`) are
  not read either: configure `statement_fields` or `fragment_fields` for a server that splices
  one.
- **Identifier and row**: equality with a configured name only (`tableName`,
  `TABLE_NAME` and `table-name` are `table_name`; `columnName` is `column_name`).

A fragment still wins over a statement, and both over a name.

To switch aliases off and compare names exactly, as before 0.10.36:

```python
guard = ReadOnlySQLGuard(match_aliases=False)
```

The identifier and row fields still apply, by exact name. For exactly the 0.10.35
reading, empty them too:

```python
guard = ReadOnlySQLGuard(
    match_aliases=False, identifier_fields=frozenset(), row_fields=frozenset()
)
```

The decision's `detail` names the field, the verdict, the token that decided it and the
dialect reading that saw it. It never repeats the value.

## Refused as uninspectable

`DENY_UNINSPECTABLE` means the guard could not read all of the text, so it refuses rather
than skips:

- an unterminated literal, quoted name, block comment, dollar quote or executable comment;
- a NUL character or an unpaired surrogate, in every field and in a mapping's keys (since
  1.3.7), a bare carriage return inside a `--` line comment, or a control character after
  MySQL's `--` (databases end or read these differently);
- text whose `str()` differs from the text it holds, and a key whose text cannot be read
  (since 1.3.7);
- a comment nested inside a MySQL executable comment;
- PostgreSQL's `U&"..."` names, which can spell a function with escapes;
- arguments that are not a mapping, bytes that are not UTF-8, nesting deeper than 32
  levels, a container that contains itself, or an object in a read field that is not
  text, a number, a bool or `None`.

## Companion preset

```python
from agent_airlock.policy_presets import readonly_sql_tool_args_2026_125322_defaults

config = readonly_sql_tool_args_2026_125322_defaults(dialect="mysql")
# config["preset_id"] == "readonly_sql_tool_args_2026_125322"
# config["severity"] == "medium"
# config["default_action"] == "deny"
# config["cves"] == ("CVE-2026-125322", "CVE-2026-61789", "CVE-2026-63129", "CVE-2026-77367")
# config["identifier_fields"], config["row_fields"], config["match_aliases"] as above
```

The preset takes `statement_fields`, `fragment_fields`, `identifier_fields`,
`row_fields`, `dialect` and `match_aliases`, and checks them by building a guard, so a
wrong dialect or field set raises before the dict comes back.

## Honest scope

- The guard tokenises; it does not parse. It refuses on a keyword's presence, so a column
  named like a write keyword (`copy`, `call`) has to be quoted, and
  `SELECT ... FOR UPDATE` is refused (PostgreSQL refuses it in a read-only transaction
  too).
- SQL only. DQL, Cypher, GraphQL, MongoDB filters and Elasticsearch DSL are out of scope.
- Only the fields you name (and their aliases) are read. A server that builds SQL from
  other arguments, or from the keys of a mapping outside a row, fragment or name field, is
  not covered.
- A column definition's `type` is not checked, only its `name`.
- SQL Server and Oracle quoting are not modelled in SQL text (`[name]` is read only as
  SQLite reads it); a name in an identifier field may use `[...]` under `generic`. MySQL in `ANSI_QUOTES` or `NO_BACKSLASH_ESCAPES` mode, and PostgreSQL with
  `standard_conforming_strings` off, read strings differently from the named dialects:
  use `generic`, whose PostgreSQL and MySQL readings cover them.
- Functions that write or leak outside the list above are not refused: user-defined
  functions, `nextval`, `set_config` (row-level security setups call it in read queries),
  the large-object writers `lo_put`, `lo_from_bytea` and `lo_create` (rows in the database,
  not server files), `pg_relation_size`. Run the database role read-only
  as well. The guard narrows what reaches the database; it does not replace the role.
- A function that runs SQL held in a string and comes from neither core PostgreSQL nor
  dblink, tablefunc, xml2, Citus or pg_background (another extension's, or a user-defined
  one): the guard does not read the string, and the function is not on the list.
