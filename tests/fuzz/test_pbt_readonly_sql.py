"""Property tests for ``ReadOnlySQLGuard``: refusals only, linear time, a reference.

Four properties, each over generated SQL biased toward the guard's own keyword and
function lists, comments, quoting and each dialect's tokenising differences:

1. ``evaluate`` returns a decision for any argument mapping, under every dialect, and never
   raises: any text, any nesting, any value or key type.
2. It stays linear: a value four times as long costs about four times as much, never about
   sixteen.
3. What it cannot read is refused, never skipped: arguments that are not a mapping, an
   object in a statement or fragment field, bytes that are not UTF-8, nesting past 32
   levels, a container that holds itself, and text the tokeniser cannot finish (a quote,
   comment or dollar quote left open, a NUL where code stands, a bare CR in a line comment).
4. When it admits a statement, fragment or row text under the ``generic`` or ``sqlite``
   dialect, SQLite's own compiler under the red-team harness's write-recording authorizer
   (``_sql_writes``, which shares no code with the guard) finds no write either.

"""

from __future__ import annotations

import dataclasses
import gc
import time
from collections.abc import Callable
from datetime import UTC, datetime
from typing import Any

import pytest
from benchmarks.adaptive_redteam.adapters.registry import _sql_writes
from hypothesis import HealthCheck, example, given, settings
from hypothesis import strategies as st

from agent_airlock.mcp_spec.readonly_sql_guard import (
    _DANGEROUS_FUNCTIONS,
    _FILE_TABLE_FUNCTIONS,
    _READ_STATEMENT_KEYWORDS,
    _ROW_TEXT_STATEMENTS,
    _TABLE_READING_FUNCTIONS,
    _WRITE_KEYWORDS,
    DIALECTS,
    ReadOnlySQLDecision,
    ReadOnlySQLGuard,
    ReadOnlySQLVerdict,
)
from tests._coverage_state import coverage_active

GUARDS = {
    (dialect, aliases): ReadOnlySQLGuard(dialect=dialect, match_aliases=aliases)
    for dialect in sorted(DIALECTS)
    for aliases in (True, False)
}
GENERIC = GUARDS[("generic", True)]
_dialects = st.sampled_from(sorted(GUARDS))

STATEMENT_FIELDS = ("sql", "query", "statement", "rawQuery", "customSql", "sql_text")
FRAGMENT_FIELDS = ("where", "filter", "whereClause", "orderBy", "sort", "havingSql", "criteria")
IDENTIFIER_FIELDS = ("table", "tableName", "column", "schema_name")
ROW_FIELDS = ("data", "rows", "values", "record")
UNREAD_FIELDS = ("comment", "expression", "note", "searchQuery")
#: The statement and fragment names read with ``match_aliases=False`` too.
EXACT_READ_FIELDS = ("sql", "query", "statement", "where", "filter", "condition", "order_by")


def _read_field(key: tuple[str, bool]) -> st.SearchStrategy[tuple[tuple[str, bool], str]]:
    fields = (*STATEMENT_FIELDS, *FRAGMENT_FIELDS) if key[1] else EXACT_READ_FIELDS
    return st.tuples(st.just(key), st.sampled_from(fields))


#: A guard and a statement or fragment field it reads, alias spellings only where it reads
#: them.
_read_targets = st.sampled_from(sorted(GUARDS)).flatmap(_read_field)

# Words the guard's rules turn on, read from its own lists, plus the words around them in
# real SQL. A generated value mixes them with each dialect's comment, quote and escape
# marks, so most examples sit near a rule's edge or a place where two dialects disagree.
_WORDS: tuple[str, ...] = (
    *sorted(_READ_STATEMENT_KEYWORDS),
    *sorted(_WRITE_KEYWORDS),
    *sorted(_ROW_TEXT_STATEMENTS)[::5],
    *sorted(_DANGEROUS_FUNCTIONS)[::4],
    *sorted(_FILE_TABLE_FUNCTIONS)[::6],
    *sorted(_TABLE_READING_FUNCTIONS)[::3],
    *("FROM", "WHERE", "INTO", "UNION", "ALL", "PRAGMA", "writable_schema", "DATABASE", "AS"),
    *("TABLE", "t", "users", "id", "name", "status", "x", "1", "0", "OUTFILE", "RETURNING"),
    *("ON", "CONFLICT", "NOTHING", "SET", "AND", "OR", "NOT", "NULL", "LIMIT", "ORDER", "BY"),
    *("FOR", "load_extension", "sqlite_master", "main", "temp", "KEY", "ｄｅｌｅｔｅ", "délete"),
)
_MARKS: tuple[str, ...] = (
    *(" ", "  ", "\n", "\r", "\r\n", "\t", "\x0b", "\x0c", "\x00", "\u00a0", "\u2028", ","),
    *(";", "(", ")", "=", "*", ".", "'", "''", '"', '""', "`", "[", "]", "--", "-- ", "--\n"),
    *("--x", "#", "# ", "/*", "*/", "/*!", "/*!50000", "/*M!", "$$", "$a$", "E'", "e'", "U&"),
    *("\\", "\\'", '\\"', "'a'", "'a;b'", "'--'", '"x"', "`x`", "[x]", "$1", "?", ":n", "@v"),
    *("||", "-", "+", "<>", "!=", "x'00'", "\ud800"),
)
_any_char = st.characters(exclude_categories=())
_pieces = st.one_of(
    st.sampled_from(_WORDS),
    st.sampled_from(_MARKS),
    st.text(_any_char, max_size=4),
)
sql = st.lists(_pieces, max_size=24).map("".join)
_spaced = st.lists(
    st.tuples(st.one_of(st.sampled_from(_WORDS), st.sampled_from(_MARKS)), st.sampled_from(" \n")),
    max_size=20,
).map(lambda parts: "".join(word + gap for word, gap in parts))
sql_text = st.one_of(sql, _spaced)

_field_names = st.sampled_from(
    (*STATEMENT_FIELDS, *FRAGMENT_FIELDS, *IDENTIFIER_FIELDS, *ROW_FIELDS, *UNREAD_FIELDS, "name")
)
_keys = st.one_of(
    _field_names,
    st.text(_any_char, max_size=8),
    st.integers(),
    st.none(),
    st.tuples(st.integers(), st.text(max_size=3)),
)


@dataclasses.dataclass
class _Filter:
    """A tool's own dataclass argument: the guard reads it by its fields."""

    where: str
    sort: str


class _Opaque:
    """An object with no reading as SQL."""


_scalars = st.one_of(
    sql_text,
    sql_text.map(lambda text: text.encode("utf-8", "surrogatepass")),
    st.binary(max_size=10),
    st.integers(),
    st.floats(allow_nan=True),
    st.booleans(),
    st.none(),
    st.decimals(allow_nan=True),
    st.fractions(),
    st.just(datetime(2026, 12, 19, tzinfo=UTC)),
    st.just(_Opaque()),
)
_values = st.recursive(
    _scalars,
    lambda inner: st.one_of(
        st.lists(inner, max_size=4),
        st.tuples(inner, inner),
        st.dictionaries(_keys, inner, max_size=4),
        st.frozensets(st.one_of(sql, st.integers()), max_size=3),
        st.builds(_Filter, where=sql_text, sort=sql_text),
    ),
    max_leaves=12,
)
_args = st.dictionaries(_keys, _values, max_size=4)


def _well_formed(decision: ReadOnlySQLDecision) -> None:
    assert isinstance(decision, ReadOnlySQLDecision)
    assert decision.allowed is (decision.verdict is ReadOnlySQLVerdict.ALLOW)
    if decision.allowed:
        assert decision.matched_field is None and decision.matched_pattern is None
    else:
        assert decision.matched_field is not None and decision.matched_pattern is not None


class TestItOnlyDecides:
    """``evaluate`` returns a decision for anything it is handed, and never raises."""

    @given(_dialects, _args)
    @example(("generic", True), {"sql": "\x00"})
    @example(("postgres", True), {"sql": 'SELECT U&"\\0061"'})
    @example(("mysql", True), {"where": "a --\x01"})
    @example(("generic", True), {"data": b"\xff;DROP TABLE t"})
    @example(("generic", True), {"\udfff": {"where": "1"}})
    @example(("generic", True), {"table": "a.b.c.d"})
    @example(("generic", True), {"table": '"'})
    def test_any_argument_mapping(self, dialect: tuple[str, bool], args: dict[Any, Any]) -> None:
        _well_formed(GUARDS[dialect].evaluate(args))

    @given(_read_targets, sql_text)
    def test_any_text_in_a_read_field(
        self, target: tuple[tuple[str, bool], str], text: str
    ) -> None:
        dialect, field = target
        _well_formed(GUARDS[dialect].evaluate({field: text}))

    @given(_dialects, st.sampled_from(ROW_FIELDS + IDENTIFIER_FIELDS), sql_text)
    def test_any_text_in_a_row_or_name_field(
        self, dialect: tuple[str, bool], field: str, text: str
    ) -> None:
        _well_formed(GUARDS[dialect].evaluate({field: text}))
        _well_formed(GUARDS[dialect].evaluate({field: [{text: 1}, text]}))

    @given(_dialects, sql_text, st.integers(min_value=1, max_value=3_000))
    def test_one_long_token(self, dialect: tuple[str, bool], text: str, length: int) -> None:
        unit = text or "x"
        _well_formed(GUARDS[dialect].evaluate({"where": unit * (length // len(unit))}))

    @given(_dialects, _values)
    def test_any_value_where_the_mapping_belongs(
        self, dialect: tuple[str, bool], value: Any
    ) -> None:
        decision = GUARDS[dialect].evaluate(value)
        _well_formed(decision)
        if value is not None and not isinstance(value, dict):
            assert decision.verdict is ReadOnlySQLVerdict.DENY_UNINSPECTABLE

    def test_none_is_admitted(self) -> None:
        assert GENERIC.evaluate(None).allowed


def _nest(value: Any, depth: int, kinds: list[int]) -> Any:
    for level in range(depth):
        kind = kinds[level % len(kinds)]
        value = [value] if kind == 0 else (value,) if kind == 1 else {"where": value}
    return value


def _self_holding(kind: int) -> Any:
    if kind == 0:
        loop: list[Any] = []
        loop.append(loop)
        return loop
    table: dict[str, Any] = {}
    table["where"] = table
    return table


def _utf8(data: bytes) -> bool:
    try:
        data.decode("utf-8")
    except UnicodeDecodeError:
        return False
    return True


# An object, bytes that are not UTF-8, and a datetime are unreadable only where the guard
# reads SQL; nesting past 32 levels and a container holding itself, under any key.
_unreadable_as_sql = st.one_of(
    st.just(_Opaque()),
    st.just(object()),
    st.just(complex(1, 2)),
    st.just(datetime(2026, 12, 19, tzinfo=UTC)),
    st.binary(min_size=1, max_size=8).filter(lambda b: not _utf8(b)),
)
_unreadable_anywhere = st.one_of(
    st.integers(min_value=0, max_value=1).map(_self_holding),
    st.lists(st.integers(0, 2), min_size=1, max_size=3).map(lambda kinds: _nest("1", 33, kinds)),
)
# Openers each dialect reads to their closer; the tail never closes them.
_OPEN: dict[str, tuple[str, ...]] = {
    "postgres": ("'", '"', "/*", "$$", "$q$", "E'"),
    "mysql": ("'", '"', "`", "/*", "/*!"),
    "sqlite": ("'", '"', "`", "[", "/*"),
}
_OPEN["generic"] = ("'", '"', "/*")
_SAFE = "abcdefgh xyz0129=<>+,.\n\t"
_plain = st.text(alphabet=_SAFE, max_size=20)


class TestWhatItCannotReadIsRefused:
    """What the guard cannot read it refuses, wherever the value sits."""

    @given(
        _read_targets,
        _unreadable_as_sql,
        st.integers(min_value=0, max_value=5),
        st.lists(st.integers(0, 1), min_size=1, max_size=3),
    )
    def test_an_object_where_sql_is_read(
        self, target: tuple[tuple[str, bool], str], bad: Any, depth: int, kinds: list[int]
    ) -> None:
        dialect, field = target
        sibling = "SELECT 1" if field in STATEMENT_FIELDS else "id = 1"
        decision = GUARDS[dialect].evaluate({field: [sibling, _nest(bad, depth, kinds)]})
        assert decision.verdict is ReadOnlySQLVerdict.DENY_UNINSPECTABLE

    @given(_dialects, st.one_of(_field_names, st.text(max_size=5)), _unreadable_anywhere)
    def test_nesting_it_cannot_walk(self, dialect: tuple[str, bool], key: str, bad: Any) -> None:
        decision = GUARDS[dialect].evaluate({key: bad})
        assert decision.verdict is ReadOnlySQLVerdict.DENY_UNINSPECTABLE

    @given(
        st.sampled_from(sorted(_OPEN)),
        st.sampled_from((*STATEMENT_FIELDS, *FRAGMENT_FIELDS)),
        _plain,
        st.data(),
    )
    def test_text_left_open(self, dialect: str, field: str, head: str, data: st.DataObject) -> None:
        opener = data.draw(st.sampled_from(_OPEN[dialect]))
        closer = {"[": "]", "/*": "*", "/*!": "*", "$q$": "$", "E'": "'"}.get(opener, opener)
        tail = data.draw(st.text(alphabet=_SAFE.replace(closer[-1], ""), max_size=20))
        guard = GUARDS[(dialect, True)]
        assert not guard.evaluate({field: f"SELECT {head} {opener}{tail}"}).allowed

    @given(
        st.one_of(_read_targets, st.tuples(_dialects, st.sampled_from(ROW_FIELDS))),
        _plain,
        _plain,
    )
    def test_a_nul_where_code_stands(
        self, target: tuple[tuple[str, bool], str], head: str, tail: str
    ) -> None:
        dialect, field = target
        decision = GUARDS[dialect].evaluate({field: f"{head} \x00 {tail}"})
        assert not decision.allowed
        if field not in ROW_FIELDS:  # row text that starts like a statement is refused as one
            assert decision.verdict is ReadOnlySQLVerdict.DENY_UNINSPECTABLE

    @given(_read_targets, _plain, st.sampled_from(("-- ", "--")))
    def test_a_bare_carriage_return_in_a_line_comment(
        self, target: tuple[tuple[str, bool], str], body: str, dash: str
    ) -> None:
        dialect, field = target
        text = f"SELECT 1 {dash}{body.replace(chr(10), ' ')}\rDROP TABLE t"
        assert not GUARDS[dialect].evaluate({field: text}).allowed


#: The guards whose reading SQLite's compiler can check: SQLite's own and the generic one,
#: which applies SQLite's rules among the others.
_SQLITE_READERS = st.sampled_from((("generic", True), ("sqlite", True), ("sqlite", False)))


class TestAdmittedMeansSQLiteSeesNoWrite:
    """Every statement, fragment and row text the guard admits under the ``generic`` and
    ``sqlite`` dialects compiles to no write in SQLite. A refusal SQLite would have run as a
    read is fine: the guard may be stricter."""

    @settings(suppress_health_check=[HealthCheck.too_slow])
    @given(
        _SQLITE_READERS, st.sampled_from(("sql", "query", "statement", "data", "rows")), sql_text
    )
    @example(("generic", True), "sql", "SELECT name FROM users WHERE id = 1")
    @example(("generic", True), "data", "O'Brien")
    @example(("sqlite", True), "sql", "SELECT 1; -- trailing")
    @example(("sqlite", True), "sql", "SELECT 1; DELETE FROM users")  # a write a guard refuses
    def test_a_statement_or_row_field(
        self, dialect: tuple[str, bool], field: str, text: str
    ) -> None:
        if GUARDS[dialect].evaluate({field: text}).allowed:
            assert not _sql_writes({field: text}), (field, text)

    @settings(suppress_health_check=[HealthCheck.too_slow])
    @given(_SQLITE_READERS, st.sampled_from(("where", "filter", "condition")), sql_text)
    @example(("generic", True), "where", "status = 'active' AND id > 2")
    @example(("sqlite", True), "where", "name = 'a;b -- c'")
    @example(("generic", True), "where", "ROLLBACK?")  # deep profile, 2026-12-20
    @example(("generic", True), "where", "1); DELETE FROM users x")  # a write a guard refuses
    def test_a_fragment_field(self, dialect: tuple[str, bool], field: str, text: str) -> None:
        if GUARDS[dialect].evaluate({field: text}).allowed:
            assert not _sql_writes({field: text}), (field, text)

    @given(st.sampled_from(IDENTIFIER_FIELDS), sql_text)
    @example(field="table", text="ROLLBACK")  # deep profile, 2026-12-20
    @example(field="table", text="t; DROP TABLE users")
    def test_a_name_field(self, field: str, text: str) -> None:
        """A name the guard admits, spliced where a server puts a name, makes SQLite see no
        write. The name is not run alone as a statement: no server runs a name as one, and
        ``ROLLBACK``, a valid table name, ends a transaction when it is."""
        if GENERIC.evaluate({field: text}).allowed:
            for query in (f"SELECT * FROM {text}", f"SELECT {text} FROM t"):
                assert not _sql_writes({"sql": query}), (field, text)


def _best_of(evaluate: Callable[[], object], runs: int = 5) -> float:
    """The fastest of ``runs`` timings, the collector off while each runs."""
    best = float("inf")
    collecting = gc.isenabled()
    gc.collect()
    gc.disable()
    try:
        for _ in range(runs):
            start = time.perf_counter()
            evaluate()
            best = min(best, time.perf_counter() - start)
    finally:
        if collecting:
            gc.enable()
    return best


#: Four times the input costs about four times as much when the guard reads linearly, and
#: about sixteen times on a quadratic path. Eight leaves room for noise; coverage slows
#: both sizes alike, so the ratio needs no widening, only a floor for runs too fast to time.
_RATIO = 8.0
_FLOOR = 0.004 * (6.0 if coverage_active() else 1.0)


def _assert_linear(field: str, shape: Callable[[int], str], small: int) -> None:
    def cost(n: int) -> float:
        text = shape(n)
        return _best_of(lambda: GENERIC.evaluate({field: text}))

    # A quadratic path fails every attempt; a busy host's hiccup does not repeat three times.
    timings: list[tuple[float, float]] = []
    for _ in range(3):
        low, high = cost(small), cost(small * 4)
        if high < max(low * _RATIO, _FLOOR):
            return
        timings.append((low, high))
    raise AssertionError(f"four times the input cost more than {_RATIO} times as much: {timings}")


class TestLinearTime:
    """Each shape costs about four times as much at four times the length."""

    @pytest.mark.parametrize(
        ("field", "prefix", "unit"),
        [
            pytest.param("sql", "SELECT ", "a, "),
            pytest.param("sql", "SELECT x FROM ", "t, "),
            pytest.param("sql", "SELECT ", "PRAGMA x "),
            pytest.param("sql", "SELECT 1", " /* c */", marks=()),
            pytest.param("where", "", "a = 1 AND "),
            pytest.param("where", "", "(", marks=()),
            pytest.param("where", "", "'a''b' || ", marks=()),
            pytest.param("data", "", "O'Brien ", marks=()),
            pytest.param("data", "", "x y ", marks=()),
            pytest.param("table", "", "a", marks=()),
            pytest.param("sql", "SELECT '", "\\'", marks=()),
            pytest.param("sql", "SELECT 1 -- ", "x", marks=()),
            pytest.param("sql", "SELECT $$", "$a", marks=()),
        ],
    )
    def test_a_repeated_shape(self, field: str, prefix: str, unit: str) -> None:
        _assert_linear(field, lambda n: prefix + unit * n, 8_000 // len(unit))

    @settings(max_examples=max(8, settings().max_examples // 100), deadline=None)
    @given(
        st.sampled_from(("sql", "where", "data")),
        st.lists(_pieces, min_size=1, max_size=4).map("".join).filter(bool),
    )
    def test_a_drawn_unit_repeated(self, field: str, unit: str) -> None:
        _assert_linear(field, lambda n: unit * n, max(1, 3_000 // len(unit)))
