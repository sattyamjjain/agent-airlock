"""Atheris target: ``ReadOnlySQLGuard.evaluate``, the read-only SQL rules, in every dialect.

``evaluate`` refuses what it cannot read (``DENY_UNINSPECTABLE``) and documents no exception,
so anything escaping it is a crash. So is SQL a SQLite reader admits in which SQLite's own
compiler sees a write (``_references.py``). Each input is SQL text, read as a statement, a fragment,
an identifier and row text, and as the raw bytes (which may not be UTF-8).
"""

from __future__ import annotations

import sys

import atheris
from _references import SQL_FIELDS, SQLITE_READERS, sql_disagreement

with atheris.instrument_imports():
    from agent_airlock.mcp_spec.readonly_sql_guard import DIALECTS, ReadOnlySQLGuard

_GUARDS = tuple(ReadOnlySQLGuard(dialect=dialect) for dialect in sorted(DIALECTS))
_FIELDS = ("sql", "where", "table", "data")
_SQLITE = tuple(
    (name, ReadOnlySQLGuard(dialect=name, match_aliases=aliases))
    for name, aliases in SQLITE_READERS
)


def TestOneInput(data: bytes) -> None:  # noqa: N802 - the name libFuzzer calls
    provider = atheris.FuzzedDataProvider(data)
    guard = _GUARDS[provider.ConsumeIntInRange(0, len(_GUARDS) - 1)]
    field = _FIELDS[provider.ConsumeIntInRange(0, len(_FIELDS) - 1)]
    read = SQL_FIELDS[provider.ConsumeIntInRange(0, len(SQL_FIELDS) - 1)]
    text = provider.ConsumeUnicode(len(data))
    guard.evaluate({field: text})
    guard.evaluate({"rawQuery": [text], "filters": {"whereClause": text}, "rows": [{text: 1}]})
    guard.evaluate({field: data})
    for name, sqlite in _SQLITE:
        if sqlite.evaluate({read: text}).allowed:
            finding = sql_disagreement(read, text)
            if finding is not None:
                raise AssertionError(
                    f"ReadOnlySQLGuard ({name}) admitted {read}={text!r}: {finding}"
                )


def main() -> None:
    atheris.Setup(sys.argv, TestOneInput)
    atheris.Fuzz()


if __name__ == "__main__":
    main()
