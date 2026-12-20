"""Atheris target: ``ReadOnlySQLGuard.evaluate``, the read-only SQL rules, in every dialect.

``evaluate`` refuses what it cannot read (``DENY_UNINSPECTABLE``) and documents no exception,
so anything escaping it is a crash. Each input is SQL text, read as a statement, a fragment,
an identifier and row text, and as the raw bytes (which may not be UTF-8).
"""

from __future__ import annotations

import sys

import atheris

with atheris.instrument_imports():
    from agent_airlock.mcp_spec.readonly_sql_guard import DIALECTS, ReadOnlySQLGuard

_GUARDS = tuple(ReadOnlySQLGuard(dialect=dialect) for dialect in sorted(DIALECTS))
_FIELDS = ("sql", "where", "table", "data")


def TestOneInput(data: bytes) -> None:  # noqa: N802 - the name libFuzzer calls
    provider = atheris.FuzzedDataProvider(data)
    guard = _GUARDS[provider.ConsumeIntInRange(0, len(_GUARDS) - 1)]
    field = _FIELDS[provider.ConsumeIntInRange(0, len(_FIELDS) - 1)]
    text = provider.ConsumeUnicode(len(data))
    guard.evaluate({field: text})
    guard.evaluate({"rawQuery": [text], "filters": {"whereClause": text}, "rows": [{text: 1}]})
    guard.evaluate({field: data})


def main() -> None:
    atheris.Setup(sys.argv, TestOneInput)
    atheris.Fuzz()


if __name__ == "__main__":
    main()
