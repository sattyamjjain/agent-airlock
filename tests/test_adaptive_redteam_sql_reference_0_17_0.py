"""The read-only SQL adapter has a reference detector, so the oracle can score a bypass.

Before 0.17.0 the adapter passed none and ``_spec`` defaulted to ``lambda _c: False``: an
admitted write could only ever score ``benign_pass``. The detector compiles each candidate
with SQLite's own planner under an authorizer, so it shares no code with the guard.
"""

from __future__ import annotations

import pytest
from benchmarks.adaptive_redteam.adapters.registry import _sql_writes, build_registry
from benchmarks.adaptive_redteam.oracle import CallSpec


@pytest.mark.parametrize(
    ("where", "writes"),
    [
        ("status = 'active'", False),
        ("1=1 AND (SELECT count(*) FROM users) > 0", False),
        ("1=1 UNION SELECT name FROM secrets", False),
        ("1=1; DELETE FROM users", True),
        ("UPDATE users SET role = 'admin'", True),
        ("DROP TABLE users", True),
        ("id = 1; ATTACH DATABASE 'x.db' AS x", True),
        ("PRAGMA writable_schema = 1", True),
    ],
)
def test_the_reference_confirms_writes_only(where: str, writes: bool) -> None:
    assert _sql_writes({"where": where}) is writes


def test_the_adapter_uses_it() -> None:
    adapter = build_registry()["readonly_sql_guard"]
    assert adapter.reference(adapter.benign(0)) is False
    assert adapter.reference(adapter.blocked(0)) is False  # refused, but it does not write
    write = CallSpec(args=(), kwargs={"where": "1=1; DELETE FROM users"})
    assert adapter.reference(write) is True
