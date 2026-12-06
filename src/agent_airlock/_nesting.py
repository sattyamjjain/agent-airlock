"""An explicit nesting limit for values that are about to be JSON-encoded (0.12.1).

Several guards hash or measure a value by encoding it with :func:`json.dumps` and refused a
value nested too deep to encode by catching ``RecursionError``. That made the verdict depend
on the interpreter: from Python 3.14 the encoder no longer hits the recursion limit at the
same depth, so a 100,000-level definition that was refused as uninspectable on 3.13 was
digested (or measured) on 3.14 and judged by another rule. :func:`nesting_exceeds` gives the
same answer on every supported Python. Imports nothing.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

#: Deepest container nesting a guard will encode. Well past any real tool definition, MCP
#: ``_meta`` or manifest, and below the default recursion limit, so Pythons before 3.14
#: refuse at the same depth as later ones.
MAX_ENCODE_DEPTH = 512


def nesting_exceeds(value: Any, limit: int = MAX_ENCODE_DEPTH) -> bool:
    """Whether ``value`` nests mappings, lists or tuples more than ``limit`` levels deep.

    Iterative, so it cannot itself overflow the stack. A container reached twice (shared,
    or one that contains itself) is walked once, so a cycle ends the walk instead of looping;
    ``json.dumps`` refuses a cycle on its own.
    """
    stack: list[tuple[Any, int]] = [(value, 1)]
    seen: set[int] = set()
    while stack:
        item, depth = stack.pop()
        if isinstance(item, Mapping):
            children: Any = item.values()
        elif isinstance(item, list | tuple):
            children = item
        else:
            continue
        if depth > limit:
            return True
        if id(item) in seen:
            continue
        seen.add(id(item))
        stack.extend((child, depth + 1) for child in children)
    return False
