"""Explicit limits for values that are about to be JSON-encoded (0.12.1).

Several guards hash or measure a value by encoding it with :func:`json.dumps` and refused a
value nested too deep to encode by catching ``RecursionError``. That made the verdict depend
on the interpreter: from Python 3.14 the encoder no longer hits the recursion limit at the
same depth, so a 100,000-level definition that was refused as uninspectable on 3.13 was
digested (or measured) on 3.14 and judged by another rule. :func:`encode_problem` gives the
same answer on every supported Python. Imports nothing outside the standard library.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from typing import Any

#: Deepest container nesting a guard will encode. Well past any real tool definition, MCP
#: ``_meta`` or manifest, and below the default recursion limit, so Pythons before 3.14
#: refuse at the same depth as later ones.
MAX_ENCODE_DEPTH = 512

#: Most values the encoder may have to write. A value built in-process can share one
#: container many times (``a = [b, b]``, repeated); the encoder writes every occurrence, so
#: forty levels of sharing is 2**40 values and the encode never finishes. JSON from the wire
#: never shares, so this bounds only values an integrator built.
MAX_ENCODE_VALUES = 1_000_000


def _children(item: Any) -> Iterable[Any] | None:
    if isinstance(item, Mapping):
        return item.values()
    if isinstance(item, list | tuple):
        return item
    return None


def encode_problem(
    value: Any, *, max_depth: int = MAX_ENCODE_DEPTH, max_values: int = MAX_ENCODE_VALUES
) -> str | None:
    """Why ``value`` is too deep or too large to encode, or None when it is not.

    Iterative (it cannot overflow the stack) and exact: each container's height and the
    number of values the encoder would write under it are computed once, bottom-up, and
    reused wherever the container appears again, so the answer does not depend on which
    occurrence is visited first. A container that contains itself is left to ``json.dumps``,
    which refuses the cycle.
    """
    height: dict[int, int] = {}
    size: dict[int, int] = {}
    on_path: set[int] = set()
    # (item, expanded): expanded is True when the item's children are already on the stack.
    stack: list[tuple[Any, bool]] = [(value, False)]
    while stack:
        item, expanded = stack.pop()
        children = _children(item)
        if children is None:
            continue
        key = id(item)
        if expanded:
            on_path.discard(key)
            child_height = 0
            child_size = 0
            for child in _children(item) or ():
                if _children(child) is None:
                    child_size += 1
                    continue
                child_height = max(child_height, height.get(id(child), 0))
                child_size += size.get(id(child), 1)
            height[key] = child_height + 1
            size[key] = child_size + 1
            if height[key] > max_depth:
                return f"nests more than {max_depth} levels deep"
            if size[key] > max_values:
                return f"would encode more than {max_values:,} values"
            continue
        if key in height or key in on_path:
            continue  # already measured, or a cycle json.dumps will refuse
        on_path.add(key)
        stack.append((item, True))
        stack.extend((child, False) for child in children if _children(child) is not None)
    return None


def nesting_exceeds(value: Any, limit: int = MAX_ENCODE_DEPTH) -> bool:
    """Whether ``value`` nests containers more than ``limit`` levels deep, or is too large."""
    return encode_problem(value, max_depth=limit) is not None
