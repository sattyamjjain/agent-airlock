"""Checks on a tool's result after it is masked: size, type and confidentiality (0.17.0).

Three AIUC-1 controls the result path did not cover, all opt-in through
``AirlockConfig(output_policy=OutputPolicy(...))``. A result one of them refuses is withheld
(the tool has already run) and the caller gets a refusal with ``block_reason``
``output_refused``:

- ``max_structured_chars`` (AIUC-1 B009.1): a dict, list or tuple result whose JSON form is
  longer is refused. ``max_output_chars`` truncates a string result, but a structured one
  cannot be cut without changing its type.
- ``check_return_type`` (B008.3): the result must validate against the tool's return
  annotation (pydantic, lax), so a tool cannot hand the model a shape it did not declare.
  A return annotation that cannot be read refuses the result rather than skip the check.
- ``confidential_markers`` (A004): a result whose text carries one of these markers (whole
  words, any case: ``CONFIDENTIAL``, ``INTERNAL ONLY``) is refused, so a labelled document
  does not reach the model.

A deferred result (a generator, a coroutine) is not checked here: its values are produced
after the call returns.
"""

from __future__ import annotations

import json
import re
import typing
from collections.abc import Callable, Iterator, Mapping
from dataclasses import dataclass, field
from typing import Any

__all__ = ["OutputPolicy"]


def _texts(value: Any, depth: int = 0) -> Iterator[str]:
    if depth > 32:
        return
    if isinstance(value, str):
        yield value
    elif isinstance(value, Mapping):
        for key, item in value.items():
            if isinstance(key, str):
                yield key
            yield from _texts(item, depth + 1)
    elif isinstance(value, list | tuple | set | frozenset):
        for item in value:
            yield from _texts(item, depth + 1)


@dataclass(frozen=True)
class OutputPolicy:
    """What a masked result must satisfy to reach the caller (see the module docstring)."""

    max_structured_chars: int | None = None
    check_return_type: bool = False
    confidential_markers: tuple[str, ...] = ()
    _markers: re.Pattern[str] | None = field(init=False, repr=False, compare=False, default=None)

    def __post_init__(self) -> None:
        if self.max_structured_chars is not None and (
            type(self.max_structured_chars) is not int or self.max_structured_chars < 1
        ):
            raise ValueError("max_structured_chars must be a positive integer or None")
        markers = tuple(m.strip() for m in self.confidential_markers if m and m.strip())
        object.__setattr__(self, "confidential_markers", markers)
        if markers:
            words = "|".join(re.escape(m).replace(r"\ ", r"\s+") for m in markers)
            object.__setattr__(self, "_markers", re.compile(rf"(?<!\w)(?:{words})(?!\w)", re.I))

    def problem(self, result: Any, func: Callable[..., Any] | None) -> str | None:
        """Why ``result`` cannot be returned, or None."""
        if self.max_structured_chars is not None and isinstance(result, Mapping | list | tuple):
            size = len(json.dumps(result, default=str, ensure_ascii=False))
            if size > self.max_structured_chars:
                return (
                    f"the result is {size:,} characters as JSON; the limit for a structured "
                    f"result is {self.max_structured_chars:,}"
                )
        if self._markers is not None:
            for text in _texts(result):
                found = self._markers.search(text)
                if found:
                    return f"the result carries the confidentiality marker {found.group(0)!r}"
        if self.check_return_type and func is not None:
            return _return_type_problem(result, func)
        return None


def _return_type_problem(result: Any, func: Callable[..., Any]) -> str | None:
    from pydantic import TypeAdapter, ValidationError

    target = getattr(func, "__wrapped__", func)
    try:
        hints = typing.get_type_hints(target)
    except Exception as exc:  # noqa: BLE001 - an annotation that cannot be read is not a pass
        return f"the tool's return annotation could not be read ({type(exc).__name__})"
    if "return" not in hints:
        return "the tool declares no return type to check the result against"
    annotation = hints["return"]
    if annotation is Any:
        return None
    try:
        TypeAdapter(annotation).validate_python(result)
    except ValidationError as exc:
        first = exc.errors()[0]
        where = ".".join(str(p) for p in first.get("loc", ())) or "result"
        return f"the result does not match the tool's return type ({where}: {first.get('msg')})"
    except Exception as exc:  # noqa: BLE001 - a type pydantic cannot check is not a pass
        return f"the tool's return type cannot be checked ({type(exc).__name__})"
    return None
