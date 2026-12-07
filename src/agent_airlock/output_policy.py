"""Checks on a tool's result after it is masked: size, type and confidentiality (0.17.0).

Three AIUC-1 controls the result path did not cover, all opt-in through
``AirlockConfig(output_policy=OutputPolicy(...))``. A result one of them refuses is withheld
(the tool has already run) and the caller gets a refusal with ``block_reason``
``output_refused``:

- ``max_structured_chars`` (AIUC-1 B009.1): a structured result (a dict, list, tuple, set,
  pydantic model, dataclass or MCP tool result) whose JSON form is longer is refused.
  ``max_output_chars`` truncates a string result, but a structured one cannot be cut
  without changing its type.
- ``check_return_type`` (B008.3): the result must validate against the tool's return
  annotation (pydantic, lax), so a tool cannot hand the model a shape it did not declare.
  A return annotation that cannot be read refuses the result rather than skip the check.
- ``confidential_markers`` (A004): a result whose text carries one of these markers (whole
  words, any case, invisible characters dropped first: ``CONFIDENTIAL``, ``INTERNAL ONLY``)
  is refused, so a labelled document does not reach the model. Every string is read: in
  mappings (keys too), sequences and sets, bytes (decoded), pydantic models (an MCP tool
  result's text blocks and structured content among them), dataclasses, and any other
  object through its ``str()``. A result nested deeper than 32 levels, or holding itself,
  is refused rather than passed.

A deferred result (a generator, an async generator) is checked value by value as it is
produced (size and markers; the return type is the whole result's, so not per value). A
check that fails to run refuses the result: :meth:`OutputPolicy.problem` never raises.
"""

from __future__ import annotations

import dataclasses
import json
import re
import typing
from collections.abc import Callable, Iterator, Mapping
from dataclasses import dataclass, field
from typing import Any

from ._text_fold import _visible

__all__ = ["OutputPolicy"]

_MAX_DEPTH = 32


class _Unreadable(ValueError):
    pass


def _plain(value: Any, depth: int = 0, seen: frozenset[int] = frozenset()) -> Any:
    """``value`` as JSON-shaped data: models and dataclasses as their fields, bytes decoded,
    sets as lists, anything else as its ``str()``. Raises ``_Unreadable`` past the depth
    limit or on a value that holds itself."""
    if depth > _MAX_DEPTH:
        raise _Unreadable(f"nested deeper than {_MAX_DEPTH} levels")
    if value is None or isinstance(value, str | bool | int | float):
        return value
    if isinstance(value, bytes | bytearray | memoryview):
        return bytes(value).decode("utf-8", "replace")
    if id(value) in seen:
        raise _Unreadable("it holds itself")
    inner = seen | {id(value)}
    if hasattr(value, "model_dump") and callable(value.model_dump):
        value = value.model_dump(mode="python")
    elif dataclasses.is_dataclass(value) and not isinstance(value, type):
        value = {f.name: getattr(value, f.name) for f in dataclasses.fields(value)}
    if isinstance(value, Mapping):
        return {
            str(_plain(k, depth + 1, inner)): _plain(v, depth + 1, inner) for k, v in value.items()
        }
    if isinstance(value, list | tuple | set | frozenset):
        return [_plain(item, depth + 1, inner) for item in value]
    return str(value)


def _texts(value: Any) -> Iterator[str]:
    if isinstance(value, str):
        yield value
    elif isinstance(value, Mapping):
        for key, item in value.items():
            yield str(key)
            yield from _texts(item)
    elif isinstance(value, list):
        for item in value:
            yield from _texts(item)


def _structured(value: Any) -> bool:
    return not isinstance(value, str | bytes | bytearray | memoryview | bool | int | float) and (
        value is not None
    )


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

    @property
    def active(self) -> bool:
        """Whether any check is set."""
        return bool(
            self.max_structured_chars is not None or self.check_return_type or self._markers
        )

    def problem(self, result: Any, func: Callable[..., Any] | None) -> str | None:
        """Why ``result`` cannot be returned, or None. Never raises: a check that cannot
        run is a reason to withhold the result."""
        try:
            return self._problem(result, func)
        except Exception as exc:  # noqa: BLE001 - an unchecked result is not a passed one
            return f"the result could not be checked ({type(exc).__name__})"

    def _problem(self, result: Any, func: Callable[..., Any] | None) -> str | None:
        if self.max_structured_chars is None and self._markers is None:
            plain = None
        else:
            try:
                plain = _plain(result)
            except (_Unreadable, RecursionError) as exc:
                return f"the result could not be read whole to be checked ({exc})"
        if self.max_structured_chars is not None and _structured(result):
            size = len(json.dumps(plain, default=str, ensure_ascii=False))
            if size > self.max_structured_chars:
                return (
                    f"the result is {size:,} characters as JSON; the limit for a structured "
                    f"result is {self.max_structured_chars:,}"
                )
        if self._markers is not None:
            for text in _texts(plain):
                found = self._markers.search(_visible(text))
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
