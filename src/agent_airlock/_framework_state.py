"""Which of an agent framework's own dataclasses a tool call can carry as model JSON (1.3.14).

Pydantic builds a standard-library dataclass from JSON wherever an annotation names its
class, and the result is of the very class the framework makes itself. The OpenAI Agents
SDK, say, passes its ``RunContextWrapper`` to a first parameter annotated with that class
alone; one annotated ``RunContextWrapper | None`` is in the tool's schema, for the model to
fill. So where such an object came from is told by the parameter's annotation
(:func:`is_injected`), never by the object. ``_arg_walk`` reads both functions and checks
that the class is the framework's.
"""

from __future__ import annotations

import ast
import collections.abc
import dataclasses
import typing
from functools import cache
from typing import Any

from pydantic import TypeAdapter
from pydantic.errors import PydanticSchemaGenerationError

#: The dataclasses a framework passes to a parameter annotated with the class alone (in
#: ``Annotated`` or not), by top-level package. It leaves the parameter out of the schema.
_INJECTED: dict[str, frozenset[str]] = {
    "agents": frozenset({"RunContextWrapper", "ToolContext"}),
    "pydantic_ai": frozenset({"RunContext"}),
    "strands": frozenset({"ToolContext"}),
}


def is_injected(name: str, annotation: Any) -> bool:
    """Whether a framework fills the parameter ``name`` with the run context its annotation
    names: a class of :data:`_INJECTED` alone, or LangGraph's ``Runtime``, which it passes
    by the parameter's name too."""
    cls = _class_named(annotation)
    if not isinstance(cls, type):
        return False
    top = cls.__module__.partition(".")[0]
    if top == "langgraph" and cls.__qualname__ == "Runtime":
        return name == "runtime"
    return cls.__qualname__ in _INJECTED.get(top, ())


def _class_named(annotation: Any) -> Any:
    """What ``annotation`` names once ``Annotated`` and type arguments are taken off."""
    while typing.get_origin(annotation) is typing.Annotated:
        annotation = typing.get_args(annotation)[0]
    return typing.get_origin(annotation) or annotation


def name_alone(annotation: str) -> str | None:
    """The one class an annotation left as text names (it does not resolve), without its
    module, ``Annotated`` and type arguments; None when it names no class alone."""
    try:
        node = ast.parse(annotation, mode="eval").body
    except (SyntaxError, ValueError):
        return None
    while isinstance(node, ast.Subscript):
        inner = node.slice
        marked = _last_name(node.value) == "Annotated" and isinstance(inner, ast.Tuple)
        node = inner.elts[0] if marked and isinstance(inner, ast.Tuple) else node.value
    return _last_name(node)


def _last_name(node: ast.expr) -> str | None:
    if isinstance(node, ast.Attribute):
        return node.attr
    return node.id if isinstance(node, ast.Name) else None


@cache
def json_can_build(cls: type) -> bool:
    """Whether model JSON can hold a ``cls``, a framework's dataclass, with a value in it.

    Not one with no field to set, nor one with a required field JSON has no value for: a
    callable, or a class pydantic makes no schema for (LangGraph's ``ToolRuntime`` needs a
    stream writer). A field whose annotation does not resolve counts as one JSON can fill.
    """
    if not dataclasses.is_dataclass(cls) or cls.__module__ == "agent_airlock.context":
        return False  # an ``AirlockContext`` refuses to be built from JSON
    settable = [spec for spec in dataclasses.fields(cls) if spec.init]
    try:
        hints = typing.get_type_hints(cls)
    except Exception:  # noqa: BLE001 - what cannot be read may be the model's
        hints = {}
    required = (
        spec.name
        for spec in settable
        if spec.default is dataclasses.MISSING and spec.default_factory is dataclasses.MISSING
    )
    return bool(settable) and not any(_never_json(hints.get(name, Any)) for name in required)


def _never_json(annotation: Any) -> bool:
    named = _class_named(annotation)
    if named is collections.abc.Callable:
        return True
    if not isinstance(named, type) or named is not annotation:
        return False
    try:
        TypeAdapter(named)
    except PydanticSchemaGenerationError:
        return True
    except Exception:  # noqa: BLE001 - what cannot be read may be the model's
        return False
    return False
