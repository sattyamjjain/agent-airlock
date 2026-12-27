"""State an argument carries that the approval digest does not write (1.3.14).

``approvals.args_digest`` writes a model or a dataclass by its fields, a container by its
items and a number, a string or a path by its text. A value may hold more: an attribute set
on a ``Decimal`` subclass, a pydantic dataclass's extra keys, a model's private attributes.
The tool can read those, so two calls that differ there alone must not share an approval.
:func:`unread_state` gives it for one object; ``approvals`` asks for every object it encodes,
binds an approval to what it can read of it and shows it to the approver. The digest itself
stays as it is, since ledgers and effect stores hold old ones.
"""

from __future__ import annotations

import dataclasses
import functools
import sys
import typing
from collections import UserDict
from collections.abc import Callable, Collection, Iterator
from typing import Any

from pydantic import AnyUrl, BaseModel, SecretBytes, SecretStr

#: The packages whose own classes hold what the digest reads and no more.
_READ_PACKAGES = sys.stdlib_module_names | {"pydantic", "pydantic_core", "numpy"}
#: Where a subclass of a library type keeps the value the digest reads.
_STORAGE: tuple[tuple[type, str], ...] = (
    (UserDict, "data"),
    (AnyUrl, "_url"),
    (SecretStr, "_secret_value"),
    (SecretBytes, "_secret_value"),
)
#: The default factories whose result is worth a comparison: they run no author's code.
_PLAIN_FACTORIES: tuple[Any, ...] = (dict, list, set, tuple, frozenset, str, bytes, int, float)


def unread_state(
    value: Any, read: Collection[str], *, public_only: bool = False, kept: bool = False
) -> dict[str, Any]:
    """The attributes set on ``value`` beside those named in ``read``, by name.

    The class ``typing`` notes on an instance does not count, nor does a value a
    ``cached_property`` keeps, unless ``kept`` says JSON may have written it. What pydantic
    keeps for itself is in slots of its own classes, which are not read.

    Args:
        value: The object the digest writes.
        read: The attributes the digest writes: a dataclass's fields.
        public_only: Whether an attribute with a leading underscore is the object's own
            storage, which its items are read from: a mapping that is no ``dict``.
        kept: Whether the value a ``cached_property`` keeps counts: pydantic may have
            written a key its class does not declare there (:func:`keeps_keys`).
    """
    if _is_library(type(value)):
        return {}
    return {
        name: held
        for name, held in _attributes(value)
        if name not in read
        and not (public_only and name.startswith("_"))
        and not (name == "__orig_class__" and typing.get_origin(held) is not None)
        and (kept or not is_cached(type(value), name))
    }


def takes_extras(cls: type, around: bool) -> bool:
    """Whether pydantic, building ``cls`` from JSON, takes keys it does not declare.

    A model and a pydantic dataclass say so in their own configuration. A standard-library
    dataclass has none, and is built under that of what holds it (``around``), as is what a
    plain container holds.
    """
    config = getattr(cls, "model_config" if issubclass(cls, BaseModel) else _CONFIG, None)
    return config.get("extra") == "allow" if isinstance(config, dict) else around


def keeps_keys(cls: type) -> bool:
    """Whether pydantic may write undeclared keys among the attributes of a ``cls``, beside a
    model whose are kept apart: a dataclass that does not say it refuses or ignores them. One
    with no configuration is built under that of what holds it, which a value does not tell (a
    ``TypedDict``, a tool's ``args_schema``)."""
    return dataclasses.is_dataclass(cls) and takes_extras(cls, True)


#: Where a pydantic dataclass keeps its configuration.
_CONFIG = "__pydantic_config__"


def _attributes(value: Any) -> Iterator[tuple[str, Any]]:
    """The attributes set on ``value``, with what each holds: its ``__dict__`` and the slots
    its author declared."""
    stored = {name for kind, name in _STORAGE if isinstance(value, kind)}
    own = getattr(value, "__dict__", None)
    if isinstance(own, dict):
        yield from ((str(name), held) for name, held in list(own.items()) if name not in stored)
    for base in type(value).__mro__:
        slots = base.__dict__.get("__slots__", ())
        if not slots or _is_library(base):
            continue
        for slot in (slots,) if isinstance(slots, str) else tuple(slots):
            mangled = slot.startswith("__") and not slot.endswith("__")
            name = f"_{base.__name__.lstrip('_')}{slot}" if mangled else slot
            if name not in ("__dict__", "__weakref__") and hasattr(value, name):
                yield name, getattr(value, name)  # as mangled: a base may name one alike


def _is_library(cls: type) -> bool:
    return str(cls.__module__).partition(".")[0] in _READ_PACKAGES


def is_cached(cls: type, name: str) -> bool:
    """Whether ``name`` is a ``cached_property`` of ``cls``, which keeps its value there."""
    for base in cls.__mro__:
        if name in base.__dict__:
            return isinstance(base.__dict__[name], functools.cached_property)
    return False


def private_state(model: BaseModel, same: Callable[[Any, Any], bool]) -> dict[str, Any]:
    """The private attributes of ``model`` that hold anything but their declared default.

    A model built from JSON has those defaults, so they say nothing of the call. ``same``
    tells whether two values are read alike; one that is no value is like nothing. A default
    factory of the author's is not run: what it made counts as set.
    """
    declared, found = type(model).__private_attributes__, {}
    for name, held in (model.__pydantic_private__ or {}).items():
        attribute = declared.get(name)
        if attribute is None:
            found[name] = held
            continue
        default, factory = attribute.default, attribute.default_factory
        if factory is not None and any(factory is plain for plain in _PLAIN_FACTORIES):
            default = factory()  # type: ignore[call-arg]
        if not same(held, default):
            found[name] = held
    return found
