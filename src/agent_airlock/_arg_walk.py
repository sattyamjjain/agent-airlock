"""Every value a tool call carries, under the name it was passed by.

Until 0.10.24 the gates that read argument *values* (the deserialization guard, the
filesystem check and the endpoint check) looked only at top-level keyword arguments, and
only at ``str`` values. A positional argument, a list of paths, a nested mapping, a
pydantic model, a ``pathlib.Path`` and a pydantic URL all walked past them. This module
names positional arguments by their parameter and walks what a call's arguments contain,
so each gate sees every value.

It descends into mappings (every key included, as a value of its own), sequences, sets
and mapping views, into pydantic models, and into dataclasses the tool's author defined:
a model-typed parameter is the model's JSON once a framework has validated it. An agent
framework's own pydantic model is walked where the tool's annotations name its class
(``link: mcp.types.ResourceLink``; until 0.10.28 none was), since pydantic builds one
from JSON only there; one found under ``Any`` or ``dict``, a LangGraph state's messages
or a RAG document, was put there by the host or the framework (:class:`NamedModels`). It
does not descend into a dataclass or other object an agent framework or agent-airlock
itself defines (a run context carries the chat history and the host's state, which no
gate should read as tool arguments), into any other object, or into an iterator or
generator, which walking would consume (model JSON cannot produce one). A framework's object is one whose class is defined in a file its
installed distribution lists (:func:`is_framework_object`), not merely one whose module
bears the framework's name. One dataclass of a framework's is read, by its fields: one the
tool's annotations let the model write (:func:`model_wrote`, 1.3.14), such as the OpenAI
Agents SDK's ``RunContextWrapper`` for a parameter annotated ``RunContextWrapper | None``. A ``memoryview`` is read as its bytes and a ``UserString``
as its text.
A value nested deeper than :data:`MAX_DEPTH`, or a container that contains itself, raises
:class:`ArgumentNestingError`, so the gate refuses the call instead of skipping what it
could not read.
"""

from __future__ import annotations

import contextlib
import dataclasses
import enum
import fnmatch
import importlib.metadata
import inspect
import numbers
import os
import sys
import threading
import types
import typing
import urllib.parse
import weakref
from collections import UserString
from collections.abc import Iterator, Mapping, Sequence, Set, ValuesView
from contextvars import ContextVar
from dataclasses import dataclass
from functools import cache
from typing import Any

import typing_extensions
from pydantic import BaseModel

from ._framework_state import is_injected, json_can_build, name_alone
from .exceptions import AirlockError

MAX_DEPTH = 32
"""Deepest container nesting a gate walks; deeper input is refused, not skipped."""

_URL_RESULT_TYPES = (
    urllib.parse.SplitResult,
    urllib.parse.ParseResult,
    urllib.parse.DefragResult,
    urllib.parse.SplitResultBytes,
    urllib.parse.ParseResultBytes,
    urllib.parse.DefragResultBytes,
)

#: The installed distributions each agent framework's top-level package comes from. An
#: object is the framework's only when the file its class is defined in is listed in the
#: RECORD of one of them (:func:`is_framework_object`). A name ending in ``*`` stands for a
#: family of distributions named after the module path (``llama-index-llms-openai`` ships
#: ``llama_index.llms.openai``).
_FRAMEWORK_DISTRIBUTIONS: dict[str, tuple[str, ...]] = {
    "agent_framework": ("agent-framework-core", "agent-framework-*"),
    "agents": ("openai-agents",),
    "agno": ("agno",),
    "anthropic": ("anthropic",),
    "autogen": ("autogen", "pyautogen", "ag2"),
    "autogen_agentchat": ("autogen-agentchat",),
    "autogen_core": ("autogen-core",),
    "claude_agent_sdk": ("claude-agent-sdk",),
    "crewai": ("crewai",),
    "dspy": ("dspy",),
    "fastmcp": ("fastmcp",),
    "google": ("google-adk", "google-genai", "google-generativeai", "google-cloud-aiplatform"),
    "langchain": ("langchain",),
    "langchain_core": ("langchain-core",),
    "langgraph": ("langgraph", "langgraph-*"),
    "llama_index": ("llama-index", "llama-index-*"),
    "mcp": ("mcp",),
    # mcp 2.x moved its protocol types into their own distribution: ``mcp.types``
    # re-exports classes defined in ``mcp_types._types``.
    "mcp_types": ("mcp-types",),
    "openai": ("openai",),
    "pydantic": ("pydantic",),
    "pydantic_ai": ("pydantic-ai-slim", "pydantic-ai"),
    "smolagents": ("smolagents",),
    "strands": ("strands-agents",),
}

#: Top-level packages whose objects are framework or library state: their dataclasses
#: (run contexts, messages) and other objects are not walked, and their pydantic models
#: only where the tool's annotations name them (:class:`NamedModels`). A tool author's own
#: models and dataclasses are walked, and so is any class only named as if it came from
#: one of these: since 0.10.28 a class counts only when its installed distribution defines
#: it (:func:`is_framework_object`).
FRAMEWORK_PACKAGES = frozenset({"agent_airlock", *_FRAMEWORK_DISTRIBUTIONS})

#: agent-airlock's own package directory: its classes are verified by location, since an
#: editable install's RECORD lists no module files.
_OWN_PACKAGE = os.path.realpath(os.path.dirname(os.path.abspath(__file__)))

_TEXT_TYPES = (str, bytes, bytearray, memoryview, UserString)


class ArgumentNestingError(AirlockError):
    """An argument is nested deeper than :data:`MAX_DEPTH` or contains itself.

    Attributes:
        path: Where the walk stopped, e.g. ``"config.items[3]"``.
        reason: Why it stopped.
    """

    def __init__(self, path: str, reason: str) -> None:
        self.path = path
        self.reason = reason
        super().__init__(f"argument {path!r} cannot be inspected: {reason}")


class ArgumentName(str):
    """A name an argument is bound under that is not the name the gates classify it by.

    A ``**kwargs`` key that repeats the name of a positional-only parameter or of
    ``*args`` (``f(path, /, **kw)`` called ``f(a, path=b)``) is bound beside the value it
    shares a name with, under ``"kw['path']"``; :attr:`key` keeps ``"path"``, the name the
    path and URL gates read it by (:func:`iter_argument_values`).

    Attributes:
        key: The name the value was passed under.
    """

    key: str

    def __new__(cls, text: str, key: str | None = None) -> ArgumentName:
        name = super().__new__(cls, text)
        name.key = text if key is None else key
        return name


@dataclass(frozen=True)
class ArgumentValue:
    """One leaf value of a call's arguments.

    Attributes:
        key: The nearest name: the parameter, the mapping key or field name, or (for an
            item of a sequence or set, or a mapping key) the name of the container it
            sits in.
        path: Where it sits, e.g. ``"paths[0]"`` or ``"config.output_file"``.
        value: The value itself; a ``memoryview`` as its bytes, a ``UserString`` as its
            text.
        depth: 0 for a top-level argument, one more for each container it sits in.
        is_key: True when the value is a mapping's key, or sits inside one, rather than
            being one of its values.
        argument: The top-level argument it sits in, by name (0.14.0): what a role is
            declared for. Read it rather than splitting ``path``, since a ``**kwargs`` key
            may itself hold ``.`` or ``[``.
        in_object: (1.3.10) True when a mapping key, or a field of a model, dataclass or
            named tuple, sits between the value and its argument: the value is (or sits
            in) an object's property, not the argument itself or an item reached through
            sequences and sets alone.
    """

    key: str
    path: str
    value: Any
    depth: int = 0
    is_key: bool = False
    argument: str = ""
    in_object: bool = False


@dataclass(frozen=True)
class NamedModels:
    """The pydantic model classes a tool's parameter annotations name.

    Model JSON becomes a pydantic model only where an annotation names its class: under
    ``Any``, ``dict`` or ``list`` pydantic builds plain dicts and lists. So an agent
    framework's own model found where no annotation names its class was put there by the
    host or the framework, not written by the model, and the walk leaves it alone.

    Attributes:
        by_parameter: The model classes each parameter's annotation names, through
            containers, unions and ``Annotated``, and through the fields of the models,
            dataclasses, TypedDicts and named tuples it names. ``(BaseModel,)`` stands
            for "any model" where an annotation could not be read. A framework's dataclass
            JSON can build is among them (1.3.14); a parameter the framework fills with its
            run context (``_framework_state.is_injected``) names none.
        others: Every class any parameter names, for a value bound under no parameter's
            name (a ``**kwargs`` item, a call that did not bind).
    """

    by_parameter: Mapping[str, tuple[type, ...]]
    others: tuple[type, ...]

    def for_argument(self, name: str) -> tuple[type, ...]:
        """The model classes the annotation of the argument bound as ``name`` names."""
        return self.by_parameter.get(name, self.others)


class BoundArguments(dict[str, Any]):
    """:func:`bind_arguments`'s result: every argument by name, and the model classes
    their annotations name, which :func:`iter_argument_values` reads."""

    named_models: NamedModels | None = None
    #: The parameters the host or a framework fills, never the model (:func:`host_params`).
    host_params: frozenset[str] = frozenset()
    #: The arguments that are a framework's dataclass or model the model may have written
    #: (:func:`model_written`).
    model_written: frozenset[str] = frozenset()
    #: The argument that is the run wrapper the call's context came from, and the attribute
    #: it carries that context at, when an approval binds to it all the same
    #: (``ContextExtractor.run_wrapper``).
    run_wrapper: Mapping[str, str] = types.MappingProxyType({})

    @property
    def not_compared(self) -> frozenset[str]:
        """The arguments left out when a call that waited is compared with what it was
        checked with: the host may change its own meanwhile (1.3.14)."""
        return self.host_params | self.run_wrapper.keys()

    def filled_by_host(self, names: frozenset[str]) -> BoundArguments:
        """These arguments, with ``names`` recorded as the host's."""
        self.host_params = names
        return self


def without_arguments(arguments: Mapping[str, Any], names: frozenset[str]) -> Any:
    """``arguments`` without the top-level ones named in ``names``, keeping the model
    classes a :class:`BoundArguments` carries (0.14.0, argument roles)."""
    if not names:
        return arguments
    kept = BoundArguments(
        (name, value)
        for name, value in arguments.items()
        if getattr(name, "key", name) not in names
    )
    kept.named_models = getattr(arguments, "named_models", None)
    return kept


#: Where an adapter's proxy names the parameters its framework injects, a run context the
#: model never writes (``integrations._tool_proxy.named_tool_proxy``, V0.10.29).
INJECTED_PARAMS_ATTR = "__airlock_injected_params__"


#: Where an adapter names the parameters its framework fills that stay in the arguments'
#: digest, as they always were, unlike those of :data:`INJECTED_PARAMS_ATTR` (1.3.14).
HOST_PARAMS_ATTR = "__airlock_host_params__"


def injected_params(func: Any) -> frozenset[str]:
    """The framework-injected parameter names ``func`` declares; none when it declares none."""
    declared = getattr(func, INJECTED_PARAMS_ATTR, None)
    if not isinstance(declared, frozenset | set | tuple | list):
        return frozenset()
    return frozenset(name for name in declared if isinstance(name, str))


def without_injected(arguments: BoundArguments, injected: frozenset[str]) -> BoundArguments:
    """``arguments`` without the parameters a framework injects (V0.10.29).

    An approval binds to the arguments the model wrote. Until 0.10.29 a pydantic-ai tool
    that takes a ``RunContext`` had that context in its digest, the run's messages and
    usage included, so an approval a host recorded for the model's arguments never matched.
    """
    if not injected:
        return arguments
    kept = BoundArguments(
        (name, value) for name, value in arguments.items() if name not in injected
    )
    kept.named_models = arguments.named_models
    return kept


#: Annotations that could not be read name every model: the walk then reads them all.
_ANY_MODEL: tuple[type, ...] = (BaseModel,)

_named_models_cache: weakref.WeakKeyDictionary[Any, NamedModels | None] = (
    weakref.WeakKeyDictionary()
)
_named_models_lock = threading.Lock()


def named_models(func: Any) -> NamedModels | None:
    """The model classes ``func``'s parameter annotations name, or None when unreadable.

    None (annotations that do not resolve) makes the walk read every model, as it did
    before annotations were consulted. The answer is cached per function.
    """
    try:
        with _named_models_lock:
            if func in _named_models_cache:
                return _named_models_cache[func]
    except TypeError:  # takes no weak reference: answered, not cached
        return _read_named_models(func)
    found = _read_named_models(func)
    with _named_models_lock, contextlib.suppress(TypeError):
        _named_models_cache[func] = found
    return found


def _read_named_models(func: Any) -> NamedModels | None:
    signature = signature_of(func)
    try:
        hints = typing.get_type_hints(func, include_extras=True)
    except Exception:  # noqa: BLE001 - unresolvable annotations: every model is walked
        return None
    names = list(signature.parameters) if signature is not None else []
    by_parameter: dict[str, tuple[type, ...]] = {}
    for name in names:
        classes: set[type] = set()
        if _framework_fills(name, hints.get(name, Any)):
            by_parameter[name] = ()
            continue
        try:
            _collect_models(hints.get(name, Any), classes, set())
        except Exception:  # noqa: BLE001 - a nested annotation that does not resolve
            by_parameter[name] = _ANY_MODEL
            continue
        by_parameter[name] = tuple(classes)
    others = tuple({cls for classes in by_parameter.values() for cls in classes})
    return NamedModels(by_parameter, others)


def _framework_fills(name: str, hint: Any) -> bool:
    """Whether an installed framework passes its run context to the parameter ``name``."""
    return is_injected(name, hint) and _framework_defines(_generic_origin(_unmarked(hint)))


def _unmarked(hint: Any) -> Any:
    """``hint`` without its ``Annotated``."""
    return typing.get_args(hint)[0] if _metadata_of(hint) else hint


def _model_can_write(cls: type) -> bool:
    """Whether ``cls`` is an agent framework's dataclass that model JSON can build."""
    return dataclasses.is_dataclass(cls) and _framework_defines(cls) and json_can_build(cls)


def model_wrote(func: Any, name: str, value: Any) -> bool:
    """Whether ``value``, a call's argument ``name``, is an agent framework's dataclass or
    pydantic model the model may have written (1.3.14).

    So it is where the parameter's annotation names its class and the framework does not
    fill that parameter itself: pydantic builds one from JSON there, and nothing on the
    object tells it from the framework's own. Under ``Any``, or no annotation, JSON gives a
    dict, so the object is the host's. An annotation that cannot be read says nothing for
    the host.
    """
    cls = type(value)
    framework_model = issubclass(cls, BaseModel) and _framework_defines(cls)
    if not (framework_model or _model_can_write(cls)):
        return False
    named = named_models(func)
    if named is not None:
        models = named.for_argument(name)
        return _names(models, cls) or (framework_model and issubclass(cls, models))
    signature = signature_of(func)
    parameter = signature.parameters.get(name) if signature is not None else None
    if parameter is None or parameter.annotation is inspect.Parameter.empty:
        return False
    hint = parameter.annotation
    if isinstance(hint, str):
        written = name_alone(hint)
        injected = written == cls.__name__ and is_injected(name, cls)
        return not (injected or written in ("Any", "object"))
    return not (hint is Any or hint is object or _framework_fills(name, hint))


def model_written(func: Any, arguments: Mapping[str, Any]) -> frozenset[str]:
    """The ``arguments`` of a call to ``func`` that :func:`model_wrote` tells of."""
    return frozenset(name for name, value in arguments.items() if model_wrote(func, name, value))


def _names(models: tuple[type, ...], cls: type) -> bool:
    """Whether an annotation names ``cls``, or could not be read and so names any class."""
    return cls in models or BaseModel in models


def _as_data(value: Any, models: tuple[type, ...], above: tuple[int, ...] = ()) -> Any:
    """``value`` with every framework dataclass its annotation names as a dict of its fields,
    so each gate and guard reads one as the JSON it may have come from (1.3.14). ``value``
    itself when it holds none, and past the depth the gates refuse."""
    if id(value) in above or len(above) > MAX_DEPTH:
        return value
    inner = (*above, id(value))
    kind = type(value)
    if kind in (list, tuple, set, frozenset):
        items = [_as_data(item, models, inner) for item in value]
        same = all(new is old for new, old in zip(items, value, strict=True))
        return value if same else items
    if _model_can_write(kind) and _names(models, kind):
        return {name: _as_data(item, models, inner) for name, item in _fields_of(value)}
    fields = list(value.items()) if kind is dict else _fields_of(value)
    read = [(name, _as_data(item, models, inner)) for name, item in fields]
    if all(new is old for (_, new), (_, old) in zip(read, fields, strict=True)):
        return value
    # A model's extra key may repeat the name of an aliased field: both are read.
    return dict(read) if len(dict(read)) == len(read) else [{name: item} for name, item in read]


def _fields_of(value: Any) -> list[tuple[Any, Any]]:
    """The fields of a model, a named tuple, a framework's dataclass the model may have
    written or a dataclass of the tool's author; none for any other value."""
    kind = type(value)
    if isinstance(value, BaseModel):
        return list(BaseModel.__iter__(value))
    if isinstance(value, tuple):
        return list(zip(getattr(value, "_fields", ()), value, strict=False))
    if not dataclasses.is_dataclass(kind) or (
        _framework_defines(kind) and not json_can_build(kind)
    ):
        return []
    return [(f.name, getattr(value, f.name, None)) for f in dataclasses.fields(kind)]


def _with_framework_data(arguments: BoundArguments) -> BoundArguments:
    """``arguments`` as :func:`_as_data` reads each, for the gates that read values."""
    named = arguments.named_models
    for name in arguments if named is not None else ():
        models = named.for_argument(name) if named is not None else ()
        if any(kind is BaseModel or _model_can_write(kind) for kind in models):
            arguments[name] = _as_data(arguments[name], models)
    return arguments


class _UnreadableAnnotation(Exception):  # noqa: N818 - private control flow
    """Part of an annotation names no class this walk can read, or may build any model."""


#: What a ``TypeVar`` that has no default says; typing_extensions before 4.12 says None.
_NO_DEFAULT = getattr(typing_extensions, "NoDefault", None)


def _collect_models(annotation: Any, found: set[type], seen: set[int]) -> None:
    """Add to ``found`` every pydantic model class ``annotation`` names, fields included.

    Reads through unions, containers, ``Annotated``, ``NewType``, ``TypeVar`` bounds and
    defaults, type aliases (PEP 695, ``TypeAliasType``), and into the fields of the models,
    dataclasses, TypedDicts and named tuples it names. A parameter a framework injects
    (``Annotated[..., InjectedState]``, LangChain's ``InjectedToolArg`` family) names
    nothing: the framework fills it, never the model.

    Raises:
        _UnreadableAnnotation: Part of ``annotation`` is something this cannot read, or an
            ``Annotated`` holds a validator or schema hook, which may build any model.
        Exception: A nested annotation does not resolve.
    """
    if id(annotation) in seen:
        return
    seen.add(id(annotation))
    if annotation is Any or annotation is Ellipsis or annotation is type(None):
        return
    if isinstance(annotation, list | tuple):  # a Callable's parameter list
        for item in annotation:
            _collect_models(item, found, seen)
        return
    if isinstance(annotation, typing.TypeVar):
        default = getattr(annotation, "__default__", None)  # which pydantic builds
        for bound in (annotation.__bound__, *annotation.__constraints__, default):
            if bound is not None and bound is not _NO_DEFAULT:
                _collect_models(bound, found, seen)
        return
    if isinstance(annotation, typing.ParamSpec | type(typing.NoReturn)):
        return  # a callable's parameters, NoReturn, Never: build no value
    supertype = getattr(annotation, "__supertype__", None)  # typing.NewType
    if supertype is not None:
        _collect_models(supertype, found, seen)
        return
    if not isinstance(annotation, type) and hasattr(annotation, "__value__"):
        _collect_models(annotation.__value__, found, seen)  # a type alias
        return
    origin = typing.get_origin(annotation)
    if origin is typing.Annotated:
        inner, *metadata = typing.get_args(annotation)
        if any(_is_injection_marker(item) for item in metadata):
            return
        if any(hasattr(item, "__get_pydantic_core_schema__") for item in metadata):
            raise _UnreadableAnnotation(annotation)  # a validator may build any model
        _collect_models(inner, found, seen)
        return
    if origin is typing.Literal:
        return
    if origin is not None:
        if not isinstance(origin, type) and hasattr(origin, "__value__"):
            _collect_models(origin.__value__, found, seen)  # a generic type alias
        for argument in typing.get_args(annotation):
            _collect_models(argument, found, seen)
        if isinstance(origin, type):  # ``Run`` of ``Run[int]``
            _collect_models(origin, found, seen)
        return
    if not isinstance(annotation, type):
        raise _UnreadableAnnotation(annotation)
    if issubclass(annotation, BaseModel):
        found.add(annotation)
        decorators = getattr(annotation, "__pydantic_decorators__", None)
        if getattr(decorators, "field_validators", None) or getattr(
            decorators, "model_validators", None
        ):
            raise _UnreadableAnnotation(annotation)  # a validator may build any model
        for model_field in annotation.model_fields.values():
            _collect_models(model_field.annotation, found, seen)
            for item in model_field.metadata:
                if hasattr(item, "__get_pydantic_core_schema__"):
                    raise _UnreadableAnnotation(annotation)
        return
    if (
        dataclasses.is_dataclass(annotation)
        or _is_typeddict(annotation)
        or (issubclass(annotation, tuple) and hasattr(annotation, "_fields"))
    ):
        if _model_can_write(annotation):
            found.add(annotation)
        for hint in typing.get_type_hints(annotation, include_extras=True).values():
            _collect_models(hint, found, seen)


def _is_typeddict(cls: type) -> bool:
    """A TypedDict class, from ``typing`` or ``typing_extensions`` (pydantic needs the
    latter's on Python 3.10 and 3.11, and ``typing.is_typeddict`` does not know it)."""
    return issubclass(cls, dict) and hasattr(cls, "__required_keys__")


def _is_injection_marker(item: Any) -> bool:
    """LangChain's ``InjectedToolArg`` or a subclass (``InjectedState``, ``InjectedStore``,
    ``InjectedToolCallId``), as a class or an instance."""
    cls = item if isinstance(item, type) else type(item)
    return any(base.__name__ == "InjectedToolArg" for base in cls.__mro__)


def host_params(func: Any, signature: inspect.Signature | None) -> frozenset[str]:
    """The parameters of ``func`` the host or its framework fills, never the model (1.3.14).

    A method's own instance or class (a first parameter named ``self`` or ``cls`` of a
    function defined in a class body), which the host picks with the tool; one LangChain
    marks as injected (``Annotated[..., InjectedState]``); the one it passes the run's
    config as (:func:`_config_param`); and those an adapter names in
    :data:`HOST_PARAMS_ATTR`. An approval binds to the arguments beside them. A parameter a
    dependency fills, or that holds a framework's context, is told per call
    (:func:`resolved_params`, :func:`held_state`).
    """
    declared = getattr(func, HOST_PARAMS_ATTR, ())
    found = set(declared) if isinstance(declared, frozenset) else set()
    if signature is None:
        return frozenset(found)
    owner, _, _ = str(getattr(func, "__qualname__", "")).rpartition(".")
    first = next(iter(signature.parameters), None)
    if first in ("self", "cls") and owner and not owner.endswith("<locals>"):
        found.add(first)
    hints = _hints_of(func)
    found.update(
        name
        for name in signature.parameters
        if any(_is_injection_marker(item) for item in _metadata_of(hints.get(name)))
    )
    return frozenset(found) | _config_param(hints)


def _hints_of(func: Any) -> dict[str, Any]:
    try:
        return typing.get_type_hints(func, include_extras=True)
    except Exception:  # noqa: BLE001 - annotations that do not resolve mark nothing
        return {}


def _metadata_of(hint: Any) -> tuple[Any, ...]:
    """The metadata of an ``Annotated`` hint; none for any other."""
    return typing.get_args(hint)[1:] if typing.get_origin(hint) is typing.Annotated else ()


def _config_param(hints: Mapping[str, Any]) -> frozenset[str]:
    """The parameter LangChain passes the run's ``RunnableConfig`` as, by its rule: the first
    one annotated with that very class. LangChain leaves it out of the tool's schema and
    writes its own config over whatever a call holds under the name; an optional or a second
    one stays in the schema, for the model to fill. Under another host model JSON may become
    a ``RunnableConfig``, a dict of plain values, which the digest reads."""
    config = getattr(sys.modules.get("langchain_core.runnables.config"), "RunnableConfig", None)
    if config is None:
        return frozenset()
    for name, hint in hints.items():
        if (typing.get_args(hint)[0] if _metadata_of(hint) else hint) is config:
            return frozenset({name})
    return frozenset()


#: Where the dependency markers FastMCP resolves (``db=Depends(get_db)``) are defined: the
#: engine FastMCP and Docket share, and the copy FastMCP 3.0 carried.
_DEPENDENCY_MODULES = ("uncalled_for", "fastmcp._vendor.docket_di")


def dependency_markers(func: Any, signature: inspect.Signature | None) -> dict[str, Any]:
    """The parameters of ``func`` declared with a dependency marker, as a default or in
    ``Annotated``, and the marker. A marker alone says nothing of who fills the parameter:
    :func:`resolved_params` does, per call."""
    kinds = tuple(
        kind
        for kind in (
            getattr(sys.modules.get(name), "Dependency", None) for name in _DEPENDENCY_MODULES
        )
        if isinstance(kind, type)
    )
    if signature is None or not kinds:
        return {}
    hints = _hints_of(func)
    found = {}
    for name, parameter in signature.parameters.items():
        for item in (parameter.default, *_metadata_of(hints.get(name))):
            if isinstance(item, kinds):
                found[name] = item
    return found


def resolved_params(markers: Mapping[str, Any], arguments: Mapping[str, Any]) -> frozenset[str]:
    """The parameters of :func:`dependency_markers` holding the very object FastMCP resolved
    their marker to in this call (1.3.14).

    A host that knows no such marker puts the parameter in the tool's schema, for the model
    to fill, so the declaration is not enough: the value has to be the one in the resolver's
    own record of this call. Nor is a value left out when the call gave the resolver an
    argument the tool does not get (``CallArgument`` of an undeclared name): the model could
    pick the object by it, unseen.
    """
    if not markers:
        return frozenset()
    frame = _resolver_frame()
    if frame is not None:
        # ``resolved`` holds what the resolver made, never a value the call provided.
        given, resolved = getattr(frame, "provided", None), getattr(frame, "resolved", None)
        if not (isinstance(given, Mapping) and isinstance(resolved, Mapping)):
            return frozenset()  # a record this cannot read proves nothing
        if any(arguments.get(name, _MISSING) is not value for name, value in given.items()):
            return frozenset()
        return frozenset(
            name
            for name in markers
            if name in arguments and resolved.get(name, _MISSING) is arguments[name]
        )
    return frozenset(
        name
        for name, marker in markers.items()
        if name in arguments and _cached_value(marker) is arguments[name]
    )


_MISSING = object()


def _resolver_frame() -> Any:
    """The dependency resolution this call runs in; None outside one, or where the engine
    keeps none (FastMCP before 4)."""
    current = getattr(sys.modules.get("uncalled_for.frames"), "current_frame", None)
    if current is None:
        return None
    try:
        return current()
    except (LookupError, RuntimeError):
        return None


def _cached_value(marker: Any) -> Any:
    """What ``marker``'s factory gave in this call, from the resolver's per-call cache."""
    cache = getattr(type(marker), "cache", None)
    values = cache.get(None) if isinstance(cache, ContextVar) else None
    factory = getattr(marker, "factory", getattr(marker, "dependency", None))
    return (values or {}).get(factory, _MISSING)


def host_types(func: Any, signature: inspect.Signature | None) -> dict[str, tuple[type, ...]]:
    """The parameters of ``func`` annotated with an agent framework's own object (FastMCP's
    ``Context``, LangGraph's ``ToolRuntime``, this package's ``AirlockContext``), and the
    classes (1.3.14). The framework passes that object by the annotation; a parameter
    annotated otherwise is the model's whatever object it holds (:func:`held_state`), and so
    is one whose annotation lets JSON build the object. One annotated ``Any``, or not at
    all, comes with no class: it is the host's where it holds one of :data:`_CALL_CONTEXTS`.
    """
    if signature is None:
        return {}
    hints = _hints_of(func)
    found: dict[str, tuple[type, ...]] = {}
    for name in signature.parameters:
        hint = hints.get(name)
        if _takes_anything(signature.parameters[name], hint):
            found[name] = ()
            continue
        named = _unmarked(hint)
        if _framework_fills(name, hint):
            found[name] = (_generic_origin(named),)
            continue
        union = typing.get_origin(named) in (typing.Union, types.UnionType)
        classes = [c for c in (typing.get_args(named) if union else (named,)) if c is not _NONE]
        classes = [_generic_origin(c) for c in classes]
        if classes and all(isinstance(c, type) and _is_host_type(c) for c in classes):
            found[name] = tuple(classes)
    return found


_NONE = type(None)

#: The object Strands and Google ADK make for each tool call and pass by the parameter's
#: name, by module and class. Pydantic makes no schema for either, so ``@Airlock`` takes a
#: tool that names the class only as ``Any`` or unannotated, where JSON never becomes an
#: object. Add no class a caller can choose an instance of: an approval would not tell it.
_CALL_CONTEXTS = (
    ("strands.types.tools", "ToolContext"),
    ("google.adk.agents.context", "Context"),
    ("google.adk.tools.tool_context", "ToolContext"),
)


def _takes_anything(parameter: inspect.Parameter, hint: Any) -> bool:
    """Whether ``parameter`` is annotated ``Any``, ``object`` or not at all."""
    if parameter.annotation is inspect.Parameter.empty:
        return True
    if hint is None and isinstance(parameter.annotation, str):
        return name_alone(parameter.annotation) in ("Any", "object")
    named = _unmarked(hint)
    return named is Any or named is object


def _is_call_context(value: Any) -> bool:
    """Whether ``value`` is of a class of :data:`_CALL_CONTEXTS`, the framework's own."""
    cls = type(value)
    listed = (cls.__module__, cls.__qualname__) in _CALL_CONTEXTS
    return listed and _framework_defines(cls)


def _generic_origin(cls: Any) -> Any:
    """``Run`` for ``Run[int]``; pydantic makes a class of its own for a generic model."""
    metadata = getattr(cls, "__pydantic_generic_metadata__", None) or {}
    return typing.get_origin(cls) or metadata.get("origin") or cls


def held_state(
    declared: Mapping[str, tuple[type, ...]], arguments: Mapping[str, Any]
) -> frozenset[str]:
    """The parameters of :func:`host_types` that hold an object of the class they name, or
    naming none, one of :data:`_CALL_CONTEXTS`."""
    return frozenset(
        name
        for name, classes in declared.items()
        if (
            isinstance(arguments.get(name), classes)
            if classes
            else _is_call_context(arguments.get(name))
        )
    )


def _is_host_type(cls: type) -> bool:
    """Whether ``cls`` is an agent framework's own and no kind of value JSON holds: not a
    TypedDict or other container, a string, a number or an enum, nor a class of pydantic's
    kind. The one model that counts is one JSON can say nothing in."""
    context = getattr(sys.modules.get("agent_airlock.context"), "AirlockContext", None)
    if cls is context:
        return True  # its schema hook refuses to build one
    if issubclass(cls, BaseModel):
        # The MCP SDK's ``Context``: no field and no extra key, so JSON puts nothing in one.
        empty = not cls.model_fields and cls.model_config.get("extra") != "allow"
        return empty and _framework_defines(cls)
    if issubclass(cls, Mapping | Sequence | Set | numbers.Number | enum.Enum):
        return False
    if is_pydantic_class(cls) or _model_can_write(cls):
        return False
    return _framework_defines(cls) or _in_fastmcp_slim(cls)


def _in_fastmcp_slim(cls: type) -> bool:
    """Whether ``cls`` is one of FastMCP's as ``fastmcp-slim`` ships it: from 3.4 the
    ``fastmcp`` distribution holds no module of its own."""
    module = sys.modules.get(cls.__module__)
    filename = getattr(module, "__file__", None)
    if cls.__module__.partition(".")[0] != "fastmcp" or not isinstance(filename, str):
        return False
    return _resolves_to(module, cls.__qualname__, cls) and _listed_in(filename, "fastmcp-slim")


def is_pydantic_class(cls: type) -> bool:
    """Whether pydantic may build a ``cls`` from model JSON by a rule of its own: a class of
    pydantic's or derived from one, ``pydantic.v1``'s included, or one with a schema or
    validator hook of either version. A dataclass is not told here."""
    if hasattr(cls, "__get_pydantic_core_schema__") or hasattr(cls, "__get_validators__"):
        return True
    return any(
        str(getattr(base, "__module__", "")).partition(".")[0] in ("pydantic", "pydantic_core")
        for base in cls.__mro__
    )


def signature_of(func: Any) -> inspect.Signature | None:
    """The signature positional arguments are bound against, or None when there is none."""
    try:
        return inspect.signature(func)
    except (TypeError, ValueError):
        return None


def bind_arguments(
    signature: inspect.Signature | None,
    args: tuple[Any, ...],
    kwargs: Mapping[str, Any],
    *,
    skip_first: bool = False,
    named: NamedModels | None = None,
) -> BoundArguments:
    """Name every argument a call passes, positional ones by their parameter.

    ``*args`` items stay together under the parameter's own name, as a tuple, so they are
    walked as a container with that name; ``**kwargs`` items are named by their keys. A
    ``**kwargs`` key that repeats the name of a positional-only parameter or of ``*args``
    is kept beside that value under an :class:`ArgumentName`: until 0.10.28 it replaced
    the value it shared a name with, and no gate read that value. When the call does not
    bind to the signature, each positional argument is named ``arg[i]`` so no value goes
    unread; the call itself then fails on its own.

    Args:
        signature: The tool's signature, from :func:`signature_of`.
        args: The call's positional arguments.
        kwargs: The call's keyword arguments, after ghost-argument handling.
        skip_first: Leave out the first positional argument: the host's run wrapper,
            which model JSON cannot have built (``ContextExtractor.run_wrapper``).
        named: The model classes the tool's annotations name (:func:`named_models`),
            carried on the result for :func:`iter_argument_values`. Given, a framework's
            dataclass the model may have written is bound as a dict of its fields.

    Returns:
        A mapping from name to value covering every argument.
    """
    if signature is not None:
        try:
            bound = signature.bind_partial(*args, **kwargs)
        except TypeError:
            pass
        else:
            first = _first_positional(signature) if skip_first and args else None
            arguments = BoundArguments()
            arguments.named_models = named
            for name, value in bound.arguments.items():
                kind = signature.parameters[name].kind
                if kind is inspect.Parameter.VAR_POSITIONAL:
                    items = tuple(value)
                    arguments[name] = items[1:] if name == first else items
                elif kind is inspect.Parameter.VAR_KEYWORD:
                    for item_key, item in value.items():
                        arguments[_unshadowed(arguments, str(item_key), name)] = item
                elif name != first:
                    arguments[name] = value
            return _with_framework_data(arguments)
    start = 1 if skip_first else 0
    fallback = BoundArguments(
        (f"arg[{index}]", item) for index, item in enumerate(args) if index >= start
    )
    fallback.named_models = named
    for item_key, item in kwargs.items():
        fallback[_unshadowed(fallback, str(item_key), "kwargs")] = item
    return _with_framework_data(fallback)


def first_positional(func: Any) -> str | None:
    """The parameter ``func``'s first positional argument binds to."""
    signature = signature_of(func)
    return _first_positional(signature) if signature is not None else None


def _first_positional(signature: inspect.Signature) -> str | None:
    """The parameter a call's first positional argument binds to."""
    positional = (
        inspect.Parameter.POSITIONAL_ONLY,
        inspect.Parameter.POSITIONAL_OR_KEYWORD,
        inspect.Parameter.VAR_POSITIONAL,
    )
    for name, parameter in signature.parameters.items():
        if parameter.kind in positional:
            return name
    return None


def _unshadowed(named: Mapping[str, Any], key: str, container: str) -> str:
    """``key``, or an :class:`ArgumentName` beside it when ``named`` already holds it."""
    if key not in named:
        return key
    label = f"{container}[{key!r}]"
    text, suffix = label, 2
    while text in named:
        text, suffix = f"{label}#{suffix}", suffix + 1
    return ArgumentName(text, key)


def url_text(value: Any) -> str | None:
    """The URL a URL object stands for, or None when ``value`` is not a URL object.

    Recognises the ``urllib.parse`` result types and any object whose class carries both a
    ``scheme`` and a ``host`` attribute (pydantic's ``Url`` / ``AnyUrl``, ``httpx.URL``,
    ``yarl.URL``). The check is on the class, so an object that answers every attribute
    (a mock) is not mistaken for one. Strings and bytes are not URL objects.
    """
    if isinstance(value, _URL_RESULT_TYPES):
        url = value.geturl()
        return url.decode("utf-8", "replace") if isinstance(url, bytes) else url
    if isinstance(value, _TEXT_TYPES):
        return None
    cls = type(value)
    if hasattr(cls, "scheme") and hasattr(cls, "host"):
        return str(value)
    return None


def own_bytes(value: bytes | bytearray | memoryview) -> tuple[bytes, ...] | None:
    """The bytes a bytes value holds, read from its own storage (1.3.7): ``bytes.__bytes__``
    for a bytes subclass, bytearray's own copy for a bytearray subclass,
    ``memoryview.tobytes``, never a method a subclass can override (``__bytes__``,
    ``__buffer__``, ``decode``). For a subclass also what ``bytes()`` gives, when that
    differs, so a reader that reads both refuses what either reading refuses. None when a
    reading fails (a released view, a ``bytes()`` that raises or gives no bytes): the
    guards that call it refuse such a value as one they cannot read."""
    try:
        if isinstance(value, memoryview):
            return (memoryview.tobytes(value),)
        exact = bytes.__bytes__(value) if isinstance(value, bytes) else bytes(bytearray.copy(value))
        if type(value) in (bytes, bytearray):
            return (exact,)
        told = bytes(value)
        if not isinstance(told, bytes):  # pragma: no cover - bytes() checks it
            return None
        told = bytes.__bytes__(told)
    except Exception:  # noqa: BLE001 - a value whose bytes cannot be read
        return None
    return (exact,) if told == exact else (exact, told)


def path_text(value: Any) -> str | None:
    """The filesystem path an ``os.PathLike`` value names, or None for anything else."""
    if isinstance(value, os.PathLike):
        return os.fsdecode(os.fspath(value))
    return None


_framework_types: weakref.WeakKeyDictionary[type, bool] = weakref.WeakKeyDictionary()
_framework_types_lock = threading.Lock()


def is_framework_object(value: Any) -> bool:
    """Whether ``value``'s class is defined by an agent framework or library, not the tool.

    True only when the class's module is under a :data:`FRAMEWORK_PACKAGES` name, the
    class is the one its module and qualified name resolve to, and that module's file is
    listed in the installed RECORD of the framework's own distribution (agent-airlock's
    own classes: inside this package). Until 0.10.28 the top-level module name alone
    decided, so a tool author's own package named ``agents``, ``mcp`` or ``google`` was
    skipped by the value gates. A class that cannot be verified, such as one from an
    editable install, is not a framework's, so it is walked. The answer is cached per
    class.
    """
    return _framework_defines(type(value))


def _framework_defines(cls: type) -> bool:
    """:func:`is_framework_object` for a class."""
    with _framework_types_lock:
        known = _framework_types.get(cls)
    if known is None:
        known = _defined_by_framework(cls)
        # A class that takes no weak reference is answered, just not cached.
        with _framework_types_lock, contextlib.suppress(TypeError):
            _framework_types[cls] = known
    return known


def _defined_by_framework(cls: type) -> bool:
    """Whether ``cls`` is defined in a file its framework's installed distribution ships."""
    module_name = getattr(cls, "__module__", None)
    qualname = getattr(cls, "__qualname__", None)
    if not isinstance(module_name, str) or not isinstance(qualname, str):
        return False
    top = module_name.partition(".")[0]
    if top not in FRAMEWORK_PACKAGES:
        return False
    module = sys.modules.get(module_name)
    if module is None or not _resolves_to(module, qualname, cls):
        return False
    filename = getattr(module, "__file__", None)
    if not isinstance(filename, str):
        return False
    if top == "agent_airlock":
        return _is_within(os.path.realpath(filename), _OWN_PACKAGE)
    return any(_listed_in(filename, name) for name in _candidate_distributions(top, module_name))


def _resolves_to(module: Any, qualname: str, cls: type) -> bool:
    """Whether ``module.<qualname>`` is ``cls``: a class only *named* as a module's is not."""
    target: Any = module
    for part in qualname.split("."):
        try:
            target = getattr(target, part)
        except Exception:  # noqa: BLE001 - a name that does not resolve is not the class
            return False
    return target is cls


def _is_within(path: str, directory: str) -> bool:
    try:
        return os.path.commonpath([path, directory]) == directory
    except ValueError:  # different drives
        return False


def _candidate_distributions(top: str, module_name: str) -> tuple[str, ...]:
    """The distribution names that may ship ``module_name`` for framework ``top``."""
    names = [name for name in _FRAMEWORK_DISTRIBUTIONS.get(top, ()) if "*" not in name]
    families = [name for name in _FRAMEWORK_DISTRIBUTIONS.get(top, ()) if "*" in name]
    if families:
        parts = module_name.split(".")
        for end in range(1, len(parts) + 1):
            name = "-".join(parts[:end]).replace("_", "-").lower()
            if name not in names and any(fnmatch.fnmatchcase(name, f) for f in families):
                names.append(name)
    return tuple(names)


def _listed_in(filename: str, name: str) -> bool:
    """Whether the module file ``filename`` is one the distribution ``name`` lists.

    A listed path that names the file as installed matches at once. Otherwise each listed
    file of the same name is resolved, as the module file is, so an install that links its
    files or its package directory into place (uv's symlink link mode, Bazel runfiles, Nix)
    is verified too. Until 0.10.28 only the directory holding the distribution was
    resolved, so no class of such an install was a framework's and its run wrapper lost
    the call's identity.
    """
    listed = _distribution_files(name).get(os.path.basename(filename), ())
    if os.path.normpath(os.path.abspath(filename)) in listed:
        return True
    real = os.path.realpath(filename)
    return any(os.path.realpath(entry) == real for entry in listed)


@cache
def _distribution_files(name: str) -> dict[str, tuple[str, ...]]:
    """The files the installed distribution ``name`` lists in its RECORD, by file name."""
    try:
        distribution = importlib.metadata.distribution(name)
        base = str(distribution.locate_file(""))
        files = distribution.files or []
    except Exception:  # noqa: BLE001 - not installed, or unreadable metadata: verifies nothing
        return {}
    by_name: dict[str, list[str]] = {}
    for file in files:
        path = os.path.normpath(os.path.join(base, str(file)))
        by_name.setdefault(os.path.basename(path), []).append(path)
    return {file_name: tuple(paths) for file_name, paths in by_name.items()}


def iter_argument_values(arguments: Mapping[str, Any]) -> Iterator[ArgumentValue]:
    """Yield every leaf value of ``arguments``, depth first.

    Args:
        arguments: Named arguments, typically from :func:`bind_arguments`. A name that is
            an :class:`ArgumentName` is read by its :attr:`~ArgumentName.key`.

    Yields:
        One :class:`ArgumentValue` per leaf, mapping keys included.

    Raises:
        ArgumentNestingError: A value is nested deeper than :data:`MAX_DEPTH` or a
            container contains itself.
    """
    for _argument, leaves in argument_walks(arguments):
        yield from leaves


def argument_walks(arguments: Mapping[str, Any]) -> Iterator[tuple[str, Iterator[ArgumentValue]]]:
    """Each top-level argument's name (its :attr:`ArgumentValue.argument`) and the walk of
    its leaves, as :func:`iter_argument_values` reads them (1.3.8): a caller that refuses
    a value that raises while walked names the argument it was reading, never a path that
    holds a mapping key."""
    named = getattr(arguments, "named_models", None)
    for name, value in arguments.items():
        path = str(name)
        key = name.key if isinstance(name, ArgumentName) else path
        models: tuple[type, ...] | None = None
        if isinstance(named, NamedModels):
            # A shadowed **kwargs value is under no parameter's own annotation.
            models = named.others if isinstance(name, ArgumentName) else named.for_argument(path)
        yield key, _walk(key, path, value, 0, (), models=models, argument=key)


def _children(
    value: Any, key: str, path: str, models: tuple[type, ...] | None = None
) -> Iterator[tuple[str, str, Any, bool]] | None:
    """``(key, path, child, is_key)`` for each child of a walkable value, else None.

    ``models`` are the model classes the argument's annotation names (None: every one);
    an agent framework's model of no such class is a leaf.
    """
    if isinstance(value, (*_URL_RESULT_TYPES, *_TEXT_TYPES)):
        return None
    if isinstance(value, Mapping):
        return _mapping_children(value, key, path)
    fields = getattr(value, "_fields", None) if isinstance(value, tuple) else None
    if fields is not None:
        return (
            (str(n), f"{path}.{n}", item, False) for n, item in zip(fields, value, strict=False)
        )
    if isinstance(value, (Sequence, Set, ValuesView)):
        return ((key, f"{path}[{i}]", item, False) for i, item in enumerate(value))
    if isinstance(value, BaseModel):
        if models is not None and not isinstance(value, models) and is_framework_object(value):
            return None  # a framework's model the host or framework put there
        # BaseModel's own __iter__: a model may override it (a RootModel over a list).
        return ((str(n), f"{path}.{n}", item, False) for n, item in BaseModel.__iter__(value))
    if is_framework_object(value):
        return None
    if dataclasses.is_dataclass(value) and not isinstance(value, type):
        return (
            (f.name, f"{path}.{f.name}", getattr(value, f.name), False)
            for f in dataclasses.fields(value)
        )
    return None


def object_fields(value: Any) -> dict[str, Any] | None:
    """The named fields of a structured object, or None when it is not one.

    A named tuple, a pydantic model, or a dataclass that no agent framework defines: what a
    model-typed parameter is once a framework has validated its JSON. For the guards that
    walk an argument mapping themselves (``mcp_spec``) and read a value by its key.
    """
    if isinstance(value, (type, *_URL_RESULT_TYPES, *_TEXT_TYPES)):
        return None
    names = getattr(value, "_fields", None) if isinstance(value, tuple) else None
    if names is not None:
        return {str(name): item for name, item in zip(names, value, strict=False)}
    if isinstance(value, BaseModel):
        return {str(name): item for name, item in BaseModel.__iter__(value)}
    if dataclasses.is_dataclass(value) and not is_framework_object(value):
        return {f.name: getattr(value, f.name) for f in dataclasses.fields(value)}
    return None


def _mapping_children(
    value: Mapping[Any, Any], key: str, path: str
) -> Iterator[tuple[str, str, Any, bool]]:
    for item_key, item in value.items():
        name = str(item_key)
        # Every key is read too, under the mapping's own name: a key can be a path or a URL
        # (`files={"/etc/passwd": ...}`), and so can a URL object, or a tuple or frozenset
        # of paths. Until 0.10.28 only str, bytes and path-like keys were read.
        yield key, f"{path}[{name!r}]", item_key, True
        yield name, f"{path}.{name}", item, False


def _as_read(value: Any) -> Any:
    """A leaf as the gates read it: a ``memoryview`` as its bytes, a ``UserString`` as text.

    Until 0.10.28 neither was read by any gate: a pickle in a memoryview, or a path in a
    ``UserString``, walked past all three.
    """
    if isinstance(value, memoryview):
        try:
            return value.tobytes()
        except ValueError:  # a released view holds nothing to read
            return value
    if isinstance(value, UserString):
        return str(value)
    return value


def _names_its_items(value: Any) -> bool:
    """(1.3.10) Whether a walkable value's items are named properties (a mapping's values,
    a model's, dataclass's or named tuple's fields), not the items of a sequence or set."""
    if isinstance(value, Mapping):
        return True
    if isinstance(value, tuple) and getattr(value, "_fields", None) is not None:
        return True
    return not isinstance(value, (Sequence, Set, ValuesView))


def _walk(
    key: str,
    path: str,
    value: Any,
    depth: int,
    ancestors: tuple[int, ...],
    is_key: bool = False,
    models: tuple[type, ...] | None = None,
    argument: str = "",
    in_object: bool = False,
) -> Iterator[ArgumentValue]:
    children = _children(value, key, path, models)
    if children is None:
        yield ArgumentValue(
            key=key,
            path=path,
            value=_as_read(value),
            depth=depth,
            is_key=is_key,
            argument=argument,
            in_object=in_object,
        )
        return
    if depth >= MAX_DEPTH:
        raise ArgumentNestingError(path, f"nested deeper than {MAX_DEPTH} levels")
    if id(value) in ancestors:
        raise ArgumentNestingError(path, "the container contains itself")
    inner = (*ancestors, id(value))
    named = in_object or _names_its_items(value)
    for child_key, child_path, child, child_is_key in children:
        yield from _walk(
            child_key,
            child_path,
            child,
            depth + 1,
            inner,
            is_key or child_is_key,
            models,
            argument,
            named,
        )
