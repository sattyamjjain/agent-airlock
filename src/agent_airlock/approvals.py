"""Approvals bound to the call they approve (V0.10.29).

Until 0.10.29 an escalation's :class:`~agent_airlock.oversight.OversightRequest` carried
only the escalation's reason and rule, so an approver could not see what it approved,
and ``AirlockContext.authorize_once`` was a set of tool names: a grant admitted the next
call of that tool with any arguments, and was checked and then discarded without a lock.
This module holds what binds an approval to one call:

* :func:`args_digest`, the sha256 of a call's bound arguments in canonical JSON, which an
  :class:`~agent_airlock.oversight.OversightRequest` carries and a grant can name;
* :class:`GrantStore`, the one-shot ``authorize_once`` grants, each optionally bound to a
  digest and a time to live, consumed under a lock and shared by a context's clones;
* :class:`ApprovalLedger`, with :class:`InMemoryApprovalLedger` and
  :class:`SQLiteApprovalLedger`: approvals recorded ahead of a call and claimed by exactly
  one call, across processes in the SQLite case;
* :class:`StandingGrant`, an operator's standing approval of one tool called with exact
  target argument values.

Raised in agno-agi/agno#10600 (an approved call ran with other arguments), crewAIInc/crewAI
#6859 and google/adk-python#7148 (an in-memory claim let two replicas both run a call).
"""

from __future__ import annotations

import dataclasses
import datetime as _dt
import decimal
import enum
import fractions
import hashlib
import ipaddress
import itertools
import json
import math
import re
import sqlite3
import sys
import threading
import time
import uuid
import zoneinfo
from collections import Counter, deque
from collections.abc import Callable, Collection, Iterable, Iterator, Mapping
from pathlib import Path, PurePath
from types import MappingProxyType
from typing import Any, NamedTuple, Protocol, runtime_checkable

import pydantic
import pydantic_core
from pydantic import AnyUrl, BaseModel, NameEmail, SecretBytes, SecretStr
from pydantic import networks as _networks

from ._log import structlog
from ._owner_only import create_owner_only
from ._unread_state import is_cached, keeps_keys, private_state, takes_extras, unread_state

logger = structlog.get_logger("agent-airlock.approvals")

__all__ = [
    "ApprovalLedger",
    "GrantStore",
    "InMemoryApprovalLedger",
    "SQLiteApprovalLedger",
    "StandingGrant",
    "args_digest",
    "binding_digest",
    "consume_grant",
    "shown_state",
    "unserializable_arguments",
]

_UNWRITTEN = object()
#: The ``metadata`` of a field a release adds to one of Airlock's own dataclasses that an
#: argument may hold. The digest does not write such a field: a ledger entry or an effect
#: record of an earlier release would no longer match its call (1.3.14).
NOT_IN_DIGEST: Mapping[Any, Any] = MappingProxyType({_UNWRITTEN: True})

#: How deep :func:`args_digest` reads, the depth the argument gates read to.
_MAX_DEPTH = 32


def args_digest(arguments: Mapping[str, Any]) -> str:
    """The sha256 hex digest of a call's bound arguments, as canonical JSON.

    Keys are sorted, a non-finite float is spelled out rather than written as NaN, and a
    value JSON cannot encode is tagged by kind: bytes as hex, a set sorted, a pydantic model
    or dataclass by its class and fields (so two models with different field values never
    share a digest), since 1.3.14 a pydantic URL or ``NameEmail``, a duration, an IP address
    or network, a compiled pattern, a time zone, a fraction, a range, a deque and a numpy
    scalar by value and a pydantic secret by the hash of its value, and anything else as ``{"__unserializable__": type(value).__name__}``. Two
    such objects of one type share a digest, so it names a call in a record but approves
    none: :func:`binding_digest` refuses them. A mapping with a key shaped like a tag
    (``__bytes__``) is written as key-value pairs, so a plain dict cannot spell the value a
    tag stands for.

    Args:
        arguments: The call's arguments by parameter name.

    Returns:
        64 lowercase hex characters.

    Raises:
        ValueError: The arguments nest deeper than 32 levels or contain themselves, so
            they cannot be read to bind an approval to.
    """
    return read_arguments(arguments).digest


@dataclasses.dataclass(frozen=True)
class ReadArguments:
    """What one reading of a call's arguments gives. It holds no argument, only what they
    were: a caller that keeps it across a wait compares a new reading's ``given``.

    Attributes:
        digest: :func:`args_digest`.
        unserializable: The arguments that hold something the digest does not write, by
            name, sorted: an object it could only mark by type, or state it leaves out.
        partial: Those of them the host does not fill beside the model's arguments
            (``BoundArguments.host_params``: a method's instance, a framework's context), nor
            a run wrapper whose ``AirlockContext`` alone holds such a thing.
        unbindable: Those of ``partial`` that hold something whose value cannot be read.
        given: A digest of the arguments the host does not fill, state included: what a call
            that waited is compared by, once an approval or a grant was matched on it, since
            the host may change its own.
        stated: The digest an approval binds to when state beside ``digest`` could be read.
        kept: The places a ``cached_property``'s kept value stands at in ``given``.
    """

    digest: str
    unserializable: tuple[str, ...] = ()
    partial: tuple[str, ...] = ()
    unbindable: tuple[str, ...] = ()
    given: str = ""
    stated: str | None = None
    kept: frozenset[str] = frozenset()

    @property
    def binding(self) -> str | None:
        """The digest an approval may bind to; None when an argument is not all in it."""
        return None if self.unbindable else self.stated or self.digest


def read_arguments(
    arguments: Mapping[str, Any], since: ReadArguments | None = None
) -> ReadArguments:
    """Encode a call's arguments once, for the digest and for what it could not read.

    Args:
        arguments: The arguments by name.
        since: An earlier reading, whose ``given`` this one's will be compared with: the value
            of a ``cached_property`` read since then is left out of it.

    Raises:
        ValueError: The arguments nest deeper than 32 levels or contain themselves.
    """
    call = dict(arguments)
    seen = frozenset({id(call)})
    nodes = [(name, _canonical(value, 1, seen)) for name, value in call.items()]
    text = _dumps(_mapping_node(nodes, 1, seen))
    digest = _hashed(text)
    marks = '"__unserializable__"' in text  # a string of that text only costs the walk
    marked = {name for name, node in nodes if marks and _has_marker(node)}
    state = {name: held for name in call if (held := _read_state(str(name), call[name]))}
    unserializable = _names(marked | state.keys())
    host: frozenset[str] = getattr(arguments, "host_params", frozenset())
    for name, context in _run_contexts(arguments):
        state[name] = context.beside(state.get(name, []))
        if not _has_marker(context.aside(dict(nodes)[name])):
            marked.discard(name)
    state = {name: held for name, held in state.items() if held}
    if not (unserializable or host):
        return ReadArguments(digest, given=digest)
    beside = _state_nodes(held for n in state if n not in host for held in state[n])
    given = [(name, node) for name, node in nodes if name not in host]
    others = [held for n in state if n not in host for held in state[n]]
    told = _state_nodes(others, since.kept if since is not None else None)
    # A call with neither has one digest, whether or not a property was read since.
    compared = _dumps(["given", _mapping_node(given, 1, seen), told]) if told or host else None
    unread = marked | {name for name in state if any(held.unread for held in state[name])}
    return ReadArguments(
        digest,
        unserializable=unserializable,
        partial=_names((marked | state.keys()) - host),
        unbindable=_names(unread - host),
        given=digest if compared is None else _hashed(compared),
        stated=_hashed(_dumps(["stated", digest, beside])) if beside else None,
        kept=_kept_places(others),
    )


@dataclasses.dataclass(frozen=True)
class _RunContext:
    """The ``AirlockContext`` an accepted run wrapper carries, where it stands in the wrapper.

    Its own fields hold what the host keeps for the run, a grant store and a halt latch
    among them. The digest writes them as it always did, the ids and roles by value and
    those by type, and they keep no approval from binding (1.3.14). Nothing else in the
    wrapper is left out, an attribute a subclass adds to the context included.
    """

    place: str | int  #: a field's name, or a named tuple's index
    path: str  #: the same as :class:`_State` writes it
    fields: frozenset[str]  #: those ``AirlockContext`` itself declares

    def aside(self, node: Any) -> Any:
        """The wrapper's encoded value without the context's own fields."""
        if isinstance(node, list) and isinstance(self.place, int):
            return [self._rest(n) if i == self.place else n for i, n in enumerate(node)]
        if not isinstance(node, dict) or not isinstance(node.get("fields"), dict):
            return node
        fields = node["fields"]
        if self.place not in fields:
            return node
        return {**node, "fields": {**fields, self.place: self._rest(fields[self.place])}}

    def beside(self, state: list[_State]) -> list[_State]:
        """The wrapper's state without what the context's own fields hold."""
        own = re.compile(rf"{re.escape(self.path)}\.({'|'.join(self.fields)})(?!\w)")
        found: list[_State] = []
        for held in state:
            if held.path == self.path and held.node is not None:
                # An attribute beside the fields: what it holds was not read on past it.
                found.append(held._replace(unread=_has_marker(self._rest(held.node))))
                within = _state_of(held.value, False, frozenset())
                found += [part.under(held.path, held.shown) for part in within]
            else:
                found.append(held)
        return [held for held in found if not own.match(held.path)]

    def _rest(self, node: Any) -> Any:
        if not isinstance(node, dict) or not isinstance(node.get("fields"), dict):
            return node
        return {name: held for name, held in node["fields"].items() if name not in self.fields}


def _run_contexts(arguments: Mapping[str, Any]) -> Iterator[tuple[str, _RunContext]]:
    """The run wrapper among ``arguments`` (``BoundArguments.run_wrapper``) with the context
    it carries now; nothing when that is no ``AirlockContext``."""
    from .context import AirlockContext

    wrappers: Mapping[str, str] = getattr(arguments, "run_wrapper", {})
    for name, attribute in wrappers.items():
        wrapper = arguments.get(name)
        if not isinstance(getattr(wrapper, attribute, None), AirlockContext):
            continue
        names: tuple[str, ...] = getattr(wrapper, "_fields", ())
        indexed = isinstance(wrapper, tuple) and attribute in names
        place = names.index(attribute) if indexed else attribute
        step, _ = _step("item" if indexed else "attribute", place)
        own = frozenset(spec.name for spec in dataclasses.fields(AirlockContext))
        yield name, _RunContext(place, f"{name}{step}", own)


def _hashed(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _names(names: Collection[Any]) -> tuple[str, ...]:
    return tuple(sorted(str(name) for name in names))


def shown_arguments(arguments: Mapping[str, Any]) -> dict[str, Any]:
    """The arguments as a person who approves the call is shown them (1.3.14): each by its
    name, and beside them their :func:`shown_state`. An argument whose name reads as state
    of another (a ``**kwargs`` key ``line.total``) is shown as ``'line.total' (argument)``.
    A label that is not the name the value was passed or stands under keeps that name as its
    ``ArgumentName.key``, so the request lists it as not shown as passed (1.4.0)."""
    from ._arg_walk import ArgumentName

    state = shown_state(arguments)
    names = {str(name) for name in arguments}
    shown: dict[str, Any] = {}
    for name, value in arguments.items():
        label = str(name)
        if label in state or _reads_as_state(label, names):
            label = f"{label!r} (argument)"
        free = _free_label(label, shown.keys() | state.keys())
        shown[ArgumentName(free, str(getattr(name, "key", name)))] = value
    return {**shown, **state}


def _reads_as_state(name: str, names: Collection[str]) -> bool:
    """Whether ``name`` goes on from another argument's as the place of its state does."""
    ends = itertools.islice(re.finditer(r"[.\[]", name), _MAX_DEPTH)
    return any(name[: end.start()] in names for end in ends)


def _free_label(label: str, taken: Collection[str]) -> str:
    free, count = label, 2
    while free in taken:
        free, count = f"{label} ({count})", count + 1
    return free


#: How many attributes the person who approves a call is shown.
_SHOWN_STATE = 50


def shown_state(arguments: Mapping[str, Any]) -> dict[str, Any]:
    """The state :func:`args_digest` leaves out of ``arguments`` and an approval binds to
    all the same (1.3.14), by where it stands (``line.total``).

    The first 50 are shown, those JSON may have written before the others, and the rest are
    counted by name under ``and N more``. The approval binds to every one.
    """
    from ._arg_walk import ArgumentName

    host: frozenset[str] = getattr(arguments, "host_params", frozenset())
    contexts = dict(_run_contexts(arguments))
    found: list[_State] = []
    for name, value in arguments.items():
        if name not in host:
            state = _read_state(str(name), value)
            found += contexts[name].beside(state) if name in contexts else state
    found.sort(key=lambda held: held.kept is None)
    shown: dict[str, Any] = {}
    for held in found[:_SHOWN_STATE]:
        shown[ArgumentName(_free_label(held.shown, shown), held.shown)] = held.value
    rest = found[_SHOWN_STATE:]
    if rest:
        shown[ArgumentName(f"and {len(rest)} more", "")] = _counted(rest)
    return shown


def _counted(state: Iterable[_State]) -> str:
    """How many attributes of each name ``state`` has, the first eight names."""
    counts = list(Counter(held.shown.rpartition(".")[2] for held in state).items())
    told = [f"{count} of .{name}" for name, count in counts[:8]]
    others = sum(count for _, count in counts[8:])
    return ", ".join(told) + (f" and {others} of other names" if others else "")


def binding_digest(arguments: Mapping[str, Any]) -> str:
    """:func:`args_digest` of a call an approval may bind to (1.3.14).

    State the digest leaves out (:mod:`~agent_airlock._unread_state`: an attribute a
    dataclass's ``__post_init__`` sets) is bound too, so this is not :func:`args_digest` for
    a call that holds some. A value the digest marks by its type alone binds nothing, since
    another of its type would share it, nor does state whose value cannot be read. A
    framework that builds a tool's typed arguments from model JSON can hand over either.

    Raises:
        ValueError: The arguments cannot be read, or one holds something that is not in the
            digest. The message names the arguments, never a value.
    """
    read = read_arguments(arguments)
    if read.unbindable:
        raise ValueError(
            f"no approval can be bound to argument {', '.join(map(repr, read.unbindable))}: it "
            "holds an object whose value cannot be read. Take it from the call's context or a "
            "closure instead of an argument"
        )
    return read.stated or read.digest


def unserializable_arguments(arguments: Mapping[str, Any]) -> list[str]:
    """The arguments :func:`args_digest` could only mark by type or in part, by name.

    Their content is not all in the digest (a host object JSON cannot encode), so a record that
    carries the digest names them rather than pass them off as data (V0.10.29). An argument
    too deep to read is named too.
    """
    names = []
    for name, value in arguments.items():
        try:
            if _has_marker(_canonical(value, 0, frozenset())) or _read_state("", value):
                names.append(str(name))
        except ValueError:
            names.append(str(name))
    return sorted(names)


def digest_before_1_3_14(arguments: Mapping[str, Any]) -> str:
    """The digest releases before 1.3.14 wrote for ``arguments``: a URL, a secret, a
    duration and the other values of :data:`_READ_SINCE_1_3_14` by their type alone. It
    names a record such a release left (an effect store file); no approval binds to it.

    Raises:
        ValueError: The arguments cannot be read.
    """
    tree = _by_type(_canonical(dict(arguments), 0, frozenset()))
    return hashlib.sha256(_dumps(tree).encode("utf-8")).hexdigest()


#: The tags of the values read by value since 1.3.14, and the type name each stood under
#: before; None where the tag's own value names the type.
_READ_SINCE_1_3_14: dict[str, str | None] = {
    "__url__": None,
    "__secret__": None,  # nosec B105 - a tag of the encoding, not a password
    "__ip__": None,
    "__timedelta__": "timedelta",
    "__timezone__": "ZoneInfo",
    "__deque__": "deque",
    "__pattern__": "Pattern",
    "__utc_offset__": "timezone",
    "__fraction__": "Fraction",
    "__range__": "range",
    "__name_email__": "NameEmail",
    "__numpy__": None,
}


def _by_type(node: Any) -> Any:
    """An encoded value with every tag of :data:`_READ_SINCE_1_3_14` as a type marker."""
    if isinstance(node, list):
        return [_by_type(item) for item in node]
    if not isinstance(node, dict):
        return node
    for tag, name in _READ_SINCE_1_3_14.items():
        if tag in node:
            return {"__unserializable__": name or str(node[tag]).rpartition(".")[2]}
    plain = {key: _by_type(item) for key, item in node.items()}
    if "__model__" in plain and "extra" in plain:
        plain["fields"].update(plain.pop("extra"))
    if "__set__" in plain:
        plain["__set__"].sort(key=_dumps)
    if "__map__" in plain:
        plain["__map__"].sort(key=lambda pair: _dumps(pair[0]))
    return plain


def _has_marker(node: Any) -> bool:
    """Whether an encoded value holds an ``__unserializable__`` marker. A string that only
    mentions it does not, and a dict spelled like one is encoded as pairs (``_is_tag``)."""
    if isinstance(node, dict):
        return "__unserializable__" in node or any(_has_marker(v) for v in node.values())
    if isinstance(node, list):
        return any(_has_marker(item) for item in node)
    return False


#: What JSON gives, by exact type: nothing beside the value itself.
_PLAIN_SCALARS: frozenset[type] = frozenset({str, int, float, bool, bytes, type(None)})


class _State(NamedTuple):
    """One attribute a value holds beside what the digest writes of it."""

    path: str  #: where it stands, for the binding: a set's item is told by its value
    shown: str  #: where it stands, as a person reads it
    value: Any
    node: Any  #: its encoded value
    unread: bool  #: whether something in it has no value that can be read
    #: Where the ``cached_property`` stands whose kept value it is, or is in; None for others.
    kept: str | None = None

    def under(self, path: str, shown: str) -> _State:
        kept = None if self.kept is None else path + self.kept
        return self._replace(path=path + self.path, shown=shown + self.shown, kept=kept)


def _read_state(name: str, value: Any) -> list[_State]:
    """The state ``value``, the argument ``name``, holds beside what the digest writes, down
    to the state that state holds. Call it once :func:`_canonical` has read the value."""
    return [held.under(name, name) for held in _state_of(value, False, frozenset())]


def _state_nodes(state: Iterable[_State], kept: frozenset[str] | None = None) -> list[Any]:
    """Where each attribute stands and its encoded value, in one order. With ``kept``, the
    places an earlier reading found a ``cached_property``'s value at, one found elsewhere is
    left out: the property was read since, which changes nothing."""
    nodes = (
        [held.path, held.node]
        for held in state
        if held.kept is None or kept is None or held.kept in kept
    )
    return sorted(nodes, key=_dumps)


def _kept_places(state: Iterable[_State]) -> frozenset[str]:
    return frozenset(held.kept for held in state if held.kept is not None)


def _state_of(value: Any, extras: bool, within: frozenset[int]) -> list[_State]:
    """:func:`_read_state` with paths from ``value``. ``extras`` says that what holds
    ``value`` takes keys its class does not declare (``takes_extras``): a dataclass's
    attribute may then be such a key, which not every approver is shown, so it is left
    unread."""
    kind = type(value)
    if kind in _PLAIN_SCALARS or isinstance(value, enum.Enum):
        return []  # an enum's member is named by its class and value
    if id(value) in within or len(within) > _MAX_DEPTH:
        return [_State("", "", "...", None, True)]  # comes back to itself, or nests too deep
    within = within | {id(value)}
    found: list[_State] = []
    if kind is not dict and kind not in _ITEM_CONTAINERS:
        extras = takes_extras(kind, extras)
        for name, held in _own_state(value).items():
            state = _one_state(held, extras and dataclasses.is_dataclass(kind))
            parts = [state] if state.unread else [state, *_state_of(held, False, within)]
            if is_cached(kind, name):
                parts = [
                    part if part.kept is not None else part._replace(kept="") for part in parts
                ]
            found += [part.under(*_step("attribute", name)) for part in parts]
    for how, key, part in _parts(value):
        if type(part) not in _PLAIN_SCALARS:
            for state in _state_of(part, extras, within):
                hidden = isinstance(value, _SECRET_TYPES)  # a person is not shown what is in one
                found.append(state.under(*_step(how, key))._replace(unread=hidden or state.unread))
    return found


def _one_state(held: Any, from_json: bool) -> _State:
    try:
        node = _canonical(held, 0, frozenset())
    except ValueError:
        return _State("", "", held, None, True)
    return _State("", "", held, node, from_json or _has_marker(node))


def _own_state(value: Any) -> dict[str, Any]:
    if isinstance(value, BaseModel):
        written = [name for name, _ in BaseModel.__iter__(value)]
        return {**unread_state(value, written), **private_state(value, _read_alike)}
    abstract = isinstance(value, Mapping) and not isinstance(value, dict)
    read, kept = _dataclass_fields(value) or (), keeps_keys(type(value))
    return unread_state(value, read, public_only=abstract, kept=kept)


def _parts(value: Any) -> Iterator[tuple[str, Any, Any]]:
    """What the digest reads in ``value``: how it is held, under what key, and the part."""
    if isinstance(value, Mapping):
        for key, item in value.items():
            yield "key", key, key
            yield "item", key, item
    elif isinstance(value, list | tuple | deque):
        yield from (("item", index, item) for index, item in enumerate(value))
    elif isinstance(value, set | frozenset):
        yield from (("item", item, item) for item in value)
    elif isinstance(value, BaseModel):
        yield from (("attribute", name, item) for name, item in BaseModel.__iter__(value))
    elif isinstance(value, _SECRET_TYPES):
        secret: Any = value
        yield "secret", "", secret.get_secret_value()
    else:
        for name in _dataclass_fields(value) or ():
            yield "attribute", name, getattr(value, name)


def _step(how: str, key: Any) -> tuple[str, str]:
    """How a part's place is written after its holder's, in the binding and for a person."""
    if how == "attribute":
        step = f".{key}" if key.isidentifier() else f".[{key!r}]"
        return step, step
    if how == "secret":
        return "$", ""
    end = "#" if how == "key" else ""
    shown = repr(key) if type(key) in (str, int) else "..."
    if len(shown) > 64:
        shown = shown[:60] + "..."
    return f"[{_canonical_json(key)}]{end}", f"[{shown}]"


_ITEM_CONTAINERS: frozenset[type] = frozenset({list, tuple, set, frozenset, deque})


def _dataclass_fields(value: Any) -> tuple[str, ...] | None:
    """The fields :func:`_canonical_container` writes a dataclass by; None for another type
    and for a value it reads as something else first."""
    if not dataclasses.is_dataclass(value) or isinstance(value, type):
        return None
    if isinstance(value, Mapping | list | tuple | set | frozenset | str | int | float | bytes):
        return None
    if _canonical_scalar(value) is not None:  # a ``Decimal`` or a date too: its fields are state
        return None
    return tuple(spec.name for spec in dataclasses.fields(value))


def _read_alike(one: Any, other: Any) -> bool:
    """Whether the digest writes both values alike and all there is of them."""
    try:
        written = _canonical(one, 0, frozenset())
        alike = _dumps(written) == _canonical_json(other)
    except ValueError:
        return False
    return alike and not _has_marker(written) and not _read_state("", one)


#: pydantic's URL classes: ``AnyUrl`` and its subclasses, the multi-host ones, and the
#: ``pydantic_core`` classes they wrap (which they are, before pydantic 2.10).
_URL_TYPES: tuple[type, ...] = tuple(
    kind
    for kind in (
        AnyUrl,
        getattr(_networks, "_BaseMultiHostUrl", None),
        pydantic_core.Url,
        pydantic_core.MultiHostUrl,
    )
    if isinstance(kind, type)
)
#: ``pydantic.Secret`` came in 2.7.
_SECRET_TYPES: tuple[type, ...] = tuple(
    kind
    for kind in (SecretStr, SecretBytes, getattr(pydantic, "Secret", None))
    if isinstance(kind, type)
)
#: Matched exactly, as the other value types above: a subclass may hold more than its text.
_IP_TYPES: frozenset[type] = frozenset(
    {
        ipaddress.IPv4Address,
        ipaddress.IPv6Address,
        ipaddress.IPv4Network,
        ipaddress.IPv6Network,
        ipaddress.IPv4Interface,
        ipaddress.IPv6Interface,
    }
)


def _canonical_json(value: Any) -> str:
    return _dumps(_canonical(value, 0, frozenset()))


#: The containers JSON gives, and a tuple: read without the tests for every other type.
_PLAIN_CONTAINERS: frozenset[type] = frozenset({dict, list, tuple})


def _canonical(value: Any, depth: int, seen: frozenset[int]) -> Any:
    """``value`` as plain JSON data, tagged where JSON would merge two values."""
    if depth > _MAX_DEPTH:
        raise ValueError(f"the arguments nest deeper than {_MAX_DEPTH} levels")
    if isinstance(value, enum.Enum):
        return {"__enum__": _qualname(value), "value": _canonical(value.value, depth + 1, seen)}
    if value is None or isinstance(value, bool | int | str):
        return value
    if isinstance(value, float):
        return value if math.isfinite(value) else {"__float__": repr(value)}
    if isinstance(value, bytes | bytearray | memoryview):
        return {"__bytes__": bytes(value).hex()}
    if type(value) not in _PLAIN_CONTAINERS:
        scalar = _canonical_scalar(value)
        if scalar is not None:
            return scalar
    if id(value) in seen:
        raise ValueError("the arguments contain themselves")
    return _canonical_container(value, depth + 1, seen | {id(value)})


def _canonical_scalar(value: Any) -> dict[str, str] | None:
    """A tagged string for the standard library's value types; None for anything else."""
    if isinstance(value, _dt.datetime | _dt.date | _dt.time):
        return {"__datetime__": value.isoformat()}
    if isinstance(value, decimal.Decimal):
        return {"__decimal__": str(value)}
    if isinstance(value, uuid.UUID):
        return {"__uuid__": str(value)}
    if isinstance(value, PurePath):
        return {"__path__": str(value)}
    if isinstance(value, complex):
        return {"__complex__": repr(value)}
    if isinstance(value, _URL_TYPES):
        return {"__url__": _qualname(value), "text": str(value)}
    if type(value) in _IP_TYPES:
        return {"__ip__": type(value).__name__, "text": str(value)}
    if type(value) is _dt.timedelta:
        return {"__timedelta__": f"{value.days}d{value.seconds}s{value.microseconds}us"}
    if type(value) is zoneinfo.ZoneInfo and value.key is not None:
        return {"__timezone__": value.key}
    if type(value) is _dt.timezone:
        return {"__utc_offset__": str(value.utcoffset(None)), "name": value.tzname(None)}
    if type(value) is fractions.Fraction:
        return {"__fraction__": f"{value.numerator}/{value.denominator}"}
    if type(value) is range:
        return {"__range__": f"{value.start}:{value.stop}:{value.step}"}
    if type(value) is NameEmail:
        return {"__name_email__": value.email, "name": value.name}
    return _canonical_numpy(value)


def _canonical_numpy(value: Any) -> dict[str, str] | None:
    """A numpy scalar by its dtype and bytes; None for anything else, an array, a record and
    a ``longdouble`` (whose bytes hold padding) included. The scalars that are a ``str``,
    ``bytes``, ``float`` or ``complex`` of Python's too are written as those."""
    generic = getattr(sys.modules.get("numpy"), "generic", None)
    if not isinstance(generic, type) or not isinstance(value, generic):
        return None
    kind: Any = value
    dtype = kind.dtype
    if type(value) is not dtype.type or dtype.kind not in "biufcmM" or dtype.char in "gG":
        return None
    return {"__numpy__": type(value).__name__, "dtype": dtype.str, "bytes": kind.tobytes().hex()}


def _canonical_secret(value: Any, depth: int, seen: frozenset[int]) -> dict[str, str]:
    """A pydantic secret by the hash of its value, so no canonical text ever holds it."""
    secret = _canonical(value.get_secret_value(), depth, seen)
    if _has_marker(secret):
        return {"__unserializable__": type(value).__name__}
    hashed = hashlib.sha256(_dumps(secret).encode("utf-8")).hexdigest()
    return {"__secret__": _qualname(value), "sha256": hashed}


def _mapping_node(items: list[tuple[Any, Any]], depth: int, seen: frozenset[int]) -> Any:
    """A mapping's encoded items: an object, or pairs where a key is no plain name."""
    if all(type(key) is str and not _is_tag(key) for key, _ in items):
        return dict(items)
    pairs = [[_canonical(key, depth, seen), item] for key, item in items]
    return {"__map__": sorted(pairs, key=lambda pair: _dumps(pair[0]))}


def _canonical_container(value: Any, depth: int, seen: frozenset[int]) -> Any:
    if isinstance(value, Mapping):
        items = [(key, _canonical(item, depth, seen)) for key, item in value.items()]
        return _mapping_node(items, depth, seen)
    if isinstance(value, list | tuple):
        return [_canonical(item, depth, seen) for item in value]
    if isinstance(value, _SECRET_TYPES):
        return _canonical_secret(value, depth, seen)
    if type(value) is deque:
        return {"__deque__": [_canonical(item, depth, seen) for item in value]}
    if type(value) is re.Pattern:
        return {"__pattern__": _canonical(value.pattern, depth, seen), "flags": value.flags}
    if isinstance(value, set | frozenset):
        return {"__set__": sorted((_canonical(item, depth, seen) for item in value), key=_dumps)}
    if isinstance(value, BaseModel):
        return _canonical_model(value, depth, seen)
    if dataclasses.is_dataclass(value) and not isinstance(value, type):
        fields = {
            spec.name: _canonical(getattr(value, spec.name), depth, seen)
            for spec in dataclasses.fields(value)
            if _UNWRITTEN not in spec.metadata
        }
        return {"__dataclass__": _qualname(value), "fields": fields}
    return {"__unserializable__": type(value).__name__}


def _canonical_model(value: BaseModel, depth: int, seen: frozenset[int]) -> dict[str, Any]:
    """A pydantic model by its fields and its extra ones, which are written apart when a
    name is in both: an aliased field and an extra key may share one, and the tool reads
    both."""
    items = [(name, _canonical(item, depth, seen)) for name, item in BaseModel.__iter__(value)]
    named = {"__model__": _qualname(value), "fields": dict(items)}
    if len(named["fields"]) == len(items):
        return named
    own = len(items) - len(value.__pydantic_extra__ or {})
    return {**named, "fields": dict(items[:own]), "extra": dict(items[own:])}


def _is_tag(key: str) -> bool:
    """A key shaped like one of this encoder's tags. Until 0.10.29's review a dict such as
    ``{"__bytes__": "6869"}``, which model JSON can build, was written exactly as ``b"hi"``,
    so the two shared a digest and one's approval or standing grant admitted the other."""
    return key.startswith("__") and key.endswith("__")


def _dumps(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False)


def _qualname(value: Any) -> str:
    kind = type(value)
    return f"{kind.__module__}.{kind.__qualname__}"


# --------------------------------------------------------------------------- #
# One-shot grants (AirlockContext.authorize_once)
# --------------------------------------------------------------------------- #


@dataclasses.dataclass(frozen=True)
class _Grant:
    tool_name: str
    args_digest: str | None
    expires_at: float | None

    def live(self, now: float) -> bool:
        return self.expires_at is None or now < self.expires_at


class GrantStore:
    """The ``authorize_once`` grants of one run, consumed under a lock.

    A grant admits one call of its tool: any call when it names no digest, else only a
    call whose arguments hash to it, and none once its time to live has passed (expired at
    ``now >= expires_at``). A context's clones share one store
    (``AirlockContext.with_metadata``), so a grant spent through a clone is spent.

    Args:
        clock: Seconds on a monotonic clock; injectable for tests.
    """

    def __init__(self, clock: Callable[[], float] | None = None) -> None:
        self._lock = threading.Lock()
        self._grants: list[_Grant] = []
        self._clock = clock or time.monotonic

    def add(
        self, tool_name: str, *, args_digest: str | None = None, ttl_seconds: float | None = None
    ) -> None:
        """Grant one call of ``tool_name``.

        Raises:
            ValueError: ``ttl_seconds`` is not a positive number.
        """
        if ttl_seconds is not None and not (math.isfinite(ttl_seconds) and ttl_seconds > 0):
            raise ValueError(f"ttl_seconds must be a positive number; got {ttl_seconds!r}")
        expires_at = None if ttl_seconds is None else self._clock() + ttl_seconds
        with self._lock:
            self._grants.append(_Grant(tool_name, args_digest, expires_at))

    def consume(self, tool_name: str, args_digest: str | None = None) -> bool:
        """Spend one live grant for this call, one bound to its digest first.

        Args:
            tool_name: The tool being called.
            args_digest: The call's :func:`binding_digest`, or None when it has none (then
                only a grant that names no digest admits it).

        Returns:
            Whether a grant was spent.
        """
        return self._spend(tool_name, args_digest) is not None

    def _spend(self, tool_name: str, args_digest: str | None) -> _Grant | None:
        """The grant :meth:`consume` spends, or None."""
        with self._lock:
            now = self._clock()
            self._grants = [grant for grant in self._grants if grant.live(now)]
            mine = [grant for grant in self._grants if grant.tool_name == tool_name]
            bound = [g for g in mine if args_digest is not None and g.args_digest == args_digest]
            candidates = bound or [g for g in mine if g.args_digest is None]
            if not candidates:
                return None
            self._grants.remove(candidates[0])
            return candidates[0]

    def __contains__(self, tool_name: object) -> bool:
        """Whether a live grant names ``tool_name``, the test the 0.10.28 set answered."""
        with self._lock:
            now = self._clock()
            return any(g.tool_name == tool_name and g.live(now) for g in self._grants)

    def __len__(self) -> int:
        with self._lock:
            now = self._clock()
            return sum(1 for grant in self._grants if grant.live(now))


def consume_grant(context: Any, tool_name: str, args_digest: str | None = None) -> bool:
    """Spend one ``authorize_once`` grant of ``context`` for this call.

    ``context`` is duck-typed, as the guards that call this read it: a context still
    holding the 0.10.28 ``set`` of tool names spends that name. A grant that named these
    arguments is noted on the call, which compares them after it waits (1.3.14).
    """
    store = getattr(context, "_authorized_once", None)
    if isinstance(store, GrantStore):
        grant = store._spend(tool_name, args_digest)
        call = getattr(context, "_call", None)
        if grant is not None and grant.args_digest is not None and call is not None:
            call.grant_matched()
        return grant is not None
    if isinstance(store, set) and tool_name in store:
        store.discard(tool_name)
        return True
    return False


# --------------------------------------------------------------------------- #
# Approval ledger: approvals recorded ahead of a call, claimed by one call
# --------------------------------------------------------------------------- #


@runtime_checkable
class ApprovalLedger(Protocol):
    """Approvals of exact calls, each claimed by at most one call.

    ``grant`` records one approval of ``tool_name`` called with arguments that hash to
    ``args_digest``, until ``expires_at`` (seconds since the epoch). ``claim`` spends one
    unexpired, unclaimed approval atomically and records ``call_id`` against it; two
    claimers of one approval, in any processes sharing the ledger, see exactly one True.
    An approval is expired at ``now >= expires_at``.
    """

    def grant(self, tool_name: str, args_digest: str, *, expires_at: float) -> None: ...

    def claim(self, tool_name: str, args_digest: str, call_id: str) -> bool: ...


@dataclasses.dataclass
class _LedgerEntry:
    tool_name: str
    args_digest: str
    expires_at: float
    claimed_by: str | None = None


class InMemoryApprovalLedger:
    """An :class:`ApprovalLedger` held in this process: one replica's approvals only.

    Args:
        clock: Seconds since the epoch; injectable for tests.
    """

    def __init__(self, clock: Callable[[], float] | None = None) -> None:
        self._lock = threading.Lock()
        self._entries: list[_LedgerEntry] = []
        self._clock = clock or time.time

    def grant(self, tool_name: str, args_digest: str, *, expires_at: float) -> None:
        with self._lock:
            self._entries.append(_LedgerEntry(tool_name, args_digest, float(expires_at)))

    def claim(self, tool_name: str, args_digest: str, call_id: str) -> bool:
        with self._lock:
            now = self._clock()
            for entry in self._entries:
                if (
                    entry.claimed_by is None
                    and entry.tool_name == tool_name
                    and entry.args_digest == args_digest
                    and now < entry.expires_at
                ):
                    entry.claimed_by = call_id
                    return True
            return False


class SQLiteApprovalLedger:
    """An :class:`ApprovalLedger` in a SQLite file, so replicas sharing it share approvals.

    A claim runs in a ``BEGIN IMMEDIATE`` transaction, which takes the database's write
    lock before it reads, so two processes claiming one approval serialise and the second
    finds it claimed (the pattern ``agent_commerce_caps.SQLiteLedgerStore`` uses).

    Args:
        path: The database file, created when missing.
        clock: Seconds since the epoch; injectable for tests.
        busy_timeout: Seconds a claim waits for another process's transaction.
    """

    _SCHEMA = """
    CREATE TABLE IF NOT EXISTS approvals (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        tool_name TEXT NOT NULL,
        args_digest TEXT NOT NULL,
        expires_at REAL NOT NULL,
        claimed_by TEXT,
        claimed_at REAL
    );
    CREATE INDEX IF NOT EXISTS idx_approvals_call ON approvals (tool_name, args_digest);
    """

    def __init__(
        self,
        path: str | Path,
        *,
        clock: Callable[[], float] | None = None,
        busy_timeout: float = 5.0,
    ) -> None:
        self._lock = threading.Lock()
        self._clock = clock or time.time
        create_owner_only(path)
        self._conn = sqlite3.connect(
            str(path), timeout=busy_timeout, isolation_level=None, check_same_thread=False
        )
        self._conn.execute("PRAGMA journal_mode=WAL")
        self._conn.executescript(self._SCHEMA)

    def grant(self, tool_name: str, args_digest: str, *, expires_at: float) -> None:
        with self._lock:
            self._conn.execute(
                "INSERT INTO approvals (tool_name, args_digest, expires_at) VALUES (?, ?, ?)",
                (tool_name, args_digest, float(expires_at)),
            )

    def claim(self, tool_name: str, args_digest: str, call_id: str) -> bool:
        with self._lock:
            now = self._clock()
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                row = self._conn.execute(
                    "SELECT id FROM approvals WHERE tool_name = ? AND args_digest = ? "
                    "AND claimed_by IS NULL AND expires_at > ? ORDER BY id LIMIT 1",
                    (tool_name, args_digest, now),
                ).fetchone()
                if row is not None:
                    self._conn.execute(
                        "UPDATE approvals SET claimed_by = ?, claimed_at = ? WHERE id = ?",
                        (call_id, now, row[0]),
                    )
                self._conn.execute("COMMIT")
            except BaseException:
                self._conn.execute("ROLLBACK")
                raise
            return row is not None

    def close(self) -> None:
        with self._lock:
            self._conn.close()


# --------------------------------------------------------------------------- #
# Standing grants: operator-made, exact tool and target arguments, revocable
# --------------------------------------------------------------------------- #

_GLOB_CHARACTERS = frozenset("*?[")


def _bound_json(value: Any) -> str:
    """``value`` as a standing grant compares it.

    Raises:
        ValueError: It cannot be read, or holds an object only its type stands for.
    """
    canonical, state = _canonical(value, 0, frozenset()), _read_state("", value)
    if _has_marker(canonical) or any(held.unread for held in state):
        raise ValueError(
            f"a standing grant compares values; a {type(value).__name__} here holds an object "
            "whose value cannot be read"
        )
    if state:
        return _dumps(["stated", canonical, _state_nodes(state)])
    return _dumps(canonical)


@dataclasses.dataclass(frozen=True)
class StandingGrant:
    """An operator's standing approval of one tool called with exact target arguments.

    An escalated call of ``tool`` whose arguments include every name in ``arguments``
    with an equal value (compared as :func:`args_digest` encodes them, so ``1`` is not
    ``True`` or ``1.0``) runs without asking the approver, and its audit record names the
    grant. Only host code makes one, on ``SecurityPolicy.standing_grants``: an approver's
    ``GRANT`` or an ``authorize_once`` never turns into one. Revoke it with
    ``SecurityPolicy.revoke_standing_grant(grant_id)``.

    Args:
        tool: The exact tool name; a glob pattern is refused.
        arguments: The target argument values, at least one. Read once, here: changing the
            mapping afterwards changes nothing the grant admits.
        grant_id: How the audit record and a revocation name it; by default ``sg-`` and
            the first 12 hex characters of the digest of ``tool`` and ``arguments``.

    Raises:
        ValueError: ``tool`` is empty or a pattern, ``arguments`` is empty, or a value in it
            cannot be read (since 1.3.14, one only its type would stand for included).
    """

    tool: str
    arguments: Mapping[str, Any]
    grant_id: str = ""
    _target: tuple[tuple[str, str], ...] = dataclasses.field(
        init=False, repr=False, compare=False, default=()
    )

    def __post_init__(self) -> None:
        if not self.tool or _GLOB_CHARACTERS & set(self.tool):
            raise ValueError(f"a standing grant names one exact tool; got {self.tool!r}")
        if not self.arguments:
            raise ValueError(
                "a standing grant names at least one target argument; to stop asking for "
                "a tool, take it out of escalate_tools"
            )
        target = tuple(
            sorted((str(name), _bound_json(value)) for name, value in self.arguments.items())
        )
        object.__setattr__(self, "_target", target)
        if not self.grant_id:
            digest = hashlib.sha256(_dumps([self.tool, target]).encode("utf-8")).hexdigest()
            object.__setattr__(self, "grant_id", f"sg-{digest[:12]}")

    def __deepcopy__(self, memo: dict[int, Any]) -> StandingGrant:
        """Immutable in what it admits, so a frozen policy shares it."""
        return self

    def canonical(self) -> list[Any]:
        """What the grant admits, for the policy digest."""
        return [self.grant_id, self.tool, [list(pair) for pair in self._target]]

    def matches(self, tool_name: str, arguments: Mapping[str, Any]) -> bool:
        """Whether a call of ``tool_name`` with ``arguments`` is one this grant admits."""
        if tool_name != self.tool:
            return False
        for name, expected in self._target:
            if name not in arguments:
                return False
            try:
                if _bound_json(arguments[name]) != expected:
                    return False
            except ValueError:
                return False
        return True
