"""What a tool's decorators declared for the call path, carried onto a stand-in for the tool.

``@Airlock`` reads a tool's declarations, per call, from the callable it wraps and down that
callable's ``__wrapped__`` chain: the argument roles of ``@argument_roles``, the data flow of
``@source`` and ``@sink``, the capability requirement of ``@requires``, the argument leases
of ``@lease_scoped`` and the reversibility of ``@reversibility``.

Some callers hand ``@Airlock`` a stand-in instead of the tool: the walkers' name-retagging
proxy (``integrations._tool_proxy``), the Claude Agent SDK's spread handler, Google ADK's
relaxed shim, LangGraph's ToolNode proxy and ``DecisionEngine``'s proxy for a tool an
in-process engine adapter decides (``tool_tags``, through ``ToolCallGate.check``). None of
those decorators touched the stand-in, and it sets no ``__wrapped__`` (its signature and
annotations are its own), so :func:`carry_tags` copies every declaration onto it, merged
across the tool's callables the way the call path merges a ``__wrapped__`` chain.
:data:`TAG_ATTRIBUTES` lists them;
``tests/integrations/test_proxy_tags.py`` fails when a decorator module sets an
``__airlock_*__`` attribute it does not list.
"""

from __future__ import annotations

import functools
from collections.abc import Hashable, Mapping
from typing import Any

from .capabilities import Capability, get_required_capabilities
from .data_flow import _SINK_ATTR, _SOURCE_ATTR, SinkTag, SourceTag, flow_tags
from .effect_guard import _ATTRIBUTE as _REVERSIBILITY_ATTRIBUTE
from .effect_guard import _RANK
from .lease_scope import _SCOPES_ATTR, LeaseScope, lease_scopes
from .roles import ROLES_ATTRIBUTE, merge_roles, roles_of

__all__ = ["CAPABILITIES_ATTRIBUTE", "TAG_ATTRIBUTES", "carry_tags", "tags_key", "tool_tags"]

#: Where ``@requires`` keeps a tool's capability requirement.
CAPABILITIES_ATTRIBUTE = "__airlock_capabilities__"

#: Every attribute a tool's decorators set for the call path to read.
TAG_ATTRIBUTES: tuple[str, ...] = (
    ROLES_ATTRIBUTE,
    _SOURCE_ATTR,
    _SINK_ATTR,
    CAPABILITIES_ATTRIBUTE,
    _SCOPES_ATTR,
    _REVERSIBILITY_ATTRIBUTE,
)

#: How far a ``__wrapped__`` chain is followed, as ``core._role_chain`` follows one.
_CHAIN_LIMIT = 64


def _chain(holder: Any) -> list[Any]:
    """``holder`` and each callable its ``__wrapped__`` chain reaches, outermost first."""
    chain: list[Any] = []
    seen: set[int] = set()
    current = holder
    while current is not None and id(current) not in seen and len(chain) < _CHAIN_LIMIT:
        seen.add(id(current))
        chain.append(current)
        current = getattr(current, "__wrapped__", None)
    return chain


def _distinct(holders: tuple[Any, ...]) -> list[Any]:
    """``holders`` without ``None`` and without a second reference to the same object."""
    found: list[Any] = []
    for holder in holders:
        if holder is not None and all(holder is not other for other in found):
            found.append(holder)
    return found


def tool_tags(*holders: Any) -> dict[str, Any]:
    """Every declaration ``holders`` carry for the call path, merged, by attribute.

    Args:
        holders: The tool's objects, outermost first: a framework's tool object before the
            function it calls, that function before what it wraps. ``None`` is skipped.
            Each is read down its own ``__wrapped__`` chain.

    Returns:
        Attribute name to value, only for the declarations found. Roles are merged as
        :func:`~agent_airlock.roles.merge_roles` merges them (an outer holder's role wins, a
        ``path_segment`` role anywhere stands); the first source and sink tag found wins, as
        :func:`~agent_airlock.data_flow.flow_tags` reads them; capability requirements and
        lease scopes are combined; the strictest reversibility wins.

    Raises:
        TypeError, ValueError: A holder's roles attribute is not a role map, as
            ``@Airlock`` refuses one on the tool itself.
    """
    present = _distinct(holders)
    layers = [layer for holder in present for layer in _chain(holder)]
    tags: dict[str, Any] = {}

    roles = merge_roles(*(roles_of(layer) for layer in reversed(layers)))
    if roles:
        tags[ROLES_ATTRIBUTE] = roles

    source: SourceTag | None = None
    sink: SinkTag | None = None
    for holder in present:
        found_source, found_sink = flow_tags(holder)
        source = source or found_source
        sink = sink or found_sink
    if source is not None:
        tags[_SOURCE_ATTR] = source
    if sink is not None:
        tags[_SINK_ATTR] = sink

    required = Capability.NONE
    for holder in present:
        required |= get_required_capabilities(holder)
    if required != Capability.NONE:
        tags[CAPABILITIES_ATTRIBUTE] = required

    scopes: list[LeaseScope] = []
    for holder in present:
        scopes.extend(scope for scope in lease_scopes(holder) if scope not in scopes)
    if scopes:
        tags[_SCOPES_ATTR] = tuple(scopes)

    kinds = [getattr(layer, _REVERSIBILITY_ATTRIBUTE, None) for layer in layers]
    declared = [kind for kind in kinds if isinstance(kind, str) and kind in _RANK]
    if declared:
        tags[_REVERSIBILITY_ATTRIBUTE] = max(declared, key=_RANK.__getitem__)
    return tags


def runs_as(*holders: Any) -> tuple[str, ...]:
    """The names of the functions ``holders`` run, read as :func:`tool_tags` reads them and
    through a ``functools.partial``: the one an ``@Airlock`` tool records its call under is
    among them, whatever name the framework lists the tool by."""
    names: set[Any] = set()
    for holder in _distinct(holders):
        for layer in _chain(holder):
            while isinstance(layer, functools.partial):
                layer = layer.func
            names.update(getattr(item, "__name__", None) for item in _chain(layer))
    return tuple(sorted(name for name in names if isinstance(name, str)))


def carry_tags(target: Any, *holders: Any) -> dict[str, Any]:
    """Set on ``target`` every declaration ``holders`` carry (:func:`tool_tags`).

    Returns:
        What was set, by attribute.
    """
    tags = tool_tags(*holders)
    for name, value in tags.items():
        setattr(target, name, value)
    return tags


def _frozen(value: Any) -> Hashable:
    """``value`` as a cache key part: a role map as its sorted items, a tuple item by item,
    and a value that cannot be hashed (a lease scope's engine) by its identity, which the
    cached stand-in keeps alive."""
    if isinstance(value, Mapping):
        return tuple(sorted((str(key), _frozen(item)) for key, item in value.items()))
    if isinstance(value, tuple):
        return tuple(_frozen(item) for item in value)
    try:
        hash(value)
    except TypeError:
        return ("id", id(value))
    return value  # type: ignore[no-any-return]


def tags_key(tags: Mapping[str, Any]) -> tuple[tuple[str, Hashable], ...]:
    """A hashable key for ``tags`` (:func:`tool_tags`), for a cache of stand-ins."""
    return tuple(sorted((name, _frozen(value)) for name, value in tags.items()))
