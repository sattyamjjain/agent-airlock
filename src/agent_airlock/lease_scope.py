"""Bind a tool argument to the capability lease its caller holds (V0.10.29).

``@lease_scoped(arg="path", capability=Capability.WRITE_FILE, engine=engine)`` makes
``@Airlock`` check, before the tool runs (step 4.5), that the call's ``path`` falls within
the target glob of a lease the calling agent holds in ``engine`` for that capability, and
then meters the use with ``engine.check_and_use``. A value the tool's schema accepts is
still refused when it is outside every such lease: the schema says what shape the argument
has, the lease what the agent may touch. Until 0.10.29 nothing tied an argument to a lease
on the ``@Airlock`` path, so a substituted argument reached the effect
(modelcontextprotocol/modelcontextprotocol#3354).

A lease counts for ``capability=Capability.WRITE_FILE`` when its ``capability`` label is
``"write_file"``. The value is matched as written, with :func:`fnmatch.fnmatchcase`, so
``*`` crosses ``/``; a value with a ``..`` segment or a NUL is refused, and symlinks are
the filesystem guard's to resolve (step 3). Since 1.3.10 a relative ``WRITE_FILE`` target is
matched where its host opens it, under the call's base directory when the host set one
(``_base_dir``), and refused when the host named none; with none set it is matched as
written. Under a base directory the target as a host that trims it reads it, and the path
a ``file:`` URI names, must fall within a lease too; a ``~`` target and a relative
``file:`` URI are refused: a tool may write either in two places (its home or its own
directory, or under the base directory), and one lease covers one place.
"""

from __future__ import annotations

import fnmatch
import re
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, TypeVar

from ._base_dir import (
    NoBaseDirectory,
    UnreadableFileURI,
    current_base,
    file_uri_paths,
    path_texts,
    under_base,
)
from .capabilities import _airlock_wrappers_beneath
from .capability_caps import Capability

if TYPE_CHECKING:
    from .capability_caps import CapabilityCapEngine

__all__ = ["LeaseRefusal", "LeaseScope", "check_lease_scopes", "lease_scoped", "lease_scopes"]

F = TypeVar("F", bound=Callable[..., Any])

_SCOPES_ATTR = "__airlock_lease_scopes__"
_SEPARATORS = re.compile(r"[\\/]")


@dataclass(frozen=True)
class LeaseScope:
    """One ``@lease_scoped`` declaration: the argument, its capability, the lease engine."""

    arg: str
    capability: Capability
    engine: CapabilityCapEngine


@dataclass(frozen=True)
class LeaseRefusal:
    """Why a call's argument fell outside its caller's leases, as the model may read it."""

    arg: str
    capability: str
    reason: str


def lease_scoped(
    *, arg: str, capability: Capability, engine: CapabilityCapEngine
) -> Callable[[F], F]:
    """Declare that argument ``arg`` must fall within a lease the calling agent holds.

    Usable above or below ``@Airlock``, and more than once for several arguments.

    Args:
        arg: The parameter whose value is the lease target (a path, a URL, an account).
        capability: The :class:`agent_airlock.capability_caps.Capability` the use is
            metered as, and whose value names the leases that count.
        engine: The :class:`~agent_airlock.capability_caps.CapabilityCapEngine` holding
            the leases and the caps.

    Raises:
        ValueError: ``arg`` is not a parameter name.
        TypeError: ``capability`` is not a ``capability_caps.Capability``, or ``engine``
            has no ``held_leases`` and ``check_and_use``.
    """
    if not isinstance(arg, str) or not arg.isidentifier():
        raise ValueError(f"@lease_scoped(arg=...) must name a parameter, got {arg!r}")
    if not isinstance(capability, Capability):
        raise TypeError(
            "@lease_scoped(capability=...) takes an agent_airlock.capability_caps.Capability, "
            f"got {capability!r}"
        )
    if not all(callable(getattr(engine, name, None)) for name in ("held_leases", "check_and_use")):
        raise TypeError("@lease_scoped(engine=...) takes a CapabilityCapEngine")
    scope = LeaseScope(arg=arg, capability=capability, engine=engine)

    def decorator(func: F) -> F:
        for target in (func, *_airlock_wrappers_beneath(func)):
            existing = getattr(target, _SCOPES_ATTR, ())
            setattr(target, _SCOPES_ATTR, (*existing, scope))
        return func

    return decorator


def lease_scopes(func: Callable[..., Any]) -> tuple[LeaseScope, ...]:
    """Every ``@lease_scoped`` declaration on ``func`` or down its ``__wrapped__`` chain."""
    found: list[LeaseScope] = []
    seen: set[int] = set()
    current: Any = func
    for _ in range(32):  # bounded, like get_required_capabilities
        if current is None or id(current) in seen:
            break
        seen.add(id(current))
        declared = getattr(current, _SCOPES_ATTR, ())
        for scope in declared if isinstance(declared, tuple) else ():
            if isinstance(scope, LeaseScope) and scope not in found:
                found.append(scope)
        current = getattr(current, "__wrapped__", None)
    return tuple(found)


def _refuse(scope: LeaseScope, reason: str) -> LeaseRefusal:
    return LeaseRefusal(arg=scope.arg, capability=scope.capability.value, reason=reason)


def _target(
    scope: LeaseScope, arguments: Mapping[str, Any], defaults: Mapping[str, Any]
) -> tuple[str, ...] | LeaseRefusal:
    """The value ``scope``'s argument takes in this call, its default when not passed, in
    every form a lease must cover (one, but for a ``WRITE_FILE`` target under a base
    directory: :func:`_written`)."""
    if scope.arg in arguments:
        value = arguments[scope.arg]
    elif scope.arg in defaults:
        value = defaults[scope.arg]
    else:
        return _refuse(scope, "the call passes no value for it")
    if not isinstance(value, str):
        return _refuse(scope, "it is not a string")
    text = str.__str__(value)
    if "\x00" in text or ".." in _SEPARATORS.split(text):
        return _refuse(scope, "it has a '..' segment or a NUL character")
    if scope.capability is Capability.WRITE_FILE and current_base() is not None:
        return _written(scope, text)
    return (text,)


def _written(scope: LeaseScope, text: str) -> tuple[str, ...] | LeaseRefusal:
    """(1.3.10) A file a tool writes, where its host opens it: under the call's base
    directory (``_base_dir``), as written and as each text a host reads it as
    (``_base_dir.path_texts``), and, for a ``file:`` URI, each path it names to Python's and
    a WHATWG reader (``_base_dir.file_uri_paths``). A ``~`` path is refused: the tool may
    write it in its home or, as written, under the base directory. So is a ``file:`` URI
    that names no single absolute path (a relative one, which a tool may resolve against
    either its own directory or the base, among them)."""
    forms = [form for form in path_texts(text) if form]
    try:
        places = list(file_uri_paths(text) or ())
    except UnreadableFileURI:
        return _refuse(scope, "it is a file: URI that names no single absolute path")
    for form in forms:
        if ".." in _SEPARATORS.split(form):
            return _refuse(scope, "it has a '..' segment or a NUL character")
        if form.startswith("~"):
            return _refuse(scope, "it starts with ~, which a tool may write in more than one place")
    for place in places:
        if ".." in _SEPARATORS.split(place):
            return _refuse(scope, "it is a file: URI that names no single absolute path")
    try:
        return tuple(dict.fromkeys([*(under_base(form) for form in forms), *places]))
    except NoBaseDirectory:
        return _refuse(scope, "it is a relative path and the call names no working directory")


def _outside(scope: LeaseScope, agent_id: str, target: str) -> LeaseRefusal | None:
    """A refusal when no lease ``agent_id`` holds for the capability covers ``target``."""
    for lease in scope.engine.held_leases(agent_id):
        if lease.capability == scope.capability.value and fnmatch.fnmatchcase(target, lease.target):
            return None
    return _refuse(scope, f"it is outside every {scope.capability.value} lease this agent holds")


def check_lease_scopes(
    scopes: tuple[LeaseScope, ...],
    *,
    agent_id: str | None,
    arguments: Mapping[str, Any],
    defaults: Mapping[str, Any],
) -> LeaseRefusal | None:
    """The first refusal among ``scopes`` for one call, or None when every argument falls
    within a lease its caller holds. Only then is each use metered through the engine,
    whose cap can still refuse it.

    Args:
        scopes: The tool's declarations, from :func:`lease_scopes`.
        agent_id: The calling agent's id; a call with none holds no lease.
        arguments: The call's arguments by name.
        defaults: The tool's parameter defaults, for an argument the call leaves out.
    """
    if not scopes:
        return None
    if not agent_id:
        return _refuse(scopes[0], "the call names no agent, so it holds no lease")
    targets: list[tuple[LeaseScope, str]] = []
    for scope in scopes:
        forms = _target(scope, arguments, defaults)
        if isinstance(forms, LeaseRefusal):
            return forms
        for form in forms:
            refusal = _outside(scope, agent_id, form)
            if refusal is not None:
                return refusal
        targets.append((scope, forms[0]))
    for scope, target in targets:
        decision = scope.engine.check_and_use(agent_id, scope.capability, target)
        if not decision.allowed:
            return _refuse(scope, f"the {scope.capability.value} cap refused it: {decision.reason}")
    return None
