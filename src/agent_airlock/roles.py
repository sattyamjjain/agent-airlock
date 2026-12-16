"""What each argument of a tool is, so the value gates read it right (0.14.0).

The path, URL and shell gates decide by shape which string argument names a path or a URL
or reaches a shell (``core._looks_like_path``, ``_looks_like_url``). A tool that writes a
file gets the file's text as an argument, and that text often looks like a path, holds
URLs, shell syntax or Python source: by shape alone it is checked as all of them. A role
says what the argument is instead:

- ``free_text``: text the tool stores or shows (a file's content, an edit's old and new
  text, a message). Never read as a path, a URL, shell input or a payload by steps 2.7,
  2.75, 3, 5 or the adapted guards at 2.78.
- ``path``: a filesystem path, checked at step 3 whatever its shape.
- ``url``: a URL, checked at step 5 whatever its shape.
- ``command``: a shell command line, for ``shell_command_policy`` (2.77); not screened for
  shell syntax at 2.75 and never read as a path or URL.
- ``secret_ok``: may carry a credential on purpose (a login tool's password); left out of
  the secrets screen at 2.76.
- ``path_segment`` (1.3.0): one segment of a URL path, such as an ID the tool puts into a
  REST path. Step 2.74 refuses a value that steps out of it (``/``, ``\\``, ``?``, ``#``, a
  control character, ``.`` or ``..``), also after percent-decoding and NFKC folding, as
  ``path_segment_escape`` (CVE-2026-152952). It adds that check and skips none: the value
  is still read as a path or a URL by its shape.

Roles belong to the tool, never to the model: ``@argument_roles(content="free_text")`` on
the function, or the ``x-airlock-role`` keyword of a JSON Schema property
(``agent_airlock.doors``). An argument with no role is read by shape, as before.
"""

from __future__ import annotations

import inspect
import warnings
from collections.abc import Callable, Mapping
from typing import Any, Literal, TypeVar, get_args

__all__ = [
    "ROLES",
    "ROLES_ATTRIBUTE",
    "ArgumentRole",
    "argument_roles",
    "roles_of",
    "role_for",
    "root_argument",
]

ArgumentRole = Literal["path", "url", "command", "free_text", "secret_ok", "path_segment"]

ROLES: frozenset[str] = frozenset(get_args(ArgumentRole))

#: Where :func:`argument_roles` keeps a tool's roles.
ROLES_ATTRIBUTE = "__airlock_argument_roles__"

_F = TypeVar("_F", bound=Callable[..., Any])


def _checked(roles: Mapping[str, Any], owner: str) -> dict[str, str]:
    """``roles`` as a plain dict, refused when a name or a role is not one.

    Raises:
        TypeError: A name is not a string.
        ValueError: A role is not one of :data:`ROLES`.
    """
    checked: dict[str, str] = {}
    for name, role in roles.items():
        if not isinstance(name, str) or not name:
            raise TypeError(f"{owner}: argument names are non-empty strings, not {name!r}")
        if role not in ROLES:
            raise ValueError(f"{owner}: {name!r} has role {role!r}; roles are {sorted(ROLES)}")
        checked[name] = str(role)
    return checked


def argument_roles(**roles: ArgumentRole) -> Callable[[_F], _F]:
    """Declare what some of a tool's arguments are. Apply it below ``@Airlock``.

    Example::

        @Airlock(config=config)
        @argument_roles(path="path", content="free_text")
        def write_file(path: str, content: str) -> None: ...

    Raises:
        ValueError: A role is not one of :data:`ROLES`.
    """
    checked = _checked(roles, "argument_roles")

    def decorate(func: _F) -> _F:
        _names_parameters(func, checked)
        setattr(func, ROLES_ATTRIBUTE, {**roles_of(func), **checked})
        # (1.3.0) a decorator between this one and ``@Airlock`` that copies the wrapper's
        # attributes (``functools.wraps``) copies its mark: the roles go on the ``@Airlock``
        # wrapper too, which reads them per call, as ``@requires`` does
        beneath = _airlock_wrappers_beneath(func)
        for marked in beneath:
            setattr(marked, ROLES_ATTRIBUTE, {**roles_of(marked), **checked})
        if not beneath and not _is_function(func):
            warnings.warn(
                f"argument_roles: {type(func).__name__} is not a function and no @Airlock "
                "wrapper is reachable beneath it (no __wrapped__, no .fn), so nothing may "
                "read these roles; apply @argument_roles to the function, below the "
                "framework's decorator",
                UserWarning,
                stacklevel=2,
            )
        return func

    return decorate


def _airlock_wrappers_beneath(func: Any) -> list[Any]:
    """The ``@Airlock`` wrappers under ``func``, ``func`` itself excepted, found as
    ``capabilities._airlock_wrappers_beneath`` finds them: down the ``__wrapped__`` chain
    and through any ``__airlock_wrapper__`` mark a decorator copied (1.3.0)."""
    found: list[Any] = []
    seen: set[int] = set()
    current: Any = func
    for _ in range(64):
        if current is None or id(current) in seen:
            break
        seen.add(id(current))
        marked: Any = getattr(current, "__airlock_wrapper__", None)
        if (
            marked is not None
            and marked is not func
            and getattr(marked, "__airlock_wrapper__", None) is marked
            and all(marked is not other for other in found)
        ):
            found.append(marked)
        # a FastMCP tool (``secure_tool``, ``@mcp.tool()`` over ``@Airlock``) keeps the
        # function it calls at ``.fn``
        following = getattr(current, "__wrapped__", None)
        if following is None and not _is_function(current):
            fn = getattr(current, "fn", None)
            following = fn if callable(fn) else None
        current = following
    return found


def _is_function(candidate: Any) -> bool:
    return inspect.isfunction(candidate) or inspect.ismethod(candidate)


def _names_parameters(func: Any, roles: Mapping[str, str]) -> None:
    """Warn about a role naming no parameter of ``func`` (1.3.0): a typo was a role
    silently never applied. A warning, not an error: an adapter may spread one argument
    into named ones (a Claude Agent SDK handler takes one ``args`` dict, and its roles name
    the schema's properties). A tool taking ``**kwargs``, or one whose signature cannot be
    read, is not checked."""
    try:
        parameters = inspect.signature(func).parameters
    except (TypeError, ValueError):
        return
    if any(p.kind is inspect.Parameter.VAR_KEYWORD for p in parameters.values()):
        return
    missing = sorted(name for name in roles if name not in parameters)
    if missing:
        warnings.warn(
            f"argument_roles: {getattr(func, '__name__', 'tool')} has no parameter "
            f"{missing}; a role there applies only where an adapter spreads the "
            "arguments into those names",
            UserWarning,
            stacklevel=3,
        )


def merge_roles(*layers: Mapping[str, str]) -> dict[str, str]:
    """Role maps merged, a later one winning, except that a ``path_segment`` role in any
    of them stands (1.3.0): it only adds a check, so another layer's role cannot drop it.

    Args:
        layers: Role maps, innermost first.

    Returns:
        One role map.
    """
    merged: dict[str, str] = {}
    held: set[str] = set()
    for layer in layers:
        merged.update(layer)
        held |= {name for name, role in layer.items() if role == "path_segment"}
    merged.update(dict.fromkeys(held, "path_segment"))
    return merged


def roles_of(func: Any) -> dict[str, str]:
    """The roles a tool declares, or an empty dict.

    Raises:
        TypeError, ValueError: The attribute holds something that is not a role map.
    """
    declared = getattr(func, ROLES_ATTRIBUTE, None)
    if declared is None:
        return {}
    if not isinstance(declared, Mapping):
        raise TypeError(f"{ROLES_ATTRIBUTE} must be a mapping, not {type(declared).__name__}")
    return _checked(declared, getattr(func, "__name__", "tool"))


def root_argument(path: str) -> str:
    """The top-level argument a walked value sits in: ``"edits"`` for
    ``"edits[0].old_string"``."""
    for index, char in enumerate(path):
        if char in ".[":
            return path[:index]
    return path


def role_for(item: Any, roles: Mapping[str, str] | None) -> str | None:
    """The role of the top-level argument a walked value sits in.

    ``item`` is an ``_arg_walk.ArgumentValue``; its ``argument`` names the top-level
    argument directly. Splitting ``path`` instead would read a ``**kwargs`` key that holds
    ``.`` or ``[`` (a schema property named ``a.b``) as another argument, or a nested
    ``a.b`` as the property ``a.b``.
    """
    if not roles:
        return None
    argument = getattr(item, "argument", "") or root_argument(getattr(item, "path", ""))
    return roles.get(argument)


def names_with(roles: Mapping[str, str], *wanted: str) -> frozenset[str]:
    """The arguments that have one of ``wanted`` roles."""
    return frozenset(name for name, role in roles.items() if role in wanted)
