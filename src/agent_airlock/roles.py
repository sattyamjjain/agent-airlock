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

Roles belong to the tool, never to the model: ``@argument_roles(content="free_text")`` on
the function, or the ``x-airlock-role`` keyword of a JSON Schema property
(``agent_airlock.doors``). An argument with no role is read by shape, as before.
"""

from __future__ import annotations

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

ArgumentRole = Literal["path", "url", "command", "free_text", "secret_ok"]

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
        setattr(func, ROLES_ATTRIBUTE, {**roles_of(func), **checked})
        return func

    return decorate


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


def role_for(path: str, roles: Mapping[str, str] | None) -> str | None:
    """The role of the top-level argument a walked value sits in.

    The argument is the longest role name that is ``path`` itself or a prefix of it ending
    at ``.`` or ``[``: a ``**kwargs`` key may itself hold ``.`` or ``[`` (a schema property
    named ``a.b`` arrives under that name), so splitting the path at its first ``.`` would
    look up ``a`` and miss the role.
    """
    if not roles:
        return None
    if path in roles:
        return roles[path]
    best: str | None = None
    for name in roles:
        if (
            len(path) > len(name)
            and path.startswith(name)
            and path[len(name)] in ".["
            and (best is None or len(name) > len(best))
        ):
            best = name
    return roles[best] if best is not None else None


def names_with(roles: Mapping[str, str], *wanted: str) -> frozenset[str]:
    """The arguments that have one of ``wanted`` roles."""
    return frozenset(name for name, role in roles.items() if role in wanted)
