"""Where a call's relative paths are read from (1.3.10).

A door decides a call that its host runs in the host's own working directory, which is
seldom the directory the door runs in. The door names that directory for the call it checks
(:func:`reading_under`), and every reader of a path argument reads a relative path there
(:func:`under_base`): step 3 (``validate_path(base=)``), ``bind_resolved_paths``,
:func:`~agent_airlock.policy_engines.checked_facts` and a ``WRITE_FILE`` lease scope. The
arguments themselves reach every gate as the host sent them, so a gate that reads a value as
text (a command line, a URL, an option, a payload) reads what the host runs.

The directory is set around the call by the host's code and kept in a context variable,
never read from the arguments, which the model writes. A host that names no absolute
directory leaves every relative path unreadable: a reader that needs one refuses the call.
With none set (``@Airlock`` in process, ``airlock check``) a relative path is read from this
process's working directory, as before.

The other forms a tool may open a path in are read here too: as a host that trims it
(:func:`trimmed`) and as the path a ``file:`` URI names (:func:`file_uri_path`).

Stdlib only, like the other underscore helpers.
"""

from __future__ import annotations

import os
import re
from collections.abc import Iterator
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass
from urllib.parse import urlparse
from urllib.request import url2pathname

from .exceptions import AirlockError

__all__ = [
    "RELATIVE_PATH_HINT",
    "TRIM",
    "BaseDirectory",
    "NoBaseDirectory",
    "current_base",
    "file_uri_path",
    "reading_under",
    "trimmed",
    "under_base",
    "usable_directory",
]

#: The fix hint of every refusal of a relative path no directory was named for.
RELATIVE_PATH_HINT = (
    "This path is relative and the call names no working directory to read it from; "
    "use an absolute path"
)

# (1.3.9) What a host that trims a path drops from its ends: every character Python counts
# as whitespace (none lies past U+3000) and U+FEFF, which JavaScript's trim() drops too.
TRIM = "".join(char for char in map(chr, range(0x3001)) if char.isspace()) + "\ufeff"


def trimmed(text: str) -> str:
    """``text`` as a host that trims a path reads it (:data:`TRIM`)."""
    return text.strip(TRIM)


_FILE_URI_PREFIX = re.compile(r"\s*file:", re.IGNORECASE)


def file_uri_path(value: str) -> str | None:
    """The path a ``file:`` URI names (``file:///etc/passwd`` -> ``/etc/passwd``), else None."""
    if _FILE_URI_PREFIX.match(value) is None:
        return None
    parsed = urlparse(value.strip())
    return url2pathname(parsed.path) or "/"


@dataclass(frozen=True)
class BaseDirectory:
    """The directory a host opens a call's relative paths in.

    Attributes:
        path: An absolute directory, or ``""`` when the host named none that is usable
            (:func:`usable_directory`): then no relative path can be read.
    """

    path: str


_BASE: ContextVar[BaseDirectory | None] = ContextVar("airlock_base_directory", default=None)


class NoBaseDirectory(AirlockError):
    """A relative path in a call whose host named no absolute directory to read it from."""

    def __init__(self, path: str) -> None:
        self.path = path
        super().__init__(
            "a relative path, and the call names no absolute working directory to read it from"
        )


#: A control character (Unicode category Cc: C0, DEL and C1), which no directory a door
#: reads under holds.
_CONTROL = re.compile(r"[\x00-\x1f\x7f-\x9f]")


def usable_directory(directory: object) -> str:
    """``directory`` when a relative path can be read under it, else ``""``: it must be an
    absolute path with no control character (C0, DEL or C1, as ``--cwd`` and
    ``X-Airlock-Cwd`` must not hold) and no ``..`` segment, under which a path joined onto
    it reads, as text, as inside a directory it is not in (a lease's pattern matches it
    so)."""
    if not isinstance(directory, str) or not os.path.isabs(directory):
        return ""
    if _CONTROL.search(directory):
        return ""
    text = directory.replace(os.altsep, os.sep) if os.altsep else directory
    return "" if ".." in text.split(os.sep) else directory


@contextmanager
def reading_under(directory: str | None) -> Iterator[BaseDirectory]:
    """Read the enclosed call's relative paths under ``directory``, the host's working
    directory. One that :func:`usable_directory` refuses names none: every relative path
    a reader needs is then refused."""
    base = BaseDirectory(usable_directory(directory))
    token = _BASE.set(base)
    try:
        yield base
    finally:
        _BASE.reset(token)


def current_base() -> BaseDirectory | None:
    """The base directory of the call in progress, or None when its host set none."""
    return _BASE.get()


def under_base(path: str) -> str:
    """``path`` where the call's host opens it: a relative one joined onto the base
    directory; an absolute one, or any path in a call with no base directory, unchanged.

    Raises:
        NoBaseDirectory: ``path`` is relative and the call's host named no usable directory.
    """
    base = _BASE.get()
    if base is None or os.path.isabs(path):
        return path
    if not base.path:
        raise NoBaseDirectory(path)
    return os.path.join(base.path, path)
