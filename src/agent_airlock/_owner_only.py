"""The opener every audit log and decision log writer passes to ``open()``.

An audit record names the tool, the agent, the session and a refused argument value, and
the decision log is the call path's tamper evidence, so a log file this process creates is
owner-only: mode 0600, less where the umask takes more away (it can only remove bits from
the mode ``os.open`` is given). ``os.open`` applies the mode only when it creates the file,
so a log that already exists keeps the mode its operator gave it. Imports nothing but
``os``, so the audit and decision log modules share it without importing each other.
"""

from __future__ import annotations

import os

#: The mode a log file is created with, before the umask.
OWNER_ONLY = 0o600


def write_owner_only(path: str | os.PathLike[str], text: str) -> None:
    """Write ``text`` (UTF-8) to ``path``: a file this creates is owner-only, an existing
    one is truncated and keeps its mode."""
    with open(path, "w", encoding="utf-8", opener=owner_only) as handle:
        handle.write(text)


def create_owner_only(path: str | os.PathLike[str]) -> None:
    """Create ``path`` empty and owner-only when nothing is there, before a store's own
    open (SQLite's) creates it with the umask's mode; SQLite gives its ``-wal`` and
    ``-shm`` files the database file's mode. Anything already there is left as it is, and
    any other failure is left for that open to report in its own terms. ``:memory:`` and
    ``file:`` URIs are not paths and are skipped."""
    name = os.fspath(path)
    if not name or name == ":memory:" or name.startswith("file:"):
        return
    try:
        os.close(os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL, OWNER_ONLY))
    except OSError:
        return


def owner_only(path: str | os.PathLike[str], flags: int) -> int:
    """``open(path, mode, opener=owner_only)``: open with ``open()``'s flags, creating the
    file with mode :data:`OWNER_ONLY`.

    Raises:
        OSError: As ``os.open`` does.
    """
    return os.open(path, flags, OWNER_ONLY)
