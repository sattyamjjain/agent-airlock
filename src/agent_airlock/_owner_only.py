"""The opener every audit log and decision log writer passes to ``open()``.

An audit record names the tool, the agent, the session and a refused argument value, and
the decision log is the call path's tamper evidence, so a log file this process creates is
owner-only: mode 0600, less where the umask takes more away (it can only remove bits from
the mode ``os.open`` is given). ``os.open`` applies the mode only when it creates the file,
so a log that already exists keeps the mode its operator gave it. A file that takes
another's place (rotation's new live log, a pruned decision log, a rewritten sequence
baseline) gets that file's mode and group through :func:`keep_mode_and_group`. Imports no
other Airlock module but the log shim, so the audit and decision log modules share it
without importing each other.
"""

from __future__ import annotations

import os
import stat

from ._log import structlog

logger = structlog.get_logger("agent-airlock._owner_only")

#: The mode a log file is created with, before the umask.
OWNER_ONLY = 0o600

#: The group's permission bits, dropped where a file cannot keep the group they were for.
_GROUP_BITS = 0o070


def write_owner_only(path: str | os.PathLike[str], text: str) -> None:
    """Write ``text`` (UTF-8) to ``path``: a file this creates is owner-only, an existing
    one is truncated and keeps its mode."""
    with open(path, "w", encoding="utf-8", opener=owner_only) as handle:
        handle.write(text)


def create_owner_only(path: str | os.PathLike[str]) -> None:
    """Create ``path`` empty and owner-only when nothing is there, before a store's own
    open (SQLite's) creates it with the umask's mode; SQLite gives its ``-wal`` and
    ``-shm`` files the database file's mode. Anything already there is left as it is, and
    any other failure is left for that open to report in its own terms. A link is resolved
    first, so a dangling one's target is created owner-only (``O_EXCL`` would refuse the link
    itself and leave the target to SQLite). ``:memory:`` is not a path and is skipped; a
    name that starts with ``file:`` is one, since no store opens with ``uri=True``."""
    name = os.fspath(path)
    if not name or name == ":memory:":
        return
    try:
        os.close(os.open(os.path.realpath(name), os.O_WRONLY | os.O_CREAT | os.O_EXCL, OWNER_ONLY))
    except OSError:
        return


def keep_mode_and_group(fd: int, held: os.stat_result, path: str | os.PathLike[str]) -> None:
    """Give the file open at ``fd``, just created owner-only to take the place of the file
    ``held`` describes, that file's mode and group: through the descriptor, so a link
    swapped in at the path after the close is never followed.

    Where the group cannot be kept (no ``os.fchown``, as on Windows, or it raises: this user
    is not a member of it), the group bits are dropped, since they would go to whatever
    group the new file got, and a warning names ``path``. Without ``os.fchmod`` the file
    keeps the mode it was created with. The owner always keeps read and write: this
    account owns the new file, and the old one may have been another account's that this
    one wrote through its group bits (0460), which copied as they are would lock it out.
    """
    mode = stat.S_IMODE(held.st_mode) | stat.S_IRUSR | stat.S_IWUSR
    if os.fstat(fd).st_gid != held.st_gid and not _give_group(fd, held.st_gid):
        if mode & _GROUP_BITS:
            logger.warning(
                "owner_only_group_not_kept",
                path=os.fspath(path),
                group=held.st_gid,
                mode=oct(mode & ~_GROUP_BITS),
            )
        mode &= ~_GROUP_BITS
    fchmod = getattr(os, "fchmod", None)
    if fchmod is not None:
        fchmod(fd, mode)


def _give_group(fd: int, gid: int) -> bool:
    """``os.fchown(fd, -1, gid)``; False where there is no ``fchown`` or it raises."""
    fchown = getattr(os, "fchown", None)
    if fchown is None:
        return False
    try:
        fchown(fd, -1, gid)
    except OSError:
        return False
    return True


def owner_only_append(path: str | os.PathLike[str], flags: int) -> int:
    """:func:`owner_only` with ``O_APPEND`` added: for a create (``"x"``) whose first write
    must land after a record another process appended between the create and the write,
    not over it."""
    return os.open(path, flags | os.O_APPEND, OWNER_ONLY)


def owner_only(path: str | os.PathLike[str], flags: int) -> int:
    """``open(path, mode, opener=owner_only)``: open with ``open()``'s flags, creating the
    file with mode :data:`OWNER_ONLY`.

    Raises:
        OSError: As ``os.open`` does.
    """
    return os.open(path, flags, OWNER_ONLY)
