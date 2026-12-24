"""Leave a test run's temporary folders in a state the Finder and plain tools can remove.

Path and scanner tests make what they test: FIFOs, Unix sockets, folders with no
permissions, paths near or past macOS's 1,024-character limit, names of 255 accented
letters (510 UTF-16 units once the Finder splits each accent off its letter). pytest keeps the temporary
folders of failed tests (``tmp_path_retention_policy = "failed"`` in ``pyproject.toml``),
and of every test when a run is cut short. Moved to the Trash, such a folder stops the
Finder with a dialog per item, so ``conftest.pytest_sessionfinish`` passes each run's base
folder through :func:`make_removable` first.
"""

from __future__ import annotations

import itertools
import os
import stat
import unicodedata
from contextlib import suppress
from pathlib import Path

LONG_PATH = 900
"""A folder whose path reaches this many characters is emptied and removed: macOS refuses
a path of 1,024, and a folder near that cannot be moved or opened by name."""


def _is_special(mode: int) -> bool:
    return stat.S_ISFIFO(mode) or stat.S_ISSOCK(mode) or stat.S_ISCHR(mode) or stat.S_ISBLK(mode)


NAME_UNITS = 255
"""The Finder's limit on a name, in UTF-16 units of its decomposed (NFD) form."""


def _unsafe_name(name: str) -> bool:
    """A name the Finder cannot move: too long once decomposed, a control character, or
    bytes that were not UTF-8 (decoded as lone surrogates)."""
    units = len(unicodedata.normalize("NFD", name).encode("utf-16-le", "surrogatepass")) // 2
    return units > NAME_UNITS or any(
        ord(c) < 32 or ord(c) == 127 or 0xDC80 <= ord(c) <= 0xDCFF for c in name
    )


def _renamed(name: str, fd: int) -> str:
    """``name`` moved to a short ASCII name free in the same folder, or as it was."""
    for n in itertools.count(1):
        new = f"renamed-{n}"
        if _lstat(new, fd) is None:
            with suppress(OSError):
                os.rename(name, new, src_dir_fd=fd, dst_dir_fd=fd)
                return new
            return name
    return name  # pragma: no cover - count() does not end


def _lstat(name: str, fd: int) -> os.stat_result | None:
    try:
        return os.stat(name, dir_fd=fd, follow_symlinks=False)
    except OSError:
        return None


def _open_up(root: Path) -> None:
    """Give every folder under ``root`` rwx for its owner, unlink its special files and
    give a name the Finder cannot move a short one."""
    for _, folders, files, fd in os.fwalk(root, topdown=True, follow_symlinks=False):
        # fwalk enters the folders as this list names them after the yield.
        folders[:] = [_renamed(n, fd) if _unsafe_name(n) else n for n in folders]
        files[:] = [_renamed(n, fd) if _unsafe_name(n) else n for n in files]
        for name in folders:
            info = _lstat(name, fd)
            # A link to a folder is listed here too; it is never changed or entered.
            if info is not None and stat.S_ISDIR(info.st_mode):
                if info.st_mode & stat.S_IRWXU != stat.S_IRWXU:
                    with suppress(OSError):
                        os.chmod(name, stat.S_IMODE(info.st_mode) | stat.S_IRWXU, dir_fd=fd)
        for name in files:
            info = _lstat(name, fd)
            if info is not None and _is_special(info.st_mode):
                with suppress(OSError):
                    os.unlink(name, dir_fd=fd)


def _cut_long_paths(root: Path) -> None:
    """Empty and remove, bottom up, every folder whose path reaches ``LONG_PATH``."""
    for directory, folders, files, fd in os.fwalk(root, topdown=False, follow_symlinks=False):
        if len(directory) >= LONG_PATH:
            for name in files:
                with suppress(OSError):
                    os.unlink(name, dir_fd=fd)
        for name in folders:
            if len(os.path.join(directory, name)) < LONG_PATH:
                continue
            info = _lstat(name, fd)
            with suppress(OSError):  # a folder this walk could not empty stays
                if info is not None and stat.S_ISDIR(info.st_mode):
                    os.rmdir(name, dir_fd=fd)
                elif info is not None:
                    os.unlink(name, dir_fd=fd)  # a link to a folder: the link, not its target


def make_removable(root: Path) -> None:
    """Unlink pipes, sockets and device files under ``root``, give the owner rwx back on
    every folder, rename each name past :data:`NAME_UNITS` or holding a control character,
    and remove each folder whose path reaches :data:`LONG_PATH`.

    Links are never followed; regular files and links above that depth stay. Folders are
    walked through file descriptors, so a path past the system's limit is still reached.
    Each step is best effort: what cannot be changed is left, and nothing raises.
    """
    if not hasattr(os, "fwalk"):  # Windows: none of these file kinds or limits apply
        return
    try:
        info = Path(root).lstat()
    except OSError:
        return
    if not stat.S_ISDIR(info.st_mode):
        return
    if info.st_mode & stat.S_IRWXU != stat.S_IRWXU:
        with suppress(OSError):
            os.chmod(root, stat.S_IMODE(info.st_mode) | stat.S_IRWXU)
    _open_up(root)
    _cut_long_paths(root)
