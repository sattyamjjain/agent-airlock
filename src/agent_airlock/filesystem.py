"""Filesystem security module for Agent-Airlock.

Path validation against directory traversal, symlink escapes and unauthorized file
access, and an open that cannot be redirected after the check.

SECURITY: Uses os.path.commonpath() (NOT string prefix matching) for CVE-resistant
path validation. :func:`validate_path` checks a path as it resolves when it runs and holds
nothing open, so it is not atomic: a component swapped after the check (a directory
replaced by a symlink to outside the root, GHSA-52hc-jp32-qrr3) is followed by the tool's
own ``open()``. :func:`open_contained` closes that window: it walks the checked path from
the allowed root one component at a time, never following a symlink, so it opens what was
checked or refuses.
"""

from __future__ import annotations

import errno
import fnmatch
import functools
import itertools
import os
import re
import stat
from collections.abc import Iterable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import IO, Any

from ._log import structlog
from .exceptions import AirlockError

logger = structlog.get_logger("agent-airlock.filesystem")


class PathValidationError(Exception):
    """Raised when a path fails security validation."""

    def __init__(
        self,
        message: str,
        path: str,
        violation_type: str,
        details: dict[str, Any] | None = None,
    ) -> None:
        self.message = message
        self.path = path
        self.violation_type = violation_type
        self.details = details or {}
        super().__init__(message)


@dataclass
class FilesystemPolicy:
    """Security policy for filesystem access control.

    Example:
        policy = FilesystemPolicy(
            allowed_roots=[Path("/app/data"), Path("/tmp")],
            deny_patterns=["*.env", "**/.git/**", "**/secrets/**"],
            allow_symlinks=False,
            max_path_depth=20,
        )

    Attributes:
        allowed_roots: List of allowed root directories. Paths must be within
                      one of these roots to be valid. Empty list = no restriction.
        allow_symlinks: If False, reject paths that resolve through symlinks.
                       SECURITY: Set False to prevent symlink-based escapes.
        deny_patterns: List of glob patterns to deny. Matched against the
                      resolved path and, since 1.3.9, the path as written (made
                      absolute) and the place of each symlink met on the way, so a
                      link inside a denied directory is refused wherever it points.
                      On Windows the path is resolved with ``os.path.realpath``,
                      which reports no link it met, so there the patterns read only
                      the written and the resolved path.
                      Supports ** for recursive matching. A pattern
                      with a dot-led component (``*.env``, ``**/.ssh/**``) is also
                      matched case-folded; one without (``id_rsa``,
                      ``**/secrets/**``) only as written, so on a file system that
                      ignores case list each spelling it should refuse
                      (:func:`_reads_whatever_the_case`).
        max_path_depth: Maximum directory depth from root. Prevents DoS via
                       extremely deep paths.
        bind_resolved_paths: If True, ``@Airlock`` hands the tool the absolute path each
                       top-level ``str`` or ``pathlib`` argument resolved to when it was
                       checked, rather than the value as passed, so a relative path or a
                       ``~`` the tool would resolve differently opens what was checked.
                       Nested values (inside a list, a dict or a model) are passed as
                       given. It does not make the open atomic: a component swapped after
                       the check is still followed, unless the tool opens through
                       :func:`open_contained`. Off by default.
    """

    allowed_roots: list[Path] = field(default_factory=list)
    allow_symlinks: bool = False
    deny_patterns: list[str] = field(default_factory=list)
    max_path_depth: int = 20
    bind_resolved_paths: bool = False

    def __post_init__(self) -> None:
        """Normalize allowed roots to absolute paths."""
        self.allowed_roots = [Path(root).resolve() for root in self.allowed_roots]


def _get_path_depth(path: Path) -> int:
    """Get the depth of a path (number of directory components)."""
    return len(path.parts)


_SEPARATOR = re.compile(r"([/\\])")


def _fold_trailing_dots(path: str) -> str:
    """Return ``path`` with the trailing dots and spaces of each component stripped.

    Windows drops them when it opens a path, so ``.ssh.\\id_rsa`` opens ``.ssh\\id_rsa`` and
    ``.mcp.json.`` opens ``.mcp.json``: a deny pattern matched only against the path as
    written misses both (CVE-2026-103572, Copilot for Visual Studio, was that shape on
    ``.mcp.json``). Both separators split, whatever the platform. ``.``, ``..`` and any
    other component made only of dots and spaces are kept as they are.
    """
    parts = _SEPARATOR.split(path)
    # re.split keeps the separators at the odd indices, so the components are the even ones.
    for index in range(0, len(parts), 2):
        stripped = parts[index].rstrip(". ")
        if stripped:
            parts[index] = stripped
    return "".join(parts)


#: (1.3.5) What Windows opens as the file or directory itself when a name ends with it: the
#: unnamed data stream, and a directory's index stream in both spellings (NTFS, "File
#: Streams (Local File Systems)"). Compared whatever the case, longest first.
_STREAM_SUFFIXES = (":$i30:$index_allocation", "::$index_allocation", "::$data", ":$data")


def _upcase_fold(text: str) -> str:
    """``text`` case-folded as NTFS compares names (1.3.5): it upper-cases them, and the
    dotless ``ı`` upper-cases to ``I`` although it case-folds to itself."""
    return text.casefold().replace("\u0131", "i")


#: (1.3.7) A byte a POSIX name held that is not UTF-8, as Python decodes it
#: (``surrogateescape``): ``\udc80`` to ``\udcff``.
_ESCAPED_BYTE = re.compile("[\udc80-\udcff]")
#: (1.3.7) A lone surrogate that stands for no byte (``surrogateescape`` makes only
#: ``\udc80`` to ``\udcff``): no POSIX name holds one, and ``os.fsencode`` cannot encode it.
#: :func:`validate_path` and ``SafePath`` both refuse it, whatever the platform.
_NOT_A_BYTE = re.compile("[\ud800-\udc7f\udd00-\udfff]")
#: Paths that name another path on this machine: macOS's ``/private/etc`` (``/etc``), its
#: data volume (``/System/Volumes/Data/Users``, a firmlink ``realpath`` does not rewrite)
#: and boot volume (``/Volumes/Macintosh HD``), another volume's ``Users`` or ``private``, a
#: Windows drive under WSL (``/mnt/c``), an ostree system's ``/var/home``, and a process's
#: or thread's view of the root (``/proc/self/root/etc/shadow``, ``/proc/1/task/1/root``).
#: Each is read as that path, and the result again, until nothing changes. The shell
#: policy reads the same table (``_read_path``), and since 1.3.7 so do ``SafePath`` and
#: :func:`validate_path` (:func:`_written_forms`), each after :data:`_KERNEL_PREFIXES`.
_ALIASED_ROOTS = (
    re.compile(r"^/private(?=/(?:etc|var|tmp)(?:/|$))", re.IGNORECASE),
    re.compile(r"^/system/volumes/data(?=/|$)", re.IGNORECASE),
    re.compile(r"^/proc/[^/]+/(?:task/[^/]+/)?root(?=/|$)", re.IGNORECASE),
    re.compile(r"^/volumes/macintosh hd(?=/|$)", re.IGNORECASE),
    re.compile(r"^/volumes/[^/]+(?=/(?:users|private|etc|home|root)(?:/|$))", re.IGNORECASE),
    re.compile(r"^/mnt/[a-z](?=/|$)", re.IGNORECASE),
    re.compile(r"^/var(?=/home(?:/|$))", re.IGNORECASE),
)
#: (1.3.7) macOS's kernel prefixes: ``/.nofollow/<path>`` opens ``<path>`` without following
#: a symlink, and ``/.resolve/<N>/<path>`` opens it with resolve flags ``N``, any decimal
#: number (macOS 27.3). Neither is a directory a deny pattern names, so each is read as the
#: path after it, before :data:`_ALIASED_ROOTS` and the volfs check, any number of them, with
#: any run of separators and ``.`` components, in any case, and with any number as ``N``
#: (reading more spellings than the kernel opens only adds refusals). Possessive, so a long
#: run fails in linear time.
_KERNEL_PREFIXES = re.compile(
    r"^(?:[/\\]++(?:\.[/\\]++)*+(?:\.nofollow|\.resolve[/\\]++[0-9]++)(?=[/\\]|$))++",
    re.IGNORECASE,
)


def _without_kernel_prefixes(path: str) -> str:
    """``path`` without the :data:`_KERNEL_PREFIXES` it starts with (1.3.7), or ``path``
    itself when it starts with none."""
    found = _KERNEL_PREFIXES.match(path)
    if found is None:
        return path
    return "/" + path[found.end() :].lstrip("/\\")


#: (1.3.7) macOS's volfs: ``/.vol/<device>/<inode>`` opens a file by its inode, so no deny
#: pattern can read which file it is. A path under it is refused whenever a deny pattern is
#: set, by ``SafePath``, :func:`validate_path` and the shell policy alike. Read case-folded,
#: with any run of separators and ``.`` components before it.
_VOLUME_BY_INODE = re.compile(r"^[/\\]+(?:\.[/\\]+)*\.vol(?:[/\\]|$)", re.IGNORECASE)
#: What a refusal under :data:`_VOLUME_BY_INODE` gives as its pattern.
VOLUME_BY_INODE = "/.vol/*"
#: (1.3.8) Paths that open a file by a descriptor this process holds: ``/dev/fd/N`` and
#: ``/dev/stdin`` (on macOS ``/dev/fd/N`` is no symlink, so nothing resolves it), and Linux's
#: ``/proc/<pid>/fd`` and ``map_files`` entries, a thread's included. No deny pattern can read
#: which file one names, so a path under one is refused whenever a deny pattern is set, by
#: ``SafePath`` and :func:`validate_path`, as :data:`_VOLUME_BY_INODE` is. Read component by
#: component, case-folded, a ``.`` component and any run of separators skipped
#: (:func:`_names_a_descriptor`): a pattern with a repeated group around each part
#: backtracked, its time growing with the cube of a path of ``./`` runs.
_DESCRIPTOR_PARTS = 5
#: A component, between runs of either separator.
_COMPONENT = re.compile(r"[^/\\]+")
_STANDARD_STREAMS = frozenset({"fd", "stdin", "stdout", "stderr"})
_DESCRIPTOR_DIRECTORIES = frozenset({"fd", "map_files"})
#: What a refusal for a path :func:`_names_a_descriptor` reads gives as its pattern.
DESCRIPTOR_FILE = "/dev/fd/*"


def _byte_form(text: str) -> str | None:
    """``text`` as the file system reads the bytes it stands for (1.3.7), or None when that
    is ``text`` itself. ``os.fsencode`` turns each escaped byte (``\\udcc5\\udcbf``) back
    into the byte it was, and those bytes may be the UTF-8 of a character a case-folding
    file system folds (``ſ`` is ``s``, the Kelvin sign is ``k``), so ``.\\udcc5\\udcbfsh``
    opens ``.ssh`` there. Read here as UTF-8 again, whatever the platform."""
    if _ESCAPED_BYTE.search(text) is None:
        return None
    try:
        raw = text.encode("utf-8", "surrogateescape")
    except UnicodeEncodeError:
        return None  # a surrogate no byte stands for: refused before it is read
    decoded = raw.decode("utf-8", "surrogateescape")
    return decoded if decoded != text else None


def _written_forms(text: str) -> list[str]:
    """``text``, its :func:`_byte_form`, and (1.3.7) each read through
    :data:`_ALIASED_ROOTS`, so ``/private/etc/passwd`` and
    ``/System/Volumes/Data/private/etc/passwd`` meet ``/etc/passwd``. Each further form
    only adds what a deny pattern is matched against."""
    forms = [text]
    decoded = _byte_form(text)
    if decoded is not None:
        forms.append(decoded)
    for form in list(forms):
        forms += _unaliased(form)
    return list(dict.fromkeys(forms))


def _unaliased(path: str) -> list[str]:
    """``path`` read through :data:`_ALIASED_ROOTS` (1.3.7): each other path it names on
    this machine, the result read again until nothing changes; empty when it names none.
    A path that names none costs one failed match per entry."""
    found: list[str] = []
    current = path
    for _ in range(len(_ALIASED_ROOTS) + 1):
        before = current
        # (1.3.7) a kernel prefix first, and its result kept on its own too
        stripped = _without_kernel_prefixes(current)
        if stripped != current:
            found.append(stripped)
        current = stripped
        for alias in _ALIASED_ROOTS:
            current = alias.sub("", current, count=1) or "/"
        if current == before:
            break
        if current != stripped:
            found.append(current)
    return found


def _escaped(text: str) -> str:
    """``text`` with each lone surrogate written as its escape (``\\udcc5``), for a
    refusal's message (1.3.7): pydantic, a JSON encoder or a log handler writing UTF-8 raises
    ``UnicodeEncodeError`` on a lone surrogate, which a path read from bytes can hold."""
    return text.encode("utf-8", "backslashreplace").decode("utf-8")


def _by_inode(forms: Iterable[str]) -> bool:
    """Whether a form names a file under :data:`_VOLUME_BY_INODE` (1.3.7), as written or
    read through :func:`_unaliased` (``/.nofollow/.vol/1/2``)."""
    return any(
        _VOLUME_BY_INODE.match(each) is not None
        for form in forms
        for each in (form, *_unaliased(form))
    )


def _names_a_descriptor(form: str) -> bool:
    """Whether the absolute ``form`` is ``/dev/fd``, ``/dev/stdin`` (``stdout``, ``stderr``),
    ``/proc/<pid>/fd`` or ``/proc/<pid>/task/<tid>/fd`` (``map_files`` for ``fd``), or a
    path under one (1.3.8). Reads at most :data:`_DESCRIPTOR_PARTS` components, each once."""
    if form[:1] not in ("/", "\\"):
        return False
    parts: list[str] = []
    for found in _COMPONENT.finditer(form):
        part = found.group()
        if part != ".":
            parts.append(part.casefold())
            if len(parts) == _DESCRIPTOR_PARTS:
                break
    if parts[:1] == ["dev"]:
        return len(parts) > 1 and parts[1] in _STANDARD_STREAMS
    if parts[:1] != ["proc"] or len(parts) < 3:
        return False
    if parts[2] in _DESCRIPTOR_DIRECTORIES:
        return True
    return parts[2] == "task" and len(parts) == 5 and parts[4] in _DESCRIPTOR_DIRECTORIES


def _by_descriptor(forms: Iterable[str]) -> bool:
    """Whether a form names a file by a descriptor, :data:`DESCRIPTOR_FILE` (1.3.8), as
    written or read through :func:`_unaliased`."""
    return any(_names_a_descriptor(each) for form in forms for each in (form, *_unaliased(form)))


@functools.cache
def _resolution_limit() -> int:
    """The longest absolute path, in bytes, the file system resolves (``PATH_MAX``: 1024 on
    macOS, 4096 on Linux). ``realpath`` leaves a longer one unresolved without a word: the
    ``lstat`` of each component past it fails, so a symlink there is never followed."""
    try:
        limit = os.pathconf("/", "PC_PATH_MAX")
    except (AttributeError, OSError, ValueError):
        return 1024
    return limit if isinstance(limit, int) and limit > 0 else 1024


def _too_long_to_resolve(written: str) -> bool:
    """Whether ``written`` is :func:`_resolution_limit` bytes or longer (1.3.8): no ``open``
    takes it as written (``ENAMETOOLONG``), and resolving it costs time that grows with the
    square of its length. Text the file system cannot encode is too."""
    try:
        return len(os.fsencode(written)) >= _resolution_limit()
    except UnicodeError:
        return True


def _resolution_incomplete(written: str, *resolutions: str) -> bool:
    """Whether ``realpath`` may have left a path a tool can still open unresolved (1.3.7):
    the path as ``written`` is shorter than :func:`_resolution_limit`, so ``open`` takes it
    (relative to the working directory, or as given), while its absolute form or what
    ``realpath`` gave is not, so a symlink past the limit went unread. A path written that
    long or longer opens nothing (``ENAMETOOLONG``), so it is not refused for its length."""
    limit = _resolution_limit()
    try:
        if len(os.fsencode(written)) >= limit:
            return False
        return any(len(os.fsencode(resolution)) >= limit for resolution in resolutions)
    except UnicodeError:
        return True


def _runs_into_a_loop(resolved: str) -> bool:
    """Whether ``resolved``, a path ``realpath`` gave, still runs into a symlink loop (1.3.8).

    ``os.path.realpath`` leaves a loop unresolved without a word, and from Python 3.13
    ``Path.resolve`` does too (3.11 and 3.12 raised ``RuntimeError``), so the file the path
    stands for was never read; ``open`` fails on it with ``ELOOP``. Text ``stat`` cannot take
    is read as a loop is: unread.
    """
    try:
        os.stat(resolved)
    except OSError as exc:
        return exc.errno == errno.ELOOP or getattr(exc, "winerror", None) == _CANT_RESOLVE
    except (ValueError, UnicodeError):
        return True
    return False


#: Windows' ``ERROR_CANT_RESOLVE_FILENAME``, its answer to a symlink loop.
_CANT_RESOLVE = 1921
#: (1.3.8) The most symlinks :func:`_resolve_strictly` follows in one path: Linux's
#: ``MAXSYMLINKS``. macOS stops at 32, and the walk counts a link it already resolved once,
#: where the kernel counts each pass, so a path the walk admits may still fail to ``open``
#: with ``ELOOP``: a refusal by the file system, never a file the check did not read.
_MAX_LINKS = 40


class _Unresolvable(AirlockError):
    """Why :func:`_resolve_strictly` could not resolve a path (1.3.8). ``kind`` is
    ``"loop"`` (a symlink loop, or more than :data:`_MAX_LINKS` links), ``"too_long"`` (a
    component whose absolute path the file system cannot take) or ``"unreadable"`` (a
    component or link that cannot be read, or a working directory that cannot). Its
    message holds no path, so a refusal built from it quotes none; ``reached`` (1.3.9) is
    where the walk stood, resolved up to the component it could not read, or None."""

    def __init__(self, kind: str, reached: str | None = None) -> None:
        self.kind = kind
        self.reached = reached
        super().__init__(kind)


def _resolve_strictly(path: str, followed: list[str] | None = None) -> str:
    """``path`` resolved as the kernel opens it (1.3.8): from the root or the working
    directory, each component ``lstat``-ed, each symlink read and followed, and ``..``
    applied to what is resolved so far, in a loop rather than by recursion, the same on
    every Python. A component that does not exist (``ENOENT``, ``ENOTDIR``) is kept as
    written, as ``realpath`` keeps it: a tool may create it, and ``..`` after it then
    leaves it again.

    ``realpath`` reads every other error as a plain name and passes a loop without a word
    (3.11 and 3.12 read the rest of the path as text, 3.13 leaves the loop in place, and
    3.12 raises ``RecursionError`` on a long chain), so a link after the loop, past
    ``PATH_MAX``, or that ``readlink`` cannot read went unfollowed while ``open`` followed
    it. Here each raises :class:`_Unresolvable`: a loop or more than :data:`_MAX_LINKS`
    links, a component whose absolute path is too long (``open`` of a relative path
    resolves past ``PATH_MAX``), and any other ``lstat`` or ``readlink`` error (``EACCES``
    on a mode-000 link, which macOS still follows, or under a directory without search
    permission; ``EINVAL`` on ``/.resolve/0``). Windows keeps ``os.path.realpath``.

    Each link whose target is read is added to ``followed`` when one is given: on Linux
    ``/dev/fd`` and ``/proc/<pid>/fd/<n>`` are links whose text (``/home/u/.env (deleted)``,
    ``pipe:[7]``) is not the file ``open`` reaches, so a caller reads them as descriptor
    paths, as it reads the written and the resolved path.
    """
    if os.name == "nt":
        return os.path.realpath(path)
    try:
        current = "/" if path.startswith("/") else os.getcwd()
    except OSError as exc:
        raise _Unresolvable("unreadable") from exc
    rest: list[str | None] = list(reversed(path.split("/")))
    remaining = len(rest)
    # a link's resolution, None while it is being resolved (a loop when met again)
    seen: dict[str, str | None] = {}
    links = 0
    while remaining:
        name = rest.pop()
        if name is None:  # the link below it is resolved: remember where it led
            link = rest.pop()
            if link is not None:
                seen[link] = current
            continue
        remaining -= 1
        if not name or name == ".":
            continue
        if name == "..":
            current = current[: current.rindex("/")] or "/"
            continue
        candidate = f"/{name}" if current == "/" else f"{current}/{name}"
        try:
            target = _link_target(candidate, name, seen)
        except _Unresolvable as exc:
            exc.reached = candidate
            raise
        if target is None:
            current = candidate
            continue
        if isinstance(target, tuple):
            current = target[0]
            continue
        links += 1
        if links > _MAX_LINKS:
            raise _Unresolvable("loop", candidate)
        if followed is not None:
            followed.append(candidate)
        if target.startswith("/"):
            current = "/"
        seen[candidate] = None
        rest += [candidate, None]
        parts = list(reversed(target.split("/")))
        rest += parts
        remaining += len(parts)
    return current


def _link_target(candidate: str, name: str, seen: dict[str, str | None]) -> str | tuple[str] | None:
    """What :func:`_resolve_strictly` reads at ``candidate``, whose last component is
    ``name``: None for a component that is no symlink or does not exist, a 1-tuple of the
    place a link already resolved to, or the target ``readlink`` gives;
    :class:`_Unresolvable` for anything else. A name :func:`_no_path_reaches` says no
    ``open`` can reach is kept as written, as 1.3.7 kept a path written past ``PATH_MAX``."""
    try:
        mode = os.lstat(candidate).st_mode
    except (FileNotFoundError, NotADirectoryError):
        return None
    except OSError as exc:
        if exc.errno == errno.ENAMETOOLONG and _no_path_reaches(candidate, name):
            return None
        raise _Unresolvable(
            "too_long" if exc.errno == errno.ENAMETOOLONG else "unreadable"
        ) from exc
    except (ValueError, UnicodeError) as exc:  # a NUL, text the file system cannot encode
        raise _Unresolvable("unreadable") from exc
    if not stat.S_ISLNK(mode):
        return None
    if candidate in seen:
        known = seen[candidate]
        if known is None:
            raise _Unresolvable("loop")
        return (known,)
    try:
        return os.readlink(candidate)
    except OSError as exc:
        raise _Unresolvable("unreadable") from exc


def _no_path_reaches(candidate: str, name: str) -> bool:
    """Whether ``ENAMETOOLONG`` from the ``lstat`` of ``candidate`` means no ``open`` reaches
    the file it names (1.3.8): ``candidate`` is shorter than :func:`_resolution_limit`, so
    the kernel refused one of its names and refuses it in any path, or ``name`` alone is
    that long, so no system call carries it. A longer ``candidate`` with a shorter name may
    be a file ``open`` reaches from a directory below the root: APFS counts a name in
    UTF-16 units, so 255 two-byte characters (510 bytes, past ``NAME_MAX``) name a link."""
    limit = _resolution_limit()
    try:
        return len(os.fsencode(candidate)) < limit or len(os.fsencode(name)) >= limit
    except UnicodeError as exc:
        raise _Unresolvable("unreadable") from exc


#: (1.3.8) What a refusal says for each :class:`_Unresolvable` kind: never the path, nor
#: the operating system's text, which names it.
_UNRESOLVABLE_TEXT = {
    "loop": "symlink loop",
    "too_long": "too long to resolve",
    "unreadable": "a component cannot be read",
}
#: (1.3.8) The refusal :func:`validate_path` gives for each :class:`_Unresolvable` kind.
_UNRESOLVABLE_MESSAGE = {
    "loop": "Path runs into a symlink loop",
    "too_long": "Path is too long to resolve",
    "unreadable": "Path could not be resolved: a component cannot be read",
}


def _opened_name(name: str) -> str:
    """One path component as Windows opens it: without a stream suffix of
    :data:`_STREAM_SUFFIXES` and without trailing dots and spaces, again until nothing
    changes (``.mcp.json. ::$DATA`` is ``.mcp.json``). A component made only of them stays.
    The end moves back without copying the name, so a name of many suffixes is read in
    linear time (slicing it once per suffix was quadratic)."""
    end = len(name)
    while True:
        before = end
        for suffix in _STREAM_SUFFIXES:
            start = end - len(suffix)
            if start > 0 and name[start - 1] != ":" and _upcase_fold(name[start:end]) == suffix:
                end = start
                break
        stripped = end
        while stripped and name[stripped - 1] in ". ":
            stripped -= 1
        if stripped:
            end = stripped
        if end == before:
            return name[:end]


def _windows_form(path: str) -> str:
    """``path`` as Windows opens it (1.3.5): :func:`_fold_trailing_dots`, and each
    component's stream suffix dropped too (:func:`_opened_name`). Both separators split."""
    parts = _SEPARATOR.split(path)
    for index in range(0, len(parts), 2):
        parts[index] = _opened_name(parts[index])
    return "".join(parts)


#: (1.3.5) A component Windows may have made as a file's 8.3 short name (NTFS, "Naming
#: Files, Paths, and Namespaces", short names): up to six characters, ``~`` and a number,
#: and up to three characters of the extension, as ``SETTIN~1.JSO`` for ``settings.json``.
_SHORT_NAME = re.compile(r"([^~./\\\s]{1,6})~([0-9]{1,6})(?:\.([^./\\\s]{1,3}))?")
#: The most spellings :func:`short_name_forms` makes of one path; past it the path is
#: refused rather than read in part.
_MAX_SHORT_FORMS = 64
#: (1.3.9) The short-name spellings :func:`validate_path` reads across the path as written
#: and the place of each link it follows, together: four times one path's.
_MAX_FOLLOWED_SHORT_FORMS = 4 * _MAX_SHORT_FORMS
#: What a refusal names when a path holds more short-name spellings than are read.
SHORT_NAME_LIMIT = "8.3 short names"
_WILDCARDS = frozenset("*?[")
_HEX = frozenset("0123456789abcdef")


def _short_text(text: str) -> str:
    """``text`` as a short name spells it, case-folded: spaces and dots dropped, and a
    character a short name cannot hold (``+,;=[]``, or outside ASCII) read as ``_``."""
    return "".join(
        "_" if char in "+,;=[]" or not char.isascii() else char for char in text if char not in ". "
    ).casefold()


def _stands_for(short: str, name: str) -> bool:
    """Whether the 8.3 short name ``short`` may be the one Windows made for a long name
    the component ``name`` of a deny pattern matches. Windows drops the leading dots, takes
    the extension from after the last dot and the base from before it, dots dropped: the
    base's first characters (fewer as the number grows, or two and four hex digits, the
    form Windows uses once a prefix is taken), the extension's first three. A wildcard in
    ``name`` matches any character there, and may hold a dot: ``.env.*`` stands for
    ``ENVPRO~1.LOC`` (``.env.production.local``), ``.env*`` for ``ENV~1.LOC`` and ``*.pem``
    for ``PEM~1`` (``.pem``)."""
    match = _SHORT_NAME.fullmatch(short)
    if match is None:
        return False
    base, number = _upcase_fold(match.group(1)), match.group(2)
    extension = _upcase_fold(match.group(3) or "")
    stem, dot, suffix = name.lstrip(".").rpartition(".")
    if not dot:
        stem, suffix = suffix, ""
    if stem and not set(stem) - {"*"} and suffix:
        # `*.pem`: the stem may be empty, and `.pem` is the long name `pem`; `*.env*` stands
        # for `ENVRC~1` (`.envrc`) the same way
        if _stands_for(short, "." + suffix):
            return True
    if dot and not extension:
        # The long name keeps the pattern's dot past its leading ones, so it has an
        # extension (Windows drops a trailing dot): `CLAUDE~1` is no `.claude.json.*` name
        return False
    head = stem
    for index, char in enumerate(stem):
        if char in _WILDCARDS:
            head = stem[:index]
            break
    wild_stem = head != stem
    wild_suffix = bool(_WILDCARDS & set(suffix))
    if not (wild_suffix or (wild_stem and not dot)):
        # the long name's last dot is the pattern's: its extension is fixed
        if _short_text(suffix)[:3] != extension:
            return False
    open_ended = wild_stem or wild_suffix  # a wildcard may hold more of the base
    if open_ended and not head and (not suffix or wild_suffix):
        return False  # `*credentials*` fixes no character of a short name: not read
    head = _short_text(head)
    width = max(1, 7 - len(number))
    hashed = len(base) == 6 and set(base[2:]) <= _HEX and head[:2] == base[:2]
    if open_ended:
        # The long base starts with `head`, so the short one holds at least as much of it
        # as fits: `c~1` and `en~1` are no `.claude.json.*` or `.env.*` names
        fits = len(base) >= min(len(head), width)
        return hashed or (fits and head[: len(base)] == base[: len(head)])
    return hashed or base == head[:width]


#: Characters :func:`_substitute` tries for a negated bracket.
_FILLERS = "xyzabcdefghijklmnopqrstuvw0123456789_-"


def _substitute(part: str) -> str:
    """A name the deny glob ``part`` matches, for one that holds wildcards: ``*`` read as
    nothing, ``?`` as ``x``, a bracket as a character it matches."""
    out: list[str] = []
    index = 0
    while index < len(part):
        char = part[index]
        if char == "?":
            out.append("x")
        elif char == "[":
            end = part.find("]", index + 2)
            if end < 0:
                out.append(char)
            else:
                bracket = part[index : end + 1]
                out.append(next((c for c in _FILLERS if fnmatch.fnmatchcase(c, bracket)), "x"))
                index = end
        elif char != "*":
            out.append(char)
        index += 1
    return "".join(out)


#: The most components that look like 8.3 short names :func:`short_name_forms` reads in one
#: path; past it the path is refused, as past :data:`_MAX_SHORT_FORMS` spellings: each is
#: compared with every name the patterns give, and a path of thousands took seconds.
_MAX_SHORT_COMPONENTS = 64


@functools.lru_cache(maxsize=4096)
def _short_choices(part: str, named: tuple[str, ...]) -> tuple[str, ...]:
    """``part`` and each long name of ``named`` the short name ``part`` may stand for. A
    name ``part`` already matches exactly is left out: the path as written meets it. Only
    an exact match counts, since the older SafePath patterns and ``FilesystemPolicy`` on
    POSIX compare case-sensitively, and ``PRODUC~1.ENV`` does not meet ``*.env`` there."""
    longs = [
        _substitute(name) if _WILDCARDS & set(name) else name
        for name in named
        if not fnmatch.fnmatchcase(part, name) and _stands_for(part, name)
    ]
    return (part, *dict.fromkeys(longs))


@functools.lru_cache(maxsize=32)
def _named_parts(patterns: tuple[str, ...]) -> tuple[str, ...]:
    """Every component the deny ``patterns`` name, a bare ``*`` aside."""
    parts = dict.fromkeys(
        part
        for pattern in patterns
        for part in re.split(r"[/\\]", pattern)
        if part and set(part) - {"*", "?"}
    )
    return tuple(parts)


def short_name_forms(path: str, patterns: tuple[str, ...]) -> list[str] | None:
    """``path`` with each component that may be an 8.3 short name read as each component
    of ``patterns`` it may stand for (1.3.5): Windows opens ``.claude\\SETTIN~1.JSO`` as
    ``.claude\\settings.json`` when that file has the short name. ``[]`` when no component
    may be one, None past :data:`_MAX_SHORT_FORMS` spellings or
    :data:`_MAX_SHORT_COMPONENTS` short-name components."""
    if "~" not in path:
        return []
    parts = _SEPARATOR.split(path)
    choices: list[tuple[str, ...]] = []
    named = _named_parts(patterns)
    spellings = 1
    shorts = 0
    for index, part in enumerate(parts):
        if index % 2 or "~" not in part or _SHORT_NAME.fullmatch(part) is None:
            choices.append((part,))
            continue
        shorts += 1
        if shorts > _MAX_SHORT_COMPONENTS:
            return None  # stopped here: the rest is never read
        choices.append(_short_choices(part, named))
        spellings *= len(choices[-1])
        if spellings > _MAX_SHORT_FORMS:
            return None  # stopped here: the rest is never read
    return ["".join(spelling) for spelling in itertools.product(*choices)][1:]


def _matches_deny_pattern(
    path: Path, patterns: list[str], budget: list[int] | None = None
) -> str | None:
    """Check if path, or the path Windows would open for it, matches any deny pattern:
    trailing dots and spaces dropped, and since 1.3.5 a stream suffix dropped too
    (:func:`_windows_form`) and an 8.3 short name read as each name it may stand for
    (:func:`short_name_forms`); :data:`SHORT_NAME_LIMIT` when no spelling is denied and
    the path holds more short-name spellings than are read. ``budget`` (1.3.9), a
    one-item list, caps the short-name spellings read across several calls; each call
    spends from it, and one that finds fewer left than it holds reads that many and then
    answers :data:`SHORT_NAME_LIMIT` unless a spelling it read is denied.

    Returns:
        The matching pattern if found, None otherwise.
    """
    matched = _matches_deny_pattern_as_written(path, patterns)
    if matched is not None:
        return matched
    written = str(path)
    complete = True
    # (1.3.7) also as the bytes it stands for and without macOS's /private
    # (:func:`_written_forms`); every spelling read before the limit, so a path denied as
    # written is never held
    for base in _written_forms(written):
        opened = _windows_form(base)
        shorts = short_name_forms(opened, tuple(patterns))
        complete = complete and shorts is not None
        if budget is not None and shorts:
            if len(shorts) > budget[0]:
                complete = False
                shorts = shorts[: budget[0]]
            budget[0] -= len(shorts)
        for form in dict.fromkeys((base, _fold_trailing_dots(base), opened, *(shorts or ()))):
            if form != written:
                matched = _matches_deny_pattern_as_written(Path(form), patterns)
                if matched is not None:
                    return matched
    if not complete and patterns:
        return SHORT_NAME_LIMIT  # more spellings than are read
    return None


def _matches_deny_pattern_as_written(path: Path, patterns: list[str]) -> str | None:
    """Check ``path`` exactly as given against each deny pattern, and then (1.3.7) its
    case-folded form against each pattern :func:`_reads_whatever_the_case` reads so: on a
    file system that ignores case (macOS's and Windows' by default) ``.ENV`` opens
    ``.env``. The first reading is the one before 1.3.7, so the second only adds. A name
    holding a dotless ``ı`` is read as NTFS compares it too (:func:`_upcase_fold`):
    ``.gıt`` opens ``.git`` on Windows."""
    matched = _pattern_met(path, patterns)
    if matched is not None:
        return matched
    caseless, casefolded, upcase_folded = _caseless_patterns(tuple(patterns))
    if not caseless:
        return None
    folded_text = str(path).casefold()
    folded = Path(folded_text)
    upcased = Path(folded_text.replace("\u0131", "i")) if "\u0131" in folded_text else None
    # (1.3.9) asked of every pattern at once first: the loop below names the one met
    if _pattern_met(folded, casefolded) is None and (
        upcased is None or _pattern_met(upcased, upcase_folded) is None
    ):
        return None
    for pattern in caseless:
        if _pattern_met(folded, [pattern.casefold()]) is not None:
            return pattern
        if upcased is not None and _pattern_met(upcased, [_upcase_fold(pattern)]) is not None:
            return pattern
    return None


# (1.3.9) a list of at least this many deny patterns is first asked as one regex
_UNION_FROM = 8


@dataclass(frozen=True)
class _PatternUnion:
    """(1.3.9) A list of deny patterns as three questions asked at once: whether the whole
    path or its name meets any pattern (``whole``), and whether any component meets a
    pattern's component, with no wildcard (``plain``) or with one (``wild``). Each is
    asked as :func:`_first_pattern_met` asks it of each pattern, so ``may_meet`` is False
    exactly when that loop meets none."""

    whole: re.Pattern[str]
    plain: frozenset[str]
    wild: re.Pattern[str] | None

    def may_meet(self, path: Path) -> bool:
        if self.whole.match(os.path.normcase(str(path))) is not None:
            return True
        if self.whole.match(os.path.normcase(path.name)) is not None:
            return True
        parts = _distinct_parts(str(path))
        if not self.plain.isdisjoint(parts):
            return True
        return self.wild is not None and any(self.wild.match(part) for part in parts)


@functools.lru_cache(maxsize=32)
def _pattern_union(patterns: tuple[str, ...]) -> _PatternUnion | None:
    """``patterns`` compiled once as a :class:`_PatternUnion` (1.3.9), or None when the
    regex engine refuses the combined pattern: then each pattern is read on its own."""
    components = [
        os.path.normcase(pattern.replace("**/", "").replace("/**", "")) for pattern in patterns
    ]
    wild = [component for component in components if not _WILDCARDS.isdisjoint(component)]
    try:
        return _PatternUnion(
            whole=re.compile(
                "|".join(fnmatch.translate(os.path.normcase(pattern)) for pattern in patterns)
            ),
            plain=frozenset(c for c in components if _WILDCARDS.isdisjoint(c)),
            wild=re.compile("|".join(fnmatch.translate(c) for c in wild)) if wild else None,
        )
    except (re.error, RecursionError, OverflowError, MemoryError):
        return None


def _pattern_met(path: Path, patterns: list[str]) -> str | None:
    """The first of ``patterns`` that ``path`` meets as written: the whole path, its name
    or (for ``**/.git/**``) one of its components (:func:`_first_pattern_met`). (1.3.9) A
    list of :data:`_UNION_FROM` patterns or more is first asked whether any pattern meets
    the path at all (:class:`_PatternUnion`), so a path no pattern meets, the usual case,
    costs a few regex matches however many patterns there are; validate_path reads each
    link's place too, and pattern by pattern 30 links and 2,000 patterns took 0.5 s. A
    list holding anything but strings is read pattern by pattern, failing as 1.3.8 did."""
    if len(patterns) >= _UNION_FROM and all(isinstance(pattern, str) for pattern in patterns):
        union = _pattern_union(tuple(patterns))
        if union is not None and not union.may_meet(path):
            return None
    return _first_pattern_met(path, patterns)


def _first_pattern_met(path: Path, patterns: list[str]) -> str | None:
    """The first of ``patterns`` that ``path`` meets, pattern by pattern. (1.3.9) Each
    distinct component is compared once, as :func:`fnmatch.fnmatch` compares it
    (``os.path.normcase`` on both sides), and a pattern component with no wildcard by set
    membership: the answer is the one a comparison of every component gives, at a cost that
    no longer grows with the number of components times the number of patterns."""
    path_str = str(path)
    path_name = path.name
    parts: frozenset[str] | None = None

    for pattern in patterns:
        # Check against full path
        if fnmatch.fnmatch(path_str, pattern):
            return pattern
        # Check against filename only (for patterns like "*.env")
        if fnmatch.fnmatch(path_name, pattern):
            return pattern
        # Check each path component for patterns like "**/.git/**"
        component = os.path.normcase(pattern.replace("**/", "").replace("/**", ""))
        if parts is None:
            parts = _distinct_parts(path_str)
        if _WILDCARDS.isdisjoint(component):
            if component in parts:
                return pattern
        elif any(fnmatch.fnmatchcase(part, component) for part in parts):
            return pattern

    return None


@functools.lru_cache(maxsize=32)
def _caseless_patterns(patterns: tuple[str, ...]) -> tuple[list[str], list[str], list[str]]:
    """The patterns :func:`_reads_whatever_the_case` reads whatever the case, and each of
    them case-folded and as NTFS folds it (1.3.9: worked out once per list)."""
    caseless = [pattern for pattern in patterns if _reads_whatever_the_case(pattern)]
    return (
        caseless,
        [pattern.casefold() for pattern in caseless],
        [_upcase_fold(pattern) for pattern in caseless],
    )


@functools.lru_cache(maxsize=256)
def _distinct_parts(path_text: str) -> frozenset[str]:
    """The components of ``path_text``, each once, as :func:`fnmatch.fnmatch` reads them
    (1.3.9): one call reads a path's spellings against every pattern, so each spelling's
    components are split once rather than once per pattern."""
    return frozenset(os.path.normcase(part) for part in Path(path_text).parts)


@functools.lru_cache(maxsize=4096)
def _reads_whatever_the_case(pattern: str) -> bool:
    """Whether a deny pattern is matched whatever the case (1.3.7): one of its components
    starts with a dot once its leading wildcards are set aside (``.env``, ``*.pem``,
    ``**/.ssh/**``, ``.env.*``). Such a pattern names a dot file, a dot directory or an
    extension, and its folded form meets no ordinary project name, while a file system that
    ignores case opens ``.ENV`` as ``.env``. A pattern with no dot-led component keeps its
    case-sensitive match, or ``SYSTEM`` would refuse a file named ``system``."""
    for part in pattern.replace("\\", "/").split("/"):
        bare = part.lstrip("*?")
        if bare.startswith(".") and bare.strip("."):
            return True
    return False


def is_path_within_roots(path: Path, roots: list[Path]) -> bool:
    """Check if a path is within any of the allowed root directories.

    SECURITY: Uses os.path.commonpath() instead of string prefix matching
    to prevent CVE-style path traversal bypasses.

    Args:
        path: The resolved absolute path to check.
        roots: List of allowed root directories (must be absolute).

    Returns:
        True if path is within any root, False otherwise.
    """
    if not roots:
        return True  # No restriction if no roots specified

    path_str = str(path)

    for root in roots:
        root_str = str(root)
        try:
            # os.path.commonpath raises ValueError if paths are on different drives (Windows)
            # or if paths have no common prefix
            common = os.path.commonpath([path_str, root_str])
            if common == root_str:
                return True
        except ValueError:
            # Different drives on Windows, or empty sequence
            continue

    return False


def _home_relative(path_text: str) -> str | None:
    """``path_text`` without leading whitespace when it begins with ``~``, else None."""
    stripped = path_text.lstrip()
    return stripped if stripped.startswith("~") else None


def _expand_home(original_path: str, home_relative: str) -> str:
    """The form a tool that calls ``os.path.expanduser`` would open.

    Raises:
        PathValidationError: The ``~`` prefix names no home directory this process can
            resolve (``~nosuchuser/...``, or no ``HOME`` and no password entry), so what
            a tool would open is unknown and the path is refused.
    """
    try:
        expanded = os.path.expanduser(home_relative)
    except (KeyError, OSError, ValueError) as exc:  # pragma: no cover - platform specific
        raise PathValidationError(
            "Path names a home directory that cannot be resolved",
            original_path,
            "unresolvable_home",
            {"reason": type(exc).__name__},
        ) from exc
    if expanded.startswith("~"):
        raise PathValidationError(
            "Path names a home directory that cannot be resolved",
            original_path,
            "unresolvable_home",
            {"reason": "no home directory for this ~ prefix"},
        )
    return expanded


def validate_path(
    path: str | Path,
    policy: FilesystemPolicy,
    *,
    must_exist: bool = False,
    base: str | None = None,
) -> Path:
    """Validate a path against a filesystem security policy.

    The path is checked as it resolves when this runs (``os.path.realpath``), and nothing
    is held open, so the check is not atomic: a component swapped between this check and
    the tool's own ``open()`` (a directory replaced by a symlink, GHSA-52hc-jp32-qrr3) is
    followed by that ``open()``. A tool that opens through :func:`open_contained` (or
    :func:`open_contained_file`) is not exposed to that window. All checks are performed
    on the resolved path.

    A path that begins with ``~`` (after any leading whitespace) is checked in **both**
    forms, and both must pass: the literal one, which is what ``open()`` and
    ``os.path.realpath`` see (``$CWD/~/...``), and the ``os.path.expanduser`` one, which is
    what a tool that expands ``~`` opens. Until 0.10.25 only the literal form was checked,
    so with the working directory inside an allowed root, ``~/.ssh/id_rsa`` passed and a
    tool that expanded it read the real key. A ``~user`` prefix this process cannot expand
    is refused, because what a tool would open is then unknown.

    A relative literal form is read under ``base`` when one is given (1.3.10): the
    directory the tool will open it in, a door's host's working directory
    (``_base_dir``), rather than this process's. The path is reported as written.

    Args:
        path: The path to validate (can be relative or absolute).
        policy: The filesystem policy to enforce.
        must_exist: If True, raise error if path doesn't exist. Applies to the literal
            form, as before.
        base: An absolute directory to read a relative literal form under; None reads it
            from this process's working directory.

    Returns:
        The validated, resolved absolute Path of the literal form.

    Raises:
        PathValidationError: If the path violates the policy.
    """
    original_path = str(path)

    # A NUL byte is never part of a real path, and os.stat / realpath raise ValueError on
    # one rather than OSError, which escaped as a raw exception until 0.10.24.
    if "\x00" in original_path:
        raise PathValidationError(
            "Path contains a NUL byte",
            original_path,
            "invalid_path",
        )
    # 1.3.7: text the file system cannot encode (a lone surrogate outside the
    # surrogateescape range on POSIX) names no file; os.lstat raised UnicodeEncodeError out
    # of the symlink walk on one, and realpath let one through past a symlink loop.
    # Refused on every platform, as SafePath refuses it (_NOT_A_BYTE).
    try:
        os.fsencode(original_path)
        if _NOT_A_BYTE.search(original_path) is not None:
            raise UnicodeEncodeError("utf-8", original_path, 0, 1, "a surrogate no byte is")
    except UnicodeError as exc:
        raise PathValidationError(
            "Path holds text the file system cannot encode",
            original_path,
            "invalid_path",
            {"error": type(exc).__name__},
        ) from exc

    home_relative = _home_relative(original_path)
    expanded = _expand_home(original_path, home_relative) if home_relative is not None else None

    literal = Path(path) if isinstance(path, str) else path
    if base is not None:
        # (1.3.10) where the tool opens it: a relative form under the call's base
        # directory. The ``~`` check above read the path as written
        if not os.path.isabs(literal):
            literal = Path(os.path.join(base, literal))
        if expanded is not None and not os.path.isabs(expanded):
            expanded = os.path.join(base, expanded)  # a relative ``HOME``
    resolved = _validate_form(literal, original_path, policy, must_exist=must_exist)
    if expanded is not None:
        _validate_form(Path(expanded), original_path, policy, must_exist=False, home_form=True)

    logger.debug(
        "path_validated",
        original_path=_loggable(original_path),
        resolved_path=_loggable(str(resolved)),
        home_form_checked=expanded is not None,
        allowed_roots_count=len(policy.allowed_roots),
    )

    return resolved


def _loggable(text: str) -> str:
    """``text`` with any lone surrogate escaped (1.3.7): a log line holding one raises
    ``UnicodeEncodeError`` when it is written to a strict UTF-8 stream, out of a call
    whose path was admitted."""
    return text.encode("utf-8", "backslashreplace").decode("utf-8")


def _validate_form(
    path: Path,
    original_path: str,
    policy: FilesystemPolicy,
    *,
    must_exist: bool,
    home_form: bool = False,
) -> Path:
    """Check one form of a path against ``policy`` and return its resolution.

    ``home_form`` marks the ``expanduser`` form of a ``~`` path. Its refusals say so and
    leave out the resolved path, which would tell the model the home directory.
    """
    form_details: dict[str, Any] = {"form": "home_expanded"} if home_form else {}

    def resolved_detail(resolved: Path) -> dict[str, Any]:
        return form_details if home_form else {"resolved_path": str(resolved)}

    # Check for path depth before resolution (DoS prevention)
    if _get_path_depth(path) > policy.max_path_depth:
        raise PathValidationError(
            f"Path exceeds maximum depth of {policy.max_path_depth}",
            original_path,
            "max_depth_exceeded",
            {"depth": _get_path_depth(path), "max_depth": policy.max_path_depth, **form_details},
        )

    # Check if path exists for must_exist validation
    if must_exist and not _exists(path, original_path):
        raise PathValidationError(
            f"Path does not exist: {original_path}",
            original_path,
            "path_not_found",
        )

    # (1.3.8) ``realpath`` rebuilds the path at each component, so its cost grows with the
    # square of the path's length: past ``max_path_depth``'s default that grew without
    # bound once the depth was raised. A path written PATH_MAX bytes or longer opens nothing
    # as written, so it is refused before it resolves, whatever the depth allows.
    if _too_long_to_resolve(str(path)):
        raise PathValidationError(
            "Path is too long to resolve",
            original_path,
            "resolution_failed",
            {"error": "too long to resolve", **form_details},
        )

    # Resolve to absolute path (follows symlinks). (1.3.8) resolved strictly
    # (_resolve_strictly); a path it cannot resolve is still read by the checks below, so
    # each of their reasons stands, and is refused last. (1.3.9) They read it as written,
    # made absolute: ``realpath``'s text past a link the walk could not follow differs
    # between Python versions (3.12 raised on a link it could not read, 3.13 reads on past
    # a loop), and so did the reason the refusal gave. The allowed roots read where the walk
    # stood, which has read the links before it: as written, ``/tmp/root/loop`` on macOS
    # lies outside ``/private/tmp/root`` and would be refused for that
    unresolved: _Unresolvable | None = None
    followed: list[str] = []  # (1.3.8) the links the walk read, for the descriptor check
    try:
        absolute = os.path.abspath(path)
        try:
            resolved = Path(_resolve_strictly(str(path), followed))
        except _Unresolvable as exc:
            unresolved = exc
            resolved = Path(absolute if exc.reached is None else exc.reached)
    except (OSError, ValueError, RecursionError) as e:
        # (1.3.8) fixed text: the operating system's names the path
        text = _UNRESOLVABLE_TEXT[unresolved.kind if unresolved is not None else "unreadable"]
        raise PathValidationError(
            f"Failed to resolve path: {text}",
            original_path,
            "resolution_failed",
            {"error": text, **form_details},
        ) from e
    # (1.3.7) ``realpath`` leaves a path past PATH_MAX unresolved, so a symlink there is
    # never read, while ``open`` follows it (relative to the working directory): refused,
    # as SafePath refuses it, whatever ``allow_symlinks`` says
    if _resolution_incomplete(str(path), str(resolved), absolute):
        raise PathValidationError(
            "Path is too long to resolve",
            original_path,
            "resolution_failed",
            {"error": "too long to resolve"},
        )

    # Check for symlinks if not allowed
    if not policy.allow_symlinks:
        _refuse_symlinked(path, original_path, form_details)

    # Check allowed roots
    if policy.allowed_roots and not is_path_within_roots(resolved, policy.allowed_roots):
        raise PathValidationError(
            f"Path '{original_path}' is outside allowed directories",
            original_path,
            "outside_allowed_roots",
            {
                **resolved_detail(resolved),
                "allowed_roots": [str(r) for r in policy.allowed_roots],
            },
        )

    # Check deny patterns
    if policy.deny_patterns:
        if _by_inode((str(resolved), str(path))):  # (1.3.7) a file named by its inode
            raise PathValidationError(
                "Path names a file by its volume and inode, which no deny pattern can read",
                original_path,
                "denied_pattern",
                {"pattern": VOLUME_BY_INODE},
            )
        # (1.3.8) a file named by a descriptor, written, resolved or met on the way
        if _by_descriptor((str(resolved), str(path), *followed)):
            raise PathValidationError(
                "Path names a file by a descriptor, which no deny pattern can read",
                original_path,
                "denied_pattern",
                {"pattern": DESCRIPTOR_FILE},
            )
        matched_pattern = _matches_deny_pattern(resolved, policy.deny_patterns)
        # (1.3.9) also where the path is written (made absolute, not resolved) and each
        # link's own place on the way: a link inside a denied directory that points out of
        # it resolves out of every pattern, while renaming over it or removing it changes
        # that directory. Every place reads the deny patterns as the resolved path does, but
        # their short-name spellings share one budget: a chain of 40 links in a directory
        # of short names would otherwise read the path's spellings 40 times over
        budget = [_MAX_FOLLOWED_SHORT_FORMS]
        for place in dict.fromkeys((absolute, *followed)):
            if matched_pattern:
                break
            if place != str(resolved):
                matched_pattern = _matches_deny_pattern(Path(place), policy.deny_patterns, budget)
        if matched_pattern:
            raise PathValidationError(
                f"Path matches denied pattern: {matched_pattern}",
                original_path,
                "denied_pattern",
                {"pattern": matched_pattern, **resolved_detail(resolved)},
            )

    # Check resolved path depth
    if _get_path_depth(resolved) > policy.max_path_depth:
        raise PathValidationError(
            f"Resolved path exceeds maximum depth of {policy.max_path_depth}",
            original_path,
            "max_depth_exceeded",
            {
                "depth": _get_path_depth(resolved),
                "max_depth": policy.max_path_depth,
                **form_details,
            },
        )

    # (1.3.8) last, so every earlier reason stands: a symlink loop ``realpath`` left
    # unresolved, so what the path names was never read.
    # The written path too: past a loop ``realpath`` reads the rest by its text, so
    # ``loop/../d/f.txt`` resolves to ``d/f.txt`` while ``open`` fails on it with ELOOP
    if unresolved is not None:
        text = _UNRESOLVABLE_TEXT[unresolved.kind]
        raise PathValidationError(
            _UNRESOLVABLE_MESSAGE[unresolved.kind],
            original_path,
            "resolution_failed",
            {"error": text, **form_details},
        )
    if _runs_into_a_loop(str(resolved)) or _runs_into_a_loop(str(path)):
        raise PathValidationError(
            "Path runs into a symlink loop",
            original_path,
            "resolution_failed",
            {"error": "symlink loop", **form_details},
        )

    return resolved


def _exists(path: Path, original_path: str) -> bool:
    """Whether ``path`` exists, for ``must_exist``. ``Path.exists`` raises on a name too
    long for the file system (``ENAMETOOLONG``) and on text it cannot encode; such a path
    is refused rather than let the error escape (1.3.7)."""
    try:
        return path.exists()
    except (OSError, ValueError) as exc:
        raise PathValidationError(
            "Path could not be checked for existence",
            original_path,
            "resolution_failed",
            {"error": type(exc).__name__},
        ) from exc


def _refuse_symlinked(path: Path, original_path: str, form_details: dict[str, Any]) -> None:
    """Refuse ``path`` when any component of its absolute form is a symlink.

    Every component that exists is checked, the leaf's ancestors included when the leaf
    does not exist yet: until 0.10.29 the walk was skipped for a missing leaf, so
    ``ws/link/new.txt`` passed with ``link`` a symlink, and every ``OSError`` was
    swallowed. A component that does not exist has nothing to follow, so the walk moves
    on to its parent; any other error reading a component refuses the path, since the
    check cannot say what it would follow.

    ``form_details`` is empty for the literal form, whose refusal names the symlink, and
    marks the ``expanduser`` form, whose refusal leaves the location out.
    """
    current = path.absolute()
    while True:
        try:
            mode = os.lstat(current).st_mode
        except FileNotFoundError:
            mode = 0
        except (OSError, ValueError) as exc:  # ValueError: text the OS cannot encode (1.3.7)
            raise PathValidationError(
                "Path could not be checked for symlinks",
                original_path,
                "symlink_check_failed",
                {"error": type(exc).__name__, **form_details},
            ) from exc
        if stat.S_ISLNK(mode):
            raise PathValidationError(
                f"Path contains symlink at {current}",
                original_path,
                "symlink_detected",
                form_details or {"symlink_location": str(current)},
            )
        if current == current.parent:
            return
        current = current.parent


#: The access and creation flags each ``open()`` mode letter stands for.
_MODE_CREATION = {
    "r": 0,
    "w": os.O_CREAT | os.O_TRUNC,
    "a": os.O_CREAT | os.O_APPEND,
    "x": os.O_CREAT | os.O_EXCL,
}


def open_contained(
    path: str | os.PathLike[str],
    policy: FilesystemPolicy,
    flags: int = os.O_RDONLY,
    mode: int = 0o600,
) -> int:
    """Open ``path`` under ``policy`` without following a symlink, and return the descriptor.

    :func:`validate_path` checks a path as it resolves when it runs; a component swapped
    after that is followed by a later ``open()`` (GHSA-52hc-jp32-qrr3). This runs the same
    checks, then opens the path they resolved, starting from the allowed root that
    contains it: each directory below the root is opened relative to the one above it
    (``dir_fd``) with ``O_NOFOLLOW``, and the leaf with ``flags | O_NOFOLLOW``, so a
    component that is a symlink by the time it is opened is refused, and what is opened is
    what was checked, or nothing. With no ``allowed_roots`` the walk starts at the
    filesystem root. A policy that allows symlinks gets them resolved at check time, so the
    walk follows the path they resolved to and refuses one that appears later.

    Hard links and mount points are not symlinks, and are not detected.

    Args:
        path: The path to open, relative or absolute.
        policy: The filesystem policy it must pass.
        flags: ``os.open`` flags for the leaf, e.g. ``os.O_WRONLY | os.O_CREAT``.
        mode: Permission bits for a file ``flags`` creates.

    Returns:
        An open file descriptor, which the caller closes.

    Raises:
        PathValidationError: The path fails :func:`validate_path`; a component is a
            symlink when it is opened (``symlink_detected``); or this platform cannot open
            relative to a directory without following symlinks (``atomic_open_unsupported``,
            Windows), which is refused rather than answered with the racy open.
        OSError: The open failed for another reason: a directory that does not exist, a
            permission error, ``O_EXCL`` on a file that exists.
    """
    original_path = os.fsdecode(os.fspath(path))
    _require_atomic_open(original_path)
    resolved = validate_path(original_path, policy)
    root = _containing_root(resolved, policy)
    parts = _components(resolved, root, original_path)
    if not parts:
        return os.open(root, flags, mode)
    dir_fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY)
    try:
        for part in parts[:-1]:
            child = _open_component(
                part, dir_fd, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, 0, original_path
            )
            os.close(dir_fd)
            dir_fd = child
        return _open_component(parts[-1], dir_fd, flags | os.O_NOFOLLOW, mode, original_path)
    finally:
        os.close(dir_fd)


@contextmanager
def open_contained_file(
    path: str | os.PathLike[str],
    policy: FilesystemPolicy,
    mode: str = "r",
    *,
    encoding: str | None = None,
    errors: str | None = None,
    newline: str | None = None,
    create_mode: int = 0o600,
) -> Iterator[IO[Any]]:
    """:func:`open_contained` as a file object, closed when the block exits.

    Args:
        path: The path to open.
        policy: The filesystem policy it must pass.
        mode: An ``open()`` mode: one of ``r``, ``w``, ``a``, ``x``, optionally with ``+``
            and ``b`` or ``t``.
        encoding: Passed to ``open()`` for a text mode.
        errors: Passed to ``open()`` for a text mode.
        newline: Passed to ``open()`` for a text mode.
        create_mode: Permission bits for a file the mode creates.

    Yields:
        The open file object.

    Raises:
        ValueError: ``mode`` is not an ``open()`` mode.
        PathValidationError: As :func:`open_contained`.
    """
    fd = open_contained(path, policy, _flags_for_mode(mode), create_mode)
    try:
        handle = os.fdopen(fd, mode, encoding=encoding, errors=errors, newline=newline)
    except BaseException:
        os.close(fd)
        raise
    with handle:
        yield handle


def _flags_for_mode(mode: str) -> int:
    """The ``os.open`` flags an ``open()`` mode string stands for."""
    letters = [letter for letter in mode if letter in _MODE_CREATION]
    if (
        len(letters) != 1
        or set(mode) - set("rwaxbt+")
        or len(set(mode)) != len(mode)
        or {"b", "t"} <= set(mode)
    ):
        raise ValueError(f"invalid mode: {mode!r}")
    letter = letters[0]
    one_way = os.O_RDONLY if letter == "r" else os.O_WRONLY
    access = os.O_RDWR if "+" in mode else one_way
    return access | _MODE_CREATION[letter]


def _require_atomic_open(original_path: str) -> None:
    """Refuse on a platform that cannot open relative to a directory without following."""
    if (
        os.open not in os.supports_dir_fd
        or os.stat not in os.supports_dir_fd
        or not hasattr(os, "O_NOFOLLOW")
        or not hasattr(os, "O_DIRECTORY")
    ):
        raise PathValidationError(
            "This platform cannot open a path relative to a directory without following "
            "symlinks, so open_contained refuses rather than fall back to a racy open",
            original_path,
            "atomic_open_unsupported",
        )


def _containing_root(resolved: Path, policy: FilesystemPolicy) -> Path:
    """The allowed root ``resolved`` lies in, or its filesystem root when there are none."""
    if not policy.allowed_roots:
        return Path(resolved.anchor)
    for root in policy.allowed_roots:
        if is_path_within_roots(resolved, [root]):
            return root
    raise PathValidationError(  # pragma: no cover - validate_path refused it already
        "Path is outside allowed directories",
        str(resolved),
        "outside_allowed_roots",
    )


def _components(resolved: Path, root: Path, original_path: str) -> tuple[str, ...]:
    """The names to walk from ``root`` to ``resolved``, refusing any that is not a name."""
    parts = resolved.relative_to(root).parts
    for part in parts:
        if part in ("", ".", "..") or os.sep in part or (os.altsep and os.altsep in part):
            raise PathValidationError(
                "Path has a component that is not a plain name",
                original_path,
                "invalid_path",
            )
    return parts


def _open_component(name: str, dir_fd: int, flags: int, mode: int, original_path: str) -> int:
    """``os.open(name, dir_fd=dir_fd)``, a symlink where one was not checked refused."""
    try:
        return os.open(name, flags, mode, dir_fd=dir_fd)
    except OSError as exc:
        # O_NOFOLLOW on a symlink: ELOOP for the leaf, ENOTDIR (macOS) or ELOOP (Linux)
        # with O_DIRECTORY. ENOTDIR also means a regular file, which is not a refusal.
        if exc.errno == errno.ELOOP or (
            exc.errno == errno.ENOTDIR and _is_symlink_at(name, dir_fd)
        ):
            raise PathValidationError(
                "Path changed after it was checked: a component is now a symlink",
                original_path,
                "symlink_detected",
                {"component": name},
            ) from exc
        raise


def _is_symlink_at(name: str, dir_fd: int) -> bool:
    """Whether ``name`` in the directory ``dir_fd`` is a symlink."""
    try:
        return stat.S_ISLNK(os.stat(name, dir_fd=dir_fd, follow_symlinks=False).st_mode)
    except OSError:
        return False


# Predefined policies for common use cases

RESTRICTIVE_FILESYSTEM_POLICY = FilesystemPolicy(
    allowed_roots=[],  # Must be configured per-deployment
    allow_symlinks=False,
    deny_patterns=[
        # Configuration files that may contain secrets
        "*.env",
        ".env*",
        "*.pem",
        "*.key",
        "*.crt",
        "*.p12",
        "*.pfx",
        # Sensitive directories
        "**/.git/**",
        "**/.ssh/**",
        "**/secrets/**",
        "**/credentials/**",
        "**/.aws/**",
        "**/.config/**",
        # System directories
        "/etc/**",
        "/proc/**",
        "/sys/**",
        "/dev/**",
    ],
    max_path_depth=15,
)
"""Restrictive policy blocking common sensitive paths. Requires allowed_roots to be set."""


SANDBOX_FILESYSTEM_POLICY = FilesystemPolicy(
    allowed_roots=[Path("/tmp"), Path("/sandbox")],  # nosec B108 - intentional sandbox paths
    allow_symlinks=False,
    deny_patterns=["*.env", "*.key", "*.pem"],
    max_path_depth=10,
)
"""Policy for sandboxed execution - only allows /tmp and /sandbox."""
