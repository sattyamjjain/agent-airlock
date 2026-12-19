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
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import IO, Any

from ._log import structlog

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
                      resolved path. Supports ** for recursive matching.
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


def _matches_deny_pattern(path: Path, patterns: list[str]) -> str | None:
    """Check if path, or the path Windows would open for it, matches any deny pattern:
    trailing dots and spaces dropped, and since 1.3.5 a stream suffix dropped too
    (:func:`_windows_form`) and an 8.3 short name read as each name it may stand for
    (:func:`short_name_forms`); :data:`SHORT_NAME_LIMIT` when no spelling is denied and
    the path holds more short-name spellings than are read.

    Returns:
        The matching pattern if found, None otherwise.
    """
    matched = _matches_deny_pattern_as_written(path, patterns)
    if matched is not None:
        return matched
    written = str(path)
    opened = _windows_form(written)
    shorts = short_name_forms(opened, tuple(patterns))
    # every spelling read before the limit, so a path denied as written is never held
    for form in dict.fromkeys((_fold_trailing_dots(written), opened, *(shorts or ()))):
        if form != written:
            matched = _matches_deny_pattern_as_written(Path(form), patterns)
            if matched is not None:
                return matched
    if shorts is None and patterns:
        return SHORT_NAME_LIMIT  # more spellings than are read
    return None


def _matches_deny_pattern_as_written(path: Path, patterns: list[str]) -> str | None:
    """Check ``path`` exactly as given against each deny pattern."""
    path_str = str(path)
    path_name = path.name

    for pattern in patterns:
        # Check against full path
        if fnmatch.fnmatch(path_str, pattern):
            return pattern
        # Check against filename only (for patterns like "*.env")
        if fnmatch.fnmatch(path_name, pattern):
            return pattern
        # Check each path component for patterns like "**/.git/**"
        for part in path.parts:
            if fnmatch.fnmatch(part, pattern.replace("**/", "").replace("/**", "")):
                return pattern

    return None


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

    Args:
        path: The path to validate (can be relative or absolute).
        policy: The filesystem policy to enforce.
        must_exist: If True, raise error if path doesn't exist. Applies to the literal
            form, as before.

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

    home_relative = _home_relative(original_path)
    expanded = _expand_home(original_path, home_relative) if home_relative is not None else None

    resolved = _validate_form(
        Path(path) if isinstance(path, str) else path,
        original_path,
        policy,
        must_exist=must_exist,
    )
    if expanded is not None:
        _validate_form(Path(expanded), original_path, policy, must_exist=False, home_form=True)

    logger.debug(
        "path_validated",
        original_path=original_path,
        resolved_path=str(resolved),
        home_form_checked=expanded is not None,
        allowed_roots_count=len(policy.allowed_roots),
    )

    return resolved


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
    if must_exist and not path.exists():
        raise PathValidationError(
            f"Path does not exist: {original_path}",
            original_path,
            "path_not_found",
        )

    # Resolve to absolute path (follows symlinks)
    # SECURITY: Use os.path.realpath for canonical resolution
    try:
        resolved = Path(os.path.realpath(path))
    except (OSError, ValueError) as e:
        raise PathValidationError(
            f"Failed to resolve path: {e}",
            original_path,
            "resolution_failed",
            {"error": str(e)},
        ) from e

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
        matched_pattern = _matches_deny_pattern(resolved, policy.deny_patterns)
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

    return resolved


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
        except OSError as exc:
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
