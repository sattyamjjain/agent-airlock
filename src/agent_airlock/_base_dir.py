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

The other forms a tool may open a path in are read here too, by every reader alike: as a
host that trims it or a WHATWG URL parser prepares it (:func:`path_texts`), and as each path
a ``file:`` URI names to Python's ``urllib`` and to a WHATWG client (:func:`file_uri_paths`).

Stdlib only, like the other underscore helpers.
"""

from __future__ import annotations

import errno
import os
import posixpath
import re
import stat
from collections.abc import Iterator
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass
from urllib.parse import unquote, unquote_to_bytes, urlsplit

from ._url_host import whatwg_trimmed
from .exceptions import AirlockError

__all__ = [
    "RELATIVE_PATH_HINT",
    "TRIM",
    "BaseDirectory",
    "NoBaseDirectory",
    "UnreadableFileURI",
    "UnsearchableBase",
    "current_base",
    "file_uri_paths",
    "file_uri_prose",
    "names_a_local_entry",
    "path_texts",
    "reading_under",
    "remembering_entries",
    "resolved_under_base",
    "supposing_entries",
    "trimmed",
    "under_base",
    "unplaceable",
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


#: What a WHATWG URL parser strips from a URL's ends (C0 controls and space) and, with
#: :data:`TRIM`, what any of the readers below drops from a value's ends.
_C0_OR_SPACE = "".join(map(chr, range(0x21)))
_ENDS = frozenset(TRIM + _C0_OR_SPACE)
#: What a WHATWG URL parser removes anywhere in a URL.
_TABS_AND_NEWLINES = frozenset("\t\n\r")


def path_texts(text: str) -> tuple[str, ...]:
    """``text`` and each other text a host may read it as (1.3.10), ``text`` first: trimmed
    (:func:`trimmed`, JavaScript's ``trim``), as a WHATWG URL parser prepares it (every
    ASCII tab and newline removed, C0 controls and spaces stripped from its ends), each of
    those after the other, and with both stripped from its ends until neither is left. Empty
    texts are left out; linear in the length of ``text``."""
    if not text or (
        text[0] not in _ENDS
        and text[-1] not in _ENDS
        and not any(char in text for char in _TABS_AND_NEWLINES)
    ):
        return (text,)
    trim, prepared = trimmed(text), whatwg_trimmed(text)
    bare = whatwg_trimmed(text).strip(TRIM + _C0_OR_SPACE)
    forms = (text, trim, prepared, whatwg_trimmed(trim), trimmed(prepared), bare)
    return tuple(form for form in dict.fromkeys(forms) if form or form is text)


class UnreadableFileURI(ValueError):  # noqa: N818 - reads as the condition it names
    """(1.3.10) A ``file:`` URI that names no single absolute path: one no URL parser reads,
    a relative or empty one, one naming a host other than ``localhost``, or one Python's
    ``urllib`` and a WHATWG client read as different paths. A tool may open such a URI
    somewhere no check read, so every reader refuses it.

    Attributes:
        relative: The URI names a relative or empty path (``file:docs/a.txt``).
    """

    def __init__(self, problem: str, *, relative: bool = False) -> None:
        self.relative = relative
        super().__init__(f"a file: URI that names no single absolute path: {problem}")


def _names_a_file_uri(text: str) -> bool:
    """Whether some text :func:`path_texts` gives for ``text`` is a ``file:`` URI: after the
    characters any of them strips from its start, ``file:`` in any ASCII case, tabs and
    newlines inside it ignored. Reads only the start of ``text``."""
    index, head = 0, ""
    while index < len(text) and text[index] in _ENDS:
        index += 1
    while index < len(text) and len(head) < 5:
        if text[index] not in _TABS_AND_NEWLINES:
            head += text[index]
        index += 1
    return head.isascii() and head.lower() == "file:"


def _is_file_url(form: str) -> bool:
    """Whether ``form`` itself is a ``file:`` URL to ``urlsplit`` and to a WHATWG parser
    (both drop leading C0 controls and spaces, and tabs and newlines, before the scheme)."""
    head = whatwg_trimmed(form)[:5]
    return head.isascii() and head.lower() == "file:"


#: (1.3.10) The dot segments a WHATWG parser resolves, percent-encoded ones included.
_SINGLE_DOT = frozenset({".", "%2e"})
_DOUBLE_DOT = frozenset({"..", ".%2e", "%2e.", "%2e%2e"})
_BAD_PERCENT = re.compile(r"%(?![0-9A-Fa-f]{2})|%2[fF]")
_DRIVE = re.compile(r"[A-Za-z][:|]")


def _whatwg_path(url: str) -> str:
    """The path a WHATWG client (Node's ``new URL`` and ``fileURLToPath`` on POSIX) opens
    for the ``file:`` URL ``url``, which :func:`whatwg_trimmed` prepared.

    Raises:
        UnreadableFileURI: A host other than ``localhost``, a Windows drive letter, an
            encoded ``/``, a ``%`` that starts no escape, or escapes that are not UTF-8.
    """
    rest = re.split(r"[?#]", url[url.index(":") + 1 :], maxsplit=1)[0].replace("\\", "/")
    if rest.startswith("//"):
        host, slash, path = rest[2:].partition("/")
        if unquote(host).lower() not in ("", "localhost"):
            raise UnreadableFileURI("it names a host")
        rest = slash + path
    segments: list[str] = []
    parts = rest.removeprefix("/").split("/")
    if _DRIVE.fullmatch(parts[0]):
        raise UnreadableFileURI("a Windows drive letter")  # WHATWG keeps it where others do not
    for index, part in enumerate(parts):
        dots = part.lower()
        if dots in _DOUBLE_DOT and segments:
            segments.pop()
        if dots not in _DOUBLE_DOT and dots not in _SINGLE_DOT:
            segments.append(part)
        elif index == len(parts) - 1:
            segments.append("")  # a dot segment last leaves a trailing slash
    path = "/" + "/".join(segments)
    if _BAD_PERCENT.search(path):
        raise UnreadableFileURI("an escape a client refuses")
    try:
        return unquote_to_bytes(path).decode("utf-8")
    except UnicodeError:
        raise UnreadableFileURI("escapes that are not UTF-8") from None


def _python_path(url: str) -> str:
    """The path Python's ``urllib`` opens for the ``file:`` URL ``url``
    (``url2pathname(urlsplit(url).path)``, as POSIX reads it).

    Raises:
        UnreadableFileURI: One ``urlsplit`` refuses, a host other than ``localhost``, or a
            relative or empty path.
    """
    try:
        parts = urlsplit(url)
    except ValueError:
        raise UnreadableFileURI("no URL parser reads it") from None
    if parts.netloc.lower() not in ("", "localhost"):
        raise UnreadableFileURI("it names a host")
    path = unquote(parts.path, errors="surrogateescape")
    if not path.startswith("/"):
        raise UnreadableFileURI("its path is relative or empty", relative=True)
    return path


def file_uri_paths(text: str) -> tuple[str, ...] | None:
    """(1.3.10) Every absolute path a ``file:`` URI names, or None when no text a host may
    read ``text`` as (:func:`path_texts`) is one: each such text as Python's ``urllib`` reads
    it, and as a WHATWG client does after preparing it (``file:etc/passwd``,
    ``fi\\tle:///etc/passwd`` and ``\\x01file:///etc/passwd`` all name ``/etc/passwd``).

    Raises:
        UnreadableFileURI: One of those URIs names no single absolute path (see the class).
    """
    if not _names_a_file_uri(text):
        return None
    paths: list[str] = []
    for form in path_texts(text):
        if not _is_file_url(form):
            continue
        prepared = whatwg_trimmed(form)
        whatwg, python = _whatwg_path(prepared), _python_path(prepared)
        if posixpath.normpath(whatwg) != posixpath.normpath(python):
            raise UnreadableFileURI("Python and WHATWG readers name different paths")
        paths += (_python_path(form), python, whatwg)
    return tuple(dict.fromkeys(paths))


def file_uri_prose(text: str) -> bool:
    """(1.3.10) Whether ``text`` reads as prose that starts with ``file:`` rather than as a
    ``file:`` URI: in each text a host reads it as that is one, whitespace comes right after
    the scheme (``File: report.pdf attached``). A WHATWG client percent-encodes that
    whitespace into the first path segment, so it would open a place under a directory
    named by it at the root, never a path written after it. A reader of an argument that
    has no path role and no path-named key reads such text as prose; a path argument's
    readers still read it as a URI, and refuse it."""
    if not _names_a_file_uri(text):
        return False
    forms = [whatwg_trimmed(form) for form in path_texts(text) if _is_file_url(form)]
    return bool(forms) and all(form[5:6].isspace() for form in forms)


@dataclass(frozen=True)
class BaseDirectory:
    """The directory a host opens a call's relative paths in.

    Attributes:
        path: An absolute directory, or ``""`` when the host named none that is usable
            (:func:`usable_directory`): then no relative path can be read.
        assumed: (1.3.11) The door chose ``path`` itself, as its own working directory,
            because the host names none (``airlock permission-prompt``): where the tool
            opens a relative path is not known (:func:`unplaceable`). Set by the door's
            code, never read from a call.
    """

    path: str
    assumed: bool = False


_BASE: ContextVar[BaseDirectory | None] = ContextVar("airlock_base_directory", default=None)


class NoBaseDirectory(AirlockError):
    """A relative path in a call whose host named no absolute directory to read it from."""

    def __init__(self, path: str) -> None:
        self.path = path
        super().__init__(
            "a relative path, and the call names no absolute working directory to read it from"
        )


class UnsearchableBase(AirlockError):
    """(1.3.10) A relative path under a base directory that is there but that this process
    may not search (EACCES, EPERM) or resolve (ELOOP, or ENAMETOOLONG for one too deep to
    look up), so where the path leads, through the links on its way, cannot be read
    (:func:`resolved_under_base`)."""

    def __init__(self, path: str) -> None:
        self.path = path
        super().__init__(
            "a relative path under a working directory this process cannot search, "
            "so where it leads cannot be read"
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
def reading_under(directory: str | None, *, assumed: bool = False) -> Iterator[BaseDirectory]:
    """Read the enclosed call's relative paths under ``directory``, the host's working
    directory. One that :func:`usable_directory` refuses names none: every relative path
    a reader needs is then refused. ``assumed`` (1.3.11): the door chose ``directory``
    itself (:attr:`BaseDirectory.assumed`)."""
    base = BaseDirectory(usable_directory(directory), assumed)
    token = _BASE.set(base)
    try:
        with remembering_entries():
            yield base
    finally:
        _BASE.reset(token)


def current_base() -> BaseDirectory | None:
    """The base directory of the call in progress, or None when its host set none."""
    return _BASE.get()


#: Where the first part of a path ends to a Windows reader; a POSIX one ends it at ``/``.
_FIRST_SEPARATOR = re.compile(r"[/\\]")

#: (1.3.10) What :func:`names_a_local_entry` found for each directory and first part, and
#: the error a lookup of each directory itself met (:func:`_directory_error`), kept for the
#: reading in progress (:func:`remembering_entries`), with the door call's base directory
#: the memo belongs to (None: a reading outside any door call).
_Memo = tuple[
    BaseDirectory | None, dict[tuple[str | None, str], bool | None], dict[str | None, int]
]
_ENTRIES: ContextVar[_Memo | None] = ContextVar("airlock_local_entries", default=None)


@contextmanager
def remembering_entries() -> Iterator[None]:
    """(1.3.10) Look each first part up once in the enclosed reading: a call holding many
    strings with one first part (``https:``) costs one lookup, not one per string and
    reader. Every door call remembers for the call (:func:`reading_under`): step 3 and the
    ``paths`` fact inside it keep its memo, which belongs to the call's own base directory.
    Any other reading opens its own, so a memo opened around several calls is never read
    by them."""
    base = _BASE.get()
    held = _ENTRIES.get()
    if held is not None and base is not None and held[0] is base:
        yield
        return
    token = _ENTRIES.set((base, {}, {}))
    try:
        yield
    finally:
        _ENTRIES.reset(token)


def _first_parts(text: str) -> tuple[str, ...]:
    """The first part of ``text`` to each reader, the empty one dropped: up to its first
    ``/`` (POSIX, where ``a\\b:`` is one name) and up to its first ``/`` or ``\\``."""
    posix = text.split("/", 1)[0]
    windows = _FIRST_SEPARATOR.split(text, maxsplit=1)[0]
    return tuple(part for part in dict.fromkeys((posix, windows)) if part)


#: (1.3.11) Set while a reading asks what it would read if every first part named an entry
#: (:func:`supposing_entries`).
_SUPPOSED: ContextVar[bool] = ContextVar("airlock_supposed_entries", default=False)


@contextmanager
def supposing_entries() -> Iterator[None]:
    """(1.3.11) Read the enclosed reading as if every first part of a string named an entry
    where the tool opens it: :func:`names_a_local_entry` answers True for any text with a
    first part, and looks nothing up or remembers it. A door that cannot see where the tool
    opens a relative path asks this to learn where a string holding ``://`` would be read
    as a path."""
    token = _SUPPOSED.set(True)
    try:
        yield
    finally:
        _SUPPOSED.reset(token)


def names_a_local_entry(text: str) -> bool | None:
    """(1.3.10) Whether a first part of ``text`` (up to its first ``/``, and up to its first
    ``/`` or ``\\``) names a directory or a link (a dangling one too) where the call's
    tool opens a relative path: under the call's base directory when a door set one, else
    in this process's working directory. None when nothing can be looked in: a door's host
    named no usable directory, the base directory is missing or is no directory, or this
    process may not search it or its own working directory (:func:`_names_an_entry`), as a
    tool cannot open a relative path there either.

    A string holding ``://`` is a path to such a tool when one does, ``xy://creds``
    opening ``xy:/creds`` beside a directory named ``xy:``, and a URL when none does.
    Nothing else decides: no list of schemes, so ``s3:`` and ``https:`` are read alike. A
    regular file so named does not count, as nothing opens a path through one. Each first
    part is looked up first, and the directory only when that lookup fails for want of the
    directory: a base directory too deep to look up (ENAMETOOLONG) is there, so a first
    part under it counts. A first part that cannot be looked up for any other reason but
    its absence (a name the file system cannot encode, a path too long once joined onto a
    deep base directory) counts too, so step 3 reads the string as the path it may be and
    refuses it as it refuses that path's other spellings. A first part the system finds
    too long for a name, looked up alone, is absent: a sentence before a URL is not a name.
    Under :func:`supposing_entries` (1.3.11) any text with a first part names one.
    """
    parts = _first_parts(text)
    if not parts:
        return False
    if _SUPPOSED.get():
        return True
    base = _BASE.get()
    if base is not None and not base.path:
        return None
    directory = None if base is None else base.path
    unknown = False
    for part in parts:
        found = _names_an_entry(directory, part)
        if found:
            return True
        unknown = unknown or found is None
    return None if unknown else False


#: (1.3.11) A drive-rooted text (``C:/``, ``C:\\``), which no reading of :func:`unplaceable`
#: touches.
_DRIVE_ROOTED = re.compile(r"[A-Za-z]:[\\/]")
#: (1.3.11) Whether a name may hold ``:``; on Windows it names a drive or a stream instead.
_COLONS_IN_NAMES = os.name != "nt"
#: (1.3.11) A scheme word: RFC 3986's ``ALPHA *( ALPHA / DIGIT / "+" / "-" / "." )``, or a
#: chain of them joined by ``:`` with no empty part (``jdbc:postgresql``, ``git+https``).
_SCHEME_WORD = re.compile(r"[A-Za-z][A-Za-z0-9+.-]*(?::[A-Za-z][A-Za-z0-9+.-]*)*")
#: (1.3.11) Two words with ASCII whitespace between them: prose, not one token.
_TWO_WORDS = re.compile(r"\S\s+\S", re.ASCII)


def unplaceable(text: str) -> bool:
    """(1.3.11) Whether a reader in a door that cannot see where the call's tool opens a
    relative path must refuse ``text`` wherever it would read it as a path if its first
    part named an entry there (:func:`supposing_entries`).

    That door is one whose host named no usable directory (an empty base: LiteLLM,
    ContextForge, agentgateway, a hook or ``airlock serve`` call with no working
    directory) or whose directory the door chose itself (:attr:`BaseDirectory.assumed`).
    There a string holding ``://`` opens, as a relative path, beside a directory or link
    named by its first part (``xy://creds`` opens ``xy:/creds`` beside ``xy:``, and
    ``link/a://creds`` through ``link``) wherever the tool runs. Where the text before its
    first ``://`` is a scheme word (``xy``, ``https``, ``jdbc:postgresql``) or prose (two
    words or more), the door keeps its 1.3.10 reading. Where it is one token of another
    shape (``x_y``, ``1x``, ``xy:``, ``sub/xy``, ``link/a``, a leading space, a character
    outside ASCII), nothing but a path reads it so, and some text a host reads ``text`` as
    (:func:`path_texts`) that holds it and is neither absolute nor drive-rooted is
    unplaceable unless a first part of it surely names a directory or a link in the
    directory the door looks in, by a lookup that succeeded: one that failed for another
    reason than its absence (which :func:`names_a_local_entry` counts) is no proof. Never
    on Windows, where no name holds ``:``; never outside such a door (in process, or under
    a directory the host named).
    """
    base = _BASE.get()
    if not _COLONS_IN_NAMES or base is None or (base.path and not base.assumed):
        return False
    return any(_unplaceable_form(form, base.path) for form in path_texts(text))


def _unplaceable_form(form: str, directory: str) -> bool:
    """:func:`unplaceable` for one text, ``directory`` being the base directory."""
    if "://" not in form or os.path.isabs(form) or _DRIVE_ROOTED.match(form.strip()):
        return False
    head = form[: form.index("://")]
    if _SCHEME_WORD.fullmatch(head) or _TWO_WORDS.search(head):
        return False  # a scheme word, or prose: the 1.3.10 reading
    return not directory or not any(
        _surely_an_entry(directory, part) for part in _first_parts(form)
    )


def _surely_an_entry(directory: str, part: str) -> bool:
    """Whether ``part`` names a directory or a link (a dangling one too) under
    ``directory``, by a lookup that succeeded."""
    try:
        mode = os.lstat(os.path.join(directory, part)).st_mode
    except (OSError, ValueError):
        return False
    return stat.S_ISDIR(mode) or stat.S_ISLNK(mode)


#: (1.3.10) A directory these errors meet names nothing a tool can open under it.
_MISSING = frozenset({errno.ENOENT, errno.ENOTDIR})
_LOCKED = frozenset({errno.EACCES, errno.EPERM})


def _directory_error(directory: str | None) -> int:
    """(1.3.10) The errno a lookup of ``directory`` itself (``<directory>/.``; None: this
    process's working directory) meets, 0 for none, remembered for the reading in
    progress. :func:`names_a_local_entry` reads only :data:`_MISSING` and :data:`_LOCKED`:
    a directory too deep to look up (ENAMETOOLONG) is there, though links cannot be resolved
    under it (:func:`resolved_under_base`)."""
    held = _ENTRIES.get()
    if held is not None and directory in held[2]:
        return held[2][directory]
    try:
        os.lstat(os.path.join(directory or os.curdir, os.curdir))
    except OSError as e:
        error = e.errno or 0
    except ValueError:  # a name the file system cannot encode: it may be there
        error = 0
    else:
        error = 0
    if held is not None:
        held[2][directory] = error
    return error


def _names_an_entry(directory: str | None, part: str) -> bool | None:
    """:func:`names_a_local_entry` for one first part, read under ``directory`` (None: this
    process's working directory), remembered for the reading in progress. None when the
    lookup failed for want of the directory: a base directory that is missing or is no
    directory, or one (the working directory too) this process may not search. On Windows
    no name holds ``:`` (a drive letter is read as a drive), and a lookup of one fails as
    no absence does, so a first part holding one names no entry there."""
    if os.name == "nt" and ":" in part:
        return False
    held = _ENTRIES.get()
    key = (directory, part)
    if held is not None and key in held[1]:
        return held[1][key]
    found: bool | None
    try:
        mode = os.lstat(part if directory is None else os.path.join(directory, part)).st_mode
    except (FileNotFoundError, NotADirectoryError):
        # absent, unless the base directory itself is (a missing one answers every name so)
        missing = directory is not None and _directory_error(directory) in _MISSING
        found = None if missing else False
    except OSError as e:
        if e.errno == errno.ENAMETOOLONG:
            found = not _too_long_for_a_name(part)  # unless no name is so long
        elif e.errno in _LOCKED:
            found = None if _directory_error(directory) in _LOCKED else True
        else:
            found = True  # it may be there: read as a path that step 3 refuses
    except ValueError:
        found = True  # a name the file system cannot encode: read as a path step 3 refuses
    else:
        found = stat.S_ISDIR(mode) or stat.S_ISLNK(mode)
    if held is not None:
        held[1][key] = found
    return found


def _too_long_for_a_name(part: str) -> bool:
    """Whether the system finds ``part``, one name, too long looked up alone, so that a
    path too long only once joined onto a deep base directory still counts."""
    try:
        os.lstat(part)
    except OSError as e:
        return e.errno == errno.ENAMETOOLONG
    except ValueError:
        return False
    return False


#: (1.3.10) A base directory these errors meet cannot be resolved under.
_UNRESOLVABLE = frozenset({errno.EACCES, errno.EPERM, errno.ELOOP, errno.ENAMETOOLONG})


def resolved_under_base(path: str) -> str:
    """(1.3.10) :func:`under_base`, for a reader that then resolves the links on the way
    (the ``paths`` fact, as step 3 does): a relative ``path`` under a base directory that
    is there but cannot be searched or resolved (:data:`_UNRESOLVABLE`: one too deep to look
    up among them) is refused, as step 3 refuses it (``symlink_check_failed``,
    ``resolution_failed``). A base directory missing here (``airlock serve`` in a
    container where the host's directory is not mounted) is read as written: links are
    read only in a file system this process can see.

    Raises:
        NoBaseDirectory: ``path`` is relative and the call's host named no usable directory.
        UnsearchableBase: ``path`` is relative and its base directory cannot be searched.
    """
    joined = under_base(path)
    base = _BASE.get()
    if base is not None and base.path and not os.path.isabs(path):
        if _directory_error(base.path) in _UNRESOLVABLE:
            raise UnsearchableBase(path)
    return joined


def under_base(path: str) -> str:
    """``path`` where the call's host opens it: a relative one joined onto the base
    directory; an absolute one, or any path in a call with no base directory, unchanged.

    Raises:
        NoBaseDirectory: ``path`` is relative and the call's host named no usable directory,
            or (1.3.11) the door chose the directory itself and ``path`` holds ``://`` it
            cannot place there (:func:`unplaceable`).
    """
    base = _BASE.get()
    if base is None or os.path.isabs(path):
        return path
    if not base.path or (base.assumed and unplaceable(path)):
        raise NoBaseDirectory(path)
    return os.path.join(base.path, path)
