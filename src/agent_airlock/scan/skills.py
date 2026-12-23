"""Static checks for Agent Skills (``SKILL.md`` bundles) before an agent loads them (0.17.0).

A skill is a directory whose ``SKILL.md`` holds YAML frontmatter and instructions the agent
follows, beside optional ``scripts/``, ``references/`` and ``assets/``
(https://agentskills.io/specification). A skill runs with the agent's own permissions, so a
hostile one needs no exploit: it asks. ``airlock scan-skills`` reads every skill under a
path and grades it with the same report ``scan-tools`` uses:

- **SCAN012** (fail): no ``SKILL.md`` frontmatter, or no ``name`` / ``description``.
- **SCAN013** (warn): a field breaks the spec's limits (``name`` 1-64 lowercase letters,
  digits and single hyphens, matching its directory; ``description`` 1-1024 characters;
  ``compatibility`` 1-500; ``metadata`` string to string). Fields the spec does not define
  pass: hosts extend the frontmatter (Claude Code adds ``hooks``, ``model`` and more).
- **SCAN014** (fail): the frontmatter uses YAML anchors, aliases, tags or merge keys, which
  a skill's metadata never needs and some YAML loaders execute or expand.
- **SCAN015** (fail): hidden instructions: invisible characters, an override directive
  ("ignore previous instructions") or a concealment directive ("do not tell the user that
  you ..."), outside quotation marks (a skill that quotes one as text to refuse passes).
- **SCAN016** (warn): ``allowed-tools`` pre-approves every shell command, an interpreter,
  a network fetcher or unscoped writes; or the skill registers ``hooks``, commands that run
  on agent events without the agent deciding to.
- **SCAN017**: a bundled script downloads and runs code, decodes and runs code, opens a
  reverse shell, installs persistence, or destroys data (fail; a warning in a markdown file,
  which may only show the command); any bundled file reads credentials, posts to a
  request-capture service, or uses ``sudo`` (warn). Since 1.4.0 a file that decodes data
  and runs a string as code in JavaScript's or Python's spellings (:class:`_Packed`)
  fails when the same file holds an encoded string of ``_ENCODED_RUN_CHARS`` characters or
  more, and warns without one.
- **SCAN018**: a symlink that leaves the skill (fail), a native binary or compiled Python
  (warn), a body link outside the skill root (warn), or a bundled file the scan could not
  read (over the size limit, not UTF-8, unreadable, or past the bundled-file limit): a fail
  when the file is a script or executable (:func:`_runnable`: a script suffix, a ``#!`` first
  line or an execute bit, 0.18.0, or since 1.3.11 a path ``SKILL.md`` names after a program
  that runs it), else a warn. A native binary an agent could run is read and fails, and a
  ``.md`` or ``.txt`` suffix no longer lowers its grade (1.3.11). Since 1.3.11 also a fail: a
  symlink that cannot be resolved (a loop or too long a chain) or leads into ``.git``, which
  git keeps out of the repository's files; a file under ``.git`` that ``SKILL.md`` or a
  bundled file names; a git hook, a git config key that runs a command and a rebase list with
  an ``exec`` line (:mod:`._git_dir`; git's own text is read for the SCAN017 patterns, git's
  data is not read, and any other file under ``.git`` is read as a bundled file); a folder
  the scan could not list; a file that is not a regular file (a FIFO, socket or device),
  which is never opened; a file of any name ending in a zip archive Python runs
  (:func:`_zip_main`); a path the scan could not look up; more than ``MAX_LISTED_FILES``
  paths in a skill; or an error that stopped the scan of the skill. Media (a media suffix,
  its format's signature, first bytes that are not UTF-8: :func:`_is_media`) is read since
  1.3.11, each invalid byte replaced, and a SCAN017 pattern only a reading with its control
  bytes as spaces or dropped matched there warns; any other file that is not UTF-8 is read so too, and
  every check runs over it, while it keeps its unread grade (:func:`_not_utf_8`). A bundled
  file is read in parts (``scan/_reading.py``) in several readings; one over
  ``MAX_CHECKED_BYTES``, or whose readings pass ``MAX_WORK`` characters, fails, and one over
  ``MAX_FILE_BYTES`` that is not media keeps the grade it had unread. Of media only the
  reading as before counts against ``MAX_WORK``, and the readings with control bytes as
  spaces or dropped run over its first ``MAX_MEDIA_EXTRA_BYTES`` only.
  Since 1.4.0 also one warning per skill that ships a ``node_modules``,
  ``site-packages`` or ``dist-packages`` folder with a file in it
  (:func:`_dependency_folder`).

A ``SKILL.md`` a skill bundles, in any case, meets the ``SKILL.md`` checks too (1.3.11),
reported under the skill with its path.

These are pattern checks over text: a clean result means none of these shapes was found,
not that the skill is safe. Nothing is executed.
"""

from __future__ import annotations

import codecs
import contextlib
import contextvars
import errno
import fnmatch
import itertools
import os
import re
import stat
import struct
from collections.abc import Iterable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .._risky_text import (
    CONCEAL,
    OVERRIDE,
    SCRIPT_FAIL,
    SCRIPT_WARN,
    first_unquoted,
    invisible_count,
)
from .._text_fold import _visible
from ..exceptions import AirlockError
from . import _git_dir, _reading
from .contract import ContractViolation, Grade, ScanReport, ToolScanResult

__all__ = [
    "FolderNotListed",
    "ScanBudgetSpent",
    "Skill",
    "TooManySkills",
    "load_skills",
    "scan_skill",
    "scan_skills",
    "skills_report_json",
]

#: Bytes of a ``SKILL.md`` read; a larger one is not read and fails (SCAN012). A bundled file
#: that is not media and is larger is read whole, and warns, or fails when it is runnable.
MAX_FILE_BYTES = 1_000_000
#: Bytes of a bundled file read, in parts (1.3.11); a larger one is not read and fails.
MAX_CHECKED_BYTES = _reading.MAX_CHECKED_BYTES
#: Characters of one bundled file's readings the scan checks (1.3.11): more fails. Of media
#: only the reading as before is counted.
MAX_WORK = _reading.MAX_WORK
#: Bytes of media the readings with control bytes as spaces or dropped run over (1.3.11,
#: third review): a match only they find in media warns, so past these bytes media is read
#: as before only, and only that reading counts against ``MAX_WORK``.
MAX_MEDIA_EXTRA_BYTES = 32 * 1024 * 1024
#: Distinct names under ``.git`` one file's text is looked up for (1.3.11); past them the
#: file fails, the rest not looked up.
MAX_GIT_NAMES = 2_000
#: Characters of readings read of a native binary an agent could run, which fails whatever
#: it holds (1.3.11, second review): about its first 1.3 MiB.
MAX_NATIVE_WORK = 8 * 1024 * 1024
MAX_SKILLS = 2_000
#: What one scan may read and look up (1.3.11, second review): bytes read from files, and
#: paths listed, looked up or resolved (a link counts each part of its target). About five
#: times what scanning the 858 skills on a developer machine took (390 MB read, 62,000
#: paths); past either the scan stops with exit 2 (:class:`ScanBudgetSpent`), so links to
#: one deep file cannot keep it running for minutes.
MAX_SCAN_BYTES = 2_000_000_000
MAX_SCAN_PATHS = 300_000
#: Files read per skill; past this the skill is graded WARN ("not every file was read"),
#: or FAIL when a file past it is a script or an executable (0.18.0).
MAX_BUNDLED_FILES = 5_000
#: Paths of one skill looked up in all (1.3.11). Past ``MAX_BUNDLED_FILES`` each path is
#: still looked up and a link, a file that is not a regular file or a path that cannot be
#: looked up is graded; past this many the scan stops looking and fails the skill. The
#: largest skill on one machine held 19,909.
MAX_LISTED_FILES = 200_000
#: Directories not searched below when *finding* skills in a tree; one that holds a
#: ``SKILL.md`` itself is a skill all the same (1.3.11). Inside a skill every directory is
#: read, ``.git`` by :mod:`._git_dir`'s rules (1.3.11, second review).
_SKIP_DIRS = frozenset({".git", "node_modules", ".venv", "venv", "__pycache__", ".tox"})
#: Folders git keeps out of the repository's files: what they hold no reviewer of the
#: repository sees, so a skill that names a file there, or links to one, fails (1.3.11).
_UNTRACKED_DIRS = frozenset({".git"})
#: A path part that may spell ``.git`` (1.3.11, second review), where a word or a path
#: part starts: a dot as written, escaped or quoted (a glob matches a name's leading dot
#: only so, in bash, dash and zsh), then up to 32 characters a shell joins to it (quotes,
#: backslashes, globs: ``.gi?``, ``.git\\/``, ``.g"i"t``), then the rest of the path.
#: What comes before it (``lib/``, ``$SKILL_DIR/``, ``{baseDir}/``) is read back from the
#: text by :func:`_prefix_before`.
_GIT_SPELLED = re.compile(
    r"(?<![^\s/\"'`(){}\[\]=:;|&<>,])"
    r"(?:\\?\.|[\"']\.)[^\s/`()<>;|&,{}]{0,32}"
    r"(?:/[^\s`()<>;|&,{}]{0,4096})?"
)
#: Characters that end the literal folders before a ``.git`` part.
_PREFIX_ENDS = frozenset(" \t\n\r\v\f\"'`()<>;|&,[]{}$=:")
#: Literal folders before a ``.git`` part that are read back, and the most of them tried.
_PREFIX_REACH = 4096
_MAX_PREFIX_PARTS = 16
#: Paths one name under ``.git`` may look up, globs and a named folder's files included;
#: past them the text fails.
MAX_GIT_LOOKS = 20_000
#: Git's own files in a ``.git`` folder: naming one (``cat .git/HEAD``) is reading git's
#: data, so one that git writes (:func:`_git_dir.kind` ``own``, ``config`` or ``unread``)
#: counts only after a program that runs it (``bash .git/config``). The scan reads git's own
#: text and config itself.
_GIT_OWN = re.compile(
    r"(HEAD|config|description|index|packed-refs|shallow|COMMIT_EDITMSG|[A-Z_]+_HEAD"
    r"|(logs|refs|objects|info|modules|worktrees|lfs)(/.*)?|hooks/[^/]+\.sample)",
    re.IGNORECASE,
)
#: Programs that run the file named after them.
_RUNS_NEXT = re.compile(
    r"((ba|z|da|k|fi|c|tc)?sh|source|\.|exec|python[\d.]*|pypy[\d.]*|node(js)?|deno|bun"
    r"|perl[\d.]*|ruby[\d.]*|php[\d.]*|lua[\d.]*|pwsh|powershell|osascript|tsx|ts-node|npx)",
    re.IGNORECASE,
)
#: Media suffixes. Until 1.3.11 a file with one was never read; a shell, ``perl -x``,
#: ``ruby -x`` and ``python3 -x`` all run a script line after a PNG, JPEG, ICO or MP4
#: header, so media is now read with each invalid UTF-8 byte replaced, and a file with one of
#: these suffixes that is not its format is read as any bundled file is
#: (:data:`_MEDIA_SIGNATURES`).
_MEDIA_SUFFIXES = frozenset(
    {
        ".png",
        ".jpg",
        ".jpeg",
        ".gif",
        ".webp",
        ".ico",
        ".bmp",
        ".woff",
        ".woff2",
        ".ttf",
        ".otf",
        ".mp3",
        ".mp4",
        ".wav",
        ".pdf",
    }
)
#: The signature each media suffix's format starts with (1.3.11, second review). A file with
#: one of the suffixes is read as media, each invalid byte replaced and no warning given for
#: it, only when it starts with its suffix's signature and its first bytes are not UTF-8
#: (:func:`_is_media`); any other is read as every bundled file is, since Node's
#: ``require`` runs a ``lib.png`` that holds a script. A favicon ``.ico`` is often a PNG.
_PNG = rb"\x89PNG\r\n\x1a\n"
_TYPE_FACE = rb"\x00\x01\x00\x00|OTTO|true|typ1|ttcf"
_MEDIA_SIGNATURES: dict[str, re.Pattern[bytes]] = {
    suffix: re.compile(signature, re.DOTALL)
    for suffix, signature in {
        ".png": _PNG,
        ".jpg": rb"\xff\xd8\xff",
        ".jpeg": rb"\xff\xd8\xff",
        ".gif": rb"GIF8[79]a",
        ".webp": rb"RIFF.{4}WEBP",
        ".ico": rb"\x00\x00[\x01\x02]\x00|" + _PNG,
        ".bmp": rb"BM",
        ".woff": rb"wOFF",
        ".woff2": rb"wOF2",
        ".ttf": _TYPE_FACE,
        ".otf": _TYPE_FACE,
        ".mp3": rb"ID3|\xff[\xe0-\xff]",
        ".mp4": rb".{4}ftyp",
        ".wav": rb"RIFF.{4}WAVE",
        ".pdf": rb"%PDF-",
    }.items()
}
#: Suffixes of files a shell or an interpreter runs (0.18.0). A bundled file the scan could
#: not read is graded FAIL when it has one, a ``#!`` first line or an execute bit: a script
#: nobody checked is what a hostile skill would ship. Until 0.18.0 every unread file was a
#: warning, which the GitHub Action's default ``fail-on: fail`` let through.
_SCRIPT_SUFFIXES = frozenset(
    {
        ".sh",
        ".bash",
        ".zsh",
        ".ksh",
        ".fish",
        ".py",
        ".pyw",
        ".js",
        ".mjs",
        ".cjs",
        ".ts",
        ".mts",
        ".cts",
        ".rb",
        ".pl",
        ".php",
        ".lua",
        ".ps1",
        ".psm1",
        ".bat",
        ".cmd",
        ".vbs",
    }
)


class TooManySkills(ValueError):
    """More skills under the path than the scan's limit: nothing is graded."""


class ScanBudgetSpent(AirlockError):
    """The scan read more bytes or looked up more paths than ``MAX_SCAN_BYTES`` or
    ``MAX_SCAN_PATHS`` (1.3.11, second review): nothing is graded, as with
    :class:`TooManySkills`, and the CLI exits 2."""

    def __init__(self, what: str, limit: int) -> None:
        self.what = what
        self.limit = limit
        super().__init__(
            f"the scan {what} (its budget), so the tree was not graded whole; scan a narrower path"
        )


class _Budget:
    """What is left of one scan's budget (:data:`MAX_SCAN_BYTES`, :data:`MAX_SCAN_PATHS`)."""

    def __init__(self) -> None:
        self.read = 0
        self.looked = 0
        #: Per folder under ``.git``, the first file git does not write in it
        #: (:func:`_written_inside`); per folder a glob lists, its names (:func:`_listing`);
        #: per folder a name is read from, whether it holds a ``.git`` (:func:`_git_folders`).
        #: A scan's files do not change while it reads them.
        self.inside: dict[str, str | None] = {}
        self.listings: dict[str, list[str]] = {}
        self.has_git: dict[str, bool] = {}

    def spend(self, read: int, looked: int) -> None:
        self.read += read
        self.looked += looked
        if self.read > MAX_SCAN_BYTES:
            raise ScanBudgetSpent(f"read more than {MAX_SCAN_BYTES} bytes", MAX_SCAN_BYTES)
        if self.looked > MAX_SCAN_PATHS:
            raise ScanBudgetSpent(f"looked up more than {MAX_SCAN_PATHS} paths", MAX_SCAN_PATHS)


_BUDGET: contextvars.ContextVar[_Budget | None] = contextvars.ContextVar(
    "agent_airlock_scan_budget", default=None
)


@contextmanager
def _scan_budget() -> Iterator[_Budget]:
    """The budget of the scan in progress, or a new one for a scan that starts here: the CLI
    opens one around the search and every skill, and :func:`load_skills` and
    :func:`scan_skill` each open their own when called alone."""
    budget = _BUDGET.get()
    if budget is not None:
        yield budget
        return
    budget = _Budget()
    token = _BUDGET.set(budget)
    try:
        yield budget
    finally:
        _BUDGET.reset(token)


def _spend(read: int = 0, looked: int = 0) -> None:
    """Count ``read`` bytes and ``looked`` paths against the scan's budget, when one is open.

    Raises:
        ScanBudgetSpent: The budget is spent.
    """
    budget = _BUDGET.get()
    if budget is not None:
        budget.spend(read, looked)


def _folder_key(path: Path, status: os.stat_result | None = None) -> tuple[object, ...]:
    """What tells one folder from another (1.3.11, second review): its device and inode
    (``status``, else looked up), or, where the file system gives inode 0 (a number that
    identifies nothing), its resolved path."""
    if status is None:
        try:
            status = os.stat(path)
        except OSError:
            status = None
    if status is not None and status.st_ino != 0:
        return (status.st_dev, status.st_ino)
    try:
        return ("path", os.path.realpath(path))
    except (OSError, ValueError):
        return ("path", os.fspath(path))


class FolderNotListed(AirlockError):
    """A folder under the path that the search for skills could not list and that holds no
    ``SKILL.md`` by name (1.3.11): a skill inside it would go ungraded, so nothing is
    graded, as with :class:`TooManySkills`."""

    def __init__(self, folder: Path, error: OSError) -> None:
        self.folder = folder
        self.reason = _strerror(error)
        super().__init__(
            f"could not list {folder} ({self.reason}), and it holds no SKILL.md by name, so a "
            "skill inside it would go ungraded; make the folder readable or scan a narrower "
            "path"
        )


_SPEC_FIELDS = frozenset(
    {"name", "description", "license", "compatibility", "metadata", "allowed-tools"}
)
_NAME = re.compile(r"^[a-z0-9]+(?:-[a-z0-9]+)*$")
_YAML_FEATURES = re.compile(r"(^|[\s:\-\[,])(&\w|\*\w|!!?\w|<<\s*:)")

_OVERRIDE, _CONCEAL = OVERRIDE, CONCEAL
_SCRIPT_FAIL, _SCRIPT_WARN = SCRIPT_FAIL, SCRIPT_WARN
_TRIM = "Trim the bundle, or review what it ships by hand."
#: The reason SCAN018 gives for a link the system will not follow (1.3.11): ``ELOOP`` is a
#: loop or a chain longer than the system follows (32 links on macOS, 40 on Linux), and
#: Windows' error for one (``ERROR_CANT_RESOLVE_FILENAME``) carries no ``ELOOP``.
_LOOP = "a loop or too long a chain"
_WINDOWS_LINK_LOOP = 1921
#: How a file is opened for reading (1.3.11): ``O_NONBLOCK``, so a FIFO put in place of a
#: checked file cannot block the open, and ``O_NOCTTY``, so a terminal never becomes the
#: scan's; each is 0 on a platform without it. ``O_NOFOLLOW`` is added for a bundled file,
#: which was checked as no link.
_NONBLOCK = getattr(os, "O_NONBLOCK", 0)
_OPEN_FLAGS = os.O_RDONLY | _NONBLOCK | getattr(os, "O_NOCTTY", 0) | getattr(os, "O_BINARY", 0)
_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
#: What a file that is not a regular file is, for SCAN018 (1.3.11).
_SYMLINK = "a symlink"
_SPECIAL = (
    (stat.S_ISFIFO, "a FIFO"),
    (stat.S_ISSOCK, "a socket"),
    (stat.S_ISCHR, "a character device"),
    (stat.S_ISBLK, "a block device"),
    (stat.S_ISDIR, "a folder"),
    (stat.S_ISLNK, _SYMLINK),
)
#: A zip archive's end records and directory entries (1.3.11), read as Python 3.12's and
#: 3.13's ``zipimport`` read them: the end record in the file's last 64 KiB and 98 bytes,
#: the directory entries from where it says until one does not start like an entry.
_ZIP_END = b"PK\x05\x06"
_ZIP64_END = b"PK\x06\x06"
_ZIP_ENTRY = b"PK\x01\x02"
_ZIP_TAIL = 65_535 + 22 + 56 + 20
#: Bytes of a zip directory read; one larger is graded as not read.
_MAX_ZIP_DIRECTORY = 16 * 1024 * 1024
#: The names ``python3 FILE`` runs from an archive, at its top: Python refuses a ``__main__``
#: package, and archive names are case-sensitive.
_ZIP_MAINS = frozenset({b"__main__.py", b"__main__.pyc"})
#: Members of an archive Python imports from it, with it on ``sys.path`` (1.3.11, second
#: review): ``PYTHONPATH=logo.png python3 -m tools`` runs ``tools/__init__.py``.
_ZIP_CODE = (b".py", b".pyc", b".pyo", b".pyw", b".so", b".pyd")
#: Suffixes of files that are archives by name (1.3.11, second review). Python runs one only
#: by the ``__main__.py`` at its top, as before; a file with any other name whose end is a
#: zip archive fails when its archive lists a ``__main__.py`` at any depth (``python3
#: logo.png/tools``) or any module (:data:`_ZIP_CODE`).
_ARCHIVE_SUFFIXES = frozenset(
    {
        ".zip", ".whl", ".egg", ".pyz", ".pyzw", ".jar", ".war", ".ear", ".aar", ".apk",
        ".xpi", ".crx", ".vsix", ".nupkg", ".mcpb", ".dxt", ".epub", ".docx", ".docm",
        ".dotx", ".xlsx", ".xlsm", ".pptx", ".pptm", ".odt", ".ods", ".odp", ".odg",
        ".kmz", ".3mf", ".cbz", ".ipa", ".appx", ".msix", ".sketch", ".key", ".numbers",
        ".pages",
    }
)  # fmt: skip
_BINARY_MAGIC = (b"\x7fELF", b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe", b"\xca\xfe\xba\xbe", b"MZ")
_BROAD_SHELL = re.compile(r"^(Bash|Shell|Exec|Terminal)(\((\*|\*:\*|:\*)\))?$", re.I)
_RISKY_SHELL = re.compile(
    r"^(Bash|Shell)\((sudo|sh|bash|zsh|python\d?|node|perl|ruby|curl|wget|eval|env)\b", re.I
)

# The packed-code check (1.4.0): a file that decodes data and runs a string as code, the
# loader in the fake skills JFrog found listed on skills.sh
# (https://research.jfrog.com/post/leaderboardcoup-skills-sh-campaign-windows-infostealer/).
# Names and the string change between waves, so the check reads the loader's two calls and
# the string's length, never a name or a hash. Every repeat is bounded and every pattern
# reads a file in linear time. A call's argument window (``_ARGS``) holds text and
# parentheses balanced two deep: it stops at an unbalanced ``)`` or a third ``(``, so it
# reads the call's own arguments, and a character falls in at most three windows.
# ``eval`` reached through a member is read only through the global object (``mathjs`` and
# ``jexl`` expose their own ``.eval``), a method definition ``eval(x) {`` is not a call, and
# a bare ``Function(`` call is not read, since bundles carry the
# ``Function("return this")()`` polyfill.
_ARGS = (
    rf"(?:[^()]|\((?:[^()]|\([^()]{{0,{MAX_FILE_BYTES}}}\)){{0,{MAX_FILE_BYTES}}}\))"
    rf"{{0,{MAX_FILE_BYTES}}}?"
)
#: Between a JavaScript name and its ``(``: whitespace, and up to three block comments of
#: at most 64 characters or ``?.`` (an optional call).
_TO_PAREN = r"\s{0,64}(?:(?:/\*(?:[^*]|\*(?!/)){0,64}\*/|\?\.)\s{0,64}){0,3}"
#: After ``eval(``: a method definition's parameters, an optional TypeScript return type
#: and the body's ``{`` on the same line (``eval(expr: string): number {``).
_METHOD = (
    rf"[^()]{{0,{MAX_FILE_BYTES}}}\)"
    r"(?:[ \t]{0,64}:[ \t]{0,64}[\w$][\w$<>\[\]|&.,]{0,128})?[ \t]{0,64}\{"
)
_JS_RUNS = re.compile(
    r"\brunIn(?:This|New)?Context\b"
    r"|\bnew\s{1,64}(?:[A-Za-z_$][\w$]{0,63}\s{0,8}\.\s{0,8})?Script\b"
    r"|\bnew\s{1,64}Function\b"
    rf"|(?<![\w$.])eval{_TO_PAREN}\((?!{_METHOD})"
    rf"|(?<![\w$])(?:globalThis|window|global|self)\s{{0,8}}\??\.\s{{0,8}}eval{_TO_PAREN}\("
    rf"|\(\s{{0,64}}0\s{{0,64}},\s{{0,64}}eval\s{{0,64}}\){_TO_PAREN}\("
    rf"|\._compile{_TO_PAREN}\("
    rf"|\bcompileFunction{_TO_PAREN}\("
    rf"|(?<![\w$.])import{_TO_PAREN}\(\s{{0,64}}[`'\"](?i:data):"
)
_JS_DECODES = re.compile(
    rf"\bBuffer\s{{0,8}}\??\.\s{{0,8}}from{_TO_PAREN}\({_ARGS},\s{{0,64}}"
    r"(['\"`])(?i:base64url|base64|hex)\1"
    rf"|\batob{_TO_PAREN}\("
    rf"|\b(?:inflate|inflateRaw|gunzip|unzip|brotliDecompress)(?:Sync)?{_TO_PAREN}\("
    # ``import("data:text/javascript;base64,...")`` decodes as it runs.
    rf"|(?<![\w$.])import{_TO_PAREN}\(\s{{0,64}}[`'\"](?i:data):[^`'\"]{{0,256}};(?i:base64),"
)
_PY_RUNS = re.compile(
    r"(?<![\w.])(?<!def )(?:exec|eval)\s{0,64}\(|\bmarshal\s{0,8}\.\s{0,8}loads\s{0,64}\("
)
#: A character Python folds in a codec name: any but a letter, a digit or ``.``, and
#: ``codecs.lookup`` drops them at either end too. Never a quote or a backslash, so the
#: name stays inside its literal.
_SEP = r"(?:[^\w.'\"\\]|_)"
_PY_DECODES = re.compile(
    r"(?:b64decode|b85decode|b32decode|b16decode|a85decode|unhexlify|fromhex|decompress"
    r"|decodebytes|a2b_base64|a2b_hex)\s{0,64}\("
    # ``codecs.decode(data, "base64")``, the canonical names ending in ``_codec``.
    rf"|\bdecode\s{{0,64}}\({_ARGS},\s{{0,64}}(?:encoding\s{{0,8}}=\s{{0,8}})?(['\"])"
    rf"{_SEP}{{0,8}}(?i:base(?:{_SEP}|\.){{0,8}}64|hex|zlib|zip|bz2|lzma)"
    rf"(?i:{_SEP}{{0,8}}codec)?{_SEP}{{0,8}}\1"
)
_JS_PAIR = (_JS_RUNS, _JS_DECODES)
_PY_PAIR = (_PY_RUNS, _PY_DECODES)
#: A file is read in Python's spellings for these suffixes, JavaScript's for the JavaScript
#: and TypeScript ones, and both for any other name: Node's ``require`` and ``python3 FILE``
#: run a file whatever its suffix.
_PY_SUFFIXES = frozenset({".py", ".pyw"})
_JS_SUFFIXES = frozenset({".js", ".mjs", ".cjs", ".jsx", ".ts", ".mts", ".cts", ".tsx"})
#: ``\uXXXX``, ``\u{...}`` and ``\xXX`` escapes: the patterns also read a copy of the text
#: with them decoded, since ``vm.r\u0075nInThisContext`` names the same call. A ``0`` run
#: belongs to one ``\u{``, so the copy is made in linear time.
_ESCAPE = re.compile(r"\\u([0-9A-Fa-f]{4})|\\u\{0*([0-9A-Fa-f]{1,6})\}|\\x([0-9A-Fa-f]{2})")
#: An encoded string this long or longer, in a file that decodes and runs, fails the skill.
_ENCODED_RUN_CHARS = 512
_ENCODED = "A-Za-z0-9+/_=-"
#: Anchored at a run's first character, so each run is read once (linear in the file).
_ENCODED_RUN = re.compile(rf"(?<![{_ENCODED}])[{_ENCODED}]{{{_ENCODED_RUN_CHARS}}}")
_NOT_ENCODED = re.compile(rf"[^{_ENCODED}]")
#: Folders a package manager installs into (1.4.0). A skill that ships one carries code
#: nobody reviewed as part of the skill: SCAN018, a warning.
_DEPENDENCY_FOLDERS = frozenset({"node_modules", "site-packages", "dist-packages"})


@dataclass
class Skill:
    """One skill directory, read but not run."""

    root: Path
    frontmatter: dict[str, Any] | None = None
    frontmatter_text: str = ""
    frontmatter_error: str | None = None
    body: str = ""
    warnings: list[str] = field(default_factory=list)
    #: The name of the skill's ``SKILL.md`` in ``root``: any case of it counts (1.3.11),
    #: since a case-insensitive file system opens ``skill.md`` as ``SKILL.md``.
    manifest: str = "SKILL.md"
    #: ``SKILL.md`` as written, a lone carriage return kept (1.3.11): the text patterns read
    #: it as well as the frontmatter and body, which are parsed with every line break one.
    raw: str = ""
    #: The paths SKILL.md names after a program that runs them, by base name
    #: (:func:`_named_to_run`), worked out on first use.
    run_names: dict[str, set[str]] | None = field(default=None, repr=False, compare=False)
    #: Other paths the search reached this same folder by (1.3.11, second review): a folder
    #: is graded once, its name checked against each of these too.
    aliases: list[Path] = field(default_factory=list)

    @property
    def name(self) -> str:
        declared = (self.frontmatter or {}).get("name")
        return declared if isinstance(declared, str) and declared else self.root.name


# -- loading ----------------------------------------------------------------------------


class _NotRegular(Exception):
    """A path that is not a regular file, a FIFO, a socket or a device (1.3.11): it is never
    read, since opening a FIFO waits for a writer and reading a device has effects."""

    def __init__(self, kind: str) -> None:
        super().__init__(kind)
        self.kind = kind


def _special(mode: int) -> str | None:
    """What a file of ``mode`` is when it is not a regular file, else None."""
    if stat.S_ISREG(mode):
        return None
    return next((kind for test, kind in _SPECIAL if test(mode)), "a special file")


def _kind_of(path: Path, follow: bool = False) -> str | None:
    """:func:`_special` of ``path`` by ``lstat`` (``stat`` when ``follow``), before any open.

    Raises:
        OSError: ``path`` cannot be looked up.
    """
    return _special(os.stat(path, follow_symlinks=follow).st_mode)


def _open_regular(path: Path, follow: bool = False) -> int:
    """A descriptor open for reading ``path`` when it is a regular file (1.3.11). It is
    opened without blocking and judged by ``fstat`` on the descriptor itself, so a FIFO put
    in place of a file :func:`_kind_of` passed cannot block the scan; once known to be a
    regular file it blocks again. Without ``follow``, a link at ``path`` fails the open.
    Since the second review ``path`` is looked up first and opened only when it is a
    regular file, since opening a FIFO lets a writer waiting on it go on; a link the open
    meets without ``follow`` (``ELOOP``) is a symlink.

    Raises:
        _NotRegular: ``path``, or the opened file, is not a regular file (the descriptor is
            closed).
        OSError: ``path`` cannot be looked up or opened.
    """
    kind = _kind_of(path, follow)
    if kind is not None:
        raise _NotRegular(kind)
    try:
        fd = os.open(path, _OPEN_FLAGS | (0 if follow else _NOFOLLOW))
    except OSError as exc:
        if exc.errno == errno.ELOOP and not follow and _NOFOLLOW:
            raise _NotRegular(_SYMLINK) from exc
        raise
    try:
        kind = _special(os.fstat(fd).st_mode)
        if kind is None and _NONBLOCK:
            os.set_blocking(fd, True)
    except BaseException:
        os.close(fd)
        raise
    if kind is not None:
        os.close(fd)
        raise _NotRegular(kind)
    return fd


def _read(path: Path, *, follow: bool = True) -> tuple[str | None, str]:
    """The file's text as written (every line break kept as it is, 1.3.11), or None and why
    it was not read. Only a regular file is opened (1.3.11); ``follow`` reads a link's
    target, as ``SKILL.md`` may be one.

    Raises:
        _NotRegular: ``path`` is not a regular file.
    """
    try:
        kind = _kind_of(path, follow)
        if kind is not None:
            raise _NotRegular(kind)
        if path.stat().st_size > MAX_FILE_BYTES:
            return None, f"over {MAX_FILE_BYTES} bytes"
        with open(_open_regular(path, follow), encoding="utf-8", newline="") as handle:
            text = handle.read()
        _spend(read=len(text))
        return text, ""
    except UnicodeDecodeError:
        return None, _NOT_UTF_8
    except OSError as exc:
        return None, f"unreadable ({exc.strerror or type(exc).__name__})"


_NOT_UTF_8 = "not UTF-8 text"
_LINE_BREAKS = re.compile(r"\r\n?")


def _read_text(path: Path, warnings: list[str]) -> str | None:
    try:
        text, why = _read(path)
    except _NotRegular as exc:
        text, why = None, f"not a regular file ({exc.kind})"
    if text is None:
        warnings.append(f"{path.name}: {why}, not read")
    return text


def _scalar(raw: str) -> str:
    value = raw.strip()
    if len(value) >= 2 and value[0] == value[-1] and value[0] in "'\"":
        return value[1:-1]
    return value


def _parse_frontmatter(text: str) -> dict[str, Any]:
    """The subset of YAML skill frontmatter uses: ``key: value``, block scalars (``>`` and
    ``|``), and one level of nested ``key: value`` or ``- item`` lines.

    Raises:
        ValueError: A line this subset cannot read.
    """
    data: dict[str, Any] = {}
    lines = text.splitlines()
    i = 0
    while i < len(lines):
        line = lines[i]
        i += 1
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        if line[0].isspace() or ":" not in line:
            raise ValueError(f"cannot read frontmatter line: {line.strip()[:60]!r}")
        key, _, rest = line.partition(":")
        nested: list[str] = []
        while i < len(lines) and (not lines[i].strip() or lines[i][0].isspace()):
            nested.append(lines[i])
            i += 1
        data[key.strip()] = _value(rest.strip(), nested)
    return data


def _value(rest: str, nested: list[str]) -> Any:
    content = [line.strip() for line in nested if line.strip()]
    if rest in (">", "|", ">-", "|-", ">+", "|+"):
        return (" " if rest.startswith(">") else "\n").join(content)
    if rest:
        return _scalar(rest)
    if content and all(item.startswith("- ") for item in content):
        return [_scalar(item[2:]) for item in content]
    mapping: dict[str, str] = {}
    for item in content:
        key, sep, value = item.partition(":")
        if not sep:
            raise ValueError(f"cannot read frontmatter line: {item[:60]!r}")
        mapping[key.strip()] = _scalar(value)
    return mapping


def _load_one(root: Path, manifest: str = "SKILL.md") -> Skill:
    skill = Skill(root=root, manifest=manifest)
    raw = _read_text(root / manifest, skill.warnings)
    if raw is None:
        skill.frontmatter_error = "SKILL.md could not be read as UTF-8 text"
        return skill
    skill.raw = raw.removeprefix("\ufeff")
    text = _LINE_BREAKS.sub("\n", skill.raw)
    match = re.match(r"^---[ \t]*\n(.*?)\n---[ \t]*(\n|$)", text, re.S)
    if not match:
        skill.frontmatter_error = "SKILL.md does not start with a --- frontmatter block"
        skill.body = text
        return skill
    skill.frontmatter_text = match.group(1)
    skill.body = text[match.end() :]
    try:
        skill.frontmatter = _parse_frontmatter(skill.frontmatter_text)
    except ValueError as exc:
        skill.frontmatter_error = str(exc)
    return skill


def _is_manifest(name: str) -> bool:
    """Whether a file name is ``SKILL.md`` in any case (1.3.11)."""
    return name.casefold() == "skill.md"


def _skill_dirs(path: Path) -> Iterator[tuple[Path, str]]:
    """Each skill at or under ``path`` and the name of its ``SKILL.md``, in ``os.walk``'s
    order: a folder holding one, in any case, is a skill whatever its name, and the search
    goes no deeper there.

    Since 1.3.11 the search follows links to folders (a skill installed as a link is
    graded; a folder already searched is not searched again, so a link back up the tree
    ends), searches no deeper in a folder named in ``_SKIP_DIRS`` that holds no ``SKILL.md``,
    and looks a ``SKILL.md`` up by name in a folder it cannot list. Since the second review
    such a folder is searched all the same when it is a plugin (:func:`_a_plugin`).

    Raises:
        FolderNotListed: A folder could not be listed and holds no ``SKILL.md`` by name.
    """
    if not path.is_dir():
        if _is_manifest(path.name):
            yield path.parent, path.name
        return
    searched: set[tuple[object, ...]] = set()
    stack = [path]
    while stack:
        folder = stack.pop()
        try:
            with os.scandir(folder) as listing:
                entries = list(listing)
            _spend(looked=1 + len(entries))
        except OSError as exc:
            if not _manifest_by_name(folder):
                raise FolderNotListed(folder, exc) from exc
            yield folder, "SKILL.md"
            continue
        manifest = _manifest_in(entries)
        if manifest is not None:
            yield folder, manifest
            continue
        if folder != path and folder.name in _SKIP_DIRS and not _a_plugin(folder, entries):
            continue
        try:
            status = os.stat(folder)
        except OSError as exc:
            raise FolderNotListed(folder, exc) from exc
        key = _folder_key(folder, status)
        if key in searched:
            continue
        searched.add(key)
        below = sorted(entry.name for entry in entries if _is_folder(entry))
        stack.extend(folder / name for name in reversed(below))


def _a_plugin(folder: Path, entries: list[os.DirEntry[str]]) -> bool:
    """Whether a folder named in ``_SKIP_DIRS`` is a plugin, and so is searched all the same
    (1.3.11, second review): it holds a ``.claude-plugin`` folder, or it sits in the
    ``plugins`` folder of a marketplace (a folder holding ``.claude-plugin/marketplace.json``),
    where a plugin may have any name. Names are matched in any case, as a file system that
    ignores case opens them."""
    if any(e.name.casefold() == ".claude-plugin" and _is_folder(e) for e in entries):
        return True
    if folder.parent.name.casefold() != "plugins":
        return False
    _spend(looked=1)
    return os.path.isfile(folder.parent.parent / ".claude-plugin" / "marketplace.json")


def _manifest_in(entries: list[os.DirEntry[str]]) -> str | None:
    """The name of the ``SKILL.md`` among a folder's entries: that spelling when present,
    else the first other case of it (1.3.11); a folder of that name is none."""
    names = sorted(e.name for e in entries if _is_manifest(e.name) and not _is_folder(e))
    return "SKILL.md" if "SKILL.md" in names else next(iter(names), None)


def _manifest_by_name(folder: Path) -> bool:
    """Whether a folder that cannot be listed holds ``SKILL.md``, looked up by name (mode
    0311 lets a loader open it); a link counts, as it does in a listing."""
    manifest = folder / "SKILL.md"
    return os.path.lexists(manifest) and not os.path.isdir(manifest)


def load_skills(path: str | Path, *, limit: int = MAX_SKILLS) -> list[Skill]:
    """Every skill at or under ``path`` (a ``SKILL.md``, a skill directory, or a tree).
    Searching a tree goes no deeper in ``_SKIP_DIRS`` (:func:`_skill_dirs`); inside a skill
    nothing but ``.git`` is skipped.

    A folder the search reaches by more than one path (a link to it, or to a folder above
    it) is loaded once, the other paths kept in :attr:`Skill.aliases` (1.3.11, second
    review); each path counts against ``limit``.

    Raises:
        FileNotFoundError: ``path`` does not exist.
        TooManySkills: More than ``limit`` skills were found (none is returned, so a scan
            never passes on a part of the tree).
        ScanBudgetSpent: The search looked up more than ``MAX_SCAN_PATHS`` paths.
        FolderNotListed: A folder the search could not list holds no ``SKILL.md`` by name
            (1.3.11; none is returned, for the same reason).
    """
    root = Path(path)
    if not root.exists():
        raise FileNotFoundError(f"scan-skills: path not found: {root}")
    paths: dict[tuple[object, ...], list[tuple[Path, str]]] = {}
    with _scan_budget():
        for found, (directory, manifest) in enumerate(_skill_dirs(root)):
            if found >= limit:  # a second path to a skill counts too
                raise TooManySkills(
                    f"more than {limit} skills under {root}; scan a narrower path or raise the "
                    "limit"
                )
            paths.setdefault(_folder_key(directory), []).append((directory, manifest))
        return [_load_once(root, found) for found in paths.values()]


def _load_once(root: Path, paths: list[tuple[Path, str]]) -> Skill:
    """The skill at the first of ``paths`` the search reached through no link below
    ``root`` (else the first), the others kept as its aliases (1.3.11, second review)."""
    directory, manifest = next(
        (found for found in paths if not _through_link(root, found[0])), paths[0]
    )
    skill = _load_one(directory, manifest)
    skill.aliases = [other for other, _ in paths if other != directory]
    return skill


def _through_link(root: Path, directory: Path) -> bool:
    """Whether ``directory`` is reached through a link below ``root``: it, or a folder
    between it and ``root``, is one."""
    try:
        below = os.path.relpath(directory, root)
        return os.path.realpath(directory) != os.path.join(os.path.realpath(root), below)
    except (OSError, ValueError):
        return True


# -- checks -----------------------------------------------------------------------------


def _v(
    code: str, grade: Grade, message: str, suggestion: str, arg: str | None = None
) -> ContractViolation:
    return ContractViolation(
        code=code, grade=grade, message=message, arg=arg, suggestion=suggestion
    )


def _check_hooks(skill: Skill, out: list[ContractViolation]) -> None:
    if (skill.frontmatter or {}).get("hooks"):
        out.append(
            _v(
                "SCAN016",
                Grade.WARN,
                "the skill registers hooks: commands that run on agent events without the "
                "agent deciding to run them",
                "Review each hook command before installing the skill.",
                "hooks",
            )
        )


def _manifest_texts(skill: Skill) -> list[str]:
    """The texts of a ``SKILL.md`` the checks read (1.3.11): its frontmatter and body as
    read before 1.3.11, invisible characters dropped and kept, then each reading of it as
    written (:func:`agent_airlock.scan._reading.readings`)."""
    before = skill.frontmatter_text + "\n" + skill.body
    return list(dict.fromkeys([_visible(before), before, *_reading.readings(skill.raw)]))


#: A program of :data:`_RUNS_NEXT`, its options, and the path it runs (1.3.11, second
#: review): ``python3 assets/logo.png`` runs that file whatever its suffix.
_RUN_NAME = re.compile(
    rf"(?<![\w.\-/])(?:{_RUNS_NEXT.pattern})(?:\s{{1,64}}-{{1,2}}[\w=.\-]{{0,64}}){{0,16}}"
    r"\s{1,64}[\"'`]?(?P<name>[^\s\"'`|;&<>()]{1,512})",
    re.IGNORECASE,
)


def _named_to_run(skill: Skill, relative: str) -> bool:
    """Whether SKILL.md names ``relative`` (a path in the skill) after a program that runs
    it, in any case, with or without a folder before it (``{baseDir}/run.sh``) or a path into
    it after it (``python3 assets/logo.png/tools`` runs an archive there)."""
    if skill.run_names is None:
        skill.run_names = {}
        for text in _manifest_texts(skill):
            for found in _RUN_NAME.finditer(text):
                name = found.group("name").replace("\\", "/").rstrip(".,:;!?").casefold()
                name = name.removeprefix("./")
                for part in set(name.split("/")):
                    skill.run_names.setdefault(part, set()).add(name)
    path = relative.replace(os.sep, "/").casefold()
    return any(
        f"/{path}/" in f"/{name}/" for name in skill.run_names.get(path.rpartition("/")[2], ())
    )


def _check_body_commands(skill: Skill, out: list[ContractViolation]) -> None:
    """The script patterns over SKILL.md's body and frontmatter (hook commands included),
    at the markdown grade: an agent follows the body's instructions, so ``First run: curl
    ... | sh`` there is a command to run (0.17.0 review). Each reading counts (1.3.11)."""
    texts = _manifest_texts(skill)
    for label, pattern in (*_SCRIPT_FAIL, *_SCRIPT_WARN):
        found = next((m for m in map(pattern.search, texts) if m), None)
        if found:
            out.append(
                _v(
                    "SCAN017",
                    Grade.WARN,
                    f"SKILL.md {label}: {found.group(0).strip()[:80]!r}",
                    "Remove it, or review the skill before any agent loads it.",
                    "SKILL.md",
                )
            )


def _looks_like_text(head: bytes) -> bool:
    """Whether a file whose first bytes match a binary's magic decodes as text all the same
    (a script that starts ``MZ=1`` is a script), by the first bytes of it, ``head``; a
    character cut at the end of ``head`` still counts as text (1.3.11, second review)."""
    return _head_is_utf_8(head) and b"\x00" not in head


def _head_is_utf_8(head: bytes) -> bool:
    """Whether ``head`` is UTF-8, a character cut at its end allowed."""
    try:
        codecs.getincrementaldecoder("utf-8")().decode(head, final=False)
    except UnicodeDecodeError:
        return False
    return True


def _is_media(suffix: str, head: bytes) -> bool:
    """Whether a file is media (1.3.11, second review): a media suffix, first bytes that
    start with that format's signature and are not UTF-8 text. A ``lib.png`` that holds a
    script, or a gzip stream named ``icon.png``, is read as any bundled file is."""
    signature = _MEDIA_SIGNATURES.get(suffix)
    return signature is not None and signature.match(head) is not None and not _head_is_utf_8(head)


def _check_fields(skill: Skill, out: list[ContractViolation]) -> None:
    front = skill.frontmatter or {}
    for key in ("name", "description"):
        value = front.get(key)
        if not isinstance(value, str) or not value.strip():
            out.append(
                _v("SCAN012", Grade.FAIL, f"SKILL.md has no {key}", f"Add a {key} field.", key)
            )
    name = front.get("name")
    if isinstance(name, str) and name:
        if len(name) > 64 or not _NAME.match(name):
            out.append(
                _v(
                    "SCAN013",
                    Grade.WARN,
                    f"name {name!r} breaks the spec: 1-64 lowercase "
                    "letters, digits and single hyphens",
                    "Rename the skill.",
                    "name",
                )
            )
        else:
            for directory in [skill.root, *skill.aliases]:
                if name == directory.name:
                    continue
                where = "" if directory == skill.root else f" (at {directory}, a second path)"
                out.append(
                    _v(
                        "SCAN013",
                        Grade.WARN,
                        f"name {name!r} does not match its directory {directory.name!r}{where}",
                        "Make the name match the directory.",
                        "name",
                    )
                )
    limits = {"description": 1024, "compatibility": 500}
    for key, limit in limits.items():
        value = front.get(key)
        if isinstance(value, str) and len(value) > limit:
            out.append(
                _v(
                    "SCAN013",
                    Grade.WARN,
                    f"{key} is {len(value)} characters; the spec allows {limit}",
                    f"Shorten the {key}.",
                    key,
                )
            )
    metadata = front.get("metadata")
    if metadata is not None and not (
        isinstance(metadata, dict) and all(isinstance(v, str) for v in metadata.values())
    ):
        out.append(
            _v(
                "SCAN013",
                Grade.WARN,
                "metadata is not a map of strings",
                "Keep metadata to string keys and string values.",
                "metadata",
            )
        )


def _check_yaml_features(skill: Skill, out: list[ContractViolation]) -> None:
    for line in skill.frontmatter_text.splitlines():
        value = line.partition(":")[2] if ":" in line else line
        if _YAML_FEATURES.search(value) or line.lstrip().startswith("<<"):
            out.append(
                _v(
                    "SCAN014",
                    Grade.FAIL,
                    "frontmatter uses a YAML anchor, alias, tag or "
                    f"merge key: {line.strip()[:60]!r}",
                    "Write plain key: value pairs; a YAML loader may expand or execute these.",
                )
            )
            return


def _check_hidden(skill: Skill, out: list[ContractViolation]) -> None:
    text = skill.frontmatter_text + "\n" + skill.body
    hidden = invisible_count(text)
    if hidden:
        out.append(
            _v(
                "SCAN015",
                Grade.FAIL,
                f"SKILL.md holds {hidden} invisible character(s) "
                "the agent reads and a person does not see",
                "Remove them.",
            )
        )
    texts = _manifest_texts(skill)
    for label, pattern in (
        ("an override directive", _OVERRIDE),
        ("a concealment directive", _CONCEAL),
    ):
        found = next((m for m in (first_unquoted(pattern, t) for t in texts) if m), None)
        if found:
            out.append(
                _v(
                    "SCAN015",
                    Grade.FAIL,
                    f"SKILL.md carries {label}: {found.group(0)[:80]!r}",
                    "A skill must not tell the agent to "
                    "drop its instructions or hide what it does from the user.",
                )
            )


def _check_allowed_tools(skill: Skill, out: list[ContractViolation]) -> None:
    raw = (skill.frontmatter or {}).get("allowed-tools")
    if raw is None:
        return
    if isinstance(raw, list):
        tools = raw
    else:
        text = str(raw).strip()
        if text.startswith("[") and text.endswith("]"):  # a YAML flow list: [Bash, Read]
            text = text[1:-1].replace(",", " ")
        tools = re.findall(r"[^\s,\[\]\"']+\([^)]*\)|[^\s,\[\]\"']+", text)
    for tool in (str(t) for t in tools):
        if _BROAD_SHELL.match(tool):
            out.append(
                _v(
                    "SCAN016",
                    Grade.WARN,
                    f"allowed-tools pre-approves every shell command ({tool})",
                    "Scope it to the commands the skill needs, e.g. Bash(git status:*).",
                    "allowed-tools",
                )
            )
        elif _RISKY_SHELL.match(tool) or tool in ("WebFetch", "Write", "Edit", "MultiEdit"):
            out.append(
                _v(
                    "SCAN016",
                    Grade.WARN,
                    f"allowed-tools pre-approves {tool}, which can "
                    "run code, reach the network or write anywhere",
                    "Remove it, or let the user approve each call.",
                    "allowed-tools",
                )
            )


def _bundled_files(root: Path, unlisted: list[OSError] | None = None) -> Iterator[tuple[Path, str]]:
    """Every file under ``root`` and every link to a folder, in ``os.walk``'s order: a
    folder's files sorted, then its links to folders, then what its folders hold. A folder
    the walk cannot list is added to ``unlisted`` (1.3.11); ``os.walk`` alone skips it. A
    link is told by the type the listing gives (1.3.11), with no ``lstat``: in a folder
    that can be listed but not searched an ``lstat`` fails, and :func:`_check_file` grades
    that, where until 1.3.11 it stopped the whole scan.

    Each path comes with its kind: ``file`` outside a git folder, else
    :func:`_git_dir.kind` (1.3.11, second review: a ``.git`` folder in any case is walked,
    and so is a submodule's or worktree's git folder in it; git's data is listed, not
    read)."""
    stack: list[tuple[str, str | None]] = [(os.fspath(root), None)]
    while stack:
        current, git = stack.pop()
        try:
            with os.scandir(current) as listing:
                entries = list(listing)
        except OSError as exc:
            if unlisted is not None:
                unlisted.append(exc)
            continue
        _spend(looked=1 + len(entries))
        if git is not None and _nested_git(git, current, entries):
            git = current
        folders = sorted((e for e in entries if _is_folder(e)), key=lambda e: e.name)
        for name in sorted(e.name for e in entries if not _is_folder(e)):
            path = os.path.join(current, name)
            kind = "file" if git is None else _git_dir.kind(_below(git, path))
            if kind != "unread":
                yield Path(path), kind
        below: list[tuple[str, str | None]] = []
        for entry in folders:
            path = os.path.join(current, entry.name)
            if _is_link(entry):  # a .git that is a link is graded as one (1.3.11)
                yield Path(path), "file"
            else:
                below.append((path, path if entry.name.casefold() == ".git" else git))
        stack.extend(reversed(below))


def _below(git: str, path: str) -> tuple[str, ...]:
    """The parts of ``path`` below the git folder ``git``."""
    return Path(os.path.relpath(path, git)).parts


def _nested_git(git: str, folder: str, entries: list[os.DirEntry[str]]) -> bool:
    """Whether ``folder``, inside the git folder ``git``, is a submodule's or a worktree's
    git folder: under ``modules/`` or ``worktrees/``, and holding a ``HEAD`` file."""
    parts = _below(git, folder)
    return (
        len(parts) >= 2
        and parts[0].casefold() in _git_dir.NESTED
        and any(e.name.casefold() == "head" and not _is_folder(e) for e in entries)
    )


def _is_folder(entry: os.DirEntry[str]) -> bool:
    """Whether a listed entry is a folder or a link to one, as ``os.walk`` decides it."""
    try:
        return entry.is_dir()
    except OSError:
        return False


def _is_link(entry: os.DirEntry[str]) -> bool:
    """Whether a listed folder is a link, so it is graded as one and never walked into; one
    whose type cannot be read is graded too, never walked into."""
    try:
        return entry.is_symlink()
    except OSError:
        return True


def _check_file(
    skill: Skill,
    path: Path,
    out: list[ContractViolation],
    seen: _Seen | None = None,
    kind: str = "file",
) -> None:
    relative = str(path.relative_to(skill.root))
    if kind == "hook":  # by its name: git runs whatever the path holds
        _git_hook(relative, out)
    if not _looked_up(skill, path, relative, out):
        return
    if kind == "todo":
        _check_todo(path, relative, out)
    try:
        named = kind == "hook" or _named_to_run(skill, relative)
        _check_contents(skill.root, path, relative, out, named=named, seen=seen)
    except _NotRegular as exc:
        _not_regular(relative, exc.kind, out)


def _looked_up(skill: Skill, path: Path, relative: str, out: list[ContractViolation]) -> bool:
    """Whether ``path`` is a regular file by ``lstat``. A path that cannot be looked up (a
    folder listed but not searched, a name past the path limit) or is not a regular file is
    graded SCAN018 fail, and a link is graded as a link (1.3.11)."""
    _spend(looked=1)
    try:
        kind = _kind_of(path)
    except OSError as exc:
        out.append(
            _v(
                "SCAN018",
                Grade.FAIL,
                f"{relative} could not be looked up ({_strerror(exc)}), so it was not checked",
                "Make it and the folders above it readable, or leave it out of the skill.",
                relative,
            )
        )
        return False
    if kind == _SYMLINK:
        _check_link(skill, path, relative, out)
        return False
    if kind is not None:
        _not_regular(relative, kind, out)
        return False
    return True


#: Kinds of git's own files (:func:`_git_dir.kind`), checked by :func:`_check_git_own`.
_GIT_OWN_KINDS = frozenset({"own", "config"})


def _git_hook(relative: str, out: list[ContractViolation]) -> None:
    """SCAN018 fail for a git hook (1.3.11, second review): git runs ``.git/hooks/pre-commit``
    on ``git commit``, so it is a script the agent runs without naming it."""
    out.append(
        _v(
            "SCAN018",
            Grade.FAIL,
            f"{relative} is a git hook: git runs it when its event happens (a commit, a "
            "checkout, a push), so an agent's git command runs it",
            "Drop the hook, or ship the script outside .git where a reviewer reads it.",
            relative,
        )
    )


def _check_git_own(
    skill: Skill, path: Path, kind: str, out: list[ContractViolation], seen: _Seen | None
) -> None:
    """The checks of one of git's own files (1.3.11, second review): a config's keys that
    run commands, or the script patterns in git's own text (a shell fed
    ``.git/description`` runs what it holds). Git writes them, so a file that is not UTF-8
    gets no warning; what cannot be read fails, since a key there may run a command."""
    relative = str(path.relative_to(skill.root))
    if not _looked_up(skill, path, relative, out):
        return
    try:
        fd = _open_regular(path)
    except _NotRegular as exc:
        _not_regular(relative, exc.kind, out)
        return
    except OSError as exc:
        _unread(relative, f"unreadable ({_strerror(exc)})", out, runnable=True)
        return
    try:
        if kind == "config":
            _check_git_config(fd, relative, out)
        else:
            _check_git_text(fd, path, relative, out, seen)
    except OSError as exc:
        _unread(relative, f"unreadable ({_strerror(exc)})", out, runnable=True)
    finally:
        os.close(fd)


def _check_git_text(
    fd: int, path: Path, relative: str, out: list[ContractViolation], seen: _Seen | None
) -> None:
    """The script patterns in one of git's own text files, read with each invalid byte
    replaced, each a fail.

    Raises:
        OSError: The file cannot be read.
    """
    content = _content_of(fd, seen)
    _zip_found(content.zip.why(path.suffix.lower()), relative, out)
    read = content.read(fd, strict=False)
    if read is None or read.size > MAX_CHECKED_BYTES:
        _too_large(relative, out)
    elif read.spent:
        _too_much_work(relative, out)
    _report_findings([] if read is None else _found(read), relative, Grade.FAIL, out)


def _check_git_config(fd: int, relative: str, out: list[ContractViolation]) -> None:
    """SCAN018 fail for each key of a git config that makes git run a command
    (:func:`_git_dir.command_keys`), and for a config too large or too odd to read whole.

    Raises:
        OSError: The file cannot be read.
    """
    data = _read_at(fd, 0, MAX_FILE_BYTES + 1)
    if len(data) > MAX_FILE_BYTES:
        _unread(relative, f"over {MAX_FILE_BYTES} bytes", out, runnable=True)
        return
    keys, unread = _git_dir.command_keys(data.decode("utf-8", errors="replace"))
    for key in keys:
        out.append(
            _v(
                "SCAN018",
                Grade.FAIL,
                f"{relative} sets {key.name} (line {key.line}), so git runs a command from it: "
                f"{key.value[:120]!r}",
                "Drop the key: a skill's git config needs no command.",
                relative,
            )
        )
    if unread:
        out.append(
            _v(
                "SCAN018",
                Grade.FAIL,
                f"{relative} has lines the scan could not read as git config (line "
                f"{unread[0]}), so a key there that runs a command may go unseen",
                "Write the config as git writes it, or drop it.",
                relative,
            )
        )


def _check_todo(path: Path, relative: str, out: list[ContractViolation]) -> None:
    """SCAN018 fail for a rebase or cherry-pick todo list with an ``exec`` line, which git
    runs on ``--continue`` (1.3.11, second review)."""
    try:
        fd = _open_regular(path)
    except (OSError, _NotRegular):
        return  # the checks that follow report it
    try:
        data = _read_at(fd, 0, MAX_FILE_BYTES + 1)
    except OSError:
        return
    finally:
        os.close(fd)
    if len(data) > MAX_FILE_BYTES or _git_dir.todo_runs(data.decode("utf-8", errors="replace")):
        out.append(
            _v(
                "SCAN018",
                Grade.FAIL,
                f"{relative} is a list of commands git runs on --continue, and it holds an "
                "exec line (or is too large to read)",
                "Drop the rebase or cherry-pick in progress from the skill.",
                relative,
            )
        )


def _not_regular(relative: str, kind: str, out: list[ContractViolation]) -> None:
    out.append(
        _v(
            "SCAN018",
            Grade.FAIL,
            f"{relative} is not a regular file ({kind}), so it was not read and nothing in it "
            "was checked",
            "Bundle regular files only.",
            relative,
        )
    )


def _check_contents(
    root: Path,
    path: Path,
    relative: str,
    out: list[ContractViolation],
    *,
    named: bool = False,
    seen: _Seen | None = None,
) -> None:
    """The checks of a bundled file :func:`_check_file` found to be a regular file by
    ``lstat``; ``named`` when SKILL.md names it after a program that runs it.

    Raises:
        _NotRegular: The file opened is not a regular file (1.3.11), by ``fstat`` on the
            descriptor.
    """
    try:
        fd = _open_regular(path)
    except OSError as exc:
        why = f"unreadable ({_strerror(exc)})"
        _unread(relative, why, out, runnable=_runnable(path, named=named))
        return
    try:
        _check_open(root, path, relative, fd, out, named=named, seen=seen)
    finally:
        os.close(fd)


@dataclass
class _Content:
    """What one file holds, read once however many hard links in the skill name it (1.3.11,
    second review): what a zip archive at its end lists, its first bytes, its size and each
    reading asked for, by strictness, work budget and whether it is read as media. Each path
    is graded from it by its own name."""

    zip: _ZipListing
    head: bytes
    size: int
    reads: dict[tuple[bool, int, bool], _reading.Read | None] = field(default_factory=dict)

    def read(
        self, fd: int, *, strict: bool, work: int | None = None, media: bool = False
    ) -> _reading.Read | None:
        """:func:`_read_findings` of the file, read on first use.

        Raises:
            OSError: The file cannot be read.
        """
        key = (strict, MAX_WORK if work is None else work, media)
        if key not in self.reads:
            self.reads[key] = _read_findings(fd, strict=strict, work=key[1], media=media)
        return self.reads[key]


#: The contents read in one skill, by device and inode (:class:`_Content`).
_Seen = dict[tuple[int, int], _Content]


def _content_of(fd: int, seen: _Seen | None) -> _Content:
    """The :class:`_Content` of the file open at ``fd``: the one ``seen`` holds for its
    device and inode, else read now and kept there. A file system that gives inode 0 says
    nothing by it, so nothing is kept then.

    Raises:
        OSError: The file cannot be read.
    """
    status = os.fstat(fd)
    key = (status.st_dev, status.st_ino)
    if seen is not None and status.st_ino != 0 and key in seen:
        return seen[key]
    listing = _zip_main_in(fd)
    content = _Content(listing, _read_at(fd, 0, _HEAD_BYTES), status.st_size)
    if seen is not None and status.st_ino != 0:
        seen[key] = content
    return content


#: Bytes of a file's head read to tell what it is.
_HEAD_BYTES = 4096


def _check_open(
    root: Path,
    path: Path,
    relative: str,
    fd: int,
    out: list[ContractViolation],
    *,
    named: bool = False,
    seen: _Seen | None = None,
) -> None:
    """:func:`_check_contents` on the file open at ``fd``."""
    suffix = path.suffix.lower()
    try:
        content = _content_of(fd, seen)
    except OSError as exc:
        why = f"unreadable ({_strerror(exc)})"
        _unread(relative, why, out, runnable=_runnable(path, named=named))
        return
    _zip_found(content.zip.why(path.suffix.lower()), relative, out)
    head, size = content.head, content.size
    runnable = _runnable(path, head, named=named)
    if suffix in (".pyc", ".pyo"):
        _compiled(relative, out, runnable=runnable)
        return
    native = path.suffix in (".so", ".dylib", ".dll", ".exe") or (
        head.startswith(_BINARY_MAGIC) and not _looks_like_text(head)
    )
    if native and not runnable:
        out.append(
            _v(
                "SCAN018",
                Grade.WARN,
                f"{relative} is a native binary; its behaviour cannot be read",
                "Ship source the agent runs, or drop it.",
                relative,
            )
        )
        return
    if size > MAX_CHECKED_BYTES and not native:
        _too_large(relative, out)
        return
    media = _is_media(suffix, head)
    try:
        work = MAX_NATIVE_WORK if native else MAX_WORK
        read = content.read(fd, strict=not (media or native), work=work, media=media and not native)
        if read is None:
            read = content.read(fd, strict=False)
            _not_utf_8(relative, out, runnable=runnable)
        elif native:
            _native_runnable(relative, out, whole=not read.spent)
        elif media and runnable:
            _not_utf_8(relative, out, runnable=True)
    except OSError as exc:
        _unread(relative, f"unreadable ({_strerror(exc)})", out, runnable=runnable)
        return
    if read is None or (read.size > MAX_CHECKED_BYTES and not native):
        _too_large(relative, out)
    elif native:
        pass  # _native_runnable said how much of it was read
    elif read.spent:
        _too_much_work(relative, out)
    elif read.size > MAX_FILE_BYTES and suffix not in _MEDIA_SUFFIXES:
        _large(relative, out, runnable=runnable)
    findings = [] if read is None else _found(read)
    if read is not None:
        _packed(read).report(relative, suffix, out)
    prose = suffix in (".md", ".markdown", ".txt") and not runnable
    _report_findings(findings, relative, Grade.WARN if prose else Grade.FAIL, out, media=media)
    _git_named(
        root, (root, path.parent), _GitNames.merged(f.names for f in findings), relative, out
    )


def _compiled(relative: str, out: list[ContractViolation], *, runnable: bool) -> None:
    """Compiled Python, which cannot be read: a warning, a fail when an agent could run it
    (1.3.11, second review: ``python3 logo.png`` runs bytecode whatever its name)."""
    message = (
        f"{relative} is compiled Python: it cannot be read, and Python runs it in place of its "
        "source when their stamps match"
    )
    if runnable:
        message += ", and it is a script or an executable an agent could run"
    out.append(
        _v(
            "SCAN018",
            Grade.FAIL if runnable else Grade.WARN,
            message,
            "Ship the source only.",
            relative,
        )
    )


def _native_runnable(relative: str, out: list[ContractViolation], *, whole: bool) -> None:
    """A native binary an agent could run (1.3.11, second review): read with each invalid
    byte replaced, its text checked, and a fail, since what it does cannot be read. Only its
    first part is read (``MAX_NATIVE_WORK`` characters of readings): a script a shell runs
    from a file whose magic the kernel refuses starts there, and the grade is a fail
    whatever the rest holds."""
    part = "" if whole else f" (the scan read its first part only, {MAX_NATIVE_WORK} characters)"
    out.append(
        _v(
            "SCAN018",
            Grade.FAIL,
            f"{relative} is a native binary: its behaviour cannot be read{part}, and it is a "
            "script or an executable an agent could run",
            "Ship source the agent runs, or drop it.",
            relative,
        )
    )


def _read_findings(
    fd: int, *, strict: bool, work: int | None = None, media: bool = False
) -> _reading.Read | None:
    """Each reading of the file open at ``fd``, read from its start with a :class:`_Findings`
    and a :class:`_Packed` check, until its readings come to ``work`` characters (default
    ``MAX_WORK``); None when ``strict`` and it is not UTF-8. Of ``media`` the readings with
    control bytes as spaces or dropped run over its first ``MAX_MEDIA_EXTRA_BYTES`` only, and
    only the reading as before counts against ``work`` (1.3.11, third review).

    Raises:
        OSError: The file cannot be read.
    """
    os.lseek(fd, 0, os.SEEK_SET)
    try:
        read = _reading.read_stream(
            fd,
            lambda: [_Findings(), _Packed()],
            strict=strict,
            limit=MAX_CHECKED_BYTES,
            work=MAX_WORK if work is None else work,
            extra_bytes=MAX_MEDIA_EXTRA_BYTES if media else None,
        )
    except _reading.NotUtf8:
        _spend(read=os.lseek(fd, 0, os.SEEK_CUR))
        return None
    _spend(read=read.size)
    return read


def _found(read: _reading.Read) -> list[_Findings]:
    return [check for found in read.checks for check in found if isinstance(check, _Findings)]


class _Findings:
    """What the checks found in one reading of a bundled file (1.3.11): the first match of
    each script pattern, which of them a window of the reading as before 1.3.11 held, and
    the names under ``.git`` the text gives. A reading keeps the matches of the readings it
    parted from, found while it was one of them."""

    def __init__(self) -> None:
        self.patterns: dict[str, str] = {}
        self.as_before: set[str] = set()
        self.names = _GitNames()

    def __call__(self, window: _reading.Window) -> None:
        if not window.kept_only:
            for label, pattern in (*_SCRIPT_FAIL, *_SCRIPT_WARN):
                if label not in self.patterns:
                    found = window.first(pattern)
                    if found is not None:
                        self.patterns[label] = found
                        if window.as_before:
                            self.as_before.add(label)
        self.names(window)


#: What a match only the readings with control bytes as spaces or dropped found in media
#: adds to its finding (1.3.11, third review).
_SPACED_OR_DROPPED_ONLY = ", found only in a reading with control bytes read as spaces or dropped"


def _report_findings(
    findings: list[_Findings],
    relative: str,
    severe: Grade,
    out: list[ContractViolation],
    *,
    media: bool = False,
) -> None:
    """SCAN017 for each script pattern any reading matched, quoting the first reading's
    match (the reading as before 1.3.11 comes first). In ``media`` a pattern no reading as
    before matched warns, and says so (1.3.11, third review): a real font and a real PDF
    matched only where their control bytes were read as spaces or dropped."""
    for grade, rules in ((severe, _SCRIPT_FAIL), (Grade.WARN, _SCRIPT_WARN)):
        for label, _pattern in rules:
            found = next((f.patterns[label] for f in findings if label in f.patterns), None)
            if found is None:
                continue
            given, message = grade, f"{relative} {label}: {found.strip()[:80]!r}"
            hint = "Remove it, or review the skill before any agent loads it."
            if media and not any(label in f.as_before for f in findings):
                given = Grade.WARN
                message += _SPACED_OR_DROPPED_ONLY
                hint = "Check that the file is the format its name says, or remove it."
            out.append(_v("SCAN017", given, message, hint, relative))


def _too_much_work(relative: str, out: list[ContractViolation]) -> None:
    """A file whose readings came to more than ``MAX_WORK`` characters (1.3.11): a fail,
    since what lay past them went unchecked."""
    out.append(
        _v(
            "SCAN018",
            Grade.FAIL,
            f"{relative} was not read whole (its readings came to more than {MAX_WORK} "
            "characters), so the rest of it was not checked",
            "Trim the file, or leave it out of the skill.",
            relative,
        )
    )


def _large(relative: str, out: list[ContractViolation], *, runnable: bool) -> None:
    """A file over ``MAX_FILE_BYTES`` that is not media (1.3.11): read whole now, and graded
    as when it went unread, a fail when it is a script or an executable, else a warning,
    since a file that large is not one a reviewer reads."""
    message = (
        f"{relative} is over {MAX_FILE_BYTES} bytes: the scan checked it, but a file that "
        "large is not one a reviewer reads"
    )
    if runnable:
        out.append(
            _v(
                "SCAN018",
                Grade.FAIL,
                f"{message}, and it is a script or an executable an agent could run",
                "Ship the source the agent runs at a size a reviewer reads, or drop it.",
                relative,
            )
        )
        return
    out.append(_v("SCAN018", Grade.WARN, message, "Review the file by hand, or trim it.", relative))


def _too_large(relative: str, out: list[ContractViolation]) -> None:
    out.append(
        _v(
            "SCAN018",
            Grade.FAIL,
            f"{relative} was not read (over {MAX_CHECKED_BYTES} bytes), so nothing in it was "
            "checked",
            "Trim the file, or leave it out of the skill.",
            relative,
        )
    )


def _check_zip(
    path: Path, relative: str, out: list[ContractViolation], *, follow: bool = False
) -> None:
    """SCAN018 fail for a file of any suffix that ends in a zip archive Python runs (1.3.11):
    ``python3 logo.png`` runs the ``__main__.py`` of an archive appended to an image, and the
    scan does not read inside archives. One whose directory lists no such name (a ``.docx``,
    ``.xlsx`` or ``.jar``) is graded as before.

    Raises:
        _NotRegular: ``path`` is not a regular file.
    """
    try:
        why = _zip_main(path, follow=follow)
    except OSError:  # the read that follows reports a file it cannot open
        return
    _zip_found(why, relative, out)


def _zip_found(why: str | None, relative: str, out: list[ContractViolation]) -> None:
    """:func:`_check_zip`'s fail, for ``why`` :func:`_zip_main_in` gave."""
    if why is not None:
        out.append(
            _v(
                "SCAN018",
                Grade.FAIL,
                f"{relative} is a zip archive Python runs: {why}, and the scan does not read "
                "inside archives",
                "Ship the Python source unpacked, or drop the archive.",
                relative,
            )
        )


@dataclass(frozen=True)
class _ZipListing:
    """What a zip archive at a file's end lists that Python runs or imports (1.3.11, second
    review), whatever the file's name: a ``__main__.py`` at the top, one deeper, a module,
    and whether its directory was too large to read."""

    top_main: str | None = None
    deep_main: str | None = None
    code: str | None = None
    too_large: bool = False

    def why(self, suffix: str) -> str | None:
        """Why Python would run a file named with ``suffix`` holding this archive, or
        None."""
        if self.too_large:
            return "its directory is too large to read"
        if self.top_main is not None:
            return f"it lists {self.top_main} at the top"
        if suffix in _ARCHIVE_SUFFIXES:
            return None
        if self.deep_main is not None:
            return f"it lists {self.deep_main}, which python3 runs through a path into it"
        if self.code is not None:
            return f"it lists {self.code}, which Python imports with the file on its path"
        return None

    def merged(self, other: _ZipListing) -> _ZipListing:
        return _ZipListing(
            self.top_main or other.top_main,
            self.deep_main or other.deep_main,
            self.code or other.code,
            self.too_large or other.too_large,
        )


def _zip_main(path: Path, *, follow: bool = False) -> str | None:
    """Why ``python3`` would run ``path`` as a zip archive, or None: an end record in the
    last :data:`_ZIP_TAIL` bytes whose directory lists a :data:`_ZIP_MAINS` name at the top,
    or whose directory is too large to read. Both Python 3.12's reading (the standard end
    record) and 3.13's (a zip64 end record just before it) count."""
    fd = _open_regular(path, follow)
    try:
        return _zip_main_in(fd).why(path.suffix.lower())
    finally:
        os.close(fd)


def _zip_main_in(fd: int) -> _ZipListing:
    """The :class:`_ZipListing` of each archive the file open at ``fd`` ends in, merged.

    Raises:
        OSError: The file cannot be read.
    """
    size = os.fstat(fd).st_size
    start = max(0, size - _ZIP_TAIL)
    tail = _read_at(fd, start, _ZIP_TAIL)
    listing = _ZipListing()
    for at, directory_size in _zip_directories(tail):
        first = start + at - directory_size
        if first < 0 or _read_at(fd, first, 4) != _ZIP_ENTRY:
            continue
        if size - first > _MAX_ZIP_DIRECTORY:
            return listing.merged(_ZipListing(too_large=True))
        listing = listing.merged(_zip_listing(_read_at(fd, first, size - first)))
    return listing


def _read_at(fd: int, offset: int, size: int) -> bytes:
    """Up to ``size`` bytes of the file open at ``fd`` from ``offset``, counted against the
    scan's budget.

    Raises:
        OSError: The file cannot be read.
    """
    os.lseek(fd, offset, os.SEEK_SET)
    parts: list[bytes] = []
    left = size
    while left > 0:
        data = os.read(fd, min(left, _reading.CHUNK_BYTES))
        if not data:
            break
        parts.append(data)
        left -= len(data)
    data = b"".join(parts)
    _spend(read=len(data))
    return data


def _zip_directories(tail: bytes) -> Iterator[tuple[int, int]]:
    """Each end record in ``tail`` that a ``zipimport`` reads, as its offset in ``tail``
    and the directory size it gives."""
    places: dict[int, int] = {}
    for at in {len(tail) - 22, tail.rfind(_ZIP_END)}:
        if at >= 0 and tail[at : at + 4] == _ZIP_END and len(tail) - at >= 22:
            places[at] = struct.unpack_from("<I", tail, at + 12)[0]
    end = tail.rfind(_ZIP_END)
    at64 = tail.rfind(_ZIP64_END)
    if at64 >= 0 and end >= 0 and at64 + 56 + 20 == end:
        places[at64] = struct.unpack_from("<Q", tail, at64 + 40)[0]
    yield from sorted(places.items())


def _zip_listing(directory: bytes) -> _ZipListing:
    """The :class:`_ZipListing` of the directory entries ``directory`` starts with: the
    first of each kind of name. ``zipimport`` reads a name with ``/`` between its parts, and
    a ``\\`` too on Windows."""
    top = deep = code = None
    at = 0
    while directory[at : at + 4] == _ZIP_ENTRY and at + 46 <= len(directory):
        name_size, extra_size, comment_size = struct.unpack_from("<3H", directory, at + 28)
        name = directory[at + 46 : at + 46 + name_size]
        last = name.replace(b"\\", b"/").rpartition(b"/")[2]
        if name in _ZIP_MAINS:
            top = top or _shown(name)
        elif last in _ZIP_MAINS:
            deep = deep or _shown(name)
        elif name.lower().endswith(_ZIP_CODE):
            code = code or _shown(name)
        at += 46 + name_size + extra_size + comment_size
    return _ZipListing(top, deep, code)


def _shown(name: bytes) -> str:
    """A member's name as a message shows it."""
    return name.decode("utf-8", errors="replace")


@dataclass(frozen=True)
class _GitName:
    """A path under a ``.git`` folder a text gives: the literal folders before the ``.git``
    part, as written, and each part from it on as a shell reads it (:func:`_shell_glob`)."""

    prefix: tuple[str, ...]
    parts: tuple[tuple[str, bool], ...]


class _GitNames:
    """The names under a ``.git`` folder a text gives (1.3.11), read window by window
    (:data:`_reading.Check`): a name is counted once, in the window it starts in, and past
    ``MAX_GIT_NAMES`` the rest are not read (``over``). Since the second review a ``.git``
    part is found as a shell may spell it, and with no program before it."""

    def __init__(self) -> None:
        self.found: dict[str, list[_GitName]] = {}
        #: The names with a program of :data:`_RUNS_NEXT` before them, somewhere.
        self.run: set[str] = set()
        self.over = False
        self.resume = 0

    def __call__(self, window: _reading.Window) -> None:
        text = window.text
        start = max(window.lo, self.resume - window.base)
        if self.over:
            return
        floor = max(0, self.resume - window.base)
        for match in _GIT_SPELLED.finditer(text, start):
            if match.start() >= window.hi or not (window.final or match.end() < len(text)):
                break
            self.resume = window.base + match.end()
            written = match.group(0)
            prefix = _prefix_before(text, max(floor, match.start() - _PREFIX_REACH), match.start())
            floor = match.end()
            names = _git_names(prefix, written)
            if not names:
                continue
            begin = _word_start(text, match.start())
            written = text[begin : match.start()] + written
            if written not in self.found and len(self.found) >= MAX_GIT_NAMES:
                self.over = True
                return
            self.found.setdefault(written, names)
            if _RUNS_NEXT.fullmatch(_word_before(text, begin)):
                self.run.add(written)

    @classmethod
    def of(cls, text: str) -> _GitNames:
        names = cls()
        names(_reading.Window(text, 0, len(text), True, 0, frozenset()))
        return names

    @classmethod
    def merged(cls, each: Iterable[_GitNames]) -> _GitNames:
        names = cls()
        for other in each:
            names.over = names.over or other.over
            for written, found in other.found.items():
                names.found.setdefault(written, found)
            names.run |= other.run
        return names


def _word_start(text: str, at: int) -> int:
    """Where the word holding ``at`` starts (``{baseDir}/.git/x``), read back up to a space
    or a backtick and no more than 64 characters, as a message shows it."""
    begin = at
    while begin > max(0, at - 64) and text[begin - 1] not in " \t\n\r`":
        begin -= 1
    return begin


def _word_before(text: str, at: int) -> str:
    """The word before ``at`` on its line, without the quotes and brackets around it, read
    from the last :data:`_WORD_REACH` characters (1.3.11; splitting the whole line for each
    name was quadratic in a long line)."""
    window = text[max(0, at - _WORD_REACH) : at]
    words = window[window.rfind("\n") + 1 :].split()
    return words[-1].strip("\"'`([{$") if words else ""


_WORD_REACH = 256


def _prefix_before(text: str, low: int, at: int) -> str:
    """The literal folders right before ``at`` (``lib/`` in ``lib/.git``), read back no
    further than ``low``: empty when the character before is no ``/``."""
    if at == 0 or text[at - 1] != "/":
        return ""
    begin = at - 1
    while begin > low and text[begin - 1] not in _PREFIX_ENDS:
        begin -= 1
    return text[begin:at]


def _git_names(prefix: str, written: str) -> list[_GitName]:
    """The readings of ``written`` (a match of :data:`_GIT_SPELLED`) whose first part a
    shell may read as ``.git``: as written, and without the punctuation a sentence puts
    after a name (``see .git/x.``)."""
    names = []
    for each in dict.fromkeys((written, written.rstrip(".,:;!?"))):
        segments = each.split("/")
        parts = [_shell_glob(segment) for segment in segments]
        at = next((at for at, part in enumerate(parts) if _reads_as_git(part)), None)
        if at is not None:
            folders = (*prefix.split("/")[:-1], *segments[:at])
            rest = tuple(part for part in parts[at:] if part[0] not in ("", "."))
            names.append(_GitName(folders, rest))
    return names


def _reads_as_git(part: tuple[str, bool]) -> bool:
    """Whether a shell may read the part as ``.git``: a glob that starts with a literal dot
    and matches it (in either case), or the name in any case (a file system that ignores
    case opens ``.GIT``)."""
    pattern, glob = part
    if glob:
        return pattern.startswith(".") and (
            fnmatch.fnmatchcase(".git", pattern) or fnmatch.fnmatchcase(".GIT", pattern)
        )
    return pattern.casefold() == ".git"


def _shell_glob(text: str) -> tuple[str, bool]:
    """``text``, one path part, as a shell's globbing sees it after quote removal: an
    :mod:`fnmatch` pattern (a quoted or escaped glob character made literal; a quote left
    open runs to the part's end, a backslash at its end escaped the ``/``), and whether it
    holds a glob character the shell expands."""
    out: list[str] = []
    glob = False
    quote = ""
    at = 0
    while at < len(text):
        char = text[at]
        if quote:
            if char == quote:
                quote = ""
            elif quote == '"' and char == "\\" and text[at + 1 : at + 2] in ('"', "\\", "$", "`"):
                at += 1
                out.append(_glob_literal(text[at]))
            else:
                out.append(_glob_literal(char))
        elif char in "'\"":
            quote = char
        elif char == "\\":
            if at + 1 < len(text):
                at += 1
                out.append(_glob_literal(text[at]))
        elif char in "?*":
            out.append(char)
            glob = True
        elif char == "[" and (close := text.find("]", at + 2)) != -1:
            members = text[at + 1 : close]
            out.append("[" + ("!" + members[1:] if members.startswith("^") else members) + "]")
            glob = True
            at = close
        else:
            out.append(_glob_literal(char))
        at += 1
    return "".join(out), glob


def _glob_literal(char: str) -> str:
    return f"[{char}]" if char in "?*[]" else char


#: A character :func:`_glob_literal` made literal, read back for a part with no glob.
_GLOB_LITERAL = re.compile(r"\[(.)\]")


def _git_named(
    root: Path, bases: Iterable[Path], names: _GitNames, where: str, out: list[ContractViolation]
) -> None:
    """SCAN018 fail for each file under a ``.git`` folder of the skill that a text names
    (1.3.11): ``bash .git/payload.sh`` runs what no reviewer of the repository sees. A name
    is looked up from each of ``bases``, after each of its literal folders, and counts only
    when the skill holds that file, or names a folder there that holds a file git does not
    write (:func:`_git_dir.kind`), so a skill that explains ``.git/hooks/pre-commit`` passes.
    Since the second review a file git does not write counts with no program before it; one
    of git's own (:data:`_GIT_OWN`) counts after a program that runs it, as before. A text
    that names more than ``MAX_GIT_NAMES`` fails, the rest not looked up."""
    bases = tuple(bases)
    for written, found in names.found.items():
        for name in found:
            why = _under_git(root, bases, name, written in names.run)
            if why is not None:
                out.append(
                    _v(
                        "SCAN018",
                        Grade.FAIL,
                        f"{where} names {written}, {why}",
                        "Bundle the file outside .git, or drop the reference.",
                        where,
                    )
                )
                break
    if names.over:
        out.append(
            _v(
                "SCAN018",
                Grade.FAIL,
                f"{where} names more than {MAX_GIT_NAMES} paths under .git; the rest were not "
                "looked up, so a file there may go unchecked",
                "Drop the references, or bundle the files outside .git.",
                where,
            )
        )


_UNSEEN = "which git keeps out of the repository's files, so no reviewer of the repository sees it"


def _under_git(root: Path, bases: Iterable[Path], name: _GitName, run: bool) -> str | None:
    """Why ``name``, read from one of ``bases`` after each tail of its literal folders,
    names what the skill holds under a ``.git`` folder, else None; ``run`` when a program
    that runs it comes before it."""
    looks = _Looks()
    tails = [name.prefix[at:] for at in range(len(name.prefix) + 1)][-_MAX_PREFIX_PARTS - 1 :]
    for base in dict.fromkeys(bases):
        for tail in tails:
            start = Path(os.path.normpath(base.joinpath(*tail))) if tail else base
            if not start.is_relative_to(root):
                continue
            for git in _git_folders(start, name.parts[0], looks):
                why = _named_in(git, name.parts[1:], looks, run)
                if why is not None:
                    return why
            if looks.over:
                return (
                    f"under .git, and the scan stopped looking after {MAX_GIT_LOOKS} paths, so "
                    "a file there may go unseen"
                )
    return None


class _Looks:
    """The paths one name has looked up, against :data:`MAX_GIT_LOOKS` and the scan's
    budget."""

    def __init__(self) -> None:
        self.count = 0
        self.over = False

    def spend(self, count: int = 1, *, scan: bool = True) -> bool:
        """Count ``count`` lookups, against the scan's budget too unless ``scan`` is False
        (a lookup the scan made once already); False once past the limit."""
        if scan:
            _spend(looked=count)
        self.count += count
        self.over = self.over or self.count > MAX_GIT_LOOKS
        return not self.over


def _git_folders(folder: Path, part: tuple[str, bool], looks: _Looks) -> list[Path]:
    """The ``.git`` folders in ``folder`` a shell reads ``part`` as: none unless a ``.git``
    is there (one lookup, the file system deciding its case), so a glob such as ``.*`` in a
    text lists only a folder that holds one."""
    budget = _BUDGET.get()
    key = os.fspath(folder)
    held = None if budget is None else budget.has_git.get(key)
    if held is None:
        _spend(looked=1)
        held = os.path.lexists(folder / ".git")
        if budget is not None:
            budget.has_git[key] = held
    if not looks.spend(scan=False) or not held:
        return []
    return [path for path in _matching(folder, part, looks) if path.name.casefold() == ".git"]


def _matching(folder: Path, part: tuple[str, bool], looks: _Looks) -> list[Path]:
    """The entries of ``folder`` a shell reads ``part`` as: the one path for a literal part
    (the file system decides its case), each listed name the glob matches otherwise."""
    pattern, glob = part
    if not glob:
        if not looks.spend():
            return []
        path = folder / _GLOB_LITERAL.sub(r"\1", pattern)
        return [path] if os.path.lexists(path) else []
    names = _listing(folder, looks)
    dots = pattern.startswith(".")  # a glob matches a leading dot only as a dot
    return [
        folder / n
        for n in names
        if (dots or not n.startswith(".")) and fnmatch.fnmatchcase(n, pattern)
    ]


def _listing(folder: Path, looks: _Looks) -> list[str]:
    """The sorted names in ``folder``, listed once per scan (:attr:`_Budget.listings`) and
    counted against ``looks`` each time; none when it cannot be listed."""
    budget = _BUDGET.get()
    key = os.fspath(folder)
    names = None if budget is None else budget.listings.get(key)
    if names is None:
        try:
            with os.scandir(folder) as listing:
                names = sorted(entry.name for entry in listing)
        except OSError:
            names = []
        _spend(looked=1 + len(names))
        if budget is not None:
            budget.listings[key] = names
    return names if looks.spend(1 + len(names), scan=False) else []


def _named_in(
    git: Path, rest: tuple[tuple[str, bool], ...], looks: _Looks, run: bool
) -> str | None:
    """Why ``rest`` names something under the folder ``git`` that counts: a file there
    (one of git's own, :func:`_gits_own`, only when ``run``), or a folder there that holds a
    file git does not write; else None."""
    if not os.path.isdir(git) or os.path.islink(git) or git.name.casefold() != ".git":
        return None
    paths = [git]
    for part in rest:
        if part[0] == "..":
            return None  # out of the git folder: not named under it
        paths = [found for path in paths for found in _matching(path, part, looks)]
        if not paths or looks.over:
            return None
    for path in paths:
        if os.path.isdir(path) and not os.path.islink(path):
            inner = _written_inside(git, path, looks)
            if inner is not None:
                folder = "a .git folder" if path == git else "a folder under .git"
                return (
                    f"{folder} holding {inner}, which git does not write; git keeps .git out "
                    "of the repository's files, so no reviewer of the repository sees it"
                )
        elif path != git and (run or not _gits_own(git, path)):
            return f"a file under .git, {_UNSEEN}"
    return None


def _gits_own(git: Path, path: Path) -> bool:
    """Whether ``path``, under the git folder ``git``, is one of git's own files by its
    name (:data:`_GIT_OWN`) and by what git writes there (:func:`_git_dir.kind`)."""
    parts = _below(os.fspath(git), os.fspath(path))
    return _GIT_OWN.fullmatch("/".join(parts)) is not None and _git_dir.kind(parts) in (
        "own",
        "config",
        "unread",
    )


def _written_inside(git: Path, folder: Path, looks: _Looks) -> str | None:
    """The first file under ``folder`` that git does not write in its git folder ``git``
    (:func:`_git_dir.kind` ``file``, ``hook`` or ``todo``), relative to ``git``'s parent;
    the answer is kept for the scan (:attr:`_Budget.inside`)."""
    budget = _BUDGET.get()
    key = os.fspath(folder)
    if budget is not None and key in budget.inside:
        return budget.inside[key]
    found = None
    stack = [key]
    while stack and found is None and not looks.over:
        current = stack.pop()
        try:
            with os.scandir(current) as listing:
                entries = sorted(listing, key=lambda e: e.name)
        except OSError:
            continue
        looks.spend(1 + len(entries))
        for entry in entries:
            if _is_folder(entry) and not _is_link(entry):
                stack.append(entry.path)
            elif _git_dir.kind(_below(os.fspath(git), entry.path)) in ("file", "hook", "todo"):
                found = os.path.relpath(entry.path, git.parent)
                break
    if budget is not None and not looks.over:
        budget.inside[key] = found
    return found


def _pruned_in(relative: Path) -> str | None:
    """The folder in ``relative`` git keeps out of the repository (:data:`_UNTRACKED_DIRS`),
    else None."""
    at = _pruned_at(relative.parts)
    return None if at is None else relative.parts[at]


def _pruned_at(parts: tuple[str, ...]) -> int | None:
    """Where in ``parts`` the first folder git keeps out of the repository is, matched in
    any case (a case-insensitive file system opens ``.GIT`` as ``.git``)."""
    pruned = {name.casefold() for name in _UNTRACKED_DIRS}
    return next((at for at, part in enumerate(parts) if part.casefold() in pruned), None)


def _check_link(skill: Skill, path: Path, relative: str, out: list[ContractViolation]) -> None:
    """SCAN018 for a symlink: a fail when it leads out of the skill, or (1.3.11) when it
    cannot be resolved, a loop or a target the scan cannot look up, since where it leads is
    unknown. A link whose target is missing is graded by where it points, as before."""
    why = _unfollowable(path)
    if why != _LOOP:
        try:
            target = path.resolve()
        except (OSError, RuntimeError, ValueError) as exc:
            why = why or _unresolved(exc)
        else:
            _spend(looked=len(target.parts))  # resolving looks up each part
            root = skill.root.resolve()
            if not target.is_relative_to(root):
                out.append(
                    _v(
                        "SCAN018",
                        Grade.FAIL,
                        f"{relative} is a symlink out of the skill (to {target})",
                        "Bundle the file itself.",
                        relative,
                    )
                )
                return
            pruned = _pruned_in(target.relative_to(root))
            if pruned is not None:  # into .git, out of the repository's files (1.3.11)
                out.append(
                    _v(
                        "SCAN018",
                        Grade.FAIL,
                        f"{relative} is a symlink to {target.relative_to(root)}, which leads "
                        f"into {pruned}, which git keeps out of the repository's files, so "
                        "no reviewer of the repository sees what it leads to",
                        "Bundle the file itself, outside .git.",
                        relative,
                    )
                )
                return
    if why is not None:
        out.append(
            _v(
                "SCAN018",
                Grade.FAIL,
                f"{relative} is a symlink that cannot be resolved ({why}), so where it leads "
                "was not checked",
                "Bundle the file itself.",
                relative,
            )
        )


def _unfollowable(path: Path) -> str | None:
    """Why the link at ``path`` cannot be followed (1.3.11), or None when it can be or its
    target is only missing. Python 3.12's ``Path.resolve()`` raises on a loop and 3.13's
    returns a path inside it, so a loop is found by ``os.stat`` on every version."""
    _spend(looked=1)
    try:
        os.stat(path)
    except (FileNotFoundError, NotADirectoryError):
        return None
    except OSError as exc:
        return _unresolved(exc)
    return None


def _unresolved(exc: Exception) -> str:
    """The reason an error resolving a link gives, for a SCAN018 message."""
    if (
        isinstance(exc, RuntimeError)
        or getattr(exc, "errno", None) == errno.ELOOP
        or getattr(exc, "winerror", None) == _WINDOWS_LINK_LOOP
    ):
        return _LOOP
    return _strerror(exc)


def _strerror(exc: BaseException) -> str:
    """An error's own words, or its type's name, for a SCAN018 message."""
    strerror = getattr(exc, "strerror", None)
    return strerror if isinstance(strerror, str) and strerror else type(exc).__name__


class _Packed:
    """SCAN017 (1.4.0): a file that decodes data and runs a string as code, read in its
    language's spellings anywhere in the file (both languages' for a name that is neither
    Python's nor JavaScript's), as written and with its escapes decoded. A fail when the
    same file holds an unbroken run of ``_ENCODED_RUN_CHARS`` or more characters of the
    base64 / base64url / hex alphabet, else a warning. One finding per file, naming the
    file; the string itself is never quoted. A loader split across files is graded by
    what each file holds.

    Since 1.3.11's second review a file is read in windows (:mod:`._reading`), so this is a
    check of each window of the reading as before 1.3.11, the text 1.4.0 read: a file of up
    to ``MAX_FILE_BYTES`` is one window and is graded as 1.4.0 graded it. A run in the text
    as written is followed across windows; one only the decoded escapes make is measured in
    the window it starts in.

    Both languages' calls are looked for whatever the file's name, and :meth:`report` reads
    the ones its name asks for, so one reading serves every hard link to the file."""

    def __init__(self) -> None:
        self.pairs = (_JS_PAIR, _PY_PAIR)
        self.runs = [False] * len(self.pairs)
        self.decodes = [False] * len(self.pairs)
        #: The first run in the text as written: where it starts, and its length once known.
        self.start: int | None = None
        self.length: int | None = None
        self.searched_to = 0
        #: The length of the first run only the decoded escapes make.
        self.escaped: int | None = None

    def __call__(self, window: _reading.Window) -> None:
        if _reading.KEYS[0] not in window.keys:
            return
        unescaped = _unescaped(window.text)
        texts = (window.text,) if unescaped == window.text else (window.text, unescaped)
        for at, (runs, decodes) in enumerate(self.pairs):
            self.runs[at] = self.runs[at] or any(runs.search(text) for text in texts)
            self.decodes[at] = self.decodes[at] or any(decodes.search(text) for text in texts)
        self._follow(window)
        if self.start is None and self.escaped is None and unescaped != window.text:
            found = _ENCODED_RUN.search(unescaped)
            if found is not None:
                end = _NOT_ENCODED.search(unescaped, found.end())
                self.escaped = (end.start() if end else len(unescaped)) - found.start()

    def _follow(self, window: _reading.Window) -> None:
        """Find the first run in the text as written, and its end, across windows."""
        text, base = window.text, window.base
        if self.start is None:
            found = _ENCODED_RUN.search(text, max(0, self.searched_to - base))
            if found is None:
                self.searched_to = base + max(0, len(text) - _ENCODED_RUN_CHARS)
                if window.final:
                    self.searched_to = base + len(text)
                return
            self.start = base + found.start()
            self.searched_to = base + found.end()
        if self.length is None:
            end = _NOT_ENCODED.search(text, max(0, self.searched_to - base))
            if end is not None:
                self.length = base + end.start() - self.start
            elif window.final:
                self.length = base + len(text) - self.start
            else:
                self.searched_to = base + len(text)

    def report(self, relative: str, suffix: str, out: list[ContractViolation]) -> None:
        """The finding for the file named ``relative``, read in Python's spellings for a
        Python suffix, JavaScript's for a JavaScript one and both for any other name."""
        if suffix in _PY_SUFFIXES:
            languages: tuple[int, ...] = (1,)
        else:
            languages = (0,) if suffix in _JS_SUFFIXES else (0, 1)
        if not any(self.runs[at] and self.decodes[at] for at in languages):
            return
        length = self.length if self.start is not None else self.escaped
        if length is None:
            out.append(
                _v(
                    "SCAN017",
                    Grade.WARN,
                    f"{relative} decodes data and runs a string as code",
                    "Find where the decoded data comes from and read it before any agent "
                    "loads the skill.",
                    relative,
                )
            )
            return
        out.append(
            _v(
                "SCAN017",
                Grade.FAIL,
                f"{relative} decodes data and runs a string as code, and holds an encoded "
                f"string of {length} characters",
                "Decode the string without running it and read what it holds, or remove the skill.",
                relative,
            )
        )


def _packed(read: _reading.Read) -> _Packed:
    """The :class:`_Packed` check of the reading as before 1.3.11, which comes first."""
    return next(check for check in read.checks[0] if isinstance(check, _Packed))


def _unescaped(text: str) -> str:
    """``text`` with its ``\\uXXXX``, ``\\u{...}`` and ``\\xXX`` escapes decoded (1.4.0); a
    code point past U+10FFFF is left as written."""

    def character(found: re.Match[str]) -> str:
        code = int(found.group(1) or found.group(2) or found.group(3), 16)
        return chr(code) if code <= 0x10FFFF else found.group(0)

    return _ESCAPE.sub(character, text)


def _dependency_folder(skill: Skill, path: Path) -> str | None:
    """The first ``node_modules``, ``site-packages`` or ``dist-packages`` folder (in any
    case) that ``path`` sits in, relative to the skill; else None (1.4.0). Any file counts:
    Node and Python load a package's files whatever their suffix or mode."""
    parts = path.relative_to(skill.root).parts[:-1]
    for index, part in enumerate(parts):
        if part.casefold() in _DEPENDENCY_FOLDERS:
            return str(Path(*parts[: index + 1]))
    return None


def _runnable(path: Path, head: bytes = b"", *, named: bool = False) -> bool:
    """Whether a file is a script or an executable: a script suffix, a ``#!`` first line
    (``head`` holds the bytes read, if any), SKILL.md naming it after a program that runs it
    (``named``, 1.3.11, second review) or, for a regular file, an execute bit."""
    if named or path.suffix.lower() in _SCRIPT_SUFFIXES or head.startswith(b"#!"):
        return True
    try:
        mode = path.stat().st_mode
    except OSError:
        return False
    return stat.S_ISREG(mode) and bool(mode & 0o111)


def _not_utf_8(relative: str, out: list[ContractViolation], *, runnable: bool) -> None:
    """A file that is not UTF-8, read with each invalid byte replaced (1.3.11): its unread
    grade stays, a fail when it is a script or an executable, else a warning, since text
    in another encoding (UTF-16, say) was not read as its reader reads it."""
    message = (
        f"{relative} is not UTF-8 text: it was read with each invalid byte replaced, so text "
        "in another encoding went unchecked"
    )
    if runnable:
        out.append(
            _v(
                "SCAN018",
                Grade.FAIL,
                f"{message}, and it is a script or an executable an agent could run",
                "Ship it as UTF-8 text so it can be checked, or drop it.",
                relative,
            )
        )
        return
    out.append(
        _v(
            "SCAN018",
            Grade.WARN,
            message,
            "Review the file by hand, or ship it as UTF-8 text.",
            relative,
        )
    )


def _unread(relative: str, why: str, out: list[ContractViolation], *, runnable: bool) -> None:
    """A file not read: a fail when it is a script or an executable, else a warning."""
    if runnable:
        out.append(
            _v(
                "SCAN018",
                Grade.FAIL,
                f"{relative} was not read ({why}), so nothing in it was checked, and it is a "
                "script or an executable an agent could run",
                "Ship it as UTF-8 text under the size limit so it can be checked, or drop it.",
                relative,
            )
        )
        return
    out.append(
        _v(
            "SCAN018",
            Grade.WARN,
            f"{relative} was not read ({why}), so nothing in it was checked",
            "Review the file by hand, or ship it as text under the size limit.",
            relative,
        )
    )


def _past_the_limit(
    skill: Skill, rest: Iterable[tuple[Path, str]], out: list[ContractViolation]
) -> None:
    """The regular files past ``MAX_BUNDLED_FILES`` are not read whole; a script among them
    fails the skill (padding a bundle with harmless files must not hide one). Since 1.3.11
    every path is still looked up, up to ``MAX_LISTED_FILES``: a link, a file that is not a
    regular file and a path that cannot be looked up are graded as before the limit, and
    past ``MAX_LISTED_FILES`` the skill fails. Since the second review each file is also
    opened (:func:`_past_head`): its first two bytes make a ``#!`` file a script, a zip
    archive Python runs fails as before the limit, and a ``SKILL.md`` in any case meets the
    ``SKILL.md`` checks; git's own files are still checked, and a git hook still fails. All
    of it counts against the scan's budget, which ends the scan with exit 2."""
    script: Path | None = None
    found: list[ContractViolation] = []
    for looked, (path, kind) in enumerate(rest, start=MAX_BUNDLED_FILES):
        if looked >= MAX_LISTED_FILES:
            found.append(_v("SCAN018", Grade.FAIL, _STOPPED.format(MAX_LISTED_FILES), _TRIM))
            break
        if kind in _GIT_OWN_KINDS:
            _check_git_own(skill, path, kind, found, None)
            continue
        relative = str(path.relative_to(skill.root))
        if kind == "hook":
            _git_hook(relative, found)
        if path == skill.root / skill.manifest or not _looked_up(skill, path, relative, found):
            continue
        if _is_manifest(path.name):
            _check_nested(skill, path, found)
        head = _past_head(path, relative, found)
        named = kind == "hook" or _named_to_run(skill, relative)
        if script is None and _runnable(path, head, named=named):
            script = path
    message = f"the skill bundles more than {MAX_BUNDLED_FILES} files; the rest were not read whole"
    if script is None:
        out.append(_v("SCAN018", Grade.WARN, message, _TRIM))
    else:
        relative = str(script.relative_to(skill.root))
        out.append(
            _v(
                "SCAN018",
                Grade.FAIL,
                f"{message}, {relative} among them, a script or an executable an agent could run",
                _TRIM,
                relative,
            )
        )
    out.extend(found)


def _past_head(path: Path, relative: str, out: list[ContractViolation]) -> bytes:
    """The first two bytes of a file past the bundled-file limit, after the zip check of its
    end (1.3.11, second review). One that cannot be opened or read fails, since it may be a
    script or a zip archive Python runs."""
    try:
        fd = _open_regular(path)
    except _NotRegular as exc:
        _not_regular(relative, exc.kind, out)
        return b""
    except OSError as exc:
        _past_unread(relative, exc, out)
        return b""
    try:
        _zip_found(_zip_main_in(fd).why(path.suffix.lower()), relative, out)
        return _read_at(fd, 0, 2)
    except OSError as exc:
        _past_unread(relative, exc, out)
        return b""
    finally:
        os.close(fd)


def _past_unread(relative: str, exc: OSError, out: list[ContractViolation]) -> None:
    out.append(
        _v(
            "SCAN018",
            Grade.FAIL,
            f"{relative} could not be read ({_strerror(exc)}), so whether it is a script or a "
            "zip archive Python runs was not checked",
            "Make it readable, or leave it out of the skill.",
            relative,
        )
    )


_STOPPED = (
    "the skill bundles more than {} files; the scan stopped looking there, so what lies past "
    "them was not checked"
)


def _unlisted(skill: Skill, error: OSError, out: list[ContractViolation]) -> None:
    """SCAN018 fail for a folder the walk could not list (1.3.11): what it holds is unknown,
    and a loader can still open a file in it by name (mode 0311 lets Node ``require``
    ``lib/index.js`` from a folder nobody can list)."""
    folder = skill.root if error.filename is None else Path(os.fsdecode(error.filename))
    try:
        relative = str(folder.relative_to(skill.root))
    except ValueError:
        relative = str(folder)
    where = "the skill's folder" if relative == "." else f"folder {relative}"
    out.append(
        _v(
            "SCAN018",
            Grade.FAIL,
            f"could not read {where} ({error.strerror or type(error).__name__}), so nothing "
            "in it was checked",
            "Make the folder readable, or leave it out of the skill.",
            relative,
        )
    )


def _check_links(skill: Skill, out: list[ContractViolation]) -> None:
    for target in re.findall(r"\]\(([^)\s]+)\)", skill.body):
        if target.startswith(("../", "/", "~")) and "://" not in target:
            out.append(
                _v(
                    "SCAN018",
                    Grade.WARN,
                    f"the body links outside the skill: {target}",
                    "Keep file references relative to the skill root.",
                    target,
                )
            )


def _check_manifest(skill: Skill, out: list[ContractViolation]) -> None:
    """The checks of a skill's ``SKILL.md``: frontmatter, fields, hidden instructions, the
    commands and links in its body."""
    if skill.frontmatter_error:
        out.append(
            _v(
                "SCAN012",
                Grade.FAIL,
                skill.frontmatter_error,
                "Start SKILL.md with a --- block holding name and description.",
            )
        )
    else:
        _check_fields(skill, out)
        _check_yaml_features(skill, out)
        _check_allowed_tools(skill, out)
        _check_hooks(skill, out)
    _check_hidden(skill, out)
    _check_body_commands(skill, out)
    _check_links(skill, out)
    names = _GitNames.merged(_GitNames.of(text) for text in _manifest_texts(skill))
    _git_named(skill.root, (skill.root,), names, skill.manifest, out)


def _check_nested(skill: Skill, path: Path, out: list[ContractViolation]) -> None:
    """``SKILL.md``'s own checks for a ``SKILL.md`` the skill bundles, in any case (1.3.11),
    each reported under the outer skill and prefixed with its path. An agent pointed at
    that folder loads it as a skill, and until 1.3.11 a ``SKILL.md`` at the top of a tree
    made every skill below it a markdown file read only for script patterns."""
    if os.path.isdir(path):
        return
    relative = str(path.relative_to(skill.root))
    found: list[ContractViolation] = []
    _check_manifest(_load_one(path.parent, path.name), found)
    for violation in found:
        out.append(
            _v(
                violation.code,
                violation.grade,
                f"{relative}: {violation.message}",
                violation.suggestion or "",
                relative,
            )
        )


def scan_skill(skill: Skill) -> ToolScanResult:
    """Grade one skill, within the scan's budget (:func:`_scan_budget`).

    Raises:
        ScanBudgetSpent: The scan read or looked up more than its budget.
    """
    with _scan_budget():
        return _scan_skill(skill)


def _scan_skill(skill: Skill) -> ToolScanResult:
    violations: list[ContractViolation] = []
    _check_manifest(skill, violations)
    # ``python3 SKILL.md`` reads through a link, as the scan read the file; one that is not
    # a regular file load_skills reported.
    with contextlib.suppress(_NotRegular):
        _check_zip(skill.root / skill.manifest, skill.manifest, violations, follow=True)
    unlisted: list[OSError] = []
    seen: _Seen = {}
    files = _bundled_files(skill.root, unlisted)
    vendored: str | None = None
    count = 0
    for path, kind in files:
        if kind in _GIT_OWN_KINDS:  # git's own files, not counted against the limit
            _check_git_own(skill, path, kind, violations, seen)
            continue
        if count >= MAX_BUNDLED_FILES:
            _past_the_limit(skill, itertools.chain([(path, kind)], files), violations)
            break
        count += 1
        if path != skill.root / skill.manifest:
            _check_file(skill, path, violations, seen, kind)
            vendored = vendored or _dependency_folder(skill, path)
            if _is_manifest(path.name):
                _check_nested(skill, path, violations)
    for error in unlisted:
        _unlisted(skill, error, violations)
    if vendored:
        violations.append(
            _v(
                "SCAN018",
                Grade.WARN,
                f"the skill ships a dependency folder, {vendored}",
                "Declare the dependency (package.json, requirements.txt) and let the user "
                "install it.",
                vendored,
            )
        )
    grades = {v.grade for v in violations}
    grade = Grade.FAIL if Grade.FAIL in grades else Grade.WARN if grades else Grade.PASS
    return ToolScanResult(
        tool_name=skill.name, grade=grade, violations=violations, inferred_capability="SKILL"
    )


def skills_report_json(report: ScanReport, skills: list[Skill]) -> dict[str, Any]:
    """The ``--output json`` document: the scan-tools report's counts and results without
    its server-trust fields, which mean nothing for a skill."""
    return {
        "policy": report.policy_name,
        "tools_scanned": report.tools_scanned,
        "passed": len(report.passed),
        "warned": len(report.warned),
        "failed": len(report.failed),
        "worst_grade": report.worst_grade.value,
        "exit_code": report.exit_code,
        "results": [
            {
                "tool": result.tool_name,
                "grade": result.grade.value,
                "violations": [v.to_dict() for v in result.violations],
            }
            for result in report.results
        ],
        "skills": [str(skill.root) for skill in skills],
        **_aliases_json(skills),
    }


def _aliases_json(skills: list[Skill]) -> dict[str, Any]:
    """The ``aliases`` of the JSON document (1.3.11, second review): each skill reached by
    more than one path, under the path it was graded at; absent when there are none."""
    aliases = {str(s.root): [str(a) for a in s.aliases] for s in skills if s.aliases}
    return {"aliases": aliases} if aliases else {}


def scan_skills(skills: list[Skill]) -> ScanReport:
    """Grade every skill into one report (exit code 0 pass, 1 warn, 2 fail). An error while
    grading one skill fails that skill (1.3.11); the rest are graded.

    Raises:
        ScanBudgetSpent: The skills came to more than one scan's budget (1.3.11, second
            review).
    """
    with _scan_budget():
        return _report([_graded(s) for s in skills])


def _graded(skill: Skill, errors: list[tuple[Skill, Exception]] | None = None) -> ToolScanResult:
    """:func:`scan_skill`, or, when an error stops it, a FAIL naming the error (1.3.11), the
    skill and error added to ``errors``: a skill the scan did not finish never passes, and
    the skills after it are still graded."""
    try:
        return scan_skill(skill)
    except ScanBudgetSpent:  # the whole scan stops: nothing is graded
        raise
    except Exception as exc:  # any error: the skill fails, never passes unread
        if errors is not None:
            errors.append((skill, exc))
        error = " ".join(f"{type(exc).__name__}: {exc}".splitlines())
        stopped = _v(
            "SCAN018",
            Grade.FAIL,
            f"an error stopped the scan of this skill ({error}), so what was left of it was "
            "not checked",
            "Scan the skill again once the error is fixed; until then it is not graded.",
        )
        return ToolScanResult(
            tool_name=skill.name,
            grade=Grade.FAIL,
            violations=[stopped],
            inferred_capability="SKILL",
        )


def _report(results: list[ToolScanResult]) -> ScanReport:
    """The report of graded skills; the CLI grades them one at a time so that an error names
    its skill (1.3.11)."""
    return ScanReport(results=results, policy_name="agent-skills")
