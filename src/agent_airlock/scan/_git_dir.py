"""What a skill's ``.git`` folder holds that git runs, and what git writes there (1.3.11,
second review).

Until then the scan read nothing under ``.git``, so a hook git runs on commit, or a
``core.fsmonitor`` command ``git status`` runs, passed. :func:`kind` sorts a path inside a
git folder by its parts: a hook (any file in ``hooks/`` but a ``.sample``, which git never
runs), the config, git's own text files (read for the script patterns), git's own data
(loose objects, packs and the index, by the names git gives them: not read), and anything
else, which git does not write and which is read as any bundled file is. Every folder is
listed, git's data folders too, since a file git does not write may sit in any of them. :func:`command_keys` reads a config the way git does
and lists each key that makes git run a command (git-config(1), gitattributes(5),
githooks(5), git-remote-ext(1)).

Imports nothing outside the standard library.
"""

from __future__ import annotations

import fnmatch
import re
from dataclasses import dataclass

#: Git's data, by its path below a git folder, case-folded: what git (and git-lfs) write
#: there under these names is not read. Any other file in these folders is read as a
#: bundled file: a payload in ``.git/objects/run.sh`` is not git's (gitrepository-layout(5),
#: git-lfs's layout, gitformat-index(5)).
_HEX = r"[0-9a-f]"
_OID = rf"(?:{_HEX}{{40}}|{_HEX}{{64}})"
_DATA = re.compile(
    rf"objects/(?:{_HEX}{{2}}/(?:{_HEX}{{38}}|{_HEX}{{62}}|tmp_obj_[\w.-]+)"
    rf"|pack/(?:pack-{_OID}\.(?:pack|idx|rev|bitmap|keep|promisor|mtimes)"
    rf"|multi-pack-index(?:-{_OID}\.(?:bitmap|rev))?|tmp_[\w.-]+|\.tmp-[\w.-]+)"
    rf"|info/(?:packs|alternates|http-alternates|commit-graph"
    rf"|commit-graphs/(?:commit-graph-chain|graph-{_OID}\.graph))"
    rf"|incoming-[\w.-]+/.+|tmp_obj_[\w.-]+)"
    rf"|lfs/(?:objects/{_HEX}{{2}}/{_HEX}{{2}}/{_HEX}{{64}}|tmp/.+|incomplete/.+)"
    rf"|reftable/[\w.-]+\.ref"
    rf"|fsmonitor--daemon/cookies/.+"
    rf"|[^/]+\.lock"
)
#: Git's own text files at the top of a git folder, read for the script patterns: a shell
#: fed ``.git/description`` runs what it holds. Any ``*_HEAD`` counts too.
OWN_FILES = frozenset(
    {
        "description",
        "head",
        "packed-refs",
        "commit_editmsg",
        "merge_msg",
        "squash_msg",
        "tag_editmsg",
        "shallow",
        "commondir",
        "gitdir",
        "bisect_log",
        "bisect_names",
        "bisect_terms",
        "bisect_start",
        "bisect_expected_rev",
        "bisect_ancestors_ok",
    }
)
#: Git's own data files at the top of a git folder, never read.
UNREAD_FILES = frozenset(
    {"index", "gc.pid", "gitk.cache", "merge_mode", "merge_rr", "fsmonitor--daemon.ipc"}
)
#: Folders whose files are git's own text: refs, the old remotes layouts, reflogs,
#: rerere's records and git-lfs's lock cache.
OWN_DIRS = frozenset({"refs", "branches", "remotes", "logs", "rr-cache"})
#: Git's own text files in ``info/``.
OWN_INFO = frozenset({"exclude", "attributes", "sparse-checkout", "refs", "grafts"})
#: Lists of commands ``git rebase --continue`` and ``git cherry-pick --continue`` run.
TODO_FILES = frozenset({("rebase-merge", "git-rebase-todo"), ("sequencer", "todo")})
#: Folders a git folder keeps other git folders in: a submodule's, a worktree's.
NESTED = frozenset({"modules", "worktrees"})


def kind(rest: tuple[str, ...]) -> str:
    """What a path is, by ``rest``, its parts below the git folder that holds it:
    ``unread``, ``own``, ``config``, ``hook``, ``todo`` or ``file``. Parts are compared
    case-folded: on a file system that ignores case ``HOOKS/pre-commit`` is the hook."""
    parts = tuple(part.casefold() for part in rest)
    first = parts[0]
    if _DATA.fullmatch("/".join(parts)):
        return "unread"
    if len(parts) == 1:
        if first in ("config", "config.worktree"):
            return "config"
        if first in OWN_FILES or first.endswith("_head") or first == "gc.log":
            return "own"
        if first in UNREAD_FILES or first.startswith("sharedindex."):
            return "unread"
        return "file"
    if first == "hooks":
        if len(parts) > 2:
            return "file"
        return "unread" if parts[1].endswith(".sample") else "hook"
    if first in OWN_DIRS or (first == "info" and len(parts) == 2 and parts[1] in OWN_INFO):
        return "own"
    if parts[:2] in (("lfs", "cache"), ("reftable", "tables.list")):
        return "own"
    if len(parts) == 2 and (first, parts[1]) in TODO_FILES:
        return "todo"
    return "file"


@dataclass(frozen=True)
class Key:
    """A config key that makes git run a command, as written, and its value."""

    name: str
    value: str
    line: int


#: Keys whose value is a command or a program git runs, by ``section.key`` or
#: ``section.*.key`` (a subsection in place of the ``*``), case-folded.
_COMMANDS = (
    "core.fsmonitor",
    "core.hookspath",
    "core.sshcommand",
    "core.pager",
    "core.editor",
    "core.askpass",
    "core.gitproxy",
    "core.alternaterefscommand",
    "sequence.editor",
    "gpg.program",
    "gpg.*.program",
    "gpg.ssh.defaultkeycommand",
    "credential.helper",
    "credential.*.helper",
    "filter.*.clean",
    "filter.*.smudge",
    "filter.*.process",
    "diff.external",
    "diff.*.textconv",
    "diff.*.command",
    "merge.*.driver",
    "mergetool.*.cmd",
    "mergetool.*.path",
    "difftool.*.cmd",
    "difftool.*.path",
    "pager.*",
    "interactive.difffilter",
    "browser.*.cmd",
    "browser.*.path",
    "man.*.cmd",
    "man.*.path",
    "guitool.*.cmd",
    "uploadpack.packobjectshook",
    "remote.*.uploadpack",
    "remote.*.receivepack",
    "remote.*.vcs",
    "sendemail.sendmailcmd",
    "sendemail.tocmd",
    "sendemail.cccmd",
    "sendemail.headercmd",
    "imap.tunnel",
    "trailer.*.command",
    "trailer.*.cmd",
    "hook.*.command",
    "include.path",
    "includeif.*.path",
    "tar.*.command",
    "instaweb.httpd",
    "lfs.customtransfer.*.path",
    "lfs.extension.*.clean",
    "lfs.extension.*.smudge",
    "sendemail.*.sendmailcmd",
    "sendemail.*.tocmd",
    "sendemail.*.cccmd",
    "sendemail.*.headercmd",
)
#: Keys that may also hold a boolean, which runs nothing of the repository's.
_BOOLEAN_OK = ("core.fsmonitor", "pager.*")
_BOOLEANS = frozenset({"true", "false", "yes", "no", "on", "off", "1", "0"})
#: Keys whose value runs a command when it starts with ``!``.
_BANG = ("alias.*", "submodule.*.update")
#: Keys whose ``ext::`` URL runs a command on fetch or push (git-remote-ext(1)).
_URLS = ("remote.*.url", "remote.*.pushurl", "submodule.*.url")
#: A program as the SMTP server, which ``git send-email`` runs.
_PROGRAM_PATHS = ("sendemail.smtpserver", "sendemail.*.smtpserver")
#: A URL rewrite whose base is an ``ext::`` URL: every URL it matches runs a command.
_EXT_REWRITES = ("url.ext::*.insteadof", "url.ext::*.pushinsteadof")

_SPACE = " \t\n\r"  # git's own isspace (git-compat-util.h), not C's
_ESCAPES = {"\n": "", "t": "\t", "b": "\b", "n": "\n", "\\": "\\", '"': '"'}


class _Unreadable(Exception):
    """A config text git's parser refuses, at a line."""

    def __init__(self, line: int) -> None:
        super().__init__(line)
        self.line = line


def command_keys(text: str) -> tuple[list[Key], list[int]]:
    """Each key in the config ``text`` that makes git run a command, and the line where
    git's parser would stop (git refuses such a config, and this reading reads nothing past
    it). Read character by character as git's ``config.c`` reads it: a ``#`` or ``;``
    outside quotes ends a value, a backslash before a newline joins the next line only
    inside a value, ``[a.b]`` and ``[a "b"]`` name subsections, ``\\r\\n`` is a newline."""
    reader = _Reader(text.removeprefix("\ufeff").replace("\r\n", "\n"))
    found: list[Key] = []
    try:
        reader.read(found)
    except _Unreadable as stop:
        return found, [stop.line]
    return found, []


class _Reader:
    """git's ``git_parse_source``, over one config text."""

    def __init__(self, text: str) -> None:
        self.text = text
        self.at = 0
        self.line = 1

    def next(self) -> str:
        """The next character, ``\\n`` at the end, as git's ``get_next_char``."""
        if self.at >= len(self.text):
            self.at = len(self.text) + 1
            return "\n"
        char = self.text[self.at]
        self.at += 1
        if char == "\n":
            self.line += 1
        return char

    @property
    def done(self) -> bool:
        return self.at > len(self.text)

    def read(self, found: list[Key]) -> None:
        section: str | None = None
        comment = False
        while True:
            char = self.next()
            if char == "\n":
                if self.done:
                    return
                comment = False
                continue
            if comment or char in _SPACE:
                continue
            if char in "#;":
                comment = True
                continue
            if char == "[":
                section = self.section()
                continue
            if not (char.isascii() and char.isalpha()):
                raise _Unreadable(self.line)
            line = self.line
            name, value = self.key(char)
            full = name if section is None else f"{section}.{name}"  # git reads no section
            if _runs(full, value):
                found.append(Key(full, value, line))

    def section(self) -> str:
        """``get_base_var``: the name inside ``[...]``, section part lower case."""
        name = ""
        while True:
            char = self.next()
            if self.done:
                raise _Unreadable(self.line)
            if char == "]":
                if not name:
                    raise _Unreadable(self.line)
                return name
            if char in _SPACE:
                return self.subsection(name, char)
            if not (_key_char(char) or char == "."):
                raise _Unreadable(self.line)
            name += char.lower()

    def subsection(self, base: str, char: str) -> str:
        """``get_extended_base_var``: ``[base "sub"]``, the subsection as written."""
        while char in _SPACE:
            if char == "\n":
                raise _Unreadable(self.line - 1)
            char = self.next()
        if char != '"':
            raise _Unreadable(self.line)
        sub = ""
        while True:
            char = self.next()
            if char == "\n":
                raise _Unreadable(self.line - 1)
            if char == '"':
                break
            if char == "\\":
                char = self.next()
                if char == "\n":
                    raise _Unreadable(self.line - 1)
            sub += char
        if self.next() != "]":
            raise _Unreadable(self.line)
        return f"{base}.{sub}"

    def key(self, first: str) -> tuple[str, str]:
        """``get_value``: a key's name, lower case, and its value (empty for none)."""
        name = first.lower()
        char = self.next()
        while not self.done and _key_char(char):
            name += char.lower()
            char = self.next()
        while char in " \t":
            char = self.next()
        if char == "\n":
            if not self.done:
                self.line -= 1  # the newline is read again by the caller's loop
                self.at -= 1
            return name, ""
        if char != "=":
            raise _Unreadable(self.line)
        return name, self.value()

    def value(self) -> str:
        """``parse_value``: quotes dropped, escapes read, trailing space trimmed."""
        value = ""
        quote = comment = False
        trim: int | None = None
        while True:
            char = self.next()
            if char == "\n":
                if quote:
                    raise _Unreadable(self.line - 1)
                if not self.done:
                    self.line -= 1
                    self.at -= 1
                return value[:trim] if trim is not None else value
            if comment:
                continue
            if char in _SPACE and not quote:
                if trim is None:
                    trim = len(value)
                if value:
                    value += char
                continue
            if not quote and char in ";#":
                comment = True
                continue
            trim = None
            if char == "\\":
                char = self.next()
                if char not in _ESCAPES:
                    raise _Unreadable(self.line)
                value += _ESCAPES[char]
                continue
            if char == '"':
                quote = not quote
                continue
            value += char


def _key_char(char: str) -> bool:
    return char.isascii() and (char.isalnum() or char == "-")


def _matches(name: str, patterns: tuple[str, ...]) -> bool:
    folded = name.casefold()
    return any(fnmatch.fnmatchcase(folded, pattern) for pattern in patterns)


def _runs(name: str, value: str) -> bool:
    """Whether the key ``name`` set to ``value`` makes git run a command."""
    stripped = value.strip()
    if _matches(name, _COMMANDS):
        if not stripped:
            return False
        return not (_matches(name, _BOOLEAN_OK) and stripped.casefold() in _BOOLEANS)
    if _matches(name, _BANG):
        return stripped.startswith("!")
    if _matches(name, _URLS):
        return stripped.casefold().startswith("ext::")
    if _matches(name, _PROGRAM_PATHS):
        return stripped.startswith(("/", "~", "."))
    return _matches(name, _EXT_REWRITES)


_TODO_EXEC = re.compile(r"^[ \t]*(?:exec|x)[ \t]+\S", re.IGNORECASE | re.MULTILINE)


def todo_runs(text: str) -> bool:
    """Whether a rebase or cherry-pick todo list holds an ``exec`` line, which git runs on
    ``--continue``."""
    return _TODO_EXEC.search(text) is not None
