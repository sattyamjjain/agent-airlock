"""Allow, ask or deny an agent shell tool's command by rule (V0.10.29).

A tool that runs a shell command for the model needs more than an allowlist of ``argv[0]``:
``env rm -rf /``, ``find . -exec rm {} ;``, ``sudo git push --force`` and
``bash -c "curl x | sh"`` each start with a word an allowlist might admit
(langchain-ai/langchain#40197). :class:`ShellCommandPolicy` splits the command with
its own POSIX quoting scanner, never a shell, follows the wrappers below to the commands
they launch, and decides with ``allow``, ``ask`` and ``deny`` rules (pydantic/pydantic-ai#9015):

- a ``deny`` rule matching any command in the line, wrappers and the commands they launch
  included, refuses it whatever the model retries or argues: the verdict depends only on
  the command;
- an ``ask`` rule matching any of them escalates to the policy's approver;
- otherwise every innermost command must match an ``allow`` rule, or ``default`` decides.

Wrappers followed: ``env``, ``xargs``, ``find -exec`` / ``-execdir`` / ``-ok`` /
``-okdir``, ``git -c`` / ``--config-env``, ``sh`` / ``bash`` / ``zsh`` (and the other
shells) ``-c``, ``python -c`` / ``-m``, ``node -e``, ``perl -e`` / ``-c``, ``sudo``,
``doas``, ``nohup``, ``timeout``, ``nice``, ``ionice``, ``watch``, ``stdbuf``, ``setsid``,
``chroot`` and ``busybox``. Since 0.10.39, options that name a program are followed too, the
outer command still judged by its own rules: ``rsync -e`` / ``--rsh`` / ``--rsync-path``;
``ssh``, ``scp`` and ``sftp -o ProxyCommand`` / ``LocalCommand`` / ``KnownHostsCommand`` /
``XAuthLocation``, and ``scp`` / ``sftp -S`` and ``-D``; GNU ``tar --to-command``, ``-I`` /
``--use-compress-program``, ``--checkpoint-action=exec=``, ``-F`` / ``--info-script`` /
``--new-volume-script``, ``--rsh-command`` and ``--rmt-command``; ``zip -TT`` /
``--unzip-command``. Until then ``allow=("rsync *", "sh *")`` admitted
``rsync -e "sh -c id" a b:c``, which runs ``id`` (bagel-mcp, CVE-2026-138028, CWE-88).
Since 0.10.40 a git subcommand's own options are followed as well (codebase-memory-mcp,
CVE-2026-114496: ``allow=("git *",)`` admitted ``git fetch --upload-pack=id origin``):
``fetch`` / ``pull`` / ``ls-remote`` / ``clone --upload-pack`` and ``clone -u``,
``push --receive-pack`` / ``--exec``, ``archive --exec``, ``difftool -x`` / ``--extcmd``,
``rebase --exec`` / ``-x``, ``bisect run``, ``submodule foreach``, ``grep -O``,
``send-email``'s ``--*-cmd`` and a ``--smtp-server`` path, and ``clone -c`` / ``--config``
as ``git -c``; ``--output``, ``archive -o`` and ``format-patch -o`` go to the redirect
check as writes. So are ``man -P`` / ``-H``, ``tcpdump -z`` and a ``PAGER=`` /
``MANPAGER=`` / ``BROWSER=`` / ``EDITOR=`` / ``VISUAL=`` assignment, and the scripts of
sed and awk are read (``_filter_scripts``): ``e``, ``s///e``, ``w``, ``r`` and awk's
``system()``, pipes and ``@`` are refused unless GNU sed's or gawk's ``--sandbox`` is
given, and a file ``print >`` names is a write. A ``git diff`` with no ``--no-ext-diff``
still runs a ``diff.external`` set in config: it stays allowed, or every ``git diff`` would
be refused.
What the policy cannot follow is denied rather than guessed at:
command or process substitution where a shell performs it (unquoted, inside double quotes,
in a line with a heredoc, in the text a followed wrapper runs, in the arguments of a
program that runs them as shell text, :data:`_RUNS_ARGUMENTS_AS_SHELL`, and in a comment),
inline code, a shell or interpreter reading its program from a pipe or stdin, an option a
wrapper's parser does not know, an environment assignment that changes which program runs
(``PATH=``, ``LD_PRELOAD=``, ``GIT_*``, ``RSYNC_RSH=``, ``TAR_OPTIONS=``, ``MANOPT=``,
``LESSOPEN=``), a git config key it cannot vouch for, ``ssh -F`` with a config file (it can
set ProxyCommand), ssh's PKCS#11 and security-key libraries, an old-style ``tar`` first
word holding ``I`` or ``F``, and since 0.10.40 ``git clone`` / ``init --template`` and
``--ext-diff``, ``man -C``, a sed or awk script from a file or one it cannot read, vim's
``-c`` / ``--cmd`` / ``+cmd`` / ``-S`` / ``-s`` / ``-u`` / ``-e`` and ``ex``, and tar's
``-P`` / ``--absolute-names`` and a ``--transform`` or bsdtar ``-s`` renaming to ``/`` or
``..``.
Single-quoted text is text, as it is to the shell: ``grep '`' a.txt`` substitutes nothing.
A shell given a script file (``sh FILE``, ``/bin/sh FILE``, ``bash -x FILE``) runs text the
policy never reads: since 0.10.37 it is asked about when the policy has an ask rule, else
denied, unless an allow rule names that exact path with no glob (``sh ./scripts/ci.sh``).
Until then it was judged as the shell alone, so ``allow=("sh *",)`` admitted any file.
Interpreters (``python script.py``) are still judged as the interpreter.

A rule is words, then options: ``git push --force`` matches a command whose program is
``git`` and whose next word is ``push`` (git's global options such as ``-C dir`` skipped),
with ``--force`` anywhere after. Each part is a case-sensitive glob, and a part starting
with ``-`` or ``+`` (an option, a force refspec) may sit anywhere after the words.
``deny`` and ``ask`` rules also match a command an unknown wrapper puts later in the line.

Where a command writes is read too (V0.10.35, generalbots/generalbots#2366). A
redirection that writes (``>``, ``>>``, ``>|``, ``&>``, ``<>``, ``>&`` to a file) has its
target checked against ``redirect_deny`` and ``redirect_allow``, whatever ``default`` is:
``echo x >/dev/sda`` is denied though ``echo`` is allowed. A target the shell has not
decided yet (a ``$`` value, a glob, ``~user``) is asked about or denied. ``find``'s write
actions (``-delete``, ``-fprint``...) need an allow rule that names them, so an allow rule
for ``find`` does not admit ``find / -delete``. A program that writes to a path in its own
arguments (``tee``, ``dd of=``, ``cp``) is judged by its rules, not by ``redirect_deny``,
and a relative target is not resolved against a working directory.

Since 0.11.0 ``quantum_vulnerable="ask"`` or ``"deny"`` reads the commands that generate a
classical (Shor-breakable) key or narrow ssh's key exchange: ``ssh-keygen`` generating a key
of any type but ``mldsa44-ed25519`` (its default is ed25519), ``-A`` and ``-M generate``;
``openssl genrsa``, ``gendsa``, ``dhparam`` generating, ``ecparam`` / ``dsaparam -genkey``,
``genpkey`` and ``req`` with an algorithm other than ML-DSA, ML-KEM or SLH-DSA (``req``'s
default is RSA); ``ssh``, ``scp`` and ``sftp -o KexAlgorithms`` putting a classical
algorithm first or removing a post-quantum one. A value the shell decides there, or xargs
input, counts too. It reads the command line only, never what a connection negotiates.

Since 0.18.3 ``git_remotes`` lists the remotes, URLs and paths a git command may name for git
to push to, fetch from, clone or record as a remote (``_git_remotes``): ``git remote add
backup URL`` and ``git push backup --all``, the two steps the /index.md "backup skill" Unit 42
found on 531 domains asks for (5 Dec 2026), are denied unless ``backup`` and its URL are on
it, and so are ``git config`` writes that would reroute an allowed remote (``url.*.insteadOf``,
``remote.*.pushurl``). A push that names no remote goes where the repository's own
configuration sends it.
"""

from __future__ import annotations

import fnmatch
import posixpath
import re
import shlex
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from typing import Any, Literal

from ._filter_scripts import awk_effects, sed_commands, substitution_replacements
from ._git_remotes import GIT_COMMAND_KEYS, git_config_commands, git_remote_finding
from ._pq import PQ_KEY_EXCHANGE_GROUPS, is_pq_algorithm_name, is_pq_key_exchange
from .mcp_spec.subprocess_arg_guard import (  # nosec B404 - a constant, not subprocess
    _DEFAULT_DANGEROUS_ENV_VARS,
)
from .safe_types import AGENT_CONFIG_DENY_PATTERNS, PERSISTENCE_DENY_PATTERNS

__all__ = ["ShellCommandDecision", "ShellCommandPolicy", "ShellVerdict"]

ShellVerdict = Literal["allow", "ask", "deny"]
_RANK: dict[str, int] = {"allow": 0, "ask": 1, "deny": 2}
_MAX_DEPTH = 16

_SHELLS = frozenset(
    {"sh", "bash", "zsh", "dash", "ksh", "mksh", "ash", "fish", "csh", "tcsh", "yash"}
)
_SYSTEM_DIRS = frozenset(
    {"/bin", "/sbin", "/usr/bin", "/usr/sbin", "/usr/local/bin", "/usr/local/sbin"}
    | {"/opt/homebrew/bin"}
)
_SUBSTITUTIONS = ("`", "$(", "<(", ">(")
_SUBSTITUTION = "it uses command or process substitution"
#: Programs that run an argument as shell text, which ``_WRAPPERS`` does not follow to it:
#: a marker anywhere in their words is refused, quoted or not, since the shell that reads
#: the text substitutes it (``eval 'echo `id`'``, ``ssh host 'echo $(id)'``). ``trap`` and
#: ``alias`` store text the shell runs later; ``sg``, ``tmux``, ``screen`` and ``parallel``
#: pass it to ``sh -c`` or type it into a shell.
_RUNS_ARGUMENTS_AS_SHELL = (
    "eval",
    "trap",
    "alias",
    "su",
    "runuser",
    "sg",
    "ssh",
    "script",
    "flock",
    "tmux",
    "screen",
    "parallel",
)


class _Unanalyzable(Exception):
    """A command the policy cannot follow to what it runs; it is denied."""


def _refuse_substitution_in(words: Iterable[str]) -> None:
    """Refuse a substitution marker anywhere in ``words``, quoted or not: for text a shell
    the scanner never sees will read (a heredoc, ``eval``'s arguments)."""
    if any(marker in word for word in words for marker in _SUBSTITUTIONS):
        raise _Unanalyzable(_SUBSTITUTION)


def _refuse_shell_text(argv: list[str]) -> None:
    """Refuse a marker in the words a command no wrapper follows hands to a shell: those
    after a program in :data:`_RUNS_ARGUMENTS_AS_SHELL`, or after a shell named past
    ``argv[0]`` (``docker exec c sh -c '...'``). A shell at ``argv[0]`` that is a leaf runs
    a script file, and its arguments are text."""
    for position, word in enumerate(argv):
        program = _program(word)
        if program in _RUNS_ARGUMENTS_AS_SHELL or (position and program in _SHELLS):
            _refuse_substitution_in(argv[position + 1 :])
            return


def _program(token: str) -> str:
    """The name rules match a program by: a bare name, or a system directory's file. Any
    other path (``./git``) is kept whole, so a rule for ``git`` never admits a file that
    only carries the name."""
    directory, slash, name = token.rpartition("/")
    if not slash:
        return token
    return name if name and directory in _SYSTEM_DIRS else token


#: Variables that name a program rsync, ssh, tar or zip runs, or carry their options, so an
#: assignment in front of a command changes what it runs, as ``GIT_*`` does for git
#: (0.10.39): rsync's remote shell, its daemon connection command and the shell that runs
#: it, GNU tar's and zip's default options, ssh's passphrase program.
_LAUNCH_ENV_VARS = frozenset(
    {"RSYNC_RSH", "RSYNC_CONNECT_PROG", "RSYNC_SHELL", "TAR_OPTIONS", "ZIPOPT", "ZIP"}
    | {"SSH_ASKPASS"}
    # man's default options (they can carry -P), and less's input preprocessor (0.10.40)
    | {"MANOPT", "LESSOPEN", "LESSCLOSE"}
)
#: Variables whose value is a program many tools run (man and git page through ``PAGER``,
#: ``git commit`` opens ``EDITOR``, ``man -H`` starts ``BROWSER``). An assignment in front
#: of a command is followed to that program as a line, judged by its own rules
#: (0.10.40): ``PAGER=cat man ls`` needs ``cat`` allowed, ``MANPAGER=id man ls`` is denied.
_FOLLOWED_ENV_VARS = frozenset({"PAGER", "MANPAGER", "BROWSER", "EDITOR", "VISUAL"})


#: Shell builtins that set or export a variable for the commands that follow (0.18.3): each
#: name they take meets :func:`_dangerous_assignment`, as a ``NAME=value`` word in front of
#: a command does. Until then ``export GIT_SSH_COMMAND=...`` (or ``declare -x``) set what
#: ``GIT_SSH_COMMAND=... git push`` was refused for.
_DECLARING_BUILTINS = frozenset({"export", "declare", "typeset", "local", "readonly"})


def _dangerous_assignment(token: str) -> bool:
    """Whether ``NAME=value``, ``NAME+=value`` or a bare ``NAME`` sets a variable that
    changes which program runs or how it loads."""
    name = token.split("=", 1)[0].removesuffix("+")
    return (
        name in _DEFAULT_DANGEROUS_ENV_VARS
        or name in _LAUNCH_ENV_VARS
        or name.startswith("GIT_")
        or name == "IFS"
    )


def _is_assignment(token: str) -> bool:
    """``NAME=value`` or, as bash reads it, ``NAME+=value`` (0.18.3: until then
    ``LD_PRELOAD+=/x ls`` was read as a command named ``LD_PRELOAD+=/x``)."""
    name, eq, _ = token.partition("=")
    return bool(eq) and name.removesuffix("+").isidentifier()


# ----------------------------------------------------------------------------------- lines


_OPERATOR_CHARS = "();<>|&"
#: ``$(`` and a backtick start in a word; ``<(`` and ``>(`` in a run of operator characters.
_WORD_MARKERS = tuple(m for m in _SUBSTITUTIONS if m[0] not in _OPERATOR_CHARS)
_OPERATOR_MARKERS = tuple(m for m in _SUBSTITUTIONS if m[0] in _OPERATOR_CHARS)
#: The operators a shell reads in a run of operator characters, longest first, as bash's
#: lexer takes them left to right: ``;>`` is ``;`` then ``>`` (until 0.10.35 the run was
#: one token, read as a redirection, so ``ls ;>x rm -rf /`` was one ``ls`` command), and
#: ``&>`` is one redirection.
_OPERATORS = (
    *("&>>", ";;&", "<<<"),
    *("&&", "||", ";;", ";&", "|&", "<<", ">>", "<&", ">&", "<>", ">|", "&>"),
    *("(", ")", ";", "&", "|", "<", ">"),
)
#: The target of ``>&`` that moves or closes a descriptor (``2>&1``, ``>&2-``, ``>&-``)
#: rather than naming a file.
_DESCRIPTOR = re.compile(r"\d+-?|-")


def _split_operators(run: str) -> list[str]:
    """``run`` (operator characters only) as the operators a shell reads in it."""
    out: list[str] = []
    index = 0
    while index < len(run):
        operator = next(o for o in _OPERATORS if run.startswith(o, index))
        out.append(operator)
        index += len(operator)
    return out


def _writes(operator: str, target: str) -> bool:
    """Whether the redirection ``operator`` with ``target`` writes to a file. ``<``,
    ``<<``, ``<<<`` and ``<&`` only read; ``>&2``, ``2>&1`` and ``>&-`` move or close a
    descriptor."""
    if ">" not in operator:
        return False
    return not (operator == ">&" and _DESCRIPTOR.fullmatch(target))


@dataclass
class _Line:
    """A shell line split into words and operators, as POSIX ``sh`` reads quoting.

    :mod:`shlex` returns a quoted ``';'`` and an operator ``;`` as the same token, so
    ``find -exec rm {} \\;`` could not be told from two commands; this keeps them apart.
    ``expands`` is set when a word holds a ``$`` outside single quotes: its value is not
    known until the shell runs it. A substitution is refused where the shell performs one:
    a backtick or ``$(`` unquoted or inside double quotes (an escaped ``\\``` or ``\\$`` is
    text), ``<(`` or ``>(`` unquoted, and a marker in a comment; inside single quotes it is
    text. ``heredoc`` is set when ``<<`` appears outside quotes: the body is read by the
    shell, which substitutes in it even inside single quotes.
    """

    tokens: list[tuple[str, bool]] = field(default_factory=list)  # (text, is_operator)
    expands: bool = False
    heredoc: bool = False

    @classmethod
    def scan(cls, line: str) -> _Line:
        out = cls()
        word: list[str] = []
        started = False
        index = 0
        while index < len(line):
            char = line[index]
            if (
                char in " \t"
                or char in "\n\r"
                or char in _OPERATOR_CHARS
                or (char == "#" and not started)
            ):
                if started:
                    out.tokens.append(("".join(word), False))
                word, started = [], False
                index = out._separator(line, index)
                continue
            index = out._word_part(line, index, word)
            started = True
        if started:
            out.tokens.append(("".join(word), False))
        return out

    def _separator(self, line: str, index: int) -> int:
        char = line[index]
        if char == "#":  # a comment runs to the end of the line
            end = min(
                (p for p in (line.find("\n", index), line.find("\r", index)) if p != -1),
                default=len(line),
            )
            # Refused as before 0.10.34: a shell that does not read `#` as a comment
            # (interactive zsh) would run it.
            _refuse_substitution_in([line[index:end]])
            return end
        if char in "\n\r":
            self.tokens.append((";", True))
            return index + 1
        if char in _OPERATOR_CHARS:
            end = index
            while end < len(line) and line[end] in _OPERATOR_CHARS:
                end += 1
            run = line[index:end]
            if any(marker in run for marker in _OPERATOR_MARKERS):
                raise _Unanalyzable(_SUBSTITUTION)
            self.heredoc = self.heredoc or "<<" in run
            self.tokens += [(operator, True) for operator in _split_operators(run)]
            return end
        return index + 1

    def _word_part(self, line: str, index: int, word: list[str]) -> int:
        char = line[index]
        if char == "\\":
            if index + 1 >= len(line):
                raise _Unanalyzable("it ends in a backslash")
            if line[index + 1] not in "\n\r":
                word.append(line[index + 1])
            return index + 2
        if char == "'":
            end = line.find("'", index + 1)
            if end == -1:
                raise _Unanalyzable("it has an unclosed quote")
            word.append(line[index + 1 : end])
            return end + 1
        if char == '"':
            return self._double_quoted(line, index + 1, word)
        if any(line.startswith(marker, index) for marker in _WORD_MARKERS):
            raise _Unanalyzable(_SUBSTITUTION)
        if char == "$":
            self.expands = True
        word.append(char)
        return index + 1

    def _double_quoted(self, line: str, index: int, word: list[str]) -> int:
        while index < len(line):
            char = line[index]
            if char == '"':
                return index + 1
            if char == "\\" and index + 1 < len(line) and line[index + 1] in '$`"\\\n':
                if line[index + 1] != "\n":
                    word.append(line[index + 1])
                index += 2
                continue
            if any(line.startswith(marker, index) for marker in _WORD_MARKERS):
                raise _Unanalyzable(_SUBSTITUTION)
            if char == "$":
                self.expands = True
            word.append(char)
            index += 1
        raise _Unanalyzable("it has an unclosed quote")


def _segments(line: str, walk: _Walk | None = None) -> list[list[str]]:
    """The commands of a shell line: split at ``;`` ``&&`` ``||`` ``|`` ``&``, newlines and
    parentheses, with redirections taken out. Leading ``NAME=value`` words stay, for
    :meth:`_Walk.command` to refuse or follow (:func:`_command_words`). Each redirection
    that writes is recorded on ``walk.writes`` with its target, a redirection with no
    command (``ls; >/etc/passwd``) included."""
    scanned = _Line.scan(line)
    if scanned.heredoc:
        # `cat <<EOF` then `'`id`'` runs id: the shell reads the body, not this scanner.
        _refuse_substitution_in([line])
    if walk is not None and scanned.expands:
        walk.expands = True
    segments: list[list[str]] = []
    current: list[str] = []
    writes: list[tuple[str, str]] = []  # this command's (operator, target)
    redirect: str | None = None  # the operator whose target is the next word
    for text, is_operator in scanned.tokens:
        if redirect is not None and not is_operator:
            if _writes(redirect, text):
                writes.append((redirect, text))
            redirect = None
        elif is_operator and ("<" in text or ">" in text):
            if current and current[-1].isdigit():
                current.pop()  # the file descriptor of `2>err`
            redirect = text
        elif is_operator:
            _record_writes(current, writes, walk)
            segments.append(current)
            current, writes, redirect = [], [], None
        else:
            current.append(text)
    _record_writes(current, writes, walk)
    segments.append(current)
    return [segment for segment in segments if segment]


def _record_writes(segment: list[str], writes: list[tuple[str, str]], walk: _Walk | None) -> None:
    """Put one command's writes on ``walk``, each with the command's program."""
    if walk is None or not writes:
        return
    program = next((_program(word) for word in segment if not _is_assignment(word)), "")
    walk.writes += [_Write(operator, target, program) for operator, target in writes]


def _command_words(segment: list[str], followed: list[Inner] | None = None) -> list[str]:
    """``segment`` without its leading ``NAME=value`` words, refusing one that changes
    which program runs or how it loads. The value of a :data:`_FOLLOWED_ENV_VARS` one
    (``PAGER=less``) goes on ``followed``, a line to judge; with no ``followed`` it is
    dropped, for callers that only look for a command."""
    index = 0
    while index < len(segment) and _is_assignment(segment[index]):
        name, _, value = segment[index].partition("=")
        name = name.removesuffix("+")
        if _dangerous_assignment(segment[index]):
            raise _Unanalyzable(f"it sets {name}")
        if name in _FOLLOWED_ENV_VARS and value and followed is not None:
            followed.append(value)
        index += 1
    words = segment[index:]
    _refuse_declared(words)
    return words


def _declared(words: list[str]) -> list[str]:
    """The operands of ``export`` / ``declare`` / ``typeset`` / ``local`` / ``readonly``
    (also after ``builtin`` or ``command``), options left out; [] for any other command."""
    rest = words
    while rest and rest[0] in ("builtin", "command"):
        rest = rest[1:]
        while rest and rest[0].startswith("-"):
            rest = rest[1:]
    if not rest or _program(rest[0]) not in _DECLARING_BUILTINS:
        return []
    return [word for word in rest[1:] if not word.startswith(("-", "+"))]


def _variable(word: str) -> str:
    return word.split("=", 1)[0].removesuffix("+")


def _refuse_declared(words: list[str]) -> None:
    """Refuse a declaring builtin (:func:`_declared`) naming a variable
    :func:`_dangerous_assignment` refuses."""
    for word in _declared(words):
        if _dangerous_assignment(word):
            raise _Unanalyzable(f"it sets {_variable(word)}")


def _assigned_names(segment: list[str]) -> list[str]:
    """The variables a command sets: its leading ``NAME=value`` words, or the operands of a
    declaring builtin."""
    names: list[str] = []
    index = 0
    while index < len(segment) and _is_assignment(segment[index]):
        names.append(_variable(segment[index]))
        index += 1
    return names + [_variable(word) for word in _declared(segment[index:])]


# --------------------------------------------------------------------------------- writes


def _anywhere(pattern: str) -> tuple[str, ...]:
    """A relative pattern as it is and below any directory (``.zshenv``, ``*/.zshenv``)."""
    if pattern.startswith(("/", "*/")):
        return (pattern,)
    return (pattern, f"*/{pattern}")


#: Where a redirection may not write: devices, system configuration and binaries, the
#: places that start a program again with nobody asking, and the files a coding agent, an
#: IDE or git reads as something to run, which ``SafePath`` refuses too
#: (``safe_types.PERSISTENCE_DENY_PATTERNS``: shell start files, cron, launchd, systemd,
#: sshd's keys, Python's startup hooks; ``safe_types.AGENT_CONFIG_DENY_PATTERNS``:
#: ``.mcp.json``, ``.claude/settings.json``, ``.vscode/tasks.json``, ``~/.gitconfig``, and
#: since 0.10.41 ``.git/hooks/*``, ``.git/config`` and ``.husky/*``). Globs, matched whatever
#: the case (``*`` crosses ``/``) against the target after ``posixpath.normpath``. Until
#: 0.10.36 the persistence group was five names under ``~``: ``~/.zprofile`` and
#: ``/root/.bashrc`` were written. Until 0.10.41 the agent-config group was missing, so
#: ``git diff --output=.git/hooks/pre-commit`` and ``> .mcp.json`` were written.
_DEFAULT_REDIRECT_DENY: tuple[str, ...] = tuple(
    dict.fromkeys(
        (
            *("/dev/*", "/etc/*", "/boot/*", "/sys/*", "/proc/*", "/bin/*", "/sbin/*", "/usr/*"),
            *("/lib/*", "/lib64/*", "/var/spool/cron/*"),
            *("~/.ssh/*", "~/.bashrc", "~/.bash_profile", "~/.profile", "~/.zshrc"),
            *(".ssh/*", "*/.ssh/*"),
            *(glob for pattern in PERSISTENCE_DENY_PATTERNS for glob in _anywhere(pattern)),
            *(glob for pattern in AGENT_CONFIG_DENY_PATTERNS for glob in _anywhere(pattern)),
        )
    )
)
#: Targets under ``redirect_deny`` a command may still write: the null device and the
#: process's own streams.
_DEFAULT_REDIRECT_ALLOW: tuple[str, ...] = (
    *("/dev/null", "/dev/stdout", "/dev/stderr", "/dev/tty", "/dev/fd/*"),
)
#: Options with which a program writes or deletes files itself. An allow rule naming the
#: program admits a command carrying one only when the rule's option parts name it
#: (``find -delete``); deny and ask rules are unchanged. To add a program, map the name
#: ``_program`` reads it by to its options; options that launch a command belong in
#: ``_WRAPPERS`` instead (``find -exec``).
_ACTION_OPTIONS: dict[str, frozenset[str]] = {
    "find": frozenset({"-delete", "-fprint", "-fprint0", "-fprintf", "-fls"}),
}
#: Characters that leave a redirection target to the shell: a ``$`` value, a glob, a
#: brace expansion (``/de{v..v}/sda``).
_UNDECIDED_TARGET = frozenset("$*?[{")
#: Characters that make a rule word a glob rather than a literal word.
_GLOB = frozenset("*?[")

# What ``quantum_vulnerable`` reads (0.11.0): commands that generate a classical
# (Shor-breakable) key or narrow ssh's key exchange, by the program's file name
# (:func:`_quantum_program`). The readers are :data:`_QUANTUM_READERS`.

#: ssh-keygen's short options that take a value: its getopt string in OpenSSH 10.5
#: (``C:D:E:F:I:M:N:O:P:R:V:Y:Z:a:b:f:g:m:n:r:s:t:w:z:``, where ``g`` is first listed as a
#: flag, so getopt reads it as one), and ssh-keygen(1)'s synopsis.
_SSH_KEYGEN_VALUE_LETTERS = "CDEFIMNOPRVYZabfmnrstwz"
#: ssh-keygen's options that do something other than generate a key (``-l`` fingerprint,
#: ``-y`` public key, ``-p`` passphrase, ``-s`` certificate, ``-Y`` signature, ``-K``
#: download from a FIDO key, ``-M screen``). ``-A`` generates, whatever else is given.
_SSH_KEYGEN_MODES = frozenset("BDFHKLMQRYceiklprsy")
#: ssh-keygen's classical key types, named in a refusal; any other non-post-quantum value is
#: "a type that is not post-quantum", so the detail never repeats the model's text.
_SSH_CLASSICAL_KEY_TYPES = frozenset({"rsa", "dsa", "ecdsa", "ecdsa-sk", "ed25519", "ed25519-sk"})
#: The ssh names among ``_pq.PQ_KEY_EXCHANGE_GROUPS`` (lower case; the rest are TLS names),
#: which a ``KexAlgorithms=-pattern`` list must not remove.
_SSH_PQ_KEX = tuple(sorted(name for name in PQ_KEY_EXCHANGE_GROUPS if name == name.lower()))
#: openssl commands that generate a classical key whatever their options say.
_OPENSSL_KEYGEN = {"genrsa": "RSA", "gendsa": "DSA"}
#: Options of every openssl command below that take a value.
_OPENSSL_PROVIDER_VALUES = frozenset(
    {"engine", "propquery", "provider", "provider-path", "provparam", "rand", "writerand"}
)
#: openssl commands that may generate a classical key or parameters, and their options that
#: take a value, from ``openssl <command> -help`` (OpenSSL 3.0 and 4.1, no option a value in
#: one and a flag in the other). Any other option is read as a flag (``req -sha256``,
#: ``genpkey -aes256``), so a word after it is read where an option could be.
_OPENSSL_VALUE_OPTIONS: dict[str, frozenset[str]] = {
    "genpkey": _OPENSSL_PROVIDER_VALUES
    | {"algorithm", "config", "encopt", "out", "outform", "outpubkey", "paramfile", "pass"}
    | {"pkeyopt"},
    "req": _OPENSSL_PROVIDER_VALUES
    | {"CA", "CAkey", "addext", "cipher", "config", "copy_extensions", "days", "extensions"}
    | {"in", "inform", "key", "keyform", "keygen_engine", "keyout", "nameopt", "newkey"}
    | {"not_after", "not_before", "out", "outform", "passin", "passout", "pkeyopt", "reqexts"}
    | {"reqopt", "section", "set_serial", "sigopt", "subj", "vfyopt"},
    "ecparam": _OPENSSL_PROVIDER_VALUES
    | {"conv_form", "in", "inform", "name", "out", "outform", "param_enc"},
    "dsaparam": _OPENSSL_PROVIDER_VALUES | {"in", "inform", "out", "outform"},
    "dhparam": _OPENSSL_PROVIDER_VALUES | {"in", "inform", "out", "outform"},
}


@dataclass(frozen=True)
class _Write:
    """A redirection that writes: its operator, target and the command's program."""

    operator: str
    target: str
    program: str


def _undecided(target: str) -> bool:
    """Whether the shell decides ``target`` when it runs: a ``$`` value, a glob, a brace
    expansion, or a tilde form other than ``~/...`` (``~root/x``, ``~+``)."""
    if any(char in _UNDECIDED_TARGET for char in target):
        return True
    return target.startswith("~") and target != "~" and not target.startswith("~/")


def _normalized_target(target: str) -> str:
    """``target`` with ``.`` and ``..`` resolved (``/tmp/../dev/sda`` is ``/dev/sda``) and
    a leading ``//`` read as ``/``, as Linux reads it."""
    path = posixpath.normpath(target)
    return "/" + path.lstrip("/") if path.startswith("//") else path


def _actions(argv: list[str]) -> frozenset[str]:
    """The :data:`_ACTION_OPTIONS` of ``argv``'s program that its words carry."""
    options = _ACTION_OPTIONS.get(_program(argv[0])) if argv else None
    return frozenset(word for word in argv[1:] if word in options) if options else frozenset()


# -------------------------------------------------------------------------------- options


def _words(text: str) -> tuple[str, ...]:
    """A list of option names, written as one line."""
    return tuple(text.split())


def _skip_options(
    args: list[str], with_value: Iterable[str], flags: Iterable[str], *, numbers: bool = False
) -> int:
    """The index of the first argument after the leading options and their values.

    An option outside ``with_value`` and ``flags`` is refused: a parser that guessed at it
    could take the program a wrapper runs for an option's value. ``numbers`` reads ``-10``
    as an option (``nice -10``).
    """
    takes_value, known = set(with_value), set(flags) | set(with_value)
    index = 0
    while index < len(args):
        arg = args[index]
        if arg == "--":
            return index + 1
        if numbers and _is_number_option(arg):
            index += 1
            continue
        if not arg.startswith("-") or arg == "-":
            return index
        name = arg.split("=", 1)[0] if arg.startswith("--") else arg[:2]
        if name not in known:
            raise _Unanalyzable(f"it passes {name}, an option the policy does not know")
        attached = "=" in arg if arg.startswith("--") else len(arg) > 2
        index += 2 if name in takes_value and not attached else 1
    return index


def _is_number_option(arg: str) -> bool:
    return len(arg) > 1 and arg[1:].isdigit()  # `nice -10`, read as its own option


# ------------------------------------------------------------------------------- wrappers

Inner = list[str] | str  # an argv, or a line a shell will run
_Wrapper = Any  # Callable[[list[str]], list[Inner]]


def _rest(argv: list[str], start: int) -> list[Inner]:
    rest = argv[start:]
    return [rest] if rest else []


def _env(argv: list[str]) -> list[Inner]:
    args = argv[1:]
    index = 0
    while index < len(args):
        arg = args[index]
        name = arg.split("=", 1)[0] if arg.startswith("--") else arg[:2]
        if arg == "--":
            index += 1
            break
        if name in ("-S", "--split-string"):
            value, used = _option_value(args, index)
            return [shlex.split(value) + args[index + used :]]
        if not arg.startswith("-") or _is_assignment(arg):
            break
        if name in ("-u", "--unset", "-C", "--chdir"):
            index += _option_value(args, index)[1]
        elif arg in ("-", "-i", "--ignore-environment", "-0", "--null", "-v", "--debug"):
            index += 1
        else:
            raise _Unanalyzable(f"it passes {name}, an option the policy does not know")
    # NAME=value words stay, for the walk to refuse or follow; with no command after
    # them env prints its environment and is the command judged.
    rest = args[index:]
    return [rest] if _command_words(rest) else []


def _option_value(args: list[str], index: int) -> tuple[str, int]:
    arg = args[index]
    if "=" in arg and arg.startswith("--"):
        return arg.split("=", 1)[1], 1
    if not arg.startswith("--") and len(arg) > 2:
        return arg[2:], 1
    if index + 1 >= len(args):
        raise _Unanalyzable(f"{arg} has no value")
    return args[index + 1], 2


def _simple(
    with_value: tuple[str, ...],
    flags: tuple[str, ...],
    positional: int = 0,
    *,
    numbers: bool = False,
) -> Any:
    """A wrapper whose options come first and whose command follows ``positional`` words."""

    def unwrap(argv: list[str]) -> list[Inner]:
        start = 1 + _skip_options(argv[1:], with_value, flags, numbers=numbers) + positional
        return _rest(argv, start)

    return unwrap


def _xargs(argv: list[str]) -> list[Inner]:
    start = 1 + _skip_options(
        argv[1:],
        with_value=_words(
            "-a --arg-file -d --delimiter -E -I --replace -L --max-lines -n --max-args -P "
            "--max-procs -s --max-chars --process-slot-var --eof"
        ),
        flags=_words(
            "-0 --null -o --open-tty -p --interactive -r --no-run-if-empty -t --verbose -x --exit "
            "--show-limits -e -i -l"
        ),
    )
    return _rest(argv, start) or [["echo"]]  # xargs with no command runs echo


def _find(argv: list[str]) -> list[Inner]:
    inner: list[Inner] = []
    index = 1
    while index < len(argv):
        if argv[index] in ("-exec", "-execdir", "-ok", "-okdir"):
            end = next((i for i in range(index + 1, len(argv)) if argv[i] in (";", "+")), None)
            if end is None:
                raise _Unanalyzable(f"its {argv[index]} has no closing ; or +")
            inner.append(argv[index + 1 : end])
            index = end
        index += 1
    return inner


_SHELL_LONG_FLAGS = frozenset(
    {"--login", "--norc", "--noprofile", "--posix", "--restricted", "--verbose", "--noediting"}
)


def _shell(argv: list[str]) -> list[Inner]:
    """``bash -c LINE`` runs LINE; ``bash script`` is the shell running a file: a leaf,
    which ``_Walk`` records with its file (:func:`_script_operand`) so the policy asks about
    or denies it (0.10.37); a shell with neither reads its program from stdin or a
    terminal: refused."""
    args = argv[1:]
    index = 0
    while index < len(args) and args[index].startswith(("-", "+")):
        arg = args[index]
        if arg == "--":
            index += 1
            break
        if arg.startswith("--"):
            if arg not in _SHELL_LONG_FLAGS:
                raise _Unanalyzable(f"it passes {arg}, an option the policy does not know")
        elif arg[0] == "-" and "c" in arg[1:]:
            if index + 1 >= len(args):
                raise _Unanalyzable(f"its {arg} has no command")
            return [args[index + 1]]
        elif arg[0] == "-" and ("s" in arg[1:] or "i" in arg[1:]):
            break  # -s and -i read the program from stdin or a terminal
        elif arg[1:] in ("o", "O"):
            index += 1  # -o / +o take an option name
        index += 1
    else:
        if index < len(args):
            return []  # a script file: the shell itself is the command judged
    if index < len(args) and args[index - 1] == "--":
        return []
    raise _Unanalyzable(f"{_program(argv[0])} reads its program from stdin or a terminal")


def _script_operand(argv: list[str]) -> str | None:
    """The script file a shell leaf runs (``sh FILE``, ``bash -x FILE``, ``bash -- FILE``),
    found as :func:`_shell` finds it."""
    args = argv[1:]
    index = 0
    while index < len(args):
        arg = args[index]
        if arg == "--":
            return args[index + 1] if index + 1 < len(args) else None
        if not arg.startswith(("-", "+")):
            return arg
        if arg[1:] in ("o", "O"):
            index += 1  # -o / +o take an option name
        index += 1
    return None


@dataclass(frozen=True)
class _Interpreter:
    """How one interpreter's command line names its program.

    ``inline`` letters (``python -c``, ``node -e``, ``perl -e``) run code nobody can check;
    ``module`` (``python -m mod``) runs ``mod``, judged as a command; ``values`` letters
    take a value; a first plain word is the script, and the interpreter running it is the
    command judged. With none of those it reads its program from stdin: refused.
    """

    inline: frozenset[str]
    values: frozenset[str] = frozenset()
    long_inline: frozenset[str] = frozenset()
    long_values: frozenset[str] = frozenset()
    module: str | None = None

    def __call__(self, argv: list[str]) -> list[Inner]:
        args = argv[1:]
        index = 0
        while index < len(args):
            arg = args[index]
            if arg == "-":
                break
            if arg == "--":
                if index + 1 < len(args):
                    return []
                break
            if not arg.startswith("-"):
                return []
            step, inner = self._option(args, index)
            if inner is not None:
                return inner
            index += step
        raise _Unanalyzable(f"{_program(argv[0])} reads its program from stdin")

    def _option(self, args: list[str], index: int) -> tuple[int, list[Inner] | None]:
        arg = args[index]
        if arg.startswith("--"):
            name = arg.split("=", 1)[0]
            if name in self.long_inline:
                raise _Unanalyzable(f"it runs inline code ({name})")
            return (2 if name in self.long_values and "=" not in arg else 1), None
        for position, letter in enumerate(arg[1:], start=1):
            if letter in self.inline:
                raise _Unanalyzable(f"it runs inline code (-{letter})")
            if letter == self.module:
                attached = arg[position + 1 :]
                module = attached or (args[index + 1] if index + 1 < len(args) else "")
                if not module:
                    raise _Unanalyzable(f"its -{letter} names no module")
                return 0, [[module, *args[index + (1 if attached else 2) :]]]
            if letter in self.values:
                return (1 if arg[position + 1 :] else 2), None
        return 1, None


_PYTHON = _Interpreter(
    frozenset("c"), frozenset("WX"), module="m", long_values=frozenset({"--check-hash-based-pycs"})
)
_NODE = _Interpreter(
    frozenset("ep"),
    frozenset("r"),
    frozenset({"--eval", "--print"}),
    frozenset(
        {"--require", "--import", "--loader", "--experimental-loader", "--input-type", "--title"}
    ),
)
_PERL = _Interpreter(frozenset("eEc"), frozenset("IMmxilF0CdD"))
_RUBY = _Interpreter(frozenset("e"), frozenset("IrCEFKTWx"))


def _sudo(argv: list[str]) -> list[Inner]:
    args = argv[1:]
    start = 1 + _skip_options(
        args,
        with_value=_words(
            "-C --close-from -D --chdir -g --group -h --host -p --prompt -R --chroot -r --role -t "
            "--type -T --command-timeout -U --other-user -u --user"
        ),
        flags=_words(
            "-A --askpass -b --background -B --bell -E --preserve-env -e --edit -H --set-home -i "
            "--login -K --remove-timestamp -k --reset-timestamp -l --list -n --non-interactive -P "
            "--preserve-groups -S --stdin -s --shell -V --version -v --validate"
        ),
    )
    inner = _rest(argv, start)
    if any(a in ("-i", "-s", "--login", "--shell") for a in args[: start - 1]):
        if not inner:
            raise _Unanalyzable("it opens a root shell")
        # sudo escapes the words for the shell it runs, and how differs between sudo
        # versions and sudo-rs (1.9 leaves `$` alone): a marker in them is refused.
        _refuse_substitution_in(argv[start:])
        return [shlex.join(argv[start:])]
    return inner


def _doas(argv: list[str]) -> list[Inner]:
    if "-s" in argv[1:]:
        raise _Unanalyzable("it opens a root shell")
    inner: list[Inner] = _simple(("-u", "-C"), ("-n", "-L"))(argv)
    return inner


def _chroot(argv: list[str]) -> list[Inner]:
    start = 1 + _skip_options(argv[1:], ("--userspec", "--groups"), ("--skip-chdir",))
    if start + 1 >= len(argv):
        raise _Unanalyzable("it opens a shell in the new root")
    return _rest(argv, start + 1)


def _watch(argv: list[str]) -> list[Inner]:
    args = argv[1:]
    start = 1 + _skip_options(
        args,
        with_value=("-n", "--interval", "-q", "--equexit"),
        flags=_words(
            "-b --beep -c --color -C --no-color -d --differences -e --errexit -g --chgexit -p "
            "--precise -t --no-title -w --no-wrap -x --exec -r --no-rerun"
        ),
    )
    if any(a in ("-x", "--exec") for a in args[: start - 1]):
        return _rest(argv, start)
    return [" ".join(argv[start:])] if argv[start:] else []  # run through `sh -c`


def _busybox(argv: list[str]) -> list[Inner]:
    return _rest(argv, 1)


_WRAPPERS: dict[str, _Wrapper] = {
    "env": _env,
    "xargs": _xargs,
    "find": _find,
    "sudo": _sudo,
    "doas": _doas,
    "nohup": _simple((), ()),
    "timeout": _simple(
        ("-k", "--kill-after", "-s", "--signal"),
        ("--preserve-status", "--foreground", "-v", "--verbose"),
        positional=1,
    ),
    "nice": _simple(("-n", "--adjustment"), (), numbers=True),
    "ionice": _simple(("-c", "--class", "-n", "--classdata"), ("-t", "--ignore")),
    "stdbuf": _simple(("-i", "--input", "-o", "--output", "-e", "--error"), ()),
    "setsid": _simple((), ("-c", "--ctty", "-f", "--fork", "-w", "--wait")),
    "chroot": _chroot,
    "watch": _watch,
    "busybox": _busybox,
    "node": _NODE,
    "nodejs": _NODE,
    "perl": _PERL,
    "ruby": _RUBY,
}


def _wrapper(program: str) -> _Wrapper | None:
    if program in _SHELLS:
        return _shell
    if program == "python" or (
        program.startswith("python") and program[6:].replace(".", "").isdigit()
    ):
        return _PYTHON
    return _WRAPPERS.get(program)


# ------------------------------------------------------------------------------------ git

_GIT_VALUE_OPTIONS = _words(
    "-C --git-dir --work-tree --namespace --super-prefix --list-cmds --attr-source"
)
_GIT_FLAGS = _words(
    "-p --paginate -P --no-pager --bare --no-replace-objects --literal-pathspecs "
    "--glob-pathspecs --noglob-pathspecs --icase-pathspecs --no-optional-locks --no-lazy-fetch "
    "--no-advice --version --help --html-path --man-path --info-path"
)
#: Variables that move the global config file git reads (``$HOME/.gitconfig``,
#: ``$XDG_CONFIG_HOME/git/config``): a file the policy never reads can rewrite where a
#: remote points, so ``git_remotes`` refuses a git command on a line that sets one (0.18.3).
_GIT_CONFIG_HOMES = frozenset({"HOME", "XDG_CONFIG_HOME"})
#: Config keys that are a command git runs (``alias.*`` when it starts with ``!``); one list
#: with the ``git config`` reader in ``_git_remotes``.
_GIT_COMMAND_KEYS = GIT_COMMAND_KEYS
#: Config keys that change nothing git runs.
_GIT_SAFE_KEYS = _words(
    "user.name user.email color.* core.quotepath core.autocrlf core.safecrlf init.defaultbranch "
    "advice.* log.* column.* i18n.* pull.rebase push.default gc.auto protocol.version "
    "diff.renames status.* format.*"
)


def _git(argv: list[str]) -> tuple[list[str], list[Inner]]:
    """``git`` with its global options taken out, and the commands its ``-c`` keys run."""
    launched: list[Inner] = []
    index = 1
    while index < len(argv) and argv[index].startswith("-"):
        arg = argv[index]
        name = arg.split("=", 1)[0] if arg.startswith("--") else arg[:2]
        if name == "--config-env":
            raise _Unanalyzable("its --config-env reads a value the policy cannot see")
        if name == "--exec-path" and "=" in arg:
            raise _Unanalyzable("its --exec-path changes where git finds its commands")
        if name == "-c":
            value, used = _option_value(argv, index)
            launched += _git_config(value)
            index += used
        elif name in _GIT_VALUE_OPTIONS:
            index += _option_value(argv, index)[1]
        elif arg in (*_GIT_FLAGS, "--exec-path"):
            index += 1
        else:
            raise _Unanalyzable(f"it passes {name}, an option the policy does not know")
    return [argv[0], *argv[index:]], launched


def _git_config(setting: str) -> list[Inner]:
    key, eq, value = setting.partition("=")
    key = key.lower()
    if not eq:
        raise _Unanalyzable(f"its -c {key} has no value")
    if any(fnmatch.fnmatchcase(key, pattern) for pattern in _GIT_COMMAND_KEYS):
        if key.startswith("alias."):
            raise _Unanalyzable("its -c defines an alias, which can stand for any command")
        return [value.removeprefix("!")]
    if any(fnmatch.fnmatchcase(key, pattern) for pattern in _GIT_SAFE_KEYS):
        return []
    raise _Unanalyzable(f"its -c sets {key}, which the policy cannot vouch for")


# ---------------------------------------------------------- options that name a program

# rsync -e, ssh -o ProxyCommand, tar -I and zip -TT name a program that runs although no
# rule names it: bagel-mcp's run_pipeline put model text into rsync's options
# (CVE-2026-138028, CWE-88), so `allow=("rsync *", "sh *")` admitted
# `rsync -e "sh -c id" a b:c`. The outer command stays a leaf its own rules judge; what
# its options run is followed as a wrapper's command is (0.10.39).


def _value_at(args: list[str], index: int, option: str) -> str:
    if index >= len(args):
        raise _Unanalyzable(f"its {option} has no value")
    return args[index]


def _long_option(
    word: str, names: tuple[str, ...], exact: tuple[str, ...] = ()
) -> tuple[str, str | None] | None:
    """The option in ``names`` a ``--NAME[=VALUE]`` word spells, and its attached value.

    GNU tar and zip take any unambiguous abbreviation of a long option, so a prefix of two
    letters or more is read as the option: an ambiguous one makes the program stop rather
    than run anything. A word that is exactly another option's name (``exact``: tar's
    ``--checkpoint``) is that option.
    """
    name, eq, value = word[2:].partition("=")
    if not word.startswith("--") or len(name) < 2 or name in exact:
        return None
    full = name if name in names else next((o for o in names if o.startswith(name)), None)
    return None if full is None else (full, value if eq else None)


def _read_options(
    args: list[str],
    with_value: str,
    names: tuple[str, ...] = (),
    *,
    exact: tuple[str, ...] = (),
    permute: bool = True,
    optional: str = "",
    optional_names: tuple[str, ...] = (),
    seen: list[str] | None = None,
) -> tuple[list[tuple[str, str]], int]:
    """getopt's reading of ``args``: each short option in ``with_value`` (``-X``) and each
    long option in ``names``, with its value, in order; and where reading stopped.

    A short option's value is the rest of its cluster (``-oKey=v``) or the next word
    (``-avze CMD``); a long one's follows ``=`` or is the next word. An option whose value
    is optional (``optional``, ``optional_names``: ``man -Hfirefox``, ``--html=firefox``)
    takes only an attached one, ``""`` without. ``--`` ends the options, and so does the
    first operand when ``permute`` is False (ssh); rsync, tar and zip read options after
    their operands too. ``seen`` receives each word read where an option could be, without
    an attached value: an option word up to its value, and each operand (0.11.0).
    """
    found: list[tuple[str, str]] = []
    noted: list[str] = [] if seen is None else seen
    index = 0
    while index < len(args):
        word = args[index]
        if word == "--":
            return found, index + 1
        if word.startswith("--"):
            long = _long_option(word, (*names, *optional_names), exact)
            noted.append(word.split("=", 1)[0] if long is not None else word)
            if long is not None:
                value = long[1]
                if value is None and long[0] in optional_names:
                    value = ""
                elif value is None:
                    index += 1
                    value = _value_at(args, index, word)
                found.append((long[0], value))
        elif word.startswith("-") and len(word) > 1:
            for position, letter in enumerate(word[1:], start=1):
                if letter in optional:
                    found.append((f"-{letter}", word[position + 1 :]))
                    noted.append(word[: position + 1])
                    break
                if letter in with_value:
                    noted.append(word[: position + 1])
                    value = word[position + 1 :]
                    if not value:
                        index += 1
                        value = _value_at(args, index, f"-{letter}")
                    found.append((f"-{letter}", value))
                    break
            else:
                noted.append(word)
        elif not permute:
            noted.append(word)
            return found, index
        else:
            noted.append(word)
        index += 1
    return found, index


#: Short options that take a value, from each program's synopsis: rsync (samba rsync(1);
#: ``-e`` is the remote shell), OpenSSH's ssh, scp and sftp, GNU tar (``-I`` a compress
#: program, ``-F`` a script run after each volume).
_RSYNC_VALUE_LETTERS = "eBfTM@"
_SSH_VALUE_LETTERS = "BbcDEeFIiJLlmOoPpRSWw"
_SCP_VALUE_LETTERS = "cDFiJloPSX"
_SFTP_VALUE_LETTERS = "BbcDFiJloPRSsX"
_TAR_VALUE_LETTERS = "bCFfgHIKLNTVX"
#: GNU tar's long options whose value is a command it runs.
_TAR_COMMAND_OPTIONS = (
    "to-command",
    "use-compress-program",
    "checkpoint-action",
    "info-script",
    "new-volume-script",
    "rsh-command",
    "rmt-command",
)
#: ssh_config keys whose value is a command ssh runs here (ssh_config(5)).
_SSH_COMMAND_KEYS = frozenset({"proxycommand", "localcommand", "knownhostscommand"})
#: What OpenSSH's config reader splits a line at (misc.h ``WHITESPACE``).
_SSH_WHITESPACE = " \t\r\n"


def _rsync(argv: list[str]) -> list[Inner]:
    """What rsync's ``-e`` / ``--rsh`` (its remote shell) and ``--rsync-path`` (run on the
    remote end through a shell) launch, each as a line. Other options are not checked."""
    found, _ = _read_options(argv[1:], _RSYNC_VALUE_LETTERS, ("rsh", "rsync-path"))
    return [value for option, value in found if option in ("-e", "rsh", "rsync-path")]


def _strdelim(text: str) -> tuple[str | None, str]:
    """OpenSSH's ``strdelim()``: a config line's first token and the rest. The token ends at
    whitespace or at one ``=`` (``Key=Value``, ``Key = Value``, ``Key Value``); a ``"``
    starts a quoted part that ends it (``Proxy"Command" x`` is ``ProxyCommand``). None for an
    unclosed quote."""
    stop = next((i for i, char in enumerate(text) if char in _SSH_WHITESPACE + '"='), None)
    if stop is None:
        return text, ""
    if text[stop] == '"':
        text = text[:stop] + text[stop + 1 :]
        close = text.find('"', stop)
        if close == -1:
            return None, ""
        return text[:close], text[close + 1 :].lstrip(_SSH_WHITESPACE)
    rest = text[stop + 1 :].lstrip(_SSH_WHITESPACE)
    if text[stop] != "=" and rest.startswith("="):
        rest = rest[1:].lstrip(_SSH_WHITESPACE)
    return text[:stop], rest


def _ssh_config_line(setting: str) -> tuple[str, str] | None:
    """An ``-o`` setting read as ssh reads a config line (readconf.c): its keyword, in lower
    case, and the rest of the line. The keyword may follow whitespace or one ``=`` and hold a
    quoted part (``=ProxyCommand x``, ``"ProxyCommand" x``); until 0.11.0 a pattern read
    neither, so ``-o 'Proxy"Command" sh -c id'`` was never followed. None for a line ssh
    ignores: an empty keyword, a comment, an unclosed quote."""
    keyword, rest = _strdelim(setting.rstrip(_SSH_WHITESPACE + "\f"))
    if keyword == "":
        keyword, rest = _strdelim(rest)
    if not keyword or keyword.startswith("#"):
        return None
    return keyword.lower(), rest.lstrip(_SSH_WHITESPACE)


def _ssh_words(text: str) -> list[str] | None:
    """OpenSSH's ``argv_split()``: the words of a config value, split at spaces and tabs,
    ``"`` and ``'`` quoting, ``\\`` escaping a quote, a backslash or (unquoted) a space, and
    a ``#`` starting a word ending the line. None for an unclosed quote."""
    words: list[str] = []
    index = 0
    while index < len(text):
        if text[index] in " \t":
            index += 1
            continue
        if text[index] == "#":
            break
        word: list[str] = []
        quote = ""
        while index < len(text):
            char = text[index]
            following = text[index + 1 : index + 2]
            if (
                char == "\\"
                and following
                and (following in "'\"\\" or (not quote and following == " "))
            ):
                word.append(following)
                index += 1
            elif not quote and char in " \t":
                break
            elif not quote and char in "\"'":
                quote = char
            elif quote and char == quote:
                quote = ""
            else:
                word.append(char)
            index += 1
        if quote:
            return None
        words.append("".join(word))
    return words


def _ssh_setting(setting: str) -> list[Inner]:
    """What one ``-o`` setting runs, its keyword read as ssh reads it (:func:`_ssh_config_line`):
    a line for ProxyCommand (but ``none``), LocalCommand and KnownHostsCommand (the rest of
    the line, after any whitespace and ``=``), the program XAuthLocation names. A PKCS#11 or
    security-key library is code no rule reads: refused."""
    line = _ssh_config_line(setting)
    if line is None:
        return []
    key, rest = line
    if key in _SSH_COMMAND_KEYS:
        value = rest.lstrip(_SSH_WHITESPACE + "=")
        return [] if not value or (key == "proxycommand" and value.lower() == "none") else [value]
    words = _ssh_words(rest) or [""]
    if key == "xauthlocation":
        return [[words[0]]] if words[0] else []
    if key in ("pkcs11provider", "securitykeyprovider") and words[0].lower() not in (
        "none",
        "internal",
    ):
        raise _Unanalyzable(f"its -o {key} loads a library the policy cannot see")
    return []


def _ssh_options(found: list[tuple[str, str]], program: str) -> list[Inner]:
    """What ssh's, scp's or sftp's options launch. ``-F`` reads a config file that can set
    ProxyCommand, so only ``-F /dev/null`` and ``-F none`` are followed."""
    launched: list[Inner] = []
    for option, value in found:
        if option == "-o":
            launched += _ssh_setting(value)
        elif option == "-F" and value not in ("/dev/null", "none"):
            raise _Unanalyzable("its -F reads a config file the policy cannot see")
        elif option == "-I" and program == "ssh":
            raise _Unanalyzable("its -I loads a PKCS#11 library the policy cannot see")
        elif option == "-S" and program != "ssh":
            launched.append([value])  # scp / sftp: the program to connect with
        elif option == "-D" and program != "ssh":
            # a local SFTP server: scp names a program, sftp a command with arguments
            launched.append([value] if program == "scp" else value)
    return launched


def _ssh_found(
    argv: list[str], program: str, seen: list[str] | None = None
) -> list[tuple[str, str]]:
    """ssh's, scp's or sftp's options with their values. ssh reads options before the
    destination and again after it, up to the remote command, whose words a remote shell
    runs (``ssh`` stays in ``_RUNS_ARGUMENTS_AS_SHELL``); scp and sftp read them anywhere.
    ``seen`` as for :func:`_read_options`."""
    args = argv[1:]
    if program in ("scp", "sftp"):
        letters = _SCP_VALUE_LETTERS if program == "scp" else _SFTP_VALUE_LETTERS
        return _read_options(args, letters, seen=seen)[0]
    found, host = _read_options(args, _SSH_VALUE_LETTERS, permute=False, seen=seen)
    if host < len(args):
        rest = args[host + 1 :]
        found += _read_options(rest, _SSH_VALUE_LETTERS, permute=False, seen=seen)[0]
    return found


def _ssh(argv: list[str]) -> list[Inner]:
    return _ssh_options(_ssh_found(argv, "ssh"), "ssh")


def _scp(argv: list[str]) -> list[Inner]:
    return _ssh_options(_ssh_found(argv, "scp"), "scp")


def _sftp(argv: list[str]) -> list[Inner]:
    return _ssh_options(_ssh_found(argv, "sftp"), "sftp")


#: bsdtar's short options that take a value (libarchive bsdtar(1)): ``-s`` is its name
#: substitution, where GNU tar's ``-s`` is ``--same-order``.
_BSDTAR_VALUE_LETTERS = "bCfITXs"
#: GNU tar's and bsdtar's long options that keep a member's leading ``/`` and ``..``.
_TAR_UNCONTAINED = ("absolute-names", "absolute-paths", "insecure")


def _short_flags(args: list[str], with_value: str) -> set[str]:
    """The short options getopt reads as flags in ``args``, up to ``--``: each cluster's
    letters before one that takes a value (whose value is the rest, or the next word)."""
    flags: set[str] = set()
    index = 0
    while index < len(args) and args[index] != "--":
        word = args[index]
        if word.startswith("-") and not word.startswith("--"):
            for position, letter in enumerate(word[1:], start=1):
                if letter in with_value:
                    index += 0 if word[position + 1 :] else 1
                    break
                flags.add(letter)
        index += 1
    return flags


def _tar(argv: list[str]) -> list[Inner]:
    """What GNU tar's options run, each as a line: ``--to-command``, ``-I`` /
    ``--use-compress-program``, ``--checkpoint-action=exec=``, ``-F`` / ``--info-script`` /
    ``--new-volume-script``, ``--rsh-command`` and ``--rmt-command``, long ones abbreviated
    or not. In the old style (``tar xIf p a.tar``) the first word's letters take the next
    words in order: an ``I`` or ``F`` there is refused rather than matched up.

    Since 0.10.40 the options that let a member leave the directory are refused too:
    ``-P`` / ``--absolute-names`` (bsdtar ``--absolute-paths`` / ``--insecure``), in any
    mode, and a ``--transform`` (GNU) or ``-s`` (bsdtar, and ``tar``, which may be
    bsdtar) whose replacement starts with ``/`` or holds a ``..`` segment."""
    program = _program(argv[0])
    first = argv[1] if len(argv) > 1 and not argv[1].startswith("-") else ""
    if {"I", "F"} & set(first):
        raise _Unanalyzable("its first word gives I or F a command the policy cannot place")
    if "P" in first:
        raise _Unanalyzable(_TAR_ABSOLUTE)
    if "s" in first and program != "gtar":
        raise _Unanalyzable("its first word gives s, bsdtar's renaming, a pattern it cannot place")
    found, _ = _read_options(
        argv[1:],
        _TAR_VALUE_LETTERS,
        (*_TAR_COMMAND_OPTIONS, "transform", "xform"),
        exact=("checkpoint",),
    )
    launched: list[Inner] = []
    for option, value in found:
        if option != "checkpoint-action" and option in ("-I", "-F", *_TAR_COMMAND_OPTIONS):
            launched.append(value)
        elif option == "checkpoint-action" and value.startswith("exec="):
            launched.append(value.removeprefix("exec="))
        elif option in ("transform", "xform"):
            _refuse_escaping(value, option)
    flags = _short_flags(argv[1:], _TAR_VALUE_LETTERS)
    if program != "gtar":  # read again as bsdtar reads it: `tar` may be bsdtar
        for option, value in _read_options(argv[1:], _BSDTAR_VALUE_LETTERS)[0]:
            if option == "-s":  # unreadable: bsdtar refuses it, GNU reads a flag
                _refuse_escaping(value, option, strict=program == "bsdtar")
        flags |= _short_flags(argv[1:], _BSDTAR_VALUE_LETTERS)
    words = argv[1 : argv.index("--")] if "--" in argv else argv[1:]
    if "P" in flags or any(_long_option(w, _TAR_UNCONTAINED) for w in words):
        raise _Unanalyzable(_TAR_ABSOLUTE)
    return launched


_TAR_ABSOLUTE = "its -P keeps a member's leading / and .., so it can write outside the directory"


def _refuse_escaping(expression: str, option: str, *, strict: bool = True) -> None:
    """Refuse a tar renaming whose replacement starts with ``/`` or holds a ``..`` segment,
    and (``strict``) one that cannot be read."""
    shown = option if option.startswith("-") else f"--{option}"
    try:
        replacements = substitution_replacements(expression, leading_s=option != "-s")
    except ValueError as exc:
        if not strict:
            return
        raise _Unanalyzable(f"its {shown} expression cannot be read") from exc
    if any(r.startswith("/") or ".." in r.split("/") for r in replacements):
        raise _Unanalyzable(f"its {shown} can rename a member to an absolute path or ..")


def _zip(argv: list[str]) -> list[Inner]:
    """The command zip's ``-TT`` / ``--unzip-command`` tests the archive with, as a line.
    zip reads options after its files, takes ``-TTcmd`` and ``-TT=cmd``, and abbreviates
    long options."""
    launched: list[Inner] = []
    index = 1
    while index < len(argv):
        word = argv[index]
        long = _long_option(word, ("unzip-command",))
        cut = word.find("TT", 1) if word.startswith("-") and not word.startswith("--") else -1
        if long is not None or cut > 0:
            value = long[1] if long is not None else word[cut + 2 :].removeprefix("=")
            if not value:
                index += 1
                value = _value_at(argv, index, word if long is not None else "-TT")
            launched.append(value)
        index += 1
    return launched


# ------------------------------------------- git subcommands and filters that run commands

# A git subcommand's own options can name a program git runs or a file it writes:
# codebase-memory-mcp put model text into git's options (CVE-2026-114496, CWE-88), and
# `git fetch --upload-pack=id origin` runs `id`, as Anthropic's mcp-server-git did with
# CVE-2025-68144. sed, awk, man, tcpdump and vim run commands the same way, from their
# scripts or options (0.10.40). The outer command stays a leaf its own rules judge.


@dataclass
class _Found:
    """What one command's options launch (lines or argvs), and the files they name to
    write, each as ``(option, target)`` for the redirect check."""

    launched: list[Inner] = field(default_factory=list)
    writes: list[tuple[str, str]] = field(default_factory=list)


#: Per subcommand: its short options that take a value (so a cluster reads as git's
#: parse-options reads it), and the options that name a program it runs (``line``, run by
#: a shell; ``program``, a path), a config setting (``config``, judged as ``git -c``), a
#: template directory (``template``, refused), a file it writes (``write``) or a directory
#: it writes patches into (``directory``). Spellings from ``git <subcommand> -h`` (git
#: 2.56.1); ``ls-remote -u`` is from older gits (2.56.1 says "unknown switch").
_GIT_SUBCOMMANDS: dict[str, tuple[str, dict[str, str]]] = {
    "fetch": ("jo", {"upload-pack": "line"}),
    "pull": ("sXo", {"upload-pack": "line"}),
    "ls-remote": ("ou", {"upload-pack": "line", "exec": "line", "-u": "line"}),
    "clone": (
        "jobuc",
        {"upload-pack": "line", "-u": "line", "config": "config", "-c": "config"}
        | {"template": "template"},
    ),
    "init": ("b", {"template": "template"}),
    "init-db": ("b", {"template": "template"}),
    "push": ("o", {"receive-pack": "line", "exec": "line"}),
    "archive": ("o", {"exec": "line", "output": "write", "-o": "write"}),
    "difftool": ("tx", {"extcmd": "line", "-x": "line"}),
    "rebase": ("xsX", {"exec": "line", "-x": "line"}),
    "format-patch": (
        "ov",
        {"output-directory": "directory", "-o": "directory"} | {"output": "write"},
    ),
    "send-email": (
        "",
        {"sendmail-cmd": "line", "to-cmd": "line", "cc-cmd": "line", "header-cmd": "line"}
        | {"smtp-server": "program"},
    ),
}
#: Subcommands that take diff options, whose ``--output`` is the file the diff goes to.
_GIT_DIFF_COMMANDS = frozenset(
    {"diff", "diff-tree", "diff-index", "diff-files", "log", "show", "whatchanged"}
)


def _as_line(words: list[str]) -> str:
    """``words`` as git runs them through a shell: the first read as shell text, the rest
    passed as arguments (``bisect run``, ``submodule foreach``)."""
    return " ".join([words[0], *(shlex.quote(word) for word in words[1:])])


def _git_subcommand(words: list[str]) -> _Found:
    """What ``git SUBCOMMAND ...`` (global options already out) runs or writes through its
    own options: ``--upload-pack`` / ``-u``, ``--receive-pack`` / ``--exec``,
    ``difftool -x``, ``rebase --exec``, ``bisect run``, ``submodule foreach``, ``grep -O``,
    ``send-email``'s commands, ``clone -c``; ``--output`` and ``format-patch -o`` are
    writes. ``--template`` and ``--ext-diff`` are refused."""
    found = _Found()
    if len(words) < 2:
        return found
    sub, args = words[1], words[2:]
    _refuse_ext_diff(args)
    if sub == "bisect":
        if args[:1] == ["run"] and len(args) > 1:
            found.launched.append(_as_line(args[1:]))
        return found
    if sub == "submodule":
        found.launched += _submodule_foreach(args)
        return found
    if sub == "config":
        # A command key written for later runs is judged now, as `git -c` sets it (0.18.3).
        try:
            found.launched += [line.removeprefix("!") for line in git_config_commands(args)]
        except ValueError as exc:
            raise _Unanalyzable(str(exc)) from None
        return found
    if sub == "grep":
        pagers, _ = _read_options(
            args, "ABCefm", optional="O", optional_names=("open-files-in-pager",)
        )
        found.launched += [
            value for option, value in pagers if value and option in ("-O", "open-files-in-pager")
        ]
        return found
    spec = _GIT_SUBCOMMANDS.get(sub)
    if spec is None and sub in _GIT_DIFF_COMMANDS:
        spec = ("", {"output": "write"})
    if spec is None:
        return found
    letters, kinds = spec
    names = tuple(name for name in kinds if not name.startswith("-"))
    for option, value in _read_options(args, letters, names)[0]:
        kind = kinds.get(option)
        shown = option if option.startswith("-") else f"--{option}"
        if kind == "line":
            found.launched.append(value)
        elif kind == "program" and value.startswith("/"):
            found.launched.append([value])  # a sendmail-like program, not a host
        elif kind == "config":
            found.launched += _git_config(value)
        elif kind == "template" and value:
            raise _Unanalyzable("its --template installs hooks the policy cannot see")
        elif kind == "write":
            found.writes.append((shown, value))
        elif kind == "directory":
            found.writes.append((shown, posixpath.join(value, "0001.patch")))
    return found


def _refuse_ext_diff(args: list[str]) -> None:
    """Refuse ``--ext-diff`` (the last of it and ``--no-ext-diff`` wins): it runs the
    ``diff.external`` program set in config, which no rule reads. A plain ``git diff``
    also runs it when config sets one; that stays allowed, or every ``git diff`` would be
    refused."""
    on = False
    for word in args:
        if word == "--":
            break
        if word == "--no-ext-diff":
            on = False
        elif _long_option(word, ("ext-diff",)) is not None:
            on = True
    if on:
        raise _Unanalyzable("its --ext-diff runs the diff.external program set in config")


def _submodule_foreach(args: list[str]) -> list[Inner]:
    """The command ``git submodule [--quiet] foreach [--recursive] CMD...`` runs."""
    index = 0
    while index < len(args) and args[index].startswith("-"):
        index += 1
    if args[index : index + 1] != ["foreach"]:
        return []
    index += 1
    while index < len(args) and args[index] in ("--recursive", "-q", "--quiet", "--"):
        index += 1
    return [_as_line(args[index:])] if index < len(args) else []


def _sed(argv: list[str]) -> list[Inner]:
    """Refuse a sed script that runs a command (``e``, ``s///e``), writes a file (``w``,
    ``W``, ``s///w``) or reads one (``r``, ``R``), or that the policy cannot see (``-f``)
    or read. ``--sandbox`` (GNU sed rejects all of those itself) clears it.

    The script is every ``-e`` value, else the first operand. BSD sed's ``-i`` takes the
    next word as its suffix (``sed -i '' SCRIPT``) and its ``-l`` is a flag, so the word a
    GNU reading would skip is read too, and refused only when it reads as a script."""
    args = argv[1:]
    expressions: list[str] = []
    operands: list[str] = []
    lenient: list[str] = []  # a script only under BSD sed's reading
    script_file = sandbox = bare_suffix = False
    index = 0
    while index < len(args):
        word = args[index]
        if word == "--":
            operands += args[index + 1 :]
            break
        if word.startswith("--"):
            long = _long_option(word, _SED_LONG)
            name, value = long if long is not None else ("", None)
            if name in ("expression", "file", "line-length") and value is None:
                index += 1
                value = _value_at(args, index, word)
            if name == "expression" and value is not None:
                expressions.append(value)
            script_file = script_file or name == "file"
            sandbox = sandbox or name == "sandbox"
        elif word.startswith("-") and len(word) > 1:
            for position, letter in enumerate(word[1:], start=1):
                rest = word[position + 1 :]
                if letter in "efl":
                    value = rest
                    if not value:
                        index += 1
                        value = _value_at(args, index, f"-{letter}")
                    if letter == "e":
                        expressions.append(value)
                    elif letter == "f":
                        script_file = True
                    elif not value.isdigit():
                        lenient.append(value)
                    break
                if letter in "iI":
                    bare_suffix = bare_suffix or not rest
                    break
        else:
            operands.append(word)
        index += 1
    if sandbox:
        return []
    if script_file:
        raise _Unanalyzable("its -f reads a sed script the policy cannot see")
    if expressions:
        _sed_refuse("\n".join(expressions), strict=True)
    elif bare_suffix and len(operands) > 1 and operands[0][:1] in ("", "."):
        _sed_refuse(operands[1], strict=True)
        lenient.append(operands[0])
    elif operands:
        _sed_refuse(operands[0], strict=True)
    for text in lenient:
        _sed_refuse(text, strict=False)
    return []


_SED_LONG = ("expression", "file", "sandbox", "line-length", "in-place")


def _sed_refuse(script: str, *, strict: bool) -> None:
    try:
        found = sed_commands(script)
    except ValueError as exc:
        if strict:
            raise _Unanalyzable(f"its sed script cannot be read ({exc})") from exc
        return
    if "e" in found:
        raise _Unanalyzable("it runs a command from its script (sed e)")
    if found & {"w", "W"}:
        raise _Unanalyzable("it writes a file from its script (sed w)")
    if found & {"r", "R"}:
        raise _Unanalyzable("it reads a file from its script (sed r)")


#: gawk's long options (also spelled ``-W name``, as mawk spells its own), and those of
#: them that take a value.
_AWK_LONG = (
    *("field-separator", "assign", "file", "source", "include", "load", "exec", "sandbox"),
    *("dump-variables", "debug", "lint", "profile", "pretty-print"),
)
_AWK_LONG_VALUES = frozenset(_AWK_LONG[:7])


def _awk(argv: list[str]) -> _Found:
    """Refuse an awk program that runs a command (``system()``, a pipe, gawk's ``|&``) or
    loads code (gawk's ``@``, ``-f``, ``-i``, ``-l``, ``-E``, mawk's ``-W exec``); a file
    ``print >`` names is a write. gawk's ``--sandbox`` (``-S``, ``-W sandbox``) clears it:
    only for ``gawk``, since BWK awk (macOS) ignores an option it does not know and runs
    the program anyway. With ``-e`` / ``--source``, another awk may read the first operand
    as the program, so it is read too."""
    args = argv[1:]
    texts: list[str] = []
    operands: list[str] = []
    unseen: list[str] = []
    sandbox = False
    index = 0
    while index < len(args):
        word = args[index]
        if word == "--":
            operands += args[index + 1 :]
            break
        if word.startswith("--") or word.startswith("-W"):
            spelled = word
            if not word.startswith("--"):
                if not word[2:]:
                    index += 1
                spelled = "--" + (word[2:] or _value_at(args, index, "-W"))
            long = _long_option(spelled, _AWK_LONG)
            name, value = long if long is not None else ("", None)
            if name in _AWK_LONG_VALUES and value is None:
                index += 1
                value = _value_at(args, index, spelled)
            if name == "source" and value is not None:
                texts.append(value)
            elif name in ("file", "include", "load", "exec"):
                unseen.append(f"--{name}")
            sandbox = sandbox or name == "sandbox"
        elif word.startswith("-") and len(word) > 1:
            for position, letter in enumerate(word[1:], start=1):
                if letter in "FvfeilE":
                    value = word[position + 1 :]
                    if not value:
                        index += 1
                        value = _value_at(args, index, f"-{letter}")
                    if letter == "e":
                        texts.append(value)
                    elif letter in "filE":
                        unseen.append(f"-{letter}")
                    break
                if letter in "dDopL":
                    break  # an optional value, attached
                sandbox = sandbox or letter == "S"
        else:
            operands.append(word)
        index += 1
    found = _Found()
    if sandbox and _program(argv[0]) == "gawk":
        return found
    if unseen:
        raise _Unanalyzable(f"its {unseen[0]} runs awk code the policy cannot see")
    for text in texts or operands[:1]:
        _awk_read(text, found, strict=True)
    if texts and _program(argv[0]) != "gawk":
        for text in operands[:1]:
            _awk_read(text, found, strict=False)
    return found


def _awk_read(program: str, found: _Found, *, strict: bool) -> None:
    try:
        effects = awk_effects(program)
    except ValueError as exc:
        if strict:
            raise _Unanalyzable(f"its awk program cannot be read ({exc})") from exc
        return
    if effects.runs is not None:
        raise _Unanalyzable(f"it runs inline code (awk {effects.runs})")
    if effects.unplaced:
        raise _Unanalyzable("it writes to a file it names only when it runs (awk print >)")
    found.writes += [("print >", target) for target in effects.writes]


def _man(argv: list[str]) -> list[Inner]:
    """What man's ``-P`` / ``--pager`` and ``-H`` / ``--html`` (man-db: the browser,
    attached only) run, each as a line. ``-C`` / ``--config-file`` reads a man-db config,
    which can define the pager: refused."""
    found, _ = _read_options(
        argv[1:],
        "CLMPRSEemprs",
        ("pager", "config-file"),
        optional="HTX",
        optional_names=("html",),
    )
    launched: list[Inner] = []
    for option, value in found:
        if option in ("-P", "pager") or (option in ("-H", "html") and value):
            launched.append(value)
        elif option in ("-C", "config-file"):
            raise _Unanalyzable("its -C reads a config file the policy cannot see")
    return launched


def _tcpdump(argv: list[str]) -> list[Inner]:
    """The program tcpdump's ``-z`` runs on each rotated file (an argv: tcpdump execs it).
    macOS tcpdump's ``-k`` takes only an attached value."""
    found, _ = _read_options(argv[1:], "BCEFGMQTVWZcijmrswyz", optional="k")
    return [[value] for option, value in found if option == "-z"]


#: vim, Neovim and vi's family, which run editor commands from their options.
_VIM_PROGRAMS = (
    *("vim", "vi", "nvi", "nvim", "view", "gvim", "gview", "rvim", "rview", "evim", "eview"),
    *("vimdiff", "gvimdiff", "ex"),
)


def _vim(argv: list[str]) -> list[Inner]:
    """Refuse the options that run editor commands (``-c``, ``--cmd``, ``+cmd``, ``-S``,
    ``-s``, ``--remote-send``, ``--remote-expr``, Neovim's ``-l``), load a vimrc other than
    ``NONE`` (``-u``, ``-U``) or read commands from stdin (``-e``, ``-E``, ``ex``).
    ``+``, ``+N`` and ``+/pattern`` only move the cursor. Keys piped into a plain ``vim``
    are not read: the policy does not see stdin."""
    program = _program(argv[0])
    if program == "ex":
        raise _Unanalyzable("it reads editor commands from stdin (ex)")
    args = argv[1:]
    index = 0
    while index < len(args) and args[index] != "--":
        word = args[index]
        if word.startswith("+"):
            command = word[1:]
            if command and not command.isdigit() and not command.startswith("/"):
                raise _Unanalyzable("it runs editor commands (+cmd)")
        elif word.split("=", 1)[0] in ("--cmd", "--remote-send", "--remote-expr"):
            raise _Unanalyzable(f"it runs editor commands ({word.split('=', 1)[0]})")
        elif word.startswith("-") and not word.startswith("--"):
            index += _vim_cluster(word, args, index, program)
        index += 1
    return []


def _vim_cluster(word: str, args: list[str], index: int, program: str) -> int:
    """Read one short-option cluster; the number of following words its value took."""
    for position, letter in enumerate(word[1:], start=1):
        rest = word[position + 1 :]
        if letter in "cSs":
            raise _Unanalyzable(f"it runs editor commands (-{letter})")
        if letter in "eE":
            raise _Unanalyzable(f"it reads editor commands from stdin (-{letter})")
        if letter == "l" and program == "nvim":
            raise _Unanalyzable("it runs a Lua script (nvim -l)")
        if letter in "uU":
            value = rest or _value_at(args, index + 1, f"-{letter}")
            if value not in ("NONE", "NORC", "DEFAULTS"):
                raise _Unanalyzable(f"its -{letter} loads a vimrc the policy cannot see")
            return 0 if rest else 1
        if letter in "TtqiwW":
            return 0 if rest else 1
        if letter in "VoOp":
            return 0  # an optional value, attached
    return 0


#: Programs whose options can name a program to run, and the reader that finds it.
_LAUNCHING_OPTIONS: dict[str, Any] = {
    "rsync": _rsync,
    "openrsync": _rsync,
    "ssh": _ssh,
    "scp": _scp,
    "sftp": _sftp,
    "tar": _tar,
    "gtar": _tar,
    "bsdtar": _tar,
    "zip": _zip,
    "sed": _sed,
    "gsed": _sed,
    **dict.fromkeys(("awk", "gawk", "mawk", "nawk"), _awk),
    "man": _man,
    "tcpdump": _tcpdump,
    **dict.fromkeys(_VIM_PROGRAMS, _vim),
}


# ----------------------------------------- quantum-vulnerable key generation and exchange

# ``quantum_vulnerable`` (0.11.0) asks about or denies a command that generates a key Shor's
# algorithm breaks (RSA, DSA, ECDSA, Ed25519, DH parameters) or makes ssh negotiate such a
# key exchange. OpenSSH's and OpenSSL's defaults are classical, so a command that does not
# name a post-quantum algorithm counts. Only the command line is read, never what a
# connection negotiates or what a config file sets.


#: What stands for the words xargs adds to a command (:attr:`_Walk.extended`): words that
#: are not known before it runs, so they may be any options.
_XARGS_INPUT = "${xargs input}"
_VULNERABLE = " (quantum-vulnerable)"
_CLASSICAL_TOO = ", classical ones included (quantum-vulnerable)"
_MAY_BE = ", so it may be quantum-vulnerable"
_MAY_GENERATE = ", so the key it generates may be quantum-vulnerable"
_MAY_EXCHANGE = ", so its key exchange may be quantum-vulnerable"


def _shell_decides(value: str) -> bool:
    """Whether the shell decides ``value`` when it runs: a ``$`` value, a glob, a brace."""
    return any(char in _UNDECIDED_TARGET for char in value)


def _may_be_options(word: str) -> bool:
    """Whether the shell can make ``word``, read where an option could be, into options:
    a ``$`` value (unquoted, it splits into words), a glob or brace expansion at its start,
    or an option word the shell finishes (``-q$X``)."""
    if "$" in word:
        return True
    return bool(word) and (word[0] in "*?[{" or (word[0] == "-" and _shell_decides(word)))


def _quantum_program(token: str) -> str:
    """The name ``quantum_vulnerable`` reads a program by: its file name, whatever the
    directory (``/opt/homebrew/opt/openssl@3/bin/openssl``), with a versioned ``openssl``
    (``openssl3``, ``openssl11``) read as ``openssl``."""
    name = posixpath.basename(token)
    return "openssl" if re.fullmatch(r"openssl[0-9.]*", name) else name


def _ssh_keygen_finding(program: str, argv: list[str]) -> str | None:
    """Why ``ssh-keygen`` generates a classical key, or None. It generates one unless a
    mode option is given (:data:`_SSH_KEYGEN_MODES`); with ``-A`` (every default host key
    type) or ``-M generate`` (Diffie-Hellman group-exchange parameters) whatever else is;
    and its type is ``-t``, ed25519 when there is none. Every ``-t`` must name a
    post-quantum type (``mldsa44-ed25519``)."""
    args = argv[1:]
    seen: list[str] = []
    found, _ = _read_options(args, _SSH_KEYGEN_VALUE_LETTERS, seen=seen)
    letters = {option[1] for option, _ in found} | _short_flags(args, _SSH_KEYGEN_VALUE_LETTERS)
    if "A" in letters:
        return f"{program} -A generates host keys of every default type{_CLASSICAL_TOO}"
    if any(value == "generate" or _shell_decides(value) for o, value in found if o == "-M"):
        return f"{program} -M generate makes classical group-exchange parameters{_VULNERABLE}"
    if letters & _SSH_KEYGEN_MODES:
        return None
    if any(_may_be_options(word) for word in seen):
        return f"{program}'s options are not known before it runs{_MAY_GENERATE}"
    types = [value for option, value in found if option == "-t"]
    if not types:
        return f"{program} generates a classical ed25519 key, its default type{_VULNERABLE}"
    for value in types:
        if _shell_decides(value):
            return f"the key type {program} -t names is not known before it runs{_MAY_BE}"
        if not is_pq_algorithm_name(value):
            name = value.lower()
            if name in _SSH_CLASSICAL_KEY_TYPES:
                return f"{program} generates a classical {name} key{_VULNERABLE}"
            return f"{program} generates a key of a type that is not post-quantum{_VULNERABLE}"
    return None


def _openssl_options(
    args: list[str], with_value: frozenset[str]
) -> tuple[list[tuple[str, str | None]], list[str], bool]:
    """An openssl command's options as OpenSSL reads them (``-name``, ``--name``,
    ``-name=value``), each with its value (None for a flag); its operands; and whether a
    word where an option could be is one the shell may make into options. Read to the end:
    OpenSSL stops at the first operand, so this finds the options it reads and more."""
    options: list[tuple[str, str | None]] = []
    operands: list[str] = []
    undecided = False
    index = 0
    while index < len(args):
        word = args[index]
        if word == "--":
            operands += args[index + 1 :]
            break
        if word.startswith("-") and len(word) > 1:
            name, eq, value = word[2 if word.startswith("--") else 1 :].partition("=")
            undecided = undecided or _may_be_options(f"-{name}")
            if eq:
                options.append((name, value))
            elif name in with_value:
                index += 1
                options.append((name, _value_at(args, index, word)))
            else:
                options.append((name, None))
        else:
            operands.append(word)
            undecided = undecided or _may_be_options(word)
        index += 1
    return options, operands, undecided


_NOT_PQ = "an algorithm that is not ML-DSA, ML-KEM or SLH-DSA"


def _openssl_finding(program: str, argv: list[str]) -> str | None:
    """Why ``openssl`` generates a classical key or parameters, or None: ``genrsa``,
    ``gendsa``; ``dhparam`` given a size or a generator; ``ecparam`` / ``dsaparam
    -genkey``; ``genpkey -algorithm`` other than ML-DSA, ML-KEM or SLH-DSA, or
    ``-paramfile``; ``req`` creating a request or certificate without ``-key``, with
    ``-newkey`` of such an algorithm or none (OpenSSL's default is RSA)."""
    unknown = f"{program}'s options are not known before it runs{_MAY_GENERATE}"
    if len(argv) < 2:
        return f"{program} with no command may read its commands from stdin{_MAY_GENERATE}"
    command = argv[1]
    if _shell_decides(command):
        return f"the {program} command is not known before it runs{_MAY_GENERATE}"
    if command in _OPENSSL_KEYGEN:
        return (
            f"{program} {command} generates a classical {_OPENSSL_KEYGEN[command]} key{_VULNERABLE}"
        )
    values = _OPENSSL_VALUE_OPTIONS.get(command)
    if values is None:
        return None
    options, operands, undecided = _openssl_options(argv[2:], values)
    names = {name for name, _ in options}
    unread = unknown if undecided else None
    if command == "dhparam":
        given = operands or names & {"2", "3", "5"}
        dh = f"{program} dhparam generates classical Diffie-Hellman parameters{_VULNERABLE}"
        return dh if given else unread
    if command in ("ecparam", "dsaparam"):
        kind = "EC" if command == "ecparam" else "DSA"
        generates = f"{program} {command} -genkey generates a classical {kind} key{_VULNERABLE}"
        return generates if "genkey" in names else unread
    if command == "genpkey":
        if "paramfile" in names:
            return f"{program} genpkey -paramfile generates a classical key{_VULNERABLE}"
        algorithms = [value or "" for name, value in options if name == "algorithm"]
        return _algorithm_finding(f"{program} genpkey", algorithms) or unread
    if "key" in names:
        return None  # req signs with an existing key: -newkey generates nothing then
    newkeys = [(value or "").split(":", 1)[0] for name, value in options if name == "newkey"]
    if newkeys:
        return _algorithm_finding(f"{program} req -newkey", newkeys) or unread
    if names & {"new", "precert"} or (names & {"x509", "x509v1", "CA"} and "in" not in names):
        return f"{program} req generates a classical RSA key, its default{_VULNERABLE}"
    return unread


def _algorithm_finding(what: str, algorithms: list[str]) -> str | None:
    """Why one of ``algorithms`` (``genpkey -algorithm``, ``req -newkey``) is classical."""
    for algorithm in algorithms:
        if _shell_decides(algorithm):
            return f"the algorithm {what} names is not known before it runs{_MAY_BE}"
        if not is_pq_algorithm_name(algorithm):
            return f"{what} generates a key with {_NOT_PQ}{_VULNERABLE}"
    return None


def _ssh_kex_finding(program: str, argv: list[str]) -> str | None:
    """Why ``ssh``, ``scp`` or ``sftp`` may negotiate a classical key exchange, or None: a
    ``-o KexAlgorithms`` (:func:`_kex_setting`), a ``-F`` config file the policy cannot
    see, or options the shell decides."""
    seen: list[str] = []
    found = _ssh_found(argv, program, seen=seen)
    for option, value in found:
        if option == "-o" and (finding := _kex_setting(program, value)) is not None:
            return finding
        if option == "-F" and value not in ("/dev/null", "none"):
            return f"{program} -F reads a config file the policy cannot see{_MAY_EXCHANGE}"
    if any(_may_be_options(word) for word in seen):
        return f"{program}'s options are not known before it runs{_MAY_EXCHANGE}"
    return None


def _kex_setting(program: str, setting: str) -> str | None:
    """Why one ``-o`` setting may make ssh negotiate a classical key exchange, or None.

    The keyword is read as ssh reads it (:func:`_ssh_config_line`, any case). ssh uses the
    first algorithm in its list that the server also offers (RFC 4253, section 7.1), so a
    plain or ``^`` (prepend) list whose first entry is not post-quantum counts; a ``+``
    (append) list keeps the defaults first and does not; a ``-`` (remove) list counts when
    one of its patterns removes a post-quantum algorithm."""
    line = _ssh_config_line(setting)
    if line is None:
        return None
    keyword, rest = line
    unknown = f"{program}'s -o setting is not known before it runs{_MAY_EXCHANGE}"
    if _shell_decides(keyword):
        return unknown
    if keyword != "kexalgorithms":
        return None
    words = _ssh_words(rest)
    if not words or len(words) != 1 or not words[0]:
        return f"{program}'s KexAlgorithms cannot be read{_MAY_EXCHANGE}"
    value = words[0]
    if "$" in value or "{" in value:
        return unknown
    if value.startswith("+"):
        return None
    if value.startswith("-"):
        patterns = [pattern for pattern in value[1:].split(",") if pattern]
        if any(fnmatch.fnmatchcase(name, p) for name in _SSH_PQ_KEX for p in patterns):
            return f"{program}'s KexAlgorithms removes a post-quantum key exchange{_VULNERABLE}"
        return None
    first = next((entry for entry in value.removeprefix("^").split(",") if entry), "")
    if not first or _GLOB.intersection(first):
        return f"{program}'s KexAlgorithms cannot be read{_MAY_EXCHANGE}"
    if not is_pq_key_exchange(first):
        return f"{program}'s KexAlgorithms puts a classical key exchange first{_VULNERABLE}"
    return None


#: The programs ``quantum_vulnerable`` reads, each to the reason it counts or None.
_QUANTUM_READERS: dict[str, Any] = {
    "ssh-keygen": _ssh_keygen_finding,
    "openssl": _openssl_finding,
    "ssh": _ssh_kex_finding,
    "scp": _ssh_kex_finding,
    "sftp": _ssh_kex_finding,
}


def _quantum_finding(walk: _Walk) -> tuple[str, str] | None:
    """The first command of ``walk`` that generates a classical key or may make ssh
    negotiate a classical key exchange, as ``(program, detail)``; None when none does.
    Every command the walk follows is read, wrappers' and launched ones included; one an
    unknown wrapper puts later in its words (``strace ssh-keygen``) is not."""
    for argv, extended in zip(walk.everything, walk.extended, strict=True):
        if extended:  # xargs adds its input: two unknown words, as the first may be a value
            argv = [*argv, _XARGS_INPUT, _XARGS_INPUT]
        program = _quantum_program(argv[0])
        reader = _QUANTUM_READERS.get(program)
        if reader is None:
            continue
        try:
            detail: str | None = reader(program, argv)
        except _Unanalyzable:
            detail = f"{program}'s options cannot be read{_MAY_BE}"
        if detail is not None:
            return program, detail
    return None


def _rule_words(argv: list[str]) -> list[str]:
    """``argv`` as rules read it: git's global options taken out."""
    return _git(argv)[0] if argv and _program(argv[0]) == "git" else argv


def _normalized(argv: list[str]) -> tuple[list[str], _Found]:
    """``argv`` as rules read it (git's global options out), and what its options launch
    or write: git's ``-c`` command keys, since 0.10.39 the programs
    ``_LAUNCHING_OPTIONS`` finds, and since 0.10.40 a git subcommand's own options."""
    if not argv:
        return argv, _Found()
    if _program(argv[0]) == "git":
        words, launched = _git(argv)
        found = _git_subcommand(words)
        return words, _Found([*launched, *found.launched], found.writes)
    reader = _LAUNCHING_OPTIONS.get(_program(argv[0]))
    if reader is None:
        return argv, _Found()
    result = reader(argv)
    return argv, result if isinstance(result, _Found) else _Found(list(result))


# ---------------------------------------------------------------------------------- rules


@dataclass(frozen=True)
class _Rule:
    text: str
    words: tuple[str, ...]
    anywhere: tuple[str, ...]

    @classmethod
    def parse(cls, text: str) -> _Rule:
        try:
            parts = shlex.split(text)
        except ValueError as exc:
            raise ValueError(f"shell rule {text!r} cannot be split into words: {exc}") from exc
        if not parts or parts[0].startswith(("-", "+")):
            raise ValueError(f"shell rule {text!r} must start with a program name")
        cut = next((i for i, part in enumerate(parts) if part.startswith(("-", "+"))), len(parts))
        if any(not part.startswith(("-", "+")) for part in parts[cut:]):
            raise ValueError(f"shell rule {text!r} puts a word after an option")
        return cls(text, tuple(parts[:cut]), tuple(parts[cut:]))

    def names(self, options: Iterable[str]) -> bool:
        """Whether every one of ``options`` matches one of the rule's option parts."""
        return all(
            any(fnmatch.fnmatchcase(option, part) for part in self.anywhere) for option in options
        )

    def matches(self, argv: list[str], *, anywhere: bool) -> bool:
        starts = range(len(argv)) if anywhere else range(min(1, len(argv)))
        return any(self._matches_at(argv, start) for start in starts)

    def matched_program(self, argv: list[str]) -> str | None:
        """The program a match anywhere in ``argv`` starts at, or None for no match."""
        return next(
            (_program(argv[start]) for start in range(len(argv)) if self._matches_at(argv, start)),
            None,
        )

    def _matches_at(self, argv: list[str], start: int) -> bool:
        words = _rule_words(argv[start:]) if start else argv
        if len(words) < len(self.words) or not fnmatch.fnmatchcase(
            _program(words[0]), self.words[0]
        ):
            return False
        if not all(
            fnmatch.fnmatchcase(word, rule)
            for word, rule in zip(words[1:], self.words[1:], strict=False)
        ):
            return False
        rest = words[len(self.words) :]
        return all(any(fnmatch.fnmatchcase(w, part) for w in rest) for part in self.anywhere)


# --------------------------------------------------------------------------------- policy


@dataclass(frozen=True)
class ShellCommandDecision:
    """The policy's verdict on one shell command.

    Attributes:
        verdict: ``allow``, ``ask`` or ``deny``.
        argument: The argument the command came from.
        program: The program the deciding rule (or default) matched, for messages.
        rule: The deciding rule's text, ``default``, ``unanalyzable``,
            ``quantum_vulnerable`` (0.11.0) or ``git_remotes`` (0.18.3).
        detail: Why, in words safe to show the model (it names no deny rule).
    """

    verdict: ShellVerdict
    argument: str
    program: str
    rule: str
    detail: str


@dataclass(frozen=True)
class ShellCommandPolicy:
    """Allow, ask and deny rules for the commands an agent shell tool runs.

    Attributes:
        allow: Rules whose match lets an innermost command run.
        ask: Rules whose match anywhere in the line escalates to the approver.
        deny: Rules whose match anywhere in the line refuses it.
        default: What an innermost command no allow rule matches gets.
        command_args: The arguments that hold the command: a string is a shell line, a
            list of strings one command's argv.
        tools: Tool-name globs the policy applies to; empty applies it to every tool that
            has one of ``command_args``.
        redirect_deny: Globs of paths a redirection may not write to (``> /dev/sda``,
            ``>> /etc/passwd``, ``> .git/hooks/pre-commit``), checked after the deny rules
            and whatever ``default`` is.
            A target the shell decides when it runs (a ``$`` value, a glob, ``~user``) is
            asked about when the policy has an ask rule, else denied (with ``default="deny"``
            a ``$`` one is denied either way: no allow rule admits an expanded line). ``()``
            turns the redirection check off, the unknown-target refusal included.
        redirect_allow: Globs under ``redirect_deny`` a redirection may still write to
            (``/dev/null``, the process's own streams).
        quantum_vulnerable: ``"ask"`` or ``"deny"`` a command that generates a classical
            (Shor-breakable) key or makes ssh negotiate a classical key exchange
            (``ssh-keygen -t rsa``, ``openssl genrsa``, ``ssh -o KexAlgorithms=...``), or one
            whose algorithm the shell decides; None (the default) reads nothing (0.11.0).
            Checked after the deny rules and the redirection check; ``"ask"`` asks even
            about a command an allow rule admits. OpenSSH's and OpenSSL's defaults are
            classical, so a key generated without naming a post-quantum algorithm counts.
        git_remotes: Globs of the remote names, URLs and paths a git command may name as
            the repository it pushes to, fetches from, pulls from, clones or lists, or as a
            remote it adds, renames or points elsewhere (``git remote add``, ``set-url``,
            ``submodule add``); ``git config`` writing a key that routes git (``remote.*``,
            ``url.*``, ``branch.*.pushRemote``, ``alias.*``, ``include.*``) is denied while
            it is set. None (the default) reads nothing (0.18.3). Checked after the deny
            rules and the redirection check; a refusal is rule ``git_remotes``. A word the
            shell decides at or before the repository, an option git's own table for that
            subcommand does not list, and xargs input are denied too. A command naming no
            repository (``git push``) is left to the other rules.
    """

    allow: tuple[str, ...] = ()
    ask: tuple[str, ...] = ()
    deny: tuple[str, ...] = ()
    default: ShellVerdict = "deny"
    command_args: tuple[str, ...] = ("command", "cmd")
    tools: tuple[str, ...] = ()
    redirect_deny: tuple[str, ...] = _DEFAULT_REDIRECT_DENY
    redirect_allow: tuple[str, ...] = _DEFAULT_REDIRECT_ALLOW
    quantum_vulnerable: Literal["ask", "deny"] | None = None
    git_remotes: tuple[str, ...] | None = None
    _rules: dict[str, tuple[_Rule, ...]] = field(
        default_factory=dict, init=False, repr=False, compare=False
    )

    def __post_init__(self) -> None:
        """Parse the rules and check the settings.

        Raises:
            ValueError: A rule that does not parse, an unknown ``default`` or
                ``quantum_vulnerable``, or a name collection given as one string.
        """
        for name in (
            *("allow", "ask", "deny", "command_args", "tools"),
            *("redirect_deny", "redirect_allow"),
        ):
            value = getattr(self, name)
            if isinstance(value, str) or not all(isinstance(item, str) for item in value):
                raise ValueError(f"ShellCommandPolicy.{name} takes a tuple of strings")
            object.__setattr__(self, name, tuple(value))
        if self.default not in _RANK:
            raise ValueError("ShellCommandPolicy.default must be allow, ask or deny")
        if self.quantum_vulnerable is not None and self.quantum_vulnerable not in ("ask", "deny"):
            raise ValueError("ShellCommandPolicy.quantum_vulnerable must be None, ask or deny")
        if self.git_remotes is not None:
            remotes = self.git_remotes
            if isinstance(remotes, str) or not all(isinstance(item, str) for item in remotes):
                raise ValueError("ShellCommandPolicy.git_remotes takes None or a tuple of strings")
            object.__setattr__(self, "git_remotes", tuple(remotes))
        for kind in ("allow", "ask", "deny"):
            self._rules[kind] = tuple(_Rule.parse(text) for text in getattr(self, kind))

    def applies_to(self, tool_name: str) -> bool:
        return not self.tools or any(fnmatch.fnmatchcase(tool_name, p) for p in self.tools)

    def canonical(self) -> dict[str, object]:
        """The fields a policy digest covers. ``quantum_vulnerable`` and ``git_remotes`` only
        when they are set, so a policy that leaves them None keeps the digest it had before
        0.11.0 and 0.18.3."""
        canonical: dict[str, object] = {
            "allow": list(self.allow),
            "ask": list(self.ask),
            "deny": list(self.deny),
            "default": self.default,
            "command_args": list(self.command_args),
            "tools": list(self.tools),
            "redirect_deny": list(self.redirect_deny),
            "redirect_allow": list(self.redirect_allow),
        }
        if self.quantum_vulnerable is not None:
            canonical["quantum_vulnerable"] = self.quantum_vulnerable
        if self.git_remotes is not None:
            canonical["git_remotes"] = list(self.git_remotes)
        return canonical

    def evaluate(self, arguments: Mapping[str, Any]) -> ShellCommandDecision | None:
        """The verdict on the call's command arguments; None when it carries none."""
        decisions = [
            self.decide(arguments[name], argument=name)
            for name in self.command_args
            if name in arguments and arguments[name] is not None
        ]
        if not decisions:
            return None
        return max(decisions, key=lambda decision: _RANK[decision.verdict])

    def decide(self, command: Any, *, argument: str = "command") -> ShellCommandDecision:
        """The verdict on one command: a shell line, or one command's argv."""
        try:
            return self._judge(_Walk.of(command), argument)
        except _Unanalyzable as why:
            return ShellCommandDecision(
                "deny", argument, "", "unanalyzable", f"the command cannot be checked: {why}"
            )

    def _judge(self, walk: _Walk, argument: str) -> ShellCommandDecision:
        """Deny rules, then where the command writes, then ``git_remotes``, then
        ``quantum_vulnerable``'s deny,
        then ask rules, then the innermost commands (:meth:`_worst`), then what is held
        (an undecided target, an unread script, ``quantum_vulnerable``'s ask)."""
        for rule in self._rules["deny"]:
            hit = self._first_match(rule, walk)
            if hit is not None:
                return ShellCommandDecision(
                    "deny", argument, hit, rule.text, f"`{hit}` is not permitted"
                )
        redirect = self._redirect(walk, argument)
        if redirect is not None and redirect.verdict == "deny":
            return redirect
        remote = self._git_remote(walk, argument)
        if remote is not None:
            return remote
        quantum = self._quantum(walk, argument)
        if quantum is not None and quantum.verdict == "deny":
            return quantum
        decision: ShellCommandDecision | None = None
        for rule in self._rules["ask"]:
            hit = self._first_match(rule, walk)
            if hit is not None:
                decision = self._worst(walk, argument, ask=(rule, hit))
                break
        if decision is None:
            decision = self._worst(walk, argument, ask=None)
        # An undecided redirect target, or a script file nobody read: asked about (with an
        # ask rule in the policy), else denied.
        held = [d for d in (redirect, self._script(walk, argument)) if d is not None]
        if held and decision.verdict != "deny":
            decision = max(held, key=lambda d: _RANK[d.verdict])
        # quantum_vulnerable="ask": at least ask, over an allow rule too.
        if quantum is not None and decision.verdict == "allow":
            return quantum
        return decision

    def _git_remote(self, walk: _Walk, argument: str) -> ShellCommandDecision | None:
        """``git_remotes``' denial of the first git command in the line that names a remote,
        URL or path not on it (:func:`~agent_airlock._git_remotes.git_remote_finding`), or
        None when it is unset or nothing is refused."""
        if self.git_remotes is None:
            return None
        homes = sorted(walk.assigned & _GIT_CONFIG_HOMES)
        for argv, extended in zip(walk.everything, walk.extended, strict=True):
            program = _program(argv[0]) if argv else ""
            if program.startswith("git-"):  # git-lfs, git-send-pack: `git lfs`, `git send-pack`
                argv = ["git", program[4:], *argv[1:]]
            elif program != "git":
                continue
            detail = git_remote_finding(argv, self.git_remotes, extended=extended)
            if detail is None and homes:
                detail = (
                    f"the line sets {homes[0]}, which changes the config file git reads its "
                    "remotes from, so where git sends the repository is not known"
                )
            if detail is not None:
                return ShellCommandDecision("deny", argument, "git", "git_remotes", detail)
        return None

    def _quantum(self, walk: _Walk, argument: str) -> ShellCommandDecision | None:
        """``quantum_vulnerable``'s verdict on the line (rule ``quantum_vulnerable``), or
        None when it is unset or no command generates a classical key or narrows ssh's key
        exchange (:func:`_quantum_finding`)."""
        if self.quantum_vulnerable is None:
            return None
        found = _quantum_finding(walk)
        if found is None:
            return None
        program, detail = found
        return ShellCommandDecision(
            self.quantum_vulnerable, argument, program, "quantum_vulnerable", detail
        )

    def _script(self, walk: _Walk, argument: str) -> ShellCommandDecision | None:
        """The verdict on a shell running a script file, or None when there is none or an
        allow rule names that file as a literal path (``allow=("sh ./scripts/ci.sh",)``).

        The policy reads the command, never the file it runs, so until 0.10.37 an allow rule
        for the shell (``sh *``) admitted any file: ``sh /tmp/x/cmds.txt`` ran whatever the
        model had written there. It is now treated as an undecided redirect target is:
        asked about when the policy has an ask rule, else denied.
        """
        for argv, script in walk.scripts:
            if (
                script is not None
                and "$" not in script
                and any(
                    rule.matches(argv, anywhere=False)
                    and any(
                        word == script and not _GLOB.intersection(word) for word in rule.words[1:]
                    )
                    for rule in self._rules["allow"]
                )
            ):
                continue
            program = _program(argv[0])
            return ShellCommandDecision(
                "ask" if self._rules["ask"] else "deny",
                argument,
                program,
                "script (unread file)",
                f"`{program}` runs a script file whose contents were not read",
            )
        return None

    @staticmethod
    def _first_match(rule: _Rule, walk: _Walk) -> str | None:
        """The program of the first command in the line ``rule`` matches anywhere in."""
        return next(
            (p for c in walk.everything if (p := rule.matched_program(c)) is not None), None
        )

    def _redirect(self, walk: _Walk, argument: str) -> ShellCommandDecision | None:
        """The verdict the line's writes come to, or None when none is refused or asked
        about: a target ``redirect_deny`` names and ``redirect_allow`` does not is denied;
        a target the shell decides when it runs is asked about with an ask rule in the
        policy, else denied. Nothing is checked when ``redirect_deny`` is empty."""
        if not self.redirect_deny:
            return None
        undecided: _Write | None = None
        for write in walk.writes:
            if _undecided(write.target):
                undecided = undecided or write
                continue
            target = _normalized_target(write.target)
            if any(fnmatch.fnmatchcase(target, glob) for glob in self.redirect_allow):
                continue
            # Whatever the case: macOS and Windows write ~/.ZSHRC to ~/.zshrc. The allow globs
            # above keep their case, since folding them would admit more.
            folded = target.lower()
            glob = next(
                (g for g in self.redirect_deny if fnmatch.fnmatchcase(folded, g.lower())), None
            )
            if glob is not None:
                return ShellCommandDecision(
                    "deny",
                    argument,
                    write.program,
                    f"redirect {glob}",
                    "the command writes to a path it may not write",
                )
        if undecided is None:
            return None
        return ShellCommandDecision(
            "ask" if self._rules["ask"] else "deny",
            argument,
            undecided.program,
            "redirect (undecided target)",
            "a redirection target is not known until the shell runs it",
        )

    def _worst(
        self, walk: _Walk, argument: str, *, ask: tuple[_Rule, str] | None
    ) -> ShellCommandDecision:
        """The verdict an ask rule (if any) and the innermost commands come to: each is
        allowed by an allow rule, else asked about by an ask rule naming it, else
        ``default``. A line with a ``$`` expansion is admitted by no allow rule: its words
        are not known yet. A command carrying one of its program's
        :data:`_ACTION_OPTIONS` (``find -delete``) is judged here even when it is a
        wrapper, and only an allow rule naming those options admits it."""
        verdict: ShellVerdict = "ask" if ask is not None else "allow"
        rule_text, program = (ask[0].text, ask[1]) if ask is not None else ("", "")
        unnamed: frozenset[str] = frozenset()  # the deciding command's unnamed actions
        acting = [
            command
            for command in walk.everything
            if _actions(command) and all(command is not leaf for leaf in walk.leaves)
        ]
        for leaf in [*walk.leaves, *acting]:
            actions = _actions(leaf)
            named = (
                None
                if walk.expands
                else next(
                    (r for r in self._rules["allow"] if r.matches(leaf, anywhere=False)), None
                )
            )
            allowed = named if named is not None and named.names(actions) else None
            leaf_verdict: ShellVerdict = self.default
            if allowed is not None:
                leaf_verdict = "allow"
            elif any(rule.matches(leaf, anywhere=True) for rule in self._rules["ask"]):
                leaf_verdict = "ask"  # an ask rule names it, so the default does not decide
            if _RANK[leaf_verdict] > _RANK[verdict]:
                verdict, rule_text, program = leaf_verdict, "default", _program(leaf[0])
                unnamed = actions if named is not None and allowed is None else frozenset()
            elif not rule_text and allowed is not None:
                rule_text, program = allowed.text, _program(leaf[0])
        detail = {
            "allow": "the command is permitted",
            "ask": f"`{program}` needs approval",
            "deny": f"`{program}` is not on the list of permitted commands",
        }[verdict]
        if unnamed and verdict != "allow":
            options = ", ".join(f"`{o}`" for o in sorted(unnamed))
            detail += f" ({options} needs an allow rule that names it)"
        if walk.expands and rule_text == "default":
            detail += " (a `$` value is not known until the shell runs it)"
        return ShellCommandDecision(verdict, argument, program, rule_text, detail)


@dataclass
class _Walk:
    """Every command a line runs (wrappers and what they launch), the innermost ones, and
    the redirections that write, from the line and from the lines wrappers run."""

    everything: list[list[str]] = field(default_factory=list)
    leaves: list[list[str]] = field(default_factory=list)
    expands: bool = False
    writes: list[_Write] = field(default_factory=list)
    #: Beside ``leaves``: whether a wrapper adds words to that command when it runs
    #: (``xargs`` appends its input, ``find -exec`` puts a path where ``{}`` is).
    fed: list[bool] = field(default_factory=list)
    #: Shells running a script file, with the file: text the policy never reads (0.10.37).
    scripts: list[tuple[list[str], str | None]] = field(default_factory=list)
    #: Beside ``everything``: whether ``xargs`` adds words to that command when it runs, so
    #: not all of its options are known (0.11.0, for ``quantum_vulnerable``).
    extended: list[bool] = field(default_factory=list)
    #: Every variable the line sets: ``NAME=value`` before a command (``env``'s included)
    #: and ``export`` / ``declare`` operands (0.18.3, for ``git_remotes``).
    assigned: set[str] = field(default_factory=set)

    @classmethod
    def of(cls, command: Any) -> _Walk:
        if isinstance(command, bytes):
            try:
                command = command.decode("utf-8")
            except UnicodeDecodeError as exc:
                raise _Unanalyzable("it is not UTF-8 text") from exc
        walk = cls()
        if isinstance(command, str):
            segments = _segments(command, walk)
        elif isinstance(command, list | tuple) and all(isinstance(a, str) for a in command):
            segments = [list(command)]
        else:
            raise _Unanalyzable(f"it is a {type(command).__name__}, not text or an argv list")
        if not any(_command_words(segment) for segment in segments):
            raise _Unanalyzable("it is empty")
        for segment in segments:
            walk.command(segment, 0)
        return walk

    def command(
        self, argv: list[str], depth: int, fed: bool = False, extended: bool = False
    ) -> None:
        if depth > _MAX_DEPTH:
            raise _Unanalyzable("its wrappers nest too deep")
        launched: list[Inner] = []  # what PAGER= and the like name, then what options run
        self.assigned.update(_assigned_names(argv))
        argv = _command_words(argv, launched)
        inner: list[Inner] = []
        feeds, appends = fed, extended
        if argv:
            argv, found = _normalized(argv)
            launched += found.launched
            program = _program(argv[0])
            self.writes += [_Write(option, target, program) for option, target in found.writes]
            self.everything.append(argv)
            self.extended.append(extended)
            wrapper = _wrapper(program)
            inner = wrapper(argv) if wrapper is not None else []
            if not inner:
                _refuse_shell_text(argv)
                self.leaves.append(argv)
                self.fed.append(fed)
                if wrapper is _shell:
                    self.scripts.append((argv, _script_operand(argv)))
            feeds = fed or wrapper in (_xargs, _find)
            # A shell's -c line gets them as $0, $1 ... (a `$` the line shows), not as words.
            appends = (extended or wrapper is _xargs) and wrapper is not _shell
        # What a wrapper runs gets the words xargs adds; what an option names does not.
        for items, appended in ((inner, appends), (launched, False)):
            for item in items:
                for segment in _segments(item, self) if isinstance(item, str) else [item]:
                    self.command(segment, depth + 1, feeds, appended)


def _innermost_argvs(command: str | list[str]) -> list[tuple[list[str], bool]]:
    """The innermost commands a shell line (or one argv) runs, as :class:`ShellCommandPolicy`
    reads it: split with its scanner and followed through the wrappers it follows (``env``,
    ``sudo``, ``timeout``, ``sh -c``, ``xargs``, ``python -m`` ...).

    Each comes with whether a wrapper adds words to it when it runs (``xargs``,
    ``find -exec``). For callers that judge what a command runs, not whether it may run
    (``OIDCPublishWindowGuard`` reads package installs from it, 0.10.37).

    Raises:
        _Unanalyzable: What the policy itself refuses as unanalyzable: a substitution, an
            unclosed quote, a shell reading its program from stdin, inline code, an option
            a wrapper's parser does not know.
    """
    walk = _Walk.of(command)
    return list(zip(walk.leaves, walk.fed, strict=True))
