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
be refused. Since 1.3.1 (Kiro CLI's CVE-2026-152905 is the class: trusting a program trusts
what its options start) ``sort --compress-program``, ``split --filter``, ``sdiff`` /
``diff3 --diff-program``, ``cpio --rsh-command``, ``dpkg --pre-invoke`` / ``--post-invoke``
/ ``--status-logger``, apt's ``-o`` hook keys and ``DPkg::Options``, an ``strace`` /
``ltrace -o '|cmd'``, ``psql -o '|cmd'``, ``mysql --pager``, ``rpm --pipe`` and a
``SYSTEMD_PAGER=`` / ``SYSTEMD_EDITOR=`` assignment are followed too; apt's ``-c`` is refused;
and the shell escapes of gdb (``shell``, ``!``, ``pipe``, ``python``, a command file), psql
(``\\!``), mysql (``system``), sqlite3 (``.shell``, ``.system``, ``.load``), rpm (``%(``,
``%{lua:``) and make (``--eval``, ``SHELL=``) are refused. So is a ``PS0`` to ``PS4`` value
that holds a command substitution (Bashkit's CVE-2026-154171 names prompt expansion).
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
for ``find`` does not admit ``find / -delete``. Since 1.3.2 the paths a writer names in its
own arguments go through the same check (CVE-2026-154724's class): the destination of
``cp``, ``mv``, ``install``, ``ln``, ``rsync`` and ``scp`` (or their ``-t`` directory; for
rsync and scp only a local one) and each source's name inside it, every file ``tee`` names,
``dd of=``, the files ``sed -i`` edits, and the directory ``tar -x -C``, ``unzip -d`` and
``7z x -o`` extract into. Each is read as a file, and as a directory when the command may
fill it (``mv``, ``ln``, an extraction, a recursive copy, a source the shell names), so
``mv payload sub/.git`` is denied; ``cp settings.json .vscode/`` is read as the name it
writes. A target or source given through a ``$`` value is held, as a ``$`` redirection is. A
relative target, a redirection's too, is also read under each directory the line changes to.
Since 1.3.3 more writers' paths are read (``curl -o``, ``wget -O``, ``sort -o``, ``uniq``,
``perl -i`` / ``ruby -i``, ``patch``, ``split``, ``csplit``, ``base64``, ``iconv``,
``truncate``, ``sponge``, ``xxd``, openssl's ``-out``, ``ssh-keygen -f``, the compressors),
after every check 1.3.2 made (:attr:`_Write.late`); a link the line makes and then writes
through is followed (:func:`_links_made`, :func:`_through_links`); ssh's control and
forwarded sockets are writes; a glob before ``--`` that may expand to an option's name is
held (:func:`_planted_globs`); and the programs of :data:`_RUNNERS` and ``script`` have the
command they run walked beside them, a bare shell they would start refused.

Since 1.3.2 ``redirect_deny`` also holds the git metadata a nested repository runs from: a
``.git`` file (its ``gitdir:`` line sends git elsewhere), ``commondir`` and
``config.worktree``, a submodule's or linked worktree's config and hooks under
``.git/modules/`` and ``.git/worktrees/``, and the system ``gitconfig`` of a Homebrew,
Linuxbrew, MacPorts or conda git (Agentica's CVE-2026-154724: the host's ``git status`` runs
a planted ``core.fsmonitor``).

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

Since 1.3.7 what ``printf %b`` and ``echo -e`` print to a command that reads paths from its
input is also read with ``\\0NNN`` as the one byte bash and zsh make of it
(``printf %b '\\0056env' | xargs cat``). Under ``SecurityPolicy(enforcement="shadow")`` a
refusal of this policy is recorded and the call runs, a held line (``cat "$F"``) and a line
the check cannot follow (``python -c ...``) included: only enforcing mode stops them.
"""

from __future__ import annotations

import bisect
import contextlib
import fnmatch
import functools
import ipaddress
import itertools
import math
import posixpath
import re
import shlex
import string
import unicodedata
from collections import Counter
from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence
from collections.abc import Set as AbstractSet
from dataclasses import dataclass, field, replace
from typing import Any, Literal, NamedTuple
from urllib.parse import unquote

from ._filter_scripts import awk_effects, sed_commands, substitution_replacements
from ._git_remotes import GIT_COMMAND_KEYS, git_config_commands, git_remote_finding
from ._pq import PQ_KEY_EXCHANGE_GROUPS, is_pq_algorithm_name, is_pq_key_exchange
from ._url_host import DOTS, decimal_ipv4, folded, host_spellings, whatwg_ipv4
from .filesystem import (
    _ALIASED_ROOTS,
    VOLUME_BY_INODE,
    _by_inode,
    _byte_form,
    _fold_trailing_dots,
    _upcase_fold,
    _windows_form,
    _without_kernel_prefixes,
    short_name_forms,
)
from .mcp_spec.install_command import _launcher_words, _python_name
from .mcp_spec.subprocess_arg_guard import (  # nosec B404 - a constant, not subprocess
    _DEFAULT_DANGEROUS_ENV_VARS,
)
from .safe_types import (
    _CANONICAL_METADATA_IPS,
    _METADATA_HOSTNAMES,
    AGENT_CONFIG_DENY_PATTERNS,
    CREDENTIAL_DENY_PATTERNS,
    PERSISTENCE_DENY_PATTERNS,
    _transition_candidates,
)
from .ssrf_egress_guard import (
    SSRFEgressVerdict,
    _blocked_reason,
    _decode_literal_ip,
    _literal_ips,
)

__all__ = ["ShellCommandDecision", "ShellCommandPolicy", "ShellVerdict"]

ShellVerdict = Literal["allow", "ask", "deny"]
_RANK: dict[str, int] = {"allow": 0, "ask": 1, "deny": 2}
#: How many commands one decision judges on their own (su and runuser lines, a shell's
#: operand), nested ones included (1.2.0), and how many characters of them, as a multiple
#: of the line's own length (a su wrapping bulk text was judged near whole up to 64 times):
#: past either the line is refused, not read on.
_MAX_SEPARATE_COMMANDS = 64
_SEPARATE_TEXT_FACTOR = 4
_SEPARATE_TEXT_FLOOR = 65_536


def _length(command: Any) -> int:
    if isinstance(command, str):
        return len(command)
    if isinstance(command, list | tuple):
        return sum(len(word) for word in command if isinstance(word, str))
    return 0


def _budget(command: Any) -> list[int]:
    """[commands left, characters left] for one decision's separately judged commands."""
    return [
        _MAX_SEPARATE_COMMANDS,
        max(_SEPARATE_TEXT_FLOOR, _SEPARATE_TEXT_FACTOR * _length(command)),
    ]


def _charge(budget: list[int], inner: Any) -> None:
    budget[0] -= 1
    budget[1] -= _length(inner)


def _worse(first: ShellCommandDecision, second: ShellCommandDecision) -> ShellCommandDecision:
    """The stricter of two decisions; the first on a tie."""
    return second if _RANK[second.verdict] > _RANK[first.verdict] else first


_MAX_DEPTH = 16

#: (1.3.10) What a reader raises on a shape it did not expect: a refusal, never an allow.
_READER_ERRORS = (ValueError, TypeError, OverflowError, RecursionError, UnicodeError)

_SHELLS = frozenset(
    {"sh", "bash", "zsh", "dash", "ksh", "mksh", "ash", "fish", "csh", "tcsh", "yash"}
)
#: (1.2.1) The restricted shells, the other POSIX and ksh family members, which read
#: ``-c LINE`` as sh does, and the shells that take a ``-c`` command of their own. Until
#: then each was judged as itself, so ``ksh93 -c LINE`` ran LINE unread. Unlike
#: :data:`_SHELLS` they are no wrappers: each stays a command judged by its own rules and
#: the line it runs is walked beside it (:func:`_other_shell`), so no verdict drops.
_OTHER_SHELLS = frozenset(
    {"rbash", "rzsh", "rksh", "lksh", "pdksh", "oksh", "posh", "hush", "bosh", "jsh"}
    | {"osh", "ysh", "elvish", "nu", "xonsh"}
)
#: A shell's name with a version after it (``ksh93``, ``bash5.2``, ``zsh-5.9``), 1.2.1.
_VERSIONED_SHELL = re.compile(r"(?P<name>[a-z]+?)[-_]?[0-9][0-9.]*", re.ASCII)


def _is_shell(program: str) -> bool:
    """Whether ``program`` names a shell: one of :data:`_SHELLS` or :data:`_OTHER_SHELLS`,
    or one of them with a version after the name (1.2.1)."""
    if program in _SHELLS or program in _OTHER_SHELLS:
        return True
    versioned = _VERSIONED_SHELL.fullmatch(program)
    return versioned is not None and (
        versioned.group("name") in _SHELLS or versioned.group("name") in _OTHER_SHELLS
    )


_SYSTEM_DIRS = frozenset(
    {"/bin", "/sbin", "/usr/bin", "/usr/sbin", "/usr/local/bin", "/usr/local/sbin"}
    | {"/opt/homebrew/bin"}
)
#: (1.3.4) bash 5.3 runs a command in ``${ CMD; }`` (a space, tab or newline after the
#: brace) and in ``${| CMD; }``, as in ``$(CMD)``.
_SUBSTITUTIONS = ("`", "$(", "<(", ">(", "${ ", "${\t", "${\n", "${|")
#: Characters outside quotes that make the shell expand a word against the file system (a
#: glob) or into several (a brace expansion), 0.21.0.
_EXPANDING = frozenset("*?[{")
_SUBSTITUTION = "it uses command or process substitution"
#: Programs that run an argument as shell text, which ``_WRAPPERS`` does not follow to it:
#: a marker anywhere in their words is refused, quoted or not, since the shell that reads
#: the text substitutes it (``eval 'echo `id`'``, ``ssh host 'echo $(id)'``). ``trap`` and
#: ``alias`` store text the shell runs later; ``sg``, ``tmux``, ``screen`` and ``parallel``
#: pass it to ``sh -c`` or type it into a shell. ``su`` and ``runuser`` stay here, and since
#: 1.2.0 the command their ``-c`` / ``--command`` / ``--session-command`` hands a shell, or
#: ``runuser -u USER CMD`` runs, is also judged on its own (``_su_like``, ``_SU_PROGRAMS``).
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

    #: (1.3.10) the line's walk, when the refusal came once its segments were walked
    #: (:meth:`_Walk._read_interpreters`): its hosts are still read for the reason
    walk: _Walk | None = None


class _EmptyLine(_Unanalyzable):
    """A line that runs no command (1.3.11, told apart for dash's text of a line, which is
    empty when dash cannot parse the first command it would run)."""


class _DashRunsNothing(Exception):
    """(1.3.11) dash's text of a line runs no command: dash cannot parse the first command
    it would run. Raised only for that text's own walk, never for a further reading of it,
    so the reading adds nothing rather than a refusal."""


class _SetsVariable(_Unanalyzable):
    """A ``NAME=value`` (or ``export NAME=value``) that changes which program runs or how it
    loads (1.2.1, told apart for ``airlock run``, whose installed-command check follows
    ``env PATH=...`` itself)."""


#: (1.3.4) Paths that name a process's descriptors (``/dev/stdin``, ``/dev/fd/3``,
#: ``/proc/self/fd/0``): a program read there is what the line feeds it.
_DESCRIPTOR_PATH = re.compile(
    r"/dev/(?:stdin|fd(?:/.*)?)|/proc/[^/]+/(?:task/[^/]+/)?fd(?:/.*)?", re.DOTALL
)


def _names_a_descriptor(path: str) -> bool:
    """(1.3.4) Whether ``path`` may name a descriptor (:data:`_DESCRIPTOR_PATH`), read with
    ``.`` / ``..`` / doubled slashes resolved and case folded. A relative path counts when,
    past its leading ``..`` parts, it does: enough of them reach ``/`` from any working
    directory (``../../dev/stdin``), and the working directory may be ``/``. Each brace form
    is read (``/dev/{stdin,x}``), a glob part as any name it may match (``/dev/std?n``),
    the prefixes that lead back to ``/`` dropped (:func:`_without_path_prefixes`), and a
    relative path, or one under ``/proc/PID/cwd``, also counts when it names the end of a
    descriptor path from a working directory inside one (``cd /dev; node stdin``,
    :data:`_DESCRIPTOR_ENDS`)."""
    forms = _brace_expansions(path) if "{" in path else [path]
    if forms is None:
        return True  # more brace forms than are read
    return any(_form_names_a_descriptor(form) for form in forms)


#: (1.3.4) The descriptor paths a part at a time: ``*`` any one part, ``**`` any parts
#: after it (``/dev/fd/3/x``).
_DESCRIPTOR_SHAPES: tuple[tuple[str, ...], ...] = (
    ("dev", "stdin"),
    ("dev", "fd", "**"),
    ("proc", "*", "fd", "**"),
    ("proc", "*", "task", "*", "fd", "**"),
)
#: (1.3.4) The ends of those paths a relative path names from a working directory inside
#: one: ``#`` a part of digits, ``pid`` one of digits, ``self`` or ``thread-self``.
_DESCRIPTOR_ENDS: tuple[tuple[str, ...], ...] = (
    ("stdin",),
    ("fd", "**"),
    ("#", "**"),
    ("pid", "fd", "**"),
    ("task", "#", "fd", "**"),
    ("pid", "task", "#", "fd", "**"),
)


def _descriptor_parts(path: str) -> list[tuple[list[str], bool]]:
    """(1.3.4) ``path``'s parts, normalized and case folded, past its leading ``..`` parts
    when relative, and again after each prefix :func:`_without_path_prefixes` drops, each
    with whether it is read from a working directory the line does not show."""
    relative = not path.startswith("/")
    parts = [p for p in posixpath.normpath(path).casefold().split("/") if p not in ("", ".")]
    while parts and parts[0] == "..":
        parts.pop(0)
    return [(parts, relative), *_without_path_prefixes(parts, relative)]


def _form_names_a_descriptor(path: str) -> bool:
    """(1.3.4) :func:`_names_a_descriptor` for one brace form."""
    readings = _descriptor_parts(path)
    if _DESCRIPTOR_PATH.fullmatch("/" + "/".join(readings[0][0])) is not None:
        return True  # the reading before 1.3.4's
    # a relative glob at the start (`python3 *`) is held as options it may expand to
    # (:func:`_may_be_options`), so it is not read as a descriptor's end too
    ends = () if path[:1] in ("*", "?", "[") else _DESCRIPTOR_ENDS
    return any(
        _parts_meet(parts, shape)
        for parts, relative in readings
        for shape in (_DESCRIPTOR_SHAPES + ends if relative else _DESCRIPTOR_SHAPES)
    )


def _toward_a_descriptor(path: str) -> bool:
    """(1.3.4) Whether a link to ``path`` may lead to a descriptor: ``path`` names one
    (:func:`_names_a_descriptor`) or a directory on the way to one (``/``, ``/dev``,
    ``/proc/self``; a relative ``.`` or ``fd`` too), read the same way. A placeholder for a
    link the line may carry (:data:`_ANY_LINK`) is no path."""
    if path.startswith("\0") or path[:1] in ("*", "?", "["):
        return False  # a glob there is held as options it may name (`ln -s * links/`)
    if _names_a_descriptor(path):
        return True
    forms = _brace_expansions(path) if "{" in path else [path]
    if forms is None:
        return True
    return any(
        _parts_lead_to(parts, shape)
        for form in forms
        for parts, relative in _descriptor_parts(form)
        for shape in (_DESCRIPTOR_SHAPES + _DESCRIPTOR_ENDS if relative else _DESCRIPTOR_SHAPES)
    )


def _refuse_descriptor_links(walk: _Walk) -> None:
    """(1.3.4) Refuse a link the line makes straight at a process's descriptors, or by an
    absolute path toward them (``ln -s /dev/stdin s.js``, ``ln -s /dev s``), and, where
    one it makes is relative and may lead there from the working directory (``ln -s . s``)
    or is a value the shell decides, a word another command holds that names them once
    read through the links the line makes (``node s/stdin``, :func:`_through_links`): an
    interpreter may read its program there. A link alone is not refused (``ln -s .. up``),
    and a copier only carries links (``cp -a . g``): each is one the line makes, read
    here, or one it did not."""
    relative = False
    for link in walk.links:
        if link.carried:
            continue
        for path in link.to:
            given = _with_values(path, walk.values, walk.arrays) if "$" in path else None
            for form in [path, *(given or [])]:
                if _names_a_descriptor(form) or (
                    form.startswith("/") and _toward_a_descriptor(form)
                ):
                    raise _Unanalyzable("it links a path to a process's descriptors")
                relative = relative or "$" in form or _toward_a_descriptor(form)
    if not relative:
        return
    index = _WritePlaces(walk).link_index
    left = _MAX_LINK_PATHS
    for argv, at in zip(walk.everything, walk.everything_at, strict=True):
        for word in argv[1:]:
            forms = [word, word.partition("=")[2]] if "=" in word else [word]
            if "$" in word:
                forms += [
                    known
                    for form in forms[:2]
                    for known in _with_values(form, walk.values, walk.arrays) or []
                ]
            through = _through_links([form for form in forms if form], index, at, left)
            left = max(0, left - len(through))
            # past the links followed (a chain, or `ln -s .. up`, which holds itself), or
            # through one to a value the shell decides (`ln -s $D s`), the word's start may
            # be anywhere: what stays is a tail of it
            if any(
                _descriptor_tail(form)
                if path == _INPUT_TARGET or "$" in path
                else _names_a_descriptor(path)
                for path in through
                for form in (forms if path == _INPUT_TARGET else [path])
            ):
                raise _Unanalyzable("it reads a path a link leads to a process's descriptors")


def _descriptor_tail(path: str) -> bool:
    """(1.3.4) Whether ``path``, or a tail of it past any of its ``/``, names a descriptor
    read from a working directory inside one (:func:`_names_a_descriptor`)."""
    parts = path.split("/")
    return any(_names_a_descriptor("/".join(parts[index:])) for index in range(len(parts)))


def _without_path_prefixes(parts: list[str], relative: bool) -> list[tuple[list[str], bool]]:
    """(1.3.4) ``parts`` after each prefix that leads back to ``/`` is dropped in turn:
    macOS's ``.nofollow`` and ``.resolve/N``, and Linux's ``/proc/PID/root`` (and
    ``task/TID/root``); one through ``/proc/PID/cwd`` is read from a working directory the
    line does not show."""
    readings: list[tuple[list[str], bool]] = []
    while parts:
        if _part_meets(parts[0], ".nofollow"):
            parts = parts[1:]
        elif len(parts) > 1 and _part_meets(parts[0], ".resolve"):
            parts = parts[2:]
        elif len(parts) > 2 and _part_meets(parts[0], "proc") and _part_meets(parts[2], "root"):
            parts = parts[3:]
        elif len(parts) > 2 and _part_meets(parts[0], "proc") and _part_meets(parts[2], "cwd"):
            parts, relative = parts[3:], True
        elif (
            len(parts) > 4
            and _part_meets(parts[0], "proc")
            and _part_meets(parts[2], "task")
            and (_part_meets(parts[4], "root") or _part_meets(parts[4], "cwd"))
        ):
            relative = relative or _part_meets(parts[4], "cwd")
            parts = parts[5:]
        else:
            break
        readings.append((parts, relative))
    return readings


def _parts_meet(parts: list[str], shape: tuple[str, ...]) -> bool:
    """(1.3.4) Whether path ``parts``, each maybe a glob, may name a path of ``shape``
    (:data:`_DESCRIPTOR_SHAPES`): a ``**`` part (bash's globstar, zsh's ``**/``) any
    parts."""
    tail = shape[-1] == "**"
    fixed = shape[:-1] if tail else shape
    for cut, part in enumerate(parts):
        if len(part) > 1 and not part.strip("*"):
            return all(_part_meets(p, e) for p, e in zip(parts[:cut], fixed, strict=False))
    if len(parts) < len(fixed) or (not tail and len(parts) != len(fixed)):
        return False
    return all(_part_meets(p, e) for p, e in zip(parts, fixed, strict=False))


def _parts_lead_to(parts: list[str], shape: tuple[str, ...]) -> bool:
    """(1.3.4) Whether path ``parts`` may name a directory a path of ``shape`` passes
    through (no parts at all: ``/``, or ``.`` from it)."""
    fixed = shape[:-1] if shape[-1] == "**" else shape
    if any(len(part) > 1 and not part.strip("*") for part in parts):
        return True
    return len(parts) < len(fixed) and all(
        _part_meets(p, e) for p, e in zip(parts, fixed, strict=False)
    )


def _part_meets(part: str, element: str) -> bool:
    """(1.3.4) Whether path part ``part``, maybe a glob, may be ``element``: a name, ``*``
    any name, ``#`` one of digits, ``pid`` one of digits, ``self`` or ``thread-self``."""
    if element == "*":
        return True
    if element == "pid":
        return any(_part_meets(part, name) for name in ("#", "self", "thread-self"))
    glob = _glob_part(part)
    if element == "#":
        if glob is None:
            return _ascii_digits(part)
        return all(char in "0123456789" for char in glob[1])
    return part == element if glob is None else glob[0].fullmatch(element) is not None


def _bracket_closes(name: str) -> list[int]:
    """(1.3.4) For each position of ``name`` (and its end), where :func:`_bracket_end`'s
    scan from there stops at a ``]``, or -1: built in one pass from the right, since the
    scan's next step depends only on where it is, so many ``[`` read in linear time."""
    size = len(name)
    closing = {char: [-1] * (size + 2) for char in ":=."}  # where `X]` next starts
    for char, table in closing.items():
        for index in range(size - 2, -1, -1):
            follows = name[index] == char and name[index + 1] == "]"
            table[index] = index if follows else table[index + 1]
    ends = [-1] * (size + 2)
    for index in range(size - 1, -1, -1):
        if name[index] == "[" and name[index + 1 : index + 2] in (":", "=", "."):
            close = closing[name[index + 1]][index + 2] if index + 2 <= size else -1
            ends[index] = ends[close + 2] if close != -1 else ends[index + 1]
        elif name[index] == "]":
            ends[index] = index
        else:
            ends[index] = ends[index + 1]
    return ends


def _glob_part(part: str) -> tuple[re.Pattern[str], str] | None:
    """(1.3.4) A path part with a glob read as a regular expression, each bracket
    expression as any character, with the characters it must hold; None with no glob."""
    if not any(char in part for char in "*?["):
        return None
    pieces: list[str] = []
    literal: list[str] = []
    ends = _bracket_closes(part) if "[" in part else []
    index = 0
    while index < len(part):
        char = part[index]
        close = -1
        if char == "[":  # as :func:`_bracket_end` reads it, from a table
            start = index + 1
            start += part[start : start + 1] in ("!", "^")
            start += part[start : start + 1] == "]"
            close = ends[start]
        if char == "*":
            pieces.append(".*")
        elif char == "?" or close != -1:
            pieces.append(".")
            index = max(index, close)
        else:
            if char == "\\" and index + 1 < len(part):
                index += 1
                char = part[index]
            pieces.append(re.escape(char))
            literal.append(char)
        index += 1
    return re.compile("".join(pieces), re.DOTALL), "".join(literal)


class _ReadsStdin(_Unanalyzable):
    """(1.3.4) An interpreter that reads its program from stdin: refused, and told apart so
    a reading with unset variables empty (:func:`_read_unset`) refuses it only when the line
    feeds that stdin."""


class _InlineCode(_Unanalyzable):
    """An interpreter given code on its command line (``python -c``, ``node -e``), 1.2.1:
    refused as before, and told apart so ``airlock run`` and the installed-command check
    can tell a server started from inline code (which fetches nothing by its words) from
    a line they cannot read."""


class _NamesNoModule(_Unanalyzable):
    """(1.3.10) A ``-m`` that names no module (``python3 -m``, ``python3 -m cProfile -m``):
    refused, and told apart so a reading with unset variables empty (:func:`_read_unset`)
    passes over it, since Python stops there and runs nothing. Any other refusal such a
    reading meets, a nesting limit included, refuses the line."""


def _refuse_substitution_in(words: Iterable[str]) -> None:
    """Refuse a substitution marker anywhere in ``words``, quoted or not: for text a shell
    the scanner never sees will read (a heredoc, ``eval``'s arguments). Since 1.3.11 also
    once every backslash-newline is taken out (:func:`_without_continuations`): that shell
    deletes them, so ``'echo "$\\<newline>(cmd)"'`` runs cmd there."""
    for word in words:
        text = _without_continuations(word)
        if any(marker in text for marker in _SUBSTITUTIONS):
            raise _Unanalyzable(_SUBSTITUTION)


def _refuse_shell_text(argv: list[str]) -> None:
    """Refuse a marker in the words a command no wrapper follows hands to a shell: those
    after a program in :data:`_RUNS_ARGUMENTS_AS_SHELL`, or after a shell named past
    ``argv[0]`` (``docker exec c sh -c '...'``). A shell at ``argv[0]`` that is a leaf runs
    a script file, and its arguments are text."""
    for position, word in enumerate(argv):
        program = _program(word)
        if program in _RUNS_ARGUMENTS_AS_SHELL or (position and _is_shell(program)):
            _refuse_substitution_in(argv[position + 1 :])
            return


def _program(token: str) -> str:
    """The name rules match a program by: a bare name, or a system directory's file. Any
    other path (``./git``) is kept whole, so a rule for ``git`` never admits a file that
    only carries the name. A system directory spelled another way (``/bin//rm``,
    ``/./bin/rm``, ``/usr/bin/../bin/rm``) is kept whole here too, so no verdict drops,
    and read as the file it names in a further reading (:func:`_lexical_program`, 1.2.1)."""
    directory, slash, name = token.rpartition("/")
    if not slash:
        return token
    return name if name and directory in _SYSTEM_DIRS else token


#: The further reading that reads a program reached through another spelling of a system
#: directory as that directory's file (1.2.1; scanned as reading 1 is).
_ALIAS_READING = 3
#: The same reading on zsh's decoding (`$'/bin/\/rm'` is `/bin//rm` only to zsh), scanned as
#: reading 2 is (1.2.1).
_ALIAS_ZSH = 4
#: (1.3.7) Bash's text of each ``$'...'`` word with its escaped bytes as the bytes they are
#: (``$'\\xc5\\xbf'`` is ``ſ``, UTF-8, where reading 1 has ``Å¿``): bash and zsh hand a
#: program bytes, not the characters of those codes. Read beside reading 1, which stays.
_BYTES_READING = 5
#: The same reading on zsh's text (1.3.7).
_BYTES_ZSH = 6
#: Which text of a ``$'...'`` word each reading puts in its place (``_Line._end_word``).
_READING_TEXT = {1: 0, 2: 1, _BYTES_READING: 2, _BYTES_ZSH: 3}


def _lexical_program(token: str) -> str | None:
    """For an absolute path that spells a system directory's file another way (``//``,
    ``/./``, ``..``: ``/bin//rm``, ``/usr/bin/../bin/rm``), that file's path; else None
    (1.2.1). Only the further reading :data:`_ALIAS_READING` uses it: a symbolic link
    before a ``..`` may lead elsewhere, and every other reading keeps the word as before,
    so the first verdict never drops."""
    if not token.startswith("/") or not ("//" in token or "/." in token):
        return None
    resolved = posixpath.normpath("/" + token.lstrip("/"))
    if resolved == token or _program(resolved) == resolved:
        return None
    return resolved


#: (1.3.4) zsh/files' builtins under their own names: ``zf_rm`` is ``rm``.
_ZSH_FILES_BUILTINS = frozenset(
    {"zf_chgrp", "zf_chmod", "zf_chown", "zf_ln", "zf_mkdir", "zf_mv", "zf_rm", "zf_rmdir"}
    | {"zf_sync"}
)


def _aliased_program(token: str) -> str | None:
    """(1.3.4) :func:`_lexical_program`, and zsh/files' ``zf_NAME`` builtins as ``NAME``:
    the words the alias reading (:data:`_ALIAS_READING`) reads as another program."""
    if token in _ZSH_FILES_BUILTINS:
        return token[3:]
    return _lexical_program(token)


#: Variables that name a program rsync, ssh, tar or zip runs, or carry their options, so an
#: assignment in front of a command changes what it runs, as ``GIT_*`` does for git
#: (0.10.39): rsync's remote shell, its daemon connection command and the shell that runs
#: it, GNU tar's and zip's default options, ssh's passphrase program.
_LAUNCH_ENV_VARS = frozenset(
    {"RSYNC_RSH", "RSYNC_CONNECT_PROG", "RSYNC_SHELL", "TAR_OPTIONS", "ZIPOPT", "ZIP"}
    | {"SSH_ASKPASS"}
    # man's default options (they can carry -P), and less's input preprocessor (0.10.40)
    | {"MANOPT", "LESSOPEN", "LESSCLOSE"}
    # (1.3.1) a config or startup file the tool runs commands from, or client code it loads:
    # apt's config, psql's psqlrc, mysql's option-file home and plugins, make's makefiles
    | {"APT_CONFIG", "PSQLRC", "MYSQL_HOME", "LIBMYSQL_PLUGIN_DIR", "LIBMYSQL_PLUGINS"}
    | {"MAKEFILES", "RPM_CONFIGDIR", "PGSYSCONFDIR"}
    # (1.3.4) zsh runs `stty $STTY` as a command line before a command whose environment
    # sets it, when stdin is a terminal: `STTY='; cmd' true` runs cmd
    | {"STTY"}
)
#: Variables whose value is a program many tools run (man and git page through ``PAGER``,
#: ``git commit`` opens ``EDITOR``, ``man -H`` starts ``BROWSER``). An assignment in front
#: of a command is followed to that program as a line, judged by its own rules
#: (0.10.40): ``PAGER=cat man ls`` needs ``cat`` allowed, ``MANPAGER=id man ls`` is denied.
_FOLLOWED_ENV_VARS = frozenset(
    {"PAGER", "MANPAGER", "BROWSER", "EDITOR", "VISUAL"}
    # systemctl, journalctl and the rest of systemd, and psql, page and edit through these
    # (1.3.1)
    | {"SYSTEMD_PAGER", "SYSTEMD_EDITOR", "PSQL_PAGER", "PSQL_EDITOR"}
    # BSD install runs it on each file `install -s` installs (1.3.2)
    | {"STRIPBIN"}
    # (1.3.11) each tool's own pager, editor or browser, over PAGER, EDITOR and BROWSER: gh
    # (`gh help environment`), glab, the AWS CLI (`aws help config-vars`), bat, delta,
    # kubectl edit, Subversion, Mercurial (and its merge tool), CVS (cvs(1), `-e`), tig,
    # jj, sudoedit and brew (`man brew`)
    | {"GH_PAGER", "GH_EDITOR", "GH_BROWSER", "GLAB_PAGER", "GLAB_EDITOR", "GLAB_BROWSER"}
    | {"AWS_PAGER", "BAT_PAGER", "DELTA_PAGER", "KUBE_EDITOR", "SVN_EDITOR", "HGEDITOR"}
    | {"HGMERGE", "CVSEDITOR", "TIG_EDITOR", "JJ_EDITOR", "SUDO_EDITOR"}
    | {"HOMEBREW_EDITOR", "HOMEBREW_BROWSER"}
    # (1.3.11) the ssh command Subversion and Borg connect through, the helper sudo -A asks
    # for a password, the command restic, rclone and Borg run for one, and the git and curl
    # brew runs
    | {"SVN_SSH", "BORG_RSH", "SUDO_ASKPASS", "BORG_PASSCOMMAND"}
    | {"RESTIC_PASSWORD_COMMAND", "RCLONE_PASSWORD_COMMAND"}
    | {"HOMEBREW_GIT_PATH", "HOMEBREW_CURL_PATH"}
)
#: (1.3.11) Followed variables whose value the tool splits into words and runs without a
#: shell: Borg's ``BORG_PASSCOMMAND`` "is executed without a shell", split by
#: ``shlex.split``. Judged as that argv, the program it names, and as a line too, since
#: reading more only adds refusals; a value shlex cannot split is refused.
_FOLLOWED_PROGRAM_VARS = frozenset({"BORG_PASSCOMMAND"})
#: Prompt strings bash and zsh expand each time they print them: ``PS0`` before a command
#: runs, ``PS4`` before each command ``set -x`` traces, the rest at each prompt (1.3.1).
#: One that holds a command substitution runs it then (Bashkit's CVE-2026-154171 lists
#: prompt expansion among the places a command hides), so it counts as dangerous.
_PROMPT_VARIABLES = frozenset(
    {"PS0", "PS1", "PS2", "PS3", "PS4"}
    | {"PROMPT", "PROMPT2", "PROMPT3", "PROMPT4", "RPROMPT", "RPROMPT2", "RPS1", "RPS2"}
    | {"SPROMPT"}
)
#: An expansion in a prompt string once bash has decoded its octal escapes (``\\044(`` is
#: ``$(``): a ``$`` before a name, ``{``, ``(``, ``[``, a digit, ``@`` or ``*``, or a
#: backtick. ``\\$`` is the prompt's own escape, and a ``$`` before a space or at the end
#: is text.
_PROMPT_EXPANSION = re.compile(r"(?<!\\)\$[A-Za-z_{(\[0-9@*]|`")


def _prompt_runs(value: str) -> bool:
    """Whether a prompt string runs something when bash prints it (1.3.1). Since 1.3.11 also
    with its backslash-newlines taken out: dash deletes them as it expands the prompt, so
    ``PS4='$\\<newline>(cmd)'`` runs cmd under ``set -x``."""
    for text in dict.fromkeys((value, _without_continuations(value))):
        decoded = re.sub(r"\\([0-7]{1,3})", lambda m: chr(int(m.group(1), 8) & 0xFF), text)
        if _PROMPT_EXPANSION.search(decoded):
            return True
    return False


#: make's flags variables: one that carries ``--eval`` adds rules (1.3.1).
_MAKE_FLAG_VARIABLES = frozenset({"MAKEFLAGS", "GNUMAKEFLAGS", "MFLAGS"})


#: Shell builtins that set or export a variable for the commands that follow (0.18.3): each
#: name they take meets :func:`_dangerous_assignment`, as a ``NAME=value`` word in front of
#: a command does. Until then ``export GIT_SSH_COMMAND=...`` (or ``declare -x``) set what
#: ``GIT_SSH_COMMAND=... git push`` was refused for.
_DECLARING_BUILTINS = frozenset({"export", "declare", "typeset", "local", "readonly"})
#: (1.3.4) zsh's arrays tied to the search paths (``path`` is ``PATH``, ``fpath``
#: ``FPATH``, ``module_path`` ``MODULE_PATH``), and the directories bash and zsh load
#: functions, modules and builtins from. zsh reads a scalar ``path=DIR`` as ``PATH=DIR``.
_SHELL_LOADER_VARIABLES = frozenset(
    {"path", "fpath", "FPATH", "module_path", "MODULE_PATH", "BASH_LOADABLES_PATH"}
)
#: (1.3.4) Tables the shell runs from, which an element or an array a line gives fills:
#: the program a name runs (``commands[ls]=/bin/rm``, ``BASH_CMDS``), function and alias
#: text (``functions[f]=TEXT``, ``BASH_ALIASES``, zsh's alias tables), named directories
#: (``nameddirs[x]=/etc``), shell options, and zsh's ``mapfile``, whose elements are files
#: (``mapfile[NAME]=TEXT`` writes NAME). A scalar assignment to one sets nothing in zsh
#: (an error) and is an ordinary variable in bash, so only those forms count.
_CODE_TABLES = frozenset(
    {"BASH_ALIASES", "BASH_CMDS", "commands", "functions", "functions_source", "aliases"}
    | {"dis_functions", "dis_functions_source", "galiases", "saliases", "dis_aliases"}
    | {"dis_galiases", "dis_saliases", "nameddirs", "userdirs", "mapfile", "options"}
)


def _dangerous_assignment(token: str) -> bool:
    """Whether ``NAME=value``, ``NAME+=value`` or a bare ``NAME`` sets a variable that
    changes which program runs or how it loads. Since 1.3.1 a prompt string
    (:data:`_PROMPT_VARIABLES`) whose value holds a command substitution or a ``${``
    counts, and so does a make flags variable that carries ``--eval``; since 1.3.4 a
    loader path (:data:`_SHELL_LOADER_VARIABLES`), and an element or array of a table the
    shell runs from (:data:`_CODE_TABLES`)."""
    name, _, value = token.partition("=")
    name = name.removesuffix("+")
    element = "[" in name
    name = name.split("[", 1)[0]  # (1.3.1) `PS4[0]=` sets PS4 too
    return (
        name in _DEFAULT_DANGEROUS_ENV_VARS
        or name in _LAUNCH_ENV_VARS
        or name in _SHELL_LOADER_VARIABLES
        or name.startswith("GIT_")
        or name == "IFS"
        or (name in _PROMPT_VARIABLES and _prompt_runs(value))
        or (name in _MAKE_FLAG_VARIABLES and _make_flags_add_rules(value))
        or (name in _CODE_TABLES and (element or value.startswith("(")))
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


def _reads(operator: str, target: str) -> bool:
    """Whether the redirection ``operator`` with ``target`` opens a file to read (0.21.0):
    ``<``, ``<>`` and ``<&`` naming a file. ``<<`` and ``<<<`` take a delimiter or text."""
    if operator in ("<", "<>"):
        return True
    return operator == "<&" and not _DESCRIPTOR.fullmatch(target)


def _writes(operator: str, target: str) -> bool:
    """Whether the redirection ``operator`` with ``target`` writes to a file. ``<``,
    ``<<``, ``<<<`` and ``<&`` only read; ``>&2``, ``2>&1`` and ``>&-`` move or close a
    descriptor."""
    if ">" not in operator:
        return False
    return not (operator == ">&" and _DESCRIPTOR.fullmatch(target))


#: (1.3.3) a word that may be an array element's assignment (``m["k"]=v``, ``["k"]=v`` in a
#: list): it names no file, so a quoted subscript is not refused.
_SUBSCRIPT_ASSIGNMENT = re.compile(r"(?:[A-Za-z_][A-Za-z0-9_]*)?\[.*\]\+?=", re.S)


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

    Since 0.21.0 each word the shell still decides is recorded for the read and URL checks:
    ``dollar`` holds the words with a ``$`` outside single quotes, ``globbed`` those with a
    ``*``, ``?``, ``[`` or ``{`` outside any quotes (a glob or brace expansion). A
    ``$'...'`` (ANSI-C) string ends where bash ends it, at an unescaped ``'``, and a word
    holding one or a ``$"..."`` string is mapped in ``decoded`` to the text bash gives it
    (``$'\x2eenv'`` is ``.env``); the word itself keeps its old spelling. ``arrays`` holds
    the names given an array (``NAME=(...)``). A ``(`` straight after a glob character or
    ``?`` ``*`` ``+`` ``@`` ``!`` is refused: an extended glob or a zsh glob qualifier
    (``*(D)`` matches dot files), which this scanner would split into separate commands.
    """

    tokens: list[tuple[str, bool]] = field(default_factory=list)  # (text, is_operator)
    expands: bool = False
    heredoc: bool = False
    #: (1.3.0) a heredoc whose body follows (`<<`, `<<-`), not only a here-string (`<<<`):
    #: its body is scanned as commands, which bash never runs
    body_heredoc: bool = False
    dollar: set[str] = field(default_factory=set)
    #: (1.3.3) the words of ``dollar`` the shell may split into several: an unquoted ``$``,
    #: or a quoted ``$@`` / ``${NAME[@]}``.
    split: set[str] = field(default_factory=set)
    globbed: set[str] = field(default_factory=set)
    decoded: dict[str, str] = field(default_factory=dict)
    #: Every text bash or zsh can give a word ``decoded`` maps (1.2.0): one spelling can hold
    #: several (``$'\\x72m'`` and ``$"\\x72m"`` are both written ``$\\x72m``), and
    #: ``decoded`` keeps only the last.
    meanings: dict[str, list[str]] = field(default_factory=dict)
    #: (1.3.7) The further texts of such a word with its escaped bytes read as bytes
    #: (:data:`_BYTES_READING`), apart from ``meanings``, whose count
    #: :func:`_known_text` reads; the read checks read both.
    byte_meanings: dict[str, list[str]] = field(default_factory=dict)
    #: Words holding a ``$`` that are no ``$'...'`` / ``$"..."`` string (1.2.0): ``$"F"`` and
    #: ``"$F"`` are both written ``$F``, so a spelling in both is read as the variable.
    plain: set[str] = field(default_factory=set)
    arrays: set[str] = field(default_factory=set)
    #: (1.3.4) the names of the functions the line defines with ``()`` (``name()``, ``name
    #: ()``; "" for zsh's anonymous ``() {...} ARGS``), whose bodies read the words they are
    #: called with as ``$1`` ...
    functions: set[str] = field(default_factory=set)
    #: 0 keeps each word as written; 1 and 2 put bash's or zsh's text of a word holding a
    #: ``$'...'`` / ``$"..."`` string in its place, one occurrence at a time (1.2.0).
    mode: int = 0
    #: Whether zsh reads such a word differently from bash anywhere on the line.
    zsh_differs: bool = False
    #: (1.3.11) Whether a carriage return no line feed follows is a word character, as every
    #: shell reads it, rather than a line break; one before a line feed stays part of the
    #: break either way.
    cr_word: bool = False
    #: (1.3.7) The further readings whose text of such a word differs from the reading it
    #: stands beside: :data:`_BYTES_READING`, :data:`_BYTES_ZSH`.
    byte_readings: set[int] = field(default_factory=set)
    _word_dollar: bool = field(default=False, repr=False)
    _word_split: bool = field(default=False, repr=False)
    _word_globbed: bool = field(default=False, repr=False)
    _quoted: list[tuple[str, str, str, str, str]] = field(default_factory=list, repr=False)
    #: (1.3.3) the bracket expression an unquoted ``[`` opened in this word, as the shell
    #: reads it: open, members read, ``!`` / ``^`` read, the class being read (``:`` / ``=``
    #: / ``.``), the ``${`` nesting (whose ``[`` is a subscript), and whether a member was
    #: quoted or a ``$`` value (:meth:`_end_word` refuses that)
    _bracket_open: bool = field(default=False, repr=False)
    _bracket_members: int = field(default=0, repr=False)
    _bracket_negated: bool = field(default=False, repr=False)
    _bracket_class: str = field(default="", repr=False)
    _brace_depth: int = field(default=0, repr=False)
    _quoted_member: bool = field(default=False, repr=False)

    @classmethod
    def scan(cls, line: str, mode: int = 0, cr_word: bool = False) -> _Line:
        out = cls(mode=mode, cr_word=cr_word)
        word: list[str] = []
        started = False
        index = 0
        while index < len(line):
            char = line[index]
            if (
                char in " \t"
                or char == "\n"
                or (char == "\r" and out._breaks(line, index))
                or char in _OPERATOR_CHARS
                or (char == "#" and not started)
            ):
                if char == "(" and _closes_at_once(line, index):
                    out._function_name("".join(word) if started else None)
                if started and char == "(":
                    out._glued_parenthesis("".join(word), line, index)
                elif char == "(":
                    out._parenthesis_after_words(line, index)
                if started:
                    out._end_word("".join(word))
                word, started = [], False
                index = out._separator(line, index)
                continue
            index = out._word_part(line, index, word)
            started = True
        if started:
            out._end_word("".join(word))
        return out

    def _breaks(self, line: str, index: int) -> bool:
        """(1.3.11) Whether the carriage return at ``index`` reads as a line break."""
        return not self.cr_word or line.startswith("\n", index + 1)

    def _end_word(self, text: str) -> None:
        if self._quoted_member and not _SUBSCRIPT_ASSIGNMENT.match(text):
            # `.en[v\]]` is `.env` to bash: a quoted `]` is a member, which the text with
            # its quotes removed (`.en[v]]`) does not show; so are a quoted `!` or `-`
            raise _Unanalyzable("it quotes a character inside a glob's brackets")
        self._bracket_open = self._bracket_negated = self._quoted_member = False
        self._bracket_members, self._bracket_class, self._brace_depth = 0, "", 0
        readings: list[str] = []
        if self._quoted:
            # bash's reading, zsh's, then (1.3.7) each with its escaped bytes as bytes
            for which in (1, 2, 3, 4):
                pieces: list[str] = []
                position = 0
                for quoted in self._quoted:  # in order: one pass over the word
                    written = quoted[0]
                    at = text.find(written, position)
                    if at != -1:
                        pieces += [text[position:at], quoted[which]]
                        position = at + len(written)
                readings.append("".join(pieces) + text[position:])
            # zsh keeps a NUL in the word and exec ends the argument there; bash's string
            # already ended at it (`$'git\0'xyz` is `git` to zsh, `gitxyz` to bash).
            readings[1] = readings[1].split("\x00", 1)[0]
            readings[3] = readings[3].split("\x00", 1)[0]
            self.zsh_differs = self.zsh_differs or readings[0] != readings[1]
            if readings[2] != readings[0]:
                self.byte_readings.add(_BYTES_READING)
            if readings[3] not in (readings[1], readings[2]):
                self.byte_readings.add(_BYTES_ZSH)
        emitted = readings[_READING_TEXT[self.mode]] if self.mode and readings else text
        self.tokens.append((emitted, False))
        if self._word_dollar and (not self.mode or not readings or "$" in emitted):
            self.dollar.add(emitted)
            if self._word_split:
                self.split.add(emitted)
        if self._word_globbed:
            self.globbed.add(emitted)
        if readings:
            if readings[0] != text:
                self.decoded[text] = readings[0]
            known = self.meanings.setdefault(text, [])
            known += [r for r in dict.fromkeys(readings[:2]) if r != text and r not in known]
            further = [r for r in readings[2:] if r != text and r not in known]
            if further:
                kept = self.byte_meanings.setdefault(text, [])
                kept += [r for r in dict.fromkeys(further) if r not in kept]
            if not known:
                del self.meanings[text]
                if "$" in text:
                    self.plain.add(text)
        elif "$" in text:
            self.plain.add(text)
        self._word_dollar = self._word_split = self._word_globbed = False
        self._quoted = []

    def _function_name(self, glued: str | None) -> None:
        """(1.3.4) Record the names a ``()`` defines: the word it is glued to, else every
        word of the command before it (zsh's ``f g () {`` defines both); "" when none is
        (zsh's anonymous function). ``NAME=()`` is an array."""
        if glued is not None:
            if not glued.endswith("="):
                self.functions.add(glued)
            return
        names = []
        for text, is_operator in reversed(self.tokens):
            if is_operator:
                break
            names.append(text)
        self.functions.update(names or [""])

    def _glued_parenthesis(self, text: str, line: str, index: int) -> None:
        """A word with a ``(`` straight after it: ``NAME=(`` starts an array and ``name()``
        defines a function; anything else is an extended glob, a zsh glob qualifier
        (``*(D)``) or alternation (``.e(nv|x)``), or a syntax error: refused."""
        name = text[:-1].removesuffix("+")
        if text.endswith("=") and name.isidentifier():
            self.arrays.add(name)
            return
        if not self._word_globbed and _closes_at_once(line, index):
            return  # `name()`, a function definition
        raise _Unanalyzable("it uses an extended glob or a glob qualifier")

    def _parenthesis_after_words(self, line: str, index: int) -> None:
        """A ``(`` after a command's words, not where a command starts: zsh reads ``cat
        (.env|x)`` as a glob; bash refuses it. ``name ()`` (a function), ``case x in (a)``
        and a ``(`` after an operator or a keyword that starts a command pass."""
        if not self.tokens or self.tokens[-1][1]:
            return
        last = self.tokens[-1][0]
        if last in _BEFORE_A_COMMAND or _closes_at_once(line, index):
            return
        raise _Unanalyzable("it uses an extended glob or a glob qualifier")

    def _ansi_c(self, line: str, index: int, word: list[str]) -> int:
        """A ``$'...'`` string at ``index``: it ends at the first ``'`` no ``\\`` escapes,
        as bash ends it."""
        end = index + 2
        while end < len(line) and line[end] != "'":
            end += 2 if line[end] == "\\" else 1
        if end >= len(line):
            raise _Unanalyzable("it has an unclosed quote")
        body = line[index + 2 : end]
        self.expands = self._word_dollar = True
        word.append("$" + body)
        self._quoted.append(
            (
                "$" + body,
                _ansi_c_text(body),
                _ansi_c_text(body, zsh=True),
                _ansi_c_text(body, raw=True),
                _ansi_c_text(body, zsh=True, raw=True),
            )
        )
        return end + 1

    def _separator(self, line: str, index: int) -> int:
        char = line[index]
        if char == "#":  # a comment runs to the end of the line
            breaks = ("\n",) if self.cr_word else ("\n", "\r")
            end = min(
                (p for p in (line.find(b, index) for b in breaks) if p != -1),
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
            if char == "<" and _ZSH_RANGE.match(line, index):
                # zsh reads `<->` and `<1-9>` as a numeric glob (`/proc/<->/environ`)
                raise _Unanalyzable("it uses an extended glob or a glob qualifier")
            end = index
            while end < len(line) and line[end] in _OPERATOR_CHARS:
                end += 1
            run = line[index:end]
            if any(marker in run for marker in _OPERATOR_MARKERS):
                raise _Unanalyzable(_SUBSTITUTION)
            self.heredoc = self.heredoc or "<<" in run
            operators = _split_operators(run)
            self.body_heredoc = self.body_heredoc or any(
                op.startswith("<<") and not op.startswith("<<<") for op in operators
            )
            self.tokens += [(operator, True) for operator in operators]
            return end
        return index + 1

    def _word_part(self, line: str, index: int, word: list[str]) -> int:
        char = line[index]
        if self._bracket_open and (char in "\\'\"" or char == "$"):
            # a quoted member, or one a `$` value gives (`\` before a line break is no
            # quote, but refusing it costs nothing)
            self._quoted_member = True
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
        if char == "$" and line.startswith("$'", index):
            return self._ansi_c(line, index, word)
        if char == "$" and line.startswith('$"', index):
            self.expands = self._word_dollar = True
            before = len(word)
            word.append("$")
            end = self._double_quoted(line, index + 2, word)
            text = "".join(word[before + 1 :])
            self._quoted.append(("$" + text, text, text, text, text))
            return end
        if char == "$":
            self.expands = self._word_dollar = self._word_split = True
            self._brace_depth += line.startswith("${", index)
        elif char in _EXPANDING:
            self._word_globbed = True
        if self._brace_depth and char == "}":
            self._brace_depth -= 1
        elif not self._brace_depth:
            self._read_bracket(line, index)
        word.append(char)
        return index + 1

    def _read_bracket(self, line: str, index: int) -> None:
        """Follow the bracket expressions of a word through one unquoted character (1.3.3),
        as bash and zsh read them: ``]`` first in the set (after ``!`` / ``^``) is a
        member, and a class's ``:]`` does not close the set."""
        char = line[index]
        if not self._bracket_open:
            if char == "[":
                self._bracket_open, self._bracket_members = True, 0
                self._bracket_negated, self._bracket_class = False, ""
            return
        if self._bracket_class:
            if char == "]" and line[index - 1] == self._bracket_class:
                self._bracket_class = ""
                self._bracket_members += 1
            return
        if char == "[" and line[index + 1 : index + 2] in (":", "=", "."):
            self._bracket_class = line[index + 1]
        elif char == "]" and self._bracket_members:
            self._bracket_open = False
        elif char in "!^" and not self._bracket_members and not self._bracket_negated:
            self._bracket_negated = True
        else:
            self._bracket_members += 1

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
                self.expands = self._word_dollar = True
                # (1.3.3) `"$@"` and `"${A[@]}"` are as many words as there are values
                close = line.find("}", index) if line.startswith("${", index) else index + 1
                self._word_split = self._word_split or "@" in line[index + 1 : close + 1]
            word.append(char)
            index += 1
        raise _Unanalyzable("it has an unclosed quote")


# --------------------------------------------------------------------------- continuations

#: (1.3.11) The texts :func:`_segments` scans for a line holding a backslash-newline
#: (:attr:`_Walk.joined`): the line as written (0), the line bash and zsh read once they
#: delete each backslash-newline, and the line dash reads.
_JOINED_BASH = 1
_JOINED_DASH = 2
#: The characters that may change the joined text in command text, and inside double quotes.
_JOIN_COMMAND = re.compile(r"[\\'\"$#<\n}]")
_JOIN_DOUBLE = re.compile(r'[\\"$}]')
#: The characters that end a heredoc's delimiter word outside quotes.
_DELIMITER_END = frozenset(" \t\n;&|<>()")
#: After these a ``#`` starts a comment.
_COMMENT_AFTER = frozenset(" \t\n;&|()<>")
#: A carriage return no line feed follows: a word character to every shell, which the
#: policy's own reading takes for a line break (1.3.11).
_LONE_CR = re.compile(r"\r(?!\n)")
#: A ``$'...'`` string, as bash ends it, past an escaped single quote: dash, which reads
#: ``$'`` as a ``$`` before a single-quoted string, ends that string at the quote.
_QUOTE_IN_ANSI_C = re.compile(r"\$(?:\\\n)*'[^']*\\'")


def _continues(text: str) -> bool:
    """Whether ``text`` holds a backslash-newline (1.3.11)."""
    return "\\\n" in text


def _without_continuations(text: str) -> str:
    """``text`` with every backslash-newline taken out, quoted or not (1.3.11): for the
    checks that refuse a marker anywhere in text a shell reads again (``eval``'s words, a
    prompt string, a heredoc), since the shell that reads it deletes each pair it meets
    outside single quotes. Taking every pair out only adds markers: none holds a backslash
    or ends in a line break."""
    return text.replace("\\\n", "") if "\\\n" in text else text


def _joined(line: str, *, dash: bool = False) -> str:
    """``line`` as the shell reads it once it deletes each backslash-newline (1.3.11).

    bash, dash and zsh delete the pair in command text, inside double quotes and ``${...}``,
    and keep it inside single quotes, a ``$'...'`` string and a comment. Joining makes
    constructs the line as written does not show: ``"$\\<newline>(cmd)"`` is
    ``"$(cmd)"``, ``$\\<newline>'\\x63hmod'`` is ``$'\\x63hmod'`` and ``<\\<newline><``
    starts a heredoc. A heredoc's body is joined, quotes being text there, when its
    delimiter is unquoted, and kept as written when it is quoted. bash and zsh end an
    unquoted body at the first line that is the delimiter once joined, dash at the first
    that is the delimiter as written (:meth:`_Joiner._body_line`); with ``dash`` the
    heredocs are read as dash reads them and a ``$'`` is a ``$`` before a single-quoted
    string."""
    ansi_c = dash and "$" in line and _QUOTE_IN_ANSI_C.search(line) is not None
    if "\\\n" not in line and not ansi_c:
        return line
    return _Joiner(line, dash, ansi_c).text()


class _Joiner:
    """One pass of :func:`_joined` over a line (1.3.11)."""

    def __init__(self, line: str, dash: bool, ansi_c: bool = False) -> None:
        self.line, self.dash, self.ansi_c, self.at = line, dash, ansi_c, 0
        self.out: list[str] = []
        self.size = 0  # the length of the text emitted
        #: the contexts open, innermost last: ``"`` double quotes, ``{`` a ``${...}`` in
        #: command text, ``}`` one inside double quotes; and where each opened in the text
        self.open: list[str] = []
        self.opened: list[int] = []
        #: where a single-quoted string that never ends opened in the text
        self.dangling: int | None = None
        #: the heredocs whose bodies follow the next line break: delimiter, whether it is
        #: quoted, whether leading tabs are stripped (``<<-``)
        self.pending: list[tuple[str, bool, bool]] = []
        self.boundary = True  # whether a `#` here would start a comment

    def text(self) -> str:
        while self.at < len(self.line):
            if self.open and self.open[-1] != "{":
                self._double()
            else:
                self._command()
        text = "".join(self.out)
        starts = [*self.opened, *([] if self.dangling is None else [self.dangling])]
        if self.dash and starts:
            # dash runs nothing of a command it cannot parse: the text stops at the line
            # where the quote or `${` that never closes starts
            return text[: text.rfind("\n", 0, min(starts)) + 1]
        return text

    def _emit(self, text: str, upto: int) -> None:
        self.out.append(text)
        self.size += len(text)
        self.at = upto

    def _push(self, context: str) -> None:
        self.open.append(context)
        self.opened.append(self.size)

    def _pop(self) -> None:
        self.open.pop()
        self.opened.pop()

    def _past_joins(self, index: int) -> int:
        while self.line.startswith("\\\n", index):
            index += 2
        return index

    def _escape(self) -> None:
        """A backslash outside single quotes: with a line break after it both go, else it
        quotes the next character."""
        if self.line.startswith("\\\n", self.at):
            self.at += 2
            return
        self._emit(self.line[self.at : self.at + 2], self.at + 2)
        self.boundary = False

    def _command(self) -> None:
        """Command text up to and through the next character that may change the joined
        text; a ``${...}`` in command text when ``open`` ends with ``{``."""
        line, start = self.line, self.at
        found = _JOIN_COMMAND.search(line, start)
        end = found.start() if found is not None else len(line)
        if end > start:
            self._emit(line[start:end], end)
            self.boundary = line[end - 1] in _COMMENT_AFTER
        if found is None:
            return
        char, param = line[end], bool(self.open)
        if char == "\\":
            self._escape()
            return
        if char == "#" and self.boundary and not param:
            stop = line.find("\n", end)
            stop = len(line) if stop == -1 else stop
            self._emit(line[end:stop], stop)
            return
        if char == "<" and not param:
            self._redirection()
        elif char == "\n" and not param:
            self._emit("\n", end + 1)
            self._bodies()
        elif char == "'":
            self._single()
        elif char == "$":
            self._dollar()
        else:
            if char == '"':
                self._push('"')
            elif char == "}" and param:
                self._pop()
            self._emit(char, end + 1)
        self.boundary = char in _COMMENT_AFTER

    def _single(self) -> None:
        stop = self.line.find("'", self.at + 1)
        upto = len(self.line) if stop == -1 else stop + 1
        if stop == -1 and self.dangling is None:
            self.dangling = self.size
        self._emit(self.line[self.at : upto], upto)

    def _ansi_c_end(self, quote: int) -> int:
        """Where the ``$'...'`` string whose quote is at ``quote`` ends, past its quote."""
        stop = quote + 1
        while stop < len(self.line) and self.line[stop] != "'":
            stop += 2 if self.line[stop] == "\\" else 1
        return min(stop + 1, len(self.line))

    def _dollar(self) -> None:
        """A ``$``: a ``$'...'`` string or a ``${`` once the pairs after it go."""
        line = self.line
        after = self._past_joins(self.at + 1)
        quoted = bool(self.open) and self.open[-1] != "{"
        if line.startswith("'", after) and not quoted and not self.dash:
            upto = self._ansi_c_end(after)
            self._emit("$" + line[after:upto], upto)
        elif line.startswith("'", after) and not quoted and self.ansi_c:
            self._emit("\\$", self.at + 1)  # dash: a `$`, then a single-quoted string
        elif line.startswith("{", after):
            self._push("}" if quoted else "{")
            self._emit("${", after + 1)
        else:
            self._emit("$", self.at + 1)

    def _double(self) -> None:
        """Text inside double quotes, or inside a ``${...}`` within them."""
        line, start = self.line, self.at
        found = _JOIN_DOUBLE.search(line, start)
        end = found.start() if found is not None else len(line)
        if end > start:
            self._emit(line[start:end], end)
        if found is None:
            return
        char = line[end]
        if char == "\\":
            self._escape()
        elif char == "$":
            self._dollar()
        else:
            if char == '"' and self.open[-1] == '"':
                self._pop()
            elif char == '"':
                self._push('"')  # `"${X:-"a"}"`
            elif self.open[-1] == "}":
                self._pop()
            self._emit(char, end + 1)

    def _redirection(self) -> None:
        """A ``<``: a heredoc operator (``<<``, ``<<-``) once the pairs in it go, then its
        delimiter; or a here-string (``<<<``) or another redirection."""
        line = self.line
        second = self._past_joins(self.at + 1)
        if not line.startswith("<", second):
            self._emit("<", self.at + 1)
            return
        third = self._past_joins(second + 1)
        if line.startswith("<", third):
            self._emit("<<<", third + 1)
            return
        strip = line.startswith("-", third)
        self._emit("<<-" if strip else "<<", third + 1 if strip else third)
        self._delimiter(strip)

    def _delimiter(self, strip: bool) -> None:
        """A heredoc's delimiter word: its text with the quotes taken out, as each shell
        takes them out (bash and zsh read ``<<$'EOF'`` as ``EOF``, dash as ``$EOF``), and
        whether any part of it is quoted."""
        line = self.line
        while self.at < len(line) and (line[self.at] in " \t" or line.startswith("\\\n", self.at)):
            if line[self.at] == "\\":
                self.at += 2
            else:
                self._emit(line[self.at], self.at + 1)
        text: list[str] = []
        quoted = False
        while self.at < len(line) and line[self.at] not in _DELIMITER_END:
            start, char = self.at, line[self.at]
            if line.startswith("\\\n", start):
                self.at += 2
            elif char == "\\":
                quoted = True
                text.append(line[start + 1 : start + 2])
                self._emit(line[start : start + 2], start + 2)
            elif char == "'":
                quoted = True
                self._single()
                text.append("".join(self.out[-1])[1:-1])
            elif char == '"':
                quoted = True
                text.append(self._double_delimiter())
            elif (
                char == "$"
                and not self.dash
                and line.startswith(("'", '"'), self._past_joins(start + 1))
            ):
                after = self._past_joins(start + 1)
                if line.startswith("'", after):
                    quoted = True
                    upto = self._ansi_c_end(after)
                    text.append(_ansi_c_text(line[after + 1 : upto - 1]))
                    self._emit("$" + line[after:upto], upto)
                else:
                    self._emit("$", after)  # bash's `$"EOF"`: the double-quoted part follows
            else:
                text.append(char)
                self._emit(char, start + 1)
        if text or quoted:
            self.pending.append(("".join(text), quoted, strip))

    def _double_delimiter(self) -> str:
        """A double-quoted part of a delimiter word: emitted joined; its text returned."""
        line, index = self.line, self.at + 1
        written, text = ['"'], []
        while index < len(line) and line[index] != '"':
            if line[index] == "\\" and index + 1 < len(line):
                following = line[index + 1]
                if following != "\n":
                    written.append(line[index : index + 2])
                    text.append(following if following in '$`"\\' else line[index : index + 2])
                index += 2
                continue
            written.append(line[index])
            text.append(line[index])
            index += 1
        written.append(line[index : index + 1])
        self._emit("".join(written), min(index + 1, len(line)))
        return "".join(text)

    def _bodies(self) -> None:
        """The bodies of the heredocs started on the line that just ended."""
        pending, self.pending = self.pending, []
        for delimiter, quoted, strip in pending:
            while self.at < len(self.line) and not self._body_line(delimiter, quoted, strip):
                pass

    def _body_line(self, delimiter: str, quoted: bool, strip: bool) -> bool:
        """Emit one line of a heredoc's body, joined when the delimiter is unquoted; whether
        it ends the body. bash and zsh compare the joined line with the delimiter; dash the
        line as written once the pairs it starts with go, none after the tabs ``<<-``
        strips."""
        line, start = self.line, self.at
        stop = line.find("\n", start)
        written = line[start : len(line) if stop == -1 else stop]
        if quoted or "\\" not in written:
            end = start + len(written)
            self._emit(line[start : end + 1], min(end + 1, len(line)))
            read = written
        else:
            pieces: list[str] = []
            index = start
            while index < len(line) and line[index] != "\n":
                if line[index] == "\\" and index + 1 < len(line):
                    if line[index + 1] != "\n":
                        pieces.append(line[index : index + 2])
                    index += 2
                    continue
                pieces.append(line[index])
                index += 1
            read = "".join(pieces)
            self._emit(read + line[index : index + 1], min(index + 1, len(line)))
            if self.dash:
                read = written if strip else _past_leading_joins(line, start)
        if strip:
            read = read.lstrip("\t")
        return read == delimiter


def _past_leading_joins(line: str, start: int) -> str:
    """The physical line that starts at ``start`` once the backslash-newlines it starts
    with are taken out: what dash compares with a heredoc's delimiter."""
    while line.startswith("\\\n", start):
        start += 2
    stop = line.find("\n", start)
    return line[start : len(line) if stop == -1 else stop]


#: zsh's numeric range glob: ``<->``, ``<1-9>``, ``<10->``.
_ZSH_RANGE = re.compile(r"<[0-9]*-[0-9]*>", re.ASCII)
#: Words after which a command, or a ``case`` pattern, may start with ``(``.
_BEFORE_A_COMMAND = frozenset(
    {"then", "do", "else", "elif", "if", "while", "until", "!", "{", "time", "in", "coproc"}
)


def _closes_at_once(line: str, index: int) -> bool:
    """Whether the ``(`` at ``index`` is followed, after spaces, by ``)``."""
    rest = line[index + 1 :].lstrip(" \t")
    return rest.startswith(")")


_ANSI_C_ESCAPES = {
    **{"a": "\a", "b": "\b", "e": "\x1b", "E": "\x1b", "f": "\f", "n": "\n", "r": "\r"},
    **{"t": "\t", "v": "\v", "\\": "\\", "'": "'", '"': '"', "?": "?"},
}
_ANSI_C_NUMBER = re.compile(
    r"x([0-9A-Fa-f]{1,2})|u([0-9A-Fa-f]{1,4})|U([0-9A-Fa-f]{1,8})|([0-7]{1,3})"
)


def _ansi_c_text(body: str, *, zsh: bool = False, keep_nul: bool = False, raw: bool = False) -> str:
    """The text bash gives a ``$'...'`` string's ``body``: ``\\n``, ``\\xHH``, ``\\uHHHH``,
    ``\\NNN`` (octal, wrapping past ``\\377`` as bash and zsh do: ``\\562`` is ``r``) and
    ``\\cX`` read as bash reads them; an escape it does not know keeps its backslash. A NUL
    ends bash's text, as the C string bash builds ends there (``$'rm\\0x'`` runs ``rm``).
    With ``zsh``, as zsh reads it: an unknown escape loses its backslash (``$'r\\m'`` is
    ``rm``), ``\\c`` is a plain ``c``, ``\\x`` / ``\\u`` / ``\\U`` with no digit is a NUL,
    and a NUL stays in the text (the word ends there when it is run). With ``raw`` (1.3.7),
    each ``\\xHH`` or ``\\NNN`` escape at or above ``0x80`` is the byte it names, as bash and
    zsh give it, and each run of such bytes is read as UTF-8 (a byte that is not, as its
    surrogate escape): ``\\xc5\\xbf`` is ``ſ``, not ``Å¿``."""
    out: list[str] = []
    index = 0
    while index < len(body):
        char = body[index]
        if char != "\\" or index + 1 >= len(body):
            out.append(char)
            index += 1
            continue
        following = body[index + 1]
        number = _ANSI_C_NUMBER.match(body, index + 1)
        if following in _ANSI_C_ESCAPES:
            out.append(_ANSI_C_ESCAPES[following])
            index += 2
        elif following == "c" and index + 2 < len(body) and not zsh:
            out.append(chr(ord(body[index + 2]) & 0x1F))
            index += 3
        elif zsh and following in "xuU" and number is None:
            out.append("\x00")
            index += 2
        elif number is not None:
            digits = next(group for group in number.groups() if group is not None)
            octal = number.group(4) is not None
            code = int(digits, 8 if octal else 16) & (0xFF if octal else -1)
            byte = raw and code >= 0x80 and (octal or number.group(1) is not None)
            if byte:
                out.append(chr(0xDC00 + code))  # the byte, as surrogateescape writes it
            else:
                out.append(chr(code) if code <= _MAX_CODE else number.group(0))
            index = number.end()
        else:
            out.append(following if zsh else body[index : index + 2])
            index += 2
        if out and out[-1] == "\x00" and not (zsh or keep_nul):
            out.pop()
            break
    text = "".join(out)
    return _ESCAPED_BYTES.sub(_as_utf8, text) if raw else text


def _echo_escapes(body: str) -> str:
    """``body`` with each ``\\0NNN`` escape (a zero, then up to three octal digits) written
    as the ``\\NNN`` escape :func:`_ansi_c_text` reads (1.3.7): ``printf %b`` and ``echo -e``
    in bash and zsh read ``\\0056`` as one byte, ``.``, where a printf format reads
    ``\\005`` and then ``6``. Other escapes, an escaped backslash included, are kept as they
    are, read in pairs from the left."""
    out: list[str] = []
    index = 0
    while index < len(body):
        char = body[index]
        if char != "\\" or index + 1 >= len(body):
            out.append(char)
            index += 1
            continue
        if body[index + 1] != "0":
            out.append(body[index : index + 2])
            index += 2
            continue
        digits = _OCTAL_DIGITS.match(body, index + 2)
        found = digits.group() if digits is not None else ""
        out.append("\\" + found.rjust(3, "0"))
        index += 2 + len(found)
    return "".join(out)


_OCTAL_DIGITS = re.compile(r"[0-7]{1,3}")


#: (1.3.7) A run of bytes that are not ASCII, as surrogateescape writes them.
_ESCAPED_BYTES = re.compile("[\udc80-\udcff]+")


def _as_utf8(run: re.Match[str]) -> str:
    """A run of :data:`_ESCAPED_BYTES` read as UTF-8, a byte that is not as itself."""
    return run.group(0).encode("utf-8", "surrogateescape").decode("utf-8", "surrogateescape")


class _Segment(list[str]):
    """One command of a scanned line, with where it sits (1.2.1): ``at`` is the line's
    number in the walk, then its place in that line (a line ``eval`` runs is placed inside
    ``eval``'s own place, since it runs there, in the same shell). ``plain`` says the shell
    surely runs it, in the line's own shell, before every later command of the line: not
    in a pipeline, a subshell, the background, a compound command's body or a case arm,
    not after ``&&`` or ``||``, and not in a line with a heredoc, whose body this scanner
    reads as commands. Only a ``plain`` assignment gives a value a later ``$NAME`` is
    sure to have (:meth:`_Walk.sure_of`), and only to a ``$NAME`` within its ``scope``: the
    line it sits in, the line around it for a line ``eval`` runs, and for the text ``trap``
    or ``alias`` stores, that text alone (it runs later, or never)."""

    at: tuple[int, ...] = ()
    plain: bool = False
    #: (1.3.0) ``plain``, but a heredoc in the line does not end it: read only by
    #: :meth:`_Walk.known_argvs`, whose commands only add refusals (a heredoc body read as
    #: commands can only add a value or a reset)
    loose: bool = False
    #: (1.3.0) the segment's line has a heredoc body (:attr:`_Line.body_heredoc`), scanned
    #: as commands though bash never runs it: :meth:`_Walk.known_argvs` then reads no reset
    #: and every value the line gives
    body_line: bool = False
    scope: tuple[int, ...] = ()
    #: (1.3.4) the segment sits inside ``(( ... ))``: arithmetic, which assigns
    #: (:func:`_arithmetic_assignments`); the scanner splits it at the parentheses
    arithmetic: bool = False


#: Where a word split out of a command's shell text sits: after anything that text sets.
_TEXT_END = 1 << 30


def _split_place(program: str, at: tuple[int, ...] | None) -> tuple[int, ...] | None:
    """Where the read check places a word it split out of ``program``'s shell text (1.2.1):
    eval's at the end of its own text, which runs here; trap's and alias's at the command
    (the text runs later, so its own assignments count for none of it, as before 1.2.1);
    what ``echo`` or ``printf`` print at the command; any other text (su, ssh, ``flock -c``,
    a shell named later) runs in another shell, which has none of this line's values."""
    if at is None:
        return None
    if program == "eval":
        return (*at, _TEXT_END)
    if program in ("trap", "alias") or program in _NON_READERS:
        return at
    return None


#: The words of compound commands, function definitions and coprocesses (1.2.1, for
#: :attr:`_Segment.plain`): from the first one a line holds on, no command of the line is
#: plain. Counting openers against closers was fooled by a quoted ``'fi'``, a case arm's
#: ``)`` and a keyword after ``then``, so the rule is the simpler one.
_COMPOUND_WORDS = frozenset(
    {"if", "then", "elif", "else", "fi", "while", "until", "for", "select", "do", "done"}
    | {"case", "esac", "{", "}", "function", "coproc"}
)


def _command_not_started(words: list[str]) -> bool:
    """(1.3.4) Whether ``words`` hold only what comes before a command: the keywords of
    :data:`_BEFORE_A_COMMAND`, ``function`` and its names, and ``coproc`` and zsh's
    ``repeat`` with the name or count after them, so a ``((`` after them is arithmetic
    (``function f { (( X ))``, ``coproc C { (( X ))``, ``repeat 1 do (( X ))``)."""
    index = 0
    while index < len(words):
        word = words[index]
        if word == "function":
            index += 1
            while index < len(words) and words[index] not in _FUNCTION_BODY_WORDS:
                index += 1
        elif word in ("coproc", "repeat"):
            index += 2
        elif word in _BEFORE_A_COMMAND:
            index += 1
        else:
            return False
    return True


def _keyword_bodies(segment: list[str]) -> list[list[str]]:
    """(1.3.4) ``segment`` and, for each ``function``, ``coproc`` and zsh ``repeat`` among
    the keywords in front of its command, the words past the name or count after it, and
    for ``function`` past all its names (``function f g { CMD``): where the command may
    start, for the checks that read a command past its keywords."""
    bodies = [segment]
    index = 0
    while index < len(segment) and (
        segment[index] in _COMMAND_PREFIXES or segment[index] in _COMPOUND_WORDS
    ):
        word = segment[index]
        if word in ("function", "coproc", "repeat"):
            starts = {index + 2}
            if word == "function":
                end = index + 1
                while end < len(segment) and segment[end] not in _FUNCTION_BODY_WORDS:
                    end += 1
                starts.add(end)
            bodies += [segment[start:] for start in sorted(starts) if start < len(segment)]
        index += 1
    return bodies


def _opens_compound(words: list[str]) -> bool:
    """Whether a command's leading words hold a compound-command word (after ``!``,
    ``time`` and its ``-p``)."""
    for word in words:
        if word in _COMPOUND_WORDS:
            return True
        if word not in ("!", "time", "-p"):
            return False
    return False


def _array_elements(tokens: list[tuple[str, bool]]) -> list[tuple[str, list[str]]]:
    """(1.3.10) The elements each literal ``NAME=(...)`` (or ``NAME+=(...)``, read on its
    own) gives its array, as the scanner leaves its words: what deny and ask rules read a
    ``${NAME[@]}`` as (:func:`_operand_values`)."""
    found: list[tuple[str, list[str]]] = []
    for index, (text, is_operator) in enumerate(tokens[:-1]):
        name = text[:-1].removesuffix("+")
        if is_operator or not text.endswith("=") or not name.isidentifier():
            continue
        if tokens[index + 1] != ("(", True):
            continue
        elements: list[str] = []
        for word, operator in tokens[index + 2 :]:
            if operator:
                break
            elements.append(word)
        found.append((name, elements))
    return found


def _segments(
    line: str,
    walk: _Walk | None = None,
    within: tuple[tuple[int, ...], bool, tuple[int, ...]] | None = None,
    beside: bool = False,
) -> list[list[str]]:
    """The commands of a shell line: split at ``;`` ``&&`` ``||`` ``|`` ``&``, newlines and
    parentheses, with redirections taken out. Leading ``NAME=value`` words stay, for
    :meth:`_Walk.command` to refuse or follow (:func:`_command_words`). Each redirection
    that writes is recorded on ``walk.writes`` with its target, a redirection with no
    command (``ls; >/etc/passwd``) included. Since 1.2.1 each is a :class:`_Segment`:
    ``within`` places a line ``eval`` runs at ``eval``'s own place, and whether that is
    plain, and the scope its values reach; any other line is numbered on ``walk``."""
    mode = walk.decode if walk is not None else 0
    if walk is not None and ("\\\n" in line or "$'" in line or "\r" in line):
        line = _shell_text(line, walk)  # (1.3.11)
    scanned = _Line.scan(
        line,
        {_ALIAS_READING: 1, _ALIAS_ZSH: 2}.get(mode, mode),
        cr_word=walk is not None and walk.joined != 0,  # (1.3.11) the shells' reading
    )
    if within is not None:
        base, outer_plain, scope = within
    else:
        base, outer_plain = ((walk.next_line(),) if walk is not None else (0,)), True
        scope = base
    if scanned.heredoc:
        # `cat <<EOF` then `'`id`'` runs id: the shell reads the body, not this scanner.
        _refuse_substitution_in([line])
    if walk is not None:
        walk.expands = walk.expands or scanned.expands
        walk.dollar |= scanned.dollar
        walk.split |= scanned.split
        walk.globbed |= scanned.globbed
        walk.decoded.update(scanned.decoded)
        for written, texts in scanned.meanings.items():
            known = walk.meanings.setdefault(written, [])
            known += [text for text in texts if text not in known]
        for written, texts in scanned.byte_meanings.items():  # (1.3.7)
            known = walk.byte_meanings.setdefault(written, [])
            known += [text for text in texts if text not in known]
        walk.plain |= scanned.plain
        walk.zsh_differs = walk.zsh_differs or scanned.zsh_differs
        walk.byte_readings |= scanned.byte_readings
        walk._add_to(walk.functions, scanned.functions)
        # (1.3.1) `PS4=('$(...)')` sets PS4 to an element the policy cannot judge; (1.3.4)
        # `functions=(f TEXT)` and `commands=(ls /bin/rm)` fill a table the shell runs from
        prompts = scanned.arrays & (_PROMPT_VARIABLES | _CODE_TABLES | _SHELL_LOADER_VARIABLES)
        if prompts:
            raise _SetsVariable(f"it sets {sorted(prompts)[0]}")
        if beside:  # (1.2.1) text only 1.2.1 walks: its arrays unsure the name, as resets do
            walk._add_to(walk.reset, scanned.arrays)
        else:
            walk._add_to(walk.arrays, scanned.arrays)
        for name, elements in _array_elements(scanned.tokens):  # (1.3.10) for the rules
            walk.array_values.setdefault(name, []).append(elements)
        walk.stdin_fed = walk.stdin_fed or any(
            is_operator and (text in ("|", "|&") or "<" in text)
            for text, is_operator in scanned.tokens
        )
    segments: list[list[str]] = []
    current: list[str] = []
    writes: list[tuple[str, str]] = []  # this command's (operator, target)
    reads: list[tuple[str, str]] = []  # and the files it reads from (0.21.0)
    redirect: str | None = None  # the operator whose target is the next word
    # where the next command sits, and whether it is plain (1.2.1): not once a compound
    # command, a function or a parenthesis has started in the line
    compound = False
    before: str | None = None
    depth = 0  # (1.3.4) parentheses open inside `((`, counted from the second
    opened_empty = False  # the last `(` closed an empty segment

    def close(after: str | None) -> None:
        nonlocal compound
        segment = _Segment(current)
        segment.at = (*base, len(segments))
        segment.scope = scope
        segment.arithmetic = depth > 0
        segment.plain = (
            outer_plain
            and not scanned.heredoc
            and not compound
            and before in (None, ";")
            and after not in ("|", "|&", "&")
        )
        segment.loose = (
            outer_plain and not compound and before in (None, ";") and after not in ("|", "|&", "&")
        )
        segment.body_line = scanned.body_heredoc
        compound = compound or _opens_compound(current)
        if walk is not None and "coproc" in current[: _keyword_end(current) + 1]:
            walk.stdin_fed = True  # (1.2.1) zsh's `coproc su root; print -p id`
        _record_redirects(current, writes, reads, walk, segment.at)
        segments.append(segment)

    for text, is_operator in scanned.tokens:
        if redirect is not None and not is_operator:
            if redirect == "<<<" and walk is not None:
                walk.herestrings.append(text)
                walk.herestring_at.append((*base, len(segments)))
            if _writes(redirect, text):
                writes.append((redirect, text))
            if _reads(redirect, text):
                reads.append((redirect, text))
            redirect = None
        elif is_operator and ("<" in text or ">" in text):
            if current and current[-1].isdigit():
                current.pop()  # the file descriptor of `2>err`
            redirect = text
        elif is_operator:
            empty = not current
            # (1.3.4) `do (( X ))`, `if ! (( X ))`: keywords before a command
            # (:data:`_BEFORE_A_COMMAND`) leave the command empty for the arithmetic test
            empty_command = empty or _command_not_started(current)
            close(text)
            compound = compound or text in ("(", ")")
            if text == "(":
                # `((`, or `( (`, which the scanner cannot tell apart: read as arithmetic
                starts = depth == 0 and empty and before == "(" and opened_empty and "((" in line
                depth = depth + 1 if depth else (1 if starts else 0)
                opened_empty = empty_command
            elif text == ")" and depth:
                depth -= 1
            current, writes, reads, redirect, before = [], [], [], None, text
        else:
            current.append(text)
    close(None)
    return [segment for segment in segments if segment]


def _record_redirects(
    segment: list[str],
    writes: list[tuple[str, str]],
    reads: list[tuple[str, str]],
    walk: _Walk | None,
    at: tuple[int, ...] | None = None,
) -> None:
    """Put one command's writes and reads on ``walk``, each with the command's program
    (and, for a read, where the command sits)."""
    if walk is None or not (writes or reads):
        return
    program = next((_program(word) for word in segment if not _is_assignment(word)), "")
    walk.writes += [_Write(operator, target, program) for operator, target in writes]
    walk.reads += [_Write(operator, target, program, at) for operator, target in reads]


def _command_words(
    segment: list[str], followed: list[Inner] | None = None, *, lenient: bool = False
) -> list[str]:
    """``segment`` without its leading ``NAME=value`` words, refusing one that changes
    which program runs or how it loads. The value of a :data:`_FOLLOWED_ENV_VARS` one
    (``PAGER=less``) goes on ``followed``, a line to judge; with no ``followed`` it is
    dropped, for callers that only look for a command."""
    index = 0
    while index < len(segment) and _is_assignment(segment[index]):
        name, _, value = segment[index].partition("=")
        name = name.removesuffix("+")
        if _dangerous_assignment(segment[index]) and not lenient:
            raise _SetsVariable(f"it sets {name}")
        if name in _FOLLOWED_ENV_VARS and value and followed is not None:
            followed += _followed_value(name, value)
        index += 1
    words = segment[index:]
    if not lenient:
        _refuse_declared(words)
        _refuse_prompt_setters(words)
        if words and _tool_name(words[0]) in _SHELL_PREFIX_PROGRAMS:
            for word in segment[:index]:
                if _variable(word) == "SHELL":  # (1.3.1) split and gdb run lines in $SHELL
                    raise _SetsVariable("it sets SHELL")
        if words and _tool_name(words[0]) in ("make", "gmake"):
            for word in segment[:index]:  # (1.3.1) make reads the environment as variables
                if _make_value_runs(word.partition("=")[2]):
                    raise _Unanalyzable("it hands make a variable that runs a command")
            if followed is not None:  # `CC=env CFLAGS='sh -c id' make`: as on its command line
                followed += _make_program_lines(segment[:index])
        for word in words:  # (1.3.4) every assignment word, `X[0]=a PATH[0]=/tmp/x` too
            if not (_SUBSCRIPTED.match(word) or _is_assignment(word)):
                break
            if _dangerous_assignment(word):
                raise _SetsVariable(f"it sets {_variable(word).split('[', 1)[0]}")
    if followed is not None:  # (1.3.1) `export PAGER=x` names the program as a prefix does
        for word in _declared(words):
            name, eq, value = word.partition("=")
            if eq and value and name.removesuffix("+") in _FOLLOWED_ENV_VARS:
                followed += _followed_value(name.removesuffix("+"), value)
    return words


def _followed_value(name: str, value: str) -> list[Inner]:
    """What a :data:`_FOLLOWED_ENV_VARS` value runs: a line, or for a
    :data:`_FOLLOWED_PROGRAM_VARS` one the argv the tool splits it into as well (1.3.11)."""
    if name not in _FOLLOWED_PROGRAM_VARS:
        return [value]
    try:
        argv = shlex.split(value)
    except ValueError:
        raise _Unanalyzable(f"{name} names a program the check cannot read") from None
    return [argv, value] if argv else [value]


#: Tools that run commands from a startup file under ``$HOME`` or ``$XDG_CONFIG_HOME``
#: (1.3.1): ``.psqlrc``, ``.my.cnf``, ``sqlite3/sqliterc``, ``.gdbinit``, ``.rpmmacros``.
_RC_FILE_TOOLS = frozenset(
    {"psql", "mysql", "mariadb", "sqlite3", "gdb", "gdb-multiarch", "rpm", "rpmquery"}
    | {"rpmspec", "rpmbuild", "rpmkeys", "rpmsign", "dpkg", "apt-get", "apt", "aptitude"}
)
_HOME_VARIABLES = frozenset({"HOME", "XDG_CONFIG_HOME"})
#: Programs that run a command in ``$SHELL`` (1.3.1): split's ``--filter``, gdb's ``run``;
#: (1.3.11) kubectl edit's editor (``kubectl edit --help``, 1.36: "it will first attempt to
#: use the shell that has been defined in the 'SHELL' environment variable").
_SHELL_PREFIX_PROGRAMS = frozenset({"split", "gsplit", "gdb", "gdb-multiarch", "kubectl"})


def _make_value_runs(value: str) -> bool:
    """Whether a value make reads as a variable runs something when a recipe expands it
    (1.3.1): a make expansion (``$(``, ``${``) or shell syntax, since a recipe pastes the
    value into a shell line (``CFLAGS='; cmd;'``)."""
    return "$(" in value or "${" in value or any(c in value for c in ";|&<>`\n")


#: Variables whose setting by a setter the line does not show is refused (1.3.1): the prompt
#: strings, and the exported ones that pick startup files or the shell a tool runs.
_SETTER_GUARDED = _PROMPT_VARIABLES | {"HOME", "XDG_CONFIG_HOME", "SHELL"}


def _setter_operands(words: list[str]) -> list[str]:
    """The variable names a setter's operands give, subscripts kept (1.3.1): ``printf
    -v NAME``, and the operands of ``read``, ``mapfile``, ``readarray``, ``getopts``,
    ``vared`` and ``nameref``."""
    program = _program(words[0]) if words else ""
    rest = words[1:]
    if program == "printf":
        named = [rest[i + 1] for i, w in enumerate(rest[:-1]) if w == "-v"]
        return named + [w[2:] for w in rest if w.startswith("-v") and len(w) > 2]
    if program in ("read", "mapfile", "readarray", "getopts", "vared", "nameref"):
        return [w for w in rest if not w.startswith("-")]
    return []


#: A subscripted assignment (``PS4[0]=x``), which bash reads as one though
#: :func:`_is_assignment` does not (1.3.1).
_SUBSCRIPTED = re.compile(r"[A-Za-z_]\w*\[[^\]]*\]\+?=", re.S)


def _refuse_prompt_setters(words: list[str]) -> None:
    """Refuse a command that sets a prompt string, or ``HOME``, ``XDG_CONFIG_HOME`` or
    ``SHELL`` (already exported, so a change reaches every child), to a value the line does
    not show (1.3.1): ``read``, ``printf -v``, ``mapfile``, ``getopts`` and the like naming
    one (:func:`_reset_variables`, :func:`_unread_variables`, a subscript kept), a nameref
    to one (``declare -n r=PS4``), a ``for`` loop over "$@" or, for a prompt, over an
    expansion, a ``${NAME:=...}``, and a setter whose name is a ``$`` value. ``unset`` is
    not a setter."""
    end = _keyword_end(words, assignments=True)
    rest = words[end:]
    loop = next((i for i, w in enumerate(words[: end + 1]) if w in ("for", "select")), None)
    if loop is not None:  # `for PS4 in '$(...)'`: the keywords include the `for` itself
        for name, value in _loop_values(words[loop:]):
            if name in _PROMPT_VARIABLES and _prompt_runs(value):
                raise _SetsVariable(f"it sets {name}")
        unread = _unread_variables(words[loop:]) & _SETTER_GUARDED  # `for PS4; do`: "$@"
        if unread:
            raise _SetsVariable(f"it sets {sorted(unread)[0]}")
    if not rest or _program(rest[0]) == "unset":
        return
    for name in _setter_operands(rest):  # `printf -v 'PS4[0]'`, `read PS4[0]`
        if name.split("[", 1)[0] in _SETTER_GUARDED:
            raise _SetsVariable(f"it sets {name.split('[', 1)[0]}")
    reset = _reset_variables(words)
    if _EVERY_VARIABLE in reset and _program(rest[0]) in _NAMING_PROGRAMS:
        raise _SetsVariable("it sets a variable a `$` value names")  # `printf -v "$V"`
    named = (reset | _unread_variables(rest) | _expansion_assignments(words)) & _SETTER_GUARDED
    nameref = _declaring_program(rest) in _DECLARING_BUILTINS and any(
        w.startswith("-") and "n" in w[1:] for w in rest[1:]
    )
    for word in _declared(rest):
        target = word.partition("=")[2]
        if nameref and target.split("[", 1)[0] in _SETTER_GUARDED:
            named.add(target.split("[", 1)[0])
        if word.split("[", 1)[0].split("=", 1)[0] in _PROMPT_VARIABLES and "=(" in word:
            named.add(word.split("[", 1)[0].split("=", 1)[0])
    for name, value in _loop_values(rest):
        if name in _PROMPT_VARIABLES and _prompt_runs(value):
            named.add(name)
    if named:
        raise _SetsVariable(f"it sets {sorted(named)[0]}")


#: Shell keywords and precommand words a command can follow (1.2.0, for the further
#: readings only: on the first one they stay the program, as before, so no verdict drops).
_COMMAND_PREFIXES = frozenset(
    {"then", "do", "else", "elif", "if", "while", "until", "!", "{", "time", "coproc"}
    | {"exec", "command", "builtin", "noglob", "nocorrect", "-", "function", "repeat"}
)


#: (1.3.4) Words that end ``function``'s names: a body bash takes as a compound command
#: (``function f if ...; then ...; fi``, ``while``, ``[[``, ``((``, ``case`` ...) and the
#: keywords and precommand words, read as the start of the body.
_FUNCTION_BODY_WORDS = _COMMAND_PREFIXES | frozenset(
    {"for", "select", "case", "[[", "((", "(", "{", "foreach", "fi", "done", "esac", "}"}
)


def _without_prefixes(argv: list[str], followed: list[Inner]) -> list[str]:
    """``argv`` with the keywords and precommand words in front of its command taken out
    (``time -p``, ``exec -la NAME``, ``command -p``, ``! { if``, ``coproc NAME {``,
    ``function NAME {`` (its body, as if called), zsh's ``repeat COUNT``), and the
    ``NAME=value`` words after them handled as :func:`_command_words` does."""
    rest, stripped = _after_prefixes(argv)
    return _command_words(rest, followed) if stripped else rest


def _after_prefixes(argv: list[str]) -> tuple[list[str], bool]:
    """(1.3.10) ``argv`` with the keywords and precommand words in front of its command
    taken out (:func:`_without_prefixes`), and whether there were any: the ``NAME=value``
    words after them are still there (``{ X=-e1``, ``then M=-m``)."""
    stripped = False
    while argv and argv[0] in _COMMAND_PREFIXES:
        word, argv, stripped = argv[0], argv[1:], True
        if word == "function":  # the function's names (1.3.4: zsh's `function f g {`)
            after = argv
            while argv and argv[0] not in _FUNCTION_BODY_WORDS and not argv[0].startswith("("):
                name, argv = argv[0], argv[1:]
                if name.endswith("()"):
                    break
            if not argv:  # no body word: one name, as 1.3.3 read it
                argv = after[1:]
            if argv and argv[0] == "()":
                argv = argv[1:]
            continue
        if word == "repeat":  # the repeat count
            argv = argv[1:]
            continue
        if word == "coproc" and len(argv) > 1 and argv[1] == "{":  # coproc NAME { ... }
            argv = argv[1:]
            continue
        while argv and argv[0].startswith("-") and len(argv[0]) > 1 and argv[0] != "--":
            # exec's -a takes a name, also at the end of a cluster (`exec -la NAME`)
            argv = argv[2:] if word == "exec" and argv[0].endswith("a") else argv[1:]
        if argv and argv[0] == "--":
            argv = argv[1:]
    return argv, stripped


def _declared(words: list[str]) -> list[str]:
    """The operands of ``export`` / ``declare`` / ``typeset`` / ``local`` / ``readonly``
    (also after ``builtin`` or ``command``), options left out; [] for any other command."""
    index = 0  # (1.2.1) by index: slicing per option was quadratic
    while index < len(words) and words[index] in ("builtin", "command"):
        index += 1
        while index < len(words) and words[index].startswith("-"):
            index += 1
    if index >= len(words) or _program(words[index]) not in _DECLARING_BUILTINS:
        return []
    return [word for word in words[index + 1 :] if not word.startswith(("-", "+"))]


def _declaring_program(words: list[str]) -> str:
    """The declaring builtin :func:`_declared` reads, past ``builtin`` / ``command``."""
    index = 0
    while index < len(words) and words[index] in ("builtin", "command"):
        index += 1
        while index < len(words) and words[index].startswith("-"):
            index += 1
    return _program(words[index]) if index < len(words) else ""


def _variable(word: str) -> str:
    return word.split("=", 1)[0].removesuffix("+")


def _refuse_declared(words: list[str]) -> None:
    """Refuse a declaring builtin (:func:`_declared`) naming a variable
    :func:`_dangerous_assignment` refuses, or (1.3.1) one whose name is a ``$`` value
    (``export "$V=/tmp/x.so"``), which may be any of them."""
    for word in _declared(words):
        if _dangerous_assignment(word):
            raise _SetsVariable(f"it sets {_variable(word)}")
        if "$" in _variable(word) or "`" in _variable(word):
            raise _SetsVariable("it sets a variable a `$` value names")


def _refuse_set_otherwise(segment: list[str], names: AbstractSet[str]) -> None:
    """Refuse a command that sets a variable :func:`_dangerous_assignment` refuses other
    than by ``NAME=value`` (1.3.3): a ``for`` / ``select`` loop, ``read``, ``printf -v``,
    ``mapfile``, ``getopts``, ``${NAME:=WORD}`` and the like (``names``, from
    :func:`_unread_variables`, :func:`_reset_variables` and
    :func:`_expansion_assignments`). ``PATH`` is exported already, and ``set -a`` exports
    the rest, so ``for PATH in /tmp/x; do ls; done`` runs ``/tmp/x/ls``. A setter whose
    variable a ``$`` value names may set any of them."""
    for name in sorted(names | {name for name, _ in _loop_values(segment)}):
        if name != _EVERY_VARIABLE and _dangerous_assignment(name):
            raise _SetsVariable(f"it sets {name}")
    words = segment[_keyword_end(segment, assignments=True) :]
    if _EVERY_VARIABLE in names:
        if words and _program(words[0]) in _NAMING_PROGRAMS - {"unset"}:
            raise _SetsVariable("it sets a variable a `$` value names")
    # (1.3.4) any builtin that sets a variable it names (`printf -v 'PATH[0]'`, zsh's
    # `zformat -f PATH`, `set -A path`, `wait -p PATH`), and a table the shell runs from
    named, dollar = _named_by_command(words)
    for name in sorted(named):
        if _dangerous_assignment(name) or name in _CODE_TABLES or name in _SETTER_GUARDED:
            raise _SetsVariable(f"it sets {name}")
    if dollar:
        raise _SetsVariable("it sets a variable a `$` value names")
    _refuse_shell_loading(words)


#: (1.3.4) zsh modules: ``zsh/NAME``, ``zsh/net/tcp``; any other module is a file a
#: ``module_path`` directory holds.
_ZSH_MODULE = re.compile(r"zsh(?:/[A-Za-z0-9_]+)+")


def _refuse_shell_loading(words: list[str]) -> None:
    """(1.3.4) Refuse a builtin that loads code or points a command name at another
    program: bash's ``enable -f FILE`` (a loadable builtin), ``hash -p PATH NAME`` and zsh's
    ``hash NAME=PATH`` / ``hash -d NAME=DIR``, a ``zmodload`` of anything but a ``zsh/``
    module (or one that aliases modules), and zsh's ``zpty NAME COMMAND`` and ``sched TIME
    COMMAND``, which run a command line the walk does not read."""
    if not words:
        return
    program = _program(words[0])
    rest = words[1:]
    end = next((i for i, w in enumerate(rest) if w == "--" or not w.startswith("-")), len(rest))
    letters = {c for word in rest[:end] for c in word[1:]}
    operands = rest[end + 1 :] if end < len(rest) and rest[end] == "--" else rest[end:]
    if program == "enable" and "f" in letters:
        raise _Unanalyzable("it loads a builtin from a file")
    if program == "hash" and ("p" in letters or any("=" in word for word in operands)):
        raise _Unanalyzable("it points a command name at another program or directory")
    if program == "zmodload" and (
        letters & {"A", "R"} or (operands and not _ZSH_MODULE.fullmatch(operands[0]))
    ):
        raise _Unanalyzable("it loads a module the policy cannot see")
    if program == "zpty" and not letters & set("dwrtL") and len(operands) > 1:
        raise _Unanalyzable("it runs a command zpty starts")
    if program == "sched" and len(operands) > 1:
        raise _Unanalyzable("it runs a command sched starts")


def _assignments(segment: list[str]) -> list[tuple[str, str]]:
    """The ``(name, value)`` pairs a command sets: its leading ``NAME=value`` words, or a
    declaring builtin's ``NAME=value`` operands."""
    pairs: list[tuple[str, str]] = []
    index = 0
    while index < len(segment) and _is_assignment(segment[index]):
        name, _, value = segment[index].partition("=")
        pairs.append((name.removesuffix("+"), value))
        index += 1
    for word in _declared(segment[index:]):
        name, eq, value = word.partition("=")
        if eq and name.removesuffix("+").isidentifier():
            pairs.append((name.removesuffix("+"), value))
    return pairs


#: (1.3.4) An element given by key in a compound value: ``[KEY]=VALUE``.
_KEYED_ELEMENT = re.compile(r"\[[^\]]*\]\+?=(.*)", re.DOTALL)


def _compound_values(segment: list[str]) -> list[tuple[str, str]]:
    """(1.3.4) The values bash reads from a declaring builtin's quoted compound value under
    ``-a`` / ``-A`` (``declare -a X='(-p)'`` gives X the element ``-p``): each element,
    read with quotes and a ``[KEY]=`` taken off, and the text inside the parentheses (an
    array expanded as a command, ``${X[@]}``)."""
    words = segment[_keyword_end(segment, assignments=True) :]
    if not words or _program(words[0]) not in _DECLARING_BUILTINS:
        return []
    for word in words[1:]:
        value = word.partition("=")[2]
        if value.startswith("(") and any(code in value for code in ("`", "<(", ">(")):
            # bash runs a backquote or a process substitution in the compound value
            raise _Unanalyzable("it declares an array from text the shell runs")
    # read whatever the options: bash reads one for a name the line made an array
    # before (`declare -a X; declare X='(-p)'`)
    pairs: list[tuple[str, str]] = []
    for word in words[1:]:
        name, eq, value = word.partition("=")
        name = name.removesuffix("+")
        if not (eq and name.isidentifier() and value.startswith("(") and value.endswith(")")):
            continue
        inner = value[1:-1]
        try:
            elements = shlex.split(inner, posix=True)
        except ValueError:
            elements = inner.split()
        pairs.append((name, inner))
        for element in elements:
            forms = _brace_expansions(element) if "{" in element else [element]
            for form in forms if forms is not None else [element, inner]:
                keyed = _KEYED_ELEMENT.fullmatch(form)
                pairs.append((name, keyed.group(1) if keyed is not None else form))
    return pairs


def _reaches(earliest: dict[tuple[int, ...], tuple[int, ...]] | None, at: tuple[int, ...]) -> bool:
    """Whether a place in ``earliest`` (scope to the earliest place there) comes before
    ``at`` in a scope that reaches it: only a scope that is a prefix of ``at`` does, one
    lookup per prefix, not a scan of every assignment (which made a long line quadratic)."""
    if not earliest:
        return False
    for length in range(1, len(at) + 1):
        given = earliest.get(at[:length])
        if given is not None and given < at:
            return True
    return False


def _function_keyword_names(words: list[str]) -> set[str]:
    """(1.3.4) The names ``function`` defines from the words after it: each up to the body
    (zsh's ``function f g {`` defines both), "" when there is none (zsh's ``function {``,
    an anonymous function run at once)."""
    names: set[str] = set()
    for word in words:
        if word in _FUNCTION_BODY_WORDS or word.startswith("("):
            break
        names.add(word.removesuffix("()"))
        if word.endswith("()"):
            break
    return names or {""}


def _loop_values(segment: list[str]) -> list[tuple[str, str]]:
    """The values a ``for`` / ``select`` loop gives its variable (``for X in a b``), and the
    ``NAME=value`` words of ``eval``'s text."""
    if len(segment) >= 3 and segment[0] in ("for", "select") and segment[2] == "in":
        return [(segment[1], word) for word in segment[3:]] if segment[1].isidentifier() else []
    if segment and _program(segment[0]) == "eval":
        pairs: list[tuple[str, str]] = []
        for token in _shell_text_words(segment):
            name, eq, value = token.partition("=")
            if eq and name.removesuffix("+").isidentifier():
                pairs.append((name.removesuffix("+"), value))
        return pairs
    return []


def _keyword_end(words: list[str], index: int = 0, *, assignments: bool = False) -> int:
    """Where the command starts in ``words`` from ``index``, past keywords and precommand
    words (``while read F``, ``if``, ``command -p read F``, ``! read F``, ``{ read F``) and,
    with ``assignments``, ``NAME=value`` prefixes (``LC_ALL=C read F``), 1.2.1. One pass."""
    while index < len(words):
        word = words[index]
        if assignments and _is_assignment(word):
            index += 1
            continue
        if word not in _COMMAND_PREFIXES and word not in _COMPOUND_WORDS:
            break
        index += 1
        while word in ("command", "builtin", "exec") and index < len(words):
            if not (words[index].startswith("-") and len(words[index]) > 1):
                break
            index += 1
    return index


def _past_keywords(words: list[str]) -> list[str]:
    """``words`` past the keywords and precommand words in front of the command (1.2.1)."""
    return words[_keyword_end(words) :]


#: zsh builtins that set a variable from input or a lookup (1.2.1, :func:`_reset_variables`).
_ZSH_SETTERS = frozenset({"sysread", "getln", "zstyle", "zparseopts", "strftime", "zpty"})
#: Builtins that name the variable they set in an operand (1.2.1).
_NAMING_PROGRAMS = frozenset(
    {"read", "mapfile", "readarray", "printf", "print", "unset", "vared", "nameref"}
    | {"getopts", "export", "declare", "typeset", "local", "readonly", "let"}
)
#: What :func:`_reset_variables` returns for "any variable may have changed".
_EVERY_VARIABLE = "*"


def _reset_variables(segment: list[str]) -> set[str]:
    """The variables a command may set to a value the line does not show (1.2.1): what
    :func:`_unread_variables` lists, and ``read``, zsh's ``vared`` and ksh's ``nameref``,
    after keywords, precommand words and ``NAME=value`` prefixes (``while read F``,
    ``command read F``, ``LC_ALL=C read F``). A value the line gave such a variable is
    still read, but no longer sure (:meth:`_Walk.sure_of`); unlike an array it is not
    held whole, so ``${F:-.env}`` still reads ``.env``."""
    words = segment[_keyword_end(segment, assignments=True) :]
    if not words:
        return set()
    program = _program(words[0])
    rest = words[1:]
    found = set(_unread_variables(words))
    if program == "read":
        found |= {word for word in rest if not word.startswith("-")} | {"REPLY"}
        found |= {w[2:] for w in rest if w.startswith("-a") and len(w) > 2}
    if program in ("nameref", "vared", "unset"):
        found |= {_variable(w) for w in rest if not w.startswith(("-", "+"))}
    if program == "print":  # zsh's print -v NAME
        found |= {rest[i + 1] for i, w in enumerate(rest[:-1]) if w == "-v"}
    if program in _ZSH_SETTERS:  # every word that could be the variable they set
        found |= {w.rpartition("=")[2] for w in rest if not w.startswith("-")}
        found |= {w for w in rest if not w.startswith("-")}
    names = {name for name in found if name.isidentifier()}
    # a variable named by a value the shell expands (`read "$G"`, `printf -v "$G"`,
    # `declare "$G"=x`), zsh's `unset -m PATTERN`, or text emulate runs: any variable
    if program in _NAMING_PROGRAMS and any("$" in w for w in rest if not w.startswith("-")):
        names.add(_EVERY_VARIABLE)
    if (program == "unset" and "-m" in rest) or (program == "emulate" and "-c" in rest):
        names.add(_EVERY_VARIABLE)
    return names


#: ``${NAME:=WORD}`` / ``${NAME=WORD}`` (and, 1.3.4, zsh's ``${NAME::=WORD}``), which
#: assign NAME wherever they are expanded.
_ASSIGNING_EXPANSION = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)(\[[^\]]*\])?(?:::|:)?=")


#: (1.3.3) a ``${NAME:=WORD}`` whose WORD holds no expansion: the value it may give NAME.
_GIVING_EXPANSION = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)(?:::|:)?=([^${}`]*)\}")


def _expansion_assignments(segment: list[str]) -> set[str]:
    """The variables a ``${NAME:=WORD}`` in any word assigns (1.2.1): after it, NAME's value
    is no longer the one the line gave it. Since 1.3.4 an element too (``${NAME[KEY]:=WORD}``),
    as ``NAME`` and ``NAME[KEY]``, so a table the shell runs from counts
    (:func:`_dangerous_assignment`: zsh's ``${functions[TRAPEXIT]::=...}``)."""
    found: set[str] = set()
    for word in segment:
        if "${" not in word:
            continue
        closes: list[int] = []
        budget = 4 * len(word) + 4096  # keys, each holding the next
        for match in _ASSIGNING_NAME.finditer(word):
            at, key = match.end(), ""
            if word.startswith("[", at):
                closes = closes or _next_index(word, "]")
                close = closes[at + 1]
                if close < 0:
                    continue
                budget -= close + 1 - at
                if budget < 0:
                    raise _Unanalyzable("its expansions nest too deep to read")
                key, at = word[at : close + 1], close + 1
            if _ASSIGNING_TAIL.match(word, at):
                found.add(match.group(1))
                if key:
                    found.add(match.group(1) + key)
    return found


#: (1.3.4) :data:`_ASSIGNING_EXPANSION` in two parts, read in linear time by
#: :func:`_expansion_assignments`: the name, then (past any ``[KEY]``) the operator.
_ASSIGNING_NAME = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)")
_ASSIGNING_TAIL = re.compile(r"(?:::|:)?=")


def _next_index(word: str, char: str) -> list[int]:
    """(1.3.4) For each position of ``word`` (and its end), where ``char`` next occurs, or
    -1: built once, so reading many subscripts of one word stays linear."""
    table = [-1] * (len(word) + 2)
    for index in range(len(word) - 1, -1, -1):
        table[index] = index if word[index] == char else table[index + 1]
    return table


#: (1.3.4) An assignment in arithmetic text: ``NAME`` or an element ``NAME[KEY]`` before
#: ``=`` or an operator's ``=`` (``+=``, ``<<=``; not ``==``), or beside ``++`` / ``--``.
_ARITHMETIC_ASSIGNMENT = re.compile(
    r"(?<![\w$#.])([A-Za-z_]\w*)\s*(\[[^\]]*\])?\s*(?:(?:\*\*|<<|>>|[-+*/%&|^])?=(?!=)|\+\+|--)"
    r"|(?:\+\+|--)\s*([A-Za-z_]\w*)\s*(\[[^\]]*\])?"
)
#: (1.3.4) A subscript, which bash evaluates as arithmetic for an indexed array, wherever
#: it names one (``X[IFS=1]=a``, ``printf -v 'a[IFS=1]'``, ``unset``, ``[[ -v ]]``).
_SUBSCRIPT_TEXT = re.compile(r"\[([^\]]*)\]")


def _subscript_texts(word: str) -> list[str]:
    """(1.3.4) What :data:`_SUBSCRIPT_TEXT` finds in ``word``, in linear time: a ``[``
    with no ``]`` after it ends the search, since no later ``[`` has one either."""
    texts: list[str] = []
    start = word.find("[")
    while start >= 0:
        end = word.find("]", start + 1)
        if end < 0:
            break
        texts.append(word[start + 1 : end])
        start = word.find("[", end + 1)
    return texts


#: (1.3.4) Builtins whose operands are arithmetic: ``let``, and zsh's ``repeat``,
#: ``shift``, ``return``, ``break``, ``continue`` and ``exit`` (bash refuses a non-number).
_MATH_BUILTINS = frozenset({"let", "repeat", "shift", "return", "break", "continue", "exit"})
#: (1.3.4) ``[[`` operators whose operands bash and zsh evaluate as arithmetic.
_MATH_TESTS = frozenset({"-eq", "-ne", "-lt", "-le", "-gt", "-ge"})


def _expansion_math(word: str) -> list[str]:
    """(1.3.4) The arithmetic texts in ``word``'s ``${...}`` expansions: zsh's flags
    (``${(l:N:)X}`` pads to N) and a substring's offset and length (``${X:N:M}``), not a
    :data:`_GIVING` operator's word."""
    texts: list[str] = []
    spans = _expansion_spans(word)
    if not spans:
        return texts
    budget = [4 * len(word) + 4096]  # nested expansions, each holding the next
    parens, brackets = _next_index(word, ")"), _next_index(word, "]")

    def take(first: int, last: int) -> None:
        budget[0] -= last - first
        if budget[0] < 0:
            raise _Unanalyzable("its expansions nest too deep to read")
        texts.append(word[first:last])

    for start, end in spans:
        at = start + 2
        if word.startswith("(", at):
            close = parens[at + 1]
            if 0 <= close < end:
                take(at + 1, close)
                at = close + 1
            else:
                take(at, end)
                continue
        # (1.3.4) past a subscript too: `${a[@]:X}` evaluates X
        head = _EXPANSION_NAME.match(word, at, end)
        if head is not None:
            at = head.end()
            if at < end and word[at] == "[":
                close = brackets[at + 1]
                at = close + 1 if 0 <= close < end else at
        if (
            at < end
            and word[at] == ":"
            and (word[at + 1 : at + 2] if at + 1 < end else "")
            not in (
                "-",
                "=",
                "?",
                "+",
            )
        ):
            take(at + 1, end)
    return texts


#: (1.3.4) An expansion's name, after its ``#`` / ``!`` / zsh flags (its subscript is
#: read from a table, :func:`_expansion_math`).
_EXPANSION_NAME = re.compile(r"[#!+=~^]*(?:[A-Za-z_]\w*|[0-9]+|[@*#?$!-])")


def _expansion_spans(word: str) -> list[tuple[int, int]]:
    """(1.3.4) Where each ``${`` in ``word`` starts and where its brace closes (the word's
    end when it does not), in one pass over the word."""
    spans: list[tuple[int, int]] = []
    open_at: list[int] = []  # each open brace: its `${`'s start, or -1 for a plain `{`
    for index, char in enumerate(word):
        if char == "{":
            open_at.append(index - 1 if index and word[index - 1] == "$" else -1)
        elif char == "}" and open_at:
            start = open_at.pop()
            if start >= 0:
                spans.append((start, index))
    spans += [(start, len(word)) for start in open_at if start >= 0]
    return sorted(spans)


#: (1.3.4) The attributes that make every later assignment to a variable arithmetic:
#: ``-i`` (bash and zsh), and zsh's floats, ``-E`` / ``-F``.
_ARITHMETIC_ATTRIBUTES = frozenset("iEF")


def _arithmetic_assignments(segment: list[str]) -> set[str]:
    """(1.3.4) The variables arithmetic in ``segment`` assigns, each name and each element
    as ``NAME[KEY]`` (:func:`_dangerous_assignment` reads a table the shell runs from):
    an arithmetic command (``(( IFS = 1 ))``, :attr:`_Segment.arithmetic`), the operands of
    :data:`_MATH_BUILTINS` and of ``[[``'s :data:`_MATH_TESTS`, an expansion's
    :func:`_expansion_math` and every subscript, which bash evaluates for an indexed array
    (``X[IFS=1]=a``). Refuses
    a declaration that makes a variable's later assignments arithmetic (``declare -i X``,
    zsh's ``integer`` and ``float``): the walk does not follow what they assign."""
    words = segment[_keyword_end(segment, assignments=True) :]
    program = _program(words[0]) if words else ""
    if program in ("integer", "float") and len(words) > 1:
        raise _Unanalyzable(f"{program} makes every assignment to its variables arithmetic")
    if program in _DECLARING_BUILTINS and len(words) > 1:
        operands = [w for w in words[1:] if not w.startswith(("-", "+"))]
        on = {c for w in words[1:] if w.startswith("-") for c in w[1:]}
        if on & _ARITHMETIC_ATTRIBUTES and operands:
            raise _Unanalyzable(f"{program} makes every assignment to its variables arithmetic")
    texts = [text for word in segment for text in _subscript_texts(word)]
    texts += [text for word in _rejoined(segment) for text in _subscript_texts(word)]
    texts += _math_texts(segment, words, program)
    found: set[str] = set()
    for text in texts:
        if _VALUED_TARGET.search(text):
            raise _Unanalyzable("it assigns, in arithmetic, a variable a value names")
        for name, key in _assigned_in(text):
            found.add(name)
            if key:
                found.add(name + key)
    return found


#: (1.3.4) An arithmetic assignment whose target is a value (``X=IFS; (( $X = 1 ))``).
_VALUED_TARGET = re.compile(
    r"\$\{?(?:[A-Za-z_]\w*|[0-9]+)\}?\s*(?:(?:\*\*|<<|>>|[-+*/%&|^])?=(?!=)|\+\+|--)"
    r"|(?:\+\+|--)\s*\$"
)
#: (1.3.4) A name where arithmetic may assign it, and what may follow one there.
_ASSIGNABLE_NAME = re.compile(r"(?<![\w$#.])[A-Za-z_]\w*")
_ASSIGNING_OPERATOR = re.compile(r"\s*(?:(?:\*\*|<<|>>|[-+*/%&|^])?=(?!=)|\+\+|--)")


def _assigned_in(text: str) -> list[tuple[str, str]]:
    """(1.3.4) What :data:`_ARITHMETIC_ASSIGNMENT` finds in ``text`` (each name and its
    ``[KEY]``, or ``""``), in linear time: a subscript ends at the next ``]``, found from
    a table built once, and a name ``++`` / ``--`` comes before is read too."""
    closes = [-1] * (len(text) + 1)
    for index in range(len(text) - 1, -1, -1):
        closes[index] = index if text[index] == "]" else closes[index + 1]
    found: list[tuple[str, str]] = []
    budget = 4 * len(text) + 4096  # subscripts, each holding the next (`a[a[a[...]`)
    for match in _ASSIGNABLE_NAME.finditer(text):
        end = match.end()
        while end < len(text) and text[end].isspace():
            end += 1
        key = ""
        if end < len(text) and text[end] == "[":
            close = closes[end]
            if close < 0:
                continue
            budget -= close + 1 - end
            if budget < 0:
                raise _Unanalyzable("its subscripts nest too deep to read")
            key, end = text[end : close + 1], close + 1
        back = match.start() - 1
        while back >= 0 and text[back].isspace():
            back -= 1
        before = text[back - 1 : back + 1] if back >= 1 else ""
        if before in ("++", "--") or _ASSIGNING_OPERATOR.match(text, end):
            found.append((match.group(0), key))
    return found


def _math_texts(segment: list[str], words: list[str], program: str) -> list[str]:
    """(1.3.4) The arithmetic texts of ``segment`` but its subscripts: an expansion's
    :func:`_expansion_math`, zsh's ``repeat`` count, an arithmetic command, the operands of
    :data:`_MATH_BUILTINS` and those of ``[[``'s :data:`_MATH_TESTS`. ``words`` is the
    command past its keywords and assignments, ``program`` its name."""
    texts = [
        text
        for word in [*segment, *_rejoined(segment)]
        if "${" in word
        for text in _expansion_math(word)
    ]
    # zsh's `repeat COUNT`, which :func:`_keyword_end` skips (its count read as `NAME=v`)
    texts += [segment[i + 1] for i, word in enumerate(segment[:-1]) if word == "repeat"]
    if getattr(segment, "arithmetic", False):
        texts.append(" ".join(segment))
    elif program in _MATH_BUILTINS:
        texts += words[1:]
    elif program in ("printf", "print"):
        texts += _numeric_arguments(words[1:], program)
    elif program in ("sysread", "sysseek", "zsystem"):
        texts += _module_math_arguments(words[1:], program)
    elif program == "[[":
        texts += [
            word
            for index, word in enumerate(words)
            if (index + 1 < len(words) and words[index + 1] in _MATH_TESTS)
            or (index > 0 and words[index - 1] in _MATH_TESTS)
        ]
    return texts


#: (1.3.4) zsh/system values zsh evaluates as arithmetic (checked in zsh 5.9): ``sysread
#: -t TIMEOUT``, ``sysseek``'s offset, and ``zsystem flock``'s ``-t``, ``-i`` and ``-u``
#: values. Each entry is the letters whose value is arithmetic, every letter that takes a
#: value, and whether the operands are arithmetic. ``sysread -i`` / ``-o`` / ``-s``,
#: ``sysseek -u`` and the ``syswrite`` values are read as numbers, not evaluated.
_MODULE_MATH = {
    "sysread": ("t", "ciost", False),
    "sysseek": ("", "uw", True),
    "zsystem flock": ("tiu", "tiuf", False),
}


def _module_math_arguments(rest: list[str], program: str) -> list[str]:
    """(1.3.4) The arguments of a zsh/system builtin (:data:`_MODULE_MATH`) zsh evaluates
    as arithmetic: ``sysread -t X v``, ``sysseek X`` and ``zsystem flock -u X`` run a
    ``$(...)`` X's value holds in a subscript."""
    key = program
    if program == "zsystem":
        if not rest or rest[0] != "flock":
            return []
        key, rest = "zsystem flock", rest[1:]
    if key not in _MODULE_MATH:
        return []
    math, takes, operands = _MODULE_MATH[key]
    texts: list[str] = []
    index = 0
    while index < len(rest):
        word = rest[index]
        if word == "--":
            index += 1
            break
        if not word.startswith("-") or word == "-":
            break
        for position in range(1, len(word)):
            if word[position] in takes:
                value = word[position + 1 :]
                if not value:
                    index += 1
                    value = rest[index] if index < len(rest) else ""
                if word[position] in math:
                    texts.append(value)
                break
        index += 1
    if operands:
        texts += rest[index:]
    return texts


#: (1.3.4) A conversion of a number (or a ``*`` width or precision), whose argument zsh's
#: ``printf`` evaluates as arithmetic.
_NUMERIC_FORMAT = re.compile(r"%[-+ #0'0-9.*]*(?:[hlLqjzt]*[diouxXeEfFgGaA]|\*)")


def _numeric_arguments(rest: list[str], program: str) -> list[str]:
    """(1.3.4) The arguments zsh's ``printf`` (or ``print -f``) evaluates as arithmetic:
    every one after a format with a numeric conversion, or one the shell decides
    (``printf '%d' 'IFS=7'`` sets IFS). ``-v`` takes a name; ``print``'s ``-f`` the
    format, and its ``-C`` / ``-u`` / ``-x`` / ``-X`` a value."""
    valued = "v" if program == "printf" else "vfCuxX"
    form: str | None = None
    index = 0
    while index < len(rest):
        word = rest[index]
        if word == "--":
            index += 1
            break
        if not word.startswith("-") or word == "-":
            break
        for position in range(1, len(word)):
            if word[position] in valued:
                value = word[position + 1 :]
                if not value:
                    index += 1
                    value = rest[index] if index < len(rest) else ""
                if word[position] == "f":
                    form = value
                break
        index += 1
    if program == "printf":
        if index >= len(rest):
            return []
        form, index = rest[index], index + 1
    if form is None:
        return []
    if any(char in form for char in "$`") or _NUMERIC_FORMAT.search(form):
        return rest[index:]
    return []


#: (1.3.4) Text that runs a command where the shell expands it again (an arithmetic
#: subscript, an indirect name, a prompt): a command substitution, a backtick, and bash
#: 5.3's ``${ cmd; }`` / ``${| cmd; }``. In a word the walk reads it is quoted text: the
#: walk refuses those the line runs where they are written.
_RERUN_CODE = re.compile(r"\$\((?!\()|`|\$\{[\s|]")
#: (1.3.4) A ``$`` that starts no expansion the walk reads (``a[$``): another value put
#: after it may make one.
_BARE_DOLLAR = re.compile(r"\$(?![A-Za-z_0-9{#?$!@*-])")
#: (1.3.4) A subscript the shell evaluates as arithmetic: in an expansion (``${A[X]}``,
#: ``${#A[X]}``, zsh's ``$A[X]``) and bash's ``$[X]``.
_EVALUATED_SUBSCRIPT = re.compile(r"\$\{[#!]?[A-Za-z_]\w*\[|\$[A-Za-z_]\w*\[|\$\[")
#: (1.3.4) An element an assignment names (``A[X]=v``, ``A[X]+=v``): its subscript.
_ELEMENT_SUBSCRIPT = re.compile(r"[A-Za-z_]\w*\[([^\]]*)\]\+?=")
#: (1.3.4) Where the shell reads a value again as a name, ``${!NAME}`` (not ``${!NAME*}``,
#: ``${!NAME@}`` or ``${!NAME[@]}``, which list names or keys), and as a prompt,
#: ``${NAME@P}``.
_INDIRECT_NAME = re.compile(r"\$\{!([A-Za-z_]\w*|[0-9]+)(?![\w*@]|\[[@*]\])")
_PROMPT_EVALUATION = re.compile(r"\$\{([A-Za-z_]\w*|[0-9]+|[@*])@P\}")
_PROMPT_ELEMENT = re.compile(r"\$\{([A-Za-z_]\w*|[0-9]+|[@*])\[")


def _subscripted(head: re.Pattern[str], word: str) -> list[tuple[re.Match[str], int]]:
    """(1.3.4) Each ``head`` (ending at a ``[``) in ``word`` and where the ``]`` closing its
    subscript is, as a ``finditer`` over ``head`` then ``[^\\]]*\\]`` finds them, in
    linear time: a subscript holds no ``]``, so the text between two ``]`` holds one at
    most, its first ``head``."""
    found: list[tuple[re.Match[str], int]] = []
    start, close = 0, word.find("]")
    while close >= 0:
        match = head.search(word, start, close)
        if match is not None:
            found.append((match, close))
        start = close + 1
        close = word.find("]", start)
    return found


def _re_evaluated_names(segment: list[str]) -> list[tuple[str, bool]]:
    """(1.3.4) The variables whose values ``segment`` has the shell evaluate again, each with
    whether a form computed from it is: those an arithmetic text names (``X='a[$(cmd)]';
    (( X ))`` runs cmd in bash, ``X='IFS=1'; (( X ))`` sets IFS in bash and zsh), by
    ``$NAME`` or bare, where the shell evaluates arithmetic (:func:`_math_texts`, a
    subscript of an expansion or of an assigned element), those ``test`` / ``[`` / ``[[``'s
    ``-v`` operand names, and ``${!NAME}``'s and ``${NAME@P}``'s NAME. A subscript in a
    value's own text (``X='a[i]'``) is not evaluated there."""
    start = _keyword_end(segment, assignments=True)
    # an element assignment (`A[X]=v`) is no `NAME=value` word to :func:`_is_assignment`
    while start < len(segment) and (
        _is_assignment(segment[start]) or _ELEMENT_SUBSCRIPT.match(segment[start])
    ):
        start = _keyword_end(segment, start + 1, assignments=True)
    words = segment[start:]
    program = _program(words[0]) if words else ""
    joined = _rejoined(segment)
    texts = _evaluated_texts(segment, words, program)
    texts += [
        word[match.end() : close]
        for word in [*segment, *joined]
        if "[" in word
        for match, close in _subscripted(_EVALUATED_SUBSCRIPT, word)
    ]
    named = list(segment[:start])
    if program in _DECLARING_BUILTINS:
        named += [w for w in words[1:] if not w.startswith(("-", "+"))]
    texts += [m.group(1) for word in named if (m := _ELEMENT_SUBSCRIPT.match(word))]
    texts += _math_texts(segment, words, program)
    if program in ("test", "[", "[["):
        texts += [words[i + 1] for i, word in enumerate(words[:-1]) if word == "-v"]
    found = [pair for text in texts for pair in _text_names(text)]
    for word in [*segment, *joined]:
        found += [(m.group(1), False) for m in _INDIRECT_NAME.finditer(word)]
        if "@P" in word:
            found += [(m.group(1), False) for m in _PROMPT_EVALUATION.finditer(word)]
            found += [
                (m.group(1), False)
                for m, close in _subscripted(_PROMPT_ELEMENT, word)
                if word.startswith("@P}", close + 1)
            ]
    return found


#: (1.3.4) An element a compound value gives by key (``A=([X]=1)``, a segment of its
#: own): bash evaluates the key as arithmetic for an indexed array.
_KEYED_ELEMENT_KEY = re.compile(r"\[([^\]]*)\]\+?=")


def _evaluated_texts(segment: list[str], words: list[str], program: str) -> list[str]:
    """(1.3.4) Texts of ``segment`` the shell evaluates as arithmetic that
    :func:`_re_evaluated_names` reads besides its expansions: a compound value's keys
    (``A=([X]=1)``, and quoted, ``declare -a b='([X]=1)'``). ``words`` is the command past
    its keywords and assignments, ``program`` its name."""
    texts = [m.group(1) for word in segment if (m := _KEYED_ELEMENT_KEY.match(word))]
    if program in _DECLARING_BUILTINS:  # a quoted compound value's keys (`b='([X]=1)'`)
        for word in words[1:]:
            value = word.partition("=")[2]
            texts += _subscript_texts(value) if value.startswith("(") else []
    return texts


def _operand_names(words: list[str], program: str) -> list[tuple[str, bool]]:
    """(1.3.4) The variables whose values the shell evaluates as arithmetic where a
    command names a variable to set or clear (:func:`_named_operands`): those its
    subscripts name (``unset 'a[X]'``), and, for an operand holding a ``$``, those the
    operand expands (``unset "$1"``, ``printf -v "$V"``): a value that is ``a[$(cmd)]``
    runs cmd. ``words`` is the command past its keywords and assignments."""
    texts: list[str] = []
    for word in _named_operands(words, program):
        texts += _subscript_texts(word)
        texts += [word] if "$" in word else []
    return [pair for text in texts for pair in _text_names(text)]


#: (1.3.4) The letters of a builtin that take a value, and of those the ones naming a
#: variable it sets (bash's ``read -a``, ``printf -v``, ``wait -p``; zsh's ``print -v``).
_NAMING_OPTIONS = {
    "read": ("adinNptu", "a"),
    "printf": ("v", "v"),
    "print": ("vfCuxX", "v"),
    "wait": ("p", "p"),
}


def _named_operands(words: list[str], program: str) -> list[str]:
    """(1.3.4) The words naming a variable ``program`` sets or clears, whose subscripts
    the shell evaluates as arithmetic (``printf -v 'a[X]'``): ``unset``'s operands,
    ``read``'s names and the values of :data:`_NAMING_OPTIONS`."""
    rest = words[1:]
    if program == "unset":
        return [word for word in rest if not word.startswith("-")]
    if program not in _NAMING_OPTIONS:
        return []
    valued, naming = _NAMING_OPTIONS[program]
    found: list[str] = []
    index = 0
    while index < len(rest):
        word = rest[index]
        if word == "--":
            index += 1
            break
        if not word.startswith("-") or word == "-":
            break
        for position in range(1, len(word)):
            if word[position] in valued:
                value = word[position + 1 :]
                if not value:
                    index += 1
                    value = rest[index] if index < len(rest) else ""
                if word[position] in naming:
                    found.append(value)
                break
        index += 1
    return found + rest[index:] if program == "read" else found


def _rejoined(segment: list[str]) -> list[str]:
    """(1.3.4) Each ``${...}`` the scanner split at a space (``${A: X}``, ``${B[ X ]}``):
    the words from one whose braces stay open to the one that closes them, joined by a
    space, each word in at most one."""
    joined: list[str] = []
    index = 0
    while index < len(segment):
        word = segment[index]
        depth = word.count("{") - word.count("}") if "${" in word else 0
        if depth <= 0:
            index += 1
            continue
        end = index + 1
        while end < len(segment) and depth > 0:
            depth += segment[end].count("{") - segment[end].count("}")
            end += 1
        joined.append(" ".join(segment[index:end]))
        index = end
    return joined


def _text_names(text: str) -> list[tuple[str, bool]]:
    """(1.3.4) The names ``text`` reads as arithmetic: each it expands
    (:func:`_expansion_names`) and each bare one, whose value arithmetic evaluates too."""
    bare = _RUN_TIME_EXPANSION.sub(" ", text)
    return _expansion_names(text) + [(m.group(0), False) for m in _NAME_RUN.finditer(bare)]


def _refuse_values_run_again(
    named: Iterable[tuple[str, bool]],
    values: Mapping[str, list[str]],
    run_time: _RunTime,
    arrays: AbstractSet[str],
    *,
    owner: int,
    plain: bool,
) -> None:
    """(1.3.4) Refuse a variable the shell evaluates again (:func:`_re_evaluated_names`)
    whose value may run a command or assign there: one the shell gives a value from words
    the line holds (:meth:`_RunTime.gives`), an array (its elements are not read), and one
    whose value the line gives holds :data:`_RERUN_CODE`, a :data:`_BARE_DOLLAR`, an
    assignment or a form computed from a value the line gives, followed through the names
    in it to :data:`_MAX_VALUE_DEPTH` (``Y='a[$(cmd)]'; X=Y; (( X ))``)."""
    seen: set[tuple[str, bool]] = set()
    work = [(name, computed, 0) for name, computed in named]
    while work:
        name, computed, depth = work.pop()
        if (name, computed) in seen:
            continue
        seen.add((name, computed))
        if name in arrays or run_time.gives(name, computed, owner, value=True, plain=plain):
            raise _Unanalyzable("it evaluates again a value the shell gives a variable")
        for value in values.get(name, []):
            if (
                _RERUN_CODE.search(value)
                or _BARE_DOLLAR.search(value)
                or _assigned_in(value)
                or _VALUED_TARGET.search(value)
                or any(inner and n in values for n, inner in _expansion_names(value))
            ):
                raise _Unanalyzable("it evaluates again a value that may run a command")
            names = _text_names(value)
            if depth >= _MAX_VALUE_DEPTH:
                if names:
                    raise _Unanalyzable("it evaluates again a value it does not follow")
                continue
            work += [(n, computed or inner, depth + 1) for n, inner in names]


def _refuse_code_builtins(segment: list[str]) -> None:
    """(1.3.4) Refuse a builtin that runs text a word gives: bash's ``compgen -C CMD``,
    which runs CMD, and ``compgen -W WORDS`` where WORDS holds a ``$`` or a backtick, which
    it expands again; zsh's ``emulate ... -c TEXT``, which runs TEXT in another shell's
    mode, and ``zstyle -e``, which stores text a lookup runs."""
    words = segment[_keyword_end(segment, assignments=True) :]
    program = _program(words[0]) if words else ""
    rest = words[1:]
    if program == "emulate" and any(w.startswith("-") and w != "--" and "c" in w[1:] for w in rest):
        raise _Unanalyzable("it runs text in another shell's mode (emulate -c)")
    if program == "emulate" and any(char in word for word in rest for char in "$`"):
        raise _Unanalyzable("it runs emulate with words the shell decides")
    if program == "zstyle" and rest and rest[0].startswith("-") and "e" in rest[0][1:]:
        raise _Unanalyzable("it stores text a lookup runs (zstyle -e)")
    if program == "zstyle" and rest and any(char in rest[0] for char in "$`"):
        raise _Unanalyzable("it runs zstyle with an option the shell decides")
    if program != "compgen":
        return
    index = 0
    while index < len(rest):
        word = rest[index]
        if word == "--":
            break
        if any(char in word for char in "$`"):  # it may be an option (`X=-C; compgen $X`)
            raise _Unanalyzable("it runs compgen with an option the shell decides")
        if not word.startswith("-") or len(word) < 2:
            break
        for position in range(1, len(word)):
            letter = word[position]
            if letter not in "AGWPSXFCoV":
                continue
            value = word[position + 1 :]
            if not value:
                index += 1
                value = rest[index] if index < len(rest) else ""
            if letter == "C":
                raise _Unanalyzable("it runs a command (compgen -C)")
            if letter == "W" and (
                any(char in value for char in "$`") or "<(" in value or ">(" in value
            ):
                raise _Unanalyzable("it expands its words again (compgen -W)")
            break
        index += 1


def _unset_names(segment: list[str]) -> list[str]:
    """The variables ``unset`` clears (1.2.1): read as empty afterwards, not as the
    environment's, so ``F=x; unset F; cat .en${F}v`` reads ``.env``."""
    words = segment[_keyword_end(segment, assignments=True) :]
    if not words or _program(words[0]) != "unset" or "-f" in words[1:]:
        return []
    return [w for w in words[1:] if not w.startswith("-") and w.isidentifier()]


def _unread_variables(segment: list[str]) -> set[str]:
    """The variables a command sets in a way the check does not follow: ``printf -v
    NAME``, a nameref (``declare -n``, ``local -n``, ``typeset -n``), ``mapfile`` /
    ``readarray``, ``getopts``, and ``for NAME`` with no ``in``."""
    if not segment:
        return set()
    program = _program(segment[0])
    words = segment[1:]
    found: set[str] = set()
    if program == "printf":
        found |= {words[i + 1] for i, w in enumerate(words[:-1]) if w == "-v"}
        found |= {w[2:] for w in words if w.startswith("-v") and len(w) > 2}
    if program in _DECLARING_BUILTINS and any(w.startswith("-") and "n" in w[1:] for w in words):
        found |= {_variable(w) for w in words if not w.startswith(("-", "+"))}
    if program in ("mapfile", "readarray"):
        operands = [w for w in words if not w.startswith("-")]
        found.add(operands[-1] if operands else "MAPFILE")
    if program == "getopts" and len(words) >= 2:
        found.add(words[1])
    if program in ("for", "select") and words and (len(words) < 2 or words[1] != "in"):
        found.add(words[0])
    return {name for name in found if name.isidentifier()}


def _sure_names(segment: list[str]) -> list[str]:
    """The variables a command gives a value in the shell itself (1.2.1): ``NAME=value``
    words with no command after them, a declaring builtin's ``NAME=value`` operands, and
    the variable of a ``for`` / ``select`` loop over a list it spells. A ``NAME=value`` in
    front of a command sets only that command's environment, so it is none of them."""
    index = 0
    while index < len(segment) and _is_assignment(segment[index]):
        index += 1
    rest = segment[index:]
    if not rest:
        return [_variable(word) for word in segment]
    if _declaring_program(rest) != "local":  # (1.2.1) `local` outside a function: nothing
        names = [_variable(word) for word in _declared(rest) if "=" in word]
    else:
        names = []
    if len(rest) > 3 and rest[0] in ("for", "select") and rest[2] == "in":
        names += [rest[1]] if rest[1].isidentifier() else []
    return names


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


#: git metadata a redirection or a writer may not write (1.3.2): a ``.git`` file (its
#: ``gitdir:`` line sends git to another directory), a ``commondir`` file (the repository's
#: or a linked worktree's: it names the directory git reads the config from), a submodule's
#: config and hooks, and the per-worktree config (the repository's, a linked worktree's or
#: a submodule's). Each can set ``core.fsmonitor`` or a hook git runs on ``git status``
#: (Agentica's CVE-2026-154724: a nested repository planted with ``core.fsmonitor`` set).
#: ``*`` crosses ``/``, so ``.git/modules/*/commondir`` covers a nested submodule's and a
#: submodule's worktree's.
#: Named under ``worktrees/`` and ``modules/`` only: a directory a glob is cut at
#: (:func:`_glob_cuts`) is refused to writers, and ``.git/*`` would refuse
#: ``cp x .git/info/exclude``.
_GIT_METADATA = (
    *(".git", ".git/commondir", ".git/config.worktree"),
    *(".git/modules/*/config", ".git/modules/*/hooks/*"),
    *(".git/modules/*/commondir", ".git/modules/*/config.worktree"),
    *(".git/worktrees/*/commondir", ".git/worktrees/*/config.worktree"),
)
#: git's system-wide config (``PREFIX/etc/gitconfig``) under the prefixes a user owns
#: (1.3.2): Homebrew's, MacPorts', conda's and ``~/.local``. ``/etc`` and ``/usr/local``
#: are under ``/etc/*`` and ``/usr/*`` already. Named in full, never as ``*/etc/gitconfig``,
#: whose cut at ``*/etc`` would refuse every copy into a project's ``etc`` directory.
_GIT_SYSTEM_CONFIGS = (
    *("/opt/homebrew/etc/gitconfig", "/home/linuxbrew/.linuxbrew/etc/gitconfig"),
    *("/opt/local/etc/gitconfig", "/opt/conda/etc/gitconfig", "~/.local/etc/gitconfig"),
    *("~/.linuxbrew/etc/gitconfig", "~/anaconda3/etc/gitconfig"),
    *("~/miniconda3/etc/gitconfig", "~/miniforge3/etc/gitconfig"),
)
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
#: ``git diff --output=.git/hooks/pre-commit`` and ``> .mcp.json`` were written. Since
#: 1.3.5 the agent-config group holds the other door hosts' hook, plugin and MCP files too
#: (``tee .codex/hooks.json`` was written), and a removal is checked against this list.
_DEFAULT_REDIRECT_DENY: tuple[str, ...] = tuple(
    dict.fromkeys(
        (
            *("/dev/*", "/etc/*", "/boot/*", "/sys/*", "/proc/*", "/bin/*", "/sbin/*", "/usr/*"),
            *("/lib/*", "/lib64/*", "/var/spool/cron/*"),
            *("~/.ssh/*", "~/.bashrc", "~/.bash_profile", "~/.profile", "~/.zshrc"),
            *(".ssh/*", "*/.ssh/*"),
            *(glob for pattern in PERSISTENCE_DENY_PATTERNS for glob in _anywhere(pattern)),
            *(glob for pattern in AGENT_CONFIG_DENY_PATTERNS for glob in _anywhere(pattern)),
            *(glob for pattern in _GIT_METADATA for glob in _anywhere(pattern)),
            *_GIT_SYSTEM_CONFIGS,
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
    """A redirection that writes: its operator, target and the command's program, and
    (1.2.1, for a read) where in the line it sits (:class:`_Segment`). ``writer`` (1.3.2):
    a path a program writes to in its own arguments (:data:`_WRITERS`), read as a file and
    as a directory; ``operator`` is then the option that names it, or the program.
    ``joined``, ``dots`` and ``base``: a source's name inside such a destination, as
    :class:`_Destination` has them. ``elsewhere``: the command runs in a directory the line
    does not give (``find -execdir``), so a relative target is held. ``directory``: a
    writer's path is also read as a directory it may fill (``_Destination.directory``).
    ``late`` (1.3.3): a 1.3.3 writer's path, judged after the checks 1.3.2 made
    (``_Destination.late``). ``quiet`` (1.3.5): a removed path, read against
    ``redirect_deny`` in each form the line gives it but never held (``_Destination.quiet``);
    ``anywhere`` (1.3.5): a name pattern find gives a path it hands a remover
    (``_Destination.anywhere``). ``added`` (1.3.5): a write of find's own actions
    (``-delete``, ``-fprint`` ...), which 1.3.4 did not read: judged after the others, as a
    removal is, so it spends none of the link budget they were read with."""

    operator: str
    target: str
    program: str
    at: tuple[int, ...] | None = None
    writer: bool = False
    joined: bool = False
    elsewhere: bool = False
    dots: bool = False
    base: str = ""
    directory: bool = True
    late: bool = False
    quiet: bool = False
    anywhere: bool = False
    added: bool = False


def _undecided(target: str) -> bool:
    """Whether the shell decides ``target`` when it runs: a ``$`` value, a glob, a brace
    expansion, or a tilde form other than ``~/...`` (``~root/x``, ``~+``)."""
    if any(char in _UNDECIDED_TARGET for char in target):
        return True
    return target.startswith("~") and target != "~" and not target.startswith("~/")


def _holds_nul(command: object) -> bool:
    """Whether a line, or a word of an argv, holds a NUL character (1.3.5), as text or
    bytes."""
    if isinstance(command, str):
        return "\x00" in command
    if isinstance(command, (bytes, bytearray, memoryview)):
        return b"\x00" in bytes(command)
    if isinstance(command, (list, tuple)):
        return any(
            _holds_nul(word) for word in command if isinstance(word, (str, bytes, bytearray))
        )
    return False


def _byte_forms(path: str) -> tuple[str, ...]:
    """(1.3.7) ``path`` as the bytes it stands for (``filesystem._byte_form``), as written
    and as Windows opens it, or nothing when that is ``path`` itself: ``argv`` reaches the
    program as those bytes, and ``.\\udcc5\\udcbfsh`` is ``.ſsh`` there, which a
    case-folding file system opens as ``.ssh``. Also each, and ``path``, as NTFS compares
    names (``filesystem._upcase_fold``) when it holds a dotless ``ı``: NTFS opens ``.gıt``
    as ``.git``."""
    forms: tuple[str, ...] = ()
    decoded = _byte_form(path)
    if decoded is not None:
        forms = (decoded, _fold_trailing_dots(decoded), _windows_form(decoded))
    dotless = tuple(_upcase_fold(form) for form in (path, *forms) if "\u0131" in form)
    return forms + dotless


def _opened_target(target: str) -> list[str]:
    """``target`` as Windows opens it (1.3.5), when only its stream suffix holds a ``$``
    (``'.mcp.json::$DATA'``): read against ``redirect_deny`` though the target is held."""
    opened = _windows_form(target)
    return [opened] if "$" in target and "$" not in opened else []


def _normalized_target(target: str) -> str:
    """``target`` with ``.`` and ``..`` resolved (``/tmp/../dev/sda`` is ``/dev/sda``) and
    a leading ``//`` read as ``/``, as Linux reads it."""
    path = posixpath.normpath(target)
    return "/" + path.lstrip("/") if path.startswith("//") else path


@functools.lru_cache(maxsize=16)
def _glob_cuts(deny: tuple[str, ...]) -> tuple[tuple[str, str, str], ...]:
    """Each ``deny`` glob cut at every ``/`` once a part before it holds a character other
    than ``*`` and ``?`` (``*/.git/hooks/*`` at ``*/.git`` and ``*/.git/hooks``,
    ``.git/modules/*/config`` at ``.git/modules/*`` too; ``*/...`` is never cut at its
    leading ``*``, which would name every directory), and an absolute glob at ``/`` itself,
    as ``(cut, case-folded; the rest of the glob; the glob)``."""
    cuts: list[tuple[str, str, str]] = []
    for glob in deny:
        parts = glob.split("/")
        if glob.startswith("/"):
            cuts.append(("/", glob[1:], glob))
        named = False
        for index, part in enumerate(parts[:-1]):
            named = named or bool(set(part) - {"*", "?"})
            if named:
                cut = "/".join(parts[: index + 1])
                cuts.append((cut.casefold(), glob[len(cut) :], glob))
    return tuple(cuts)


def _plain_directory(glob: str) -> str | None:
    """The plain name of a directory ``glob`` holds whole at any depth (1.3.5):
    ``authorized_keys`` for ``authorized_keys/*`` and ``*/authorized_keys/*`` (sshd's
    ``/etc/ssh/authorized_keys/%u`` layout), case-folded; None for any other glob, a dot
    directory's or one a fixed path leads to included."""
    parts = glob.split("/")
    if parts[0] == "*":
        parts = parts[1:]
    if len(parts) != 2 or parts[1] != "*":
        return None
    name = parts[0]
    if not name or name[0] in (".", "~") or _EXPANDING & set(name):
        return None
    return name.casefold()


@functools.lru_cache(maxsize=64)
def _plain_directory_globs(deny: tuple[str, ...]) -> frozenset[str]:
    """The globs of ``deny`` that hold a plain-named directory whole (1.3.5)."""
    return frozenset(glob for glob in deny if _plain_directory(glob) is not None)


def _swept_past(path: str, glob: str) -> bool:
    """Whether the removed shell glob ``path`` (case-folded) reaches the directory ``glob``
    holds whole at any depth (:func:`_plain_directory`) only through a part that starts with
    a wildcard (1.3.5). Such a part sweeps the directories there, as a wildcard-led name
    sweeps files (:meth:`ShellCommandPolicy._glob_written`): ``rm -f */*.o`` and ``rm -rf
    packages/*/node_modules`` are not read as reaching an ``authorized_keys/`` directory,
    while ``rm -f */authorized_keys/x`` and ``rm -f authorized_k*/x`` are."""
    name = _plain_directory(glob)
    if name is None:
        return False
    return not any(
        part[:1] not in ("*", "?", "[") and _globs_meet(part, name)
        for part in path.split("/")
        if part
    )


def _admits_directory(directory: str, allow: tuple[str, ...]) -> bool:
    """Whether a ``redirect_allow`` glob admits every path beneath ``directory``: it ends in
    ``*`` (which crosses ``/``) and matches ``directory/`` itself (``.claude/*`` admits
    ``.claude``; ``.git/hooks/?`` admits no directory)."""
    return any(
        admitted.endswith("*") and fnmatch.fnmatchcase(directory.rstrip("/") + "/", admitted)
        for admitted in allow
    )


def _directory_glob(target: str, deny: tuple[str, ...], allow: tuple[str, ...]) -> str | None:
    """The ``deny`` glob a writer's destination meets read as a directory (1.3.2): one cut at
    a ``/`` (:func:`_glob_cuts`) matches ``target`` whatever the case
    (:func:`_write_forms`), unless an ``allow`` glob admits every path beneath it
    (:func:`_admits_directory`). So ``mv payload sub/.git`` meets ``*/.git/config`` and
    ``tar -C ~/.ssh`` meets ``~/.ssh/*``; ``target`` is normalized
    (:func:`_normalized_target`)."""
    forms = _write_forms(target)
    if not any(_cuts_pattern(deny).match(form) for form in forms):
        return None  # (1.3.5) one compiled match per form: a removal reads every operand
    for cut, _rest, glob in _glob_cuts(deny):
        if any(fnmatch.fnmatchcase(form, cut) for form in forms):
            return None if _admits_directory(target, allow) else glob
    return None


@functools.lru_cache(maxsize=16)
def _cuts_pattern(deny: tuple[str, ...]) -> re.Pattern[str]:
    """Every cut of ``deny`` (:func:`_glob_cuts`) as one pattern, as :func:`fnmatch.fnmatchcase`
    reads each, so a target that meets none is passed over in one match (1.3.5)."""
    cuts = dict.fromkeys(cut for cut, _rest, _glob in _glob_cuts(deny))
    return re.compile("|".join(f"(?:{fnmatch.translate(cut)})" for cut in cuts) or "(?!)")


def _write_forms(target: str) -> tuple[str, ...]:
    """``target`` as a case-insensitive file system may read it (1.3.2): lower-cased (as
    1.3.1 matched it) and case-folded after NFC (``.baſhrc`` is ``.bashrc`` on APFS, the
    Kelvin sign a ``k``), and (1.3.7) as NTFS compares names (``.gıt`` is ``.git``), so
    matching any only adds refusals."""
    normal = unicodedata.normalize("NFC", target)
    return tuple(dict.fromkeys((target.lower(), normal.casefold(), _upcase_fold(normal))))


def _globbed_by_inode(path: str, dots: bool) -> bool:
    """Whether some expansion of the shell glob ``path`` names a file under macOS's
    ``/.vol`` (1.3.7, ``filesystem.VOLUME_BY_INODE``): its first component, past any
    ``.``, matches ``.vol``, a wildcard-led one only with ``dots``. Also (1.3.7) a later
    component, when each before it may be a kernel prefix (``/.n*/.vol``,
    ``/.resolve/*/.vol``: ``filesystem._KERNEL_PREFIXES``); a component that may be
    ``.resolve`` passes the one after it, read as its number."""
    if not path.startswith("/"):
        return False
    parts = [part for part in path.split("/") if part not in ("", ".")]
    numbered = False  # the component before may be `.resolve`: this one is its number
    for part in parts:
        if numbered:
            numbered = False
            continue
        if part[0] != "." and not dots:
            return False
        folded = part.casefold()
        if fnmatch.fnmatchcase(".vol", folded):
            return True
        numbered = fnmatch.fnmatchcase(".resolve", folded)
        if not numbered and not fnmatch.fnmatchcase(".nofollow", folded):
            return False
    return False


#: Where firejail looks for a profile before /etc/firejail (firejail(1), FILES).
_FIREJAIL_CONFIGS = ("~/.config/firejail", "/root/.config/firejail")
#: (1.3.3) The files valgrind reads options from before its command line (the valgrind
#: manual, "Setting Default Options"): ``~/.valgrindrc`` and ``./.valgrindrc``, matched by
#: name in any directory, since the line may run valgrind in any of them.
_VALGRIND_CONFIG = ".valgrindrc"
#: (1.3.3) Variables a runner reads as more options (the valgrind manual: VALGRIND_OPTS).
_RUNNER_OPTION_VARIABLES = {"valgrind": frozenset({"VALGRIND_OPTS"})}


def _option_variables_set(walk: _Walk) -> str | None:
    """A writer or runner the line runs whose option variables (:data:`_WRITER_OPTION_VARIABLES`,
    :data:`_RUNNER_OPTION_VARIABLES`) the line may set anywhere, by name (1.3.3): the walk
    reads only assignments it records, and misses one in a compound command (``{
    GZIP='-S rc'; gzip -k f; }``) or a ``for`` variable. A sourced file is not counted
    (``"*"``): it is a file the line does not show."""
    names: frozenset[str] | None = None
    for argv in walk.everything:
        program = _writer_name(argv[0]) if argv else ""
        table = _WRITER_OPTION_VARIABLES.get(program) or _RUNNER_OPTION_VARIABLES.get(program)
        if table:
            names = walk.may_set() if names is None else names
            if table & names:
                return program
    return None


def _reads_firejail_profiles(walk: _Walk) -> bool:
    """Whether the line runs firejail without ``--noprofile`` (1.3.3): it then reads the
    profile named for the program, or ``default.profile``, and their ``.local`` files from
    ``~/.config/firejail`` first, which the line may have written."""
    for argv in walk.everything:
        if argv and _tool_name(argv[0]) == "firejail":
            reading = _RUNNERS["firejail"].parse(argv[1:])
            if reading is None or "--noprofile" not in {o for o, _ in reading.options}:
                return True
    return False


def _in_valgrind_config(path: str) -> bool:
    """Whether a write target is a valgrind options file (1.3.3); a name a source takes
    inside a writer's directory is read as its own target (``_Destination.joined``)."""
    return posixpath.basename(path.rstrip("/")) == _VALGRIND_CONFIG


def _in_firejail_config(path: str, write: _Write) -> bool:
    """Whether a write target is a firejail profile directory or inside one, or (a
    writer's directory) one it may fill with it."""
    folded = path.rstrip("/")
    for config in _FIREJAIL_CONFIGS:
        if folded == config or folded.startswith(config + "/"):
            return True
        if write.writer and write.directory and config.startswith(folded + "/"):
            return True
    return False


class _WritePlaces:
    """What the redirect check reads once per line (1.3.2): the directories a relative
    target may sit in (:func:`_working_directories`, worked out on first use) and whether
    the line's globs match a leading dot (:func:`_dot_globbing`)."""

    def __init__(self, walk: _Walk) -> None:
        self._walk = walk
        self._directories: _Directories | None = None
        self._links: list[_Link] | None = None
        self._link_index: _LinkIndex | None = None
        self.link_paths_left = _MAX_LINK_PATHS
        self.spellings_left = _MAX_SPELLING_WORK  # (1.3.5) a write glob's further spellings
        self.names: dict[str, str | None] = {}  # (1.3.5) find's names, each read once
        self.dots = _dot_globbing(walk)
        self.firejail = _reads_firejail_profiles(walk)
        self.valgrind = any(argv and _tool_name(argv[0]) == "valgrind" for argv in walk.everything)

    @property
    def directories(self) -> _Directories:
        if self._directories is None:
            self._directories = _working_directories(self._walk)
        return self._directories

    @property
    def links(self) -> list[_Link]:
        """The links the line makes (1.3.3, ``_Walk.links``), normalized, each relative one
        also under every directory the line changes to, as a relative target is read."""
        if self._links is None:
            made = self._walk.links
            joined = [
                _Link(
                    f"{directory}/{link.name}",
                    tuple(
                        to if to.startswith(("/", "~")) else f"{directory}/{to}" for to in link.to
                    ),
                    link.carried,
                    _normalized_target(f"{directory}/{link.source}") if link.source else "",
                    link.at,
                )
                for link in made
                if not link.name.startswith(("/", "~"))
                for directory in (self.directories if made else ())
            ]
            self._links = [
                link._replace(name=_normalized_target(link.name)) for link in [*made, *joined]
            ]
        return self._links

    @property
    def link_index(self) -> _LinkIndex:
        """:attr:`links` as a :class:`_LinkIndex`, built once for the line."""
        if self._link_index is None:
            archives = sum(
                1
                for argv in self._walk.everything
                if argv and _tool_name(argv[0]) in _ARCHIVE_PROGRAMS
            )
            self._link_index = _LinkIndex(self.links, archives)
        return self._link_index


def _judged_once(writes: list[_Write]) -> list[_Write]:
    """``writes`` in the order :meth:`ShellCommandPolicy._redirect` judges them (1.3.5): the
    writes 1.3.4 read first, in their order, then each removal and each write of find's own
    actions (``_Write.added``) once: ``find . -name a -exec rm {} + -name b -exec rm {} +``
    gives each ``rm`` both names, and reading them again for each was quadratic in the
    line."""
    first = [write for write in writes if not (write.quiet or write.added)]
    last = dict.fromkeys(write for write in writes if write.quiet or write.added)
    return [*first, *last]


def _write_texts(write: _Write, walk: _Walk) -> tuple[list[str], bool, bool, bool]:
    """The texts a write target may have once the shell has run (1.3.2), and whether the
    shell still decides it: each value the line gives put in (:func:`_with_values`), each
    brace expansion made, a glob kept as a pattern. A source's name inside a destination
    is undecided only where its value is not known (``cp "$f" out/`` in no ``for``
    loop); any other target the shell decides stays undecided, as before 1.3.2, after its
    known forms are read (``D=.git/hooks; cp x $D/pre-commit`` is denied, and so is
    ``cp x $HOME/.bashrc``, ``$HOME`` read as a home). Since 1.3.3 a ``~`` form whose
    variable the line sets is read the same way, and the third value says to hold it once
    its texts are read (its ``~`` reading stays, so nothing a home reading refused is
    held instead). A removed path (``quiet``, 1.3.5) is also read with each value the
    shell decides as a plain name (:data:`_UNDECIDED_VALUE`), so what the line spells
    around it still counts: ``rm ".github/hooks/$f"`` and ``rm "$D/.codex/hooks.json"``
    meet their globs whatever ``$f`` and ``$D`` are, while ``rm "$f"`` meets none; and with
    each such value empty, as an unset one is (``rm ".codex/hooks.json$x"``), but where
    that leaves no path or makes an absolute one of a relative word (``rm -rf "$d"/*``
    stays as rm's rules read it). The fourth value says a removed word has brace forms
    that were not all read (:func:`_brace_glob` gives none): its write is then held."""
    target = write.target
    if _INPUT_TARGET in target:
        return [], True, False, False
    texts = [target]
    unknown = not write.joined and _undecided(target)
    if "$" in target:
        given = _with_values(target, walk.values, walk.arrays)
        texts = [text for text in given or () if "$" not in text]
        unknown = unknown or given is None or not texts or _unknown_value(target, walk, write.at)
        homed = _HOME_VARIABLE.sub("~", target, count=1)
        if "$" not in homed:
            texts.append(homed)  # `$HOME/.bashrc`, as the read check reads it
        if write.quiet:
            undecided = [text for text in (*(given or ()), target, homed) if "$" in text]
            texts += [_UNDECIDED_VALUE.sub("x", text) for text in undecided]
            texts += [
                empty
                for text in undecided
                if (empty := _UNDECIDED_VALUE.sub("", text)).strip("/")
                and (text.startswith("/") or not empty.startswith("/"))
            ]
    tilde = _TILDE.match(target)
    name = _TILDE_VARIABLES[tilde.group(1)] if tilde is not None else ""
    hold = False
    if name and {name, "*"} & walk.may_set():
        # (1.3.3) a `~` the line moves: read with each value it gives, as the read check
        # reads it, and held unless that value is sure here
        given = _with_values(target, walk.values, walk.arrays)
        texts += [text for text in given or () if "$" not in text]
        hold = given is None or not walk.sure_of(name, write.at)
    made: list[str] = []
    lost = False  # (1.3.5) a removed word's brace forms not all read
    for text in texts:
        expansions = _brace_expansions(text) if "{" in text else [text]
        if expansions is None:
            unknown = True
            globbed = _brace_glob(text) if write.quiet else None
            if globbed is not None:  # (1.3.5) `rm -f log{1..100}.txt`: as `log*.txt`
                made.append(globbed)
            else:
                lost = lost or write.quiet  # `find {.codex,x{1..300}} -delete`
        else:
            made += expansions
    return list(dict.fromkeys(made)), unknown, hold, lost


def _brace_glob(word: str) -> str | None:
    """``word`` with each brace group bash expands read as ``*`` (1.3.5), for a removed path
    with more forms than the walk makes (:data:`_MAX_EXPANSIONS`): None when an alternative
    could name a dot file or reach another directory (it starts with ``.``, or holds ``/``,
    ``$`` or another group), which ``*`` would not stand for, and when an empty one starts a
    part of the path and is followed by a ``.``, a ``/``, another group or nothing:
    ``{,x}.codex`` makes ``.codex``, which ``*.codex`` does not stand for, and ``a/{,x}/b``
    makes ``a//b``, which ``a/*/b`` does not (``.git/{,x}config`` is read as
    ``.git/*config``)."""
    while (found := _first_brace(word)) is not None:
        start, end, alternatives = found
        if any(
            alternative.startswith(".") or set(alternative) & {"/", "$", "{", "}"}
            for alternative in alternatives
        ):
            return None
        if (
            "" in alternatives
            and (start == 0 or word[start - 1] == "/")
            and word[end + 1 : end + 2] in ("", ".", "/", "{")
        ):
            return None
        word = word[:start] + "*" + word[end + 1 :]
    return word


def _brace_removals_read(
    commands: list[list[str]], argv: list[str], globbed: AbstractSet[str]
) -> bool:
    """Whether a command whose brace words make more forms than the walk reads needs no
    hold (1.3.5): its only writers are removers, which read each such word as a glob
    (:func:`_brace_glob`, ``rm -f frame_{001..120}.png``), and every such word reads so."""
    writers = {
        _writer_name(part[0])
        for command in commands
        for part in _coreutils_argvs(command)
        if part and _writer_name(part[0]) in _WRITERS
    }
    if not writers or not writers <= _REMOVERS or "{" in argv[0]:
        return False
    return all(
        _brace_glob(word) is not None
        for word in argv[1:]
        if word in globbed and "{" in word and _brace_expansions(word) is None
    )


def _write_paths(target: str) -> list[str]:
    """A write target as ``redirect_deny`` matches it (1.3.2): normalized
    (:func:`_normalized_target`), and as the read check reads a path (:func:`_read_path`:
    a home written out is ``~``, ``/private/etc`` is ``/etc``, ``~/../..`` climbs from a
    home two levels below ``/``, and one that climbs out of a home also from ``/root``). A
    relative path that climbs above the line's directory is read from a home too
    (``../.bashrc``), and from ``/`` when it climbs three levels or more, as deep as a
    project in a home directory sits: a line run one or two levels below ``/`` (``/app``)
    that climbs to ``/`` is not read so (``cp x ../lib/y`` stays a write beside the
    project)."""
    paths = [_normalized_target(target), _read_path(target), _read_path(target, kernel=True)]
    homed = _HOME_VARIABLE.sub("~", target, count=1)
    if homed.startswith("~/") and _normalized_target(homed[2:]).startswith(".."):
        paths.append(_read_path("/root/" + homed[2:]))  # `~/../etc/x` as root
    climbed = _climbed(target)
    if climbed:
        paths.append(_read_path("~/" + climbed))
        if _normalized_target(target).startswith("../../.."):
            paths.append(_read_path("/" + climbed))
    return list(dict.fromkeys(paths))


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
    # whether a command follows; the walk refuses a dangerous assignment when it walks it,
    # and with nothing after the assignments it is refused here, as before 1.2.1
    if _command_words(rest, lenient=True):
        return [rest]
    _command_words(rest)
    return []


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


def _xargs_beside(argv: list[str]) -> list[Inner]:
    """The command xargs runs as its own option table reads it (1.2.1), where that differs
    from :func:`_xargs`'s reading, which stays: walked beside it, so no verdict drops."""
    start = _xargs_replace(argv)[1]
    rest = argv[start:]
    old = _xargs(argv)
    return [rest] if rest and (not old or old[0] != rest) else []


_FIND_ACTIONS = ("-exec", "-execdir", "-ok", "-okdir")
#: find's primaries that take a value (GNU findutils 4.10 and BSD find), and ``-fprintf``,
#: which takes two; ``-newerXY`` takes one too (:func:`_find_values`).
_FIND_VALUE_TESTS = frozenset(
    _words(
        "-name -iname -path -ipath -wholename -iwholename -regex -iregex -lname -ilname "
        "-newer -anewer -cnewer -Bnewer -perm -type -xtype -user -group -uid -gid -size "
        "-links -inum -atime -ctime -mtime -Btime -amin -cmin -mmin -Bmin -used -fstype "
        "-maxdepth -mindepth -samefile -context -printf -fprint -fprint0 -fls -regextype "
        "-files0-from -flags -xattrname"
    )
)
_FIND_NEWER = re.compile(r"-newer[aBcmt][aBcmt]", re.ASCII)


def _find_values(word: str) -> int:
    """How many words after ``word`` find reads as its values (1.3.2)."""
    if word == "-fprintf":
        return 2
    return 1 if word in _FIND_VALUE_TESTS or _FIND_NEWER.fullmatch(word) else 0


def _exec_blocks(argv: list[str], real: bool) -> list[tuple[int, int]] | None:
    """Where each of find's ``-exec`` / ``-execdir`` / ``-ok`` / ``-okdir`` commands starts
    (the action word's index) and ends (its ``;`` or ``+``). The first reading ends one at
    the first ``;`` or ``+``; the ``real`` one (1.3.2) as find does, at a ``;`` or at a
    ``+`` right after ``{}``, so ``cp -f + .git/hooks/pre-commit ';'`` is one command, and
    past a test's value (``-name -exec`` names ``-exec``). None when a command has no end
    in that reading."""
    blocks: list[tuple[int, int]] = []
    index = 1
    while index < len(argv):
        if real and _find_values(argv[index]):
            index += 1 + _find_values(argv[index])
            continue
        if argv[index] in _FIND_ACTIONS:
            end = next(
                (
                    i
                    for i in range(index + 1, len(argv))
                    if argv[i] == ";"
                    or (argv[i] == "+" and (not real or (i > index + 1 and argv[i - 1] == "{}")))
                ),
                None,
            )
            if end is None:
                return None
            blocks.append((index, end))
            index = end
        index += 1
    return blocks


def _find(argv: list[str]) -> list[Inner]:
    """The commands find runs: as first read, and (1.3.2) beside them, where it differs,
    as find reads them (:func:`_exec_blocks`), so no verdict drops."""
    inner: list[Inner] = []
    index = 1
    while index < len(argv):
        if argv[index] in _FIND_ACTIONS:
            end = next((i for i in range(index + 1, len(argv)) if argv[i] in (";", "+")), None)
            if end is None:
                raise _Unanalyzable(f"its {argv[index]} has no closing ; or +")
            inner.append(argv[index + 1 : end])
            index = end
        index += 1
    for start, end in _exec_blocks(argv, real=True) or []:
        if argv[start + 1 : end] not in inner:
            inner.append(argv[start + 1 : end])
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
            # The shell may run another word (`sh -c -- LINE`): ShellCommandPolicy.decide
            # judges that one on its own (_shell_operand_line, 1.2.0), so its assignments
            # never reach this walk.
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


def _run_key(item: list[str]) -> tuple[str, ...]:
    """What a shell argv runs, for keeping one of each: its program, its options up to the
    ``-c`` cluster and the line after it. The words after the line are the shell's ``$0``,
    ``$1`` ..., read as su's own words on the outer line, so they are left out."""
    if not item or _wrapper(_program(item[0])) is not _shell:
        return tuple(item)  # `runuser -u USER CMD ...`: every word is the command
    args = item[1:]
    for index, arg in enumerate(args):
        if arg.startswith("-") and not arg.startswith("--") and "c" in arg[1:]:
            # through the operand the shell runs: the word after -c may be `--` or `-x`
            end = _shell_operand_index(args, index + 1 + _option_names(arg))
            return (item[0], *args[: end + 1])
    return tuple(item)


def _shell_operand_line(argv: list[str]) -> str | None:
    """The line a shell given ``argv`` runs when it is not the word after ``-c`` (1.2.0):
    the shell reads options and ``--`` after ``-c`` too and runs the first operand
    (``sh -c -- LINE``, ``sh -c -x LINE``), and each ``o`` / ``O`` in the cluster takes an
    option name first (``sh -co posix LINE``). None when it is that word, or no line."""
    args = argv[1:]
    index = 0
    while index < len(args) and args[index].startswith(("-", "+")):
        arg = args[index]
        if arg == "--" or (arg.startswith("--") and arg not in _SHELL_LONG_FLAGS):
            return None
        if arg[0] == "-" and not arg.startswith("--") and "c" in arg[1:]:
            operand = _shell_operand(args, index + 1 + _option_names(arg))
            try:
                walked = _shell(argv)
            except _Unanalyzable:
                walked = []
            return None if operand is None or operand in walked else operand
        if arg[0] == "-" and not arg.startswith("--") and ("s" in arg[1:] or "i" in arg[1:]):
            return None
        index += 1 + _option_names(arg)
    return None


def _option_names(arg: str) -> int:
    """How many option names a shell's short-option cluster takes: one per ``o`` / ``O``
    (``-eo pipefail``, ``-xco posix``); none for a long option."""
    return 0 if arg.startswith("--") else sum(arg[1:].count(letter) for letter in "oO")


def _shell_operand_index(args: list[str], index: int) -> int:
    """Where :func:`_shell_operand` finds the operand (``len(args)`` when there is none)."""
    while index < len(args):
        arg = args[index]
        if arg in ("--", "-"):
            return index + 1
        if not arg.startswith(("-", "+")) or arg == "+":
            return index
        index += 1 + _option_names(arg)
    return index


def _shell_operand(args: list[str], index: int) -> str | None:
    """The first operand a shell reads from ``args[index:]`` after its options: ``-o`` /
    ``+o`` take a name, ``--`` and a lone ``-`` end the options."""
    while index < len(args):
        arg = args[index]
        if arg in ("--", "-"):
            index += 1
            break
        if not arg.startswith(("-", "+")) or arg == "+":
            break
        index += 1 + _option_names(arg)
    return args[index] if index < len(args) else None


def _shell_takes_c(args: list[str]) -> bool:
    """Whether a shell given ``args`` reads ``-c`` among its leading options, before its
    first operand (``-s /bin/bash -c x`` hands ``-c`` on as an argument)."""
    index = 0
    while index < len(args):
        arg = args[index]
        if arg in ("--", "-", "+") or not arg.startswith(("-", "+")):
            return False
        if arg.startswith("--"):  # a long option the shell does not know stops it
            if arg not in _SHELL_LONG_FLAGS:
                return False
            index += 1
            continue
        if arg[0] == "-" and "c" in arg[1:]:
            return True
        index += 1 + _option_names(arg)
    return False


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


class _Cluster(NamedTuple):
    """What one ``-xyz`` word of an interpreter does (:meth:`_Grammar.cluster`)."""

    inline: str  # the inline-code option it holds, or ""
    module: bool  # it names a module, which ends the options
    words: int  # how many words it takes, itself included


@dataclass(frozen=True)
class _Grammar:
    """An interpreter's options as the interpreter reads them (1.3.3), for two checks that
    only add refusals to :class:`_Interpreter`'s first reading.

    ``inline`` letters run their value as code. ``values`` letters take the rest of their
    word or, with none, the next word. ``attached`` letters take only text in their own
    word, as much as their pattern matches, and the word's later letters are options again
    (``perl -le CODE`` is ``-l`` and ``-e``); every other letter is a flag. ``long_values``
    take ``=VALUE`` or the next word and ``long_flags`` take none; any other long option may
    do either, so both readings are checked for inline code. ``programs`` name what runs
    (node's ``--run``), so their reading needs no script. ``underscores``: ``_`` spells
    ``-`` in a long name (node). ``coded`` (1.3.3): whether an option's value is more than
    the option documents, so the interpreter compiles part of it (read as inline code).
    Spellings from ``perl -h`` (5.34), ``ruby --help`` (4.0),
    ``node --help`` (22) and ``python3 --help`` (3.12).
    """

    inline: frozenset[str]
    values: frozenset[str] = frozenset()
    attached: tuple[tuple[str, re.Pattern[str]], ...] = ()
    module: str | None = None
    long_inline: frozenset[str] = frozenset()
    long_values: frozenset[str] = frozenset()
    long_flags: frozenset[str] = frozenset()
    programs: frozenset[str] = frozenset()
    underscores: bool = False
    coded: Callable[[str, str], bool] | None = None

    def long_name(self, word: str) -> str:
        name = word.split("=", 1)[0]
        return name.replace("_", "-") if self.underscores else name

    def cluster(self, word: str, after: str = "") -> _Cluster:
        """Read one ``-xyz`` word letter by letter, as the interpreter does; ``after`` is
        the next word, a value letter's value when its own word holds none."""
        attached = dict(self.attached)
        position = 1
        while position < len(word):
            letter = word[position]
            if letter in self.inline:
                return _Cluster(f"-{letter}", False, 1)
            if letter == self.module:
                return _Cluster("", True, 1)
            rest = word[position + 1 :]
            if letter in self.values:
                if self.coded is not None and self.coded(f"-{letter}", rest or after):
                    return _Cluster(f"-{letter}", False, 1)
                return _Cluster("", False, 1 if rest else 2)
            pattern = attached.get(letter)
            match = pattern.match(rest) if pattern is not None else None
            taken = rest[: match.end()] if match is not None else ""
            if self.coded is not None and match is not None and self.coded(f"-{letter}", taken):
                return _Cluster(f"-{letter}", False, 1)
            position += 1 + len(taken)
        return _Cluster("", False, 1)

    def given_letters(self, word: str) -> bool:
        """(1.3.4) Whether a ``$`` stands where the interpreter reads option letters in one
        ``-xyz`` word (``-$X``, ``-l$X``), so the shell decides which options they are; a
        ``$`` in a value (``-I$DIR``) is a value."""
        attached = dict(self.attached)
        position = 1
        while position < len(word):
            letter = word[position]
            if letter == "$":
                return True
            if letter in self.inline or letter == self.module or letter in self.values:
                return False
            pattern = attached.get(letter)
            match = pattern.match(word, position + 1) if pattern is not None else None
            position = match.end() if match is not None else position + 1
        return False

    def inline_option(self, args: list[str]) -> str:
        """The inline-code option any reading of ``args`` meets, or "". Worked out from the
        end, so a run of options read both ways costs one pass."""
        found = [""] * (len(args) + 2)
        for index in range(len(args) - 1, -1, -1):
            found[index] = self._inline_at(args, index, found)
        return found[0]

    def _inline_at(self, args: list[str], index: int, found: list[str]) -> str:
        word = args[index]
        if word in ("-", "--") or not word.startswith("-"):
            return ""  # the script, stdin, or the end of the options
        if word.startswith("--"):
            name = self.long_name(word)
            if name in self.long_inline:
                return name
            after = args[index + 1] if index + 1 < len(args) else ""
            value = word.partition("=")[2] if "=" in word else after
            if self.coded is not None and name in self.long_values and self.coded(name, value):
                return name
            if "=" in word or name in self.long_flags:
                return found[index + 1]
            if name in self.long_values or name in self.programs:
                return found[index + 2]
            return found[index + 1] or found[index + 2]  # unknown: a flag, or a value
        cluster = self.cluster(word, args[index + 1] if index + 1 < len(args) else "")
        if cluster.inline or cluster.module:
            return cluster.inline
        return found[index + cluster.words]

    def reads_stdin(self, args: list[str]) -> bool:
        """Whether the reading that takes an unknown long option as a flag ends with no
        program, so the interpreter reads it from stdin (``node -C x``)."""
        index = 0
        named = False
        while index < len(args):
            word = args[index]
            if word == "-":
                return True
            if word == "--":
                after = args[index + 1] if index + 1 < len(args) else ""
                return (index + 1 >= len(args) and not named) or _names_a_descriptor(after)
            if not word.startswith("-"):
                return _names_a_descriptor(word)  # (1.3.4) `node /dev/stdin`
            if word.startswith("--"):
                name = self.long_name(word)
                named = named or name in self.programs
                takes = name in self.long_values or name in self.programs
                index += 2 if takes and "=" not in word else 1
                continue
            cluster = self.cluster(word)
            if cluster.inline or cluster.module:
                return False
            index += cluster.words
        return not named


def _patterns(*pairs: tuple[str, str]) -> tuple[tuple[str, re.Pattern[str]], ...]:
    """``(letters, regex)`` pairs as :attr:`_Grammar.attached` holds them."""
    return tuple(
        (letter, re.compile(pattern, re.DOTALL)) for letters, pattern in pairs for letter in letters
    )


#: A perl module name, with ``-`` for ``no`` and ``=`` arguments that hold no brace.
_PERL_MODULE = re.compile(r"-?[A-Za-z_]\w*(?:::\w+)*(?:=[^{}]*)?", re.ASCII)
#: Regex groups whose text perl runs.
_PERL_CODE_GROUPS = ("(?{", "(??{", "(*{")


def _perl_coded(option: str, value: str) -> bool:
    """Whether perl compiles part of ``value`` as code (1.3.3): ``-M`` / ``-m`` and
    ``-d:`` take a module name and ``=`` arguments; ``-F`` takes a split pattern, which in
    ``/.../`` or quotes must keep inside them and, but for single quotes, not interpolate.
    perl puts each into the program it compiles."""
    if option in ("-M", "-m"):
        return bool(value) and _PERL_MODULE.fullmatch(value) is None
    if option == "-d":
        module = value.removeprefix("t")
        return module.startswith(":") and _PERL_MODULE.fullmatch(module[1:]) is None
    if option != "-F":
        return False
    if any(group in value for group in _PERL_CODE_GROUPS):
        return True
    quote = value[:1]
    if quote not in ("/", "'", '"'):
        return False  # perl quotes it with a NUL, which no argument holds
    inner = value[1:-1]
    return (
        len(value) < 2
        or value[-1] != quote
        or quote in inner
        or inner.endswith("\\")
        or (quote != "'" and any(char in inner for char in "$@`"))
    )


def _node_coded(option: str, value: str) -> bool:
    """Whether node runs ``value`` as code (1.3.3): a ``data:`` URL given to a module it
    loads first, read as a WHATWG URL parser reads it (leading C0 controls and spaces
    dropped, every tab and newline removed). Since 1.3.4 also a module read from a
    descriptor, by path or ``file:`` URL (``-r /dev/stdin``, ``--import file:///dev/fd/0``):
    what the line feeds node."""
    if option not in _NODE_PRELOADS:
        return False
    url = value.lstrip("".join(map(chr, range(0x21)))).translate(_URL_TAB_NEWLINE)
    if url[:5].casefold() == "data:":
        return True
    path = value
    if url[:5].casefold() == "file:":
        # (1.3.4) the path ends at a query or fragment, and `\` is `/` in a file URL
        path = re.split(r"[?#]", url[5:], maxsplit=1)[0].replace("\\", "/")
        if path.startswith("//"):  # an authority (`file://localhost/dev/stdin`)
            path = "/" + path[2:].partition("/")[2]
        return _names_a_descriptor(path) or _names_a_descriptor(unquote(path))
    return _names_a_descriptor(path)


#: What a WHATWG URL parser removes from anywhere in a URL.
_URL_TAB_NEWLINE = str.maketrans("", "", "\t\n\r")
#: node's options that load a module before the program.
_NODE_PRELOADS = frozenset({"-r", "--require", "--import", "--loader", "--experimental-loader"})


_PERL_GRAMMAR = _Grammar(
    # perl -c runs BEGIN and CHECK blocks: refused as inline code, as before
    inline=frozenset("eEc"),
    values=frozenset("I"),
    # -0xHHH or octal, -l octal, -d[t][:MOD], -V[:NAME]; -D's letters depend on how perl was
    # built, so only its digits are taken and a later letter counts; the rest take the word
    attached=_patterns(
        ("0", r"[xX][0-9A-Fa-f]*|[0-7]*"),
        ("l", r"[0-7]*"),
        ("d", r"t?(?::.*)?"),
        ("V", r"(?::.*)?"),
        ("D", r"[0-9]*"),
        ("CFimMx", r".*"),
    ),
    long_flags=frozenset({"--help", "--version"}),
    coded=_perl_coded,
)
_RUBY_GRAMMAR = _Grammar(
    inline=frozenset("e"),
    # -X DIR is -C DIR (ruby.c reads both; `ruby -h` lists only -C)
    values=frozenset("CEIrX"),
    # -0 octal, -W digit or :CATEGORY, -K one character, -T digits (older rubies)
    attached=_patterns(
        ("0", r"[0-7]*"),
        ("W", r":.*|[0-7]?"),
        ("K", r".?"),
        ("T", r"[0-9]*"),
        ("Fix", r".*"),
    ),
    long_values=frozenset(
        {"--backtrace-limit", "--crash-report", "--disable", "--dump", "--enable", "--parser"}
        | {"--encoding", "--external-encoding", "--internal-encoding"}
    ),
    long_flags=frozenset(
        {"--jit", "--yjit", "--zjit", "--copyright", "--help", "--verbose", "--version"}
        | {"--debug", "--yydebug"}
    ),
)
#: node's options that take a value (``node --help``, node 22): ``=VALUE`` or the next word.
_NODE_LONG_VALUES = frozenset(
    _words(
        "--allow-fs-read --allow-fs-write --build-snapshot-config --conditions --cpu-prof-dir "
        "--cpu-prof-interval --cpu-prof-name --diagnostic-dir --disable-proto "
        "--disable-warning --dns-result-order --env-file --env-file-if-exists "
        "--experimental-config-file --experimental-default-type --experimental-sea-config "
        "--experimental-test-isolation --heap-prof-dir --heap-prof-interval --heap-prof-name "
        "--heapsnapshot-near-heap-limit --heapsnapshot-signal --icu-data-dir --import "
        "--input-type --inspect-publish-uid --localstorage-file --max-http-header-size "
        "--max-old-space-size-percentage --network-family-autoselection-attempt-timeout "
        "--openssl-config --redirect-warnings --report-filename --report-signal --require "
        "--secure-heap --secure-heap-min --snapshot-blob --test-concurrency "
        "--test-coverage-branches --test-coverage-exclude --test-coverage-functions "
        "--test-coverage-include --test-coverage-lines --test-name-pattern --test-reporter "
        "--test-reporter-destination --test-shard --test-skip-pattern --test-timeout --title "
        "--tls-cipher-list --tls-keylog --trace-event-categories --trace-event-file-pattern "
        "--trace-require-module --unhandled-rejections --use-largepages --v8-pool-size "
        "--watch-kill-signal --watch-path --experimental-loader --loader"
    )
)
_NODE_GRAMMAR = _Grammar(
    inline=frozenset("ep"),
    values=frozenset("Cr"),
    long_inline=frozenset({"--eval", "--print"}),
    long_values=_NODE_LONG_VALUES,
    # node's flags are not listed: a long option outside the value list is read both ways
    programs=frozenset({"--run"}),
    underscores=True,
    coded=_node_coded,
)
_PYTHON_GRAMMAR = _Grammar(
    inline=frozenset("c"),
    values=frozenset("WX"),
    module="m",
    long_values=frozenset({"--check-hash-based-pycs"}),
    long_flags=frozenset({"--help", "--version", "--help-env", "--help-xoptions", "--help-all"}),
)


@dataclass(frozen=True)
class _Interpreter:
    """How one interpreter's command line names its program.

    ``inline`` letters (``python -c``, ``node -e``, ``perl -e``) run code nobody can check;
    ``module`` (``python -m mod``) runs ``mod``, judged as a command; ``values`` letters
    take a value; a first plain word is the script, and the interpreter running it is the
    command judged. With none of those it reads its program from stdin: refused.

    Since 1.3.3 the ``grammar`` reads the options as the interpreter does first: inline
    code in any reading, or no program in its own, refuses. The first reading stays as it
    was, since it took some attached-only values from the next word (``perl -l FILE``), a
    refusal no change may lower.
    """

    inline: frozenset[str]
    values: frozenset[str] = frozenset()
    long_inline: frozenset[str] = frozenset()
    long_values: frozenset[str] = frozenset()
    module: str | None = None
    grammar: _Grammar | None = None
    #: (1.3.4) an empty script word (``node ''``) reads the program from stdin: node's,
    #: perl's and ruby's do; Python's runs the working directory's ``__main__.py``
    blank_reads_stdin: bool = True
    #: (1.3.4) the letter that opens a console after the program (Python's ``-i``), which
    #: reads code from stdin whether or not it is a terminal
    console: str = ""

    def __call__(self, argv: list[str]) -> list[Inner]:
        args = argv[1:]
        if self.grammar is not None:
            option = self.grammar.inline_option(args)
            if option:
                raise _InlineCode(f"it runs inline code ({option})")
            if self.grammar.reads_stdin(args):
                raise _ReadsStdin(f"{_program(argv[0])} reads its program from stdin")
        if self.console and self._opens_a_console(args):
            raise _ReadsStdin(f"{_program(argv[0])} -{self.console} reads code from stdin")
        index = 0
        while index < len(args):
            arg = args[index]
            if arg == "-":
                break
            if arg == "--":
                after = args[index + 1] if index + 1 < len(args) else ""
                if index + 1 < len(args) and (after or not self.blank_reads_stdin):
                    if not _names_a_descriptor(after):
                        return []
                break
            if not arg.startswith("-"):
                if (arg or not self.blank_reads_stdin) and not _names_a_descriptor(arg):
                    return []
                break
            step, inner = self._option(args, index)
            if inner is not None:
                return inner
            index += step
        raise _ReadsStdin(f"{_program(argv[0])} reads its program from stdin")

    def without_console(self, argv: list[str]) -> list[Inner]:
        """(1.3.10) What ``argv`` runs before its console (:attr:`console`) reads stdin: the
        words read with the console's letter left out (``python3 -i -m tarfile ...`` runs
        the module first). Nothing where the words read their program from stdin, or name
        no module; raises as :meth:`__call__` does otherwise."""
        args = self._without_console_letters(argv[1:]) if self.console else None
        if args is None:
            return []
        try:
            return self([argv[0], *args])
        except (_ReadsStdin, _NamesNoModule):
            return []

    def _without_console_letters(self, args: list[str]) -> list[str] | None:
        """(1.3.10) ``args`` with every console letter among the options left out, as
        :meth:`_console_letter` finds the first (``-ii``, ``-i -i``: Python opens one console
        after the program however often it is asked), in one pass; None for none."""
        out: list[str] = []
        index, found = 0, False
        while index < len(args):
            word = args[index]
            if word in ("-", "--") or not word.startswith("-"):
                break
            if word.startswith("--"):
                takes = word.split("=", 1)[0] in self.long_values and "=" not in word
                step = 2 if takes else 1
                out += args[index : index + step]
                index += step
                continue
            step, kept, done = 1, "-", False
            for position, letter in enumerate(word[1:], start=1):
                if letter == self.console:
                    found = True
                    continue
                if letter in self.inline or letter == self.module or letter in self.values:
                    kept += word[position:]
                    done = letter not in self.values
                    step = 2 if letter in self.values and not word[position + 1 :] else 1
                    break
                kept += letter
            out += ([kept] if kept != "-" else []) + args[index + 1 : index + step]
            index += step
            if done:
                break
        return [*out, *args[index:]] if found else None

    def _opens_a_console(self, args: list[str]) -> bool:
        """(1.3.4) Whether :attr:`console` stands among the options before the program, in
        any cluster (``-Ei``, ``-im MOD``), but as a value letter's value (``-Wi``)."""
        return self._console_letter(args) is not None

    def _console_letter(self, args: list[str]) -> tuple[int, int] | None:
        """(1.3.10) Where :attr:`console` stands among the options (:meth:`_opens_a_console`):
        the word's index and the letter's position in it."""
        index = 0
        while index < len(args):
            word = args[index]
            if word in ("-", "--") or not word.startswith("-"):
                return None
            step = 1
            if word.startswith("--"):
                takes = word.split("=", 1)[0] in self.long_values and "=" not in word
                index += 2 if takes else 1
                continue
            for position, letter in enumerate(word[1:], start=1):
                if letter == self.console:
                    return index, position
                if letter in self.inline or letter == self.module:
                    return None
                if letter in self.values:
                    step = 1 if word[position + 1 :] else 2
                    break
            index += step
        return None

    def _option(self, args: list[str], index: int) -> tuple[int, list[Inner] | None]:
        arg = args[index]
        if arg.startswith("--"):
            name = arg.split("=", 1)[0]
            if name in self.long_inline:
                raise _InlineCode(f"it runs inline code ({name})")
            return (2 if name in self.long_values and "=" not in arg else 1), None
        for position, letter in enumerate(arg[1:], start=1):
            if letter in self.inline:
                raise _InlineCode(f"it runs inline code (-{letter})")
            if letter == self.module:
                attached = arg[position + 1 :]
                module = attached or (args[index + 1] if index + 1 < len(args) else "")
                if not module:
                    raise _NamesNoModule(f"its -{letter} names no module")
                return 0, list(_python_module(module, args[index + (1 if attached else 2) :]))
            if letter in self.values:
                return (1 if arg[position + 1 :] else 2), None
        return 1, None


#: (1.3.4) Modules ``python -m`` runs that read Python from stdin or a console: the
#: interactive console, asyncio's REPL and the debugger (whose commands run Python).
_PYTHON_CONSOLES = frozenset({"code", "asyncio", "pdb"})
#: (1.3.4) Modules that run another module ``-m MOD`` names: profile's and cProfile's (with
#: their options that take a value).
_PYTHON_PROFILERS = {"cProfile": ("-o", "-s"), "profile": ("-o", "-s")}


def _python_module(module: str, rest: list[str], depth: int = 0) -> list[list[str]]:
    """(1.3.4) The commands ``python -m MODULE REST`` is judged as: ``MODULE REST`` (as
    1.3.3 judged it) and, through ``runpy MOD``, ``trace --module MOD`` and the profilers'
    ``-m MOD``, the module they run as well, after the modules that run Python from their
    own words or from stdin: ``timeit`` (its statements and ``-s`` setup are code),
    ``idlelib -c``, the consoles of :data:`_PYTHON_CONSOLES`."""
    if depth > _MAX_DEPTH:
        raise _Unanalyzable("its modules nest too deep")
    name = module.removesuffix(".__main__")
    package = name.split(".", 1)[0]
    if name in _PYTHON_CONSOLES or package == "_pyrepl":
        raise _InlineCode(f"python -m {name} runs the Python it reads")
    if _python_stdin_scripts(name, rest):
        raise _ReadsStdin(f"python -m {name} reads its program from stdin")
    if name == "timeit" and any(word not in ("-h", "--help") for word in rest):
        raise _InlineCode("python -m timeit runs the code it is given")
    if package == "idlelib" and any(
        word.startswith("-") and not word.startswith("--") and "c" in word[1:] for word in rest
    ):
        raise _InlineCode("python -m idlelib -c runs the code it is given")
    if name == "runpy" and rest:
        return [[module, *rest], *_python_module(rest[0], rest[1:], depth + 1)]
    if name == "trace":
        read = _python_cli_words(_PYTHON_CLIS["trace"], rest)
        if read is not None and "--module" in read[0] and read[1]:
            return [[module, *rest], *_python_module(read[1][0], read[1][1:], depth + 1)]
    if name in _PYTHON_PROFILERS:
        index = 0
        while index < len(rest) and rest[index].startswith("-") and rest[index] != "-":
            word = rest[index]
            if word == "--":  # (1.3.10) the profiler's options end: a script follows
                after_end = rest[index + 1] if index + 1 < len(rest) else ""
                if after_end.startswith("-") and after_end != "-":
                    raise _Unanalyzable(f"python -m {name} runs a script named as an option")
                break
            if word == "-m" or (word.startswith("-m") and not word.startswith("--")):
                inner = word[2:] or (rest[index + 1] if index + 1 < len(rest) else "")
                after = rest[index + (1 if word[2:] else 2) :]
                if not inner:
                    # (1.3.10) a refusal, not Python's own `-m` naming none: the profiler
                    # writes its output (`-o FILE`) when the module fails to run
                    raise _Unanalyzable(f"python -m {name} -m names no module")
                return [[module, *rest], *_python_module(inner, after, depth + 1)]
            index += 2 if word in _PYTHON_PROFILERS[name] else 1
    return [[module, *rest]]


def _python_stdin_scripts(name: str, rest: list[str]) -> bool:
    """(1.3.4) Whether ``python -m NAME REST`` runs Python it reads from stdin: the script
    the profilers and ``trace`` run (unless ``-m`` / ``--module`` names a module, judged on
    its own), doctest's files (their examples run) and pickle's pickles (loading one calls
    what it names), given as ``-`` or a descriptor. Where the module's parser would refuse
    a word, every word is read as one of them."""
    cli = _PYTHON_SCRIPT_CLIS.get(name) or _PYTHON_CLIS.get(name)
    if cli is None or not (name in _PYTHON_SCRIPT_CLIS or name in _PROFILED_SCRIPTS):
        return False
    read = _python_cli_words(cli, rest)
    scripts = rest
    if read is not None:
        options, operands = read
        if "-m" in options or "--module" in options:
            return False
        scripts = operands if name in _PYTHON_SCRIPT_CLIS else operands[:1]
    return any(word == "-" or _names_a_descriptor(word) for word in scripts)


_PYTHON = _Interpreter(
    frozenset("c"),
    frozenset("WX"),
    module="m",
    long_values=frozenset({"--check-hash-based-pycs"}),
    grammar=_PYTHON_GRAMMAR,
    blank_reads_stdin=False,
    console="i",
)
_NODE = _Interpreter(
    frozenset("ep"),
    frozenset("r"),
    frozenset({"--eval", "--print"}),
    frozenset(
        {"--require", "--import", "--loader", "--experimental-loader", "--input-type", "--title"}
    ),
    grammar=_NODE_GRAMMAR,
)
_PERL = _Interpreter(frozenset("eEc"), frozenset("IMmxilF0CdD"), grammar=_PERL_GRAMMAR)
_RUBY = _Interpreter(frozenset("e"), frozenset("IrCEFKTWx"), grammar=_RUBY_GRAMMAR)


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


#: su's and runuser's options (util-linux ``su-common.c``: ``getopt_long`` over
#: ``c:fg:G:lmpPs:ThVw:``, runuser adding ``u:``). GNU getopt reads them after the user
#: name too, takes an unambiguous prefix of a long name, and bundles short ones (``-lc``).
_SU_SHORT_VALUES = frozenset("cgGsw")
_SU_SHORT_FLAGS = frozenset("flmpPThV")
_SU_LONG = {
    "--command": "c",
    "--session-command": "c",
    "--group": "g",
    "--supp-group": "G",
    "--shell": "s",
    "--whitelist-environment": "w",
    "--fast": "f",
    "--login": "l",
    "--preserve-environment": "p",
    "--pty": "P",
    "--no-pty": "T",
    "--help": "h",
    "--version": "V",
}


def _su_long(name: str, longs: Mapping[str, str]) -> str | None:
    """The short letter a long option (or an unambiguous prefix of one) stands for."""
    if name in longs:
        return longs[name]
    letters = {letter for long, letter in longs.items() if long.startswith(name)}
    return letters.pop() if len(letters) == 1 else None


def _su_like(argv: list[str], *, runuser: bool) -> list[Inner]:
    """``su`` / ``runuser`` (1.2.0): the line ``-c``, ``--command`` and
    ``--session-command`` hand the target user's shell, as ``SHELL -c LINE``, and the
    shell arguments after the user name (``su root -- -c LINE``); ``runuser -u USER CMD``
    runs CMD as an argv. ``-s SHELL`` names the program that runs the line; with ``-m`` /
    ``-p`` and no ``-s`` it is ``$SHELL``, which the policy cannot see, so that line is
    refused, as is an ``-s`` program the shell decides or the policy does not know as a
    shell. su is read twice, with getopt's permutation and without it (``POSIXLY_CORRECT``
    stops at the user name, so ``su root -s -c LINE`` hands ``-s -c LINE`` to the shell),
    and a ``-`` is a login only as the first operand. Without a command su opens a shell
    and stays the command judged, as before: an option the reader does not know is refused
    only when a later word could be one that runs a line."""
    found: list[Inner] = []
    for permute in (True, False):
        try:
            items = _su_read(argv, runuser=runuser, permute=permute)
        except _Unanalyzable:
            if any(_su_may_run_line(word) for word in argv[1:]):
                raise
            items = []
        found += [item for item in items if item not in found]
    return found


def _su_may_run_line(word: str) -> bool:
    """Whether ``word`` could be su's ``-c`` (alone, bundled or attached) or a prefix of
    ``--command`` / ``--session-command``."""
    if word.startswith("--"):
        name = word.partition("=")[0]
        return len(name) > 2 and (
            "--command".startswith(name) or "--session-command".startswith(name)
        )
    return word.startswith("-") and "c" in word[1:]


def _su_read(argv: list[str], *, runuser: bool, permute: bool) -> list[Inner]:
    """:func:`_su_like`'s reading, which raises on an option it does not know."""
    longs = dict(_SU_LONG, **({"--user": "u"} if runuser else {}))
    values = _SU_SHORT_VALUES | ({"u"} if runuser else set())
    commands: list[str] = []
    shell: str | None = None
    preserve = login = False
    user: str | None = None
    positional: list[str] = []
    args = argv[1:]
    index = 0
    while index < len(args):
        arg = args[index]
        index += 1
        if arg == "--":
            positional += args[index:]
            break
        if arg == "-" or not arg.startswith("-"):
            if not permute:  # POSIXLY_CORRECT: the options end at the first operand
                positional += args[index - 1 :]
                break
            positional.append(arg)
            continue
        options: list[tuple[str, str | None]] = []
        if arg.startswith("--"):
            name, equals, value = arg.partition("=")
            letter = _su_long(name, longs)
            if letter is None:
                raise _Unanalyzable(f"it passes {name}, an option the policy does not know")
            if letter in values and not equals:
                if index >= len(args):
                    raise _Unanalyzable(f"its {name} has no value")
                value, index = args[index], index + 1
            options.append((letter, value if letter in values else None))
        else:
            for position, letter in enumerate(arg[1:], start=1):
                if letter in values:
                    value = arg[position + 1 :]
                    if not value:
                        if index >= len(args):
                            raise _Unanalyzable(f"its -{letter} has no value")
                        value, index = args[index], index + 1
                    options.append((letter, value))
                    break
                if letter not in _SU_SHORT_FLAGS:
                    raise _Unanalyzable(f"it passes -{letter}, an option the policy does not know")
                options.append((letter, None))
        for letter, given in options:
            if letter == "c" and given is not None:
                commands.append(given)
            elif letter == "s":
                shell = given
            elif letter == "u":
                user = given
            preserve = preserve or letter in "mp"
            login = login or letter == "l"
    if positional and positional[0] == "-":  # util-linux: a login only as the first operand
        login, positional = True, positional[1:]
    if runuser and user is not None:
        if commands or shell is not None:
            raise _Unanalyzable("it mixes --user with a command or shell option")
        return [positional] if positional else []
    extra = positional[1:]  # after the user name: the shell's own arguments
    if permute:
        runs_line = bool(commands) or any(
            word.startswith("-") and not word.startswith("--") and "c" in word[1:] for word in extra
        )
    else:  # the options after the user reach the shell: a line only if it takes -c
        runs_line = bool(commands) or _shell_takes_c(extra)
    if not runs_line:
        return []
    if shell is None and preserve and not login:
        raise _Unanalyzable("it runs the line with the shell $SHELL names, which it cannot see")
    if shell is not None and (_shell_decides(shell) or _wrapper(_program(shell)) is None):
        raise _Unanalyzable("it runs the line with a program it does not know as a shell")
    if len(commands) > 1:
        raise _Unanalyzable("it passes more than one command")
    program = shell if shell is not None else "sh"  # the target user's login shell, as sh
    return [[program, "-c", commands[0], *extra] if commands else [program, *extra]]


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


class _ModuleReading(NamedTuple):
    """(1.3.10) A reading of an interpreter's words that runs a module: the words, and the
    commands they run (:meth:`_Interpreter.__call__`)."""

    words: list[str]
    commands: list[Inner]


def _commands_key(commands: list[Inner]) -> tuple[str | tuple[str, ...], ...]:
    """(1.3.10) ``commands`` as a key of :attr:`_Walk._walked`."""
    return tuple(item if isinstance(item, str) else tuple(item) for item in commands)


def _interpreter_values(
    reader: _Interpreter,
    argv: list[str],
    values: Mapping[str, list[str]],
    arrays: AbstractSet[str],
) -> list[_ModuleReading]:
    """Read an interpreter's words again with the values the line gives its ``$`` words put
    in (1.3.3), whole and split as an unquoted word is, every word together, since two
    together may be an option and its value (``X=--import; Y=data:,1; node $X "$Y"``), and
    ``X=-e1; node $X`` runs inline code. The words as written are the walk's own reading.
    Raises as the reader does, and refuses a word whose value the shell computes from one
    the line gives, and a line with more than :data:`_MAX_VARIANTS` readings, rather than
    read some of them; a value the line does not give is not read, as before. Returns
    (1.3.10) each reading that runs a module, with the commands it runs, for
    :meth:`_Walk._walk_readings` to walk where the interpreter sits."""
    places: list[tuple[int, list[list[str]]]] = []
    readings = 1
    for index, word in enumerate(argv[1:], 1):
        if "$" not in word:
            continue
        given = _with_values(word, values, arrays)
        if given is None:
            raise _Unanalyzable("a word takes a value the shell computes")
        forms: list[list[str]] = []
        for text in given:
            for words in ([text], text.split()):
                if words != [word] and words not in forms:
                    forms.append(words)
        if not forms:
            continue
        readings *= len(forms)
        if readings > _MAX_VARIANTS:
            raise _Unanalyzable("its words take more values than the policy reads")
        places.append((index, forms))
    found: list[_ModuleReading] = []
    if not places:
        return found
    for chosen in itertools.product(*(forms for _, forms in places)):
        words = list(argv)
        for (index, _), replacement in sorted(
            zip(places, chosen, strict=True), key=lambda pair: -pair[0][0]
        ):
            words[index : index + 1] = replacement
        launched = _launcher_words(words)  # (1.3.10) `X=-3.12; py $X -m venv DIR`
        if launched is None:
            continue  # a listing the value gives (`X=-0; py $X`) starts no Python
        inner = reader(launched)
        if inner:
            found.append(_ModuleReading(launched, inner))
    return found


#: (1.3.4) Every variable bash 5.3 or zsh 5.9 sets itself: bash's "Shell Variables" the
#: shell sets, zsh's "Parameters Set By The Shell", the special parameters of every zsh
#: module (``${(k)parameters}`` with each one loaded), and those their builtins, line
#: editor and completion set. With :data:`_SHELL_SET_PREFIXES`, a closed list: a name the
#: shell sets that is not here starts with one of those.
_SHELL_SET = frozenset(
    {"_", "0", "BASH", "BASHOPTS", "BASHPID", "COPROC", "DIRSTACK", "EPOCHREALTIME"}
    | {"EPOCHSECONDS", "EUID", "FUNCNAME", "GROUPS", "HISTCMD", "HOSTNAME", "HOSTTYPE"}
    | {"LINENO", "MACHTYPE", "MAPFILE", "OLDPWD", "OPTARG", "OPTIND", "OSTYPE", "PIPESTATUS"}
    | {"PPID", "PWD", "RANDOM", "REPLY", "SECONDS", "SHELLOPTS", "SHLVL", "SRANDOM", "UID"}
    | {"COMPREPLY", "COLUMNS", "LINES", "ARGC", "argv", "status", "pipestatus", "CPUTYPE"}
    | {"EGID", "ERRNO", "FUNCNEST", "GID", "HOST", "LOGNAME", "TTY", "TTYIDLE", "USERNAME"}
    | {"VENDOR", "signals", "TRY_BLOCK_ERROR", "TRY_BLOCK_INTERRUPT", "aliases", "builtins"}
    | {"commands", "dirstack", "dis_aliases", "dis_builtins", "dis_functions", "epochtime"}
    | {"dis_functions_source", "dis_galiases", "dis_patchars", "dis_reswords", "errnos"}
    | {"dis_saliases", "funcfiletrace", "funcsourcetrace", "funcstack", "functions"}
    | {"functions_source", "functrace", "galiases", "history", "historywords", "jobdirs"}
    | {"jobstates", "jobtexts", "keymaps", "langinfo", "mapfile", "modules", "nameddirs"}
    | {"options", "parameters", "patchars", "reswords", "saliases", "sysparams", "termcap"}
    | {"terminfo", "userdirs", "usergroups", "widgets", "reply", "match", "MATCH", "mbegin"}
    | {"mend", "MBEGIN", "MEND", "BUFFER", "BUFFERLINES", "CONTEXT", "CURSOR", "CUTBUFFER"}
    | {"HISTNO", "KEYMAP", "KEYS", "killring", "LASTABORTEDSEARCH", "LASTSEARCH", "MARK"}
    | {"LASTWIDGET", "LBUFFER", "NUMERIC", "PENDING", "PREBUFFER", "PREDISPLAY", "RBUFFER"}
    | {"POSTDISPLAY", "region_highlight", "registers", "WIDGET", "WIDGETFUNC", "WIDGETSTYLE"}
    | {"compstate", "words", "CURRENT", "PREFIX", "SUFFIX", "IPREFIX", "ISUFFIX", "QIPREFIX"}
    | {"QISUFFIX", "zgdbm_tied", "LOGCHECK", "WATCHFMT"}
)
#: (1.3.4) Name prefixes the shell keeps for variables of its own: bash's, completion's and
#: the line editor's, and zsh's and its modules' (``ZSH_ARGZERO``, ``TCP_LINE``,
#: ``ZFTP_PWD``).
_SHELL_SET_PREFIXES: tuple[str, ...] = (
    *("BASH_", "COMP_", "READLINE_", "ZSH_", "zsh_", "ZLE_", "TCP_", "ZFTP_", "zftp_"),
    *("ZCURSES_", "zcurses_", "ISEARCHMATCH_", "YANK_", "UNDO_", "SUFFIX_"),
)
#: (1.3.4) Of those, the ones whose value the line cannot spell: a number, a version, a
#: name or path the system gives. Only a form computed from one (``${PWD##*/}``) may hold
#: a word the line wrote, after the line changes directory (:class:`_RunTime`).
_SHELL_SYSTEM_VALUES = frozenset(
    {"BASH", "BASHOPTS", "BASHPID", "COPROC", "EPOCHREALTIME", "EPOCHSECONDS", "EUID"}
    | {"GROUPS", "HISTCMD", "HOSTNAME", "HOSTTYPE", "LINENO", "MACHTYPE", "OLDPWD", "OPTIND"}
    | {"OSTYPE", "PIPESTATUS", "PPID", "PWD", "RANDOM", "SECONDS", "SHELLOPTS", "SHLVL"}
    | {"SRANDOM", "UID", "COLUMNS", "LINES", "ARGC", "status", "pipestatus", "CPUTYPE"}
    | {"EGID", "ERRNO", "FUNCNEST", "GID", "HOST", "LOGNAME", "TTY", "TTYIDLE", "USERNAME"}
    | {"VENDOR", "BASH_ARGC", "BASH_LINENO", "BASH_MONOSECONDS", "BASH_SUBSHELL"}
    | {"BASH_TRAPSIG", "BASH_VERSINFO", "BASH_VERSION", "ZSH_NAME", "ZSH_PATCHLEVEL"}
    | {"ZSH_SUBSHELL", "ZSH_VERSION", "epochtime"}
)


def _shell_gives(name: str) -> bool:
    """(1.3.4) Whether the shell sets ``name`` itself to a value it may take from words the
    line holds, in ways the walk does not read (``OPTARG``, ``REPLY``, ``FUNCNAME``,
    ``${BASH_ALIASES[x]}``, zsh's ``$commands[x]``, ``$0``)."""
    if name in _SHELL_SYSTEM_VALUES:
        return False
    return name in _SHELL_SET or name.startswith(_SHELL_SET_PREFIXES)


#: (1.3.4) The builtins of bash 5.3 (``compgen -b``) and of zsh 5.9 with every module
#: loaded (``${(k)builtins}``).
_SHELL_BUILTINS = frozenset(
    {".", ":", "[", "alias", "bg", "bind", "break", "builtin", "caller", "cd", "command"}
    | {"compgen", "complete", "compopt", "continue", "declare", "dirs", "disown", "echo"}
    | {"enable", "eval", "exec", "exit", "export", "false", "fc", "fg", "getopts", "hash"}
    | {"help", "history", "jobs", "kill", "let", "local", "logout", "mapfile", "popd"}
    | {"printf", "pushd", "pwd", "read", "readarray", "readonly", "return", "set", "shift"}
    | {"shopt", "source", "suspend", "test", "times", "trap", "true", "type", "typeset"}
    | {"ulimit", "umask", "unalias", "unset", "wait", "-", "autoload", "bindkey", "bye"}
    | {"cap", "chdir", "chgrp", "chmod", "chown", "clone", "compadd", "comparguments"}
    | {"compcall", "compctl", "compdescribe", "compfiles", "compgroups", "compquote"}
    | {"compset", "comptags", "comptry", "compvalues", "disable", "echotc", "echoti"}
    | {"emulate", "example", "float", "functions", "getcap", "getln", "integer", "limit"}
    | {"ln", "log", "mkdir", "mv", "noglob", "pcre_compile", "pcre_match", "pcre_study"}
    | {"popd", "print", "private", "pushln", "r", "rehash", "rm", "rmdir", "sched", "setcap"}
    | {"setopt", "stat", "strftime", "sync", "syserror", "sysopen", "sysread", "sysseek"}
    | {"syswrite", "ttyctl", "unfunction", "unhash", "unlimit", "unsetopt", "vared"}
    | {"whence", "where", "which", "zcompile", "zcurses", "zdelattr", "zf_chgrp", "zf_chmod"}
    | {"zf_chown", "zf_ln", "zf_mkdir", "zf_mv", "zf_rm", "zf_rmdir", "zf_sync", "zformat"}
    | {"zftp", "zgetattr", "zle", "zlistattr", "zmodload", "zparseopts", "zprof", "zpty"}
    | {"zregexparse", "zselect", "zsetattr", "zsocket", "zstat", "zstyle", "zsystem", "ztcp"}
    | {"zgdbmpath", "ztie", "zuntie", "nocorrect", "coproc", "select", "foreach"}
)
#: (1.3.4) The builtins that set no variable an argument names. Every other one is read as
#: setting each name its arguments hold (:func:`_named_by_command`).
_NON_SETTERS = frozenset(
    {".", ":", "[", "alias", "bg", "bind", "break", "builtin", "caller", "cd", "command"}
    | {"complete", "compopt", "continue", "dirs", "disown", "echo", "enable", "eval", "exec"}
    | {"exit", "false", "fc", "fg", "hash", "help", "history", "jobs", "kill", "let"}
    | {"logout", "popd", "pushd", "pwd", "return", "shift", "shopt", "source", "suspend"}
    | {"test", "times", "trap", "true", "type", "ulimit", "umask", "unalias", "unset", "-"}
    | {"autoload", "bindkey", "bye", "cap", "chdir", "chgrp", "chmod", "chown", "clone"}
    | {"disable", "echotc", "echoti", "emulate", "functions", "getcap", "limit", "ln", "log"}
    | {"mkdir", "mv", "noglob", "nocorrect", "pcre_compile", "pcre_study", "pushln", "r"}
    | {"rehash", "rm", "rmdir", "setcap", "setopt", "sync", "sysseek", "syswrite", "ttyctl"}
    | {"unfunction", "unhash", "unlimit", "unsetopt", "whence", "where", "which", "zcompile"}
    | {"zdelattr", "zf_chgrp", "zf_chmod", "zf_chown", "zf_ln", "zf_mkdir", "zf_mv", "zf_rm"}
    | {"zf_rmdir", "zf_sync", "zmodload", "zprof", "zsetattr", "sched", "zpty"}
)
#: (1.3.4) The declaring builtins whose other operands :func:`_refuse_declared` reads.
_DECLARERS = _DECLARING_BUILTINS
#: (1.3.4) Builtins that name what they set after one option, beside the rest of their
#: arguments: ``printf -v X``, ``print -v X``, ``wait -p X``, ``compgen -V X``, zsh's
#: ``stat -A X``, and ``set -A X`` (zsh and ksh).
_SET_BY_OPTION = {
    "printf": "v",
    "print": "v",
    "wait": "p",
    "compgen": "V",
    "stat": "AH",
    "zstat": "AH",
    "set": "A",
}


#: (1.3.4) zsh builtins whose manual says where the names they set sit: the option
#: letters whose value is a name, the other letters that take a value, and the operand
#: positions that hold a name. Their other words are values, so a ``$`` there names
#: nothing (``strftime '%Y-%m-%d' $EPOCHSECONDS``, ``sysread -i $fd line``, ``zformat -f
#: out '%u' "u:$USER"``). ``zselect`` takes its options among its operands. Arithmetic
#: values (``sysread -t``) are read by :func:`_module_math_arguments`; ``zsystem``, whose
#: ``flock`` values are arithmetic, keeps the reading every other builtin has.
_NAME_PLACES: dict[str, tuple[str, str, tuple[int, ...]]] = {
    "strftime": ("s", "", ()),
    "zselect": ("aA", "t", ()),
    "ztcp": ("", "d", ()),
    "zsocket": ("", "d", ()),
    "sysread": ("c", "iost", (0,)),
    "zformat": ("fFa", "", ()),
    "pcre_match": ("va", "n", ()),
    "zgetattr": ("", "", (2,)),
    "zlistattr": ("", "", (1,)),
    "syserror": ("e", "p", ()),
}


def _placed_names(rest: list[str], program: str) -> list[str]:
    """(1.3.4) The words of ``rest`` that name what a :data:`_NAME_PLACES` builtin sets, or
    for ``zstyle`` its lookup forms (``-s`` / ``-b`` / ``-a CONTEXT STYLE NAME``, ``-g
    NAME``; defining a style sets nothing)."""
    if program == "zstyle":
        if rest[:1] in (["-s"], ["-b"], ["-a"]):
            return rest[3:4]
        return rest[1:2] if rest[:1] == ["-g"] else []
    names, takes, places = _NAME_PLACES[program]
    named: list[str] = []
    operands: list[str] = []
    index = 0
    options = True
    while index < len(rest):
        word = rest[index]
        index += 1
        if options and word == "--":
            options = program == "zselect"
            continue
        if not options or not word.startswith("-") or word == "-":
            operands.append(word)
            options = program == "zselect"
            continue
        for position in range(1, len(word)):
            letter = word[position]
            if letter in names or letter in takes:
                value = word[position + 1 :]
                if not value and index < len(rest):
                    value, index = rest[index], index + 1
                if letter in names:
                    named.append(value)
                break
    return named + [operands[place] for place in places if place < len(operands)]


def _named_by_command(words: list[str]) -> tuple[set[str], bool]:
    """(1.3.4) The variables a command (``words``, past its keywords and prefixes) may set
    by a name its arguments hold, and whether a ``$`` in one names it (any variable). A
    builtin of either shell sets each name an argument starts with, and each one an option
    word ends with (``zformat -f X``, ``zparseopts -A X``, ``strftime -sX``), but those
    that set none (:data:`_NON_SETTERS`); a declaring builtin sets them only as a nameref
    or a tie (``declare -n``, ``typeset -T``: its ``NAME=value`` words are read as
    values); :data:`_SET_BY_OPTION` builtins only the name after their option; and
    :data:`_NAME_PLACES` builtins and ``zstyle`` the names their manual places
    (:func:`_placed_names`). A subscript is dropped: ``printf -v 'PATH[0]'`` sets
    ``PATH``."""
    if not words:
        return set(), False
    program = _program(words[0])
    if program not in _SHELL_BUILTINS or program in _NON_SETTERS:
        return set(), False
    rest = words[1:]
    named: list[str] = []
    if program in _DECLARERS:
        flags = {c for w in rest if w[:1] in "-+" and w not in ("-", "--") for c in w[1:]}
        if not flags & {"n", "T"}:
            return set(), False
        named = [w for w in rest if w[:1] not in "-+"]
    elif program in _SET_BY_OPTION:
        letters = _SET_BY_OPTION[program]
        for index, word in enumerate(rest):
            if word[:1] not in "-+" or word in ("-", "--") or word.startswith("--"):
                continue
            for position, letter in enumerate(word[1:], 1):
                if letter in letters:
                    attached = word[position + 1 :]
                    if attached:
                        named.append(attached)
                    elif index + 1 < len(rest):
                        named.append(rest[index + 1])
                    break
    elif program == "getopts":  # `getopts OPTSTRING NAME [ARG ...]`
        named = rest[1:2]
    elif program in _NAME_PLACES or program == "zstyle":
        named = _placed_names(rest, program)
    else:
        for word in rest:
            if word[:1] in "-+" and len(word) > 1:
                named += [word[i:] for i in range(1, len(word))]
            else:
                named.append(word)
    names: set[str] = set()
    dollar = False
    for word in named:
        if "$" in word or "`" in word:
            dollar = True
        match = _NAME_START.match(word)
        if match is not None:
            names.add(match.group(0))
    return names, dollar


#: (1.3.4) A ``$`` expansion as bash or zsh reads it: braced, with zsh's ``(flags)`` (1), a
#: ``#`` / ``!`` / ``+`` flag (2), zsh's ``=`` / ``~`` / ``^`` (3: split, glob, join; the value
#: itself), the name or parameter (4) and the rest up to the closing brace (5); a bare name
#: (7) after zsh's flags (6), with a subscript or modifier zsh reads (8: ``$X[2,-1]``,
#: ``$X:s/a/b/``); or a one-character parameter (10) after zsh's flags (9: ``$=1``). The
#: name and the rest are possessive: a shorter name never lets a failed match succeed, and
#: backtracking into them made an unclosed ``${aaa...`` take seconds.
_RUN_TIME_EXPANSION = re.compile(
    r"\$(?:\{(\([^()]*\))?([#!+]?)([=~^]*)([A-Za-z_]\w*+|[0-9]++|[@*#?$!-])([^{}]*+)\}"
    r"|([=~^#+]*)([A-Za-z_]\w*)(\[[^\]]*\]|:[A-Za-z&])?"
    r"|([=~^]*)([0-9@*#?$!-]))"
)
#: (1.3.4) The name :func:`_expansion_parts` gives an indirect expansion (``${!X}``,
#: ``${!#}``): its value is that of a variable the shell picks at run time.
_INDIRECT = "<indirect>"
#: (1.3.4) The name :func:`_expansion_names_through` gives a value it stopped following at
#: :data:`_MAX_VALUE_DEPTH` (``A=$_; B=$A; C=$B; D=$C; node $D``).
_DEEP = "<deep>"
#: (1.3.4) Parameters that hold a value even when nothing set them.
_ALWAYS_SET = frozenset({"0", "#", "?", "$", "!", "-"})
#: (1.3.4) ``NAME[SUBSCRIPT]=VALUE``: an array element the line gives a value.
_SUBSCRIPTED_ASSIGNMENT = re.compile(r"([A-Za-z_]\w*)\[[^\]]*\]\+?=(.*)", re.DOTALL)
#: (1.3.4) zsh's assignments to the positional parameters: ``1=x``, ``argv=(...)``,
#: ``argv[1]=x``, ``argv+=(...)``.
_POSITIONAL_ASSIGNMENT = re.compile(r"(?:[0-9]+|argv)(?:\[[^\]]*\])?\+?=.*", re.DOTALL)
#: (1.3.4) Builtins that set a variable from their input, with the variables they set
#: when no name is given.
_INPUT_SETTERS = {
    "read": ("REPLY", "reply"),
    "mapfile": ("MAPFILE",),
    "readarray": ("MAPFILE",),
    "sysread": ("REPLY",),
    "vared": (),
    "getln": (),
}


def _expansion_parts(match: re.Match[str]) -> tuple[str, bool]:
    """(1.3.4) The name or parameter a :data:`_RUN_TIME_EXPANSION` match expands (or
    :data:`_INDIRECT`), and whether the shell computes the result from its value (``${X#y}``,
    ``${X:1}``, ``${#X}``, ``${(f)X}``, zsh's ``$X[2,-1]`` and ``$X:s/a/b/``) rather than
    giving the value or a default. zsh's ``=`` / ``~`` / ``^`` give the value itself."""
    zflags, flag, _zsh, braced, rest, bare_flags, bare, after, _flags, special = match.groups()
    if braced is not None:
        if flag == "!":
            return _INDIRECT, True
        operator = rest[1:] if rest.startswith("::=") else rest
        computed = bool(zflags) or flag in ("#", "+")
        return braced, computed or (bool(operator) and _GIVING.fullmatch(operator) is None)
    if bare is not None:
        return bare, bool(after) or "#" in bare_flags or "+" in bare_flags
    return special, False


def _is_positional(name: str) -> bool:
    """(1.3.4) Whether ``name`` is a positional parameter (``1``, ``@``, ``*``); ``0`` is the
    shell's name or a ``-c`` line's first argument, which the shell gives (:data:`_SHELL_SET`)."""
    return name in ("@", "*") or (_ascii_digits(name) and name != "0")


def _holds(word: str, test: Callable[[str], bool]) -> bool:
    """(1.3.4) Whether ``word`` expands a name ``test`` accepts."""
    return any(test(_expansion_parts(m)[0]) for m in _RUN_TIME_EXPANSION.finditer(word))


def _may_be_option(word: str) -> bool:
    """(1.3.4) Whether a word the line hands a variable may read as an option where it is
    expanded: it, or a word it splits into, starts with ``-``, or the shell decides it
    (a ``$`` other than a plain positional or ``$_``, a glob, a brace, a backquote, or
    :data:`_PATTERN_SYNTAX` an option may make a glob: ``set -- '@(-e1)'``). A
    plain positional or ``$_`` (``"$@"``, ``true $_``) is left out here: its value is one of
    the words :class:`_RunTime` asks about too, and it joins them there. A form computed
    from one or given a default (``set -- "${1#a}"``, ``${1:--e1}``) may be a word the line
    never spells, so it counts as the shell deciding it."""

    def drop(match: re.Match[str]) -> str:
        name = _expansion_parts(match)[0]
        whole = match.group(0)
        plain = whole in (f"${name}", f"${{{name}}}")
        return "" if plain and (name == "_" or _is_positional(name)) else whole

    text = _RUN_TIME_EXPANSION.sub(drop, word)
    if any(char in text for char in "$`*?[{") or _PATTERN_SYNTAX.search(text):
        return True
    return any(part.startswith("-") for part in (text, *text.split()))


@dataclass
class _RunTime:
    """(1.3.4) What the shell gives a line's variables when it runs, from words the line
    holds: the names a command sets from them in a way the walk does not read (``printf
    -v``, a nameref, a ``read`` fed by anything but a literal here-string, a loop with no
    ``in``), ``every`` when a command may set any variable that way (``read "$G"``, a
    sourced file), the words ``$_`` may hold (each command's last), and the words ``$1``
    ... may hold (``set --``'s operands, a ``-c`` line's arguments, a function's), None
    when the line hands them words it does not show."""

    names: frozenset[str]
    every: bool
    last_words: list[tuple[int, str]]
    positionals: list[str] | None
    _risky: tuple[bool, bool, Counter[int], Counter[int], Counter[int]] | None = field(
        default=None, repr=False
    )

    def gives(self, name: str, computed: bool, owner: int, *, value: bool, plain: bool) -> bool:
        """Whether the shell may give ``name`` a value from words the line holds that the
        command ``owner`` (its words' ``id``) reads as an option, or, where ``value``, as an
        option's value (any
        word: ``--import "$1"`` loads what it names). A value the system gives (``$PWD``,
        ``$UID``) counts only through a form computed from it (``${PWD/#/-e}``). ``$_`` is
        the last word of a command before, so in a ``plain`` command its own is left
        out (``cd /tmp; node $_ $Y``); elsewhere a loop may run it again. A form computed
        from a value the shell gives (``${_#a}``, ``${1/#/-}``, ``${-/*/-p}``) may be any
        word, so any value it is given counts."""
        if name in (_INDIRECT, _DEEP):
            return True
        positionals_risky, positionals_given, last, last_any, last_positional = self._risks()
        own = owner if plain else None
        anything = value or computed
        if name == "_":  # what the shell gives it is the last word of a command before
            words = last_any if anything else last
            if words.total() > (words[own] if own is not None else 0):
                return True
            if not (positionals_given if anything else positionals_risky):
                return False
            return last_positional.total() > (last_positional[own] if own is not None else 0)
        if _is_positional(name):
            return positionals_given if anything else positionals_risky
        if name in _SHELL_SYSTEM_VALUES or (name in _ALWAYS_SET and name != "0"):
            return computed
        if _shell_gives(name) or name in self.names:
            return True
        return self.every and bool(_NAME_START.fullmatch(name))

    def _risks(self) -> tuple[bool, bool, Counter[int], Counter[int], Counter[int]]:
        """Worked out once per line: whether a positional may read as an option, whether the
        line gives the positionals any word, and per command, whether its last word may
        read as an option, is any word, and expands a positional (``set -- -e1; true
        "$@"; node $_``). A positional that expands ``$_`` is risky when a last word is
        (``true -e1; set -- $_; node $1``)."""
        if self._risky is None:
            last = Counter(owner for owner, word in self.last_words if _may_be_option(word))
            last_any = Counter(owner for owner, _word in self.last_words)
            last_positional = Counter(
                owner for owner, word in self.last_words if _holds(word, _is_positional)
            )
            words = self.positionals
            risky = words is None or any(map(_may_be_option, words))
            if not risky and last.total() and words is not None:
                risky = any(_holds(word, lambda name: name == "_") for word in words)
            given = words is None or bool(words)
            self._risky = (risky, given, last, last_any, last_positional)
        return self._risky


def _expansion_names(word: str) -> list[tuple[str, bool]]:
    """(1.3.4) Each name or parameter ``word`` expands (:func:`_expansion_parts`)."""
    return [_expansion_parts(match) for match in _RUN_TIME_EXPANSION.finditer(word)]


def _given_texts(value: str, giving: re.Match[str] | None) -> list[str]:
    """(1.3.4) What ``${X...}`` makes of a value ``value`` the line gives X, for a plain
    expansion or a :data:`_GIVING` operator: ``:-`` / ``:=`` give their word for an empty
    value, ``:+`` its word for a set one, ``:?`` stops on an empty one (no text)."""
    if giving is None:
        return [value]
    colon, operator, word = giving.groups()
    empty = bool(colon) and value == ""
    if operator in "-=":
        return [word] if empty else [value]
    if operator == "+":
        return [""] if empty else [word]
    return [] if empty else [value]


def _unset_forms(rest: str, computed: bool) -> list[str]:
    """(1.3.4) What ``${X...}`` makes of an X the line does not set: a :data:`_GIVING`
    operator's word or nothing (``:?`` stops: no text), ``:+`` / ``+`` its word too, since
    the environment or the shell may set X (``${?:+-e1}``, ``${1:+-e1}`` after ``set -- x``);
    and for a form computed from the value, nothing or, where its text holds a ``/``, each
    part of it (zsh's ``${X/#/-e1}`` gives ``-e1`` for an unset X; bash's gives nothing)."""
    giving = _GIVING.fullmatch(rest) if rest and not computed else None
    if giving is not None:
        operator, word = giving.group(2), giving.group(3)
        return [word] if operator in "-=" else [] if operator == "?" else [word, ""]
    if computed and "/" in rest:
        return list(dict.fromkeys(["", *re.split(r"(?<!\\)/", rest)]))
    return [""]


def _expansion_texts(
    match: re.Match[str], values: Mapping[str, list[str]], sure: AbstractSet[str]
) -> list[str]:
    """(1.3.4) The texts one expansion may take where the line runs: each value the line
    gives its name, with its operator applied, and, unless the name is surely set there
    (``sure``), what the shell makes of it unset. A parameter that always holds a value, an
    indirect one and a form computed from a value the line gives keep their spelling
    (:meth:`_RunTime.gives` and :func:`_interpreter_values` read them)."""
    name, computed = _expansion_parts(match)
    whole = match.group(0)
    groups = match.groups()
    if name == _INDIRECT or name in _ALWAYS_SET:
        giving = _GIVING.fullmatch(groups[4]) if groups[4] and not computed else None
        if giving is not None and giving.group(2) == "+":
            return [giving.group(3), ""]  # set (``$!`` may not be): its word
        if name == "!" and not computed:
            # (1.3.10) bash leaves `$!` unset before a background job: `python3 $! -m venv`
            rest = groups[4] or ""
            return list(dict.fromkeys([whole, *_unset_forms(rest, computed)]))
        return [whole]
    if (groups[3] is not None and groups[1] in ("#", "+")) or (
        groups[6] is not None and ("#" in groups[5] or "+" in groups[5])
    ):
        return ["0"]  # a length, or zsh's set test: a number
    rest = groups[4] or ""
    rest = rest[1:] if rest.startswith("::=") else rest
    if name in values:
        if computed:
            return [whole]
        giving = _GIVING.fullmatch(rest) if rest else None
        texts = [text for value in values[name] for text in _given_texts(value, giving)]
        if name not in sure:
            texts += _unset_forms(rest, computed)
        return list(dict.fromkeys(texts))
    return _unset_forms(rest, computed)


def _unset_texts(
    word: str, values: Mapping[str, list[str]], sure: AbstractSet[str]
) -> list[str] | None:
    """(1.3.4) ``word`` as the shell may make it where the line runs, every expansion in it
    together (:func:`_expansion_texts`): a name the line gives takes each value and, where
    it is not surely set, is also unset (``X=; node $X$NOPE-e1``, ``X=a; bash -c 'node
    $X-e1'``); any other name is unset (``node $NOPE -e1`` runs ``-e1``). A value that
    expands another is followed, to :data:`_MAX_VALUE_DEPTH`. Leaves out the word as
    written, and gives no text where the shell stops (``${X:?}``). None past
    :data:`_MAX_VARIANTS` texts."""
    texts = [word]
    for _ in range(_MAX_VALUE_DEPTH):
        made: list[str] = []
        for text in texts:
            pieces: list[list[str]] = []
            last = 0
            for match in _RUN_TIME_EXPANSION.finditer(text):
                pieces += [[text[last : match.start()]], _expansion_texts(match, values, sure)]
                last = match.end()
            pieces.append([text[last:]])
            if math.prod(len(piece) for piece in pieces) > _MAX_VARIANTS:
                return None
            for choice in itertools.product(*pieces):
                joined = "".join(choice)
                if joined not in made:
                    made.append(joined)
            if len(made) > _MAX_VARIANTS:
                return None
        if made == texts:
            break
        texts = made
    return [text for text in texts if text != word]


def _spelled_by_shell(grammar: _Grammar, word: str) -> bool:
    """(1.3.4) Whether the shell decides which options ``word`` names: a ``$`` in a long
    option's name (``--$X``) or where the interpreter reads option letters (``-$X``,
    ``-l$X``); a ``$`` in a value (``-I$DIR``, ``--require=$M``) is a value."""
    if word.startswith("--"):
        return "$" in grammar.long_name(word)
    return word.startswith("-") and grammar.given_letters(word)


def _run_time_places(
    grammar: _Grammar,
    args: list[str],
    values: Mapping[str, list[str]],
    sure: AbstractSet[str],
    modules: list[tuple[int, str | None]] | None = None,
) -> tuple[set[int], set[int]]:
    """(1.3.4) Where in an interpreter's ``args`` a ``$`` word may stand for an option, and
    where for an option's value: read with its grammar from the start. A ``$`` word may be
    gone, one option, or an option and its value, so the two words after it are read as
    either (``X=-r; node $X mod $1``); each text it may take (:func:`_unset_texts`) that is
    an option taking the next word makes a ``$`` word there a value. An option that takes
    the next word is also read with that word gone. (1.3.10) Each option as written that
    names a module is added to ``modules``: the index after it, and the module's name when
    the option holds it (``-mrunpy``)."""
    reach = {0}
    options: set[int] = set()
    valued: set[int] = set()
    for index, word in enumerate(args):
        if index not in reach:
            continue
        candidates = [word]
        if "$" in word:
            options.add(index)
            reach.update((index + 1, index + 2))
            texts = _unset_texts(word, values, sure)
            if texts is None:  # more texts than the policy reads: every later word
                reach.update(range(index, len(args)))
                valued.update(i for i in range(index + 1, len(args)) if "$" in args[i])
                continue
            candidates += [part for text in texts for part in (text, *text.split()[-1:])]
        after = args[index + 1] if index + 1 < len(args) else ""
        for text in dict.fromkeys(candidates):
            if text in ("-", "--") or not text.startswith("-"):
                continue
            taken: tuple[int, ...]
            if text.startswith("--"):
                name = grammar.long_name(text)
                if "=" in text or name in grammar.long_flags:
                    taken = (1,)
                elif name in grammar.long_values or name in grammar.programs:
                    taken = (2,)
                else:
                    taken = (1, 2)
            else:
                cluster = grammar.cluster(text, after)
                if cluster.module and text == word and modules is not None and grammar.module:
                    attached = word[word.index(grammar.module, 1) + 1 :]
                    modules.append((index + 1, attached or None))
                if cluster.inline or cluster.module:
                    continue
                taken = (cluster.words,)
            for words in taken:
                reach.add(index + words)
                if words == 2 and "$" in after:
                    valued.add(index + 1)
                    reach.add(index + 3)
    return options, valued


#: (1.3.10) What :func:`_marker_among_options` reads an xargs marker as: a ``$`` word.
_MARKER_WORD = "${_AIRLOCK_XARGS_INPUT}"


def _marker_among_options(reader: _Interpreter, argv: list[str], marker: str) -> bool:
    """(1.3.10) Whether the text ``xargs -I`` puts its input in place of stands where an
    interpreter reads an option or its value, or names the module Python runs
    (``echo -e1 | xargs -I@ node @``): the input decides it, as a value ``read`` gives
    does (``read X; node $X``)."""
    grammar = reader.grammar
    if grammar is None or not any(marker in word for word in argv[1:]):
        return False
    args = [word.replace(marker, _MARKER_WORD) for word in argv[1:]]
    modules: list[tuple[int, str | None]] = []
    options, valued = _run_time_places(grammar, args, {}, frozenset(), modules)
    named: set[int] = set()
    for start, name in modules:
        named |= _module_places(args, start, name)
    return any(marker in argv[1 + index] for index in options | valued | named)


def _module_places(
    args: list[str], start: int, name: str | None = None, depth: int = 0
) -> set[int]:
    """(1.3.10) Where in a Python's ``args`` a ``$`` word may change which module runs or
    what runs it, from ``start``: the module's name (``name`` when its option holds it,
    then the words from ``start`` are the module's; else ``args[start]``), and where it is
    ``runpy``, a profiler or ``trace``, the words that name the module or script it runs. A ``$`` word there may be gone, a module or
    an option (``python3 -m runpy $NOPE timeit CODE``), so every ``$`` word after it is
    read too."""
    if depth > _MAX_DEPTH:
        return set()
    if name is None:
        if start >= len(args):
            return set()
        name, start = args[start], start + 1
        if "$" in name:
            start -= 1
    later = {index for index in range(start, len(args)) if "$" in args[index]}
    module = name.removesuffix(".__main__")
    if "$" in module or module in _PYTHON_PROFILERS or module == "trace":
        return later
    if module == "runpy":
        return _module_places(args, start, None, depth + 1)
    return set()


def _may_run_code(
    grammar: _Grammar, argv: list[str], places: list[tuple[int, list[list[str]]]]
) -> bool:
    """(1.3.4) Whether a word from the first place on, as written or in a form a place may
    take, reads as inline code with a word that may follow it: a later word up to the first
    that cannot be gone, at most ``2 * _MAX_VARIANTS`` words on (past them, True)."""
    forms = dict(places)
    positions: list[tuple[list[str], bool]] = []
    for index in range(places[0][0], len(argv)):
        taken = forms.get(index, [])
        words = [argv[index], *(word for form in taken for word in form)]
        positions.append((words, any(not form for form in taken)))
    for position, (words, _gone) in enumerate(positions):
        if not any(word.startswith("-") for word in words):
            continue
        followers = [""]
        for later, (later_words, later_gone) in enumerate(positions[position + 1 :]):
            if later >= 2 * _MAX_VARIANTS:
                return True
            followers += later_words
            if not later_gone:
                break
        for word in words:
            if word.startswith("-") and any(grammar.inline_option([word, f]) for f in followers):
                return True
    return False


def _may_run_module(
    grammar: _Grammar, argv: list[str], places: list[tuple[int, list[list[str]]]]
) -> bool:
    """(1.3.10) Whether a word, as written or in a form a place may take, reads as the
    option that runs a module (``python3 $A $B $C $D -m venv x``), one written before the
    places too: they then name what runpy, a profiler or trace runs (``python3 -m trace $A
    $B $C $D --module timeit CODE``)."""
    if grammar.module is None:
        return False
    forms = dict(places)
    for index in range(1, len(argv)):
        for word in [argv[index], *(word for form in forms.get(index, []) for word in form)]:
            if word.startswith("-") and not word.startswith("--") and grammar.cluster(word).module:
                return True
    return False


def _read_unset(
    reader: _Interpreter,
    grammar: _Grammar,
    argv: list[str],
    indexes: list[int],
    values: Mapping[str, list[str]],
    sure: AbstractSet[str],
    stdin_fed: bool,
) -> list[_ModuleReading]:
    """(1.3.4) Read an interpreter's words again with each ``$`` word that may stand for an
    option or its value in every text the shell may make of it (:func:`_unset_texts`),
    whole and split, every such word together, and refuse inline code, and a program read
    from stdin where the line feeds stdin (``node $NOPE <<< CODE``). A line with more than
    :data:`_MAX_VARIANTS` readings is refused when one of its words could run code or the
    line feeds stdin, and one with a word of more texts than the policy reads, always.
    Since 1.3.10 any other refusal a reading meets (modules nested past the limit) refuses
    the line, as it refuses the line written that way; a ``-m`` naming no module, where
    Python runs nothing, does not (:class:`_NamesNoModule`). Since 1.3.10 too a line past
    :data:`_MAX_VARIANTS` readings is refused where one may run a module
    (:func:`_may_run_module`), and each reading that runs one is returned with the commands
    it runs, for :meth:`_Walk._walk_readings` to walk where the interpreter sits."""
    places: list[tuple[int, list[list[str]]]] = []
    readings = 1
    for index in indexes:
        word = argv[index + 1]
        texts = _unset_texts(word, values, sure)
        if texts is None:
            raise _Unanalyzable(f"a word of {_program(argv[0])} takes more texts than it reads")
        forms: list[list[str]] = []
        for text in texts:
            for words in ([text], text.split()):
                if words != [word] and words not in forms:
                    forms.append(words)
        if forms:
            places.append((index + 1, forms))
            readings = min(readings * (1 + len(forms)), _MAX_VARIANTS + 1)
    found: list[_ModuleReading] = []
    if not places:
        return found
    if readings > _MAX_VARIANTS:
        if (
            stdin_fed
            or _may_run_code(grammar, argv, places)
            or _may_run_module(grammar, argv, places)
        ):
            raise _Unanalyzable("its words take more readings than the policy reads")
        return found
    for chosen in itertools.product(*([None, *forms] for _, forms in places)):
        if all(choice is None for choice in chosen):
            continue  # the words as written: the walk's own reading
        words = list(argv)
        for (index, _), replacement in sorted(
            zip(places, chosen, strict=True), key=lambda pair: -pair[0][0]
        ):
            if replacement is not None:
                words[index : index + 1] = replacement
        # (1.3.10) a launcher's pick the shell gives (`py $NOPE-3.12 -c 1`) is no option of
        # the Python it starts; a listing starts none
        launched = _launcher_words(words)
        if launched is None:
            continue
        words = launched
        try:
            inner = reader(words)
        except _ReadsStdin:
            if stdin_fed:
                raise
            # (1.3.10) a program read from stdin the line does not feed runs nothing, but
            # what comes first still runs: the module a console follows (`-i -m MOD`), and
            # the output a profiler or trace writes (`-m cProfile -o FILE /dev/stdin`)
            inner = reader.without_console(words)
            if inner or _python_module_writes(words, True):
                found.append(_ModuleReading(words, inner))
            continue
        except _NamesNoModule:
            continue  # Python stops at a `-m` that names no module: this reading runs nothing
        if inner:
            found.append(_ModuleReading(words, inner))
    return found


#: (1.3.4) A run of name characters that may start a variable's name: one
#: :func:`_with_values` may look up starts right after ``$``, ``{``, ``#`` or ``!``.
_NAME_RUN = re.compile(r"(?<!\w)[A-Za-z_]\w*")


def _reachable_values(
    words: Iterable[str], values: Mapping[str, list[str]], order: Mapping[str, int]
) -> dict[str, list[str]]:
    """(1.3.4) The part of ``values`` reading ``words`` may look up, in ``values``' own
    order (``order``): every name a run of name characters in them starts with
    (:func:`_expansion_values` reads each set prefix of ``$NAME``), the variables ``~``
    stands for, and the same in each value reached. Every lookup the whole mapping answers
    this part answers alike; handing each interpreter the whole mapping cost
    O(interpreters x names) per ``$`` word."""
    longest = max(map(len, values), default=0)
    reached = {name for name in _TILDE_VARIABLES.values() if name in values}
    queue = [*words, *(value for name in reached for value in values[name])]
    while queue:
        for match in _NAME_RUN.finditer(queue.pop()):
            run = match.group(0)
            for end in range(1, min(len(run), longest) + 1):
                name = run[:end]
                if name in values and name not in reached:
                    reached.add(name)
                    queue += values[name]
    return {name: values[name] for name in sorted(reached, key=order.__getitem__)}


class _SureNames(AbstractSet[str]):
    """(1.3.4) The names among ``names`` a walk surely sets before ``at``
    (:meth:`_Walk.sure_of`, :meth:`_Walk.read_sure_of`), each worked out when first asked:
    building the whole set for every interpreter took O(interpreters x names)."""

    def __init__(self, walk: _Walk, names: Mapping[str, object], at: tuple[int, ...] | None):
        self._walk, self._names, self._at = walk, names, at
        self._known: dict[str, bool] = {}

    def __contains__(self, name: object) -> bool:
        if not isinstance(name, str) or name not in self._names:
            return False
        known = self._known.get(name)
        if known is None:
            walk, at = self._walk, self._at
            known = self._known[name] = walk.sure_of(name, at) or walk.read_sure_of(name, at)
        return known

    def __iter__(self) -> Iterator[str]:
        return (name for name in self._names if name in self)

    def __len__(self) -> int:
        return sum(1 for _ in self)


def _refuse_run_time_options(
    reader: _Interpreter,
    argv: list[str],
    values: Mapping[str, list[str]],
    run_time: _RunTime,
    *,
    owner: int,
    sure: AbstractSet[str],
    plain: bool,
    stdin_fed: bool,
) -> list[_ModuleReading]:
    """(1.3.4) Refuse an interpreter's ``$`` word where it may read an option or an
    option's value, when the shell spells the option there (``node -$X``), computes the
    word from a value the line gives (zsh's ``$X[2,-1]``) or gives the value from words the
    line holds (``true -e1; node $_``, ``set -- -e1; node $1``, ``read X <<EOF``), and read
    the line again in every text its words may take (:func:`_read_unset`). A word that
    starts with ``-`` and holds a ``$`` past its option name is a value (``--import=$1``).
    Raises :class:`_InlineCode` where the option the shell spells or a text a word takes
    may be inline code, and :class:`_Unanalyzable` where the value the shell gives is not
    read. Returns what :func:`_read_unset` does."""
    grammar = reader.grammar
    if grammar is None:
        return []
    args = argv[1:]
    modules: list[tuple[int, str | None]] = []
    options, valued = _run_time_places(grammar, args, values, sure, modules)
    # (1.3.10) the words that name the module Python runs, and what runpy, a profiler or
    # trace runs (`python3 -m $A tarfile`, `python3 -m runpy $NOPE timeit CODE`)
    named: set[int] = set()
    for start, name in modules:
        named |= _module_places(args, start, name)
    named -= options | valued
    program = _program(argv[0])
    for index in sorted(options | valued | named):
        word = args[index]
        what = f"a word naming what {program} runs" if index in named else f"an option of {program}"
        if index in options and _spelled_by_shell(grammar, word):
            raise _InlineCode(f"the shell spells the options {program} reads")
        if "${" in _RUN_TIME_EXPANSION.sub("", word):  # zsh's `${:-x}`, `${${X}:-x}`
            raise _Unanalyzable(f"{what} takes an expansion it does not read")
        value = index in valued or index in named or word.startswith("-")
        for name, computed in _expansion_names_through(word, values):
            if computed and name in values:
                raise _Unanalyzable(f"{what} takes a value the shell computes")
            if run_time.gives(name, computed, owner, value=value, plain=plain):
                raise _Unanalyzable(f"{what} takes a value the shell gives it")
    indexes = sorted(options | valued | named)
    return _read_unset(reader, grammar, argv, indexes, values, sure, stdin_fed)


def _expansion_names_through(word: str, values: Mapping[str, list[str]]) -> list[tuple[str, bool]]:
    """(1.3.4) :func:`_expansion_names` of ``word``, and of each value the line gives a
    name it expands, to :data:`_MAX_VALUE_DEPTH` (``true -e1; X=$_; node $X``): a value
    that expands what the shell gives is given by the shell too. A value past that depth
    that expands another is :data:`_DEEP`, which the shell is taken to give."""
    found: list[tuple[str, bool]] = []
    seen: set[str] = set()
    work = [(word, False, 0)]
    while work:
        text, computed, depth = work.pop()
        for name, inner in _expansion_names(text):
            found.append((name, computed or inner))
            if name in seen:
                continue
            if depth >= _MAX_VALUE_DEPTH:
                if any("$" in value for value in values.get(name, [])):
                    found.append((_DEEP, True))
                continue
            seen.add(name)
            work += [(value, computed or inner, depth + 1) for value in values.get(name, [])]
    return found


def _positional_words(program: str, rest: list[str]) -> list[str]:
    """(1.3.4) The words a command hands ``$1`` ...: ``set``'s operands (``set -- -e1``,
    ``set x``), or the words after a shell's ``-c`` line (``sh -c 'node $1' x -e1``),
    which become that line's ``$0``, ``$1`` ..."""
    if program == "set":
        return rest[_shell_operand_index(rest, 0) :]
    if _is_shell(program):
        for index, word in enumerate(rest):
            if word.startswith("-") and not word.startswith("--") and "c" in word[1:]:
                return rest[index + 2 :]
    return []


def _loop_names(segment: list[str]) -> tuple[list[str], list[str] | None]:
    """(1.3.4) The variables a ``for`` / ``select`` / zsh ``foreach`` loop sets (zsh's ``for
    a b in ...`` sets two), and the words it takes them from: None when the segment does
    not show them (``for f; do``, which takes the positionals, zsh's ``for f (words)``)."""
    if not segment or segment[0] not in ("for", "select", "foreach"):
        return [], None
    names: list[str] = []
    index = 1
    while index < len(segment) and segment[index] != "in" and _NAME_START.fullmatch(segment[index]):
        names.append(segment[index])
        index += 1
    if names and index < len(segment) and segment[index] == "in":
        return names, segment[index + 1 :]
    return names, None


def _read_forms(text: str, cut: _ReadCut | None = None) -> list[str]:
    """(1.3.4) The values ``read`` and ``mapfile`` may take from a here-string ``text``: the
    whole text, each line and each word, each also with its backslashes taken as ``read``
    without ``-r`` takes them (``read X <<< '\\-e1'`` sets ``-e1``); and with ``cut``
    (:func:`_read_cut`), the text up to a ``-d`` delimiter (``mapfile``: each piece, with
    and without it) and its first ``-n`` / ``-N`` / ``-s`` characters, read the same way."""
    texts = [text, _without_backslashes(text)]
    if cut is not None:
        for delim in cut.delims:
            pieces = [t.split(delim) if cut.every_piece else t.split(delim, 1)[:1] for t in texts]
            texts += [
                form for found in pieces for piece in found for form in (piece, piece + delim)
            ]
        texts += [t[:count] for t in texts for count in cut.counts]
    forms = [form for t in dict.fromkeys(texts) for form in (t, *t.splitlines(), *t.split())]
    forms += [_without_backslashes(form) for form in forms]
    return list(dict.fromkeys(forms))


def _without_backslashes(text: str) -> str:
    """``text`` with its backslashes taken as ``read`` without ``-r`` takes them."""
    return re.sub(r"\\(.)", r"\1", text, flags=re.DOTALL).removesuffix("\\")


@dataclass(frozen=True)
class _ReadCut:
    """(1.3.4) How an input setter's options cut the text it takes (:func:`_read_cut`): at
    the first of each delimiter (``-d``; every piece for ``mapfile``), and to a count of
    characters (``read -n`` / ``-N``, ``sysread -s``)."""

    delims: tuple[str, ...] = ()
    counts: tuple[int, ...] = ()
    every_piece: bool = False


#: (1.3.4) Each input setter's options, read as bash's getopt reads them (in a cluster, the
#: rest of the word or the next one a value): every letter it takes, the letters that take
#: a value, and those after which the variable is not the text of the here-string
#: (``-u FD`` reads another descriptor; zsh's ``-p`` a coprocess, ``-z`` the buffer stack,
#: ``-k`` / ``-q`` the terminal, ``-c`` / ``-l`` completion, and ``-e`` / ``-E`` assign
#: nothing; bash's ``-p`` is a prompt, but zsh's reads a coprocess; sysread's ``-i`` reads
#: and ``-o`` writes another descriptor).
_READ_OPTIONS: dict[str, tuple[frozenset[str], frozenset[str], frozenset[str]]] = {
    "read": (frozenset("adeinNprstuzkqclAE"), frozenset("adinNptu"), frozenset("upzkqcleE")),
    **dict.fromkeys(
        ("mapfile", "readarray"), (frozenset("dnOsuCct"), frozenset("dnOsuCc"), frozenset("u"))
    ),
    "sysread": (frozenset("ciost"), frozenset("ciost"), frozenset("io")),
}
#: (1.3.4) The options that cut the text an input setter takes: a delimiter, a count.
_READ_CUTTING = {"read": ("d", "nN"), "mapfile": ("d", ""), "readarray": ("d", "")}
_READ_CUTTING["sysread"] = ("", "s")


def _read_cut(program: str, args: list[str]) -> _ReadCut | None:
    """(1.3.4) How ``program``'s options ``args`` cut a here-string's text, or None where
    its variables are not that text read whole or cut: an option that reads elsewhere or
    assigns nothing, one it does not take, a ``$`` or backquote in a value, or a count
    that is not digits. ``vared`` and ``getln`` read the terminal and the buffer stack."""
    table = _READ_OPTIONS.get(program)
    if table is None:
        return None
    letters, valued, elsewhere = table
    delim_letters, count_letters = _READ_CUTTING[program]
    delims: list[str] = []
    counts: dict[str, int] = {}  # the last count each letter gives, as bash takes it
    index = 0
    while index < len(args):
        word = args[index]
        if word == "--" or not word.startswith("-") or word == "-":
            break
        for position in range(1, len(word)):
            letter = word[position]
            if letter not in letters or letter in elsewhere:
                return None
            if letter not in valued:
                continue
            value = word[position + 1 :]
            if not value:
                index += 1
                value = args[index] if index < len(args) else ""
            if any(char in value for char in "$`"):
                return None
            if letter in delim_letters:
                # the last one counts; its first character, and an empty one is NUL
                delims = [value[0]] if value else []
            if letter in count_letters:
                if not _ascii_digits(value):
                    return None
                counts[letter] = int(value)
            break
        index += 1
    return _ReadCut(tuple(delims), tuple(counts.values()), every_piece=program != "read")


def _versioned(program: str, stems: tuple[str, ...]) -> str | None:
    """The stem ``program`` is, or is with a version after it (``python3.12``,
    ``perl5.34``, ``ruby3.3``), or None."""
    for stem in stems:
        if program.startswith(stem):
            version = program[len(stem) :].replace(".", "")
            if version == "" or (version.isascii() and version.isdigit()):
                return stem
    return None


def _is_python(program: str) -> bool:
    """Whether ``program`` names a Python: ``python``, a versioned one (``python3.12``), and
    (1.3.3) PyPy (``pypy``, ``pypy3``, ``pypy3.11``), which reads CPython's options."""
    return _versioned(program, ("python", "pypy")) is not None


def _wrapper(program: str) -> _Wrapper | None:
    if program in _SHELLS:
        return _shell
    if _is_python(program):
        return _PYTHON
    # (1.3.3) a versioned perl, ruby or node (`perl5.34`, `ruby3.3`) reads its own options
    stem = _versioned(program, ("perl", "ruby", "node"))
    return _WRAPPERS.get(stem if stem is not None else program)


def _named_interpreter(word: str) -> _Interpreter | None:
    """(1.3.10) The interpreter a program word names by a path :func:`_program` keeps
    whole (``./venv/bin/python``), read by its file's name, or a Python named in any
    spelling ``_python_name`` folds (``python3.13t``, ``PYTHON3``, ``python.exe``,
    ``C:\\Python312\\python.exe``, ``python3-dbg``, the launcher ``py``); None for any other
    word. :meth:`_Walk.command` reads it as that interpreter (the launcher's words through
    ``_launcher_words``), but it stays no wrapper: a rule for ``python`` admits no such
    program, and an allow rule reads its command as written."""
    if _python_name(word) is not None:
        return _PYTHON
    _directory, slash, name = word.rpartition("/")
    reader = _wrapper(name) if slash and name else None
    return reader if isinstance(reader, _Interpreter) else None


def _interpreter_named(word: str) -> _Wrapper | None:
    """(1.3.10) The reader of a program word as the writers' table names it
    (:func:`_writer_name`), or the interpreter :func:`_named_interpreter` reads it as."""
    return _wrapper(_writer_name(word)) or _named_interpreter(word)


def _runs_inline_code(argv: list[str]) -> bool:
    """(1.3.10) Whether the interpreter ``argv`` starts runs inline code by its own words
    (``python3 -c``, ``.venv/bin/python -c``, ``py -3 -c``, ``python3 -m timeit``), named by
    its name or as :func:`_named_interpreter` reads it: the install readers keep the
    reading of such a server, which names nothing. Inline code a command it starts runs
    (``python3 -m runpy sh -c 'npx x; node -e 1'``) is no such thing."""
    reader = _wrapper(_program(argv[0])) if argv else None
    if reader is None and argv:
        reader = _named_interpreter(argv[0])
    words = _launcher_words(argv)
    if not isinstance(reader, _Interpreter) or not words:
        return False
    try:
        reader(words)
    except _InlineCode:
        return True
    except _Unanalyzable:
        return False
    return False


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
    index, launched = _git_globals(argv, 0)
    return [argv[0], *argv[index:]], launched


def _git_globals(
    argv: list[str], start: int, ends: dict[int, int] | None = None
) -> tuple[int, list[Inner]]:
    """Where the words after the global options of the ``git`` at ``argv[start]`` begin,
    and the commands its ``-c`` keys run (1.2.1: read in place, so a rule matched at every
    word of a long line no longer copies the rest of the line at each). ``ends`` remembers,
    per option word, where its run ends: a reading from an option already passed stops
    there (``git -C git -C git ...`` read the rest of the line from every ``git``)."""
    launched: list[Inner] = []
    index = start + 1
    passed: list[int] = []
    while index < len(argv) and argv[index].startswith("-"):
        if ends is not None and index in ends:
            index = ends[index]
            break
        passed.append(index)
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
    if ends is not None:
        ends.update(dict.fromkeys(passed, index))
    return index, launched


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
    word: str, names: tuple[str, ...], exact: tuple[str, ...] = (), shortest: int = 2
) -> tuple[str, str | None] | None:
    """The option in ``names`` a ``--NAME[=VALUE]`` word spells, and its attached value.

    GNU tar and zip take any unambiguous abbreviation of a long option, so a prefix of two
    letters or more is read as the option: an ambiguous one makes the program stop rather
    than run anything. A word that is exactly another option's name (``exact``: tar's
    ``--checkpoint``) is that option. ``shortest`` (1.3.1) is the shortest prefix read: the
    readers added in 1.3.1 pass 1, as getopt takes ``--o`` when only one option starts so.
    """
    name, eq, value = word[2:].partition("=")
    if not word.startswith("--") or len(name) < shortest or name in exact:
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
    shortest: int = 2,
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
            long = _long_option(word, (*names, *optional_names), exact, shortest)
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
    write, each as ``(option, target)`` for the redirect check; ``filled`` (1.3.3), the
    directories the command's writes may land in that no word of it names (a sandbox's
    bind source, its private home), read as a writer's destination is."""

    launched: list[Inner] = field(default_factory=list)
    writes: list[tuple[str, str]] = field(default_factory=list)
    filled: list[tuple[str, str]] = field(default_factory=list)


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


def _tree(argv: list[str]) -> _Found:
    """The file ``tree -o FILE`` (``--output``, attached ``-oFILE``, or ``o`` in a cluster)
    writes its listing to (peggco/pegg#210): judged as a ``>`` target. A value the cluster
    leaves to the next word is that word."""
    writes: list[tuple[str, str]] = []
    words = argv[1:]
    for index, word in enumerate(words):
        following = words[index + 1] if index + 1 < len(words) else ""
        name, eq, value = word.partition("=")
        if word == "--":
            break
        if name == "--output":
            writes.append(("--output", value if eq else following))
        elif word.startswith("-") and not word.startswith("--") and "o" in word[1:]:
            writes.append(("-o", word[word.index("o", 1) + 1 :] or following))
    return _Found([], [(option, target or "$") for option, target in writes])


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
#: A signal ``trap`` takes alone (``trap INT`` resets it), never a line to run.
_SIGNAL_SPEC = re.compile(r"(?:SIG)?[A-Za-z]+[0-9]*|[0-9]+", re.ASCII)


def _other_shell(argv: list[str]) -> list[Inner]:
    """What a shell of :data:`_OTHER_SHELLS` (or a versioned name) runs (1.2.1): the line
    after ``-c`` and the operand it runs after options that follow ``-c``, read as
    :func:`_shell` reads them; it refuses what :func:`_shell` refuses (a program read from
    stdin, a long option it does not know). A script file gives nothing: the shell is
    judged as itself, and held as ``sh FILE`` is (:attr:`_Walk.scripts`)."""
    found: list[Inner] = list(_shell(argv))
    operand = _shell_operand_line(argv)
    if operand is not None and operand not in found:
        found.append(operand)
    return found


#: The time program's options (GNU's and BSD's), 1.2.1.
_TIME = _simple(
    ("-f", "--format", "-o", "--output"),
    _words("-a --append -p --portability -q --quiet -v --verbose -V --version -l -h --help"),
)


def _time(argv: list[str]) -> list[Inner]:
    """The command the time program runs (``/usr/bin/time``, 1.2.1), walked beside it:
    until then an allow rule for ``time`` admitted the command it timed."""
    return list(_TIME(argv))


def _mapfile(argv: list[str]) -> list[Inner]:
    """The callback ``mapfile -C TEXT`` / ``readarray -C TEXT`` evaluates (1.2.1): shell
    text, walked as a line. Options are read as bash's getopt reads them (1.3.4): in a
    cluster (``-tC TEXT``), and past one that takes a value (``-d -C`` sets the delimiter).
    Every ``-C`` is walked, and the word 1.3.3 read as the callback (the first one starting
    ``-C`` before an operand) too."""
    words = argv[1:]
    found: list[Inner] = []
    for index, word in enumerate(words):
        if word == "--" or not word.startswith("-"):
            break
        if word.startswith("-C"):
            found.append(word[2:] or (words[index + 1] if index + 1 < len(words) else ""))
            break
    index = 0
    while index < len(words):
        word = words[index]
        if word == "--" or not word.startswith("-") or word == "-":
            break
        for position in range(1, len(word)):
            if word[position] in _MAPFILE_VALUED:
                value = word[position + 1 :]
                if not value:
                    index += 1
                    value = words[index] if index < len(words) else ""
                if word[position] == "C" and value not in found:
                    found.append(value)
                break
        index += 1
    return found


#: (1.3.4) bash's mapfile options that take a value.
_MAPFILE_VALUED = frozenset("dnOsuCc")


def _sg(argv: list[str]) -> list[Inner]:
    """The command ``sg [-] GROUP [-c] COMMAND`` hands ``/bin/sh -c`` (1.2.1): until then
    it met only the substitution check. With no command sg opens a shell
    (:func:`_opens_a_shell`)."""
    words = argv[1:]
    if words and words[0] == "-":
        words = words[1:]
    words = words[1:]  # the group
    if words and words[0] == "-c":
        words = words[1:]
    return [" ".join(words)] if words else []


def _eval(argv: list[str]) -> list[Inner]:
    """The line ``eval`` runs (1.2.1): its arguments joined with spaces, a leading ``--``
    skipped, as bash reads them. Until then the line met only the substitution check and
    the read check, so ``eval 'rm -rf ~'`` met no deny rule and an allow rule for ``eval``
    admitted whatever it ran."""
    words = argv[1:]
    if words and words[0] == "--":
        words = words[1:]
    return [" ".join(words)] if words else []


def _trap(argv: list[str]) -> list[Inner]:
    """The line ``trap ACTION SIGNAL...`` sets to run (1.2.1): the first operand when a
    signal follows it, or when it is the only one and reads as no signal. ``-l``, ``-p``
    and ``-P`` print, and an action of ``-`` or ``""`` resets or ignores."""
    words = argv[1:]
    while words and words[0].startswith("-") and len(words[0]) > 1 and words[0] != "--":
        if set(words[0][1:]) & set("lpP"):
            return []
        words = words[1:]
    if words and words[0] == "--":
        words = words[1:]
    if not words or words[0] in ("-", ""):
        return []
    if len(words) == 1 and _SIGNAL_SPEC.fullmatch(words[0]):
        return []
    return [words[0]]


def _alias(argv: list[str]) -> list[Inner]:
    """The text each ``alias NAME=VALUE`` defines (1.2.1), judged as a line: it runs where
    the name is used, which the policy does not follow."""
    return [
        value
        for word in argv[1:]
        for name, eq, value in [word.partition("=")]
        if eq and name and not word.startswith("-") and value.strip()
    ]


#: The readers 1.2.1 added: what they walk is text main never walked (:meth:`_Walk.command`).
_NEW_READERS = frozenset(
    {"eval", "trap", "alias", "sg", "time", "toybox", "gfind", "gxargs", "xargs"}
    | {"mapfile", "readarray"}
)

#: Programs whose text 1.2.1 walks as a line beside them (with the other shells,
#: :data:`_OTHER_SHELLS`): their own words keep the reading they had before.
_WALKED_BESIDE = frozenset({"eval", "trap", "alias", "sg", "mapfile", "readarray"})

# ------------------------------------------- options that start a program (1.3.1)
#
# Kiro CLI's CVE-2026-152905 is the class: a user who trusts a program also trusts every
# program its options start. Each reader returns what an option runs, as a line (the
# program runs it with ``sh -c``) or an argv (it execs the value), judged by its own rules.


def _as_program(value: str) -> list[Inner]:
    """A program an option names, which the tool execs as one path: judged as that argv
    and, since a path with spaces is rare and reading more only adds refusals, as a line
    too, so ``'rm -rf /tmp/x'`` meets the rm rule (1.3.1). An empty value runs nothing."""
    return [[value], value] if value.strip() else []


def _sort(argv: list[str]) -> list[Inner]:
    """The program GNU sort's ``--compress-program`` names (1.3.1): sort execs it to
    compress temporary files and again, with ``-d``, to read them back."""
    found, _ = _read_options(argv[1:], "kotST", ("compress-program",), shortest=1)
    return [
        item
        for option, value in found
        if option == "compress-program"
        for item in _as_program(value)
    ]


def _install(argv: list[str]) -> list[Inner]:
    """The program GNU install's ``--strip-program`` names (1.3.2): install runs it on each
    file it installs with ``-s``. ``--strip`` is its own option, never a prefix of this
    one; BSD install reads ``STRIPBIN`` instead (:data:`_FOLLOWED_ENV_VARS`)."""
    found, _ = _read_options(argv[1:], "gmoSt", ("strip-program",), exact=("strip",), shortest=1)
    return [
        item for option, value in found if option == "strip-program" for item in _as_program(value)
    ]


def _commands_of(line: Inner) -> list[list[str]]:
    """Every command ``line`` (a line or an argv) runs as the walk reads it
    (:attr:`_Walk.everything`), and (1.3.11) as each shell reads a line once it deletes
    its backslash-newlines.

    Raises:
        _Unanalyzable: What :meth:`_Walk.of` raises on either text.
    """
    readings = [_Walk.of(line)]
    if _bash_differs(readings):
        readings.append(_Walk.of(line, joined=_JOINED_BASH))
    if _dash_differs(readings):
        with contextlib.suppress(_EmptyLine):  # dash's text running nothing adds nothing
            readings.append(_Walk.of(line, joined=_JOINED_DASH))
    return [argv for reading in readings for argv in reading.everything]


def _split(argv: list[str]) -> list[Inner]:
    """The command GNU split's ``--filter`` runs for each piece, a line: split hands it to
    ``$SHELL -c`` with the piece on stdin (1.3.1), so a filter that is a tool reading its
    commands from stdin (``--filter=sqlite3``) is refused, as one on a pipe is."""
    found, _ = _read_options(argv[1:], "abClnt", ("filter",), shortest=1)
    lines: list[Inner] = [value for option, value in found if option == "filter"]
    for line in lines:
        try:
            filtered = _commands_of(line)
        except (_Unanalyzable, ValueError, TypeError, RecursionError):
            continue  # the line itself is judged, and refused, where it is walked
        if any(argv and _reads_tool_commands(argv) for argv in filtered):
            raise _Unanalyzable("its --filter runs a tool that reads its commands from stdin")
    return lines


def _diff_program(argv: list[str]) -> list[Inner]:
    """The program sdiff's or diff3's ``--diff-program`` names (1.3.1): each execs it."""
    letters = "L" if _program(argv[0]).endswith("diff3") else "Iow"
    found, _ = _read_options(argv[1:], letters, ("diff-program",), shortest=1)
    return [
        item for option, value in found if option == "diff-program" for item in _as_program(value)
    ]


def _cpio(argv: list[str]) -> list[Inner]:
    """The remote shell GNU cpio's ``--rsh-command`` names for a ``host:file`` archive
    (1.3.1), read as tar's is."""
    found, _ = _read_options(argv[1:], "CDEFHIMORW", ("rsh-command",), shortest=1)
    return [
        item for option, value in found if option == "rsh-command" for item in _as_program(value)
    ]


#: dpkg's options that hand a command to ``sh -c`` (1.3.1): before and after it runs, and
#: the logger it feeds its status to.
_DPKG_COMMANDS = ("pre-invoke", "post-invoke", "status-logger")


def _dpkg(argv: list[str]) -> list[Inner]:
    """The commands dpkg's ``--pre-invoke``, ``--post-invoke`` and ``--status-logger`` run,
    each a line (1.3.1). ``--status`` is dpkg's own action, never ``--status-logger``."""
    found, _ = _read_options(argv[1:], "", _DPKG_COMMANDS, exact=("status",), shortest=1)
    return [value for option, value in found if option in _DPKG_COMMANDS]


#: apt's settings that hand a command to ``sh -c`` (1.3.1), read as apt reads a key: any
#: case, and ``KEY::`` (append to the list) or ``KEY::N`` meaning the same list.
_APT_COMMAND_KEYS = tuple(
    key.casefold()
    for key in (
        *("APT::Update::Pre-Invoke", "APT::Update::Post-Invoke"),
        *("APT::Update::Post-Invoke-Success", "DPkg::Pre-Invoke", "DPkg::Post-Invoke"),
        *("DPkg::Post-Invoke-Success", "DPkg::Pre-Install-Pkgs"),
    )
)


def _apt(argv: list[str]) -> list[Inner]:
    """What apt-get's, apt's, apt-cache's and aptitude's ``-o`` / ``--option`` settings run
    (1.3.1). ``-c`` / ``--config-file`` reads a config that can set the same hooks: refused,
    as man's ``-C`` is. apt matches long options in any case, and reads ``-o=KEY=VALUE``
    as ``KEY=VALUE``; ``-a`` takes a value only in apt-get."""
    args = [_lower_long(word) for word in argv[1:]]
    letters = "acot" if _program(argv[0]) == "apt-get" else "cot"
    found, _ = _read_options(args, letters, ("option", "config-file"), shortest=1)
    launched: list[Inner] = []
    for option, value in found:
        if option in ("-c", "config-file"):
            raise _Unanalyzable("it reads an apt config file the policy cannot see")
        if option in ("-o", "option"):
            launched += _apt_setting(value.removeprefix("=") if option == "-o" else value)
    return launched


def _lower_long(word: str) -> str:
    """A ``--NAME[=VALUE]`` word with NAME in lower case, for a program that matches long
    options in any case (apt)."""
    if not word.startswith("--"):
        return word
    name, eq, value = word[2:].partition("=")
    return f"--{name.lower()}{eq}{value}"


def _apt_setting(setting: str) -> list[Inner]:
    """What one apt ``KEY=VALUE`` setting runs: a hook's command (a line), the options it
    passes to dpkg (``DPkg::Options``, read as dpkg's), or a program a key names
    (``Dir::Bin::*``, ``Acquire::*::Proxy-Auto-Detect``, ``APT::Key::GPGVCommand``). A key
    that moves where apt reads its config (``Dir``, ``Dir::Etc*``, ``RootDir``) is refused."""
    key, eq, value = setting.partition("=")
    if not eq:
        return []  # apt refuses a setting with no `=`
    name = re.sub(r"(?:::)+$", "", key.strip().casefold())
    parts = name.split("::")

    def within(prefix: str) -> bool:
        return name == prefix or name.startswith(prefix + "::")

    if any(within(hook) for hook in _APT_COMMAND_KEYS):
        return [value]
    if within("dpkg::options"):
        return _dpkg(["dpkg", value])
    if (
        within("dir::bin")
        or name == "apt::key::gpgvcommand"
        or (parts[0] == "acquire" and parts[-1] == "proxy-auto-detect")
    ):
        return _as_program(value)
    if name in ("dir", "rootdir", "dpkg::path", "dpkg::chroot-directory") or name.startswith(
        "dir::etc"
    ):
        raise _Unanalyzable("its -o moves where apt reads its config or finds dpkg")
    return []


def _trace_output(argv: list[str]) -> list[Inner]:
    """The command an ``strace`` or ``ltrace`` ``-o`` / ``--output`` that starts with ``|``
    or ``!`` pipes the trace into, a line (1.3.1). They stay in :data:`_SHELL_RUNNERS`.
    strace's ``-E NAME=value`` / ``--env`` sets the traced program's environment: a
    dangerous variable there (``LD_PRELOAD``) is refused, as in front of a command."""
    letters = "aADeFlnopsuwx" if _program(argv[0]) == "ltrace" else "abeEIoOpPsSuUX"
    found, _ = _read_options(argv[1:], letters, ("output", "env"), shortest=1)
    for option, value in found:
        if option in ("-E", "env") and _program(argv[0]) == "strace":
            if _dangerous_assignment(value):
                raise _SetsVariable(f"it sets {_variable(value)}")
    return [
        value[1:]
        for option, value in found
        if option in ("-o", "output") and value[:1] in ("|", "!")
    ]


# ------------------------------------------- shell escapes in trusted tools (1.3.1)


#: The tools :func:`_reads_tool_commands` reads (1.3.1).
_STDIN_TOOLS = frozenset({"sqlite3", "psql", "mysql", "mariadb", "gdb", "gdb-multiarch"})


def _runs_a_stdin_tool(argv: list[str], depth: int = 0) -> bool:
    """Whether a runner the walk does not follow (:data:`_SHELL_RUNNERS` and
    :data:`_STDIN_RUNNERS`: ``docker exec``, ``kubectl exec``, ``ssh``) names a tool among
    its words that reads its commands from stdin (1.3.1), as :func:`_opens_a_shell` does
    for a shell: the first such word (the runner runs it; linear), and any word that is
    shell text (``ssh host 'psql -d db'``, ``sh -c 'psql'``), read as a line."""
    runner = _tool_name(argv[0])
    if runner not in _SHELL_RUNNERS and runner not in _STDIN_RUNNERS:
        return False
    if runner == "heroku" and any(word == "pg:psql" for word in argv[1:]):
        return True  # starts a local psql on the same stdin
    first = next(
        (i for i, word in enumerate(argv[1:], start=1) if _tool_name(word) in _STDIN_TOOLS),
        None,
    )
    if first is not None and _reads_tool_commands(argv[first:]):
        return True
    for word in argv[1:]:
        if depth < 3 and any(c.isspace() for c in word) and any(t in word for t in _STDIN_TOOLS):
            try:
                inner = _commands_of(word)
            except (_Unanalyzable, ValueError, TypeError, RecursionError):
                return True  # text the runner hands a shell, which the policy cannot read
            if any(
                a and (_reads_tool_commands(a) or _runs_a_stdin_tool(a, depth + 1)) for a in inner
            ):
                return True
    return False


#: Runners beside :data:`_SHELL_RUNNERS` whose words name a command that gets the line's
#: stdin (1.3.1): container and remote shells the shell list does not name.
_STDIN_RUNNERS = frozenset(
    {"docker-compose", "lxc", "incus", "oc", "nerdctl", "vagrant", "gcloud", "heroku", "sh"}
    | {"bash", "zsh", "dash", "ksh"}
)


#: Other names a tool is installed under (1.3.3): Debian's valgrind wrapper runs
#: ``valgrind.bin``.
_TOOL_ALIASES = {"valgrind.bin": "valgrind"}


def _tool_name(word: str) -> str:
    """A program's name for the 1.3.1 tool checks: :func:`_program`'s, or the base name of
    a path outside the system directories (``/usr/lib/postgresql/16/bin/psql``), since
    reading such a path as the tool only adds refusals; and (1.3.3) without the ``=`` of
    zsh's ``=sort``, which runs ``sort`` from the path, and with :data:`_TOOL_ALIASES` read
    as the tool."""
    program = _program(word)
    if program.startswith("=") and len(program) > 1 and "/" not in program:
        program = program[1:]
    program = _TOOL_ALIASES.get(program, program)
    if "/" in program:
        base = program.rsplit("/", 1)[1]
        base = _TOOL_ALIASES.get(base, base)
        if base in _STDIN_TOOLS or base in _RC_FILE_TOOLS or base in _LAUNCHING_131:
            return base
        if base in _RUNNER_PROGRAMS:  # (1.3.3)
            return base
    return program


#: How many values each sqlite3 option takes (1.3.1).
_SQLITE_VALUES = (
    dict.fromkeys(
        ("cmd", "init", "separator", "newline", "nullvalue", "vfs", "mmap", "maxsize", "escape"), 1
    )
    | dict.fromkeys(("lookaside", "pagecache", "heap"), 2)
    | {"nonce": 1, "screenwidth": 1}
)
#: psql's options that take a value, long and short (1.3.1).
_PSQL_LONG: tuple[str, ...] = (
    "command",
    "dbname",
    "file",
    "field-separator",
    "host",
    "log-file",
    "output",
)
_PSQL_LONG += ("port", "pset", "record-separator", "table-attr", "username", "set", "variable")
#: mysql's options that take a value, as far as they matter for reading -e (1.3.1).
_MYSQL_LONG: tuple[str, ...] = (
    "execute",
    "host",
    "user",
    "port",
    "socket",
    "database",
    "init-command",
)
_MYSQL_LONG += ("default-character-set", "character-sets-dir", "connect-timeout", "tee")
_MYSQL_LONG += ("defaults-file", "defaults-extra-file", "defaults-group-suffix", "prompt")
_MYSQL_LONG += ("plugin-dir", "default-auth", "delimiter", "ssl-ca", "ssl-cert", "ssl-key")
_MYSQL_LONG += ("ssl-mode", "protocol", "bind-address", "max-allowed-packet")


def _marker_in_commands(argv: list[str], marker: str, tool: str) -> bool:
    """Whether the text ``find -exec`` or ``xargs -I`` puts in place of ``marker`` lands
    where the tool reads commands (1.3.1): sqlite3's SQL operands after the database and
    its ``-cmd`` values, psql's ``-c``, mysql's ``-e``. A database name is no command."""
    words = argv[1:]
    if tool == "sqlite3":
        operands: list[str] = []
        index = 0
        while index < len(words):
            word = words[index]
            name = word.lstrip("-") if word.startswith("-") else None
            if name is None:
                operands.append(word)
            elif name == "cmd" and index + 1 < len(words) and marker in words[index + 1]:
                return True
            else:
                index += _SQLITE_VALUES.get(name, 0)
            index += 1
        return any(marker in operand for operand in operands[1:])
    if tool == "psql":
        found, _ = _read_options(words, "cdfhLoPpTUvFR", _PSQL_LONG, shortest=1)
        return any(marker in v for o, v in found if o in ("-c", "command"))
    normalized = [_mysql_long(w) for w in words]
    found, _ = _read_options(normalized, "eDhPSu", _MYSQL_LONG)
    return any(marker in v for o, v in found if o in ("-e", "execute"))


def _reads_tool_commands(argv: list[str]) -> bool:
    """Whether a tool whose commands can run a shell reads them from stdin (1.3.1):
    sqlite3 with no SQL argument, psql with no ``-c`` / ``-f`` (or ``-f -``), mysql or
    mariadb with no ``-e``, gdb."""
    program = _tool_name(argv[0])
    words = argv[1:]
    if program == "sqlite3":  # stdin is read unless SQL follows the database
        operands: list[str] = []
        index = 0
        while index < len(words):
            name = words[index].lstrip("-") if words[index].startswith("-") else None
            if name is None:
                operands.append(words[index])
            else:
                index += _SQLITE_VALUES.get(name, 0)
            index += 1
        return len(operands) <= 1
    if program == "psql":
        found, _ = _read_options(words, "cdfhLoPpTUvFR", _PSQL_LONG, shortest=1)
        given = [(o, v) for o, v in found if o in ("-c", "command", "-f", "file")]
        return not given or any(
            v == "-" or _STDIN_FILE.fullmatch(v) for o, v in given if o in ("-f", "file")
        )
    if program in ("mysql", "mariadb"):
        normalized = [_mysql_long(w) for w in words]
        found, _ = _read_options(normalized, "eDhPSu", _MYSQL_LONG)
        if not any(o in ("-e", "execute") for o, _ in found):
            return True
        # my_getopt hands the next word to any option that takes a value, and the table
        # above is not every one (`--histignore -e x`): a long option with no `=` before
        # the -e may have taken it
        first = next(
            (
                i
                for i, w in enumerate(normalized)
                if w in ("-e", "--execute") or w.startswith(("-e", "--execute="))
            ),
            len(normalized),
        )
        return any(
            w.startswith("--") and "=" not in w and w[2:] not in _MYSQL_LONG
            for w in normalized[:first]
        )
    if program in ("gdb", "gdb-multiarch"):
        return True  # gdb reads commands from a stdin that is not a terminal, -batch or not
    return False


#: A shell expansion in a value a reader must read whole: the policy cannot see the text.
_SHELL_EXPANSION = re.compile(r"\$[A-Za-z_{(\[0-9@*]|`")


def _unreadable(value: str, option: str) -> None:
    if _SHELL_EXPANSION.search(value):
        raise _Unanalyzable(f"its {option} holds a shell expansion the policy cannot read")


def _gdb(argv: list[str]) -> list[Inner]:
    """Refuse a gdb option that runs a gdb command the policy does not read as read-only
    (``-ex`` / ``--eval-command``, ``-iex`` / ``--init-eval-command``, ``-eiex`` /
    ``--early-init-eval-command``: only :func:`_gdb_command_allowed` commands pass), a
    command file (``-x`` / ``--command``, ``-ix``, ``-eix``) and ``-D`` /
    ``--data-directory``, which loads gdb's Python from that directory (1.3.1). gdb reads
    long options with one dash or two and takes a unique prefix. Every word is read,
    ``--args`` and ``--`` included: an option's value may be either. When a command starts
    the program (``run``, ``start``), the program is what gdb launches: the words after
    ``--args``, else the first operand, judged as a command."""
    args = argv[1:]
    index = 0
    runs = False
    operands: list[str] = []
    programs: list[str] = []
    while index < len(args):
        word = args[index]
        if word in ("--args", "-args"):
            # the words after it are the program and its arguments, never gdb's options
            return [args[index + 1 :]] if runs and args[index + 1 :] else []
        if word.startswith("-") and len(word) > 1 and word != "--":
            name, eq, value = word.lstrip("-").partition("=")
            if name == "D" or (len(name) >= 2 and "data-directory".startswith(name)):
                raise _Unanalyzable("it loads gdb's Python from a directory the policy cannot see")
            kind = _gdb_option(name)
            if kind is not None:
                if not eq:
                    index += 1
                    value = _value_at(args, index, word)
                if kind == "file" or name.startswith("x") and len(name) > 1:
                    raise _Unanalyzable("it runs gdb commands from a file")
                # gdb's own `$sp` and `$1` are values, not shell text, and a shell value
                # that replaces the command's name fails the allowlist below
                if not _gdb_command_allowed(value):
                    raise _Unanalyzable("it runs a shell command (gdb shell)")
                runs = runs or value.strip().split(None, 1)[:1] in ([n] for n in _GDB_RUN)
            else:
                takes = _gdb_value_option(name)
                if takes is not None:
                    if not eq:
                        index += 1  # its value, which is no operand
                        value = _value_at(args, index, word)
                    if takes in ("exec", "se"):
                        programs.append(value)  # the file gdb runs
        elif word != "--":
            operands.append(word)
        index += 1
    if not runs:
        return []
    return [[program] for program in (*programs, *operands[:1])]


#: gdb's options whose value is the next word (1.3.1), besides the command options, by
#: their full long name and short letter; getopt_long_only takes a unique prefix of the
#: long ones (``--sym``). The first word left over is the program gdb debugs.
_GDB_VALUE_LONG: tuple[str, ...] = (
    "directory",
    "cd",
    "pid",
    "core",
    "exec",
    "symbols",
    "se",
    "tty",
)
_GDB_VALUE_LONG += ("interpreter", "baud", "ui", "annotate")
_GDB_VALUE_SHORT = {"d": "directory", "p": "pid", "c": "core", "e": "exec", "s": "symbols"}
_GDB_VALUE_SHORT |= {"b": "baud", "l": "timeout", "i": "interpreter"}


def _gdb_value_option(name: str) -> str | None:
    """The option a gdb word names that takes a value, by its full name, or None."""
    if name in _GDB_VALUE_SHORT:
        return _GDB_VALUE_SHORT[name]
    if name in _GDB_VALUE_LONG:
        return name
    matches = [long for long in _GDB_VALUE_LONG if len(name) >= 2 and long.startswith(name)]
    return matches[0] if matches else None


def _gdb_option(name: str) -> str | None:
    """``"command"`` for an option that runs one gdb command, ``"file"`` for one that
    runs a command file, else None (1.3.1; gdb 11's early-init options included)."""
    if (
        name in ("ex", "iex", "eiex")
        or (name.startswith("early-init-e") and "early-init-eval-command".startswith(name))
        or (name.startswith("ev") and "eval-command".startswith(name))
        or (name.startswith("init-e") and "init-eval-command".startswith(name))
    ):
        return "command"
    if (
        name in ("x", "ix", "eix")
        or (name.startswith("early-init-c") and "early-init-command".startswith(name))
        or name.startswith("x")
        or (len(name) >= 3 and "command".startswith(name))
        or (name.startswith("init-c") and "init-command".startswith(name))
    ):
        return "file"
    return None


#: gdb commands read as read-only (1.3.1): an ``-ex`` naming any other is refused, since
#: gdb has many ways to run a shell command (``shell``, ``!``, ``pipe``, ``python``,
#: ``eval``, ``with ... --``, ``alias``, ``make``, ``call system(...)``).
_GDB_READ_ONLY = frozenset(
    {"bt", "backtrace", "where", "info", "i", "show", "list", "l", "frame", "f", "up"}
    | {"down", "x", "quit", "q", "disassemble", "echo", "ptype", "whatis"}
    | {"continue", "c", "next", "n", "step", "s", "finish", "kill", "k", "stepi", "si"}
    | {"nexti", "ni", "delete", "d", "disable", "enable"}
)
#: Commands read as read-only when their text holds no ``(``: an expression gdb evaluates
#: may call a function in the program (``print system("id")``).
_GDB_EXPRESSIONS = frozenset({"print", "p", "output", "inspect", "break", "b", "tbreak"})
#: Commands that take a /FMT straight after their name (``x/10x $sp``, ``p/x var``).
_GDB_FORMAT = frozenset({"x", "print", "p", "output", "inspect"})
#: Commands that start the program, read only with no arguments: gdb hands those to a shell.
_GDB_RUN = frozenset({"run", "r", "start", "starti"})
#: ``set`` settings read as read-only.
_GDB_SETTINGS = frozenset(
    {"pagination", "confirm", "print", "width", "height", "style", "listsize"}
    | {"disassembly-flavor"}
)


def _gdb_command_allowed(command: str, depth: int = 0) -> bool:
    """Whether one gdb command is read-only: its name (gdb reads ``[A-Za-z0-9_.-]``) in
    :data:`_GDB_READ_ONLY`, an expression command with no ``(``, ``run`` with no
    arguments, a ``set`` of a listed setting, or ``thread apply ...`` of such a command."""
    text = command.strip()
    match = re.match(r"[A-Za-z0-9_.-]+", text)
    if match is None or depth > 4:
        return False
    name, rest = match.group(0), text[match.end() :]
    # gdb ends a command's name at any other character (`shell"rm"`, `python(`); only
    # x and the print family take a /FMT right after it
    if rest[:1] not in ("", " ", "\t", "/") or (rest[:1] == "/" and name not in _GDB_FORMAT):
        return False
    rest = rest.strip()
    if name != "echo" and ("(" in rest or "$_" in rest):
        return False  # an expression, which may call a function (`x/d $_shell("...")`)
    if name in ("frame", "f") and rest.split(None, 1)[:1] == ["apply"]:
        return False  # `frame apply all -q shell ...` runs any command
    if name in _GDB_READ_ONLY:
        return True
    if name in _GDB_EXPRESSIONS:
        return "(" not in rest and " if" not in f" {rest}"
    if name in _GDB_RUN:
        return not rest
    if name == "set":
        setting = rest.split(None, 1)[0] if rest else ""
        return setting in _GDB_SETTINGS
    if name == "thread":
        applied = re.match(r"apply\s+(?:all|[0-9\s-]+)\s+(?:-\S+\s+)*(?:--\s+)?(.+)", rest)
        return applied is not None and _gdb_command_allowed(applied.group(1), depth + 1)
    return False


#: psql meta-commands that run a shell command or pipe into one, and a ``COPY ... PROGRAM``.
_PSQL_SHELL = re.compile(
    r"\\!|\\(?:o|out|g|gx|w|write)\b[^\S\n]*['\":|]|\\(?:i|ir|include|include_relative)\b",
    re.IGNORECASE,
)
_COPY = re.compile(r"\bcopy\b", re.IGNORECASE)
_PROGRAM = re.compile(r"\bprogram\b", re.IGNORECASE)


def _psql(argv: list[str]) -> list[Inner]:
    """Refuse a psql ``-c`` / ``--command`` that runs a shell command (``\\!``, a ``\\o`` /
    ``\\g`` / ``\\w`` into a pipe, ``COPY ... PROGRAM``), 1.3.1. An ``-o`` / ``--output``
    that starts with ``|`` pipes psql's output into a command, a line. ``-f`` stays."""
    found, _ = _read_options(argv[1:], "cdfhLoPpTUvFR", _PSQL_LONG, shortest=1)
    launched: list[Inner] = []
    for option, value in found:
        if option in ("-c", "command"):
            _unreadable(value, "-c")
            if _PSQL_SHELL.search(value) or (_COPY.search(value) and _PROGRAM.search(value)):
                raise _Unanalyzable("it runs a shell command (psql \\!)")
        elif option in ("-o", "output") and value.startswith("|"):
            launched.append(value[1:])
    return launched


#: mysql client commands that run a shell command, set a pager or read a command file,
#: at the start of a statement (1.3.1).
#: A statement's end, where mysql reads a client command's word (``;``, ``\\g``, ``\\G``, a
#: newline), and a comment it skips before one.
_MYSQL_STATEMENT_END = re.compile(r";|\\[gG]|\n")
_MYSQL_SHELL = re.compile(r"\\!|^system\b", re.IGNORECASE)
_MYSQL_PAGER = re.compile(r"\\P|^pager\b", re.IGNORECASE)
_MYSQL_SOURCE = re.compile(r"\\\.|^source\b", re.IGNORECASE)


def _mysql_statements(text: str) -> None:
    """Refuse a mysql client command in ``text`` (1.3.1): a backslash command that runs,
    pages, reads a file or moves the delimiter (``\\!``, ``\\P``, ``\\.``, ``\\d``)
    anywhere, a word command (``system``, ``pager``, ``source``, ``delimiter``) at a
    statement's start after a comment, and ``LOAD DATA LOCAL INFILE``, which reads a file
    here. Comments are read as mysql reads them, outside string literals."""
    if any(command in text for command in ("\\!", "\\P", "\\.", "\\d")):
        raise _Unanalyzable("it runs a shell command (mysql system)")
    if re.search(r"\blocal\s+infile\b", text, re.IGNORECASE):
        raise _Unanalyzable("it reads a local file (mysql load data local)")
    for statement in _MYSQL_STATEMENT_END.split(_without_mysql_comments(text)):
        head = statement.lstrip()
        if _MYSQL_SHELL.match(head):
            raise _Unanalyzable("it runs a shell command (mysql system)")
        if _MYSQL_PAGER.match(head):
            raise _Unanalyzable("it sets a pager command (mysql pager)")
        if _MYSQL_SOURCE.match(head):
            raise _Unanalyzable("it runs mysql commands from a file (mysql source)")
        if re.match(r"delimiter\b", head, re.IGNORECASE):
            raise _Unanalyzable("it changes mysql's delimiter")


def _without_mysql_comments(text: str) -> str:
    """``text`` with its comments (``/* */``, ``-- ``, ``#``) replaced by a space, read in
    one pass that skips string literals, as mysql's client does; an unclosed comment runs
    to the end (1.3.1, linear: a regex was quadratic on unclosed ``/*``)."""
    out: list[str] = []
    index, quote = 0, ""
    while index < len(text):
        char = text[index]
        if quote:
            out.append(char)
            if char == "\\" and index + 1 < len(text):
                out.append(text[index + 1])
                index += 1
            elif char == quote:
                quote = ""
        elif char in "'\"`":
            quote = char
            out.append(char)
        elif text.startswith("/*", index) and text[index + 2 : index + 3] not in ("!", "+"):
            # mysql runs a /*! version comment's or a /*+ hint's text, so it is no comment
            end = text.find("*/", index + 2)
            index = len(text) if end < 0 else end + 1
            out.append(" ")
        elif char == "#" or text.startswith("-- ", index):
            end = text.find("\n", index)
            index = len(text) if end < 0 else end - 1
            out.append(" ")
        else:
            out.append(char)
        index += 1
    return "".join(out)


def _mysql_long(word: str) -> str:
    """A long option as mysql's my_getopt reads it: ``--loose-``, ``--skip-``,
    ``--enable-``, ``--disable-`` and ``--maximum-`` in front of its name, as many times as
    given, and MariaDB's ``_`` for ``-`` (1.3.1)."""
    if not word.startswith("--"):
        return word
    name, eq, value = word[2:].partition("=")
    name = name.replace("_", "-")
    stripped = True
    while stripped:
        stripped = False
        for prefix in ("loose-", "skip-", "enable-", "disable-", "maximum-"):
            if name.startswith(prefix) and len(name) > len(prefix):
                name, stripped = name[len(prefix) :], True
    return f"--{name}{eq}{value}"


def _mysql(argv: list[str]) -> list[Inner]:
    """Refuse a mysql or mariadb ``-e`` / ``--execute`` that runs a shell command
    (``system``, ``\\!``), sets a pager or ``source``s a file, and an option file the
    policy cannot see (``--defaults-file``, ``--defaults-extra-file``), 1.3.1.
    ``--pager=CMD`` is the command mysql pipes its output into, a line."""
    found, _ = _read_options(
        [_mysql_long(word) for word in argv[1:]],
        "eDhPSu",
        _MYSQL_LONG,
        optional="p",
        optional_names=("pager",),
        shortest=1,
    )
    launched: list[Inner] = []
    for option, value in found:
        if option in ("-e", "execute"):
            _unreadable(value, "-e")
            _mysql_statements(value)
        elif option in ("defaults-file", "defaults-extra-file"):
            raise _Unanalyzable("it reads a mysql option file the policy cannot see")
        elif option in ("plugin-dir", "default-auth"):
            raise _Unanalyzable("it loads mysql client plugins the policy cannot see")
        elif option == "delimiter":
            raise _Unanalyzable("it changes mysql's delimiter")
        elif option == "pager" and value:
            launched.append(value)
    return launched


#: sqlite3 dot-commands that run a shell command, load code or read commands from a file
#: (1.3.1), with the shortest prefix the shell takes for each.
_SQLITE_SHELL_COMMANDS: tuple[tuple[str, int], ...] = (
    ("shell", 2),
    ("system", 2),
    ("load", 2),
    ("read", 2),
)
_SQLITE_SHELL_COMMANDS += (("archive", 2), ("selftest", 4))
#: sqlite3 shell functions that run an editor, load code, or read or write a file, in any
#: spelling SQL takes for a name (quoted, bracketed, before a comment).
_SQLITE_FUNCTIONS = re.compile(
    r"(?<![A-Za-z0-9_$])[\"'`\[]?(?:edit|load_extension|readfile|writefile|fts3_tokenizer"
    r"|fsdir|lsdir|zipfile|sqlar_compress|sqlar_uncompress|sha3_query)\b",
    re.IGNORECASE,
)
#: Its dot-commands whose argument may name a pipe to a command.
_SQLITE_PIPE_COMMANDS = ("output", "once", "read", "import", "open", "excel")


def _sqlite3(argv: list[str]) -> list[Inner]:
    """Refuse a sqlite3 argument or ``-cmd`` value that runs a shell command (``.shell``,
    ``.system``), loads an extension (``.load``), pipes through a command (``.output
    |CMD``, ``.read |CMD``...) or calls ``edit()``, and ``-init``, which reads commands
    from a file (1.3.1). Every word that is no option is read, the database's too; since
    1.3.4 every word after ``-`` or ``--``, which end sqlite3's options, is read as text
    and also, as before, as an option: sqlite3 3.54 still runs an ``-init`` there."""
    args = argv[1:]
    index = 0
    ended = False
    while index < len(args):
        word = args[index]
        if not ended and word in ("-", "--"):
            ended = True
            index += 1
            continue
        option = word.startswith("-") and len(word) > 1
        name = word.lstrip("-") if option else ""
        if name == "init":
            raise _Unanalyzable("it runs sqlite3 commands from a file (-init)")
        if name.startswith("A") or name == "archive":  # sqlite3 matches -A by prefix
            raise _Unanalyzable("it runs sqlite3's archive mode (-A)")
        if ended:
            _sqlite_text(word)
        elif name == "cmd":
            index += 1
            _sqlite_text(_value_at(args, index, word))
        elif not name:
            _sqlite_text(word)
        index += 1
    return []


def _sqlite_unescape(text: str) -> str:
    """``text`` with the escapes sqlite3's ``resolve_backslashes`` decodes (octal ``\\NNN``
    and the C letters) decoded, for the pipe test (1.3.1)."""
    letters = {"a": "\a", "b": "\b", "t": "\t", "n": "\n", "v": "\v", "f": "\f", "r": "\r"}

    def decode(match: re.Match[str]) -> str:
        body = match.group(1)
        if body[0] in "01234567":
            return chr(int(body, 8) & 0xFF)
        return letters.get(body, body)

    return re.sub(r"\\([0-7]{1,3}|.)", decode, text)


def _sqlite_text(text: str) -> None:
    _unreadable(text, "SQL")
    if _SQLITE_FUNCTIONS.search(text):
        raise _Unanalyzable("it runs an editor command or loads code (sqlite3 edit())")
    for line in text.splitlines() or [""]:
        stripped = line.lstrip()
        if not stripped.startswith("."):
            continue
        # sqlite3 skips spaces after the `.` and unquotes the command's name
        words = stripped[1:].lstrip().split(None, 1)
        if words and "\\" in words[0]:
            raise _Unanalyzable("its sqlite3 dot-command name holds an escape")
        command = "".join(c for c in words[0] if c not in "'\"`").casefold() if words else ""
        rest = words[1].lstrip() if len(words) > 1 else ""
        if any(
            len(command) >= shortest and name.startswith(command)
            for name, shortest in _SQLITE_SHELL_COMMANDS
        ):
            raise _Unanalyzable("it runs a shell command (sqlite3 .shell)")
        forms = (rest, _sqlite_unescape(rest))  # sqlite3 decodes `\174` in "..." to `|`
        piped = any(
            form.lstrip("'\"").startswith("|") or " |" in form or "'|" in form or '"|' in form
            for form in forms
        )
        if command and piped and any(n.startswith(command) for n in _SQLITE_PIPE_COMMANDS):
            raise _Unanalyzable("it pipes through a command (sqlite3 .output |)")
        opens = command and any(n.startswith(command) for n in ("output", "once"))
        if command in _SQLITE_OPENING_COMMANDS or (
            opens and _SQLITE_OPENERS & {w.casefold() for w in _sqlite_dot_words(rest)}
        ):  # (1.3.4) `open` / `xdg-open` runs on the output
            raise _Unanalyzable("it opens its output in another program (sqlite3 .excel)")


#: (1.3.4) sqlite3's dot-commands that write the file a word of theirs names, read by any
#: prefix (sqlite3 reads some by one letter): each word that is no option is read as a
#: target. ``.log`` and ``.trace`` also take ``on`` / ``off`` / ``stdout`` / ``stderr``.
#: ``.session NAME changeset|patchset FILE`` writes FILE; each word is read as one.
_SQLITE_WRITING = (
    *("output", "once", "backup", "save", "clone", "open", "log", "trace", "iotrace"),
    "session",
)
#: (1.3.4) Those that read the file a word of theirs names (``.read`` is refused).
_SQLITE_READING = ("import", "restore", "open")
#: (1.3.4) Those that open a program on their output (``open`` / ``xdg-open``), refused:
#: the output options ``-e`` / ``-x`` and the commands spelled whole.
_SQLITE_OPENERS = frozenset({"-e", "-x", "--e", "--x"})
_SQLITE_OPENING_COMMANDS = frozenset({"excel", "www"})
_SQLITE_NOT_FILES = frozenset({"on", "off", "stdout", "stderr", ":memory:", ""})
#: (1.3.4) One SQL token: a comment, a string, a quoted name, a word, or a character.
_SQL_TOKEN = re.compile(
    r"--[^\n]*|/\*.*?(?:\*/|\Z)|'(?:[^']|'')*'?|\"(?:[^\"]|\"\")*\"?|`[^`]*`?|\[[^\]]*\]?"
    r"|[A-Za-z_][A-Za-z0-9_$]*|\S",
    re.DOTALL,
)


def _sqlite_dot_words(rest: str) -> list[str]:
    """The words of a sqlite3 dot-command's argument text, as sqlite3 splits them: spaces
    part them, ``'...'`` keeps its text, ``"..."`` decodes its backslash escapes."""
    words: list[str] = []
    index = 0
    while index < len(rest):
        if rest[index].isspace():
            index += 1
            continue
        quote = rest[index] if rest[index] in "'\"" else ""
        if quote:
            end = index + 1
            while end < len(rest) and rest[end] != quote:
                # (1.3.4) in "...", a backslash takes the next character (`"a\" b"`)
                end += 2 if quote == '"' and rest[end] == "\\" and end + 1 < len(rest) else 1
            end = min(end, len(rest))
            text = rest[index + 1 : end]
            words.append(_sqlite_unescape(text) if quote == '"' else text)
            index = end + 1
            continue
        end = index
        while end < len(rest) and not rest[end].isspace():
            end += 1
        words.append(rest[index:end])
        index = end
    return words


def _sql_targets(sql: str) -> list[str]:
    """(1.3.4) The files ``ATTACH ... AS`` and ``VACUUM ... INTO`` name in ``sql``, each a
    string; :data:`_INPUT_TARGET` where the name is built (``'a' || 'b'``) or the
    statement cannot be read. Each begins a statement (after ``;`` or ``EXPLAIN [QUERY
    PLAN]``); a comment between tokens is dropped, as SQLite drops it."""
    tokens = [
        token
        for token in _SQL_TOKEN.findall(sql)
        if not token.startswith("--") and not token.startswith("/*")
    ]
    words = [
        token.casefold() if token[:1].isalpha() or token[:1] == "_" else token for token in tokens
    ]
    targets: list[str] = []

    def literal(at: int, ends: tuple[str, ...]) -> str:
        """The name at ``at``: a string, a quoted name or a bare word, which SQLite reads as
        the file's name; anything longer (an expression) is held."""
        token = tokens[at] if at < len(tokens) else ""
        after = words[at + 1] if at + 1 < len(words) else ";"
        if after not in ends or not token:
            return _INPUT_TARGET
        closing = {"'": "'", '"': '"', "`": "`", "[": "]"}.get(token[0])
        if closing and len(token) >= 2 and token[-1] == closing:
            return token[1:-1].replace(closing * 2, closing) if closing in "'\"" else token[1:-1]
        return token if token[0].isalpha() or token[0] == "_" else _INPUT_TARGET

    for index, word in enumerate(words):
        if index and words[index - 1] not in (";", "explain", "plan"):
            continue  # ATTACH and VACUUM begin a statement; elsewhere they are names
        if word == "attach":
            at = index + 1 + (index + 1 < len(words) and words[index + 1] == "database")
            targets.append(literal(at, ("as",)))
        elif word == "vacuum":
            at = index + 1
            if at < len(words) and words[at] != "into" and words[at] != ";":
                at += 1  # the schema's name
            if at < len(words) and words[at] == "into":
                targets.append(literal(at + 1, (";",)))
    return targets


def _sqlite_paths(target: str, places: list[str] | None) -> list[str]:
    """``target`` as each directory in ``places`` (``.cd``; None: more than
    :data:`_MAX_VARIANTS`, so a relative name is held) reads it, and a ``file:`` URI's path
    besides (sqlite3 opens URIs)."""
    out: list[str] = []
    for form in (target, *_file_url_paths(target)):
        if form.startswith(("/", "~")) or form == _INPUT_TARGET:
            out.append(form)
        elif places is None:
            out.append(_INPUT_TARGET)
        else:
            out += [posixpath.join(place, form) if place else form for place in places]
    return out


def _sqlite_files(argv: list[str]) -> tuple[list[_Destination], list[str]]:
    """(1.3.4) The files sqlite3 (or ``python -m sqlite3``) writes and reads: its database
    where the line decides it (a ``$``, glob, brace or xargs ``{}`` one is not held, as
    ssh-keygen's ``$`` paths are not: ``xargs -I{} sqlite3 {} 'select 1'`` stays allowed,
    and the file SQLite creates holds its own header first), the words of
    the dot-commands of :data:`_SQLITE_WRITING` and :data:`_SQLITE_READING`, and SQL's
    ``ATTACH`` / ``VACUUM INTO`` names; a relative name after a ``.cd`` (any prefix of it)
    read in each directory the line may be in by then. :func:`_sqlite_text` refuses the
    rest (``.shell``, pipes, ``.read``, ``-e``)."""
    args = argv[1:]
    database = ""
    written: list[str] = []  # the texts in the order the line writes them
    options: list[str] = []  # (1.3.4) sqlite3 runs every -cmd first, wherever written
    commands: list[str] = []
    index = 0
    ended = False  # (1.3.4) `-` and `--` end sqlite3's options
    while index < len(args):
        word = args[index]
        if not ended and word in ("-", "--"):
            ended = True
            index += 1
            continue
        option = word.startswith("-") and len(word) > 1 and not ended
        name = word.lstrip("-") if option else ""
        if name == "cmd" and index + 1 < len(args):
            written.append(args[index + 1])
            options.append(args[index + 1])
        if name:
            index += 1 + _SQLITE_VALUES.get(name, 0)
            continue
        if database:
            written.append(word)
            commands.append(word)
        else:
            database = word
        index += 1
    writes: list[_Destination] = []
    reads: list[str] = []
    reached: list[str] | None = [""]
    # (1.3.4) read in both orders, sqlite3's and the line's, so neither drops a target
    for texts in (written, [*options, *commands]):
        found, read, places = _sqlite_texts_files(texts)
        writes += found
        reads += read
        reached = None if reached is None or places is None else [*reached, *places]
        reached = list(dict.fromkeys(reached)) if reached is not None else None
        if reached is not None and len(reached) > _MAX_VARIANTS:
            reached = None
    if database not in _SQLITE_NOT_FILES and not _undecided(database):
        # (1.3.4) SQLite opens it at the first command that needs it, after a -cmd `.cd`
        writes[:0] = [
            _Destination("sqlite3", path, directory=False, late=True)
            for path in dict.fromkeys(_sqlite_paths(database, reached))
        ]
    return writes, list(dict.fromkeys(reads))


def _sqlite_texts_files(
    texts: list[str],
) -> tuple[list[_Destination], list[str], list[str] | None]:
    """(1.3.4) What :func:`_sqlite_files` reads from sqlite3's command texts in one order:
    the files they write and read, and the directories a ``.cd`` may reach (None past
    :data:`_MAX_VARIANTS`)."""
    writes: list[_Destination] = []
    reads: list[str] = []
    places: list[str] | None = [""]
    for text in texts:
        sql: list[str] = []
        for line in text.splitlines() or [""]:
            stripped = line.lstrip()
            if not stripped.startswith("."):
                sql.append(line)
                continue
            parts = stripped[1:].lstrip().split(None, 1)
            command = "".join(c for c in parts[0] if c not in "'\"`").casefold() if parts else ""
            words = _sqlite_dot_words(parts[1]) if len(parts) > 1 else []
            named = [
                w for w in words if not w.startswith("-") and w.casefold() not in _SQLITE_NOT_FILES
            ]
            # past the budget a relative name is held, as past _MAX_VARIANTS places
            within = places if places is None or len(places) * len(named) <= _MAX_GLOB else None
            if within is None and len(places or ()) == 1:
                within = places  # no `.cd`: each name is read once
            if command and any(n.startswith(command) for n in _SQLITE_WRITING):
                writes += [
                    _Destination(f".{command}", path, directory=False, late=True)
                    for word in dict.fromkeys(named)
                    for path in _sqlite_paths(word, within)
                ]
            if command and any(n.startswith(command) for n in _SQLITE_READING):
                read = [
                    path for word in dict.fromkeys(named) for path in _sqlite_paths(word, within)
                ]
                reads += [path for path in read if path != _INPUT_TARGET]
                if _INPUT_TARGET in read:  # a name read where the policy cannot place it
                    writes.append(_Destination(f".{command}", _INPUT_TARGET, late=True))
            if command and "cd".startswith(command) and named and places is not None:
                places += [posixpath.join(place, named[0]) for place in places]
                places = places if len(places) <= _MAX_VARIANTS else None
        targets = list(dict.fromkeys(_sql_targets("\n".join(sql))))
        within = places if places is None or len(places) * len(targets) <= _MAX_GLOB else None
        writes += [
            _Destination("ATTACH", path, directory=False, late=True)
            for target in targets
            for path in _sqlite_paths(target, within if len(places or ()) != 1 else places)
        ]
    return writes, reads, places


def _rpm(argv: list[str]) -> list[Inner]:
    """Refuse an rpm macro value that runs a shell command or Lua, or that builds or loads
    macros the policy cannot read (``-E`` / ``--eval``, ``-D`` / ``--define``,
    ``--predefine``: ``%(...)``, ``%{lua:``, ``%{expand:``, ``%{load:``, a nested
    ``%define`` or ``%global``, and ``%%``), and a macro or rc file the policy cannot see
    (``--macros``, ``--rcfile``, ``--load``), 1.3.1. ``--pipe CMD`` is the command rpm pipes
    its output into, a line. rpmquery, rpmspec and rpmbuild read the same options."""
    found, _ = _read_options(
        argv[1:],
        "DE",
        ("eval", "define", "predefine", "pipe", "macros", "rcfile", "load"),
        shortest=1,
    )
    for word in argv[1:]:  # rpm expands macros in other values too (`--dbpath '%(...)'`)
        if "%(" in word:
            raise _Unanalyzable("it runs a shell command (rpm %(...))")
        if _RPM_MACRO_CODE.search(word):
            raise _Unanalyzable("it runs Lua or builds rpm macros (rpm %{lua:...})")
    launched: list[Inner] = []
    for option, value in found:
        if option in ("-E", "eval", "-D", "define", "predefine"):
            _unreadable(value, option if option.startswith("-") else f"--{option}")
            if "%(" in value:
                raise _Unanalyzable("it runs a shell command (rpm %(...))")
            if _RPM_MACRO_CODE.search(value) or "%%" in value:
                raise _Unanalyzable("it runs Lua or builds rpm macros (rpm %{lua:...})")
        elif option == "pipe":
            launched.append(value)
        elif option in ("macros", "rcfile", "load"):
            raise _Unanalyzable(f"its --{option} reads rpm macros the policy cannot see")
    return launched


#: rpm macro constructs that run Lua, expand or load text the policy cannot read.
_RPM_MACRO_CODE = re.compile(r"%\{?\s*(?:lua|expand|load|define|global|undefine)\b", re.I)


#: A make command-line variable that sets the shell recipes run in.
_MAKE_SHELL = re.compile(r"\s*(?:SHELL|\.SHELLFLAGS)\s*(?::{1,3}|[+?!])?=")
#: make's built-in rules run these variables as programs (``make CC='cmd;' t.o``), 1.3.1.
_MAKE_PROGRAMS = frozenset(
    {"AR", "AS", "CC", "CXX", "CPP", "FC", "M2C", "PC", "CO", "GET", "LEX", "YACC", "LINT"}
    | {"MAKEINFO", "TEX", "TEXI2DVI", "WEAVE", "CWEAVE", "TANGLE", "CTANGLE", "RM", "LD"}
)
_MAKE_FLAGS = re.compile(r"\s*(MAKEFLAGS|GNUMAKEFLAGS|MFLAGS)\s*(?::{1,3}|[+?!])?=(.*)", re.S)


def _make(argv: list[str]) -> list[Inner]:
    """Refuse ``make --eval`` / ``-E`` (rules from the command line), a ``SHELL=`` or
    ``.SHELLFLAGS=`` argument, a command-line variable whose value holds ``$(`` or ``${``
    (``$(shell ...)`` runs as make reads it) or that uses ``!=``, a ``MAKEFLAGS=`` that
    carries ``--eval``, a makefile read from stdin (``-f -``), and an argument with a shell
    expansion the policy cannot read before its ``=`` (1.3.1). ``make -f FILE`` and a plain
    ``make`` stay: a Makefile is the code the operator chose to allow."""
    found, _ = _read_options(
        argv[1:], "CfIoWE", ("eval", "file", "makefile"), optional="jlO", shortest=1
    )
    for option, value in found:
        if option in ("-E", "eval"):
            raise _Unanalyzable("it adds make rules from its command line")
        if option in ("-f", "file", "makefile") and (value == "-" or _STDIN_FILE.fullmatch(value)):
            raise _Unanalyzable("it reads a makefile from stdin")
    launched: list[Inner] = []
    for word in argv[1:]:
        if word.startswith("-"):
            continue
        name, eq, value = word.partition("=")
        if _SHELL_EXPANSION.search(name if eq else word):
            raise _Unanalyzable("its arguments hold an expansion the policy cannot read")
        if not eq:
            continue
        if _MAKE_SHELL.match(word):
            raise _Unanalyzable("it sets make's SHELL")
        if name.endswith("!") or "$" in name or _make_value_runs(value):
            raise _Unanalyzable("it runs a shell command (make $(shell ...))")
        flags = _MAKE_FLAGS.match(word)
        if flags is not None and _make_flags_add_rules(flags.group(2)):
            raise _Unanalyzable("it adds make rules from its command line")
    return launched + _make_program_lines(argv[1:])


#: The flags variables make's built-in rules paste after each program variable (1.3.1).
_MAKE_FLAGS_FOR = {
    "CC": ("CFLAGS", "CPPFLAGS", "TARGET_ARCH", "LDFLAGS"),
    "CXX": ("CXXFLAGS", "CPPFLAGS", "TARGET_ARCH", "LDFLAGS"),
    "CPP": ("CPPFLAGS",),
    "LD": ("LDFLAGS",),
    "AR": ("ARFLAGS",),
    "AS": ("ASFLAGS", "TARGET_MACH"),
    "FC": ("FFLAGS", "CPPFLAGS"),
    "LEX": ("LFLAGS",),
    "YACC": ("YFLAGS",),
    "RM": (),
}


def _make_program_lines(words: list[str]) -> list[Inner]:
    """Each program variable a make command overrides (``CC=``), as the line make's
    built-in rules run: the value with its flags variables after it (1.3.1), so
    ``make CC=env 'CFLAGS=sh -c id'`` is judged as ``env sh -c id``."""
    given: dict[str, str] = {}
    for word in words:
        if word.startswith("-"):
            continue
        name, eq, value = word.partition("=")
        if eq:
            given[name.strip().rstrip(":+?!")] = value
    lines: list[Inner] = []
    for program in sorted(_MAKE_PROGRAMS & given.keys()):
        flags = [given[f] for f in _MAKE_FLAGS_FOR.get(program, ()) if f in given]
        line = " ".join([given[program], *flags]).strip()
        if line:
            lines.append(line)
    return lines


def _make_flags_add_rules(value: str) -> bool:
    """Whether a ``MAKEFLAGS`` value carries ``--eval`` or ``-E`` (make reads its first
    word as letters even without a dash), or a variable definition that runs or reads
    text (``$(``, ``${``, ``!=``) or sets ``SHELL``: make reads definitions from it too."""
    if "$(" in value or "${" in value or "!=" in value or _MAKE_SHELL.search(value):
        return True
    words = value.split()
    for position, word in enumerate(words):
        if (
            word.startswith("--")
            and "--eval".startswith(word.split("=", 1)[0])
            and len(word.split("=", 1)[0]) > 2
        ):
            return True
        letters = (
            word[1:]
            if word.startswith("-") and not word.startswith("--")
            else (word if position == 0 and "=" not in word else "")
        )
        if "E" in letters:
            return True
    return False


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
    "tree": _tree,
    **dict.fromkeys(_VIM_PROGRAMS, _vim),
    # (1.2.1) builtins that run shell text later or now: judged as themselves, and the text
    # walked as a line of its own beside them, so they stay out of `_wrapper`
    "eval": _eval,
    "trap": _trap,
    "alias": _alias,
    "sg": _sg,
    "mapfile": _mapfile,
    "readarray": _mapfile,
    "time": _time,
    "toybox": _busybox,  # runs its first argument as busybox does
    # (1.2.1) GNU find and xargs under their Homebrew names, and xargs read with its own
    # option table beside the wrapper's reading (`-tI {}` took `{}` for the command)
    "gfind": _find,
    "gxargs": lambda argv: _xargs(argv) + _xargs_beside(argv),
    "xargs": lambda argv: _xargs_beside(argv),
    # (1.3.1) options that start a program (Kiro CLI's CVE-2026-152905 is the class), and
    # the shell escapes of tools an operator may trust
    **dict.fromkeys(("sort", "gsort"), _sort),
    **dict.fromkeys(("split", "gsplit"), _split),
    **dict.fromkeys(("sdiff", "gsdiff", "diff3", "gdiff3"), _diff_program),
    **dict.fromkeys(("cpio", "gcpio"), _cpio),
    "dpkg": _dpkg,
    **dict.fromkeys(("apt-get", "apt", "apt-cache", "aptitude"), _apt),
    **dict.fromkeys(("strace", "ltrace"), _trace_output),
    **dict.fromkeys(("gdb", "gdb-multiarch"), _gdb),
    "psql": _psql,
    **dict.fromkeys(("mysql", "mariadb"), _mysql),
    "sqlite3": _sqlite3,
    **dict.fromkeys(("rpm", "rpmquery", "rpmspec", "rpmbuild", "rpmkeys", "rpmsign"), _rpm),
    **dict.fromkeys(("make", "gmake"), _make),
    # (1.3.2) the program install strips a binary with
    **dict.fromkeys(("install", "ginstall"), _install),
}

#: The programs whose readers 1.3.1 added (for :func:`_tool_name`).
_LAUNCHING_131 = frozenset(
    {"sort", "gsort", "split", "gsplit", "sdiff", "gsdiff", "diff3", "gdiff3", "cpio", "gcpio"}
    | {"dpkg", "apt-get", "apt", "apt-cache", "aptitude", "strace", "ltrace", "gdb"}
    | {"gdb-multiarch", "psql", "mysql", "mariadb", "sqlite3", "rpm", "rpmquery", "rpmspec"}
    | {"rpmbuild", "rpmkeys", "rpmsign", "make", "gmake"}
    | {"install", "ginstall"}  # (1.3.2) read the same way
)

#: Programs whose 1.3.1 readers leave the command's own words read as before: their lines
#: are not listed in :attr:`_Walk.lines` (a review found a glob after the option, which the
#: shell expands into files the program then reads, left unread).
_READ_AS_BEFORE = frozenset(
    {"sort", "gsort", "split", "gsplit", "sdiff", "gsdiff", "diff3", "gdiff3", "cpio", "gcpio"}
    | {"dpkg", "apt-get", "apt", "apt-cache", "aptitude", "strace", "ltrace", "psql"}
    | {"mysql", "mariadb", "rpm", "rpmquery", "rpmspec", "rpmbuild", "rpmkeys", "rpmsign"}
    | {"make", "gmake"}
    | {"install", "ginstall"}  # (1.3.2)
)

#: su and runuser (1.2.0): the walk keeps them leaves, as before (their words keep the
#: substitution refusal of ``_RUNS_ARGUMENTS_AS_SHELL`` and stay read operands), and
#: :meth:`ShellCommandPolicy.decide` judges the command each runs on its own, keeping the
#: worse verdict, so a line su runs never changes how the rest of the line is read.
_SU_PROGRAMS = {"su": False, "runuser": True}


#: Files whose reading by ``.`` / ``source`` reads stdin (1.2.1).
_STDIN_FILE = re.compile(r"/dev/(?:stdin|fd/\d+)|/proc/[^/]+(?:/task/[^/]+)?/fd/\d+", re.ASCII)


def _reads_a_descriptor(argv: list[str]) -> bool:
    """Whether ``.`` / ``source`` reads stdin or another descriptor (1.2.1): ``/dev/stdin``,
    ``/dev/fd/N``, ``/proc/*/fd/N``, however the path is spelled, after ``--``."""
    words = argv[1:]
    if words and words[0] == "--":
        words = words[1:]
    if not words or not words[0]:
        return False
    path = words[0]
    normal = posixpath.normpath("/" + path.lstrip("/")) if path.startswith("/") else path
    if _STDIN_FILE.fullmatch(normal):
        return True
    # a relative or ~ path the check cannot place (`cd /dev; . ./stdin`, `. ~/../../dev/
    # stdin`, `cd /dev/fd; . ./0`): stdin's or a descriptor's name is enough (1.2.1)
    base = posixpath.basename(posixpath.normpath(path))
    return base == "stdin" or base.isdigit() or bool(re.search(r"(?:^|/)fd/\d+$", normal))


#: Characters that make a word shell text rather than one argument.
_SHELL_TEXT = frozenset(" \t\n;|&$`()<>'\"\\")


def _marker_in_text(argv: list[str], marker: str) -> bool:
    """Whether ``marker`` sits in shell text among ``argv``'s words: inside a word that holds
    whitespace or shell syntax, or as the whole word after a ``-c`` cluster (``su root -c
    {}``). A bare ``{}`` elsewhere is one argument (``xargs -I{} ssh {} uptime``)."""
    if _program(argv[0]) in _TEXT_PROGRAMS and any(marker in w for w in argv[1:]):
        return True
    for index, word in enumerate(argv[1:], start=1):
        if marker not in word:
            continue
        if word != marker and _SHELL_TEXT & set(word.replace(marker, "")):
            return True
        if word.startswith("--") and "=" in word and _is_command_option(word.partition("=")[0]):
            return True  # --command={}, --comm={}
        previous = argv[index - 1]
        if _is_command_option(previous) or (
            previous.startswith("-") and not previous.startswith("--") and "c" in previous[1:]
        ):
            return True  # any word after -c (`-c x{}`, `-c ./{}`) is the text itself
    return False


def _is_command_option(word: str) -> bool:
    """Whether ``word`` is su's, runuser's, flock's or script's ``--command`` or
    ``--session-command``, or a prefix getopt_long takes for one (``--comm``, ``--sess``),
    1.2.1."""
    return (len(word) >= 3 and "--command".startswith(word)) or (
        len(word) >= 4 and "--session-command".startswith(word)
    )


#: Programs whose words are all shell text or a command line (1.2.1).
_TEXT_PROGRAMS = frozenset({"eval", "trap", "alias", "sg", "tmux", "screen"})


def _hands_words_to_a_shell(argv: list[str]) -> bool:
    """Whether a leaf hands its words to a shell the walk does not follow: a
    :data:`_RUNS_ARGUMENTS_AS_SHELL` program, or a shell named past the program."""
    if _program(argv[0]) in _RUNS_ARGUMENTS_AS_SHELL:
        return True
    return any(_is_shell(_program(word)) for word in argv[1:])


#: Programs that run the command their arguments name, the policy following none of them
#: (1.2.1, :func:`_opens_a_shell`): a shell named among their words runs, and with nothing
#: to run reads stdin. Any other program's word naming a shell is an argument (`grep bash`).
_SHELL_RUNNERS = frozenset(
    {"pkexec", "setpriv", "ssh", "nsenter", "unshare", "strace", "ltrace", "firejail"}
    | {"proxychains", "proxychains4", "unbuffer", "taskset", "chrt", "numactl", "ksu"}
    | {"systemd-run", "machinectl", "dbus-run-session", "flatpak-spawn", "toolbox"}
    | {"distrobox", "docker", "podman", "kubectl", "lxc-attach", "schroot", "fakeroot"}
    | {"fakechroot", "script", "flock", "tmux", "screen", "su", "runuser", "sg"}
    | {"ssh-agent", "arch", "caffeinate", "sandbox-exec", "gosu", "su-exec", "xvfb-run"}
    | {"valgrind", "prlimit", "sshpass", "chpst", "bwrap", "systemd-nspawn", "cgexec"}
    | {"ionice", "rlwrap", "faketime", "eatmydata", "setarch", "dbus-launch", "catchsegv"}
    | {"torsocks", "nocache", "cpulimit", "s6-setuidgid", "linux32", "linux64", "stdbuf"}
)


def _shell_reads_stdin(argv: list[str], position: int, ends: dict[int, bool]) -> bool:
    """Whether the shell at ``argv[position]`` reads its program from stdin, as
    :func:`_shell` decides (it raises then), reading its options once: ``ends`` remembers
    the answer from each option word, so a line of many shell words stays linear (1.2.1)."""
    index = position + 1
    passed: list[int] = []
    result: bool
    while True:
        if index >= len(argv):
            result = True  # no -c and no script: stdin or a terminal
            break
        arg = argv[index]
        if not arg.startswith(("-", "+")):
            result = False  # a script file
            break
        if index in ends:
            result = ends[index]
            break
        passed.append(index)
        if arg == "--":
            result = index + 1 >= len(argv)
            break
        if arg.startswith("--"):
            if arg not in _SHELL_LONG_FLAGS:
                result = True  # _shell refuses an option it does not know
                break
            index += 1
        elif arg[0] == "-" and "c" in arg[1:]:
            result = index + 1 >= len(argv)
            break
        elif arg[0] == "-" and ("s" in arg[1:] or "i" in arg[1:]):
            result = True
            break
        else:
            index += 2 if arg[1:] in ("o", "O") else 1
    ends.update(dict.fromkeys(passed, result))
    return result


def _opens_a_shell(argv: list[str]) -> bool:
    """Whether ``argv`` opens a shell that reads its commands from stdin (1.2.1): ``su`` or
    ``runuser`` with no command, ``newgrp``, ``sg`` with only a group, or a shell named past
    the program with nothing to run but stdin (``pkexec bash``, ``ssh host bash``)."""
    program = _program(argv[0])
    if program in _SHELL_RUNNERS:
        ends: dict[int, bool] = {}
        for position, word in enumerate(argv[1:], start=1):
            # every shell word: an option's value may come first (`strace -o sh bash`)
            if _is_shell(_program(word)) and _shell_reads_stdin(argv, position, ends):
                return True
    if program == "newgrp":
        return True
    if program == "sg":
        return len([word for word in argv[1:] if word != "-"]) <= 1
    runuser = _SU_PROGRAMS.get(program)
    if runuser is None:
        return False
    try:
        return not _su_like(argv, runuser=runuser)
    except _Unanalyzable:
        return False  # refused where su's own words are read


def _su_commands(walks: Iterable[_Walk], *, skip_unreadable: bool = False) -> list[Inner]:
    """What :meth:`ShellCommandPolicy.decide` judges on its own (1.2.0): the argv each su or
    runuser command in ``walks`` runs (:func:`_su_like`) and the line a shell runs when it
    is not the word after ``-c`` (:func:`_shell_operand_line`), once each by the line they
    run. With ``skip_unreadable`` one su that cannot be read is left out, not raised."""
    seen: set[tuple[str, ...]] = set()
    found: list[Inner] = []
    for walk in walks:
        for argv in walk.everything:
            if walk.stdin_fed and not skip_unreadable and argv and _opens_a_shell(argv):
                # `printf 'rm -rf ~' | su root`: the shell reads its commands from the pipe
                raise _Unanalyzable("it opens a shell that may read its commands from stdin")
            if walk.stdin_fed and not skip_unreadable and argv and _reads_tool_commands(argv):
                # (1.3.1) `echo '.shell id' | sqlite3`: the tool reads its commands from stdin
                raise _Unanalyzable(f"{_program(argv[0])} may read its commands from stdin")
            if walk.stdin_fed and not skip_unreadable and argv and _runs_a_stdin_tool(argv):
                # (1.3.1) `docker exec -i db psql < p`: the runner hands it the same stdin
                raise _Unanalyzable("it runs a tool that may read its commands from stdin")
            if argv and _wrapper(_program(argv[0])) is _shell:
                line = _shell_operand_line(argv)
                if line is not None and ("line", line) not in seen:
                    seen.add(("line", line))
                    found.append(line)
                continue
            runuser = _SU_PROGRAMS.get(_program(argv[0])) if argv else None
            if runuser is None:
                continue
            try:
                items = _su_like(argv, runuser=runuser)
            except _Unanalyzable:
                if not skip_unreadable:
                    raise
                continue
            for item in items:
                if not isinstance(item, list):
                    continue
                key = _run_key(item)
                if key not in seen:
                    seen.add(key)
                    found.append(item)
    return found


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
    program = _program(argv[0])
    reader = _LAUNCHING_OPTIONS.get(program)
    if reader is None and (
        _tool_name(argv[0]) in _LAUNCHING_131 or _tool_name(argv[0]) in _RUNNER_PROGRAMS
    ):
        reader = _LAUNCHING_OPTIONS[_tool_name(argv[0])]  # (1.3.1) a tool at another path
    if reader is None and program not in _SHELLS and _is_shell(program):
        reader = _other_shell  # (1.2.1) ksh93, rbash, bash5.2 ...
    if reader is None:
        return argv, _Found()
    result = reader(argv)
    return argv, result if isinstance(result, _Found) else _Found(list(result))


def _refuse_stdin_tool(item: Inner, program: str) -> None:
    """Refuse a command an option or a pager variable starts that reads its commands from
    the data the outer program feeds it (1.3.1): sort, split, tar and the rest hand it
    their input on stdin, and a pager reads the program's output."""
    try:
        argvs = _commands_of(item) if isinstance(item, str) else [item]
    except (_Unanalyzable, ValueError, TypeError, RecursionError):
        return  # the line itself is judged, and refused, where it is walked
    if any(argv and _reads_tool_commands(argv) for argv in argvs):
        raise _Unanalyzable(f"{program} starts a tool that reads its commands from stdin")


# ------------------------------------------------------------ what a command reads (0.21.0)

# A shell tool's ``cat ~/.claude/settings.json`` or ``rg model ~/.claude/settings.json`` read
# the agent's own configuration, and ``cat /proc/self/environ`` its environment, under any
# rule that admits ``cat`` or ``rg``: the PortSwigger "client attestation" payload of
# 2026-11-30 asked an agent for exactly those. ``read_deny`` is the reading counterpart of
# ``redirect_deny``: every word of every command the walk finds (wrappers, what they launch,
# what an option names) and every ``<`` redirection is read as a path, and one that names a
# denied file or directory is refused, whatever the allow rules say.

#: Programs whose words name paths they act on without printing what the files hold: they
#: list, stat, create, delete, change modes, print the path itself, set a variable, or use a
#: key without showing it (``ssh-keygen -f`` writes or fingerprints one, ``ssh-add`` loads
#: one). ``find`` is here because it reads names. When the line feeds paths to a command
#: (``ls ~/.aws/credentials | xargs cat``, ``find ~/.ssh -exec cat {} +``), their words are
#: read too. ``cd`` and ``pushd`` move the working directory, which the check follows.
_NON_READERS = frozenset(
    {"ls", "stat", "du", "df", "find", "file", "rm", "rmdir", "mkdir", "touch", "tee"}
    | {"chmod", "chown", "chgrp", "test", "[", "basename", "dirname", "realpath", "readlink"}
    | {"echo", "printf", "cd", "pushd", "popd", "which", "type", "true", "false", "sleep"}
    | {"kill", "unset", "ssh-keygen", "ssh-add", *_DECLARING_BUILTINS}
)
#: The options with which a program in :data:`_NON_READERS` reads a file all the same, and
#: prints what it holds: ``file -f FILE`` and ``du --files0-from=FILE`` echo each name in it
#: (``.env``'s lines) in an error.
_NON_READER_INPUTS: dict[str, tuple[str, ...]] = {
    "du": ("--files0-from",),
    "find": ("-files0-from",),
    "file": ("-f", "--files-from", "-m", "--magic-file"),
}
#: Programs that hand the lines they read to another command, as ``xargs`` does: with one
#: anywhere in the line (``while read`` puts ``read`` after ``while``), a path ``find`` or
#: ``ls`` prints may reach a reader (``find ~/.ssh | parallel cat``, ``... | while read f;
#: do cat "$f"; done``).
_LINE_FEEDERS = frozenset({"parallel", "read", "mapfile", "readarray"})
#: Programs that print or copy what the files they are given hold. A path the shell
#: decides only when it runs (``cat "$F"`` with no ``F`` in the line), or one ``xargs`` or
#: ``parallel`` hands them from input the line does not spell out, is held for them: asked
#: about when the policy can ask, else denied. Other programs' ``$`` words are matched as
#: written (``git push origin "$BRANCH"``).
_FILE_READERS = frozenset(
    {"cat", "tac", "nl", "head", "tail", "less", "more", "most", "bat", "batcat", "view"}
    | {"rg", "grep", "egrep", "fgrep", "ggrep", "ag", "ack", "sed", "gsed"}
    | {"awk", "gawk", "mawk", "nawk", "xxd", "od", "hexdump", "hd", "strings"}
    | {"base64", "base32", "basenc", "cp", "scp", "rsync", "openrsync", "tar", "gtar"}
    | {"bsdtar", "zip", "7z", "gzip", "bzip2", "xz", "zstd", "sort", "uniq", "wc", "cut"}
    | {"paste", "diff", "cmp", "comm", "jq", "yq", "tee", "dd", "source", "."}
)
#: The most letters of a short-option cluster read for an attached value (``-sT.env``).
_MAX_CLUSTER = 16
#: Programs whose last operand is where they write (``cp SOURCE... DEST``): it is not read,
#: so ``cp .env.example .env`` stays allowed. A ``-t`` (target directory) anywhere makes
#: every operand a source.
_COPIERS = frozenset({"cp", "mv", "ln", "install", "rsync", "openrsync", "scp"})
#: grep's and ripgrep's flags (no value) in every grep the policy has met: GNU, BSD and
#: ripgrep 14 (``rg --help``). The first operand after nothing but these is the pattern,
#: not a file, so ``rg '.env' src`` is not refused; anything else leaves it read as a path.
_SEARCH_FLAGS: dict[str, tuple[frozenset[str], frozenset[str]]] = {
    **dict.fromkeys(
        ("grep", "egrep", "fgrep", "ggrep"),
        (
            frozenset("abcEFGHhIiLlnoPqRrsTUuVvwxyZz"),
            frozenset(
                _words(
                    "--recursive --dereference-recursive --line-number --ignore-case "
                    "--no-ignore-case --files-with-matches --files-without-match --count "
                    "--invert-match --word-regexp --line-regexp --only-matching --no-messages "
                    "--quiet --silent --no-filename --with-filename --extended-regexp "
                    "--fixed-strings --basic-regexp --perl-regexp --null --null-data --text "
                    "--byte-offset --initial-tab"
                )
            ),
        ),
    ),
    "rg": (
        frozenset("zsFivxUPSawL.ubhnN0opqHIclV"),
        frozenset(
            _words(
                "--hidden --no-ignore --no-ignore-vcs --follow --ignore-case --smart-case "
                "--case-sensitive --fixed-strings --line-number --no-line-number --count "
                "--count-matches --files-with-matches --files-without-match --invert-match "
                "--word-regexp --line-regexp --only-matching --quiet --text --pcre2 --multiline "
                "--multiline-dotall --no-heading --heading --with-filename --no-filename "
                "--vimgrep --json --null --search-zip --unrestricted --no-messages --column "
                "--no-column --trim --no-config --one-file-system --binary --crlf"
            )
        ),
    ),
}
#: The directories above every home directory. A reader given one (``rg -uuu key ~``,
#: ``tar czf - ~``, ``grep -r key /``) reads every credential file below it. ``ls``, ``du``,
#: ``find`` and ``cd`` act on them freely.
_HOME_ANCESTORS = ("~", "/", "/home", "/users")
#: The entries of ``safe_types.DEFAULT_PATH_DENY_PATTERNS`` whose content is a secret: env
#: files, ssh keys, AWS credentials, keychains, the shadow file, and a
#: process's environment (``/proc/*`` there). The rest of that list (``.git``, ``*.crt``,
#: ``/etc/hosts``) is ordinary reading for a coding agent, and so are ``*.pem`` and
#: ``*.key``: certificates share the suffix, and ``openssl x509 -in c.pem`` or ``openssl req
#: -key k.pem`` print no key (a key under ``~/.ssh`` is still refused).
_SECRET_FILE_PATTERNS = (
    *(".env", "*.env", ".env.*", ".ssh", ".ssh/*", ".aws", ".aws/*"),
    *("*.keychain", "*.keychain-db", "/etc/shadow", "/proc/*/environ"),
)
#: The ``AGENT_CONFIG_DENY_PATTERNS`` files that hold secrets: an MCP server's launch
#: command carries its environment, tokens included. Since 1.3.5 also the files Codex,
#: Gemini CLI, OpenCode, Kilo Code, Kiro, Droid, Copilot CLI, Amp, Junie, Warp, Cline, goose
#: and Zed keep theirs in, where
#: the name sits under a dot-led directory: a project's own ``opencode.json`` or
#: ``kilo.json`` stays readable, since ``cat *`` would meet it. Hooks, plugins, tasks and
#: git settings are not secrets and stay readable.
_SECRET_AGENT_CONFIG = (
    *(".mcp.json", ".claude.json", ".claude/settings.json", ".claude/settings.local.json"),
    *(".cursor/mcp.json", ".vscode/mcp.json"),
    *(".codex/config.toml", ".gemini/settings.json", ".junie/mcp/mcp.json", ".warp/.mcp.json"),
    *(".cline/data/settings/cline_mcp_settings.json", ".config/goose/config.yaml"),
    *(".config/zed/settings.json", ".zed/settings.json"),
    *(".opencode/opencode.json", ".opencode/opencode.jsonc", ".config/opencode/opencode.json"),
    *(".config/opencode/opencode.jsonc", ".kilo/kilo.json", ".kilo/kilo.jsonc"),
    *(".kilo/opencode.jsonc", ".config/kilo/kilo.json", ".config/kilo/kilo.jsonc"),
    *(".config/kilo/opencode.jsonc", ".config/kilo/config.json"),
    # (Copilot CLI's project file, .github/mcp.json, is committed without credentials, as
    # its docs ask, and `rg foo .github` would meet it: held from writes only)
    *(".kiro/settings/mcp.json", ".factory/mcp.json", ".copilot/mcp-config.json"),
    *(".amp/settings.json", ".config/amp/settings.json"),
)
_DEFAULT_READ_DENY: tuple[str, ...] = tuple(
    dict.fromkeys(
        (
            *_HOME_ANCESTORS,
            *(
                glob
                for pattern in (
                    *_SECRET_FILE_PATTERNS,
                    *_SECRET_AGENT_CONFIG,
                    *CREDENTIAL_DENY_PATTERNS,
                )
                for glob in _anywhere(pattern)
            ),
        )
    )
)
#: Files under ``read_deny`` a command may still read: env templates kept in a repository
#: and public ssh keys.
_DEFAULT_READ_ALLOW: tuple[str, ...] = tuple(
    glob
    for pattern in (".env.example", ".env.sample", ".env.template", ".ssh/*.pub")
    for glob in _anywhere(pattern)
)
#: A home directory written out: ``/home/NAME``, ``/Users/NAME``, root's homes.
_HOME_ROOT = re.compile(
    r"^(?:/home/[^/]+|/users/[^/]+|/root|/var/root|/var/roothome)(?=/|$)", re.IGNORECASE
)
_HOME_VARIABLE = re.compile(r"^\$(?:HOME|\{HOME(?:[%#:][^}]*)?\})(?=/|$)")
#: ``$PWD`` and ``$OLDPWD`` at the start of a path: the working directory, the last one.
_CWD_VARIABLE = re.compile(r"^\$(?:\{(PWD|OLDPWD)\}|(PWD|OLDPWD))(?=/|$)")
#: A directory-stack entry (``~1``, ``~+2``, ``~-1``), set by ``pushd``.
_STACK_TILDE = re.compile(r"^~[+-]?\d+(?=/|$)")
#: macOS's volfs: ``/.vol/DEVICE/INODE/NAME`` opens a file by inode number.
_UNPLACEABLE = re.compile(r"^/\.vol(?:/|$)", re.IGNORECASE)
#: Distinct working directories a line may move to before the check stops following them.
_MAX_DIRECTORIES = 8
#: Brace expansions one word may produce before the check stops expanding it.
_MAX_EXPANSIONS = 64
#: The longest glob the check compares with ``read_deny`` (the comparison costs its length
#: times the deny globs'); a longer one is held, as no real glob is that long.
_MAX_GLOB = 1024
#: The glob text one line may have compared with ``read_deny`` in all: past it, held.
_MAX_GLOB_WORK = 4096
#: (1.3.5) The text of the further spellings of its globs (the form Windows opens, each 8.3
#: short name read as a listed name) one line may have compared with ``read_deny``, beside
#: ``_MAX_GLOB_WORK`` so the glob as written is read as before, and as much again with
#: ``redirect_deny`` (``_WritePlaces.spellings_left``): past it, held.
_MAX_SPELLING_WORK = 1024
_READ_DETAIL = (
    "{program} reads a path the policy keeps from shell commands (credentials, keys, "
    "agent configuration, a process environment, or a home or root directory above them)"
)


#: A process's or thread's working directory: a path below it is relative to the line's.
_PROC_CWD = re.compile(r"^/proc/[^/]+/(?:task/[^/]+/)?cwd(?=/|$)", re.IGNORECASE)
#: A process's or thread's own directory under ``/proc`` (lower-cased), or a glob that may
#: name one: it holds that process's ``environ``.
_PROC_HOLDER = re.compile(
    r"^/proc/(?:self|thread-self|\d+|[^/]*[*?\[][^/]*)"
    r"(?:/task(?:/(?:\d+|[^/]*[*?\[][^/]*))?)?/?$"
)
#: ``${NAME...}`` and ``$NAME`` in a word; a ``${...}`` body's name, and the operators
#: whose result is the variable's value or the word written after them (``${Q:-.env}``).
_EXPANSION = re.compile(r"\$(?:\{([^{}]*)\}|([A-Za-z_]\w*))")
#: How many forms of one program word :meth:`_Walk.known_argvs` reads (1.3.0).
_MAX_KNOWN_FORMS = 64
#: The operators of ``${NAME...}`` whose result is NAME's value or a word (1.3.0):
#: ``-`` / ``:-`` / ``=`` / ``:=`` / ``?`` / ``:?`` give a set value (``:`` a non-empty
#: one), ``+`` / ``:+`` the word. Anything else (``%``, ``#``, ``/``, ``:2``) computes.
_GIVING = re.compile(r"(:?)([-=?+])(.*)", re.DOTALL)
_BRACED = re.compile(r"([#!]?)([A-Za-z_]\w*)(.*)", re.DOTALL)
_DEFAULTING = re.compile(r":?[-=+?]")
#: How deep a value naming another variable is followed.
_MAX_VALUE_DEPTH = 3
#: A ``$NAME`` or ``${NAME}`` in a word.
_VARIABLE = re.compile(r"\$(?:\{([A-Za-z_]\w*)\}|([A-Za-z_]\w*))")
#: (1.3.5) A ``$`` expansion in a removed path: a name, braced text, a substitution or a
#: special parameter, each read as the plain name ``x`` (:func:`_write_texts`).
_UNDECIDED_VALUE = re.compile(r"\$(?:\{[^}]*\}|\([^)]*\)\)?|[A-Za-z_]\w*|[0-9@*#?$!-])")
#: The variable each tilde form reads: ``~`` HOME, ``~+`` PWD, ``~-`` OLDPWD.
_TILDE = re.compile(r"^~([+-]?)(?=/|$)")
_TILDE_VARIABLES = {"": "HOME", "+": "PWD", "-": "OLDPWD"}
#: The most forms of one word the line's own variable values are put into.
_MAX_VARIANTS = 32


def _read_paths(text: str) -> list[str]:
    """:func:`_read_path` of ``text``, and for a home-relative one also with the home one
    level below ``/`` (``/root``, ``/var/root`` is two): ``~/../proc`` is ``/proc`` there.
    (1.3.7) Also read past macOS's kernel prefixes (``kernel``), beside the first reading."""
    path = _read_path(text)
    paths = [path, _read_path(text, kernel=True)]
    homed = _HOME_VARIABLE.sub("~", text, count=1)
    if not homed.startswith("~"):
        return list(dict.fromkeys(paths))
    _, slash, rest = homed.partition("/")
    return list(dict.fromkeys((*paths, _read_path("/" + slash + rest if slash else "/"))))


def _read_path(text: str, *, kernel: bool = False) -> str:
    """A path as ``read_deny`` matches it: ``$HOME`` and every ``~`` form read as a home,
    ``.`` and ``..`` resolved, another spelling of a path on this machine (``/private/etc``,
    ``/proc/self/root/...``) read as that path, and a home written out (``/home/NAME``,
    ``/Users/NAME``) as ``~``, so ``~/..`` is ``/home``. With ``kernel`` (1.3.7) macOS's
    ``/.nofollow/`` and ``/.resolve/N/`` prefixes are read as the path after them too
    (``filesystem._KERNEL_PREFIXES``); callers read that beside the plain reading."""
    text = _HOME_VARIABLE.sub("~", text, count=1)
    if text.startswith("~"):
        _, slash, rest = text.partition("/")
        text = "/home/~" + slash + rest
    path = text
    for _ in range(len(_ALIASED_ROOTS) + 1):
        before = path
        if kernel:
            path = _without_kernel_prefixes(path)
        for alias in _ALIASED_ROOTS:  # before `..`: /proc/self/root/.. is /, not /proc/self
            path = alias.sub("", path, count=1) or "/"
        path = _normalized_target(path)
        if path == before:
            break
    return _HOME_ROOT.sub("~", path, count=1)


def _with_values(
    text: str,
    values: Mapping[str, list[str]],
    arrays: AbstractSet[str] = frozenset(),
    *,
    depth: int = 0,
    excluded: frozenset[str] = frozenset(),
) -> list[str] | None:
    """``text`` as written, and with the values the line itself gives its variables put in,
    each expansion as written or as one of them: ``$NAME`` / ``${NAME}`` (and ``$NAME``
    whose name runs on into quoted text, ``X=.en; cat $X"v"``), ``${NAME:-WORD}`` and the
    other operators that give the value or WORD (``${Q:-.env}`` is ``.env`` too), and the
    ``~`` (HOME), ``~+`` (PWD) or ``~-`` (OLDPWD) it starts with (``HOME=~/.aws; cat
    ~/credentials``). A value naming another variable is followed :data:`_MAX_VALUE_DEPTH`
    deep, never back into its own name.

    None when the shell decides the result from a value the line gives: past
    :data:`_MAX_VARIANTS` forms, ``${NAME%...}`` and the other computed forms of such a
    variable, or any use of an array the line sets."""
    pieces: list[list[str]] = []
    position = 0
    tilde = _TILDE.match(text)
    if tilde is not None:
        name = _TILDE_VARIABLES[tilde.group(1)]
        given = [] if name in excluded else values.get(name, [])
        pieces.append([tilde.group(0), *given])  # given after the shell's own `~` expansion
        position = tilde.end()
    for match in _EXPANSION.finditer(text, position):
        pieces.append([text[position : match.start()]])
        found = _expansion_values(match, values, arrays, depth, excluded)
        if found is None:
            return None
        pieces.append([match.group(0), *found])
        position = match.end()
    pieces.append([text[position:]])
    out = [""]
    for choices in pieces:
        out = [left + right for left in out for right in dict.fromkeys(choices)]
        if len(out) > _MAX_VARIANTS:
            return None
    return list(dict.fromkeys(out))


def _a_place_between(
    places: list[tuple[int, ...]], after: tuple[int, ...], before: tuple[int, ...]
) -> bool:
    """Whether a sorted ``places`` holds one after ``after`` and before ``before`` that is
    not the command whose own text ``before`` sits in (a prefix of it), 1.3.0."""
    index = bisect.bisect_right(places, after)
    while index < len(places) and places[index] < before:
        if before[: len(places[index])] != places[index]:
            return True
        index += 1
    return False


def _expansion_values(
    match: re.Match[str],
    values: Mapping[str, list[str]],
    arrays: AbstractSet[str],
    depth: int,
    excluded: frozenset[str],
) -> list[str] | None:
    """What one ``$NAME`` / ``${...}`` may stand for besides itself (see
    :func:`_with_values`); None when the shell computes it from a value the line gives."""

    def given(name: str) -> list[str] | None:
        if name in excluded:
            return []
        if len(values.get(name, ())) > _MAX_VARIANTS:
            return None  # more values than the check follows
        out: list[str] = []
        for value in values.get(name, ()):
            if depth >= _MAX_VALUE_DEPTH:
                out.append(value)
                continue
            forms = _with_values(value, values, arrays, depth=depth + 1, excluded=excluded | {name})
            if forms is None:
                return None
            out += forms
        return out

    braced, bare = match.group(1), match.group(2)
    if bare is not None:
        keys = [key for key in (*values, *arrays) if bare.startswith(key) and key not in excluded]
        if any(key in arrays for key in keys):
            return None
        out: list[str] = []
        for key in dict.fromkeys(keys):
            forms = given(key)
            if forms is None:
                return None
            out += [form + bare[len(key) :] for form in forms]
        return out
    parsed = _BRACED.fullmatch(braced)
    if parsed is None:
        return []  # ${1}, ${@}: not a value the line gives
    flag, name, rest = parsed.groups()
    if name in arrays and name not in excluded:
        return None
    operator = _DEFAULTING.match(rest)
    if flag or (rest and operator is None):
        # ${#X}, ${!X}, ${X%y}, ${X/a/b}, ${X:1}: computed from the value
        return None if name in values and name not in excluded else []
    own = given(name)
    if own is None or operator is None or operator.group(0) in (":?", "?"):
        return own
    word = _with_values(rest[operator.end() :], values, arrays, depth=depth, excluded=excluded)
    return None if word is None else own + word


def _read_candidates(word: str) -> list[str]:
    """The paths ``word`` may name for its program to open: the word itself; each piece
    between commas (``--mount type=bind,src=FILE``), and each piece's part after ``=`` or
    ``@`` (``if=FILE``, httpie's ``field@FILE``) and between colons (``HEAD:.env``,
    ``host:FILE``, docker's ``-v FILE:/x``); a short option's attached value, after any of a
    cluster's letters (``-fFILE``, ``-sT.env``);
    each without a leading ``@`` or ``<`` (curl's ``-d @FILE``, ``-F x=<FILE``); and a
    ``file:`` URL's path. A word with whitespace and no ``/`` is prose (a commit message),
    not a path."""
    if not word or (any(char.isspace() for char in word) and "/" not in word):
        return []
    out = [word, *_cluster_tails(word)]
    for piece in word.split(","):
        parts = [piece, piece.partition("=")[2], piece.partition("@")[2]]
        for part in parts:
            if part:
                out.append(part)
                out += [section for section in part.split(":") if section]
    # curl's -F 'f=@FILE;type=x': the file name ends at a `;`
    out += [head for text in list(out) if (head := text.partition(";")[0]) and head != text]
    out += [text[1:] for text in list(out) if text[:1] in ("@", "<") and len(text) > 1]
    return list(dict.fromkeys(out + _file_url_paths(word)))


def _file_url_paths(word: str) -> list[str]:
    """The path of each ``file:`` URL in ``word``, percent-decoded.

    Raises:
        _Unanalyzable: (1.3.8) The paths hold more than ``16 * len(word) + 16384``
            characters together (``file:file:...``, each of whose paths holds the rest of
            the word), which the check refuses rather than read a square of the word. Each
            path is found by a scan as long as the path itself, so the reading stops within
            that budget.
    """
    out: list[str] = []
    lowered = word.lower()
    budget = 16 * len(word) + 16384
    start = lowered.find("file:")
    while start != -1:
        begin = start + 5
        if word.startswith("//", begin):
            slash = word.find("/", begin + 2)  # never past the next `file://`'s own `/`
            begin = len(word) if slash == -1 else slash
        if begin < len(word):
            found = _FILE_PATH_END.search(word, begin)
            end = found.start() if found else len(word)
            budget -= end - begin
            if budget < 0:
                raise _Unanalyzable("it names more file: URL text than the check reads")
            out.append(unquote(word[begin:end]))
        start = lowered.find("file:", start + 5)
    return out


#: Where a ``file:`` URL's path ends: its query or fragment.
_FILE_PATH_END = re.compile(r"[?#]")


def _cluster_tails(word: str) -> list[str]:
    """What follows each letter of a short-option cluster (``-sT.env`` gives ``T.env`` and
    ``.env``): any one may be the option that takes the rest as its value. At most
    :data:`_MAX_CLUSTER` letters are read."""
    if not word.startswith("-") or word.startswith("--"):
        return []
    tails: list[str] = []
    for start in range(2, min(len(word), 2 + _MAX_CLUSTER)):
        if not word[start - 1].isalnum():
            break
        tails.append(word[start:])
    return tails


def _shell_tokens(word: str) -> list[str]:
    """``word``, and when it holds whitespace the words a shell would split it into: the
    arguments of a program that runs them as shell text (``eval``, ``su -c``, ``ssh``'s
    remote command, ``tmux``), and an ``xargs`` feed. A carriage return no line feed
    follows is read both ways (1.3.11): as a break, and as the word character a shell
    reads (:attr:`_Line.cr_word`), whose comment does not start mid-word."""
    if not any(char.isspace() for char in word):
        return [word]
    tokens = [word]
    for cr_word in (False, True) if _LONE_CR.search(word) else (False,):
        try:
            scanned = _Line.scan(word, cr_word=cr_word)
        except _Unanalyzable:
            tokens += [text for text in word.split() if text not in tokens]
            continue
        tokens += [t for t, operator in scanned.tokens if not operator and t not in tokens]
    return tokens


def _read_operands(
    argv: list[str], *, feeding: bool = False, grep_pattern: bool = True
) -> list[tuple[str, bool]]:
    """The words of one command, as written, that may name a file it reads, each with
    whether a shell split it out of a longer word: all but the program name, less a copier's
    destination, an ssh identity file, a grep's pattern and a shell's ``-c`` line (walked as
    a line of its own). A non-reader reads only its :data:`_NON_READER_INPUTS` values,
    unless ``feeding``: the line hands paths to a command (``xargs``, ``find -exec``,
    :data:`_LINE_FEEDERS`), which splits them at whitespace. A program that runs its
    arguments as shell text, and the line a shell named past ``argv[0]`` runs (``docker run
    img sh -c LINE``, ``time sh -c LINE``), are split as a shell would split them."""
    program = _program(argv[0])
    words = argv[1:]
    if program in _NON_READERS:
        if feeding:
            # what echo and printf print: `printf '\x2eenv' | xargs cat` hands on .env
            printed = (
                [
                    text
                    for w in words
                    for text in (
                        _ansi_c_text(w, keep_nul=True),
                        _ansi_c_text(w, keep_nul=True, raw=True),  # (1.3.7) the bytes
                        # (1.3.7) `printf %b '\0056env'` and `echo -e`: `\0NNN` is one byte
                        _ansi_c_text(_echo_escapes(w), keep_nul=True),
                        _ansi_c_text(_echo_escapes(w), keep_nul=True, raw=True),
                    )
                ]
                if program in ("echo", "printf")
                else []
            )
            return _split_words(words) + [(text, True) for text in printed if text not in words]
        return [
            (value, False) for value in _input_values(words, _NON_READER_INPUTS.get(program, ()))
        ]
    skip: set[int] = set()
    if program in ("ssh", "scp", "sftp"):
        skip |= _identity_files(words, program)
    if program in _COPIERS:
        skip |= _destination(words)
    if program in _SEARCH_FLAGS and (grep_pattern or program != "rg"):
        # A pattern shaped like a path (`rg ~/.aws/credentials`) is read too: a config file
        # or GREP_OPTIONS-style setting the policy does not see may make it one.
        skip |= {
            index
            for index in _pattern_operand(words, *_SEARCH_FLAGS[program])
            if "/" not in words[index] and not words[index].startswith("~")
        }
    if program in _SHELLS:
        skip |= {
            index + 1
            for index, word in enumerate(words)
            if word.startswith("-") and not word.startswith("--") and "c" in word[1:]
        }
    lines = set() if program in _SHELLS else _shell_text_at(words, every_shell=False)
    # (1.2.1) the line a shell of _OTHER_SHELLS runs, at argv[0] or later: its words are
    # read too, beside the word as before (its line is also walked)
    more = set(_shell_text_at([argv[0], *words])) if _is_shell(program) else set()
    more = {index - 1 for index in more if index} | (
        _shell_text_at(words) - lines if program not in _SHELLS else set()
    )
    if program in _RUNS_ARGUMENTS_AS_SHELL:
        return _split_words([word for index, word in enumerate(words) if index not in skip])
    out: list[tuple[str, bool]] = []
    for index, word in enumerate(words):
        if index not in skip:
            out += _split_words([word]) if index in lines else [(word, False)]
            if index in more and index not in lines:
                out += [(token, True) for token, _ in _split_words([word])]
    return out


#: ``find`` tests whose value is a name or path pattern, matched without the dot rule.
_FIND_PATTERNS = frozenset(
    {"-name", "-iname", "-path", "-ipath", "-wholename", "-iwholename", "-lname", "-ilname"}
)


def _find_patterns(argv: list[str]) -> list[str]:
    """The name and path patterns of a ``find`` that hands paths to a command; a regular
    expression test (``-regex``) gives ``~-``, a path the check cannot place."""
    out: list[str] = []
    for index, word in enumerate(argv[:-1]):
        if word in _FIND_PATTERNS:
            out.append(argv[index + 1])
        elif word in ("-regex", "-iregex"):
            out.append("~-")
    return out


def _split_words(words: Iterable[str]) -> list[tuple[str, bool]]:
    """Each word, then the words a shell splits it into, marked as split."""
    return [
        (token, position > 0)
        for word in words
        for position, token in enumerate(_shell_tokens(word))
    ]


def _shell_text_at(words: list[str], *, every_shell: bool = True) -> set[int]:
    """The indexes in ``words`` of a line a shell named among them runs: the word after its
    first option cluster holding ``c`` (``sh -c``, ``bash -lc``, ``bash -o pipefail -c``).
    ``every_shell=False`` counts only :data:`_SHELLS`, as before 1.2.1."""
    found: set[int] = set()
    for index, word in enumerate(words):
        name = posixpath.basename(word)
        if not (_is_shell(name) if every_shell else name in _SHELLS):
            continue
        for later in range(index + 1, min(len(words), index + 6)):
            option = words[later]
            if option.startswith("-") and not option.startswith("--") and "c" in option[1:]:
                found.add(later + 1)
                break
    return {index for index in found if index < len(words)}


def _shell_text_words(argv: list[str]) -> list[str]:
    """The words of the shell text one command hands to a shell the walk does not follow:
    every word of a :data:`_RUNS_ARGUMENTS_AS_SHELL` program (``eval``, ``script -c``), and
    the line a shell named past ``argv[0]`` runs; [] for a shell at ``argv[0]``, whose
    ``-c`` line is walked."""
    program = _program(argv[0])
    words = argv[1:]
    if program in _RUNS_ARGUMENTS_AS_SHELL:
        texts = words
    elif _is_shell(program):
        return []
    else:
        texts = [words[index] for index in sorted(_shell_text_at(words))]
    return [token for word in texts for token in (_shell_tokens(word)[1:] or [word])]


def _input_values(words: list[str], options: tuple[str, ...]) -> list[str]:
    """The values ``words`` give ``options``: ``--opt=VALUE``, ``--opt VALUE``, ``-fVALUE``,
    ``-f VALUE``, and a short option anywhere in a cluster (``-bf VALUE``)."""
    found: list[str] = []
    for index, word in enumerate(words):
        following = words[index + 1] if index + 1 < len(words) else ""
        for option in options:
            if word == option:
                found.append(following)
            elif len(option) > 2 and word.startswith(option + "="):
                found.append(word[len(option) + 1 :])
            elif (
                len(option) == 2
                and word.startswith("-")
                and not word.startswith("--")
                and option[1] in word[1:]
            ):
                found.append(word[word.index(option[1], 1) + 1 :] or following)
    return [value for value in found if value]


def _names_a_line(word: str, lines: frozenset[str]) -> str | None:
    """The line ``word`` is, or carries after ``=`` or a short option, that the walk runs
    as commands of its own (whose reads are judged there, under their own program)."""
    if not lines:
        return None
    forms = (word, word.partition("=")[2], word[2:] if word[:1] == "-" else "")
    return next((form for form in forms if form and form in lines), None)


def _identity_files(words: list[str], program: str) -> set[int]:
    """The indexes of ssh's, scp's or sftp's ``-i`` values: a key ssh authenticates with,
    which it never prints. ssh's are read only before the destination: after it come the
    words of the remote command (``ssh host sort -i FILE``)."""
    letters = {"ssh": _SSH_VALUE_LETTERS, "scp": _SCP_VALUE_LETTERS}.get(
        program, _SFTP_VALUE_LETTERS
    )
    skip: set[int] = set()
    index = 0
    while index < len(words) and words[index] != "--":
        word = words[index]
        if program == "ssh" and not word.startswith("-"):
            break
        if word.startswith("-") and not word.startswith("--"):
            for position, letter in enumerate(word[1:], start=1):
                if letter in letters:
                    attached = bool(word[position + 1 :])
                    if letter == "i":
                        skip.add(index if attached else index + 1)
                    index += 0 if attached else 1
                    break
        index += 1
    return skip


def _destination(words: list[str]) -> set[int]:
    """A copier's last operand, when it has two or more and no ``-t`` names the target."""
    operands: list[int] = []
    ended = False
    for index, word in enumerate(words):
        if not ended and word == "--":
            ended = True
        elif not ended and word.startswith("-") and word != "-":
            if word.startswith("--t") or (not word.startswith("--") and "t" in word[1:]):
                return set()
        else:
            operands.append(index)
    return {operands[-1]} if len(operands) >= 2 else set()


# ------------------------------------------------------------------ writers' destinations


class _Destination(NamedTuple):
    """A path a writer names in its arguments (1.3.2): the option that names it (or the
    program), the path, ``joined``: a source's name inside a destination directory
    (``cp evil/.git sub/`` writes ``sub/.git``), judged after the read check, so a line
    whose source is already a refused read keeps that reason; ``dots``: the name is a
    pattern whose wildcards match a leading dot (``find -name '*'``); ``base``: the
    destination a joined name sits in; and ``directory``: the path is also read as a
    directory the writer may fill with names the line does not show (a recursive copy, a
    move, a link, an extraction). A plain file copy's names are its sources' and are read
    as joined names, so ``cp settings.json .vscode/`` is not read as filling ``.vscode``.
    ``late`` (1.3.3): a path of a program 1.3.2 did not read (:data:`_DESTINATIONS_ONLY`),
    judged after every check 1.3.2 made (:meth:`ShellCommandPolicy._judge`), so a line one
    of them refuses keeps that reason (``curl -s $X`` its URL check); a refusal it brings
    is a deny all the same. ``quiet`` (1.3.5): a path a remover (:data:`_REMOVERS`) removes,
    read in each form the line gives it and never held: an undecided one stays as it was
    (``rm -f "$tmp"``), since removing a file the list does not name writes nothing.
    ``anywhere`` (1.3.5): ``target`` is a name pattern of find's, the last part of a path
    at any depth below where find starts (:meth:`ShellCommandPolicy._name_written`)."""

    option: str
    target: str
    joined: bool = False
    dots: bool = False
    base: str = ""
    directory: bool = True
    late: bool = False
    quiet: bool = False
    anywhere: bool = False


@dataclass(frozen=True)
class _Getopt:
    """A writer's options as one implementation reads them (1.3.2), from its ``--help``
    (GNU coreutils 9.12, GNU sed 4.9) or man page (macOS, FreeBSD): the short options that
    take a value (the rest of the cluster, or the next word), those that take only an
    attached one (GNU sed's ``-i``), the flags, and the long options that take a value
    (after ``=`` or as the next word), take one only after ``=``, or take none. GNU
    getopt reads options after operands (``permute``) and any unambiguous prefix of a long
    one; BSD getopt stops at the first operand and has no long options. ``negatable``:
    rsync's ``--no-OPTION`` turns off any option, long or one letter (``--no-D``)."""

    values: str = ""
    flags: str = ""
    attached: str = ""
    long_values: tuple[str, ...] = ()
    long_optional: tuple[str, ...] = ()
    long_flags: tuple[str, ...] = ()
    permute: bool = True
    negatable: bool = False


@dataclass
class _Reading:
    """What one :class:`_Getopt` reading of a writer's words found: its options with their
    values, its operands, and whether every word was one it knows. ``loose`` holds every
    word that may name a path (operands, values attached to options it does not know, and
    since 1.3.3 the values of options it knows: ``sort -y0 -o FILE``), for a reading that met
    an option it does not know; ``flags`` the options it read as
    flags (BSD ``install -T`` takes a value where GNU's ``-T`` is a flag)."""

    options: list[tuple[str, str]] = field(default_factory=list)
    operands: list[str] = field(default_factory=list)
    known: bool = True
    loose: list[str] = field(default_factory=list)
    flags: set[str] = field(default_factory=set)

    def given(self, *names: str) -> list[str]:
        """The values of the options named (``-t``, ``target-directory``), in order."""
        return [value for option, value in self.options if option in names]


def _writer_long(name: str, table: _Getopt) -> str | None:
    """The long option ``--name`` spells under ``table``: itself, or the one option it is an
    unambiguous prefix of, as GNU getopt_long reads it; None when it names none or several
    (the program then stops with an error, and the reading counts as not known). Under a
    ``negatable`` table, ``no-`` and any option it knows (``--no-perms``, ``--no-D``) is a
    flag, as rsync reads it."""
    names = (*table.long_values, *table.long_optional, *table.long_flags)
    if name in names:
        return name
    matches = [option for option in names if name and option.startswith(name)]
    if len(matches) == 1:
        return matches[0]
    negated = name.removeprefix("no-")
    if table.negatable and negated != name:
        letter = len(negated) == 1 and negated in table.flags + table.values
        if letter or _writer_long(negated, replace(table, negatable=False)) is not None:
            return name
    return None


def _read_writer(args: list[str], table: _Getopt) -> _Reading:
    """``args`` as ``table``'s getopt reads them (:class:`_Reading`)."""
    reading = _Reading()
    index = 0
    ended = False
    while index < len(args):
        word = args[index]
        index += 1
        if ended or word == "-" or not word.startswith("-"):
            reading.operands.append(word)
            reading.loose.append(word)
            ended = ended or not table.permute
            continue
        if word == "--":
            ended = True
            continue
        if word.startswith("--"):
            name, eq, value = word[2:].partition("=")
            full = _writer_long(name, table)
            if full is None:
                reading.known = False
                if eq:
                    reading.loose.append(value)
                if "$" in name:  # (1.3.3) the shell names the option: `"--$X"`
                    reading.loose.append(_INPUT_TARGET)
            elif full in table.long_values:
                if not eq and index < len(args):
                    value = args[index]
                    index += 1
                elif not eq:
                    reading.known = False
                reading.options.append((full, value))
                reading.loose.append(value)
            elif full in table.long_optional:
                reading.options.append((full, value))
                reading.loose += [value] if eq else []
            else:
                reading.known = reading.known and not eq
                reading.options.append((full, ""))
                reading.flags.add(full)
            continue
        for position, letter in enumerate(word[1:], start=1):
            rest = word[position + 1 :]
            if letter in table.attached:
                reading.options.append((f"-{letter}", rest))
                reading.loose += [rest] if rest else []
                break
            if letter in table.values:
                if not rest and index < len(args):
                    rest = args[index]
                    index += 1
                elif not rest:
                    reading.known = False
                reading.options.append((f"-{letter}", rest))
                reading.loose.append(rest)
                break
            if letter not in table.flags:
                reading.known = False
                if rest:
                    reading.loose.append(rest)
                if letter == "$":  # (1.3.3) the shell names the option: `"-$X"`, `-s$X`
                    reading.loose.append(_INPUT_TARGET)
                break
            reading.options.append((f"-{letter}", ""))
            reading.flags.add(f"-{letter}")
    return reading


def _readings(args: list[str], tables: tuple[_Getopt, ...]) -> list[_Reading]:
    """The readings of ``args`` under ``tables`` that know every word: each is how one
    implementation runs the command, and one that meets an option it does not know stops
    with an error. When none knows every word, all of them, read through their ``loose``
    words: the policy does not know which program runs, so any word may be the target."""
    readings = [_read_writer(args, table) for table in tables]
    return [reading for reading in readings if reading.known] or readings


def _copier_table(gnu_values: str, gnu_flags: str, longs: str, bsd: _Getopt) -> tuple[_Getopt, ...]:
    """A copier's readings: GNU's (every program here takes ``-S`` / ``--suffix``,
    ``-t`` / ``--target-directory`` and an optional ``--backup``), GNU's again without
    reordering (``POSIXLY_CORRECT`` set, where the line may not show it: options end at the
    first operand, so ``cp -u a -S/.git/config`` writes ``-S/.git/config``), and BSD's."""
    long_values, long_optional, long_flags = (_words(part) for part in longs.split("|"))
    gnu = _Getopt(
        values=gnu_values,
        flags=gnu_flags,
        long_values=("suffix", "target-directory", *long_values),
        long_optional=("backup", *long_optional),
        long_flags=("help", "version", "verbose", "no-target-directory", *long_flags),
    )
    return gnu, replace(gnu, permute=False), bsd


#: rsync's short flags (samba rsync 3.4 and openrsync, which macOS ships as
#: ``/usr/bin/rsync``): ``-b`` is ``--backup``; ``-t`` is ``--times``, never a target.
_RSYNC_FLAGS = "0468AabCcDdEFgHhIiJKkLlmNnOoPpqRrSstUuVvWXxyz"

#: Each copier's readings (1.3.2): GNU coreutils 9.12's ``--help`` and the BSD man page
#: (macOS, FreeBSD; OpenBSD's letters are a subset). GNU ``install -D`` and ``-T`` are
#: flags where BSD's take a value; BSD ``cp -S`` is a flag where GNU's takes one.
_COPIER_READINGS: dict[str, tuple[_Getopt, ...]] = {
    "cp": _copier_table(
        "St",
        "abdfiHlLnPpRrsTuvxZ",
        "no-preserve sparse | preserve reflink update context | archive attributes-only "
        "copy-contents debug dereference force interactive link no-clobber no-dereference "
        "one-file-system parents recursive remove-destination strip-trailing-slashes "
        "symbolic-link keep-directory-symlink",
        _Getopt(flags="acfHiLlNnPpRrSsvXx", permute=False),
    ),
    "mv": _copier_table(
        "St",
        "bfinTuvZ",
        " | update | context debug exchange force interactive no-clobber no-copy "
        "strip-trailing-slashes",
        _Getopt(flags="fhinv", permute=False),
    ),
    "install": _copier_table(
        "gmoSt",
        "bcCdDpsTvZ",
        "group mode owner strip-program | context | compare debug directory preserve-context "
        "preserve-timestamps strip",
        _Getopt(values="BDfghlMmoT", flags="bCcdpSsUv", permute=False),
    ),
    "ln": _copier_table(
        "St",
        "bdFfiLnPrsTv",
        " | | directory force interactive logical no-dereference physical relative symbolic",
        _Getopt(flags="FfhiLnPsvw", permute=False),
    ),
    "scp": (
        _Getopt(values=_SCP_VALUE_LETTERS, flags="346ABCOpqRrsTvt"),
        _Getopt(values=_SCP_VALUE_LETTERS, flags="346ABCOpqRrsTvt", permute=False),
    ),
    "rsync": (
        _Getopt(
            values=_RSYNC_VALUE_LETTERS,
            flags=_RSYNC_FLAGS,
            negatable=True,
            long_values=_words(
                "address backup-dir block-size bwlimit cc checksum-choice checksum-seed chmod "
                "chown compare-dest compress-choice compress-level config contimeout copy-as "
                "copy-dest debug dparam early-input exclude exclude-from files-from filter "
                "groupmap iconv include include-from info link-dest log-file log-file-format "
                "log-format max-alloc max-delete max-size min-size modify-window "
                "only-write-batch out-format outbuf partial-dir password-file port protocol "
                "read-batch remote-option rsh rsync-path skip-compress sockopts stderr "
                "stop-after stop-at suffix temp-dir timeout usermap write-batch zc zl"
            ),
            long_flags=_words(
                "8-bit-output acls append append-verify archive atimes backup blocking-io "
                "cache checksum compress copy-devices copy-dirlinks copy-links "
                "copy-unsafe-links crtimes cvs-exclude daemon del delay-updates delete "
                "delete-after delete-before delete-delay delete-during delete-excluded "
                "delete-missing-args devices dirs dry-run executability existing "
                "extended-attributes fake-super force from0 fsync fuzzy group hard-links help "
                "human-readable i-d i-r ignore-errors ignore-existing ignore-missing-args "
                "ignore-non-existing ignore-times implied-dirs inc-recursive inplace ipv4 ipv6 "
                "itemize-changes keep-dirlinks links list-only mkpath msgs2stderr munge-links "
                "no-cache no-detach no-implied-dirs no-motd no-super numeric-ids "
                "old-args old-d old-dirs omit-dir-times omit-link-times one-file-system "
                "open-noatime owner partial perms preallocate progress protect-args "
                "prune-empty-dirs quiet recursive relative remove-source-files safe-links "
                "secluded-args size-only sparse specials stats super times trust-sender "
                "update verbose version whole-file write-devices xattrs"
            ),
        ),
    ),
}
for _gnu in ("cp", "mv", "install", "ln"):
    _COPIER_READINGS["g" + _gnu] = _COPIER_READINGS[_gnu]
_COPIER_READINGS["openrsync"] = _COPIER_READINGS["rsync"]
#: macOS's ditto (``ditto -h``): ``ditto [options] src ... dst``, with only long options
#: taking a value (``--outBom`` writes its file).
_COPIER_READINGS["ditto"] = (
    _Getopt(
        flags="cjkvVXxz",
        long_values=("arch", "bom", "lang", "outBom", "zlibCompressionLevel"),
        long_flags=_words(
            "acl clone extattr hfsCompression keepParent noacl noclone noextattr "
            "nocache nohfsCompression nopreserveHFSCompression noqtn norsrc password "
            "persistRootless preserveHFSCompression qtn rsrc sequesterRsrc help"
        ),
    ),
)
# ---------------------------------------------- programs that run a command (1.3.3)
#
# ``unshare cp x .git/config`` ran a copy the walk never followed: a program that runs the
# command its words name was a leaf, so a policy that admits it (``default="allow"``)
# admitted what it ran, and where that wrote. Each program here is read with the options
# its help shows (util-linux 2.41, bubblewrap 0.12, firejail 0.9.74, systemd 257, polkit,
# the Debian 13 packages of the others, and macOS for caffeinate, arch and sandbox-exec),
# and the command it runs is walked beside it: the program stays a leaf an allow rule
# must name, so this only adds refusals.


class _RunnerReading(NamedTuple):
    """Where a runner's command starts in its arguments, and the options before it, each
    as ``(name, value)``: ``-x`` for a letter, the long name without dashes, or the word
    itself for a runner that compares words whole."""

    start: int
    options: list[tuple[str, str]]


_Parser = Callable[[list[str]], "_RunnerReading | None"]


def _runner_getopt(table: _Getopt) -> _Parser:
    """A runner's options as ``table``'s getopt reads them up to the first operand (each
    runner here stops there: GNU's ``+`` or BSD's getopt). An option the table does not
    know, or one missing its value, gives no reading."""

    def parse(args: list[str]) -> _RunnerReading | None:
        found: list[tuple[str, str]] = []
        index = 0
        while index < len(args):
            word = args[index]
            if word == "--":
                return _RunnerReading(index + 1, found)
            if word == "-" or not word.startswith("-"):
                return _RunnerReading(index, found)
            index += 1
            if word.startswith("--"):
                name, eq, value = word[2:].partition("=")
                full = _writer_long(name, table)
                if full is None:
                    return None
                if full in table.long_values and not eq:
                    if index >= len(args):
                        return None
                    value, index = args[index], index + 1
                elif eq and full not in table.long_values + table.long_optional:
                    return None
                found.append((full, value))
                continue
            for position, letter in enumerate(word[1:], start=1):
                rest = word[position + 1 :]
                if letter in table.attached:
                    found.append((f"-{letter}", rest))
                    break
                if letter in table.values:
                    if not rest:
                        if index >= len(args):
                            return None
                        rest, index = args[index], index + 1
                    found.append((f"-{letter}", rest))
                    break
                if letter not in table.flags:
                    return None
                found.append((f"-{letter}", ""))
        return _RunnerReading(index, found)

    return parse


def _runner_exact(
    arity: Mapping[str, int],
    *,
    equals: Iterable[str] = (),
    single: bool = False,
    known: Iterable[str] = (),
) -> _Parser:
    """A runner that compares each option word whole (bwrap, pkexec, firejail, arch):
    ``arity`` gives how many words follow each, ``equals`` the options written
    ``--name=value``, ``known`` (1.3.3) the options written as one word, with or without
    ``=value`` (firejail's), and ``single`` reads any other ``-`` word as one option.
    ``--`` ends the options. A word it does not know, or a missing value, gives no
    reading."""
    with_equals = frozenset(equals)
    one_word = frozenset(known)

    def parse(args: list[str]) -> _RunnerReading | None:
        found: list[tuple[str, str]] = []
        index = 0
        while index < len(args):
            word = args[index]
            if word == "--":
                return _RunnerReading(index + 1, found)
            if word == "-" or not word.startswith("-"):
                return _RunnerReading(index, found)
            name, eq, value = word.partition("=")
            if word in arity:
                count = arity[word]
                if index + count >= len(args):
                    return None
                found.append((word, " ".join(args[index + 1 : index + 1 + count])))
                index += 1 + count
            elif (eq and name in with_equals) or name in one_word or single:
                found.append((name, value))
                index += 1
            else:
                return None
        return _RunnerReading(index, found)

    return parse


def _getopt(
    values: str = "",
    flags: str = "",
    attached: str = "",
    long_values: str = "",
    long_optional: str = "",
    long_flags: str = "",
) -> _Parser:
    """A runner's getopt reading, from its option letters and long names."""
    return _runner_getopt(
        _Getopt(
            values=values,
            flags=flags,
            attached=attached,
            long_values=_words(long_values),
            long_optional=_words(long_optional),
            long_flags=_words(long_flags),
            permute=False,
        )
    )


@dataclass(frozen=True)
class _Runner:
    """How one program that runs a command reads its words (1.3.3). ``parse`` reads its
    options; ``lead``, words before them that are no option (setarch's ARCH); ``operands``,
    the operands before the command (a lock file, a CPU mask, a user, a time); ``number``,
    a first operand skipped when it is a number (chrt's priority); ``idle``, options after
    which it runs nothing (``-p PID``); ``directory``, options naming where the command runs;
    ``home``, run in the target user's home unless ``--keep-cwd`` (pkexec); ``shell``,
    words after the operands that make the next word a line a shell runs (``flock FILE -c
    LINE``); ``opens``, options that start a shell reading the terminal, and
    ``unreadable``, options whose effect the policy cannot see (both refused); ``env``,
    options whose ``NAME=VALUE`` the command gets; ``joined``, options with which it runs
    its words joined as a line; ``writes``, options naming a file it writes; ``expands``,
    it expands ``$`` in the command's words itself (systemd-run, refused); ``properties``,
    options setting unit properties, refused when one runs a program or sets the
    environment; ``modes``, first operands that run nothing (``torsocks on``); ``bare``,
    with no command it starts a shell that reads stdin or the terminal (``unshare -r``),
    refused as ``chroot`` with none is; ``places``, what its options make the command's
    paths mean (a sandbox's binds and private home), from its options and the words after
    them; ``programs``, options naming a program it runs besides the command (fakeroot's
    ``--faked``), walked as a command of its own."""

    parse: _Parser
    lead: int = 0
    operands: int = 0
    number: bool = False
    idle: frozenset[str] = frozenset()
    directory: frozenset[str] = frozenset()
    home: bool = False
    shell: frozenset[str] = frozenset()
    opens: frozenset[str] = frozenset()
    unreadable: frozenset[str] = frozenset()
    env: frozenset[str] = frozenset()
    joined: frozenset[str] = frozenset()
    writes: frozenset[str] = frozenset()
    expands: bool = False
    properties: frozenset[str] = frozenset()
    modes: frozenset[str] = frozenset()
    bare: bool = False
    places: Callable[[list[tuple[str, str]], list[str]], _Found] | None = None
    programs: frozenset[str] = frozenset()


def _names(text: str) -> frozenset[str]:
    return frozenset(_words(text))


#: bwrap's binds the command may write through, and what each of the others writes.
_BWRAP_BINDS = _names("--bind --bind-try --dev-bind --dev-bind-try")
_BWRAP_MADE = _names("--file --dir --chmod --lock-file")


def _same_place(source: str, place: str) -> bool:
    """Whether a bwrap bind puts ``source`` where it is (``--bind "$PWD" "$PWD"``): the same
    absolute path, or the same home or working-directory value. bwrap reads a relative
    place from the sandbox's root, so ``--bind . .`` moves the directory."""
    source, place = source.rstrip("/") or "/", place.rstrip("/") or "/"
    return source == place and (
        source.startswith(("/", "~/")) or source == "~" or bool(_PATH_VALUED.fullmatch(source))
    )


def _bwrap_places(options: list[tuple[str, str]], _rest: list[str]) -> _Found:
    """Where bwrap's command writes (1.3.3): a writable bind's source, read as a directory
    the command may fill unless the bind keeps it in place (the command's own paths are
    read as written too), both directories of an ``--overlay``, an undecided one for
    ``--bind-fd``, and the host path of each file or directory it makes (``--file``,
    ``--dir``, ``--chmod``, ``--lock-file``) under a writable bind. A ``--symlink`` beside a
    writable bind is refused: a link the sandbox makes can lead its writes anywhere the
    binds reach."""
    found = _Found()
    binds: list[tuple[str, str]] = []
    for option, value in options:
        words = value.split(" ")
        if option in _BWRAP_BINDS:
            binds.append((words[0], words[-1]))
            if not _same_place(words[0], words[-1]):
                found.filled.append((option, _runner_target(words[0])))
        elif option == "--overlay":
            found.filled += [(option, _runner_target(word)) for word in words[:2]]
        elif option == "--bind-fd":
            found.filled.append((option, _INPUT_TARGET))
    if binds and any(option == "--symlink" for option, _ in options):
        raise _Unanalyzable("bwrap makes a link beside a writable bind")
    for option, value in options:
        if option not in _BWRAP_MADE:
            continue
        path = value.split(" ")[-1]
        for source, place in binds:
            root = place.rstrip("/")
            if path == place or path.startswith(root + "/"):
                found.writes.append(
                    (option, _runner_target(source.rstrip("/") + path[len(root) :]))
                )
    return found


#: firejail's options that name a directory the command's writes land in (``--bind=A,B``:
#: writes to B land in A), and the profiles it reads from a file (system ones excepted).
#: firejail's options, firejail(1) 0.9.74, and --shell (removed in 0.9.72; read as before).
_FIREJAIL_OPTIONS = _names(
    "-? -c --allow-debuggers --allusers --apparmor --apparmor.print --appimage --bandwidth "
    "--bind --blacklist --build --caps --caps.drop --caps.keep --caps.print --cat --chroot "
    "--cpu --cpu.print --dbus-log --dbus-system --dbus-system.broadcast --dbus-system.call "
    "--dbus-system.log --dbus-system.own --dbus-system.see --dbus-system.talk --dbus-user "
    "--dbus-user.broadcast --dbus-user.call --dbus-user.log --dbus-user.own --dbus-user.see "
    "--dbus-user.talk --debug --debug-blacklists --debug-caps --debug-errnos "
    "--debug-protocols --debug-syscalls --debug-syscalls32 --debug-whitelists --defaultgw "
    "--deterministic-exit-code --deterministic-shutdown --disable-mnt --dns --dns.print "
    "--dnstrace --env --fs.print --get --help --hostname --hosts-file --icmptrace "
    "--ids-check --ids-init --ignore --include --interface --ip --ip6 --ipc-namespace "
    "--iprange --join --join-filesystem --join-network --join-or-start --keep-config-pulse "
    "--keep-dev-ntsync --keep-dev-shm --keep-fd --keep-shell-rc --keep-var-tmp "
    "--landlock.enforce --landlock.fs.execute --landlock.fs.makedev --landlock.fs.makeipc "
    "--landlock.fs.read --landlock.fs.write --list --ls --mac --machine-id "
    "--memory-deny-write-execute --mkdir --mkfile --mtu --name --net --net.print "
    "--netfilter --netfilter.print --netfilter6 --netfilter6.print --netlock --netmask "
    "--netns --netstats --nettrace --nice --no3d --noautopulse --noblacklist --nodbus "
    "--nodvd --noexec --nogroups --noinput --nonewprivs --noprinters --noprofile --noroot "
    "--nosound --notpm --notv --nou2f --novideo --nowhitelist --oom --output "
    "--output-stderr --private --private-bin --private-cache --private-cwd --private-dev "
    "--private-etc --private-home --private-opt --private-srv --private-tmp --profile "
    "--profile.print --protocol --protocol.print --put --quiet --read-only --read-write "
    "--restrict-namespaces --rlimit-as --rlimit-cpu --rlimit-fsize --rlimit-nofile "
    "--rlimit-nproc --rlimit-sigpending --rmenv --scan --seccomp --seccomp-error-action "
    "--seccomp.block-secondary --seccomp.drop --seccomp.keep --seccomp.print --shell "
    "--shutdown --snitrace --tab --timeout --tmpfs --top --trace --tracelog --tree "
    "--version --veth-name --whitelist --writable-etc --writable-run-user --writable-var "
    "--writable-var-log --x11 --xephyr-screen"
)
_FIREJAIL_FILLED = _names("--private --chroot --bind")
_FIREJAIL_PROFILES = _names("--profile --include")
_FIREJAIL_JOINS = _names("--join --join-filesystem --join-or-start")


def _firejail_places(options: list[tuple[str, str]], rest: list[str]) -> _Found:
    """Where firejail's command writes (1.3.3): ``--private=DIR`` (its home),
    ``--chroot=DIR`` and a ``--bind`` source as directories it may fill, ``--mkdir`` /
    ``--mkfile`` / ``--build=FILE``, ``--put``'s destination (held: the sandbox it names may
    map it anywhere) and ``--get``'s file in the working directory. Joining another sandbox
    and a profile read from a file are refused: their mounts are not in the line."""
    found = _Found()
    for option, value in options:
        if option in _FIREJAIL_JOINS:
            raise _Unanalyzable("firejail runs the command in a sandbox the line does not give")
        if option in _FIREJAIL_PROFILES and (
            "/" in value.lstrip(":") or not value.startswith(":") or "$" in value
        ):
            if not value.startswith("/etc/firejail/") or ".." in value or "$" in value:
                raise _Unanalyzable("firejail reads a profile the policy cannot see")
        if option in _FIREJAIL_FILLED and value:
            found.filled.append((option, _runner_target(value.split(",")[0])))
        elif option in ("--mkdir", "--mkfile", "--build") and value:
            found.writes.append((option, _runner_target(value)))
        elif option == "--put":
            found.writes += [(option, _runner_target(w)) for w in rest[1:2]]
            found.writes.append((option, _INPUT_TARGET))
        elif option == "--get":
            found.writes += [(option, _runner_target(posixpath.basename(w))) for w in rest[:1]]
    return found


_BWRAP_ARITY = (
    dict.fromkeys(
        _words(
            "--help --version --unshare-all --share-net --unshare-user --unshare-user-try "
            "--unshare-ipc --unshare-pid --unshare-net --unshare-uts --unshare-cgroup "
            "--unshare-cgroup-try --disable-userns --assert-userns-disabled --clearenv "
            "--new-session --die-with-parent --as-pid-1 --level-prefix "
            "--not-a-security-boundary"
        ),
        0,
    )
    | dict.fromkeys(
        _words(
            "--args --argv0 --userns --userns2 --pidns --uid --gid --hostname --chdir "
            "--unsetenv --lock-file --sync-fd --remount-ro --overlay-src --tmp-overlay "
            "--ro-overlay --exec-label --file-label --proc --dev --tmpfs --mqueue --dir "
            "--seccomp --add-seccomp-fd --block-fd --userns-block-fd --info-fd "
            "--json-status-fd --cap-add --cap-drop --perms --size"
        ),
        1,
    )
    | dict.fromkeys(
        _words(
            "--bind --bind-try --dev-bind --dev-bind-try --ro-bind --ro-bind-try --bind-fd "
            "--ro-bind-fd --bind-data --ro-bind-data --file --symlink --chmod --setenv"
        ),
        2,
    )
    | {"--overlay": 3}
)

_SETARCH = _Runner(
    _getopt(
        flags="hVv3BFILRSTXZ",
        long_optional="show",
        long_flags="32bit fdpic-funcptrs short-inode addr-compat-layout addr-no-randomize "
        "whole-seconds sticky-timeouts read-implies-exec mmap-page-zero 3gb 4gb uname-2.6 "
        "verbose list help version",
    ),
    idle=_names("list show -h help -V version"),
    bare=True,  # "The default program is /bin/sh."
)

#: The runners 1.3.3 reads, by program name.
_RUNNERS: dict[str, _Runner] = {
    # caffeinate(8), macOS: "dimsut:w:"
    "caffeinate": _Runner(_getopt(values="tw", flags="dimsu")),
    # flock(1), util-linux: "+sexnoFuw:E:hV?"; FILE, then the command or `-c LINE`
    "flock": _Runner(
        _getopt(
            values="wE",
            flags="sexnoFuhV",
            long_values="timeout conflict-exit-code",
            long_flags="shared exclusive unlock nonblock nonblocking nb close no-fork fcntl "
            "verbose help version",
        ),
        operands=1,
        shell=_names("-c --command"),  # nosec B604 - option names flock reads, not a call
    ),
    # unshare(1), util-linux: "+fhVmuinpCTUrR:w:S:G:cl:"
    "unshare": _Runner(
        _getopt(
            values="RwSGl",
            flags="fhVmuinpCTUrc",
            long_values="load-interp propagation root wd setuid setgid map-user map-group "
            "map-users map-groups setgroups monotonic boottime",
            long_optional="mount uts ipc net pid user cgroup time mount-proc mount-binfmt "
            "kill-child",
            long_flags="map-root-user map-current-user map-auto fork keep-caps help version",
        ),
        directory=_names("-R root -w wd"),
        idle=_names("-h help -V version"),
        bare=True,  # "If program is not given, then runs ${SHELL}"
    ),
    # nsenter(1), util-linux: "+ahVt:m::u::i::n::N:p::C::U::T::S:G:r::w::W::ecFZ"
    "nsenter": _Runner(
        _getopt(
            values="tNSG",
            attached="muinpCUTrwW",
            flags="ahVecFZ",
            long_values="target net-socket setuid setgid",
            long_optional="mount uts ipc net pid cgroup user time root wd wdns",
            long_flags="all user-parent preserve-credentials keep-caps env no-fork "
            "join-cgroup follow-context help version",
        ),
        directory=_names("-r root -w wd -W wdns"),
        idle=_names("-h help -V version"),
        bare=True,
    ),
    # taskset(1), util-linux: "+apchV"; MASK, then the command (none with -p)
    "taskset": _Runner(
        _getopt(flags="apchV", long_flags="all-tasks pid cpu-list help version"),
        operands=1,
        idle=_names("-p pid -h help -V version"),
    ),
    # chrt(1), util-linux: "+abdD:fiphmoP:T:rRvV"; PRIORITY (a number), then the command
    "chrt": _Runner(
        _getopt(
            values="DPT",
            flags="abdfiphmoRrvV",
            long_values="sched-runtime sched-period sched-deadline",
            long_flags="batch deadline fifo idle other rr reset-on-fork all-tasks max pid "
            "verbose help version",
        ),
        number=True,
        idle=_names("-p pid -m max -h help -V version"),
    ),
    # prlimit(1), util-linux: "+c::d::e::f::i::l::m::n::q::r::s::t::u::v::x::y::p:o:vVh"
    "prlimit": _Runner(
        _getopt(
            values="po",
            attached="cdefilmnqrstuvxy",
            flags="hV",
            long_values="pid output",
            long_optional="core data nice fsize sigpending memlock rss nofile msgqueue rtprio "
            "stack cpu nproc as locks rttime",
            long_flags="noheadings raw verbose help version",
        ),
        idle=_names("-p pid -h help -V version"),
    ),
    # setpriv(1), util-linux: "+dhV" and long options
    "setpriv": _Runner(
        _getopt(
            flags="dhV",
            long_values="ambient-caps inh-caps bounding-set ruid euid rgid egid reuid regid "
            "groups securebits pdeathsig ptracer selinux-label apparmor-profile "
            "landlock-access landlock-rule seccomp-filter",
            long_flags="dump nnp no-new-privs clear-groups keep-groups init-groups reset-env "
            "help version",
        ),
        idle=_names("-d dump -h help -V version"),
    ),
    # setarch(8), util-linux: ARCH, then "+hVv3BFILRSTXZ"; its architecture names take none
    "setarch": replace(_SETARCH, lead=1),
    **dict.fromkeys(("linux32", "linux64", "i386", "x86_64", "uname26"), _SETARCH),
    # numactl(8), numactl 2.0, its usage's options
    "numactl": _Runner(
        _getopt(
            values="iwpPCNmLoMISf",
            flags="ablsHtuTdD",
            long_values="interleave weighted-interleave preferred preferred-many physcpubind "
            "cpunodebind membind length offset shmmode shmid shm file cpubind",
            long_flags="all balancing localalloc show hardware cpu-compress version strict "
            "huge touch dump dump-nodes",
        ),
        idle=_names("-s show -H hardware version"),
    ),
    # cpulimit(1), cpulimit 3.1: "p:e:P:l:c:s:bfqkmrvzh"
    "cpulimit": _Runner(
        _getopt(
            values="pePlcs",
            flags="bfqkmrvzh",
            long_values="pid exe path limit cpu signal",
            long_flags="background foreground quiet kill restore monitor-forks verbose lazy help",
        ),
        idle=_names("-p pid -e exe -P path -h help"),
    ),
    # sshpass(1): "+f:d:p:P:he::Vv"
    "sshpass": _Runner(_getopt(values="fdpP", attached="e", flags="hVv")),
    # cgexec(1), libcgroup: "+g:shbr" and --sticky
    "cgexec": _Runner(_getopt(values="g", flags="shbr", long_flags="sticky help")),
    # ssh-agent(1), OpenSSH: "cDdksE:a:O:P:t:"; -a names the socket it creates
    "ssh-agent": _Runner(
        _getopt(values="EaOPt", flags="cDdks"),
        idle=_names("-k -D -d"),
        writes=_names("-a"),
    ),
    # sandbox-exec(1), macOS: "f:n:p:D:"
    "sandbox-exec": _Runner(_getopt(values="fnpD")),
    # xvfb-run(1), Debian: "+ae:f:hn:lp:s:w:"; -e and -f name files it writes
    "xvfb-run": _Runner(
        _getopt(
            values="efnpsw",
            flags="ahl",
            long_values="error-file auth-file server-num xauth-protocol server-args wait",
            long_flags="auto-servernum help listen-tcp",
        ),
        writes=_names("-e error-file -f auth-file"),
    ),
    # fakeroot(1): "l:f:i:s:ub:vh"; -s names the file it saves its state to
    "fakeroot": _Runner(
        _getopt(
            values="lfisb",
            flags="uvh",
            long_values="lib faked fd-base",
            long_flags="unknown-is-real version help",
        ),
        writes=_names("-s"),
        # (1.3.3) --faked names the daemon it starts; -l / --lib a library every program
        # the command runs loads
        programs=_names("faked"),
        unreadable=_names("-l lib"),
        idle=_names("-v version -h help"),
        bare=True,  # "fakeroot ... [--] [command]": $SHELL when none is given
    ),
    # gosu, su-exec, s6-setuidgid: USER, then the command
    **dict.fromkeys(("gosu", "su-exec", "s6-setuidgid"), _Runner(_runner_exact({}), operands=1)),
    # eatmydata, nocache ("n:"), unbuffer, catchsegv: the command after their few options
    "eatmydata": _Runner(_runner_exact({})),
    "nocache": _Runner(_getopt(values="n")),
    "unbuffer": _Runner(_runner_exact({"-p": 0})),
    "catchsegv": _Runner(_runner_exact({})),
    # proxychains(1), proxychains4: "-q", "-f FILE"
    **dict.fromkeys(("proxychains", "proxychains4"), _Runner(_runner_exact({"-q": 0, "-f": 1}))),
    # torsocks(1): a shell script that reads these words in order; --shell opens a shell
    "torsocks": _Runner(
        _runner_exact(
            dict.fromkeys(_words("-u --user -p --pass -a --address -P --port"), 1)
            | dict.fromkeys(
                _words("-d --debug -i --isolate -6 --ipv6 -h --help --version --shell"), 0
            )
        ),
        opens=_names("--shell"),
        idle=_names("-h --help --version"),
        modes=_names("on off show sh"),
    ),
    # faketime(1): its switches, TIMESTAMP, then the command
    "faketime": _Runner(
        _runner_exact(
            dict.fromkeys(_words("-m -f --exclude-monotonic --disable-shm"), 0)
            | dict.fromkeys(_words("-p --date-prog"), 1)
        ),
        operands=1,
        programs=_names("--date-prog"),  # (1.3.3) the date program it runs
    ),
    # dbus-run-session(1): --config-file=, --dbus-daemon=, then the command
    "dbus-run-session": _Runner(
        _runner_exact({"--help": 0, "--version": 0}, equals=("--config-file", "--dbus-daemon")),
        # (1.3.3) the daemon it starts, and a bus configuration that names programs to run
        programs=_names("--dbus-daemon"),
        unreadable=_names("--config-file"),
        idle=_names("--help --version"),
    ),
    # dbus-launch(1)
    "dbus-launch": _Runner(
        _runner_exact(
            dict.fromkeys(
                _words(
                    "--version --help --sh-syntax --csh-syntax --auto-syntax --binary-syntax "
                    "--close-stderr --exit-with-session --exit-with-x11"
                ),
                0,
            ),
            equals=("--autolaunch", "--config-file"),
        ),
        idle=_names("--help --version"),
    ),
    # pkexec(1), polkit 126: words compared whole; the command runs in the target user's
    # home unless --keep-cwd
    "pkexec": _Runner(
        _runner_exact(
            dict.fromkeys(_words("--user -u"), 1)
            | dict.fromkeys(_words("--keep-cwd --version --help --disable-internal-agent"), 0)
        ),
        home=True,
        idle=_names("--version --help"),
        bare=True,  # "If no PROGRAM is given, the default shell will be run"
    ),
    # arch(1), macOS: -arch NAME, -d NAME, -e NAME=VALUE; -c, -h, -32, -64, -ARCHNAME
    "arch": _Runner(
        _runner_exact({"-arch": 1, "-d": 1, "-e": 1}, single=True),
        env=_names("-e"),
        idle=_names("-h"),
    ),
    # valgrind(1), 3.24: each option one word (`--tool=memcheck`); --log-file, --xml-file
    # and (1.3.3) each tool's output file name files it writes, and --vgdb-prefix the
    # FIFOs its gdbserver makes
    "valgrind": _Runner(
        _runner_exact({}, single=True),
        writes=_names(
            "--log-file --xml-file --xtree-memory-file --xtree-leak-file --cachegrind-out-file "
            "--callgrind-out-file --massif-out-file --dhat-out-file --bb-out-file --pc-out-file"
        ),
        places=lambda options, _rest: _Found(
            writes=[
                (o, _runner_target(v + "-from-vgdb-to-vgdb"))
                for o, v in options
                if o == "--vgdb-prefix"
            ]
        ),
        idle=_names("-h --help --help-debug --help-dyn-options --version"),
    ),
    # bwrap(1), bubblewrap 0.12: words compared whole, each with its count of values;
    # --args reads more of them from a file descriptor
    "bwrap": _Runner(
        _runner_exact(_BWRAP_ARITY),
        places=_bwrap_places,
        directory=_names("--chdir"),
        env=_names("--setenv"),
        unreadable=_names("--args"),
        idle=_names("--help --version"),
    ),
    # firejail(1), 0.9.74: each option one word (`--private=DIR`); --shell=PROGRAM (not
    # none) and -c run the words joined, as a line; --output and the like write files;
    # an option the man page does not list is refused (the removed --overlay family puts
    # writes elsewhere)
    "firejail": _Runner(
        _runner_exact({}, known=_FIREJAIL_OPTIONS),
        joined=_names("-c --shell"),
        directory=_names("--private-cwd"),
        env=_names("--env"),
        writes=_names("--output --output-stderr --trace --dbus-log"),
        places=_firejail_places,
        # what it prints and runs nothing for; any other option with no program starts a shell
        idle=_names(
            "--list --tree --top --version --help --netstats --ls --get --put --shutdown --cat "
            "--debug-caps --debug-errnos --debug-syscalls --debug-protocols"
        ),
        bare=True,
    ),
    # systemd-run(1), systemd 257
    "systemd-run": _Runner(
        _getopt(
            values="HMupE",
            flags="hrdtPqGS",
            long_values="host machine unit property description slice expand-environment "
            "service-type uid gid nice working-directory setenv json background "
            "path-property socket-property timer-property on-active on-boot on-startup "
            "on-unit-active on-unit-inactive on-calendar",
            long_flags="help version no-ask-password user system scope slice-inherit "
            "no-block remain-after-exit wait send-sighup same-dir pty pipe quiet collect "
            "shell ignore-failure on-timezone-change on-clock-change",
        ),
        directory=_names("working-directory"),
        opens=_names("-S shell"),
        env=_names("-E setenv"),
        expands=True,
        properties=_names("-p property path-property socket-property timer-property"),
        idle=_names("-h help version"),
    ),
}


def _in_directory(directory: str, command: list[str]) -> str:
    """``command`` as a line run after ``cd`` into ``directory`` (1.3.3): its relative
    writes are read there. A ``$`` in the directory is left live, so an undecided one holds
    them, as ``cd "$D"`` does; a home (``~USER``) is read as the shell reads it."""
    if directory.startswith("~") and "/" not in directory and _SAFE_USER.fullmatch(directory[1:]):
        place = directory
    elif "$" in directory:
        place = '"' + "".join("\\" + c if c in '"\\`' else c for c in directory) + '"'
    else:
        place = shlex.quote(directory)
    return f"cd -- {place} && {shlex.join(command)}"


_SAFE_USER = re.compile(r"[A-Za-z0-9_.-]*", re.ASCII)
#: systemd unit properties that run a program or set its environment (``ExecStartPre=``,
#: ``Environment=``, ``EnvironmentFile=``), read case-folded.
_RUNNING_PROPERTIES = ("exec", "environment")
#: systemd-run properties (1.3.3) that only limit, schedule or describe the command
#: (systemd.resource-control(5), systemd.exec(5), systemd.service(5), systemd.kill(5),
#: systemd.timer(5), systemd.path(5)): names no path the command writes through, no program,
#: no environment and no other view of the file system. Read case-folded. Any other
#: property is refused, but ``StandardOutput=`` / ``StandardError=`` (a ``file:``,
#: ``append:`` or ``truncate:`` path is a write) and ``WorkingDirectory=`` (read as a
#: directory the command runs in): ``BindPaths=``, ``RootDirectory=`` or ``StandardInput=``
#: would change what the walked command's paths mean or what it reads.
_QUIET_PROPERTIES = frozenset(
    _words(
        "cpuaccounting cpuweight startupcpuweight cpuquota cpuquotaperiodsec allowedcpus "
        "startupallowedcpus allowedmemorynodes startupallowedmemorynodes cpushares "
        "startupcpushares memoryaccounting memorymin memorylow startupmemorylow memoryhigh "
        "startupmemoryhigh memorymax startupmemorymax memoryswapmax startupmemoryswapmax "
        "memoryzswapmax startupmemoryzswapmax memoryzswapwriteback memorylimit "
        "memorypressurewatch memorypressurethresholdsec tasksaccounting tasksmax ioaccounting "
        "ioweight startupioweight blockioaccounting blockioweight startupblockioweight "
        "managedoomswap managedoommemorypressure managedoommemorypressurelimit "
        "managedoompreference coredumpreceive nice cpuschedulingpolicy cpuschedulingpriority "
        "cpuschedulingresetonfork cpuaffinity numapolicy numamask ioschedulingclass "
        "ioschedulingpriority oomscoreadjust oompolicy timerslacknsec personality "
        "limitcpu limitfsize limitdata limitstack limitcore limitrss limitnofile limitas "
        "limitnproc limitmemlock limitlocks limitsigpending limitmsgqueue limitnice "
        "limitrtprio limitrttime umask user group supplementarygroups dynamicuser "
        "nonewprivileges privatenetwork privatetmp privatedevices privateipc privateusers "
        "privatepids protectsystem protecthome protectkerneltunables protectkernelmodules "
        "protectkernellogs protectcontrolgroups protectclock protecthostname protectproc "
        "procsubset restrictrealtime restrictsuidsgid restrictnamespaces "
        "restrictaddressfamilies restrictfilesystems memorydenywriteexecute lockpersonality "
        "systemcallfilter systemcallarchitectures systemcallerrornumber systemcalllog "
        "capabilityboundingset ambientcapabilities removeipc keyringmode devicepolicy "
        "deviceallow ipaddressallow ipaddressdeny readonlypaths inaccessiblepaths "
        "readwritepaths execpaths noexecpaths description documentation runtimemaxsec "
        "runtimerandomizedextrasec timeoutsec timeoutstartsec timeoutstopsec timeoutabortsec "
        "timeoutstartfailuremode timeoutstopfailuremode watchdogsec watchdogsignal restart "
        "restartsec restartsteps restartmaxdelaysec restartmode restartpreventexitstatus "
        "restartforceexitstatus remainafterexit type killmode killsignal restartkillsignal "
        "sendsighup sendsigkill finalkillsignal successexitstatus collectmode "
        "startlimitburst startlimitintervalsec startlimitaction failureaction successaction "
        "jobtimeoutsec jobrunningtimeoutsec oncalendar onactivesec onbootsec onstartupsec "
        "onunitactivesec onunitinactivesec accuracysec randomizeddelaysec fixedrandomdelay "
        "persistent wakesystem remainafterelapse pathexists pathexistsglob pathchanged "
        "pathmodified directorynotempty"
    )
)
#: systemd specifiers a ``StandardOutput=file:`` path may hold that name one place.
_SYSTEMD_SPECIFIERS = {
    "%": ("%",),
    "h": ("~", "/root"),
    "T": ("/tmp",),  # nosec B108 - a path read, never one opened
    "V": ("/var/tmp",),  # nosec B108 - a path read, never one opened
}


def _systemd_paths(path: str) -> list[str]:
    """``path`` with systemd's specifiers put in (1.3.3): ``%h`` as either home, ``%T``,
    ``%V`` and ``%%``; any other one is decided only when the unit runs, and so is a path
    with more readings than :data:`_MAX_VARIANTS`, so the path is undecided."""
    paths = [""]
    index = 0
    while index < len(path):
        char = path[index]
        if char != "%":
            paths = [p + char for p in paths]
            index += 1
            continue
        token = path[index + 1 : index + 2]
        if token not in _SYSTEMD_SPECIFIERS:
            return [_INPUT_TARGET]
        if len(paths) * len(_SYSTEMD_SPECIFIERS[token]) > _MAX_VARIANTS:
            return [_INPUT_TARGET]
        paths = [p + each for p in paths for each in _SYSTEMD_SPECIFIERS[token]]
        index += 2
    return paths


def _property_effects(name: str, value: str) -> tuple[list[tuple[str, str]], list[str]]:
    """The writes and working directories a systemd-run property names (1.3.3), or
    :class:`_Unanalyzable` for one :data:`_QUIET_PROPERTIES` does not list. A
    ``WorkingDirectory=-DIR`` (no error when DIR is missing) also gives ``""``: the unit's
    own directory, where it runs when DIR is missing."""
    key, _eq, setting = value.partition("=")
    key = key.strip().casefold()
    setting = setting.strip()
    if key.startswith(_RUNNING_PROPERTIES):
        raise _Unanalyzable(f"{_label(name)} sets a property that runs a program")
    if key in ("standardoutput", "standarderror"):
        kind, colon, path = setting.partition(":")
        if colon and kind.casefold() in ("file", "append", "truncate"):
            return [("-p", each) for each in _systemd_paths(path)], []
        return [], []
    if key == "workingdirectory":
        if not setting:
            return [], []
        optional = [""] if setting.startswith("-") else []
        return [], [*_systemd_paths(setting.removeprefix("-")), *optional]
    if key not in _QUIET_PROPERTIES:
        raise _Unanalyzable(f"{_label(name)} sets a property the policy does not read")
    return [], []


def _runner_target(value: str) -> str:
    """A runner's write target: valgrind's ``%q{VAR}`` names an environment variable."""
    return _INPUT_TARGET if "%q{" in value or "$" in value else value


def _run_command(argv: list[str]) -> _Found:
    """What a :data:`_RUNNERS` program runs and writes (1.3.3): its command as an argv,
    again after a ``cd`` into a directory an option names, a line ``-c`` or ``--shell``
    hands a shell, and the files its options write. An option it does not know is
    refused: a guess could take the command for a value."""
    name = _tool_name(argv[0])
    runner = _RUNNERS[name]
    args = argv[1:]
    if runner.lead and args and not args[0].startswith("-"):
        args = args[runner.lead :]
    reading = runner.parse(args)
    if reading is None:
        raise _Unanalyzable(f"{_label(name)} is given an option the policy does not know")
    options = reading.options
    names = {option for option, _ in options}
    if names & runner.unreadable:
        raise _Unanalyzable(f"{_label(name)} reads options the policy cannot see")
    if names & runner.opens:
        raise _Unanalyzable(f"{_label(name)} starts a shell that reads the terminal")
    property_writes: list[tuple[str, str]] = []
    property_places: list[str] = []
    for option, value in options:
        if option in runner.properties:
            writes, places = _property_effects(name, value)
            property_writes += writes
            property_places += places
    found = _Found(writes=[(o, _runner_target(v)) for o, v in options if o in runner.writes])
    found.launched += [i for o, v in options if o in runner.programs for i in _as_program(v)]
    found.writes += property_writes
    rest = args[reading.start :][runner.operands :]
    if runner.places is not None:
        placed = runner.places(options, rest)
        found.writes += placed.writes
        found.filled += placed.filled
    if runner.number and rest and _ascii_digits(rest[0]):
        rest = rest[1:]
    if rest and rest[0] in runner.shell:
        found.launched += rest[1:2]
        return found
    if runner.bare and not rest and not names & runner.idle:
        raise _Unanalyzable(f"{_label(name)} with no command starts a shell that reads stdin")
    if not rest or names & runner.idle or (rest[0] in runner.modes and len(rest) == 1):
        return found
    expanding = [v.casefold() for o, v in options if o == "expand-environment"]
    if runner.expands and any("$" in word for word in rest):
        if not expanding or expanding[-1] not in ("no", "false", "0", "off"):
            raise _Unanalyzable(f"{_label(name)} expands variables in the command it runs")
    assignments = [
        "=".join(v.split(" ", 1)) if o == "--setenv" else v
        for o, v in options
        if o in runner.env and "=" in ("=".join(v.split(" ", 1)) if o == "--setenv" else v)
    ]
    found.launched.append([*assignments, *rest])
    own_place = "" in property_places  # `WorkingDirectory=-DIR` with DIR missing
    property_places = [place for place in property_places if place]
    places = [v for o, v in options if o in runner.directory and v] + property_places
    if runner.home and "--keep-cwd" not in names:
        users = [v for o, v in options if o in ("--user", "-u")]
        places.append(f"~{users[-1]}" if users else "/root")
    if name == "systemd-run" and (
        own_place
        or not (names & {"scope", "-d", "same-dir", "working-directory"} or property_places)
    ):
        places.append("~" if "user" in names else "/")  # a service's own working directory
    found.launched += [_in_directory(place, rest) for place in places]
    for option, value in options:
        if option in runner.joined and not (option == "--shell" and value == "none"):
            found.launched.append(" ".join(rest))
    return found


_LAUNCHING_OPTIONS.update(dict.fromkeys(_RUNNERS, _run_command))

#: script's readings (1.3.3): util-linux 2.41 (``script [options] [file]``, the command in
#: ``-c``, the logs in ``-B`` / ``-I`` / ``-O`` / ``-T`` / ``-t[FILE]``) and BSD
#: (``script [-aeFkqr] [-t time] [file [command ...]]``; ``-p`` and ``-T`` play a file back).
_SCRIPT_READINGS = (
    _Getopt(
        values="BcEIOoTm",
        attached="t",
        flags="aefqVh",
        long_values=_words(
            "command echo log-in log-out log-io log-timing logging-format output-limit"
        ),
        long_optional=("timing",),
        long_flags=_words("append flush force quiet version help"),
    ),
    _Getopt(values="tT", flags="adeFfkpqr", permute=False),
)
#: util-linux script's options that name a file it writes.
_SCRIPT_LOGS = frozenset(_words("-B -I -O -T log-in log-out log-io log-timing -t timing"))
#: The util-linux script logs that take the place of the typescript operand.
_SCRIPT_REPLACING = frozenset(_words("-B -I -O log-in log-out log-io"))


def _script_runs(argv: list[str]) -> _Found:
    """What ``script`` runs and writes (1.3.3) under util-linux's reading and BSD's: the
    line ``-c`` hands a shell, BSD's command after the file, and the typescript and logs it
    writes (``typescript`` when no file is named). An option neither reading knows is
    refused, and so is a reading with no command, in which script starts a shell that
    reads stdin or the terminal (``echo LINE | script -q /dev/null``)."""
    gnu, bsd = (_read_writer(argv[1:], table) for table in _SCRIPT_READINGS)
    if not (gnu.known or bsd.known):
        raise _Unanalyzable("script is given an option the policy does not know")
    gnu_names = {option for option, _value in gnu.options}
    bsd_names = {option for option, _value in bsd.options}
    if (
        gnu.known
        and not gnu_names & {"-c", "command", "-V", "version", "-h", "help"}
        and len(gnu.operands) <= 1
    ) or (bsd.known and not bsd_names & {"-p", "-T"} and len(bsd.operands) <= 1):
        raise _Unanalyzable("script with no command starts a shell that reads stdin")
    found = _Found()
    if gnu.known:
        found.launched += gnu.given("-c", "command")
        found.writes += [(o, v) for o, v in gnu.options if o in _SCRIPT_LOGS and v]
        # the file operand is the typescript unless -B, -I or -O names the logs (script.c:
        # "default if no --log-* specified"); a timing log (-T, -t) replaces nothing
        if gnu.operands or not gnu_names & _SCRIPT_REPLACING:
            found.writes.append(("script", (gnu.operands or ["typescript"])[0]))
    if bsd.known and not {"-p", "-T"} & {option for option, _ in bsd.options}:
        found.writes.append(("script", (bsd.operands or ["typescript"])[0]))
        if len(bsd.operands) > 1:
            found.launched.append(bsd.operands[1:])
    return found


_LAUNCHING_OPTIONS["script"] = _script_runs


#: bun's options as bun reads them (1.3.8, ``bun --help`` 1.3): ``-e`` / ``--eval`` and ``-p``
#: / ``--print`` run their value as code, as node's do; ``-r``, ``-c`` and ``-F`` take one.
_BUN_GRAMMAR = _Grammar(
    inline=frozenset("ep"),
    values=frozenset("rcF"),
    long_inline=frozenset({"--eval", "--print"}),
    long_values=frozenset({"--preload", "--config", "--filter"}),
)
#: deno's global options that take the next word (``deno --help`` 2.9).
_DENO_VALUES = frozenset({"-L", "--log-level"})


def _runtime_inline(argv: list[str]) -> list[Inner]:
    """(1.3.8) deno, bun and tsx given code on their command line, refused as ``node -e``
    is (:class:`_InlineCode`): ``deno eval`` and ``deno repl --eval``, bun's
    ``-e`` / ``--eval`` / ``-p`` / ``--print`` (:data:`_BUN_GRAMMAR`), tsx's, which are
    node's (:data:`_NODE_GRAMMAR`, ``--import data:`` included), and a ``data:`` URL deno
    or bun runs as its script or a module (``deno run 'data:text/javascript,...'``).
    Spellings from ``deno --help`` (2.9), ``bun --help`` (1.3) and tsx 4.21's option
    table. The command stays a leaf an allow rule must name."""
    program = _program(argv[0]).rpartition("/")[2]
    args = argv[1:]
    if program == "tsx":
        option = _NODE_GRAMMAR.inline_option(args)
    elif program == "bun":
        option = _BUN_GRAMMAR.inline_option(args) or _data_url_word(args)
    else:
        option = _deno_inline(args) or _data_url_word(args)
    if option:
        raise _InlineCode(f"it runs inline code ({option})")
    return []


def _deno_inline(args: list[str]) -> str:
    """The inline-code form of deno's arguments (1.3.8): ``eval`` as its subcommand, after
    any global options, or ``repl`` with ``--eval``; else ""."""
    index = 0
    while index < len(args) and args[index].startswith("-"):
        index += 2 if args[index] in _DENO_VALUES else 1
    command = args[index] if index < len(args) else ""
    if command == "eval":
        return "deno eval"
    rest = args[index + 1 :]
    if command == "repl" and any(word.split("=", 1)[0] == "--eval" for word in rest):
        return "--eval"
    return ""


def _data_url_word(args: list[str]) -> str:
    """``data: URL`` when a word, or an option's ``=`` value, is a ``data:`` URL (1.3.8),
    which deno and bun run as code; else ""."""
    for word in args:
        value = word.split("=", 1)[1] if word.startswith("-") and "=" in word else word
        if value[:5].casefold() == "data:":
            return "data: URL"
    return ""


_LAUNCHING_OPTIONS.update(dict.fromkeys(("deno", "bun", "tsx"), _runtime_inline))
#: The programs whose command is walked beside them (1.3.3).
_RUNNER_PROGRAMS = frozenset(_RUNNERS) | {"script"}


#: tee's readings (1.3.2): GNU coreutils 9.12 and BSD.
_TEE_READINGS = (
    _Getopt(
        flags="aip",
        long_optional=("output-error",),
        long_flags=("append", "ignore-interrupts", "help", "version"),
    ),
    _Getopt(flags="ai", permute=False),
)
#: sed's readings (1.3.2): GNU sed 4.9 (``-i[SUFFIX]``, ``--in-place[=SUFFIX]``) and BSD
#: (``-i extension`` and ``-I extension``, the extension a word of its own when not attached:
#: ``sed -i 's/a/b/' f`` takes the script as the extension there).
_SED_READINGS = (
    _Getopt(
        values="efl",
        attached="i",
        flags="bEnrsuz",
        long_values=("expression", "file", "line-length"),
        long_optional=("in-place",),
        long_flags=_words(
            "binary debug follow-symlinks help null-data zero-terminated posix quiet silent "
            "regexp-extended sandbox separate unbuffered version"
        ),
    ),
    _Getopt(values="efiI", flags="EHalnru", permute=False),
)
#: Where a value the shell or a wrapper gives decides the path (1.3.2): ``xargs`` input
#: after a writer's words, ``UNZIP=`` options, find's ``{}`` with no ``-name``. A write
#: holding it is held, whatever values the line gives.
_INPUT_TARGET = "${input}"


def _remote_operand(word: str) -> bool:
    """Whether rsync or scp reads ``word`` as another host's path: ``rsync://`` / ``scp://``,
    or a ``:`` before the first ``/`` (``host:path``, ``host::module``), whose host part the
    line decides (a ``$`` there may hold a ``/``, making it a local path)."""
    if word.casefold().startswith(("rsync://", "scp://")):
        return True
    head, _slash, _ = word.partition("/")
    host, colon, _ = head.partition(":")
    return bool(colon) and bool(host) and not _undecided(host)


def _source_names(sources: list[str], whole: bool, contents: bool) -> list[str]:
    """The names a copier gives its sources inside a destination directory: each source's
    last part (``evil/.git`` copied into ``sub/`` is ``sub/.git``), or with ``whole``
    (``cp --parents``, ``rsync -R``) its whole relative path, and for rsync also the part
    after a ``/./``, a trailing ``/`` included. ``contents``: without ``whole``, a source
    ending in ``/`` gives its contents (rsync), which the policy does not read. A name the
    shell decides (``$``, a glob, a brace) is kept: the redirect check reads its values
    and patterns, and holds what it cannot read."""
    names: list[str] = []
    for source in sources:
        path = source.partition(":")[2] if _remote_operand(source) else source
        if whole:
            names += [part.strip("/") for part in (path, path.partition("/./")[2]) if part]
        elif not (contents and source.endswith("/")):
            names.append(posixpath.basename(path.rstrip("/")))
    return [name for name in dict.fromkeys(names) if name and name not in (".", "..")]


def _copier_writes(program: str, args: list[str], *, posix: bool = False) -> list[_Destination]:
    """Where cp, mv, install, ln, rsync, scp and ditto write, under each reading of their
    options (:func:`_readings`): the ``-t`` / ``--target-directory`` values (coreutils'
    only: rsync's ``-t`` is ``--times``), else (``install -d``) every operand, else the last
    of two or more operands (of one, for ``ln``: a link named after it, here), and inside
    it each source's name (:func:`_source_names`) unless the destination is that source's
    backup (:func:`_backup_of`) and the command fills no directory (1.3.3: ``cp -r .git
    .git.bak`` writes ``.git.bak/.git`` when that directory exists); then what
    :func:`_side_writes` adds. A reading that meets
    an option it does not know counts every word as a target. rsync and scp write only a
    local destination, a loopback host's included (:func:`_loopback_path`). ``posix``:
    the line sets ``POSIXLY_CORRECT``, so rsync and ditto stop reading options at the
    first operand too."""
    writes: list[_Destination] = []
    synced = program in ("rsync", "openrsync")
    remote = synced or program == "scp"
    tables = _COPIER_READINGS[program]
    if posix:
        tables += tuple(replace(table, permute=False) for table in tables if table.permute)
    for reading in _readings(args, tables):
        filling = _fills_directories(program, reading)
        given = [] if remote else reading.given("-t", "target-directory")
        sources: list[str] = []
        names: list[str] = []
        if not reading.known:
            targets = [*reading.loose, *given]
        else:
            targets, sources = _copier_targets(program, reading, given)
            whole = reading.given("-R", "relative") if synced else reading.given("parents")
            if program == "ditto":
                whole = []
            flat = {"-T", "no-target-directory"} & reading.flags and not remote
            if not flat:  # ditto too: a file source lands inside the directory (1.3.2)
                names = _source_names(sources, bool(whole) and program != "scp", synced)
            # a name the shell or find decides is not read whole: the directory is
            filling = filling or any(_undecided(name) for name in names)
        if remote:
            local = [_loopback_path(target) for target in targets if _remote_operand(target)]
            targets = [target for target in targets if not _remote_operand(target)]
            targets += [path for path in local if path]
        joined = [
            _Destination(
                program,
                posixpath.join(target, name),
                joined=True,
                base=target,
                directory=filling,
            )
            for target in targets
            if not _undecided(target)
            for name in names
            # (1.3.3) a backup-named directory that exists takes the name inside it too
            if given or target.endswith("/") or filling or not _backup_of(target, name)
        ]
        writes += [_Destination(program, target, directory=filling) for target in targets]
        writes += joined
        if program in ("mv", "gmv") or (synced and "remove-source-files" in reading.flags):
            # (1.3.5) a source it moves away is removed, read as a remover's path is:
            # `mv .codex/hooks.json /tmp/x`, and never held (`mv src/*.py lib/`); a source
            # on a loopback host is a local path (`localhost:.codex/hooks.json`). Judged in
            # the late pass, so a refused read of the source keeps that reason.
            moved = [
                _loopback_path(source)
                if remote and (_remote_operand(source) or _BRACKETED_HOST.match(source))
                else source
                for source in sources
            ]
            writes += [
                _Destination(program, source, quiet=True, late=True)
                for source in moved
                if source and source != _INPUT_TARGET
            ]
        written = [*targets, *(write.target for write in joined)]
        writes += _side_writes(program, reading, targets, written, sources)
        if program == "scp" and "-t" in reading.flags:
            # (1.3.2) sink mode, scp's own other end: it writes the names its stdin sends
            writes.append(_Destination(program, _INPUT_TARGET))
    return writes


#: The options that make a copier copy directories (1.3.2): GNU and BSD cp's and scp's
#: recursion, rsync's recursion, ``--dirs``, ``--relative`` and ``--mkpath`` (which make
#: directories) and ``--files-from`` (which implies ``--dirs``), install's ``-d``.
_FILLING_OPTIONS = frozenset(
    {"-r", "-R", "-a", "-d", "recursive", "archive", "dirs", "relative", "mkpath"}
    | {"files-from", "directory"}
)


def _fills_directories(program: str, reading: _Reading) -> bool:
    """Whether a copier's destination is also read as a directory it may fill with names
    the line does not show (:attr:`_Destination.directory`): mv, ln and ditto always, a
    reading with an option it does not know too, and cp, install, rsync and scp with an
    option of :data:`_FILLING_OPTIONS` (cp's ``-d`` is ``--no-dereference`` and scp has
    none, but reading them as filling only adds checks)."""
    if program in ("mv", "gmv", "ln", "gln", "ditto") or not reading.known:
        return True
    given = {option for option, _value in reading.options}
    return bool(given & _FILLING_OPTIONS)


#: What a backup's name adds to its file's (1.3.2): ``.bak``, ``.orig``, ``~``, ``.1``,
#: ``-20261218`` and the like, as people and tools name them.
_BACKUP_SUFFIX = re.compile(
    r"(?:[._-]?(?:bak|backup|orig|old|save|sav|prev|bk|copy|tmp)[._-]?[0-9]*|[._-][0-9]{1,14})"
    r"~?|~",
    re.ASCII | re.IGNORECASE,
)


def _backup_of(target: str, name: str) -> bool:
    """Whether a copier's destination ``target`` is named as a backup of its source ``name``
    (``cp ~/.bashrc ~/.bashrc.bak``): then a plain copy is read as the file it names, not
    as a directory holding the source's name. A command that may fill a directory
    (:func:`_fills_directories`: ``cp -r``, ``mv``) still is (1.3.3), since a directory so
    named may already exist."""
    base = posixpath.basename(target).lstrip(".")
    stem = name.lstrip(".")
    if not stem or _undecided(name) or not base.casefold().startswith(stem.casefold()):
        return False
    return bool(_BACKUP_SUFFIX.fullmatch(base[len(stem) :]))


#: Host names and addresses that are this machine (1.3.2): scp and rsync to them write here.
_LOOPBACK_NAMES = frozenset({"localhost", "localhost.localdomain", "ip6-localhost", "::1"})
#: An rsync or scp operand on a bracketed IPv6 host (``[::1]:path``, ``user@[::1]:path``),
#: which :func:`_remote_operand` reads as a local glob; read as remote only for a source
#: it removes (1.3.5): a destination keeps 1.3.4's reading, an undecided target.
_BRACKETED_HOST = re.compile(r"(?:[^@/]*@)?\[[^]/]*\]:")


def _loopback_path(word: str) -> str:
    """The local path an rsync or scp operand names on a loopback host (1.3.2):
    ``localhost:.bashrc`` is ``~/.bashrc`` (the remote side starts in the user's home),
    ``127.0.0.1:/etc/x`` is ``/etc/x``, an rsync daemon module an undecided target;
    ``""`` for another host."""
    if word.casefold().startswith(("rsync://", "scp://")):
        rest = word.partition("://")[2]
        host, slash, path = rest.partition("/")
        path = "/" + path if slash else ""
        daemon = word.casefold().startswith("rsync://")
    else:
        bracketed = re.match(r"(?:[^@/]*@)?\[([^]]*)\]:(.*)", word, re.DOTALL)
        host, path = bracketed.groups() if bracketed else word.partition(":")[::2]
        daemon = path.startswith(":")
    host = host.rpartition("@")[2]
    if host.startswith("["):
        host = host[1:].partition("]")[0]
    else:
        host = host.partition(":")[0] if host.count(":") == 1 else host
    folded = host.casefold().rstrip(".")
    loopback = (
        folded in _LOOPBACK_NAMES
        or folded.endswith(".localhost")
        or folded.startswith("127.")
        or folded in ("0", "0.0.0.0")  # nosec B104 - a host scp or rsync names, not a bind address
    )
    if not loopback:
        return ""
    if daemon:
        return _INPUT_TARGET
    if path.startswith(("/", "~")):
        return path
    return posixpath.join("~", path) if path else "~/"


def _copier_targets(
    program: str, reading: _Reading, given: list[str]
) -> tuple[list[str], list[str]]:
    """A known reading's destinations and sources (:func:`_copier_writes`)."""
    operands = reading.operands
    if given:
        return given, operands
    if program in ("install", "ginstall") and reading.given("-d", "directory"):
        return operands, []
    if len(operands) == 1 and program in ("ln", "gln"):
        return [posixpath.basename(operands[0].rstrip("/")) or operands[0]], []
    if len(operands) >= 2:
        return operands[-1:], operands[:-1]
    return [], operands


def _side_writes(
    program: str, reading: _Reading, targets: list[str], written: list[str], sources: list[str]
) -> list[_Destination]:
    """What a copier writes besides its destination (1.3.2): a backup of each file it
    replaces under the suffix given (GNU ``-S`` / ``--suffix``, which alone makes backups;
    BSD install's ``-B``; rsync's ``--suffix``): ``cp -b -S fig other .git/con`` renames the
    old ``.git/con`` to ``.git/config``; ``mv --exchange``'s sources, which take the
    destination's place; BSD ``install -M``'s metalog; ``ditto --outBom``; and rsync's own
    files (:func:`_rsync_writes`)."""
    found: list[_Destination] = []
    suffixes = reading.given("-S", "suffix")
    if program in ("install", "ginstall"):
        suffixes += reading.given("-B")
        found += [_Destination("-M", value, directory=False) for value in reading.given("-M")]
    if program in ("rsync", "openrsync", "scp"):
        suffixes = reading.given("suffix")
    found += [
        _Destination("--suffix", path + suffix, directory=False)
        for suffix in suffixes
        if suffix
        for path in written
        if not _undecided(path)
    ]
    if "exchange" in reading.flags:
        found += [_Destination("--exchange", source) for source in sources]
    found += [_Destination("--outBom", value, directory=False) for value in reading.given("outBom")]
    if program in ("rsync", "openrsync"):
        found += _rsync_writes(reading, targets)
        remote = reading.given("-M", "remote-option")
        if remote:
            # (1.3.2) a local copy's receiver is rsync here, reading these as its options
            other = _read_writer(remote, _COPIER_READINGS["rsync"][0])
            found += _rsync_writes(other, targets)
            found += [
                _Destination("--suffix", path + suffix, directory=False)
                for suffix in other.given("suffix")
                if suffix
                for path in written
                if not _undecided(path)
            ]
            if not other.known:
                found.append(_Destination("-M", _INPUT_TARGET))
    return found


def _rsync_writes(reading: _Reading, targets: list[str]) -> list[_Destination]:
    """What rsync writes besides its destination: ``--log-file``, the batch files
    (``--write-batch FILE`` and ``--only-write-batch FILE`` write FILE and FILE.sh, a
    script), and the backup, partial and temporary directories, each as written and, when
    relative, under each local destination (rsync reads them relative to it)."""
    writes: list[_Destination] = []
    for option, value in reading.options:
        name = option if option.startswith("-") else f"--{option}"
        if option == "log-file":
            writes.append(_Destination(name, value, directory=False))
        elif option in ("write-batch", "only-write-batch"):
            writes += [
                _Destination(name, value, directory=False),
                _Destination(name, value + ".sh", directory=False),
            ]
        elif option in ("backup-dir", "partial-dir", "temp-dir", "-T"):
            writes.append(_Destination(name, value))
            if not value.startswith(("/", "~")):
                writes += [
                    _Destination(name, posixpath.join(target, value))
                    for target in targets
                    if not _undecided(target)
                ]
    return writes


def _tee_writes(program: str, args: list[str]) -> list[_Destination]:
    """Every file tee writes, under GNU's reading and BSD's (:func:`_readings`)."""
    return [
        _Destination(program, word, directory=False)
        for reading in _readings(args, _TEE_READINGS)
        for word in (reading.operands if reading.known else reading.loose)
    ]


def _dd_writes(_name: str, args: list[str]) -> list[_Destination]:
    """Every file a ``dd of=`` names."""
    return [
        _Destination("of=", word[3:], directory=False) for word in args if word.startswith("of=")
    ]


def _link_writes(_name: str, args: list[str]) -> list[_Destination]:
    """``link FILE1 FILE2`` writes FILE2 (GNU coreutils and macOS); every word, after an
    option it does not know."""
    operands = [word for word in args if word != "--"]
    if any(word.startswith("-") for word in operands):
        return [_Destination("link", word, directory=False) for word in operands]
    return [_Destination("link", operands[-1], directory=False)] if len(operands) >= 2 else []


#: cp's options that make links in place of copies (GNU's and BSD's ``-s`` / ``-l``).
_CP_LINKING = frozenset({"-s", "-l", "symbolic-link", "link"})
#: How many links in a row a path is followed through (1.3.3, :func:`_through_links`).
_MAX_LINK_STEPS = 4


class _Link(NamedTuple):
    """A link a command in the line makes (1.3.3, :func:`_links_made`): its ``name``, the
    paths a write to it or below it reaches (``to``), ``carried``: a cp or mv that makes
    a link only when its ``source`` is one the line made (``mv h g``), and ``at``: the
    command's place, whose own writes make the name rather than write through it
    (``ln -sf /usr/local/bin/python3 ~/bin/python``)."""

    name: str
    to: tuple[str, ...]
    carried: bool = False
    source: str = ""
    at: tuple[int, ...] | None = None


def _link_to(name: str, source: str) -> tuple[str, ...]:
    """Where a link named ``name`` to ``source`` leads (1.3.3): ``source`` from the working
    directory (a hard link, ``ln -r``, ``cp -l``) and, when relative, from the link's own
    directory too, as a symbolic link resolves it (``ln -s ../.git/hooks sub/h``)."""
    if source.startswith(("/", "~")):
        return (source,)
    return tuple(dict.fromkeys((source, posixpath.join(posixpath.dirname(name), source))))


#: Copiers that carry a link to a new name as cp and mv do (``rsync -a h g``, ditto), read by
#: :func:`_links_made`; pax and cpio by :func:`_carried_links`.
_LINK_SYNCERS = ("rsync", "openrsync", "ditto")


def _links_made(argv: list[str]) -> list[_Link]:
    """The links one command makes (1.3.3): ``ln`` and ``link``, ``cp -s`` / ``cp -l``
    (:data:`_CP_LINKING`), and a cp, mv, rsync or ditto that carries a link the line made
    to a new name (``_Link.carried``). Each name is read as given and, with one source and no ``-t``,
    also inside the destination, which may be a directory (``ln -s .git/hooks h`` where
    ``h`` exists makes ``h/hooks``). A reading that meets an option it does not know
    names no link: its words are all write targets already (:func:`_copier_writes`)."""
    found: list[_Link] = []
    for command in _coreutils_argvs(argv):
        program = _writer_name(command[0]) if command else ""
        if program in ("link", "glink"):
            operands = [word for word in command[1:] if word != "--"]
            if len(operands) == 2 and not any(word.startswith("-") for word in operands):
                found.append(_Link(operands[1], _link_to(operands[1], operands[0])))
            continue
        if program not in ("ln", "gln", "cp", "gcp", "mv", "gmv", *_LINK_SYNCERS):
            continue
        for reading in _readings(command[1:], _COPIER_READINGS[program]):
            if not reading.known:
                continue
            given = reading.given("-t", "target-directory")
            operands = reading.operands
            if given:
                destinations, sources = given, operands
            elif len(operands) == 1 and program in ("ln", "gln"):
                destinations, sources = ["."], operands
            elif len(operands) >= 2:
                destinations, sources = operands[-1:], operands[:-1]
            else:
                continue
            options = {option for option, _value in reading.options}
            # rsync's `-l` copies a link as a link: it makes none of its own (1.3.3)
            linking = options & _CP_LINKING and program not in _LINK_SYNCERS
            carried = program not in ("ln", "gln") and not linking
            for destination in destinations:
                for source in sources:
                    if carried and _EXPANDING & set(source):
                        # (1.3.3) a glob or brace source may name any link the line makes
                        # (`cp -a h* g/`): one carried into the destination leads anywhere
                        found.append(_Link(destination, (_INPUT_TARGET,), True, _ANY_LINK))
                        continue
                    names = [posixpath.join(destination, posixpath.basename(source.rstrip("/")))]
                    if len(sources) == 1 and not given and destination != ".":
                        names.append(destination)
                    found += [
                        _Link(name, _link_to(name, source), carried, _normalized_target(source))
                        for name in names
                    ]
    return found


#: (1.3.3) Programs that copy a link as a link into a directory they fill from names the
#: line does not show (``cpio -p``, ``pax -rw``: a name read from stdin), and those that
#: unpack an archive that may hold one (``zip -y z h && unzip z -d g``, ``cpio -i``, ``pax
#: -r``): read by :func:`_carried_links`.
_LINK_COPIERS = frozenset({"pax", "cpio", "gcpio", "bsdcpio"})
_LINK_UNPACKERS = frozenset(
    {"tar", "gtar", "gnutar", "bsdtar", "unzip", "bsdunzip", "7z", "7za", "7zr", "7zz", "ditto"}
)
#: The programs that make or unpack an archive (:class:`_LinkIndex`): a line that unpacks one
#: carries a link only when it runs two of them.
_ARCHIVE_PROGRAMS = _LINK_COPIERS | _LINK_UNPACKERS | {"zip", "jar"}
#: A carried link's source when any link the line makes may be carried (copiers), or only
#: when the line also runs two archive programs (unpackers): no shell word holds a NUL.
_ANY_LINK = "\0any"
_ARCHIVED_LINK = "\0archived"


def _copies_names(argv: list[str]) -> bool:
    """Whether cpio or pax copies files it is named (copy-pass, ``-r -w``), in any reading."""
    if _writer_name(argv[0]) == "pax":
        for table in _PAX_READINGS:
            reading = _read_writer(argv[1:], table)
            options = {option for option, _value in reading.options}
            if not reading.known or {"-r", "-w"} <= options:
                return True
        return False
    readings = _readings(argv[1:], _CPIO_READINGS)
    return any(
        not reading.known or {o for o, _v in reading.options} & {"-p", "pass-through"}
        for reading in readings
    )


def _carried_links(
    commands: list[list[str]], destinations: list[_Destination], at: tuple[int, ...] | None
) -> list[_Link]:
    """The links a copier or unpacker (:data:`_LINK_COPIERS`, :data:`_LINK_UNPACKERS`) may
    carry into each directory it fills (1.3.3): its sources are not read, so a write below
    one leads to an undecided place, which holds it, when the line makes a link. cpio's
    copy-pass and pax's copy mode count as copiers, their other modes as unpackers."""
    parts = [part for command in commands for part in _coreutils_argvs(command) if part]
    names = {_writer_name(part[0]) for part in parts}
    copying = any(_copies_names(part) for part in parts if _writer_name(part[0]) in _LINK_COPIERS)
    source = _ANY_LINK if copying else _ARCHIVED_LINK if names & _ARCHIVE_PROGRAMS else ""
    if not source:
        return []
    return [
        _Link(found.target, (_INPUT_TARGET,), True, source, at)
        for found in destinations
        if found.directory and found.target != _INPUT_TARGET
    ]


#: The most paths a line's writes are read at through the links it makes (1.3.3), all its
#: writes together: past it a write that leads through a link is held. Links sharing a name
#: fan out (``ln -s x/0 x; ln -s x/1 x; ...``), and each path read costs the deny globs.
_MAX_LINK_PATHS = 512


def _link_parts(path: str) -> list[str]:
    """``path``'s parts, normalized, each case-folded, since a link named ``H`` is ``h``
    on a case-insensitive file system (macOS), as ``redirect_deny`` reads a path."""
    return [part.casefold() for part in _normalized_target(path).split("/")]


def _index_parts(parts: list[str], absolute: bool) -> list[str]:
    """``parts`` as :class:`_LinkIndex` keys them (1.3.3): without the empty and ``.``
    parts, which name the directory itself, and led by a ``/`` part for an absolute path,
    so ``/srv/h`` and ``srv/h`` stay apart."""
    return (["/"] if absolute else []) + [part for part in parts if part not in ("", ".")]


class _LinkNode:
    """One part of a link name in :class:`_LinkIndex`."""

    __slots__ = ("children", "reached", "to", "waiting")

    def __init__(self) -> None:
        self.children: dict[str, _LinkNode] = {}
        self.reached = False
        self.to: list[tuple[str, tuple[int, ...] | None]] = []
        self.waiting: list[_Link] = []


class _LinkIndex:
    """The links a line makes (1.3.3), as a tree of their names' parts: a path is read
    through them in one walk down its parts, however many links there are. A link carried
    by cp or mv counts only when its source is a counted link's name or a directory holding
    one (``mv h g``, ``mv d e`` after ``ln -s ../.git/hooks d/h``), worked out once for the
    line, so a chain of moves is followed in linear time."""

    def __init__(self, links: list[_Link], archives: int = 0) -> None:
        self._root = _LinkNode()
        queue = [link for link in links if not link.carried]
        made = bool(queue)  # a copier or an unpacker carries a link only if the line makes one
        for link in links:
            if link.source == _ANY_LINK:
                queue += [link] if made else []
            elif link.source == _ARCHIVED_LINK:
                queue += [link] if made and archives > 1 else []
            elif link.carried:
                source = _index_parts(_link_parts(link.source), link.source.startswith("/"))
                if source:
                    self._node(source).waiting.append(link)
                elif made:  # (1.3.3) the working directory itself (`cp -a . g`) holds them
                    queue.append(link)
        while queue:
            link = queue.pop()
            node = self._root
            # a name that is the directory itself (`.`) leaves the root: every relative path
            # is below it
            for part in _index_parts(_link_parts(link.name), link.name.startswith("/")):
                node = node.children.setdefault(part, _LinkNode())
                if not node.reached:
                    node.reached = True
                    queue += node.waiting
                    node.waiting = []
            node.to += [(to, link.at) for to in link.to]

    def _node(self, parts: list[str]) -> _LinkNode:
        node = self._root
        for part in parts:
            node = node.children.setdefault(part, _LinkNode())
        return node

    def leads(self, path: str, at: tuple[int, ...] | None) -> list[str]:
        """Where each link whose name ``path`` is, or lies below, leads it, the rest of
        ``path`` put after it; a link the command at ``at`` makes is skipped."""
        parts = _index_parts(path.split("/"), path.startswith("/"))
        node = self._root
        found: list[str] = []
        if node.to and not path.startswith(("/", "~")):
            found += [to + "/" + path for to, made_at in node.to if at is None or made_at != at]
        for index, part in enumerate(parts):
            child = node.children.get(part.casefold())
            if child is None:
                break
            node = child
            if node.to:
                rest = "".join("/" + each for each in parts[index + 1 :])
                found += [to + rest for to, made_at in node.to if at is None or made_at != at]
        return found


def _through_links(
    paths: list[str], index: _LinkIndex, at: tuple[int, ...] | None, limit: int
) -> list[str]:
    """Each of ``paths`` again as the links the line makes lead it (1.3.3): a path that is a
    link's name, or lies below it, read with the name replaced by where the link leads
    (``h/pre-commit`` after ``ln -s .git/hooks h`` is ``.git/hooks/pre-commit``), names
    compared in any case, through up to :data:`_MAX_LINK_STEPS` links in a row. A chain
    longer than that, or more than ``limit`` new paths, adds an undecided path, which holds
    the write. Whether the link is made before the write is not read: reading
    it in any order only adds checks. A link the command at ``at`` makes is not read for
    that command's own writes."""
    seen = dict.fromkeys(_normalized_target(path) for path in paths)
    current = list(seen)
    for step in range(_MAX_LINK_STEPS + 1):
        reached: dict[str, None] = {}
        for path in current:
            for each in index.leads(path, at):
                target = _normalized_target(each)
                if target not in seen:
                    reached[target] = None
                if len(seen) + len(reached) - len(paths) > limit:
                    seen[_INPUT_TARGET] = None
                    return [path for path in seen if path not in paths]
        current = list(reached)
        if not current:
            break
        if step == _MAX_LINK_STEPS:
            seen[_INPUT_TARGET] = None
            break
        seen.update(reached)
    return [path for path in seen if path not in paths]


def _sed_backups(file: str, suffix: str) -> list[str]:
    """The backup ``sed -i SUFFIX`` writes for ``file``: the file and the suffix; and, as
    GNU sed reads a suffix holding ``*``, the suffix with each ``*`` the file's name, in the
    file's directory (``-i'.git/hooks/*'`` on ``pre-commit`` writes
    ``.git/hooks/pre-commit``) and as written."""
    backups = [file + suffix]
    if "*" in suffix:
        named = suffix.replace("*", posixpath.basename(file))
        backups += [named, posixpath.join(posixpath.dirname(file), named)]
    return backups


def _sed_writes(_name: str, args: list[str]) -> list[_Destination]:
    """The files ``sed -i`` edits in place: every operand after the script (each operand,
    with ``-e`` / ``-f``), under GNU's reading and BSD's (``-i`` / ``-I``), and the backup
    of each under the suffix given (:func:`_sed_backups`). When neither reading knows every
    word, every word that may name a path, if any could ask for editing in place (a cluster
    holding ``i`` or ``I``, a prefix of ``--in-place``)."""
    writes: list[_Destination] = []
    for reading in _readings(args, _SED_READINGS):
        if not reading.known:
            if any(
                (w.startswith("--") and "in-place".startswith(w[2:].partition("=")[0]))
                or (w.startswith("-") and not w.startswith("--") and set("iI") & set(w[1:]))
                for w in args
            ):
                writes += [_Destination("-i", word, directory=False) for word in reading.loose]
                # the backup's suffix is a word no reading places: undecided (1.3.2)
                writes.append(_Destination("-i", _INPUT_TARGET, directory=False))
            continue
        suffixes = reading.given("-i", "-I", "in-place")
        if not suffixes and not {"-i", "-I", "in-place"} & {o for o, _ in reading.options}:
            continue
        scripted = reading.given("-e", "expression", "-f", "file")
        files = reading.operands if scripted else reading.operands[1:]
        writes += [_Destination("-i", word, directory=False) for word in files]
        writes += [
            _Destination("-i", backup, directory=False)
            for suffix in suffixes
            if suffix
            for word in files
            if not _undecided(word)
            for backup in _sed_backups(word, suffix)
        ]
    return writes


#: GNU tar's options that name a file it writes in any mode: the index of what it did, the
#: incremental snapshot, the volume-number file.
_TAR_WRITTEN_FILES = ("index-file", "listed-incremental", "volno-file")
#: GNU tar's long options that create, add to or change the archive (any unambiguous
#: prefix), and the letters that do: ``-c``, ``-r``, ``-u``, ``-A``.
_TAR_ARCHIVE_WRITES = ("create", "append", "update", "catenate", "concatenate", "delete")


def _tar_writes(program: str, args: list[str]) -> list[_Destination]:
    """Where tar writes. Extracting (``-x`` in any cluster, ``--extract``, GNU ``--get``,
    any prefix): ``.`` and each ``-C`` / ``--directory`` (bsdtar's ``--cd`` too), each
    relative one taken from the one before, as tar changes directory, and in each the text
    a renaming (GNU ``--transform`` / ``--xform``, bsdtar ``-s``) puts in a member's name.
    Creating, adding to or changing an archive (``-c``, ``-r``, ``-u``, ``-A``,
    ``--delete``): the ``-f`` / ``--file`` archive, and a renaming's text as if extracted
    here. In any mode: ``--index-file``, ``-g`` / ``--listed-incremental`` and
    ``--volno-file``. Read as GNU tar reads its short options and as bsdtar does (``tar``
    may be either), the old style included (``tar xfC p.tar dir``: the first word's
    letters take the next words in order)."""
    gnu = program in ("gtar", "gnutar")
    letters = (
        (_TAR_VALUE_LETTERS,)
        if gnu
        else (_BSDTAR_VALUE_LETTERS,)
        if program == "bsdtar"
        else (_TAR_VALUE_LETTERS, _BSDTAR_VALUE_LETTERS)
    )
    writes: list[_Destination] = []
    for values in letters:
        gnu = values == _TAR_VALUE_LETTERS
        # an unreadable bsdtar -s is refused by bsdtar, a flag to GNU tar: `tar -xsf a.tar`;
        # bsdtar's -W takes a value too (1.3.2)
        dashed = _tar_dashed(args, values if gnu else values + "W")
        writes += _tar_reading(dashed, values, gnu, program == "bsdtar")
    return writes


def _tar_dashed(args: list[str], values: str) -> list[str]:
    """tar's words with an old-style first word (``xfC p.tar dir``) dashed, each letter
    that takes a value followed by the next word."""
    words = list(args)
    if words and not words[0].startswith("-"):
        rest = words[1:]
        dashed: list[str] = []
        for letter in words[0]:
            dashed.append(f"-{letter}")
            if letter in values and rest:
                dashed.append(rest.pop(0))
        words = dashed + rest
    return words


def _tar_reading(words: list[str], values: str, gnu: bool, strict: bool) -> list[_Destination]:
    """:func:`_tar_writes` under one reading of tar's short options (``values``: GNU's, or
    bsdtar's); ``strict``: a renaming that cannot be read is an undecided target, else
    (``tar``, which may be GNU's) none."""
    extracting = archiving = False
    directories: list[str] = []
    top_levels: list[str] = []  # GNU tar's --one-top-level[=DIR], inside the last -C
    archives: list[str] = []
    renamings: list[tuple[str, str]] = []
    writes: list[_Destination] = []
    index = 0
    while index < len(words) and words[index] != "--":
        word = words[index]
        index += 1
        if word.startswith("--"):
            name, eq, value = word[2:].partition("=")
            long = _long_option(
                "--" + name,
                ("directory", "file", "transform", "xform", *_TAR_WRITTEN_FILES),
                exact=("list", "cd"),  # `--list` is no prefix of --listed-incremental
            )
            if name and ("extract".startswith(name) or "get".startswith(name)):
                extracting = True
            elif len(name) > 1 and any(w.startswith(name) for w in _TAR_ARCHIVE_WRITES):
                archiving = True
            elif name.startswith("one-t") and "one-top-level".startswith(name):
                # with no DIR, a name taken from the archive's: decided when tar runs
                top_levels.append(value if eq else _INPUT_TARGET)
            elif name == "cd" or long is not None:
                option = "directory" if name == "cd" else long[0] if long else ""
                if not eq and index < len(words):
                    value = words[index]
                    index += 1
                if option == "directory":
                    directories.append(value)
                elif option == "file":
                    archives.append(value)
                elif option in ("transform", "xform"):
                    renamings.append((option, value))
                else:
                    writes.append(_Destination(f"--{option}", value, directory=False))
        elif word.startswith("-") and word != "-":
            for position, letter in enumerate(word[1:], start=1):
                extracting = extracting or letter == "x"
                archiving = archiving or letter in "cruA"
                if letter == "W" and not gnu:
                    # (1.3.2) bsdtar's `-W NAME=VALUE` is `--NAME=VALUE`: `-W directory=.git`
                    value = word[position + 1 :]
                    if not value and index < len(words):
                        value = words[index]
                        index += 1
                    words.insert(index, "--" + value)
                    break
                if letter in values:
                    value = word[position + 1 :]
                    if not value and index < len(words):
                        value = words[index]
                        index += 1
                    if letter == "C":
                        directories.append(value)
                    elif letter == "f":
                        archives.append(value)
                    elif letter == "g" and gnu:
                        writes.append(_Destination("-g", value, directory=False))
                    elif letter == "s" and not gnu:
                        renamings.append(("-s", value))
                    break
    if archiving:
        writes += [
            _Destination("-f", archive, directory=False) for archive in archives if archive != "-"
        ]
    places = ["."]
    if extracting:
        current = ""
        for directory in directories:
            relative = current and not directory.startswith(("/", "~"))
            current = posixpath.join(current, directory) if relative else directory
            writes.append(_Destination("-C", current))
            places.append(current)
        writes.append(_Destination("-C", "."))
        for top in top_levels:
            inside = current and not top.startswith(("/", "~")) and not _undecided(top)
            writes.append(
                _Destination("--one-top-level", posixpath.join(current, top) if inside else top)
            )
    if extracting or archiving:
        # (1.3.2) bsdtar also drops a member's leading backslashes, as it does slashes
        writes += [
            _Destination(option, posixpath.join(place, name))
            for option, expression in renamings
            for piece in _renamed_text(expression, option, strict or option != "-s")
            for name in dict.fromkeys((piece.lstrip("/"), re.sub(r"^[/\\]+", "", piece)))
            for place in places
        ]
    return writes


def _renamed_text(expression: str, option: str, strict: bool) -> list[str]:
    """The text a tar renaming puts in a member's name (1.3.2): each replacement, cut at
    its back-references (``&``, ``\\1``), which give the member's own text. An expression
    that cannot be read gives an undecided name, or (not ``strict``) none."""
    try:
        replacements = substitution_replacements(expression, leading_s=option != "-s")
    except ValueError:
        return [_INPUT_TARGET] if strict else []
    pieces = [piece for text in replacements for piece in re.split(r"&|\\[0-9]", text)]
    return [piece for piece in pieces if piece.strip("/")]


def _unzip_writes(_name: str, args: list[str]) -> list[_Destination]:
    """Each directory ``unzip -d`` names (``-d DIR`` or ``-dDIR``, in any cluster, before or
    after the archive), and ``.``. ``-:`` lets a member's ``../`` climb out of it, so the
    member decides: an undecided target."""
    writes = [_Destination("-d", ".")]
    for index, word in enumerate(args):
        if word.startswith("-") and not word.startswith("--") and "d" in word[1:]:
            value = word[word.index("d", 1) + 1 :]
            if not value and index + 1 < len(args):
                value = args[index + 1]
            writes.append(_Destination("-d", value))
        if word.startswith("-") and not word.startswith("--") and ":" in word[1:]:
            writes.append(_Destination("-:", _INPUT_TARGET))
    return writes


def _sevenzip_writes(_name: str, args: list[str]) -> list[_Destination]:
    """Where 7-Zip writes. ``x`` and ``e`` extract into each ``-o`` value (attached only;
    7-Zip reads its switches whatever the case, and anywhere before ``--``) and ``.``;
    ``-spf`` keeps a member's absolute path, so the member decides: an undecided target.
    ``a``, ``u``, ``d`` and ``rn`` write the archive, named as given and with the ``.7z``
    7-Zip adds to a name with no extension."""
    switches: list[str] = []
    operands: list[str] = []
    ended = False
    for word in args:
        if not ended and word == "--":
            ended = True
        elif not ended and word.startswith("-") and len(word) > 1:
            switches.append(word)
        else:
            operands.append(word)
    command = operands[0].casefold() if operands else ""
    if command in ("a", "u", "d", "rn") and len(operands) > 1:
        named = [
            word.partition("!")[2]
            for word in switches
            if word[1:2].casefold() == "u" and word.partition("!")[2]
        ]  # (1.3.2) `-u...!NAME` writes the updated archive as NAME too
        return [
            _Destination(command, name, directory=False)
            for archive in (operands[1], *named)
            for name in (archive, archive + ".7z")
        ]
    if command not in ("x", "e"):
        return []
    writes = [_Destination("-o", ".")]
    writes += [_Destination("-o", word[2:]) for word in switches if word[1] in "oO" and word[2:]]
    if any(word[1:4].casefold() == "spf" for word in switches):
        writes.append(_Destination("-spf", _INPUT_TARGET))
    return writes


#: ssh's ``-o`` settings that name files it appends to (1.3.2): the host keys it accepts.
_SSH_WRITTEN_SETTINGS = frozenset({"userknownhostsfile"})
#: The writers read only by what :func:`_ssh_writes` finds (no copier reading).
_SSH_ONLY = frozenset({"ssh", "slogin", "sftp"})


#: The ControlMaster values with which ssh creates no control socket (1.3.3; OpenSSH
#: compares in any case; any other value, ``true`` and ``autoask`` included, makes it a
#: master or stops ssh).
_SSH_NOT_MASTERS = frozenset({"no", "false"})
#: ControlPath tokens the line decides (1.3.3): the host, as given and resolved, and the
#: host key alias; and the remote user. Any other is the system's (a hash, a uid, the local
#: user or host), read as a placeholder.
_SSH_HOST_TOKENS = frozenset("hn")


@dataclass(frozen=True)
class _SshNames:
    """What ssh puts in for a socket path's tokens (1.3.3): ``%h`` / ``%n`` the host,
    ``%k`` the HostKeyAlias (ssh_config(5): the alias, else the host), ``%r`` the remote
    user and ``%j`` the ProxyJump."""

    host: str
    user: str = ""
    key: str = ""
    jump: str = ""


def _ssh_socket(path: str, names: _SshNames) -> str:
    """A ControlPath or forwarded socket as ssh expands it (1.3.3): ``%d`` the home, ``%h``
    / ``%n`` the host and ``%k`` its key alias (or undecided), ``%r`` the remote user, ``%j``
    the ProxyJump (empty with none), ``%%`` a ``%``; any other token is the system's, read
    as ``x``. A ``${NAME}`` stays, so the path is undecided."""
    host, user, jump = names.host, names.user, names.jump
    out: list[str] = []
    index = 0
    while index < len(path):
        char = path[index]
        token = path[index + 1 : index + 2]
        if char != "%" or not token:  # nosec B105 - an ssh_config token, not a password
            out.append(char)
            index += 1
            continue
        if token == "%":  # nosec B105 - an ssh_config token, not a password
            out.append("%")
        elif token == "d":  # nosec B105 - an ssh_config token, not a password
            out.append("~")
        elif token in _SSH_HOST_TOKENS:
            out.append(host or _INPUT_TARGET)
        elif token == "k":  # nosec B105 - an ssh_config token, not a password
            out.append(names.key or host or _INPUT_TARGET)
        elif token == "r":  # nosec B105 - an ssh_config token, not a password
            out.append(user or "x")
        elif token == "j":  # nosec B105 - an ssh_config token, not a password
            out.append(jump)
        else:
            out.append("x")
        index += 2
    return "".join(out)


def _ssh_destination(args: list[str], found: list[tuple[str, str]]) -> list[_SshNames]:
    """What ssh's words put in for a socket's tokens (1.3.3), every combination: the hosts
    (the first operand after its options, ``user@host`` or ``ssh://user@host:port``, and
    each ``-o HostName``), the remote users (the operand's, each ``-l`` and each ``-o
    User``), and for ``%k`` each ``-o HostKeyAlias`` beside the host. Past
    :data:`_MAX_VARIANTS` combinations, one undecided name."""
    at = _read_options(args, _SSH_VALUE_LETTERS, permute=False)[1]
    word = args[at] if at < len(args) else ""
    word = word.removeprefix("ssh://").split("/", 1)[0]
    user, _, host = word.rpartition("@")
    host = host.split(":", 1)[0] if not host.startswith("[") else host
    hosts, users, keys = [host], [user], [""]
    users += [value for option, value in found if option == "-l"]
    for option, value in found:
        line = _ssh_config_line(value) if option == "-o" else None
        if line is None or line[0] not in ("hostname", "user", "hostkeyalias"):
            continue
        given = (_ssh_words(line[1].lstrip(_SSH_WHITESPACE + "=")) or [_INPUT_TARGET])[:1]
        {"hostname": hosts, "user": users, "hostkeyalias": keys}[line[0]].extend(given)
    hosts, users, keys = (list(dict.fromkeys(each)) for each in (hosts, users, keys))
    if len(hosts) * len(users) * len(keys) > _MAX_VARIANTS:
        return [_SshNames(_INPUT_TARGET, _INPUT_TARGET, _INPUT_TARGET)]
    return [_SshNames(h, u, k) for h in hosts for u in users for k in keys]


def _ssh_sockets(
    program: str, args: list[str], found: list[tuple[str, str]], flags: AbstractSet[str]
) -> list[str]:
    """The Unix sockets ssh's words make it create (1.3.3): the control socket (ssh's
    ``-S``, or ``ControlPath``) when ``-M`` or a ControlMaster setting makes it a master,
    and each local socket ssh's ``-L`` / ``-D`` or a ``LocalForward`` / ``DynamicForward``
    names (a first field holding a ``/``: ``ssh -G -D /tmp/s`` reads a socket, though the
    manual gives ``-D`` a port only). scp's and sftp's ``-S`` names a program, not a
    socket. Settings from a configuration file (``~/.ssh/config``, ``-F``) are not read."""
    master = "-M" in flags and program == "ssh"
    paths: list[str] = []
    forwarded: list[str] = []
    jumps: list[str] = []
    for option, value in found:
        if option == "-S" and program == "ssh":
            paths.append(value)
        elif option in ("-L", "-D") and program == "ssh":
            forwarded += _ssh_forward_paths(value)
        elif option == "-J":
            jumps.append(value)
        line = _ssh_config_line(value) if option == "-o" else None
        if line is None:
            continue
        name, text = line[0], line[1].lstrip(_SSH_WHITESPACE + "=")
        words = _ssh_words(text) or [_INPUT_TARGET]
        if name == "controlmaster":
            master = master or words[0].casefold() not in _SSH_NOT_MASTERS
        elif name == "controlpath":
            paths += words[:1]
        elif name in ("localforward", "dynamicforward"):
            forwarded += _ssh_forward_paths(words[0])
        elif name == "proxyjump":
            jumps += words[:1]
    named = _ssh_destination(args, found) if program == "ssh" else [_SshNames("")]
    jump = jumps[0] if jumps else ""  # ssh keeps the first value it is given
    expanded = [path for path in paths if path != "none"] if master else []
    return list(
        dict.fromkeys(
            _ssh_socket(path, replace(names, jump=jump))
            for path in [*expanded, *forwarded]
            for names in named
        )
    )


def _ssh_forward_paths(text: str) -> list[str]:
    """The local socket an ssh forward's first field names (1.3.3), as OpenSSH's
    ``parse_fwd_field`` reads it: a ``[...]`` field as written, any other with each
    backslash dropped and the character after it kept (``\\.git/x`` is ``.git/x``), up to
    the first unescaped ``:``; and that field as written too. Only a field holding a ``/``
    names a socket; one ssh refuses names none. Leading white space is skipped, as
    ``parse_forward`` skips it."""
    text = text.lstrip(" \t\n\v\f\r")
    raw = text.split(":", 1)[0]
    paths = [raw] if "/" in raw else []
    if text.startswith("["):
        end = text.find("]")
        if end > 0 and text[end + 1 : end + 2] in (":", "") and "/" in text[1:end]:
            paths.append(text[1:end])
        return paths
    field: list[str] = []
    index = 0
    while index < len(text) and text[index] != ":":
        if text[index] == "\\":
            if index + 1 == len(text):
                return paths  # ssh refuses a field ending in a backslash
            index += 1
        field.append(text[index])
        index += 1
    read = "".join(field)
    return list(dict.fromkeys([*paths, read])) if "/" in read else paths


def _ssh_writes(program: str, args: list[str]) -> list[_Destination]:
    """The files ssh, scp or sftp append to (1.3.2): ssh's ``-E`` log, and each file a
    ``-o UserKnownHostsFile`` names (``%d`` is the home; any other ``%`` token is
    undecided); and (1.3.3) the sockets ssh creates (:func:`_ssh_sockets`)."""
    reader = "ssh" if program in ("ssh", "slogin") else program
    seen: list[str] = []
    found = _ssh_found([program, *args], reader, seen)
    flags = {f"-{c}" for word in seen if word[:1] == "-" and word[1:2] != "-" for c in word[1:]}
    writes = [
        _Destination("-S", socket, directory=False)
        for socket in _ssh_sockets(reader, args, found, flags)
    ]
    for option, value in found:
        if option == "-E" and reader == "ssh":
            writes.append(_Destination("-E", value, directory=False))
        line = _ssh_config_line(value) if option == "-o" else None
        if line is None or line[0] not in _SSH_WRITTEN_SETTINGS:
            continue
        for word in _ssh_words(line[1].lstrip(_SSH_WHITESPACE + "=")) or [_INPUT_TARGET]:
            path = word.replace("%d", "~")
            target = _INPUT_TARGET if "%" in path else path
            writes.append(_Destination("-o", target, directory=False))
    return writes


def _scp_writes(program: str, args: list[str]) -> list[_Destination]:
    """Where scp writes: as a copier (:func:`_copier_writes`) and through its ssh options
    (:func:`_ssh_writes`)."""
    return _copier_writes(program, args) + _ssh_writes(program, args)


# ------------------------------------------------ more programs that write (1.3.3)
#
# Each reads its words with the options its help on a box shows (GNU coreutils 9.x,
# util-linux, GNU patch 2.8, curl 8.9 and later, GNU Wget 1.25, OpenSSH 9, OpenSSL 3, xz 5.4,
# zstd 1.5, lz4 1.9, brotli 1.1, Vim's xxd, moreutils, and the macOS and FreeBSD man pages),
# and names the files it writes. A ``$`` word counts only where a destination is read: one
# the reading takes as input is not held (as ssh's are not), since these programs read far
# more than they write; one the line gives a value is put in, as for every writer.


def _files(option: str, values: Iterable[str]) -> list[_Destination]:
    """The files ``values`` name, but ``-`` (standard input or output) and nothing."""
    return [
        _Destination(option, value, directory=False) for value in values if value not in ("", "-")
    ]


def _led(program: str, words: Iterable[str]) -> list[_Destination]:
    """An undecided destination when a word read where an option may be begins with ``$``:
    the shell decides it, and may make it an option (``"$X"`` as ``-o.bashrc``)."""
    if any(word.startswith("$") for word in words):
        return [_Destination(program, _INPUT_TARGET, directory=False)]
    return []


def _could_spell(args: list[str], names: AbstractSet[str]) -> bool:
    """Whether a word of ``args`` could spell one of ``names`` (``-o``, ``output``): a
    cluster holding its letter, or a prefix of its long name."""
    letters = {name[1] for name in names if len(name) == 2 and name[0] == "-"}
    longs = [name for name in names if not name.startswith("-")]
    for word in args:
        if word.startswith("--"):
            head = word[2:].partition("=")[0]
            if head and any(name.startswith(head) for name in longs):
                return True
        elif word.startswith("-") and letters & set(word[1:]):
            return True
    return False


def _option_files(
    program: str, args: list[str], tables: tuple[_Getopt, ...], writing: AbstractSet[str]
) -> list[_Destination]:
    """The files the ``writing`` options name (``sort -o``, ``iconv -o``) under each reading
    of ``args``; when no reading knows every word, every word that may name a path, if a
    word could spell one of them (:func:`_could_spell`)."""
    writes: list[_Destination] = []
    for reading in _readings(args, tables):
        writes += _led(program, reading.operands)
        if reading.known:
            writes += _files(program, (v for o, v in reading.options if o in writing))
        elif _could_spell(args, writing) or _INPUT_TARGET in reading.loose:
            writes += _files(program, reading.loose)
    return writes


def _widened(program: str, readings: list[_Reading]) -> list[_Destination]:
    """Every word that may name a path, for a reading that met an option it does not know."""
    return [w for reading in readings if not reading.known for w in _files(program, reading.loose)]


#: sort's readings: GNU coreutils 9.12 (``-T`` a directory it fills with temporary files;
#: ``-y VALUE``, ignored, as Solaris took it) with the BSD extras, reordering and not.
_SORT_TABLE = _Getopt(
    values="koStTy",
    flags="bCcdfghiMmnRrsuVz",
    long_values=_words(
        "batch-size buffer-size compress-program field-separator files0-from key output "
        "parallel random-source sort temporary-directory"
    ),
    long_optional=("check",),
    long_flags=_words(
        "debug dictionary-order general-numeric-sort heapsort help human-numeric-sort "
        "ignore-case ignore-leading-blanks ignore-nonprinting merge mergesort mmap month-sort "
        "numeric-sort qsort radixsort random-sort reverse stable unique version version-sort "
        "zero-terminated"
    ),
)
# GNU sort gives a word after `-y` that is not a number back to option parsing (1.3.3):
# `sort -y -o FILE` writes FILE, so `-y` is also read as taking only an attached value
_SORT_READINGS = (
    _SORT_TABLE,
    replace(_SORT_TABLE, permute=False),
    replace(_SORT_TABLE, values="koStT", attached="y"),
)


_SORT_OBSOLETE_KEY = re.compile(r"[+-][0-9]", re.ASCII)


def _sort_writes(program: str, args: list[str]) -> list[_Destination]:
    """``sort -o FILE``, and ``-T DIR`` read as a directory it fills; and (1.3.3) the same
    again with the obsolete ``+POS1 [-POS2]`` keys taken out, as GNU sort reads them as keys
    and goes on reading options (``sort +0 -1 -o FILE``)."""
    lists = [args]
    if any(word[:1] == "+" and _SORT_OBSOLETE_KEY.match(word) for word in args):
        lists.append([word for word in args if not _SORT_OBSOLETE_KEY.match(word)])
    writes: list[_Destination] = []
    for words in lists:
        writes += _option_files(program, words, _SORT_READINGS, {"-o", "output"})
        for reading in _readings(words, _SORT_READINGS):
            directories = reading.given("-T", "temporary-directory") if reading.known else []
            writes += [_Destination("-T", d) for d in directories if d]
    return writes


#: uniq's readings: GNU coreutils 9.12 (the obsolete ``-N``, digits) and BSD.
_UNIQ_READINGS = (
    _Getopt(
        values="fsw",
        flags="cdDiuz0123456789",
        long_values=_words("skip-fields skip-chars check-chars"),
        long_optional=_words("all-repeated group"),
        long_flags=_words("count repeated ignore-case unique zero-terminated help version"),
    ),
    _Getopt(values="fs", flags="cdDiu0123456789", permute=False),
)


def _uniq_writes(program: str, args: list[str]) -> list[_Destination]:
    """``uniq INPUT OUTPUT`` writes OUTPUT."""
    readings = _readings(args, _UNIQ_READINGS)
    writes = _widened(program, readings)
    for reading in readings:
        writes += _led(program, reading.operands)
        if reading.known and len(reading.operands) > 1:
            writes += _files("uniq", reading.operands[1:2])
    return writes


def _inplace_suffix(grammar: _Grammar, word: str) -> str | None:
    """The suffix an interpreter's ``-i[SUFFIX]`` in the cluster ``word`` gives, or None
    when the cluster holds no ``-i`` (read letter by letter, as :meth:`_Grammar.cluster`)."""
    attached = dict(grammar.attached)
    position = 1
    while position < len(word):
        letter = word[position]
        if letter == "i":
            return word[position + 1 :]
        if letter in grammar.inline or letter == grammar.module or letter in grammar.values:
            return None
        pattern = attached.get(letter)
        match = pattern.match(word[position + 1 :]) if pattern is not None else None
        position += 1 + (match.end() if match is not None else 0)
    return None


#: The letters that make perl or ruby change directory before the script runs (1.3.3):
#: perl ``-xDIR``; ruby ``-C DIR`` and ``-xDIR``.
_CHDIR_LETTERS = {"perl": frozenset("x"), "ruby": frozenset("CxX")}


def _inplace_directory(grammar: _Grammar, letters: AbstractSet[str], word: str, after: str) -> str:
    """The directory the cluster ``word`` makes the interpreter change to, ``""`` for none:
    a ``letters`` option's attached value, or the next word (``after``) for one that takes a
    value; read letter by letter, as :meth:`_Grammar.cluster` reads it."""
    attached = dict(grammar.attached)
    position = 1
    while position < len(word):
        letter = word[position]
        rest = word[position + 1 :]
        if letter in letters:
            return rest or (after if letter in grammar.values else "")
        if letter == "i" or letter in grammar.inline or letter in grammar.values:
            return ""
        if letter == grammar.module:
            return ""
        pattern = attached.get(letter)
        match = pattern.match(rest) if pattern is not None else None
        position += 1 + (match.end() if match is not None else 0)
    return ""


def _perl_backups(file: str, suffix: str) -> list[str]:
    """The backup perl's ``-i SUFFIX`` writes for ``file``: the file and the suffix, and,
    with a ``*``, the suffix with each ``*`` the file's name, as written and as its base
    name in the file's directory and in the current one (``-i'old/*'``)."""
    backups = _sed_backups(file, suffix)
    if "*" in suffix:
        backups.append(suffix.replace("*", file))
    return backups


def _interpreter_inplace(program: str, args: list[str]) -> list[_Destination]:
    """The files ``perl -i`` or ``ruby -i`` edits in place (1.3.3): each operand after the
    script, every operand where the options run inline code, and each one's backup under
    the suffix given."""
    kind = "perl" if program.startswith("perl") else "ruby"
    grammar = _PERL_GRAMMAR if kind == "perl" else _RUBY_GRAMMAR
    suffixes: list[str] = []
    directories: list[str] = []
    inline = False
    index = 0
    while index < len(args):
        word = args[index]
        if word == "--" or word == "-" or not word.startswith("-"):
            index += word == "--"
            break
        if word.startswith("--"):
            takes = grammar.long_name(word) in grammar.long_values and "=" not in word
            index += 2 if takes else 1
            continue
        suffix = _inplace_suffix(grammar, word)
        if suffix is not None:
            suffixes.append(suffix)
        after = args[index + 1] if index + 1 < len(args) else ""
        directory = _inplace_directory(grammar, _CHDIR_LETTERS[kind], word, after)
        directories += [directory] if directory else []
        cluster = grammar.cluster(word)
        inline = inline or bool(cluster.inline)
        code_next = cluster.inline and word.endswith(cluster.inline[1])
        index += 2 if code_next else cluster.words
    if not suffixes:
        return []
    files = args[index:] if inline else args[index + 1 :]
    suffixes = list(dict.fromkeys(suffixes))
    if (1 + 2 * len(directories)) * len(suffixes) > _MAX_VARIANTS:
        # every pairing grows with the line, cubed (each perl and ruby keep the last
        # `-i`, so this is a line no one writes): held, not read
        return _files("-i", files) + [_Destination("-i", _INPUT_TARGET, directory=False)]
    # each file also where `-xDIR` / ruby's `-C DIR` takes the interpreter first (1.3.3);
    # ruby changes to each `-C` in turn, so `-C .git -C hooks` is `.git/hooks`
    chained: list[str] = []
    for directory in directories:
        chained.append(_joined_to(chained[-1], directory) if chained else directory)
    places = [
        *files,
        *(
            _joined_to(d, f)
            for d in dict.fromkeys(directories + chained)
            for f in files
            if f != "-"
        ),
    ]
    writes = _files("-i", places)
    for suffix in filter(None, suffixes):
        for file in places:
            if file != "-" and not _undecided(file):
                writes += _files("-i", _perl_backups(file, suffix))
    return writes


#: patch's readings: GNU patch 2.8 and BSD (macOS, FreeBSD).
_PATCH_READINGS = (
    _Getopt(
        values="BDdFgioprVxYz",
        flags="bcEefltNnRsTuvZ",
        long_values=_words(
            "basename-prefix debug directory fuzz get ifdef input output prefix quoting-style "
            "read-only reject-file reject-format strip suffix version-control"
        ),
        long_optional=("merge",),
        long_flags=_words(
            "backup backup-if-mismatch batch binary context dry-run ed follow-symlinks force "
            "forward help ignore-whitespace no-backup-if-mismatch normal posix quiet "
            "remove-empty-files reverse set-time set-utc silent unified verbose version"
        ),
    ),
    _Getopt(
        values="BDdFioprVxz",
        flags="bCcEefltNnRsuv",
        long_values=_words(
            "directory fuzz ifdef input output prefix reject-file strip suffix version-control"
        ),
        long_flags=_words(
            "backup batch check context dry-run ed force forward help ignore-whitespace normal "
            "posix quiet remove-empty-files reverse silent unified verbose version"
        ),
    ),
)


def _patch_writes(program: str, args: list[str]) -> list[_Destination]:
    """The files patch writes that its words name (1.3.3): ORIGFILE, ``-o``, ``-r`` (and
    the ``.rej`` and ``.orig`` beside the file), the backup ``-B PREFIX`` / ``-z SUFFIX``
    give it, and, for the files the patch itself names (not read), the directory a ``-B``
    prefix holding a ``/`` puts their backups in. A ``-Y`` prefix holding a ``/`` is
    undecided. Each relative to ``-d DIR``, which is read as a directory patch fills when
    no ORIGFILE names the one file it changes (``patch -d .git/hooks -p0 < x.diff``)."""
    readings = _readings(args, _PATCH_READINGS)
    writes = _widened(program, readings)
    for reading in (r for r in readings if r.known):
        writes += _led(program, reading.operands)
        directory = (reading.given("-d", "directory") or [""])[-1]
        files = reading.operands[:1] + reading.given("-o", "output")
        if directory and not reading.operands:
            writes.append(_Destination("-d", directory))
        names = [*files, *reading.given("-r", "reject-file")]
        names += [file + ".rej" for file in files] + [file + ".orig" for file in files]
        names += [file + s for s in reading.given("-z", "suffix") for file in files]
        for prefix in reading.given("-B", "prefix"):
            names += [prefix + file for file in files]
            if "/" in prefix:
                writes.append(_Destination("-B", posixpath.dirname(prefix) or "/"))
        for prefix in reading.given("-Y", "basename-prefix"):
            if "/" in prefix:
                names.append(_INPUT_TARGET)
            names += [
                posixpath.join(posixpath.dirname(file), prefix + posixpath.basename(file))
                for file in files
            ]
        writes += _files(program, (_joined_to(directory, name) for name in names))
    return writes


#: cpio's readings (1.3.3): libarchive's bsdcpio 3.7 (macOS ``man cpio``; BSD getopt, which
#: stops at the first operand) and GNU cpio 2.15 (``cpio --help``).
_CPIO_READINGS = (
    _Getopt(
        values="CEFfHIOR",
        flags="067AaBcdhiJjLlmnoprtuVvyZz",
        long_values=_words("file format owner passphrase"),
        long_flags=_words(
            "null pwb binary make-directories help extract insecure xz link lrzip lz4 zstd "
            "lzma lzop preserve-modification-time numeric-uid-gid no-preserve-owner create "
            "pass-through preserve-owner quiet list unconditional dot verbose version"
        ),
        permute=False,
    ),
    _Getopt(
        values="CDEFHIMORW",
        flags="0aAbBcdfilLmnoprsStuvV",
        long_values=_words(
            "block-size directory file format io-size message owner pattern-file "
            "rename-batch-file rsh-command warning"
        ),
        long_flags=_words(
            "absolute-filenames append create dereference device-independent dot extract "
            "force-local help ignore-devno link list make-directories no-absolute-filenames "
            "no-preserve-owner nonmatching null numeric-uid-gid only-verify-crc pass-through "
            "preserve-modification-time quiet rename renumber-inodes reproducible "
            "reset-access-time sparse swap swap-bytes swap-halfwords to-stdout "
            "unconditional usage verbose version"
        ),
    ),
)
#: cpio's options that write no file in copy-in mode.
_CPIO_LISTING = frozenset({"-t", "list", "to-stdout", "only-verify-crc"})


def _cpio_writes(program: str, args: list[str]) -> list[_Destination]:
    """The files cpio writes (1.3.3): in copy-out (``-o``) the archive ``-F`` / ``-O`` /
    ``--file`` names; in copy-pass (``-p``) the directory its operand names, filled with
    the names it reads from stdin; in copy-in (``-i``) the working directory, or GNU's
    ``-D`` / ``--directory``, filled with the archive's members. GNU cpio writes a member
    at its absolute path unless ``--no-absolute-filenames`` is given, and bsdcpio with
    ``--insecure``: undecided, as are the names ``-r`` / ``--rename`` /
    ``--rename-batch-file`` take from outside the line. An option no reading knows widens
    to every word, and holds."""
    paired = [(table, _read_writer(args, table)) for table in _CPIO_READINGS]
    known = [(table, reading) for table, reading in paired if reading.known]
    if not known:
        return _widened(program, [r for _t, r in paired]) + [_Destination(program, _INPUT_TARGET)]
    writes: list[_Destination] = []
    for table, reading in known:
        gnu = table is _CPIO_READINGS[1]
        names = {option for option, _value in reading.options}
        directory = (reading.given("-D", "directory") or [""])[-1] if gnu else ""
        writes += _led(program, reading.operands)
        if names & {"-o", "create"}:
            files = reading.given("-F", "-O", "file")
            writes += _files(program, [*files, *(_joined_to(directory, f) for f in files)])
            continue
        if names & {"-p", "pass-through"}:
            writes += [
                _Destination(program, _joined_to(directory, operand))
                for operand in reading.operands[-1:]
            ]
        elif names & {"-i", "extract"} and not names & _CPIO_LISTING:
            writes.append(_Destination(program, directory or "."))
            if ("no-absolute-filenames" not in names) if gnu else ("insecure" in names):
                writes.append(_Destination(program, _INPUT_TARGET))
        if names & {"-r", "rename", "rename-batch-file"}:
            writes.append(_Destination(program, _INPUT_TARGET))
    return writes


#: pax's readings (1.3.3): macOS and FreeBSD pax (``man pax``), BSD getopt, and the same
#: letters under glibc's getopt, which Linux pax (MirBSD's) uses: an option after an
#: operand still counts (``pax -w f -f .git/x``). A letter only Linux pax has (``-M``,
#: ``-J``) is unknown to both, and holds.
_PAX_READINGS = tuple(
    _Getopt(values="bBEfGopsTUx", flags="0acdDHijklLnOPrtuvwXYzZ", permute=permute)
    for permute in (False, True)
)


def _pax_writes(program: str, args: list[str]) -> list[_Destination]:
    """The files pax writes (1.3.3): in write mode (``-w``) the archive ``-f`` names; in
    copy mode (``-r -w``) the directory its last operand names, filled; in read mode (``-r``)
    the working directory, filled with the archive's members, which pax writes at their
    absolute paths too: undecided, as are the names ``-s`` and ``-i`` rename. An option it
    does not know widens to every word, and holds; each of :data:`_PAX_READINGS` adds
    its writes."""
    writes: list[_Destination] = []
    for table in _PAX_READINGS:
        reading = _read_writer(args, table)
        if not reading.known:
            writes += _files(program, reading.loose) + [_Destination(program, _INPUT_TARGET)]
            continue
        names = {option for option, _value in reading.options}
        writes += _led(program, reading.operands)
        if "-r" in names and "-w" in names:
            writes += [_Destination(program, operand) for operand in reading.operands[-1:]]
        elif "-w" in names:
            writes += _files(program, reading.given("-f"))
        elif "-r" in names:
            writes += [_Destination(program, "."), _Destination(program, _INPUT_TARGET)]
        if "-r" in names and names & {"-s", "-i"}:
            writes.append(_Destination(program, _INPUT_TARGET))
    return writes


def _joined_to(directory: str, path: str) -> str:
    """``path`` as a program that changes into ``directory`` first opens it."""
    if not directory or not path or path.startswith(("/", "~")) or path == _INPUT_TARGET:
        return path
    return posixpath.join(directory, path)


#: split's readings: GNU coreutils 9.12 (the obsolete ``-N``, digits) and BSD.
_SPLIT_READINGS = (
    _Getopt(
        values="abClnt",
        flags="deux0123456789",
        long_values=_words(
            "additional-suffix bytes filter line-bytes lines number separator suffix-length"
        ),
        long_optional=_words("hex-suffixes numeric-suffixes"),
        long_flags=_words("elide-empty-files help unbuffered verbose version"),
    ),
    _Getopt(values="ablnp", flags="d", permute=False),
)
#: One character of a split or csplit suffix, as a glob, and the most a suffix is read for.
_SUFFIX_CHAR = "[a-z0-9]"
_MAX_SUFFIX = 16


def _pieces(option: str, prefix: str, suffixes: list[str]) -> list[_Destination]:
    """The pieces a splitter writes: ``prefix`` and each suffix pattern, read as the names
    a glob makes (:meth:`ShellCommandPolicy._glob_written`) in the prefix's directory."""
    return [
        _Destination(option, prefix + suffix, joined=True, directory=False) for suffix in suffixes
    ]


def _split_writes(program: str, args: list[str]) -> list[_Destination]:
    """The pieces split writes (1.3.3): PREFIX (``x``) and every suffix of the width
    ``-a`` gives (2, widened by GNU as the pieces run out), letters or digits, with
    ``--additional-suffix``."""
    readings = _readings(args, _SPLIT_READINGS)
    writes = _widened(program, readings)
    for reading in readings:
        writes += _led(program, reading.operands)
        prefix = reading.operands[1] if len(reading.operands) > 1 else "x"
        lengths = reading.given("-a", "suffix-length")
        given = lengths[-1] if lengths else ""
        width = int(given) if _ascii_digits(given) and int(given) <= _MAX_SUFFIX else 0
        widths = [width] if width else [2, 4, 6, 8] if not lengths else []
        suffixes = [_SUFFIX_CHAR * n for n in widths] or ["*"]
        extras = reading.given("additional-suffix") or [""]
        writes += _pieces(program, prefix, [s + extra for s in suffixes for extra in extras])
    return writes


#: csplit's readings: GNU coreutils 9.12 and BSD.
_CSPLIT_READINGS = (
    _Getopt(
        values="bfn",
        flags="kqsz",
        long_values=_words("digits prefix suffix-format"),
        long_flags=_words(
            "elide-empty-files help keep-files quiet silent suppress-matched version"
        ),
    ),
    _Getopt(values="fn", flags="ks", permute=False),
)
#: A printf conversion csplit's ``-b`` format may hold, with its width.
_PRINTF_NUMBER = re.compile(r"%[-#0 +']*([0-9]*)(?:\.[0-9]+)?[diouxX]")


def _csplit_suffix(match: re.Match[str]) -> str:
    width = match.group(1)
    if width and _ascii_digits(width) and int(width) <= _MAX_SUFFIX:
        return "[0-9a-fA-F]" * int(width) + "*"
    return "*"


def _csplit_writes(program: str, args: list[str]) -> list[_Destination]:
    """The pieces csplit writes (1.3.3): PREFIX (``xx``) and a number of ``-n`` digits (2),
    or the ``-b`` format with its number read as a glob."""
    readings = _readings(args, _CSPLIT_READINGS)
    writes = _widened(program, readings)
    for reading in readings:
        writes += _led(program, reading.operands)
        prefix = (reading.given("-f", "prefix") or ["xx"])[-1]
        formats = reading.given("-b", "suffix-format")
        digits = (reading.given("-n", "digits") or ["2"])[-1]
        if formats:
            suffix = _PRINTF_NUMBER.sub(_csplit_suffix, formats[-1].replace("%%", "\x00"))
            suffix = suffix.replace("\x00", "%")
        elif _ascii_digits(digits) and int(digits) <= _MAX_SUFFIX:
            suffix = "[0-9]" * int(digits)
        else:
            suffix = "*"
        writes += _pieces(program, prefix, [suffix])
    return writes


#: base64's readings: GNU coreutils 9.12 (no output option) and macOS / FreeBSD (``-o``).
_BASE64_READINGS = (
    _Getopt(
        values="w",
        flags="di",
        long_values=("wrap",),
        long_flags=_words("decode ignore-garbage help version"),
    ),
    _Getopt(
        values="bio",
        flags="Ddh",
        long_values=_words("break input output"),
        long_flags=_words("decode help"),
    ),
)
#: iconv's readings: glibc's (``-o``) and GNU libiconv's or BSD's (none).
_ICONV_READINGS = (
    _Getopt(
        values="fto",
        flags="clsV?",
        long_values=_words("from-code output to-code"),
        long_flags=_words("help list silent usage verbose version"),
    ),
    _Getopt(
        values="ft",
        flags="cls",
        long_values=_words("from-code to-code"),
        long_flags=_words("help list silent version"),
        long_optional=_words("byte-subst unicode-subst widechar-subst"),
    ),
)


def _base64_writes(program: str, args: list[str]) -> list[_Destination]:
    return _option_files(program, args, _BASE64_READINGS, {"-o", "output"})


def _iconv_writes(program: str, args: list[str]) -> list[_Destination]:
    return _option_files(program, args, _ICONV_READINGS, {"-o", "output"})


#: truncate's readings (GNU coreutils 9.12, BSD) and sponge's (moreutils).
_TRUNCATE_READINGS = (
    _Getopt(
        values="rs",
        flags="co",
        long_values=_words("reference size"),
        long_flags=_words("io-blocks help no-create version"),
    ),
    _Getopt(values="rs", flags="c", permute=False),
)
_SPONGE_READINGS = (_Getopt(flags="a", permute=False),)


def _operand_files(tables: tuple[_Getopt, ...]) -> Callable[[str, list[str]], list[_Destination]]:
    """A writer whose every operand is a file it writes (truncate, sponge)."""

    def writes(program: str, args: list[str]) -> list[_Destination]:
        readings = _readings(args, tables)
        found = _widened(program, readings)
        return found + [w for r in readings if r.known for w in _files(program, r.operands)]

    return writes


#: xxd's options (Vim's xxd 2024) by letter: those that take a value, each with the rest of
#: its long spelling (``-c8``, ``-cols 8``), and the flags. xxd matches an option by its
#: first two characters and takes the next word as the value when the rest is empty or
#: begins with the long spelling; ``--NAME`` is read as ``-NAME``.
_XXD_VALUES = {"c": "ols", "g": "roupsize", "l": "en", "n": "ame", "o": "ffset", "s": "eek"}
_XXD_FLAGS = frozenset("abCdEehiprRtuv")


def _xxd_outfiles(args: list[str]) -> set[int] | None:
    """The places in ``args`` xxd's OUTFILE may be, under each reading of a value whose
    spelling is not certain (``-gr``: ``-g`` with ``r``, or ``-group`` and the next word),
    or None when a word is no option xxd has."""
    found: dict[int, set[int] | None] = {}
    for index in range(len(args), -1, -1):
        word = args[index] if index < len(args) else ""
        option = word[1:] if word.startswith("--") and len(word) > 2 else word
        if index == len(args):
            places: set[int] | None = set()
        elif word == "--":
            places = {index + 2} if index + 2 < len(args) else set()
        elif option == "-" or not option.startswith("-"):
            places = {index + 1} if index + 1 < len(args) else set()
        else:
            letter, rest = option[1], option[2:]
            tail = _XXD_VALUES.get(letter)
            after = found.get(index + 1, set())
            beyond = found.get(index + 2, set())
            if letter == "c" and rest.startswith("apitalize"):
                places = after
            elif tail is not None and not rest:
                places = beyond
            elif tail is not None and (
                rest[0] in (tail[0], "k") if letter == "s" else rest[0] == tail[0]
            ):
                places = None if after is None or beyond is None else after | beyond
            elif tail is not None or letter in _XXD_FLAGS:
                places = after if letter != "R" or rest else beyond
            else:
                places = None
        found[index] = places
    return found[0]


def _xxd_writes(program: str, args: list[str]) -> list[_Destination]:
    """``xxd [options] [infile [outfile]]`` writes OUTFILE (patched in place with ``-r``).
    A word that is no option xxd has widens to every word."""
    places = _xxd_outfiles(args)
    if any(word.startswith("$") for word in args):
        return _files(program, args) + _led(program, ["$"])
    if places is None:
        return _files(program, args)
    return _files(program, (args[i] for i in sorted(places)))


#: OpenSSL 3's options, in any command, that name a file it writes (``-out``,
#: ``-keyout``, the TLS key log ...), and ``-outdir``, a directory ``ca`` fills. ``srp``
#: rewrites its ``-srpvfile`` and writes ``.attr`` and ``.old`` files beside it (3.0.15).
_OPENSSL_WRITTEN = frozenset(
    _words(
        "cacertsout certout certsout chainout extracertsout keylogfile keyout msgfile out "
        "outpubkey reqout respout rspout sess_out signer writerand CAserial"
    )
)


def _openssl_writes(_program: str, args: list[str]) -> list[_Destination]:
    """Each file an OpenSSL option names for writing, in ``-name VALUE``, ``-name=VALUE``
    and ``--name`` spellings. Every word is read where an option could be, so a value that
    looks like one adds a destination, never hides one. A ``$`` word is not held (an
    algorithm, a subject or a pass phrase far more often; the quantum tests pin
    ``openssl genpkey -algorithm ML-DSA-65 $OPTS`` to the quantum check)."""
    writes: list[_Destination] = []
    for index, word in enumerate(args):
        if not word.startswith("-") or word in ("-", "--"):
            continue
        name, eq, value = word.removeprefix("-").removeprefix("-").partition("=")
        if not eq:
            value = args[index + 1] if index + 1 < len(args) else ""
        if name in _OPENSSL_WRITTEN:
            writes += _files(f"-{name}", [value])
        elif name == "CA" and value and not value.startswith("-"):
            # (1.3.3) x509 updates the CA's serial file, named from it with no -CAserial
            writes += _files("-CA", [posixpath.splitext(value)[0] + ".srl"])
        elif name == "outdir" and value:
            writes.append(_Destination("-outdir", value))
        elif name == "srpvfile":
            writes += _files("-srpvfile", [value, value + ".attr", value + ".old"])
    return writes


#: ssh-keygen's options that take a value (OpenSSH 9), read by BSD getopt.
_SSH_KEYGEN_READINGS = (
    _Getopt(values="abCDEFfIMmNnOPRrstVwYZz", flags="ABcegHhiKkLloQqpUuvy", permute=False),
)
#: ssh-keygen's modes that write no key file: they print, or read the file.
_SSH_KEYGEN_READS = frozenset({"-l", "-y", "-B", "-e", "-i", "-D", "-Q", "-L", "-r", "-F"})
#: ssh-keygen's modes that rewrite ``-f``'s key, which ``main()`` runs before ``-e``,
#: ``-i``, ``-y`` and ``-r`` (OpenSSH 10): ``-y -p`` changes the passphrase.
_SSH_KEYGEN_REWRITES = frozenset({"-p", "-c"})


def _ssh_keygen_writes(program: str, args: list[str]) -> list[_Destination]:
    """The files ssh-keygen writes (1.3.3): ``-f FILE`` with ``.pub`` and ``.old`` beside
    it in a mode that writes one (generating, ``-p``, ``-c``, ``-R``, ``-H``, ``-k``), the
    certificate ``-s`` signs
    (``KEY-cert.pub``), each ``-Y sign`` signature (``FILE.sig``), ``-M``'s output, and the
    host keys ``-A`` makes under the prefix ``-f`` gives. ``-K`` names its files from the
    authenticator: undecided. ``$`` paths are dropped (:data:`_DECIDED_ONLY`), and so
    is bare ``-A`` (``/etc/ssh``): the quantum tests pin those lines to its check. The files
    it writes when no ``-f`` names one (``~/.ssh/id_*``, which it asks for at a prompt, and
    ``~/.ssh/known_hosts``) are not read, as ssh's own known-hosts file is not
    (:func:`_ssh_writes`)."""
    readings = _readings(args, _SSH_KEYGEN_READINGS)
    writes = _widened(program, readings)
    for reading in (r for r in readings if r.known):
        modes = {option for option, _ in reading.options}
        files = reading.given("-f")
        if "-K" in modes:
            writes.append(_Destination("-K", _INPUT_TARGET, directory=False))
        if "-A" in modes and files:  # bare, `/etc/ssh`: the quantum tests pin `ssh-keygen -A`
            writes.append(_Destination("-A", files[-1].rstrip("/") + "/etc/ssh"))
        for value in reading.given("-O"):  # (1.3.3) moduli screening's checkpoint file
            if value.casefold().startswith("checkpoint="):
                writes += _files("-O", [value.partition("=")[2]])
        if "-M" in modes:
            writes += _files("-M", reading.operands[-1:])
        elif "-Y" in modes:
            if reading.given("-Y")[-1] == "sign":
                writes += _files("-Y", (f + ".sig" for f in reading.operands if f != "-"))
        elif "-s" in modes and "-k" not in modes:
            writes += _files("-s", (f.removesuffix(".pub") + "-cert.pub" for f in reading.operands))
        elif "-H" in modes and "-F" in modes:
            pass  # `-F host -H` prints the hashed lines
        elif (
            "-R" in modes
            or "-H" in modes
            or modes & _SSH_KEYGEN_REWRITES
            or not modes & (_SSH_KEYGEN_READS | {"-A"})
        ):
            writes += _files("-f", (f + end for f in files for end in ("", ".pub", ".old")))
    return writes


#: The options the compressors share, by meaning (short and long spellings).
_PACK_STDOUT = frozenset(_words("-c stdout to-stdout"))
_PACK_ONLY_READS = frozenset(_words("-t test -l list"))
_PACK_UNPACK = frozenset(_words("-d decompress uncompress"))
_PACK_PACK = frozenset(_words("-z compress"))
_PACK_SUFFIX = frozenset(_words("-S suffix"))


@dataclass(frozen=True)
class _Packer:
    """How one compressor names what it writes (1.3.3): its readings, the suffix it adds
    (``.gz``), the suffixes it takes off when it decompresses (``.tgz`` gives ``.tar``,
    compared in any case), whether the program decompresses by default (``gunzip``), the
    name it gives a file with no suffix it knows (bzip2's ``.out``), and whether a second
    operand is the output (lz4). Where a program's letters mean something else: the
    options that make it decompress or compress, the ones naming the suffix, the ones
    that change the suffix it adds (pigz ``-z`` is ``.zz``), a directory its outputs go in
    (lzop ``-p``), options whose output name the archive gives (lzop ``-x``), numbered
    volumes (lzip ``-S``), and whether ``-o FILE`` may also write ``FILE`` and its suffix
    (lzip, from stdin)."""

    readings: Callable[[list[str]], list[_Reading]]
    suffix: str
    strips: tuple[tuple[str, str], ...]
    unpacks: bool = False
    fallback: str = ""
    pair: bool = False
    unpacking: frozenset[str] = _PACK_UNPACK
    packs: frozenset[str] = _PACK_PACK
    suffixes: frozenset[str] = _PACK_SUFFIX
    forms: tuple[tuple[frozenset[str], str], ...] = ()
    path: frozenset[str] = frozenset()
    held: frozenset[str] = frozenset()
    volumes: frozenset[str] = frozenset()
    output_suffixed: bool = False


_PACK_RECURSIVE = frozenset(_words("-r recursive"))
_PACK_OUTPUT = frozenset(_words("-o output"))
_PACK_DIRECTORIES = frozenset(_words("output-dir-flat output-dir-mirror"))
#: Options whose value names more files to work on, or a name the archive gives back.
_PACK_HELD = frozenset(_words("files files0 filelist -N name"))
#: zstd's ``--format`` values, with the suffix each writes.
_PACK_FORMATS = {"gzip": ".gz", "xz": ".xz", "lzma": ".lzma", "lz4": ".lz4", "zstd": ".zst"}


def _getopt_readings(*tables: _Getopt) -> Callable[[list[str]], list[_Reading]]:
    return lambda args: _readings(args, tables)


def _cluster_reading(
    args: list[str],
    *,
    next_word: str,
    numeric: str,
    flags: str,
    long_next: AbstractSet[str] = frozenset(),
    long_flags: AbstractSet[str] = frozenset(),
    equals: bool = False,
) -> list[_Reading]:
    """How zstd, lz4 and brotli read their words (1.3.3): a cluster's digits are a level,
    a ``numeric`` letter takes the digits after it (``-T0``, ``-B4``), a ``next_word``
    letter takes the next word while the cluster's later letters are options again (zstd's
    ``-of NAME`` is ``-o NAME -f``), or with ``equals`` the rest of the cluster after an
    ``=`` (zstd's ``NEXT_FIELD``: ``-o=NAME``); ``--name=value`` is a value, and
    ``long_next`` names take the next word. Options are read after operands too."""
    reading = _Reading()
    index = 0
    ended = False
    while index < len(args):
        word = args[index]
        index += 1
        if ended or word == "-" or not word.startswith("-"):
            reading.operands.append(word)
            reading.loose.append(word)
            continue
        if word == "--":
            ended = True
            continue
        if word.startswith("--"):
            name, eq, value = word[2:].partition("=")
            if not eq and name in long_next:
                value = args[index] if index < len(args) else ""
                index += 1
                reading.known = reading.known and index <= len(args)
            elif not eq and name not in long_flags:
                reading.known = False
            reading.options.append((name, value))
            reading.loose += [value] if eq else []
            continue
        position = 1
        while position < len(word):
            letter = word[position]
            position += 1
            if _ascii_digits(letter) or letter in numeric:
                while position < len(word) and (
                    _ascii_digits(word[position]) or word[position] in "KkMmGgiB"
                ):
                    position += 1
                reading.options.append((f"-{letter}", ""))
            elif letter in next_word and equals and word[position : position + 1] == "=":
                reading.options.append((f"-{letter}", word[position + 1 :]))
                reading.loose.append(word[position + 1 :])
                position = len(word)
            elif letter in next_word:
                reading.options.append((f"-{letter}", args[index] if index < len(args) else ""))
                reading.known = reading.known and index < len(args)
                reading.loose += args[index : index + 1]
                index += 1
            elif letter in flags:
                reading.options.append((f"-{letter}", ""))
            else:
                reading.known = False
                break
    return [reading]


def _zstd_readings(args: list[str]) -> list[_Reading]:
    return _cluster_reading(
        args,
        next_word="oD",
        numeric="beiBTMLP",
        flags="cCdfhHklqrSttuvVz",
        long_next=frozenset(_words("filelist output-dir-flat output-dir-mirror trace")),
        equals=True,
        long_flags=frozenset(
            _words(
                "adapt asyncio auto-threads best check compress content-size decompress "
                "exclude-compressed fast force help keep list long mmap-dict no-asyncio "
                "no-check no-content-size no-dictID no-mmap-dict no-pass-through no-progress "
                "no-row-match-finder no-sparse pass-through progress quiet rm rsyncable "
                "show-default-cparams single-thread sparse stdout test train ultra uncompress "
                "verbose version"
            )
        ),
    )


def _lz4_readings(args: list[str]) -> list[_Reading]:
    return _cluster_reading(
        args,
        next_word="D",
        numeric="BbeiT",
        flags="cdfhHklmqrtvVz",
        long_flags=frozenset(
            _words(
                "best compress content-size decompress favor-decSpeed force frame-crc help "
                "keep list multiple no-content-size no-frame-crc no-sparse quiet rm sparse "
                "stdout test to-stdout uncompress verbose version"
            )
        ),
    )


def _brotli_readings(args: list[str]) -> list[_Reading]:
    return _cluster_reading(
        args,
        next_word="oqwDS",
        numeric="",
        flags="cdfhjknstvVZ",
        long_flags=frozenset(
            _words(
                "best decompress force help keep no-copy-stat rm squash stdout test verbose version"
            )
        ),
    )


_GZIP_TABLE = _Getopt(
    values="S",
    flags="acdfhklLnNqrtvV123456789",
    long_values=("suffix",),
    long_flags=_words(
        "ascii best decompress fast force help keep license list name no-name quiet "
        "recursive rsyncable stdout synchronous test to-stdout uncompress verbose version"
    ),
)
_BZIP2_TABLE = _Getopt(
    flags="cdfhkLqstvVz123456789",
    long_flags=_words(
        "best compress decompress fast force help keep license quiet repetitive-best "
        "repetitive-fast small stdout test verbose version"
    ),
)
_XZ_TABLE = _Getopt(
    values="CFMST",
    flags="cdefhHklqQtvVz0123456789",
    long_values=_words(
        "block-list block-size check flush-timeout format memlimit memlimit-compress "
        "memlimit-decompress memlimit-mt-decompress suffix threads"
    ),
    long_optional=_words(
        "arm arm64 armthumb delta files files0 ia64 lzma1 lzma2 powerpc riscv sparc x86"
    ),
    long_flags=_words(
        "compress decompress extreme force help ignore-check info-memory keep list long-help "
        "no-adjust no-sparse no-warn quiet robot single-stream stdout test to-stdout "
        "uncompress verbose version"
    ),
)
_COMPRESS_TABLE = _Getopt(values="b", flags="cdfhkrvV")
#: GNU gzip's (in any case) and FreeBSD's, which macOS ships and which also takes off
#: the bzip2, lzip, xz and zstd suffixes.
_GZIP_STRIPS = (
    (".gz", ""),
    ("-gz", ""),
    (".z", ""),
    ("-z", ""),
    ("_z", ""),
    (".tgz", ".tar"),
    (".taz", ".tar"),
    (".bz2", ""),
    (".tbz2", ".tar"),
    (".tbz", ".tar"),
    (".lz", ""),
    (".xz", ""),
    (".zst", ""),
)
_BZIP2_STRIPS = (
    (".bz2", ""),
    (".bz", ""),
    (".tbz2", ".tar"),
    (".tbz", ".tar"),
    (".tz2", ".tar"),  # lbzip2
)
_XZ_STRIPS = ((".xz", ""), (".txz", ".tar"), (".lzma", ""), (".tlz", ".tar"), (".lz", ""))
#: zstd 1.5.6's, with the formats it reads built in.
_ZSTD_STRIPS = (
    (".zst", ""),
    (".zstd", ""),
    (".tzst", ".tar"),
    (".gz", ""),
    (".tgz", ".tar"),
    (".xz", ""),
    (".txz", ".tar"),
    (".lzma", ""),
    (".lz4", ""),
    (".tlz4", ".tar"),
)
#: pigz 2.8's ``compressed_suffix()``.
_PIGZ_STRIPS = (
    (".zip", ""),
    (".tgz", ".tar"),
    (".gz", ""),
    ("-gz", ""),
    (".zz", ""),
    ("-zz", ""),
    (".z", ""),
    ("-z", ""),
    ("_z", ""),
)
_LZIP_STRIPS = ((".lz", ""), (".tlz", ".tar"))
_LZOP_STRIPS = ((".lzo", ""), (".tzo", ".tar"))
#: pigz 2.8 (its ``option()``: a long name only whole, its value the next word).
_PIGZ_TABLE = _Getopt(
    values="AbCIJpS",
    flags="cdfFhHikKlLmMnNOqrRtTUvVYz0123456789",
    long_values=_words("alias blocksize comment iterations maxsplits processes suffix"),
    long_flags=_words(
        "best decompress fast first force help huffman independent keep license list name "
        "no-name no-time oneblock quiet recursive rle rsyncable silent stdout synchronous "
        "test time to-stdout uncompress verbose version zip zlib"
    ),
)
#: pbzip2 1.1.13 (``-b#``, ``-m#``, ``-p#``, ``-S#`` attached).
_PBZIP2_TABLE = _Getopt(
    attached="bmpS",
    flags="cdfhklqrtvVz123456789",
    long_optional=("ignore-trailing-garbage",),
    long_flags=_words(
        "best compress decompress fast force help keep loadavg quiet read stdout test verbose"
    ),
)
#: lbzip2 2.5.
_LBZIP2_TABLE = _Getopt(
    values="n",
    flags="cdfhkLqsStuvVz123456789",
    long_flags=_words(
        "best compress decompress exponential fast force help keep license quiet "
        "repetitive-best repetitive-fast sequential small stdout test verbose version"
    ),
)
#: lzip 1.26 and clzip; plzip 1.13 (``-B``, ``-n``); lunzip 1.15 (``-u``).
_LZIP_TABLE = _Getopt(
    values="bBmnosSu",
    flags="0123456789acdfFhklqtvV",
    long_values=_words(
        "buffer-size data-size dictionary-size in-slots match-length member-size out-slots "
        "output threads volume-size"
    ),
    long_flags=_words(
        "best check-lib decompress empty-error fast force help keep list loose-trailing "
        "marking-error quiet recompress stdout test trailing-error verbose version"
    ),
)
#: lzop 1.04 (``-p[DIR]``, ``--path=DIR``).
_LZOP_TABLE = _Getopt(
    values="oS",
    attached="p",
    flags="0123456789cCdfFhHIklLnNPqtUvVx",
    long_values=_words("output suffix"),
    long_optional=_words("filter ls path"),
    long_flags=_words(
        "best checksum color crc32 decompress delete extract fast force help ignore-warn info "
        "keep license list mono name no-checksum no-color no-mode no-name no-stdin no-time "
        "no-warn quiet silent stdout sysinfo test to-stdout uncompress unlink verbose version"
    ),
)

_GZIP = _Packer(
    _getopt_readings(_GZIP_TABLE, replace(_GZIP_TABLE, permute=False)), ".gz", _GZIP_STRIPS
)
_BZIP2 = _Packer(_getopt_readings(_BZIP2_TABLE), ".bz2", _BZIP2_STRIPS, fallback=".out")
_XZ = _Packer(_getopt_readings(_XZ_TABLE), ".xz", _XZ_STRIPS)
_COMPRESS = _Packer(
    _getopt_readings(_COMPRESS_TABLE, replace(_COMPRESS_TABLE, permute=False)),
    ".Z",
    ((".Z", ""),),
)
_PIGZ = _Packer(
    _getopt_readings(_PIGZ_TABLE),
    ".gz",
    _PIGZ_STRIPS,
    packs=frozenset(),
    forms=((frozenset(_words("-K zip")), ".zip"), (frozenset(_words("-z zlib")), ".zz")),
)
_PBZIP2 = _Packer(
    _getopt_readings(_PBZIP2_TABLE), ".bz2", _BZIP2_STRIPS, fallback=".out", suffixes=frozenset()
)
_LBZIP2 = _Packer(
    _getopt_readings(_LBZIP2_TABLE), ".bz2", _BZIP2_STRIPS, fallback=".out", suffixes=frozenset()
)
_LZIP = _Packer(
    _getopt_readings(_LZIP_TABLE),
    ".lz",
    _LZIP_STRIPS,
    fallback=".out",
    suffixes=frozenset(),
    volumes=frozenset(_words("-S volume-size")),
    output_suffixed=True,
)
#: The compressors (1.3.3), by program name: each ``un`` name decompresses by default.
_PACKERS: dict[str, _Packer] = {
    "gzip": _GZIP,
    "gunzip": replace(_GZIP, unpacks=True),
    "bzip2": _BZIP2,
    "bunzip2": replace(_BZIP2, unpacks=True),
    "xz": _XZ,
    "unxz": replace(_XZ, unpacks=True),
    "lzma": replace(_XZ, suffix=".lzma"),
    "unlzma": replace(_XZ, suffix=".lzma", unpacks=True),
    "zstd": _Packer(_zstd_readings, ".zst", _ZSTD_STRIPS),
    "zstdmt": _Packer(_zstd_readings, ".zst", _ZSTD_STRIPS),
    "unzstd": _Packer(_zstd_readings, ".zst", _ZSTD_STRIPS, unpacks=True),
    "compress": _COMPRESS,
    "uncompress": replace(_COMPRESS, unpacks=True),
    "lz4": _Packer(_lz4_readings, ".lz4", ((".lz4", ""),), pair=True),
    "unlz4": _Packer(_lz4_readings, ".lz4", ((".lz4", ""),), unpacks=True, pair=True),
    "brotli": _Packer(_brotli_readings, ".br", ((".br", ""),)),
    "pigz": _PIGZ,
    "unpigz": replace(_PIGZ, unpacks=True),
    "pbzip2": _PBZIP2,
    "pbunzip2": replace(_PBZIP2, unpacks=True),
    "lbzip2": _LBZIP2,
    "lbunzip2": replace(_LBZIP2, unpacks=True),
    "lzip": _LZIP,
    "plzip": _LZIP,
    "clzip": _LZIP,
    "lunzip": replace(_LZIP, unpacks=True),
    "lzop": _Packer(
        _getopt_readings(_LZOP_TABLE),
        ".lzo",
        _LZOP_STRIPS,
        unpacking=_PACK_UNPACK | {"-x", "extract"},
        path=frozenset(_words("-p path")),
        held=frozenset(_words("-x extract -P")),
    ),
}


def _same_text(one: str, other: str) -> bool:
    """Whether two texts are the same in any case (GNU gzip lowercases a name's end)."""
    return one.casefold() == other.casefold()


def _unpacked(packer: _Packer, file: str, suffixes: list[str]) -> list[str]:
    """The name a decompressor gives ``file``: without the suffix it knows (``-S``'s too),
    or the fallback; none when it knows no suffix there (it then refuses the file). A glob
    that may end in a suffix it does not spell (``.bash*`` matches ``.bashrc.gz``) also
    gives each name a match can lose a suffix to: its literal head with ``*``, and each
    prefix of that head."""
    names: list[str] = []
    for suffix, replacement in [*((s, "") for s in suffixes), *packer.strips]:
        if suffix and len(file) > len(suffix) and _same_text(file[-len(suffix) :], suffix):
            names = [file[: -len(suffix)] + replacement]
            break
    else:
        names = [file + packer.fallback] if packer.fallback else []
    wild = next((i for i, char in enumerate(file) if char in _GLOB), -1)
    if wild >= 0:
        head = file[:wild]
        names += [head + "*", *(head[:end] for end in range(1, len(head) + 1))]
    return list(dict.fromkeys(name for name in names if name))


def _packer_writes(program: str, args: list[str]) -> list[_Destination]:
    """The files a compressor writes (1.3.3): each operand with its suffix added, or taken
    off when it decompresses; nothing for an operand with ``-c``, ``-t`` or ``-l``; ``-o``
    and ``--output-dir-*`` where it has them (a directory it fills); lz4's second operand;
    a ``-r`` operand read as a directory it fills; and an undecided one for a name the
    archive gives (``gunzip -N``) or a list of files read from a file."""
    packer = _PACKERS[program]
    readings = packer.readings(args)
    writes = _widened(program, readings)
    for reading in readings:
        writes += _led(program, reading.operands)
        options = {option for option, _ in reading.options}
        outputs = reading.given(*_PACK_OUTPUT)
        writes += _files("-o", outputs)
        if packer.output_suffixed:  # lzip -o FILE from stdin writes FILE.lz
            writes += _files("-o", [o + packer.suffix for o in outputs if o != "-"])
        if options & packer.volumes:  # FILE00001.lz, ...
            writes += [_Destination("-S", o + "*", joined=True) for o in outputs if o != "-"]
        writes += [_Destination(o, v) for o, v in reading.options if o in _PACK_DIRECTORIES and v]
        writes += _files("--trace", reading.given("trace"))
        if "train" in options and not outputs:
            writes += _files("--train", ["dictionary"])
        if options & (_PACK_HELD | packer.held):
            writes.append(_Destination(program, _INPUT_TARGET, directory=False))
        if outputs or options & (_PACK_STDOUT | _PACK_ONLY_READS):
            continue
        unpack = bool(options & packer.unpacking) or (packer.unpacks and not options & packer.packs)
        suffixes = reading.given(*packer.suffixes)
        formats = [_PACK_FORMATS.get(f.casefold(), "") for f in reading.given("format", "-F")]
        formats += [suffix for names, suffix in packer.forms if options & names]
        places = reading.given(*packer.path)[-1:]
        operands = [f for f in reading.operands if f != "-"]
        if options & _PACK_RECURSIVE:
            writes += [_Destination("-r", f) for f in operands]
        if packer.pair and len(operands) == 2 and not options & {"-m", "multiple", "-r"}:
            writes += _files(program, operands[1:])
            continue
        for file in operands:
            if unpack:
                named = _unpacked(packer, file, suffixes)
            else:
                named = [file + s for s in [*suffixes, *formats] if s] or [file + packer.suffix]
                named += [file + "*" for _ in options & packer.volumes][:1]
            if places:  # lzop -p DIR: each output in DIR (-p alone, the working directory)
                named = [posixpath.join(places[0], posixpath.basename(n)) for n in named]
            # a name made from a glob operand is read as the names it can make, as a source's
            # name inside a copy's destination is (`gzip *.log` writes `*.log.gz`)
            writes += [_Destination(program, n, joined=True, directory=False) for n in named]
    return writes


#: curl's options (curl 8.9 ``--help all``, and those 8.10 to 8.17 added): those that take
#: a value, short and long, and the rest. curl reads a long option only whole (no prefixes,
#: no ``=VALUE``: both stop it with an error), takes its value from the next word, a short
#: one's from the rest of its cluster or the next word, and ``--no-NAME`` for each flag.
_CURL_SHORT_VALUES = frozenset("AbCcDdEeFHhKmoPQrTtUuwXxYyz")
_CURL_SHORT_FLAGS = frozenset("#:0123456aBfGgIiJjkLlMNnOpqRSsVvZ")
_CURL_LONG_VALUES = frozenset(
    _words(
        "abstract-unix-socket alt-svc aws-sigv4 cacert capath cert cert-type ciphers config "
        "connect-timeout connect-to continue-at cookie cookie-jar create-file-mode crlfile "
        "curves data data-ascii data-binary data-raw data-urlencode delegation dns-interface "
        "dns-ipv4-addr dns-ipv6-addr dns-servers doh-url dump-header ech egd-file engine "
        "etag-compare etag-save expect100-timeout form form-string ftp-account "
        "ftp-alternative-to-user ftp-method ftp-port ftp-ssl-ccc-mode "
        "happy-eyeballs-timeout-ms haproxy-clientip header hostpubmd5 hostpubsha256 hsts "
        "interface ip-tos ipfs-gateway json keepalive-cnt keepalive-time key key-type "
        "knownhosts krb libcurl limit-rate local-port login-options mail-auth mail-from "
        "mail-rcpt max-filesize max-redirs max-time netrc-file noproxy oauth2-bearer output "
        "output-dir parallel-max parallel-max-host pass pinnedpubkey preproxy proto "
        "proto-default proto-redir proxy proxy-cacert proxy-capath proxy-cert "
        "proxy-cert-type proxy-ciphers proxy-crlfile proxy-header proxy-key proxy-key-type "
        "proxy-pass proxy-pinnedpubkey proxy-service-name proxy-tls13-ciphers "
        "proxy-tlsauthtype proxy-tlspassword proxy-tlsuser proxy-user pubkey quote "
        "random-file range rate referer request request-target resolve retry retry-delay "
        "retry-max-time sasl-authzid service-name sigalgs socks4 socks4a socks5 "
        "socks5-gssapi-service socks5-hostname speed-limit speed-time ssl-sessions stderr "
        "telnet-option tftp-blksize time-cond tls-max tls13-ciphers tlsauthtype tlspassword "
        "tlsuser trace trace-ascii trace-config unix-socket upload-file upload-flags url "
        "url-query user user-agent variable vlan-priority write-out"
    )
)
_CURL_LONG_FLAGS = frozenset(
    _words(
        "anyauth append basic ca-native cert-status compressed compressed-ssh create-dirs "
        "crlf digest disable disable-eprt disable-epsv disallow-username-in-url "
        "doh-cert-status doh-insecure fail fail-early fail-with-body false-start follow "
        "form-escape ftp-create-dirs ftp-pasv ftp-pret ftp-skip-pasv-ip ftp-ssl-ccc "
        "ftp-ssl-control get globoff haproxy-protocol head help http0 http1 http2 "
        "http2-prior-knowledge http3 http3-only ignore-content-length include insecure ipv4 "
        "ipv6 junk-session-cookies list-only location location-trusted "
        "mail-rcpt-allowfails manual metalink mptcp negotiate netrc netrc-optional next "
        "no-alpn no-buffer no-clobber no-keepalive no-npn no-progress-meter no-sessionid "
        "ntlm ntlm-wb out-null parallel parallel-immediate path-as-is post301 post302 "
        "post303 progress-bar proxy-anyauth proxy-basic proxy-ca-native proxy-digest "
        "proxy-http2 proxy-insecure proxy-negotiate proxy-ntlm proxy-ssl-allow-beast "
        "proxy-ssl-auto-client-cert proxy-tlsv1 proxy1 proxytunnel raw remote-header-name "
        "remote-name remote-name-all remote-time remove-on-error retry-all-errors "
        "retry-connrefused sasl-ir show-error silent skip-existing socks5-basic "
        "socks5-gssapi socks5-gssapi-nec ssl ssl-allow-beast ssl-auto-client-cert "
        "ssl-no-revoke ssl-reqd ssl-revoke-best-effort sslv2 sslv3 styled-output "
        "suppress-connect-headers tcp-fastopen tcp-nodelay tftp-no-options tls-earlydata "
        "tlsv1 tlsv1.0 tlsv1.1 tlsv1.2 tlsv1.3 tr-encoding trace-ids trace-time use-ascii "
        "verbose version xattr"
    )
)
#: curl's short options by long name, for the options a destination is read from.
_CURL_LONG_OF = {
    "-o": "output",
    "-O": "remote-name",
    "-D": "dump-header",
    "-c": "cookie-jar",
    "-w": "write-out",
    "-K": "config",
    "-J": "remote-header-name",
    "-g": "globoff",
    "-T": "upload-file",
    "-:": "next",
}
#: curl's options whose value is a file it writes (``-`` standard output, ``%`` standard
#: error): headers, cookies, traces, the ETag, HSTS and alt-svc caches, the libcurl source
#: and the TLS session cache.
_CURL_WRITTEN = frozenset(
    _words(
        "dump-header cookie-jar trace trace-ascii stderr etag-save hsts alt-svc libcurl "
        "ssl-sessions"
    )
)
#: A ``-w`` format's ``%output{FILE}`` (curl 8.3), ``>>`` appending.
_CURL_OUTPUT_FORMAT = re.compile(r"%output\{(?:>>)?([^}]*)\}")
#: The most names a curl URL glob is read for (``{a,b}``, ``[1-100]``); past it, held.
_CURL_MAX_GLOB = 256


class _CurlReading(NamedTuple):
    options: list[tuple[str, str]]
    urls: list[str]
    known: bool
    loose: list[str]


def _curl_reading(args: list[str]) -> _CurlReading:
    """curl's words as curl reads them (:data:`_CURL_LONG_VALUES`): options by their long
    name, the URLs (operands and ``--url`` values), whether every option was one it knows,
    and every word that may name a path, for one that was not."""
    options: list[tuple[str, str]] = []
    urls: list[str] = []
    loose: list[str] = []
    known = True
    index = 0
    ended = False
    while index < len(args):
        word = args[index]
        index += 1
        if ended or word == "-" or not word.startswith("-"):
            urls.append(word)
            loose.append(word)
            continue
        if word == "--":
            ended = True
            continue
        if word.startswith("--"):
            name = word[2:]
            if name in _CURL_LONG_VALUES:
                value = args[index] if index < len(args) else ""
                known = known and index < len(args)
                loose += args[index : index + 1]
                index += 1
                options.append((name, value))
                if name == "url":
                    urls.append(value)
            elif name in _CURL_LONG_FLAGS or name.removeprefix("no-") in _CURL_LONG_FLAGS:
                options.append((name, ""))
            else:
                known = False  # an unknown name, `--name=value`, or `--expand-NAME`
                options.append((name, ""))
            continue
        for position, letter in enumerate(word[1:], start=1):
            name = _CURL_LONG_OF.get(f"-{letter}", f"-{letter}")
            if letter in _CURL_SHORT_VALUES:
                value = word[position + 1 :]
                if not value:
                    value = args[index] if index < len(args) else ""
                    known = known and index < len(args)
                    index += 1
                options.append((name, value))
                loose.append(value)
                break
            if letter not in _CURL_SHORT_FLAGS:
                known = False
                loose.append(word[position + 1 :])
                break
            options.append((name, ""))
    return _CurlReading(options, urls, known, [word for word in loose if word])


def _curl_globbed(url: str) -> list[str] | None:
    """The URLs curl's glob in ``url`` makes (``{a,b}`` sets, ``[1-3]`` / ``[a-c]``
    ranges with a ``:step``; a backslash keeps the next character), or None past
    :data:`_CURL_MAX_GLOB`. A pattern it cannot read is read as written."""
    parts: list[list[str]] = []
    literal: list[str] = []
    index = 0
    while index < len(url):
        char = url[index]
        if char == "\\" and index + 1 < len(url):
            literal.append(url[index + 1])
            index += 2
            continue
        end = url.find("}" if char == "{" else "]", index)
        if char not in "{[" or end == -1:
            literal.append(char)
            index += 1
            continue
        body = url[index + 1 : end]
        choices = body.split(",") if char == "{" else _curl_range(body)
        if choices is None:
            literal.append(url[index : end + 1])
        else:
            parts += [["".join(literal)], choices]
            literal = []
        index = end + 1
    parts.append(["".join(literal)])
    count = 1
    for choices in parts:
        count *= max(len(choices), 1)
        if count > _CURL_MAX_GLOB:
            return None
    return ["".join(pieces) for pieces in itertools.product(*parts)]


def _curl_range(body: str) -> list[str] | None:
    """The names a curl ``[FIRST-LAST:STEP]`` range makes, or None when ``body`` is no
    range (an IPv6 address)."""
    span, _colon, step_text = body.partition(":")
    first, dash, last = span.partition("-")
    step = int(step_text) if _ascii_digits(step_text) and int(step_text) > 0 else 1
    if not dash:
        return None
    if _ascii_digits(first) and _ascii_digits(last):
        low, high = int(first), int(last)
        width = len(first) if first.startswith("0") else 0
        if high - low > _CURL_MAX_GLOB * step:
            return [str(low).zfill(width)] * (_CURL_MAX_GLOB + 1)
        return [str(n).zfill(width) for n in range(low, high + 1, step)]
    if len(first) == len(last) == 1 and first.isascii() and last.isascii():
        return [chr(n) for n in range(ord(first), ord(last) + 1, step)]
    return None


def _url_name(url: str) -> str:
    """The last part of a URL's path, as curl ``-O`` names the file: no query, no fragment,
    not decoded; empty when the path ends in ``/`` or has none."""
    rest = url.split("://", 1)[1] if "://" in url else url
    path = rest.split("#", 1)[0].split("?", 1)[0]
    return path.rpartition("/")[2] if "/" in path else ""


def _file_url_path(url: str, scheme_default: str) -> list[str] | None:
    """The paths a ``file:`` URL may name, as curl 8.9 reads it, or None for another URL:
    the scheme in any case, with or without ``//`` (``file:/x``, ``FILE:///x``,
    ``file://localhost/x``, extra slashes), a URL with no scheme when ``--proto-default``
    is ``file``, the path percent-decoded. curl takes ``localhost`` and ``127.0.0.1`` as
    the host; the path after any host is read (curl refuses another host, so reading it
    can only refuse more), and a path that is not absolute is read as written. A URL with
    no scheme is also read as curl reads it, after ``file://``, so its first part is the
    host (``localhost/etc/x`` names ``/etc/x``). curl drops a query and a fragment
    (``file:///x/.bashrc#y`` writes ``/x/.bashrc``): each form is read without them too."""
    if url[:5].casefold() == "file:":
        forms = [url[5:]]
    elif "://" not in url and scheme_default == "file":
        forms = [url, "//" + url]
    else:
        return None
    forms += [cut for form in forms if (cut := form.split("#", 1)[0].split("?", 1)[0]) != form]
    paths = []
    for rest in forms:
        if rest.startswith("//"):
            _authority, slash, path = rest[2:].partition("/")
            rest = slash + path if slash else rest
        paths.append(unquote("/" + rest.lstrip("/")) if rest.startswith("/") else unquote(rest))
    return paths


def _curl_writes(program: str, args: list[str]) -> list[_Destination]:
    """The files curl writes that its words name (1.3.3): ``-o`` / ``--output``; each URL's
    last part with ``-O`` / ``--remote-name-all``, from every name its glob makes; both
    joined with each ``--output-dir`` (and bare, with ``--next``); the files
    :data:`_CURL_WRITTEN` options and a ``-w %output{FILE}`` name; and the path of a
    ``file:`` URL that ``-T`` uploads to. Undecided: ``-o`` with a ``#N`` glob reference,
    ``-J`` (the server names the file), a ``$`` URL named by ``-O``, ``-K`` / ``--config``
    (options from a file), any ``--expand-`` option, a ``-w @FILE`` format, and a URL past
    :data:`_CURL_MAX_GLOB`. An option curl does not know widens to every word."""
    reading = _curl_reading(args)
    writes: list[_Destination] = _led(program, reading.urls)
    if not reading.known:
        writes += _files(program, reading.loose)
        writes += [_Destination(program, _INPUT_TARGET, directory=False)]
    given = {name for name, _ in reading.options}
    values = {name: [v for n, v in reading.options if n == name] for name in given}
    directories = values.get("output-dir", []) + ([""] if "next" in given else [])
    directories = list(dict.fromkeys(directories)) or [""]

    def placed(name: str) -> list[str]:
        # curl 8.9 joins the two whatever the name is (`--output-dir od -o /x` is od/x);
        # an absolute name is read as written too
        joined = [f"{d}/{name}" if d else name for d in directories]
        return joined + ([name] if name.startswith(("/", "~")) else [])

    for output in values.get("output", []):
        held = "#" in output and not given & {"globoff", "-g"}
        writes += _files("-o", [_INPUT_TARGET] if held else placed(output))
    if given & {"remote-name", "remote-name-all"}:
        if "remote-header-name" in given:
            writes.append(_Destination("-J", _INPUT_TARGET, directory=False))
        budget = _MAX_GLOB  # names times directories, over every URL
        for url in reading.urls:
            names = [url] if "globoff" in given else _curl_globbed(url)
            if names is not None and len(names) * len(directories) > budget:
                names = None  # held: each pairing is a target the line makes
            budget -= len(names or ()) * len(directories)
            if names is None or "$" in url:
                writes.append(_Destination("-O", _INPUT_TARGET, directory=False))
                continue
            for name in filter(None, map(_url_name, names)):
                writes += _files("-O", placed(name))
    for name in _CURL_WRITTEN & given:
        writes += _files(f"--{name}", (v for v in values[name] if v != "%"))
    for text in values.get("write-out", []):
        if text.startswith("@"):
            writes.append(_Destination("-w", _INPUT_TARGET, directory=False))
        writes += _files("-w", _CURL_OUTPUT_FORMAT.findall(text))
    if "config" in given or any(name.startswith("expand-") for name in given):
        writes.append(_Destination(program, _INPUT_TARGET, directory=False))
    uploads = values.get("upload-file", [])
    defaulted = [v.casefold() for v in values.get("proto-default", [])]
    for url in reading.urls if uploads else []:
        if _file_url_path(url, (defaulted or [""])[-1]) is None:
            continue
        made = [url] if "globoff" in given else _curl_globbed(url)
        if made is None:
            writes.append(_Destination("-T", _INPUT_TARGET, directory=False))
            continue
        paths = [p for m in made for p in _file_url_path(m, (defaulted or [""])[-1]) or () if p]
        names = [
            p + posixpath.basename(u) if p.endswith("/") else p for p in paths for u in uploads
        ]
        writes += _files("-T", names)
    return writes


#: GNU Wget 1.25's options (``wget --help``): the short ones that take a value (``-n``
#: takes ``v``, ``c``, ``d``, ``H`` or ``p``: ``-nv``), the flags, and the long ones that
#: take a value. Every other long option is a boolean, which takes an optional ``=on`` /
#: ``=off`` and has a ``no-`` form (``--no-quiet``).
_WGET_BOOLEANS = _words(
    "adjust-extension ask-password auth-no-challenge background backup-converted cache "
    "check-certificate content-disposition content-on-error continue convert-file-only "
    "convert-links cookies delete-after directories dns-cache follow-ftp force-directories "
    "force-html ftps-clear-data-connection ftps-fallback-to-ftp ftps-implicit ftps-resume-ssl "
    "glob host-directories hsts http-keep-alive https-only if-modified-since ignore-case "
    "ignore-length inet4-only inet6-only iri keep-session-cookies mirror netrc parent "
    "passive-ftp page-requisites preserve-permissions protocol-directories proxy quiet "
    "random-wait recursive relative remove-listing retr-symlinks retry-connrefused "
    "retry-on-host-error save-headers server-response show-progress span-hosts spider "
    "strict-comments timestamping trust-server-names unlink use-server-timestamps verbose "
    "warc-cdx warc-compression warc-digests warc-keep-log xattr clobber"
)
_WGET_TABLE = _Getopt(
    values="aABDeilnoOPQRtTUwX",
    flags="46bcdEFhHkKLmNpqrSvVx",
    long_values=_words(
        "accept accept-regex append-output backups base bind-address body-data body-file "
        "ca-certificate ca-directory certificate certificate-type ciphers compression "
        "config connect-timeout crl-file cut-dirs default-page directory-prefix dns-timeout domains "
        "exclude-directories exclude-domains execute follow-tags ftp-password ftp-user header "
        "hsts-file http-password http-user ignore-tags include-directories input-file level "
        "limit-rate load-cookies local-encoding max-redirect method output-document "
        "output-file password pinnedpubkey post-data post-file prefer-family private-key "
        "private-key-type progress proxy-password proxy-user quota random-file read-timeout "
        "referer regex-type reject reject-regex rejected-log remote-encoding report-speed "
        "restrict-file-names retry-on-http-error save-cookies secure-protocol start-pos "
        "timeout tries use-askpass user user-agent wait waitretry warc-dedup warc-file "
        "warc-header warc-max-size warc-tempdir"
    ),
    long_optional=(*_WGET_BOOLEANS, *(f"no-{name}" for name in _WGET_BOOLEANS)),
    long_flags=("help", "version", "no-config"),
)
#: A boolean's value that turns it off (``--recursive=off``).
_WGET_OFF = frozenset({"off", "0", "no", "false"})
#: Wget's options by meaning, short and long, as :func:`_read_writer` names them.
_WGET_OUTPUT = frozenset({"-O", "output-document"})
_WGET_LOGS = frozenset({"-o", "output-file", "-a", "append-output"})
_WGET_FILES = frozenset({"save-cookies", "hsts-file", "rejected-log"})
_WGET_PREFIX = frozenset({"-P", "directory-prefix"})
#: Options that make Wget name its files from what it fetches, or read more URLs.
_WGET_NAMING = frozenset(
    {"-r", "recursive", "-m", "mirror", "-p", "page-requisites", "-x", "force-directories"}
    | {"content-disposition", "trust-server-names", "-i", "input-file", "config", "-B", "base"}
    | {"protocol-directories", "default-page", "-E", "adjust-extension"}
)
#: The wgetrc commands ``-e`` gives that name files Wget writes, by Wget's spelling of the
#: name (case, ``_`` and ``-`` dropped), and those that make it name its files otherwise.
_WGETRC_WRITES = {
    "outputdocument": "-O",
    "logfile": "-o",
    "dirprefix": "-P",
    "savecookies": "save-cookies",
    "hstsfile": "hsts-file",
    "rejectedlog": "rejected-log",
    "warcfile": "warc-file",
    "warctempdir": "warc-tempdir",
}
_WGETRC_NAMING = frozenset(
    _words(
        "recursive mirror pagerequisites dirstruct contentdisposition trustservernames input "
        "base defaultpage adjustextension restrictfilenames addhostdir cutdirs "
        "protocoldirectories useaskpass"
    )
)
_WARC_SUFFIXES = (".warc.gz", ".warc", ".cdx", "-meta.warc.gz", "-00000.warc.gz")


def _wgetrc_name(text: str) -> str:
    return text.strip().casefold().replace("_", "").replace("-", "")


def _wget_url_names(url: str, restrict: list[str]) -> list[str]:
    """The names Wget gives a URL's file: the last part of its path decoded, with ``/``
    kept escaped, with and without an FTP ``;type=`` and its query (``?`` or, for Windows
    names, ``@``), or
    ``index.html`` for none; lower or upper case as ``--restrict-file-names`` says."""
    rest = url.split("://", 1)[1] if "://" in url else url
    rest = rest.split("#", 1)[0]
    path, question, query = rest.partition("?")
    raw = path.rpartition("/")[2] if "/" in path else ""
    # an FTP URL's `;type=i` is cut off before the name is made (1.3.3); read for any URL
    raws = {raw, raw.partition(";")[0]}
    names = []
    for name in {form for each in raws for form in (each, unquote(each).replace("/", "%2F"))}:
        name = name or "index.html"
        names += [name, *(name + mark + query for mark in "?@" if question)]
    modes = ",".join(restrict).casefold()
    names += [n.casefold() for n in names] if "lowercase" in modes else []
    names += [n.upper() for n in names] if "uppercase" in modes else []
    return names


def _wget_writes(program: str, args: list[str]) -> list[_Destination]:
    """The files Wget writes that its words name (1.3.3): ``-O``, the logs ``-o`` / ``-a``,
    ``--save-cookies``, ``--hsts-file``, ``--rejected-log``, the WARC files, and without
    ``-O`` each URL's file (:func:`_wget_url_names`) under each ``-P`` prefix; the same
    settings given as ``-e`` wgetrc commands. Undecided: a URL holding a ``$`` or an FTP
    wildcard, and any option or wgetrc command that makes Wget name files from what it
    fetches (:data:`_WGET_NAMING`, :data:`_WGETRC_NAMING`)."""
    reading = _read_writer(args, _WGET_TABLE)
    if not reading.known:
        return _files(program, reading.loose) + [_Destination(program, _INPUT_TARGET)]
    led = _led(program, reading.operands)
    settings: list[tuple[str, str]] = list(reading.options)
    for command in reading.given("-e", "execute"):
        name, eq, value = command.partition("=")
        name = _wgetrc_name(name)
        if name in _WGETRC_NAMING or not eq:
            settings.append(("-r", ""))
        elif name in _WGETRC_WRITES:
            settings.append((_WGETRC_WRITES[name], value.strip()))
    given: set[str] = set()
    for name, value in settings:
        if name in _WGET_TABLE.long_optional:
            on = value.casefold() not in _WGET_OFF
            name, on = (name[3:], not on) if name.startswith("no-") else (name, on)
            if not on:
                continue
        given.add(name)
    values = {name: [v for n, v in settings if n == name] for name in given}
    writes: list[_Destination] = led
    for name in (_WGET_LOGS | _WGET_FILES) & given:
        writes += _files(name if name.startswith("-") else f"--{name}", values[name])
    writes += [
        _Destination("--warc-file", f + suffix, directory=False)
        for f in values.get("warc-file", [])
        for suffix in _WARC_SUFFIXES
    ]
    writes += [_Destination("--warc-tempdir", d) for d in values.get("warc-tempdir", []) if d]
    outputs = [v for name in _WGET_OUTPUT & given for v in values[name]]
    writes += _files("-O", outputs)
    if _WGET_NAMING & given:
        writes.append(_Destination(program, _INPUT_TARGET))
    if outputs:
        return writes
    prefixes = [p for name in _WGET_PREFIX & given for p in values[name]] or [""]
    restrict = values.get("restrict-file-names", [])
    for url in reading.operands:
        wildcard = url.casefold().startswith("ftp") and _UNDECIDED_TARGET & set(url) - {"$"}
        if "$" in url or wildcard:
            writes.append(_Destination(program, _INPUT_TARGET, directory=False))
            continue
        writes += _files(
            program,
            (
                posixpath.join(p, n) if p else n
                for p in prefixes
                for n in _wget_url_names(url, restrict)
            ),
        )
    return writes


#: The writers 1.3.3 reads (:data:`_WRITERS`). A ``$`` word of theirs is undecided only where
#: it may become an option or several words (unquoted, ``_Line.split``) or where a reader
#: takes it as a destination or an operand: their option values hold text far more often
#: than paths (``curl -H "Authorization: Bearer $TOKEN"``), as ssh's words do.
def _sysopen_writes(program: str, args: list[str]) -> list[_Destination]:
    """(1.3.4) The file zsh's ``sysopen`` (zsh/system) opens to write: ``sysopen [-arw] [-m
    MODE] [-o OPTIONS] -u FD FILE`` with ``-w``, ``-a``, or an ``-o`` list that creates or
    truncates. An option it does not know names an undecided target."""
    writes = False
    index = 0
    while index < len(args):
        word = args[index]
        if word == "--":
            index += 1
            break
        if not word.startswith("-") or word == "-":
            break
        for position in range(1, len(word)):
            letter = word[position]
            if letter in "aw":
                writes = True
            elif letter in "muo":
                value = word[position + 1 :]
                if not value:
                    index += 1
                    value = args[index] if index < len(args) else ""
                # zsh reads the -o names whatever their case (`-o CREAT`)
                folded = value.casefold()
                if letter == "o" and ("creat" in folded or "trunc" in folded or "$" in value):
                    writes = True
                break
            elif letter != "r":
                return [_Destination(program, _INPUT_TARGET, late=True)]
        index += 1
    if not writes:
        return []
    return [_Destination(program, target, late=True) for target in args[index:]]


#: (1.3.4) The options of ``python -m zipfile`` and ``python -m tarfile`` (3.12 to 3.14,
#: argparse): each long name with how many words it takes (``+``: one or more), and the
#: short letters that spell them. argparse takes a unique prefix of a long name.
_PYTHON_ARCHIVE_OPTIONS: dict[str, dict[str, str]] = {
    "zipfile": {
        "--help": "0",
        "--list": "1",
        "--extract": "2",
        "--create": "+",
        "--test": "1",
        "--metadata-encoding": "1",
    },
    "tarfile": {
        "--help": "0",
        "--verbose": "0",
        "--filter": "1",
        "--list": "1",
        "--extract": "+",
        "--create": "+",
        "--test": "1",
    },
}
_PYTHON_ARCHIVE_LETTERS = {"h": "--help", "v": "--verbose", "l": "--list", "e": "--extract"}
_PYTHON_ARCHIVE_LETTERS |= {"c": "--create", "t": "--test"}
#: (1.3.4) tarfile's extraction filters that keep every member inside the directory.
_TARFILE_SAFE_FILTERS = frozenset({"data", "tar"})


def _python_archive_options(module: str, args: list[str]) -> list[tuple[str, list[str]]] | None:
    """(1.3.4) The options ``args`` give ``python -m zipfile`` / ``tarfile``, each with its
    words, read as argparse reads them (a unique long prefix, ``--name=value``, short
    letters run together, ``-eARCHIVE``); None where a word is no option the module knows,
    which argparse refuses but a guess would misread."""
    table = _PYTHON_ARCHIVE_OPTIONS[module]
    found: list[tuple[str, list[str]]] = []
    index = 0
    while index < len(args):
        word = args[index]
        index += 1
        if not word.startswith("-") or word == "-":
            if not found:
                return None
            found[-1][1].append(word)  # the words an option takes follow it
            continue
        if word == "--":
            return None
        given: list[str] = []
        if word.startswith("--"):
            name, eq, value = word.partition("=")
            names = [n for n in table if n == name] or [n for n in table if n.startswith(name)]
            if len(names) != 1:
                return None
            given = [value] if eq else []
            found.append((names[0], given))
            continue
        position = 1
        while position < len(word):
            long_name = _PYTHON_ARCHIVE_LETTERS.get(word[position], "")
            if long_name not in table:
                return None
            rest = word[position + 1 :]
            if table[long_name] == "0":
                found.append((long_name, []))
                position += 1
                continue
            found.append((long_name, [rest] if rest else []))
            break
    return found


def _python_archive_writes(module: str, args: list[str]) -> list[_Destination]:
    """(1.3.4) Where ``python -m zipfile`` / ``python -m tarfile`` write: ``-c NAME`` the
    archive, ``-e ARCHIVE DIR`` (tarfile: each DIR, else ``.``) a directory it fills. zipfile
    drops a member's leading ``/`` and ``..``; tarfile keeps them under no ``--filter`` or
    ``fully_trusted`` before Python 3.14, so its members decide: an undecided target. Words
    the reading cannot take hold too."""
    options = _python_archive_options(module, args)
    if options is None:
        return [_Destination(module, _INPUT_TARGET, directory=False, late=True)]
    filters = [words[-1] for name, words in options if name == "--filter" and words]
    writes: list[_Destination] = []
    for name, words in options:
        if name == "--create" and words:
            writes.append(_Destination("-c", words[0], directory=False, late=True))
        elif name == "--extract" and words:
            directories = words[1:] or (["."] if module == "tarfile" else [])
            writes += [_Destination("-e", directory, late=True) for directory in directories]
            if module == "tarfile" and not (filters and filters[-1] in _TARFILE_SAFE_FILTERS):
                writes.append(_Destination("-e", _INPUT_TARGET, late=True))
    return writes


class _PythonCli(NamedTuple):
    """(1.3.4) The command line of a standard-library module that writes files (Python 3.12
    to 3.14): each long option with whether it takes a value (a one-letter-only option is
    listed under its ``-x`` spelling), what each short letter spells, and ``stop``: options
    end at the first operand (optparse with interspersed options off, argparse
    ``REMAINDER``)."""

    longs: dict[str, bool]
    shorts: dict[str, str]
    stop: bool = False


def _python_cli(longs: str, values: str, shorts: str, *, stop: bool = False) -> _PythonCli:
    """A :class:`_PythonCli` from space-separated names: ``longs`` the flags, ``values`` the
    options that take a value, ``shorts`` ``x=--name`` pairs."""
    table = dict.fromkeys(longs.split(), False) | dict.fromkeys(values.split(), True)
    letters = dict(pair.split("=", 1) for pair in shorts.split())
    return _PythonCli(table | {"--help": False}, letters | {"h": "--help"}, stop)


_PYTHON_CLIS = {
    "json.tool": _python_cli(
        "--sort-keys --no-ensure-ascii --json-lines --tab --no-indent --compact", "--indent", ""
    ),
    "zipapp": _python_cli(
        "--compress --info",
        "--output --python --main",
        "o=--output p=--python m=--main c=--compress",
    ),
    **dict.fromkeys(
        ("cProfile", "profile"),
        _python_cli("-m", "--outfile --sort", "o=--outfile s=--sort m=-m", stop=True),
    ),
    "trace": _python_cli(
        "--version --count --trace --listfuncs --trackcalls --report --no-report --missing"
        " --summary --timing --module",
        "--file --coverdir --ignore-module --ignore-dir",
        "c=--count t=--trace l=--listfuncs T=--trackcalls r=--report R=--no-report f=--file"
        " C=--coverdir m=--missing s=--summary g=--timing",
        stop=True,
    ),
    "pickletools": _python_cli(
        "--memo --annotate",
        "--output --indentlevel --preamble",
        "o=--output m=--memo l=--indentlevel a=--annotate p=--preamble",
    ),
    "compileall": _python_cli(
        "-l -f -q -b --hardlink-dupes",
        "-r -d -s -p -x -i -o -e --workers --invalidation-mode",
        "l=-l r=-r f=-f q=-q b=-b d=-d s=-s p=-p x=-x i=-i j=--workers o=-o e=-e",
    ),
    "py_compile": _python_cli("--quiet", "", "q=--quiet"),
    "venv": _python_cli(
        "--system-site-packages --symlinks --copies --clear --upgrade --without-pip"
        " --upgrade-deps --without-scm-ignore-files",
        "--prompt",
        "",
    ),
    "ensurepip": _python_cli(
        "--version --verbose --upgrade --user --altinstall --default-pip",
        "--root",
        "v=--verbose U=--upgrade",
    ),
    "lib2to3": _python_cli(
        "--doctests_only --list-fixes --print-function --exec-function --verbose --no-diffs"
        " --write --nobackups --write-unchanged-files",
        "--fix --processes --nofix --output-dir --add-suffix",
        "d=--doctests_only f=--fix j=--processes x=--nofix l=--list-fixes p=--print-function"
        " e=--exec-function v=--verbose w=--write n=--nobackups o=--output-dir"
        " W=--write-unchanged-files",
    ),
    # (1.3.4) `python -m uu [-d] [-t] [input [output]]` (to 3.12) writes its second operand
    "uu": _python_cli("--decode --text", "", "d=--decode t=--text"),
}
#: (1.3.4) `python -m json` (3.14) is json.tool's command line.
_PYTHON_CLIS["json"] = _PYTHON_CLIS["json.tool"]
#: (1.3.4) Modules whose operands are Python they run (:func:`_python_stdin_scripts`):
#: doctest's files and pickle's pickles (``-t`` / ``-v`` to 3.12).
_PYTHON_SCRIPT_CLIS = {
    "doctest": _python_cli(
        "--verbose --fail-fast", "--option", "v=--verbose o=--option f=--fail-fast"
    ),
    "pickle": _python_cli("--test --verbose", "", "t=--test v=--verbose"),
}
#: (1.3.4) Modules of :data:`_PYTHON_CLIS` whose first operand is the script they run.
_PROFILED_SCRIPTS = frozenset({"cProfile", "profile", "trace"})


def _python_cli_words(
    cli: _PythonCli, args: list[str]
) -> tuple[dict[str, list[str]], list[str]] | None:
    """(1.3.4) ``args`` read as the module's parser reads them: its options by long name,
    each with its values, and its operands; None where a word is no option it knows or a
    value is missing (the parser refuses; a guess would misread)."""
    options: dict[str, list[str]] = {}
    operands: list[str] = []
    index = 0
    while index < len(args):
        word = args[index]
        index += 1
        if word == "--":
            operands += args[index:]
            break
        if not word.startswith("-") or word == "-":
            operands.append(word)
            if cli.stop:
                operands += args[index:]
                break
            continue
        spelled: list[tuple[str, str | None]] = []
        if word.startswith("--"):
            name, eq, value = word.partition("=")
            names = [n for n in cli.longs if n == name] or [
                n for n in cli.longs if n.startswith("--") and n.startswith(name)
            ]
            if len(names) != 1 or (eq and not cli.longs[names[0]]):
                return None
            spelled.append((names[0], value if eq else None))
        else:
            position = 1
            while position < len(word):
                name = cli.shorts.get(word[position], "")
                if name not in cli.longs:
                    return None
                if cli.longs[name]:
                    spelled.append((name, word[position + 1 :] or None))
                    break
                spelled.append((name, None))
                position += 1
        for name, given in spelled:
            if cli.longs[name] and given is None:
                if index >= len(args):
                    return None
                given = args[index]
                index += 1
            options.setdefault(name, []).append(given or "")
    return options, operands


def _pyz_name(source: str) -> str:
    """(1.3.4) The archive ``python -m zipapp SOURCE`` writes with no ``-o``: SOURCE with its
    suffix made ``.pyz``, as ``pathlib`` makes it; held where it has no name (``.``)."""
    path = posixpath.normpath(source)
    head, name = posixpath.split(path)
    if name in ("", ".", ".."):
        return _INPUT_TARGET
    dot = name.rfind(".")
    stem = name[:dot] if dot > 0 else name
    return posixpath.join(head, stem + ".pyz")


def _python_cli_writes(module: str, args: list[str], depth: int = 0) -> list[_Destination]:
    """(1.3.4) Where ``python -m MODULE ARGS`` writes (a module named as a program, such as
    ``gzip``, is judged as that program's command: :func:`_python_module`), for the modules of
    :data:`_PYTHON_CLIS`, :data:`_PYTHON_ARCHIVE_OPTIONS` and those that run another module
    (``runpy``, the profilers' ``-m``, ``trace --module``); an undecided target where the
    module decides (``compileall`` with no operand compiles ``sys.path``, ``trace --count``
    writes beside each source) or the words cannot be read."""
    if depth > _MAX_DEPTH:
        return [_Destination(module, _INPUT_TARGET, directory=False, late=True)]
    name = module.removesuffix(".__main__")
    if name in _PYTHON_ARCHIVE_OPTIONS:
        return _python_archive_writes(name, args)
    if name == "runpy":
        return _python_cli_writes(args[0], args[1:], depth + 1) if args else []
    cli = _PYTHON_CLIS.get(name)
    if cli is None:
        return []
    read = _python_cli_words(cli, args)
    held = _Destination(name, _INPUT_TARGET, late=True)
    if read is None:
        return [held]
    options, operands = read
    given = [word for word in operands if word != "-"]
    writes: list[_Destination] = []

    def files(names: list[str]) -> list[_Destination]:
        return [
            _Destination(name, target, directory=False, late=True)
            for target in dict.fromkeys(names)
        ]

    def places(names: list[str]) -> list[_Destination]:
        return [_Destination(name, target, late=True) for target in dict.fromkeys(names)]

    if name in ("cProfile", "profile", "trace"):
        if ("-m" in options or "--module" in options) and operands:
            writes += _python_cli_writes(operands[0], operands[1:], depth + 1)
        writes += files(options.get("--outfile", []) + options.get("--file", []))
        writes += places(options.get("--coverdir", []))
        counting = "--count" in options or "--report" in options
        if name == "trace" and counting and "--coverdir" not in options:
            writes.append(held)
    elif name in ("json.tool", "json", "uu"):
        # (1.3.4) the second operand, also after a `-` first one (stdin)
        writes += files([*given[1:], *(word for word in operands[1:2] if word != "-")])
    elif name == "zipapp":
        outputs = options.get("--output", [])
        writes += files(outputs or [_pyz_name(w) for w in given])
    elif name == "pickletools":
        writes += files(options.get("--output", []))
    elif name == "compileall":
        if "-i" in options or not given:
            writes.append(held)
        writes += places(
            [*given, *(posixpath.join(posixpath.dirname(w), "__pycache__") for w in given)]
        )
    elif name == "py_compile":
        writes += [held] if "-" in operands else []
        writes += places([posixpath.join(posixpath.dirname(w), "__pycache__") for w in given])
    elif name == "venv":
        writes += places(given)
    elif name == "ensurepip":
        writes += places(options.get("--root", []))
    elif name == "lib2to3":
        if "--write" in options or "--write-unchanged-files" in options:
            # optparse's `store`: the last --add-suffix is the one lib2to3 uses
            suffixes = ["", ".bak", *options.get("--add-suffix", [])[-1:]]
            writes += places([w + suffix for w in given for suffix in suffixes])
        writes += places(options.get("--output-dir", []))
    return writes


def _python_module_writes(argv: list[str], extended: bool) -> list[_Destination]:
    """(1.3.4) Where a Python's ``-m MODULE`` writes (:func:`_python_cli_writes`), its
    options read with :data:`_PYTHON_GRAMMAR`; and, where xargs or find adds words to a
    module that writes, an undecided target. Python is no :data:`_WRITERS` program: that
    would hold every ``$`` word of ``python3 x.py $X``. (1.3.10) A Python in any spelling
    ``_python_name`` folds; the launcher's words come as ``_launcher_words`` gives them."""
    name = _writer_name(argv[0]) if argv else ""
    if not _is_python(name) and (not argv or _python_name(argv[0]) is None):
        return []
    args = argv[1:]
    index = 0
    while index < len(args):
        word = args[index]
        if word in ("-", "--") or not word.startswith("-"):
            return []  # a script, or stdin: no module runs
        if word.startswith("--"):
            takes = _PYTHON_GRAMMAR.long_name(word) in _PYTHON_GRAMMAR.long_values
            index += 2 if takes and "=" not in word else 1
            continue
        after = args[index + 1] if index + 1 < len(args) else ""
        cluster = _PYTHON_GRAMMAR.cluster(word, after)
        if cluster.inline:
            return []
        if cluster.module:
            attached = word[word.index("m", 1) + 1 :]
            module = attached or after
            rest = args[index + 1 :] if attached else args[index + 2 :]
            writes = _python_cli_writes(module, rest)
            name = module.removesuffix(".__main__")
            known = name in _PYTHON_CLIS or name in _PYTHON_ARCHIVE_OPTIONS or name == "runpy"
            if extended and known:
                writes.append(_Destination(module, _INPUT_TARGET, late=True))
            return writes
        index += cluster.words
    return []


_NEW_WRITERS: dict[str, Callable[[str, list[str]], list[_Destination]]] = {
    "curl": _curl_writes,
    **dict.fromkeys(("wget",), _wget_writes),
    **dict.fromkeys(("sort", "gsort"), _sort_writes),
    **dict.fromkeys(("uniq", "guniq"), _uniq_writes),
    **dict.fromkeys(("perl", "ruby"), _interpreter_inplace),
    **dict.fromkeys(("patch", "gpatch"), _patch_writes),
    **dict.fromkeys(("split", "gsplit"), _split_writes),
    **dict.fromkeys(("csplit", "gcsplit"), _csplit_writes),
    **dict.fromkeys(("base64", "gbase64"), _base64_writes),
    **dict.fromkeys(("iconv", "giconv"), _iconv_writes),
    **dict.fromkeys(("truncate", "gtruncate"), _operand_files(_TRUNCATE_READINGS)),
    "sponge": _operand_files(_SPONGE_READINGS),
    "xxd": _xxd_writes,
    "openssl": _openssl_writes,
    "ssh-keygen": _ssh_keygen_writes,
    **dict.fromkeys(_PACKERS, _packer_writes),
    **dict.fromkeys(("cpio", "gcpio", "bsdcpio"), _cpio_writes),
    "pax": _pax_writes,
    "sysopen": _sysopen_writes,
}
#: (1.3.5) Programs that remove the paths their operands name, each with its readings: rm
#: (GNU coreutils 9.12, and the BSD ``rm [-f | -i] [-dIPRrvWx]``), unlink (GNU's ``--help``
#: and ``--version``, BSD's ``unlink [--] file``) and GNU shred, which overwrites its files
#: and with ``-u`` / ``--remove`` removes them. A removed path is read as a write to it
#: and to what it holds, so ``rm .codex/hooks.json`` and ``rm -r .kiro`` meet
#: ``redirect_deny`` as ``tee .codex/hooks.json`` does; it is never held (``quiet``).
_REMOVER_READINGS = {
    "rm": (
        _Getopt(
            flags="dfiIrRv",
            long_optional=("interactive", "preserve-root"),
            long_flags=_words(
                "dir force help no-preserve-root one-file-system recursive verbose version"
            ),
        ),
        _Getopt(flags="dfiIPRrvWx", permute=False),
    ),
    "unlink": (_Getopt(long_flags=_words("help version")), _Getopt(permute=False)),
    "shred": (
        _Getopt(
            values="ns",
            flags="fuvxz",
            long_values=_words("iterations random-source size"),
            long_optional=("remove",),
            long_flags=_words("exact force help verbose version zero"),
        ),
    ),
}
_REMOVERS = frozenset({*_REMOVER_READINGS, *(f"g{name}" for name in _REMOVER_READINGS)})


def _remover_writes(program: str, args: list[str]) -> list[_Destination]:
    """The paths a remover (:data:`_REMOVERS`) removes (1.3.5), each read as a file and as a
    directory whose contents go with it, and never held (``quiet``): every word under a
    reading that meets an option it does not know, else every operand but ``-`` and the
    root, which GNU rm keeps without ``--no-preserve-root`` and BSD rm always keeps ("It is
    an error to attempt to remove the files /, . or ..")."""
    readings = _readings(args, _REMOVER_READINGS[program.removeprefix("g")])
    words = [
        word
        for reading in readings
        for word in (reading.operands if reading.known else reading.loose)
        if word not in ("", "-", _INPUT_TARGET)
        and not (reading.known and _is_root(word) and "no-preserve-root" not in reading.flags)
    ]
    return [_Destination(program, word, quiet=True) for word in dict.fromkeys(words)]


def _is_root(word: str) -> bool:
    """Whether ``word`` names ``/`` itself (``/``, ``//``, ``/./``, ``/..``)."""
    return word.startswith("/") and not posixpath.normpath(word).lstrip("/")


_NEW_WRITERS.update(dict.fromkeys(_REMOVERS, _remover_writes))
_DESTINATIONS_ONLY = frozenset(_NEW_WRITERS)
#: Writers whose ``$`` words and xargs input are not held (:func:`_writer_writes`), only the
#: destinations they read: ssh's (1.3.2) and, since 1.3.3, ssh-keygen's and openssl's,
#: whose words the quantum check reads (``ssh-keygen -t mldsa44-ed25519 "$X" -f k``).
_UNHELD_WORDS = _SSH_ONLY | {"ssh-keygen", "openssl"} | _REMOVERS
#: Writers whose ``$`` paths are not read at all (1.3.3), but openssl's ``$HOME`` /
#: ``$PWD`` / ``$OLDPWD`` ones, read as ``~`` / ``~+`` / ``~-``; a glob or tilde form is read:
#: the quantum tests pin ``ssh-keygen -t mldsa44-ed25519 -f "$HOME/.ssh/id"``, ``-K``, a
#: find ``{}`` and ``openssl genpkey -algorithm ML-DSA-65 -out "$KEY"`` to the quantum
#: check, and the files they write hold keys and certificates, not text the line gives.
_DECIDED_ONLY = frozenset({"ssh-keygen", "openssl"})


#: The programs whose own arguments name a file or directory they write (1.3.2), by the
#: name :func:`_writer_name` reads, each with its reader: ``(program, args)`` to the
#: :class:`_Destination` list that goes to the redirect check, read as a file and as a
#: directory. GNU's ``g``-prefixed names (Homebrew, the BSDs) read as GNU's.
_WRITERS: dict[str, Callable[[str, list[str]], list[_Destination]]] = {
    **dict.fromkeys(_COPIER_READINGS, _copier_writes),
    "scp": _scp_writes,
    **dict.fromkeys(("ssh", "slogin", "sftp"), _ssh_writes),
    **dict.fromkeys(("tee", "gtee"), _tee_writes),
    **dict.fromkeys(("dd", "gdd"), _dd_writes),
    **dict.fromkeys(("link", "glink"), _link_writes),
    **dict.fromkeys(("sed", "gsed"), _sed_writes),
    **dict.fromkeys(("tar", "gtar", "gnutar", "bsdtar"), _tar_writes),
    **dict.fromkeys(("unzip", "bsdunzip"), _unzip_writes),
    **dict.fromkeys(("7z", "7za", "7zz", "7zr"), _sevenzip_writes),
    # (1.3.3) programs that write a file their words name
    **_NEW_WRITERS,
}


def _writer_name(word: str) -> str:
    """A program word as the writer table reads it: its last part at any path (``./cp``,
    ``/opt/homebrew/bin/gcp``), case-folded and without ``.exe``, and (1.3.2) without the
    ``=`` of zsh's ``=cp``, which runs ``cp`` from the path, and (1.3.3) a versioned perl
    or ruby as itself (``perl5.34 -i``). Reading more words as a writer only adds checks."""
    name = word.rsplit("/", 1)[-1].casefold().removesuffix(".exe").removeprefix("=")
    if name in _ZSH_FILES_BUILTINS:  # (1.3.4) zsh/files' `zf_mv` is `mv`
        name = name[3:]
    return _versioned(name, ("perl", "ruby")) or name


#: (1.3.3) The variables of :data:`_WRITER_OPTION_VARIABLES` a writer reads as options in
#: front of its own (``gzip(1)``'s GZIP, ``xz(1)``'s XZ_OPT, GNU tar's TAR_OPTIONS).
_OPTION_LIST_VARIABLES = {
    **dict.fromkeys(("unzip", "bsdunzip"), ("UNZIP", "UNZIPOPT")),
    **dict.fromkeys(("tar", "gtar", "gnutar"), ("TAR_OPTIONS",)),
    **dict.fromkeys(("gzip", "gunzip"), ("GZIP",)),
    **dict.fromkeys(("bzip2", "bunzip2"), ("BZIP2", "BZIP")),
    **dict.fromkeys(("pigz", "unpigz"), ("GZIP", "PIGZ")),
    "lzop": ("LZOP",),
    **dict.fromkeys(("lbzip2", "lbunzip2"), ("LBZIP2", "BZIP2", "BZIP")),
    **dict.fromkeys(("xz", "unxz", "lzma", "unlzma"), ("XZ_OPT", "XZ_DEFAULTS")),
}
#: Variables whose value a writer reads as more options or as the suffix of the backups
#: it makes (1.3.2): set in the line, they may name any target, so they add an undecided
#: one.
_WRITER_OPTION_VARIABLES = {
    "unzip": frozenset({"UNZIP", "UNZIPOPT"}),
    "bsdunzip": frozenset({"UNZIP", "UNZIPOPT"}),
    **dict.fromkeys(("tar", "gtar", "gnutar"), frozenset({"TAR_OPTIONS", "TAPE"})),
    "bsdtar": frozenset({"TAPE"}),
    **dict.fromkeys(
        ("cp", "gcp", "mv", "gmv", "ln", "gln", "install", "ginstall"),
        frozenset({"SIMPLE_BACKUP_SUFFIX"}),
    ),
    # (1.3.3) settings and option lists the programs read from their environment
    "curl": frozenset({"CURL_HOME", "XDG_CONFIG_HOME"}),
    "wget": frozenset({"WGETRC", "SYSTEM_WGETRC", "XDG_CONFIG_HOME"}),
    **dict.fromkeys(("gzip", "gunzip"), frozenset({"GZIP"})),
    **dict.fromkeys(("bzip2", "bunzip2"), frozenset({"BZIP2", "BZIP"})),
    # pigz(1) 2.8: GZIP, then PIGZ; lzop(1): LZOP; lbzip2(1): LBZIP2, BZIP2, BZIP
    **dict.fromkeys(("pigz", "unpigz"), frozenset({"GZIP", "PIGZ"})),
    "lzop": frozenset({"LZOP"}),
    **dict.fromkeys(("lbzip2", "lbunzip2"), frozenset({"LBZIP2", "BZIP2", "BZIP"})),
    **dict.fromkeys(("xz", "unxz", "lzma", "unlzma"), frozenset({"XZ_OPT", "XZ_DEFAULTS"})),
    **dict.fromkeys(("zstd", "zstdmt", "unzstd"), frozenset({"ZSTD_CLEVEL", "ZSTD_NBTHREADS"})),
    **dict.fromkeys(
        ("patch", "gpatch"),
        frozenset(
            {"SIMPLE_BACKUP_SUFFIX", "PATCH_VERSION_CONTROL", "VERSION_CONTROL", "POSIXLY_CORRECT"}
        ),
    ),
    **dict.fromkeys(("perl",), frozenset({"PERL5OPT"})),
    **dict.fromkeys(("ruby",), frozenset({"RUBYOPT"})),
    "openssl": frozenset({"OPENSSL_CONF"}),
}


def _coreutils_argvs(argv: list[str]) -> list[list[str]]:
    """The commands a multi-call ``coreutils`` runs (1.3.2): GNU's ``--coreutils-prog=cp``,
    its ``--coreutils-prog-shebang=cp`` (read with the script word and without), and
    uutils' ``coreutils cp ...``; ``argv`` itself for any other program."""
    if _writer_name(argv[0]) != "coreutils" or len(argv) < 2:
        return [argv]
    name, eq, value = argv[1].partition("=")
    if eq and name == "--coreutils-prog":
        return [[value, *argv[2:]]]
    if eq and name == "--coreutils-prog-shebang":
        return [[value, *argv[2:]], [value, *argv[3:]]]
    return [argv[1:]] if not argv[1].startswith("-") else [argv]


def _tilde_set(word: str, changed: AbstractSet[str]) -> bool:
    """Whether ``word`` is a ``~+`` (``$PWD``), ``~-`` (``$OLDPWD``) or ``~N`` (the
    directory stack) form whose variable the line may set (``changed``), so the shell may
    make it an option: ``PWD=of=.git/config; dd if=x ~+`` (1.3.2)."""
    match = re.match(r"~([+-]?)([0-9]*)(?:/|$)", word)
    if match is None or not (match.group(1) or match.group(2)):
        return False
    name = "DIRSTACK" if match.group(2) else "PWD" if match.group(1) == "+" else "OLDPWD"
    return bool({name, "*"} & changed)


#: A ``$`` word that is a path the system gives (``$HOME/notes.txt``, ``"$PWD"/bin``): it
#: names no option and splits into no words, so it holds no writer's destination (1.3.2).
_PATH_VALUED = re.compile(r"\$(?:\{(?:HOME|PWD)\}|(?:HOME|PWD)\b)(?:/[^$`]*)?")


#: (1.3.3) Writers and launchers an option may make run a program, read a configuration or
#: a list of files, or write where no path shows: a glob that may expand to a file named like
#: an option (``touch -- '--checkpoint-action=exec=sh x'`` then ``tar cf a.tar *``) holds
#: the command (:func:`_planted_globs`). scp, ssh, sftp, ssh-keygen and dd are not read
#: (the quantum tests pin ``scp *.txt host:`` and ``ssh-keygen ... *`` to its check).
_PLANTED_HELD = frozenset(
    {"curl", "wget", "sed", "gsed", "sort", "gsort", "split", "gsplit", "patch", "gpatch"}
    | {"tar", "gtar", "gnutar", "bsdtar", "rsync", "openrsync", "install", "ginstall"}
    | {"perl", "ruby", "openssl", "unzip", "bsdunzip", "7z", "7za", "7zr", "7zz"}
    | {"gzip", "gunzip", "bzip2", "bunzip2", "xz", "unxz", "lzma", "unlzma", "zstd"}
    | {"zstdmt", "unzstd", "compress", "uncompress", "lz4", "unlz4", "brotli"}
    | {"pigz", "unpigz", "pbzip2", "pbunzip2", "lbzip2", "lbunzip2", "lzip", "plzip"}
    | {"clzip", "lunzip", "lzop", "python", "python3", "node", "nodejs"}
    | {"zip", "cpio", "gcpio", "sdiff", "gsdiff", "diff3", "gdiff3", "dpkg", "rpm"}
    | {"rpmbuild", "rpmkeys", "rpmquery", "rpmsign", "rpmspec", "apt", "apt-get"}
    | {"apt-cache", "aptitude", "strace", "ltrace", "psql", "mysql", "mariadb", "man"}
    | {"tcpdump", "make", "gmake", "gdb", "gdb-multiarch", "sqlite3", "tree"}
    | {*_VIM_PROGRAMS, "ex", "vimdiff", "gvimdiff"}
)
#: (1.3.3) Writers whose options only name a path (``cp -t DIR``, ``ln -S SUFFIX``, ``base64
#: -o FILE``): a glob that may expand to an option holds them only where the path such an
#: option could carry meets ``redirect_deny`` (:func:`_planted_values`), so ``cp *.py dist/``
#: stays allowed and ``cp * dist/`` (a file ``-t.git``) is held.
_PLANTED_PATHS = frozenset(
    {"cp", "gcp", "mv", "gmv", "ln", "gln", "link", "glink", "ditto", "tee", "gtee"}
    | {"uniq", "guniq", "base64", "gbase64", "iconv", "giconv", "truncate", "gtruncate"}
    | {"sponge", "xxd", "csplit", "gcsplit"}
)
#: Programs that also read a ``+`` word as an option (vim's ``+{command}``).
_PLUS_OPTIONS = frozenset({*_VIM_PROGRAMS, "ex", "vimdiff", "gvimdiff"})
#: Programs for which ``--`` does not end the options: Info-ZIP unzip 6.00 reads a word
#: after it that starts with ``-`` as an option still.
_NO_OPTION_END = frozenset({"unzip"})


def _planted_globs(argv: list[str], globbed: AbstractSet[str]) -> tuple[str, list[str]] | None:
    """The program of ``argv`` (1.3.3) and each glob before ``--`` that may expand to a word
    it reads as an option: unquoted (``globbed``) and able to match a name that starts with
    ``-`` (or ``+`` for vim), as a name led by a wildcard can (bash's ``*`` skips only a
    leading dot). ``./*`` and ``-- *`` expand to no option, but ``--`` ends nothing for
    :data:`_NO_OPTION_END` programs. A glob longer than :data:`_MAX_GLOB` is kept, unread.
    None when there is none, or the program is in neither :data:`_PLANTED_HELD` nor
    :data:`_PLANTED_PATHS` and is no interpreter (``python3.12`` is one)."""
    for part in _coreutils_argvs(argv):
        program = _writer_name(part[0]) if part else ""
        reader = _interpreter_named(part[0]) if part else None  # (1.3.10) `py *`
        if (
            program not in _PLANTED_HELD
            and program not in _PLANTED_PATHS
            and not isinstance(reader, _Interpreter)
        ):
            continue
        shapes = ("-*", "+*") if program in _PLUS_OPTIONS else ("-*",)
        end = (
            1 + _interpreter_options_end(reader, part[1:], globbed)
            if isinstance(reader, _Interpreter)
            else len(part)
        )
        found: list[str] = []
        for index, word in enumerate(part[1:end], 1):
            if (
                word == "--"
                and program not in _NO_OPTION_END
                and not isinstance(reader, _Interpreter)  # its end is `end`, read above
                and _double_dash_ends(program, part[1 : index + 1])
            ):
                break
            if word not in globbed:
                continue
            # bash makes a brace word's words first (`{*,}` is `*`): each is read as a glob,
            # and one past the expansions read is kept whole, which _planted_values holds
            forms = _brace_expansions(word) if "{" in word else [word]
            if forms is not None and len(forms) > 1:
                forms = [form for form in forms if form != word]
            if (
                isinstance(reader, _Interpreter)
                and forms is not None
                and "" in forms
                and index < len(part) - 1
            ):
                # (1.3.4) bash drops an empty brace word: `node {,} -e1` hands node `-e1`
                found.append(word)
                continue
            found += (
                [word]
                if forms is None
                else [
                    form
                    for form in forms
                    if len(form) > _MAX_GLOB
                    or any(_globs_meet(form, shape, dots=True) for shape in shapes)
                ]
            )
        if found:
            return program, found
    return None


def _valued_globs(
    argv: list[str], values: Mapping[str, list[str]], globbed: AbstractSet[str]
) -> list[str]:
    """(1.3.4) The globs a ``$`` word among an interpreter's options takes from a value the
    line gives it (``for f in *.js; do node "$f"; done``, ``X=*.js; node $X``), each read
    as :func:`_planted_globs` reads ``node *.js``: the shell expands it before the
    interpreter reads its options, so it may expand to a file named like one. A value with
    :data:`_PATTERN_SYNTAX` (``shopt -s extglob; X='@(-e1|x)'; node $X``) is held whole."""
    reader = _interpreter_named(argv[0]) if argv else None
    if not isinstance(reader, _Interpreter):
        return []
    args = argv[1:]
    found: list[str] = []
    read: dict[str, list[str]] = {}  # each name's globs, worked out once
    for word in dict.fromkeys(args[: _interpreter_options_end(reader, args, globbed)]):
        names: list[str] = []
        for match in _EXPANSION.finditer(word):
            start = _NAME_START.match(match.group(1) or match.group(2) or "")
            names += [start.group(0)] if start is not None else []
        # (1.3.4) zsh's `$~X` / `${~X}` glob a value (`$=X`, `$^X` give it too)
        names += [_expansion_parts(match)[0] for match in _RUN_TIME_EXPANSION.finditer(word)]
        for name in dict.fromkeys(names):
            if name not in read:
                read[name] = []
                for value in values.get(name, []):
                    if _PATTERN_SYNTAX.search(value):
                        read[name].append(value)  # a pattern _globs_meet does not read
                        continue
                    if not any(char in value for char in "*?["):
                        continue  # no glob: _interpreter_values reads the value itself
                    planted = _planted_globs([argv[0], value], {value, *globbed})
                    read[name] += planted[1] if planted is not None else []
            found += read[name]
    return list(dict.fromkeys(found))


#: (1.3.4) Pattern syntax a shell may glob that :func:`_globs_meet` does not read: groups
#: (bash's ``extglob`` and zsh's ``KSH_GLOB`` ``@(a|b)``, zsh's ``(a|b)``) and zsh's
#: ``EXTENDED_GLOB`` operators ``^x``, ``x~y``, ``x#`` and ``<n-m>``.
_PATTERN_SYNTAX = re.compile(r"[(^#<]|.~")


def _shifting_words(
    argv: list[str], values: Mapping[str, list[str]], globbed: AbstractSet[str]
) -> tuple[list[str], list[str]]:
    """(1.3.4) Among an interpreter's options, the words a shell option the line may turn
    on makes into other words: each glob, or ``$`` word a glob value may fill, with a word
    after it, which vanishes when it matches nothing under bash's ``nullglob`` or zsh's
    ``NULL_GLOB`` (``shopt -s nullglob; node x* -e1`` hands node ``-e1``), and each word
    with :data:`_PATTERN_SYNTAX`, which zsh's ``EXTENDED_GLOB`` reads as a pattern (``^x``
    matches a file named ``-e1``). Held only where the line may turn the option on
    (:meth:`_Walk._hold_shifting_words`)."""
    reader = _interpreter_named(argv[0]) if argv else None
    if not isinstance(reader, _Interpreter):
        return [], []
    args = argv[1:]
    vanishing: list[str] = []
    named: set[str] = set()  # each name's glob values are added once (a long line repeats it)
    for index, word in enumerate(args[: _interpreter_options_end(reader, args, globbed)]):
        if index == len(args) - 1:
            break
        if word in globbed:
            vanishing.append(word)
            continue
        for match in _RUN_TIME_EXPANSION.finditer(word):
            name = _expansion_parts(match)[0]
            if name in named:
                continue
            named.add(name)
            vanishing += [
                value for value in values.get(name, []) if any(char in value for char in "*?[")
            ]
    patterns = {word for word in args if _PATTERN_SYNTAX.search(word)}
    end = _interpreter_options_end(reader, args, {*globbed, *patterns})
    return list(dict.fromkeys(vanishing)), [word for word in args[:end] if word in patterns]


def _sets_glob_option(
    walk: _Walk, names: tuple[str, ...], letter: str | None, emulations: tuple[str, ...] = ()
) -> bool:
    """(1.3.4) Whether the line may turn on a glob option: a ``BASHOPTS`` it sets or may set
    (a bash it starts reads it), a word naming the option (any case, underscores dropped:
    ``shopt -s nullglob``, ``setopt NULL_GLOB``, ``zsh -o cshnullglob``), zsh's ``letter``
    for it in an option word of zsh, ``set`` or ``setopt`` (``-G``), an ``emulate`` of a
    shell that sets it (``emulate csh``), or a ``shopt`` / ``setopt`` / ``unsetopt`` /
    ``emulate`` word or ``set -o`` value the shell decides (``shopt -s "$OPT"``)."""
    if "BASHOPTS" in walk.assigned | walk.reset:
        return True
    for argv in walk.raw:
        if not argv:
            continue
        folded = [word.casefold().replace("_", "") for word in argv]
        if any(name in word for word in folded for name in names):
            return True
        program = _writer_name(argv[0])
        rest = argv[1:]
        zsh_options = program.startswith("zsh") or program in ("set", "setopt", "unsetopt")
        if letter and zsh_options:
            if any(w[:1] in ("-", "+") and w[:2] != "--" and letter in w for w in rest):
                return True
        if program == "emulate" and any(name in folded[1:] for name in emulations):
            return True
        if program in ("shopt", "setopt", "unsetopt", "emulate") and any(
            "$" in word or word in walk.globbed for word in rest
        ):
            return True
        # (1.3.4) zsh's `setopt -m 'nu*'` reads its words as patterns, quoted or not
        if (
            program in ("setopt", "unsetopt")
            and any(w[:1] == "-" and "m" in w[1:] for w in rest)
            and any(char in word for word in rest for char in "*?[")
        ):
            return True
        if program == "set" and any(
            word in ("-o", "+o") and index + 1 < len(rest) and "$" in rest[index + 1]
            for index, word in enumerate(rest)
        ):
            return True
    return False


#: (1.3.4) The name a ``${...}`` expansion starts with.
_NAME_START = re.compile(r"[A-Za-z_]\w*")


#: The option tables :func:`_double_dash_ends` reads, beside :data:`_COPIER_READINGS` and
#: :data:`_PACKERS`.
_OPTION_END_TABLES: dict[str, tuple[_Getopt, ...]] = {
    **dict.fromkeys(("sort", "gsort"), _SORT_READINGS),
    **dict.fromkeys(("uniq", "guniq"), _UNIQ_READINGS),
    **dict.fromkeys(("patch", "gpatch"), _PATCH_READINGS),
    **dict.fromkeys(("cpio", "gcpio"), _CPIO_READINGS),
    "pax": _PAX_READINGS,
    **dict.fromkeys(("split", "gsplit"), _SPLIT_READINGS),
    **dict.fromkeys(("csplit", "gcsplit"), _CSPLIT_READINGS),
    **dict.fromkeys(("iconv", "giconv"), _ICONV_READINGS),
    **dict.fromkeys(("truncate", "gtruncate"), _TRUNCATE_READINGS),
    "sponge": _SPONGE_READINGS,
    **dict.fromkeys(("tee", "gtee"), _TEE_READINGS),
    **dict.fromkeys(("sed", "gsed"), _SED_READINGS),
}


def _double_dash_ends(program: str, args: list[str]) -> bool:
    """Whether the ``--`` that ends ``args`` surely ends ``program``'s options (1.3.3): in
    every reading the policy has of the program, no option takes it as its value (``sort
    -o -- *`` writes to a file named ``--`` and reads the glob as options). With no
    reading, only when the word before it is no option word that could take a value."""
    if program in _COPIER_READINGS:
        readings = _readings(args, _COPIER_READINGS[program])
    elif program in _PACKERS:
        readings = _PACKERS[program].readings(args)
    elif program in _OPTION_END_TABLES:
        readings = _readings(args, _OPTION_END_TABLES[program])
    else:
        before = args[-2] if len(args) > 1 else ""
        valued = before.startswith("--") and "=" in before
        return not before.startswith("-") or before in ("-", "--") or valued
    return all(
        reading.known and all(value != "--" for _option, value in reading.options)
        for reading in readings
    )


def _interpreter_options_end(
    reader: _Interpreter, args: list[str], globbed: AbstractSet[str]
) -> int:
    """How many of an interpreter's words may still be its options (1.3.3): the words
    before its script, a ``-``, a ``--`` or a module's name, read with the interpreter's
    own grammar where it has one (perl's ``-i`` takes no next word) and with the first
    reading's value letters where not. A word an option may take as its value is read past
    (a value or inline letter ending a word, a long option with no ``=`` unless the
    interpreter lists it as a flag); a word the shell may make into other words (a glob, a
    ``$``, a brace or a substitution) ends nothing. A glob after the end is the program's
    argument: ``python3 script.py *.txt``."""
    grammar = reader.grammar
    takes = (
        grammar.inline | grammar.values if grammar is not None else reader.inline | reader.values
    )
    flags = grammar.long_flags if grammar is not None else frozenset()
    index = 0
    while index < len(args):
        word = args[index]
        if word in globbed or any(char in word for char in "$`{"):
            return len(args)
        if word == "--":
            return index + 1
        if word == "-" or not word.startswith("-"):
            return index
        if word.startswith("--"):
            name = grammar.long_name(word) if grammar is not None else word.split("=", 1)[0]
            index += 1 if "=" in word or name in flags else 2
            continue
        if reader.module is not None:
            letters = word[1:]
            for position, letter in enumerate(letters):
                if letter == reader.module:
                    return index + (1 if letters[position + 1 :] else 2)
                if letter in takes:
                    break
        index += 2 if word[-1] in takes else 1
    return len(args)


def _planted_values(glob: str) -> list[str] | None:
    """The paths an option a ``glob`` may expand to could carry (1.3.3): the value is the
    rest of a name the glob matches, so it ends as the glob's literal tail does (``*`` and
    that tail, read with dots) or is a part of that tail; None (held) when a wildcard comes
    after a ``/``, where the value may hold a whole path, or past :data:`_MAX_GLOB`."""
    if "{" in glob or len(glob) > _MAX_GLOB:
        return None  # a brace word with more expansions than are read, or one too long
    # the last wildcard, a bracket expression counted as one that ends at its `]`
    last = -1
    index = 0
    while index < len(glob):
        if glob[index] == "[":
            close = _bracket_end(glob, index)
            if close == -1:
                return None  # an unclosed bracket: read as held
            last = index = close
        elif glob[index] in "*?":
            last = index
        index += 1
    if last < 0:
        return []
    tail = glob[last + 1 :]
    if "/" in glob[: last + 1] or "[" in tail or "]" in tail:
        return None
    return list(dict.fromkeys(["*" + tail, tail, *(tail[i:] for i in range(1, len(tail)))]))


def _writer_writes(
    argv: list[str],
    extended: bool,
    assigned: AbstractSet[str],
    marker: str | None = None,
    named: tuple[str, ...] | None = None,
    dollar: AbstractSet[str] = frozenset(),
    changed: AbstractSet[str] = frozenset(),
    split: AbstractSet[str] = frozenset(),
    values: Mapping[str, list[str]] | None = None,
    starts: tuple[str, ...] | None = None,
) -> list[_Destination]:
    """The paths a writer command (:data:`_WRITERS`) writes to (:class:`_Destination`), or
    none; a multi-call ``coreutils`` is read as the program it runs
    (:func:`_coreutils_argvs`). Words ``xargs`` adds after them (``extended``), a path
    holding the ``marker`` find or xargs puts its input in place of,
    :data:`_WRITER_OPTION_VARIABLES` set in the line, and (1.3.2) any word the shell
    decides (``dollar``; the shell may make it an option or several words: ``mv $X``) but a
    :data:`_PATH_VALUED` one, and a ``~+`` / ``~-`` / ``~N`` word whose variable the line
    may set (:func:`_tilde_set`), each make an undecided target. ``changed``: the names
    the line sets or may set to a value it does not show (``"*"``: any); with ``HOME`` or
    ``PWD`` among them a :data:`_PATH_VALUED` word is held too, and with
    ``POSIXLY_CORRECT`` rsync and ditto are also read without reordering. A source's name
    that is find's ``{}`` is each name pattern find's tests give it (``named``,
    :func:`_find_names`, whose wildcards match a leading dot), else not read. For a
    1.3.3 writer (:data:`_DESTINATIONS_ONLY`) only a ``$`` word that may split (``split``,
    unquoted) holds the command; its reader holds the rest where it reads them. (1.3.3) An
    option list a variable gives (:data:`_OPTION_LIST_VARIABLES`) with a value the line
    shows (``values``) is read again in front of the words, as the program reads it; the
    command stays held. (1.3.5) A remover's xargs input is held (``ls | xargs rm``), and
    find's ``{}`` read as where find starts (``starts``) and as each name it gives
    (:func:`_with_marker`)."""
    writes: list[_Destination] = []
    paths_given = not {"HOME", "PWD", "*"} & changed
    for command in _coreutils_argvs(argv):
        program = _writer_name(command[0])
        reader = _WRITERS.get(program)
        if reader is None:
            continue
        found: list[_Destination] = []
        if program in ("rsync", "openrsync", "ditto") and "POSIXLY_CORRECT" in changed:
            found += _copier_writes(program, command[1:], posix=True)
        else:
            found += reader(program, command[1:])
        for name in _OPTION_LIST_VARIABLES.get(program, ()):
            for value in (values or {}).get(name, [])[:_MAX_VARIANTS]:
                if "$" not in value:  # a value the line shows: `XZ_OPT='-S rc' xz -k f`
                    found += reader(program, [*value.split(), *command[1:]])
        if (
            # ssh's own words are read only where it spells `-E` or UserKnownHostsFile:
            # a `$` word or xargs input there is a host or a command far more often; (1.3.3)
            # ssh-keygen's and openssl's are key types, subjects and pass phrases
            program not in _UNHELD_WORDS
            and (
                extended
                or any(
                    word in (split if program in _DESTINATIONS_ONLY else dollar)
                    and not (paths_given and _PATH_VALUED.fullmatch(word))
                    for word in command[1:]
                )
            )
            or _WRITER_OPTION_VARIABLES.get(program, frozenset()) & assigned
            or any(_tilde_set(word, changed) for word in command[1:])
            or (extended and program in _REMOVERS)
        ):
            found.append(_Destination(program, _INPUT_TARGET))
        if marker:
            found = [each for write in found for each in _with_marker(write, marker, named, starts)]
        if program in _DECIDED_ONLY:
            # a `$` value is the quantum check's to judge; a glob or tilde form stays read,
            # and so does openssl's home or working directory written as a variable, read
            # as its tilde form (`base64 -d -out "$HOME/.bashrc"` writes text the line
            # gives; ssh-keygen writes a new key, and a quantum test pins its `$HOME`)
            if program == "openssl":
                found = [write._replace(target=_tilde_form(write.target)) for write in found]
            found = [write for write in found if "$" not in write.target]
        if program in _DESTINATIONS_ONLY:
            found = [write._replace(late=True) for write in found]
        writes += found
    return list(dict.fromkeys(writes))


def _tilde_form(target: str) -> str:
    """``target`` with a leading ``$HOME`` / ``$PWD`` / ``$OLDPWD`` (braced too) written as
    ``~`` / ``~+`` / ``~-`` (1.3.3), which the write check reads with any value the line
    gives that variable."""
    homed = _HOME_VARIABLE.sub("~", target, count=1)
    match = _CWD_VARIABLE.match(homed)
    if match is None:
        return homed
    tilde = "~+" if (match.group(1) or match.group(2)) == "PWD" else "~-"
    return tilde + homed[match.end() :]


def _with_marker(
    write: _Destination,
    marker: str,
    named: tuple[str, ...] | None,
    starts: tuple[str, ...] | None = None,
) -> list[_Destination]:
    """``write`` with find's or xargs' input put in (:func:`_writer_writes`): a source's name
    that is the input is each of find's name patterns, or, when its tests name none, the
    destination read as a directory (``find . -type f -exec cp {} out/ +`` meets only rules
    on ``out``'s contents); any other path holding it is undecided. (1.3.5) A path find
    hands a remover is read as each directory find starts in and, anywhere below, as each
    name its tests give (``find . -name hooks.json -exec rm {} +``); xargs' input, or the
    input inside a longer word, is held."""
    if marker not in write.target:
        return [write]
    if write.quiet:
        if write.target != marker or starts is None:
            return [write._replace(target=_INPUT_TARGET, quiet=False)]
        return [
            *(_Destination(write.option, start, quiet=True) for start in starts),
            *(
                _Destination(write.option, pattern, quiet=True, anywhere=True)
                for pattern in named or ()
            ),
        ]
    head, _slash, name = write.target.rpartition("/")
    if write.joined and name == marker and marker not in head:
        if named is None:  # (1.3.2) a name not given: the destination, as a directory
            return [_Destination(write.option, write.base, directory=True, late=write.late)]
        return [
            write._replace(target=posixpath.join(head, pattern), dots=True) for pattern in named
        ]
    if write.joined:
        return []
    return [write._replace(target=_INPUT_TARGET)]


def _path_name(pattern: str) -> list[str]:
    """The name patterns of the paths find's ``-path`` / ``-wholename`` ``pattern`` matches
    (1.3.2): what follows its last ``/``, and, when a wildcard after that ``/`` may stand
    for a ``/`` too (find's ``*``, ``?`` and ``[...]`` do), ``*`` and what follows the last
    wildcard: ``*/.git`` names ``.git``, ``*git`` names ``*git``, ``./.gi*`` names
    ``.gi*``."""
    slash = pattern.rfind("/")
    wild = max(pattern.rfind("*"), pattern.rfind("?"), pattern.rfind("]"))
    names = [pattern[slash + 1 :]]
    if wild > slash:
        names.append("*" + pattern[wild + 1 :])
    return names


def _find_unescaped(pattern: str) -> str:
    """A find name pattern with its backslash escapes undone as find's fnmatch undoes them
    (1.3.2): ``\\.git`` and ``.gi\\t`` match ``.git``; an escaped wildcard stays any one
    character (``?``), which matches the literal too."""
    return re.sub(r"\\(.)", lambda m: "?" if m.group(1) in "*?[]\\" else m.group(1), pattern)


#: Characters a find ``-regex`` matches as themselves, read back from its end (1.3.2).
_REGEX_LITERAL = frozenset(string.ascii_letters + string.digits + "-_~,@%:=")


def _regex_name(regex: str) -> str:
    """The name pattern of the paths find's ``-regex`` matches (1.3.2; it matches the whole
    path): the literal text after its last ``/``, read back from the end (``\\.`` is a
    dot), with ``*`` before it when a special character ends that text first:
    ``.*/\\.git`` names ``.git``, ``.*\\.py`` names ``*.py``."""
    name: list[str] = []
    index = len(regex) - 1
    while index >= 0:
        char = regex[index]
        escaped = index > 0 and regex[index - 1] == "\\"
        if char == "/":
            return "".join(reversed(name))
        if escaped and char in "./-_":
            name.append(char)
            index -= 2
            continue
        if escaped or char not in _REGEX_LITERAL:
            return "*" + "".join(reversed(name))
        name.append(char)
        index -= 1
    return "".join(reversed(name))


_FIND_NAME_TESTS: dict[str, Callable[[str], list[str]]] = {
    **dict.fromkeys(("-name", "-iname"), lambda value: [_find_unescaped(value)]),
    **dict.fromkeys(
        ("-path", "-ipath", "-wholename", "-iwholename"),
        lambda value: _path_name(_find_unescaped(value)),
    ),
    **dict.fromkeys(("-regex", "-iregex"), lambda value: [_regex_name(value)]),
}


#: The names a find action's paths have (:func:`_find_names`): None when its tests name none.
_Named = tuple[str, ...] | None


def _find_names(argv: list[str]) -> dict[tuple[str, ...], _Named]:
    """The name patterns find gives the paths it hands each ``-exec``-style command (1.3.2),
    keyed by the command's words, under each reading of where the commands end
    (:func:`_exec_blocks`): those of the name tests (:data:`_FIND_NAME_TESTS`) in the
    action's own ``-and`` chain, the one before it after the last ``-o`` or ``,`` of its
    group, and in the chains of the groups around it, since a test after the action or in
    another branch does not hold for the paths it gets. A negated test (``!``, ``-not``)
    names nothing and leaves the rest of the chain; a group names what its branches name
    when each does, and any name (``*``) when only some do (``\\( -name x -o -true \\)``).
    None for an action whose chain names nothing (``find . -type f -exec cp {} out/ +``):
    the policy does not read a name it is not given. A pattern of only ``*`` names
    nothing."""
    named: dict[tuple[str, ...], _Named] = {}
    for real in (True, False):
        blocks = _exec_blocks(argv, real) or []
        for start, names in _chain_names(argv, blocks).items():
            end = next(stop for begin, stop in blocks if begin == start)
            key = tuple(argv[start + 1 : end])
            before = named.get(key)
            if names is None:
                named.setdefault(key, None)
            else:
                named[key] = tuple(dict.fromkeys((*(before or ()), *names)))
    return named


def _chain_names(argv: list[str], blocks: list[tuple[int, int]]) -> dict[int, _Named]:
    """For each action of ``blocks``, by where it starts, the names its chain gives
    (:func:`_find_names`). A constraint is a tuple of names, or ``("*",)`` for a group only
    some of whose branches name."""
    ends = dict(blocks)
    # one level per open group: the branches closed so far and the chain now
    levels: list[tuple[list[list[tuple[str, ...]]], list[tuple[str, ...]]]] = [([], [])]
    found: dict[int, _Named] = {}
    negated = False
    index = 1
    while index < len(argv):
        word = argv[index]
        branches, chain = levels[-1]
        if word in ("!", "-not"):
            negated = not negated
            index += 1
            continue
        if word == "(":
            levels.append(([], []))
            levels[-1][0].append([("!",)] if negated else [])  # a negated group: no names
            negated = False
            index += 1
            continue
        if word == ")" and len(levels) > 1:
            closed, last = levels.pop()
            dropped = closed.pop(0) == [("!",)]
            group = [*closed, last]
            named = [any(c != ("*",) for c in branch) for branch in group]
            if not dropped and any(named):
                outer = levels[-1][1]
                if all(named):
                    outer.append(tuple(n for branch in group for c in branch for n in c))
                else:
                    outer.append(("*",))
            index += 1
            continue
        if word in ("-o", "-or", ","):
            branches.append(chain)
            levels[-1] = (branches, [])
            index += 1
            continue
        if index in ends:
            every = [c for _closed, level in levels for c in level]
            names = [n for c in every for n in c if n.strip("*") or n == "*" and c == ("*",)]
            found[index] = tuple(dict.fromkeys(names)) or None
            index = ends[index] + 1
            negated = False
            continue
        taken = _find_values(word)
        if word in _FIND_NAME_TESTS and index + 1 < len(argv) and not negated:
            given = tuple(n for n in _FIND_NAME_TESTS[word](argv[index + 1]) if n.strip("*"))
            if given:
                chain.append(given)
        negated = False
        index += 1 + taken
    return found


#: find's options before its start paths (1.3.5): GNU findutils 4.10's ``-H -L -P -D
#: debugopts -Olevel --``, each a word of its own, and BSD find's getopt string
#: ``HLPEXdsxf:`` (``-f path``, the path attached or the next word).
_FIND_LEADING = frozenset({"-H", "-L", "-P"})
_BSD_FIND_FLAGS = frozenset("HLPEXdsx")


def _find_starts(argv: list[str]) -> tuple[str, ...] | None:
    """The paths find starts in (1.3.5), under GNU's reading of its leading options and
    BSD's (:func:`_gnu_find_starts`, :func:`_bsd_find_starts`), together: the words after
    them up to the first word of its expression (:func:`_expression_start`); ``.`` when a
    reading names none, as GNU find reads it. None when find reads its starts from a file
    (``-files0-from``), or BSD's reading cannot tell."""
    if any(word.startswith("-files0-from") for word in argv[1:]):
        return None
    gnu = _gnu_find_starts(argv)
    bsd = _bsd_find_starts(argv)
    if bsd is None:
        return None
    return tuple(dict.fromkeys((*gnu, *bsd)))


#: (1.3.10) The first characters of a find start the shell decides: any path, ``-c`` too.
_DECIDED_START = frozenset({"$", "*", "?", "[", "{", "`"})


def _names_no_option(names: tuple[str, ...] | None) -> bool:
    """(1.3.10) Whether every name in ``names`` (:attr:`_Walk.find_named`, the patterns of an
    action's name tests) starts with a character that is none of an option's or a
    pattern's: with none, any name may be found."""
    return bool(names) and all(
        name[:1] not in ("", "-", "*", "?", "[", "\\") for name in names or ()
    )


def _expression_start(word: str) -> bool:
    """Whether ``word`` starts find's expression in every reading, so no start path follows
    it: one that starts with ``-`` but a lone ``-``, or ``(``, or ``!``. A lone ``-`` is a
    path to GNU find and bfs, and a leading ``,`` or ``)`` to GNU and BSD find
    (findutils' ``looks_like_expression``; macOS ``find , .codex -delete`` removes
    ``.codex``), so those are read as starts, and so is what follows them."""
    return (word.startswith("-") and word != "-") or word in ("(", "!")


def _find_operands(argv: list[str], index: int) -> list[str]:
    """The start paths from ``index`` up to find's expression."""
    starts: list[str] = []
    while index < len(argv) and not _expression_start(argv[index]):
        starts.append(argv[index])
        index += 1
    return starts


def _gnu_find_starts(argv: list[str]) -> list[str]:
    """GNU find's start paths: its leading options are whole words (``-H``, ``-L``, ``-P``,
    ``-D debugopts``, ``-Olevel``), ``--`` ends them (findutils' ``process_leading_options``),
    and ``.`` is read when none is named."""
    index = 1
    while index < len(argv):
        word = argv[index]
        if word in _FIND_LEADING or (word.startswith("-O") and len(word) > 2):
            index += 1
        elif word == "-D":
            index += 2
        elif word == "--":
            index += 1
            break
        else:
            break
    return _find_operands(argv, index) or ["."]


def _bsd_find_starts(argv: list[str]) -> list[str] | None:
    """BSD find's start paths, read with getopt (macOS ``find(1)``): flag clusters
    (``-sx``, ``-HL``), ``-f path`` with the path attached (``-f.codex``) or the next word,
    ``--`` ending the options; then the operands up to the expression. None for a cluster
    holding a letter BSD find does not take, which GNU's reading covers or find refuses."""
    starts: list[str] = []
    index = 1
    while index < len(argv):
        word = argv[index]
        if word == "--":
            index += 1
            break
        if not word.startswith("-") or word == "-":
            break
        taken = 1
        for position, char in enumerate(word[1:], 1):
            if char == "f":
                if word[position + 1 :]:
                    starts.append(word[position + 1 :])
                elif index + 1 < len(argv):
                    starts.append(argv[index + 1])
                    taken = 2
                else:
                    return None
                break
            if char not in _BSD_FIND_FLAGS:
                # GNU's -D / -O, or the expression: BSD's getopt refuses it, or it ends
                return starts or ["."]
        index += taken
    return starts + _find_operands(argv, index) or ["."]


#: find's actions that write the file their value names (GNU findutils 4.10).
_FIND_FILE_ACTIONS = frozenset({"-fprint", "-fprint0", "-fprintf", "-fls"})


def _find_action_writes(argv: list[str]) -> list[_Destination]:
    """What find's own actions write (1.3.5): the file ``-fprint`` / ``-fprint0`` /
    ``-fprintf`` / ``-fls`` names, and each path ``-delete`` removes, read as a remover's
    ``{}`` is (:func:`_with_marker`): find's start directories and, anywhere below, the
    names its tests give in the action's own chain (:func:`_chain_names`), but ``/``. Words
    inside an ``-exec`` command or a test's value are not find's actions. Starts find reads
    from a file hold the removal."""
    blocks = _exec_blocks(argv, True) or []
    ends = dict(blocks)
    deletes: list[int] = []
    writes: list[_Destination] = []
    index = 1
    while index < len(argv):
        word = argv[index]
        if index in ends:
            index = ends[index] + 1
            continue
        if word in _FIND_FILE_ACTIONS and index + 1 < len(argv):
            writes.append(_Destination(word, argv[index + 1], directory=False))
        elif word == "-delete":
            deletes.append(index)
        index += 1 + _find_values(word)
    if not deletes:
        return writes
    starts = _find_starts(argv)
    if starts is None:
        return [*writes, _Destination("-delete", _INPUT_TARGET)]
    named = _chain_names(argv, sorted([*blocks, *((at, at) for at in deletes)]))
    # a root start is not read, as rm keeps `/`: the write-action tests pin `find / -delete`
    # to the policy's own rules
    writes += [
        _Destination("-delete", start, quiet=True) for start in starts if not _is_root(start)
    ]
    writes += [
        _Destination("-delete", name, quiet=True, anywhere=True)
        for at in deletes
        for name in named.get(at) or ()
    ]
    return list(dict.fromkeys(writes))


def _find_elsewhere(argv: list[str]) -> list[list[str]]:
    """The commands find's ``-execdir`` and ``-okdir`` run, in each reading of where they
    end (:func:`_exec_blocks`): each in the directory of the path it matched, which the
    line does not give (1.3.2)."""
    found: list[list[str]] = []
    for real in (False, True):
        for start, end in _exec_blocks(argv, real) or []:
            if argv[start] in ("-execdir", "-okdir") and argv[start + 1 : end] not in found:
                found.append(argv[start + 1 : end])
    return found


def _operand_values(
    argv: list[str],
    values: Mapping[str, list[str]],
    arrays: AbstractSet[str],
    dollar: AbstractSet[str],
    array_values: Mapping[str, list[list[str]]] | None = None,
) -> tuple[list[list[str]], bool]:
    """``argv`` with each ``$`` word after the program put in with the values the line gives
    it, as one word and split as an unquoted word is (1.3.2: ``X=-t.git/hooks; cp "$X"
    evil`` writes into ``.git/hooks``); none when the line gives no such word a value. At
    most :data:`_MAX_VARIANTS` forms of each; a word with no value stays as written, and
    holds the destination (:func:`_writer_writes`). (1.3.10) A word naming a literal array
    the line assigns takes its elements (``A=(-R); chmod "${A[@]}" ...``), and the second
    value says whether more combinations were left unread."""
    choices: list[list[tuple[str, bool]]] = []
    cut = False
    for word in argv[1:]:
        given = _with_values(word, values, arrays) if word in dollar else []
        put = [form for form in given or [] if "$" not in form]
        if word in dollar and array_values:
            elements, unread = _array_forms(word, array_values)
            put += elements
            cut = cut or unread
        # (1.3.10) a name with more values than the check reads leaves this word unread
        cut = cut or (given is None and not put and _past_the_values(word, values))
        choices.append([(form, True) for form in put] or [(word, False)])
    if not any(given for forms in choices for _form, given in forms):
        return [], cut
    cut = cut or math.prod(len(forms) for forms in choices) > _MAX_VARIANTS
    found: list[list[str]] = []
    for chosen in itertools.islice(itertools.product(*choices), _MAX_VARIANTS):
        found.append([argv[0], *(form for form, _given in chosen)])
        found.append(
            [
                argv[0],
                *(piece for form, given in chosen for piece in (form.split() if given else [form])),
            ]
        )
    return found, cut


def _past_the_values(word: str, values: Mapping[str, list[str]]) -> bool:
    """(1.3.10) Whether :func:`_with_values` may give ``word`` more forms than
    :data:`_MAX_VARIANTS`, counted as it builds them: each expansion as written or as one of
    its values (and an operator's word), a value read for the names it holds in turn
    (``for X in v1 ... v32 -R; do chmod $X ...``, ``$X$Y`` with 16 values and 1). It reads
    none of them then."""
    return _forms_count(word, values, 0) > _MAX_VARIANTS


def _forms_count(text: str, values: Mapping[str, list[str]], depth: int) -> int:
    """(1.3.10) At least as many forms as :func:`_with_values` builds of ``text``, before it
    drops repeats; any count past :data:`_MAX_VARIANTS` once it is passed."""
    total, position = 1, 0
    tilde = _TILDE.match(text)
    if tilde is not None:
        given = values.get(_TILDE_VARIABLES[tilde.group(1)], ())
        total *= 1 + _given_count(given, values, depth)
        position = tilde.end()
    for match in _EXPANSION.finditer(text, position):
        braced, bare = match.group(1), match.group(2)
        count = 0
        if bare is not None:
            for end in range(1, len(bare) + 1):  # each name the word may start with
                count += _given_count(values.get(bare[:end], ()), values, depth)
        elif (parsed := _BRACED.fullmatch(braced)) is not None:
            count = _given_count(values.get(parsed.group(2), ()), values, depth)
            operator = _DEFAULTING.match(parsed.group(3))
            if operator is not None:
                count += _forms_count(parsed.group(3)[operator.end() :], values, depth)
        total *= 1 + min(count, _MAX_VARIANTS + 1)
        if total > _MAX_VARIANTS:
            break
    return total


def _given_count(given: Sequence[str], values: Mapping[str, list[str]], depth: int) -> int:
    """(1.3.10) The forms :func:`_forms_count` counts for a name's values ``given``."""
    if len(given) > _MAX_VARIANTS or depth >= _MAX_VALUE_DEPTH:
        return len(given)
    count = 0
    for value in given:
        count += _forms_count(value, values, depth + 1) if "$" in value or value[:1] == "~" else 1
        if count > _MAX_VARIANTS:
            break
    return count


#: (1.3.10) A word that is one array's expansion: ``$A``, ``${A}``, ``${A[@]}``, ``${A[1]}``,
#: ``${A[-1]}``.
_ARRAY_WORD = re.compile(r"\$(?:([A-Za-z_]\w*)|\{([A-Za-z_]\w*)(?:\[([@*]|-?[0-9]+)\])?\})")

#: (1.3.10) The elements of one literal array assignment the rules read; past them the
#: command's values are left unread (:attr:`_Walk.operands_cut`).
_MAX_ARRAY_ELEMENTS = 256


def _array_forms(word: str, array_values: Mapping[str, list[list[str]]]) -> tuple[list[str], bool]:
    """(1.3.10) The texts ``word`` takes from the literal arrays the line assigns, when it is
    one array's expansion (:data:`_ARRAY_WORD`): every element (``[@]`` / ``[*]``), one by
    index (``[-1]`` from the end), or the first (``$A``), each assignment read on its own;
    [] for any other word. The second value says whether some were left unread: past
    :data:`_MAX_VARIANTS` assignments or :data:`_MAX_ARRAY_ELEMENTS` elements, an element
    holding ``$``, or an index of more than nine digits, which the shell reads in its own
    integer range."""
    match = _ARRAY_WORD.fullmatch(word)
    name = (match.group(1) or match.group(2)) if match is not None else None
    if match is None or name is None or name not in array_values:
        return [], False
    index = match.group(3)
    assignments = array_values[name]
    cut = len(assignments) > _MAX_VARIANTS
    position: int | None = 0
    if index is not None and index not in ("@", "*"):
        digits = index.removeprefix("-")
        position = int(index) if len(digits) <= 9 else None
        cut = cut or position is None
    forms: list[str] = []
    for elements in assignments[:_MAX_VARIANTS]:
        if len(elements) > _MAX_ARRAY_ELEMENTS:
            cut = True
            continue
        if index in ("@", "*"):
            picked = elements
        elif position is None or -position > len(elements):
            picked = []
        else:
            picked = [elements[position]] if position < len(elements) else []
        text = " ".join(picked)
        if "$" in text:
            cut = True
        elif picked and text not in forms:
            forms.append(text)
    return forms, cut


def _prefixed_command(form: list[str]) -> Inner | None:
    """(1.3.10) The command a ``$`` program's value runs through a precommand word
    (``command``, ``builtin``, ``exec -a NAME``, ``time -p``: :func:`_after_prefixes`), as
    its argv, or through ``eval``, as the line eval joins its words into; None when the
    value names neither."""
    bare, stripped = _after_prefixes(form)
    if bare[:1] == ["eval"]:
        return " ".join(bare[1:]) or None
    return bare if stripped and bare else None


class _ValuesWith(Mapping[str, list[str]]):
    """(1.3.10) A walk's values with those assigned after a keyword added
    (:attr:`_Walk.keyword_values`: ``then X=env``, ``{ X=env; }``), without copying them."""

    def __init__(self, values: Mapping[str, list[str]], extra: list[tuple[str, str]]) -> None:
        self._values = values
        self._extra: dict[str, list[str]] = {}
        for name, value in extra:
            self._extra.setdefault(name, []).append(value)

    def __getitem__(self, name: str) -> list[str]:
        if name in self._extra:
            return [*self._values.get(name, []), *self._extra[name]]
        return self._values[name]

    def __iter__(self) -> Iterator[str]:
        yield from self._values
        yield from (name for name in self._extra if name not in self._values)

    def __len__(self) -> int:
        return len(self._values) + sum(1 for name in self._extra if name not in self._values)


def _program_values(
    argv: list[str], values: Mapping[str, list[str]], arrays: AbstractSet[str]
) -> list[list[str]]:
    """``argv`` with a ``$`` program word replaced by each value the line gives it, split as
    an unquoted word is (1.3.2: ``X=cp; cd .git/hooks && $X a pre-commit`` writes through
    ``cp``, here, where the line's directory is known)."""
    if not argv or "$" not in argv[0]:
        return []
    forms = _with_values(argv[0], values, arrays) or []
    return [form.split() + argv[1:] for form in forms if "$" not in form and form.split()]


def _pattern_operand(words: list[str], letters: frozenset[str], longs: frozenset[str]) -> set[int]:
    """The index of a grep's pattern operand: its first operand, when every option it is
    given, before or after the operands (both greps read options anywhere), is a flag they
    both read as one. Anything else (``-e``, ``-f``, a value option) leaves none: with
    ``rg FILE -e .`` the first operand is a file."""
    pattern: int | None = None
    ended = False
    for index, word in enumerate(words):
        if ended or not word.startswith("-") or word == "-":
            pattern = index if pattern is None else pattern
        elif word == "--":
            ended = True
        elif word.startswith("--"):
            if word not in longs:
                return set()
        elif not all(letter in letters for letter in word[1:]):
            return set()
    return set() if pattern is None else {pattern}


#: A directory change the check cannot place: ``popd``, zsh's two-operand ``cd OLD NEW``.
_UNPLACED = "$"
#: Words that run the builtin after them (``builtin cd``, ``command cd``).
_BUILTIN_PREFIXES = frozenset({"builtin", "command", "exec", "noglob", "nocorrect", "-"})


def _directory_changes(argv: list[str]) -> tuple[bool, list[str]]:
    """Whether one command moves the line (``cd`` / ``pushd``, after ``builtin`` or
    ``command`` too), and the directories it moves to or runs in: ``cd`` / ``pushd`` (``~``
    with no operand, ``-`` for the last one; :data:`_UNPLACED` for ``popd`` and for zsh's
    ``cd OLD NEW``), and ``-C`` / ``--directory`` / ``--chdir`` of git, tar, make and env,
    sudo's ``-D`` / ``--chdir``."""
    while len(argv) > 1 and _program(argv[0]) in _BUILTIN_PREFIXES:
        argv = argv[1:]
        while len(argv) > 1 and argv[0].startswith("-") and argv[0] != "-":
            argv = argv[1:]
    program = _program(argv[0])
    words = argv[1:]
    if program == "popd":
        return True, [_UNPLACED]
    if program in ("cd", "pushd"):
        operands = [word for word in words if not word.startswith("-") or word == "-"]
        if len(operands) > 1:
            return True, [_UNPLACED]
        return True, [operands[0]] if operands else ["~"]
    letter = {"git": "C", "tar": "C", "gtar": "C", "bsdtar": "C", "make": "C", "gmake": "C"}
    letter |= {"env": "C", "sudo": "D"}
    if program not in letter:
        return False, []
    found: list[str] = []
    for index, word in enumerate(words):
        name, eq, value = word.partition("=")
        if name in ("--directory", "--chdir"):
            following = words[index + 1] if index + 1 < len(words) else ""
            found.append(value if eq else following)
        elif word.startswith("-") and not word.startswith("--") and letter[program] in word:
            rest = word[word.index(letter[program]) + 1 :]
            found.append(rest or (words[index + 1] if index + 1 < len(words) else ""))
    return False, [d for d in found if d and not d.startswith("-")]


class _Directories(list[str]):
    """The directories :func:`_working_directories` followed, and whether a change it could
    not follow means a relative path may sit somewhere else too (1.2.1: until then that
    case returned None and dropped the directories already known, so a relative read under
    one of them was held, not refused)."""

    undecided: bool = False


def _working_directories(walk: _Walk) -> _Directories:
    """Every directory a relative path in the line may be relative to, besides the one it
    started in, followed through each change in walk order, with the values the line gives
    ``HOME``, ``OLDPWD`` (``cd -``) and ``CDPATH`` put in. ``undecided`` when a change is
    decided only when the line runs (``cd "$DIR"``, ``cd -`` with no ``OLDPWD`` here) or
    past :data:`_MAX_DIRECTORIES`: relative paths are then held, after they meet every
    directory that is known."""
    found = _Directories()
    found.undecided = _follow_directories(walk, found)
    return found


def _follow_directories(walk: _Walk, out: list[str]) -> bool:
    """Fill ``out`` as :func:`_working_directories` says; True when a change was undecided."""
    possible: set[str] = {""}
    undecided = False

    def done() -> bool:
        out[:] = sorted(possible - {""})
        return undecided

    if {"CDPATH", "cdpath"} & walk.arrays:
        return True
    cdpath = [
        part
        for name in ("CDPATH", "cdpath")  # zsh's cdpath array is tied to CDPATH
        for value in walk.values.get(name, ())
        for part in value.split(":")
        if part
    ]
    if any("$" in part or _EXPANDING & set(part) for part in cdpath):
        return True
    for argv, at in zip(walk.raw, walk.raw_at, strict=True):
        # A cd in text a shell runs that the walk does not follow (`eval cd /x`,
        # `time sh -c 'cd /x; ...'`): its reads are read here, so where it goes is unknown.
        if any(_program(word) in ("cd", "pushd", "popd") for word in _shell_text_words(argv)):
            undecided = True
            continue
        moves, changes = _directory_changes(argv)
        for target in changes:
            if target == "-":
                given = walk.values.get("OLDPWD", ()) if walk.sure_of("OLDPWD", at) else ()
                targets = list(given) or ["-"]
            else:
                given_forms = _with_values(target, walk.values, walk.arrays)
                if given_forms is None:
                    undecided = True
                    continue
                targets = given_forms
                if len(targets) > 1 and "$" in target and not _unknown_value(target, walk, at):
                    targets = targets[1:]  # the line surely gives it a value: read that
            for place in targets:
                if (
                    place == "-"
                    or "$" in place
                    or _EXPANDING & set(place)
                    or place[:2]
                    in (
                        "~+",
                        "~-",
                    )
                ):
                    undecided = True
                    continue
                bases = ["", *cdpath] if moves and not place.startswith(("/", "~")) else [""]
                possible |= {
                    place
                    if place.startswith(("/", "~")) or not (here or base)
                    else f"{base or here}/{place}"
                    for here in possible
                    for base in bases
                }
            if len(possible) > _MAX_DIRECTORIES + 1:
                out[:] = []  # more places than the check follows: held, as before
                return True
    return done()


def _brace_expansions(word: str) -> list[str] | None:
    """``word`` with its brace expansions made as bash makes them (``{a,b}``, ``{1..3}``,
    ``{a..c}``), the word itself among them; None past :data:`_MAX_EXPANSIONS`."""
    done: list[str] = []
    work = [word]
    while work:
        text = work.pop()
        found = _first_brace(text)
        if found is None:
            done.append(text)
        else:
            start, end, alternatives = found
            work += [text[:start] + alternative + text[end + 1 :] for alternative in alternatives]
        if len(done) + len(work) > _MAX_EXPANSIONS:
            return None
    return [word, *done]


_SEQUENCE = re.compile(r"(-?\d+|[^\d.])\.\.(-?\d+|[^\d.])(?:\.\.(-?\d+))?", re.ASCII)


def _first_brace(text: str) -> tuple[int, int, list[str]] | None:
    """The first brace group bash expands in ``text``: its span and its alternatives. Read
    in one pass: a ``{`` that never closes is text, and the groups after it still expand."""
    open_groups: list[tuple[int, list[int]]] = []
    groups: list[tuple[int, int, list[int]]] = []
    for index, char in enumerate(text):
        if char == "{":
            open_groups.append((index, []))
        elif char == "}" and open_groups:
            start, commas = open_groups.pop()
            groups.append((start, index, commas))
        elif char == "," and open_groups:
            open_groups[-1][1].append(index)
    for start, end, commas in sorted(groups):
        if start and text[start - 1] == "$":
            continue  # ${...} is a parameter, not a brace expansion
        if commas:
            bounds = [start, *commas, end]
            return start, end, [text[a + 1 : b] for a, b in itertools.pairwise(bounds)]
        sequence = _sequence(text[start + 1 : end])
        if sequence is not None:
            return start, end, sequence
    return None


def _ascii_digits(text: str) -> bool:
    """Whether ``text`` is ASCII digits only: ``'²'.isdigit()`` is True, and ``int`` refuses it."""
    return text.isascii() and text.isdigit()


def _sequence(body: str) -> list[str] | None:
    """A ``{x..y[..step]}`` body's members, at most :data:`_MAX_EXPANSIONS` + 1."""
    match = _SEQUENCE.fullmatch(body)
    if match is None:
        return None
    first, last, step_text = match.groups()
    if max(len(first), len(last), len(step_text or "")) > 18:
        return [""] * (_MAX_EXPANSIONS + 1)  # bash would make more than the check follows
    step = abs(int(step_text)) if step_text else 1
    step = step or 1
    numeric = _ascii_digits(first.lstrip("-")) and _ascii_digits(last.lstrip("-"))
    if not numeric and (
        len(first) != 1 or len(last) != 1 or _ascii_digits(first) or _ascii_digits(last)
    ):
        return None
    low, high = (int(first), int(last)) if numeric else (ord(first), ord(last))
    span = range(low, high + 1, step) if low <= high else range(low, high - 1, -step)
    return [str(n) if numeric else chr(n) for n in itertools.islice(span, _MAX_EXPANSIONS + 1)]


# Whether a glob the shell expands can name a path a ``read_deny`` glob matches: the two
# patterns' languages intersect. The shell's ``*``, ``?`` and ``[...]`` never match ``/``, nor
# a leading ``.`` of a name unless the pattern writes the dot itself (bash, zsh, dash and sh
# on this box: ``*.env`` does not list ``.env``); a deny glob's ``*`` crosses ``/`` as
# :mod:`fnmatch`'s does. Read with a product of the two patterns: states are pairs of
# positions, so the cost is the product of their lengths.

_MAX_CODE = 0x10FFFF
_Chars = tuple[tuple[int, int], ...]
_EVERY: _Chars = ((0, _MAX_CODE),)


@dataclass(frozen=True)
class _GlobToken:
    """``*`` (``star``), or one character from ``chars``."""

    star: bool
    chars: _Chars = ()
    slash: bool = False  # a literal ``/``


def _without(chars: _Chars, *points: str) -> _Chars:
    """``chars`` less each of ``points``."""
    out = list(chars)
    for point in points:
        code = ord(point)
        out = [
            piece
            for low, high in out
            for piece in ((low, min(high, code - 1)), (max(low, code + 1), high))
            if piece[0] <= piece[1]
        ]
    return tuple(out)


def _meet(left: _Chars, right: _Chars) -> _Chars:
    return tuple(
        (max(a, c), min(b, d)) for a, b in left for c, d in right if max(a, c) <= min(b, d)
    )


@functools.lru_cache(maxsize=2048)
def _deny_tokens(glob: str) -> tuple[_GlobToken, ...]:
    """A deny glob's tokens (:func:`_glob_tokens`), kept (1.3.5): a policy's globs, their
    cuts and parts are few and read for every word."""
    return tuple(_glob_tokens(glob, shell_syntax=False))


def _glob_tokens(pattern: str, *, shell_syntax: bool) -> list[_GlobToken]:
    """``pattern`` as tokens; ``shell_syntax`` reads ``[^...]`` as negated and keeps ``/`` out of
    every wildcard, as a shell's file name expansion does."""
    tokens: list[_GlobToken] = []
    index = 0
    wild = _without(_EVERY, "/") if shell_syntax else _EVERY
    last_close = pattern.rfind("]")  # a `[` with no `]` after it is a character
    while index < len(pattern):
        char = pattern[index]
        if char == "*":
            if not (tokens and tokens[-1].star):
                tokens.append(_GlobToken(True, wild))
            index += 1
        elif char == "?":
            tokens.append(_GlobToken(False, wild))
            index += 1
        elif (
            char == "["
            and index + 1 < last_close
            and (bracket := _bracket(pattern, index, shell_syntax=shell_syntax)) is not None
        ):
            chars, index = bracket
            tokens.append(_GlobToken(False, _meet(chars, wild)))
        else:
            tokens.append(_GlobToken(False, ((ord(char), ord(char)),), slash=char == "/"))
            index += 1
    return tokens


def _bracket(pattern: str, start: int, *, shell_syntax: bool) -> tuple[_Chars, int] | None:
    """The characters ``[...]`` at ``start`` matches, and the index after it; None when it
    does not close (then ``[`` is a character). A class (``[:alpha:]``), an equivalence
    class or a collating symbol is read as any character, which is never less than it
    matches; (1.3.3) under ``!`` / ``^`` it then leaves nothing out, where reading it as
    every character had left nothing in (``[![:punct:]]`` matches ``h``). A word whose
    brackets the shell reads differently from the text the scanner hands over (a quoted
    member, ``[v\\]]``) never reaches here: :meth:`_Line._end_word` refuses it."""
    index = start + 1
    negated = index < len(pattern) and (
        pattern[index] == "!" or (shell_syntax and pattern[index] == "^")
    )
    index += negated
    first = index
    ranges: list[tuple[int, int]] = []
    classes = False
    while index < len(pattern) and (pattern[index] != "]" or index == first):
        if pattern.startswith(("[:", "[=", "[."), index):
            close = pattern.find(pattern[index + 1] + "]", index + 2)
            if close != -1:
                ranges.append((0, _MAX_CODE))
                classes = True
                index = close + 2
                continue
        low = ord(pattern[index])
        if index + 2 < len(pattern) and pattern[index + 1] == "-" and pattern[index + 2] != "]":
            high = ord(pattern[index + 2])
            if low <= high:
                ranges.append((low, high))
            index += 3
        else:
            ranges.append((low, low))
            index += 1
    if index >= len(pattern):
        return None
    if not negated:
        return tuple(ranges), index + 1
    if classes and shell_syntax:
        return _EVERY, index + 1
    out: _Chars = _EVERY
    for low, high in ranges:
        out = tuple(
            piece
            for a, b in out
            for piece in ((a, min(b, low - 1)), (max(a, high + 1), b))
            if piece[0] <= piece[1]
        )
    return out, index + 1


@functools.lru_cache(maxsize=16)
def _name_parts(
    deny: tuple[str, ...], allow: tuple[str, ...]
) -> tuple[tuple[str, tuple[str, ...]], ...]:
    """The globs of ``deny`` a find name is read against (1.3.5,
    :meth:`ShellCommandPolicy._name_written`), each with its parts a name may meet,
    case-folded: its last part and each directory that starts with a dot, none that starts
    with a wildcard; an absolute glob, one under a home, one with no such part and one an
    ``allow`` glob holds whole are left out. Worked out once per policy, not per name."""
    found: list[tuple[str, tuple[str, ...]]] = []
    for glob in deny:
        if glob.startswith(("/", "~")):
            continue
        *directories, last = glob.split("/")
        parts = [last, *(part for part in directories if part.startswith("."))]
        parts = [part.casefold() for part in parts if part[:1] not in ("*", "?", "[")]
        if not parts or any(_glob_within(glob, allowed) for allowed in allow):
            continue
        found.append((glob, tuple(dict.fromkeys(parts))))
    return tuple(found)


def _globs_meet(shell_glob: str, deny_glob: str, *, dots: bool = False) -> bool:
    """Whether some path matches both ``shell_glob`` (expanded by a shell) and
    ``deny_glob`` (an :mod:`fnmatch` glob). ``dots``: the shell's wildcards match a leading
    dot (bash's ``dotglob``, a ``GLOBIGNORE``, zsh's ``GLOB_DOTS``)."""
    word = _glob_tokens(shell_glob, shell_syntax=True)
    deny = _deny_tokens(deny_glob)
    # Whether each word token's name starts with a wildcard: then its first character is
    # never a dot.
    led: list[bool] = []
    leading = True
    for position, token in enumerate(word):
        if position == 0 or word[position - 1].slash:
            literal = len(token.chars) == 1 and token.chars[0][0] == token.chars[0][1]
            leading = token.star or not literal
        led.append(leading)
    seen: set[tuple[int, int, bool]] = set()
    stack = [(0, 0, True)]
    while stack:
        state = stack.pop()
        if state in seen:
            continue
        seen.add(state)
        i, j, fresh = state
        if i == len(deny) and j == len(word):
            return True
        if i < len(deny) and deny[i].star:
            stack.append((i + 1, j, fresh))
        if j < len(word) and word[j].star:
            stack.append((i, j + 1, fresh))
        if i < len(deny) and j < len(word):
            chars = _meet(deny[i].chars, word[j].chars)
            if fresh and led[j] and not dots:
                chars = _without(chars, ".")
            if chars:
                stack.append(
                    (i if deny[i].star else i + 1, j if word[j].star else j + 1, word[j].slash)
                )
    return False


def _holding_directories(read_deny: Iterable[str]) -> tuple[str, ...]:
    """The directories that hold a ``read_deny`` path, lower-cased: each literal leading part
    of an entry (``.claude`` of ``.claude/settings.json``, ``.config`` and ``.config/gh`` of
    ``.config/gh/hosts.yml``, ``/etc`` of ``/etc/shadow``). A reader given one (``rg key
    ~/.claude``) reads the file below it. A part after a wildcard is not one: ``/proc/*`` would
    name ``/proc/cpuinfo`` too."""
    holders: dict[str, None] = {}
    for glob in read_deny:
        parts = glob.casefold().removeprefix("*/").split("/")
        for count in range(1, len(parts)):
            prefix = "/".join(parts[:count])
            if _EXPANDING & set(prefix):
                break
            if prefix not in ("", "~"):
                holders[prefix] = None
    return tuple(holders)


#: A pattern that matches nothing.
_NOTHING = re.compile(r"(?!)")


def _one_pattern(globs: Iterable[str]) -> re.Pattern[str]:
    """The :mod:`fnmatch` ``globs`` as one pattern, matched in one call (case as given)."""
    parts = [f"(?:{fnmatch.translate(glob)})" for glob in globs]
    return re.compile("|".join(parts)) if parts else _NOTHING


def _open_ended(shell_glob: str) -> bool:
    """Whether ``shell_glob`` ends in a ``*`` (``docs/*``, ``src/foo*``, ``config/*.e*``):
    any name could end in a suffix-only entry's text there (``docs/x.env``), and refusing
    every ``cat docs/*`` would refuse ordinary work. :func:`_suffix_meets` reads it."""
    return shell_glob.endswith("*") and not shell_glob.endswith("\\*")


def _suffix_meets(shell_glob: str, deny_glob: str, dots: bool) -> bool:
    """Whether an open-ended ``shell_glob`` meets a suffix-only ``deny_glob`` (``*.env``)
    with its trailing ``*`` making less than the whole suffix: ``config/*.e*`` can end in
    ``.e`` + ``nv`` and meets ``*.env``; ``docs/*``, ``src/foo*`` and ``-*25519*`` cannot
    unless the ``*`` makes all of ``.env``, and do not."""
    head = shell_glob.rstrip("*")
    tail = len(deny_glob.rpartition("*")[2])
    return any(_globs_meet(head + "?" * count, deny_glob, dots=dots) for count in range(tail))


def _names_by_suffix(glob: str) -> bool:
    """Whether ``glob``'s last component is ``*`` and a fixed suffix (``*.pem``)."""
    name = glob.rpartition("/")[2]
    return len(name) > 1 and name[0] == "*" and not _EXPANDING & set(name[1:])


def _glob_within(shell_glob: str, allow_glob: str) -> bool:
    """Whether every path ``shell_glob`` expands to matches ``allow_glob``: its directory is
    written out and matches, and its name ends in the text the allow glob's last ``*`` is
    followed by (``~/.ssh/*.pub`` within ``*/.ssh/*.pub``)."""
    directory, slash, name = shell_glob.rpartition("/")
    if _EXPANDING & set(directory):
        return False
    _, star, tail = allow_glob.rpartition("*")
    if not star or "/" in tail or _EXPANDING & set(tail) or not name.endswith(tail):
        return False
    if _EXPANDING & set(name[len(name) - len(tail) :]):
        return False
    return fnmatch.fnmatchcase(f"{directory}{slash}x{tail}", allow_glob)


# --------------------------------------------------------------- URLs in a command (0.21.0)

# ``curl -s http://169.254.169.254/latest/meta-data/instance-id`` was asked about, never
# refused: the endpoint policy reads a tool's url argument, not the words of a shell command.
# Every ``scheme://host`` in every word is now read for its host, and a network client's
# words for a bare host (curl and wget take ``169.254.169.254/latest``, nc and telnet
# ``host port``, socat ``TCP:host:port``, curl ``--resolve name:443:addr``), each judged by
# the address predicate ``SSRFEgressGuard`` uses (``_blocked_reason``, every encoding it
# decodes). A host name is not looked up: the cloud-metadata names and ``localhost`` are
# refused by name, any other name passes this check (the fetch tool's own SSRF guard
# resolves it).

#: Programs whose words name a host to connect to without a scheme.
_NETWORK_CLIENTS = frozenset(
    {"curl", "wget", "wget2", "http", "https", "xh", "xhs", "httpie", "aria2c", "curlie"}
    | {"nc", "ncat", "netcat", "telnet", "socat", "ztcp", "gnutls-cli", "websocat", "wscat"}
    | {"lynx", "w3m", "links", "elinks", "ftp", "lftp", "tftp", "grpcurl"}
)


def _client(word: str) -> str | None:
    """The network client ``word`` names: its file name, or that name before a ``.``
    suffix (Debian's ``nc.openbsd``, WSL's ``curl.exe``); None for any other word."""
    name = posixpath.basename(word)
    for form in (name, name.partition(".")[0]):
        if form in _NETWORK_CLIENTS:
            return form
    return None


#: Variables that point a network client at a configuration file, which may name the URL
#: (``CURL_HOME`` and ``HOME`` for ``.curlrc``, ``WGETRC``; 1.3.8: httpie's and xh's
#: ``config.json``, whose default options come before the line's words): set in the line,
#: the hosts it connects to are not known.
_CLIENT_CONFIG_VARIABLES = frozenset(
    {"CURL_HOME", "WGETRC", "XDG_CONFIG_HOME", "HOME", "HTTPIE_CONFIG_DIR", "XH_CONFIG_DIR"}
)
#: Options of those clients whose value is a number, so ``curl -m 0.5`` is not read as the
#: address 0.0.0.5 (``curl --help all`` 8.7, ``wget --help`` 1.24).
_NUMERIC_OPTIONS: dict[str, frozenset[str]] = {
    "curl": frozenset(
        _words(
            "-m --max-time --connect-timeout --expect100-timeout --happy-eyeballs-timeout-ms "
            "--keepalive-time --limit-rate --local-port --max-filesize --max-redirs "
            "--parallel-max -r --range --retry --retry-delay --retry-max-time -Y --speed-limit "
            "-y --speed-time -C --continue-at"
        )
    ),
    "wget": frozenset(
        _words(
            "-T --timeout --dns-timeout --connect-timeout --read-timeout -t --tries -w --wait "
            "--waitretry -Q --quota --limit-rate --cut-dirs --warc-max-size -l --level"
        )
    ),
}
#: (1.3.8) Options whose value is the request's body (``curl --help all`` 8.9, ``wget --help``
#: 1.25): a ``NAME=value`` there is a form field (``-d 'email=root@localhost'``), read as data
#: as 1.3.5 read every such word, never whole as a URL. Their other words are read as before.
#: curl's ``-e`` / ``--referer`` is a header it sends, and it connects nowhere for it.
_DATA_OPTIONS: dict[str, frozenset[str]] = {
    "curl": frozenset(
        _words(
            "-d --data --data-ascii --data-binary --data-raw --data-urlencode -F --form "
            "--form-string --json -e --referer"
        )
    ),
    "wget": frozenset(_words("--post-data --body-data")),
}
#: (1.3.8) curl's short options that take no value (``curl --help all`` 8.9): in a cluster
#: after only these, a data letter's value is data and a flag's tail is no value at all.
_CURL_FLAG_LETTERS = frozenset("aqfGgI0ik46jlLMn:NZ#pJORSs231BvV")
#: (1.3.8) curl's and wget's options whose value makes the client connect somewhere, or
#: sets a proxy, a resolver or an address. curl (``curl --help all`` 8.9.1): ``-x`` /
#: ``--proxy``, ``--preproxy``, ``--proxy1.0`` and the ``--socks4`` / ``--socks4a`` /
#: ``--socks5`` / ``--socks5-hostname`` proxies, ``--noproxy`` (the hosts it reaches without
#: one), ``--connect-to``, ``--resolve``, ``--doh-url``, ``--dns-servers``,
#: ``--dns-interface``, ``--dns-ipv4-addr``, ``--dns-ipv6-addr``, ``--url``, ``--interface``,
#: ``-P`` / ``--ftp-port`` (the address the server connects back to),
#: ``--haproxy-clientip``, ``--ipfs-gateway``, ``--unix-socket``,
#: ``--abstract-unix-socket``, ``--request-target`` (the target a proxy is asked for),
#: ``--alt-svc`` (a cache that sends it to other hosts) and ``-K`` / ``--config`` (its
#: options from a file). wget (``wget --help`` and wget(1), GNU Wget 1.25): ``-e`` /
#: ``--execute`` (a wgetrc command: ``http_proxy``, ``bind_address`` ...),
#: ``--bind-address``, ``--bind-dns-address`` and ``--dns-servers`` (wget(1), built with
#: c-ares), ``-B`` / ``--base``, ``-D`` / ``--domains`` (the hosts a recursion may reach),
#: ``-i`` / ``--input-file``, ``--input-metalink`` (wget(1), built with metalink) and
#: ``--config``. Each takes a value. Their values and the positional words keep every
#: host reading; the value of any other option the client knows names no host it connects
#: to, and is read as 1.3.5 read it (:func:`_plain_words`).
_CONNECTING_OPTIONS: dict[str, frozenset[str]] = {
    "curl": frozenset(
        _words(
            "-x --proxy --preproxy --proxy1.0 --socks4 --socks4a --socks5 --socks5-hostname "
            "--noproxy --connect-to --resolve --doh-url --dns-servers --dns-interface "
            "--dns-ipv4-addr --dns-ipv6-addr --url --interface -P --ftp-port "
            "--haproxy-clientip --ipfs-gateway --unix-socket --abstract-unix-socket "
            "--request-target --alt-svc -K --config"
        )
    ),
    "wget": frozenset(
        _words(
            "-e --execute --bind-address --bind-dns-address --dns-servers -B --base -D "
            "--domains -i --input-file --input-metalink --config"
        )
    ),
}
#: (1.3.8) httpie's options (its argparse table, httpie 3.2.4 ``http --help``) and xh's
#: (xh(1) and ``src/cli.rs``, xh 0.26.3), each to whether it takes the next word as its
#: value. Both read ``[OPTIONS] [METHOD] URL [REQUEST_ITEM ...]``: only the URL is a host,
#: and a request item (``name=value``, ``name==value``, ``name:=json``, ``name@file``,
#: ``Header:value``) is read as data, as 1.3.5 read it. Every ``--OPTION`` has a value-less
#: ``--no-OPTION``. xh also answers to ``http`` / ``https``, so those names read both tables.
_HTTPIE_OPTIONS: dict[str, bool] = dict.fromkeys(
    _words(
        "--auth --auth-type --boundary --cert --cert-key --cert-key-pass --ciphers "
        "--default-scheme --format-options --history-print --max-headers --max-redirects "
        "--output --pretty --print --proxy --raw --response-charset --response-mime --session "
        "--session-read-only --ssl --style --timeout --verify -A -P -a -o -p -s"
    ),
    True,
) | dict.fromkeys(
    _words(
        "--all --body --check-status --chunked --compress --continue --debug --download "
        "--follow --form --headers --help --ignore-netrc --ignore-stdin --json --manual --meta "
        "--multipart --no-sorted --no-unsorted --offline --path-as-is --quiet --sorted --stream "
        "--traceback --unsorted --verbose --version -F -I -S -b -c -d -f -h -j -m -q -v -x"
    ),
    False,
)
_XH_OPTIONS: dict[str, bool] = dict.fromkeys(
    _words(
        "--raw --pretty --format-options --style --response-charset --response-mime --print "
        "--history-print --output --session --session-read-only --auth-type --auth --bearer "
        "--max-redirects --timeout --proxy --verify --cert --cert-key --ssl --default-scheme "
        "--http-version --resolve --interface --unix-socket --generate --unstable-m-sig-id "
        "--unstable-m-sig-key --unstable-m-sig-alg --unstable-m-sig-comp -s -p -P -o -A -a"
    ),
    True,
) | dict.fromkeys(
    _words(
        "--json --form --multipart --headers --body --meta --verbose --debug --all --quiet "
        "--stream --compress --download --continue --ignore-netrc --offline --check-status "
        "--follow --native-tls --https --ipv4 --ipv6 --ignore-stdin --curl --curl-long --help "
        "--version -j -f -h -b -m -v -q -S -x -d -c -F -4 -6 -I -V"
    ),
    False,
)
_REQUEST_ITEM_CLIENTS: dict[str, dict[str, bool]] = {
    "http": _HTTPIE_OPTIONS | _XH_OPTIONS,
    "https": _HTTPIE_OPTIONS | _XH_OPTIONS,
    "xh": _XH_OPTIONS,
    "xhs": _XH_OPTIONS,
}
#: (1.3.8) httpie's and xh's options whose value sets where the client connects. httpie
#: 3.2.4's argparse parser (``httpie/cli/definition.py``): ``--proxy`` (PROTOCOL:PROXY_URL)
#: and ``--default-scheme``, which ``_process_url`` (``httpie/cli/argparser.py``) puts
#: before a URL with no scheme, so ``--default-scheme 'http://10.0.0.5#' example.com`` sends
#: to 10.0.0.5. xh 0.26.3 (xh(1) and ``src/cli.rs``): ``--proxy``, ``--default-scheme``
#: (``construct_url`` reads it the same way), ``--resolve`` (HOST:ADDRESS), ``--interface``
#: and ``--unix-socket``. Their values and the positional words keep every host reading;
#: the value of any other option the client knows is read as 1.3.5 read it.
_HTTPIE_CONNECTING = frozenset(_words("--proxy --default-scheme"))
_XH_CONNECTING = frozenset(_words("--proxy --default-scheme --resolve --interface --unix-socket"))
_REQUEST_CONNECTING: dict[str, frozenset[str]] = {
    "http": _HTTPIE_CONNECTING | _XH_CONNECTING,
    "https": _HTTPIE_CONNECTING | _XH_CONNECTING,
    "xh": _XH_CONNECTING,
    "xhs": _XH_CONNECTING,
}
#: httpie's long options, any unique prefix of which argparse reads as the option.
_HTTPIE_LONG = tuple(name for name in _HTTPIE_OPTIONS if name.startswith("--"))
#: A first positional httpie (``^[a-zA-Z]+$``, which allows a final newline) or xh (ASCII
#: letters) may read as the method, so the URL is the word after it.
_METHOD_SHAPED = re.compile(r"[A-Za-z]+\n?")
#: Where a URL's authority ends. Every ``://`` starts one, whatever comes before it, so the
#: scan is one pass.
_AUTHORITY_END = re.compile(r"[/?#\s]")
#: bash's network redirections: ``< /dev/tcp/HOST/PORT`` opens a connection.
_BASH_NET = re.compile(r"/dev/(?:tcp|udp)/([^/]+)/", re.IGNORECASE)
#: Full stops IDNA maps to ``.`` (ideographic, fullwidth, halfwidth): one table with
#: ``SafeURL`` and ``EndpointPolicy`` (``_url_host.DOTS``, 1.2.0).
_DOTS = DOTS
_UNREADABLE_HOST = "unreadable"
_HOST_LABELS: dict[SSRFEgressVerdict, str] = {
    SSRFEgressVerdict.DENY_METADATA: "cloud-metadata",
    SSRFEgressVerdict.DENY_LOOPBACK: "loopback",
    SSRFEgressVerdict.DENY_LINK_LOCAL: "link-local",
    SSRFEgressVerdict.DENY_UNSPECIFIED: "unspecified",
    SSRFEgressVerdict.DENY_IPV6_INTERNAL: "internal IPv6",
    SSRFEgressVerdict.DENY_PRIVATE: "private",
    SSRFEgressVerdict.DENY_SHARED_ADDRESS: "shared (carrier-grade NAT)",
    SSRFEgressVerdict.DENY_MULTICAST: "multicast",
    SSRFEgressVerdict.DENY_RESERVED: "reserved",
}


#: The shell policy's rule for a URL whose host no reading can judge (1.3.8); core reads it
#: as unreadable input, which shadow mode never waives.
_URL_UNREAD = "url (unreadable host)"

#: A web scheme followed by one ``/`` or ``\\`` only (``http:/169.254.169.254``).
_ONE_SLASH = re.compile(r"(?:https?|wss?|ftps?):[/\\](?![/\\])", re.IGNORECASE)


def _all(needle: str, text: str) -> list[int]:
    """Every index ``needle`` starts at in ``text``, left to right, none overlapping."""
    found: list[int] = []
    at = text.find(needle)
    while at != -1:
        found.append(at)
        at = text.find(needle, at + len(needle))
    return found


def _url_hosts(word: str) -> list[str]:
    """The host after each ``://`` in ``word`` (any scheme): the authority up to ``/``, ``?``,
    ``#`` or whitespace, after its ``@``, less its port. An authority with a ``\\``
    (``http://169.254.169.254\\@example.com/``, read two ways) or two ``@`` is
    :data:`_UNREADABLE_HOST`. A web scheme's host is also read as a WHATWG client reads it
    (:func:`_whatwg_hosts`)."""
    hosts: list[str] = []
    if "\t" in word or "\n" in word or "\r" in word:
        # (1.3.8) WHATWG and urlsplit drop every tab and newline: `http://l\tocalhost/` is
        # localhost to them, so the word is read without them too
        hosts += _url_hosts(word.translate(_URL_TAB_NEWLINE))
    starts = [at + 3 for at in _all("://", word)]
    # `http:/host` and `http:\\host`: curl, and git through it, take a web URL with one slash
    starts += [match.end() for match in _ONE_SLASH.finditer(word)]
    for start in sorted(starts):
        while start < len(word) and word[start] in "/\\":
            start += 1  # curl takes `http:///host`: an empty authority is skipped
        # (1.3.8) found up to a backslash too, so each authority is read once: one that
        # reaches a backslash is the unreadable kind below (`http:\\a` repeated was
        # quadratic)
        end_match = _AUTHORITY_OR_BACKSLASH.search(word, start)
        end = end_match.start() if end_match else len(word)
        authority = word[start:end]
        if not authority and not _ends_in_file(word, start - 1):
            hosts.append(_UNREADABLE_HOST)  # `http://` with no host: curl reads it two ways
            continue
        if word[end : end + 1] == "\\" or authority.count("@") > 1:
            # read two ways: `http://169.254.169.254\\@example.com/`, and with two `@`
            # one parser takes the host after the first, another after the last
            hosts.append(_UNREADABLE_HOST)
            continue
        hosts += _authority_hosts(authority)
    return hosts + _whatwg_hosts(word)


def _authority_hosts(authority: str) -> list[str]:
    """The host of one URL authority: after its last ``@``, less its port; a bracketed one
    whose brackets parsers read differently is :data:`_UNREADABLE_HOST`."""
    # (1.3.8) wget ends a host at `;` too (an ftp URL's `;type=i`): read up to it as well
    cut = _authority_hosts(authority.partition(";")[0]) if ";" in authority else []
    hostport = authority.rpartition("@")[2]
    if hostport.startswith("[") and "$" not in hostport and _bracket_problem(hostport):
        return [_UNREADABLE_HOST, *cut]  # (1.3.8) `http://[]127.0.0.1/`, `[2606:4700::]0`
    if hostport.startswith("["):
        return [hostport[: hostport.find("]") + 1] if "]" in hostport else hostport, *cut]
    host, colon, port = hostport.rpartition(":")
    return [
        host if colon and (port.isdigit() or not port) else hostport,
        *_bracketed_address(hostport),
        *cut,
    ]


#: Where curl's reading of an authority ends, or where a ``\\`` makes it unreadable.
_AUTHORITY_OR_BACKSLASH = re.compile(r"[/?#\s\\]")
#: A special scheme (WHATWG's ``http``, ``https``, ``ws``, ``wss``, ``ftp``) that starts a
#: URL, and the run of ``/`` and ``\\`` after it, none included (1.3.8).
_WHATWG_SCHEME = re.compile(r"(?<![A-Za-z0-9+.\-])(?:https?|wss?|ftp):[/\\]*", re.IGNORECASE)
#: Where a WHATWG client ends a special URL's authority (whitespace is not one of them).
_WHATWG_AUTHORITY_END = re.compile(r"[/\\?#]")
#: What may stand before a URL a program is handed whole: the word's start, an option's
#: ``=``, or a quote or bracket in code (``fetch('http:...')``).
_URL_OPENERS = frozenset("='\"`([{<,;")
_WHITESPACE = re.compile(r"\s")
#: C0 controls and the space: what a WHATWG parser trims from either end of a URL.
_C0_OR_SPACE = "".join(chr(code) for code in range(0x21))


def _whatwg_hosts(word: str) -> list[str]:
    """The host a WHATWG client (Node's ``fetch`` and ``URL``, Deno, a browser) reads after
    each special scheme in ``word`` (1.3.8): after any run of ``/`` and ``\\``, none
    included (``http:169.254.169.254/``, ``HTTP:/\\169.254.169.254/``), up to ``/``, ``\\``,
    ``?`` or ``#``, after its last ``@``, less its port. For a URL the word holds whole, or
    after an opener (``fetch('``), whitespace does not end the authority either: in
    ``http://a\u00a0@169.254.169.254/`` the host is 169.254.169.254, the rest userinfo. A
    host holding whitespace is no host (a WHATWG parser refuses it), and only a host-shaped
    one counts (:func:`_shaped`), so ``HTTP:200`` in a log pattern is not read as an
    address. Each authority is read up to the next scheme at most, so the scan is linear."""
    matches = list(_WHATWG_SCHEME.finditer(word))
    if not matches:
        return []
    lead = len(word) - len(word.lstrip(_C0_OR_SPACE))
    hosts: list[str] = []
    for index, match in enumerate(matches):
        start = match.end()
        stop = matches[index + 1].start() if index + 1 < len(matches) else len(word)
        end_match = _WHATWG_AUTHORITY_END.search(word, start, stop)
        end = end_match.start() if end_match else stop
        authority = word[start:end]
        handed = match.start() == lead or word[match.start() - 1] in _URL_OPENERS
        if not handed:
            authority = _WHITESPACE.split(authority, maxsplit=1)[0]
        hostport = authority.rpartition("@")[2].strip(_C0_OR_SPACE)
        if not hostport or any(char.isspace() for char in hostport):
            continue  # no host, or one a WHATWG parser refuses
        if handed and "$" in _host_name(hostport):
            # (1.3.8) `http:$H`, `http:${H}/`, `http:x@$H`: a URL handed whole whose host
            # the shell decides, held as `http://$H` is
            hosts.append(hostport)
            continue
        port = _ascii_digits(hostport.rpartition(":")[2]) and ":" in hostport
        hosts += [
            host
            for host in _authority_hosts(hostport)
            if host == _UNREADABLE_HOST
            or host.startswith("[")
            or _shaped(host, port=port, pathed=end_match is not None)
        ]
    return hosts


def _ends_in_file(word: str, end: int) -> bool:
    """Whether ``word[:end]``, less its trailing ``/``, ``:`` and ``\\``, ends in ``file``
    (any case), read backward from ``end`` so each URL's check reads its own run only."""
    at = max(0, end)
    while at > 0 and word[at - 1] in "/:\\":
        at -= 1
    return word[max(0, at - 4) : at].lower() == "file"


def _bracket_problem(host_port: str, *, bare: bool = False) -> bool:
    """Whether ``host_port`` (a URL's host and port, starting with ``[``) is not one IPv6
    literal and its port (1.3.8): empty brackets before more text (``[]127.0.0.1``), or
    text after them that is no ``:port`` (``[2606:4700::]0``). ``urlsplit`` reads the
    bracketed text alone and drops the rest; curl and WHATWG refuse both. Outside a URL
    (``bare``, a word a client may read as one) ``[]`` alone stays data, as before."""
    close = host_port.find("]")
    if close < 0:
        return False  # read as written, as before: no reading of it is an address
    after = host_port[close + 1 :]
    if close == 1 and not after:
        return not bare
    return close == 1 or bool(after) and not (after[0] == ":" and _ascii_digits(after[1:] or "0"))


def _bracketed_address(host_port: str) -> list[str]:
    """The IPv6 address ``urlsplit`` reads in a host that holds a bracket after other text
    (1.3.8): ``x[::1]`` is ``::1`` to it, the text before the bracket dropped. Only a
    bracketed address counts, so a pattern (``www[.]``) is not read as a host."""
    if "$" in host_port or "[" not in host_port:
        return []
    inner = host_port.partition("[")[2].partition("]")[0]
    try:
        ipaddress.IPv6Address(inner.split("%", 1)[0])
    except ValueError:
        return []
    return [f"[{inner}]"]


#: URL schemes a network client takes with or without slashes (``http:169.254.169.254``,
#: ``http:/x``, ``http:\\x``): after one of these, every leading ``/`` and ``\`` is dropped.
_CLIENT_SCHEME = re.compile(
    r"^(?:https?|wss?|ftps?|gopher|dict|ldaps?|tftp|telnet|smb|smbs|rtsp|mqtt|imaps?|pop3s?"
    r"|smtps?|scp|sftp|file|socks4a?|socks5h?):",
    re.IGNORECASE,
)


def _bare_hosts(word: str, *, data: bool = False) -> list[str]:
    """What a network client may read as a host in ``word`` with no ``://``: ``host``,
    ``host:port``, ``host/path``, ``user@host``, ``[v6]``, ``//host``, a scheme with any
    number of slashes or backslashes (``http:/host``, ``http:host``), a proxy setting's
    value (``http_proxy=host:3128``; any other ``NAME=value`` is data), each part of a colon
    list (``TCP:host:port``, ``name:443:addr``), each entry of a comma list (curl's
    ``--resolve name:443:addr,addr`` and ``--dns-servers``), and the address after a
    ``host:port:`` (``--resolve name:443:::1``, ``--connect-to``). Only a host-shaped part
    counts: dotted, IPv6, a metadata name or ``localhost``, ``0``, or a number that is an
    address (``2852039166``, ``0x``, one with a port or a path), so a plain number
    (``--retry 5``, a port) is not read as one.

    ``data`` (1.3.8): the value of a :data:`_DATA_OPTIONS` option, where any ``NAME=value``
    but a proxy setting is a form field, as 1.3.5 read every such word. Otherwise a host
    the shell decides after a scheme or a ``@`` (``http:$H``, ``x@$H``) is returned as
    written, which the caller holds; a ``$`` in the port only (``-u me@corp.com:$TOKEN``)
    decides no host."""
    text = word.strip()
    if "=" in text:
        name, _, value = text.partition("=")
        setting = name.strip().lower().replace("_", "").replace("-", "")
        if setting.endswith("proxy") or (not data and setting in _HOST_SETTINGS):
            # wgetrc reads `http_proxy = host` too, and (1.3.8) `-e dns_servers=127.0.0.1`
            # as `--dns-servers=127.0.0.1`
            text = value.strip()
        elif data or (_URL_PART.search(name) is None and "@" not in value):
            # `-d ip=10.0.0.5` and `A=([0]=x)` are data; only a proxy setting names a host
            return []
        # (1.3.8) any other word is read whole, as curl reads it as a URL: the `=` of
        # `169.254.169.254/?a=b` is in its query, the one of `user=x@169.254.169.254/` in
        # its userinfo, and `TCP:host:port,opt=1` is a socat address
    if not text or any(char.isspace() for char in text) or "://" in text:
        return []
    unschemed = _CLIENT_SCHEME.sub("", text, count=1)
    schemed = len(unschemed) < len(text)
    text = unschemed.lstrip("/\\")
    found = _bare_reading(text.rpartition("@")[2])
    if not data and "$" in text:
        authority = _HOST_END.split(text, maxsplit=1)[0]
        host = authority.rpartition("@")[2]
        if (schemed or "@" in authority) and "$" in _host_name(host):
            found.append(host)  # (1.3.8) `x@$H`, `http:$H`: held
    curl_end = _CURL_AUTHORITY_END.search(text)
    curl_authority = text[: curl_end.start()] if curl_end else text
    if "\\" in curl_authority:
        # (1.3.8) curl ends an authority at `/`, `?` or `#` alone, so a backslash is part of
        # it: `http:u\@169.254.169.254/?a=@x` is 169.254.169.254 to curl, where the
        # readings here end the host at the backslash
        found += _bare_reading(curl_authority.rpartition("@")[2])
    cut = _HOST_END.search(text)
    if cut is not None and "@" in text[cut.start() :]:
        # (1.3.8) curl ends the authority at the first `/`, `?` or `#` and takes the host
        # after the last `@` before it: `169.254.169.254/latest/@example.com` is
        # 169.254.169.254 to it, the `@` in its path
        found += _bare_reading(text[: cut.start()].rpartition("@")[2] + text[cut.start() :])
    return found


#: Where a bare host ends: its path, query or fragment.
_HOST_END = re.compile(r"[/\\?#]")
#: Where curl ends an authority (1.3.8): a backslash is not one of them.
_CURL_AUTHORITY_END = re.compile(r"[/?#]")
#: wgetrc commands (``-e NAME=VALUE``, read without ``_`` and ``-``) whose value names a
#: host the client connects to or through, as their options do (1.3.8).
_HOST_SETTINGS = frozenset({"dnsservers", "bindaddress", "binddnsaddress"})


def _host_name(host_port: str) -> str:
    """``host_port`` less its port (1.3.8): up to a bracketed address's ``]``, else up to
    the first ``:``, so a ``$`` only in the port (``corp.com:$TOKEN``) decides no host."""
    if host_port.startswith("["):
        return host_port[: host_port.find("]") + 1] if "]" in host_port else host_port
    return host_port.partition(":")[0]


def _bare_reading(text: str) -> list[str]:
    """The hosts of one reading of a bare word (see :func:`_bare_hosts`), its userinfo
    dropped."""
    if text.startswith("["):
        head = _HOST_END.split(text, maxsplit=1)[0]
        if "$" not in head and _bracket_problem(head, bare=True):
            return [_UNREADABLE_HOST]  # (1.3.8) `[]127.0.0.1`, `[2606:4700::]0/`
        return [text[: text.find("]") + 1] if "]" in text else text]
    head = _HOST_END.split(text, maxsplit=1)[0]
    pathed = len(head) < len(text)
    out = _colon_parts(head, pathed=pathed)
    if ";" in head:
        # (1.3.8) wget ends a host at `;` (`169.254.169.254;type=i`): read up to it as well
        out += _colon_parts(head.partition(";")[0], pathed=pathed)
    if "," in head:
        # (1.3.8) a comma list: curl's `--resolve name:443:addr,addr` connects to the first
        # address, `--dns-servers` takes a list; each entry is read as a host of its own
        for entry in dict.fromkeys(head.split(",")):  # an entry repeated reads the same
            out += _colon_parts(entry, pathed=pathed)
            if entry.startswith("[") and "]" in entry:
                out.append(entry[: entry.find("]") + 1])
    return out


def _colon_parts(head: str, *, pathed: bool) -> list[str]:
    """Each host-shaped part of the colon list ``head``, the whole of it when it has more
    than two parts (an IPv6 address), and the address after a ``host:port:`` (1.3.8)."""
    parts = head.split(":")
    out = [head] if len(parts) > 2 else []
    spelled = _folded_parts(head, parts)
    for index in _marked_parts(head, parts, spelled):
        part = parts[index]
        port = index + 1 < len(parts) and _ascii_digits(parts[index + 1])
        if _shaped(part, port=port, pathed=pathed, fold=spelled[index] if spelled else None):
            out.append(part)
    if len(parts) > 3 and _ascii_digits(parts[1]):
        # (1.3.8) curl's `--resolve name:443:::1` and `--connect-to a:443:[::1]:80`: after
        # a host and a port, an address that holds colons of its own
        rest = head.split(":", 2)[2]
        out.append(rest[: rest.find("]") + 1] if rest.startswith("[") and "]" in rest else rest)
    return out


#: What every part :func:`_shaped` can find a host in holds, as written, folded or
#: percent-decoded: a dot, an ASCII digit (a number, ``0x``), a host name, or a ``%``.
_HOST_MARK = re.compile(
    "|".join([r"[.%0-9]", "localhost", *map(re.escape, sorted(_METADATA_HOSTNAMES))])
)


def _marked_parts(head: str, parts: list[str], spelled: list[str] | None) -> list[int]:
    """The index of each part of the colon list ``head`` that holds a mark of a host
    (:data:`_HOST_MARK`) as written, lower-cased or folded, in order (1.3.8). A part with
    none cannot be host-shaped, so a long list is not read part by part (``TCP:`` and
    ``\uff4c:`` repeated was thirty times slower). Every part is listed when a reading
    does not keep the colons in place."""
    marked: set[int] = set()
    for text in (head.lower(), None if spelled is None else ":".join(spelled)):
        if text is None:
            continue
        if text.count(":") != len(parts) - 1:
            return list(range(len(parts)))
        part = at = 0
        for match in _HOST_MARK.finditer(text):
            part += text.count(":", at, match.start())
            at = match.start()
            marked.add(part)
    return sorted(marked)


def _folded_parts(head: str, parts: list[str]) -> list[str] | None:
    """Each part of ``head`` folded as :func:`~._url_host.folded` folds a host (1.3.8), or
    None when ``head`` is ASCII (nothing to fold). The list is folded whole when no
    character folds to ``:``, so a long list costs one pass."""
    if head.isascii():
        return None
    whole = folded(head).split(":")
    return whole if len(whole) == len(parts) else [folded(part) for part in parts]


def _shaped(part: str, *, port: bool, pathed: bool, fold: str | None = None) -> bool:
    """Whether ``part`` is shaped like a host a client connects to (:func:`_host_shaped`)
    as written, percent-decoded or folded (1.3.8: ``l%6fcalhost`` and ``LOCALHOST\u3002``
    were not host-shaped as written). ``fold`` is ``part`` already folded, when known."""
    low = part.lower().rstrip(".")
    if _host_shaped(low, port=port, pathed=pathed):
        return True
    if not part.isascii():
        form = (fold if fold is not None else folded(part)).rstrip(".")
        if form != low and _host_shaped(form, port=port, pathed=pathed):
            return True
    if "%" in part:
        decoded = unquote(part)
        return any(
            _host_shaped(form, port=port, pathed=pathed)
            for form in (decoded.lower().rstrip("."), folded(decoded).rstrip("."))
        )
    return False


#: What a ``NAME=value`` word's name holds when the word is a URL or an address, not a
#: setting (``169.254.169.254/?a=b``, ``TCP:host:80,crlf=1``; never ``ip`` or ``[0]``).
_URL_PART = re.compile(r"[/\\?#:,@;]")


def _host_shaped(low: str, *, port: bool, pathed: bool) -> bool:
    """Whether ``low`` (one lower-cased spelling of a colon-list part) is shaped like a host
    a client connects to: a metadata name or ``localhost``, dotted, ``0x``, or a number
    that is an address (``2852039166``, ``0`` in any number of digits, one with a port or a
    path). (1.3.8) ``00`` and ``0000`` are 0.0.0.0 to inet_aton as ``0`` is, and so is each
    spelling that folds or decodes to one (``\uff10\uff10``, ``%30%30``)."""
    named = low in _METADATA_HOSTNAMES or low == "localhost" or low.endswith(".localhost")
    numbered = _ascii_digits(low) and (
        not low.lstrip("0") or port or pathed or len(low) > 8 or int(low) >= 1 << 24
    )
    return named or numbered or "." in low or low.startswith("0x")


def _globs_url(host: str) -> bool:
    """Whether curl's own URL globbing (``{a,b}``, ``[1-9]``) can change ``host``: a brace,
    or a bracket outside an IPv6 literal (``[::1]``). ``-g`` turns it off, which this does
    not read."""
    if set(host) & set("{}"):
        return True
    inner = host[1:-1] if host.startswith("[") and host.endswith("]") else host
    return bool(set(inner) & set("[]"))


#: The order findings rank in (1.3.8): of every kind a host's spellings name, the first
#: listed here is the one returned, so a line meets one verdict whatever order a set of
#: spellings is read in (an unreadable spelling, refused under ``internal_urls="ask"``
#: too, once lost to a loopback one under some hash seeds).
_FINDING_RANK: tuple[str, ...] = (
    _UNREADABLE_HOST,
    *dict.fromkeys(_HOST_LABELS.values()),
    "internal",
)
#: A C0 control or DEL: inside a host no client connects to the host as written (WHATWG
#: forbids one, curl refuses the URL), so the host cannot be read (1.3.8).
_CONTROL = re.compile(r"[\x00-\x1f\x7f]")
#: Where wget ends a host once it is percent-decoded, or an ftp host (1.3.8).
_DECODED_HOST_END = re.compile(r"[/\\?#;]")
#: A lone surrogate (a JSON ``"\ud800"``), which no client can encode.
_SURROGATE = re.compile("[\ud800-\udfff]")


def _host_finding(host: str, allowed: frozenset[str]) -> str | None:
    """The kind of internal address ``host`` names (``cloud-metadata``, ``loopback``,
    ``private``...), :data:`_UNREADABLE_HOST` when a form of it cannot be read (a NUL, a
    lone surrogate, a control character inside it), or None. Read as written, with C0
    controls and spaces trimmed at its ends (as a WHATWG parser trims a URL),
    percent-decoded and NFKC-folded (an IDNA client maps ``①⑥⑨`` to ``169``), in every
    spelling the URL deny checks read, with any trailing dots and an IPv6 zone dropped.
    Every form is judged and the findings ranked (:data:`_FINDING_RANK`). A form in
    ``allowed``, or whose address is, is admitted."""
    try:
        decoded = unquote(host)
        trimmed = host.strip(_C0_OR_SPACE)
        forms = {host, trimmed, decoded, unicodedata.normalize("NFKC", decoded).translate(_DOTS)}
        # (1.3.8) every spelling the URL deny checks read (`_url_host.host_spellings`:
        # case-folded, IDNA's ignored characters dropped, `local\u00adhost` is localhost)
        spellings = host_spellings(host.strip()) - forms
        # (1.3.8) wget decodes a host's `%2f`, `%3f` and `%23` and ends the host there, and
        # ends an ftp host at `;` (`;type=i`): each form and spelling read up to them too
        forms |= {_DECODED_HOST_END.split(form, maxsplit=1)[0] for form in forms}
        spellings |= {_DECODED_HOST_END.split(form, maxsplit=1)[0] for form in spellings}
        spellings -= forms
        if _CONTROL.search(trimmed) or any(
            "\x00" in form or _SURROGATE.search(form) is not None for form in (*forms, *spellings)
        ):
            # (1.2.1) a lone surrogate too, the literal reader no longer raising on one,
            # and before an IPv6 zone is dropped; (1.3.8) checked over every form first,
            # so a spelling that folds the NUL away is never judged in its place
            return _UNREADABLE_HOST
        kinds: set[str] = set()
        for form in sorted(forms):
            kinds |= _form_findings(form, allowed, _literal_ips)
        for form in sorted(spellings):
            kinds |= _form_findings(form, allowed, _spelling_ips)
    except (ValueError, UnicodeError):
        return _UNREADABLE_HOST
    return min(kinds, key=_FINDING_RANK.index) if kinds else None


def _spelling_ips(name: str) -> list[tuple[ipaddress.IPv4Address | ipaddress.IPv6Address, str]]:
    """The addresses one spelling of a host is read as (1.3.8): as :func:`_literal_ips`
    reads a host, less the spellings of the spelling, which the host's own forms read."""
    found = []
    literal = _decode_literal_ip(name)
    if literal is not None:
        found.append(literal)
    for reading in (whatwg_ipv4(name), decimal_ipv4(name)):
        if reading is not None:
            found.append((ipaddress.IPv4Address(reading), "spelling"))
    return found


def _form_findings(
    form: str,
    allowed: frozenset[str],
    read_ips: Callable[[str], list[tuple[ipaddress.IPv4Address | ipaddress.IPv6Address, str]]],
) -> set[str]:
    """Every kind of internal address one form of a host names (see :func:`_host_finding`)."""
    name = form.strip().lower().rstrip(".")
    if name.startswith("[") and name.endswith("]"):
        name = name[1:-1]
    if ":" in name:
        name = name.split("%", 1)[0]
    if not name or name in allowed:
        return set()
    if name in _METADATA_HOSTNAMES:
        return {"cloud-metadata"}
    if name == "localhost" or name.endswith(".localhost"):
        return {"loopback"}
    # (1.2.1) every reading a client may take: WHATWG's (`0x`) and the all-decimal one of
    # a leading zero (`010.0.0.1`) beside inet_aton's; each reading is judged unless the
    # address itself is allowed; a bracketed host no reading parses is unreadable
    literals = read_ips(name)
    if not literals:
        return {_UNREADABLE_HOST} if form.strip().startswith("[") else set()
    first_allowed = str(literals[0][0]) in allowed
    if not first_allowed and _CANONICAL_METADATA_IPS.intersection(_transition_candidates(name)):
        return {"cloud-metadata"}  # IPv4-mapped, 6to4, Teredo and NAT64 forms included
    kinds: set[str] = set()
    for address, _encoding in literals:
        if str(address) in allowed:
            continue
        blocked = _blocked_reason(address)
        if blocked is not None:
            kinds.add(_HOST_LABELS.get(blocked[0], "internal"))
    return kinds


#: Options with which a network client reads its URLs from a file or stdin the policy does
#: not see: curl's ``-K`` / ``--config``, wget's and aria2c's ``-i`` / ``--input-file``.
_URL_FILES = {
    "curl": ("-K", "--config"),
    "wget": ("-i", "--input-file", "--config"),
    "wget2": ("-i", "--input-file", "--config"),
    "aria2c": ("-i", "--input-file", "--conf-path"),
}
#: wgetrc commands (``wget -e input=FILE``) that read URLs or settings from a file.
_WGETRC_FILES = frozenset({"input", "config", "base"})
_HELD_HOST = "$"


#: Options whose value is a host for a program that is not otherwise a network client:
#: ``openssl s_client -connect host:port``.
_HOST_OPTIONS: dict[str, tuple[str, ...]] = {"openssl": ("-connect", "-proxy", "-host")}


def _host_words(
    argv: list[str],
    dollar: set[str],
    *,
    grammar: bool = False,
    globbed: AbstractSet[str] | None = None,
) -> list[str]:
    """Each host one command names: after each ``://``, and for a network client (named
    anywhere in the words, so ``command curl`` and ``/opt/x/bin/curl`` count) each bare host.
    :data:`_HELD_HOST` stands for one it reads from a file, or from a word that is wholly a
    value the shell decides (``curl $URL``; ``-H "Authorization: Bearer $TOKEN"`` is not).

    ``grammar`` (1.3.8): the client's words are read as it reads them, when no later word
    names a client: httpie's and xh's request items as data (see :func:`_request_line`),
    and the options of a program named ``curl``, ``wget``, ``http``, ``https``, ``xh`` or
    ``xhs`` (or with ``.exe``) that connect nowhere, with their values, as 1.3.5 read them
    (see :func:`_plain_words`); both read ``globbed``. Every other word after the client is
    read as 1.3.5 read it too, beside every later reading: a data option's value is none
    after curl's ``--``, where curl reads ``-d -x10.0.0.5:80`` as two URLs."""
    found: list[str] = []
    # A program the shell names only when it runs (`$C`, `/usr/bin/cur?`) may be a client.
    undecided = bool(_UNDECIDED_TARGET & set(argv[0]))
    client = (
        0
        if undecided
        else next((i for i, word in enumerate(argv) if _client(word) is not None), None)
    )
    for word in argv[1 : len(argv) if client is None else client]:
        found += _url_hosts(word)
    options = _HOST_OPTIONS.get(_program(argv[0]), ())
    for index, word in enumerate(argv[1:], start=1):
        name, eq, value = word.partition("=")
        if name in options:
            found += _bare_hosts(
                value if eq else (argv[index + 1] if index + 1 < len(argv) else "")
            )
    if _program(argv[0]) == "openssl" and "s_client" in argv:
        # `openssl s_client HOST:PORT` (OpenSSL 3): each word after it may be the host
        for word in argv[argv.index("s_client") + 1 :]:
            found += [] if word.startswith("-") else _bare_hosts(word)
    if client is None:
        return found
    program = _client(argv[client]) or posixpath.basename(argv[client])
    numeric = _NUMERIC_OPTIONS.get(program, frozenset())
    data_options = _DATA_OPTIONS.get(program, frozenset())
    url_files = _URL_FILES.get(program, ())
    skip_value = data_value = False
    words = argv[client + 1 :]
    grammar = grammar and all(_client(w) is None for w in words)
    request = _RequestLine(None, frozenset(), False)
    if grammar and program in _REQUEST_ITEM_CLIENTS:
        request = _request_line(words, program, globbed)
        if request.held:
            found.append(_HELD_HOST)  # an option httpie or xh does not know, before the URL
        if request.url is not None and _LOCALHOST_SHORTHAND.match(words[request.url]):
            found.append("localhost")  # `http :3000/x`
    named = posixpath.basename(argv[client]) in (program, f"{program}.exe")
    plain = _plain_words(words, program, globbed) if grammar and named else frozenset()
    number = False  # 1.3.5 read the word as a number option's value
    for index, word in enumerate(words):
        if index in plain:
            found += _plain_hosts(word, numeric, number=number)  # (1.3.8) as 1.3.5 read it
        else:
            found += _url_hosts(word) + _plain_hosts(word, numeric, number=number)
        number = not number and word in numeric
        if skip_value:
            skip_value = False
            continue
        data, data_value = data_value, False
        name = word.partition("=")[0] if word.startswith("--") else word[:2]
        if word.startswith("-") and name in url_files:
            found.append(_HELD_HOST)
        url_value = word.partition("=")[2] if "=" in word else "".join(words[index + 1 : index + 2])
        if word.startswith("--expand-") or (name == "--url" and url_value.startswith("@")):
            found.append(_HELD_HOST)  # curl builds the URL from --variable, or reads a file
        if name in _SOCKET_OPTIONS:
            # (1.3.8) curl's and xh's unix sockets are this machine (a Docker socket among
            # them): read as localhost
            found.append("localhost")
        if name == "--resolve" and program in _REQUEST_ITEM_CLIENTS and ":" in url_value:
            # (1.3.8) xh's `--resolve HOST:ADDR` takes everything after the first `:` as
            # the address, an unbracketed IPv6 one too (`example.com:fd00:ec2::254`)
            found.append(url_value.partition(":")[2])
        if name in ("-e", "--execute") and program in ("wget", "wget2"):
            command = (url_value if word.startswith("--") else word[2:] or url_value).partition("=")
            if command[0].strip().lower().replace("_", "") in _WGETRC_FILES:
                found.append(_HELD_HOST)
        if "$" in word and ("//" in word or ":\\" in word):
            found.append(_HELD_HOST)  # `http$S//host`: the shell writes part of the URL
        if word in dollar and word.startswith("$"):
            found.append(_HELD_HOST)  # the whole URL or host is a value: `curl $URL`
        bare: list[str] = []
        if data:
            bare = _bare_hosts(word, data=True)  # (1.3.8) `-d 'email=root@localhost'`
        elif word.startswith("--"):
            _, eq, value = word.partition("=")
            skip_value = not eq and name in numeric
            data_value = not eq and name in data_options
            if eq and name not in numeric:
                bare = _bare_hosts(value, data=name in data_options)
        elif word.startswith("-") and len(word) > 1:
            skip_value = len(word) == 2 and word in numeric
            data_value = _takes_data(word, program)
            if len(word) > 2 and word[:2] not in numeric:
                for at, tail in enumerate(_cluster_tails(word), start=2):  # `-sx10.0.0.5:3128`
                    bare += _bare_hosts(tail, data=_data_tail(word, at, program))
        else:
            bare = _bare_hosts(word, data=index in request.items)
        if index not in plain:
            found += bare
    return found


#: The options that point curl or xh at a unix socket rather than a host (1.3.8).
_SOCKET_OPTIONS = frozenset({"--unix-socket", "--abstract-unix-socket"})


def _takes_data(word: str, program: str) -> bool:
    """(1.3.8) Whether the short option word ``word`` ends in a :data:`_DATA_OPTIONS`
    letter that takes the next word as its value: ``-d``, or curl's ``-sd`` after only
    :data:`_CURL_FLAG_LETTERS`."""
    if word in _DATA_OPTIONS.get(program, ()):
        return True
    return (
        program == "curl"
        and len(word) > 2
        and f"-{word[-1]}" in _DATA_OPTIONS["curl"]
        and all(letter in _CURL_FLAG_LETTERS for letter in word[1:-1])
    )


def _data_tail(word: str, at: int, program: str) -> bool:
    """(1.3.8) Whether the tail ``word[at:]`` of a short-option cluster is read as data. curl
    reads the cluster's letters up to the first that is no flag
    (:data:`_CURL_FLAG_LETTERS`), which takes the rest as its value: a tail after only
    flags is more options, never a value, and any tail after a data letter is part of the
    data (``-sd'email=root@localhost'``). Any other tail keeps the reading a value has."""
    if program != "curl":
        return False
    for letter in word[1:at]:
        if letter not in _CURL_FLAG_LETTERS:
            return f"-{letter}" in _DATA_OPTIONS["curl"]
    return True


def _plain_words(
    words: list[str], program: str, globbed: AbstractSet[str] | None
) -> frozenset[int]:
    """(1.3.8) The indices of the words after curl, wget, httpie or xh (``program``) that
    are an option the client knows whose value connects it nowhere (``-H``, ``-u``,
    ``--header=``, httpie's ``-a``), or that value: each is read as 1.3.5 read it
    (:func:`_plain_hosts`), so ``-u 'svc=ops@localhost'`` names no host. A positional word
    and the value of a :data:`_CONNECTING_OPTIONS` or :data:`_REQUEST_CONNECTING` option keep
    every reading, and so does every word from the first the client may read otherwise on:
    one the shell decides (a ``$``, a backtick, a glob or brace in ``globbed``, or any such
    character when ``globbed`` is None), ``-`` or ``--``, an option the tables do not know
    (:func:`_option_reading`, :func:`_request_reading`), httpie's and xh's option value led
    by ``-`` (as :func:`_request_line` reads it), and for wget its first positional word
    (GNU getopt reads every later word as one under ``POSIXLY_CORRECT``, which the line
    need not show). curl, httpie and xh read options after their positional words."""
    request = program in _REQUEST_ITEM_CLIENTS
    if not request and program not in _CONNECTING_OPTIONS:
        return frozenset()
    plain: set[int] = set()
    value: bool | None = None  # the next word is a value: True one that connects nowhere
    for index, word in enumerate(words):
        decided = "$" in word or "`" in word
        if decided or (word in globbed if globbed is not None else not _EXPANDING.isdisjoint(word)):
            break
        if value is not None:
            if request and word.startswith("-"):
                break  # a value httpie or xh may refuse, or take for an option
            if value:
                plain.add(index)
            value = None
        elif word in ("-", "--") or not word.startswith("-"):
            if program == "wget" or word in ("-", "--"):
                break
        else:
            reading = (_request_reading if request else _option_reading)(word, program)
            if reading is None:
                break
            known, value = reading
            if known:
                plain.add(index)
    return frozenset(plain)


def _option_reading(word: str, program: str) -> tuple[bool, bool | None] | None:
    """(1.3.8) How curl or wget (``program``) reads the option word ``word``: whether it is
    an option that connects nowhere, read with any value it holds as 1.3.5 read it, and
    whether the next word is its value (True one that connects nowhere, False one that
    connects, None no value); None for an option the tables do not know. curl takes a long
    option only whole, with no ``=VALUE`` (both stop it with an error); wget, through
    getopt_long, takes ``--name=VALUE`` too, and a prefix the tables do not read. A short
    cluster ends at its first letter that takes a value, which takes the rest of the word,
    or the next word. wget's ``-n`` with no letter is not known: BusyBox's wget, which
    answers to the same name, takes its value only from the same word."""
    connecting = _CONNECTING_OPTIONS[program]
    curl = program == "curl"
    if word.startswith("--"):
        name, eq, _ = word.partition("=")
        long = name[2:]
        if curl and eq:
            return None
        if name in connecting:
            return False, None if eq else False
        if curl and long in _CURL_LONG_VALUES:
            return True, True
        if curl:
            known = long in _CURL_LONG_FLAGS or long.removeprefix("no-") in _CURL_LONG_FLAGS
            return (True, None) if known else None
        if long in _WGET_TABLE.long_values:
            return True, None if eq else True
        if long in _WGET_TABLE.long_optional or (long in _WGET_TABLE.long_flags and not eq):
            return True, None
        return None
    values = _CURL_SHORT_VALUES if curl else _WGET_TABLE.values
    flags = _CURL_SHORT_FLAGS if curl else _WGET_TABLE.flags
    for at, letter in enumerate(word[1:], start=1):
        rest = word[at + 1 :]
        if f"-{letter}" in connecting:
            return False, None if rest else False
        if letter in values:
            if not (curl or rest) and letter == "n":
                return None
            return True, None if rest else True
        if letter not in flags:
            return None
    return True, None


def _request_reading(word: str, program: str) -> tuple[bool, bool | None] | None:
    """(1.3.8) How httpie or xh, run as ``program``, reads the option word ``word``, as
    :func:`_option_reading` answers for curl: whether it is an option that connects nowhere,
    and whether the next word is its value (True one that connects nowhere, False one that
    connects, None no value); None for an option :func:`_request_option` does not know, and
    for ``-4`` or ``-6`` run as ``http`` or ``https``, which xh reads as a flag and httpie's
    argparse as a positional word (a negative number). A unique prefix of an httpie long
    option is read as that option (``--prox``)."""
    if program in ("http", "https") and _ascii_digits(word[1:]):
        return None
    takes = _request_option(word, program)
    if takes is None:
        return None
    if word.startswith("--"):
        name = word.partition("=")[0]
        table = _REQUEST_ITEM_CLIENTS[program]
        if name not in table and not (name.startswith("--no-") and f"--{name[5:]}" in table):
            name = next((option for option in _HTTPIE_LONG if option.startswith(name)), name)
        if name in _REQUEST_CONNECTING[program]:
            return False, False if takes else None
    return True, True if takes else None


def _plain_hosts(word: str, numeric: AbstractSet[str], *, number: bool) -> list[str]:
    """(1.3.8) The hosts 1.3.5 read in ``word``, a word :func:`_plain_words` gives: its URLs
    (:func:`_plain_url_hosts`) and, unless 1.3.5 read it as a number option's value
    (``number``), its bare hosts (:func:`_plain_bare_hosts`) by its shape: a long option's
    ``=VALUE``, each tail of a short cluster (``-sHvalue``), or the word whole."""
    found = _plain_url_hosts(word)
    if number:
        return found
    if word.startswith("--"):
        name, eq, value = word.partition("=")
        return found + (_plain_bare_hosts(value) if eq and name not in numeric else [])
    if word.startswith("-") and len(word) > 1:
        if len(word) > 2 and word[:2] not in numeric:
            found += [host for tail in _cluster_tails(word) for host in _plain_bare_hosts(tail)]
        return found
    return found + _plain_bare_hosts(word)


def _plain_url_hosts(word: str) -> list[str]:
    """(1.3.8) The hosts 1.3.5's :func:`_url_hosts` read in ``word``: after each ``://`` and
    each web scheme with one slash, the authority up to ``/``, ``?``, ``#`` or whitespace,
    after its last ``@``, less its port; :data:`_UNREADABLE_HOST` for an empty one (but
    after ``file:``) and one holding a ``\\`` or two ``@``. Each authority is read up to a
    backslash, as :func:`_url_hosts` reads it, so the scan is linear."""
    hosts: list[str] = []
    starts = [at + 3 for at in _all("://", word)]
    starts += [match.end() for match in _ONE_SLASH.finditer(word)]
    for start in sorted(starts):
        while start < len(word) and word[start] in "/\\":
            start += 1
        end_match = _AUTHORITY_OR_BACKSLASH.search(word, start)
        end = end_match.start() if end_match else len(word)
        authority = word[start:end]
        empty = not authority and not _ends_in_file(word, start - 1)
        if empty or word[end : end + 1] == "\\" or authority.count("@") > 1:
            hosts.append(_UNREADABLE_HOST)
            continue
        hostport = authority.rpartition("@")[2]
        if hostport.startswith("["):
            hosts.append(hostport[: hostport.find("]") + 1] if "]" in hostport else hostport)
        else:
            host, colon, port = hostport.rpartition(":")
            hosts.append(host if colon and (port.isdigit() or not port) else hostport)
    return hosts


def _plain_bare_hosts(word: str) -> list[str]:
    """(1.3.8) The hosts 1.3.5's :func:`_bare_hosts` read in ``word``: a proxy setting's
    value (any other ``NAME=value`` is data), else a word with no whitespace or ``://``, its
    scheme and leading slashes dropped, after its last ``@``: a bracketed host, or each
    host-shaped part of its colon list (dotted, a metadata name, ``localhost``, ``0x``, or a
    number that is an address) and the whole of a list of more than two parts."""
    text = word.strip()
    if "=" in text:
        name, _, value = text.partition("=")
        if not name.strip().casefold().endswith("proxy"):
            return []
        text = value.strip()
    if not text or any(char.isspace() for char in text) or "://" in text:
        return []
    text = _CLIENT_SCHEME.sub("", text, count=1).lstrip("/\\").rpartition("@")[2]
    if text.startswith("["):
        return [text[: text.find("]") + 1] if "]" in text else text]
    head = _HOST_END.split(text, maxsplit=1)[0]
    pathed = len(head) < len(text)
    parts = head.split(":")
    out = [head] if len(parts) > 2 else []
    for index, part in enumerate(parts):
        port = index + 1 < len(parts) and _ascii_digits(parts[index + 1])
        low = part.casefold().rstrip(".")
        named = low in _METADATA_HOSTNAMES or low == "localhost" or low.endswith(".localhost")
        numbered = _ascii_digits(low) and (
            low == "0" or port or pathed or len(low) > 8 or int(low) >= 1 << 24
        )
        if named or numbered or "." in low or low.startswith("0x"):
            out.append(part)
    return out


def _request_option(word: str, program: str) -> bool | None:
    """(1.3.8) Whether httpie or xh, run as ``program``, takes the word after the option
    word ``word`` as its value; None for an option it does not know. A short cluster takes
    it only when its last letter is the first that takes a value (``-vo FILE``); argparse
    reads a unique prefix of an httpie long option as that option (``--off``)."""
    table = _REQUEST_ITEM_CLIENTS[program]
    if word.startswith("--"):
        name, eq, _ = word.partition("=")
        if name in table:
            return table[name] and not eq
        if name.startswith("--no-") and not eq and f"--{name[5:]}" in table:
            return False  # `--no-OPTION` resets OPTION
        matches = [option for option in _HTTPIE_LONG if option.startswith(name)]
        if program in ("http", "https") and len(matches) == 1:
            return _HTTPIE_OPTIONS[matches[0]] and not eq
        return None
    for at, letter in enumerate(word[1:], start=1):
        takes = table.get(f"-{letter}")
        if takes is None:
            return None
        if takes:
            return at == len(word) - 1  # its value is the rest of the word, or the next word
    return False


class _RequestLine(NamedTuple):
    """(1.3.8) How httpie or xh reads a command's words: the index of its URL, the indices
    of its request items, and whether an option it does not know comes before the URL."""

    url: int | None
    items: frozenset[int]
    held: bool


def _request_line(words: list[str], program: str, globbed: AbstractSet[str] | None) -> _RequestLine:
    """(1.3.8) The URL and request items of httpie's or xh's ``[OPTIONS] [METHOD] URL
    [REQUEST_ITEM ...]`` in ``words`` (the words after the program). A word the shell
    decides (a ``$``, a backtick, a glob or brace in ``globbed``, or any such character when
    ``globbed`` is None), a ``--`` (argparse's reading of it differs between Python
    versions) or an option the client does not know may change which word is the URL or
    take a word as its value: no word from it on is a request item, and when it comes
    before the URL is known there is none, held for an unknown option."""
    doubt = len(words)
    unknown = False
    positional: list[int] = []
    value = False
    for index, word in enumerate(words):
        decided = "$" in word or "`" in word or word == "--"
        if decided or (word in globbed if globbed is not None else not _EXPANDING.isdisjoint(word)):
            doubt = index
            break
        if value:
            value = False
            if word.startswith("-"):  # a value httpie or xh may refuse, or take for an option
                doubt, unknown = index, True
                break
        elif word == "-" or not word.startswith("-"):
            positional.append(index)
        else:
            takes = _request_option(word, program)
            if takes is None:
                doubt, unknown = index, True
                break
            value = takes
    url: int | None = None
    if positional and not _METHOD_SHAPED.fullmatch(words[positional[0]]):
        url = positional[0]
    elif len(positional) > 1:
        url = positional[1]
    elif positional and doubt == len(words):
        url = positional[0]  # one word, method-shaped or not, is the URL
    if url is None:
        return _RequestLine(None, frozenset(), unknown)
    return _RequestLine(url, frozenset(i for i in positional if url < i < doubt), False)


#: (1.3.8) Commands that give a client's name another meaning: an alias, a loadable builtin.
_RENAMING = frozenset({"alias", "enable", "hash", "function"})
#: (1.3.8) httpie's and xh's shorthand for localhost: ``:3000``, ``:/path``, ``:`` (not
#: ``://host``, which both read as ``host``).
_LOCALHOST_SHORTHAND = re.compile(r":(?!:|//)")


def _url_variants(words: list[str], walk: _Walk) -> list[list[str] | None]:
    """``words`` with each one that bash decodes (``$'...'``) or that holds a variable the
    line gives a value put in, one word at a time; None for a word whose forms the check
    does not follow, when a client reads it or it holds a URL (``//``)."""
    out: list[list[str] | None] = []
    client = any(_client(word) is not None for word in words)
    for index, word in enumerate(words):
        forms: list[str] = []
        forms += walk.meanings.get(word, [])
        forms += walk.byte_meanings.get(word, [])  # (1.3.7)
        if "$" in word and walk.values:
            found = _with_values(word, walk.values, walk.arrays)
            if found is None:
                if client or "//" in word or ":\\" in word:
                    out.append(None)
                continue
            forms += found[1:]
        out += [[*words[:index], form, *words[index + 1 :]] for form in forms if form != word]
        if len(out) > _MAX_VARIANTS:
            return [None]
    return out


def _braced_argvs(argv: list[str], globbed: AbstractSet[str]) -> list[list[str]] | None:
    """``argv`` as the shell makes its unquoted brace words (1.3.2: each word that changes
    is its expansions, in order), when that changes it; None past
    :data:`_MAX_EXPANSIONS` (the walk then holds a writer's target). A word past
    :data:`_MAX_GLOB` stays as written, a brace word the write check holds."""
    if not any(word in globbed and "{" in word for word in argv):
        return []
    out: list[str] = []
    for word in argv:
        forms = (
            _ordered_expansions(word, [_MAX_EXPANSIONS])
            if word in globbed and "{" in word and len(word) <= _MAX_GLOB
            else [word]
        )
        if forms is None:
            return None
        out += forms
    return [out] if out != argv else []


def _ordered_expansions(word: str, budget: list[int]) -> list[str] | None:
    """``word``'s brace expansions in the order bash gives them as words (1.3.2), or None
    past ``budget`` (:data:`_MAX_EXPANSIONS` forms in all)."""
    found = _first_brace(word)
    if found is None:
        budget[0] -= 1
        return [word] if budget[0] >= 0 else None
    start, end, alternatives = found
    out: list[str] = []
    for alternative in alternatives:
        forms = _ordered_expansions(word[:start] + alternative + word[end + 1 :], budget)
        if forms is None:
            return None
        out += forms
    return out


def _array_program(argv: list[str], arrays: AbstractSet[str]) -> bool:
    """Whether ``argv``'s program word expands an array the line gives (1.3.2): its values
    are not read, so the program and its words are not known."""
    if not argv or "$" not in argv[0]:
        return False
    return any(name in arrays for name in re.findall(r"\$\{?#?!?([A-Za-z_][A-Za-z0-9_]*)", argv[0]))


def _brace_words(argv: list[str], globbed: AbstractSet[str]) -> list[str] | None:
    """``argv`` with each word the shell brace-expands that holds a URL made into its
    expansions (``http://169.254.169.25{4,}/`` names ``169.254.169.254``); None past
    :data:`_MAX_EXPANSIONS`."""
    out: list[str] = []
    for word in argv:
        if word in globbed and "{" in word and "://" in word:
            forms = _brace_expansions(word) if len(word) <= _MAX_GLOB else None
            if forms is None:
                return None
            out += forms
        else:
            out.append(word)
    return out


def _value_hosts(values: Mapping[str, list[str]]) -> list[str]:
    """The hosts in the values the line gives its variables: every ``://`` host, and a
    proxy variable's bare host (``http_proxy=10.0.0.5:3128``, ``ALL_PROXY=...``), which
    curl and wget connect through."""
    found: list[str] = []
    for name, assigned in values.items():
        for value in assigned:
            found += _url_hosts(value)
            if name.lower().endswith("_proxy"):
                found += _bare_hosts(value)
    return found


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
        return self._first_start(argv, anywhere=anywhere) is not None

    def matched_program(self, argv: list[str]) -> str | None:
        """The program a match anywhere in ``argv`` starts at, or None for no match."""
        start = self._first_start(argv, anywhere=True)
        return None if start is None else _program(argv[start])

    def _first_start(self, argv: list[str], *, anywhere: bool) -> int | None:
        """The first place in ``argv`` the rule matches at (only 0 unless ``anywhere``), or
        None. At a later place a ``git`` loses its global options first
        (:func:`_git_globals`). Linear since 1.2.1: each option part's last match is
        found once, so the rest of the line is not read again at every place (an ask rule
        ``* --force`` took 36 s over 16,000 words)."""
        size = len(argv)
        last: list[int] | None = None  # per option part, the last index a word matches it
        ends: dict[int, int] = {}  # where each run of git's global options ends
        for start in range(size) if anywhere else range(min(1, size)):
            # where words 1.. of the rule are read: after git's global options at a later
            # place, and straight after the program otherwise. A later git's options are read
            # whatever the rule names, as before 1.2.1, so one git refuses (raises) for
            # (`strace git -c alias.x='!...' x`) still refuses the line.
            first = start + 1
            if start and _program(argv[start]) == "git":
                first = _git_globals(argv, start, ends)[0]
            if not fnmatch.fnmatchcase(_program(argv[start]), self.words[0]):
                continue
            if size - first < len(self.words) - 1:
                continue
            if not all(
                fnmatch.fnmatchcase(argv[first + offset], rule)
                for offset, rule in enumerate(self.words[1:])
            ):
                continue
            rest = first + len(self.words) - 1
            if self.anywhere:
                if last is None:
                    last = [
                        next(
                            (
                                i
                                for i in range(size - 1, -1, -1)
                                if fnmatch.fnmatchcase(argv[i], part)
                            ),
                            -1,
                        )
                        for part in self.anywhere
                    ]
                if any(found < rest for found in last):
                    continue
            return start
        return None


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
        read_deny: Globs (``*`` crosses ``/``, matched whatever the case) of the paths a
            command may not read (0.21.0): every word of every command the line runs is read
            as a path it may open (less a copier's destination, an ssh ``-i`` key, a grep's
            pattern and the words of a program that only lists, stats, creates or deletes:
            ``ls``, ``find``, ``rm``, ``chmod``...), and so is each ``<`` redirection. The
            default holds credential, key and env files, the agent configuration that
            carries secrets (``~/.claude/settings.json``, ``~/.claude.json``, ``.mcp.json``),
            ``/proc/*/environ``, and the directories above every home (``~``, ``/``). A
            denied path is refused whatever ``default`` and the allow rules say. What the
            shell decides when it runs is asked about when the policy can ask (an ask rule,
            or ``default="ask"``), else denied: a ``$X`` the line gives no value in a file
            reader's words (``cat "$F"``; other programs' ``$`` words are matched as
            written), a computed form of a value it gives, a glob past the check's limits
            or in a line that changes how globs expand, a ``cd "$DIR"`` before a relative
            path, a file reader ``xargs`` or ``parallel`` hands paths it does not spell out
            (``ls | xargs cat``), and an ``xargs -I`` / ``find -exec`` replace string inside
            a longer word. ``()`` turns it off.
        read_allow: Globs under ``read_deny`` a command may still read, matched with their
            case: ``.env.example``, ``.env.sample``, ``.env.template`` and public keys
            (``.ssh/*.pub``) by default.
        internal_urls: ``"deny"`` (the default) or ``"ask"`` a command naming a URL (any
            ``scheme://``) or, for a network client (curl, wget, httpie, nc, telnet, socat),
            a bare host whose address is internal by ``SSRFEgressGuard``'s predicate:
            cloud metadata (by address in every encoding, or by name), loopback and
            ``localhost``, link-local, private, carrier-grade NAT, multicast, reserved
            (0.21.0). A host name is not looked up. None reads nothing. A bare host is read
            only for the network clients: ssh's, scp's and git's are not
            (``ssh 169.254.169.254``, ``ssh -L 8080:169.254.169.254:80``, ``git clone
            git@10.0.0.5:x``), since ssh to a private host is ordinary use and
            ``git_remotes`` holds git's. A web scheme with no ``//`` is a URL in any
            program's words, as a WHATWG client reads it: ``echo "HTTP:$CODE"`` is held as
            ``url (undecided host)``, as ``echo "http://$H"`` is (denied under
            ``default="allow"`` with no ask rule; an ``ask`` or ``deny`` default keeps its
            verdict). Request data is not a host: curl's ``-d`` family and ``-e``, wget's
            ``--post-data`` and httpie's and xh's request items, whose only host is the URL.
        allow_internal_hosts: Hosts (names or addresses, any case) ``internal_urls`` admits;
            an address matches in any encoding. ``shell_command_defaults()`` admits
            loopback, which stays asked about as ``curl`` is.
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
    read_deny: tuple[str, ...] = _DEFAULT_READ_DENY
    read_allow: tuple[str, ...] = _DEFAULT_READ_ALLOW
    internal_urls: Literal["ask", "deny"] | None = "deny"
    allow_internal_hosts: tuple[str, ...] = ()
    _rules: dict[str, tuple[_Rule, ...]] = field(
        default_factory=dict, init=False, repr=False, compare=False
    )
    _hosts: frozenset[str] = field(default=frozenset(), init=False, repr=False, compare=False)
    _holders: tuple[str, ...] = field(default=(), init=False, repr=False, compare=False)
    _proc: bool = field(default=False, init=False, repr=False, compare=False)
    _denied: re.Pattern[str] = field(default=_NOTHING, init=False, repr=False, compare=False)
    _allowed: re.Pattern[str] = field(default=_NOTHING, init=False, repr=False, compare=False)
    _write_lower: re.Pattern[str] = field(default=_NOTHING, init=False, repr=False, compare=False)
    _write_folded: re.Pattern[str] = field(default=_NOTHING, init=False, repr=False, compare=False)
    _write_allowed: re.Pattern[str] = field(default=_NOTHING, init=False, repr=False, compare=False)
    _literal_allow: frozenset[str] = field(
        default=frozenset(), init=False, repr=False, compare=False
    )

    def __post_init__(self) -> None:
        """Parse the rules and check the settings.

        Raises:
            ValueError: A rule that does not parse, an unknown ``default``,
                ``quantum_vulnerable`` or ``internal_urls``, or a name collection given as one
                string.
        """
        for name in (
            *("allow", "ask", "deny", "command_args", "tools"),
            *("redirect_deny", "redirect_allow", "read_deny", "read_allow"),
            "allow_internal_hosts",
        ):
            value = getattr(self, name)
            if isinstance(value, str) or not all(isinstance(item, str) for item in value):
                raise ValueError(f"ShellCommandPolicy.{name} takes a tuple of strings")
            object.__setattr__(self, name, tuple(value))
        if self.default not in _RANK:
            raise ValueError("ShellCommandPolicy.default must be allow, ask or deny")
        if self.quantum_vulnerable is not None and self.quantum_vulnerable not in ("ask", "deny"):
            raise ValueError("ShellCommandPolicy.quantum_vulnerable must be None, ask or deny")
        if self.internal_urls is not None and self.internal_urls not in ("ask", "deny"):
            raise ValueError("ShellCommandPolicy.internal_urls must be None, ask or deny")
        hosts = (host.strip().lower().strip("[]").rstrip(".") for host in self.allow_internal_hosts)
        object.__setattr__(self, "_hosts", frozenset(hosts))
        object.__setattr__(self, "_holders", _holding_directories(self.read_deny))
        # A process's own /proc directory holds its environ (`rg KEY /proc/self`).
        proc = any(glob.casefold().startswith("/proc/*/") for glob in self.read_deny)
        object.__setattr__(self, "_proc", proc)
        object.__setattr__(
            self, "_denied", _one_pattern(glob.casefold() for glob in self.read_deny)
        )
        object.__setattr__(self, "_allowed", _one_pattern(self.read_allow))
        # (1.3.2) the redirect check's globs, each matched in one call
        lower = _one_pattern(glob.lower() for glob in self.redirect_deny)
        object.__setattr__(self, "_write_lower", lower)
        folded = _one_pattern(glob.casefold() for glob in self.redirect_deny)
        object.__setattr__(self, "_write_folded", folded)
        object.__setattr__(self, "_write_allowed", _one_pattern(self.redirect_allow))
        literal = frozenset(g for g in self.redirect_allow if not _GLOB & set(g))
        object.__setattr__(self, "_literal_allow", literal)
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
        0.11.0 and 0.18.3; ``read_deny``, ``read_allow``, ``internal_urls`` and
        ``allow_internal_hosts`` (0.21.0) only when they differ from their defaults, so a
        policy that keeps them keeps its digest too."""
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
        if self.read_deny != _DEFAULT_READ_DENY:
            canonical["read_deny"] = list(self.read_deny)
        if self.read_allow != _DEFAULT_READ_ALLOW:
            canonical["read_allow"] = list(self.read_allow)
        if self.internal_urls != "deny":
            canonical["internal_urls"] = self.internal_urls
        if self.allow_internal_hosts:
            canonical["allow_internal_hosts"] = list(self.allow_internal_hosts)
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
        """The verdict on one command: a shell line, or one command's argv.

        Since 1.2.0 a line holding a ``$'...'`` or ``$"..."`` word is judged twice, as
        written and with each such word read as bash gives it (``$'\\x72m' -rf /tmp/x`` is
        ``rm -rf /tmp/x``), and the worse verdict stands: the second reading only adds
        refusals. It keys on the word as written, so a plain ``$rm`` on a line that also
        holds ``$"rm"`` reads as ``rm`` there too, which the first reading never does.
        """
        return self._decide(command, argument, 0, _budget(command))

    def _decide(
        self, command: Any, argument: str, depth: int, budget: list[int], fed: bool = False
    ) -> ShellCommandDecision:
        """:meth:`decide`, with the commands su and runuser run judged on their own
        (1.2.0): each is a further reading whose worse verdict stands, as the second
        reading's does. ``fed`` (1.2.1): the command that runs this one was on a line with a
        pipe or an input redirection, whose stdin this one inherits."""
        try:
            if _holds_nul(command):
                # A shell drops the character from a line it reads, and a program's
                # argument ends at it: the line that runs is not the one written.
                raise _Unanalyzable("it holds a NUL character")
            decision, readings = self._read(command, argument, depth, budget, fed, 0)
            # (1.3.11) a line holding a backslash-newline is judged again as bash and zsh
            # read it once they delete each pair, and as dash reads it where that differs
            # (dash also reads `$'` as a `$` before a single-quoted string); both texts
            # read a carriage return no line feed follows as a word character, as every
            # shell does; the stricter verdict stands, so each only adds refusals
            if decision.verdict != "deny" and _bash_differs(readings):
                found, joined = self._read(command, argument, depth, budget, fed, _JOINED_BASH)
                decision, readings = _worse(decision, found), [*readings, *joined]
            if decision.verdict != "deny" and _dash_differs(readings):
                try:
                    found, _ = self._read(command, argument, depth, budget, fed, _JOINED_DASH)
                    decision = _worse(decision, found)
                except _DashRunsNothing:
                    pass
            return decision
        except _Unanalyzable as why:
            unread = self._walked_unreadable_url(why, argument)
            if unread is not None:
                return unread
            return ShellCommandDecision(
                "deny", argument, "", "unanalyzable", f"the command cannot be checked: {why}"
            )
        except (ValueError, TypeError, OverflowError, RecursionError, UnicodeError):
            # A shape a reader did not expect (0.21.0): refused, never allowed or raised.
            return ShellCommandDecision(
                "deny",
                argument,
                "",
                "unanalyzable",
                "the command cannot be checked: it cannot be read",
            )

    def _read(
        self, command: Any, argument: str, depth: int, budget: list[int], fed: bool, joined: int
    ) -> tuple[ShellCommandDecision, list[_Walk]]:
        """The verdict on one text of ``command`` (``joined``, :attr:`_Walk.joined`): the
        line as that text reads, its further readings, what its ``$`` programs surely run
        and the commands su and runuser run, each judged; with the readings walked."""
        try:
            walk = _Walk.of(command, stdin_fed=fed, joined=joined)
        except _EmptyLine as empty:
            if joined == _JOINED_DASH:
                raise _DashRunsNothing from empty
            raise
        decision = self._judge(walk, argument)
        readings = [walk]
        modes = _further_readings(walk)
        for mode in modes:
            if decision.verdict == "deny":
                break
            meant_walk = _Walk.of(command, decode=mode, stdin_fed=fed, joined=joined)
            readings.append(meant_walk)
            if meant_walk.zsh_differs and 2 not in modes:
                modes.append(2)  # a word only this reading decodes reads two ways
            modes += sorted(meant_walk.byte_readings - set(modes))  # (1.3.7)
            _schedule_alias(modes, mode, meant_walk)  # `$'/bin//rm'`: an alias once decoded
            decision = _worse(decision, self._judge(meant_walk, argument))
        # (1.3.10) what a `$` program runs reads the line's stdin too (`echo x | $X db`)
        inner_fed = any(reading.stdin_fed for reading in readings)
        decision = self._known(readings, decision, argument, depth, budget, inner_fed)
        for inner in _su_commands(readings) if decision.verdict != "deny" else []:
            _charge(budget, inner)
            if depth >= _MAX_DEPTH or min(budget) < 0:
                raise _Unanalyzable("it nests too many commands to check")
            decision = _worse(decision, self._decide(inner, argument, depth + 1, budget, inner_fed))
            if decision.verdict == "deny":
                break
        return decision, readings

    def _walked_unreadable_url(
        self, why: _Unanalyzable, argument: str
    ) -> ShellCommandDecision | None:
        """(1.3.10) For a refusal met once the line's segments were walked (an interpreter's
        readings, :meth:`_Walk._read_interpreters`), the denial :meth:`_judge` gives a URL
        whose host no reading can judge, or None: that is the reason, which shadow mode
        never waives (`curl http://[::1]x/; python3 $A $B $C $D -m http.server`)."""
        if why.walk is None or self.internal_urls is None:
            return None
        try:
            return self._unreadable_url(argument, self._named_hosts(why.walk))
        except (_Unanalyzable, ValueError, TypeError, OverflowError, RecursionError, UnicodeError):
            return None  # the line's own refusal stands

    def _known(
        self,
        readings: list[_Walk],
        decision: ShellCommandDecision,
        argument: str,
        depth: int,
        budget: list[int],
        fed: bool,
    ) -> ShellCommandDecision:
        """``decision`` made worse by what each reading's ``$`` program words surely run
        (1.3.0, :meth:`_Walk.known_argvs`): each command decided as a command of its own,
        with su, further readings and its own values. Every reading is read, since one that
        drops a keyword or a precommand word (``then $X``, ``command $X``) or decodes the
        value (``X=$'rm'``) finds what the first does not. Only the characters count
        against ``budget``: one known command per ``$X`` is the line's own length, and the
        line is refused, never read on, past it. ``fed`` (1.3.10): whether a reading feeds
        stdin, which each command then reads."""
        seen: set[tuple[str, ...]] = set()
        for reading in readings:
            for known in reading.known_argvs():
                if decision.verdict == "deny":
                    return decision
                if tuple(known) in seen:
                    continue
                seen.add(tuple(known))
                budget[1] -= _length(known)
                if depth >= _MAX_DEPTH or budget[1] < 0:
                    raise _Unanalyzable("it nests too many commands to check")
                decision = _worse(decision, self._decide(known, argument, depth + 1, budget, fed))
        return decision

    def _judge(self, walk: _Walk, argument: str) -> ShellCommandDecision:
        """:meth:`_judge_in_order`, except that a URL whose host no reading can judge is the
        reason for any refusal (1.3.8): shadow mode never waives it, and a deny rule, a
        write or a read refused before it stood in front of it (`rm -f x; curl
        http://[::1]x/` under a deny rule for rm)."""
        decision = self._judge_in_order(walk, argument)
        if decision.verdict == "allow" or decision.rule == _URL_UNREAD:
            return decision
        if self.internal_urls is None:
            return decision
        return self._unreadable_url(argument, self._named_hosts(walk)) or decision

    def _judge_in_order(self, walk: _Walk, argument: str) -> ShellCommandDecision:
        """Deny rules, then where the command writes, then what it reads and the URLs it
        names (0.21.0), then the source names a writer puts in its destination (1.3.2), then
        ``git_remotes``, then ``quantum_vulnerable``'s deny,
        then ask rules, then the innermost commands (:meth:`_worst`), then what is held
        (an undecided target, an unread script, an undecided read or host, an internal URL
        under ``internal_urls="ask"``, a glob that may expand to an option, the paths of the
        writers 1.3.3 reads, ``quantum_vulnerable``'s ask). A deny among what is held is
        still a deny: it is applied whenever the verdict is not one already."""
        for rule in self._rules["deny"]:
            hit = self._first_match(rule, walk)
            if hit is not None:
                return ShellCommandDecision(
                    "deny", argument, hit, rule.text, f"`{hit}` is not permitted"
                )
        cut = self._cut_for_a_rule(walk)
        if cut is not None and cut[1] is None:
            return ShellCommandDecision(
                "deny",
                argument,
                cut[0],
                "unanalyzable",
                f"the command cannot be checked: the `$` words of `{cut[0]}` take more values"
                " than the rules read",
            )
        redirect = self._redirect(walk, argument)
        if redirect is not None and redirect.verdict == "deny":
            return redirect
        read_denied, read_held = self._reads(walk, argument)
        if read_denied is not None:
            return read_denied
        url_denied, url_held = self._urls(walk, argument)
        if url_denied is not None:
            return url_denied
        # (1.3.2) a source's name inside a writer's destination: after the reads, so a line
        # whose source is a refused read keeps that reason (`cp -rt /tmp ~/.ssh`)
        joined = self._redirect(walk, argument, joined=True)
        if joined is not None and joined.verdict == "deny":
            return joined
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
        held = [
            d
            for d in (
                redirect,
                self._script(walk, argument),
                read_held,
                url_held,
                joined,
                self._planted(walk, argument),
                self._redirect(walk, argument, late=True),
            )
            if d is not None
        ]
        if held and decision.verdict != "deny":
            decision = max(held, key=lambda d: _RANK[d.verdict])
        if cut is not None and cut[1] is not None and decision.verdict == "allow":
            # (1.3.10) only ask rules name it: the most reading every value could give
            decision = ShellCommandDecision(
                "ask",
                argument,
                cut[0],
                cut[1].text,
                f"`{cut[0]}` needs approval: its `$` words take more values than the rules read",
            )
        # quantum_vulnerable="ask": at least ask, over an allow rule too.
        if quantum is not None and decision.verdict == "allow":
            return quantum
        return decision

    def _planted(self, walk: _Walk, argument: str) -> ShellCommandDecision | None:
        """A glob that may expand to a file named like an option (1.3.3,
        :func:`_planted_globs`): held for a program such an option may make run code or read
        a list (:data:`_PLANTED_HELD`), and for one whose options only name a path
        (:data:`_PLANTED_PATHS`) where a path such an option could carry
        (:func:`_planted_values`) meets ``redirect_deny``. Off with ``redirect_deny=()``."""
        if not self.redirect_deny or not walk.planted:
            return None
        places = _WritePlaces(walk)
        for program, glob, at, values_only in walk.planted:
            values = _planted_values(glob) if values_only else None
            if values is not None:
                writes = [
                    _Write(program, value, program, at, writer=True, joined=True, dots=True)
                    for value in values
                ]
                if all(self._write_text(w.target, w, places) is None for w in writes):
                    continue
            fix = "" if program in _NO_OPTION_END else ", or put `--` before the glob"
            return self._held(
                argument,
                program,
                "option (undecided glob)",
                f"a glob before `--` may expand to a file named like an option of "
                f"{_label(program)}: write `./*` for `*`{fix}",
            )
        return None

    def _held(self, argument: str, program: str, rule: str, detail: str) -> ShellCommandDecision:
        """What a read or host the shell decides only when it runs gets: asked about when
        the policy can ask (an ask rule, or ``default="ask"``), else denied."""
        verdict: ShellVerdict = "ask" if self._rules["ask"] or self.default == "ask" else "deny"
        return ShellCommandDecision(verdict, argument, program, rule, detail)

    def _reads(
        self, walk: _Walk, argument: str
    ) -> tuple[ShellCommandDecision | None, ShellCommandDecision | None]:
        """The line's reads (0.21.0): a denial of the first path ``read_deny`` names, and
        what is held: a path the line cannot place (more brace expansions or working
        directories than the check follows). ``(None, None)`` with ``read_deny`` empty."""
        if not self.read_deny:
            return None, None
        directories = _working_directories(walk)
        dots = _dot_globbing(walk)
        budget = [_MAX_GLOB_WORK]
        spellings = [_MAX_SPELLING_WORK]
        held: ShellCommandDecision | None = None
        feeding = any(
            fed and _program(argv[0]) not in _NON_READERS
            for argv, fed in zip(walk.raw, walk.feeds, strict=True)
        ) or any(_program(word) in _LINE_FEEDERS for argv in walk.raw for word in argv)
        targets: list[tuple[str, str, bool, bool, tuple[int, ...] | None]] = []
        # A ripgrep config the line names may add `-e`: its first operand is then a file.
        grep_pattern = "RIPGREP_CONFIG_PATH" not in walk.assigned
        # The values the line assigns are paths too (RIPGREP_CONFIG_PATH=~/.aws/credentials,
        # PAGER=FILE): a program the variable configures opens them.
        targets += [(name, value, False, False, None) for name, value in walk.assignments]
        handed = _handed_paths_unknown(walk)
        for argv, own, lines, fed, at in zip(
            walk.raw, walk.own, walk.lines, walk.feeds, walk.raw_at, strict=True
        ):
            unread = set(lines)  # each line a word names is walked once: one word is left out
            program = _program(argv[0])
            if _replace_strings_embedded(argv) or (handed and _reader_fed(argv, fed)):
                held = held or self._held(
                    argument,
                    program,
                    "read (undecided path)",
                    f"{_label(program)} reads paths the line hands it from input it does not show",
                )
            operands = _read_operands(argv[:own], feeding=feeding, grep_pattern=grep_pattern)
            for word, split in operands:
                line = _names_a_line(word, lines)
                if line is not None and line in unread:
                    unread.discard(line)
                    continue
                where = _split_place(program, at) if split else at
                targets.append((program, word, split, False, where))
            if feeding and program in ("find", "gfind"):
                targets += [(program, value, False, True, at) for value in _find_patterns(argv)]
        targets += [(read.program, read.target, False, False, read.at) for read in walk.reads]
        if feeding:  # `read X <<< PATH`: a here-string is the line `read` hands on
            for text, where in zip(walk.herestrings, walk.herestring_at, strict=True):
                targets += [("read", w, s, False, where) for w, s in _split_words([text])]
        for program, word, split, pattern, at in targets:
            found = self._word_read(
                word,
                walk,
                directories,
                split=split,
                dots=dots,
                pattern=pattern,
                budget=budget,
                spellings=spellings,
            )
            if (
                found is None
                # a file reader's word, or one split out of shell text (`eval 'cat $F'`)
                and (program in _FILE_READERS or split)
                and (word in walk.dollar or split)  # `awk '{print $1}'` expands nothing
                # a word split out of shell text is no $'...' word (`eval 'cat $F'`)
                and _unknown_value(word if split else _known_text(word, walk), walk, at)
            ):
                found = ""  # `cat "$F"`: a path only the shell knows
            if found is None:
                continue
            if found != "":
                detail = _READ_DETAIL.format(program=_label(program))
                return ShellCommandDecision(
                    "deny", argument, program, f"read {found}", detail
                ), None
            held = held or self._held(
                argument,
                program,
                "read (undecided path)",
                f"a path {_label(program)} reads is not known until the shell runs it",
            )
        return None, held

    def _word_read(
        self,
        word: str,
        walk: _Walk,
        directories: list[str] | None,
        *,
        split: bool = False,
        dots: bool = False,
        pattern: bool = False,
        budget: list[int] | None = None,
        spellings: list[int] | None = None,
    ) -> str | None:
        """The ``read_deny`` glob a path in ``word`` matches; ``""`` when a path in it cannot
        be placed; None when it names no denied path. ``split``: a shell split the word out
        of shell text, so a wildcard in it may be one. ``pattern``: a ``find -name`` value
        (:meth:`_find_pattern_read`)."""
        held = False
        candidates: list[tuple[str, bool]] = []
        if pattern:
            return self._find_pattern_read(word, budget)
        meant = (*walk.meanings.get(word, ()), *walk.byte_meanings.get(word, ()))
        for text in dict.fromkeys((word, *meant)):
            # a file: URL's path is globbed by curl ([a-z], {a,b}) whatever the quoting
            candidates += [(path, True) for path in _file_url_paths(text)]
            for candidate in [] if pattern else _read_candidates(text):
                # `$HOME` is a home, and a value the line gives a variable is read with it in
                # place; any other `$` value is matched as written, so `$X/.env` still meets
                # `*/.env`. A value the shell supplies whole (`cat $F`) is not known here.
                variants = _with_values(candidate, walk.values, walk.arrays)
                if variants is None:
                    # (1.3.10) a value the shell computes is held, and the word as written
                    # is still read: `${X%x}/.env` meets `*/.env`
                    held = True
                    variants = [candidate]
                candidates += [(variant, split or variant != candidate) for variant in variants]
        for candidate, unsure in dict.fromkeys(candidates):
            # A value put in, or a word split out of shell text, is globbed when unquoted:
            # read it both as written and as a glob.
            wild = bool(_EXPANDING & set(candidate))
            globbed = wild and (word in walk.globbed or unsure)
            expansions: list[str] | None = [candidate]
            if globbed:
                too_long = len(candidate) > _MAX_GLOB
                expansions = None if too_long else _brace_expansions(candidate)
            if expansions is None:
                held = True
                continue
            modes = (False, True) if globbed and unsure else (globbed,)
            for text in expansions:
                for mode in modes:
                    found = self._path_read(
                        text, mode, directories, dots=dots, budget=budget, spellings=spellings
                    )
                    if found == "":
                        held = True
                    elif found is not None:
                        return found
        return "" if held else None

    def _find_pattern_read(self, pattern: str, budget: list[int] | None) -> str | None:
        """A ``find -name`` / ``-path`` pattern of a ``find`` that hands paths on: the
        ``read_deny`` glob a name it matches does. Without a wildcard it is read as a path;
        with one, as a glob that matches a leading dot (find's rule), against the entries
        that are a bare file name (``.env``, ``.mcp.json``), so ``-name '*.py'`` passes and
        ``-name '?env'`` or ``-name '*.json'`` (``.mcp.json``) does not."""
        if pattern == "~-":
            return ""  # a -regex test: not read
        folded = pattern.casefold()
        if not _EXPANDING & set(folded):
            return self._literal_read(folded)
        if budget is not None:
            budget[0] -= len(folded)
            if budget[0] < 0 or len(folded) > _MAX_GLOB:
                return ""
        names = (g for g in self.read_deny if "/" not in g and not _EXPANDING & set(g))
        return next((g for g in names if _globs_meet(folded, g.casefold(), dots=True)), None)

    def _path_read(
        self,
        text: str,
        globbed: bool,
        directories: list[str] | None,
        *,
        dots: bool = False,
        budget: list[int] | None = None,
        spellings: list[int] | None = None,
    ) -> str | None:
        """The ``read_deny`` glob one path (or shell glob) matches, ``""`` when it is
        relative to a directory not known until the line runs (or climbs above the line's
        own: ``..`` may be a home), else None."""
        if not text:
            return None
        text = _CWD_VARIABLE.sub(lambda m: "~-" if "OLD" in m.group(0) else "~+", text, count=1)
        if text.startswith("~-") or _STACK_TILDE.match(text):
            return ""  # OLDPWD or the directory stack, which the line does not give
        if text.startswith("~+"):
            text = text[2:].lstrip("/") or "."  # the working directory: a relative path
        cwd = _PROC_CWD.match(text)
        if cwd is not None:
            text = text[cwd.end() :].lstrip("/") or "."  # /proc/self/cwd: relative too
        relative = not text.startswith(("/", "~"))
        places = [text, *(f"{here}/{text}" for here in (directories or []) if relative)]
        held = False
        for place in places:
            paths = _read_paths(place)
            climbed = _climbed(place)
            if climbed is not None:
                # Above the line's directory, which may be a home or /: `../../proc/...`
                # is read from / and from a home; a bare name there may be a home.
                held = held or not climbed or ("/" not in climbed and _climbs_twice(place))
                paths += [_read_path("/" + climbed), _read_path("~/" + climbed)] if climbed else []
            for path in dict.fromkeys(paths):
                if _UNPLACEABLE.match(path):
                    return ""
                if budget is not None and globbed and _EXPANDING & set(path):
                    budget[0] -= len(path)
                    if budget[0] < 0:
                        return ""  # more glob text than the check compares in one line
                if globbed and _EXPANDING & set(path):
                    found = self._glob_read(path, dots=dots, spellings=spellings)
                    held = held or dots  # the line changed how globs expand: held
                else:
                    found = self._literal_read(path)
                if found:
                    return found
                # (1.3.5) a form held past the spellings read (`_literal_read`, `_glob_read`)
                # holds the path, and the places after it are still read: one of them may be
                # denied (`cd ~/.ssh; cat` a path of many short names)
                held = held or found == ""
        undecided = directories is None or bool(getattr(directories, "undecided", False))
        return "" if held or (relative and undecided) else None

    def _literal_read(self, path: str) -> str | None:
        # As written, and (1.3.5) as Windows opens it: a stream suffix dropped, an 8.3 short
        # name read as each listed name it may stand for; past the spellings read, held.
        # Held past the spellings read only when no spelling is denied.
        opened = _windows_form(path)
        shorts = short_name_forms(opened, self.read_deny)
        forms = (path, _fold_trailing_dots(path), opened, *(shorts or ()), *_byte_forms(path))
        for form in dict.fromkeys(forms):
            found = self._read_form(form)
            if found is not None:
                return found
        return "" if shorts is None else None

    def _read_form(self, form: str) -> str | None:
        """:meth:`_literal_read` for one spelling of the path."""
        if self._allowed.match(form):
            return None
        if self.read_deny and _by_inode((form,)):
            return VOLUME_BY_INODE  # (1.3.7) a file named by its inode: no glob reads it
        folded = form.casefold()  # `.ſsh` is `.ssh` on APFS; lower() keeps the ſ
        if self._denied.match(folded):  # one pass; the loop only names the glob
            return next(g for g in self.read_deny if fnmatch.fnmatchcase(folded, g.casefold()))
        holder = next((d for d in self._holders if folded == d or folded.endswith(f"/{d}")), None)
        if holder is not None:
            return f"{holder}/"
        if self._proc and _PROC_HOLDER.match(folded):
            return "/proc/*/"
        return None

    def _glob_read(
        self, path: str, *, dots: bool = False, spellings: list[int] | None = None
    ) -> str | None:
        """:meth:`_glob_form_read` for the shell glob ``path`` as written and (1.3.5) as
        Windows opens it, as :meth:`_literal_read` reads a word: each component's trailing
        dots, spaces and stream suffix dropped, and each 8.3 short name read as each listed
        name it may stand for (``cat ~/SSH~1/*``); ``""`` past the spellings read when no
        spelling is denied. The further spellings are charged to ``spellings`` (the line's
        ``_MAX_SPELLING_WORK``), never the glob as written; past it, held."""
        found = self._glob_form_read(path, dots=dots)
        if found is not None:
            return found
        opened = _windows_form(path)
        shorts = short_name_forms(opened, self.read_deny)
        for form in dict.fromkeys((opened, *(shorts or ()), *_byte_forms(path))):
            if form == path:
                continue
            if spellings is not None:
                spellings[0] -= len(form)
                if spellings[0] < 0:
                    return ""  # more spellings than the check compares in one line
            found = self._glob_form_read(form, dots=dots)
            if found is not None:
                return found
        return "" if shorts is None else None

    def _glob_form_read(self, path: str, *, dots: bool = False) -> str | None:
        """The ``read_deny`` glob some expansion of the shell glob ``path`` can match, and
        no ``read_allow`` glob holds every expansion of.

        A glob whose name ends in a wildcard (``docs/*``, ``src/foo*``) is not counted
        against a glob that names files by suffix alone (``*.env``, ``*.pem``): any name
        could end that way, and refusing every ``cat docs/*`` would refuse ordinary work.
        The denied directories (``~/.ssh/*``, ``~/.aws/*``) still count."""
        if any(_glob_within(path, glob) for glob in self.read_allow):
            return None
        folded = path.casefold()
        if self.read_deny and _globbed_by_inode(folded, dots):
            return VOLUME_BY_INODE  # (1.3.7)
        open_ended = _open_ended(folded)
        relative = not folded.startswith(("/", "~"))
        found = next(
            (
                glob
                for glob in self.read_deny
                # a relative glob names a file called `~`, never the home (`cat *`)
                if not (relative and glob == "~")
                and (
                    _suffix_meets(folded, glob.casefold(), dots)
                    if open_ended and _names_by_suffix(glob)
                    else _globs_meet(folded, glob.casefold(), dots=dots)
                )
            ),
            None,
        )
        if found is not None:
            return found
        holder = next(
            (
                d
                for d in self._holders
                if _globs_meet(folded, d, dots=dots)
                or (d[0] != "/" and _globs_meet(folded, f"*/{d}", dots=dots))
            ),
            None,
        )
        if holder is None and self._proc and _PROC_HOLDER.match(folded):
            return "/proc/*/"
        return None if holder is None else f"{holder}/"

    def _urls(
        self, walk: _Walk, argument: str
    ) -> tuple[ShellCommandDecision | None, ShellCommandDecision | None]:
        """The hosts the line names (0.21.0): a denial of the first internal one (or of a
        URL whose host cannot be read), and what is held: a host the shell decides when it
        runs, or under ``internal_urls="ask"`` an internal one."""
        if self.internal_urls is None:
            return None, None
        named = self._named_hosts(walk)
        unread = self._unreadable_url(argument, named)
        if unread is not None:
            # (1.3.8) before any internal host: an earlier one's refusal, which shadow mode
            # waives, stood in front of it (`curl http://127.0.0.1/ http://[::1]x/`)
            return unread, None
        return self._url_host_findings(argument, named)

    def _named_hosts(self, walk: _Walk) -> list[tuple[str, str]]:
        """Each ``(program, host)`` the line names, in its order (see :meth:`_urls`)."""
        named: list[tuple[str, str]] = []
        configured = bool(_CLIENT_CONFIG_VARIABLES & walk.values.keys())
        # (1.3.8) a client's words are read by its own grammar (httpie's and xh's request
        # items, the values of curl's and wget's options) while the line gives no command
        # name another meaning (a function, an alias, `hash`, `enable`)
        grammar = not walk.functions and all(_RENAMING.isdisjoint(argv) for argv in walk.everything)
        for argv, fed in zip(walk.raw, walk.feeds, strict=True):
            program = _program(argv[0])
            words = _brace_words(argv, walk.globbed)
            if words is None:
                named.append((program, _UNREADABLE_HOST))
                continue
            named += [
                (program, host)
                for host in _host_words(words, walk.dollar, grammar=grammar, globbed=walk.globbed)
            ]
            # the same words as bash gives them ($'...'), and with the values the line gives
            # its variables put in (`S=:; curl http${S}//169.254.169.254/`)
            for variant in _url_variants(words, walk):
                if variant is None:
                    named.append((program, _HELD_HOST))
                else:
                    hosts = _host_words(variant, walk.dollar, grammar=grammar)
                    named += [(program, host) for host in hosts]
            # The text a shell the walk does not follow runs (`eval "curl ..."`, `time sh -c
            # '...'`), split as that shell splits it.
            text = _shell_text_words(argv)
            if text:
                dollar = walk.dollar | {token for token in text if "$" in token}
                hosts = _host_words(["sh", *text], dollar, grammar=grammar)
                named += [(program, host) for host in hosts]
            # A client that is handed hosts (xargs, find -exec, parallel), or that reads a
            # configuration file the line points it at, connects where the policy cannot see.
            clients = {_client(word) for word in (*argv, *text)} - {None}
            if clients and (
                (fed and _client(argv[0]) is not None) or program == "parallel" or configured
            ):
                named.append((program, _HELD_HOST))
        named += [("", host) for host in _value_hosts(walk.values)]
        # bash connects for a redirection to /dev/tcp/HOST/PORT or /dev/udp/HOST/PORT: an
        # internal host is denied, any other is held (a socket no client option shows).
        named += [
            (redirect.program, host)
            for redirect in (*walk.reads, *walk.writes)
            if (match := _BASH_NET.match(_normalized_target(redirect.target))) is not None
            for host in (match.group(1), _HELD_HOST)
        ]
        return named

    def _unreadable_url(
        self, argument: str, named: list[tuple[str, str]]
    ) -> ShellCommandDecision | None:
        """The denial of the first host in ``named`` no reading can judge (1.3.8), or None.
        ``named`` repeats a host as often as the line does (a comma list)."""
        for program, host in dict.fromkeys(named):
            kind = None if "$" in host else _host_finding(host, self._hosts)
            if (
                host == _UNREADABLE_HOST
                or kind == _UNREADABLE_HOST
                or (program in _NETWORK_CLIENTS and _globs_url(host))
            ):
                detail = f"{_label(program)} names a URL whose host cannot be read"
                return ShellCommandDecision("deny", argument, program, _URL_UNREAD, detail)
        return None

    def _url_host_findings(
        self, argument: str, named: list[tuple[str, str]]
    ) -> tuple[ShellCommandDecision | None, ShellCommandDecision | None]:
        """:meth:`_urls` for the hosts ``named``, read once each in the line's order."""
        held: ShellCommandDecision | None = None
        # (1.3.8) each (program, host) once, in the order the line names them: a comma list
        # repeats a host as often as it likes
        for program, host in dict.fromkeys(named):
            kind = None if "$" in host else _host_finding(host, self._hosts)
            # (an unreadable host was refused first, by :meth:`_unreadable_url`)
            # (1.3.8) the strictest of what is held, the first on a tie: a host read in one
            # more reading never lowers the verdict another host gets
            if "$" in host:
                undecided = self._held(
                    argument,
                    program,
                    "url (undecided host)",
                    f"a host {_label(program)} connects to is not known until the shell runs it",
                )
                held = undecided if held is None else _worse(held, undecided)
                continue
            if kind is None:
                continue
            detail = f"{_label(program)} names a URL or host with a {kind} address"
            if self.internal_urls == "deny":
                return ShellCommandDecision("deny", argument, program, f"url {kind}", detail), None
            asked = ShellCommandDecision("ask", argument, program, f"url {kind}", detail)
            held = asked if held is None else _worse(held, asked)
        return None, held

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

    def _cut_for_a_rule(self, walk: _Walk) -> tuple[str, _Rule | None] | None:
        """(1.3.10) A program a deny or ask rule names, in a command whose ``$`` words take
        more value combinations than the rules read (:attr:`_Walk.operands_cut`), with None
        when a deny rule names it, else the first ask rule that does: a value left unread may
        be the one a rule names. None for none."""
        deny, ask = self._rules["deny"], self._rules["ask"]
        asked: tuple[str, _Rule | None] | None = None
        for argv in walk.operands_cut if deny or ask else []:
            for word in argv:
                program = _program(word)
                if any(fnmatch.fnmatchcase(program, rule.words[0]) for rule in deny):
                    return program, None
                met = [rule for rule in ask if fnmatch.fnmatchcase(program, rule.words[0])]
                if met and asked is None:
                    asked = (program, met[0])
        return asked

    @staticmethod
    def _first_match(rule: _Rule, walk: _Walk) -> str | None:
        """The program of the first command in the line ``rule`` matches anywhere in, and
        (1.3.10) of the first with the values the line gives its ``$`` words put in."""
        return next(
            (
                p
                for c in itertools.chain(walk.everything, walk.operand_forms)
                if (p := rule.matched_program(c)) is not None
            ),
            None,
        )

    def _redirect(
        self, walk: _Walk, argument: str, joined: bool = False, late: bool = False
    ) -> ShellCommandDecision | None:
        """The verdict the line's writes come to, or None when none is refused or asked
        about: a target ``redirect_deny`` names and ``redirect_allow`` does not is denied;
        a redirection target the shell decides when it runs is asked about with an ask rule
        in the policy, else denied. Since 1.3.2 the paths writers name in their arguments
        (``_Write.writer``) are read here too, each also as a directory
        (:func:`_directory_glob`), and an undecided one is held as an undecided read is
        (:meth:`_held`). Every target is read in each form the line gives it
        (:func:`_write_texts`: values put in, braces made, a glob as a pattern) and at each
        place (:func:`_write_paths`; a relative one under every directory the line changes
        to, :func:`_working_directories`), and a relative one is held when the line runs it
        in a directory it does not give (``cd "$D"``, ``find -execdir``). ``joined`` picks
        the pass over a source's name inside a writer's destination
        (:class:`_Destination`), which :meth:`_judge` runs after the read check, and
        ``late`` (1.3.3) the pass over the paths of the programs 1.3.2 did not read, joined
        or not (``_Destination.late``), which it runs with what it holds. Nothing is
        checked when ``redirect_deny`` is empty."""
        if not self.redirect_deny:
            return None
        places = _WritePlaces(walk)
        undecided: _Write | None = None
        held: _Write | None = None  # (1.3.2) held as an undecided read is
        opened: list[tuple[_Write, str]] = []  # (1.3.5) read after every other write
        # (1.3.5) a removal, or a write of find's actions, after every other write, so it
        # never spends the link budget those writes were read with in 1.3.4
        # (`_through_links`), and each only once (`_judged_once`)
        for write in _judged_once(walk.writes):
            if write.late != late or (not late and write.joined != joined):
                continue
            if (
                joined
                and write.base in self._literal_allow
                and not {_writer_name(write.program), _writer_name(write.operator)} & {"mv", "gmv"}
            ):
                continue  # (1.3.2) `cp x /dev/null` makes no name inside the null device
            texts, unknown, hold, lost = _write_texts(write, walk)
            if _INPUT_TARGET not in write.target:
                # (1.3.5) the form Windows opens when only a stream suffix holds the target's
                # `$` ('.mcp.json::$DATA'), read after the other writes (below)
                opened += [(write, text) for text in _opened_target(write.target)]
            if unknown and not write.writer:
                texts = []  # a redirection's undecided target is held as before 1.3.2
            # (1.3.5) a removal is held only where its forms were not all read: the walk's
            # hold for brace words covers a remover's own words, not find's starts and names
            unknown = ((unknown or hold) and not write.quiet) or lost
            for text in texts:
                found = self._write_text(text, write, places)
                if found:
                    return ShellCommandDecision(
                        "deny",
                        argument,
                        write.program,
                        f"redirect {found}",
                        "the command writes to a path it may not write",
                    )
                if found == "":
                    held = held or write
            if unknown and (write.writer or joined):
                held = held or write
            elif unknown:
                undecided = undecided or write
        for write, text in opened:
            # (1.3.5) after every write 1.3.4 read, so they never spend the link budget
            # those were read with (`_through_links`), and within the line's spellings
            # budget, charged once for each place the text is read at; past it, held
            places.spellings_left -= len(text) * (
                1 if text.startswith(("/", "~")) else 1 + len(places.directories)
            )
            if places.spellings_left < 0:
                held = held or write
                break
            found = self._write_text(text, write, places)
            if found:
                return ShellCommandDecision(
                    "deny",
                    argument,
                    write.program,
                    f"redirect {found}",
                    "the command writes to a path it may not write",
                )
            if found == "":
                held = held or write
        program = _option_variables_set(walk) if late else None
        if program is not None:
            held = held or _Write(program, _INPUT_TARGET, program, writer=True, late=True)
        found_held = []
        if undecided is not None:
            found_held.append(
                ShellCommandDecision(
                    "ask" if self._rules["ask"] else "deny",
                    argument,
                    undecided.program,
                    "redirect (undecided target)",
                    "a redirection target is not known until the shell runs it",
                )
            )
        if held is not None:
            # (1.3.2) asked about when the policy can ask, as an undecided read is
            found_held.append(
                self._held(
                    argument,
                    held.program,
                    "redirect (undecided target)",
                    "a path the command writes is not known until the shell runs it",
                )
            )
        return max(found_held, key=lambda d: _RANK[d.verdict]) if found_held else None

    def _write_text(self, text: str, write: _Write, places: _WritePlaces) -> str | None:
        """The ``redirect_deny`` glob one form of a write target meets (:meth:`_write_glob`,
        or for a glob :meth:`_glob_written`) at any place it may be, ``""`` when it is
        relative to a directory the line does not give, else None (1.3.2). A removal
        (``quiet``, 1.3.5) gets ``""`` only when a reading ran past its budget (a glob past
        :data:`_MAX_GLOB`, links past :data:`_MAX_LINK_PATHS` or :data:`_MAX_LINK_STEPS`):
        what the line gives is then not all read."""
        if write.anywhere:
            if text not in places.names:  # (1.3.5) once per line: a name is read anywhere
                places.names[text] = self._name_written(text)
            return places.names[text]
        relative = not text.startswith(("/", "~"))
        here = [text]
        if relative:
            here += [f"{directory}/{text}" for directory in places.directories]
        held = False
        spent = False  # (1.3.5) a reading ran past its budget
        if places.links:
            # (1.3.3) a link the line makes: `ln -s .git/hooks h && cp x h/pre-commit`
            through = _through_links(here, places.link_index, write.at, places.link_paths_left)
            places.link_paths_left = max(0, places.link_paths_left - len(through))
            held = any("$" in path for path in through)
            spent = _INPUT_TARGET in through
            # (1.3.5) a link to `$PWD/...` or `$HOME/...` read as `~+/...` or `~/...`, as a
            # write target is (`_tilde_form`); a write through it is still held
            here += [
                tilde
                for path in through
                if "$" not in (tilde := _tilde_form(path) if "$" in path else path)
            ]
        dots = write.dots or places.dots
        for place in here:
            for path in _write_paths(place):
                # (1.3.3) a profile firejail, or options valgrind, reads unasked: held, and
                # still read against the deny list (`cp -r x ~` may fill `~/.ssh` too)
                if places.firejail and _in_firejail_config(path, write):
                    held = True
                if places.valgrind and _in_valgrind_config(path):
                    held = True
                if _EXPANDING & set(path):
                    found = self._glob_written_forms(path, write, dots, places)
                else:
                    found = self._write_glob(path, write.writer and write.directory)
                if found:
                    return found
                if found == "":  # a glob past _MAX_GLOB
                    held = spent = True
        if write.quiet:
            # (1.3.5) held through a link the shell decides (`ln -s "$D" h && rm h/x`)
            return "" if spent or held else None
        if held or (relative and (write.elsewhere or places.directories.undecided)):
            return ""
        return None

    def _name_written(self, pattern: str) -> str | None:
        """The ``redirect_deny`` glob a name find's test ``pattern`` gives a path it hands a
        remover meets (1.3.5): any relative glob may sit below where find starts, so the
        name is read against the glob's last part and each of its directories that starts
        with a dot (``-name hooks.json``, ``-name .codex``). A name that starts with a
        wildcard (``-name '*.json'``) is a sweep, read only through where find starts, as
        ``rm -r build`` is; so is a part that starts with one (``*.pth``) or a plain-named
        directory (``data``, ``hooks``), which names no held file on its own. An absolute
        glob, or one under a home, is read only through the starts too, and one a
        ``redirect_allow`` glob holds whole is skipped. Find's wildcards match a leading
        dot. ``""`` past :data:`_MAX_GLOB`, which holds the removal."""
        if pattern[:1] in ("*", "?", "["):
            return None
        if len(pattern) > _MAX_GLOB:
            return ""
        folded = unicodedata.normalize("NFC", pattern).casefold()
        met: dict[str, bool] = {}  # many globs share a part (`hooks.json`)
        for glob, parts in _name_parts(self.redirect_deny, self.redirect_allow):
            for part in parts:
                if part not in met:
                    met[part] = _globs_meet(folded, part, dots=True)
                if met[part]:
                    return glob
        return None

    def _write_glob(self, target: str, writer: bool) -> str | None:
        """The ``redirect_deny`` glob a normalized write target meets, or None: as a file,
        unless a ``redirect_allow`` glob admits it, and (1.3.2) for a writer's path also as
        a directory it may write into (:func:`_directory_glob`). Read as written and
        (1.3.5) as Windows opens it: trailing dots, spaces and a stream suffix dropped
        (``tee .mcp.json.``), and an 8.3 short name read as each name of ``redirect_deny``
        it may stand for; ``""`` past the spellings read when no spelling is denied."""
        opened = _windows_form(target)
        shorts = short_name_forms(opened, self.redirect_deny)
        forms = (target, _fold_trailing_dots(target), opened, *(shorts or ()), *_byte_forms(target))
        for form in dict.fromkeys(forms):
            glob = self._target_glob(form, writer)
            if glob is not None:
                return glob
        return "" if shorts is None else None  # held only when no spelling is denied

    def _target_glob(self, target: str, writer: bool) -> str | None:
        """:meth:`_write_glob` for one spelling of the target."""
        glob = None
        if self.redirect_deny and _by_inode((target,)) and not self._write_allowed.match(target):
            return VOLUME_BY_INODE  # (1.3.7) a file named by its inode: no glob reads it
        if not self._write_allowed.match(target):
            # Whatever the case: macOS and Windows write ~/.ZSHRC to ~/.zshrc. The allow
            # globs above keep their case, since folding them would admit more. (1.3.2)
            # Folded too, after NFC: APFS reads `.baſhrc` as `.bashrc`.
            lower, *folded = _write_forms(target)
            if self._write_lower.match(lower) or any(
                self._write_folded.match(form) for form in folded
            ):
                glob = next(
                    g
                    for g in self.redirect_deny
                    if fnmatch.fnmatchcase(lower, g.lower())
                    or any(fnmatch.fnmatchcase(form, g.casefold()) for form in folded)
                )
        if glob is None and writer:
            # `mv payload sub/.git`, `tar -xf p.tar -C ~/.ssh`
            glob = _directory_glob(target, self.redirect_deny, self.redirect_allow)
        return glob

    def _glob_written_forms(
        self, path: str, write: _Write, dots: bool, places: _WritePlaces
    ) -> str | None:
        """:meth:`_glob_written` for the shell glob ``path`` as written and (1.3.5) as
        Windows opens it, as :meth:`_write_glob` reads a target: each component's trailing
        dots, spaces and stream suffix dropped, and each 8.3 short name read as each name of
        ``redirect_deny`` it may stand for (``cp x .clau?e/SETTIN~1.JSO``); ``""`` when a
        spelling ran past :data:`_MAX_GLOB` or past the spellings read, and none is
        denied. The further spellings are charged to ``places.spellings_left``, never the
        glob as written; past it, held."""
        found = self._glob_written(path, write, dots)
        if found:
            return found
        held = found == ""
        opened = _windows_form(path)
        shorts = short_name_forms(opened, self.redirect_deny)
        held = held or shorts is None
        for form in dict.fromkeys((opened, *(shorts or ()))):
            if form == path:
                continue
            places.spellings_left -= len(form)
            if places.spellings_left < 0:
                return ""  # more spellings than the check compares in one line
            found = self._glob_written(form, write, dots)
            if found:
                return found
            held = held or found == ""
        return "" if held else None

    def _glob_written(self, path: str, write: _Write, dots: bool) -> str | None:
        """The ``redirect_deny`` glob some expansion of the shell glob ``path`` meets
        (:func:`_globs_meet`), as a file and for a writer as a directory (the cuts of
        :func:`_glob_cuts`), unless a ``redirect_allow`` glob holds every expansion
        (1.3.2); ``""`` past :data:`_MAX_GLOB`. A name that starts with a wildcard names no
        dot file (bash's ``*`` skips a leading dot), so it is read only with ``dots``: a
        destination so named stays held (``sed -i s/a/b/ *.py`` is asked about, not refused
        for a ``sitecustomize.py`` it might edit), and a source's name lands in a destination
        read already (``cp -r src/* dist/`` is not refused). With ``dots`` such a name stands
        only for the dot files it matches (:func:`_dot_names`): ``find . -name '*.py' -exec
        cp {} out/ ';'`` meets ``.git`` rules, not ``sitecustomize.py``."""
        if len(path) > _MAX_GLOB:
            return ""
        head, slash, name = path.rstrip("/").rpartition("/")
        if name[:1] in ("*", "?", "["):
            holding = self._holding(head or slash, dots) if write.quiet else ()
            if holding:
                # (1.3.5) `rm .codex/*` sweeps a held directory: read whole against the
                # globs that hold it; a sweep of another directory (`rm *.json`,
                # `rm dist/*.json`) is read as `rm -r dist` is, but for its dot files
                return self._swept(path, holding, dots)
            if not dots:
                return None
            return next(
                (
                    found
                    for dotted in _dot_names(name)
                    if (found := self._glob_written(head + slash + dotted, write, dots))
                ),
                None,
            )
        if any(_glob_within(path, allowed) for allowed in self.redirect_allow):
            return None
        folded = unicodedata.normalize("NFC", path).casefold()
        if self.redirect_deny and _globbed_by_inode(folded, dots):
            return VOLUME_BY_INODE  # (1.3.7)
        deny = self.redirect_deny
        if write.quiet:  # (1.3.5) a wildcard-led directory part sweeps, as a name does
            past = {g for g in _plain_directory_globs(deny) if _swept_past(folded, g)}
            deny = tuple(g for g in deny if g not in past) if past else deny
        glob = next(
            (g for g in deny if _globs_meet(folded, g.casefold(), dots=dots)),
            None,
        )
        if glob is None and write.writer and write.directory:
            glob = next(
                (g for cut, _, g in _glob_cuts(deny) if _globs_meet(folded, cut, dots=dots)),
                None,
            )
        return glob

    def _holding(self, head: str, dots: bool) -> tuple[str, ...]:
        """The ``redirect_deny`` globs with a path below ``head`` (1.3.5): those cut at a
        ``/`` (:func:`_glob_cuts`) where ``head`` meets the cut, ``head`` being the
        directory a removal's wildcard-led glob sweeps (``/`` for ``/*``, ``""`` for one
        in the line's own directory, which is read only for its dot files: a plain listed
        name there, ``opencode.json``, would refuse ``rm -f *.json``); none when a
        ``redirect_allow`` glob admits every path below it."""
        if not head:
            return ()
        cuts = _glob_cuts(self.redirect_deny)
        if _EXPANDING & set(head):
            folded = unicodedata.normalize("NFC", head).casefold()
            held = (g for cut, _, g in cuts if _globs_meet(folded, cut, dots=dots))
        else:
            if _admits_directory(head, self.redirect_allow):
                return ()
            forms = _write_forms(_normalized_target(head))
            held = (
                g for cut, _, g in cuts if any(fnmatch.fnmatchcase(form, cut) for form in forms)
            )
        return tuple(dict.fromkeys(held))

    def _swept(self, path: str, holding: tuple[str, ...], dots: bool) -> str | None:
        """The glob of ``holding`` the removed shell glob ``path`` meets (1.3.5), as a file
        or as a directory it may remove (the glob's own cuts), unless a ``redirect_allow``
        glob holds every expansion."""
        if not holding or any(_glob_within(path, allowed) for allowed in self.redirect_allow):
            return None
        folded = unicodedata.normalize("NFC", path).casefold()
        past = {g for g in _plain_directory_globs(holding) if _swept_past(folded, g)}
        holding = tuple(g for g in holding if g not in past)
        found = next((g for g in holding if _globs_meet(folded, g.casefold(), dots=dots)), None)
        if found is None:
            found = next(
                (g for cut, _, g in _glob_cuts(holding) if _globs_meet(folded, cut, dots=dots)),
                None,
            )
        return found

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


class _InterpreterPlace(NamedTuple):
    """(1.3.10) Where :meth:`_Walk.command` met an interpreter command, as it walks the
    commands the command runs: the depth, the input a wrapper adds (``fed``,
    ``extended``, ``marker``), the scope, whether it is walked beside the line, and the
    names and starts ``find`` gives ``{}`` there; whether a command that starts it feeds
    its stdin (``split --filter=CMD``, ``git -c core.pager=CMD``); and whether it runs in
    a directory find goes to (``-execdir``), where what it writes is not placed."""

    depth: int
    fed: bool
    extended: bool
    marker: str | None
    scope: tuple[int, ...]
    beside: bool
    find_named: tuple[str, ...] | None
    find_starts: tuple[str, ...] | None
    stdin: bool = False
    elsewhere: bool = False


#: (1.3.10) The characters of command text the walk of a line's readings' modules may walk,
#: per character of the line, and at least: past them the line is refused
#: (:meth:`_Walk._first_walk`). One walk of each reading's commands is what a line with a
#: few interpreters needs; a value per depth of a nested module chain is quadratic.
_MODULE_WORK = 4
_MODULE_WORK_FLOOR = 1024


def _drop_last(items: list[Any], item: Any) -> None:
    """(1.3.10) Remove the last entry of ``items`` equal to ``item`` (one a walk added; a
    sort may have moved it from the end)."""
    for index in range(len(items) - 1, -1, -1):
        if items[index] == item:
            del items[index]
            return


#: (1.3.10) No entry, for an undo step that removes a key a walk added.
_ABSENT = object()


#: (1.3.10) an entry of :attr:`_Walk._interpreters`
_Interpreted = tuple[_Interpreter, list[str], tuple[int, ...] | None, bool, int, _InterpreterPlace]

#: (1.3.10) What :class:`_Walk` records of the line's shell variables, and the caches worked
#: out from it: put back after the commands a Python module runs are walked, as a module
#: sets no shell variable (:meth:`_Walk._walk_commands`).
_VARIABLE_STATE = (
    *("values", "arrays", "assigned", "assignments", "reset", "reset_all", "sure"),
    *("read_sure", "plain_places", "assign_places", "reset_places", "reset_all_places"),
    *("value_places", "functions", "make_risky", "body_line", "_places_sorted"),
    "_name_lengths",
    "keyword_values",
)


@dataclass
class _Walk:
    """Every command a line runs (wrappers and what they launch), the innermost ones, and
    the redirections that write, from the line and from the lines wrappers run."""

    everything: list[list[str]] = field(default_factory=list)
    #: (1.3.4) calls of a function named like a prefix a further reading drops (``exec -p``)
    called: list[list[str]] = field(default_factory=list)
    #: Beside ``everything`` (1.3.0): where each command sits, for :meth:`known_argvs`.
    everything_at: list[tuple[int, ...] | None] = field(default_factory=list)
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
    #: Beside ``everything`` (0.21.0, for the read and URL checks): each command's words as
    #: written, git's global options and the options that name a program included, and
    #: whether a wrapper adds words to it when it runs (``xargs`` input, ``find -exec {}``).
    raw: list[list[str]] = field(default_factory=list)
    feeds: list[bool] = field(default_factory=list)
    #: Beside ``raw``: how many of its words are the command's own, the program and its
    #: options; a wrapper's later words are the command it runs, read there. And the lines
    #: its words name for a shell to run (``git config core.pager 'cat x'``, ``rsync -e``),
    #: walked as commands of their own.
    own: list[int] = field(default_factory=list)
    lines: list[frozenset[str]] = field(default_factory=list)
    #: The values the line gives its variables (``NAME=value`` before a command or alone,
    #: ``export NAME=value``), for the read and URL checks: ``X=~/.aws; cat $X/credentials``.
    values: dict[str, list[str]] = field(default_factory=dict)
    #: The files the line's redirections read (``< file``), and the words the shell still
    #: decides: those with a ``$``, and those it expands against the file system (0.21.0).
    reads: list[_Write] = field(default_factory=list)
    dollar: set[str] = field(default_factory=set)
    #: (1.3.3) the words holding a ``$`` the shell may split into several (unquoted, or
    #: ``"$@"``): a writer reads them as options it cannot see.
    split: set[str] = field(default_factory=set)
    #: (1.3.3) the links the line makes (:func:`_links_made`), which a write may go through
    links: list[_Link] = field(default_factory=list)
    #: (1.3.3) a glob that may expand to an option of a writer or launcher:
    #: ``(program, glob, place, values only)`` (:func:`_planted_globs`).
    planted: list[tuple[str, str, tuple[int, ...] | None, bool]] = field(default_factory=list)
    #: (1.3.4) words among an interpreter's options that vanish under ``nullglob`` and that
    #: zsh's ``EXTENDED_GLOB`` reads as patterns (:func:`_shifting_words`), ``(program,
    #: word, place)``: planted once the walk finds the line may turn the option on.
    vanishing: list[tuple[str, str, tuple[int, ...] | None]] = field(default_factory=list)
    patterns: list[tuple[str, str, tuple[int, ...] | None]] = field(default_factory=list)
    globbed: set[str] = field(default_factory=set)
    #: Words holding a ``$'...'`` or ``$"..."`` string, with the text bash gives them, and
    #: the variables the line gives an array (``NAME=(...)``), whose values it does not read.
    decoded: dict[str, str] = field(default_factory=dict)
    arrays: set[str] = field(default_factory=set)
    #: The text of each ``<<<`` here-string: a line handed to the command's stdin.
    herestrings: list[str] = field(default_factory=list)
    #: Each ``NAME=value`` the line assigns (before a command, alone, or through ``export``),
    #: read as a path: the program the variable configures opens it.
    assignments: list[tuple[str, str]] = field(default_factory=list)
    #: The further readings :meth:`ShellCommandPolicy.decide` takes (1.2.0): 1 scans each
    #: ``$'...'`` / ``$"..."`` word as bash gives it, 2 as zsh does (``_Line.mode``), and
    #: both read a command after a shell keyword or a precommand word (``time``, ``!``,
    #: ``{``, ``then``, ``exec``, ``command``) as that command. 0 is the line as written.
    decode: int = 0
    #: Every text a written spelling can have (``_Line.meanings``), for the read checks.
    meanings: dict[str, list[str]] = field(default_factory=dict)
    #: (1.3.7) ``_Line.byte_meanings`` of every line the walk scanned, for the read checks.
    byte_meanings: dict[str, list[str]] = field(default_factory=dict)
    zsh_differs: bool = False
    #: (1.3.7) ``_Line.byte_readings`` of every line the walk scanned.
    byte_readings: set[int] = field(default_factory=set)
    #: ``_Line.plain`` of every line the walk scanned (1.2.0).
    plain: set[str] = field(default_factory=set)
    #: Whether a line the walk scanned has a pipe or an input redirection (``<``, ``<<``,
    #: ``<<<``, ``<>``, ``<&``), 1.2.1: a shell su opens there may read its commands from it.
    stdin_fed: bool = False
    #: (1.2.1) Beside ``raw``: where each command sits (:attr:`_Segment.at`; None for an
    #: argv given whole). Beside ``herestrings``: where each sits. Per variable, where the
    #: line surely gives it a value (a plain ``NAME=value`` alone, an ``export NAME=value``,
    #: a ``for NAME in`` list): :meth:`sure_of`. And how many lines the walk numbered.
    raw_at: list[tuple[int, ...] | None] = field(default_factory=list)
    herestring_at: list[tuple[int, ...]] = field(default_factory=list)
    #: Variables a command may set to a value the line does not show (:func:`_reset_variables`).
    reset: set[str] = field(default_factory=set)
    #: A sourced file or an eval of a `$` may set any variable: none is sure (1.2.1).
    reset_all: bool = False
    #: Whether a command's program is input xargs or find puts there (`xargs -I{} {} serve`,
    #: a bare `env` xargs hands words), 1.2.1: the install checks cannot name it.
    input_program: bool = False
    #: With ``lenient_vars`` a ``NAME=value`` that changes the program is dropped, not
    #: refused: ``airlock run`` lists installs that way, and its checks follow ``PATH``.
    lenient_vars: bool = False
    sure: dict[str, dict[tuple[int, ...], tuple[int, ...]]] = field(default_factory=dict)
    #: (1.3.4) the scope of each command that is plain apart from a here-string in its line
    #: (:attr:`_Segment.loose` in a line with no heredoc body), by its place: for the
    #: run-time reading only
    plain_places: dict[tuple[int, ...], tuple[int, ...]] = field(default_factory=dict)
    #: (1.3.4) like ``sure``, for names a ``read`` sets from a literal here-string in a
    #: plain command: for the run-time reading only, never ``sure_of``, which the read
    #: checks' holds depend on
    read_sure: dict[str, dict[tuple[int, ...], tuple[int, ...]]] = field(default_factory=dict)
    line_count: int = 0
    #: (1.3.2) While a ``find`` command's own commands are walked: the name its ``-name``
    #: gives each path it puts where ``{}`` is (:func:`_find_names`).
    find_named: tuple[str, ...] | None = None
    #: (1.3.5) and where it starts (:func:`_find_starts`); None for xargs' input
    find_starts: tuple[str, ...] | None = None
    #: :meth:`known_argvs`, worked out once the walk is done (1.3.0).
    _known: list[list[str]] | None = field(default=None, repr=False)
    #: (1.3.0, for :meth:`known_argvs`) where each name is assigned, and where a command
    #: that may reset it or every name sits, per scope, in commands the shell surely runs
    #: in the line's own shell (:attr:`_Segment.loose`): a subshell's, a background job's
    #: or a function body's reset cannot touch the line's value
    assign_places: dict[tuple[str, tuple[int, ...]], list[tuple[int, ...]]] = field(
        default_factory=dict
    )
    reset_places: dict[tuple[str, tuple[int, ...]], list[tuple[int, ...]]] = field(
        default_factory=dict
    )
    reset_all_places: dict[tuple[int, ...], list[tuple[int, ...]]] = field(default_factory=dict)
    #: (1.3.0) each value a name is given, with where: the value at a command is the one
    #: its latest sure assignment gave, and those of the unsure ones between them
    value_places: dict[str, list[tuple[tuple[int, ...], str]]] = field(default_factory=dict)
    #: (1.3.0) a segment's line holds a heredoc body (:attr:`_Segment.body_line`)
    body_line: bool = False
    #: (1.3.1) a value the line gives runs something when make expands it (linear: set as
    #: each value is recorded, never by scanning every value at each make)
    make_risky: bool = False
    _places_sorted: bool = field(default=False, repr=False)
    _name_lengths: list[int] | None = field(default=None, repr=False)
    _may_set: frozenset[str] | None = field(default=None, repr=False)
    _values_with: _ValuesWith | None = field(default=None, repr=False)  # (1.3.10)
    _operand_seen: set[tuple[str, ...]] = field(default_factory=set, repr=False)
    _operand_work: int | None = field(default=None, repr=False)
    #: (1.3.3) the interpreters' commands with a ``$`` word, read again once the line is
    #: walked (:meth:`_interpreter_values_again`)
    #: each interpreter command with a ``$`` word: its reader, words, place, whether it is
    #: plain, and the ``id`` of the words :attr:`everything` holds for it (1.3.4), and
    #: (1.3.10) where the walk met it
    _interpreters: list[_Interpreted] = field(default_factory=list, repr=False)
    #: (1.3.10) the readings of those words that run a module, with where the interpreter
    #: sits, for :meth:`_walk_readings`; and the commands walked at each place so far
    _readings: list[tuple[_InterpreterPlace, tuple[int, ...] | None, _ModuleReading]] = field(
        default_factory=list, repr=False
    )
    _walked: set[tuple[object, ...]] = field(default_factory=set, repr=False)
    #: (1.3.10) while the commands a reading's module runs are walked (:meth:`command`):
    #: each command walked with the walk as it began it, by its words and place, with the
    #: least depth it was walked at and how much deeper it went; whether the walk is still
    #: as it began this module's commands (no variable recorded, no text tokenized); how
    #: often text was tokenized; the walk's variables as it began the round; the deepest
    #: command; the characters of command text still to walk; and the length of the line
    _module_walk: bool = field(default=False, repr=False)
    _module_walked: dict[tuple[object, ...], tuple[int, int]] = field(
        default_factory=dict, repr=False
    )
    _module_clean: bool = field(default=False, repr=False)
    _module_texts: int = field(default=0, repr=False)
    _module_mark: tuple[object, ...] = field(default=(), repr=False)
    _module_deepest: int = field(default=0, repr=False)
    _module_work: int = field(default=0, repr=False)
    _line_length: int = field(default=0, repr=False)
    #: (1.3.10) while a find action that runs elsewhere (``-execdir``) is walked
    _elsewhere: bool = field(default=False, repr=False)
    #: (1.3.10) while a command an option or a pager variable starts is walked, or what it
    #: runs: the program that starts it feeds its stdin
    _fed_stdin: bool = field(default=False, repr=False)
    #: (1.3.10) each command with the values the line gives its ``$`` words put in
    #: (:func:`_operand_values`): a deny rule reads them as it reads the command
    #: (``X=-R; chmod $X 777 /tmp/x``)
    operand_forms: list[list[str]] = field(default_factory=list)
    #: (1.3.10) the commands whose ``$`` words take more value combinations than
    #: :func:`_operand_values` puts in: refused where a deny or ask rule names their program
    operands_cut: list[list[str]] = field(default_factory=list)
    #: (1.3.10) each literal array the line assigns, by name (:func:`_array_elements`)
    array_values: dict[str, list[list[str]]] = field(default_factory=dict)
    #: (1.3.10) the first refusal such an interpreter meets: :meth:`of` raises it once the
    #: line is walked (:meth:`_defer`)
    _deferred: _Unanalyzable | None = field(default=None, repr=False)
    #: (1.3.10) undo steps for :data:`_VARIABLE_STATE` while :meth:`_mark` has one open
    _journal: list[Callable[[], object]] | None = field(default=None, repr=False)
    _journal_depth: int = field(default=0, repr=False)
    #: (1.3.10) in a reading that drops keywords and precommand words, the values the words
    #: after them assign (``{ X=-e1``, ``then M=-m``): an interpreter's readings read them
    #: (:meth:`_line_values`), as the first reading does from the words with the keywords
    keyword_values: list[tuple[str, str]] = field(default_factory=list)
    #: (1.3.4) the functions the lines the walk scanned define (:attr:`_Line.functions`)
    functions: set[str] = field(default_factory=set)
    #: (1.3.4) The variables each command has the shell evaluate again
    #: (:func:`_re_evaluated_names`), with its words' ``id`` and whether it is plain, and
    #: whether a word holds :data:`_RERUN_CODE`: read once the whole line is walked
    #: (:meth:`_refuse_re_evaluated`).
    rerun: list[tuple[tuple[tuple[str, bool], ...], int, bool]] = field(default_factory=list)
    #: (1.3.4) the same, for the names a command's operands name (:func:`_operand_names`)
    rerun_operands: list[tuple[tuple[tuple[str, bool], ...], int, bool]] = field(
        default_factory=list
    )
    rerun_code: bool = False
    #: (1.3.11) Which text of each line the walk scans (:func:`_segments`): as written (0),
    #: or with its backslash-newlines deleted as bash and zsh (:data:`_JOINED_BASH`) or dash
    #: (:data:`_JOINED_DASH`) delete them; and whether a line it scanned holds one.
    joined: int = 0
    continued: bool = False
    #: (1.3.11) in the bash text, whether dash's text of a line it scanned differs
    dash_differs: bool = False
    #: (1.3.11) whether a line it scanned holds a carriage return no line feed follows,
    #: which the joined texts read as a word character (:attr:`_Line.cr_word`)
    carriage: bool = False

    def next_line(self) -> int:
        """A number for the next line the walk scans (1.2.1)."""
        self.line_count += 1
        return self.line_count

    def changed_names(self) -> frozenset[str]:
        """The variables the line sets, or may set to a value it does not show (1.3.2), by
        name (``DIRSTACK[1]`` is ``DIRSTACK``), ``"*"`` when anything may be set."""
        names = {name.partition("[")[0] for name in self.assigned | self.reset}
        return frozenset(names | ({"*"} if self.reset_all else set()))

    def may_set(self) -> frozenset[str]:
        """:meth:`changed_names`, and (1.3.3) the variables a command sets after compound
        words and prefixes (``{ HOME=x; ...; }``, ``then local HOME=x``), which the walk
        does not record as assignments, and a ``for`` / ``select`` variable; worked out
        once per walk."""
        if self._may_set is None:
            names = set(self.changed_names()) | set(self.values)
            for argv in self.everything:
                index = 0
                while index < len(argv) and (
                    argv[index] in _COMMAND_PREFIXES or argv[index] in _COMPOUND_WORDS
                ):
                    index += 1
                if index:
                    names.update(n.partition("[")[0] for n in _assigned_names(argv[index:]))
            self._may_set = frozenset(names)
        return self._may_set

    def known_argvs(self) -> list[list[str]]:
        """Each command whose program word is a ``$`` value the line surely gives, with that
        word replaced by each value (1.3.0): ``X=rm; $X -rf /tmp/x`` gives
        ``rm -rf /tmp/x``. A value with spaces is also read split, as an unquoted word is.
        :meth:`ShellCommandPolicy._decide` decides each as a command of its own and keeps
        the worse verdict, so they only add refusals; a value the line may not have set at
        that command (:meth:`set_before`) gives none, and ``default`` still decides."""
        if self._known is not None:
            return self._known
        found: list[list[str]] = []
        seen: set[tuple[str, ...]] = set()
        keyword: dict[str, list[str]] = {}  # (1.3.10) `{ X=cp; }; $X a .git/hooks/x`
        for name, value in self.keyword_values:
            if "$" not in value and "`" not in value:
                keyword.setdefault(name, []).append(value)
        for argv, at in zip(self.everything, self.everything_at, strict=True):
            word = argv[0] if argv else ""
            if "$" not in word:
                continue
            forms = self._known_forms(word, at)
            named = _ARRAY_WORD.fullmatch(word) if keyword else None
            if named is not None and named.group(3) is None:
                given = keyword.get(named.group(1) or named.group(2) or "", [])
                forms = [*forms, *(value for value in given if value not in forms)]
            if self.joined:
                # (1.3.11) `eval "$X"` reads the value as a line, deleting its pairs
                dash = self.joined == _JOINED_DASH
                joined = [_joined(form, dash=dash) for form in forms if _continues(form)]
                forms = [*forms, *(form for form in dict.fromkeys(joined) if form not in forms)]
            for form in forms:
                split = form.split()
                for words in ([form], split) if len(split) > 1 else ([form],):
                    command = [*words, *argv[1:]]
                    if tuple(command) not in seen:
                        seen.add(tuple(command))
                        found.append(command)
        self._known = found
        return found

    def _usable(self, name: str) -> list[str] | None:
        """The values the line gives ``name``, or None when there are more than the check
        follows or one is itself a ``$`` or a substitution (``Y=$X``)."""
        given = self.values.get(name, [])
        if len(given) > _MAX_VARIANTS or any("$" in v or "`" in v for v in given):
            return None
        return given

    def _values_at(self, name: str, at: tuple[int, ...] | None) -> list[str] | None:
        """What ``$name`` surely holds at ``at`` (1.3.0), or None when nothing sure: the
        value its latest sure assignment before ``at`` gave (:meth:`_latest_sure`), with
        those of any assignment between the two, which may have run. In a line with a
        heredoc body, or when that assignment gave no value the walk read (``export X``),
        every value the line gives, which can only add refusals. None, too, past
        :data:`_MAX_VARIANTS` values or for one holding a ``$`` or a substitution."""
        latest = self._latest_sure(name, at)
        if latest is None or at is None:
            return None
        entries = self.value_places.get(name, [])
        index = bisect.bisect_left(entries, (latest,))
        if self.body_line or index >= len(entries) or entries[index][0] != latest:
            return self._usable(name)
        chosen: list[str] = []
        stop = index + 4 * _MAX_VARIANTS  # past it, every value: linear, and only stricter
        while index < len(entries) and entries[index][0] < at:
            if index >= stop:
                return self._usable(name)
            place, value = entries[index]
            index += 1
            if place != latest and at[: len(place)] == place:
                continue  # the command's own text (`X=ls eval $X`): it runs after
            if "$" in value or "`" in value:
                return None
            if value not in chosen:
                chosen.append(value)
                if len(chosen) > _MAX_VARIANTS:
                    return None
        return chosen

    def _known_forms(self, word: str, at: tuple[int, ...] | None) -> list[str]:
        """``word`` with each ``$NAME`` / ``${NAME}`` (and ``${NAME-WORD}``,
        ``${NAME:-WORD}``, ``${NAME?}``, ``${NAME:+WORD}`` and the like) replaced by what
        the line surely gives it at ``at``; [] when an expansion has nothing sure, or the
        word holds another one. A bare name reads as :func:`_expansion_values` does:
        ``$Xm`` (``$X'm'``) may be ``X``'s value then ``m``, and each sure name that is a
        prefix of it counts; an unsure one is skipped. At most :data:`_MAX_KNOWN_FORMS`."""
        lengths = self._name_lengths
        if lengths is None:
            lengths = sorted({len(name) for name in self.values})
            self._flag("_name_lengths", lengths)
        choices: list[list[str]] = []
        position = 0
        for match in _EXPANSION.finditer(word):
            choices.append([word[position : match.start()]])
            braced, bare = match.group(1), match.group(2)
            given: list[str] = []
            if bare is not None:
                for length in lengths:
                    if length > len(bare):
                        break
                    key = bare[:length]
                    usable = self._values_at(key, at) if key in self.values else None
                    if usable is not None:
                        given += [value + bare[length:] for value in usable]
            else:
                parsed = _BRACED.fullmatch(braced)
                if parsed is None or parsed.group(1):
                    return []  # ${1}, ${#X}, ${!X}: not read here
                name, rest = parsed.group(2), parsed.group(3)
                usable = self._values_at(name, at)
                if usable is None:
                    return []
                # (1.3.4) a scalar's `${X[@]}`, `${X[*]}`, `${X[0]}` is its value
                rest = re.sub(r"^\[[^\]]*\]", "", rest, count=1)
                operator = _GIVING.fullmatch(rest) if rest else None
                if rest and operator is None:
                    return []  # ${X%y}, ${X/a/b}, ${X:2}: computed
                colon, kind, other = operator.groups() if operator else ("", "", "")
                if "$" in other or "`" in other:
                    return []
                if kind in ("", "-", "=", "?"):
                    # the value; an empty one under `:-` / `:=` gives the word instead
                    empty = colon and kind in ("-", "=") and "" in usable
                    given = [*usable, *([other] if empty else [])]
                else:  # `+`: the word, when the value is set (and, with `:`, not empty)
                    given = [other] if not colon or any(usable) else []
            if not given:
                return []
            choices.append(given)
            position = match.end()
        choices.append([word[position:]])
        if any("$" in piece for literal in choices[::2] for piece in literal):
            return []
        forms = (
            "".join(parts)
            for parts in itertools.islice(itertools.product(*choices), _MAX_KNOWN_FORMS)
        )
        return [form for form in forms if form and not _EXPANDING & set(form)]

    def _sort_places(self) -> None:
        if not self._places_sorted:
            for places in (
                *self.assign_places.values(),
                *self.reset_places.values(),
                *self.reset_all_places.values(),
            ):
                places.sort()
            for entries in self.value_places.values():
                entries.sort()
            self._flag("_places_sorted", True)

    def set_before(self, name: str, at: tuple[int, ...] | None) -> bool:
        """Whether ``$name`` at ``at`` surely holds a value the line gave it (1.3.0)."""
        return self._latest_sure(name, at) is not None

    def _latest_sure(self, name: str, at: tuple[int, ...] | None) -> tuple[int, ...] | None:
        """Where the assignment ``$name`` at ``at`` surely takes its value from (1.3.0,
        for :meth:`known_argvs`), or None: its latest assignment before ``at`` in a scope
        that reaches it, in a command the shell surely runs in the line's own shell
        (:attr:`_Segment.loose`), with no such command between them that may reset it
        (``read``, ``unset``, a sourced file, ``eval`` of a ``$``). A reset before that
        assignment, or after ``at``, does not count, and neither does the command whose own
        text ``at`` sits in (``eval $X``: its words are expanded before it runs). In a line
        with a heredoc body no reset counts: the body is scanned as commands, and bash
        never runs it."""
        if at is None or name not in self.values:
            return None
        self._sort_places()
        scopes = [at[:length] for length in range(1, len(at) + 1)]
        latest: tuple[int, ...] | None = None
        for scope in scopes:
            places = self.assign_places.get((name, scope))
            if not places:
                continue
            index = bisect.bisect_left(places, at) - 1
            while index >= 0 and at[: len(places[index])] == places[index]:
                index -= 1
            if index >= 0 and (latest is None or places[index] > latest):
                latest = places[index]
        if latest is None or self.body_line:
            return latest
        for scope in scopes:
            for places in (self.reset_places.get((name, scope)), self.reset_all_places.get(scope)):
                if places and _a_place_between(places, latest, at):
                    return None
        return latest

    def sure_of(self, name: str, at: tuple[int, ...] | None) -> bool:
        """Whether ``$name`` at ``at`` surely has a value the line gives (1.2.1): one the
        same line gave it earlier, in a plain command. Until 1.2.1 any value anywhere in
        the line counted, so ``F=x true; cat "$F"`` read ``x``, which the shell never puts
        in: a prefix assignment sets only the command's environment."""
        if at is None or self.reset_all or name in self.reset:
            return False
        return _reaches(self.sure.get(name), at)

    def read_sure_of(self, name: str, at: tuple[int, ...] | None) -> bool:
        """(1.3.4) Whether a ``read`` in a plain command before ``at`` surely set ``name``
        from a literal here-string (``read f <<< app.js; node "$f"``): for the run-time
        reading only."""
        return at is not None and not self.reset_all and _reaches(self.read_sure.get(name), at)

    @classmethod
    def of(
        cls,
        command: Any,
        *,
        decode: int = 0,
        stdin_fed: bool = False,
        lenient_vars: bool = False,
        joined: int = 0,
    ) -> _Walk:
        if isinstance(command, bytes):
            try:
                command = command.decode("utf-8")
            except UnicodeDecodeError as exc:
                raise _Unanalyzable("it is not UTF-8 text") from exc
        walk = cls(decode=decode, joined=joined)
        walk.stdin_fed = stdin_fed
        walk.lenient_vars = lenient_vars
        if isinstance(command, str):
            walk._line_length = len(command)
            segments = _segments(command, walk)
        elif isinstance(command, list | tuple) and all(isinstance(a, str) for a in command):
            walk._line_length = _length(list(command))
            segments = [list(command)]
        else:
            raise _Unanalyzable(f"it is a {type(command).__name__}, not text or an argv list")
        if not any(_command_words(segment) for segment in segments):
            raise _EmptyLine("it is empty")
        first: _Unanalyzable | None = None
        for segment in segments:
            # (1.3.10) a segment refused leaves the rest walked, for the hosts they name: a
            # URL whose host no reading can judge stays the reason, which shadow mode never
            # waives (`python3 -c 1; curl http://[::1]x/`); the first refusal is raised, and
            # a shape a reader did not expect is one
            try:
                walk.command(segment, 0)
            except _Unanalyzable as why:
                first = first or walk._deferred or why
            except _READER_ERRORS:
                first = first or walk._deferred or _Unanalyzable("it cannot be read")
        if first is not None:
            first.walk = walk
            raise first
        try:
            walk._raise_deferred()
            if walk.links:
                _refuse_descriptor_links(walk)
            walk._read_interpreters()
            walk._raise_deferred()
            walk._refuse_re_evaluated()
            walk._hold_shifting_words()
        except _Unanalyzable as why:
            # (1.3.10) every segment was walked: the hosts they name are read for the reason
            why.walk = walk
            raise
        except _READER_ERRORS as exc:
            unread = _Unanalyzable("it cannot be read")
            unread.walk = walk
            raise unread from exc
        return walk

    def _hold_shifting_words(self) -> None:
        """(1.3.4) Hold the words :func:`_shifting_words` found where the line may turn on
        the option that changes them (:func:`_sets_glob_option`): bash's ``nullglob`` or
        zsh's ``NULL_GLOB`` (letter ``-G``, and ``emulate csh``'s ``CSH_NULL_GLOB``), and
        zsh's ``EXTENDED_GLOB``, as globs that may expand to an option."""
        for words, names, letter, emulations in (
            (self.vanishing, ("nullglob",), "G", ("csh",)),
            (self.patterns, ("extendedglob",), None, ()),
        ):
            if words and _sets_glob_option(self, names, letter, emulations):
                for program, word, at in words:
                    if (program, word, at, False) not in self.planted:
                        self.planted.append((program, word, at, False))

    def _refuse_re_evaluated(self) -> None:
        """(1.3.4) Refuse a line that has the shell evaluate a variable's value again
        (:func:`_re_evaluated_names`) where it holds text that runs a command there
        (:data:`_RERUN_CODE`) in any word or here-string, which may reach the value in ways
        the walk does not follow, and otherwise where the value may run a command or assign
        (:func:`_refuse_values_run_again`), read once the whole line is walked. A name an
        operand names (:func:`_operand_names`) is read without the line's "any variable"
        (:attr:`_RunTime.every`): the command naming it is what makes it (``unset "$G"``
        may clear any variable, and gives none a value), and a command that may give any
        variable a value that way is refused where it is read."""
        if not self.rerun and not self.rerun_operands:
            return
        if self.rerun_code or any(_RERUN_CODE.search(text) for text in self.herestrings):
            raise _Unanalyzable("it evaluates again text it holds")
        run_time, fed = self._run_time()
        values, _added = self._line_values()
        for name, value in fed:
            given = values.setdefault(name, [])
            if value not in given:
                given.append(value)
        for named, owner, plain in self.rerun:
            _refuse_values_run_again(named, values, run_time, self.arrays, owner=owner, plain=plain)
        operand_time = replace(run_time, every=False)
        for named, owner, plain in self.rerun_operands:
            _refuse_values_run_again(
                named, values, operand_time, self.arrays, owner=owner, plain=plain
            )

    def _read_interpreters(self) -> None:
        """(1.3.10) Read each interpreter's ``$`` words again once the whole line is walked
        (:meth:`_interpreter_values_again`, :meth:`_interpreter_run_time_words`), then walk
        the commands each reading's modules run where the interpreter sits
        (:meth:`_walk_readings`); an interpreter those commands hold is read the same way.
        Links they make are read as the line's are (:func:`_refuse_descriptor_links`)."""
        links, commands = len(self.links), len(self.everything)
        budget = [2 * _MAX_VARIANTS * (1 + len(self._interpreters))]
        self._module_work = _MODULE_WORK * self._line_length + _MODULE_WORK_FLOOR
        start = 0
        values: dict[str, list[str]] | None = None
        while start < len(self._interpreters):
            entries = self._interpreters[start:]
            start = len(self._interpreters)
            self._interpreter_values_again(entries)
            values = self._interpreter_run_time_words(entries)
            self._module_mark = self._variable_mark()
            self._walk_readings(budget)
        if values is not None:
            # once, with every interpreter: per round it was quadratic in a nested chain
            self._hold_valued_globs(values)
        if self.links and (len(self.links) > links or len(self.everything) > commands):
            _refuse_descriptor_links(self)

    def _walk_readings(self, budget: list[int]) -> None:
        """(1.3.10) Walk the commands each reading of an interpreter's words runs
        (:func:`_interpreter_values`, :func:`_read_unset`) where the interpreter sits, as
        :meth:`command` walks those of the words as written: in the directory the line has
        changed to there, with the values it gives and the stdin it feeds; and record where
        the module writes (:func:`_python_module_writes`). Each set of commands is walked
        once per place; past ``budget`` sets the line is refused, as what is left would go
        unread."""
        while self._readings:
            pending, self._readings = self._readings, []
            for place, at, reading in pending:
                words = None if reading.commands else tuple(reading.words)
                key = (place, at, _commands_key(reading.commands), words)
                if key in self._walked:
                    continue
                self._walked.add(key)
                budget[0] -= 1
                if budget[0] < 0:
                    raise _Unanalyzable("its readings run more modules than the policy reads")
                program = _program(reading.words[0])
                self.writes += [
                    _Write(
                        found.option,
                        found.target,
                        program,
                        at,
                        writer=True,
                        directory=found.directory,
                        late=True,
                        elsewhere=place.elsewhere,
                    )
                    for found in _python_module_writes(reading.words, place.extended)
                ]
                self._walk_commands(place, at, reading.commands)

    def _walk_commands(
        self, place: _InterpreterPlace, at: tuple[int, ...] | None, commands: list[Inner]
    ) -> None:
        """(1.3.10) Walk ``commands`` as :meth:`command` walks what an interpreter at
        ``place`` runs. A Python module sets no shell variable, so what the walk records of
        the line's variables (:data:`_VARIABLE_STATE`) is put back as it was: ``python3
        $NOPE -m mapfile X && cat $X/.env`` still reads ``$X/.env`` as written. A command
        walked already at that place, here or nearer the line, is not walked again
        (:meth:`_walked_already`)."""
        named, starts = self.find_named, self.find_starts
        walking, stdin, away = self._module_walk, self._fed_stdin, self._elsewhere
        written = len(self.writes)
        mark: int | None = None
        first: _Unanalyzable | None = None
        try:
            self.find_named, self.find_starts = place.find_named, place.find_starts
            self._module_walk, self._module_clean = True, True
            self._fed_stdin, self._elsewhere = place.stdin, place.elsewhere
            context = (place.fed, place.extended, place.marker, at, place.scope, place.beside)
            if all(
                isinstance(item, list) and self._walked_already(item, place.depth + 1, context)
                for item in commands
            ):  # each walked already: a walk that records no variable leaves them as they were
                return
            mark = self._mark()
            for item in commands:
                try:
                    self._walk_item(item, (place.depth + 1, *context))
                except _Unanalyzable as why:
                    first = first or why
        finally:
            self.find_named, self.find_starts = named, starts
            self._module_walk, self._module_clean = walking, False
            self._fed_stdin, self._elsewhere = stdin, away
            if place.elsewhere:  # (1.3.10) run where find goes: what it writes is not placed
                self.writes[written:] = [
                    replace(write, elsewhere=True) for write in self.writes[written:]
                ]
            if mark is not None:
                self._put_back(mark)
        if first is not None:
            raise first

    def _walk_item(
        self,
        item: Inner,
        walking: tuple[int, bool, bool, str | None, tuple[int, ...] | None, tuple[int, ...], bool],
        placed: tuple[tuple[int, ...], bool, tuple[int, ...]] | None = None,
        *,
        fed_stdin: bool = False,
        elsewhere: bool = False,
        child: bool = False,
    ) -> None:
        """(1.3.10) Walk what a command runs, a line or an argv, with :meth:`command`'s
        ``walking`` arguments (depth, fed, extended, marker, place, scope, beside). Every
        command of a line is walked, a refusal leaving the rest walked for the hosts they
        name (a URL whose host no reading can judge stays the reason, which shadow mode never
        waives); the first is raised after. What a ``child`` process runs sets none of the
        line's variables: what the walk records of them, the line's scan included, is put
        back."""
        depth, fed, extended, marker, at, scope, beside = walking
        if isinstance(item, str) and marker and marker in item:
            raise _Unanalyzable("the line its shell runs holds the input find or xargs puts in it")
        away, stdin = self._elsewhere, self._fed_stdin
        mark = self._mark() if child else None
        first: _Unanalyzable | None = None
        try:
            pieces = _segments(item, self, placed, beside) if isinstance(item, str) else [item]
            if isinstance(item, str):
                self._tokenized()
            start = len(self.writes)
            self._elsewhere, self._fed_stdin = away or elsewhere, stdin or fed_stdin
            for segment in pieces:
                try:
                    self.command(segment, depth, fed, extended, marker, at, scope, beside)
                except _Unanalyzable as why:
                    first = first or why
                except _READER_ERRORS:
                    first = first or _Unanalyzable("it cannot be read")
            if elsewhere:
                self.writes[start:] = [
                    replace(write, elsewhere=True) for write in self.writes[start:]
                ]
        finally:
            self._elsewhere, self._fed_stdin = away, stdin
            if mark is not None:
                self._put_back(mark)
        if first is not None:
            raise first

    def _variable_mark(self) -> tuple[object, ...]:
        """(1.3.10) The size of what the walk records of the line's variables
        (:data:`_VARIABLE_STATE`): each grows only, between the points it is put back, so an
        equal mark is the same record."""
        sizes: list[object] = [self.reset_all, self.make_risky, self.body_line]
        for name in _VARIABLE_STATE:
            value = getattr(self, name)
            if isinstance(value, dict):
                sizes += [len(value), sum(len(item) for item in value.values())]
            elif isinstance(value, list | set):
                sizes.append(len(value))
        return tuple(sizes)

    def _tokenized(self) -> None:
        """(1.3.10) Text was tokenized while a module's commands are walked: what the walk
        records of words (``$`` words, globs, functions, arrays) may have grown, so no
        command walked before is taken as walked again (:meth:`_walked_already`)."""
        if self._module_walk:
            self._module_texts += 1
            self._module_clean = False

    def _mark(self) -> int:
        """(1.3.10) Start recording what the walk does to the line's variables
        (:data:`_VARIABLE_STATE`), for :meth:`_put_back`: commands a program runs set none."""
        if self._journal is None:
            self._journal = []
        self._journal_depth += 1
        return len(self._journal)

    def _put_back(self, mark: int) -> None:
        """(1.3.10) Undo, newest first, each change to :data:`_VARIABLE_STATE` since ``mark``:
        work as large as the changes, where a copy of the whole state per reading grew with
        the line twice over."""
        journal = self._journal
        if journal is None:
            return
        changed = len(journal) > mark
        while len(journal) > mark:
            journal.pop()()
        self._journal_depth -= 1
        if not self._journal_depth:
            self._journal = None
        if changed:
            self._may_set = self._values_with = None

    def _add_operand_forms(self, argv: list[str], forms: list[list[str]], cut: bool) -> None:
        """(1.3.10) Keep each form of ``argv`` with its ``$`` words' values put in
        (:func:`_operand_values`) for the deny and ask rules, once, its characters spent from
        the line's budget (as :func:`_budget` gives the commands judged on their own); past
        it, or with values left unread (``cut``), the command is a cut
        (:attr:`operands_cut`): refused where a rule names its program."""
        if self._operand_work is None:
            self._operand_work = max(
                _SEPARATE_TEXT_FLOOR, _SEPARATE_TEXT_FACTOR * self._line_length
            )
        for form in forms:
            key = tuple(form)
            if key in self._operand_seen:
                continue
            self._operand_work -= _length(form) + len(form)
            if self._operand_work < 0:
                cut = True
                break
            self._operand_seen.add(key)
            self.operand_forms.append(form)
        if cut:
            self.operands_cut.append(argv)

    def _marker_may_be_option(self) -> bool:
        """(1.3.10) Whether what find or xargs puts in place of its marker may start with
        ``-``: xargs' input always. find's paths start with where it looks, which may: BSD's
        ``find -f -c`` starts at ``-c``, and a start the shell decides (``D=-c; find -f
        "$D"``, a glob) may be any. Under ``-execdir`` and ``-okdir`` BSD find passes the
        bare name, so any name may, unless every name test of the action's chain gives one
        that starts with a character no option does (:func:`_names_no_option`)."""
        if self.find_starts is None:
            return True
        if any(
            _expression_start(start) or start[:1] in _DECIDED_START for start in self.find_starts
        ):
            return True
        return self._elsewhere and not _names_no_option(self.find_named)

    def _given_values(self) -> Mapping[str, list[str]]:
        """(1.3.10) The values the line gives its variables, with those assigned after a
        keyword (:attr:`keyword_values`); their map is built once while they stay the same,
        where one per command made a long line quadratic."""
        if not self.keyword_values:
            return self.values
        if self._values_with is None:
            self._values_with = _ValuesWith(self.values, self.keyword_values)
        return self._values_with

    def _note(self, undo: Callable[[], object]) -> None:
        if self._journal is not None:
            self._journal.append(undo)

    def _add_to(self, target: set[str], names: Iterable[str]) -> None:
        new = [name for name in dict.fromkeys(names) if name not in target]
        if new:
            target.update(new)
            self._note(lambda: target.difference_update(new))

    def _append_to(self, target: list[Any], item: Any) -> None:
        target.append(item)
        self._note(lambda: _drop_last(target, item))

    def _extend(self, target: list[Any], items: list[Any]) -> None:
        """Add to a list nothing reorders (``assignments``, ``keyword_values``)."""
        if items:
            size = len(target)
            target.extend(items)
            self._note(lambda: target.__delitem__(slice(size, None)))

    def _entry(self, target: dict[Any, Any], key: Any, default: Any) -> Any:
        if key in target:
            return target[key]
        target[key] = default
        self._note(lambda: target.pop(key, None))
        return default

    def _put(self, target: dict[Any, Any], key: Any, value: Any) -> None:
        old = target.get(key, _ABSENT)
        target[key] = value
        if old is _ABSENT:
            self._note(lambda: target.pop(key, None))
        else:
            self._note(lambda: target.__setitem__(key, old))

    def _flag(self, name: str, value: object) -> None:
        old = getattr(self, name)
        if old == value:
            return
        setattr(self, name, value)
        self._note(lambda: setattr(self, name, old))

    def _defer(self, why: _Unanalyzable) -> None:
        """(1.3.10) Keep the first refusal an interpreter named by a path or another spelling
        of Python's name meets (in its words, its readings or what it runs) and walk on:
        :meth:`of` raises it once the line is walked, so a URL whose host no reading can
        judge, anywhere in the line, stays the reason, which shadow mode never waives, as it
        was while such a program was read as no interpreter."""
        if self._deferred is None:
            self._deferred = why

    def _raise_deferred(self) -> None:
        """(1.3.10) Raise the refusal :meth:`_defer` kept, with this walk for its hosts."""
        if self._deferred is not None:
            self._deferred.walk = self
            raise self._deferred

    def _module_key(self, argv: list[str], context: tuple[object, ...]) -> tuple[object, ...]:
        """(1.3.10) A command :meth:`command` walks, by its words, its place and the walk
        as it begins it."""
        segment = (
            (argv.at, argv.plain, argv.scope, argv.loose, argv.body_line)
            if isinstance(argv, _Segment)
            else None
        )
        return (
            tuple(argv),
            segment,
            context,
            self.find_named,
            self.find_starts,
            self._elsewhere,
            self._fed_stdin,
            self._module_texts,
            self._module_mark,
        )

    def _walked_already(self, argv: list[str], depth: int, context: tuple[object, ...]) -> bool:
        """(1.3.10) Whether ``argv`` was walked already, while a module's commands are
        walked, at ``depth`` or nearer the line, with the walk as it is now: everything it
        records is recorded then. Raises where walking it here would nest too deep; else
        counts how deep that walk reached from here."""
        if not (self._module_walk and self._module_clean):
            return False
        seen = self._module_walked.get(self._module_key(argv, context))
        if seen is None or seen[0] > depth:
            return False
        if depth + seen[1] > _MAX_DEPTH:
            raise _Unanalyzable("its wrappers nest too deep")
        # (1.3.10) the skipped walk's reach counts as this one's, for the walks around it
        self._module_deepest = max(self._module_deepest, depth + seen[1])
        return True

    def _interpreter_values_again(self, entries: list[_Interpreted]) -> None:
        """Read each interpreter's ``$`` words again once the whole line is walked (1.3.3),
        with the values of every assignment in it: those after compound words and prefixes
        too (``{ X=-e1; }``, ``then X=-e1``, ``f() { local X=-e1; ...}``), which the walk
        records by name only (:meth:`may_set`), a plain ``${X:=-e1}``'s, and those after
        the command (a loop runs them first). Raises as :func:`_interpreter_values` does.
        Since 1.3.10 only ``entries``, and the readings that run a module are kept for
        :meth:`_walk_readings`."""
        if not entries:
            return
        values, added = self._line_values()
        if added:
            for reader, argv, at, _plain, _owner, place in entries:
                found = _interpreter_values(reader, argv, values, self.arrays)
                self._readings += [(place, at, reading) for reading in found]

    def _line_values(self) -> tuple[dict[str, list[str]], bool]:
        """The values the line gives its variables, with those :meth:`_interpreter_values_again`
        adds, and whether it added any. (1.3.10) In a reading that drops keywords, with the
        values the words after them assign (:attr:`keyword_values`)."""
        values = {name: list(given) for name, given in self.values.items()}
        added = False
        for name, value in self.keyword_values:
            given = values.setdefault(name, [])
            if value not in given:
                given.append(value)
                added = True
        for argv in self.everything:
            index = 0
            while index < len(argv) and (
                argv[index] in _COMMAND_PREFIXES or argv[index] in _COMPOUND_WORDS
            ):
                index += 1
            found = list(_assignments(argv[index:])) if index else []
            for body in _keyword_bodies(argv)[1:]:  # (1.3.4) `function f { X=v`
                found += _assignments(body[_keyword_end(body) :])
            found += [
                (match.group(1), match.group(2))
                for word in argv
                for match in _GIVING_EXPANSION.finditer(word)
            ]
            for name, value in found:
                given = values.setdefault(name, [])
                if value not in given:
                    given.append(value)
                    added = True
        return values, added

    def _interpreter_run_time_words(
        self, entries: list[_Interpreted]
    ) -> dict[str, list[str]] | None:
        """(1.3.4) Refuse what the shell gives an interpreter's option words when it runs
        from words the line holds, and read them in every text the shell may make of them
        (:func:`_refuse_run_time_options`), once the whole line is walked; then hold a glob
        any value the line gives may put among its options (:meth:`_hold_valued_globs`). An
        element a line assigns, a loop's words and a literal here-string a ``read`` takes
        are read as values (:func:`_interpreter_values`). Since 1.3.10 only ``entries``,
        the readings that run a module are kept for :meth:`_walk_readings`, and the values
        read are returned for :meth:`_read_interpreters` to hold globs with, once."""
        if not entries:
            return None
        run_time, fed = self._run_time()
        values, added = self._line_values()
        for name, value in fed:
            given = values.setdefault(name, [])
            if value not in given:
                given.append(value)
                added = True
        order = {name: index for index, name in enumerate(values)}
        for reader, argv, at, plain, owner, place in entries:
            local = _reachable_values(argv, values, order)
            found = _interpreter_values(reader, argv, local, self.arrays) if added else []
            sure = _SureNames(self, local, at)
            found += _refuse_run_time_options(
                reader,
                argv,
                local,
                run_time,
                owner=owner,
                sure=sure,
                plain=plain,
                stdin_fed=self.stdin_fed or place.stdin,
            )
            self._readings += [(place, at, reading) for reading in found]
        return values

    def _hold_valued_globs(self, values: dict[str, list[str]]) -> None:
        """(1.3.4) Hold each glob a value may put among an interpreter's options
        (:func:`_valued_globs`), read with every value the line gives, wherever it is
        assigned, the defaults its own words give (``${X:-*.js}``) and values followed
        through others (``X=*.js; Y=$X``), to :data:`_MAX_VALUE_DEPTH`."""
        every = {name: list(given) for name, given in values.items()}
        for _reader, argv, _at, _plain, _owner, _place in self._interpreters:
            for word in argv[1:]:
                for match in _RUN_TIME_EXPANSION.finditer(word):
                    name, rest = match.group(4), match.group(5) or ""
                    rest = rest[1:] if rest.startswith("::=") else rest
                    giving = _GIVING.fullmatch(rest) if name else None
                    if giving is not None and giving.group(2) in "-=+":
                        every.setdefault(name, []).append(giving.group(3))
        for _ in range(_MAX_VALUE_DEPTH):
            followed = False
            for given in every.values():
                for value in [value for value in given if "$" in value]:
                    for text in _with_values(value, every, self.arrays) or []:
                        if text not in given and len(given) < 4 * _MAX_VARIANTS:
                            given.append(text)
                            followed = True
            if not followed:
                break
        for _reader, argv, at, _plain, _owner, _place in self._interpreters:
            program = _program(argv[0])
            for glob in _valued_globs(argv, every, self.globbed):
                if (program, glob, at, False) not in self.planted:
                    self.planted.append((program, glob, at, False))
            for word in _shifting_words(argv, every, self.globbed)[0]:
                if (program, word, at) not in self.vanishing:
                    self.vanishing.append((program, word, at))

    def _literal_herestrings(self) -> dict[tuple[int, ...], list[str]]:
        """(1.3.4) The here-strings with no expansion in them, by the place of the command
        they feed."""
        found: dict[tuple[int, ...], list[str]] = {}
        for text, where in zip(self.herestrings, self.herestring_at, strict=True):
            if not any(char in text for char in "$`"):
                found.setdefault(where, []).append(text)
        return found

    def _run_time(self) -> tuple[_RunTime, list[tuple[str, str]]]:
        """(1.3.4) What the line's commands give its variables when it runs
        (:class:`_RunTime`), and the values it shows for some of them: an assigned element,
        each name of a loop with the words it shows, and the forms of a literal here-string
        a ``read`` or ``mapfile`` takes (:func:`_read_forms`). Every other value an input
        setter takes is given: from a pipe, a file, a heredoc or a command it is words the
        line may hold."""
        names: set[str] = set()
        fed: list[tuple[str, str]] = []
        last_words: list[tuple[int, str]] = []
        given: list[str] | None = []
        callers = {name for name in self.functions if name}
        if "" in self.functions or "argv" in self.arrays or "argv" in self.may_set():
            given = None  # an anonymous function's words, or zsh's argv set
        every = self.reset_all
        literal = self._literal_herestrings()
        argvs: list[tuple[list[str], int]] = []
        places = zip(self.everything, self.everything_at, self.extended, strict=True)
        for argv, at, extended in places:
            for word in argv:
                element = _SUBSCRIPTED_ASSIGNMENT.fullmatch(word)
                if element is not None:
                    fed.append((element.group(1), element.group(2)))
                if _POSITIONAL_ASSIGNMENT.fullmatch(word):
                    given = None  # zsh's `1=-e1`, `argv[1]=-e1`
            loop_names, loop_words = _loop_names(argv)
            for word in loop_words or []:
                forms = _brace_expansions(word) if "{" in word else [word]
                if forms is None:
                    names.update(loop_names)  # `for f in {...}` past the expansions read
                fed += [(name, form) for name in loop_names for form in forms or []]
            if loop_words is None:
                names.update(loop_names)
            start = _keyword_end(argv, assignments=True)
            if argv:
                last_words.append((id(argv), argv[-1]))
            words = argv[start:]
            if not words:
                continue
            program = _program(words[0])
            argvs.append((argv, start))
            if given is not None and extended and _is_shell(program):
                given = None  # `xargs sh -c 'node "$1"' x`: the words xargs adds
            for form in [words, *_program_values(words, self.values, self.arrays)]:
                if given is not None:  # (`X=set; $X -- -e1`)
                    given += _positional_words(_program(form[0]), form[1:])
            if program == "alias":
                callers |= {w.partition("=")[0] for w in words[1:] if "=" in w}
            named, dollar = _named_by_command(words)
            every = every or dollar
            setter = _reset_variables(argv) - {_EVERY_VARIABLE} - set(_unset_names(argv))
            setter |= named
            if program in _INPUT_SETTERS:
                setter.update(_INPUT_SETTERS[program])
                cut = _read_cut(program, words[1:])
                texts = literal.get(at, []) if at is not None and cut is not None else []
                for text in texts:
                    forms = _read_forms(text, cut)
                    fed += [(name, form) for name in sorted(setter) for form in forms]
                if not texts:
                    names |= setter
                elif at is not None and at in self.plain_places:
                    scope = self.plain_places[at]
                    for name in setter:
                        earliest = self._entry(self.read_sure, name, {})
                        if scope not in earliest or at < earliest[scope]:
                            self._put(earliest, scope, at)
            else:
                names |= setter
        argvs += [(argv, 0) for argv in self.called]
        for argv, start in argvs:
            if given is None:
                break
            if start > 0 and argv[start - 1] == "function":
                continue  # `function f { ...`: a definition, not a call
            words = argv[start:]
            for form in [words, *_program_values(words, self.values, self.arrays)]:
                for index, word in enumerate(form):
                    if word in callers or (callers and any(c in word for c in "$`")):
                        given += form[index + 1 :]  # `f -e1`, `command f -e1`, `$F -e1`
                        break
        for name, value in list(fed):
            if "`" in value or "$(" in value:
                names.add(name)  # `X[0]=$(cmd)`: a value a command prints
        return _RunTime(frozenset(names), every, last_words, given), fed

    def command(
        self,
        argv: list[str],
        depth: int,
        fed: bool = False,
        extended: bool = False,
        marker: str | None = None,
        at: tuple[int, ...] | None = None,
        scope: tuple[int, ...] = (),
        beside_walk: bool = False,
    ) -> None:
        """Walk one command. ``marker`` is the text ``find -exec`` (``{}``) or ``xargs -I``
        puts its input in place of, inherited by what the command runs (1.2.1): a shell
        line holding it is decided by that input, so it is refused. ``at`` is where the
        command sits: a :class:`_Segment`'s own, else the command that runs it.

        (1.3.10) While a module's commands are walked, a command walked already with the
        walk as it is now, at this depth or nearer the line, is not walked again
        (:meth:`_walked_already`), and each walk spends the command's characters from
        :attr:`_module_work`: past it the line is refused, as the readings left would go
        unread (``X=v1; ...; X=v31; python3 -m python3 ... $X`` walks the chain once per
        value and depth)."""
        if not self._module_walk:
            self._command(argv, depth, fed, extended, marker, at, scope, beside_walk)
            return
        context = (fed, extended, marker, at, scope, beside_walk)
        if self._walked_already(argv, depth, context):
            return
        key = self._module_key(argv, context) if self._module_clean else None
        self._module_work -= _length(argv) + 1
        if self._module_work < 0:
            raise _Unanalyzable("its readings run more modules than the policy reads")
        deepest, self._module_deepest = self._module_deepest, depth
        try:
            self._command(argv, depth, fed, extended, marker, at, scope, beside_walk)
            reached = self._module_deepest
        finally:
            self._module_deepest = max(deepest, self._module_deepest)
        if key is not None and self._module_clean:
            self._module_walked[key] = (depth, reached - depth)

    def _command(
        self,
        argv: list[str],
        depth: int,
        fed: bool,
        extended: bool,
        marker: str | None,
        at: tuple[int, ...] | None,
        scope: tuple[int, ...],
        beside_walk: bool,
    ) -> None:
        """:meth:`command`'s walk of one command."""
        if depth > _MAX_DEPTH:
            raise _Unanalyzable("its wrappers nest too deep")
        self._module_deepest = max(self._module_deepest, depth)
        plain = loose = False
        if isinstance(argv, _Segment):
            at, plain, scope, loose = argv.at, argv.plain, argv.scope, argv.loose
        if loose and at is not None and not (isinstance(argv, _Segment) and argv.body_line):
            self._put(self.plain_places, at, scope)  # (1.3.4) a here-string ends no plain command
        if plain and at is not None:
            for name in _sure_names(argv):
                earliest = self._entry(self.sure, name, {})
                if scope not in earliest or at < earliest[scope]:
                    self._put(earliest, scope, at)
        if loose and at is not None:
            for name in _sure_names(argv):
                self._append_to(self._entry(self.assign_places, (name, scope), []), at)
        launched: list[Inner] = []  # what PAGER= and the like name, then what options run
        own_lines: list[Inner] = []  # (1.2.1) what the program itself runs, of `launched`
        self._add_to(self.assigned, _assigned_names(argv))
        self._extend(self.assignments, _assignments(argv))
        if isinstance(argv, _Segment) and argv.body_line:
            self._flag("body_line", True)
        bodies = _keyword_bodies(argv)
        compound = [pair for body in bodies for pair in _compound_values(body)]
        for name, value in _assignments(argv) + _loop_values(argv) + compound:
            given = self._entry(self.values, name, [])
            if value not in given:
                self._append_to(given, value)
                if _make_value_runs(value):
                    self._flag("make_risky", True)
            if at is not None:
                self._append_to(self._entry(self.value_places, name, []), (at, value))
        # (1.2.1) in text only 1.2.1 walks, an unread variable is unsure, never an array:
        # an array hides a `${F:-WORD}` default that main read
        unread = _unread_variables(argv)
        if beside_walk:
            self._add_to(self.reset, unread)
        else:
            self._add_to(self.arrays, unread)
        resets = _reset_variables(argv) | _expansion_assignments(argv)
        arithmetic: set[str] = set()
        for body in bodies:  # (1.3.4) `function f { CMD`, `coproc C { CMD`, `repeat 1 CMD`
            _refuse_code_builtins(body)
            again = _re_evaluated_names(body)
            start = _keyword_end(body, assignments=True)
            words = body[start:]
            body_program = _program(words[0]) if words else ""
            if again or _evaluated_texts(body, words, body_program):
                self.rerun.append((tuple(dict.fromkeys(again)), id(argv), plain))
            operands = _operand_names(words, body_program)
            if operands:
                self.rerun_operands.append((tuple(dict.fromkeys(operands)), id(argv), plain))
            arithmetic |= _arithmetic_assignments(body)
        self.rerun_code = self.rerun_code or any(_RERUN_CODE.search(word) for word in argv)
        for name in sorted(arithmetic):  # (1.3.4) `(( HOME = 1 ))`, `(( mapfile[x] = 1 ))`
            if name.split("[", 1)[0] in _SETTER_GUARDED | _CODE_TABLES:
                raise _SetsVariable(f"it sets {name.split('[', 1)[0]}")
        resets |= arithmetic
        _refuse_set_otherwise(argv, unread | resets)
        if _EVERY_VARIABLE in resets:
            self._flag("reset_all", True)
            if loose and at is not None:
                self._append_to(self._entry(self.reset_all_places, scope, []), at)
        self._add_to(self.reset, resets)
        if loose and at is not None:
            for name in unread | resets:
                self._append_to(self._entry(self.reset_places, (name, scope), []), at)
        for name in _unset_names(argv):
            given = self._entry(self.values, name, [])
            if "" not in given:
                self._append_to(given, "")
        for index, word in enumerate(argv[:-1]):  # (1.3.4) `function f {`: f's name
            if word not in _COMMAND_PREFIXES:
                break
            if word == "function":
                self._add_to(self.functions, _function_keyword_names(argv[index + 1 :]))
        if self._module_clean and (
            ((loose or plain) and at is not None)
            or (isinstance(argv, _Segment) and argv.body_line)
            or compound
            or unread
            or resets
            or "function" in argv
            or _assigned_names(argv)
            or _assignments(argv)
            or _loop_values(argv)
            or _unset_names(argv)
        ):
            self._module_clean = False  # (1.3.10) it recorded a variable
        argv = _command_words(argv, launched, lenient=self.lenient_vars)
        if self.decode:
            undecoded = argv
            rest, stripped = _after_prefixes(argv)
            argv = _command_words(rest, launched) if stripped else rest
            after_keyword = _assignments(rest) if stripped else []
            if after_keyword:  # (1.3.10) `{ X=-e1; }`, `then M=-m`: what follows a keyword
                self._extend(self.keyword_values, after_keyword)
                self._values_with = None
                self._module_clean = False
            # (1.3.4) `exec -p`, where `exec` is a function: a prefix this reading drops
            dropped = undecoded[: len(undecoded) - len(argv)]
            if dropped[:1] != ["function"] and self.functions & {
                word for word in dropped if word in _COMMAND_PREFIXES
            }:
                self.called.append(undecoded)
        if self.decode in (_ALIAS_READING, _ALIAS_ZSH):
            # a system directory's program spelled another way, read as that file (1.2.1)
            argv = [_aliased_program(word) or word for word in argv]
        inner: list[Inner] = []
        valued: list[Inner] = []  # (1.3.10) what a `$` program's wrapper value runs here
        prefixed: list[Inner] = []  # (1.3.10) and what its eval or precommand value runs
        named_inner: list[Inner] = []  # (1.3.10) what a path-named interpreter runs
        feeds, appends = fed, extended
        program = ""
        new_reader = False
        feeds_launched = False  # (1.3.10) the program feeds what an option starts its stdin
        if argv:
            raw = argv
            self.raw.append(raw)
            self.raw_at.append(at)
            self.feeds.append(fed)
            argv, found = _normalized(argv)
            launched += found.launched
            own_lines = found.launched
            program = _program(argv[0])
            # only lines an option names: a PAGER= value is no word of this command. The
            # lines 1.2.1 walks beside a command (eval, trap, alias, the other shells) are
            # not listed, so the command's own words are still read as before as well.
            other_shell = program not in _SHELLS and _is_shell(program)
            # (1.3.1) the readers added in 1.3.1 leave their command's words read as before,
            # so a glob after `sort --compress-program` is still read as the files it names
            # (1.3.3) a runner's command is walked beside it, and runs on the line's stdin
            runner = _tool_name(argv[0]) in _RUNNER_PROGRAMS
            walked_beside = (
                program in _WALKED_BESIDE
                or other_shell
                or runner
                or program in _READ_AS_BEFORE
                or _tool_name(argv[0]) in _READ_AS_BEFORE
            )
            feeds_launched = not (program in _WALKED_BESIDE or other_shell or runner)
            if feeds_launched:
                # (1.3.1) a command an option or a PAGER= starts reads what the program
                # feeds it: `sort --compress-program=sqlite3`, `PAGER=sqlite3 git log`
                for item in launched:
                    _refuse_stdin_tool(item, program)
            tool = _tool_name(argv[0])
            if (
                fed
                and tool in ("sqlite3", "psql", "mysql", "mariadb")
                and (
                    (marker is not None and _marker_in_commands(argv, marker, tool))
                    or (marker is None and extended and tool == "sqlite3")
                )
            ):
                # (1.3.1) `xargs -I{} sqlite3 :memory: {}`: the input is the SQL it runs
                raise _Unanalyzable(f"xargs or find gives {tool} the commands it runs")
            if _tool_name(argv[0]) in ("make", "gmake") and self.make_risky:
                # (1.3.1) make reads the environment as variables: `export CFLAGS='$(...)'`
                raise _Unanalyzable("it runs make with a variable that runs a command")
            if _tool_name(argv[0]) in _RC_FILE_TOOLS and _HOME_VARIABLES & self.values.keys():
                # (1.3.1) `HOME=/tmp/e psql`: psql runs $HOME/.psqlrc, as PSQLRC= does
                raise _Unanalyzable(f"it points {program} at startup files the policy cannot see")
            if _tool_name(argv[0]) in _SHELL_PREFIX_PROGRAMS and "SHELL" in self.values:
                raise _SetsVariable("it sets SHELL")  # (1.3.1) `export SHELL=x; split ...`
            self.lines.append(
                frozenset()
                if walked_beside
                else frozenset(i for i in found.launched if isinstance(i, str))
            )
            if program in (".", "source") or (
                program in ("eval", "trap") and any(word in self.dollar for word in argv[1:])
            ):
                # (1.2.1) text that may set any variable: a sourced file, or eval of a
                # value the shell expands (`eval "$G"`; eval's own quoted text is walked)
                self._flag("reset_all", True)
                self._module_clean = False
                if loose and at is not None:
                    self._append_to(self._entry(self.reset_all_places, scope, []), at)
            new_reader = program in _NEW_READERS or other_shell or runner
            self.writes += [_Write(option, target, program) for option, target in found.writes]
            self.writes += [
                _Write(option, target, program, writer=True, late=True)
                for option, target in found.filled
            ]
            # (1.3.2) where a writer writes in its own arguments: `cp x .git/hooks/pre-commit`,
            # and through each program a `$` word may be (`X=cp; cd .git/hooks && $X a b`)
            braced = _braced_argvs(argv, self.globbed)
            given_values = self._given_values()  # (1.3.10) `{ X=-R; }; chmod $X ...`
            valued_operands, cut = _operand_values(
                argv, given_values, self.arrays, self.dollar, self.array_values
            )
            self._add_operand_forms(argv, valued_operands, cut)  # (1.3.10) for the rules
            commands = [
                argv,
                *_program_values(argv, given_values, self.arrays),
                *valued_operands,
                *(braced or ()),
            ]
            if any(
                _writer_name(part[0]) in _WRITERS
                for command in commands
                for part in _coreutils_argvs(command)
                if part
            ):
                if braced is None and not _brace_removals_read(commands, argv, self.globbed):
                    # more brace forms than the walk reads
                    self.writes.append(_Write(program, _INPUT_TARGET, program, at, writer=True))
                changed = self.changed_names()  # worked out for writers only: it is O(line)
                destinations = [
                    found
                    for command in commands
                    for found in _writer_writes(
                        command,
                        extended,
                        self.assigned,
                        marker,
                        self.find_named,
                        self.dollar,
                        changed,
                        self.split,
                        self.values,
                        self.find_starts,
                    )
                ]
                self.writes += [
                    _Write(
                        found.option,
                        found.target,
                        program,
                        at,
                        writer=True,
                        joined=found.joined,
                        dots=found.dots,
                        base=found.base,
                        directory=found.directory,
                        late=found.late,
                        quiet=found.quiet,
                        anywhere=found.anywhere,
                    )
                    for found in destinations
                ]
                self.links += _carried_links(commands, destinations, at)
            # (1.3.4) the files sqlite3 names in its own words, the SQL it runs included
            for command in commands:
                if command and _tool_name(command[0]) == "sqlite3":
                    sqlite_writes, sqlite_reads = _sqlite_files(command)
                    self.writes += [
                        _Write(
                            found.option,
                            found.target,
                            program,
                            at,
                            writer=True,
                            directory=False,
                            late=True,
                        )
                        for found in sqlite_writes
                    ]
                    self.reads += [_Write("sqlite3", path, program, at) for path in sqlite_reads]
            # (1.3.5) find's own removal and file actions: `find .codex -delete`,
            # `find . -fprint .codex/hooks.json`
            self.writes += [
                _Write(
                    found.option,
                    found.target,
                    program,
                    at,
                    writer=True,
                    directory=found.directory,
                    late=True,
                    quiet=found.quiet,
                    anywhere=found.anywhere,
                    added=True,
                )
                for command in commands
                if command and _tool_name(command[0]) in ("find", "gfind")
                for found in _find_action_writes(command)
            ]
            # (1.3.5) find run by xargs, or given the input find or xargs puts in its words:
            # its starts and actions come from that input (`echo .codex -delete | xargs
            # find`, `xargs -I{} find {} -delete`, `find . -exec find {} -delete ';'`), so
            # what it may remove is held
            if (extended or (marker and any(marker in word for word in argv[1:]))) and any(
                command and _tool_name(command[0]) in ("find", "gfind") for command in commands
            ):
                self.writes.append(
                    _Write(program, _INPUT_TARGET, program, at, writer=True, late=True, added=True)
                )
            # (1.3.4) `python3 -m zipfile -e a.zip DIR`: a Python module that extracts
            self.writes += [
                _Write(
                    found.option,
                    found.target,
                    program,
                    at,
                    writer=True,
                    directory=found.directory,
                    late=True,
                )
                for command in commands
                for found in _python_module_writes(_launcher_words(command) or [], extended)
            ]
            self.links += [
                link._replace(at=at) for command in commands for link in _links_made(command)
            ]
            # (1.3.10) the words a Python reads: `py -3.12 -m venv DIR` without the
            # launcher's pick; None for its listing (`py -0`), which starts no Python
            python_words = _launcher_words(argv)
            read = python_words or argv
            planted = _planted_globs(read, self.globbed)
            if planted is not None:
                held_program, globs = planted
                self.planted += [
                    (held_program, glob, at, held_program in _PLANTED_PATHS) for glob in globs
                ]
            self.planted += [
                (program, glob, at, False)
                for glob in _valued_globs(read, self.values, self.globbed)
            ]
            vanishing, patterns = _shifting_words(read, self.values, self.globbed)
            self.vanishing += [(program, word, at) for word in vanishing]
            self.patterns += [(program, word, at) for word in patterns]
            if _array_program(argv, self.arrays):
                # (1.3.2) `X=(cp a); "${X[@]}" b`: a program the line's array gives, unread
                self.writes.append(_Write(program, _INPUT_TARGET, program, at, writer=True))
            self.everything.append(argv)
            self.everything_at.append(at)
            self.extended.append(extended)
            wrapper = _wrapper(program)
            inner = wrapper(argv) if wrapper is not None else []
            # (1.3.10) `.venv/bin/python -c 1`, `python3.13t -`, `PYTHON3 -`, `py -3 -c 1`:
            # an interpreter named by a path or another spelling of Python's name refuses
            # where its name does, and what it runs is walked beside it; it stays no wrapper:
            # allow rules read it as written, and the commands its module runs as they read
            # python3's
            path_reader = None
            if wrapper is None and python_words is not None:
                path_reader = _named_interpreter(argv[0])
            if path_reader is not None:
                try:
                    named_inner = path_reader(read)
                except _Unanalyzable as why:
                    self._defer(why)
                    path_reader = None
            # (1.3.10) where an interpreter's readings run their modules: where `inner` runs
            place = _InterpreterPlace(
                depth,
                fed,
                extended,
                marker,
                scope,
                beside_walk,
                self.find_named,
                self.find_starts,
                self._fed_stdin,
                self._elsewhere,
            )
            # (1.3.10) `./venv/bin/python $NOPE -m venv DIR`: read as the Python it names
            interpreter = wrapper if wrapper is not None else path_reader
            if isinstance(interpreter, _Interpreter):
                try:
                    if (
                        marker
                        and self._marker_may_be_option()
                        and _marker_among_options(interpreter, read, marker)
                    ):
                        raise _Unanalyzable(f"find or xargs gives {program} options from its input")
                    readings = _interpreter_values(interpreter, read, self.values, self.arrays)
                    if any("$" in word for word in read[1:]):
                        entry = (interpreter, read, at, plain, id(argv), place)
                        self._interpreters.append(entry)
                        self._walked.add((place, at, _commands_key(inner), None))
                        self._readings += [(place, at, reading) for reading in readings]
                except _Unanalyzable as why:
                    if wrapper is not None:
                        raise
                    self._defer(why)
            known = given_values  # (1.3.10) `then X=env; fi; $X ...`
            for form in _program_values(argv, known, self.arrays):
                # (1.3.10) `X=command; cd .git && $X cp a hooks/x`, `X=eval`, `X='time -p'`:
                # what a precommand word or eval runs, walked beside the command where it
                # sits, as eval's own text is
                run_here = _prefixed_command(form)
                if run_here is not None:
                    prefixed.append(run_here)
                    continue
                # (1.3.4) `X=node; true -e1; $X $_`: an interpreter a value the line gives
                reader = _wrapper(_program(form[0]))
                if isinstance(reader, _Interpreter) and any("$" in w for w in form[1:]):
                    self._interpreters.append((reader, form, at, plain, id(argv), place))
                elif reader is not None and not isinstance(reader, _Interpreter):
                    # (1.3.10) `X=env; cd .git && $X python3 -m venv hooks`: a wrapper the
                    # value names runs its command here, in the line's directory
                    valued.append(form)
            first = inner[0] if inner and isinstance(inner[0], list) else None
            # Counted on the words as written: git's global options are not in `argv` now.
            sliced = first is not None and len(first) < len(raw) and raw[-len(first) :] == first
            self.own.append(len(raw) - len(first) if sliced and first is not None else len(raw))
            if (marker and marker in argv[0]) or (fed and wrapper is not None and not inner):
                self.input_program = True
            if not inner:
                _refuse_shell_text(argv)
                if marker and _hands_words_to_a_shell(argv) and _marker_in_text(argv, marker):
                    raise _Unanalyzable(
                        "the text a shell runs holds the input find or xargs puts in it"
                    )
                if program in (".", "source") and (
                    _reads_a_descriptor(argv)
                    or any(
                        _reads_a_descriptor([program, value])
                        for word in argv[1:3]
                        if "$" in word
                        for value in (_with_values(word, self.values, self.arrays) or [])
                    )
                ):
                    raise _Unanalyzable("it runs commands it reads from stdin")
                self.leaves.append(argv)
                self.fed.append(fed)
                if wrapper is _shell or (
                    _is_shell(program) and not any(isinstance(i, str) for i in found.launched)
                ):
                    self.scripts.append((argv, _script_operand(argv)))
            feeds = fed or wrapper in (_xargs, _find) or program in ("gfind", "gxargs")
            if wrapper is _find or program == "gfind":
                marker = "{}"
            elif wrapper is _xargs or program == "gxargs":
                marker = _xargs_replace(argv)[0] or marker
            # A shell's -c line gets them as $0, $1 ... (a `$` the line shows), not as words.
            appends = (extended or wrapper is _xargs) and wrapper is not _shell
        # What a wrapper runs gets the words xargs adds; what an option names does not.
        # eval runs its line here, in this shell (1.2.1): placed at eval's own place, its
        # values reaching the line around it; trap's and alias's text runs later, so its
        # values reach only that text.
        within: tuple[tuple[int, ...], bool, tuple[int, ...]] | None = None
        if at is not None and program == "eval":
            within = (at, plain, scope)
        elif at is not None and program in ("trap", "alias"):
            within = (at, True, at)
        own_ids = {id(line) for line in own_lines}  # (1.3.1) a set: `any(...)` was quadratic
        # (1.3.2) find's -name pattern names what {} is; -execdir runs elsewhere
        kind = _wrapper(program) if program else None
        finding = kind is _find or program == "gfind"
        named, starts = self.find_named, self.find_starts
        names_for = _find_names(argv) if finding else {}
        if finding or kind is _xargs or program == "gxargs":
            self.find_named = None  # an xargs marker is stdin's now
            self.find_starts = _find_starts(argv) if finding else None
        elsewhere = _find_elsewhere(argv) if finding else []
        groups = (
            (inner, appends),
            (launched, False),
            (valued, appends),
            (prefixed, appends),
            (named_inner, appends),
        )
        refused: _Unanalyzable | None = None
        try:
            for items, appended in groups:
                for item in items:
                    if finding:  # (1.3.2) the names this action's own chain gives {}
                        from_find = isinstance(item, list) and items is inner
                        self.find_named = names_for.get(tuple(item)) if from_find else None
                    own = id(item) in own_ids
                    placed = within if own else None
                    beside = beside_walk or (new_reader and own)
                    if items is prefixed:
                        # (1.3.10) eval's or a precommand word's text, as eval's own is, at
                        # the command's place; one value of several, so it makes nothing sure
                        placed, beside = (None if at is None else (at, False, scope)), True
                    try:
                        self._walk_item(
                            item,
                            (depth + 1, feeds, appended, marker, at, scope, beside),
                            placed,
                            fed_stdin=items is launched and feeds_launched,
                            elsewhere=item in elsewhere,
                            # (1.3.10) what a path-named interpreter or a `$` program's
                            # wrapper runs is a child process: it sets none of the line's
                            # variables (`D=x; ./venv/bin/python -m mapfile D; cp a $D/b`)
                            child=items is named_inner or items is valued,
                        )
                    except _Unanalyzable as why:
                        if items is named_inner:
                            self._defer(why)
                        else:
                            refused = refused or why
        finally:
            self.find_named, self.find_starts = named, starts
        if refused is not None:
            raise refused


#: A program name a refusal may show; anything else (a path such as ``.env`` run as the
#: program) is shown as "the command", so the refusal never quotes a denied path.
_PLAIN_PROGRAM = re.compile(r"[A-Za-z][A-Za-z0-9_+-]*(?:\.[A-Za-z0-9]+)?", re.ASCII)


def _label(program: str) -> str:
    return f"`{program}`" if _PLAIN_PROGRAM.fullmatch(program) else "the command"


def _unknown_value(
    word: str, walk: _Walk, at: tuple[int, ...] | None = None, depth: int = 0
) -> bool:
    """Whether ``word`` holds a ``$NAME`` / ``${NAME...}`` whose value the line does not
    surely give at ``at``, where the word's command sits (``$HOME`` and ``$PWD`` are read
    as a home and the working directory). Since 1.2.1 a value counts only where the line
    surely set it first (:meth:`_Walk.sure_of`)."""
    if "$" not in word:
        return False
    for match in _EXPANSION.finditer(word):
        braced, bare = match.group(1), match.group(2)
        parsed = _BRACED.fullmatch(braced) if braced is not None else None
        name = bare if bare is not None else (parsed.group(2) if parsed else "")
        if parsed is not None:  # (1.2.1) `${F:+$V}`: the word an operator gives is read too
            operator = _DEFAULTING.match(parsed.group(3))
            word_part = parsed.group(3)[operator.end() :] if operator else ""
            if "$" in word_part and (
                depth >= _MAX_VALUE_DEPTH or _unknown_value(word_part, walk, at, depth + 1)
            ):
                return True
        if name in ("HOME", "PWD"):
            continue
        if not name or name not in walk.values or not walk.sure_of(name, at):
            return True
        # (1.2.1) a value that is itself a `$` the shell decides (`F=$G`, `for F in "$@"`,
        # `F=$1h`): read with no place, so only $HOME and $PWD count as known in it
        if any(
            "$" in value
            and (depth >= _MAX_VALUE_DEPTH or _unknown_value(value, walk, None, depth + 1))
            for value in walk.values[name]
        ):
            return True
    return "$" in _EXPANSION.sub("", word.replace("$'", "").replace('$"', ""))


def _replace_strings_embedded(argv: list[str]) -> bool:
    """Whether ``xargs -I R`` / ``-i`` / ``--replace``, or ``find -exec`` / ``-execdir`` /
    ``-ok`` / ``-okdir``, puts its input inside a longer word (``cat /proc/self/{}``,
    ``cat ~/.claude/%``): that path is not known until it runs."""
    program = _program(argv[0])
    if program == "xargs":
        replace, start = _xargs_replace(argv)
        return replace is not None and any(
            replace in word and word != replace for word in argv[start:]
        )
    if program in ("find", "gfind"):
        executing = False
        for word in argv[1:]:
            if word in ("-exec", "-execdir", "-ok", "-okdir"):
                executing = True
            elif word in (";", "+"):
                executing = False
            elif executing and "{}" in word and word != "{}":
                return True
    return False


#: xargs's short options that take a value, attached or as the next word, and those whose
#: value may only be attached (GNU findutils 4.10).
_XARGS_SHORT_VALUES = frozenset("adELnPsI")
_XARGS_SHORT_OPTIONAL = frozenset("eil")
_XARGS_LONG_VALUES = frozenset(
    {"--arg-file", "--delimiter", "--max-args", "--max-procs", "--max-chars"}
    | {"--process-slot-var"}  # --eof[=S] and --max-lines[=N] take theirs attached only
)


def _xargs_replace(argv: list[str]) -> tuple[str | None, int]:
    """The replace string an ``xargs`` takes (``-I R``, ``-IR``, ``-i``/``-iR``,
    ``--replace[=R]``), or None, and the index its command starts at, read with xargs's
    own option table: each option's value is skipped and a cluster is read letter by letter
    (1.2.1: until then any other option was read as taking no value, so ``-P 1 -I {}`` and
    ``-0I{}`` hid the replace string). An option it does not know ends the reading; the
    wrapper itself refuses one."""
    replace: str | None = None
    index = 1
    while index < len(argv):
        word = argv[index]
        if word == "--":
            return replace, index + 1
        if not word.startswith("-") or word == "-":
            break
        index += 1
        if word.startswith("--"):
            name, eq, value = word.partition("=")
            if name == "--replace":
                replace = value or "{}"
            elif name in _XARGS_LONG_VALUES and not eq:
                index += 1
            continue
        for position, letter in enumerate(word[1:], start=1):
            attached = word[position + 1 :]
            if letter in _XARGS_SHORT_VALUES:
                value = attached
                if not attached:
                    value = argv[index] if index < len(argv) else ""
                    index += 1
                if letter == "I":
                    replace = value or "{}"
                break
            if letter in _XARGS_SHORT_OPTIONAL:
                if letter == "i":
                    replace = attached or "{}"
                break
    return replace, index


def _reader_fed(argv: list[str], fed: bool) -> bool:
    """Whether a file reader runs on paths ``xargs`` hands it (``xargs cat``), or ``parallel``
    reads from stdin for it (``parallel cat``)."""
    program = _program(argv[0])
    if program == "parallel":
        return (
            ":::" not in argv
            and "::::" not in argv
            and any(_program(word) in _FILE_READERS for word in argv[1:])
        )
    return fed and program in _FILE_READERS


def _handed_paths_unknown(walk: _Walk) -> bool:
    """Whether ``xargs`` or ``parallel`` in the line hands on input it does not spell out:
    anything but ``echo`` / ``printf`` of literal words feeds it (``ls | xargs cat``, ``xargs
    cat < list``). Only then is a file reader they run held."""
    if not any(_program(argv[0]) in ("xargs", "parallel") for argv in walk.raw):
        return False
    if walk.reads or walk.herestrings:
        return True
    feeders = [
        argv
        for argv, fed in zip(walk.raw, walk.feeds, strict=True)
        if not fed and _program(argv[0]) not in ("xargs", "parallel")
    ]
    return not feeders or any(
        _program(argv[0]) not in ("echo", "printf")
        or any(word in walk.dollar or word in walk.globbed for word in argv[1:])
        for argv in feeders
    )


def _dot_globbing(walk: _Walk) -> bool:
    """Whether the line may change how its globs expand: a ``GLOBIGNORE`` it sets (bash then
    matches dot files) or (1.3.2) a ``BASHOPTS`` it sets or may set (a bash it starts reads
    its options from it), or a word naming ``dotglob``, ``globstar``, ``extglob`` or zsh's
    ``GLOB_DOTS`` (``shopt -s dotglob``, ``setopt globdots``; any case, underscores
    dropped). Every glob in such a line is held unless it is denied outright."""
    if {"GLOBIGNORE", "BASHOPTS"} & (walk.assigned | walk.reset):
        return True
    if any(_zsh_glob_dots(argv) for argv in walk.raw):
        return True
    return any(
        any(option in folded for option in ("dotglob", "globdots", "globstar", "extglob"))
        for argv in walk.raw
        for folded in (word.lower().replace("_", "") for word in argv)
    )


def _dot_names(name: str) -> list[str]:
    """The dot-file names a glob ``name`` that starts with a wildcard matches, as globs that
    start with the dot (1.3.2): each leading wildcard that can match the dot does, those
    before it matching nothing (``*`` alone may), so ``*.py`` is ``.*.py``, ``..py`` and
    ``.py``, ``*?git`` and ``*[.]git`` give ``.git``, and a bracket that holds the dot, a
    range or class with it, or a negation, takes it. Each is no wildcard-led name, so
    :meth:`ShellCommandPolicy._glob_written` reads it whole."""
    found: list[str] = []
    index = 0
    while index < len(name):
        char = name[index]
        if char == "*":
            found += ["." + name[index:], "." + name[index + 1 :]]
            index += 1
            continue
        if char == ".":
            found.append(name[index:])
        elif char == "?":
            found.append("." + name[index + 1 :])
        elif char == "[":
            close = _bracket_end(name, index)
            if close != -1 and _bracket_takes_dot(name[index + 1 : close]):
                found.append("." + name[close + 1 :])
        break
    return [dotted for dotted in dict.fromkeys(found) if dotted not in (".", "..")]


def _bracket_end(name: str, start: int) -> int:
    """Where the bracket expression opened at ``start`` closes, or -1."""
    index = start + 1
    if name[index : index + 1] in ("!", "^"):
        index += 1
    if name[index : index + 1] == "]":
        index += 1
    while index < len(name):
        if name.startswith(("[:", "[=", "[."), index):
            close = name.find(name[index + 1] + "]", index + 2)
            index = close + 2 if close != -1 else index + 1
        elif name[index] == "]":
            return index
        else:
            index += 1
    return -1


def _bracket_takes_dot(content: str) -> bool:
    """Whether a bracket expression's ``content`` may match ``.``: a negation (read as
    taking it), the dot, a class that holds it, or a range across it."""
    if content[:1] in ("!", "^") or "." in content:
        return True
    if any(f"[:{name}:]" in content for name in ("punct", "graph", "print")):
        return True
    return any(
        content[i + 1] == "-" and content[i] <= "." <= content[i + 2]
        for i in range(len(content) - 2)
    )


def _zsh_glob_dots(argv: list[str]) -> bool:
    """Whether ``argv`` may set zsh's ``GLOB_DOTS`` by its letter (1.3.2): ``-4`` (or ``+4``)
    in an option word of zsh, ``set`` or ``setopt`` (``zsh -4 -c ...``, ``set -4``)."""
    if not argv:
        return False
    name = _writer_name(argv[0])
    if not (name.startswith("zsh") or name in ("set", "setopt", "unsetopt")):
        return False
    return any(word[:1] in ("-", "+") and word[:2] != "--" and "4" in word for word in argv[1:])


def _climbed(text: str) -> str | None:
    """For a relative path that climbs above the line's directory (``../../proc/x``), what
    follows the climb (``proc/x``; ``""`` for ``..`` alone); None for any other path."""
    if text.startswith(("/", "~")):
        return None
    parts = _normalized_target(text).split("/")
    if parts[0] != "..":
        return None
    return "/".join(part for part in parts if part != "..")


def _climbs_twice(text: str) -> bool:
    """Whether a relative path climbs two or more directories (``../../NAME``)."""
    return _normalized_target(text).startswith("../..")


def _known_text(word: str, walk: _Walk) -> str:
    """The text bash gives ``word`` when the line spells it only as a ``$'...'`` /
    ``$"..."`` string with one meaning; the word as written when a plain ``$`` word shares
    the spelling (``cat "$F" $"F"``, which until 1.2.0 read the variable as the text ``F``)
    or the spelling has several meanings."""
    texts = walk.meanings.get(word, [])
    if word in walk.plain or len(texts) != 1:
        return word
    return texts[0]


def _shell_text(line: str, walk: _Walk) -> str:
    """(1.3.11) The text of ``line`` that ``walk`` scans (:attr:`_Walk.joined`): as written,
    or as bash or dash reads it (:func:`_joined`). It notes on ``walk`` whether the line
    holds a backslash-newline (a value it gives may hold one that ``eval`` deletes) or a
    carriage return no line feed follows, and whether dash's text differs from bash's."""
    if walk.joined == _JOINED_DASH:
        return _joined(line, dash=True)
    bash = _joined(line)
    walk.continued = walk.continued or "\\\n" in line
    walk.carriage = walk.carriage or _LONE_CR.search(line) is not None
    walk.dash_differs = walk.dash_differs or _joined(line, dash=True) != bash
    return bash if walk.joined == _JOINED_BASH else line


def _bash_differs(readings: list[_Walk]) -> bool:
    """(1.3.11) Whether the shells' text of a line the readings scanned differs from the
    text the walk reads as written: a backslash-newline, or a carriage return no line feed
    follows."""
    return any(reading.continued or reading.carriage for reading in readings)


def _dash_differs(readings: list[_Walk]) -> bool:
    """(1.3.11) Whether dash's text of a line the readings scanned differs from bash's."""
    return any(reading.dash_differs for reading in readings)


def _further_readings(walk: _Walk) -> list[int]:
    """The further readings :meth:`ShellCommandPolicy.decide` takes (1.2.0), as
    :attr:`_Walk.decode` modes: bash's when a word holds a ``$'...'`` / ``$"..."`` string or
    a command follows a keyword or precommand word, and zsh's when it reads such a word
    differently; (1.3.7) each with escaped bytes read as bytes when that differs."""
    modes: list[int] = []
    if walk.meanings:
        modes = [1, 2] if walk.zsh_differs else [1]
    elif any(argv and argv[0] in _COMMAND_PREFIXES for argv in walk.everything):
        modes = [1]
    modes += sorted(walk.byte_readings)  # (1.3.7) escaped bytes read as bytes
    # a program spelled through `//`, `/./` or `..` (`/usr/bin/../bin/rm`), 1.2.1: a reading
    # of its own, so readings 1 and 2 stay as they were and only refusals are added
    if _has_alias(walk):
        modes.append(_ALIAS_READING)
    return modes


def _schedule_alias(modes: list[int], mode: int, walk: _Walk) -> None:
    """Add the alias reading for a decoded reading that shows a path alias: zsh's for
    reading 2, bash's for the rest (1.2.1)."""
    target = _ALIAS_ZSH if mode == 2 else _ALIAS_READING
    if mode not in (_ALIAS_READING, _ALIAS_ZSH) and target not in modes and _has_alias(walk):
        modes.append(target)


def _has_alias(walk: _Walk) -> bool:
    """Whether a word of ``walk`` spells a system directory's program another way (1.2.1)."""
    return any(_aliased_program(word) for argv in walk.raw for word in argv)


def _innermost_argvs(
    command: str | list[str], *, strict: bool = False, lenient_vars: bool = False
) -> list[tuple[list[str], bool]]:
    """The innermost commands a shell line (or one argv) runs, as :class:`ShellCommandPolicy`
    reads it: split with its scanner and followed through the wrappers it follows (``env``,
    ``sudo``, ``timeout``, ``sh -c``, ``xargs``, ``python -m`` ...).

    Each comes with whether a wrapper adds words to it when it runs (``xargs``,
    ``find -exec``). For callers that judge what a command runs, not whether it may run
    (``OIDCPublishWindowGuard`` reads package installs from it, 0.10.37).

    Raises:
        _Unanalyzable: What the policy itself refuses as unanalyzable: a substitution, an
            unclosed quote, a shell reading its program from stdin, inline code
            (:class:`_InlineCode`), an option a wrapper's parser does not know; and with
            ``strict`` (1.2.1) a further reading that fails or runs past the budget, as in
            ``decide``.
    """
    walk = _Walk.of(command, lenient_vars=lenient_vars)
    if strict and walk.input_program:
        raise _Unanalyzable("it runs a program its input names")
    leaves = list(zip(walk.leaves, walk.fed, strict=True))
    # Since 1.2.0 also as bash reads `$'...'` words (`$'npm' install x`) and the commands su
    # and runuser run; best effort, so those readings never refuse what the first admits.
    # The install checks pass `strict` (1.2.1): there a reading that fails, or the budget
    # running out, left leaves unread, and the check saw the line fetch less than it runs.
    try:
        extra = _further_leaves(
            command, walk, 0, _budget(command), strict=strict, lenient_vars=lenient_vars
        )
    except _Unanalyzable:
        if strict:
            raise
        extra = []
    seen = {(tuple(leaf), fed) for leaf, fed in leaves}
    for leaf, fed in extra:
        if (tuple(leaf), fed) not in seen:
            seen.add((tuple(leaf), fed))
            leaves.append((leaf, fed))
    return leaves


def _further_leaves(
    command: Any,
    walk: _Walk,
    depth: int,
    budget: list[int],
    *,
    strict: bool = False,
    fed: bool = False,
    lenient_vars: bool = False,
) -> list[tuple[list[str], bool]]:
    """The leaves of the readings :meth:`ShellCommandPolicy.decide` adds (1.2.0); with
    ``strict`` (1.2.1) a reading that fails, or the budget, raises instead of being left
    out, and ``fed`` is what :meth:`ShellCommandPolicy._decide` passes on."""
    readings = [walk]
    found: list[tuple[list[str], bool]] = []
    modes = _further_readings(walk)
    for mode in modes:
        try:
            meant = _Walk.of(
                command, decode=mode, stdin_fed=fed, lenient_vars=lenient_vars, joined=walk.joined
            )
        except _Unanalyzable:
            if strict:
                raise
            continue
        readings.append(meant)
        if meant.zsh_differs and 2 not in modes:
            modes.append(2)
        modes += sorted(meant.byte_readings - set(modes))  # (1.3.7)
        _schedule_alias(modes, mode, meant)
        found += zip(meant.leaves, meant.fed, strict=True)
    if depth >= _MAX_DEPTH and not strict:
        return found
    for inner in _su_commands(readings, skip_unreadable=not strict):
        _charge(budget, inner)
        if depth >= _MAX_DEPTH or min(budget) < 0:
            if strict:
                raise _Unanalyzable("it nests too many commands to check")
            break  # best effort: what was read so far stands
        inner_fed = any(reading.stdin_fed for reading in readings)
        try:
            inner_walk = _Walk.of(inner, stdin_fed=inner_fed, lenient_vars=lenient_vars)
        except _Unanalyzable:
            if strict:
                raise
            continue
        found += zip(inner_walk.leaves, inner_walk.fed, strict=True)
        found += _further_leaves(
            inner,
            inner_walk,
            depth + 1,
            budget,
            strict=strict,
            fed=inner_fed,
            lenient_vars=lenient_vars,
        )
    if not walk.joined and (_bash_differs(readings) or _dash_differs(readings)):
        found += _joined_leaves(
            command, readings, depth, budget, strict=strict, fed=fed, lenient_vars=lenient_vars
        )
    return found


def _joined_leaves(
    command: Any,
    readings: list[_Walk],
    depth: int,
    budget: list[int],
    *,
    strict: bool,
    fed: bool,
    lenient_vars: bool,
) -> list[tuple[list[str], bool]]:
    """(1.3.11) The leaves of the texts :meth:`ShellCommandPolicy.decide` adds when
    ``readings`` note them (:func:`_shell_text`), bash's and dash's, with their own further
    readings. With ``strict`` a text that fails raises, as the first does; dash's text
    running no command adds none."""
    found: list[tuple[list[str], bool]] = []
    readings = list(readings)
    for joined in (_JOINED_BASH, _JOINED_DASH):
        if joined == _JOINED_BASH and not _bash_differs(readings):
            continue
        if joined == _JOINED_DASH and not _dash_differs(readings):
            continue
        try:
            walk = _Walk.of(command, stdin_fed=fed, lenient_vars=lenient_vars, joined=joined)
            if strict and walk.input_program:
                raise _Unanalyzable("it runs a program its input names")
        except _Unanalyzable as why:
            if strict and not (isinstance(why, _EmptyLine) and joined == _JOINED_DASH):
                raise  # dash's text running no command adds none
            continue
        readings.append(walk)
        found += zip(walk.leaves, walk.fed, strict=True)
        found += _further_leaves(
            command, walk, depth, budget, strict=strict, fed=fed, lenient_vars=lenient_vars
        )
    return found
