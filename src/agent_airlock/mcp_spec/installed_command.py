"""Which installed packages a server command runs (0.19.3, MAL-2026-21771).

``zotero-mcp-server`` 0.18.1 was a compromised PyPI release of an MCP server (OSV
MAL-2026-21771): installing it was harmless, and the payload ran when its console script did
(``zotero-mcp serve``). ``airlock run`` checked the package a launcher fetches (``npx``,
``uvx``, ``pipx``; 0.19.0) but not the launch of a command a host had installed before, so
``airlock run -- zotero-mcp serve`` started it. :func:`installed_owners` names every
installed distribution that could own what a command runs, so
:meth:`~agent_airlock.mcp_spec.oidc_publish_window_guard.OIDCPublishWindowGuard.judge_installed`
can check each version against the malware lists and lookup.

The command is read through the wrappers that change what it finds (``env`` with its
assignments, ``-i``, ``-u``, ``-P``, ``-C`` and ``-S``; ``sudo`` / ``doas``, whose reset
environment is read as the given ``PATH`` and the usual ``secure_path`` both; ``timeout``,
``nice``, ``nohup``, ``setsid``, ``stdbuf``), with the ``PATH``, ``PYTHONPATH``, ``HOME``,
``PYTHONUSERBASE`` and working directory the wrapped command will see; and also through
``shell_command_policy._innermost_argvs`` (``sh -c``, ``xargs``). Then:

- a program on ``PATH``, symlinks followed (a pipx or ``uv tool`` link in ``~/.local/bin``):
  the ``*.dist-info/RECORD`` (or ``*.egg-info/installed-files.txt``) that lists it, searched
  in the ``site-packages`` and ``dist-packages`` of the interpreter its first line names (pip's
  ``/bin/sh`` launcher for a long path, and pip's Windows ``.exe`` launcher, whose ``#!`` line
  sits before an appended zip, included) and of the prefix it sits in (``bin`` or
  ``Scripts``), so a ``#!/bin/sh`` data script or a compiled program a wheel installs is found
  too; name and version from that distribution's ``METADATA`` / ``PKG-INFO`` and from its
  folder name, both judged when they differ;
- ``python [options] -m <module>`` and ``python <file>``: the distributions whose file lists
  name the module's files, in the interpreter's ``site-packages``, the ``PYTHONPATH``
  entries and the user site;
- ``uv run [options] <command>``: the command in the project's ``.venv`` (``--directory``,
  ``--project``, else the working directory) and on ``PATH``, ``-m`` read as ``python -m``;
- npm: a file under ``node_modules`` (a global bin link, or ``node [options] <file>``): every
  package root from the outermost ``node_modules`` down to the file, each by its
  ``package.json``, so a bin pointing into a bundled dependency still names the package that
  ships it.

Every claimant is returned, not the first: two file lists naming one program are two owners.
It reads files only: no import of the package, no subprocess, no network. At most
:data:`MAX_FILE_LISTS` file lists are read, and a file over :data:`MAX_FILE_BYTES` is not
read. A command that runs no installed package (``python3 server.py``, ``node server.js``)
has no owner (an empty tuple). Anything recognised but not read is never "no owner": a
dist-info whose ``RECORD`` is missing or unreadable, a list too large to read, the bound, an
option a wrapper, ``node``, ``python`` or ``uv run`` does not know before the command, or an
error adds an owner whose ``version`` is ``""``, which the guard treats as an unknown malware
status. A ``--name=value`` option is read as one word whatever its name. Not resolved: a
Debian ``.egg-info`` with no file list (dpkg owns those files), a Windows ``.cmd`` npm shim,
``node -r <module>``, and ``python -m`` inside ``sh -c``.
"""

from __future__ import annotations

import csv
import glob
import json
import os
import re
import shlex
import shutil
import struct
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, replace

from .._log import structlog
from .install_command import _launcher_words, _python_name

logger = structlog.get_logger("agent-airlock.mcp_spec.installed_command")

#: How many ``RECORD`` / ``installed-files.txt`` lists one resolution reads at most.
MAX_FILE_LISTS = 4096
#: A file list, ``METADATA``, ``package.json`` or launcher larger than this is not read.
MAX_FILE_BYTES = 8 * 1024 * 1024

_HEAD_BYTES = 2048
_PYTHON = re.compile(r"(?:python|pypy)(?:\d+(?:\.\d+)*)?t?w?")
_NODE = frozenset({"node", "nodejs"})
_ASSIGNMENT = re.compile(r"[A-Za-z_][A-Za-z0-9_]*=")
# sudo resets the environment to its secure_path unless told to keep it; the usual value.
_SECURE_PATH = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:/snap/bin"
# pip writes this launcher when the interpreter's path is too long for a shebang line.
_SH_LAUNCHER = re.compile(r"""'''exec' "([^"]+)" "\$0" "\$@"\s*$""")

# Python's options (3.11 to 3.15): short flags, short options that take a value, and the
# one long option that takes one.
_PY_FLAGS = frozenset("bBdEhiIOPqsSuvVxR?")
_PY_VALUED = frozenset("WX")
_PY_LONG_VALUED = frozenset({"--check-hash-based-pycs"})
_PY_LONG_FLAGS = frozenset({"--help", "--help-env", "--help-xoptions", "--help-all", "--version"})


@dataclass(frozen=True)
class _Options:
    """An option table: names that take the next word, names that take none, and those
    after which no file runs (inline code, a REPL)."""

    valued: frozenset[str]
    flags: frozenset[str]
    inline: frozenset[str] = frozenset()
    negations: bool = False  # ``--no-<anything>`` is a flag (node)
    attached: bool = False  # ``-wVALUE`` (clap, uv)


# ``node --help``, Node 22.23.1 (every option shown with ``=...`` takes a value; Node also
# accepts it as the next word).
_NODE_OPTIONS = _Options(
    valued=frozenset(
        [
            "--allow-fs-read",
            "--allow-fs-write",
            "--build-snapshot-config",
            "-C",
            "--conditions",
            "--cpu-prof-dir",
            "--cpu-prof-interval",
            "--cpu-prof-name",
            "--diagnostic-dir",
            "--disable-proto",
            "--disable-warning",
            "--dns-result-order",
            "--env-file",
            "--env-file-if-exists",
            "--experimental-config-file",
            "--experimental-default-type",
            "--experimental-sea-config",
            "--experimental-test-isolation",
            "--heap-prof-dir",
            "--heap-prof-interval",
            "--heap-prof-name",
            "--heapsnapshot-near-heap-limit",
            "--heapsnapshot-signal",
            "--icu-data-dir",
            "--import",
            "--input-type",
            "--inspect-publish-uid",
            "--localstorage-file",
            "--max-http-header-size",
            "--max-old-space-size-percentage",
            "--network-family-autoselection-attempt-timeout",
            "--openssl-config",
            "--redirect-warnings",
            "--report-filename",
            "--report-signal",
            "--report-directory",
            "--report-dir",
            "-r",
            "--require",
            "--run",
            "--secure-heap",
            "--secure-heap-min",
            "--snapshot-blob",
            "--test-concurrency",
            "--test-coverage-branches",
            "--test-coverage-exclude",
            "--test-coverage-functions",
            "--test-coverage-include",
            "--test-coverage-lines",
            "--test-name-pattern",
            "--test-reporter",
            "--test-reporter-destination",
            "--test-shard",
            "--test-skip-pattern",
            "--test-timeout",
            "--title",
            "--tls-cipher-list",
            "--tls-keylog",
            "--trace-event-categories",
            "--trace-event-file-pattern",
            "--trace-require-module",
            "--unhandled-rejections",
            "--use-largepages",
            "--v8-pool-size",
            "--watch-kill-signal",
            "--watch-path",
            "--loader",
            "--experimental-loader",
            "--inspect-port",
            "--debug-port",
        ]
    ),
    flags=frozenset(
        [
            "--abort-on-uncaught-exception",
            "--allow-addons",
            "--allow-child-process",
            "--allow-wasi",
            "--allow-worker",
            "--build-snapshot",
            "-c",
            "--check",
            "--completion-bash",
            "--cpu-prof",
            "--disable-sigusr1",
            "--disable-wasm-trap-handler",
            "--disallow-code-generation-from-strings",
            "--enable-etw-stack-walking",
            "--enable-fips",
            "--enable-source-maps",
            "--entry-url",
            "--experimental-addon-modules",
            "--experimental-async-context-frame",
            "--experimental-default-config-file",
            "--experimental-eventsource",
            "--experimental-import-meta-resolve",
            "--experimental-inspector-network-resource",
            "--experimental-network-inspection",
            "--experimental-print-required-tla",
            "--experimental-require-module",
            "--experimental-test-coverage",
            "--experimental-test-module-mocks",
            "--experimental-transform-types",
            "--experimental-vm-modules",
            "--experimental-webstorage",
            "--experimental-worker-inspection",
            "--experimental-strip-types",
            "--experimental-detect-module",
            "--expose-gc",
            "--force-context-aware",
            "--force-fips",
            "--force-node-api-uncaught-exceptions-policy",
            "--frozen-intrinsics",
            "--heap-prof",
            "-h",
            "--help",
            "--huge-max-old-generation-size",
            "--insecure-http-parser",
            "--inspect",
            "--inspect-brk",
            "--inspect-wait",
            "--interpreted-frames-native-stack",
            "--jitless",
            "--enable-network-family-autoselection",
            "--node-memory-debug",
            "--openssl-legacy-provider",
            "--openssl-shared-config",
            "--pending-deprecation",
            "--experimental-permission",
            "--permission",
            "--preserve-symlinks",
            "--preserve-symlinks-main",
            "--prof",
            "--report-compact",
            "--report-exclude-env",
            "--report-exclude-network",
            "--report-on-fatalerror",
            "--report-on-signal",
            "--report-uncaught-exception",
            "--test",
            "--test-force-exit",
            "--test-only",
            "--test-update-snapshots",
            "--throw-deprecation",
            "--tls-max-v1.2",
            "--tls-max-v1.3",
            "--tls-min-v1.0",
            "--tls-min-v1.1",
            "--tls-min-v1.2",
            "--tls-min-v1.3",
            "--trace-atomics-wait",
            "--trace-deprecation",
            "--trace-env",
            "--trace-env-js-stack",
            "--trace-env-native-stack",
            "--trace-exit",
            "--trace-promises",
            "--trace-sigint",
            "--trace-sync-io",
            "--trace-tls",
            "--trace-uncaught",
            "--trace-warnings",
            "--track-heap-objects",
            "--use-bundled-ca",
            "--use-env-proxy",
            "--use-openssl-ca",
            "--use-system-ca",
            "-v",
            "--version",
            "--watch",
            "--watch-preserve-output",
            "--zero-fill-buffers",
            "--expose-internals",
        ]
    ),
    inline=frozenset({"-e", "--eval", "-p", "--print", "-i", "--interactive", "-", "--v8-options"}),
    negations=True,
)
# ``uv run --help``, uv 0.9.18.
_UV_RUN_OPTIONS = _Options(
    valued=frozenset(
        [
            "--extra",
            "--no-extra",
            "--group",
            "--no-group",
            "--only-group",
            "--env-file",
            "-w",
            "--with",
            "--with-editable",
            "--with-requirements",
            "--package",
            "--python-platform",
            "--index",
            "--default-index",
            "-i",
            "--index-url",
            "--extra-index-url",
            "-f",
            "--find-links",
            "--index-strategy",
            "--keyring-provider",
            "-P",
            "--upgrade-package",
            "--resolution",
            "--prerelease",
            "--fork-strategy",
            "--exclude-newer",
            "--exclude-newer-package",
            "--reinstall-package",
            "--link-mode",
            "-C",
            "--config-setting",
            "--config-settings-package",
            "--no-build-isolation-package",
            "--no-build-package",
            "--no-binary-package",
            "--cache-dir",
            "--refresh-package",
            "-p",
            "--python",
            "--color",
            "--allow-insecure-host",
            "--directory",
            "--project",
            "--config-file",
        ]
    ),
    flags=frozenset(
        [
            "--all-extras",
            "--no-dev",
            "--no-default-groups",
            "--all-groups",
            "-m",
            "--module",
            "--only-dev",
            "--no-editable",
            "--exact",
            "--no-env-file",
            "--isolated",
            "--active",
            "--no-sync",
            "--locked",
            "--frozen",
            "-s",
            "--script",
            "--gui-script",
            "--all-packages",
            "--no-project",
            "--no-index",
            "-U",
            "--upgrade",
            "--no-sources",
            "--reinstall",
            "--compile-bytecode",
            "--no-build-isolation",
            "--no-build",
            "--no-binary",
            "-n",
            "--no-cache",
            "--refresh",
            "--managed-python",
            "--no-managed-python",
            "--no-python-downloads",
            "-q",
            "--quiet",
            "-v",
            "--verbose",
            "--native-tls",
            "--offline",
            "--no-progress",
            "--no-config",
            "-h",
            "--help",
            "-V",
            "--version",
            "--preview",
            "--no-preview",
        ]
    ),
    attached=True,
)
# The wrappers read here, each with its own options (GNU coreutils, sudo 1.9, OpenBSD doas).
_ENV_OPTIONS = _Options(
    valued=frozenset({"-u", "--unset", "-P", "-C", "--chdir", "-S", "--split-string"}),
    flags=frozenset(
        [
            "-i",
            "--ignore-environment",
            "-0",
            "--null",
            "-v",
            "--debug",
            "--block-signal",
            "--default-signal",
            "--ignore-signal",
            "--list-signal-handling",
        ]
    ),
    attached=True,
)
_SUDO_OPTIONS = _Options(
    valued=frozenset(
        [
            "-C",
            "--close-from",
            "-D",
            "--chdir",
            "-g",
            "--group",
            "-h",
            "--host",
            "-p",
            "--prompt",
            "-R",
            "--chroot",
            "-r",
            "--role",
            "-T",
            "--command-timeout",
            "-t",
            "--type",
            "-U",
            "--other-user",
            "-u",
            "--user",
        ]
    ),
    flags=frozenset(
        [
            "-A",
            "--askpass",
            "-b",
            "--background",
            "-E",
            "--preserve-env",
            "-H",
            "--set-home",
            "-i",
            "--login",
            "-n",
            "--non-interactive",
            "-P",
            "--preserve-groups",
            "-S",
            "--stdin",
            "-s",
            "--shell",
            "-k",
            "--reset-timestamp",
        ]
    ),
    attached=True,
)
_DOAS_OPTIONS = _Options(
    valued=frozenset({"-C", "-u"}), flags=frozenset({"-L", "-n", "-s"}), attached=True
)
_TIMEOUT_OPTIONS = _Options(
    valued=frozenset({"-k", "--kill-after", "-s", "--signal"}),
    flags=frozenset({"-v", "--verbose", "--preserve-status", "--foreground", "-f", "-p"}),
    attached=True,
)
_NICE_OPTIONS = _Options(valued=frozenset({"-n", "--adjustment"}), flags=frozenset(), attached=True)
_SETSID_OPTIONS = _Options(
    valued=frozenset(), flags=frozenset({"-c", "--ctty", "-f", "--fork", "-w", "--wait"})
)
_STDBUF_OPTIONS = _Options(
    valued=frozenset({"-i", "--input", "-o", "--output", "-e", "--error"}),
    flags=frozenset(),
    attached=True,
)
_NOHUP_OPTIONS = _Options(valued=frozenset(), flags=frozenset())

#: The wrappers this walk follows itself, carrying what they change (``PATH``, the
#: directory, a reset environment) to the command they run.
_WRAPPER_OPTIONS: dict[str, _Options] = {
    "env": _ENV_OPTIONS,
    "sudo": _SUDO_OPTIONS,
    "doas": _DOAS_OPTIONS,
    "timeout": _TIMEOUT_OPTIONS,
    "gtimeout": _TIMEOUT_OPTIONS,
    "nice": _NICE_OPTIONS,
    "nohup": _NOHUP_OPTIONS,
    "setsid": _SETSID_OPTIONS,
    "stdbuf": _STDBUF_OPTIONS,
}
_KNOWN_WRAPPERS = frozenset(_WRAPPER_OPTIONS)


@dataclass(frozen=True)
class InstalledOwner:
    """An installed distribution a command runs.

    Attributes:
        kind: ``"pypi"`` or ``"npm"``.
        name: The distribution's name, from its metadata or its folder name (``""`` when
            none could be read).
        version: Its installed version, or ``""`` when it could not be read: the guard
            treats that as an unknown malware status, never as clean.
        path: The resolved file the command runs (or the module file).
        how: One short phrase saying how it was found.
    """

    kind: str
    name: str
    version: str
    path: str
    how: str


@dataclass(frozen=True)
class _Context:
    """What the wrapped command sees: its environment, the directory it starts in, the
    ``PATH`` it is looked up on (``env -P``) and whether ``sudo`` reset the environment."""

    env: Mapping[str, str]
    cwd: str
    lookup: str | None = None
    reset: bool = False


def installed_owners(
    argv: Sequence[str], *, env: Mapping[str, str] | None = None, cwd: str | None = None
) -> tuple[InstalledOwner, ...]:
    """Every installed distribution the command ``argv`` could run; empty for a plain script.

    Raises nothing: an error while reading gives an owner whose ``version`` is ``""``.

    Args:
        argv: The server command, as ``airlock run`` would start it.
        env: The environment it starts with (default: this process's).
        cwd: The directory it starts in (default: this process's).
    """
    reader = _Reader()
    context = _Context(dict(os.environ if env is None else env), cwd or os.getcwd())
    try:
        reader.command(list(argv), context)
    except Exception as error:  # noqa: BLE001 - an unreadable command is an unknown owner
        logger.warning("installed_owner_unreadable", error=type(error).__name__)
        reader.unknown(argv[0] if argv else "", f"could not be read ({type(error).__name__})")
    # One owner per (ecosystem, name, version): two files of one distribution are one owner.
    unique: dict[tuple[str, str, str], InstalledOwner] = {}
    for owner in reader.found:
        key = (owner.kind, re.sub(r"[-_.]+", "-", owner.name).lower(), owner.version)
        unique.setdefault(key, owner)
    return tuple(unique.values())


def _program_name(word: str) -> str:
    name = re.split(r"[\\/]", word)[-1].lower()
    return name[:-4] if name.endswith(".exe") else name


def _read(path: str) -> bytes | None:
    """The file's bytes, or None when it is missing, not a file, or over the size bound."""
    try:
        if os.path.getsize(path) > MAX_FILE_BYTES:
            return None
        with open(path, "rb") as handle:
            return handle.read(MAX_FILE_BYTES + 1)
    except (OSError, ValueError):
        return None


def _identity(path: str) -> tuple[int, int] | str:
    """A file's ``(device, inode)``, which a case-insensitive filesystem gives a path in any
    case; its normalised real path when it cannot be read."""
    try:
        found = os.stat(path)
    except (OSError, ValueError):
        return os.path.normcase(os.path.realpath(path))
    return (found.st_dev, found.st_ino)


def _parse(args: Sequence[str], table: _Options) -> tuple[int | None, dict[str, str], str | None]:
    """``(index of the first operand or None, the values given, an unknown option or None)``."""
    seen: dict[str, str] = {}
    index = 0
    while index < len(args):
        word = args[index]
        if word == "--":
            return (index + 1 if index + 1 < len(args) else None), seen, None
        if word in table.inline:
            seen[word] = ""
            return None, seen, None
        if not word.startswith("-") or word == "-":
            return index, seen, None
        name, equals, value = word.partition("=")
        if word.startswith("--") and equals:
            seen[name] = value  # one word, whatever its name
            if name in table.inline:
                return None, seen, None
            index += 1
            continue
        if word in table.valued:
            if index + 1 >= len(args):
                return None, seen, f"{word} needs a value"
            seen[word] = args[index + 1]
            index += 2
            continue
        if word in table.flags or (table.negations and word.startswith("--no-")):
            seen[word] = ""
            index += 1
            continue
        if table.attached and not word.startswith("--") and word[:2] in table.valued:
            seen[word[:2]] = word[2:]
            index += 1
            continue
        if (
            table.attached
            and not word.startswith("--")
            and all(f"-{flag}" in table.flags for flag in word[1:])
        ):
            seen.update({f"-{flag}": "" for flag in word[1:]})
            index += 1
            continue
        return None, seen, f"an option it does not know ({word})"
    return None, seen, None


def _python_target(args: Sequence[str]) -> tuple[str, str]:
    """``("module", name)``, ``("script", path)``, ``("none", "")`` for inline code, stdin
    or no target, or ``("unknown", why)`` for an option Python does not have."""
    index = 0
    while index < len(args):
        word = args[index]
        if word == "--":
            return ("script", args[index + 1]) if index + 1 < len(args) else ("none", "")
        if word == "-":
            return "none", ""  # the program is read from stdin
        if not word.startswith("-"):
            return "script", word
        if word.startswith("--"):
            name = word.partition("=")[0]
            if name in _PY_LONG_VALUED and "=" not in word:
                index += 2
                continue
            if name in _PY_LONG_VALUED or name in _PY_LONG_FLAGS:
                index += 1
                continue
            return "unknown", f"python has no option {word}"
        for position, flag in enumerate(word[1:], start=1):
            if flag in _PY_FLAGS:
                continue
            rest = word[position + 1 :]
            if flag == "m":
                if rest:
                    return "module", rest
                return ("module", args[index + 1]) if index + 1 < len(args) else ("none", "")
            if flag == "c":
                return "none", ""
            if flag in _PY_VALUED:
                if not rest:
                    index += 1  # the value is the next word
                break
            return "unknown", f"python has no option -{flag}"
        index += 1
    return "none", ""


class _Reader:
    """One resolution: the owners found, and the bound on file lists."""

    def __init__(self) -> None:
        self.found: list[InstalledOwner] = []
        self.lists_read = 0
        self._lists: dict[str, bytes | None] = {}  # each file list read once per resolution

    def _listing(self, path: str) -> bytes | None:
        if path not in self._lists:
            self.lists_read += 1
            self._lists[path] = _read(path)
        return self._lists[path]

    def _within(self, argv: list[str], context: _Context) -> None:
        """The programs a leaf runs past wrappers this walk does not know (``time``,
        ``xargs``, a shell's line), judged with the ``PATH`` and directory the walk to the
        leaf gave (1.2.1: ``env PATH=... time zotero-mcp`` judged only ``time``)."""
        from ..shell_command_policy import (
            _InlineCode,
            _innermost_argvs,
            _names_an_interpreter,
            _Unanalyzable,
        )

        # (1.2.1) a wrapper this walk knows, behind one it does not (`time env -C DIR
        # ./server`, `nice time env PATH=...`): walked from there, so its directory and PATH
        # apply to what it runs
        for position in range(1, len(argv)):
            if _program_name(argv[position]) in _KNOWN_WRAPPERS:
                self._unwrapped(argv[position:], context)
                break
        try:
            leaves = [list(leaf) for leaf, _fed in _innermost_argvs(argv, strict=True)]
        except _InlineCode:
            if not _names_an_interpreter(argv[0]):
                self._unread(argv, "inline code inside a line")
            return
        except _Unanalyzable as why:
            self._unread(argv, f"a line the check cannot follow: {why}")
            return
        for leaf in leaves:
            if leaf and leaf != argv and not _PYTHON.fullmatch(_program_name(leaf[0])):
                self._leaf(leaf, context)

    def _unread(self, argv: list[str], why: str) -> None:
        """An owner with no version, for a command whose programs the check cannot list
        (1.2.1): unread is never no owner."""
        self.unknown(argv[0], why)

    def unknown(self, path: str, why: str, kind: str = "pypi") -> None:
        logger.warning("installed_owner_unknown_version", path=path, reason=why)
        self.found.append(InstalledOwner(kind=kind, name="", version="", path=path, how=why))

    # -- the command and its wrappers ------------------------------------------------------

    def command(self, argv: list[str], context: _Context) -> None:
        if not argv or not all(isinstance(word, str) for word in argv) or not argv[0]:
            return
        self._unwrapped(argv, context)
        # The shared wrapper walk also sees shells and xargs; it raises on what changes PATH,
        # which the walk above has read.
        from ..shell_command_policy import (
            _InlineCode,
            _innermost_argvs,
            _names_an_interpreter,
            _SetsVariable,
            _Unanalyzable,
        )

        try:
            leaves = [list(leaf) for leaf, _fed in _innermost_argvs(argv, strict=True)]
        except _SetsVariable:
            return  # `env PATH=...`: the walk above follows it with that PATH
        except _InlineCode:
            if _names_an_interpreter(argv[0]):
                return  # inline code: the interpreter, judged above, is what runs
            self._unread(argv, "inline code inside a line")
            return
        except _Unanalyzable as why:
            # (1.2.1) until then nothing: a program the line runs went unjudged
            self._unread(argv, f"a line the check cannot follow: {why}")
            return
        for leaf in leaves:
            if leaf and leaf != argv and not _PYTHON.fullmatch(_program_name(leaf[0])):
                self._leaf(leaf, context)

    def _unwrapped(self, argv: list[str], context: _Context) -> None:
        """Walk the wrappers that change what the command finds, then judge the command."""
        while argv:
            name = _program_name(argv[0])
            table = _WRAPPER_OPTIONS.get(name)
            if table is None:
                self._leaf(argv, context)
                self._within(argv, context)
                return
            rest = argv[1:]
            if name == "nice" and rest and re.fullmatch(r"-\d+", rest[0]):
                rest = rest[1:]  # the old ``nice -10 cmd`` form
            start, seen, unknown = _parse(rest, table)
            if unknown is not None:
                self.unknown(argv[0], f"{name}: {unknown}")
                return
            if name == "env":
                context = _env_context(context, seen)
                split = seen.get("-S", seen.get("--split-string"))
                if split is not None:
                    # ``env -S STRING``: the string's words, then the operands after it.
                    try:
                        words = shlex.split(split)
                    except ValueError:
                        self.unknown(argv[0], "env -S: a string it cannot split")
                        return
                    argv = [argv[0], *words, *(rest[start:] if start is not None else [])]
                    continue
            if start is None:
                return
            if name in ("sudo", "doas"):
                directory = seen.get("-D", seen.get("--chdir"))
                keeps = "-E" in seen or "--preserve-env" in seen
                context = replace(
                    context,
                    cwd=os.path.join(context.cwd, directory) if directory else context.cwd,
                    reset=context.reset or not keeps,
                )
            operands = rest[start:]
            if name in ("timeout", "gtimeout"):
                operands = operands[1:]  # the duration
            assignments = 0
            if name in ("env", "sudo"):
                updated = dict(context.env)
                for word in operands:
                    if not _ASSIGNMENT.match(word):
                        break
                    key, _, value = word.partition("=")
                    updated[key] = value
                    assignments += 1
                context = replace(context, env=updated)
            argv = operands[assignments:]

    def _leaf(self, argv: list[str], context: _Context) -> None:
        name = _program_name(argv[0])
        if _PYTHON.fullmatch(name):
            self._python(argv[0], argv[1:], context)
        elif name in _NODE:
            self._node(argv[1:], context)
        elif name == "uv" and len(argv) > 1 and argv[1] == "run":
            self._uv_run(argv[2:], context)
        else:
            for program in self._which(argv[0], context):
                self._program(program)
            # (1.3.10) a Python only the shared fold reads (`py -3.12 -m srv`, `python3-dbg
            # srv.py`) is judged as one too: its own file stays judged, as before
            words = _launcher_words(argv) if _python_name(argv[0]) is not None else None
            if words:
                self._python(argv[0], words[1:], context)

    def _which(self, word: str, context: _Context) -> list[str]:
        """Where ``word`` is found: as a path from the command's directory, or on the
        ``PATH`` it sees (and ``sudo``'s usual ``secure_path`` beside it)."""
        if "/" in word or "\\" in word:
            path = os.path.join(context.cwd, word)
            return [path] if os.path.isfile(path) else []
        paths = [context.lookup or context.env.get("PATH", os.defpath)]
        if context.reset:
            paths.append(_SECURE_PATH)
        found: list[str] = []
        for search in paths:
            hit = shutil.which(word, path=search)
            if hit is not None:
                hit = os.path.join(context.cwd, hit)
                if hit not in found:
                    found.append(hit)
        return found

    # -- Python ----------------------------------------------------------------------------

    def _python(self, word: str, args: list[str], context: _Context) -> None:
        kind, target = _python_target(args)
        if kind == "unknown":
            self.unknown(word, target)
            return
        if kind == "none":
            return
        for interpreter in self._which(word, context) or [word]:
            sites = _python_sites(interpreter, context)
            if kind == "module":
                self._module(target, sites)
            else:
                path = os.path.realpath(os.path.join(context.cwd, target))
                if os.path.isfile(path):
                    self._file(path, [*sites, *_site_dirs(path)], "a file run by python")

    def _module(self, module: str, sites: list[str]) -> None:
        if not re.fullmatch(r"[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*", module):
            self.unknown(module, f"python -m names {module!r}, not a module")
            return
        stem = module.replace(".", "/")
        names = (f"{stem}.py", f"{stem}/__init__.py", f"{stem}/__main__.py")
        for site in sites:
            files = [os.path.join(site, *name.split("/")) for name in names]
            files += glob.glob(os.path.join(glob.escape(site), *stem.split("/")) + ".*.so")
            files += glob.glob(os.path.join(glob.escape(site), *stem.split("/")) + ".*.pyd")
            for path in files:
                if os.path.isfile(path):
                    self._claimants(os.path.realpath(path), [site], "a module listed in its RECORD")

    def _uv_run(self, args: list[str], context: _Context) -> None:
        start, seen, unknown = _parse(args, _UV_RUN_OPTIONS)
        if unknown is not None:
            self.unknown("uv", f"uv run: {unknown}")
            return
        if start is None:
            return
        project = seen.get("--directory") or seen.get("--project") or ""
        root = os.path.join(context.cwd, project)
        venv = os.path.join(root, ".venv")
        scripts = os.path.join(
            venv, "Scripts" if os.path.isdir(os.path.join(venv, "Scripts")) else "bin"
        )
        env = dict(context.env)
        env["PATH"] = os.pathsep.join(filter(None, (scripts, env.get("PATH", ""))))
        inner = replace(
            context, env=env, cwd=os.path.join(context.cwd, seen.get("--directory", ""))
        )
        command = args[start:]
        interpreter = next(
            (
                os.path.join(scripts, name)
                for name in ("python", "python3", "python.exe")
                if os.path.isfile(os.path.join(scripts, name))
            ),
            "python",
        )
        if "-m" in seen or "--module" in seen:
            command = [interpreter, "-m", *command]
        elif "-s" in seen or "--script" in seen or command[0].endswith((".py", ".pyw")):
            command = [interpreter, *command]
        self._unwrapped(command, inner)

    # -- a program -------------------------------------------------------------------------

    def _program(self, program: str) -> None:
        real = os.path.realpath(program)
        if self._npm(real, "an npm bin link into node_modules"):
            return
        sites: list[str] = []
        interpreter = _interpreter_of(real)
        for anchor in ([interpreter] if interpreter else []) + [program, real]:
            for site in _site_dirs(anchor):
                if site not in sites:
                    sites.append(site)
        if sites:
            self._file(real, sites, "a program listed in its RECORD")

    def _file(self, path: str, sites: list[str], how: str) -> None:
        if not self._npm(path, "a file under node_modules"):
            self._claimants(path, sites, how)

    def _claimants(self, target: str, sites: list[str], how: str) -> None:
        """Every distribution in ``sites`` whose file list names ``target``; an unknown owner
        too when a dist-info that could name it cannot be read."""
        wanted = _identity(target)
        token = os.path.basename(target).casefold()
        unreadable: list[str] = []
        for site in dict.fromkeys(sites):
            try:
                entries = sorted(os.listdir(site))
            except OSError:
                continue
            for entry in entries:
                meta = os.path.join(site, entry)
                if entry.endswith(".dist-info"):
                    listing, base = os.path.join(meta, "RECORD"), site
                elif entry.endswith(".egg-info") and os.path.isdir(meta):
                    listing, base = os.path.join(meta, "installed-files.txt"), meta
                    if not os.path.lexists(listing):
                        continue  # a distro's egg-info: its package manager owns the files
                else:
                    continue
                if listing not in self._lists and self.lists_read >= MAX_FILE_LISTS:
                    self.unknown(target, f"more than {MAX_FILE_LISTS} file lists to read")
                    return
                data = self._listing(listing)
                if data is None:
                    unreadable.append(
                        f"{entry} (its file list is missing, unreadable or too large)"
                    )
                    continue
                text = data.decode("utf-8", "replace")
                if token not in text.casefold():
                    continue
                rows = [line for line in text.splitlines() if token in line.casefold()]
                try:
                    paths = (
                        [row[0] for row in csv.reader(rows) if row]
                        if entry.endswith(".dist-info")
                        else rows
                    )
                    listed = [os.path.join(base, path.strip()) for path in paths]
                    claims = any(
                        _identity(path) == wanted
                        or os.path.normcase(os.path.realpath(path)).casefold()
                        == os.path.normcase(target).casefold()
                        for path in listed
                    )
                except (csv.Error, ValueError, OSError):
                    unreadable.append(f"{entry} (its file list cannot be read)")
                    continue
                if claims:
                    self._owned_by(entry, meta, target, f"{how} ({entry})")
        if unreadable:
            self.unknown(target, f"a file list that could name it is unreadable: {unreadable[0]}")

    def _owned_by(self, entry: str, meta: str, target: str, how: str) -> None:
        """An owner for the metadata's name and version and, when they differ, one for the
        folder's: a renamed ``Name:`` must not hide the distribution the folder names."""
        header = os.path.join(meta, "METADATA" if entry.endswith(".dist-info") else "PKG-INFO")
        meta_name, meta_version = _metadata(header)
        stem = entry.rsplit(".", 1)[0].split("-")
        folder_name, folder_version = stem[0], (stem[1] if len(stem) > 1 else "")
        pairs = {(meta_name or folder_name, meta_version or folder_version)}
        pairs.add((folder_name, folder_version or meta_version))
        seen: set[tuple[str, str]] = set()
        for name, version in sorted(pairs):
            key = (re.sub(r"[-_.]+", "-", name).lower(), version)
            if key in seen:
                continue
            seen.add(key)
            self.found.append(
                InstalledOwner(kind="pypi", name=name, version=version, path=target, how=how)
            )

    # -- npm -------------------------------------------------------------------------------

    def _node(self, args: list[str], context: _Context) -> None:
        start, seen, unknown = _parse(args, _NODE_OPTIONS)
        if unknown is not None:
            self.unknown("node", f"node: {unknown}", kind="npm")
            return
        if "--run" in seen:
            self.unknown("node", "node --run runs a package.json script", kind="npm")
            return
        if start is None:
            return
        path = os.path.realpath(os.path.join(context.cwd, args[start]))
        if os.path.isfile(path):
            self._npm(path, "a file under node_modules, run by node")

    def _npm(self, real: str, how: str) -> bool:
        """Every package root from the outermost ``node_modules`` down to ``real``, each by its
        ``package.json``: a bin pointing into a bundled dependency still names the package
        that ships it. False when ``real`` is under no ``node_modules``."""
        parts = re.split(r"[\\/]", real)
        indices = [index for index, part in enumerate(parts) if part == "node_modules"]
        if not indices:
            return False
        for index in indices:
            after = parts[index + 1 :]
            scoped = bool(after) and after[0].startswith("@")
            names = after[:2] if scoped else after[:1]
            if len(names) < (2 if scoped else 1) or not all(names) or len(after) <= len(names):
                continue  # ``real`` is the package folder itself, not a file in it
            root = os.sep.join(parts[: index + 1 + len(names)]) or os.sep
            expected = "/".join(names)
            data = _read(os.path.join(root, "package.json"))
            try:
                manifest = json.loads(data) if data is not None else None
            except ValueError:
                manifest = None
            name = manifest.get("name") if isinstance(manifest, dict) else None
            version = manifest.get("version") if isinstance(manifest, dict) else None
            if not isinstance(name, str) or not name or not isinstance(version, str):
                self.unknown(real, f"{expected}'s package.json cannot be read", kind="npm")
                continue
            owners = {name, expected} if name != expected else {name}
            for owner in sorted(owners):
                self.found.append(
                    InstalledOwner(kind="npm", name=owner, version=version, path=real, how=how)
                )
        return True


def _env_context(context: _Context, seen: Mapping[str, str]) -> _Context:
    """The context after ``env``'s options (its assignments are read by the caller)."""
    env = {} if ("-i" in seen or "--ignore-environment" in seen) else dict(context.env)
    for option in ("-u", "--unset"):
        if option in seen:
            env.pop(seen[option], None)
    directory = seen.get("-C", seen.get("--chdir"))
    return replace(
        context,
        env=env,
        cwd=os.path.join(context.cwd, directory) if directory else context.cwd,
        lookup=seen.get("-P", context.lookup),
    )


def _metadata(path: str) -> tuple[str, str]:
    """``(Name, Version)`` from a ``METADATA`` / ``PKG-INFO`` header, ``""`` where missing."""
    data = _read(path)
    if data is None:
        return "", ""
    found = {"name": "", "version": ""}
    for line in data.decode("utf-8", "replace").splitlines():
        if not line.strip():
            break
        key, _, value = line.partition(":")
        if key.strip().lower() in found and not found[key.strip().lower()]:
            found[key.strip().lower()] = value.strip()
    return found["name"], found["version"]


def _interpreter_of(path: str) -> str | None:
    """The Python interpreter a program's first line names: ``#!/path/python3``,
    ``#!/usr/bin/env python3``, pip's ``/bin/sh`` launcher, or pip's Windows ``.exe``
    launcher, whose ``#!`` line sits right before the zip appended to the stub."""
    try:
        with open(path, "rb") as handle:
            head = handle.read(_HEAD_BYTES)
    except (OSError, ValueError):
        return None
    if head.startswith(b"MZ"):
        line = _launcher_shebang(path)
        if line is None:
            return None
        head = line
    if not head.startswith(b"#!"):
        return None
    lines = head.decode("utf-8", "replace").splitlines()
    first = lines[0][2:].strip()
    words = shlex.split(first, posix=True) if '"' in first else first.split()
    if not words:
        return None
    if words[0].endswith("/sh") and len(lines) > 1:
        launcher = _SH_LAUNCHER.search(lines[1])
        return launcher.group(1) if launcher else None
    if _program_name(words[0]) == "env":
        names = [word for word in words[1:] if not word.startswith("-") and "=" not in word]
        if not names or not _runs_python(names[0]):
            return None
        return shutil.which(names[0])
    return words[0] if _runs_python(words[0]) else None


def _runs_python(word: str) -> bool:
    """Whether a first line's program is a Python: by this module's name pattern, or
    (1.3.10) by the shared fold (``python3-dbg``, ``python3.12d``)."""
    return bool(_PYTHON.fullmatch(_program_name(word))) or _python_name(word) is not None


def _launcher_shebang(path: str) -> bytes | None:
    """The ``#!`` line of a distlib launcher: stub, then the line, then a zip archive."""
    data = _read(path)
    if data is None:
        return None
    end = data.rfind(b"PK\x05\x06")
    if end < 0 or end + 22 > len(data):
        return None
    directory_size, directory_offset = struct.unpack("<II", data[end + 12 : end + 20])
    zip_start = end - directory_size - directory_offset
    if zip_start <= 0:
        return None
    window = data[max(0, zip_start - 4096) : zip_start]
    mark = window.rfind(b"#!")
    return window[mark:].strip() if mark >= 0 else None


def _site_dirs(anchor: str) -> list[str]:
    """The ``site-packages`` and ``dist-packages`` directories of the prefix ``anchor`` sits
    in: a ``bin`` or ``Scripts`` file's parent prefix, or the prefix holding a Windows
    ``python.exe``; for the path as given (a venv's link) and as resolved (the base install)."""
    prefixes: list[str] = []
    for path in (anchor, os.path.realpath(anchor)):
        folder = os.path.dirname(os.path.abspath(path))
        prefix = (
            os.path.dirname(folder)
            if os.path.basename(folder).lower() in ("bin", "scripts")
            else folder
        )
        if prefix not in prefixes:
            prefixes.append(prefix)
    return _sites_under(prefixes)


def _sites_under(prefixes: Sequence[str]) -> list[str]:
    sites: list[str] = []
    for prefix in prefixes:
        base = glob.escape(prefix)
        found = sorted(
            glob.glob(os.path.join(base, "lib", "python*", "site-packages"))
            + glob.glob(os.path.join(base, "lib", "python*", "dist-packages"))
            + glob.glob(os.path.join(base, "lib64", "python*", "site-packages"))
            + glob.glob(os.path.join(base, "Lib", "site-packages"))
            + glob.glob(os.path.join(base, "Python*", "site-packages"))
        )
        for site in found:
            if os.path.isdir(site) and site not in sites:
                sites.append(site)
    return sites


def _python_sites(interpreter: str, context: _Context) -> list[str]:
    """Where ``python -m`` looks: ``PYTHONPATH``, the interpreter's ``site-packages`` and
    ``dist-packages``, and the user site (``PYTHONUSERBASE``, else ``~/.local``; on Windows
    ``%APPDATA%\\Python``)."""
    sites = [
        os.path.join(context.cwd, entry)
        for entry in context.env.get("PYTHONPATH", "").split(os.pathsep)
        if entry
    ]
    sites += _site_dirs(interpreter)
    bases = [context.env.get("PYTHONUSERBASE", "")]
    if context.env.get("HOME"):
        bases.append(os.path.join(context.env["HOME"], ".local"))
    if context.env.get("APPDATA"):
        bases.append(os.path.join(context.env["APPDATA"], "Python"))
    sites += _sites_under([base for base in bases if base])
    return [site for site in dict.fromkeys(sites) if os.path.isdir(site)]


__all__ = ["MAX_FILE_BYTES", "MAX_FILE_LISTS", "InstalledOwner", "installed_owners"]
