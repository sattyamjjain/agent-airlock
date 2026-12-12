"""Which installed package a server command runs (0.19.3, MAL-2026-21771).

``zotero-mcp-server`` 0.18.1 was a compromised PyPI release of an MCP server (OSV
MAL-2026-21771): installing it was harmless, and the payload ran when its console script did
(``zotero-mcp serve``). ``airlock run`` checked the package a launcher fetches (``npx``,
``uvx``, ``pipx``; 0.19.0) but not the launch of a command a host had installed before, so
``airlock run -- zotero-mcp serve`` started it. :func:`installed_owner` names the
distribution that owns the program a command runs, so
:meth:`~agent_airlock.mcp_spec.oidc_publish_window_guard.OIDCPublishWindowGuard.judge_installed`
can check that exact version against the malware lists and lookup.

What it resolves, for the innermost command (``env``, ``sudo`` and the other wrappers
``shell_command_policy._innermost_argvs`` follows are seen through):

- a Python console script: ``argv[0]`` found on ``PATH`` and its symlinks followed (a pipx or
  ``uv tool`` link in ``~/.local/bin``), its shebang naming an interpreter (pip's ``/bin/sh``
  launcher for a long path included), then the ``*.dist-info/RECORD`` (or
  ``*.egg-info/installed-files.txt``) under that interpreter's ``site-packages`` that lists
  the file; name and version come from that distribution's ``METADATA`` / ``PKG-INFO``;
- ``python -m <module>`` (and ``python <file>`` under ``site-packages``): the distribution
  whose ``RECORD`` lists the module's file;
- npm: a file under ``node_modules/<package>/`` (a global bin link, or ``node <file>``): the
  ``package.json`` at the package's root.

It reads files only: no import of the package, no subprocess, no network. At most
:data:`MAX_FILE_LISTS` file lists are read, and a file over :data:`MAX_FILE_BYTES` is not
read. A command that runs no installed package (``python3 server.py``, ``node server.js``)
has no owner (None). Anything it cannot read is not taken as "no owner": a file list that
names the program but cannot be parsed (a NUL byte), one too large to read, a search cut
short by the bound, or an error, gives an owner whose ``version`` is ``""``, which the guard
treats as an unknown malware status. Not resolved: a compiled executable a wheel installs
(no shebang), a Windows ``.cmd`` npm shim, and ``python -m`` inside ``sh -c``.
"""

from __future__ import annotations

import csv
import glob
import json
import os
import re
import shutil
from collections.abc import Mapping, Sequence
from dataclasses import dataclass

from .._log import structlog

logger = structlog.get_logger("agent-airlock.mcp_spec.installed_command")

#: How many ``RECORD`` / ``installed-files.txt`` lists one resolution reads at most.
MAX_FILE_LISTS = 4096
#: A file list, ``METADATA`` or ``package.json`` larger than this is not read.
MAX_FILE_BYTES = 8 * 1024 * 1024

_PYTHON = re.compile(r"(?:python|pypy)(?:\d+(?:\.\d+)*)?t?w?")
_NODE = frozenset({"node", "nodejs"})
# Python's short options that take no value, and those that take one (``-W``, ``-X``).
_PY_FLAGS = frozenset("bBdEhiIOPqsSuvVxR")
_PY_VALUED = frozenset("WX")
# Node options that take a value as the next word.
_NODE_VALUED = frozenset(
    {"-r", "--require", "--import", "--loader", "--experimental-loader", "-C", "--conditions"}
)
_NODE_INLINE = frozenset({"-e", "--eval", "-p", "--print", "-i", "--interactive", "-"})
# Programs that run the rest of their argv: a Python interpreter after one of these is the
# command's (``env PYTHONPATH=x python3 -m pkg``, ``sudo -u svc python3 -m pkg``).
_WRAPPERS = frozenset(
    {"env", "sudo", "doas", "timeout", "nice", "nohup", "exec", "command", "stdbuf", "setsid"}
)
# pip writes this launcher when the interpreter's path is too long for a shebang line.
_SH_LAUNCHER = re.compile(r"""'''exec' "([^"]+)" "\$0" "\$@"\s*$""")


@dataclass(frozen=True)
class InstalledOwner:
    """The installed distribution a command runs.

    Attributes:
        kind: ``"pypi"`` or ``"npm"``.
        name: The distribution's name as its metadata gives it (``""`` when none could be
            read).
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


def installed_owner(
    argv: Sequence[str], *, env: Mapping[str, str] | None = None
) -> InstalledOwner | None:
    """The installed distribution the command ``argv`` runs, or None for a plain script.

    Raises nothing: an error while reading gives an owner whose ``version`` is ``""``.

    Args:
        argv: The server command, as ``airlock run`` would start it.
        env: The environment whose ``PATH`` resolves ``argv[0]`` (default: this process's).
    """
    reader = _Reader(os.environ if env is None else env)
    try:
        return reader.owner(list(argv))
    except Exception as error:  # noqa: BLE001 - an unreadable command is an unknown owner
        logger.warning("installed_owner_unreadable", error=type(error).__name__)
        return InstalledOwner(
            kind=reader.kind,
            name="",
            version="",
            path=reader.path,
            how=f"could not be read ({type(error).__name__})",
        )


def _key(path: str) -> str:
    return os.path.normcase(os.path.realpath(path))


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


def _too_big(path: str) -> bool:
    try:
        return os.path.getsize(path) > MAX_FILE_BYTES
    except (OSError, ValueError):
        return False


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


def _python_target(args: Sequence[str]) -> tuple[str | None, str | None]:
    """``(module, script)`` a Python interpreter's arguments run; both None for inline code
    (``-c``), stdin or no target."""
    index = 0
    while index < len(args):
        word = args[index]
        if word == "--":
            return None, (args[index + 1] if index + 1 < len(args) else None)
        if word == "-":
            return None, None  # the program is read from stdin
        if not word.startswith("-"):
            return None, word
        if word.startswith("--"):
            index += 1
            continue
        for position, flag in enumerate(word[1:], start=1):
            if flag in _PY_FLAGS:
                continue
            rest = word[position + 1 :]
            if flag == "m":
                if rest:
                    return rest, None
                return (args[index + 1] if index + 1 < len(args) else None), None
            if flag == "c":
                return None, None
            if flag in _PY_VALUED and not rest:
                index += 1  # the value is the next word
            break
        index += 1
    return None, None


def _node_target(args: Sequence[str]) -> str | None:
    """The script ``node`` runs, or None for inline code, stdin or none."""
    index = 0
    while index < len(args):
        word = args[index]
        if word in _NODE_INLINE:
            return None
        if word == "--":
            return args[index + 1] if index + 1 < len(args) else None
        if word in _NODE_VALUED:
            index += 2
            continue
        if word.startswith("-"):
            index += 1
            continue
        return word
    return None


class _Reader:
    """One resolution: the bound on file lists, and what an error report names."""

    def __init__(self, env: Mapping[str, str]) -> None:
        self.env = env
        self.lists_read = 0
        self.kind = "pypi"
        self.path = ""

    # -- the command -----------------------------------------------------------------------

    def owner(self, argv: list[str]) -> InstalledOwner | None:
        if not argv or not all(isinstance(word, str) for word in argv) or not argv[0]:
            return None
        self.path = argv[0]
        found = self._python_invocation(argv)
        if found is not None:
            return found
        for leaf in self._leaves(argv):
            if not leaf or _PYTHON.fullmatch(_program_name(leaf[0])):
                continue  # read above, before the walk unwraps ``python -m``
            found = self._leaf_owner(leaf)
            if found is not None:
                return found
        return None

    @staticmethod
    def _leaves(argv: list[str]) -> list[list[str]]:
        from ..shell_command_policy import _innermost_argvs, _Unanalyzable

        try:
            return [list(leaf) for leaf, _fed in _innermost_argvs(argv)]
        except _Unanalyzable:
            return [argv]

    def _which(self, word: str) -> str | None:
        return shutil.which(word, path=self.env.get("PATH", os.defpath))

    def _python_invocation(self, argv: list[str]) -> InstalledOwner | None:
        """``python -m <module>`` or ``python <file>``, the interpreter first in the argv or
        first after a wrapper (``env``, ``sudo``, ``timeout`` ...): the wrapper walk drops the
        interpreter from ``python -m``. None when it is not one, or nothing installed runs."""
        starts = range(len(argv)) if _program_name(argv[0]) in _WRAPPERS else range(1)
        for index in starts:
            word = argv[index]
            if not _PYTHON.fullmatch(_program_name(word)):
                continue
            interpreter = self._which(word)
            module, script = _python_target(argv[index + 1 :])
            if interpreter is None or (module is None and script is None):
                return None
            self.path = interpreter
            sites = _site_dirs(interpreter)
            if module is not None:
                return self._module_owner(module, sites)
            assert script is not None  # nosec B101 - one of the two is set here
            real = os.path.realpath(script)
            if not os.path.isfile(real):
                return None
            npm = self._npm_owner(real, "a file under node_modules, run by python")
            if npm is not None:
                return npm
            holding = [site for site in sites if _key(real).startswith(_key(site) + os.sep)]
            return self._record_owner(real, holding, "a file under site-packages, run by python")
        return None

    def _leaf_owner(self, leaf: list[str]) -> InstalledOwner | None:
        if _program_name(leaf[0]) in _NODE:
            script = _node_target(leaf[1:])
            if script is None:
                return None
            real = os.path.realpath(script)
            return self._npm_owner(real, "a file under node_modules, run by node")
        program = self._which(leaf[0])
        if program is None:
            return None
        self.path = program
        real = os.path.realpath(program)
        npm = self._npm_owner(real, "an npm bin link into node_modules")
        if npm is not None:
            return npm
        return self._script_owner(program, real)

    # -- PyPI ------------------------------------------------------------------------------

    def _script_owner(self, program: str, real: str) -> InstalledOwner | None:
        """A Python console script's distribution, found through its shebang's interpreter."""
        head = _read_head(real)
        if head is None or not head.startswith(b"#!"):
            return None  # a binary, or not a file this resolver reads
        interpreter = self._shebang_interpreter(head)
        if interpreter is None:
            return None
        self.kind, self.path = "pypi", real
        sites: list[str] = []
        for anchor in (interpreter, program, real):
            for site in _site_dirs(anchor):
                if site not in sites:
                    sites.append(site)
        return self._record_owner(real, sites, "a console script listed in its RECORD")

    def _shebang_interpreter(self, head: bytes) -> str | None:
        lines = head.decode("utf-8", "replace").splitlines()
        words = lines[0][2:].split()
        if not words:
            return None
        if words[0].endswith("/sh") and len(lines) > 1:
            launcher = _SH_LAUNCHER.search(lines[1])
            return launcher.group(1) if launcher else None
        if _program_name(words[0]) == "env":
            names = [word for word in words[1:] if not word.startswith("-") and "=" not in word]
            if not names or not _PYTHON.fullmatch(_program_name(names[0])):
                return None
            return self._which(names[0])
        return words[0] if _PYTHON.fullmatch(_program_name(words[0])) else None

    def _module_owner(self, module: str, sites: list[str]) -> InstalledOwner | None:
        self.kind = "pypi"
        if not re.fullmatch(r"[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*", module):
            return None
        stem = module.replace(".", "/")
        files = (f"{stem}.py", f"{stem}/__init__.py", f"{stem}/__main__.py")
        for site in sites:
            for candidate in files:
                path = os.path.join(site, *candidate.split("/"))
                if os.path.isfile(path):
                    self.path = path
                    return self._record_owner(
                        os.path.realpath(path), [site], "a module listed in its RECORD"
                    )
        return None

    def _record_owner(self, target: str, sites: list[str], how: str) -> InstalledOwner | None:
        """The distribution whose file list names ``target``, in any of ``sites``."""
        wanted = _key(target)
        token = os.path.basename(target)
        unreadable: str | None = None
        for site in sites:
            try:
                entries = sorted(os.listdir(site))
            except OSError:
                continue
            for entry in entries:
                if entry.endswith(".dist-info"):
                    meta = os.path.join(site, entry)
                    listing, base, header = (
                        os.path.join(meta, "RECORD"),
                        site,
                        os.path.join(meta, "METADATA"),
                    )
                elif entry.endswith(".egg-info"):
                    meta = os.path.join(site, entry)
                    listing, base, header = (
                        os.path.join(meta, "installed-files.txt"),
                        meta,
                        os.path.join(meta, "PKG-INFO"),
                    )
                else:
                    continue
                if self.lists_read >= MAX_FILE_LISTS:
                    return self._unknown(target, f"more than {MAX_FILE_LISTS} file lists to read")
                self.lists_read += 1
                if _too_big(listing):
                    unreadable = unreadable or f"{entry} has a file list over the size bound"
                    continue
                data = _read(listing)
                if data is None:
                    continue
                text = data.decode("utf-8", "replace")
                if token not in text:
                    continue
                rows = [line for line in text.splitlines() if token in line]
                try:
                    paths = (
                        [row[0] for row in csv.reader(rows) if row]
                        if entry.endswith(".dist-info")
                        else rows
                    )
                    keys = [_key(os.path.join(base, listed.strip())) for listed in paths]
                except (csv.Error, ValueError, OSError):
                    # A list that names the program but cannot be read (a NUL byte) could
                    # claim it: an owner of unknown version, never no owner.
                    unreadable = unreadable or f"{entry} has a file list that cannot be read"
                    continue
                if wanted in keys:
                    name, version = _metadata(header)
                    return InstalledOwner(
                        kind="pypi",
                        name=name or _stem_name(entry),
                        version=version,
                        path=target,
                        how=f"{how} ({entry})",
                    )
        if unreadable is not None:
            return self._unknown(target, unreadable)
        return None

    def _unknown(self, target: str, why: str) -> InstalledOwner:
        logger.warning("installed_owner_unknown_version", path=target, reason=why)
        return InstalledOwner(kind=self.kind, name="", version="", path=target, how=why)

    # -- npm -------------------------------------------------------------------------------

    def _npm_owner(self, real: str, how: str) -> InstalledOwner | None:
        """The package whose ``node_modules`` directory holds ``real``, from its
        ``package.json``; the nearest ``node_modules`` decides (a nested dependency is its
        own package)."""
        parts = re.split(r"[\\/]", real)
        try:
            index = len(parts) - 1 - parts[::-1].index("node_modules")
        except ValueError:
            return None
        after = parts[index + 1 :]
        names = after[:2] if after and after[0].startswith("@") else after[:1]
        if not names or not all(names) or len(names) < (2 if names[0].startswith("@") else 1):
            return None
        self.kind, self.path = "npm", real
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
            return self._unknown(real, f"{expected}'s package.json cannot be read")
        return InstalledOwner(kind="npm", name=name, version=version, path=real, how=how)


def _read_head(path: str) -> bytes | None:
    """The first 2 KiB of a file: enough for a shebang and pip's two-line launcher."""
    try:
        with open(path, "rb") as handle:
            return handle.read(2048)
    except (OSError, ValueError):
        return None


def _stem_name(entry: str) -> str:
    return entry.rsplit(".", 1)[0].split("-", 1)[0]


def _site_dirs(anchor: str) -> list[str]:
    """The ``site-packages`` directories of the prefix ``anchor`` sits in: a ``bin`` or
    ``Scripts`` file's parent prefix, or the prefix holding a Windows ``python.exe``; both
    for the path as given (a venv's link) and as resolved (the base install)."""
    prefixes: list[str] = []
    for path in (anchor, os.path.realpath(anchor)):
        folder = os.path.dirname(os.path.abspath(path))
        candidates = (
            [os.path.dirname(folder)]
            if os.path.basename(folder).lower() in ("bin", "scripts")
            else [folder]
        )
        for prefix in candidates:
            if prefix not in prefixes:
                prefixes.append(prefix)
    sites: list[str] = []
    for prefix in prefixes:
        found = sorted(
            glob.glob(os.path.join(glob.escape(prefix), "lib", "python*", "site-packages"))
            + glob.glob(os.path.join(glob.escape(prefix), "lib64", "python*", "site-packages"))
            + glob.glob(os.path.join(glob.escape(prefix), "Lib", "site-packages"))
        )
        for site in found:
            if os.path.isdir(site) and site not in sites:
                sites.append(site)
    return sites


__all__ = ["MAX_FILE_BYTES", "MAX_FILE_LISTS", "InstalledOwner", "installed_owner"]
