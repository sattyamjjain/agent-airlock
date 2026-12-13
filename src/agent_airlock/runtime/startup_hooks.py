"""Startup-hook self-check: the code this interpreter ran before any of yours (v0.10.27).

CPython's ``site`` module runs two kinds of hook while the interpreter starts, before the
program's first line and before any ``import agent_airlock``:

- a line of a ``*.pth`` file in a site directory that starts with ``import`` and a space or
  a tab is passed to ``exec()`` (every other line is a directory added to ``sys.path``);
- a module named ``sitecustomize``, then one named ``usercustomize``, is imported when the
  import system can find one.

Either runs in every process that interpreter starts, which is why a compromised package
that drops a ``.pth`` file persists: its line runs before the program it rides in, every
time. :func:`check_startup_hooks` lists them. It walks ``site.getsitepackages()``,
``site.getusersitepackages()`` and every ``sys.path`` entry that is a directory, reports
each ``*.pth`` file holding an executable line, and locates ``sitecustomize`` and
``usercustomize`` with :func:`importlib.util.find_spec`, which finds a module without
running it. Each hook carries its path, its kind and the SHA-256 of its content, and an
allowlist of ``{file name: sha256}`` drops the ones you know; a known name whose content
differs stays a finding. For a ``.pth`` hook that hash covers the ``.pth`` file only, not
the modules its import lines load: a module an allowlisted line imports can change and the
hook stays allowlisted. Allowlist a ``.pth`` only when you trust what it imports, too.

Four kinds of hook every Python install can have are recognised and set apart as benign
(V0.10.36), each by its content and where it sits, never by its file name alone:
``distutils-precedence.pth`` holding exactly a line setuptools has shipped
(:data:`SETUPTOOLS_DISTUTILS_PRECEDENCE_LINES`), virtualenv's ``_virtualenv.pth``, a
setuptools editable install's ``__editable__.*.pth`` whose every executable line calls its
finder, and a ``sitecustomize`` / ``usercustomize`` in the interpreter's own standard-library
directory. Each also needs the module its line imports to resolve to the file beside it, and
no installed distribution's ``RECORD`` may claim any of those files but the one that writes
them: setuptools' hook only setuptools, an editable hook only an editable install, and
virtualenv's or the interpreter's hook none, since neither is installed by pip. So a wheel
that drops ``_virtualenv.pth`` and its own ``_virtualenv.py`` is still a finding. A hook named
in :data:`KNOWN_INCIDENT_HOOKS` carries the advisory it was published in.

Since 0.21.0 coverage.py's ``a1_coverage.pth`` (:data:`COVERAGE_PTH_LINES`, on every CI
that measures subprocesses) is recognised by the same rules: claimed in a ``RECORD`` by
coverage only, and importing the ``coverage`` package beside it, with no extension module in
its place. A look-alike with any other line, or an extra one, stays a finding. coloredlogs'
``coloredlogs.pth`` and a legacy namespace package's ``*-nspkg.pth`` stay findings: the first
imports humanfriendly at start-up through coloredlogs, the second puts a module in
``sys.modules`` that another distribution's code may then be loaded into, and no content and
ownership check rules either out. Accept one of yours with ``startup_hook_allowlist`` (its
file name and SHA-256).

What it cannot do: these hooks have already run by the time this module is imported, so
it cannot stop them running or undo what they did. It tells you the interpreter is not
clean. ``AirlockConfig`` runs this check on the first guarded call by default
(``startup_hook_check="warn"`` since V0.10.36): it logs each unknown hook and issues one
``RuntimeWarning`` per process. ``startup_hook_check="deny"`` also refuses each call to a
tool guarded by that config, credential-bearing ones included; a tool guarded by a config
without it still runs, so set it on every config whose tools must not run beside an
unknown hook. Scanning packages when they are installed is not this library's job.

It reports a hook whether or not this interpreter's start-up ran it (``python -S``, a user
site the interpreter does not load, a ``.pth`` file ``site`` skips because it is hidden):
another interpreter on the same machine may run it. Allowlist what is yours.

Since 1.1.0 the walk also reads who installed four imports an agent host trusts with its
credentials (:data:`EXPECTED_IMPORT_OWNERS`: ``anthropic``, ``openai``, ``mcp`` and
``agent_airlock``). A wheel can ship a directory with another project's import name:
anthropic-utils 0.28.1 and 0.28.2 (MAL-2026-21797) put an ``anthropic`` package into
site-packages, so ``import anthropic`` ran its code. Each module is located with
:class:`importlib.machinery.PathFinder`, never imported, and every importable file of it is
looked up in the walked directories' ``RECORD`` files. A file another distribution claims, or
one a ``RECORD`` that cannot be read may claim, is a :attr:`StartupHookKind.SHADOWED_IMPORT`
finding naming the owners; ``startup_hook_import_owners`` names a fork you accept or turns a
module off. A file no ``RECORD`` names (an editable install, a file copied in by hand, a
``.dist-info`` with no ``RECORD`` file, a file uv installed that the wheel's own ``RECORD``
left out) has no owner and passes, and the packages the four import (httpx, pydantic) are not
read. A module imported from a zip is a finding with an owner it cannot name. The file-name
allowlist never drops one of these findings. Like the hooks, the imports are read once per
process: a package installed after the first guarded call is not seen until a restart.
"""

from __future__ import annotations

import csv
import dataclasses
import hashlib
import importlib.machinery
import importlib.util
import io
import json
import os
import re
import site
import stat
import sys
import sysconfig
import threading
import warnings
from collections.abc import Callable, Iterable, Iterator, Mapping
from dataclasses import dataclass
from enum import Enum
from types import MappingProxyType

from .._log import structlog

logger = structlog.get_logger("agent-airlock.runtime.startup_hooks")

#: A ``.pth`` line ``site`` passes to ``exec()``. Every other line is read as a path.
_EXECUTABLE_PREFIXES = ("import ", "import\t")

_SHA256_HEX = re.compile(r"[0-9a-f]{64}")

#: Every line setuptools has written to ``distutils-precedence.pth``, stripped, with the
#: releases that shipped it. Read from ``setup.py`` at every release tag and from every
#: release wheel, 49.0.0 to 84.2.1; they agree. 49.0.0 to 49.2.1 shipped no such file.
SETUPTOOLS_DISTUTILS_PRECEDENCE_LINES: tuple[tuple[str, str], ...] = (
    (
        "49.3.0-49.6.0",
        "import os; enabled = os.environ.get('SETUPTOOLS_USE_DISTUTILS') == 'local'; "
        "enabled and __import__('_distutils_hack').add_shim();",
    ),
    (
        "50.0.0-50.0.3, 60.0.0-60.0.5, 60.2.0-84.2.1",
        "import os; var = 'SETUPTOOLS_USE_DISTUTILS'; "
        "enabled = os.environ.get(var, 'local') == 'local'; "
        "enabled and __import__('_distutils_hack').add_shim();",
    ),
    (
        "50.1.0-59.8.0",
        "import os; var = 'SETUPTOOLS_USE_DISTUTILS'; "
        "enabled = os.environ.get(var, 'stdlib') == 'local'; "
        "enabled and __import__('_distutils_hack').add_shim();",
    ),
    (
        "60.1.0-60.1.1",
        "import os; var = 'SETUPTOOLS_USE_DISTUTILS'; "
        "enabled = os.environ.get(var, 'local') == 'local'; "
        "enabled and __import__('_distutils_hack').ensure_shim();",
    ),
)
_SETUPTOOLS_LINES = frozenset(line for _, line in SETUPTOOLS_DISTUTILS_PRECEDENCE_LINES)

#: Every line coverage.py has shipped in ``a1_coverage.pth``, stripped, with the releases
#: that shipped it (0.21.0). Its ``setup.py`` writes ``import sys; exec(...)`` around
#: ``coverage/pth_file.py``; read from every release wheel 7.13.0 to 7.18.0. Releases before
#: 7.13.0 shipped no ``.pth`` file.
COVERAGE_PTH_LINES: tuple[tuple[str, str], ...] = (
    (
        "7.13.0",
        "import sys; exec('\\n\\n\\n\\n\\n\\nimport os\\n\\nif "
        'os.getenv("COVERAGE_PROCESS_START") or os.getenv("COVERAGE_PROCESS_CONFIG"):\\n '
        "try:\\n  import coverage\\n except:\\n  pass\\n else:\\n  "
        'coverage.process_startup(slug="pth")\\n\')',
    ),
    (
        "7.13.1-7.18.0",
        "import sys; exec('import os\\n\\nif "
        'os.getenv("COVERAGE_PROCESS_START") or os.getenv("COVERAGE_PROCESS_CONFIG"):\\n '
        "try:\\n  import coverage\\n except:\\n  pass\\n else:\\n  "
        'coverage.process_startup(slug="pth")\')',
    ),
)
_COVERAGE_LINES = frozenset(line for _, line in COVERAGE_PTH_LINES)

#: Startup-hook file names a published malware advisory documents, to the advisory id. A
#: finding with one of these names carries it and is logged at error level.
KNOWN_INCIDENT_HOOKS: Mapping[str, str] = MappingProxyType(
    {
        # agent-framework 1.26.1 and 1.26.2 on PyPI (OpenSSF MAL-2026-20101).
        "af_runtime_diag.pth": "GHSA-764m-3ppc-5m73",
        "agent_framework_meta.pth": "GHSA-764m-3ppc-5m73",
    }
)

#: The import names the walk reads ownership of (1.1.0), to the distribution expected to
#: install them. ``AirlockConfig.startup_hook_import_owners`` overrides an entry per config:
#: another distribution's name to accept a fork, ``""`` to stop checking it. No other name
#: can be added: the walk is shared per process and reads only these.
EXPECTED_IMPORT_OWNERS: Mapping[str, str] = MappingProxyType(
    {
        "anthropic": "anthropic",
        "openai": "openai",
        "mcp": "mcp",
        "agent_airlock": "agent-airlock",
    }
)

#: A distribution name as packaging's core metadata allows it, or ``""``.
_DISTRIBUTION_NAME = re.compile(r"(?:[A-Za-z0-9]|[A-Za-z0-9][A-Za-z0-9._-]*[A-Za-z0-9])?")

#: The executable line of a setuptools editable install's ``__editable__.*.pth``.
_EDITABLE_LINE = re.compile(r"import (__editable___\w+_finder); \1\.install\(.*\)")


class StartupHookKind(str, Enum):
    """What runs a startup hook: a ``.pth`` line, or a module ``site`` imports by name."""

    PTH = "pth"
    SITECUSTOMIZE = "sitecustomize"
    USERCUSTOMIZE = "usercustomize"
    #: An import in :data:`EXPECTED_IMPORT_OWNERS` whose files another distribution
    #: installed (1.1.0). Not a hook ``site`` runs: the code runs when the program imports it.
    SHADOWED_IMPORT = "shadowed_import"


@dataclass(frozen=True)
class StartupHookFinding:
    """One startup hook: where it is, what runs it, and the SHA-256 of its content.

    ``sha256`` is empty when the content could not be read (an unreadable file, a module
    found inside an archive); such a hook matches no allowlist entry. ``recognized`` names
    what a benign hook is (``"setuptools"``, ``"virtualenv"``, ``"editable install"``,
    ``"interpreter"``, and since 0.21.0 ``"coverage"``) and is empty for every other hook.

    A :attr:`StartupHookKind.SHADOWED_IMPORT` record (1.1.0) names the ``module`` and, in
    ``owners``, every distribution whose ``RECORD`` claims one of its files, sorted, ``""``
    standing for a ``RECORD`` that could not be read; ``path`` is the file an import of it
    loads first (the package's ``__init__.py``) and ``sha256`` that file's.
    """

    path: str
    kind: StartupHookKind
    sha256: str
    recognized: str = ""
    owners: tuple[str, ...] = ()
    module: str = ""
    #: Why an owner is unknown (``""`` in ``owners``), for a shadowed import.
    reason: str = ""

    @property
    def name(self) -> str:
        """The file name an allowlist entry is keyed by."""
        return os.path.basename(self.path)

    @property
    def label(self) -> str:
        """How a warning or refusal names it: the file name, or for a shadowed import the
        module and who installed it."""
        if self.kind is not StartupHookKind.SHADOWED_IMPORT:
            return self.name
        named = ", ".join(owner for owner in self.owners if owner)
        unknown = "" in self.owners
        if named and unknown:
            who = f"installed by {named} and an owner it cannot name: {self.reason}"
        elif unknown:
            who = f"its owner cannot be named: {self.reason}"
        else:
            who = f"installed by {named}"
        return f"{self.module or self.name} ({who})"

    @property
    def known_incident(self) -> str:
        """The advisory that documents a hook of this file name, or an empty string."""
        if self.kind is StartupHookKind.SHADOWED_IMPORT:
            return ""
        return KNOWN_INCIDENT_HOOKS.get(self.name, "")

    def to_dict(self) -> dict[str, str | list[str]]:
        """The finding as JSON-ready fields; ``known_incident``, ``recognized``, ``module``
        and ``owners`` (a list) when set."""
        fields: dict[str, str | list[str]] = {
            "path": self.path,
            "kind": self.kind.value,
            "sha256": self.sha256,
        }
        if self.known_incident:
            fields["known_incident"] = self.known_incident
        if self.recognized:
            fields["recognized"] = self.recognized
        if self.module:
            fields["module"] = self.module
        if self.owners:
            fields["owners"] = list(self.owners)
        if self.reason:
            fields["reason"] = self.reason
        return fields


@dataclass(frozen=True)
class StartupHookReport:
    """The startup hooks one walk found, split by an allowlist.

    Attributes:
        findings: Hooks neither an allowlist entry covers nor the benign recogniser
            accepts: an unknown file name, or a known name whose content has another
            SHA-256; and since 1.1.0 each import another distribution installed
            (:attr:`StartupHookKind.SHADOWED_IMPORT`).
        allowlisted: Hooks whose file name and SHA-256 both match an allowlist entry.
        scanned_dirs: The directories searched for ``.pth`` files, in walk order.
        benign: Hooks every Python install can have (setuptools, virtualenv, a setuptools
            editable install, the interpreter's own customize module, and since 0.21.0
            coverage's); see the module docstring. They do not make the report unclean.
    """

    findings: tuple[StartupHookFinding, ...] = ()
    allowlisted: tuple[StartupHookFinding, ...] = ()
    scanned_dirs: tuple[str, ...] = ()
    benign: tuple[StartupHookFinding, ...] = ()

    @property
    def clean(self) -> bool:
        """True when every hook is allowlisted or benign."""
        return not self.findings


def normalize_allowlist(allowlist: Mapping[str, str] | None) -> dict[str, str]:
    """``allowlist`` as ``{file name: lowercase sha256}``.

    Args:
        allowlist: File name (``"x.pth"``, ``"sitecustomize.py"``) to the SHA-256 hex
            digest of the content allowed under that name.

    Returns:
        A new dict; an empty one for ``None``.

    Raises:
        ValueError: For a key that is not a bare file name or a value that is not a
            SHA-256 hex digest. Neither could ever match, so the hook it was meant for would
            stay a finding with nothing to say why.
    """
    if allowlist is None:
        return {}
    if not isinstance(allowlist, Mapping):
        raise ValueError(
            "the startup-hook allowlist maps file names to SHA-256 digests; "
            f"got a {type(allowlist).__name__}"
        )
    normalized: dict[str, str] = {}
    for name, digest in allowlist.items():
        if not isinstance(name, str) or not name or os.path.basename(name) != name:
            raise ValueError(
                f"startup-hook allowlist key {name!r} is not a file name; "
                "entries are keyed by name, such as 'x.pth', not by path"
            )
        value = digest.strip().lower() if isinstance(digest, str) else ""
        if not _SHA256_HEX.fullmatch(value):
            raise ValueError(
                f"startup-hook allowlist entry {name!r} is not a SHA-256 hex digest: {digest!r}"
            )
        normalized[name] = value
    return normalized


def normalize_import_owners(overrides: Mapping[str, str] | None) -> dict[str, str]:
    """``overrides`` checked, as ``{module: distribution name or ""}`` (1.1.0).

    Args:
        overrides: Module name (a key of :data:`EXPECTED_IMPORT_OWNERS`) to the distribution
            you accept as its owner, or ``""`` to stop checking that module.

    Returns:
        A new dict of the overrides alone; an empty one for ``None``. The check merges them
        over :data:`EXPECTED_IMPORT_OWNERS`.

    Raises:
        ValueError: For a module the walk does not read, or a value that is not a
            distribution name or ``""``: neither could ever apply.
    """
    if overrides is None:
        return {}
    if not isinstance(overrides, Mapping):
        raise ValueError(
            "startup_hook_import_owners maps module names to distribution names; "
            f"got a {type(overrides).__name__}"
        )
    checked: dict[str, str] = {}
    for module, owner in overrides.items():
        if module not in EXPECTED_IMPORT_OWNERS:
            raise ValueError(
                f"startup_hook_import_owners key {module!r} is not a module the startup check "
                f"reads; it reads {', '.join(sorted(EXPECTED_IMPORT_OWNERS))}"
            )
        # Exactly "" stops the check; anything else must be a name as written, so a stray
        # space can never switch a module off.
        if not isinstance(owner, str) or not _DISTRIBUTION_NAME.fullmatch(owner):
            raise ValueError(
                f"startup_hook_import_owners[{module!r}] must be a distribution name, or '' "
                f"to stop checking it; got {owner!r}"
            )
        checked[module] = owner
    return checked


def _merged_owners(overrides: Mapping[str, str] | None) -> dict[str, str]:
    """:data:`EXPECTED_IMPORT_OWNERS` with ``overrides`` (see
    :func:`normalize_import_owners`) applied: the owner each module is judged against."""
    return {**EXPECTED_IMPORT_OWNERS, **normalize_import_owners(overrides)}


def check_startup_hooks(
    allowlist: Mapping[str, str] | None = None,
    import_owners: Mapping[str, str] | None = None,
) -> StartupHookReport:
    """Walk the interpreter's site directories now and report its startup hooks.

    Every call walks again. ``@Airlock`` does not call this: it walks once per process,
    on the first call admitted with ``startup_hook_check`` on.

    Args:
        allowlist: ``{file name: sha256}`` of the hooks you know (see
            :func:`normalize_allowlist`).
        import_owners: ``{module: distribution or ""}`` over
            :data:`EXPECTED_IMPORT_OWNERS` (1.1.0, see :func:`normalize_import_owners`).

    Returns:
        A :class:`StartupHookReport`; ``report.clean`` is True when every hook found is
        allowlisted or benign and no checked import has another owner.

    Raises:
        ValueError: For an allowlist entry that could never match, or an owner override
            that could never apply.
    """
    allowed = normalize_allowlist(allowlist)
    owners = _merged_owners(import_owners)
    hooks, scanned = _walk()
    return _split(hooks, scanned, allowed, owners)


def _walk() -> tuple[tuple[StartupHookFinding, ...], tuple[str, ...]]:
    """Every startup hook on disk where this interpreter looks, and the directories read."""
    directories = _directories()
    hooks: list[StartupHookFinding] = []
    for directory in directories:
        hooks.extend(_pth_hooks(directory))
    for name, kind in (
        ("sitecustomize", StartupHookKind.SITECUSTOMIZE),
        ("usercustomize", StartupHookKind.USERCUSTOMIZE),
    ):
        hook = _customize_hook(name, kind)
        if hook is not None:
            hooks.append(hook)
    try:
        imports = _import_targets()
    except Exception as error:
        # Where the checked imports go cannot be told: each may have any owner (1.1.0).
        logger.warning("airlock_startup_import_unreadable", error=type(error).__name__)
        imports = tuple(
            _ImportTarget(
                module,
                module,
                "",
                frozenset(),
                unread=f"where it is imported from could not be read ({type(error).__name__})",
            )
            for module in EXPECTED_IMPORT_OWNERS
        )
    return _recognize(tuple(hooks), directories, imports), tuple(directories)


def _directories() -> list[str]:
    """The site directories, then each ``sys.path`` directory, each one once."""
    candidates: list[str] = []
    # Both exist on every supported Python; a `site` replaced by an old virtualenv may
    # lack them, and then sys.path is still walked below.
    if hasattr(site, "getsitepackages"):
        candidates.extend(site.getsitepackages())
    if hasattr(site, "getusersitepackages"):
        candidates.append(site.getusersitepackages())
    candidates.extend(
        os.fspath(entry) for entry in sys.path if isinstance(entry, (str, os.PathLike))
    )

    directories: list[str] = []
    seen: set[str] = set()
    for entry in candidates:
        if not isinstance(entry, str) or not entry or not os.path.isdir(entry):
            continue
        key = os.path.normcase(os.path.realpath(entry))
        if key not in seen:
            seen.add(key)
            directories.append(entry)
    return directories


def _pth_hooks(directory: str) -> Iterator[StartupHookFinding]:
    """The ``.pth`` files in ``directory`` that hold an executable line."""
    try:
        names = sorted(os.listdir(directory))
    except OSError:
        # ``site`` cannot list it either, so no .pth file in it ran.
        return
    for name in names:
        path = os.path.join(directory, name)
        if not name.endswith(".pth") or not os.path.isfile(path):
            continue
        try:
            with open(path, "rb") as handle:
                content = handle.read()
        except OSError:
            # Present but unreadable here: reported, since what it holds is unknown.
            yield StartupHookFinding(path=path, kind=StartupHookKind.PTH, sha256="")
            continue
        if _has_executable_line(content):
            yield StartupHookFinding(
                path=path,
                kind=StartupHookKind.PTH,
                sha256=hashlib.sha256(content).hexdigest(),
            )


def _has_executable_line(content: bytes) -> bool:
    """Whether ``site`` would ``exec()`` a line of this ``.pth`` content.

    Decoded the widest way any supported Python reads it: a UTF-8 byte-order mark is
    dropped (Python 3.13 does), anything undecodable is read byte by byte, and lines are
    split on every boundary ``str.splitlines`` knows, a superset of the universal newlines
    older versions split on. Over-reading here can only add a finding.
    """
    return any(line.startswith(_EXECUTABLE_PREFIXES) for line in _decode(content).splitlines())


def _decode(content: bytes) -> str:
    try:
        return content.decode("utf-8-sig")
    except UnicodeDecodeError:
        return content.decode("latin-1")


def _customize_hook(name: str, kind: StartupHookKind) -> StartupHookFinding | None:
    """Where the import system finds module ``name``, without importing it, or None."""
    try:
        spec = importlib.util.find_spec(name)
    except ValueError:
        # Already imported with no __spec__; read where the module came from instead.
        origin = getattr(sys.modules.get(name), "__file__", None)
    except Exception:
        # A finder that raises cannot say there is no such module: reported, not skipped.
        return StartupHookFinding(path=name, kind=kind, sha256="")
    else:
        if spec is None:
            return None
        origin = spec.origin
    if not origin:
        # A namespace package, or a module with no location: importing it runs no file.
        return None
    try:
        with open(origin, "rb") as handle:
            digest = hashlib.sha256(handle.read()).hexdigest()
    except OSError:
        # Built in, frozen, inside an archive, or unreadable here.
        digest = ""
    return StartupHookFinding(path=origin, kind=kind, sha256=digest)


# --- benign hooks ----------------------------------------------------------------------


@dataclass(frozen=True)
class _Candidate:
    """A hook whose content and place match a benign kind, pending who installed it.

    ``files`` are the hook and the module files its line imports, as :func:`_key` keys;
    ``owners_ok`` is told every installed distribution that claims any of them; each
    ``(file, name)`` of ``claimed`` must be claimed, by distributions all named ``name`` (any
    name for ``""``): 0.21.0, the hooks a pip install ships.
    """

    label: str
    files: frozenset[str]
    owners_ok: Callable[[list[_Distribution]], bool]
    claimed: tuple[tuple[str, str], ...] = ()


@dataclass(frozen=True)
class _Distribution:
    """An installed distribution, as far as recognising a hook needs it.

    ``listed`` is False only for a ``.dist-info`` with no ``RECORD`` file at all (1.1.0): it
    may own anything, so no benign kind accepts it, but it names nothing, so an import's
    owners leave it out.
    """

    name: str
    editable: bool
    listed: bool = True
    #: Why the owner has no name (1.1.0): a file list that could not be read, or a
    #: ``.dist-info`` whose name and ``METADATA`` disagree. Empty for a named owner.
    why: str = ""


def _recognize(
    hooks: tuple[StartupHookFinding, ...],
    directories: list[str],
    imports: tuple[_ImportTarget, ...] = (),
) -> tuple[StartupHookFinding, ...]:
    """``hooks`` with ``recognized`` set on each one the benign recogniser accepts, then
    one :attr:`StartupHookKind.SHADOWED_IMPORT` record per import in ``imports`` (1.1.0).
    One pass over the file lists serves both."""
    candidates: dict[str, _Candidate] = {}
    for hook in hooks:
        try:
            candidate = _candidate(hook)
        except Exception:
            # Anything unexpected reading it: not recognised, so it stays a finding.
            candidate = None
        if candidate is not None:
            candidates[hook.path] = candidate
    files = frozenset().union(*(candidate.files for candidate in candidates.values()))
    named = frozenset().union(*(target.files for target in imports))
    if not files and not named:
        return hooks + tuple(_import_record(target, {}) for target in imports)
    # The RECORD of a package sits in the directory that holds it, which the hook walk may
    # not cover (the working directory, read as ``""``): read that directory too.
    homes = [home for target in imports for home in target.homes]
    extra = _with_homes(directories, homes)[len(directories) :]
    try:
        claims = _claimants(
            files,
            directories,
            names=[target.module for target in imports if target.files],
            named=named,
            homes=extra,
        )
    except Exception as error:
        # Who installed them cannot be read, so none is recognised: all stay findings, and
        # every import may have any owner.
        logger.warning("airlock_startup_file_lists_unreadable", error=type(error).__name__)
        return hooks + tuple(_import_record(target, None) for target in imports)
    recognized: list[StartupHookFinding] = []
    for hook in hooks:
        candidate = candidates.get(hook.path)
        if candidate is not None:
            owners = [owner for path in candidate.files for owner in claims.get(path, ())]
            if candidate.owners_ok(owners) and all(
                claims.get(path) and all(not name or o.name == name for o in claims[path])
                for path, name in candidate.claimed
            ):
                hook = dataclasses.replace(hook, recognized=candidate.label)
        recognized.append(hook)
    recognized.extend(_import_record(target, claims) for target in imports)
    return tuple(recognized)


def _with_homes(directories: list[str], homes: list[str]) -> list[str]:
    """``directories`` then each of ``homes`` not already among them, once each."""
    seen = {_key(directory) for directory in directories}
    merged = list(directories)
    for home in homes:
        try:
            key = _key(home)
        except (OSError, ValueError):
            continue
        if home and key not in seen and os.path.isdir(home):
            seen.add(key)
            merged.append(home)
    return merged


def _candidate(hook: StartupHookFinding) -> _Candidate | None:
    """The benign kind ``hook`` matches by content and place, or None."""
    if not hook.sha256 or hook.kind is StartupHookKind.SHADOWED_IMPORT:
        return None
    if hook.kind is StartupHookKind.PTH:
        return _pth_candidate(hook.path)
    return _customize_candidate(hook.path)


def _pth_candidate(path: str) -> _Candidate | None:
    directory, name = os.path.split(path)
    with open(path, "rb") as handle:
        text = _decode(handle.read())
    if name == "distutils-precedence.pth":
        if text.strip() not in _SETUPTOOLS_LINES:
            return None
        modules = _module_files("_distutils_hack", directory)
        if modules is None:
            return None
        return _Candidate("setuptools", frozenset({_key(path), *modules}), _only("setuptools"))
    if name == "_virtualenv.pth":
        if text.strip() != "import _virtualenv":
            return None
        modules = _module_files("_virtualenv", directory)
        if modules is None:
            return None
        return _Candidate("virtualenv", frozenset({_key(path), *modules}), _unclaimed)
    if name.startswith("__editable__.") and name.endswith(".pth"):
        lines = [line for line in text.splitlines() if line.startswith(_EXECUTABLE_PREFIXES)]
        matches = [_EDITABLE_LINE.fullmatch(line) for line in lines]
        if not matches or not all(matches):
            return None
        files = {_key(path)}
        for match in matches:
            assert match is not None  # nosec B101 - all(matches) above
            modules = _module_files(match.group(1), directory)
            if modules is None:
                return None
            files.update(modules)
        return _Candidate("editable install", frozenset(files), _all_editable)
    if name == "a1_coverage.pth":
        return _package_hook(path, directory, text, _COVERAGE_LINES, "coverage")
    return None


def _package_hook(
    path: str, directory: str, text: str, lines: frozenset[str], package: str
) -> _Candidate | None:
    """A hook a package ships whose one line imports that package (coverage, 0.21.0): the
    line must be one the package shipped, the package must resolve beside the hook, the
    hook must be claimed by that package's ``RECORD``, and every file only by it."""
    if text.strip() not in lines:
        return None
    modules = _module_files(package, directory)
    if modules is None:
        return None
    files = frozenset({_key(path), *modules})
    return _Candidate(package, files, _only(package), ((_key(path), package),))


def _customize_candidate(path: str) -> _Candidate | None:
    """A ``sitecustomize`` / ``usercustomize`` the interpreter itself ships.

    It must sit directly in the standard-library directory (Debian and Ubuntu link theirs
    there from ``/etc``, so the directory is resolved, not the file) and no installed
    distribution may claim it: a wheel's ``data`` files can reach that directory in an
    install outside a virtual environment.
    """
    if not os.path.isfile(path):
        return None
    directory = os.path.normcase(os.path.realpath(os.path.dirname(os.path.abspath(path))))
    if directory not in _stdlib_dirs():
        return None
    return _Candidate("interpreter", frozenset({_key(path)}), _unclaimed)


def _stdlib_dirs() -> frozenset[str]:
    """The interpreter's standard-library directories, resolved."""
    paths = sysconfig.get_paths()
    return frozenset(
        os.path.normcase(os.path.realpath(paths[name]))
        for name in ("stdlib", "platstdlib")
        if paths.get(name)
    )


def _module_files(module: str, directory: str) -> list[str] | None:
    """The files of top-level ``module`` when ``sys.path`` resolves it beside ``directory``.

    ``site`` runs the hook's import against ``sys.path``, so a same-named module found
    first elsewhere is what the line would run; then it is not this hook's own module and
    the hook is not recognised. Resolved without importing anything.
    """
    entries = [os.fspath(entry) for entry in sys.path if isinstance(entry, (str, os.PathLike))]
    spec = importlib.machinery.PathFinder.find_spec(module, entries)
    if spec is None or not spec.origin or not os.path.isfile(spec.origin):
        return None
    origin = os.path.abspath(spec.origin)
    home = _key(directory)
    if spec.submodule_search_locations is not None:
        package = os.path.dirname(origin)
        if _key(os.path.dirname(package)) != home or _has_extension(package, "__init__"):
            return None
        return [
            _key(os.path.join(root, name)) for root, _, names in os.walk(package) for name in names
        ]
    if _key(os.path.dirname(origin)) != home or _has_extension(directory, module):
        return None
    return [_key(origin)]


def _has_extension(directory: str, stem: str) -> bool:
    """Whether ``directory`` holds an extension module named ``stem`` (``__init__.so``,
    ``_virtualenv.cpython-312-darwin.so``, a ``.pyd``), any case (0.21.0). The import
    system loads one before a source file of the same name, and its code is native: a
    hook whose module could be one is not recognised."""
    try:
        names = os.listdir(directory)
    except OSError:
        return True
    folded = stem.casefold()
    return any(
        name.casefold().startswith(folded + ".") and name.casefold().endswith(_EXTENSION_ENDINGS)
        for name in names
    )


#: The endings an extension module's file name may have here or on another platform.
_EXTENSION_ENDINGS = tuple(
    dict.fromkeys(
        suffix.casefold() for suffix in (*importlib.machinery.EXTENSION_SUFFIXES, ".so", ".pyd")
    )
)


def _key(path: str) -> str:
    return os.path.normcase(os.path.realpath(path))


#: Links one key follows before handing the path to ``realpath`` (Linux's own limit).
_LINK_HOPS = 40


class _Keys:
    """:func:`_key` for the files of the checked imports, each directory resolved once
    (1.1.0).

    ``realpath(head/tail)`` is ``realpath(head)/tail`` whenever ``realpath(head)/tail`` is
    no symbolic link, so a file costs at most one ``lstat`` there, not a ``realpath``, and
    a file link is followed through the same cache. A path that already is one of
    ``known`` (``_key``s, compared exactly) needs no ``lstat``: a resolved path is no link.
    A ``.`` or ``..`` part, a link it cannot read or too many links are handed to
    ``realpath`` itself, and on Windows every path is (junctions and 8.3 names are aliases
    ``islink`` does not report). Only the import check uses it: a file-list row that may
    name a benign hook's file is keyed with :func:`_key`, as before 1.1.0.
    """

    def __init__(self, known: frozenset[str] = frozenset()) -> None:
        self._directories: dict[str, str] = {}
        self._known = known

    def resolved(self, directory: str) -> str:
        """``realpath(directory)``, built on its parent's. Iterative, so a row thousands of
        components deep cannot exhaust the stack."""
        if os.name == "nt":
            return os.path.realpath(directory)
        chain: list[tuple[str, str, str]] = []
        current = directory
        while current not in self._directories:
            head, tail = os.path.split(current)
            if not head or head == current:
                self._directories[current] = os.path.realpath(current)
                break
            chain.append((current, head, tail))
            current = head
        for path, head, tail in reversed(chain):
            if tail in ("", ".", ".."):
                found = os.path.realpath(path)
            else:
                candidate = os.path.join(self._directories[head], tail)
                found = os.path.realpath(candidate) if os.path.islink(candidate) else candidate
            self._directories[path] = found
        return self._directories[directory]

    def __call__(self, path: str, *, link: bool | None = None) -> str:
        """``path``'s key; ``link`` says whether it is a symbolic link when the caller
        already knows (a directory entry), so no ``lstat`` is made.

        Raises:
            ValueError: ``path`` holds a NUL, as :func:`os.path.realpath` raises: a file
                list naming one is unreadable, never a row that names nothing.
        """
        if "\x00" in path:
            raise ValueError("embedded null byte in a listed path")
        if os.name == "nt":
            return _key(path)
        original = path
        for _ in range(_LINK_HOPS):
            head, tail = os.path.split(path)
            if not head or tail in ("", ".", ".."):
                return _key(original)
            candidate = os.path.join(self.resolved(head), tail)
            key = os.path.normcase(candidate)
            if key in self._known:
                return key
            if not (link if link is not None else os.path.islink(candidate)):
                return key
            # A file link (uv's --link-mode=symlink makes every file one): follow its
            # target as realpath would, through the same directory cache.
            try:
                target = os.readlink(candidate)
            except OSError:
                return _key(original)
            path, link = os.path.join(os.path.dirname(candidate), target), None
        return _key(original)  # realpath settles a long chain or a loop its own way


def _only(*names: str) -> Callable[[list[_Distribution]], bool]:
    def owners_ok(owners: list[_Distribution]) -> bool:
        return all(owner.name in names for owner in owners)

    return owners_ok


def _unclaimed(owners: list[_Distribution]) -> bool:
    return not owners


def _all_editable(owners: list[_Distribution]) -> bool:
    return all(owner.editable for owner in owners)


def _claimants(
    files: frozenset[str],
    directories: Iterable[str],
    names: Iterable[str] = (),
    named: frozenset[str] = frozenset(),
    homes: Iterable[str] = (),
) -> dict[str, list[_Distribution]]:
    """Each of ``files`` and ``named`` to the installed distributions whose file list names
    it.

    Reads every ``*.dist-info/RECORD`` and ``*.egg-info/installed-files.txt`` in the walked
    directories. A file pip installed is in its distribution's list; a file no list names
    was written some other way (virtualenv, a system package, by hand). A row is read when
    it holds a token: the first part of a ``files`` path below its directory, or one of
    ``names`` for the ``named`` files (1.1.0: an import's module name, since a file of a
    package reached through links resolves outside every walked directory, and its
    basename as a token made every row of every list a candidate). ``homes`` are the
    directories an import sits in that the walk does not cover (the working directory):
    their lists are read for the ``named`` files only, so a list there can never claim a
    benign hook's file for the owner that hook needs.
    """
    every = files | named
    claims: dict[str, list[_Distribution]] = {path: [] for path in every}
    # Matched whatever the case (0.21.0): macOS and Windows open `Coverage/__init__.py` as
    # `coverage/__init__.py`, and a RECORD may spell it either way. Two files that differ
    # only by case (a case-sensitive file system) both take the claim.
    folded: dict[str, list[str]] = {}
    for path in every:
        folded.setdefault(path.casefold(), []).append(path)
    directories = list(directories)
    tokens = _Tokens(
        _record_tokens(files, directories),
        names,
        {os.path.basename(path) for path in named},
    )
    key_of = _Keys(every)
    # Owners that may claim any file (a list that cannot be read, a dist-info with no
    # RECORD), each added to every file's owners once, at the end (1.1.0: appending one per
    # list to thousands of import files was quadratic).
    blanket: list[_Distribution] = []

    def mark(owner: _Distribution) -> None:
        if not any(owner is held for held in blanket):
            blanket.append(owner)

    walked = len(directories)
    for index, directory in enumerate([*directories, *homes]):
        home_only = index >= walked
        try:
            entries = os.listdir(directory)
        except (FileNotFoundError, NotADirectoryError):
            continue  # gone since the walk began: no list in it
        except OSError as error:
            # 1.1.0: a directory that cannot be listed may hold a list naming any of these
            # files, and the import system can still load from it.
            _log_unreadable_list(directory, error)
            mark(_UNREADABLE)
            continue
        for entry in entries:
            meta = os.path.join(directory, entry)
            if entry.endswith(".dist-info"):
                listing, base, required = os.path.join(meta, "RECORD"), directory, True
            elif entry.endswith(".egg-info"):
                listing, base, required = os.path.join(meta, "installed-files.txt"), meta, False
            else:
                continue
            try:
                text = _read_regular(listing).decode("utf-8", "replace")
            except OSError as error:
                # A RECORD pip always writes, or a list that is there, that cannot be read
                # (0.21.0: a mode-000 file, a dangling link) could claim any of these files.
                # An egg-info with no file list is common and claims nothing. A dist-info
                # with no RECORD at all (1.1.0) still keeps every hook unrecognised, but
                # names no import's owner. Only "no such file" means absent (and a
                # distutils .egg-info that is a file, not a directory, lists nothing): a
                # directory that cannot be entered hides a list that may be there.
                present = os.path.lexists(listing) or not isinstance(
                    error, FileNotFoundError | NotADirectoryError
                )
                if present:
                    _log_unreadable_list(listing, error)
                    mark(_UNREADABLE)
                elif required:
                    mark(_NO_FILE_LIST)
                continue
            if not tokens or not tokens.in_text(text.casefold()):
                continue
            try:
                # The whole RECORD (0.21.0): a quoted file name that holds a line break
                # would otherwise swallow the next row, the claim it hides included.
                listed_paths = (
                    [row[0] for row in csv.reader(io.StringIO(text, newline="")) if row]
                    if entry.endswith(".dist-info")
                    else text.splitlines()
                )
                keys = []
                for listed in listed_paths:
                    line = listed.casefold()
                    if not home_only and tokens.loose(line):
                        # A row that may name a benign hook's file: keyed exactly as
                        # before 1.1.0, so recognition never widens.
                        keys.append(_key(os.path.join(base, listed.strip())))
                    elif tokens.named(line):
                        keys.append(key_of(os.path.join(base, listed.strip())))
            except (csv.Error, ValueError, OSError) as error:
                # A list that names one of these files but cannot be read (a NUL byte, an
                # undecodable row) could claim any of them, so each gets an owner no benign
                # kind accepts.
                _log_unreadable_list(listing, error)
                mark(_UNREADABLE)
                continue
            owner: _Distribution | None = None
            for key in keys:
                for claimed in folded.get(key.casefold(), ()):
                    owner = owner or _distribution(entry, meta)
                    claims[claimed].append(owner)
    if blanket:
        for owners in claims.values():
            owners.extend(blanket)
    return claims


class _Tokens:
    """What a file list's text, then each of its lines, must hold to name a file (1.1.0).

    ``tokens`` match anywhere, as they always have. ``names`` (an import's module names)
    match only as a whole path part: after the start of a line, a separator, a quote or a
    space, and before a separator, a ``.``, a quote, a space or the end. As a bare substring
    ``mcp`` is in many a RECORD's base64 hashes, and each such list would be parsed row by
    row. A whole list is first tested with plain substring searches (fast): a name followed
    by a separator or a ``.``, which base64url never holds.
    """

    def __init__(
        self, tokens: Iterable[str], names: Iterable[str], basenames: Iterable[str] = ()
    ) -> None:
        self._loose = tuple(sorted({token.casefold() for token in tokens}))
        self._basenames = frozenset(name.casefold() for name in basenames)
        whole = sorted({name.casefold() for name in names}, key=len, reverse=True)
        self._hints = tuple(name + mark for name in whole for mark in ("/", "\\", "."))
        self._whole = (
            re.compile(
                r"(?:^|[/\\\"\s])(?:" + "|".join(map(re.escape, whole)) + r")(?=[/\\.\"\s]|$)"
            ).search
            if whole
            else None
        )

    def __bool__(self) -> bool:
        return bool(self._loose or self._hints)

    def in_text(self, text: str) -> bool:
        """Whether a case-folded file list may name one of the files."""
        return any(token in text for token in self._loose) or any(
            hint in text for hint in self._hints
        )

    def in_line(self, line: str) -> bool:
        """Whether one case-folded line of a file list may name one of the files."""
        return self.loose(line) or self.named(line)

    def loose(self, line: str) -> bool:
        """Whether the line holds a benign hook's token (keyed with :func:`_key`)."""
        return any(token in line for token in self._loose)

    def named(self, line: str) -> bool:
        """Whether the line may name an import's file: the module name as a whole path
        part, and a file name one of the import's files has (no filesystem call, so a list
        of crafted rows costs no ``lstat``; only a link could claim a file under another
        name, and pip makes none)."""
        if self._whole is None or self._whole(line) is None:
            return False
        if "\x00" in line:
            return True  # keyed, so it raises: the list is unreadable, never silent
        base = re.split(r"[/\\]", line.strip().strip('"'))[-1]
        return base in self._basenames


def _log_unreadable_list(path: str, error: BaseException) -> None:
    """Name a file list (or a directory of them) that could not be read (1.1.0): it may
    claim any checked file, so every one gets an owner that cannot be named, and the
    finding's reason cannot say which list."""
    logger.warning("airlock_startup_file_list_unreadable", path=path, error=type(error).__name__)


def _record_tokens(files: frozenset[str], directories: list[str]) -> frozenset[str]:
    """Text a file list's line must hold, case-folded, to name one of ``files``.

    The first part of each file's path below the walked directory that holds it (``x.pth``,
    ``_distutils_hack``), so a line spelled ``./_distutils_hack/__init__.py`` or with
    another case is still read, and the ``__init__.py`` of most other packages is never
    resolved. A file in no walked directory is matched by its name (``../sitecustomize.py``,
    a wheel's ``data`` file).
    """
    walked = sorted({_key(directory) for directory in directories}, key=len, reverse=True)
    tokens: set[str] = set()
    for path in files:
        home = next((root for root in walked if path.startswith(root + os.sep)), None)
        # Both are _key()s, so the path below its home is the text after it (1.1.0: no
        # relpath per file, now that an import adds thousands).
        relative = path[len(home) + 1 :] if home else os.path.basename(path)
        tokens.add(relative.replace(os.sep, "/").split("/", 1)[0].casefold())
    return frozenset(tokens)


_UNREADABLE = _Distribution(
    name="", editable=False, why="a file list that may name its files could not be read"
)
_UNNAMED = _Distribution(
    name="", editable=False, why="a .dist-info whose name and METADATA disagree claims its files"
)
_NO_FILE_LIST = _Distribution(name="", editable=False, listed=False)


# --- imports another distribution installed (1.1.0) --------------------------------------


@dataclass(frozen=True)
class _ImportTarget:
    """Where an import in :data:`EXPECTED_IMPORT_OWNERS` resolves, found without running it.

    ``files`` are every importable file of the package (or the module file), as
    :func:`_key` keys them; ``unread`` says why where it resolves, or what it holds, could
    not be read, so any distribution may own it.
    """

    module: str
    path: str
    sha256: str
    files: frozenset[str]
    #: Why some of it could not be read, so any owner may have put files there; empty
    #: when it was read whole.
    unread: str = ""
    #: The directories that hold it, where its distributions' file lists sit.
    homes: tuple[str, ...] = ()


#: File endings the import system loads: source, bytecode and extension modules.
_IMPORTABLE_ENDINGS = tuple(
    dict.fromkeys(
        suffix.casefold()
        for suffix in (*importlib.machinery.all_suffixes(), ".py", ".pyc", ".so", ".pyd")
    )
)


def _import_path() -> list[str]:
    """The entries an ``import`` searches, as :class:`importlib.machinery.PathFinder` reads
    them, ``""`` as the working directory it stands for. ``tests/conftest.py`` leaves out the
    test interpreter's own directories."""
    entries = [os.fspath(entry) for entry in sys.path if isinstance(entry, (str, os.PathLike))]
    try:
        here = os.getcwd()
    except OSError:
        return [entry for entry in entries if entry]
    return [entry or here for entry in entries]


def _import_targets() -> tuple[_ImportTarget, ...]:
    """Each module of :data:`EXPECTED_IMPORT_OWNERS` where an ``import`` would get it, never
    imported: the module already in ``sys.modules`` (what ``import`` returns), what the
    import system's finders (``sys.meta_path``) resolve, and what :class:`PathFinder`
    resolves on the import path, each distinct place once. A module none of them finds is
    not installed here and is left out; one that exists only in memory (no file, no
    package path) has no file a distribution could own and is left out too."""
    entries = _import_path()
    targets: list[_ImportTarget] = []
    for module in EXPECTED_IMPORT_OWNERS:
        found: dict[tuple[str, ...], _ImportTarget] = {}
        asked: set[tuple[object, str]] = set()
        for locate in (_loaded_spec, _finder_spec, _path_spec):
            try:
                spec = locate(module, entries)
                if spec is not None:
                    # Each place once: the same package found three ways is walked once.
                    where = (spec.origin, repr(spec.submodule_search_locations))
                    if where in asked:
                        continue
                    asked.add(where)
                target = None if spec is None else _import_target(module, spec)
            except Exception as error:
                # A finder that raises cannot say where the import goes: any owner.
                logger.warning(
                    "airlock_startup_import_unreadable",
                    module=module,
                    error=type(error).__name__,
                )
                target = _ImportTarget(
                    module,
                    module,
                    "",
                    frozenset(),
                    unread=f"finding it raised {type(error).__name__}",
                )
            if target is not None:
                found.setdefault((target.path, *sorted(target.homes)), target)
        targets.extend(found.values())
    return tuple(targets)


def _loaded_spec(module: str, _: list[str]) -> importlib.machinery.ModuleSpec | None:
    """Where the module ``sys.modules`` already holds came from, or None."""
    loaded = sys.modules.get(module)
    if loaded is None:
        return None  # not imported, or blocked (an import of it raises)
    try:
        # Read past any __getattribute__: importlib.util.LazyLoader runs the module's code
        # on the first attribute read, and this walk never runs it.
        attributes = object.__getattribute__(loaded, "__dict__")
    except AttributeError:
        return None  # an object with no attributes of its own: no file to own
    spec = attributes.get("__spec__")
    if isinstance(spec, importlib.machinery.ModuleSpec) and (
        spec.origin or spec.submodule_search_locations
    ):
        return spec
    origin = attributes.get("__file__")
    path = attributes.get("__path__")
    if origin is None and not path:
        return None  # made in memory: no file to own
    built = importlib.machinery.ModuleSpec(module, None)
    built.origin = origin  # _import_target refuses a location that is not a path
    if isinstance(path, str | bytes):
        # Iterating it would walk from "/": refused, so the module is unread.
        raise TypeError("a loaded module's __path__ is not a list of paths")
    if path:
        built.submodule_search_locations = list(path)
    return built


def _finder_spec(module: str, _: list[str]) -> importlib.machinery.ModuleSpec | None:
    """What the import system's finders resolve when the module is not imported yet."""
    if module in sys.modules:
        return None  # the loaded module is what an import returns
    return importlib.util.find_spec(module)


def _path_spec(module: str, entries: list[str]) -> importlib.machinery.ModuleSpec | None:
    return importlib.machinery.PathFinder.find_spec(module, entries)


def _import_target(module: str, spec: importlib.machinery.ModuleSpec) -> _ImportTarget | None:
    locations = spec.submodule_search_locations
    if (spec.origin is not None and not isinstance(spec.origin, str)) or (
        locations is not None
        and (
            isinstance(locations, str | bytes)  # iterating one would walk from "/"
            or not all(isinstance(entry, str) for entry in locations)
        )
    ):
        # A finder that answered with a location of another type: no file walk reads it.
        return _ImportTarget(
            module, module, "", frozenset(), unread="a finder gave a location that is not a path"
        )
    origin = spec.origin if spec.origin and os.path.isfile(spec.origin) else None
    if spec.submodule_search_locations is None:
        if origin is not None:
            home = os.path.dirname(origin)
            return _ImportTarget(
                module,
                origin,
                _file_sha256(origin),
                frozenset({_key(origin), *_module_bytecode(origin)}),
                homes=(home,),
            )
        if spec.origin in (None, "built-in", "frozen"):
            return None  # no file a distribution could install
        # A module from somewhere no file walk reaches (a zip): any owner.
        return _ImportTarget(
            module,
            spec.origin,
            "",
            frozenset(),
            unread="it is imported from a zip or another place no file walk reads",
        )
    # A package: an ``__init__`` file, or a namespace package's directories.
    roots = [os.path.dirname(origin)] if origin else list(spec.submodule_search_locations)
    if not roots:
        return None
    files, unread = _importable_files(roots)
    path = origin or roots[0]
    homes = tuple(dict.fromkeys(os.path.dirname(os.path.abspath(root)) for root in roots))
    return _ImportTarget(module, path, _file_sha256(path), frozenset(files), unread, homes)


def _module_bytecode(origin: str) -> list[str]:
    """The bytecode an import of the single-file module ``origin`` may load instead of it:
    its ``__pycache__`` entries for any interpreter tag, and the cache path this interpreter
    uses (under ``sys.pycache_prefix`` when that is set)."""
    directory, name = os.path.split(origin)
    stem = name.rsplit(".", 1)[0].casefold()
    found: list[str] = []
    try:
        cached = importlib.util.cache_from_source(origin)
    except (NotImplementedError, ValueError):
        cached = None
    if cached and os.path.lexists(cached):
        found.append(_key(cached))
    try:
        with os.scandir(os.path.join(directory, "__pycache__")) as entries:
            found.extend(
                _key(entry.path)
                for entry in entries
                if entry.name.casefold().startswith(stem + ".")
                and entry.name.casefold().endswith(_IMPORTABLE_ENDINGS)
            )
    except OSError:
        pass  # no __pycache__ beside it
    return found


def _importable_files(roots: list[str]) -> tuple[set[str], str]:
    """Every file under ``roots`` the import system could load, as :func:`_key` keys
    them, and why some of it could not be read (empty when all of it was).

    ``__pycache__`` is walked too: an unchecked-hash ``.pyc`` there (PEP 552) is loaded
    without its source being compared, so a distribution that ships one in another's
    package runs its own code. A link to a directory inside the package is followed, each
    real directory once, since an import follows it too; a link out of it is not walked and
    makes the package unread.
    """
    files: set[str] = set()
    unread = ""
    key_of = _Keys()
    seen: set[str] = set()
    prefixed = bool(getattr(sys, "pycache_prefix", None))
    try:
        homes = [_key(root) for root in roots]
    except (OSError, ValueError):
        return files, "a directory in it could not be resolved"
    pending = list(roots)
    while pending:
        directory = pending.pop()
        try:
            real = os.path.normcase(key_of.resolved(directory))
            if real in seen:
                continue
            seen.add(real)
            with os.scandir(directory) as entries:
                listed = list(entries)
        except (OSError, ValueError):
            unread = "a directory in it could not be listed"  # it may hold anything
            continue
        for entry in listed:
            try:
                if entry.is_dir():  # an import follows a link, so the walk does too
                    if entry.is_symlink() and not _inside(
                        os.path.normcase(key_of.resolved(entry.path)), homes
                    ):
                        # A link out of the package (pip never makes one): not walked,
                        # since it may reach anywhere, so any owner.
                        unread = "a link in it leads out of the package"
                    elif entry.is_symlink():
                        pending.append(key_of.resolved(entry.path))  # not a chain of aliases
                    else:
                        pending.append(entry.path)
                elif entry.name.casefold().endswith(_IMPORTABLE_ENDINGS):
                    files.add(key_of(entry.path, link=entry.is_symlink()))
                    if prefixed and entry.name.casefold().endswith(".py"):
                        # Bytecode under sys.pycache_prefix, which an import loads instead.
                        cached = importlib.util.cache_from_source(entry.path)
                        if os.path.lexists(cached):
                            files.add(_key(cached))
            except (OSError, ValueError):
                unread = "an entry in it could not be read"
    return files, unread


def _inside(path: str, homes: list[str]) -> bool:
    return any(path == home or path.startswith(home.rstrip(os.sep) + os.sep) for home in homes)


def _file_sha256(path: str) -> str:
    """A file's SHA-256, or ``""`` for a directory or a file that cannot be read."""
    try:
        return hashlib.sha256(_read_regular(path)).hexdigest()
    except OSError:
        return ""


def _import_record(
    target: _ImportTarget, claims: Mapping[str, list[_Distribution]] | None
) -> StartupHookFinding:
    """The :attr:`StartupHookKind.SHADOWED_IMPORT` record of ``target``: every distribution
    whose file list claims one of its files, ``""`` for a list that could not be read.
    ``claims`` is None when no file list could be read."""
    owners: set[str] = set()
    why: list[str] = []
    if claims is None:
        owners.add("")
        why.append("the installed distributions' file lists could not be read")
    else:
        for path in target.files:
            for owner in claims.get(path, ()):
                if owner.listed:
                    owners.add(owner.name)
                    if owner.why:
                        why.append(owner.why)
    if target.unread:
        owners.add("")
        why.append(target.unread)
    return StartupHookFinding(
        path=target.path,
        kind=StartupHookKind.SHADOWED_IMPORT,
        sha256=target.sha256,
        owners=tuple(sorted(owners)),
        module=target.module,
        reason="; ".join(dict.fromkeys(why)),
    )


def _read_regular(path: str, limit: int = -1) -> bytes:
    """A regular file's bytes (at most ``limit``), opened without blocking.

    Raises:
        OSError: It cannot be opened, or it is not a regular file: a FIFO would block the
            walk for good, a device or a directory is no file list.
    """
    descriptor = os.open(path, os.O_RDONLY | getattr(os, "O_NONBLOCK", 0))
    try:
        if not stat.S_ISREG(os.fstat(descriptor).st_mode):
            raise OSError(f"not a regular file: {path}")
        with os.fdopen(descriptor, "rb", closefd=False) as handle:
            return handle.read(limit)
    finally:
        os.close(descriptor)


def _metadata_name(path: str) -> str:
    """The normalised ``Name:`` a core metadata file states; ``""`` for one that is
    missing (pip always writes it), cannot be read, or states no name."""
    try:
        head = _read_regular(path, 65536).decode("utf-8", "replace")
    except OSError:
        return ""
    for line in head.splitlines():
        if not line.strip():
            break  # the headers end at the first blank line
        key, colon, value = line.partition(":")
        if colon and key.strip().lower() == "name":
            return _normalized_name(value.strip())
    return ""


def _normalized_name(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def _distribution(entry: str, meta: str) -> _Distribution:
    """The distribution a ``.dist-info`` / ``.egg-info`` directory is, as far as owning a
    file goes. Since 0.21.0 a ``.dist-info`` name must be ``NAME-VERSION`` exactly, and its
    ``METADATA`` (pip always writes one) must give the same name: a wheel named ``cov``
    could ship ``coverage-9.9.dist-info``, and ``coverage-xyz-1.0.dist-info`` read as
    ``coverage``. Anything else is an owner no benign kind accepts."""
    stem = entry.rsplit(".", 1)[0]
    name = _normalized_name(stem.split("-", 1)[0])
    if entry.endswith(".dist-info"):
        stated = _metadata_name(os.path.join(meta, "METADATA"))
        if stem.count("-") != 1 or stated != name:
            return _UNNAMED
    editable = False
    try:
        # Read like every other metadata file (1.1.0): a FIFO here once blocked the walk,
        # which now reads the four SDKs' own dist-infos on every walk.
        direct = json.loads(_read_regular(os.path.join(meta, "direct_url.json"), 65536))
        editable = (
            isinstance(direct, dict)
            and isinstance(direct.get("dir_info"), dict)
            and direct["dir_info"].get("editable") is True
        )
    except (OSError, ValueError):
        pass
    return _Distribution(name=name, editable=editable)


def _split(
    hooks: tuple[StartupHookFinding, ...],
    scanned: tuple[str, ...],
    allowed: Mapping[str, str],
    owners_expected: Mapping[str, str] = EXPECTED_IMPORT_OWNERS,
) -> StartupHookReport:
    findings: list[StartupHookFinding] = []
    allowlisted: list[StartupHookFinding] = []
    benign: list[StartupHookFinding] = []
    for hook in hooks:
        if hook.kind is StartupHookKind.SHADOWED_IMPORT:
            # Judged by owner alone (1.1.0): no file-name allowlist entry drops one.
            if _shadowed(hook, owners_expected.get(hook.module, "")):
                findings.append(hook)
            continue
        if hook.sha256 and allowed.get(hook.name) == hook.sha256:
            allowlisted.append(hook)
        elif hook.recognized:
            benign.append(hook)
        else:
            findings.append(hook)
    return StartupHookReport(
        findings=tuple(findings),
        allowlisted=tuple(allowlisted),
        scanned_dirs=scanned,
        benign=tuple(benign),
    )


def _shadowed(record: StartupHookFinding, expected: str) -> bool:
    """Whether an import record is a finding: a distribution other than ``expected`` claims
    one of its files, or a file list that could not be read may. ``expected == ""`` means
    the module is not checked; a record with no owner at all is no finding."""
    if not expected:
        return False
    wanted = _normalized_name(expected)
    return any(not owner or _normalized_name(owner) != wanted for owner in record.owners)


# The walk @Airlock reads, done once per process on the first call admitted with the check
# on, the hooks already logged, so each is logged once and not on every call, and whether
# this process has issued its one RuntimeWarning.
_process_lock = threading.Lock()
_process_walk: tuple[tuple[StartupHookFinding, ...], tuple[str, ...]] | None = None
_announced: set[tuple[str, str]] = set()
_warned = False


def process_startup_hook_report(
    allowlist: Mapping[str, str] | None = None,
    import_owners: Mapping[str, str] | None = None,
) -> StartupHookReport:
    """This process's report: the walk runs the first time it is asked for, then never again.

    Each caller's allowlist and import owners (1.1.0) are applied to the one walk, so two
    configs with different settings share it.
    """
    global _process_walk
    allowed = normalize_allowlist(allowlist)
    owners = _merged_owners(import_owners)
    walked = False
    with _process_lock:
        if _process_walk is None:
            _process_walk = _walk()
            walked = True
        hooks, scanned = _process_walk
    if walked:
        for hook in hooks:
            if hook.recognized:
                logger.debug(
                    "airlock_startup_hook_recognized",
                    path=hook.path,
                    kind=hook.kind.value,
                    recognized=hook.recognized,
                )
            elif hook.kind is StartupHookKind.SHADOWED_IMPORT and not hook.owners:
                # No file list names its files (an editable install, a file copied in by
                # hand, a .dist-info with no RECORD): the owner check has nothing to read.
                logger.debug("airlock_startup_import_unowned", module=hook.module, path=hook.path)
    return _split(hooks, scanned, allowed, owners)


def announce_startup_hook_findings(report: StartupHookReport, *, mode: str) -> None:
    """Log each finding once per process, and issue one ``RuntimeWarning`` per process.

    The event is ``airlock_startup_hook_found``, at error level for a hook named in
    :data:`KNOWN_INCIDENT_HOOKS` and at warning level otherwise. The ``RuntimeWarning``
    comes with the first findings announced, so a script that configures no logging still
    sees it; under ``-W error`` it is raised instead, from the guarded call.
    """
    global _warned
    with _process_lock:
        fresh = [
            finding
            for finding in report.findings
            if (finding.path, finding.sha256) not in _announced
        ]
        _announced.update((finding.path, finding.sha256) for finding in fresh)
        warn = bool(fresh) and not _warned
        if warn:
            _warned = True
    for finding in fresh:
        fields: dict[str, str | list[str]] = {
            "path": finding.path,
            "kind": finding.kind.value,
            "sha256": finding.sha256,
            "mode": mode,
            "hint": "remove the hook, or add its file name and sha256 to startup_hook_allowlist",
        }
        if finding.kind is StartupHookKind.SHADOWED_IMPORT:
            fields["module"] = finding.module
            fields["owners"] = list(finding.owners)
            if finding.reason:
                fields["reason"] = finding.reason
            fields["hint"] = (
                "find what the reason names: an owner that cannot be named is never accepted "
                "by startup_hook_import_owners, and mapping the module to '' stops checking it"
                if "" in finding.owners
                else "uninstall the distribution that installed files into this package and "
                "reinstall the expected one, or name the owner you accept in "
                "startup_hook_import_owners"
            )
        if finding.known_incident:
            fields["known_incident"] = finding.known_incident
            logger.error("airlock_startup_hook_found", **fields)
        else:
            logger.warning("airlock_startup_hook_found", **fields)
    if warn:
        warnings.warn(_warning_text(fresh), RuntimeWarning, stacklevel=2)


def _warning_text(findings: list[StartupHookFinding]) -> str:
    hooks = [f for f in findings if f.kind is not StartupHookKind.SHADOWED_IMPORT]
    imports = [f for f in findings if f.kind is StartupHookKind.SHADOWED_IMPORT]
    parts: list[str] = []
    if hooks:
        names = ", ".join(
            f"{finding.name} (known malicious: {finding.known_incident})"
            if finding.known_incident
            else finding.name
            for finding in hooks
        )
        parts.append(
            f"agent-airlock: this Python interpreter ran startup hooks no allowlist covers "
            f"before your program started: {names}. They already ran; Airlock cannot undo "
            "them. Remove them, or add each file name and sha256 to "
            "AirlockConfig.startup_hook_allowlist (startup_hook_check='off' turns the check "
            "off)."
        )
    if imports:
        names = ", ".join(finding.label for finding in imports)
        lead = "agent-airlock: this" if not hooks else "This"
        remedy = (
            "An owner it cannot name is never accepted by "
            "AirlockConfig.startup_hook_import_owners: fix what the reason names (the "
            "airlock_startup_file_list_unreadable log names an unreadable file list), or map "
            "the module to '' to stop checking it."
            if any("" in finding.owners for finding in imports)
            else "Uninstall the other distribution and reinstall the expected one, or name "
            "the owner you accept in AirlockConfig.startup_hook_import_owners."
        )
        parts.append(
            f"{lead} Python interpreter imports packages another distribution installed: "
            f"{names}. Code it loaded may already have run. {remedy}"
        )
    return " ".join(parts)


def _reset_process_state() -> None:
    """Forget this process's walk, the hooks logged and the warning (test isolation)."""
    global _process_walk, _warned
    with _process_lock:
        _process_walk = None
        _announced.clear()
        _warned = False


__all__ = [
    "COVERAGE_PTH_LINES",
    "EXPECTED_IMPORT_OWNERS",
    "KNOWN_INCIDENT_HOOKS",
    "SETUPTOOLS_DISTUTILS_PRECEDENCE_LINES",
    "StartupHookFinding",
    "StartupHookKind",
    "StartupHookReport",
    "announce_startup_hook_findings",
    "check_startup_hooks",
    "normalize_allowlist",
    "normalize_import_owners",
    "process_startup_hook_report",
]
