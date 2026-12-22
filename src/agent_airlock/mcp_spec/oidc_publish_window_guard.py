"""OIDC publish-window guard (v0.7.6+, TanStack postmortem 2026-05-11).

The TanStack 2026-05-11 postmortem disclosed that an attacker
extracted the runner's OIDC token directly from ``/proc/<pid>/maps``
and ``/proc/<pid>/mem`` of the Runner.Worker process and used it to
republish 42 packages × 84 versions outside the workflow's own
publish step. The npm trusted-publisher binding has no per-publish
review — once configured, any code path in the workflow can mint a
publish-capable token.

Airlock's runtime surface for this exploitation class is "agent that
fetches / runs just-mutated package versions should reject blast-list
pairs". This guard fails-closed on:

1. A ``package`` + ``version`` argument pair appearing in the
   operator-supplied blast list, OR
2. A registry tarball URL (``https://registry.npmjs.org/<pkg>/-/...-<ver>.tgz``)
   targeting any pair in the blast list.

The guard ships with the incident's blast list as a dated snapshot
(``data/oidc_publish_blast_2026_10_28.json``: the 84 versions
GHSA-g7cv-rxg3-hmpx lists, 42 npm packages at two exact versions each)
loadable via :func:`load_blast_list_from_2026_05_11`, which is named for the
incident, not the snapshot. Operators regenerate when new entries are
confirmed (see ``docs/policies/npm-oidc-publish-window-guard.md``).

A second source (v0.10.32): GitHub's and OSV's malware advisories, read offline by
:mod:`agent_airlock.mcp_spec.malware_advisory_feed` from a dated snapshot
(``data/malware_blast_<YYYY_MM_DD>.json``, refreshed by
``scripts/refresh_malware_blast.py``). An advisory that names exact versions adds pairs; one
that calls every version malicious adds a whole package, passed as ``blocked_packages``, and
a package argument or tarball URL naming it is refused whatever the version, or with none.
The preset unions both sources; a guard built directly gets only what it is given.

Why structural (no SDK import)
------------------------------
Pure-data preset: the blast list is a frozenset of
``(ecosystem, name, version)`` tuples, the URL detector is a
compiled regex. No ``npm`` / ``pypi`` package metadata client is
loaded.

Matching (v0.10.28)
-------------------
A pair matches in any spelling a package manager accepts for the same
release: versions are compared the way npm's ``semver.clean`` and PEP 440
compare them (surrounding whitespace, a leading ``v`` / ``=`` and ``+build``
metadata dropped, case folded, ``2.6.2.0`` == ``2.6.2``); ``package`` may
carry the version itself (``name@1.2.3``, ``@scope/name@1.2.3``,
``alias@npm:name@1.2.3``, ``name==1.2.3``, ``name[extra]==1.2.3``); PyPI
names compare by PEP 503; ``package`` / ``version`` / ``url`` may each be a
string, UTF-8 ``bytes`` or a list of them. A tarball URL matches on an exact
``-<version>.tgz`` boundary, with its query, fragment, port, userinfo and
percent-escapes (``@scope%2fname``) set aside, on ``registry.npmjs.org`` and
its Yarn alias, read as Node's ``new URL()`` reads it (a backslash is a path
separator; ``.`` / ``..`` segments, ``%2e`` spellings included, are resolved).
A ``package`` that is a tarball URL, or ``name@<url>``, is read as that URL, and
a ``version`` written ``npm:1.2.3`` or ``npm:@scope/real@1.2.3`` (Yarn, pnpm) as
the release it installs. Since v0.10.36 a ``version`` that is a registry tarball URL
is read as that URL too, and an alias with no version (``npm:@scope/real``,
``npm:real``) as the package it names. Arguments that are not a mapping, and a field of any
other shape, are refused (``DENY_UNINSPECTABLE``). Until v0.10.28 the guard
compared exact strings only, so each of those spellings walked past it, and
a top-level list raised ``AttributeError``.

Honest scope
------------
- The guard is a **known-bad blast-list** denier, NOT a generic OIDC
  anomaly detector. The architectural fix is in npm's per-publish-
  review feature request (see postmortem "Remediation Guidance").
- Its lists match exact releases only. A range (``^1.146.0``, ``>=2.6.2``) is judged by
  the version the registry installs by default, and only where a release-time lookup
  answers.
- Non-registry sources (0.19.0) are refused, not read: with ``refuse_non_registry_sources``
  a ``package`` or ``version`` that is a URL off the npm registry, a git spec (``git+``,
  ``git://``, ``github:``, ``gitlab:``, ``bitbucket:``, ``gist:``, ``sourcehut:``,
  scp-style ``git@host:``, npm's ``user/repo`` shorthand), another version-control URL
  (``ssh://``, ``hg+``, ``svn+``, ``bzr+``), a network share, any other ``scheme:`` or a
  PEP 508 direct reference (``name @ url``) is ``DENY_NON_REGISTRY_SOURCE`` unless its host
  is in ``allowed_source_hosts``; a scheme written without ``//`` has no host to allow. A host Python and WHATWG parsers could read differently (a backslash,
  ``%5c``, whitespace in the authority) is never on that list. A registry tarball URL is
  still read by the lists. Local paths (``./``, ``../``, ``~``, ``/``, a drive letter,
  ``file:`` with no host, ``link:``, ``workspace:``, ``exec:``) install nothing from the
  network and are out of scope: a
  ``package`` argument or a dependency naming one is admitted as before (an install
  *command* naming one was already refused as uninspectable, 0.10.37).
- Dependencies are read one hop deep (0.19.0, ``refuse_non_registry_dependencies``): the
  ``dependencies``, ``optionalDependencies`` and ``peerDependencies`` of the npm version a
  spec resolves to, from the packument the release-age lookup fetched, so a dependency that
  is itself a registry package is not followed to its own dependencies. A manifest that
  cannot be read (the registry did not answer, a removed version, a table of another shape)
  follows ``unknown_release_age`` and is noted as "dependency check unavailable". A range or
  tag is not resolved: the default version's manifest is judged, and when another release
  the packument lists names a source outside the registry, the range's status is unknown
  and follows ``unknown_release_age`` too. PyPI dependencies are not read: PyPI refuses an
  upload whose ``Requires-Dist`` names a URL.
- Since 1.2.0 (``check_dependencies_for_malware``, MAL-2026-21803) each registry dependency
  of that manifest meets the whole-package list whatever its spec (an alias or tarball by
  the package it names; a git, path or off-registry spec is the non-registry check's), and each one pinned to an exact
  version (read with semver's loose-mode pattern, as npm reads it: ``=1.2.3``, ``v 1.2.3``,
  ``01.2.3``, ``1.2.34.5`` as ``1.2.3-4.5``, the build dropped; an ``npm:`` alias pinning
  one; a registry tarball URL) the pair list and then ``malware_lookup``, right after the
  named versions' own malware answers and before their advisories, any unknown status, the
  non-registry dependency check and the age check. npm installs a platform binary through
  ``optionalDependencies``: @ttsc/graph 0.39.8 pins @ttsc/graph-darwin-arm64 0.39.8, which
  OSV lists while the parent stays clean. A hit is ``DENY_KNOWN_MALICIOUS_DEPENDENCY``. At
  most ``_MAX_DEPENDENCY_MALWARE_ASKS`` (64) pins are asked per call, the shipped OSV lookup
  up to 16 at once within a 2.5 s budget; the rest, a pin the lookup cannot answer in time
  and (with ``registry_release_time_lookup()``) a manifest that could not be read follow
  ``unknown_malware_status``. A range is not resolved and not asked, and a dependency's own
  dependencies are not read.
- The fixture is a point-in-time snapshot. Operators must regenerate
  on new confirmed blast-list extensions; Sunday review surfaces
  this as a checklist item.
- Until 0.10.28 the shipped snapshot was
  ``data/oidc_publish_blast_2026_05_11.json`` (kept, superseded). It spelled
  90 of its 93 versions with a ``-compromised-2026-05-11`` suffix no
  registry publishes, so those rows never matched a real install; it named
  ``@tanstack/react-query``, which the postmortem lists as clean; and its
  three PyPI rows appear in neither source it cited. The current snapshot
  is copied from the GitHub advisory's affected-version table.
- The wider Mini Shai-Hulud wave (Mistral, UiPath and other npm scopes,
  per Aikido) is not in the incident list; the malware advisory snapshot carries what
  GitHub flagged as malware up to its date, and nothing published after it.
- A whole-package entry has no version to narrow it, so it is matched in one ecosystem: the
  one the argument's syntax names (a pip specifier such as ``==``, ``>=`` or ``[extra]`` is
  PyPI; ``@scope/name``, ``name@version``, an ``npm:`` alias or a tarball URL is npm), else
  the one ``installs_from`` names. npm malware squats real PyPI names (``pydantic``,
  ``typing-extensions``, ``uvicorn`` and hundreds more), so a guard that read a bare name in
  both would refuse them for a pip tool; ``installs_from`` is therefore required with
  ``blocked_packages``. Pairs still match in either ecosystem, as they always have.
- The malware lookup (0.19.0, ``malware_lookup``) is asked about the exact version a spec
  resolves to, from the registry answer the release-age check reads; a spec it cannot resolve
  (the registry did not answer, or ``release_time_lookup`` is a plain function that does not
  say which version it resolved) has an unknown status, as does a lookup that fails. Unknown
  is allowed by default (``unknown_malware_status``) and noted in the decision, with the
  snapshot's date, because an outage at OSV would otherwise stop every install. A bare name
  with no ``installs_from`` is asked in both registries, as its age is. Since 0.21.0 a guard
  whose snapshot (``malware_snapshot_as_of``) is more than 30 days old logs
  ``oidc_publish_window_malware_snapshot_stale`` once per process when it has no lookup or
  the lookup could not answer: nothing else says the snapshot has aged.
- The advisory check (0.19.3, ``advisory_lookup`` and ``vulnerable_versions``, CVE-2026-95858)
  reads the same OSV answer for every record that is not malware: a version with a published
  advisory at or above ``vulnerable_min_severity`` is noted (``"warn"``) or refused
  (``"deny"``, ``DENY_KNOWN_VULNERABLE_VERSION``) after the malware answer, so a malware hit
  is still what a refusal reports. A record with no severity is noted and never refuses, and
  a lookup that cannot answer is noted and never refuses: the check reports what is known,
  and an outage at OSV must not stop installs that were allowed before 0.19.3.
- A rescoped name (v0.10.36, ``rescoped_names``) is refused on its basename alone: a
  legitimate ``@yourco/md-doc-mcp`` is refused too until it is put on ``rescope_allow``.
  Only scoped npm names whose basename names MCP and is not generic are indexed
  (:func:`~agent_airlock.mcp_spec.malware_advisory_feed.rescoped_name_index`); an unscoped
  copy, or a new basename, still passes until an advisory names it.

Primary sources
---------------
- GHSA-g7cv-rxg3-hmpx (CVE-2026-45321), the affected-version table:
  https://github.com/advisories/GHSA-g7cv-rxg3-hmpx
- TanStack postmortem (2026-05-11):
  https://tanstack.com/blog/npm-supply-chain-compromise-postmortem
- Aikido — Mini Shai-Hulud Is Back (2026-05-11, cross-ecosystem):
  https://www.aikido.dev/blog/mini-shai-hulud-is-back-tanstack-compromised
- GHSA-m5xq-h2p4-962g (2026-11-19), ``@fdcasj_dfew/md-doc-mcp`` 1.0.0 and 1.0.1, the
  ``@ifasn`` MCP malware republished under a new scope (the rescoped-name check):
  https://github.com/advisories/GHSA-m5xq-h2p4-962g
- GHSA-h82f-cjm4-g22r (2026-11-20), ``@guicai777/mcp-doctor`` 1.0.1, installable for four
  days before any advisory (the release-age check):
  https://github.com/advisories/GHSA-h82f-cjm4-g22r
- MAL-2026-21078 (2026-12-03), ``gate-local-mcp`` 1.19.2, the version a bare install
  resolved to, flagged after the shipped snapshot and older than the release-age window
  (the malware lookup): https://osv.dev/vulnerability/MAL-2026-21078
- MAL-2026-21163 (2026-12-06, GHSA-62pc-p5p9-w6h8), ``@superbased/observer-linux-arm64``
  1.40.0: https://osv.dev/vulnerability/MAL-2026-21163
- MAL-2026-21623, ``connect-express-redis`` 1.0.1 (npm ``latest``), a ``git+https``
  dependency carrying a token (the dependency check):
  https://osv.dev/vulnerability/MAL-2026-21623
- MAL-2026-21564, ``furukotest`` 4.7.0, a dependency served from a URL:
  https://osv.dev/vulnerability/MAL-2026-21564
- MAL-2026-21130, ``demo-pkg-e2e`` 1.0.0, a dependency served from a URL:
  https://osv.dev/vulnerability/MAL-2026-21130
"""

from __future__ import annotations

import contextlib
import contextvars
import enum
import functools
import json
import os
import queue
import re
import threading
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, replace
from datetime import UTC, date, datetime, timedelta
from importlib.resources import files
from typing import Any, Literal, NamedTuple, TypeGuard
from urllib.parse import unquote, urlsplit

from .._log import structlog
from .._url_paths import normalize_url_path
from .install_command import install_specs
from .malware_lookup import (
    SEVERITY_ORDER,
    Advisory,
    AdvisoryLookup,
    MalwareLookup,
    severity_level,
    shares_osv_answers,
)
from .release_age import (
    DOCUMENT_TOO_LARGE,
    RegistryLookup,
    RegistryRelease,
    ReleaseTimeLookup,
    ReleaseTimeUnavailableError,
)

logger = structlog.get_logger("agent-airlock.mcp_spec.oidc_publish_window_guard")

# Whether this process has logged that a guard for a registry install has no release-age
# check (0.10.37): once, not once per guard.
_release_age_off_warned = False

# Whether this process has logged that the pinned-dependency malware check cannot read a
# manifest (1.2.0): once, not once per guard.
_dependency_malware_off_warned = False

#: Days after its ``as_of`` date that the malware snapshot a guard names counts as old
#: (0.21.0). Past it, a guard whose live malware lookup is off or could not answer logs
#: ``oidc_publish_window_malware_snapshot_stale`` once per process.
MALWARE_SNAPSHOT_MAX_AGE_DAYS = 30

# Whether this process has logged that the malware snapshot is old (0.21.0): once.
_snapshot_stale_warned = False


_FIXTURE_PACKAGE = "agent_airlock.data"
_FIXTURE_RESOURCE_NAME = "oidc_publish_blast_2026_10_28.json"


# Registry tarball path — ``/<pkg>/-/<tail>.tgz``. Captures the package name
# (with optional scope) and the file name so the guard can read the version
# off its ``-<version>.tgz`` end. Matched against the percent-decoded path of a
# URL on one of :data:`_NPM_REGISTRY_HOSTS`.
_NPM_TARBALL_PATH_RE = re.compile(
    r"^/(?P<pkg>(?:@[\w.-]+/)?[\w.-]+)/-/(?P<tail>[\w.-]+\.tgz)$",
    re.IGNORECASE,
)

#: The npm registry and the Yarn alias that serves the same tarballs at the same paths.
_NPM_REGISTRY_HOSTS: frozenset[str] = frozenset({"registry.npmjs.org", "registry.yarnpkg.com"})

#: Hosts whose tarball URLs a dependency's pin is read from (1.2.0): the registry also
#: serves them from registry.npmjs.com. Only for asking about a pin, which can add a refusal;
#: _NPM_REGISTRY_HOSTS, which decides what counts as a source outside the registry, stays.
_NPM_TARBALL_HOSTS: frozenset[str] = _NPM_REGISTRY_HOSTS | {"registry.npmjs.com"}

_PEP503_SEPARATORS_RE = re.compile(r"[-_.]+")
_RELEASE_RE = re.compile(r"\d+(?:\.\d+)*")


def _normalise_version(version: str) -> str:
    """A version as npm's ``semver.clean`` and PEP 440 compare it.

    Surrounding whitespace, any leading ``=`` / ``v`` and ``+build`` metadata are
    dropped and case is folded; a pure release loses its trailing zero components, so
    ``2.6.2.0`` and ``2.6.2`` (equal under PEP 440) normalise alike.
    """
    text = version.strip().lstrip("=vV").strip().split("+", 1)[0].lower()
    if _RELEASE_RE.fullmatch(text):
        try:
            parts = [int(part) for part in text.split(".")]
        except ValueError:  # a component past int()'s digit limit: compare as written
            return text
        while len(parts) > 1 and parts[-1] == 0:
            parts.pop()
        text = ".".join(str(part) for part in parts)
    return text


def _normalise_name(ecosystem: str, name: str) -> str:
    """A package name as its registry compares it (PEP 503 for PyPI, case-folded npm)."""
    if ecosystem == "pypi":
        return _PEP503_SEPARATORS_RE.sub("-", name.strip()).lower()
    return name.strip().lower()


def _split_spec(spec: str) -> tuple[str, str | None]:
    """Split a package spec into ``(name, version-or-None)``.

    Reads ``name@1.2.3``, ``@scope/name@1.2.3``, an npm alias
    (``alias@npm:name@1.2.3`` / ``npm:name@1.2.3``) and a pip pin
    (``name==1.2.3``, ``name===1.2.3``, ``name[extra]==1.2.3 ; marker``).
    """
    text = spec.strip()
    if "@npm:" in text:
        text = text.split("@npm:", 1)[1]
    elif text.lower().startswith("npm:"):
        text = text[4:]
    if "==" in text:
        name, _, version = text.partition("==")
        version = version.lstrip("=").split(";", 1)[0]
        return name.split("[", 1)[0].strip(), version.strip()
    at = text.rfind("@")
    if at > 0:
        return text[:at].strip(), text[at + 1 :].strip()
    return text.split("[", 1)[0].strip(), None


#: Where a package spec names a URL to install from: npm reads a bare URL, and
#: ``name@<url>`` / ``alias@<url>``, as a remote tarball (npm-package-arg ``type: remote``).
_SPEC_URL_RE = re.compile(r"https?://", re.IGNORECASE)


def _spec_url(spec: str) -> str | None:
    """The URL a package spec installs from (``<url>``, ``name@<url>``), or None."""
    match = _SPEC_URL_RE.search(spec)
    return spec[match.start() :].strip() if match is not None else None


#: Characters that end a PyPI project name in a PEP 508 requirement: a version specifier,
#: an extra, a marker or a direct reference.
_PEP508_NAME_END_RE = re.compile(r"[\s<>=!~;\[(,@]")

#: ``_kind`` spellings of PyPI; anything else is read as npm, as ``blast_list`` reads it.
_PYPI_SPELLINGS = frozenset({"pypi", "pip"})


def _kind(ecosystem: str) -> str:
    """``pypi`` or ``npm``: the index a whole-package entry or an advisory id is kept under."""
    return "pypi" if ecosystem.strip().lower() in _PYPI_SPELLINGS else "npm"


def _spec_kinds(spec: str) -> tuple[str, ...] | None:
    """The ecosystem a package spec's own syntax names, or None for a bare name."""
    text = spec.strip()
    lowered = text.lower()
    if text.startswith("@") or "@npm:" in lowered or lowered.startswith("npm:"):
        return ("npm",)
    if any(token in text for token in ("==", "~=", "!=", ">=", "<=", "[", ";", " @ ")):
        return ("pypi",)
    if re.search(r"[^@\s]@[^@\s]", text):
        return ("npm",)  # name@version: pip spells a pin "==", and a URL " @ "
    return None


#: ``installs_from`` values, and the ecosystems a bare name is then read in.
_INSTALLS_FROM: Mapping[str, tuple[str, ...]] = {
    "npm": ("npm",),
    "pypi": ("pypi",),
    "pip": ("pypi",),
    "any": ("npm", "pypi"),
}


def _spec_names(spec: str) -> list[str]:
    """The package names a spec can install: as npm splits it, and as PEP 508 does."""
    npm_name, _ = _split_spec(spec)
    pep508_name = _PEP508_NAME_END_RE.split(spec.strip(), maxsplit=1)[0]
    return [name for name in dict.fromkeys((npm_name, pep508_name)) if name]


#: What follows ``npm:`` when it is a version or a range: ``1.2.3``, ``^1.2``, ``1.x``, ``*``.
_VERSION_LIKE_RE = re.compile(
    r"[\^~<>=*].*|[vV]?[0-9]+(?:\.(?:[0-9]+|[xX*]))*(?:[-+].*)?", re.ASCII
)

#: The characters JavaScript's ``\\s`` and ``String.prototype.trim`` read as space, which npm
#: drops around a version and semver's loose mode allows before it (1.2.0).
_JS_SPACE = (
    "\t\n\v\f\r \u00a0\u1680\u2000\u2001\u2002\u2003\u2004\u2005\u2006\u2007\u2008"
    "\u2009\u200a\u2028\u2029\u202f\u205f\u3000\ufeff"
)

#: semver's MAX_LENGTH: npm reads a longer spec as a tag, never a version (1.2.0).
_MAX_PIN_LENGTH = 256

#: The main version of an npm pin as semver's loose mode reads it (1.2.0): any run of ``v``,
#: ``=`` and JavaScript space, then three numbers. Each run is taken whole: nothing after it
#: can start with what it reads, so this never backtracks.
_PIN_HEAD = re.compile("[v=" + _JS_SPACE + "]*([0-9]+)\\.([0-9]+)\\.([0-9]+)")

#: What follows the main version: a prerelease, then a build. Loose mode's identifier
#: (``\d+`` or ``\d*[A-Za-z-][0-9A-Za-z-]*``) is any run of ``[0-9A-Za-z-]``, so each part is
#: one run between separators the class excludes: linear.
_PIN_ID = "[0-9A-Za-z-]+"
_PIN_TAIL = re.compile(f"(?:({_PIN_ID}(?:\\.{_PIN_ID})*))?(?:\\+{_PIN_ID}(?:\\.{_PIN_ID})*)?")

#: JavaScript's Number.MAX_SAFE_INTEGER: semver refuses a larger major, minor or patch, and
#: keeps a larger numeric prerelease identifier as written.
_MAX_SAFE_INTEGER = 2**53 - 1


def _exact_pin(spec: object) -> str | None:
    """The version an npm dependency spec pins exactly, as npm writes it, or None for a
    range, tag or anything else (1.2.0). ``=0.39.8``, ``v 0.39.8`` and ``00.39.8`` read as
    ``0.39.8``, ``0.39.8-01`` as ``0.39.8-1``, ``1.2.34.5`` as ``1.2.3-4.5``; build metadata
    is dropped, since npm installs the version it decorates and OSV lists versions without it.

    Semver's loose regex backtracks: its patch digits may also start a prerelease with no
    ``-`` before it, and a lone ``-`` is a prerelease. Run as one regex that costs quadratic
    time on a spec that fails, so the tries it makes are made here in its order, each a linear
    match: the whole patch with the ``-`` read as the separator, then as part of the
    prerelease, then the patch less its last digit. A shorter patch reads the same as that
    last try (the digits it gives up join the first identifier), so none is needed."""
    if not isinstance(spec, str):
        return None
    text = spec.strip(_JS_SPACE)
    if len(text) > _MAX_PIN_LENGTH:
        return None  # npm reads it as a tag
    head = _PIN_HEAD.match(text)
    if head is None:
        return None
    major, minor, patch = head.group(1, 2, 3)
    rest = text[head.end() :]
    tries: list[tuple[str, str, bool]] = []
    if rest.startswith("-"):
        tries.append((patch, rest[1:], True))  # a "-" that is read must have a prerelease
    tries.append((patch, rest, False))
    if len(patch) > 1:
        tries.append((patch[:-1], patch[-1] + rest, False))
    for main_patch, tail, needs_prerelease in tries:
        found = _PIN_TAIL.fullmatch(tail)
        if found is not None and (found.group(1) is not None or not needs_prerelease):
            return _pin_version((major, minor, main_patch), found.group(1))
    return None


def _pin_version(main: tuple[str, str, str], prerelease: str | None) -> str | None:
    """A pin's version as npm writes it: numbers without leading zeros, none past
    ``_MAX_SAFE_INTEGER``, and a numeric prerelease identifier as a number below it."""
    numbers = [int(part) for part in main]  # at most 256 digits: far under int()'s limit
    if any(number > _MAX_SAFE_INTEGER for number in numbers):
        return None
    version = ".".join(str(number) for number in numbers)
    if prerelease:
        version += "-" + ".".join(
            str(int(part)) if part.isdigit() and int(part) < _MAX_SAFE_INTEGER else part
            for part in prerelease.split(".")
        )
    return version


def _registry_tarball(spec: str) -> tuple[str, str | None] | None:
    """``(package, version)`` a registry tarball URL installs (1.2.0), the version None when
    its file name does not spell one; None when ``spec`` is no such URL. Read as a URL
    parser reads a special scheme (any run of ``/`` and ``\\`` after ``https:``), on
    ``_NPM_TARBALL_HOSTS``, with the path matched as
    :meth:`OIDCPublishWindowGuard._inspect_tarball_url` matches it; the version is read only
    from a file name the registry serves, ``<basename>-<version>.tgz``."""
    text = spec.strip()
    scheme, colon, rest = text.partition(":")
    if not colon or scheme.lower() not in ("http", "https"):
        return None
    # A URL parser reads any run of / and \ after a special scheme as the one "//"
    # (https:registry.npmjs.org/..., https:\\registry.npmjs.org\..., https:///...).
    authority = rest.lstrip("/\\")  # never a backslash inside an f-string: 3.11 refuses it
    text = f"{scheme}://{authority}"
    try:
        parts = urlsplit(text.replace("\\", "/"))
        host = (parts.hostname or "").rstrip(".")
    except ValueError:
        return None
    if host not in _NPM_TARBALL_HOSTS:
        return None
    match = _NPM_TARBALL_PATH_RE.match(unquote(_normalised_path(parts.path)))
    if match is None:
        return None
    pkg = match.group("pkg")
    tail = match.group("tail")
    basename = pkg.rsplit("/", 1)[-1]
    version = None
    if tail.lower().startswith(f"{basename.lower()}-") and tail.lower().endswith(".tgz"):
        version = _exact_pin(tail[len(basename) + 1 : -4])
    return pkg, version


def _loggable(text: str) -> str:
    """``text`` safe to log and to show (1.2.0): a manifest is the publisher's, and a lone
    surrogate in a dependency name made a strict UTF-8 log stream raise."""
    return text.encode("utf-8", "backslashreplace").decode("utf-8")


#: The most dependency pins one call asks the malware lookup about (1.2.0); the rest are
#: an unknown malware status.
_MAX_DEPENDENCY_MALWARE_ASKS = 64

#: How long the shipped OSV lookup gets for all of a call's pins (1.2.0): what has no answer
#: by then is an unknown status, so a hanging OSV cannot hold an install past ``airlock
#: serve``'s 5 s decision deadline. A lookup of your own is asked without one.
_DEPENDENCY_MALWARE_SECONDS = 2.5

#: The same budget once the lookup has failed for a package the call names (1.2.0): the
#: pins are still asked, so a listed one still wins, but a hanging OSV, which already took
#: its 3 s request timeout for that package, keeps the call inside the 5 s deadline.
_DEPENDENCY_MALWARE_SECONDS_AFTER_FAILURE = 1.0

#: How many of those asks the shipped OSV lookup answers at once (1.2.0). Asked one after
#: another, esbuild's 26 platform pins took 15 s on 2026-12-14, past ``airlock serve``'s 5 s
#: decision deadline; a lookup of your own is asked one pin at a time.
_DEPENDENCY_MALWARE_WORKERS = 16


#: Seconds before the pool tries again to start a worker after a start failed (1.2.0).
_START_RETRY_SECONDS = 30.0


def _threads_unavailable(error: BaseException) -> None:
    logger.warning(
        "oidc_publish_window_dependency_malware_threads_unavailable",
        error=type(error).__name__,
    )


def _start_worker(target: Callable[[], None]) -> None:
    """Start one daemon worker (1.2.0); a test replaces it to make starting one fail."""
    threading.Thread(target=target, name="airlock-dependency-malware", daemon=True).start()


class _PinAsk:
    """One pin's ask of the shipped OSV lookup, run on the shared workers (1.2.0)."""

    __slots__ = ("answer", "ask", "context", "deadline", "done", "key", "owner")

    def __init__(
        self,
        key: tuple[int, str, str],
        ask: Callable[[], tuple[str, ...] | None],
        context: contextvars.Context,
        deadline: float,
        owner: object,
    ) -> None:
        self.key = key
        self.owner = owner  # the call whose context the ask runs in
        self.ask = ask
        self.context = context
        self.deadline = deadline
        self.done = threading.Event()
        self.answer: tuple[str, ...] | None = None


class _PinAsks:
    """The process's workers for pinned-dependency asks (1.2.0).

    Daemon threads, so a one-shot door (``airlock check``, an in-process ``airlock hook``)
    exits at once whatever OSV is doing; never more than ``workers`` of them, so a hanging
    OSV cannot pile threads up call after call; one request per pin in flight, so a second
    caller waits on the first one's answer; and an ask every caller has stopped waiting for
    is dropped unasked, so a backlog never outlives its deadlines.
    """

    def __init__(self, workers: int) -> None:
        self._workers = workers
        self._started = 0
        self._start_failed = -_START_RETRY_SECONDS  # monotonic time of the last failed start
        self._lock = threading.Lock()
        self._queue: queue.SimpleQueue[_PinAsk] = queue.SimpleQueue()
        self._in_flight: dict[tuple[int, str, str], _PinAsk] = {}

    def submit(
        self,
        key: tuple[int, str, str],
        ask: Callable[[], tuple[str, ...] | None],
        deadline: float,
        owner: object,
        *,
        join: bool = True,
    ) -> _PinAsk | None:
        """The ask for ``key``: with ``join``, the one in flight if there is one, else a new
        one queued in a copy of the caller's context (the network airgap is a context
        variable). None when no worker runs and none could be started."""
        with self._lock:
            if join:
                pending = self._in_flight.get(key)
                if pending is not None:
                    pending.deadline = max(pending.deadline, deadline)
                    return pending
            self._grow()
            if self._started == 0:
                return None
            pending = _PinAsk(key, ask, contextvars.copy_context(), deadline, owner)
            # Queued and recorded together, so no interruption leaves a key in flight that
            # no worker will ever answer.
            self._queue.put(pending)
            if join:
                self._in_flight[key] = pending
        return pending

    def _grow(self) -> None:
        """Start one more worker, up to ``workers``; after a failure, not again for
        ``_START_RETRY_SECONDS`` (each failure is logged). Called holding the lock."""
        if self._started >= self._workers:
            return
        if time.monotonic() - self._start_failed < _START_RETRY_SECONDS:
            return
        try:
            _start_worker(self._work)
        except RuntimeError as error:  # no thread could start
            self._start_failed = time.monotonic()
            _threads_unavailable(error)
        else:
            self._started += 1

    def _work(self) -> None:
        try:
            while True:
                self._answer(self._queue.get())
        finally:  # never reached while the loop runs; if it is, a later submit starts one
            with self._lock:
                self._started -= 1

    def _answer(self, pending: _PinAsk) -> None:
        answer: tuple[str, ...] | None = None
        try:
            with self._lock:
                # Decided under the lock a joiner takes: a caller who joins after this
                # finds no entry and queues a fresh ask, never one about to be dropped.
                live = time.monotonic() < pending.deadline
                if not live and self._in_flight.get(pending.key) is pending:
                    del self._in_flight[pending.key]
            if live:
                answer = pending.context.run(pending.ask)
        except BaseException as error:  # noqa: BLE001 - a worker outlives any one ask
            # SystemExit or a cancellation from a lookup would end the thread and leave
            # the pool with none: the ask is an unknown status, the worker carries on.
            logger.warning(
                "oidc_publish_window_dependency_malware_ask_failed",
                error=type(error).__name__,
            )
        finally:
            with self._lock:
                if self._in_flight.get(pending.key) is pending:
                    del self._in_flight[pending.key]
            pending.answer = answer
            pending.done.set()


_PIN_ASKS = _PinAsks(_DEPENDENCY_MALWARE_WORKERS)


def _fresh_pin_asks() -> None:
    """A forked child has none of its parent's threads, and maybe a lock one held: it
    starts with an empty pool (1.2.0)."""
    global _PIN_ASKS
    _PIN_ASKS = _PinAsks(_DEPENDENCY_MALWARE_WORKERS)


if hasattr(os, "register_at_fork"):  # POSIX
    os.register_at_fork(after_in_child=_fresh_pin_asks)


def _version_targets(name: str, version: str) -> list[tuple[str, str | None]]:
    """Every package and version a ``version`` field can install, beside package ``name``.

    Yarn and pnpm write a registry version as ``npm:1.2.3``, and an alias in the version
    field as ``npm:@scope/real@1.2.3``, which installs ``@scope/real``. Until 0.10.28 both
    were compared as written, and matched nothing; until 0.10.36 an alias with no version
    (``npm:@scope/real``, ``npm:real``) was read as a version of ``name``. npm reads a bare
    ``npm:real`` as the package and Yarn as a dist-tag of ``name``, so both are returned.
    A version of None is the one the registry installs by default.
    """
    text = version.strip()
    if not text.lower().startswith("npm:"):
        return [(name, text)]
    target = text[4:].strip()
    if "@" in target[1:]:
        aliased, aliased_version = _split_spec(target)
        return [(aliased, aliased_version or None)]
    if target.startswith("@"):
        return [(target, None)]
    if not target or _VERSION_LIKE_RE.fullmatch(target):
        return [(name, target)]
    return [(name, target), (target, None)]


def _normalised_path(path: str) -> str:
    """A URL path with its dot segments resolved and empty segments dropped.

    Node's ``new URL()`` resolves ``.`` and ``..`` (and their percent-encoded spellings)
    before the registry sees the path, so ``/@tanstack/x/../history/-/...`` fetches
    ``@tanstack/history``. Empty segments are dropped as well, which can only refuse more.
    The shared resolver (``.._url_paths``) is called with ``strip_path_params`` off: npm
    has no servlet path parameters, so its behaviour is unchanged.
    """
    return normalize_url_path(path)


#: The arguments read as a command (0.10.37): a shell line, or one argv as a list.
_COMMAND_FIELDS: tuple[str, ...] = ("command", "cmd", "argv")
#: A ``command`` that is one program, so an ``args`` list beside it is its argv.
_BARE_PROGRAM_RE = re.compile(r"[^\s;&|<>()$`'\"\\]+")


def _is_str_list(value: object) -> TypeGuard[list[str] | tuple[str, ...]]:
    return isinstance(value, (list, tuple)) and all(isinstance(item, str) for item in value)


def _texts(value: object) -> list[str] | None:
    """A field as a list of strings, or ``None`` when its shape cannot be read.

    ``None`` is an absent field; a string is one value; UTF-8 ``bytes`` are decoded; a
    list, tuple, set or frozenset is read item by item, each a string or UTF-8 bytes.
    """
    if value is None:
        return []
    items = list(value) if isinstance(value, (list, tuple, set, frozenset)) else [value]
    out: list[str] = []
    for item in items:
        if isinstance(item, (bytes, bytearray)):
            try:
                item = bytes(item).decode("utf-8")
            except UnicodeDecodeError:
                return None
        if not isinstance(item, str):
            return None
        out.append(item)
    return out


@dataclass(frozen=True)
class _AgeQuery:
    """One spec's release-age question: ``(kind, normalised name, exact version)`` per
    registry it may come from, the spec as asked, and how a refusal names it."""

    lookups: tuple[tuple[str, str, str | None], ...]
    requested: str
    label: str
    #: Versions the spec gives that are neither exact nor the default (a range such as
    #: ``^1.2`` or ``>=1``, a dist-tag such as ``beta``): what they install is not known.
    inexact: tuple[str, ...] = ()


class _PinStatus(NamedTuple):
    """What the pinned-dependency check could not tell (1.2.0): pins with no answer, pins
    past the cap per parent, and parents whose manifest could not be read."""

    unknown: list[tuple[str, str | None]]
    unasked: dict[str, set[tuple[str, str]]]
    unread: list[str]


class _Resolved(NamedTuple):
    """A registry's answer for one lookup: the version it names (None when the lookup does
    not say) and when that version was published."""

    version: str | None
    published: datetime
    dependencies: tuple[tuple[str, str], ...] | None = None
    listed_sources: tuple[tuple[str, str, str], ...] | None = None


#: One call's registry answers by ``(kind, name, version)``: what the registry said, None
#: (it does not have it), or the error that it could not be read.
_Answers = dict[tuple[str, str, str | None], "_Resolved | None | ReleaseTimeUnavailableError"]


#: Spec prefixes that install from somewhere other than a registry: git, a path, a link.
_NON_REGISTRY_PREFIXES: tuple[str, ...] = (
    "git+",
    "git:",
    "github:",
    "gitlab:",
    "bitbucket:",
    "gist:",
    "file:",
    "link:",
    "workspace:",
    "portal:",
    "patch:",
    "http:",
    "https:",
)

_NPM_EXACT_VERSION_RE = re.compile(
    r"(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)"
    r"(?:-[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?",
    re.ASCII,
)
_PYPI_EXACT_VERSION_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._+!-]*", re.ASCII)


def _is_registry_spec(spec: str, embedded: str | None) -> bool:
    """Whether a package spec installs from a registry (not git, a path or a URL)."""
    text = spec.strip().lower()
    if "@npm:" in text:
        text = text.split("@npm:", 1)[1]
    elif text.startswith("npm:"):
        text = text[4:]
    if not text or text.startswith(_NON_REGISTRY_PREFIXES) or text[0] in "./~\\":
        return False
    if " @ " in text or "://" in text:
        return False  # a PEP 508 direct reference, or a URL
    if not text.startswith("@") and "/" in text.split("@", 1)[0]:
        return False  # npm's GitHub shorthand, user/repo
    version = (embedded or "").strip().lower()
    return not (version.startswith(_NON_REGISTRY_PREFIXES) or "/" in version)


#: Prefixes of a spec that installs from a git repository (npm-package-arg, pip's VCS URLs).
_GIT_PREFIXES: tuple[str, ...] = (
    "git+",
    "git:",
    "github:",
    "gitlab:",
    "bitbucket:",
    "gist:",
    "sourcehut:",
)
#: Hosts the git shorthands fetch from, as npm's hosted-git-info expands them.
_GIT_SHORTHAND_HOSTS: Mapping[str, str] = {
    "github:": "github.com",
    "gitlab:": "gitlab.com",
    "bitbucket:": "bitbucket.org",
    "gist:": "gist.github.com",
    "sourcehut:": "git.sr.ht",
}
#: Prefixes of a spec that names something on this machine: out of scope (0.19.0).
_LOCAL_PREFIXES: tuple[str, ...] = (
    "./",
    "../",
    ".\\",
    "..\\",
    "/",
    "\\",
    "~",
    "file:",
    "link:",
    "workspace:",
    "portal:",
    "patch:",
    "exec:",
    "git+file:",
)
#: A Windows drive (``C:\\x``, ``c:x``): npm-package-arg reads any one letter and a colon as
#: a file path, so a one-letter "scheme" is never a URL here.
_DRIVE_PATH_RE = re.compile(r"[A-Za-z]:")
#: Two separators first (``\\\\server\\share``, ``//server/share``) or a ``file:`` URL with a
#: host: a network share, which a local-path reader fetches over the network (0.19.0).
_NETWORK_SHARE_RE = re.compile(r"(?:[\\/]{2}|file:(?:[\\/]{2}))(?P<host>[^\\/?#]*)", re.IGNORECASE)
#: A URL scheme (two characters at least: one letter is a drive) at the start of a spec.
_SCHEME_RE = re.compile(r"(?P<scheme>[A-Za-z][A-Za-z0-9+.-]+):")
#: Schemes of a spec that installs from a registry: npm aliases and pnpm catalogs.
_REGISTRY_SCHEMES = frozenset({"npm", "catalog"})
#: Schemes that fetch from version control: ``ssh``, ``*+ssh`` and pip's ``hg+`` / ``svn+``
#: / ``bzr+`` (``git+`` and the hosted shorthands are ``_GIT_PREFIXES``).
_VCS_SCHEME_RE = re.compile(r"(?:git|hg|svn|bzr)(?:\+.*)?|ssh|.+\+ssh")
#: How many ``npm:`` / ``name@`` hops a spec may take before it is refused as unreadable.
_SOURCE_DEPTH = 8
#: A file name npm or pip installs from as a local archive.
_ARCHIVE_NAME_RE = re.compile(r"[^/\\:@\s]+\.(?:tgz|tar\.gz|tar|whl|zip)", re.IGNORECASE)
#: npm's GitHub shorthand, ``user/repo`` or ``user/repo#ref``.
_GITHUB_SHORTHAND_RE = re.compile(r"[A-Za-z0-9][\w.-]*/[\w.-]+(?:#\S*)?")
#: scp-style git (``git@github.com:user/repo.git``).
_SCP_GIT_RE = re.compile(r"[\w.~-]+@(?P<host>[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+):(?!//)")
#: The name before ``@`` in ``name@target`` (npm) or ``name [extras] @ target`` (PEP 508).
# Linear: the two runs of space around an absent extras list cannot meet (1.2.0).
_SOURCE_NAME_RE = re.compile(r"\s*(?P<name>@?[\w.~-]+(?:/[\w.~-]+)?)\s*(?:\[[^\]]*\]\s*)?")
#: The user information and query of a URL in a spec, withheld from every message. The
#: user information runs to the last ``@`` before the path, as every URL parser reads it.
_USERINFO_RE = re.compile(r"(?<=://)[^/?#\s]*@")
#: The user of an scp-style git spec (``token@github.com:user/repo``), withheld too.
_SCP_USER_RE = re.compile(r"(?<![\w.~-])[\w.~-]+@(?=[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+:(?!//))")
_QUERY_RE = re.compile(r"\?[^#\s]*")
_SHOWN_CHARS = 200


@dataclass(frozen=True)
class _Source:
    """Where a spec installs from when it is not a package registry (0.19.0)."""

    what: str  # "a URL", "a git repository" or "a PEP 508 direct reference"
    host: str  # lowercased; "" when it cannot be read the way every client reads it
    shown: str  # the spec with user information and query withheld
    name: str | None = None  # the package name before ``@``, when the spec has one


def _shown(text: str) -> str:
    """A spec as a message may quote it: user information and the query withheld, cut."""
    shown = _USERINFO_RE.sub("***@", text.strip())
    shown = _QUERY_RE.sub("?***", _SCP_USER_RE.sub("***@", shown))
    return shown if len(shown) <= _SHOWN_CHARS else shown[: _SHOWN_CHARS - 3] + "..."


def _url_host(url: str) -> str:
    """The host of a URL in a spec, lowercased; "" when clients could read it differently.

    Node's ``new URL()`` reads ``\\`` in an http(s) URL as ``/`` and Python does not, so
    ``https://evil.test\\@allowed.test/`` names two hosts. An authority holding ``\\``,
    ``%5c``, whitespace or a control character is unreadable, and never on an allowlist.
    """
    text = url.strip()
    if any(ord(char) < 0x21 or ord(char) == 0x7F for char in text):
        return ""
    rest = text.split(":", 1)[1] if ":" in text else ""
    if not rest.startswith("//"):
        return ""
    authority = re.split(r"[/?#]", rest[2:], maxsplit=1)[0]
    if "\\" in authority or "%5c" in authority.lower():
        return ""
    try:
        host = urlsplit(text).hostname or ""
    except ValueError:
        return ""
    return host.rstrip(".").lower()


def _is_local(text: str) -> bool:
    lowered = text.lower()
    return (
        text in (".", "..")
        or lowered.startswith(_LOCAL_PREFIXES)
        or bool(_DRIVE_PATH_RE.match(text))
        or bool(_ARCHIVE_NAME_RE.fullmatch(text))
    )


def _source_of(text: str, *, pypi: bool = False, _depth: int = 0) -> _Source | None:
    """Where a package spec, a ``version`` field or a dependency spec installs from, when
    that is not a package registry: a URL off the npm registry, a git or other version-control
    repository, a network share, or (pip) a PEP 508 direct reference. None for a registry spec
    (a name, a version, a range, a tag, an ``npm:`` alias to one, a registry tarball URL) and
    for a local path (``./``, ``../``, ``~``, ``file:`` and the like), which installs nothing
    from the network. Any other ``scheme:`` is a source, its host unread unless written
    ``scheme://host``. ``pypi`` reads ``a/b`` as pip does, a directory, not npm's GitHub
    shorthand. A spec more than ``_SOURCE_DEPTH`` aliases deep is a source on no host.
    """
    spec = text.strip()
    if _depth > _SOURCE_DEPTH:
        return _Source("a spec nested too deep to read", "", _shown(spec))
    lowered = spec.lower()
    if lowered.startswith("npm:"):  # an npm alias installs what follows it
        return _source_of(spec[4:], _depth=_depth + 1)
    share = _NETWORK_SHARE_RE.match(spec)
    if share is not None and share.group("host").lower() not in ("", "localhost"):
        return _Source("a network share", share.group("host").rstrip(".").lower(), _shown(spec))
    if not spec or _is_local(spec):
        return None
    if lowered.startswith(_GIT_PREFIXES):
        shorthand = next(
            (h for p, h in _GIT_SHORTHAND_HOSTS.items() if lowered.startswith(p)), None
        )
        return _Source("a git repository", shorthand or _git_host(spec), _shown(spec))
    if lowered.startswith(("http://", "https://")):
        host = _url_host(spec)
        return None if host in _NPM_REGISTRY_HOSTS else _Source("a URL", host, _shown(spec))
    scp = _SCP_GIT_RE.match(spec)
    if scp is not None:
        return _Source("a git repository", scp.group("host").lower(), _shown(spec))
    at = spec.find("@", 1)
    if at > 0:
        named = _SOURCE_NAME_RE.fullmatch(spec[:at])
        if named is not None:
            found = _source_of(spec[at + 1 :], pypi=pypi, _depth=_depth + 1)
            if found is None:
                return None
            direct = pypi or spec[:at] != spec[:at].rstrip() or "[" in spec[:at]
            what = "a PEP 508 direct reference" if direct else found.what
            return _Source(what, found.host, _shown(spec), named.group("name"))
    scheme = _SCHEME_RE.match(spec)
    if scheme is not None:
        name = scheme.group("scheme").lower()
        if name in _REGISTRY_SCHEMES:
            return None
        if name == "jsr":
            return _Source("another package registry", "npm.jsr.io", _shown(spec))
        what = "a version-control repository" if _VCS_SCHEME_RE.fullmatch(name) else "a URL"
        return _Source(what, _url_host(spec), _shown(spec))
    if not pypi and _GITHUB_SHORTHAND_RE.fullmatch(spec):
        return _Source("a git repository", "github.com", _shown(spec))
    return None


def _git_host(spec: str) -> str:
    """The host a ``git+...`` / ``git://`` spec fetches from; "" when it cannot be read."""
    url = spec[4:] if spec.lower().startswith("git+") else spec
    scp = re.match(r"(?:ssh://)?[\w.~-]+@(?P<host>[A-Za-z0-9.-]+):(?!\d+/)", url)
    if scp is not None and "://" not in url[: scp.start("host")]:
        return scp.group("host").lower()
    return _url_host(url)


#: npm version fields that install the registry's default version (the ``latest`` tag).
_NPM_DEFAULT_VERSIONS = frozenset({"latest", "*", "x", "X", ""})


def _npm_default(version: str) -> bool:
    """Whether an npm version field installs the default version, as no version does."""
    return version.strip() in _NPM_DEFAULT_VERSIONS


def _pypi_specifier(spec: str, name: str) -> str | None:
    """The version specifier a PEP 508 requirement gives after its name and extras
    (``>=1.0``, ``~=2.1``), or None for none; a direct reference (``@ url``) is not one."""
    rest = spec.strip()[len(name) :]
    rest = re.sub(r"^\s*\[[^\]]*\]", "", rest).split(";", 1)[0].strip()
    if not rest or rest.startswith("@"):
        return None
    return rest


def _exact_npm_version(version: str) -> str | None:
    """``version`` when it names one npm release; None for a range or a dist-tag."""
    text = version.strip().lstrip("=").lstrip("vV")
    return text if _NPM_EXACT_VERSION_RE.fullmatch(text) else None


def _exact_pypi_version(version: str) -> str | None:
    """``version`` when it names one PyPI release; None for a wildcard or anything else."""
    text = version.strip()
    return text if _PYPI_EXACT_VERSION_RE.fullmatch(text) and "*" not in text else None


def _dependency_pairs(value: object) -> tuple[tuple[str, str], ...] | None:
    """A release's dependencies as ``(name, spec)`` pairs, or None (unread) for any other
    shape a lookup of the caller's own could hand back."""
    if not isinstance(value, tuple):
        return None
    for pair in value:
        if not (
            isinstance(pair, tuple)
            and len(pair) == 2
            and isinstance(pair[0], str)
            and isinstance(pair[1], str)
        ):
            return None
    return value


def source_host_entry(host: object) -> str:
    """One ``allowed_source_hosts`` entry as the guard compares it: a host name, lowercased,
    a trailing dot dropped (0.19.0).

    Raises:
        TypeError: ``host`` is not a str.
        ValueError: it is empty or holds a port, path, user information, wildcard,
            percent-escape or whitespace.
    """
    if not isinstance(host, str):
        raise TypeError(f"allowed_source_hosts members must be str; got {host!r}")
    folded = host.strip().rstrip(".").lower()
    if (
        not folded
        or any(char in folded for char in "/@\\:*?#[]%")
        or any(char.isspace() for char in folded)
    ):
        raise ValueError(f"allowed_source_hosts members must be host names; got {host!r}")
    return folded


def _listed_triples(value: object) -> tuple[tuple[str, str, str], ...] | None:
    """A release's ``listed_sources`` as ``(version, name, spec)`` triples, or None (unread)
    for any other shape a lookup of the caller's own could hand back."""
    if not isinstance(value, tuple):
        return None
    for triple in value:
        if not (
            isinstance(triple, tuple)
            and len(triple) == 3
            and all(isinstance(part, str) for part in triple)
        ):
            return None
    return value


#: How much of a lookup's reason a refusal or note shows: a custom lookup writes its own.
_REASON_CHARS = 120


#: A reason a refusal or note may quote besides the shipped phrases: an exception's class
#: name (``URLError``, ``TimeoutError``), never free text a custom lookup wrote.
_CLASS_NAME_REASON = re.compile(r"[A-Z][A-Za-z0-9]{0,60}(?:Error|Exception|Timeout)")


def _unread_reason(error: ReleaseTimeUnavailableError) -> str:
    """Why a registry answer could not be read, as a refusal, note or log shows it (1.1.0):
    ``release_age.DOCUMENT_TOO_LARGE``, the shipped ``"not a datetime"``, or an exception's
    class name. Any other reason a custom lookup wrote (a URL, a token, a server's text) is
    replaced by the error's own class name."""
    reason = getattr(error, "reason", None)
    if reason in (DOCUMENT_TOO_LARGE, "not a datetime") or (
        isinstance(reason, str) and _CLASS_NAME_REASON.fullmatch(reason)
    ):
        return str(reason)[:_REASON_CHARS]
    return type(error).__name__


def _reasons_shown(reasons: dict[str, str]) -> str:
    """`` (reason)`` for one registry, `` (npm: reason; pypi: reason)`` for two."""
    if not reasons:
        return ""
    if len(reasons) == 1:
        return f" ({next(iter(reasons.values()))})"
    return " (" + "; ".join(f"{kind}: {why}" for kind, why in sorted(reasons.items())) + ")"


def _unread_note(unread: list[str]) -> str | None:
    """The note for the manifests the dependency check could not read, if any."""
    if not unread:
        return None
    return f"dependency check unavailable for {'; '.join(dict.fromkeys(unread))}"


def _with_note(decision: OIDCPublishWindowDecision, note: str | None) -> OIDCPublishWindowDecision:
    if note is None or note in decision.notes:
        return decision
    return replace(decision, notes=(*decision.notes, note))


def _age_label(kind: str, name: str, version: str | None) -> str:
    if version is None:
        return f"{name} (the version the registry installs by default)"
    return f"{name}=={version}" if kind == "pypi" else f"{name}@{version}"


def _span(span: timedelta, *, compact: bool = False) -> str:
    """``4 d 0 h``; with ``compact``, ``7 d`` or ``12 h`` when that is all of it."""
    total = int(span.total_seconds())
    days, rest = divmod(total, 86_400)
    hours = rest // 3_600
    if compact and rest == 0:
        return f"{days} d"
    if compact and days == 0 and rest % 3_600 == 0:
        return f"{hours} h"
    return f"{days} d {hours} h"


def _is_str_tuple(value: object, length: int) -> bool:
    return (
        isinstance(value, tuple)
        and len(value) == length
        and all(isinstance(part, str) for part in value)
    )


def _warn_dependency_malware_off(reads_some: bool) -> None:
    """Log, once per process, that the pinned-dependency malware check is off or partial
    (1.2.0): the guard's release_time_lookup is no ``RegistryLookup``. With no release()
    it reads no manifest; with one of its own, a manifest it carries is read, but one it
    could not read and a registry error are not reported."""
    global _dependency_malware_off_warned
    if _dependency_malware_off_warned:
        return
    _dependency_malware_off_warned = True
    logger.warning(
        "oidc_publish_window_dependency_malware_check_off",
        reason=(
            "the release_time_lookup is not registry_release_time_lookup(): the manifests it "
            "carries are read, but one it could not read is not reported"
            if reads_some
            else "the guard has no release_time_lookup whose release() carries an npm manifest"
        ),
        hint=(
            "the pinned dependencies are read from the packument registry_release_time_lookup() "
            "fetches; pass one, or check_dependencies_for_malware=False to say so"
        ),
    )


def _warn_release_age_off(installs_from: str | None) -> None:
    """Log, once per process, that a guard for a registry install has no release-age check.

    The preset turns the check on by default (0.10.37); a guard built by hand keeps the
    constructor's default, off, so it says so instead of failing open in silence.
    """
    global _release_age_off_warned
    if _release_age_off_warned:
        return
    _release_age_off_warned = True
    from ..policy_presets import DEFAULT_MIN_RELEASE_AGE_HOURS

    logger.warning(
        "oidc_publish_window_release_age_off",
        installs_from=installs_from,
        detail=(
            "this guard has no min_release_age, so a release no list names yet is admitted "
            "however new it is; npm_oidc_publish_window_guard_defaults() turns the check on at "
            f"DEFAULT_MIN_RELEASE_AGE_HOURS ({DEFAULT_MIN_RELEASE_AGE_HOURS} h), or pass "
            "min_release_age with a release_time_lookup"
        ),
    )


def _utc_now() -> datetime:
    """The time the snapshot-age check reads for a guard built with no ``clock``: a module
    function, so a test suite can pin it."""
    return datetime.now(UTC)


def _warn_if_snapshot_stale(as_of: str, now: datetime, why: str) -> None:
    """Log, once per process, that the malware snapshot dated ``as_of`` is more than
    :data:`MALWARE_SNAPSHOT_MAX_AGE_DAYS` old (or its date cannot be read) while ``why``
    (0.21.0).

    Since 0.19.0 the OSV lookup covers releases published after the snapshot, but only
    while it is on and reachable; until then nothing said how old the snapshot was.
    """
    global _snapshot_stale_warned
    if _snapshot_stale_warned:
        return
    try:
        today = (now if now.tzinfo is not None else now.replace(tzinfo=UTC)).astimezone(UTC).date()
    except Exception:  # noqa: BLE001 - a clock it cannot read (a tzinfo that raises, an overflow)
        today = datetime.now(UTC).date()
    age: int | None
    try:
        age = (today - date.fromisoformat(as_of)).days
    except Exception:  # noqa: BLE001 - a date it cannot read: said as unreadable, never raised
        age = None
    if age is not None and age < 0:
        age = None  # a snapshot dated after today: its date cannot be right, so say so
    if age is not None and age <= MALWARE_SNAPSHOT_MAX_AGE_DAYS:
        return
    _snapshot_stale_warned = True
    dated = f"{age} days old" if age is not None else "of a date that cannot be read"
    # A log line never changes a decision: a closed stdout or a surrogate in a hand-given
    # date must not make building the guard raise (its other log lines are unchanged).
    with contextlib.suppress(Exception):
        _log_stale_snapshot(as_of, age, why, dated)


def _log_stale_snapshot(as_of: str, age: int | None, why: str, dated: str) -> None:
    logger.warning(
        "oidc_publish_window_malware_snapshot_stale",
        snapshot_as_of=as_of,
        age_days=age,
        max_age_days=MALWARE_SNAPSHOT_MAX_AGE_DAYS,
        reason=why,
        detail=(
            f"the malware snapshot this guard's lists come from is dated {as_of} ({dated}) "
            f"and {why}, so a release published after that date is on no malware list here"
        ),
        hint=(
            "upgrade agent-airlock for a newer snapshot (in a source checkout, "
            "scripts/refresh_malware_blast.py writes one), or turn the live lookup on: "
            "npm_oidc_publish_window_guard_defaults(malware_lookup='osv') builds it beside the "
            "registry lookup it builds, and a guard takes malware_lookup=osv_malware_lookup()"
        ),
    )


class OIDCPublishWindowVerdict(str, enum.Enum):
    """Stable reason codes for :class:`OIDCPublishWindowDecision`."""

    ALLOW = "allow"
    DENY_BLAST_LIST_PAIR = "deny_blast_list_pair"
    DENY_BLAST_LIST_TARBALL_URL = "deny_blast_list_tarball_url"
    # A scoped npm name whose basename a listed MCP malware package carries under another
    # scope (0.10.36, GHSA-m5xq-h2p4-962g).
    DENY_RESCOPED_MALWARE_NAME = "deny_rescoped_malware_name"
    # A registry version younger than ``min_release_age``, or one whose publish time the
    # lookup could not tell (0.10.36, GHSA-h82f-cjm4-g22r).
    DENY_RELEASE_TOO_NEW = "deny_release_too_new"
    DENY_RELEASE_AGE_UNKNOWN = "deny_release_age_unknown"
    # The version a spec resolves to is listed as malware by ``malware_lookup`` (0.19.0,
    # MAL-2026-21078), or, under ``unknown_malware_status="deny"``, its status is unknown.
    DENY_KNOWN_MALICIOUS_VERSION = "deny_known_malicious_version"
    DENY_MALWARE_STATUS_UNKNOWN = "deny_malware_status_unknown"
    # The version a spec resolves to has a published advisory at or above
    # ``vulnerable_min_severity``, under ``vulnerable_versions="deny"`` (0.19.3,
    # CVE-2026-95858, GHSA-xv5j-cwgj-22r4).
    DENY_KNOWN_VULNERABLE_VERSION = "deny_known_vulnerable_version"
    # A spec that installs from a URL off the npm registry, a git repository or a PEP 508
    # direct reference, on a host ``allowed_source_hosts`` does not name (0.19.0,
    # MAL-2026-21564's tarball URL).
    DENY_NON_REGISTRY_SOURCE = "deny_non_registry_source"
    # The npm manifest of the version a spec resolves to names such a dependency
    # (0.19.0, MAL-2026-21623, MAL-2026-21564, MAL-2026-21130); or, under
    # ``unknown_release_age="deny"``, the manifest could not be read.
    DENY_NON_REGISTRY_DEPENDENCY = "deny_non_registry_dependency"
    # A dependency the resolved npm manifest pins to an exact version is listed as malware
    # (1.2.0, MAL-2026-21803: a platform binary npm installs through optionalDependencies).
    DENY_KNOWN_MALICIOUS_DEPENDENCY = "deny_known_malicious_dependency"
    # Arguments the guard cannot read: not a mapping, or a package / version / url that
    # is not text or a list of text (0.10.28).
    DENY_UNINSPECTABLE = "deny_uninspectable"


@dataclass(frozen=True)
class OIDCPublishWindowDecision:
    """Outcome of a single :meth:`OIDCPublishWindowGuard.evaluate` call.

    Mirrors the field shape of :class:`AllowlistVerdict`,
    :class:`OutcomesRubricDecision`, and :class:`FilterEvalRCEDecision`
    — both expose ``allowed: bool`` so an integrator can chain guards
    on a single short-circuit predicate.

    Attributes:
        allowed: True iff no blast-list pattern matched.
        verdict: A stable :class:`OIDCPublishWindowVerdict` value.
        detail: Free-form human-readable explanation.
        matched_ecosystem: ``npm`` / ``pypi`` / ``None``.
        matched_package: Package name from the matched entry, or
            ``None`` when ``allowed=True``.
        matched_version: Version from the matched entry, or ``None``
            when no version was extracted.
        notes: What an allow could not check (0.19.0): ``"malware lookup unavailable
            ...; snapshot as of <date>"`` when the malware lookup could not answer and
            ``unknown_malware_status`` is ``"allow"``; since 0.19.3 also each published
            advisory under ``vulnerable_versions="warn"``, each advisory with no
            severity, and ``"advisory lookup unavailable for <name>@<version>"``. Also
            appended to ``detail``.
    """

    allowed: bool
    verdict: OIDCPublishWindowVerdict
    detail: str
    matched_ecosystem: str | None
    matched_package: str | None
    matched_version: str | None
    notes: tuple[str, ...] = ()


def load_blast_list_from_2026_05_11() -> frozenset[tuple[str, str, str]]:
    """Load the blast list of the 2026-05-11 TanStack incident as a frozenset.

    The data is the current dated snapshot (:data:`_FIXTURE_RESOURCE_NAME`), copied
    from GHSA-g7cv-rxg3-hmpx; the name keeps the incident date.

    Uses :func:`importlib.resources.files` so the fixture path is
    correct whether the package is installed editable or via wheel.

    Returns:
        Frozenset of ``(ecosystem, name, version)`` tuples.

    Raises:
        FileNotFoundError: Fixture missing (broken install).
        ValueError: Fixture present but malformed.
    """
    raw = (files(_FIXTURE_PACKAGE) / _FIXTURE_RESOURCE_NAME).read_text(encoding="utf-8")
    payload = json.loads(raw)
    entries_raw = payload.get("entries")
    if not isinstance(entries_raw, list):
        raise ValueError(f"fixture {_FIXTURE_RESOURCE_NAME} malformed: 'entries' must be a list")
    out: set[tuple[str, str, str]] = set()
    for row in entries_raw:
        if not isinstance(row, dict):
            raise ValueError(
                f"fixture {_FIXTURE_RESOURCE_NAME} malformed: each entry must be a dict"
            )
        out.add((str(row["ecosystem"]), str(row["name"]), str(row["version"])))
    return frozenset(out)


class _Vulnerable(NamedTuple):
    """A resolved version with advisories at or above the floor (0.19.3)."""

    query: _AgeQuery
    kind: str
    name: str
    resolved: str
    asked: str | None
    advisories: tuple[Advisory, ...]


def _resolution(query: _AgeQuery, resolved: str, asked: str | None) -> str:
    """How a refused version was arrived at, when the call did not name it exactly."""
    if asked is not None:
        return ""
    if query.inexact:
        return (
            f"; {query.requested!r} names a range or tag, and {resolved} is the "
            "registry's default version"
        )
    return f"; {query.requested!r} names no exact version and the registry installs {resolved}"


def _advisory_text(advisories: Sequence[Advisory]) -> str:
    """``advisory GHSA-x (CVE-y, CRITICAL, fixed in 1.2.3)``, or ``advisories A (...), B (...)``."""
    parts = []
    for advisory in advisories:
        known = (
            [*advisory.aliases, advisory.severity]
            if advisory.severity in SEVERITY_ORDER
            else [*advisory.aliases]
        )
        fixed = f"fixed in {advisory.fixed}" if advisory.fixed else "no fixed version listed"
        parts.append(f"{advisory.id} ({', '.join([*known, fixed])})")
    word = "advisory" if len(parts) == 1 else "advisories"
    return f"{word} {', '.join(parts)}"


def _readable_advisory(item: object) -> Advisory | None:
    """An advisory record as the check reads it: an :class:`Advisory` whose id, aliases and
    fixed version are text and whose severity is ranked whatever its case (anything else
    ``UNKNOWN``), or None for a record it cannot read (0.19.3). A custom lookup's record is
    never trusted to be well formed."""
    if not isinstance(item, Advisory):
        return None
    aliases = item.aliases
    if (
        not isinstance(item.id, str)
        or not item.id
        or not isinstance(aliases, tuple | list)
        or not all(isinstance(alias, str) for alias in aliases)
        or not isinstance(item.fixed, str)
    ):
        return None
    return Advisory(
        id=item.id,
        aliases=tuple(alias for alias in aliases if alias),
        severity=severity_level(item.severity),
        fixed=item.fixed,
    )


def _note_once(notes: list[str], note: str) -> None:
    if note not in notes:
        notes.append(note)


def _allow_entry(entry: str) -> tuple[str, str | None]:
    """A ``vulnerable_allow`` entry as ``(name, version)``: ``name`` (version None),
    ``name@version`` or ``@scope/name@version`` (the ``@`` that starts a scope is not a
    separator), and ``name==version``. A separator with nothing after it gives ``""``."""
    text = entry.strip()
    if "==" in text:
        name, _, version = text.partition("==")
        return name.strip(), version.strip()
    at = text.rfind("@")
    if at > 0:
        return text[:at].strip(), text[at + 1 :].strip()
    return text, None


class OIDCPublishWindowGuard:
    """Fail-closed gate on package+version pairs from the 2026-05-11 blast list.

    Default: empty blast list → allow-all. Operators must explicitly
    enrol pairs they want denied (or call the factory which loads the
    curated 2026-05-11 fixture).

    Args:
        blast_list: Frozenset of ``(ecosystem, name, version)`` tuples
            the gate denies. Empty (default) allows everything — the
            factory in :mod:`agent_airlock.policy_presets` is the
            recommended entrypoint that loads the curated fixture.
        blocked_packages: Frozenset of ``(ecosystem, name)`` tuples whose every version is
            denied, and a request naming no version too (malware advisories that call every
            release malicious). Empty by default, which leaves the guard as it was.
        advisories: ``(ecosystem, name)`` to the advisory id a deny message names, as
            :class:`~agent_airlock.mcp_spec.malware_advisory_feed.MalwareBlastList` keeps it.
        installs_from: The registry the guarded tool installs from: ``"npm"``, ``"pypi"``
            or ``"any"``. Required with ``blocked_packages``. A bare name (``{"package":
            "x", "version": "1.0"}``) says nothing about its ecosystem, and npm malware
            squats real PyPI names (``pydantic`` and ``typing-extensions`` among them), so
            only the operator can say which list a bare name is checked against. A spec whose
            syntax names an ecosystem (``x==1.0`` is PyPI, ``@scope/x`` or ``x@1.0`` npm, a
            tarball URL npm) is read there whatever this says. Pairs are not affected.
        rescoped_names: Lowercased npm basename to ``(listed full name, advisory ids)``,
            as :func:`~agent_airlock.mcp_spec.malware_advisory_feed.rescoped_name_index`
            builds it (v0.10.36). A scoped npm name the pair and whole-package lookups did
            not match, whose basename is here and which is neither listed itself nor on
            ``rescope_allow``, is refused at every version
            (``DENY_RESCOPED_MALWARE_NAME``). Empty by default.
        rescope_allow: Full npm names (``@yourco/md-doc-mcp``) never refused by the
            rescoped-name check: a legitimate package that shares a listed basename.
        min_release_age: Refuse a registry version published less than this long before the
            call (``DENY_RELEASE_TOO_NEW``), as pnpm's ``minimumReleaseAge``, npm's
            ``--before`` and uv's ``exclude-newer`` do (v0.10.36, GHSA-h82f-cjm4-g22r). Off
            (None) by default here; ``npm_oidc_publish_window_guard_defaults`` turns it on at
            168 hours since 0.10.37, and a guard given ``installs_from`` without it logs
            ``oidc_publish_window_release_age_off`` once per process. Checked after every
            list, so a listed release reports its own verdict; a git, path or non-registry
            URL spec is not looked up. Every version a call carries is judged, the one in
            ``package`` and each in ``version``. A spec with no exact version (none, a range,
            a dist-tag) is judged by the version the registry installs by default.
        release_time_lookup: When a version was published
            (:data:`~agent_airlock.mcp_spec.release_age.ReleaseTimeLookup`);
            :func:`~agent_airlock.mcp_spec.release_age.registry_release_time_lookup` asks
            the registries. Required with ``min_release_age``.
        unknown_release_age: ``"deny"`` (the default) refuses a version no registry asked
            has, or that one of them could not be read for, unless another already says it is
            too new (``DENY_RELEASE_AGE_UNKNOWN``); ``"allow"`` lets it through.
        release_age_allow: Full package names the release-age check skips: your own
            package published today. The malware lookup does not skip them.
        malware_lookup: Asked whether the exact version each registry spec resolves to is
            known malware (:data:`~agent_airlock.mcp_spec.malware_lookup.MalwareLookup`;
            :func:`~agent_airlock.mcp_spec.malware_lookup.osv_malware_lookup` asks OSV),
            0.19.0. A spec with no exact version is resolved through
            ``release_time_lookup``'s ``release()`` (what
            :func:`~agent_airlock.mcp_spec.release_age.registry_release_time_lookup`
            returns), the same answer the release-age check reads; the resolved version is
            checked against the blast list first, then the lookup. A hit is
            ``DENY_KNOWN_MALICIOUS_VERSION``, before any age verdict. None by default; the
            preset wires OSV whenever it wires the registry lookup.
        unknown_malware_status: ``"allow"`` (the default) lets a version through whose status
            the lookup could not tell, and notes it in the decision with
            ``malware_snapshot_as_of``; ``"deny"`` refuses it
            (``DENY_MALWARE_STATUS_UNKNOWN``).
        check_dependencies_for_malware: True (the default) also checks each dependency the
            resolved npm manifest pins to an exact version against the lists and
            ``malware_lookup`` (1.2.0): a hit is ``DENY_KNOWN_MALICIOUS_DEPENDENCY``. It runs
            only with a ``malware_lookup`` and a ``release_time_lookup`` whose answer carries
            the manifest (a :class:`~agent_airlock.mcp_spec.release_age.RegistryLookup`).
        malware_snapshot_as_of: The date of the snapshot the lists came from, named in that
            note (the preset passes the feed's ``as_of``). Since 0.21.0, when that date is
            more than :data:`MALWARE_SNAPSHOT_MAX_AGE_DAYS` (30) days before today (UTC, the
            module's own clock, never ``clock``) and the guard has no ``malware_lookup``
            (checked when it is built) or the lookup could not answer (checked then), the
            guard logs ``oidc_publish_window_malware_snapshot_stale`` once per process, with
            the date and how to refresh or turn the lookup on.
        advisory_lookup: Asked which published advisories that are not malware list the
            exact version each registry spec resolves to
            (:data:`~agent_airlock.mcp_spec.malware_lookup.AdvisoryLookup`;
            :func:`~agent_airlock.mcp_spec.malware_lookup.osv_advisory_lookup` reads OSV, and
            with ``sharing=`` the malware lookup's own answers), 0.19.3. Required unless
            ``vulnerable_versions`` is ``"off"``.
        vulnerable_versions: ``"warn"`` admits a version with an advisory at or above
            ``vulnerable_min_severity`` and notes each one; ``"deny"`` refuses it
            (``DENY_KNOWN_VULNERABLE_VERSION``); ``"off"`` asks nothing. Left out, it is
            ``"warn"`` when ``advisory_lookup`` is given and ``"off"`` when it is not, as a
            ``malware_lookup`` alone turns its own check on. Checked after the malware
            answer, so a malware hit is what a refusal reports. An advisory with no severity,
            a lookup that cannot answer or answers records it cannot read, and a version that
            cannot be resolved are noted and never refuse.
        vulnerable_min_severity: The lowest severity that counts: ``"LOW"``, ``"MODERATE"``,
            ``"HIGH"`` (the default) or ``"CRITICAL"``.
        vulnerable_allow: Advisories accepted: a package name (every version) or
            ``name@version`` (that version), read in both registries as
            ``release_age_allow`` is.
        clock: The current time, aware; ``datetime.now(timezone.utc)`` by default. Tests
            pin it. The release-age check reads it.

    Raises:
        TypeError: ``blast_list`` or ``blocked_packages`` is not a frozenset, an entry is
            not a tuple of strings of the right length, ``advisories`` is not a mapping
            from ``(ecosystem, name)`` to a string, ``rescoped_names`` is not a mapping
            from a string to a 2-tuple of strings, ``rescope_allow`` or
            ``release_age_allow`` is not a frozenset of strings, ``min_release_age`` is not
            a ``timedelta``, ``release_time_lookup``, ``malware_lookup``,
            ``advisory_lookup`` or ``clock`` is not callable, ``malware_snapshot_as_of`` is
            not a string, or ``vulnerable_allow`` is not a frozenset of strings.
        ValueError: ``blocked_packages`` is given without ``installs_from``,
            ``installs_from`` is not one of its values, ``min_release_age`` is negative or
            set without ``release_time_lookup``, ``unknown_release_age`` or
            ``unknown_malware_status`` is neither ``"allow"`` nor ``"deny"``,
            ``vulnerable_versions`` is not ``"off"``, ``"warn"`` or ``"deny"``, is on with no
            ``advisory_lookup`` or is ``"off"`` with an ``advisory_lookup``, a
            ``vulnerable_min_severity`` other than ``"HIGH"`` or a ``vulnerable_allow`` is
            given while the check is off (each would do nothing), ``vulnerable_min_severity``
            is not a severity, or a ``vulnerable_allow`` entry names no package or an empty
            version.
    """

    # The malware-lookup settings' defaults (0.19.0); an instance sets them only when given.
    _malware_lookup: MalwareLookup | None = None
    _unknown_malware_status: str = "allow"
    _malware_snapshot_as_of: str | None = None
    # The non-registry checks' defaults (0.19.0); likewise set only when given.
    _refuse_non_registry_sources: bool = False
    _refuse_non_registry_dependencies: bool = False
    _allowed_source_hosts: frozenset[str] = frozenset()
    # The pinned-dependency malware check (1.2.0): on wherever ``malware_lookup`` is set and
    # the registry answer carries a manifest; set on the instance only when turned off.
    _check_dependencies_for_malware: bool = True
    # The advisory check's defaults (0.19.3); likewise set only when given.
    _advisory_lookup: AdvisoryLookup | None = None
    _vulnerable_versions: str = "off"
    _vulnerable_min_severity: str = "HIGH"
    _vulnerable_allow: frozenset[tuple[str, str, str | None]] = frozenset()

    def __init__(
        self,
        *,
        blast_list: frozenset[tuple[str, str, str]] = frozenset(),
        blocked_packages: frozenset[tuple[str, str]] = frozenset(),
        advisories: Mapping[tuple[str, str], str] | None = None,
        installs_from: str | None = None,
        rescoped_names: Mapping[str, tuple[str, str]] | None = None,
        rescope_allow: frozenset[str] = frozenset(),
        min_release_age: timedelta | None = None,
        release_time_lookup: ReleaseTimeLookup | None = None,
        unknown_release_age: Literal["allow", "deny"] = "deny",
        release_age_allow: frozenset[str] = frozenset(),
        malware_lookup: MalwareLookup | None = None,
        unknown_malware_status: Literal["allow", "deny"] = "allow",
        malware_snapshot_as_of: str | None = None,
        refuse_non_registry_sources: bool = False,
        refuse_non_registry_dependencies: bool = False,
        allowed_source_hosts: frozenset[str] = frozenset(),
        check_dependencies_for_malware: bool = True,
        advisory_lookup: AdvisoryLookup | None = None,
        vulnerable_versions: Literal["off", "warn", "deny"] | None = None,
        vulnerable_min_severity: Literal["LOW", "MODERATE", "HIGH", "CRITICAL"] = "HIGH",
        vulnerable_allow: frozenset[str] = frozenset(),
        clock: Callable[[], datetime] | None = None,
    ) -> None:
        if not isinstance(blast_list, frozenset):
            raise TypeError(
                f"blast_list must be a frozenset[tuple[str,str,str]]; "
                f"got {type(blast_list).__name__}"
            )
        for entry in blast_list:
            if (
                not isinstance(entry, tuple)
                or len(entry) != 3
                or not all(isinstance(part, str) for part in entry)
            ):
                raise TypeError(
                    "blast_list entries must be 3-tuples of str (ecosystem, name, version); "
                    f"got {entry!r}"
                )
        self._blast_list = blast_list
        # Index normalised (ecosystem-kind, name) → normalised version → the entry as
        # listed, so every spelling of a pair finds the entry and reports it verbatim.
        self._index: dict[tuple[str, str], dict[str, tuple[str, str, str]]] = {}
        for ecosystem, name, version in blast_list:
            kind = "pypi" if ecosystem.strip().lower() == "pypi" else "npm"
            key = (kind, _normalise_name(kind, name))
            self._index.setdefault(key, {})[_normalise_version(version)] = (
                ecosystem,
                name,
                version,
            )
        if not isinstance(blocked_packages, frozenset):
            raise TypeError(
                "blocked_packages must be a frozenset[tuple[str,str]]; "
                f"got {type(blocked_packages).__name__}"
            )
        # (kind, normalised name) -> the entry as listed.
        self._blocked: dict[tuple[str, str], tuple[str, str]] = {}
        for package in blocked_packages:
            if not _is_str_tuple(package, 2):
                raise TypeError(
                    f"blocked_packages entries must be 2-tuples of str (ecosystem, name); "
                    f"got {package!r}"
                )
            kind = _kind(package[0])
            self._blocked[(kind, _normalise_name(kind, package[1]))] = package
        if advisories is not None and not isinstance(advisories, Mapping):
            raise TypeError(f"advisories must be a mapping; got {type(advisories).__name__}")
        if installs_from is not None and (
            not isinstance(installs_from, str) or installs_from.lower() not in _INSTALLS_FROM
        ):
            raise ValueError(f"installs_from must be 'npm', 'pypi' or 'any'; got {installs_from!r}")
        if blocked_packages and installs_from is None:
            raise ValueError(
                "blocked_packages needs installs_from: 'npm', 'pypi' or 'any'. A bare package "
                "name does not say which registry it is for, and npm malware squats real PyPI "
                "names, so the guard cannot choose for you"
            )
        self._bare_kinds = _INSTALLS_FROM[installs_from.lower()] if installs_from else ()
        self._advisories: dict[tuple[str, str], str] = {}
        for key, advisory in (advisories or {}).items():
            if not _is_str_tuple(key, 2) or not isinstance(advisory, str):
                raise TypeError(
                    "advisories must map (ecosystem, name) 2-tuples of str to a str; "
                    f"got {key!r}: {advisory!r}"
                )
            kind = _kind(key[0])
            self._advisories[(kind, _normalise_name(kind, key[1]))] = advisory
        if rescoped_names is not None and not isinstance(rescoped_names, Mapping):
            raise TypeError(
                f"rescoped_names must be a mapping; got {type(rescoped_names).__name__}"
            )
        self._rescoped: dict[str, tuple[str, str]] = {}
        for basename, listed in (rescoped_names or {}).items():
            if not isinstance(basename, str) or not _is_str_tuple(listed, 2):
                raise TypeError(
                    "rescoped_names must map a basename str to a (full name, advisory ids) "
                    f"2-tuple of str; got {basename!r}: {listed!r}"
                )
            self._rescoped[basename.strip().lower()] = listed
        if not isinstance(rescope_allow, frozenset):
            raise TypeError(
                f"rescope_allow must be a frozenset[str]; got {type(rescope_allow).__name__}"
            )
        for allowed in rescope_allow:
            if not isinstance(allowed, str):
                raise TypeError(f"rescope_allow members must be str; got {allowed!r}")
        self._rescope_allow = frozenset(_normalise_name("npm", name) for name in rescope_allow)
        self._init_release_age(
            min_release_age, release_time_lookup, unknown_release_age, release_age_allow, clock
        )
        self._init_malware_lookup(malware_lookup, unknown_malware_status, malware_snapshot_as_of)
        if not isinstance(check_dependencies_for_malware, bool):
            raise TypeError(
                "check_dependencies_for_malware must be a bool; "
                f"got {type(check_dependencies_for_malware).__name__}"
            )
        if not check_dependencies_for_malware:
            # Set only away from the class default, so a guard built without it keeps the
            # settings digest it had before 1.2.0.
            self._check_dependencies_for_malware = False
        elif self._malware_lookup is not None and not isinstance(
            self._release_time_lookup, RegistryLookup
        ):
            # No release() reads no manifest; a release() of your own may carry one, but
            # only the shipped lookup says when it could not read it.
            _warn_dependency_malware_off(
                callable(getattr(self._release_time_lookup, "release", None))
            )
        self._init_sources(
            refuse_non_registry_sources, refuse_non_registry_dependencies, allowed_source_hosts
        )
        self._init_advisories(
            advisory_lookup, vulnerable_versions, vulnerable_min_severity, vulnerable_allow
        )
        if self._bare_kinds and self._min_release_age is None:
            _warn_release_age_off(installs_from)

    def _init_release_age(
        self,
        min_release_age: object,
        release_time_lookup: object,
        unknown_release_age: object,
        release_age_allow: object,
        clock: object,
    ) -> None:
        """Check and store the release-age keywords (0.10.36)."""
        if min_release_age is not None:
            if not isinstance(min_release_age, timedelta):
                raise TypeError(
                    "min_release_age must be a datetime.timedelta; "
                    f"got {type(min_release_age).__name__}"
                )
            if min_release_age < timedelta(0):
                raise ValueError(f"min_release_age cannot be negative; got {min_release_age}")
            if release_time_lookup is None:
                raise ValueError(
                    "min_release_age needs release_time_lookup, which says when a version was "
                    "published: registry_release_time_lookup() asks the npm registry and PyPI"
                )
        if release_time_lookup is not None and not callable(release_time_lookup):
            raise TypeError(
                f"release_time_lookup must be callable; got {type(release_time_lookup).__name__}"
            )
        if not isinstance(unknown_release_age, str):
            raise TypeError(
                "unknown_release_age must be 'allow' or 'deny'; "
                f"got {type(unknown_release_age).__name__}"
            )
        if unknown_release_age not in ("allow", "deny"):
            raise ValueError(
                f"unknown_release_age must be 'allow' or 'deny'; got {unknown_release_age!r}"
            )
        if not isinstance(release_age_allow, frozenset):
            raise TypeError(
                "release_age_allow must be a frozenset[str]; "
                f"got {type(release_age_allow).__name__}"
            )
        for allowed in release_age_allow:
            if not isinstance(allowed, str):
                raise TypeError(f"release_age_allow members must be str; got {allowed!r}")
        if clock is not None and not callable(clock):
            raise TypeError(f"clock must be callable; got {type(clock).__name__}")
        self._min_release_age: timedelta | None = min_release_age
        self._release_time_lookup = release_time_lookup
        self._unknown_release_age = unknown_release_age
        self._release_age_allow = frozenset(
            (kind, _normalise_name(kind, name))
            for name in release_age_allow
            for kind in ("npm", "pypi")
        )
        self._clock = clock

    def _init_malware_lookup(
        self, malware_lookup: object, unknown_malware_status: object, as_of: object
    ) -> None:
        """Check and store the malware-lookup keywords (0.19.0)."""
        if malware_lookup is not None and not callable(malware_lookup):
            raise TypeError(f"malware_lookup must be callable; got {type(malware_lookup).__name__}")
        if not isinstance(unknown_malware_status, str):
            raise TypeError(
                "unknown_malware_status must be 'allow' or 'deny'; "
                f"got {type(unknown_malware_status).__name__}"
            )
        if unknown_malware_status not in ("allow", "deny"):
            raise ValueError(
                f"unknown_malware_status must be 'allow' or 'deny'; got {unknown_malware_status!r}"
            )
        if as_of is not None and not isinstance(as_of, str):
            raise TypeError(f"malware_snapshot_as_of must be a str; got {type(as_of).__name__}")
        # Set only away from the class defaults, so a guard built without them keeps the
        # settings digest it had before 0.19.0.
        if malware_lookup is not None:
            self._malware_lookup = malware_lookup
        if unknown_malware_status != "allow":
            self._unknown_malware_status = unknown_malware_status
        if as_of is not None:
            self._malware_snapshot_as_of = as_of
            if malware_lookup is None:
                self._note_stale_snapshot("the guard has no live malware lookup")

    def _note_stale_snapshot(self, why: str) -> None:
        """Say once per process that the snapshot ``malware_snapshot_as_of`` names is old
        (0.21.0). It reads :func:`_utc_now`, never the guard's ``clock``: a clock that
        answers differently each call (or once) would then give the release-age check
        another time, and a warning must not change a decision."""
        as_of = self._malware_snapshot_as_of
        if as_of is None or _snapshot_stale_warned:
            return
        try:
            now = _utc_now()
        except Exception:  # noqa: BLE001 - a patched clock that fails: the real time
            now = datetime.now(UTC)
        _warn_if_snapshot_stale(as_of, now, why)

    def _init_sources(self, sources: object, dependencies: object, hosts: object) -> None:
        """Check and store the non-registry keywords (0.19.0)."""
        for flag, value in (
            ("refuse_non_registry_sources", sources),
            ("refuse_non_registry_dependencies", dependencies),
        ):
            if not isinstance(value, bool):
                raise TypeError(f"{flag} must be a bool; got {type(value).__name__}")
        if dependencies and self._release_time_lookup is None:
            raise ValueError(
                "refuse_non_registry_dependencies needs release_time_lookup: the dependencies "
                "are read from the registry's answer for the version a spec resolves to, which "
                "registry_release_time_lookup() returns"
            )
        if not isinstance(hosts, frozenset):
            raise TypeError(
                f"allowed_source_hosts must be a frozenset[str]; got {type(hosts).__name__}"
            )
        normalised = {source_host_entry(host) for host in hosts}
        if sources:
            self._refuse_non_registry_sources = True
        if dependencies:
            self._refuse_non_registry_dependencies = True
        if normalised:
            self._allowed_source_hosts = frozenset(normalised)

    def _init_advisories(self, lookup: object, mode: object, floor: object, allow: object) -> None:
        """Check and store the advisory keywords (0.19.3). A setting the check would never
        read is refused, not ignored."""
        if lookup is not None and not callable(lookup):
            raise TypeError(f"advisory_lookup must be callable; got {type(lookup).__name__}")
        if mode is None:
            mode = "off" if lookup is None else "warn"
        for label, value, choices in (
            ("vulnerable_versions", mode, ("off", "warn", "deny")),
            ("vulnerable_min_severity", floor, SEVERITY_ORDER),
        ):
            if not isinstance(value, str):
                raise TypeError(f"{label} must be one of {choices}; got {type(value).__name__}")
            if value not in choices:
                raise ValueError(f"{label} must be one of {choices}; got {value!r}")
        if mode != "off" and lookup is None:
            raise ValueError(
                f"vulnerable_versions={mode!r} needs advisory_lookup, which says which "
                "advisories list a version: osv_advisory_lookup() asks OSV"
            )
        if not isinstance(allow, frozenset):
            raise TypeError(
                f"vulnerable_allow must be a frozenset[str]; got {type(allow).__name__}"
            )
        accepted: set[tuple[str, str, str | None]] = set()
        for entry in allow:
            if not isinstance(entry, str):
                raise TypeError(f"vulnerable_allow members must be str; got {entry!r}")
            name, version = _allow_entry(entry)
            if not name:
                raise ValueError(f"vulnerable_allow entry names no package: {entry!r}")
            if version == "":
                raise ValueError(
                    f"vulnerable_allow entry names an empty version: {entry!r} (give the "
                    "version, or the name alone for every version)"
                )
            for kind in ("npm", "pypi"):
                normalised = _normalise_version(version) if version else None
                accepted.add((kind, _normalise_name(kind, name), normalised))
        if mode == "off":
            for label, given in (
                ("advisory_lookup", lookup is not None),
                ("vulnerable_min_severity", floor != "HIGH"),
                ("vulnerable_allow", bool(allow)),
            ):
                if given:
                    raise ValueError(
                        f"{label} is given but vulnerable_versions='off', so it would do "
                        "nothing: set vulnerable_versions to 'warn' or 'deny', or leave "
                        f"{label} out"
                    )
        # Set only away from the class defaults, so a guard built without them keeps the
        # settings digest it had before 0.19.3.
        if lookup is not None:
            self._advisory_lookup = lookup
        if mode != "off":
            self._vulnerable_versions = str(mode)
        if floor != "HIGH":
            self._vulnerable_min_severity = str(floor)
        if accepted:
            self._vulnerable_allow = frozenset(accepted)

    @property
    def _asks_advisories(self) -> bool:
        """Whether the advisory check runs (0.19.3)."""
        return self._advisory_lookup is not None and self._vulnerable_versions != "off"

    @property
    def _checks_releases(self) -> bool:
        """Whether specs are queued for the checks that read the registry's answer."""
        return (
            self._min_release_age is not None
            or self._malware_lookup is not None
            or self._refuse_non_registry_dependencies
            or self._asks_advisories
        )

    def evaluate(self, args: Mapping[str, Any] | None) -> OIDCPublishWindowDecision:
        """Decide whether the call args target a blast-list entry.

        Args:
            args: The tool call's argument dict. ``None`` is allowed
                (no args to inspect). ``package``, ``version`` and ``url``
                are each read as a string, UTF-8 bytes, or a list of them;
                ``package`` may carry its version (``name@1.2.3``,
                ``name==1.2.3``). ``version`` is read only beside a
                ``package``. Since 0.10.37 ``command``, ``cmd`` and ``argv``
                are read too (GHSA-pm3r-rxg9-cj5j, GHSA-v3pr-5www-qwjr): a
                string is a shell line, split and followed through its wrappers
                as :class:`~agent_airlock.shell_command_policy.ShellCommandPolicy`
                reads it, a list of strings one argv, and a bare ``command``
                beside an ``args`` list (an MCP server launch) the argv
                ``[command, *args]``. Each package an install in it names
                (:func:`~agent_airlock.mcp_spec.install_command.install_specs`:
                pip, uv, uvx, pipx, npm, npx, pnpm, yarn, bun) is judged as a
                ``package`` argument is, in the registry its installer names.
                A command with no install passes. Arguments that are not a
                mapping, a field of any other shape, a command the scanner
                cannot follow (a substitution, inline code) and an install it
                cannot read (``-r FILE``, a local path, packages from
                ``xargs``) are refused (``DENY_UNINSPECTABLE``).

        Returns:
            :class:`OIDCPublishWindowDecision`. Callers map
            ``allowed=False`` to a refusal at the Airlock decorator
            boundary.
        """
        if args is None:
            return self._allow("no args to inspect")
        if not isinstance(args, Mapping):
            return self._deny_uninspectable("args", f"a {type(args).__name__}, not a mapping")

        # 1) Direct package+version pair, in every spelling of the pair.
        packages = _texts(args.get("package"))
        if packages is None:
            return self._deny_uninspectable("package", self._shape(args.get("package")))
        versions = _texts(args.get("version")) if packages else []
        if versions is None:
            return self._deny_uninspectable("version", self._shape(args.get("version")))
        # Release-age queries, answered only after every list has been checked (0.10.36).
        aging: list[_AgeQuery] = []
        for spec in packages:
            decision = self._judge_spec(spec, versions, aging)
            if decision is not None:
                return decision

        # 1d) Package installs written as a command (0.10.37, GHSA-pm3r-rxg9-cj5j).
        decision = self._inspect_commands(args, aging)
        if decision is not None:
            return decision

        # 2) Registry tarball URL pointing at a blast-list pair.
        urls = _texts(args.get("url"))
        if urls is None:
            return self._deny_uninspectable("url", self._shape(args.get("url")))
        for url in urls:
            decision = self._inspect_tarball_url(url, aging)
            if decision is not None:
                return decision

        # 3) What each queued spec resolves to (0.19.0): the blast list and the malware
        #    lookup for that version, then its age (0.10.36, GHSA-h82f-cjm4-g22r). One
        #    registry answer per (registry, name, version) serves both.
        queries = list(dict.fromkeys(aging))
        answers: _Answers = {}
        notes: list[str] = []
        decision = self._malware_decision(queries, answers, notes)
        if decision is not None:
            return decision
        # 4) The dependencies the resolved npm manifest names (0.19.0, MAL-2026-21623): a
        #    hit refuses before the age check, so a young package reports its dependency.
        unread: list[str] = []
        decision = self._dependency_decision(queries, answers, unread)
        if decision is not None:
            return decision
        for query in queries:
            decision = self._release_age_decision(query, answers)
            if decision is not None:
                # An unread manifest is reported beside the refusal that came first.
                return _with_note(decision, _unread_note(unread))
        decision = self._dependency_unknown(unread, notes)
        if decision is not None:
            return decision

        return self._allow("no blast-list pattern matched", tuple(notes))

    def _judge_spec(
        self,
        spec: str,
        versions: list[str],
        aging: list[_AgeQuery],
        *,
        kinds: tuple[str, ...] | None = None,
        field_name: str = "package",
    ) -> OIDCPublishWindowDecision | None:
        """Judge one package spec against every list, queueing its release-age questions.

        ``kinds`` forces the registry a bare name is read in (an install command names it:
        ``pip install x`` is PyPI whatever ``installs_from`` says); None reads it as the
        spec's syntax names it, else ``installs_from``. ``field_name`` names the argument
        in a refusal.
        """
        # A package spec that is (or ends in) a registry tarball URL installs that
        # tarball: until 0.10.28 it was read as a name and matched nothing.
        remote = _spec_url(spec)
        if remote is not None:
            decision = self._inspect_tarball_url(remote, aging)
            if decision is not None:
                return decision
            return self._source_refusal([spec], kinds or _spec_kinds(spec), field_name)
        name, embedded = _split_spec(spec)
        candidates = ([embedded] if embedded else []) + versions
        dated = len(aging)  # queries before this spec's own
        from_registry = list(versions)
        for version in candidates:
            # A version written as a registry tarball URL installs that tarball (0.10.36).
            remote = _spec_url(version)
            if remote is not None:
                decision = self._inspect_tarball_url(remote, aging)
                if decision is not None:
                    return decision
                if len(aging) > dated:  # its own query, so not the package's default one
                    dated = len(aging)
                    from_registry.remove(version)
            for target, target_version in _version_targets(name, version):
                entry = self._lookup(target, target_version) if target_version else None
                if entry is not None:
                    return self._deny_pair(entry, spec, version, self._advisory_for(entry))
        # 1b) A package every version of which is malicious, whatever version is asked.
        requested = embedded or (versions[0] if versions else None)
        for candidate in _spec_names(spec):
            blocked = self._blocked_entry(candidate, kinds or _spec_kinds(spec) or self._bare_kinds)
            if blocked is not None:
                return self._deny_package(blocked, spec, requested, field_name)
        for version in versions:
            for target, _ in _version_targets(name, version):
                if target != name:
                    blocked = self._blocked_entry(target, ("npm",))
                    if blocked is not None:
                        return self._deny_package(blocked, spec, version, field_name)
        # 1c) A listed MCP malware package's basename under another scope (0.10.36).
        for target in dict.fromkeys(
            [name] + [t for version in versions for t, _ in _version_targets(name, version)]
        ):
            rescoped = self._rescoped_entry(target)
            if rescoped is not None:
                return self._deny_rescoped(target, rescoped, spec, requested, field_name)
        # 1e) A git, URL or direct-reference source, in the spec or a version (0.19.0).
        decision = self._source_refusal(
            [spec, *versions], kinds or _spec_kinds(spec) or self._bare_kinds, field_name
        )
        if decision is not None:
            return decision
        if self._checks_releases:
            tarballs_only = bool(versions) and not from_registry
            if embedded or not tarballs_only:
                aging.extend(self._age_queries(spec, name, embedded, from_registry, kinds))
        return None

    def _inspect_commands(
        self, args: Mapping[str, Any], aging: list[_AgeQuery]
    ) -> OIDCPublishWindowDecision | None:
        """Judge every package an install in ``command``, ``cmd`` or ``argv`` names.

        A string is a shell line, split and followed through its wrappers the way
        :class:`~agent_airlock.shell_command_policy.ShellCommandPolicy` reads it; a list of
        strings is one argv. A ``command`` that is a bare program beside an ``args`` list
        (an MCP server launch, ``{"command": "npx", "args": ["-y", "x"]}``) is read as
        ``[command, *args]``; (1.3.10) any other ``command`` beside one is read as a line and
        as ``[command, *args]`` (``C:\\Python312\\python.exe``, a path with a space), since a
        launch starts its program with no shell. Each spec takes the path a ``package``
        argument takes, read in the registry its installer names (``pip install x`` is
        PyPI): ``installs_from`` decides only what a bare ``package`` name means, so a guard
        set to ``"pypi"`` still judges ``npm i x``, as it judges ``{"package": "x@1.0"}``.
        """
        for field_name in _COMMAND_FIELDS:
            value = args.get(field_name)
            if value is None:
                continue
            launch = args.get("args") if field_name == "command" else None
            read = self._command_argvs(field_name, value, launch)
            if isinstance(read, OIDCPublishWindowDecision):
                return read
            for argv, fed in read:
                for install in install_specs(argv, fed=fed):
                    if install.uninspectable is not None:
                        return self._deny_uninspectable(
                            field_name,
                            "an install the guard cannot read "
                            f"({install.program}: {install.uninspectable})",
                        )
                    decision = self._judge_spec(
                        install.spec, [], aging, kinds=(install.kind,), field_name=field_name
                    )
                    if decision is not None:
                        return decision
        return None

    def _command_argvs(
        self, field_name: str, value: object, launch: object
    ) -> list[tuple[list[str], bool]] | OIDCPublishWindowDecision:
        """The innermost argvs a command field runs, or the refusal for one it cannot read."""
        from ..shell_command_policy import _innermost_argvs, _Unanalyzable

        if isinstance(value, (bytes, bytearray)):
            try:
                value = bytes(value).decode("utf-8")
            except UnicodeDecodeError:
                return self._deny_uninspectable(field_name, "bytes that are not UTF-8")
        command: str | list[str]
        launched: list[str] = []
        if isinstance(value, str):
            if not value.strip():
                return []
            command = value
            if _is_str_list(launch) and _BARE_PROGRAM_RE.fullmatch(value.strip()):
                command = [value.strip(), *launch]
            elif _is_str_list(launch):
                # (1.3.10) a launch starts its program with no shell: a path the line would
                # split or unescape (`C:\Python312\python.exe`) is read with its args too
                launched = [value.strip(), *launch]
        elif _is_str_list(value):
            command = list(value)
        else:
            return self._deny_uninspectable(field_name, self._shape(value))
        try:
            # strict (1.2.1): a further reading that fails is a line the guard cannot follow
            found = _innermost_argvs(command, strict=True)
            return found + (_innermost_argvs(launched, strict=True) if launched else [])
        except _Unanalyzable as why:
            return self._deny_uninspectable(
                field_name, f"a command the guard cannot follow ({why})"
            )

    def _lookup(self, name: str, version: str) -> tuple[str, str, str] | None:
        """The blast-list entry ``(name, version)`` spells, in either ecosystem, or None."""
        wanted = _normalise_version(version)
        for kind in ("npm", "pypi"):
            entry = self._index.get((kind, _normalise_name(kind, name)), {}).get(wanted)
            if entry is not None:
                return entry
        return None

    def _blocked_entry(self, name: str, kinds: tuple[str, ...]) -> tuple[str, str] | None:
        """The whole-package entry ``name`` spells in one of ``kinds``, or None."""
        for kind in kinds:
            entry = self._blocked.get((kind, _normalise_name(kind, name)))
            if entry is not None:
                return entry
        return None

    def _rescoped_entry(self, name: str) -> tuple[str, str] | None:
        """``(listed full name, advisory ids)`` when scoped npm ``name`` is a rescope, else None.

        A rescope is a scoped name whose basename ``rescoped_names`` carries, that is not on
        ``rescope_allow`` and is not itself listed (a listed name is judged by its pairs).
        """
        if not self._rescoped:
            return None
        full = _normalise_name("npm", name)
        scope, slash, base = full.partition("/")
        if not (scope.startswith("@") and len(scope) > 1 and slash and base):
            return None
        listed = self._rescoped.get(base)
        if listed is None or full in self._rescope_allow:
            return None
        if ("npm", full) in self._index or ("npm", full) in self._blocked:
            return None
        if _normalise_name("npm", listed[0]) == full:
            return None
        return listed

    def _deny_rescoped(
        self,
        name: str,
        listed: tuple[str, str],
        requested: str,
        version: str | None,
        what: str,
    ) -> OIDCPublishWindowDecision:
        """Refuse a rescoped MCP malware name at every version."""
        listed_name, advisory = listed
        logger.warning(
            "oidc_publish_window_rescoped_malware_name",
            package=name,
            listed_package=listed_name,
            requested=requested,
            requested_version=version,
            incident=advisory or "malware-blast-list",
        )
        cited = f", {advisory}" if advisory else ""
        return OIDCPublishWindowDecision(
            allowed=False,
            verdict=OIDCPublishWindowVerdict.DENY_RESCOPED_MALWARE_NAME,
            detail=(
                f"{name} shares the basename of {listed_name}{cited}: a listed MCP malware "
                f"package under another scope, refused at every version ({what} "
                f"{requested!r}). Put the full name on rescope_allow if it is yours"
            ),
            matched_ecosystem="npm",
            matched_package=listed_name,
            matched_version=None,
        )

    def _age_queries(
        self,
        spec: str,
        name: str,
        embedded: str | None,
        versions: list[str],
        kinds: tuple[str, ...] | None = None,
    ) -> list[_AgeQuery]:
        """What to look up for a spec's release age, one query per version it carries.

        Every version is judged, the embedded one and each in ``version``: which of them the
        tool installs is not the guard's to guess. Git, path and URL specs have none.
        """
        queries: list[_AgeQuery] = []
        if embedded and _is_registry_spec(spec, embedded):
            queries.extend(self._age_query(spec, name, embedded, kinds))
        if _is_registry_spec(name, None):
            for version in versions:
                queries.extend(self._age_query(spec, name, version, kinds))
        if not embedded and not versions and _is_registry_spec(spec, None):
            queries.extend(self._age_query(spec, name, None, kinds))
        return queries

    def _age_query(
        self, spec: str, name: str, version: str | None, kinds: tuple[str, ...] | None = None
    ) -> list[_AgeQuery]:
        """The query for one version of ``spec`` (None: the registry's default), or none."""
        kinds = kinds or _spec_kinds(spec) or self._bare_kinds or ("npm", "pypi")
        if version is not None and version.strip().lower().startswith("npm:"):
            kinds = ("npm",)
        lookups: list[tuple[str, str, str | None]] = []
        inexact: list[str] = []
        for kind in kinds:
            if kind == "npm":
                targets = _version_targets(name, version) if version else [(name, None)]
                for target, target_version in targets:
                    exact = _exact_npm_version(target_version) if target_version else None
                    lookups.append(("npm", _normalise_name("npm", target), exact))
                    if target_version and exact is None and not _npm_default(target_version):
                        inexact.append(target_version.strip())
            else:
                pypi_name = _PEP508_NAME_END_RE.split(spec.strip(), maxsplit=1)[0]
                exact = _exact_pypi_version(version) if version else None
                lookups.append(("pypi", _normalise_name("pypi", pypi_name), exact))
                specifier = version or _pypi_specifier(spec, pypi_name)
                if specifier and exact is None:
                    inexact.append(specifier)
        if not lookups or not all(found_name for _, found_name, _ in lookups):
            return []
        kind, first_name, first_version = lookups[0]
        return [
            _AgeQuery(
                tuple(lookups),
                spec,
                _age_label(kind, first_name, first_version),
                tuple(dict.fromkeys(inexact)),
            )
        ]

    def _resolve(
        self, kind: str, name: str, version: str | None, answers: _Answers
    ) -> _Resolved | None:
        """The registry's answer for one lookup, asked once per call; None when it does not
        have that package or version.

        Raises:
            ReleaseTimeUnavailableError: The lookup raised, or answered something else.
        """
        key = (kind, name, version)
        if key in answers:
            held = answers[key]
            if isinstance(held, ReleaseTimeUnavailableError):
                raise held
            return held
        try:
            found = self._ask_registry(kind, name, version)
        except ReleaseTimeUnavailableError as error:
            answers[key] = error
            raise
        answers[key] = found
        return found

    def _ask_registry(self, kind: str, name: str, version: str | None) -> _Resolved | None:
        """Ask ``release_time_lookup``: its ``release()`` when it has one (it names the version
        it resolved), else the lookup itself (a publish time only)."""
        lookup = self._release_time_lookup
        if lookup is None:
            return None
        release = getattr(lookup, "release", None)
        try:
            found = (
                release(kind, name, version) if callable(release) else lookup(kind, name, version)
            )
        except Exception as error:  # noqa: BLE001 - a lookup that fails is an unknown age
            reason = (
                _unread_reason(error)
                if isinstance(error, ReleaseTimeUnavailableError)
                else type(error).__name__
            )
            logger.warning(
                "oidc_publish_window_release_lookup_failed",
                ecosystem=kind,
                package=name,
                version=version,
                error=reason,
            )
            raise ReleaseTimeUnavailableError(kind, name, version, reason) from error
        if found is None:
            return None
        resolved: object = version
        dependencies: tuple[tuple[str, str], ...] | None = None
        listed: tuple[tuple[str, str, str], ...] | None = None
        if isinstance(found, RegistryRelease):
            release = found
            resolved, dependencies = release.version, _dependency_pairs(release.dependencies)
            listed = _listed_triples(release.listed_sources)
            found = release.published
        if not isinstance(found, datetime) or not isinstance(resolved, str | None):
            raise ReleaseTimeUnavailableError(kind, name, version, "not a datetime")
        if found.tzinfo is None:
            found = found.replace(tzinfo=UTC)
        return _Resolved(resolved or None, found.astimezone(UTC), dependencies, listed)

    def _now(self) -> datetime | None:
        now = self._clock() if self._clock is not None else datetime.now(UTC)
        if not isinstance(now, datetime):
            return None
        if now.tzinfo is None:
            now = now.replace(tzinfo=UTC)
        return now.astimezone(UTC)

    def _release_age_decision(
        self, query: _AgeQuery, answers: _Answers
    ) -> OIDCPublishWindowDecision | None:
        """Refuse a version younger than ``min_release_age``, or one whose age is unknown."""
        minimum = self._min_release_age
        if minimum is None:
            return None
        asked = [
            (kind, name, version)
            for kind, name, version in query.lookups
            if (kind, name) not in self._release_age_allow
        ]
        if not asked:
            return None
        found: list[tuple[datetime, str, str, str | None]] = []
        unread: list[str] = []
        reasons: dict[str, str] = {}
        for kind, name, version in asked:
            try:
                answer = self._resolve(kind, name, version, answers)
            except ReleaseTimeUnavailableError as error:
                unread.append(kind)
                reasons.setdefault(kind, _unread_reason(error))
                continue
            if answer is not None:
                found.append((answer.published, kind, name, version))
        now = self._now()
        required = _span(minimum, compact=True)
        # The youngest release any registry has. One that could not be read may be younger
        # still, so an old answer beside it settles nothing.
        youngest = max(found, key=lambda release: release[0]) if found else None
        if now is None or youngest is None or (unread and now - youngest[0] >= minimum):
            if self._unknown_release_age == "allow":
                return None
            return self._deny_age_unknown(
                query, required, unread, reasons, clock_failed=now is None
            )
        published, kind, name, version = youngest
        age = now - published
        if age >= minimum:
            return None
        label = _age_label(kind, name, version)
        stamp = published.strftime("%Y-%m-%dT%H:%M:%SZ")
        when = (
            f"{_span(age)} before this call"
            if age >= timedelta(0)
            else f"{_span(-age)} after this call's clock"
        )
        logger.warning(
            "oidc_publish_window_release_too_new",
            ecosystem=kind,
            package=name,
            version=version,
            published=stamp,
            requested=query.requested,
            min_release_age=required,
        )
        return OIDCPublishWindowDecision(
            allowed=False,
            verdict=OIDCPublishWindowVerdict.DENY_RELEASE_TOO_NEW,
            detail=f"{label} was published {stamp}, {when}; the policy requires {required}",
            matched_ecosystem=kind,
            matched_package=name,
            matched_version=version,
        )

    def _malware_decision(
        self, queries: list[_AgeQuery], answers: _Answers, notes: list[str]
    ) -> OIDCPublishWindowDecision | None:
        """Judge the version each query resolves to: the blast list, then ``malware_lookup``,
        then (0.19.3) ``advisory_lookup``.

        A malware hit refuses at once. A version whose status cannot be told (it could not be
        resolved, or the lookup failed) refuses under ``unknown_malware_status="deny"`` once
        every query has been asked, so a hit elsewhere is reported first; under ``"allow"``
        it adds a note to the decision. Published advisories are judged after every query has
        had its malware answer, before an unknown status, so a malware hit in any query wins.
        """
        asks_malware = self._malware_lookup is not None
        if not asks_malware and not self._asks_advisories:
            return None
        unknown: list[str] = []
        where: list[tuple[str, str | None]] = []  # (package, version) of each unknown
        vulnerable: list[_Vulnerable] = []
        unresolved: list[str] = []  # specs whose installed version could not be told
        lookup_answered = True  # whether the malware lookup answered for every package asked
        for query in queries:
            missing: list[str] = []  # registries that do not list the package
            for kind, name, version in query.lookups:
                before = len(unknown)
                resolved = version or self._resolved_version(kind, name, answers, unknown, missing)
                if len(unknown) > before:
                    where.append((name, None))
                if resolved is None:
                    unresolved.extend(unknown[before:])
                    continue
                entry = self._lookup(name, resolved)
                if entry is not None:
                    return self._deny_pair(
                        entry, query.requested, resolved, self._advisory_for(entry)
                    )
                if asks_malware:
                    ids = self._ask_malware(kind, name, resolved)
                    if ids is None:
                        lookup_answered = False
                        unknown.append(_age_label(kind, name, resolved))
                        where.append((name, resolved))
                    elif ids:
                        return self._deny_malicious(query, kind, name, resolved, ids, version)
                self._collect_advisories(query, kind, name, resolved, version, vulnerable, notes)
            if missing and len(missing) == len(query.lookups):
                # No registry asked lists it: an install fails, or the lookup could not tell.
                unknown.append(f"{query.label} (no registry asked lists it)")
                unresolved.append(unknown[-1])
                where.append((query.lookups[0][1], None))
            if query.inexact:
                # The default version was checked above; the one a range or tag installs
                # is the registry's to pick, so its status is not known (0.19.0).
                unknown.append(
                    f"{query.requested!r} ({', '.join(query.inexact)} names a range or tag, "
                    "so the version it installs is not known)"
                )
                unresolved.append(unknown[-1])
                where.append((query.lookups[0][1], None))
        # The dependencies those manifests pin (1.2.0, MAL-2026-21803): a listed one is a
        # malware hit, so it wins over an advisory and an unknown status, and a young parent
        # reports it before its age.
        pins = self._dependency_malware_hits(queries, answers, lookup_answered)
        if isinstance(pins, OIDCPublishWindowDecision):
            return pins
        decision = self._advisory_decision(vulnerable, notes)
        if decision is not None:
            return decision
        if self._asks_advisories and unresolved:
            # The advisory check reads one exact version; it never refuses what it could not
            # resolve, but says so (0.19.3).
            _note_once(
                notes, f"advisory lookup unavailable for {', '.join(dict.fromkeys(unresolved))}"
            )
        if not unknown or not asks_malware:
            return self._dependency_malware_unknown(pins, notes)
        self._note_stale_snapshot("the live malware lookup could not answer")
        as_of = self._malware_snapshot_as_of
        note = f"malware lookup unavailable for {', '.join(dict.fromkeys(unknown))}; " + (
            f"snapshot as of {as_of}" if as_of else "only the lists this guard was given apply"
        )
        logger.warning(
            "oidc_publish_window_malware_status_unknown",
            requested=[query.requested for query in queries],
            note=note,
            unknown_malware_status=self._unknown_malware_status,
        )
        if self._unknown_malware_status == "allow":
            notes.append(note)
            return self._dependency_malware_unknown(pins, notes)
        name, version = where[0]
        # What the pinned dependencies left untold goes with it (1.2.0).
        also = "".join(f"; {said}" for said in self._dependency_malware_said(pins))
        return OIDCPublishWindowDecision(
            allowed=False,
            verdict=OIDCPublishWindowVerdict.DENY_MALWARE_STATUS_UNKNOWN,
            detail=(
                f"{note}{also}, and the policy refuses a version whose malware status it "
                "cannot tell (unknown_malware_status='deny')"
            ),
            matched_ecosystem=None,
            matched_package=name,
            matched_version=version,
        )

    def _collect_advisories(
        self,
        query: _AgeQuery,
        kind: str,
        name: str,
        resolved: str,
        asked: str | None,
        vulnerable: list[_Vulnerable],
        notes: list[str],
    ) -> None:
        """Ask ``advisory_lookup`` about one resolved version (0.19.3): advisories at or above
        the floor go to ``vulnerable``; one with no severity, or no answer, to ``notes``."""
        if not self._asks_advisories:
            return
        accepted = self._vulnerable_allow
        if (kind, name, None) in accepted or (kind, name, _normalise_version(resolved)) in accepted:
            return
        label = _age_label(kind, name, resolved)
        found = self._ask_advisories(kind, name, resolved)
        if found is None:
            _note_once(notes, f"advisory lookup unavailable for {label}")
            return
        floor = SEVERITY_ORDER.index(self._vulnerable_min_severity)
        unrated = [advisory for advisory in found if advisory.severity not in SEVERITY_ORDER]
        counted = tuple(
            advisory
            for advisory in found
            if advisory.severity in SEVERITY_ORDER
            and SEVERITY_ORDER.index(advisory.severity) >= floor
        )
        if unrated:
            _note_once(
                notes,
                f"{label} has {_advisory_text(unrated)}, with no severity, so it does not count "
                f"against the {self._vulnerable_min_severity} floor",
            )
        if counted:
            vulnerable.append(_Vulnerable(query, kind, name, resolved, asked, counted))

    def _ask_advisories(self, kind: str, name: str, version: str) -> tuple[Advisory, ...] | None:
        """The advisories ``advisory_lookup`` gives for one version, or None if it cannot."""
        lookup = self._advisory_lookup
        if lookup is None:
            return None
        try:
            found: object = lookup(kind, name, version)
        except Exception as error:  # noqa: BLE001 - a lookup that fails is noted, not obeyed
            logger.warning(
                "oidc_publish_window_advisory_lookup_failed",
                ecosystem=kind,
                package=name,
                version=version,
                error=type(error).__name__,
            )
            return None
        if found is None:
            return None
        read = (
            [_readable_advisory(item) for item in found]
            if isinstance(found, tuple | list)
            else [None]
        )
        if any(item is None for item in read):
            logger.warning(
                "oidc_publish_window_advisory_lookup_failed",
                ecosystem=kind,
                package=name,
                version=version,
                error=f"answered a {type(found).__name__} holding a record it cannot read",
            )
            return None
        return tuple(item for item in read if item is not None)

    def _advisory_decision(
        self, vulnerable: list[_Vulnerable], notes: list[str]
    ) -> OIDCPublishWindowDecision | None:
        """Refuse the first version with counted advisories under ``"deny"``; note each one
        under ``"warn"`` (0.19.3)."""
        for found in vulnerable:
            label = _age_label(found.kind, found.name, found.resolved)
            text = f"{label} has {_advisory_text(found.advisories)}" + _resolution(
                found.query, found.resolved, found.asked
            )
            logger.warning(
                "oidc_publish_window_known_vulnerable_version",
                ecosystem=found.kind,
                package=found.name,
                version=found.resolved,
                advisories=[advisory.id for advisory in found.advisories],
                requested=found.query.requested,
                vulnerable_versions=self._vulnerable_versions,
            )
            if self._vulnerable_versions == "deny":
                return OIDCPublishWindowDecision(
                    allowed=False,
                    verdict=OIDCPublishWindowVerdict.DENY_KNOWN_VULNERABLE_VERSION,
                    detail=text,
                    matched_ecosystem=found.kind,
                    matched_package=found.name,
                    matched_version=found.resolved,
                )
            _note_once(notes, text)
        return None

    def _resolved_version(
        self, kind: str, name: str, answers: _Answers, unknown: list[str], missing: list[str]
    ) -> str | None:
        """The version the registry installs for a spec that names none, or None: noted in
        ``unknown`` when it could not be told, in ``missing`` when the registry does not
        list the package."""
        why: str | None = None
        if self._release_time_lookup is None:
            why = "no release_time_lookup to resolve the version"
        else:
            try:
                answer = self._resolve(kind, name, None, answers)
            except ReleaseTimeUnavailableError as error:
                why = f"the registry did not say which version it installs: {_unread_reason(error)}"
            else:
                if answer is None:
                    missing.append(kind)  # this registry does not list it
                    return None
                if answer.version is not None:
                    return answer.version
                why = "the release_time_lookup does not say which version it resolved"
        unknown.append(f"{name} ({why})")
        return None

    def _ask_malware(self, kind: str, name: str, version: str) -> tuple[str, ...] | None:
        """The malware ids ``malware_lookup`` gives for one version, or None if it cannot."""
        lookup = self._malware_lookup
        if lookup is None:
            return None
        try:
            found: object = lookup(kind, name, version)
        except Exception as error:  # noqa: BLE001 - a lookup that fails is an unknown status
            logger.warning(
                "oidc_publish_window_malware_lookup_failed",
                ecosystem=kind,
                package=_loggable(name),
                version=_loggable(version),
                error=type(error).__name__,
            )
            return None
        if found is None:
            return None
        if not isinstance(found, tuple | list) or not all(
            isinstance(item, str) and item for item in found
        ):
            logger.warning(
                "oidc_publish_window_malware_lookup_failed",
                ecosystem=kind,
                package=_loggable(name),
                version=_loggable(version),
                error=f"answered a {type(found).__name__}, not a tuple of advisory ids",
            )
            return None
        return tuple(found)

    @staticmethod
    def _deny_malicious(
        query: _AgeQuery,
        kind: str,
        name: str,
        resolved: str,
        ids: tuple[str, ...],
        asked: str | None,
    ) -> OIDCPublishWindowDecision:
        label = _age_label(kind, name, resolved)
        listed = _loggable(", ".join(ids))
        how = _resolution(query, resolved, asked)
        logger.warning(
            "oidc_publish_window_known_malicious_version",
            ecosystem=kind,
            package=_loggable(name),
            version=_loggable(resolved) if resolved else resolved,
            advisories=[_loggable(advisory) for advisory in ids],
            requested=_loggable(query.requested),
        )
        return OIDCPublishWindowDecision(
            allowed=False,
            verdict=OIDCPublishWindowVerdict.DENY_KNOWN_MALICIOUS_VERSION,
            detail=f"{label} is listed as malware ({listed}){how}",
            matched_ecosystem=kind,
            matched_package=name,
            matched_version=resolved,
        )

    def judge_installed(
        self, kind: str, name: str, version: str, *, path: str | None = None
    ) -> OIDCPublishWindowDecision:
        """Judge a package version already installed on this host (0.19.3, MAL-2026-21771).

        ``airlock run`` calls this for a server command that runs an installed program
        rather than fetching one (``zotero-mcp serve``):
        :func:`~agent_airlock.mcp_spec.installed_command.installed_owners` names the
        distribution that owns it. The blast list's pairs and whole packages are read in
        that ecosystem, then ``malware_lookup`` for that exact version. A hit is
        ``DENY_KNOWN_MALICIOUS_VERSION`` naming the advisory and where the package is
        installed. A status that cannot be told (the lookup could not answer, or the
        owner's version could not be read, ``version=""``) is decided by
        ``unknown_malware_status``: a note under ``"allow"``, ``DENY_MALWARE_STATUS_UNKNOWN``
        under ``"deny"``. No release-age check applies: the install already happened, and a
        legitimate update a day old must not stop a launch.

        Args:
            kind: ``"pypi"`` or ``"npm"``.
            name: The distribution's name, as its metadata gives it.
            version: Its installed version, or ``""`` when it could not be read.
            path: Where it is installed, named in the detail.

        Returns:
            An :class:`OIDCPublishWindowDecision`; anything but a known ecosystem and text
            name and version is ``DENY_UNINSPECTABLE``.
        """
        if kind not in ("pypi", "npm") or not isinstance(name, str) or not isinstance(version, str):
            return self._deny_uninspectable(
                "installed package", "not a known ecosystem, name and version"
            )
        version = version.strip()
        canonical = _normalise_name(kind, name) if name.strip() else ""
        label = (
            _age_label(kind, name.strip(), version)
            if canonical and version
            else f"{name.strip() or 'a package'} (version unknown)"
        )
        where = f" (installed at {path})" if path else ""
        if canonical and version:
            entry = self._index.get((kind, canonical), {}).get(_normalise_version(version))
            if entry is not None:
                return self._deny_installed(
                    kind,
                    name,
                    version,
                    f"is on {self._list_name(self._advisory_for(entry))}",
                    where,
                    label,
                )
        if canonical:
            blocked = self._blocked_entry(name, (kind,))
            if blocked is not None:
                return self._deny_installed(
                    kind,
                    name,
                    version or None,
                    f"is a package every version of which is on "
                    f"{self._list_name(self._advisory_for(blocked))}",
                    where,
                    label,
                )
        if self._malware_lookup is None and canonical and version:
            return self._allow(f"{label}{where}: no list entry, and no malware lookup")
        why = "its installed version could not be read"
        if self._malware_lookup is None:
            why += ", and the guard has no malware lookup"
        elif canonical and version:
            ids = self._ask_malware(kind, canonical, version)
            if ids:
                return self._deny_installed(
                    kind, name, version, f"is listed as malware ({', '.join(ids)})", where, label
                )
            if ids is not None:
                return self._allow(f"{label}{where}: no malware record")
            why = "the malware lookup could not answer"
            self._note_stale_snapshot("the live malware lookup could not answer")
        as_of = self._malware_snapshot_as_of
        note = f"malware status unknown for {label}{where}: {why}; " + (
            f"snapshot as of {as_of}" if as_of else "only the lists this guard was given apply"
        )
        logger.warning(
            "oidc_publish_window_installed_status_unknown",
            ecosystem=kind,
            package=name,
            version=version,
            path=path,
            note=note,
            unknown_malware_status=self._unknown_malware_status,
        )
        if self._unknown_malware_status == "allow":
            return self._allow(f"{label}{where}", (note,))
        return OIDCPublishWindowDecision(
            allowed=False,
            verdict=OIDCPublishWindowVerdict.DENY_MALWARE_STATUS_UNKNOWN,
            detail=(
                f"{note}, and the policy refuses a version whose malware status it cannot "
                "tell (unknown_malware_status='deny')"
            ),
            matched_ecosystem=kind,
            matched_package=name or None,
            matched_version=version or None,
        )

    @staticmethod
    def _deny_installed(
        kind: str, name: str, version: str | None, what: str, where: str, label: str
    ) -> OIDCPublishWindowDecision:
        logger.warning(
            "oidc_publish_window_installed_malicious",
            ecosystem=kind,
            package=name,
            version=version,
            finding=what,
        )
        return OIDCPublishWindowDecision(
            allowed=False,
            verdict=OIDCPublishWindowVerdict.DENY_KNOWN_MALICIOUS_VERSION,
            detail=f"{label}{where} {what}",
            matched_ecosystem=kind,
            matched_package=name,
            matched_version=version,
        )

    def _deny_age_unknown(
        self,
        query: _AgeQuery,
        required: str,
        unread: list[str],
        reasons: dict[str, str],
        *,
        clock_failed: bool,
    ) -> OIDCPublishWindowDecision:
        kinds = " or ".join(sorted(set(unread) or {kind for kind, _, _ in query.lookups}))
        why = (
            "the guard's clock did not return a datetime"
            if clock_failed
            else f"its publish time could not be read from the {kinds} registry"
            + _reasons_shown(reasons)
        )
        logger.warning(
            "oidc_publish_window_release_age_unknown",
            requested=query.requested,
            reason=why,
            min_release_age=required,
        )
        kind, name, version = query.lookups[0]
        return OIDCPublishWindowDecision(
            allowed=False,
            verdict=OIDCPublishWindowVerdict.DENY_RELEASE_AGE_UNKNOWN,
            detail=(
                f"{query.label}: {why}, and the policy requires {required} and refuses a "
                "version whose age it cannot tell (unknown_release_age='deny')"
            ),
            matched_ecosystem=kind if len(query.lookups) == 1 else None,
            matched_package=name,
            matched_version=version,
        )

    def _advisory_for(self, entry: tuple[str, ...]) -> str | None:
        """The advisory id kept for an entry's ``(ecosystem, name)``, or None."""
        kind = _kind(entry[0])
        return self._advisories.get((kind, _normalise_name(kind, entry[1])))

    def _source_allowed(self, source: _Source) -> bool:
        return bool(source.host) and source.host in self._allowed_source_hosts

    def _source_refusal(
        self, texts: list[str], kinds: tuple[str, ...] | None, field_name: str
    ) -> OIDCPublishWindowDecision | None:
        """Refuse a spec or version that installs from outside a registry (0.19.0)."""
        if not self._refuse_non_registry_sources:
            return None
        pypi = kinds == ("pypi",)
        for text in texts:
            source = _source_of(text, pypi=pypi)
            if source is None or self._source_allowed(source):
                continue
            where = source.host or "a host the guard cannot read"
            logger.warning(
                "oidc_publish_window_non_registry_source",
                field=field_name,
                source=source.shown,
                kind=source.what,
                host=source.host,
            )
            return OIDCPublishWindowDecision(
                allowed=False,
                verdict=OIDCPublishWindowVerdict.DENY_NON_REGISTRY_SOURCE,
                detail=(
                    f"{field_name} {source.shown!r} installs from {source.what} on {where}, "
                    "not a package registry, so no list, release age or malware lookup can "
                    "judge it; allowed_source_hosts names the hosts it may come from"
                ),
                matched_ecosystem=kinds[0] if kinds and len(kinds) == 1 else None,
                matched_package=source.name,
                matched_version=None,
            )
        return None

    def _dependency_malware_hits(
        self, queries: list[_AgeQuery], answers: _Answers, lookup_answered: bool
    ) -> OIDCPublishWindowDecision | _PinStatus:
        """Refuse a spec whose resolved npm manifest names a dependency the lists or
        ``malware_lookup`` name as malware, one hop deep (1.2.0, MAL-2026-21803); else what
        could not be told, for :meth:`_dependency_malware_unknown`.

        Every dependency meets the whole-package list whatever its spec, and every exact pin
        (:func:`_exact_pin`, an ``npm:`` alias that pins one, a registry tarball URL) the
        pair list, which cost no request; then the lookup is asked about each pin, up to
        ``_MAX_DEPENDENCY_MALWARE_ASKS`` (64) distinct ones per call, within a shorter
        deadline when it already failed to answer for a package this call names
        (``lookup_answered`` False). Each manifest is read once however many specs resolve to it. A
        dependency from outside a registry is the non-registry check's, and a range is not
        resolved, so neither is asked.
        """
        status = _PinStatus([], {}, [])
        if self._malware_lookup is None or not self._check_dependencies_for_malware:
            return status
        # The shipped registry lookup always carries an npm manifest, so there no manifest
        # means it could not be read. A lookup of your own may offer none (1.2.0).
        reads_manifests = isinstance(self._release_time_lookup, RegistryLookup)
        # Any lookup with release() may carry one: when it raises, its manifest is unread.
        offers_releases = reads_manifests or callable(
            getattr(self._release_time_lookup, "release", None)
        )
        pinned: list[tuple[_AgeQuery, str, str, str, str]] = []
        read: set[tuple[str, str]] = set()
        for query in queries:
            for kind, name, version in self._pin_lookups(query):
                if kind != "npm":
                    continue  # PyPI requirements are not read
                answer, version = self._pin_manifest(
                    name, version, answers, status, offers_releases
                )
                if answer is None:
                    continue  # the registry lists neither spelling: nothing would install
                resolved = answer.version or version or ""
                if (name, resolved) in read:
                    continue  # another spelling of the same release: read once
                read.add((name, resolved))
                if answer.dependencies is None:
                    if reads_manifests:
                        label = f"{name}@{resolved}" if resolved else name
                        status.unread.append(f"{_loggable(label)} (its manifest could not be read)")
                    continue
                for dependency, spec in answer.dependencies:
                    found = self._dependency_targets(query, name, resolved, dependency, spec)
                    if isinstance(found, OIDCPublishWindowDecision):
                        return found
                    for target, pin in found:
                        if pin is None:
                            status.unknown.append((target, None))
                        else:
                            pinned.append((query, name, resolved, target, pin))
        for query, name, resolved, dependency, pin in pinned:
            entry = self._lookup(dependency, pin)
            if entry is not None:
                listed = self._advisory_for(entry) or self._list_name(None)
                return self._deny_malicious_dependency(
                    query, name, resolved, dependency, pin, (listed,)
                )
        asks: dict[tuple[str, str], tuple[_AgeQuery, str, str]] = {}
        for query, name, resolved, dependency, pin in pinned:
            if (dependency, pin) in asks:
                continue
            if len(asks) >= _MAX_DEPENDENCY_MALWARE_ASKS:
                parent = f"{name}@{resolved}" if resolved else name
                status.unasked.setdefault(parent, set()).add((dependency, pin))
            else:
                asks[(dependency, pin)] = (query, name, resolved)
        budget = (
            _DEPENDENCY_MALWARE_SECONDS
            if lookup_answered
            else _DEPENDENCY_MALWARE_SECONDS_AFTER_FAILURE
        )
        for (dependency, pin), ids in zip(asks, self._ask_pins(list(asks), budget), strict=True):
            if ids is None:
                status.unknown.append((dependency, pin))
            elif ids:
                query, name, resolved = asks[(dependency, pin)]
                return self._deny_malicious_dependency(query, name, resolved, dependency, pin, ids)
        return status

    @staticmethod
    def _pin_lookups(query: _AgeQuery) -> list[tuple[str, str, str | None]]:
        """The releases whose manifests the pin check reads for ``query`` (1.2.0): its own
        lookups, and for a version it reads as no exact release but npm does (``00.39.8``
        installs 0.39.8), that release too. Only ever more than the age check reads."""
        lookups = list(query.lookups)
        for spelling in query.inexact:
            pin = _exact_pin(spelling)
            if pin is not None:
                lookups.extend(
                    (kind, name, pin) for kind, name, _ in query.lookups if kind == "npm"
                )
        return list(dict.fromkeys(lookups))

    def _pin_manifest(
        self,
        name: str,
        version: str | None,
        answers: _Answers,
        status: _PinStatus,
        offers_releases: bool,
    ) -> tuple[_Resolved | None, str | None]:
        """The registry's answer whose manifest the pin check reads, and the version asked
        (1.2.0). npm reads an exact version as semver does (``00.39.8`` and ``0.39.8+b``
        install 0.39.8), so when that reading differs from the spelling, the release npm
        installs is asked about too: it can only add what is read. A registry error is an
        unread manifest; a bare name's is already the malware check's own unknown."""
        reading = _exact_pin(version) if version else None
        spellings = [version] if reading in (None, version) else [version, reading]
        for asked in spellings:
            try:
                answer = self._resolve("npm", name, asked, answers)
            except ReleaseTimeUnavailableError as error:
                if offers_releases and asked is not None:
                    why = f"the registry's answer could not be read: {_unread_reason(error)}"
                    status.unread.append(f"{_loggable(name)}@{_loggable(asked)} ({why})")
                continue
            if answer is not None:
                return answer, asked
        return None, version

    def _dependency_targets(
        self, query: _AgeQuery, name: str, resolved: str, dependency: str, spec: str
    ) -> list[tuple[str, str | None]] | OIDCPublishWindowDecision:
        """What one manifest entry installs, as ``(package, exact version or None)``, or the
        refusal when the whole-package list names it (1.2.0). A registry tarball URL whose
        file name spells no version is ``(package, None)``, an unknown status; a range, a
        tag or a source outside the registry gives nothing to ask."""
        tarball = _registry_tarball(spec) if isinstance(spec, str) else None
        if tarball is not None:
            targets: list[tuple[str, str | None]] = [tarball]
        elif _source_of(spec) is not None:
            return []  # from outside a registry: the non-registry check's
        else:
            targets = [
                (target, _exact_pin(target_spec) if target_spec else None)
                for target, target_spec in _version_targets(dependency, spec)
            ]
        found: list[tuple[str, str | None]] = []
        for target, pin in targets:
            blocked = self._blocked_entry(target, ("npm",))
            if blocked is not None:
                listed = self._advisory_for(blocked) or "the malware snapshot"
                return self._deny_malicious_dependency(
                    query, name, resolved, target, pin or _shown(spec), (listed,)
                )
            if pin is not None or tarball is not None:
                found.append((target, pin))
        return found

    def _ask_pins(
        self, pins: list[tuple[str, str]], budget: float = _DEPENDENCY_MALWARE_SECONDS
    ) -> list[tuple[str, ...] | None]:
        """The malware ids for each ``(name, version)`` pin, in order (1.2.0); None where it
        could not tell. The shipped OSV lookup, whose caches are locked, is asked on the
        process's ``_PIN_ASKS`` workers, up to ``_DEPENDENCY_MALWARE_WORKERS`` pins at once,
        within ``budget`` seconds for all of them: an ask still waiting then is None. When no
        worker can start, the pins are asked on the caller's thread while the budget lasts,
        and None after it. Any other lookup is asked one pin at a time, with no deadline."""
        try:
            pooled = shares_osv_answers(self._malware_lookup)
        except TypeError:  # an unhashable lookup of your own is not the shipped one
            pooled = False
        if not pins or not pooled:
            return [self._ask_malware("npm", name, version) for name, version in pins]
        deadline = time.monotonic() + budget
        caller = object()  # this call, as the owner of the asks it queues
        asks = [
            (
                (id(self._malware_lookup), name, version),
                functools.partial(self._ask_malware, "npm", name, version),
            )
            for name, version in pins
        ]
        pending = [_PIN_ASKS.submit(key, ask, deadline, caller) for key, ask in asks]
        answers = [
            self._await_pin(entry, ask, deadline)
            for entry, (_, ask) in zip(pending, asks, strict=True)
        ]
        # A joined ask ran in another call's context, so its failure may be that call's (an
        # airgap of its own): a pin it could not answer is asked again in this one.
        for index, entry in enumerate(pending):
            if answers[index] is None and entry is not None and entry.owner is not caller:
                if time.monotonic() >= deadline:
                    break
                key, ask = asks[index]
                again = _PIN_ASKS.submit(key, ask, deadline, caller, join=False)
                answers[index] = self._await_pin(again, ask, deadline)
        return answers

    @staticmethod
    def _await_pin(
        entry: _PinAsk | None, ask: Callable[[], tuple[str, ...] | None], deadline: float
    ) -> tuple[str, ...] | None:
        """One pin's answer by ``deadline``: the worker's, or with no worker, asked here
        while time is left; None when it could not tell in time."""
        if entry is None:
            return None if time.monotonic() >= deadline else ask()
        if entry.done.wait(max(0.0, deadline - time.monotonic())):
            return entry.answer
        return None

    def _dependency_malware_said(self, status: _PinStatus) -> list[str]:
        """What could not be told about the pinned dependencies, as notes (1.2.0); logged."""
        unknown, unasked, unread = status
        if not (unknown or unasked or unread):
            return []
        unanswered = [f"{name}@{pin}" for name, pin in unknown if pin is not None]
        versionless = [name for name, pin in unknown if pin is None]
        # Only the lists spoke for these pins: say once if the snapshot behind them is old.
        if unanswered:
            self._note_stale_snapshot("the live malware lookup could not answer")
        elif unasked or versionless:
            self._note_stale_snapshot("the live malware lookup was not asked about every pin")
        as_of = self._malware_snapshot_as_of
        lists = f"snapshot as of {as_of}" if as_of else "only the lists this guard was given apply"
        said: list[str] = []
        if unanswered:
            shown = ", ".join(dict.fromkeys(_loggable(pin) for pin in unanswered))
            said.append(f"malware lookup unavailable for pinned dependencies {shown}; {lists}")
        if versionless:
            shown = ", ".join(dict.fromkeys(_loggable(name) for name in versionless))
            said.append(
                f"no version to ask the malware lookup about for dependencies {shown} (a "
                f"registry tarball URL that names none); {lists}"
            )
        if unread:
            said.append(
                "neither the lists nor the malware lookup were applied to the dependencies of "
                f"{', '.join(dict.fromkeys(unread))}"
            )
        if unasked:
            # The cap is per call: name every package whose pins went unasked.
            parents = ", ".join(_loggable(parent) for parent in unasked)
            count = len(set().union(*unasked.values()))
            said.append(
                f"malware lookup asked about the first {_MAX_DEPENDENCY_MALWARE_ASKS} pinned "
                f"dependencies of {parents}; {count} more were not asked; {lists}"
            )
        logger.warning(
            "oidc_publish_window_dependency_malware_status_unknown",
            note="; ".join(said),
            unknown_malware_status=self._unknown_malware_status,
        )
        return said

    def _dependency_malware_unknown(
        self, status: _PinStatus, notes: list[str]
    ) -> OIDCPublishWindowDecision | None:
        """Dependencies whose malware status was not told: a note, or a refusal under
        ``unknown_malware_status="deny"`` (1.2.0)."""
        said = self._dependency_malware_said(status)
        if not said:
            return None
        if self._unknown_malware_status == "allow":
            for note in said:
                _note_once(notes, note)
            return None
        unknown, unasked, _ = status
        name: str | None
        pin: str | None
        if unknown:
            name, pin = unknown[0]
        elif unasked:
            name, pin = sorted(next(iter(unasked.values())))[0]
        else:
            name, pin = None, None
        return OIDCPublishWindowDecision(
            allowed=False,
            verdict=OIDCPublishWindowVerdict.DENY_MALWARE_STATUS_UNKNOWN,
            detail=(
                f"{'; '.join(said)}, and the policy refuses a version whose malware status it "
                "cannot tell (unknown_malware_status='deny')"
            ),
            matched_ecosystem="npm",
            matched_package=_loggable(name) if name is not None else None,
            matched_version=pin,
        )

    @staticmethod
    def _deny_malicious_dependency(
        query: _AgeQuery,
        name: str,
        resolved: str,
        dependency: str,
        pin: str,
        ids: tuple[str, ...],
    ) -> OIDCPublishWindowDecision:
        parent = _loggable(f"{name}@{resolved}" if resolved else name)
        listed = _loggable(", ".join(ids))
        logger.warning(
            "oidc_publish_window_known_malicious_dependency",
            package=_loggable(name),
            version=_loggable(resolved),
            dependency=_loggable(dependency),
            pin=_loggable(pin),
            advisories=[_loggable(advisory) for advisory in ids],
            requested=_loggable(query.requested),
        )
        return OIDCPublishWindowDecision(
            allowed=False,
            verdict=OIDCPublishWindowVerdict.DENY_KNOWN_MALICIOUS_DEPENDENCY,
            detail=(
                f"{parent} depends on {_loggable(dependency)}@{_loggable(pin)}, which is "
                f"listed as malware ({listed})"
            ),
            matched_ecosystem="npm",
            matched_package=_loggable(dependency),
            matched_version=_loggable(pin),
        )

    def _dependency_decision(
        self, queries: list[_AgeQuery], answers: _Answers, unread: list[str]
    ) -> OIDCPublishWindowDecision | None:
        """Refuse a spec whose resolved npm manifest names a dependency from outside a
        registry, one hop deep (0.19.0). A manifest that cannot be read goes in ``unread``,
        judged after the age check by :meth:`_dependency_unknown`."""
        if not self._refuse_non_registry_dependencies:
            return None
        for query in queries:
            for kind, name, version in query.lookups:
                if kind != "npm":
                    continue  # PyPI refuses an upload with a direct-URL Requires-Dist
                label = _age_label(kind, name, version)
                try:
                    answer = self._resolve(kind, name, version, answers)
                except ReleaseTimeUnavailableError as error:
                    unread.append(
                        f"{label}: the registry's answer could not be read "
                        f"({_unread_reason(error)})"
                    )
                    continue
                if answer is None:
                    continue  # the registry does not list it: nothing would install
                resolved = answer.version or version
                if answer.dependencies is None:
                    unread.append(
                        f"{_age_label(kind, name, resolved)}: the registry lists its publish "
                        "time but no manifest (a removed version, or a manifest of another shape)"
                    )
                    continue
                for dependency, spec in answer.dependencies:
                    source = _source_of(spec)
                    if source is None or self._source_allowed(source):
                        continue
                    return self._deny_dependency(query, name, resolved, dependency, source)
                if query.inexact:
                    reason = self._range_unknown(name, answer.listed_sources)
                    if reason is not None:
                        unread.append(
                            f"{query.requested!r} ({', '.join(query.inexact)} names a range or "
                            f"tag the guard does not resolve, {reason})"
                        )
        return None

    def _range_unknown(
        self, name: str, listed: tuple[tuple[str, str, str], ...] | None
    ) -> str | None:
        """Why a range's dependencies are not known, when another release the registry lists
        names a source outside it (or cannot be read); None when no listed release does."""
        if listed is None:
            return "and a release the registry lists has a manifest of another shape"
        for version, dependency, spec in listed:
            source = _source_of(spec)
            if source is None or self._source_allowed(source):
                continue
            where = source.host or "a host the guard cannot read"
            return _loggable(
                f"and {name}@{version}, a release the registry lists, depends on "
                f"{dependency!r} from {source.what} on {where}"
            )
        return None

    @staticmethod
    def _deny_dependency(
        query: _AgeQuery, name: str, resolved: str | None, dependency: str, source: _Source
    ) -> OIDCPublishWindowDecision:
        where = source.host or "a host the guard cannot read"
        release = f"{name}@{resolved}" if resolved else name
        if query.inexact:
            resolution = (
                f" ({query.requested!r} names a range or tag, and {release} is the registry's "
                "default version)"
            )
        else:
            resolution = (
                f" ({query.requested!r} resolves to it)" if query.requested != release else ""
            )
        # A manifest is the publisher's: every text from it goes through _loggable (1.2.0),
        # since a lone surrogate made a strict UTF-8 log stream raise out of evaluate.
        logger.warning(
            "oidc_publish_window_non_registry_dependency",
            package=_loggable(name),
            version=_loggable(resolved) if resolved else resolved,
            dependency=_loggable(dependency),
            source=_loggable(source.shown),
            host=_loggable(source.host),
            requested=_loggable(_shown(query.requested)),
        )
        return OIDCPublishWindowDecision(
            allowed=False,
            verdict=OIDCPublishWindowVerdict.DENY_NON_REGISTRY_DEPENDENCY,
            detail=_loggable(
                f"{release}{resolution} depends on {dependency!r}, which installs from "
                f"{source.what} on {where}: {source.shown}; allowed_source_hosts names the "
                "hosts a dependency may come from"
            ),
            matched_ecosystem="npm",
            matched_package=name,
            matched_version=resolved,
        )

    def _dependency_unknown(
        self, unread: list[str], notes: list[str]
    ) -> OIDCPublishWindowDecision | None:
        """A manifest the dependency check could not read: refused under
        ``unknown_release_age="deny"``, noted under ``"allow"``."""
        note = _unread_note(unread)
        if note is None:
            return None
        note = _loggable(note)
        logger.warning(
            "oidc_publish_window_dependency_check_unavailable",
            note=note,
            unknown_release_age=self._unknown_release_age,
        )
        if self._unknown_release_age == "allow":
            notes.append(note)
            return None
        return OIDCPublishWindowDecision(
            allowed=False,
            verdict=OIDCPublishWindowVerdict.DENY_NON_REGISTRY_DEPENDENCY,
            detail=(
                f"{note}, and the policy refuses what it cannot check (unknown_release_age='deny')"
            ),
            matched_ecosystem="npm",
            matched_package=None,
            matched_version=None,
            notes=(note,),
        )

    def _inspect_tarball_url(
        self, url: str, aging: list[_AgeQuery] | None = None
    ) -> OIDCPublishWindowDecision | None:
        """Return a deny decision if the URL targets a blast-list pair.

        The URL is read as Node's ``new URL()`` reads it: a backslash is a path separator
        and ``.`` / ``..`` segments (``%2e`` spellings included) are resolved. Its query,
        fragment, port and userinfo are set aside and its path is percent-decoded
        (``@scope%2fname``) before the tarball path is matched; the file name must then
        end in exactly ``-<version>.tgz`` for a listed version, so ``1.4.0`` does not
        match ``lib-11.4.0.tgz`` or ``lib-1.4.0-rc.1.tgz``. Until v0.10.28 any listed
        version appearing as a substring of the file name matched, which only stayed
        precise while every listed version carried a unique suffix, and a backslash or a
        dot segment hid the package from the path match.
        """
        text = url.strip()
        if text.lower().startswith(("http://", "https://")):
            text = text.replace("\\", "/")
        try:
            parts = urlsplit(text)
            host = (parts.hostname or "").rstrip(".")
        except ValueError:
            return None  # not a URL any client could fetch from the registry
        if parts.scheme.lower() not in ("http", "https") or host not in _NPM_REGISTRY_HOSTS:
            return None
        match = _NPM_TARBALL_PATH_RE.match(unquote(_normalised_path(parts.path)))
        if match is None:
            return None
        pkg = match.group("pkg")
        listed = self._index.get(("npm", _normalise_name("npm", pkg)), {})
        tail = match.group("tail").lower()
        blocked = self._blocked_entry(pkg, ("npm",))
        for entry in listed.values():
            ecosystem, name, blast_version = entry
            if not tail.endswith(f"-{blast_version.lower()}.tgz"):
                continue
            logger.warning(
                "oidc_publish_window_blast_tarball_url",
                package=name,
                version=blast_version,
                url=url,
                incident=self._advisory_for(entry) or "tanstack-oidc-blast-2026-05-11",
            )
            return OIDCPublishWindowDecision(
                allowed=False,
                verdict=OIDCPublishWindowVerdict.DENY_BLAST_LIST_TARBALL_URL,
                detail=(
                    f"tarball URL targets {name}@{blast_version}, which is on "
                    f"{self._list_name(self._advisory_for(entry))}"
                ),
                matched_ecosystem=ecosystem,
                matched_package=name,
                matched_version=blast_version,
            )
        if blocked is not None:
            return self._deny_package(blocked, url, None, "tarball URL")
        rescoped = self._rescoped_entry(pkg)
        if rescoped is not None:
            return self._deny_rescoped(pkg, rescoped, url, None, "tarball URL")
        if aging is not None and self._checks_releases:
            basename = pkg.rsplit("/", 1)[-1]
            version = None
            if tail.startswith(f"{basename.lower()}-") and tail.endswith(".tgz"):
                version = _exact_npm_version(match.group("tail")[len(basename) + 1 : -4])
            npm_name = _normalise_name("npm", pkg)
            aging.append(
                _AgeQuery((("npm", npm_name, version),), url, _age_label("npm", npm_name, version))
            )
        return None

    @staticmethod
    def _shape(value: object) -> str:
        if isinstance(value, (list, tuple, set, frozenset)):
            return f"a {type(value).__name__} holding something other than text"
        if isinstance(value, (bytes, bytearray)):
            return "bytes that are not UTF-8"
        return f"a {type(value).__name__}, not text"

    @staticmethod
    def _allow(detail: str, notes: tuple[str, ...] = ()) -> OIDCPublishWindowDecision:
        return OIDCPublishWindowDecision(
            allowed=True,
            verdict=OIDCPublishWindowVerdict.ALLOW,
            detail="; ".join((detail, *notes)),
            matched_ecosystem=None,
            matched_package=None,
            matched_version=None,
            notes=notes,
        )

    @staticmethod
    def _list_name(advisory: str | None) -> str:
        """What a deny message calls the list: the advisory when known, else the incident."""
        if advisory:
            return f"the malware blast list ({advisory})"
        return "the tanstack-oidc-blast-2026-05-11 blast list"

    @classmethod
    def _deny_pair(
        cls, entry: tuple[str, str, str], spec: str, version: str, advisory: str | None = None
    ) -> OIDCPublishWindowDecision:
        ecosystem, name, blast_version = entry
        logger.warning(
            "oidc_publish_window_blast_pair",
            ecosystem=ecosystem,
            package=name,
            version=blast_version,
            requested_package=spec,
            requested_version=version,
            incident=advisory or "tanstack-oidc-blast-2026-05-11",
        )
        return OIDCPublishWindowDecision(
            allowed=False,
            verdict=OIDCPublishWindowVerdict.DENY_BLAST_LIST_PAIR,
            detail=(
                f"package {name!r} version {blast_version!r} (requested as {spec!r} / "
                f"{version!r}) is on {cls._list_name(advisory)}"
            ),
            matched_ecosystem=ecosystem,
            matched_package=name,
            matched_version=blast_version,
        )

    def _deny_package(
        self, entry: tuple[str, str], requested: str, version: str | None, what: str
    ) -> OIDCPublishWindowDecision:
        """Refuse a package every version of which is malicious; ``matched_version`` is None."""
        ecosystem, name = entry
        advisory = self._advisory_for(entry)
        logger.warning(
            "oidc_publish_window_blocked_package",
            ecosystem=ecosystem,
            package=name,
            requested=requested,
            requested_version=version,
            incident=advisory or "malware-blast-list",
        )
        asked = f" version {version!r}" if version else " with no version"
        verdict = (
            OIDCPublishWindowVerdict.DENY_BLAST_LIST_TARBALL_URL
            if what == "tarball URL"
            else OIDCPublishWindowVerdict.DENY_BLAST_LIST_PAIR
        )
        return OIDCPublishWindowDecision(
            allowed=False,
            verdict=verdict,
            detail=(
                f"{what} {requested!r} asks for {ecosystem} package {name!r}{asked}; every "
                f"version of it is on {self._list_name(advisory)}"
            ),
            matched_ecosystem=ecosystem,
            matched_package=name,
            matched_version=None,
        )

    @staticmethod
    def _deny_uninspectable(field_name: str, what: str) -> OIDCPublishWindowDecision:
        logger.warning(
            "oidc_publish_window_uninspectable",
            field=field_name,
            reason=what,
            incident="tanstack-oidc-blast-2026-05-11",
        )
        return OIDCPublishWindowDecision(
            allowed=False,
            verdict=OIDCPublishWindowVerdict.DENY_UNINSPECTABLE,
            detail=(
                f"{field_name!r} is {what}, so it cannot be checked against the blast list; "
                "refused rather than skipped"
            ),
            matched_ecosystem=None,
            matched_package=None,
            matched_version=None,
        )


__all__ = [
    "MALWARE_SNAPSHOT_MAX_AGE_DAYS",
    "OIDCPublishWindowDecision",
    "OIDCPublishWindowGuard",
    "OIDCPublishWindowVerdict",
    "load_blast_list_from_2026_05_11",
]
