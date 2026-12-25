"""When an npm or PyPI package version was published (v0.10.36, GHSA-h82f-cjm4-g22r).

GHSA-h82f-cjm4-g22r (published 2026-11-20T13:00:09Z, critical) is malicious code in the npm
package ``@guicai777/mcp-doctor``. Version 1.0.1 was published 2026-11-16T11:15:51Z and
stayed installable for about four days before any advisory existed, so no blast list, and no
refresh of one, could have named it in that time. The control that covers that window is a
cooldown: refuse a version younger than a minimum age, as pnpm (``minimumReleaseAge``), npm
(``--before``) and uv (``exclude-newer``) do at install time.

This module answers one question, when a version was published, for
:class:`~agent_airlock.mcp_spec.oidc_publish_window_guard.OIDCPublishWindowGuard`, which
applies the policy (``min_release_age``, ``release_time_lookup``).

- npm: ``GET https://registry.npmjs.org/<name>`` (``/`` in a scoped name escaped as ``%2f``),
  then ``time[<version>]``; with no version, the version ``dist-tags.latest`` names.
- PyPI: ``GET https://pypi.org/pypi/<name>/<version>/json``, the earliest
  ``upload_time_iso_8601`` among its files; with no version, ``/pypi/<name>/json``, whose
  files are those of ``info.version``.

"Not published there" and "could not be read" are two answers. A 404, or a package document
without that version, gives ``None``. A timeout, any other HTTP status, a network or JSON
error, a body over 32 MiB or a document of another shape raises
:class:`ReleaseTimeUnavailableError`: the guard asks both registries about a bare name, and a
registry that did not answer must not pass for one that does not have it. An exact version's
time is cached in process (1,024 entries, least recently used dropped first), since a publish
time does not change. The latest version's is not: a new release changes which version that
is.

Since 0.19.0 :func:`registry_release_time_lookup` returns a :class:`RegistryLookup`. Called,
it is a :data:`ReleaseTimeLookup` as before; its :meth:`RegistryLookup.release` reads the
same answer for the version it resolved as well (:class:`RegistryRelease`). The guard asks it
once per spec, so the release-age check and the malware lookup
(:mod:`agent_airlock.mcp_spec.malware_lookup`) judge the same version from one request. For
npm the answer also carries that version's ``dependencies``, ``optionalDependencies`` and
``peerDependencies`` (:attr:`RegistryRelease.dependencies`), read from the same packument, so
the guard's non-registry dependency check (MAL-2026-21623) costs no second request. PyPI's are
not read: PyPI refuses an upload whose ``Requires-Dist`` names a direct URL.

Nothing in this module touches the network unless a caller builds
:func:`registry_release_time_lookup` and calls what it returns.

Primary source:
  https://github.com/advisories/GHSA-h82f-cjm4-g22r
"""

from __future__ import annotations

import json
import re
import threading
import urllib.error
import urllib.request
from collections import OrderedDict
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, Generic, TypeVar
from urllib.parse import quote

from .._log import structlog
from ..exceptions import AirlockError

logger = structlog.get_logger("agent-airlock.mcp_spec.release_age")

#: ``(kind, normalised name, version or None)`` to the aware UTC time that version was
#: published, or None when the registry does not have it. Raise when it cannot be told: the
#: guard reads any exception as an unknown age. ``kind`` is ``"npm"`` or ``"pypi"``; ``None``
#: as the version means the version the registry installs by default.
ReleaseTimeLookup = Callable[[str, str, str | None], datetime | None]

#: ``(url, timeout in seconds)`` to the response body; raises on an HTTP error status.
RegistryOpener = Callable[[str, float], bytes]

_NPM_REGISTRY = "https://registry.npmjs.org/"
_PYPI_JSON_API = "https://pypi.org/pypi/"
_USER_AGENT = "agent-airlock-release-age"

#: How many exact-version answers one lookup keeps.
CACHE_ENTRIES = 1024

#: The largest response body read; a larger one is an unknown time whose reason names this
#: size. A full npm packument carries every version's metadata: on 2026-12-13 vite's was
#: 39,064,262 bytes and next's 31,700,076, so the 32 MiB read until 1.1.0 made every vite
#: version an unknown time. Every opener's body is held to it, and the stock opener reads at
#: most one byte more, so memory stays bounded.
_MAX_BODY_BYTES = 128 * 1024 * 1024

#: The :attr:`ReleaseTimeUnavailableError.reason` of an answer over :data:`_MAX_BODY_BYTES`.
DOCUMENT_TOO_LARGE = f"registry document over {_MAX_BODY_BYTES} bytes"

# Names are checked before they are put in a URL: anything else is an unknown time, never a
# request. npm names are lowercase (the guard normalises them); old mixed-case ones are not
# looked up.
_NPM_NAME = re.compile(r"(?:@[a-z0-9~-][a-z0-9._~-]*/)?[a-z0-9~-][a-z0-9._~-]*", re.ASCII)
_PYPI_NAME = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?", re.ASCII)
_PYPI_VERSION = re.compile(r"[A-Za-z0-9][A-Za-z0-9._+!-]*", re.ASCII)


@dataclass(frozen=True)
class RegistryRelease:
    """One release as its registry describes it (0.19.0).

    Attributes:
        version: The exact version: the one asked for, or the one the registry installs by
            default (npm's ``dist-tags.latest``, PyPI's ``info.version``) when none was.
        published: When it was published, an aware UTC time.
        dependencies: ``(name, spec)`` for each entry of the version's ``dependencies``,
            ``optionalDependencies`` and ``peerDependencies`` (npm, 0.19.0), in that order;
            None when they were not read (PyPI) or the manifest could not be read (no entry
            for the version, or a table or entry of another shape).
        listed_sources: ``(version, name, spec)`` for each dependency spec, in any release
            the packument lists, that a registry range or tag cannot spell (it holds ``:``,
            ``/``, ``\\``, ``#`` or ``@``), first release first (npm, 0.19.0): what a range may
            install that the default version does not show. None when not read (PyPI) or a
            listed manifest is of another shape.
    """

    version: str
    published: datetime
    dependencies: tuple[tuple[str, str], ...] | None = None
    listed_sources: tuple[tuple[str, str, str], ...] | None = None


class ReleaseTimeUnavailableError(AirlockError):
    """A registry did not say when a version was published, though it may have it.

    Attributes:
        kind: ``"npm"`` or ``"pypi"``.
        package: The package name asked about.
        version: The version asked about, or None for the default one.
        reason: What went wrong, an exception's class name or a short phrase.
    """

    def __init__(self, kind: str, package: str, version: str | None, reason: str) -> None:
        self.kind = kind
        self.package = package
        self.version = version
        self.reason = reason
        super().__init__(f"the {kind} registry did not say when {package} was published: {reason}")


class _DocumentTooLargeError(ValueError):
    """A registry answered with more than :data:`_MAX_BODY_BYTES` bytes."""

    def __init__(self) -> None:
        super().__init__(DOCUMENT_TOO_LARGE)


def _bounded(body: bytes) -> bytes:
    """``body``, or :class:`_DocumentTooLargeError` when it is over the limit."""
    if isinstance(body, bytes | bytearray) and len(body) > _MAX_BODY_BYTES:
        raise _DocumentTooLargeError
    return body


def _default_opener(url: str, timeout: float) -> bytes:
    request = urllib.request.Request(
        url, headers={"Accept": "application/json", "User-Agent": _USER_AGENT}
    )
    # Only the two fixed https registry bases above reach here, never a caller's URL.
    with urllib.request.urlopen(request, timeout=timeout) as response:  # nosec B310 - fixed https registry URL
        body: bytes = response.read(_MAX_BODY_BYTES + 1)
    return _bounded(body)


def parse_release_time(text: object) -> datetime | None:
    """An ISO 8601 publish time as an aware UTC ``datetime``, or None.

    Reads the registries' ``2026-11-16T11:15:51.940Z`` and ``...+00:00`` forms on every
    supported Python (3.10's ``fromisoformat`` does not take ``Z``). A time with no zone is
    read as UTC.
    """
    if not isinstance(text, str) or not text.strip():
        return None
    value = text.strip()
    if value[-1] in "Zz":
        value = value[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=UTC)
    return parsed.astimezone(UTC)


_Value = TypeVar("_Value")


class _Recent(Generic[_Value]):
    """A thread-safe mapping that keeps the ``size`` entries used last."""

    def __init__(self, size: int) -> None:
        self._size = size
        self._items: OrderedDict[tuple[str, str, str], _Value] = OrderedDict()
        self._lock = threading.Lock()

    def get(self, key: tuple[str, str, str]) -> _Value | None:
        with self._lock:
            value = self._items.get(key)
            if value is not None:
                self._items.move_to_end(key)
            return value

    def put(self, key: tuple[str, str, str], value: _Value) -> None:
        with self._lock:
            self._items[key] = value
            self._items.move_to_end(key)
            while len(self._items) > self._size:
                self._items.popitem(last=False)


def _document(body: bytes) -> dict[str, Any]:
    parsed = json.loads(body.decode("utf-8"))
    if not isinstance(parsed, dict):
        raise ValueError("response is not a JSON object")
    return parsed


def _read_time(text: object) -> datetime:
    parsed = parse_release_time(text)
    if parsed is None:
        raise ValueError("publish time cannot be read")
    return parsed


#: The manifest tables whose entries npm installs beside a package (0.19.0).
_DEPENDENCY_TABLES = ("dependencies", "optionalDependencies", "peerDependencies")


def _npm_dependencies(document: dict[str, Any], version: str) -> tuple[tuple[str, str], ...] | None:
    """The dependency specs of ``version``'s manifest in a packument, or None when the
    manifest is missing or of another shape (an unknown, never an empty list)."""
    versions = document.get("versions")
    manifest = versions.get(version) if isinstance(versions, dict) else None
    if not isinstance(manifest, dict):
        return None
    found: list[tuple[str, str]] = []
    for table_name in _DEPENDENCY_TABLES:
        table = manifest.get(table_name)
        if table is None:
            continue
        if not isinstance(table, dict):
            return None
        for name, spec in table.items():
            if not isinstance(name, str) or not isinstance(spec, str):
                return None
            found.append((name, spec))
    return tuple(found)


#: A character no registry range or dist-tag holds: a spec with one may name a source.
_SOURCE_MARK = re.compile(r"[:/\\#@]")


def _npm_listed_sources(document: dict[str, Any]) -> tuple[tuple[str, str, str], ...] | None:
    """Every listed release's dependency specs that may name a source outside the registry,
    once each by ``(name, spec)``, or None when a listed manifest is of another shape."""
    versions = document.get("versions")
    if not isinstance(versions, dict):
        return None
    found: dict[tuple[str, str], str] = {}
    for version, manifest in versions.items():
        if not isinstance(version, str) or not isinstance(manifest, dict):
            return None
        for table_name in _DEPENDENCY_TABLES:
            table = manifest.get(table_name)
            if table is None:
                continue
            if not isinstance(table, dict):
                return None
            for name, spec in table.items():
                if not isinstance(name, str) or not isinstance(spec, str):
                    return None
                if _SOURCE_MARK.search(spec):
                    found.setdefault((name, spec), version)
    return tuple((version, name, spec) for (name, spec), version in found.items())


def _npm_url(name: str) -> str:
    """The packument URL of a checked npm name (``/`` in a scoped name escaped as ``%2f``)."""
    return _NPM_REGISTRY + quote(name, safe="@").replace("%2F", "%2f")


def _npm_release(
    fetch: RegistryOpener, timeout: float, name: str, version: str | None
) -> RegistryRelease | None:
    if not _NPM_NAME.fullmatch(name):
        return None
    document = _document(fetch(_npm_url(name), timeout))
    times = document.get("time")
    if not isinstance(times, dict):
        raise ValueError("package document has no time map")
    if version is None:
        tags = document.get("dist-tags")
        version = tags.get("latest") if isinstance(tags, dict) else None
        if not isinstance(version, str) or not version:
            raise ValueError("package document names no latest version")
    elif version not in times:
        return None
    return RegistryRelease(
        version,
        _read_time(times.get(version)),
        _npm_dependencies(document, version),
        _npm_listed_sources(document),
    )


def _pypi_release(
    fetch: RegistryOpener, timeout: float, name: str, version: str | None
) -> RegistryRelease | None:
    if not _PYPI_NAME.fullmatch(name):
        return None
    if version is None:
        url = f"{_PYPI_JSON_API}{name}/json"
    elif _PYPI_VERSION.fullmatch(version):
        url = f"{_PYPI_JSON_API}{name}/{quote(version, safe='')}/json"
    else:
        return None
    document = _document(fetch(url, timeout))
    files = document.get("urls")
    if not isinstance(files, list):
        raise ValueError("release document has no file list")
    times = [
        parse_release_time(item.get("upload_time_iso_8601"))
        for item in files
        if isinstance(item, dict)
    ]
    found = [time for time in times if time is not None]
    if not found:
        raise ValueError("release document has no upload time")
    if version is None:
        info = document.get("info")
        version = info.get("version") if isinstance(info, dict) else None
        if not isinstance(version, str) or not version:
            raise ValueError("release document names no version")
    return RegistryRelease(version, min(found))


#: A version a refusal may print as a suggestion: the characters semver and PEP 440
#: spell versions with, so a registry or mirror cannot put a control sequence on a terminal.
_SHOWN_VERSION = re.compile(r"[0-9A-Za-z][0-9A-Za-z.+!_-]{0,63}", re.ASCII)


#: The npm versions a suggestion may name: ``MAJOR.MINOR.PATCH`` alone. npm reads
#: ``pkg@1.5`` as a range, and a build or a fourth part is no version it publishes.
_NPM_PLAIN_VERSION = re.compile(r"(?:0|[1-9][0-9]{0,15})(?:\.(?:0|[1-9][0-9]{0,15})){2}", re.ASCII)


def _stable_key(version: object, kind: str) -> tuple[Any, ...] | None:
    """The sort key of a stable release, one with no pre-release or dev part, or None."""
    if not isinstance(version, str) or not _SHOWN_VERSION.fullmatch(version):
        return None
    # Imported here: the guard module imports both, and this keeps the two leaves apart.
    from .malware_lookup import _version_key

    key = _version_key(version, kind)
    if key is None:
        return None
    if kind == "npm":
        return key if key[1] == (1,) else None
    # PEP 440: (epoch, release, pre, post, dev); (2,) is no pre-release, (1,) no dev part.
    return key if key[2] == (2,) and key[4] == (1,) else None


def _latest_key(latest: object) -> tuple[Any, ...] | None:
    """The sort key of npm's ``latest``, a pre-release included, or None when unreadable."""
    if not isinstance(latest, str) or not _SHOWN_VERSION.fullmatch(latest):
        return None
    from .malware_lookup import _version_key

    return _version_key(latest, "npm")


def _npm_newest_before(
    fetch: RegistryOpener, timeout: float, name: str, before: datetime
) -> RegistryRelease | None:
    """The highest stable npm release, spelled ``MAJOR.MINOR.PATCH``, published by
    ``before``: not deprecated, and not above ``dist-tags.latest``, a pre-release ``latest``
    included (a higher one is on another tag, not what a bare name installs). None when
    ``latest`` is missing, unreadable or names no listed version: with no ceiling, a version
    on another tag could be named."""
    if not _NPM_NAME.fullmatch(name):
        return None
    document = _document(fetch(_npm_url(name), timeout))
    times, versions, tags = (
        document.get("time"),
        document.get("versions"),
        document.get("dist-tags"),
    )
    if not isinstance(times, dict) or not isinstance(versions, dict):
        return None
    latest = tags.get("latest") if isinstance(tags, dict) else None
    ceiling = _latest_key(latest)
    if ceiling is None or latest not in versions:
        return None
    best: tuple[tuple[Any, ...], str, datetime] | None = None
    for version, manifest in versions.items():
        if not isinstance(manifest, dict) or manifest.get("deprecated"):
            continue
        plain = isinstance(version, str) and _NPM_PLAIN_VERSION.fullmatch(version)
        key = _stable_key(version, "npm") if plain else None
        published = parse_release_time(times.get(version))
        if key is None or published is None or published > before:
            continue
        if key > ceiling:
            continue
        if best is None or key > best[0]:
            best = (key, version, published)
    return None if best is None else RegistryRelease(best[1], best[2])


def _pypi_newest_before(
    fetch: RegistryOpener, timeout: float, name: str, before: datetime
) -> RegistryRelease | None:
    """The highest stable PyPI release whose first file not yanked was uploaded by
    ``before``. That time is never earlier than the earliest of all its files, the one the
    release-age check reads, so a release named here is old enough there too."""
    if not _PYPI_NAME.fullmatch(name):
        return None
    document = _document(fetch(f"{_PYPI_JSON_API}{name}/json", timeout))
    releases = document.get("releases")
    if not isinstance(releases, dict):
        return None
    best: tuple[tuple[Any, ...], str, datetime] | None = None
    for version, files in releases.items():
        key = _stable_key(version, "pypi")
        if key is None or not isinstance(files, list):
            continue
        uploaded = [
            parse_release_time(item.get("upload_time_iso_8601"))
            for item in files
            if isinstance(item, dict) and not item.get("yanked")
        ]
        found = [time for time in uploaded if time is not None]
        if not found or min(found) > before:
            continue
        if best is None or key > best[0]:
            best = (key, version, min(found))
    return None if best is None else RegistryRelease(best[1], best[2])


class RegistryLookup:
    """Asks the npm registry and PyPI about a release (0.19.0): what
    :func:`registry_release_time_lookup` returns.

    Called, it is a :data:`ReleaseTimeLookup`. :meth:`release` asks the same question and
    also says which version the registry resolved. An exact version's answer is kept (up to
    :data:`CACHE_ENTRIES`); the default version's never is, since a new release changes it.
    """

    def __init__(self, fetch: RegistryOpener, timeout: float) -> None:
        self._fetch = fetch
        self._timeout = timeout
        self._recent: _Recent[RegistryRelease] = _Recent(CACHE_ENTRIES)

    def _read(self, url: str, timeout: float) -> bytes:
        """The opener's body, held to :data:`_MAX_BODY_BYTES` whichever opener read it."""
        return _bounded(self._fetch(url, timeout))

    def canonical(self) -> dict[str, object]:
        """What a policy digest records: the timeout and whether the opener is the stock one,
        never the cache, whose contents change with every call."""
        return {"timeout": self._timeout, "stock_opener": self._fetch is _default_opener}

    def __call__(self, kind: str, name: str, version: str | None) -> datetime | None:
        found = self.release(kind, name, version)
        return None if found is None else found.published

    def release(self, kind: str, name: str, version: str | None) -> RegistryRelease | None:
        """The release ``version`` names, or the registry's default one when it is None.

        Returns:
            None when the registry does not have that package or version.

        Raises:
            ReleaseTimeUnavailableError: The registry's answer could not be read.
        """
        if version is not None:
            cached = self._recent.get((kind, name, version))
            if cached is not None:
                return cached
        try:
            if kind == "npm":
                found = _npm_release(self._read, self._timeout, name, version)
            elif kind == "pypi":
                found = _pypi_release(self._read, self._timeout, name, version)
            else:
                return None
        except Exception as error:  # noqa: BLE001 - an unreadable answer is an unknown time
            if isinstance(error, urllib.error.HTTPError) and error.code == 404:
                return None
            reason = (
                DOCUMENT_TOO_LARGE
                if isinstance(error, _DocumentTooLargeError)
                else type(error).__name__
            )
            logger.warning(
                "release_time_lookup_failed",
                kind=kind,
                package=name,
                version=version,
                error=reason,
            )
            raise ReleaseTimeUnavailableError(kind, name, version, reason) from error
        if version is not None and found is not None:
            self._recent.put((kind, name, version), found)
        return found

    def newest_before(self, kind: str, name: str, before: datetime) -> RegistryRelease | None:
        """The highest stable release of ``name`` published by ``before``, which a
        release-age refusal names as the version to pin.

        A suggestion only: no check reads it, and it never raises. It asks the registry once
        more, uncached. Stable means no pre-release or dev part. npm skips deprecated versions
        and any above ``dist-tags.latest``; PyPI skips a release whose every file is yanked.

        Returns:
            None when there is no such release, or the registry's answer cannot be read.
        """
        try:
            if kind == "npm":
                return _npm_newest_before(self._read, self._timeout, name, before)
            if kind == "pypi":
                return _pypi_newest_before(self._read, self._timeout, name, before)
        except Exception as error:  # noqa: BLE001 - a suggestion that cannot be read is left out
            logger.info(
                "release_newest_before_unread", kind=kind, package=name, error=type(error).__name__
            )
        return None


def registry_release_time_lookup(
    *, timeout: float = 3.0, opener: RegistryOpener | None = None
) -> RegistryLookup:
    """A :data:`ReleaseTimeLookup` that asks the npm registry and PyPI.

    Args:
        timeout: Seconds per request.
        opener: ``(url, timeout) -> body``, raising on an HTTP error. Defaults to
            :mod:`urllib.request` with an ``Accept: application/json`` header. Tests pass a
            stub; nothing else should need to.

    Returns:
        The lookup, a :class:`RegistryLookup`. Calling it makes at most one request. It
        returns None when the registry does not have that package or version, and raises
        :class:`ReleaseTimeUnavailableError`, nothing else, when the time cannot be read: its
        ``reason`` is the error's class name, or :data:`DOCUMENT_TOO_LARGE` for an answer
        over 128 MiB (134,217,728 bytes; 32 MiB before 1.1.0).
        :meth:`RegistryLookup.release` answers the same way and names the resolved version.

    Raises:
        TypeError: ``timeout`` is not a number, or ``opener`` is not callable.
        ValueError: ``timeout`` is not positive.
    """
    if isinstance(timeout, bool) or not isinstance(timeout, (int, float)):
        raise TypeError(f"timeout must be a number of seconds; got {type(timeout).__name__}")
    if not timeout > 0:
        raise ValueError(f"timeout must be positive; got {timeout!r}")
    if opener is not None and not callable(opener):
        raise TypeError(f"opener must be callable; got {type(opener).__name__}")
    fetch: RegistryOpener = opener if opener is not None else _default_opener
    return RegistryLookup(fetch, float(timeout))


__all__ = [
    "CACHE_ENTRIES",
    "DOCUMENT_TOO_LARGE",
    "RegistryLookup",
    "RegistryOpener",
    "RegistryRelease",
    "ReleaseTimeLookup",
    "ReleaseTimeUnavailableError",
    "parse_release_time",
    "registry_release_time_lookup",
]
