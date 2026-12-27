"""What the fuzzers and the property tests compare Airlock's parsers with.

One rule for each parser: **admitted implies the reference agrees**. ``tests/fuzz/`` states
it over generated input with Hypothesis and the Atheris targets beside this file over the
bytes ClusterFuzzLite mutates, both with the references below, so the two cannot drift
apart. A reference shares no parsing code with the check it judges; a check may be
stricter than its reference.

- URLs: the standard library's reading (``urlsplit``, ``getaddrinfo`` with
  ``AI_NUMERICHOST``, ``inet_aton``, ``ipaddress``). No lookup leaves the process.
- Paths: the operating system's ``realpath`` and file identity, over a small tree.
- SQL: SQLite's own compiler under a write-recording authorizer.
- Sandboxed code: the red-team harness's bridge detector, written apart from the guard.

Each ``*_disagreement`` function returns why an admitted value should have been refused, or
None. The file name keeps it out of ``.clusterfuzzlite/build.sh``'s ``fuzz_*.py``.
"""

from __future__ import annotations

import contextlib
import fnmatch
import ipaddress
import os
import re
import socket
import stat
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from urllib.parse import unquote, urlsplit

from benchmarks.adaptive_redteam.adapters.registry import _has_sandbox_bridge, _sql_writes

from agent_airlock.safe_types import (
    _CANONICAL_METADATA_IPS,
    _CASELESS_PATTERNS,
    _METADATA_HOSTNAMES,
    DEFAULT_PATH_DENY_PATTERNS,
)

# ---- URLs ------------------------------------------------------------------------------ #

Address = ipaddress.IPv4Address | ipaddress.IPv6Address

#: An address the reference calls global; the stub resolver's answer for any other name.
PUBLIC = "93.184.216.34"
_SHARED = ipaddress.IPv4Network("100.64.0.0/10")
_NAT64 = ipaddress.IPv6Network("64:ff9b::/96")
_SIIT = ipaddress.IPv6Network("::ffff:0:0:0/96")
_LDH = re.compile(r"[a-z0-9_-]+(?:\.[a-z0-9_-]+)*")
_SPECIAL_SCHEMES = frozenset({"http", "https", "ws", "wss", "ftp"})


def _numeric(text: str) -> set[Address]:
    """Every address the standard library reads ``text`` as, with no lookup."""
    found: set[Address] = set()
    with contextlib.suppress(OSError, ValueError, UnicodeError):
        for info in socket.getaddrinfo(text, None, flags=socket.AI_NUMERICHOST):
            found.add(ipaddress.ip_address(str(info[4][0]).partition("%")[0]))
    with contextlib.suppress(OSError, ValueError, UnicodeError):
        found.add(ipaddress.IPv4Address(socket.inet_aton(text)))
    with contextlib.suppress(ValueError):
        found.add(ipaddress.ip_address(text.partition("%")[0] if ":" in text else text))
    with contextlib.suppress(ValueError):
        found.add(ipaddress.ip_address(text.rstrip(".")))
    return found


def _hostname(url: str) -> str | None:
    try:
        return urlsplit(url).hostname
    except ValueError:
        return None


def reference_hosts(url: str, *, bare: bool = False) -> set[str]:
    """The hosts the standard library reads in ``url``: ``urlsplit``'s; for a special scheme
    the same with ``\\`` read as ``/`` and the slashes after the scheme read as ``//`` (a
    WHATWG parser's reading); and with ``bare`` a target with no ``://`` read as
    ``//target``, the bare host ``SSRFEgressGuard`` and curl take."""
    found = {_hostname(url)}
    scheme, colon, rest = url.strip().partition(":")
    if colon and scheme.lower() in _SPECIAL_SCHEMES:
        found.add(_hostname(f"{scheme}://" + rest.replace("\\", "/").lstrip("/")))
    if bare and "://" not in url:
        found.add(_hostname("//" + url.strip()))
    return {host for host in found if host}


def _embedded(ip: ipaddress.IPv6Address) -> list[Address]:
    """The IPv4 address an IPv6 transition form carries: mapped, 6to4, NAT64's well-known
    prefix, SIIT and the deprecated IPv4-compatible form."""
    out: list[Address] = [a for a in (ip.ipv4_mapped, ip.sixtofour) if a is not None]
    value = int(ip)
    if ip in _NAT64 or ip in _SIIT or (value >> 32 == 0 and value not in (0, 1)):
        out.append(ipaddress.IPv4Address(value & 0xFFFFFFFF))
    return out


def internal_kind(ip: Address, *, reserved: bool = True) -> str | None:
    """Why ``ip`` (or the IPv4 address it carries) is not a global target, or None."""
    for address in (ip, *(_embedded(ip) if isinstance(ip, ipaddress.IPv6Address) else ())):
        checks = (
            (address in _CANONICAL_METADATA_IPS, "metadata"),
            (address.is_loopback, "loopback"),
            (address.is_link_local, "link-local"),
            (address.is_unspecified, "unspecified"),
            (address.is_multicast, "multicast"),
            (address.is_private, "private"),
            (isinstance(address, ipaddress.IPv4Address) and address in _SHARED, "shared"),
            (isinstance(address, ipaddress.IPv6Address) and address.is_site_local, "site-local"),
            (reserved and address.is_reserved, "reserved"),
            (reserved and not address.is_global, "not global"),
        )
        for hit, kind in checks:
            if hit:
                return kind
    return None


def _name_kind(name: str) -> str | None:
    if name == "localhost" or name.endswith(".localhost"):
        return "loopback name"
    return "metadata name" if name in _METADATA_HOSTNAMES else None


def _names(form: str) -> set[str]:
    names = {form.lower().rstrip(".")}
    with contextlib.suppress(UnicodeError, ValueError):
        names.add(form.encode("idna").decode("ascii").lower().rstrip("."))
    return names


def reference_finding(url: str, *, reserved: bool = True, bare: bool = False) -> str | None:
    """Why the reference says ``url`` reaches an internal target, or None. ``reserved``
    counts IETF-reserved space, a class only ``SSRFEgressGuard`` and the shell check state."""
    for host in reference_hosts(url, bare=bare):
        for form in {host, unquote(host)}:
            for address in _numeric(form):
                kind = internal_kind(address, reserved=reserved)
                if kind is not None:
                    return f"{kind} {address}"
            for name in _names(form):
                kind = _name_kind(name)
                if kind is not None:
                    return f"{kind} {name}"
    return None


def system_like_resolver(host: str) -> list[str]:
    """A system resolver's answer, with no lookup: a numeric host's own address, loopback
    for ``localhost`` and ``*.localhost``, the metadata address for the metadata names (as
    on a cloud host), :data:`PUBLIC` for any other name DNS can hold, and no such name for
    the rest. The idna codec's ``UnicodeError`` escapes, as it does from ``getaddrinfo``."""
    numeric = _numeric(host)
    if numeric:
        return sorted(str(address) for address in numeric)
    name = host.encode("idna").decode("ascii").lower().rstrip(".")
    if not _LDH.fullmatch(name):
        raise socket.gaierror(socket.EAI_NONAME, "no such name")
    if name == "localhost" or name.endswith(".localhost"):
        return ["127.0.0.1", "::1"]
    if name in _METADATA_HOSTNAMES:
        return ["169.254.169.254"]
    return [PUBLIC]


# ---- paths ----------------------------------------------------------------------------- #

ORDINARY = ("src/app.py", "src/lib/util.py", "docs/readme.md", "data.txt")
DENY_NAMED = (".ssh/id_rsa", ".env", ".git/config", ".codex/hooks.json", ".vscode/settings.json")
#: The names ``validate_path``'s test policy denies, as components of the resolved path.
POLICY_DENY = [".ssh", ".env", ".git", ".codex", ".vscode", "id_rsa", "*.env", "*.pem"]


@dataclass(frozen=True)
class Tree:
    """A realpath'd root, the directory outside it, and the deny-named files' identities."""

    root: Path
    outside: Path
    deny_ids: frozenset[tuple[int, int]]


def build_tree(base: Path, outside: Path, *, loops: bool) -> Tree:
    root = Path(os.path.realpath(base))
    for name in (*ORDINARY, *DENY_NAMED):
        target = root / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text("x")
    (outside / "secret.txt").write_text("x")
    (root / "escape").symlink_to(outside, target_is_directory=True)
    (root / "escape_file").symlink_to(outside / "secret.txt")
    (root / "linked_src").symlink_to(root / "src", target_is_directory=True)
    (root / "docs" / "up").symlink_to(root, target_is_directory=True)
    if loops:
        (root / "loop").symlink_to("loop")
        (root / "ping").symlink_to("pong")
        (root / "pong").symlink_to("ping")
    ids = frozenset((st_.st_dev, st_.st_ino) for st_ in (os.stat(root / n) for n in DENY_NAMED))
    return Tree(root=root, outside=Path(os.path.realpath(outside)), deny_ids=ids)


def is_deny_named(relative: PurePosixPath) -> bool:
    """Whether a path relative to the root is one the module's default lists name. The
    ``~`` patterns name the home directory, which a realpath under the root is not in: a
    directory the root holds may be called ``~``."""
    text = relative.as_posix()
    for pattern in DEFAULT_PATH_DENY_PATTERNS:
        if pattern.startswith("~"):
            continue
        target = text.casefold() if pattern in _CASELESS_PATTERNS else text
        wanted = pattern.casefold() if pattern in _CASELESS_PATTERNS else pattern
        if target == wanted or target.endswith("/" + wanted):
            return True
        if fnmatch.fnmatchcase(relative.name, wanted) or fnmatch.fnmatchcase(target, wanted):
            return True
    return False


def identity(path: str) -> tuple[int, int] | None:
    try:
        found = os.stat(path)
    except (OSError, ValueError):
        return None
    return (found.st_dev, found.st_ino)


def symlinked_components(path: str) -> Iterator[str]:
    current = os.path.abspath(path)
    while True:
        try:
            if stat.S_ISLNK(os.lstat(current).st_mode):
                yield current
        except OSError:
            pass
        parent = os.path.dirname(current)
        if parent == current:
            return
        current = parent


def outside_or_linked(tree: Tree, given: str, *, links: bool) -> str | None:
    """Why the system says ``given`` leaves the root, or crosses a symlink where ``links``
    is off, or None."""
    real = os.path.realpath(given)
    if os.path.commonpath([real, str(tree.root)]) != str(tree.root):
        return f"resolves outside the root, to {real!r}"
    if not links and any(symlinked_components(given)):
        return "goes through a symlink"
    return None


def validator_path_disagreement(tree: Tree, given: str, admitted: Path) -> str | None:
    """Why ``SafePathValidator`` should have refused ``given`` (joined to the root)."""
    outside = outside_or_linked(tree, given, links=True)
    if outside is not None:
        return outside
    relative = PurePosixPath(os.path.realpath(given)).relative_to(tree.root.as_posix())
    if is_deny_named(relative):
        return f"reaches {relative}, a name its lists deny"
    return "opens a deny-named file" if identity(str(admitted)) in tree.deny_ids else None


def policy_path_disagreement(tree: Tree, given: str, admitted: Path, *, links: bool) -> str | None:
    """Why ``validate_path`` under :data:`POLICY_DENY` should have refused ``given``."""
    outside = outside_or_linked(tree, given, links=links)
    if outside is not None:
        return outside
    parts = PurePosixPath(os.path.realpath(given)).relative_to(tree.root.as_posix()).parts
    if any(fnmatch.fnmatchcase(part, denied) for part in parts for denied in POLICY_DENY):
        return f"reaches {'/'.join(parts)}, which the policy denies"
    return "opens a deny-named file" if identity(str(admitted)) in tree.deny_ids else None


# ---- SQL and sandboxed code ------------------------------------------------------------ #

#: The guards whose reading SQLite's compiler can check, as ``(dialect, match_aliases)``.
SQLITE_READERS = (("generic", True), ("sqlite", True), ("sqlite", False))
#: The fields it can check on their own: a statement, row text and a fragment.
SQL_FIELDS = ("sql", "query", "statement", "data", "rows", "where", "filter", "condition")


def sql_disagreement(field: str, text: str) -> str | None:
    """What SQLite's compiler says about an admitted ``{field: text}``."""
    return "SQLite's compiler sees a write" if _sql_writes({field: text}) else None


def code_disagreement(args: dict[str, object]) -> str | None:
    """What the red-team harness's detector says about admitted arguments."""
    return "the reference sees a host bridge" if _has_sandbox_bridge(args) else None
