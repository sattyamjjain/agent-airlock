"""Network egress control module for Agent-Airlock.

Provides runtime network blocking to prevent data exfiltration during tool execution.
Uses socket monkeypatching, with the active policies held in a ContextVar so each call
is checked against its own.

SECURITY: This module is critical for preventing Moltbook-style attacks where
malicious tool calls attempt to exfiltrate data to external servers.

WHAT IS CHECKED:
    While an airgap is open, ``socket.socket.connect`` / ``connect_ex`` / ``sendto`` /
    ``sendmsg`` (the address), ``socket.getaddrinfo`` / ``gethostbyname`` /
    ``gethostbyname_ex`` / ``gethostbyaddr`` / ``getnameinfo`` (the name looked up), and
    asyncio's ``loop.getaddrinfo`` / ``loop.getnameinfo`` are checked against it. Until
    0.10.28 only ``connect``, ``connect_ex`` and ``getaddrinfo`` were: a UDP datagram, or
    a lookup through ``gethostbyname`` and the like, went out under ``NO_NETWORK_POLICY``.

CONTEXT SAFETY:
    1. Policy storage: the open airgaps live in a ContextVar (``_active_airgaps``), so
       each thread and each asyncio task sees only the airgaps entered in its own
       context. Until 0.10.28 they lived in a ``threading.local``: two airgapped tools
       interleaved on one event loop thread could leave each other without the airgap
       (egress allowed), and while one awaited inside its airgap, the host's own
       coroutines were refused.

    2. Nested airgaps intersect: a call is admitted only when every open airgap admits
       it, so an inner policy can never widen an outer one.

    3. Socket patching: ``_patch_lock`` protects the global monkeypatch; reference
       counting uninstalls it only when the last airgap in the process closes. The
       patched functions themselves run without the lock. The lock is re-entrant, and the
       section it guards tolerates being entered again part-way by the same thread: the
       garbage collector can close an abandoned guarded stream there.

LIMITS:
    The airgap follows the call's context. Code the tool runs itself, asyncio tasks it
    creates and ``asyncio.to_thread`` (which copies the context) are airgapped. A thread
    it starts with ``threading.Thread``, a ``ThreadPoolExecutor`` or
    ``loop.run_in_executor`` starts without the call's context, so its socket calls are
    not airgapped (unless the interpreter copies the context into new threads,
    ``sys.flags.thread_inherit_context``). A subprocess the tool starts, a socket made
    from the ``_socket`` module directly, and an event loop that does its own socket I/O
    (uvloop, which connects and resolves through libuv) are not covered either. A
    Unix-domain socket has a path, not a host: ``allow_egress=False`` refuses it, and a
    host or port allowlist does not apply to it. A task or thread the tool leaves running
    keeps the call's policy in its context, but it is enforced only while some airgap is
    open in the process: the patch is removed when the last one closes.
"""

from __future__ import annotations

import asyncio.base_events
import contextlib
import ipaddress
import re
import socket
import threading
from collections.abc import Callable, Generator, Iterable
from contextvars import ContextVar, Token
from dataclasses import dataclass, field
from typing import Any, NoReturn

from ._log import structlog
from ._url_host import (
    authority_problem,
    decimal_ipv4,
    host_spellings,
    unreadable_spellings,
    whatwg_trimmed,
)
from ._url_paths import normalize_url_path
from .safe_types import (
    _CANONICAL_METADATA_IPS,
    _METADATA_HOSTNAMES,
    _answer_address,
    _default_host_resolver,
    _ip_candidates,
    _transition_candidates,
    metadata_ip_candidates,
)

logger = structlog.get_logger("agent-airlock.network")


class NetworkBlockedError(Exception):
    """Raised when a network operation is blocked by policy."""

    def __init__(
        self,
        message: str,
        operation: str,
        target: str | None = None,
        details: dict[str, Any] | None = None,
    ) -> None:
        self.message = message
        self.operation = operation
        self.target = target
        self.details = details or {}
        super().__init__(message)


@dataclass
class NetworkPolicy:
    """Security policy for network egress control.

    Example:
        # Block all egress
        policy = NetworkPolicy(allow_egress=False)

        # Allow specific hosts only
        policy = NetworkPolicy(
            allow_egress=True,
            allowed_hosts=["api.company.com", "internal.service"],
            allowed_ports=[443, 8080],
        )

    Attributes:
        allow_egress: If False, block all outbound network connections.
                     SECURITY: Set False to completely airgap tool execution.
        allowed_hosts: List of allowed hostnames/IPs. Only applies if allow_egress=True.
                      Empty list means all hosts allowed.
        allowed_ports: List of allowed ports. Only applies if allow_egress=True.
                      Empty list means all ports allowed.
        block_dns: If True, also block DNS lookups. Prevents DNS-based exfiltration. A
                  forward lookup of an IP literal asks no DNS server and is allowed (the
                  allowlists still apply); a reverse lookup is refused.
        block_private_ips: If True, refuse a connection or datagram to an internal
                  address: loopback, private, link-local, cloud metadata or a blocked IPv6
                  range, in any encoding, a name a ``connect`` resolves itself included.
                  The airgap sees every connect of the call, so this covers redirect hops
                  and DNS rebinding inside the tool, which an argument check cannot.
                  ``allowed_hosts`` does not exempt an address from it. Off by default.
        allowed_private_ips: Internal addresses ``block_private_ips`` still admits (a
                  local egress proxy, a sidecar), compared after decoding.
    """

    allow_egress: bool = True
    allowed_hosts: list[str] = field(default_factory=list)
    allowed_ports: list[int] = field(default_factory=list)
    block_dns: bool = False
    block_private_ips: bool = False
    allowed_private_ips: list[str] = field(default_factory=list)


#: The URL schemes an :class:`EndpointPolicy` and ``SSRFEgressGuard`` admit when not told
#: otherwise (V0.10.41): the web's, plain and over TLS, and WebSocket's, which opens as an
#: HTTP request. ``gopher://``, ``dict://``, ``ldap://``, ``ftp://`` and ``tftp://`` name a
#: host the way a web URL does and reach whatever service listens there (CVE-2026-75519).
_WEB_SCHEMES = frozenset({"http", "https", "ws", "wss"})


def _normalized_schemes(schemes: Iterable[str] | None, *, field_name: str) -> frozenset[str]:
    """``schemes`` lower-cased, ``ftp:`` and ``ftp://`` read as ``ftp``; ``None`` is
    :data:`_WEB_SCHEMES`.

    Raises:
        TypeError: ``schemes`` is a bare ``str``, or holds something that is not a ``str``.
    """
    if schemes is None:
        return _WEB_SCHEMES
    if isinstance(schemes, str):
        raise TypeError(f"{field_name} must be an iterable of str, not a bare str: {schemes!r}")
    names: set[str] = set()
    for scheme in schemes:
        if not isinstance(scheme, str):
            raise TypeError(f"{field_name} must hold str, not {type(scheme).__name__}: {scheme!r}")
        names.add(scheme.strip().lower().removesuffix("//").removesuffix(":"))
    return frozenset(names)


@dataclass
class EndpointPolicy:
    """Per-tool URL endpoint allowlist.

    Prevents SSRF attacks like CVE-2026-26118 by restricting which
    URLs a tool can access based on hostname and pattern matching.

    Example:
        policy = EndpointPolicy(
            allowed_endpoints=["management.azure.com", "*.blob.core.windows.net"],
            blocked_patterns=["169.254.169.254", "localhost"],
        )
        validate_endpoint("https://management.azure.com/resource", policy)  # OK
        validate_endpoint("http://169.254.169.254/meta", policy)  # Raises

    Attributes:
        allowed_endpoints: Hostnames/patterns allowed. Supports wildcards (*.example.com).
            Empty list means no endpoint restriction (only blocked_patterns apply).
        blocked_patterns: Hostname patterns to always block. Checked before allowed_endpoints.
        allow_private_ips: If False (default), block private/loopback/link-local IPs,
            in every encoding an HTTP client accepts (decimal ``2130706433``, hex
            ``0x7f000001``, octal ``0177.0.0.1``, short ``127.1``, IPv4-mapped IPv6).
        allow_metadata_urls: If False (default), block cloud metadata endpoints, in the
            same encodings.
        resolve_hostnames: If True (default), a hostname that passed every other check,
            ``allowed_endpoints`` included, is resolved, and refused when an address it
            resolves to is internal and the matching ``allow_*`` flag is False (a
            wildcard-DNS name such as ``169.254.169.254.nip.io``, or an allowlisted name
            rebound to an internal address). Only names the policy would admit are looked
            up, so a name it refuses is never sent to DNS. The lookup runs before the
            tool, so the tool's own lookup can still answer differently: the airgap's
            ``NetworkPolicy(block_private_ips=True)`` checks at connect time.
        deny_on_resolution_failure: If True (default), a hostname that does not resolve
            (or whose resolver raises) is refused as ``unresolvable_host``.
        resolver: Maps a hostname to its addresses as strings. Defaults to the system
            resolver; inject one for deterministic tests.
    """

    allowed_endpoints: list[str] = field(default_factory=list)
    blocked_patterns: list[str] = field(default_factory=list)
    allow_private_ips: bool = False
    allow_metadata_urls: bool = False
    resolve_hostnames: bool = True
    deny_on_resolution_failure: bool = True
    resolver: Callable[[str], list[str]] | None = None
    allowed_url_prefixes: list[str] = field(default_factory=list)
    """Path-scoped allowlist. Each entry is ``scheme://host[:port]/path/``. Empty (the
    default) means no path scope, today's behaviour. When non-empty, a URL is refused
    unless one entry matches: scheme and host equal (host lower-cased), port equal after
    the scheme's default (80/443) is filled in, and the URL's path, with its dot segments
    and servlet path parameters (``..;``, ``%2e%2e;x``) resolved, starts with the entry's
    path at a segment boundary (``/v1/tools/`` admits ``/v1/tools/run``, not
    ``/v1/toolsx``). A path holding ``%2f``, ``%5c``, a backslash or ``%00`` is refused
    outright, since no single reading of it exists (CVE-2026-120492)."""
    allowed_schemes: list[str] | None = None
    """The schemes a URL may use (V0.10.41), compared case-insensitively. ``None`` (the
    default) admits ``http``, ``https``, ``ws`` and ``wss``; a list replaces that set, so
    name every scheme the tool needs. Any other scheme is refused (``scheme_not_allowed``)
    before the host is judged: ``gopher://`` or ``dict://`` to an allowlisted host reaches
    whatever listens on the port it names (CVE-2026-75519's class). A scheme-relative
    ``//host`` has no scheme and is not judged by this list."""

    def __post_init__(self) -> None:
        _normalized_schemes(self.allowed_schemes, field_name="allowed_schemes")


# Cloud metadata IPs/hosts to block. Until V0.10.36 this list lacked Alibaba Cloud's address
# and host name and GCP's short ``metadata``, which ``SafeURL`` refused.
_METADATA_HOSTS = _METADATA_HOSTNAMES | {str(ip) for ip in _CANONICAL_METADATA_IPS}

#: RFC 6598 shared address space (carrier-grade NAT), where Alibaba Cloud's metadata
#: address sits. Python calls it neither private nor global (V0.10.36).
_SHARED_ADDRESS_SPACE = ipaddress.IPv4Network("100.64.0.0/10")


def _matches_endpoint_pattern(hostname: str, pattern: str) -> bool:
    """Check if a hostname matches an endpoint pattern.

    Supports exact match and wildcard subdomains (*.example.com).
    """
    if pattern == hostname:
        return True
    if pattern.startswith("*.") and hostname.endswith(pattern[1:]):
        return True
    return False


def _is_private_ip(hostname: str) -> bool:
    """Check if a hostname is a private/loopback/link-local IP.

    v0.5.5: Also flags the comprehensive IPv6 range set from
    :func:`is_blocked_ipv6_range` (CVE-2026-41361), so callers that
    route through ``_is_private_ip`` automatically pick up IPv4-mapped,
    NAT64, 6to4, and documentation ranges that ``ipaddress.is_private``
    does not flag.

    V0.10.36: also the shared address space ``100.64.0.0/10`` (Alibaba Cloud's
    metadata address ``100.100.100.200`` is in it), multicast, and IPv6 site-local ``fec0::/10``
    (deprecated, still routed inside a site, and not private to Python), as
    :class:`~agent_airlock.ssrf_egress_guard.SSRFEgressGuard` refuses them.
    """
    try:
        ip = ipaddress.ip_address(hostname)
    except ValueError:
        return False
    if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_multicast:
        return True
    if isinstance(ip, ipaddress.IPv4Address) and ip in _SHARED_ADDRESS_SPACE:
        return True
    if isinstance(ip, ipaddress.IPv6Address):
        return ip.is_site_local or is_blocked_ipv6_range(hostname)
    return False


# -----------------------------------------------------------------------------
# CVE-2026-41361 — OpenClaw IPv6 SSRF guard bypass (v0.5.5+)
# -----------------------------------------------------------------------------
#
# Palo Alto / redpacketsecurity disclosed 2026-04-23: OpenClaw's IPv6
# allow-list only covered ``::/128``, ``::1/128``, ``fe80::/10``, and
# ``fc00::/7``, leaving IPv4-mapped (``::ffff:0:0/96``), NAT64
# (``64:ff9b::/96``), 6to4 (``2002::/16``), and the documentation-only
# range (``2001:db8::/32``) routable. Attackers abused
# ``::ffff:169.254.169.254`` to hit AWS IMDS through a server that
# thought its IPv6 allow-list was exhaustive. CVSS 7.1.
#
# Primary source:
#   https://www.redpacketsecurity.com/cve-alert-cve-2026-41361-openclaw-openclaw/

_BLOCKED_IPV6_NETWORKS: tuple[tuple[str, str], ...] = (
    ("::/128", "unspecified / all-zeros"),
    ("::1/128", "IPv6 loopback"),
    ("fe80::/10", "IPv6 link-local"),
    ("fc00::/7", "IPv6 unique-local (ULA)"),
    ("2001:db8::/32", "IPv6 documentation range (must not be routable)"),
    ("::ffff:0:0/96", "IPv4-mapped IPv6 (hides an IPv4 address)"),
    ("64:ff9b::/96", "IPv6 NAT64 (wraps arbitrary IPv4)"),
    ("2002::/16", "IPv6 6to4 (wraps arbitrary IPv4)"),
)

_BLOCKED_IPV6_NETS: list[tuple[ipaddress.IPv6Network, str]] = [
    (ipaddress.IPv6Network(net, strict=False), reason) for net, reason in _BLOCKED_IPV6_NETWORKS
]


def is_blocked_ipv6_range(addr: str) -> bool:
    """Whether ``addr`` falls inside one of the eight blocked IPv6 ranges.

    Covers CVE-2026-41361 (OpenClaw IPv6 SSRF guard bypass, CVSS 7.1,
    disclosed 2026-04-23). Returns ``False`` for:
      - IPv4 addresses (use :func:`_is_private_ip` for those)
      - unparseable strings
      - public-routable IPv6 addresses

    Args:
        addr: IPv6 address in string form.

    Returns:
        True if ``addr`` is inside any of the eight blocked ranges,
        otherwise False.
    """
    try:
        ip = ipaddress.ip_address(addr)
    except ValueError:
        return False
    if not isinstance(ip, ipaddress.IPv6Address):
        return False
    return any(ip in net for net, _reason in _BLOCKED_IPV6_NETS)


_AUTHORITY_DIFFERENTIAL = re.compile(r"[\\\t\n\r]")


def authority_has_differential(url: str) -> bool:
    """Whether the URL's authority holds a character that WHATWG URL parsers and
    ``urllib.parse`` read differently, so the host resolves one way here and another in
    a browser / HTTP client — a parser-differential SSRF.

    A backslash (WHATWG treats ``\\`` as ``/``, ending the authority early, so
    ``http://127.0.0.1\\@allowed/`` is host ``allowed`` to ``urlparse`` but ``127.0.0.1``
    to a browser) or a raw tab / newline / carriage return (WHATWG strips them from the
    authority) is refused. A well-formed authority contains none of these, so this never
    rejects a legitimate target. Adaptive red-team wave 1 (v0.10.25).
    """
    if "://" in url:
        after = url.split("://", 1)[1]
    elif url.startswith("//"):
        after = url[2:]
    else:
        after = url
    authority = re.split(r"[/?#]", after, maxsplit=1)[0]
    return _AUTHORITY_DIFFERENTIAL.search(authority) is not None


def _logged(value: str) -> str:
    """``value`` masked and cut to length for a log line (``audit.masked_for_log``): a URL
    can carry a token, and until 0.10.29 it was logged as given."""
    from .audit import masked_for_log

    return _printable(masked_for_log(value))


def _printable(value: str) -> str:
    """``value`` with a lone surrogate written as its escape, so a log line or an audit
    record can be encoded (a JSON ``\\ud800`` in a URL made the refusal's own log line
    raise, 1.2.0)."""
    return value.encode("utf-8", "backslashreplace").decode("utf-8")


def validate_endpoint(url: str, policy: EndpointPolicy) -> None:
    """Validate a URL against an endpoint policy.

    Checks in order:
    1. Parse URL and extract hostname; refuse a parser-differential authority, (since
       0.10.41) a scheme ``allowed_schemes`` does not name (by default not ``http``,
       ``https``, ``ws`` or ``wss``), and (since 1.3.8) an authority parsers read
       differently (``_url_host.authority_problem``: an IPv6 address without brackets, text
       beside the brackets, a port that is not a number)
    2. Check blocked patterns
    3. Check metadata URL and private IP blocking, on every IP the host could stand for:
       until 0.10.29 only the literal string was compared, so ``http://2130706433/``,
       ``http://0x7f000001/``, ``http://127.1/`` and ``http://0xa9fea9fe/`` were admitted
    4. Check localhost aliases
    5. Check allowed endpoints (if specified)
    6. Resolve a hostname that passed (``resolve_hostnames``) and repeat step 3 on every
       address it resolves to; refuse one that does not resolve
       (``deny_on_resolution_failure``)

    Args:
        url: The URL to validate.
        policy: The endpoint policy to enforce.

    Raises:
        NetworkBlockedError: If the URL is blocked by the policy.

    Example:
        policy = EndpointPolicy(
            allowed_endpoints=["api.example.com"],
            blocked_patterns=["evil.com"],
        )
        validate_endpoint("https://api.example.com/data", policy)  # OK
        validate_endpoint("https://evil.com/steal", policy)  # Raises

    Since 1.3.8 ``url`` is also validated as a WHATWG client reads it (tabs and newlines
    dropped, C0 controls and spaces trimmed at its ends): ``http://localhost `` is host
    ``localhost `` to ``urlsplit``, which no deny check named, and localhost to such a client.
    """
    _validate_one(url, policy)
    trimmed = whatwg_trimmed(url)
    if trimmed != url:
        _validate_one(trimmed, policy)


def _validate_one(url: str, policy: EndpointPolicy) -> None:
    """:func:`validate_endpoint` for one reading of ``url``."""
    # (1.3.8) a host parsers read differently: `http://fd00:ec2::254:80/` is host `fd00`
    # to urlsplit and the IPv6 address to urllib's connection; `http://[2606:4700::]0/`
    # and `http://169.254.169.254[2606:4700::]/` are that bracketed address to urlsplit,
    # and WHATWG and curl refuse both. Before any host check, so no allowlist admits one,
    # and (1.3.8) before urlsplit reads the URL at all: from Python 3.13 it raises on text
    # beside the brackets, where 3.12 read a host and the scheme check ran first, so the
    # reason was `parse_error` on one Python and `scheme_not_allowed` on another
    problem = authority_problem(url)
    if problem is not None:
        logger.warning(
            "endpoint_blocked", url=_logged(url), reason="malformed_authority", problem=problem
        )
        raise NetworkBlockedError(
            "URL authority is read differently by different parsers; use a well-formed URL",
            operation="endpoint_validation",
            target=_printable(url),
            details={"reason": "malformed_authority"},
        )

    hostname = _endpoint_hostname(url)

    # Before any host check: an allowed host does not make gopher:// to it safe (V0.10.41).
    scheme = _url_scheme_host_port(url)[0]
    allowed_schemes = _normalized_schemes(policy.allowed_schemes, field_name="allowed_schemes")
    if scheme and scheme not in allowed_schemes:
        _refuse_endpoint(
            url,
            hostname,
            "scheme_not_allowed",
            f"URL scheme {scheme!r} is not allowed (allowed: "
            f"{', '.join(sorted(allowed_schemes)) or 'none'})",
            scheme=scheme,
        )

    # ``metadata.google.internal.`` is the same host. Only the deny lists read it without the
    # dot (V0.10.36), and since 1.2.0 in every spelling a client connects to
    # (``_url_host.host_spellings``: NFKC- and case-folded, IDNA's dots and ignored
    # characters, percent-decoded), so ``ｅｖｉｌ.example.com`` meets ``evil.example.com``. An
    # allowlist entry still has to match the host as written.
    spellings = host_spellings(hostname)
    if unreadable_spellings(spellings):
        # ``%00`` decodes to a NUL, a JSON ``\ud800`` to a lone surrogate, ``.`` to no host.
        _refuse_endpoint(
            url,
            hostname,
            "unreadable_host",
            "URL host cannot be read (a control character, a lone surrogate, an unassigned "
            "code point, or no name)",
        )

    addresses = _ip_candidates(spellings)

    # Check blocked patterns first: as written (and without the dot, V0.10.36), as before
    # 1.2.0, in every folded spelling, and at every address for a pattern that is one
    for pattern in policy.blocked_patterns:
        folded_pattern = host_spellings(pattern)
        if (
            _matches_endpoint_pattern(hostname, pattern)
            or _matches_endpoint_pattern(hostname.rstrip("."), pattern)
            or any(
                _matches_endpoint_pattern(spelling, folded)
                for folded in folded_pattern
                for spelling in spellings
            )
            or (
                not pattern.startswith("*.")
                and not unreadable_spellings(folded_pattern)
                and bool(addresses & _ip_candidates(folded_pattern))
            )
        ):
            logger.warning(
                "endpoint_blocked",
                url=_logged(url),
                hostname=_logged(hostname),
                pattern=pattern,
                reason="blocked_pattern",
            )
            raise NetworkBlockedError(
                f"URL blocked by pattern '{pattern}': {hostname}",
                operation="endpoint_validation",
                target=url,
                details={
                    "reason": "blocked_pattern",
                    "hostname": hostname,
                    "pattern": pattern,
                },
            )

    if not policy.allow_metadata_urls and not spellings.isdisjoint(_METADATA_HOSTS):
        _refuse_endpoint(url, hostname, "metadata_url", "Cloud metadata endpoint blocked")
    _check_internal(url, hostname, addresses, policy)

    # Check localhost aliases; ``*.localhost`` is loopback too (RFC 6761, since 1.2.0)
    # "0.0.0.0" is being blocklisted here, not used as a bind address
    if not policy.allow_private_ips and any(
        spelling in ("localhost", "0.0.0.0") or spelling.endswith(".localhost")  # nosec B104 - a blocklist match, not a bind address
        for spelling in spellings
    ):
        raise NetworkBlockedError(
            f"Localhost blocked: {hostname}",
            operation="endpoint_validation",
            target=url,
            details={"reason": "localhost", "hostname": hostname},
        )

    # Check allowed endpoints (if specified)
    if policy.allowed_endpoints and not any(
        _matches_endpoint_pattern(hostname, allowed) for allowed in policy.allowed_endpoints
    ):
        logger.warning(
            "endpoint_blocked",
            url=_logged(url),
            hostname=_logged(hostname),
            reason="not_in_allowlist",
            allowed_endpoints=policy.allowed_endpoints,
        )
        raise NetworkBlockedError(
            f"Host '{hostname}' not in allowed endpoints",
            operation="endpoint_validation",
            target=url,
            details={
                "reason": "not_in_allowlist",
                "hostname": hostname,
                "allowed_endpoints": policy.allowed_endpoints,
            },
        )

    _check_resolved(url, hostname, policy)

    # Path scope runs last: host, blocked-pattern, private and metadata checks have all
    # passed, so a refusal here is purely about the path being outside every prefix.
    if policy.allowed_url_prefixes:
        _check_url_prefix(url, hostname, policy)


#: Encodings of a path separator or a NUL that a server and this parser read differently,
#: so no single reading of the path exists. Matched case-insensitively (``%2F`` == ``%2f``).
_AMBIGUOUS_PATH_TOKENS = ("%2f", "%5c", "\\", "%00")

#: A raw control character anywhere in the URL: ``urlsplit`` drops tab, CR and LF, a C
#: client stops at a NUL, and neither reading is the server's (V0.10.36).
_CONTROL_CHARACTER = re.compile(r"[\x00-\x1f\x7f]")


def _url_scheme_host_port(url: str) -> tuple[str, str, int | None]:
    """``(scheme, host, port)`` for a URL or a prefix entry, host lower-cased.

    The port is the explicit one, else the scheme's default (80/443), else None.
    """
    from urllib.parse import urlsplit

    parts = urlsplit(url)
    scheme = (parts.scheme or "").lower()
    host = (parts.hostname or "").lower()
    try:
        port = parts.port
    except ValueError:
        port = None
    if port is None:
        port = {"http": 80, "https": 443}.get(scheme)
    return scheme, host, port


def _check_url_prefix(url: str, hostname: str, policy: EndpointPolicy) -> None:
    """Refuse a URL whose scheme/host/port/path matches no ``allowed_url_prefixes`` entry."""
    from urllib.parse import urlsplit

    control = _CONTROL_CHARACTER.search(url)
    if control is not None:
        token = f"0x{ord(control.group()):02x}"
        _refuse_endpoint(
            url,
            hostname,
            "ambiguous_path_encoding",
            f"URL carries a raw control character ({token}), which a server and the "
            "allowlist read differently; no single reading exists",
            token=token,
        )

    raw_path = urlsplit(url).path
    lowered = raw_path.lower()
    for token in _AMBIGUOUS_PATH_TOKENS:
        if token in lowered:
            _refuse_endpoint(
                url,
                hostname,
                "ambiguous_path_encoding",
                f"URL path carries {token!r}, which a server and the allowlist read "
                "differently; no single reading exists",
                token=token,
            )

    scheme, host, port = _url_scheme_host_port(url)
    resolved_path = normalize_url_path(raw_path, strip_path_params=True)

    closest: str | None = None
    for entry in policy.allowed_url_prefixes:
        e_scheme, e_host, e_port = _url_scheme_host_port(entry)
        e_path = normalize_url_path(urlsplit(entry).path, strip_path_params=True)
        # The prefix core is the entry path without its trailing slash; a URL path matches
        # when it equals the core or sits under it at a segment boundary.
        core = e_path.rstrip("/")
        path_ok = resolved_path == core or resolved_path.startswith(core + "/")
        if path_ok:
            closest = entry  # a path match is the most informative "closest" to report
        if e_scheme == scheme and e_host == host and e_port == port and path_ok:
            return
    _refuse_endpoint(
        url,
        hostname,
        "outside_url_prefix",
        "URL is outside every allowed path prefix",
        # (1.3.8) masked and escaped: a lone surrogate in the path made this line raise
        resolved_path=_logged(resolved_path),
        closest=closest,
        allowed_url_prefixes=policy.allowed_url_prefixes,
    )


def _endpoint_hostname(url: str) -> str:
    """The hostname ``url`` names, refusing a URL without one or with a differential."""
    from urllib.parse import urlparse

    try:
        parsed = urlparse(url)
        hostname = parsed.hostname
    except Exception as e:
        raise NetworkBlockedError(
            f"Invalid URL: {e}",
            operation="endpoint_validation",
            target=url,
            details={"reason": "parse_error"},
        ) from e

    if not hostname:
        raise NetworkBlockedError(
            "URL must have a hostname",
            operation="endpoint_validation",
            target=url,
            details={"reason": "missing_hostname"},
        )

    # A backslash or control character in the authority means urlparse and a WHATWG
    # client disagree on the host (e.g. ``http://127.0.0.1\@allowed/`` is ``allowed``
    # here, ``127.0.0.1`` in a browser). Refuse before the allowlist, so the differential
    # cannot smuggle an allowlisted host past a loopback/metadata target.
    if authority_has_differential(url):
        logger.warning(
            "endpoint_blocked",
            url=_logged(url),
            hostname=_logged(hostname),
            reason="malformed_authority",
        )
        raise NetworkBlockedError(
            "URL authority contains a backslash or control character; use a well-formed URL",
            operation="endpoint_validation",
            target=url,
            details={"reason": "malformed_authority", "hostname": hostname},
        )
    return hostname


def _refuse_endpoint(url: str, hostname: str, reason: str, message: str, **logged: Any) -> NoReturn:
    """Log an endpoint refusal and raise it. ``logged`` goes to the log line only."""
    logger.warning(
        "endpoint_blocked", url=_logged(url), hostname=_logged(hostname), reason=reason, **logged
    )
    shown = _printable(hostname)
    raise NetworkBlockedError(
        f"{message}: {shown}",
        operation="endpoint_validation",
        target=_printable(url),
        details={"reason": reason, "hostname": shown},
    )


def _check_internal(
    url: str,
    hostname: str,
    candidates: set[ipaddress.IPv4Address | ipaddress.IPv6Address],
    policy: EndpointPolicy,
    **logged: Any,
) -> None:
    """Refuse when a candidate IP is a metadata or internal address ``policy`` refuses.

    ``candidates`` are every IP the host (or an address it resolved to) could stand for
    (``metadata_ip_candidates``): the address itself, the IPv4 an IPv6 transition form
    embeds, and the decimal, hex, octal and short IPv4 encodings ``inet_aton`` accepts.
    """
    if not policy.allow_metadata_urls and _CANONICAL_METADATA_IPS.intersection(candidates):
        _refuse_endpoint(url, hostname, "metadata_url", "Cloud metadata endpoint blocked", **logged)
    if not policy.allow_private_ips and any(_is_private_ip(str(ip)) for ip in candidates):
        _refuse_endpoint(url, hostname, "private_ip", "Private IP blocked", **logged)


def _check_resolved(url: str, hostname: str, policy: EndpointPolicy) -> None:
    """Resolve ``hostname`` and refuse an internal or missing answer (step 6).

    Skipped for an IP literal (step 3 read it), with ``resolve_hostnames`` off, or when
    the policy allows both private and metadata addresses (nothing to refuse).
    """
    if not policy.resolve_hostnames or (policy.allow_private_ips and policy.allow_metadata_urls):
        return
    if metadata_ip_candidates(hostname):
        return
    resolver = policy.resolver or _default_host_resolver
    try:
        addresses = [str(address) for address in resolver(hostname)]
    except Exception as exc:  # any resolver failure is a host that did not resolve
        addresses, error = [], type(exc).__name__
    else:
        error = "no address" if not addresses else ""
    if not error and any(_answer_address(address) is None for address in addresses):
        # (1.2.1) an answer that is not a canonical address (`010.0.0.1`, trailing text,
        # an IPv4 zone) is refused whatever deny_on_resolution_failure says: it resolved,
        # and nothing here can say to what
        _refuse_endpoint(
            url,
            hostname,
            "unresolvable_host",
            "Host resolved to an answer that is not an IP address",
            error="not a canonical IP address",
        )
    # (1.2.1) a NAT64 or SIIT answer is read for the IPv4 it carries, as SafeURL reads it,
    # and a zoned IPv6 answer for its address
    decoded = [
        (address, _transition_candidates(_answer_address(address) or address))
        for address in addresses
    ]
    if error or not all(candidates for _address, candidates in decoded):
        if policy.deny_on_resolution_failure:
            _refuse_endpoint(
                url,
                hostname,
                "unresolvable_host",
                "Host could not be resolved to an address",
                error=error or "not an IP address",
            )
        return
    for address, candidates in decoded:
        _check_internal(url, hostname, candidates, policy, resolved_ip=address)


@dataclass
class _AirgapFrame:
    """One open airgap: its policy, and the addresses the lookups it allowed returned.

    ``resolved`` is what a hostname allowlist admits at connect: the check there sees the
    address a name resolved to, not the name, so without it a listed name would be
    refused its own address. An airgap is opened once per guarded call (once per step of
    a generator tool), so an admission never outlives the call or reaches another one.
    """

    policy: NetworkPolicy
    resolved: set[str] = field(default_factory=set)


# The airgaps open in the current context, outermost first. A ContextVar, so each thread
# and each asyncio task has its own: until 0.10.28 this was a threading.local, which every
# task on a thread shared.
_active_airgaps: ContextVar[tuple[_AirgapFrame, ...]] = ContextVar(
    "agent_airlock_network_airgaps", default=()
)

# The functions the interceptors replaced, by interceptor name, saved for restoration.
# Kept after an uninstall, so a call already inside an interceptor still completes.
_originals: dict[str, Any] = {}
_socket_patched = False
# Re-entrant, because the thread holding it can enter again: the garbage collector closes an
# abandoned guarded stream wherever it runs (``core._guard_stream``), and that cleanup opens
# and closes an airgap. Until 0.10.36 this was a plain Lock, and such a thread waited on itself.
_patch_lock = threading.RLock()

# Reference counting for socket interceptors
# Allows proper cleanup when last context manager exits
_interceptor_ref_count = 0


def _get_current_policy() -> NetworkPolicy | None:
    """The policy of the innermost airgap open in the current context, or None."""
    frames = _active_airgaps.get()
    return frames[-1].policy if frames else None


def _set_current_policy(policy: NetworkPolicy | None) -> None:
    """Make ``policy`` the only airgap open in the current context (None: no airgap)."""
    _active_airgaps.set((_AirgapFrame(policy),) if policy is not None else ())


def _original(name: str) -> Any:
    """The function the interceptor called ``name`` replaced.

    Raises:
        RuntimeError: If the interceptors were never installed.
    """
    original = _originals.get(name)
    if original is None:
        raise RuntimeError(f"Socket interceptors not properly installed: no original {name}")
    return original


def _ensure_original_socket_methods() -> None:
    """Ensure original socket methods are available.

    Raises:
        RuntimeError: If socket interceptors are not properly installed.

    Note:
        This replaces assert statements to ensure checks work even when
        Python is run with -O (optimize) flag which removes asserts.
    """
    for name in ("socket.connect", "socket.connect_ex", "getaddrinfo"):
        _original(name)


def _is_host_allowed(host: str, policy: NetworkPolicy) -> bool:
    """Check if a host is allowed by the policy."""
    if not policy.allowed_hosts:
        return True  # No restriction

    # Check exact match and wildcard patterns
    for allowed in policy.allowed_hosts:
        if allowed == host:
            return True
        # Support wildcard subdomains (*.example.com)
        if allowed.startswith("*.") and host.endswith(allowed[1:]):
            return True

    return False


def _is_port_allowed(port: int, policy: NetworkPolicy) -> bool:
    """Check if a port is allowed by the policy."""
    if not policy.allowed_ports:
        return True  # No restriction
    return port in policy.allowed_ports


def _extract_host_port(address: Any) -> tuple[str | None, int | None]:
    """Extract host and port from a socket address."""
    if isinstance(address, tuple) and len(address) >= 2:
        return str(address[0]), int(address[1])
    return None, None


def _host_text(host: Any) -> str | None:
    """A looked-up or resolved host as the text the allowlist is compared with."""
    if host is None:
        return None
    if isinstance(host, bytes | bytearray):
        return bytes(host).decode("ascii", "replace")
    return str(host)


def _is_ip_literal(text: str | None) -> bool:
    """Whether ``text`` is an IPv4 or IPv6 address, which a forward lookup answers unasked."""
    if not text:
        return False
    try:
        ipaddress.ip_address(text)
    except ValueError:
        return False
    return True


def _blocked(
    operation: str,
    message: str,
    *,
    target: str,
    details: dict[str, Any],
    host: Any = None,
    port: int | None = None,
) -> NoReturn:
    """Log a refused network operation and raise its ``NetworkBlockedError``."""
    logger.warning(
        "network_blocked",
        operation=operation,
        # 0.20.0: masked like an argument (a host name can carry a known secret: the DNS
        # exfiltration shape, `<secret>.attacker.example`).
        host=None if host is None else _logged(host if isinstance(host, str) else repr(host)),
        port=port,
        reason=details["reason"],
    )
    raise NetworkBlockedError(message, operation=operation, target=target, details=details)


def _check_address(
    frames: tuple[_AirgapFrame, ...], address: Any, operation: str, noun: str
) -> None:
    """Refuse opening ``address`` unless every open airgap admits it.

    Nested airgaps intersect: an inner policy can only refuse more than an outer one.
    ``noun`` names what is being opened ("connection", "datagram") in the message.

    An empty host is this machine (the wildcard address), and no allowlist entry names it:
    a host allowlist refuses it. Until 0.10.28 an empty host skipped the host check, so
    ``connect(("", port))`` and ``http://:port/`` reached a local service through
    ``allowed_hosts=["api.example.com"]``. An address with no host at all, a Unix-domain
    socket's path, is refused only by ``allow_egress=False``.
    """
    host, port = _extract_host_port(address)
    for frame in frames:
        policy = frame.policy
        if not policy.allow_egress:
            _blocked(
                operation,
                f"Network egress blocked: {noun} to {address} denied",
                target=str(address),
                details={"reason": "egress_disabled"},
                host=host,
                port=port,
            )
        kind = _internal_address_kind(host, policy) if policy.block_private_ips else None
        if kind is not None:
            _blocked(
                operation,
                f"Network egress blocked: {noun} to an internal address ({kind}) denied",
                target=str(address),
                details={"reason": "private_address", "host": host, "kind": kind},
                host=host,
                port=port,
            )
        if host is not None and not (_is_host_allowed(host, policy) or host in frame.resolved):
            _blocked(
                operation,
                f"Network egress blocked: host '{host}' not in allowed list",
                target=str(address),
                details={
                    "reason": "host_not_allowed",
                    "host": host,
                    "allowed_hosts": policy.allowed_hosts,
                },
                host=host,
                port=port,
            )
        if port and not _is_port_allowed(port, policy):
            _blocked(
                operation,
                f"Network egress blocked: port {port} not in allowed list",
                target=str(address),
                details={
                    "reason": "port_not_allowed",
                    "port": port,
                    "allowed_ports": policy.allowed_ports,
                },
                host=host,
                port=port,
            )


def _internal_address_kind(host: str | None, policy: NetworkPolicy) -> str | None:
    """What makes ``host`` an internal address ``block_private_ips`` refuses, or None.

    The host is decoded through every encoding it could stand for
    (``metadata_ip_candidates``). A name, which ``connect`` resolves itself, is resolved
    here with the lookup the airgap replaced, and refused when it does not resolve; the
    connect then resolves it again, so a name rebound between the two lookups is the one
    case this leaves open (clients that look up first, then connect to the address, as
    ``socket.create_connection`` does, are not exposed to it). An empty host is this
    machine. Addresses on ``allowed_private_ips`` are admitted. A Unix-domain socket (no
    host) is not an address and is left to ``allow_egress``.
    """
    if host is None:
        return None
    text = host.split("%", 1)[0].strip("[]")
    if not text:
        return "this machine"
    exempt = {
        str(ip) for entry in policy.allowed_private_ips for ip in metadata_ip_candidates(entry)
    }
    # (1.2.1) the target is read for the IPv4 a NAT64 or SIIT address carries, unless the
    # address as written is exempt (an operator who lists `64:ff9b::a00:1` admits it), and
    # as a client that reads a leading-zero part as decimal reads it (macOS's connect reads
    # `010.0.0.1` as 10.0.0.1); the exempt list reads neither, so an allowed NAT64 form
    # never exempts the plain address
    candidates = set(metadata_ip_candidates(text))
    if not candidates or not all(str(ip) in exempt for ip in candidates):
        candidates |= _transition_candidates(text)
    decimal = decimal_ipv4(text)
    if decimal is not None:
        candidates.add(ipaddress.IPv4Address(decimal))
    if not candidates:
        try:
            infos = _original("getaddrinfo")(text, None)
        except (OSError, UnicodeError, ValueError):
            return "unresolvable name"
        for info in infos:
            candidates |= _transition_candidates(str(info[4][0]).split("%", 1)[0])
        if not candidates:
            return "unresolvable name"
    internal = {ip for ip in candidates if str(ip) not in exempt}
    if _CANONICAL_METADATA_IPS.intersection(internal):
        return "cloud metadata"
    if any(_is_private_ip(str(ip)) for ip in internal):
        return "private, loopback or link-local"
    return None


def _check_lookup(frames: tuple[_AirgapFrame, ...], host: Any, operation: str) -> None:
    """Refuse a name lookup of ``host`` unless every open airgap admits it.

    ``block_dns`` refuses every lookup that can ask DNS. A forward lookup of an IP literal
    asks nothing, so it is checked against the allowlists only: until 0.10.28 it was
    refused, and a numeric host allowlist with ``block_dns`` could not connect through
    ``urllib`` or ``http.client``, which look up even an address. An empty or missing host
    is looked up on this machine; it is not checked against a host allowlist here, since
    nothing it returns is admitted at connect (:func:`_checked_lookup`).
    """
    text = _host_text(host)
    for frame in frames:
        policy = frame.policy
        if policy.block_dns and not (operation == "dns_lookup" and _is_ip_literal(text)):
            _blocked(
                operation,
                f"DNS lookup blocked: resolution of '{host}' denied",
                target=str(host),
                details={"reason": "dns_blocked"},
                host=host,
            )
        if not policy.allow_egress:
            _blocked(
                operation,
                "DNS lookup blocked: egress disabled",
                target=str(host),
                details={"reason": "egress_disabled"},
                host=host,
            )
        if text and not (_is_host_allowed(text, policy) or text in frame.resolved):
            _blocked(
                operation,
                f"DNS lookup blocked: host '{host}' not in allowed list",
                target=str(host),
                details={"reason": "host_not_allowed", "host": text},
                host=host,
            )


def _admit(frames: tuple[_AirgapFrame, ...], addresses: Iterable[Any]) -> None:
    """Admit at connect the addresses returned by a lookup every open airgap allowed.

    Only the open airgaps of the current call record them. A listed name that resolves
    to an internal address (127.0.0.1, 169.254.169.254) gets that address admitted with
    it: keeping a tool off internal addresses is the job of ``block_private_ips``, which
    ``_check_address`` applies at connect whatever the allowlist admitted, and of
    ``EndpointPolicy`` and the SSRF egress guard (``ssrf_egress_guard``) before the call.
    """
    hosts = [text for address in addresses if (text := _host_text(address))]
    for frame in frames:
        if frame.policy.allowed_hosts:
            frame.resolved.update(hosts)


def _resolved_addresses(infos: Any) -> list[Any]:
    """The addresses in ``getaddrinfo`` results."""
    addresses: list[Any] = []
    for info in infos or ():
        with contextlib.suppress(IndexError, KeyError, TypeError):
            addresses.append(info[4][0])
    return addresses


def _sockaddr_host(sockaddr: Any) -> Any:
    """The host of a ``getnameinfo`` socket address, or None."""
    if isinstance(sockaddr, tuple) and sockaddr:
        return sockaddr[0]
    return None


def _numeric_host_only(flags: Any) -> bool:
    """Whether ``getnameinfo`` was asked only to format the address, which looks up nothing."""
    return isinstance(flags, int) and bool(flags & socket.NI_NUMERICHOST)


def _blocked_connect(self: socket.socket, address: Any) -> None:
    """Intercepted socket.connect that enforces network policy."""
    frames = _active_airgaps.get()
    if frames:
        _check_address(frames, address, "connect", "connection")
    _original("socket.connect")(self, address)


def _blocked_connect_ex(self: socket.socket, address: Any) -> int:
    """Intercepted socket.connect_ex that enforces network policy."""
    frames = _active_airgaps.get()
    if frames:
        _check_address(frames, address, "connect_ex", "connection")
    return int(_original("socket.connect_ex")(self, address))


def _blocked_sendto(self: socket.socket, data: Any, *args: Any) -> int:
    """Intercepted socket.sendto, ``sendto(data, address)`` or ``sendto(data, flags, address)``.

    A datagram needs no connect, so until 0.10.28 UDP went out under any airgap.
    """
    frames = _active_airgaps.get()
    if frames and args:
        _check_address(frames, args[-1], "sendto", "datagram")
    return int(_original("socket.sendto")(self, data, *args))


def _blocked_sendmsg(self: socket.socket, buffers: Any, *args: Any) -> int:
    """Intercepted socket.sendmsg, ``sendmsg(buffers[, ancdata[, flags[, address]]])``."""
    frames = _active_airgaps.get()
    if frames and len(args) >= 3 and args[2] is not None:
        _check_address(frames, args[2], "sendmsg", "datagram")
    return int(_original("socket.sendmsg")(self, buffers, *args))


def _is_own_host_name(host: Any) -> bool:
    """Whether ``host`` is this machine's own name, ``socket.gethostname()``.

    Looking it up carries nothing from the call, and ``socket.getfqdn()`` (so ``smtplib``
    and ``email.utils.make_msgid()``) and ``gethostbyname(gethostname())`` depend on it.
    """
    text = _host_text(host)
    if not text:
        return False
    try:
        own = socket.gethostname()
    except OSError:
        return False
    return text.lower() == own.lower()


def _checked_lookup(host: Any, operation: str) -> tuple[_AirgapFrame, ...]:
    """Check a lookup of ``host`` against the open airgaps, and return the ones checked.

    Raises ``NetworkBlockedError`` when one of them refuses it. Returns no airgaps when
    none is open, or when ``host`` is this machine's own name, which is looked up
    unchecked (``_is_own_host_name``) and admits nothing at connect. Nor does a lookup of
    an empty or missing host: it answers with this machine's loopback or wildcard
    address, which no allowlist entry named. Until 0.10.28 that answer was admitted, so
    ``create_connection(("", port))`` reached a local service through a host allowlist.
    """
    frames = _active_airgaps.get()
    if not frames or _is_own_host_name(host):
        return ()
    _check_lookup(frames, host, operation)
    return frames if _host_text(host) else ()


def _blocked_getaddrinfo(
    host: Any,
    port: Any,
    family: int = 0,
    type: int = 0,
    proto: int = 0,
    flags: int = 0,
) -> list[Any]:
    """Intercepted socket.getaddrinfo that enforces DNS blocking.

    The parameters keep the standard library's names, so ``type=`` passed by keyword
    works (until 0.10.28 it was ``type_`` here, and ``type=`` raised under an airgap).
    """
    frames = _checked_lookup(host, "dns_lookup")
    infos = _original("getaddrinfo")(host, port, family, type, proto, flags)
    _admit(frames, _resolved_addresses(infos))
    return infos  # type: ignore[no-any-return]


def _blocked_gethostbyname(hostname: Any) -> Any:
    """Intercepted socket.gethostbyname (a lookup the airgap did not see until 0.10.28)."""
    frames = _checked_lookup(hostname, "dns_lookup")
    address = _original("gethostbyname")(hostname)
    _admit(frames, [address])
    return address


def _blocked_gethostbyname_ex(hostname: Any) -> Any:
    """Intercepted socket.gethostbyname_ex."""
    frames = _checked_lookup(hostname, "dns_lookup")
    result = _original("gethostbyname_ex")(hostname)
    _admit(frames, result[2])
    return result


def _blocked_gethostbyaddr(ip_address: Any) -> Any:
    """Intercepted socket.gethostbyaddr, which also resolves a name it is given."""
    frames = _checked_lookup(ip_address, "reverse_dns_lookup")
    result = _original("gethostbyaddr")(ip_address)
    _admit(frames, result[2])
    return result


def _blocked_getnameinfo(sockaddr: Any, flags: Any) -> Any:
    """Intercepted socket.getnameinfo. With ``NI_NUMERICHOST`` it only formats the address."""
    if not _numeric_host_only(flags):
        _checked_lookup(_sockaddr_host(sockaddr), "reverse_dns_lookup")
    return _original("getnameinfo")(sockaddr, flags)


async def _airgapped_loop_getaddrinfo(
    self: Any,
    host: Any,
    port: Any,
    *,
    family: int = 0,
    type: int = 0,
    proto: int = 0,
    flags: int = 0,
) -> Any:
    """asyncio's ``loop.getaddrinfo``, checked in the calling task's context.

    The loop runs the lookup in its default executor, a thread the call's context does
    not reach, so ``socket.getaddrinfo`` there sees no airgap. Checking here, before the
    hand-off, refuses it in the task that asked (until 0.10.28 an async tool's lookup,
    and every async HTTP client's, went out under any airgap).
    """
    frames = _checked_lookup(host, "dns_lookup")
    infos = await _original("loop.getaddrinfo")(
        self, host, port, family=family, type=type, proto=proto, flags=flags
    )
    _admit(frames, _resolved_addresses(infos))
    return infos


async def _airgapped_loop_getnameinfo(self: Any, sockaddr: Any, flags: int = 0) -> Any:
    """asyncio's ``loop.getnameinfo``, checked in the calling task's context."""
    if not _numeric_host_only(flags):
        _checked_lookup(_sockaddr_host(sockaddr), "reverse_dns_lookup")
    return await _original("loop.getnameinfo")(self, sockaddr, flags)


def _patch_targets() -> list[tuple[str, Any, str, Any]]:
    """``(name, owner, attribute, interceptor)`` for every function the airgap replaces."""
    loop_class = asyncio.base_events.BaseEventLoop
    targets: list[tuple[str, Any, str, Any]] = [
        ("socket.connect", socket.socket, "connect", _blocked_connect),
        ("socket.connect_ex", socket.socket, "connect_ex", _blocked_connect_ex),
        ("socket.sendto", socket.socket, "sendto", _blocked_sendto),
        ("getaddrinfo", socket, "getaddrinfo", _blocked_getaddrinfo),
        ("gethostbyname", socket, "gethostbyname", _blocked_gethostbyname),
        ("gethostbyname_ex", socket, "gethostbyname_ex", _blocked_gethostbyname_ex),
        ("gethostbyaddr", socket, "gethostbyaddr", _blocked_gethostbyaddr),
        ("getnameinfo", socket, "getnameinfo", _blocked_getnameinfo),
        ("loop.getaddrinfo", loop_class, "getaddrinfo", _airgapped_loop_getaddrinfo),
        ("loop.getnameinfo", loop_class, "getnameinfo", _airgapped_loop_getnameinfo),
    ]
    if hasattr(socket.socket, "sendmsg"):  # not on Windows
        targets.append(("socket.sendmsg", socket.socket, "sendmsg", _blocked_sendmsg))
    return targets


def _restore_originals() -> None:
    """Put back every function the interceptors replaced.

    Call with ``_patch_lock`` held and ``_socket_patched`` False. Stops when an airgap this
    thread opened part-way (see ``_install_socket_interceptors``) has patched them again.
    """
    for name, owner, attribute, _interceptor in _patch_targets():
        original = _originals.get(name)
        if _socket_patched:
            return
        if original is not None:
            setattr(owner, attribute, original)


def _install_socket_interceptors() -> None:
    """Install socket interceptors globally with reference counting (thread-safe).

    Uses reference counting to track how many contexts are using interceptors.
    Interceptors are only installed on first reference and uninstalled when
    the last reference is released.

    The thread holding the lock can enter this, or the uninstall, again at any point: the
    garbage collector closing an abandoned guarded stream, or a signal handler. So an
    interceptor is never saved as an original, the flag changes before the functions are put
    back, and nothing here logs: a log sink's own lock may be the one this thread is inside
    (structlog's ``PrintLogger`` writes under a plain ``Lock``).
    """
    global _socket_patched, _interceptor_ref_count

    with _patch_lock:
        _interceptor_ref_count += 1

        if _socket_patched:
            return

        for name, owner, attribute, interceptor in _patch_targets():
            current = getattr(owner, attribute)
            if current is not interceptor:
                _originals[name] = current
                setattr(owner, attribute, interceptor)

        _socket_patched = True


def _uninstall_socket_interceptors() -> None:
    """Uninstall socket interceptors when ref count reaches 0 (thread-safe).

    Uses reference counting to ensure interceptors are only uninstalled
    when no contexts are using them. See ``_install_socket_interceptors`` on re-entry.
    """
    global _socket_patched, _interceptor_ref_count

    with _patch_lock:
        if _interceptor_ref_count > 0:
            _interceptor_ref_count -= 1

        if _interceptor_ref_count > 0 or not _socket_patched:
            return

        _socket_patched = False
        _restore_originals()


def _close_airgap(token: Token[tuple[_AirgapFrame, ...]]) -> None:
    """Close the airgap ``token`` opened, in the context it was opened in.

    An airgap held across a ``yield`` and closed from another context (a generator
    resumed by another task or thread) cannot be reset there. The context it was opened
    in keeps it, which can only refuse more; the current one is left as it is, since
    resetting a context this airgap was never opened in could drop that context's own.
    """
    try:
        _active_airgaps.reset(token)
    except (ValueError, RuntimeError) as e:
        logger.warning("network_airgap_closed_in_another_context", error=str(e))


@contextlib.contextmanager
def network_airgap(policy: NetworkPolicy | None = None) -> Generator[None, None, None]:
    """Context manager that enforces network policy during execution.

    The policy applies to the current context only: the thread or asyncio task that
    entered it, and the tasks it creates. Nested airgaps intersect, so an operation must
    be admitted by every open one. Uses reference counting to uninstall the socket
    interceptors when the last airgap in the process exits.

    Example:
        # Block all network access
        with network_airgap(NetworkPolicy(allow_egress=False)):
            result = dangerous_tool()  # Any network call raises NetworkBlockedError

        # Allow specific hosts only
        with network_airgap(NetworkPolicy(allowed_hosts=["api.internal"])):
            result = tool_that_calls_api()

    Args:
        policy: Network policy to enforce. Defaults to blocking all egress.

    Yields:
        None

    Raises:
        NetworkBlockedError: If code within the context attempts a blocked operation.
    """
    if policy is None:
        policy = NetworkPolicy(allow_egress=False)

    # Ensure interceptors are installed (increments ref count)
    _install_socket_interceptors()
    token = _active_airgaps.set((*_active_airgaps.get(), _AirgapFrame(policy)))

    try:
        yield
    finally:
        _close_airgap(token)
        # Decrement ref count, uninstall if last context
        _uninstall_socket_interceptors()


# Predefined policies for common use cases

NO_NETWORK_POLICY = NetworkPolicy(
    allow_egress=False,
    block_dns=True,
)
"""Complete network airgap - blocks all connections and DNS lookups."""


INTERNAL_ONLY_POLICY = NetworkPolicy(
    allow_egress=True,
    allowed_hosts=["localhost", "127.0.0.1", "::1", "*.internal", "*.local"],
    allowed_ports=[],  # All ports allowed for internal hosts
    block_dns=False,
)
"""Only allows connections to localhost and internal domains."""


HTTPS_ONLY_POLICY = NetworkPolicy(
    allow_egress=True,
    allowed_hosts=[],  # All hosts allowed
    allowed_ports=[443, 8443],  # HTTPS ports only
    block_dns=False,
)
"""Only allows HTTPS connections (ports 443, 8443)."""


def _reset_interceptors() -> None:
    """Reset all network interceptor state for testing.

    This function should only be used in tests to ensure isolation
    between test cases.
    """
    global _socket_patched, _interceptor_ref_count

    with _patch_lock:
        # Force uninstall if patched
        if _socket_patched:
            _socket_patched = False
            _restore_originals()

        _interceptor_ref_count = 0

    # Close every airgap open in the current context
    _set_current_policy(None)
