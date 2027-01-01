"""SSRF egress guard — deny-by-default outbound-target validation (v0.8.29+).

CVE-2026-47390 (CWE-918, SSRF-protection bypass): an agent egress filter that
validates the *literal hostname string* of an outbound URL — rather than the
**resolved IP** — is trivially bypassed. A target can encode loopback /
link-local / cloud-metadata addresses in a form the naive check does not
recognise but the OS resolver / HTTP client happily connects to:

- IPv4 loopback in alternate encodings: ``127.1``, decimal ``2130706433``,
  octal ``0177.0.0.1``, hex ``0x7f000001`` — all of which
  ``ipaddress.ip_address`` *rejects* (so a string allow/deny check waves them
  through) but ``socket.inet_aton`` (and therefore ``curl`` / ``requests`` /
  the kernel) resolves straight back to ``127.0.0.1``.
- IPv6 loopback / IPv4-mapped: ``::1``, ``[::1]``, ``::ffff:127.0.0.1``,
  ``0:0:0:0:0:0:0:1``.
- Link-local + cloud metadata: ``169.254.0.0/16`` (incl. the AWS/GCP/Azure
  IMDS address ``169.254.169.254``), ``fd00::/8``, ``fe80::/10``.
- DNS rebinding: a public-looking hostname whose A/AAAA record points at an
  internal address. The literal string is innocuous; only the **resolved IP**
  reveals the target.
- Since 0.10.36: Alibaba Cloud's metadata address ``100.100.100.200``, the shared
  address space ``100.64.0.0/10`` (RFC 6598, carrier-grade NAT, where that address
  sits) and multicast (``224.0.0.0/4``, ``ff00::/8``). Python calls ``100.100.100.200``
  neither private, global nor reserved, so no check above caught it, and the
  ``@fdcasj_dfew/md-doc-mcp`` malware (GHSA-m5xq-h2p4-962g) queries it at load.

This guard closes the class. It DENIES by default and FAILS CLOSED: every
candidate target is reduced to its canonical IP(s) — decoding the alternate
encodings above and **resolving hostnames via DNS at check time** — and any IP in a
loopback / link-local / metadata / unspecified range, or an RFC1918 private range not
on the operator allow-list, is refused *before* the fetch executes. A hostname that
cannot be resolved, or resolves to no address, is refused (fail-closed) unless the
operator opts out.

Two rules since 0.10.41:

- **Web schemes only.** A URL whose scheme is not ``http``, ``https``, ``ws`` or ``wss``
  is refused (``DENY_SCHEME``) unless ``allow_schemes`` names it. ``gopher://``,
  ``dict://``, ``ldap://``, ``ftp://`` and ``tftp://`` name a host like a web URL and
  reach a service an address check knows nothing about: anymd's ``read_pdf`` checked
  neither address nor scheme (CVE-2026-75519, CWE-918). A scheme with no host
  (``file:``, ``netdoc:``, ``jar:``) stays ``DENY_NO_HOST``.
- **The check covers the addresses it checked, nothing else.** An allowed decision lists
  them in ``checked_ips``. A client that resolves the name again before it connects can
  get another answer (DNS rebinding: a public address for the check, 127.0.0.1 for the
  fetch), and this guard cannot see that lookup. Wrap the fetch in
  :func:`agent_airlock.pinned_dns.pinned_resolution` (0.17.0), connect to one of
  ``checked_ips``, or hand them to the client's resolver.

Composition
-----------
Reuses :func:`agent_airlock.network.is_blocked_ipv6_range` (the CVE-2026-41361
IPv6 range set: IPv4-mapped, NAT64, 6to4, ULA, documentation) so the IPv6
coverage stays single-sourced. Adds the alternate-encoding IPv4 decoder and
DNS resolution that the existing `SafeURLValidator` / `EndpointPolicy`
string-level checks do not perform.

Primary source:
  https://www.cve.org/CVERecord?id=CVE-2026-47390
  https://cwe.mitre.org/data/definitions/918.html
"""

from __future__ import annotations

import dataclasses
import enum
import ipaddress
import itertools
import re
import socket
import types
from collections import UserString
from collections.abc import (
    Callable,
    ItemsView,
    Iterable,
    KeysView,
    Mapping,
    Sequence,
    Set,
    ValuesView,
)
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlparse

from pydantic import BaseModel

from ._arg_walk import (
    MAX_DEPTH,
    ArgumentName,
    ArgumentNestingError,
    is_framework_object,
    url_text,
)
from ._log import structlog
from ._url_host import (
    authority_problem,
    decimal_ipv4,
    file_url_with_host,
    host_spellings,
    unreadable_spellings,
    web_url_host,
    whatwg_ipv4,
    whatwg_trimmed,
)
from .exceptions import AirlockError
from .network import (
    _normalized_schemes,
    authority_has_differential,
    is_blocked_ipv6_range,
)
from .safe_types import (
    _CANONICAL_METADATA_IPS,
    _METADATA_HOSTNAMES,
    _answer_address,
    _ip_candidates,
)

logger = structlog.get_logger("agent-airlock.ssrf_egress_guard")


def _logged(value: object) -> str:
    """``value`` for a log line, masked as an audit preview is (0.20.0: the default
    detectors and the call's known secrets; until then it was logged as given), a lone
    surrogate written as its escape (1.3.8: ``gopher://\\ud800/`` made the scheme refusal's
    own log line raise ``UnicodeEncodeError`` on a strict UTF-8 stream)."""
    from .audit import masked_for_log

    return masked_for_log(value).encode("utf-8", "backslashreplace").decode("utf-8")


# A resolver maps a hostname to a list of IP strings. Injected for testing /
# to defeat-test DNS rebinding deterministically; defaults to the system
# resolver via :func:`_default_resolver`.
Resolver = Callable[[str], list[str]]

# Cloud-metadata addresses, called out for a precise explain trace. Single-sourced from
# ``safe_types._CANONICAL_METADATA_IPS`` (V0.10.36), which ``NetworkPolicy`` reads too:
# until then this list lacked Alibaba Cloud's 100.100.100.200, outside link-local.
_METADATA_IPS = frozenset(str(ip) for ip in _CANONICAL_METADATA_IPS if ip.version == 4)

#: RFC 6598 shared address space (carrier-grade NAT). Neither private nor global to
#: Python, so it needs its own check.
_SHARED_ADDRESS_SPACE = ipaddress.IPv4Network("100.64.0.0/10")

_IPv4 = ipaddress.IPv4Address
_IPv6 = ipaddress.IPv6Address


class SSRFEgressVerdict(str, enum.Enum):
    """Stable reason codes for :class:`SSRFEgressDecision`."""

    ALLOW = "allow"
    ALLOW_HOST_ALLOWLISTED = "allow_host_allowlisted"
    DENY_LOOPBACK = "deny_loopback"
    DENY_LINK_LOCAL = "deny_link_local"
    DENY_METADATA = "deny_metadata"
    DENY_UNSPECIFIED = "deny_unspecified"
    DENY_PRIVATE = "deny_private_rfc1918"
    DENY_SHARED_ADDRESS = "deny_shared_address_cgnat"
    DENY_MULTICAST = "deny_multicast"
    DENY_IPV6_INTERNAL = "deny_ipv6_internal"
    DENY_RESERVED = "deny_reserved"
    DENY_UNRESOLVABLE = "deny_unresolvable"
    DENY_NO_HOST = "deny_no_host"
    DENY_MALFORMED_AUTHORITY = "deny_malformed_authority"
    DENY_SCHEME = "deny_scheme"
    DENY_UNINSPECTABLE = "deny_uninspectable"


#: Refusals of input no check could read (1.3.8): shadow mode never waives them
#: (``core._UNDECIDABLE``), so a guard reports one before any other refusal of the call.
_UNREAD_VERDICTS = frozenset(
    {SSRFEgressVerdict.DENY_MALFORMED_AUTHORITY, SSRFEgressVerdict.DENY_UNINSPECTABLE}
)


@dataclass(frozen=True)
class SSRFEgressDecision:
    """Outcome of a single :meth:`SSRFEgressGuard.check_url` call.

    Mirrors the v0.7.x / v0.8.x guard decision family — exposes
    ``allowed: bool`` for chain-friendly composition.

    Attributes:
        allowed: True iff the target is safe to fetch. False = fail-closed.
        verdict: A stable :class:`SSRFEgressVerdict` value.
        host: The literal host extracted from the URL (as written).
        resolved_ip: On a denial, the canonical IP that tripped the rule; on an
            allowed IP literal, that IP; ``None`` for an allowed host name, a refused
            scheme or no host.
        encoding: How ``host`` encoded that IP (``"hex_ipv4"`` /
            ``"decimal_ipv4"`` / ``"octal_ipv4"`` / ``"short_ipv4"`` /
            ``"canonical"`` / ``"dns"``), or ``None``.
        explain: A 3-line audit trace (rule / resolved IP / encoding) on a
            denial — so every deny is explainable.
        fix_hints: Operator/LLM-actionable remediation hints.
        checked_ips: On an allow, every canonical address the guard checked (V0.10.41):
            the IP literal, or each address the host name resolved to. Connect to one
            of these, or pass them to the client's resolver: a client that resolves
            the name again can be handed another address (DNS rebinding) that this
            check never saw. Empty on a denial, and on an allow that checked no
            address (``deny_on_resolution_failure=False`` admitting a host that did not
            resolve, or an allowlisted name that did not resolve).
        pins: On an allow from :meth:`check` (1.4.0), ``(host, checked_ips)`` for every
            URL it admitted, in the order read; a host it admitted without checking an
            address (``deny_on_resolution_failure=False``, an allowlisted name that did
            not resolve, a value read only by its shape that did not resolve) has no
            addresses. ``@Airlock`` pins the tool's lookups of those hosts to them while
            it runs, when the guard is bound to the policy (``SecurityPolicy.guards``), so
            a host with none fails its lookup. Empty elsewhere.
    """

    allowed: bool
    verdict: SSRFEgressVerdict
    host: str | None = None
    resolved_ip: str | None = None
    encoding: str | None = None
    explain: list[str] = field(default_factory=list)
    fix_hints: list[str] = field(default_factory=list)
    checked_ips: tuple[str, ...] = ()
    pins: tuple[tuple[str, tuple[str, ...]], ...] = ()


class SSRFEgressBlocked(AirlockError):
    """Raised on a denied outbound target (fail-closed).

    Carries the :class:`SSRFEgressDecision` and exposes ``explain`` +
    ``fix_hints`` so an upstream airlock layer can audit and self-heal.

    Attributes:
        decision: The decision that triggered the refusal.
        explain: The 3-line audit trace.
        fix_hints: Operator/LLM-actionable remediation hints.
    """

    def __init__(self, decision: SSRFEgressDecision) -> None:
        self.decision = decision
        self.explain = decision.explain
        self.fix_hints = decision.fix_hints
        detail = decision.explain[0] if decision.explain else "SSRF egress denied"
        super().__init__(detail)


def _default_resolver(host: str) -> list[str]:
    """Resolve ``host`` to its A/AAAA addresses via the system resolver."""
    infos = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
    out: list[str] = []
    for info in infos:
        addr = info[4][0]
        if isinstance(addr, str):
            # Strip any IPv6 scope id (``fe80::1%en0`` -> ``fe80::1``).
            out.append(addr.split("%", 1)[0])
    return out


def _classify_ipv4_encoding(host: str) -> str:
    """Label how an alternate-encoding IPv4 literal was written (for the trace)."""
    h = host.lower()
    if "0x" in h:
        return "hex_ipv4"
    if "." not in h and h.isdigit():
        return "decimal_ipv4"
    octets = h.split(".")
    if any(len(o) > 1 and o.startswith("0") and o.isdigit() for o in octets):
        return "octal_ipv4"
    if h.count(".") < 3:
        return "short_ipv4"
    return "alt_ipv4"


def _literal_ips(host: str) -> list[tuple[_IPv4 | _IPv6, str]]:
    """Every address a client may read the literal ``host`` as (1.2.1): the one
    :func:`_decode_literal_ip` gives, and the WHATWG reading (``0x`` is 0.0.0.0, which
    ``inet_aton`` refuses) and the all-decimal one of a part with a leading zero
    (``010.0.0.1`` is 10.0.0.1 to Java's ``InetAddress``) where they differ, each of every
    spelling a client folds the host to (``%30x7f.1``, fullwidth digits, ``。``). Empty for a
    name."""
    found: list[tuple[_IPv4 | _IPv6, str]] = []
    literal = _decode_literal_ip(host)
    if literal is not None:
        found.append(literal)
    stripped = host.strip().strip("[]")
    for spelling in sorted({stripped, *host_spellings(stripped)}):
        for reading, label in (
            (whatwg_ipv4(spelling), "whatwg_ipv4"),
            (decimal_ipv4(spelling), "leading_zero_decimal"),
        ):
            if reading is not None and all(
                int(ip) != reading or ip.version != 4 for ip, _ in found
            ):
                found.append((ipaddress.IPv4Address(reading), label))
    return found


def _decode_literal_ip(host: str) -> tuple[_IPv4 | _IPv6, str] | None:
    """Decode ``host`` to a canonical IP + encoding label, or ``None`` if it is a name.

    Tries canonical parsing first (``ipaddress``), then the lenient
    ``socket.inet_aton`` path that accepts the hex / octal / decimal / short
    IPv4 forms an HTTP client would connect to but ``ipaddress`` rejects.
    """
    stripped = host.strip().strip("[]")
    try:
        return ipaddress.ip_address(stripped), "canonical"
    except ValueError:
        pass
    # Alternate IPv4 encodings: inet_aton mirrors what curl / the kernel do.
    try:
        packed = socket.inet_aton(stripped)
    except (OSError, ValueError, UnicodeError):  # (1.2.1) a NUL or lone surrogate raised
        return None
    return ipaddress.IPv4Address(packed), _classify_ipv4_encoding(stripped)


#: Cloud metadata addresses as parsed objects, so a resolved address is compared
#: canonically (``fd00:ec2:0:0:0:0:0:254`` == ``fd00:ec2::254``). The list and its sources
#: are in ``safe_types``.
_METADATA_IP_OBJS = _CANONICAL_METADATA_IPS


def _is_metadata_ip(ip: _IPv4 | _IPv6) -> bool:
    """True iff ``ip`` is a cloud metadata (IMDS) address, compared canonically: the address
    itself or, since 1.3.15, one it carries (IPv4-mapped, 6to4, Teredo, NAT64, SIIT) or
    names with a zone, as ``EndpointPolicy`` reads an answer."""
    return bool(_METADATA_IP_OBJS & _ip_candidates(frozenset({str(ip)})))


def _blocked_reason(ip: _IPv4 | _IPv6) -> tuple[SSRFEgressVerdict, str] | None:
    """Classify ``ip`` against the blocked egress ranges; ``None`` if public."""
    if str(ip) in _METADATA_IPS:
        return SSRFEgressVerdict.DENY_METADATA, "cloud metadata (IMDS) address"
    if ip.is_loopback:
        return SSRFEgressVerdict.DENY_LOOPBACK, "loopback (127.0.0.0/8 or ::1)"
    if ip.is_link_local:
        return SSRFEgressVerdict.DENY_LINK_LOCAL, "link-local (169.254.0.0/16 or fe80::/10)"
    if ip.is_unspecified:
        return SSRFEgressVerdict.DENY_UNSPECIFIED, "unspecified (0.0.0.0 or ::)"
    if isinstance(ip, ipaddress.IPv6Address) and is_blocked_ipv6_range(str(ip)):
        return SSRFEgressVerdict.DENY_IPV6_INTERNAL, "internal IPv6 (ULA / mapped / NAT64 / 6to4)"
    if isinstance(ip, ipaddress.IPv6Address) and ip.is_site_local:
        # Deprecated (RFC 3879), still routed inside a site, not private to Python (0.10.36).
        return SSRFEgressVerdict.DENY_IPV6_INTERNAL, "internal IPv6 (site-local fec0::/10)"
    if ip.is_private:
        return SSRFEgressVerdict.DENY_PRIVATE, "RFC1918 private (10/8, 172.16/12, 192.168/16)"
    if isinstance(ip, ipaddress.IPv4Address) and ip in _SHARED_ADDRESS_SPACE:
        return (
            SSRFEgressVerdict.DENY_SHARED_ADDRESS,
            "shared address space (100.64.0.0/10, carrier-grade NAT)",
        )
    if ip.is_multicast:
        return SSRFEgressVerdict.DENY_MULTICAST, "multicast (224.0.0.0/4 or ff00::/8)"
    # IETF-reserved / not-yet-allocated space (e.g. IPv6 200::/7, 400::/6 … fe00::/9, or
    # IPv4 240.0.0.0/4) is not globally routable; where a target resolves into it, a fetch
    # is at best undefined and at worst a path to an internal listener. Deny it — the
    # specific ranges above already win, so this only catches what they miss. Adaptive
    # red-team wave 2 (v0.10.25).
    if ip.is_reserved:
        return (
            SSRFEgressVerdict.DENY_RESERVED,
            "IETF-reserved / unallocated (not globally routable)",
        )
    return None


#: A string the recursive argument scan checks: it starts with a scheme and ``//``, the
#: scheme possibly wrapping another (``jar:http://``). Until 0.10.41 the scan read six
#: schemes only, so ``dict://`` or ``ldap://`` in an argument was never checked at all.
_URL_SHAPED = re.compile(r"[a-z][a-z0-9+.-]*:(?:[a-z][a-z0-9+.-]*:)*//", re.IGNORECASE)


class SSRFEgressGuard:
    """Deny-by-default egress guard for the SSRF-protection-bypass class.

    Runs on every tool-call argument that resolves to a URL/host. Decodes
    alternate-encoding IP literals, resolves hostnames to their IP(s), and
    refuses any target in a loopback / link-local / metadata / unspecified
    range, an RFC1918 private range, the shared address space or a multicast range
    not on ``allow_internal_hosts`` — BEFORE the fetch executes.

    Args:
        allow_internal_hosts: Hosts (literal hostname or IP string,
            case-insensitive) that legitimate internal tools may reach. A
            target whose written host OR any resolved IP is on this list is
            allowed. Empty (default) allows no internal target.
        resolver: Hostname → list-of-IP-strings resolver. Defaults to the
            system resolver. Inject a stub to test DNS-rebinding handling.
        deny_on_resolution_failure: When True (default), a hostname that
            cannot be resolved, or resolves to no address, is refused (fail-closed).
            Set False to allow unresolvable hosts through to the client's own error
            handling; such an allow carries no ``checked_ips``.
        advisory: Advisory / CVE id surfaced in deny ``fix_hints``.
        allow_schemes: The URL schemes :meth:`check_url` admits (V0.10.41),
            case-insensitive. ``None`` (default) admits ``http``, ``https``, ``ws`` and
            ``wss``; a value replaces that set, so ``("ftp",)`` admits ``ftp`` and
            refuses ``http``. Name every scheme the tool needs. A bare host or a
            ``//host`` target has no scheme and is not judged by this list.

    Rebinding: the guard resolves a host name when it checks it, and an allowed
    decision lists what it checked in ``checked_ips``. Connect to one of those
    addresses (or give them to your HTTP client's resolver). A client that resolves
    the name again after the allow can be handed another address, and nothing this
    guard checked covers it. An allow from :meth:`check` carries no ``checked_ips``;
    call :meth:`check_url` on the URL you fetch.

    Raises:
        TypeError: ``allow_internal_hosts`` or ``allow_schemes`` is a bare ``str``, or
            ``allow_schemes`` holds something that is not a ``str``.
    """

    def __init__(
        self,
        *,
        allow_internal_hosts: Iterable[str] | None = None,
        resolver: Resolver | None = None,
        deny_on_resolution_failure: bool = True,
        advisory: str | None = "CVE-2026-47390",
        allow_schemes: Iterable[str] | None = None,
    ) -> None:
        if isinstance(allow_internal_hosts, str):
            raise TypeError(
                "allow_internal_hosts must be an iterable of str, not a bare str: "
                f"{allow_internal_hosts!r}"
            )
        self._allow_hosts: frozenset[str] = frozenset(
            h.strip().lower() for h in (allow_internal_hosts or ())
        )
        self._allow_schemes = _normalized_schemes(allow_schemes, field_name="allow_schemes")
        self._resolver = resolver or _default_resolver
        self._deny_on_resolution_failure = deny_on_resolution_failure
        self._advisory = advisory

    @property
    def allow_internal_hosts(self) -> frozenset[str]:
        """The normalized internal-host allow-list."""
        return self._allow_hosts

    @property
    def allow_schemes(self) -> frozenset[str]:
        """The URL schemes :meth:`check_url` admits, lower-cased."""
        return self._allow_schemes

    def check_url(self, url: str) -> SSRFEgressDecision:
        """Decide whether ``url`` is a safe outbound target.

        Args:
            url: The candidate URL (or bare host) the tool would fetch.

        Returns:
            :class:`SSRFEgressDecision`. ``allowed=False`` maps to a refusal
            of the egress, with a 3-line ``explain`` trace. Since 1.3.8 ``url`` is also
            read as a WHATWG client reads it (tabs and newlines dropped, C0 controls and
            spaces trimmed at its ends: ``http://169.254.169.254\x01`` is the metadata
            address to it), and refused when either reading is.
        """
        decision = self._check_one(url)
        trimmed = whatwg_trimmed(url)
        if trimmed == url.strip():
            return decision
        if not decision.allowed:
            # (1.3.8) a reading no check could read is the reason, before a refusal shadow
            # mode waives: the other reading is read for that alone (no lookup)
            if decision.verdict in _UNREAD_VERDICTS:
                return decision
            return self._unreadable(trimmed) or decision
        other = self._check_one(trimmed)
        return decision if other.allowed else other

    def _unread_reading(self, url: str) -> SSRFEgressDecision | None:
        """The refusal of a reading of ``url`` (as written, or as a WHATWG client trims it)
        that no check here can read, or None (1.3.8). Reads text only: no lookup."""
        unread = self._unreadable(url)
        trimmed = whatwg_trimmed(url)
        if unread is None and trimmed != url.strip():
            unread = self._unreadable(trimmed)
        return unread

    def _check_one(self, url: str) -> SSRFEgressDecision:
        """:meth:`check_url` for one reading of ``url``."""
        unread = self._unreadable(url)
        if unread is not None:
            return unread
        scheme, host = self._parse_target(url)
        if not host:
            return SSRFEgressDecision(
                allowed=False,
                verdict=SSRFEgressVerdict.DENY_NO_HOST,
                host=None,
                explain=[
                    "rule=no_host: could not extract a host from the target",
                    f"target={url!r}",
                    "encoding=n/a",
                ],
                fix_hints=self._hints("Provide an explicit http(s) URL with a host."),
            )
        # Before the allowlist and before any lookup: gopher:// to an allowlisted internal
        # host is the request this rule exists to refuse (CVE-2026-75519 class).
        if scheme is not None and scheme not in self._allow_schemes:
            return self._deny_scheme(url, host, scheme)
        return self._check_host(host)

    def _unreadable(self, url: str) -> SSRFEgressDecision | None:
        """The refusal of ``url`` when no reading of its host can be judged, or None
        (1.3.8: before the scheme and the allowlist, so a refusal shadow mode waives never
        stands in front of it, as ``gopher://%00/``'s scheme did). Reads text only."""
        # A backslash or control char in the authority parses to one host here
        # (urllib) and another in a WHATWG client, so it could smuggle an
        # allowlisted host string past a loopback/metadata target. Refuse before
        # the allowlist check. Adaptive red-team wave 1.
        if authority_has_differential(url):
            return SSRFEgressDecision(
                allowed=False,
                verdict=SSRFEgressVerdict.DENY_MALFORMED_AUTHORITY,
                host=None,
                explain=[
                    "rule=deny_malformed_authority: backslash/control char in URL authority",
                    f"target={url!r}",
                    "encoding=n/a",
                ],
                fix_hints=self._hints(
                    "Use a well-formed http(s) URL with no backslash or control "
                    "character in the host."
                ),
            )
        # (1.3.8) a host other parsers read differently, before the host is taken, the
        # scheme and allowlist checks and any lookup: `http:127.0.0.1/` is host `http` here
        # and 127.0.0.1 to a WHATWG client, `http://fd00:ec2::254:80/` host `fd00` here and
        # the IPv6 address to urllib, and `http:///127.0.0.1/` no host here and 127.0.0.1 to
        # curl and Node. A URL no parse here reads (`http://[]127.0.0.1/`, a fullwidth `@`)
        # is refused the same way: no reading of it is judged.
        problem = authority_problem(url, bare=self._bare(url))
        if problem is not None:
            return self._deny_malformed(problem)
        try:
            _, host = self._parse_target(url)
        except ValueError:
            return self._deny_malformed("a host the URL parser cannot read")
        if host and (
            "\x00" in host
            or any("\ud800" <= char <= "\udfff" for char in host)
            or unreadable_spellings(host_spellings(host.strip()))
        ):
            # (1.2.1) a NUL or lone surrogate made the readings below raise; (1.3.8) any
            # control character, a host that folds to nothing or an unassigned code point,
            # as the SafeURL and EndpointPolicy deny checks refuse them: with a resolver that
            # answered, `169.254.169.254\x01` was looked up as a name and allowed. (1.3.8)
            # Before the allowlist: an operator's list names readable hosts.
            return SSRFEgressDecision(
                allowed=False,
                verdict=SSRFEgressVerdict.DENY_MALFORMED_AUTHORITY,
                host=None,
                explain=[
                    "rule=deny_malformed_authority: a control character, lone surrogate or "
                    "unreadable spelling in the host",
                    "target=<unreadable>",
                    "encoding=n/a",
                ],
                fix_hints=self._hints("Use a well-formed host."),
            )
        return None

    def _check_host(self, host: str) -> SSRFEgressDecision:
        """The rest of :meth:`_check_one`, for a readable ``host`` of an admitted scheme."""
        host_l = host.strip().lower()
        # Explicit operator escape hatch — the written host is trusted. The hatch is for
        # private ranges; it must not open the metadata address by rebinding. A metadata
        # IP literal the operator wrote in the allowlist itself stays allowed (they named
        # it); a *name* on the allowlist is resolved first and refused if any address is
        # the metadata address (CVE-2026-120492 class).
        if host_l in self._allow_hosts:
            literal_ip = _decode_literal_ip(host)
            if literal_ip is None:
                return self._allowlisted_name(host)
            return SSRFEgressDecision(
                allowed=True,
                verdict=SSRFEgressVerdict.ALLOW_HOST_ALLOWLISTED,
                host=host,
                checked_ips=(str(literal_ip[0]),),
            )

        named = self._named_internal(host)
        if named is not None:
            return named
        literal = _decode_literal_ip(host)
        # (1.2.1) another client's reading of the literal only ever refuses: an internal
        # one denies (`0x`, which inet_aton reads as no address; `010.0.0.1`, 10.0.0.1 to
        # Java's InetAddress), and the decision is still inet_aton's, or the lookup's for a host
        # it reads as a name
        for ip, encoding in _literal_ips(host):
            if (literal is not None and ip == literal[0]) or str(ip) in self._allow_hosts:
                continue  # inet_aton's reading is decided below; an allowed address passes
            blocked = _blocked_reason(ip)
            if blocked is not None:
                return self._deny(host, ip, encoding, *blocked)
        if literal is not None:
            ip, encoding = literal
            return self._decide_ip(host, ip, encoding)

        # A hostname: resolve and evaluate EVERY resolved address (rebinding).
        return self._decide_hostname(host)

    def _decide_hostname(self, host: str) -> SSRFEgressDecision:
        try:
            addrs = self._resolver(host)
        except (OSError, ValueError) as exc:
            # ValueError covers UnicodeError, which the IDNA codec raises for an empty or
            # over-long label (``a..b.example``): no resolver can answer for such a host,
            # so it takes the unresolvable branch instead of escaping as an exception.
            return self._unresolvable(host, f"error {exc}")
        if addrs is None or isinstance(addrs, str | bytes):  # a string is not a list of them
            return self._unreadable_answer(host)
        checked: list[str] = []
        for addr in addrs:
            if not isinstance(addr, str):
                return self._unreadable_answer(host)
            if not addr.strip():
                continue  # a blank line of a resolver's output names nothing
            # A resolved address is canonical, but a rebind could hand back an
            # alternate encoding too — decode defensively.
            decoded = _decode_literal_ip(addr)
            if decoded is None:
                return self._unreadable_answer(host)
            ip, _enc = decoded
            if str(ip) not in self._allow_hosts:
                blocked = _blocked_reason(ip)
                if blocked is not None:
                    verdict, reason = blocked
                    return self._deny(host, ip, "dns", verdict, reason)
            if _answer_address(addr) is None:
                return self._unreadable_answer(host)
            checked.append(str(ip))
        if not checked:
            # An empty answer, or none an address: nothing was checked, so an allow would
            # cover whatever the client's own lookup returns. Until 0.10.41 this allowed.
            return self._unresolvable(host, "it resolved to no address")
        return SSRFEgressDecision(
            allowed=True,
            verdict=SSRFEgressVerdict.ALLOW,
            host=host,
            checked_ips=tuple(dict.fromkeys(checked)),
        )

    def _unresolvable(self, host: str, why: str) -> SSRFEgressDecision:
        """``DENY_UNRESOLVABLE``, or an allow that checked nothing when the operator opted out."""
        if not self._deny_on_resolution_failure:
            return SSRFEgressDecision(allowed=True, verdict=SSRFEgressVerdict.ALLOW, host=host)
        return self._deny_unresolvable(host, why)

    def _lists(self, addr: str, ip: _IPv4 | _IPv6) -> bool:
        """Whether the allowlist names the address of a readable answer, its zone left out."""
        return str(ip) in self._allow_hosts or _answer_address(addr) in self._allow_hosts

    def _unreadable_answer(self, host: str) -> SSRFEgressDecision:
        """The refusal for an answer that is not a canonical address (1.3.15: ``010.0.0.1``,
        trailing text, an IPv4 zone): the host resolved, and nothing here can say to what, so
        ``deny_on_resolution_failure`` does not apply. Until then the answer was skipped."""
        return self._deny_unresolvable(
            host,
            "it resolved to an answer that is not an address",
            rule="host resolved to an answer this guard cannot read",
        )

    def _deny_unresolvable(
        self, host: str, why: str, *, rule: str = "host did not resolve"
    ) -> SSRFEgressDecision:
        return SSRFEgressDecision(
            allowed=False,
            verdict=SSRFEgressVerdict.DENY_UNRESOLVABLE,
            host=host,
            encoding="dns",
            explain=[
                f"rule=unresolvable: {rule}; failing closed",
                f"resolved_ip=<none> (host {host!r}, {why})",
                "encoding=dns",
            ],
            fix_hints=self._hints(
                "The target host could not be resolved; an SSRF guard refuses "
                "unverifiable targets by default.",
            ),
        )

    def _decide_ip(self, host: str, ip: _IPv4 | _IPv6, encoding: str) -> SSRFEgressDecision:
        if str(ip) in self._allow_hosts:
            return SSRFEgressDecision(
                allowed=True,
                verdict=SSRFEgressVerdict.ALLOW_HOST_ALLOWLISTED,
                host=host,
                checked_ips=(str(ip),),
            )
        blocked = _blocked_reason(ip)
        if blocked is None:
            return SSRFEgressDecision(
                allowed=True,
                verdict=SSRFEgressVerdict.ALLOW,
                host=host,
                resolved_ip=str(ip),
                checked_ips=(str(ip),),
            )
        verdict, reason = blocked
        return self._deny(host, ip, encoding, verdict, reason)

    def check(self, args: Mapping[str, object] | str | None) -> SSRFEgressDecision:
        """Scan tool-call arguments for URL-shaped values and check each.

        Args:
            args: A single URL string, or a mapping of argument name → value
                (values may nest dicts / lists). ``None`` = nothing to check.

        Returns:
            The first denying :class:`SSRFEgressDecision`, else an allow. A value is
            checked when it starts with a scheme and ``//`` (any scheme since 0.10.41),
            and since 1.3.8 as :class:`_CandidateWalk` reads it: a web scheme with no
            ``//``, a bare target with a host's shape under a URL-named key, a
            scheme-relative ``//host``. A value read only by its shape is not refused
            for a name that does not resolve. The allow carries no ``checked_ips``; since
            1.4.0 it lists each checked host's addresses in ``pins``, which ``@Airlock``
            holds the tool's lookups to while it runs. Outside ``@Airlock``, call
            :meth:`check_url` on the URL you fetch and pin that.

        Honest scope (1.3.8): a non-dict mapping that gives the same false answer from
        every view, an instance of any other class (a plain object, a ``__slots__`` object,
        a client a host passes), an ``Enum`` whose value is not a ``str``, a generator or
        iterator, an ``array``, and a custom iterable that raises are not read; a
        ``Sequence`` whose ``__getitem__`` raises ``SystemExit`` or ``KeyboardInterrupt``
        lets it propagate. Since 1.3.10 a ``SimpleNamespace`` (that class, not a subclass) is
        read by its attributes (:func:`_namespace_attributes`); one that holds itself, or
        past the walk's limits, is refused.
        """
        if args is None:
            return SSRFEgressDecision(allowed=True, verdict=SSRFEgressVerdict.ALLOW)
        walk = _CandidateWalk()
        try:
            candidates = walk.read(args)
        except ArgumentNestingError as exc:
            # (1.3.8) unreadable input is refused, never skipped, and never raises: a
            # 5,000-deep list or a dict holding itself raised RecursionError
            return self._deny_uninspectable(walk.argument, exc.reason)
        except Exception as exc:  # noqa: BLE001 - any failure to read is a refusal
            # (1.3.8) a value whose own code raises when read (a key's __str__, a
            # sequence's __getitem__, a dataclass field never set) is refused, not raised.
            # SystemExit and KeyboardInterrupt are not caught: they propagate, as they
            # should from any code (the refusal fails closed all the same).
            return self._deny_uninspectable(walk.argument, f"{type(exc).__name__} while reading")
        first: SSRFEgressDecision | None = None
        pins: list[tuple[str, tuple[str, ...]]] = []
        for candidate, by_shape in candidates:
            if first is not None:
                # (1.3.8) after a refusal, the rest are read for an unreadable value alone (no
                # lookup): it is the reason, since shadow mode waives the first and runs
                # the call with the unread one in it
                unread = self._unread_reading(candidate)
                if unread is not None:
                    return unread
                continue
            decision = self.check_url(candidate)
            if decision.allowed:
                if decision.host:
                    # (1.4.0) an allow that checked no address (deny_on_resolution_failure
                    # off, an allowlisted name that did not resolve) pins the host to
                    # nothing: the tool's own lookup could answer anything
                    pins.append((decision.host, decision.checked_ips))
                continue
            if by_shape and decision.verdict is SSRFEgressVerdict.DENY_UNRESOLVABLE:
                if decision.host:
                    pins.append((decision.host, ()))  # (1.4.0) admitted unchecked: no lookup
                # (1.3.8) a value read only by its shape (a bare target under a URL-named
                # key, a scheme-relative `//host`) whose name no resolver knows is a
                # relative link (`index.html`), not a host a client connects to
                continue
            if decision.verdict in _UNREAD_VERDICTS:
                return decision
            first = decision
        return first or SSRFEgressDecision(
            allowed=True, verdict=SSRFEgressVerdict.ALLOW, pins=tuple(pins)
        )

    def enforce(self, url: str) -> None:
        """Raise :class:`SSRFEgressBlocked` if ``url`` is a denied target."""
        decision = self.check_url(url)
        if not decision.allowed:
            raise SSRFEgressBlocked(decision)

    # -- internals --------------------------------------------------------

    @staticmethod
    def _bare(url: str) -> bool:
        """Whether :meth:`_split_target` reads ``url`` as a bare ``host[:port][/path]``."""
        url = url.strip()
        return "://" not in url and not url.startswith("//")

    def _deny_malformed(self, problem: str) -> SSRFEgressDecision:
        """``DENY_MALFORMED_AUTHORITY`` for a host parsers read differently (1.3.8); the
        target is not quoted anywhere, since ``problem`` names its kind."""
        logger.warning(
            "ssrf_egress_blocked",
            verdict=SSRFEgressVerdict.DENY_MALFORMED_AUTHORITY.value,
            problem=problem,
            advisory=self._advisory,
        )
        return SSRFEgressDecision(
            allowed=False,
            verdict=SSRFEgressVerdict.DENY_MALFORMED_AUTHORITY,
            host=None,
            explain=[
                f"rule=deny_malformed_authority: {problem}; parsers read the host differently",
                "target=<unreadable>",
                "encoding=n/a",
            ],
            fix_hints=self._hints(
                "Use a well-formed URL: a scheme, '//', a host (an IPv6 address in "
                "brackets) and, if any, a numeric port."
            ),
        )

    def _deny_uninspectable(self, argument: str, reason: str) -> SSRFEgressDecision:
        """``DENY_UNINSPECTABLE`` for arguments that cannot be read whole (1.3.8): too deep,
        self-containing, too many values, or a value whose own code raised. Only the
        top-level argument is named (masked); a nested key or value is never copied."""
        shown = _logged(argument)[:_NAME_CHARS]
        logger.warning(
            "ssrf_egress_blocked",
            verdict=SSRFEgressVerdict.DENY_UNINSPECTABLE.value,
            argument=shown,
            reason=reason,
            advisory=self._advisory,
        )
        return SSRFEgressDecision(
            allowed=False,
            verdict=SSRFEgressVerdict.DENY_UNINSPECTABLE,
            host=None,
            explain=[
                f"rule=deny_uninspectable: argument {shown!r} cannot be read ({reason})",
                "target=<unread>",
                "encoding=n/a",
            ],
            fix_hints=self._hints(
                "An argument cannot be read whole (nested too deeply, containing itself, "
                "too large, or failing when read), so the URLs in it cannot be checked. Pass "
                f"URLs as strings, in plain containers nested no deeper than {MAX_DEPTH} levels."
            ),
        )

    def _split_target(self, url: str) -> tuple[str | None, str | None]:
        """``(scheme, host)`` of ``url``: the scheme lower-cased, ``None`` when there is none.

        A target with no ``://`` is a bare ``host[:port][/path]`` (``//`` is prepended, so
        ``localhost:8080`` is not read as the scheme ``localhost``) and has no scheme, nor
        has a scheme-relative ``//host``. Scheme and host come from one parse; a URL the
        parse refuses is ``(None, None)``.
        """
        try:
            return self._parse_target(url)
        except ValueError:
            return None, None

    @staticmethod
    def _parse_target(url: str) -> tuple[str | None, str | None]:
        """:meth:`_split_target`, raising ``ValueError`` where the parse refuses the URL."""
        url = url.strip()
        if "://" not in url and not url.startswith("//"):
            url = "//" + url
        parsed = urlparse(url)
        return (parsed.scheme or None), parsed.hostname

    def _named_internal(self, host: str) -> SSRFEgressDecision | None:
        """``DENY_LOOPBACK`` for a host that is ``localhost`` or under it, and
        ``DENY_METADATA`` for a cloud metadata name, in any spelling a client reads
        (:func:`~._url_host.host_spellings`: case- and NFKC-folded, IDNA's dots and ignored
        characters, percent-decoded), before any lookup; else None (1.3.8).

        As ``SafeURL`` and ``EndpointPolicy`` read them: until 1.3.8 this guard knew these
        names only by what the resolver answered, so with ``deny_on_resolution_failure=False``
        ``http://l%6fcalhost/`` and an enclosed-letter ``localhost`` (Node reads both as
        localhost) were allowed when the lookup failed. The allowlist, which matches the host
        as written, is read before this.
        """
        spellings = host_spellings(host.strip())
        if any(name == "localhost" or name.endswith(".localhost") for name in spellings):
            verdict, reason = SSRFEgressVerdict.DENY_LOOPBACK, "loopback (localhost)"
        elif not spellings.isdisjoint(_METADATA_HOSTNAMES):
            verdict, reason = SSRFEgressVerdict.DENY_METADATA, "cloud metadata host name"
        else:
            return None
        logger.warning(
            "ssrf_egress_blocked",
            verdict=verdict.value,
            host=_logged(host),
            encoding="name",
            advisory=self._advisory,
        )
        return SSRFEgressDecision(
            allowed=False,
            verdict=verdict,
            host=host,
            encoding="name",
            explain=[
                f"rule={verdict.value}: {reason} — egress denied",
                f"resolved_ip=<none> (host {host!r} is that name as a client reads it)",
                "encoding=name",
            ],
            fix_hints=self._hints(
                f"The target host is an internal name ({reason}). Outbound requests to "
                "internal hosts are refused; add the host to allow_internal_hosts if this "
                "tool legitimately needs it."
            ),
        )

    def _extract_host(self, url: str) -> str | None:
        return self._split_target(url)[1]

    def _deny_scheme(self, url: str, host: str, scheme: str) -> SSRFEgressDecision:
        admitted = ", ".join(sorted(self._allow_schemes)) or "none"
        logger.warning(
            "ssrf_egress_scheme_blocked", scheme=scheme, host=_logged(host), advisory=self._advisory
        )
        return SSRFEgressDecision(
            allowed=False,
            verdict=SSRFEgressVerdict.DENY_SCHEME,
            host=host,
            explain=[
                f"rule=deny_scheme: scheme {scheme!r} is not one this guard admits "
                f"(allow_schemes: {admitted}) — egress denied",
                f"target={url!r}",
                "encoding=n/a",
            ],
            fix_hints=self._hints(
                "This URL's scheme is not a web scheme. A fetch tool that follows it reaches "
                "a service an address check knows nothing about (gopher:// and dict:// "
                "write raw bytes to Redis or memcached); anymd's read_pdf checked neither "
                "address nor scheme (CVE-2026-75519). Use an http(s) URL.",
                "If this tool must speak that scheme, pass allow_schemes with every scheme "
                "it needs; the address checks still apply.",
            ),
        )

    def _allowlisted_name(self, host: str) -> SSRFEgressDecision:
        """The decision for a host *name* on the allowlist (the written host is trusted).

        Refused (``DENY_METADATA``) when any resolved address is a cloud metadata address
        (instance metadata, or task and pod credentials): the escape hatch is for private
        ranges, unless that address is on the allowlist too. An answer that is not a
        canonical address is refused (1.3.15). Otherwise ``ALLOW_HOST_ALLOWLISTED`` with the resolved addresses in
        ``checked_ips``. A resolution failure keeps the allow, with an explain line and no
        ``checked_ips``, since the hatch named this host explicitly.
        """
        try:
            addrs = self._resolver(host)
        except (OSError, ValueError) as exc:
            return SSRFEgressDecision(
                allowed=True,
                verdict=SSRFEgressVerdict.ALLOW_HOST_ALLOWLISTED,
                host=host,
                explain=[
                    "rule=allow_host_allowlisted: operator-trusted host",
                    f"resolved_ip=<none> (host {host!r} did not resolve: {exc})",
                    "encoding=dns",
                ],
            )
        if addrs is None or isinstance(addrs, str | bytes):  # a string is not a list of them
            return self._unreadable_answer(host)
        checked: list[str] = []
        for addr in addrs:
            if not isinstance(addr, str):
                return self._unreadable_answer(host)
            if not addr.strip():
                continue  # a blank line of a resolver's output names nothing
            decoded = _decode_literal_ip(addr)
            if decoded is None or _answer_address(addr) is None:
                return self._unreadable_answer(host)
            ip, _enc = decoded
            checked.append(str(ip))
            if not self._lists(addr, ip) and _is_metadata_ip(ip):
                logger.warning(
                    "ssrf_egress_allowlisted_host_rebind_metadata",
                    host=_logged(host),
                    resolved_ip=str(ip),
                    advisory=self._advisory,
                )
                return SSRFEgressDecision(
                    allowed=False,
                    verdict=SSRFEgressVerdict.DENY_METADATA,
                    host=host,
                    resolved_ip=str(ip),
                    encoding="dns",
                    explain=[
                        f"rule=deny_metadata: host {host!r} is allowlisted but resolved to "
                        "a cloud metadata (IMDS) address — the allowlist is for private "
                        "ranges, not a rebind to metadata",
                        f"resolved_ip={ip} (from allowlisted host {host!r})",
                        "encoding=dns",
                    ],
                    fix_hints=self._hints(
                        "Remove this host from the internal-host allowlist, or pin it to a "
                        "fixed non-metadata address."
                    ),
                )
        return SSRFEgressDecision(
            allowed=True,
            verdict=SSRFEgressVerdict.ALLOW_HOST_ALLOWLISTED,
            host=host,
            checked_ips=tuple(dict.fromkeys(checked)),
        )

    def _deny(
        self,
        host: str,
        ip: _IPv4 | _IPv6,
        encoding: str,
        verdict: SSRFEgressVerdict,
        reason: str,
    ) -> SSRFEgressDecision:
        explain = [
            f"rule={verdict.value}: {reason} — egress denied",
            f"resolved_ip={ip} (from host {host!r})",
            f"encoding={encoding}",
        ]
        logger.warning(
            "ssrf_egress_blocked",
            verdict=verdict.value,
            host=_logged(host),
            resolved_ip=str(ip),
            encoding=encoding,
            advisory=self._advisory,
        )
        return SSRFEgressDecision(
            allowed=False,
            verdict=verdict,
            host=host,
            resolved_ip=str(ip),
            encoding=encoding,
            explain=explain,
            fix_hints=self._hints(
                f"The target host is an internal address ({reason}). Outbound "
                "requests to internal addresses are refused; add the host to "
                "allow_internal_hosts only if it is a legitimate internal tool.",
            ),
        )

    def _hints(self, *extra: str) -> list[str]:
        prefix = f"({self._advisory}) " if self._advisory else ""
        hints = [f"{prefix}{extra[0]}", *extra[1:]] if extra else []
        return hints


def _url_shaped(text: str) -> bool:
    """Whether :meth:`SSRFEgressGuard.check` reads ``text`` as a URL: as before 1.3.8
    (stripped and lower-cased), after a WHATWG parser's trimming (``h\\tttp://``), or as a
    web scheme with no ``//`` before a host a WHATWG client reads (``http:169.254.169.254/``;
    ``https:payroll note ...``, whose "host" holds whitespace, is text)."""
    if _URL_SHAPED.match(text.strip().lower()):
        return True
    trimmed = whatwg_trimmed(text)
    return bool(_URL_SHAPED.match(trimmed) or file_url_with_host(trimmed) or web_url_host(trimmed))


#: How many values :meth:`SSRFEgressGuard.check` reads before it refuses the arguments as
#: uninspectable (1.3.8): ``range(10**12)`` is a sequence a walk never finishes.
_MAX_VALUES = 1_000_000
#: How much of a top-level argument's name a refusal shows.
_NAME_CHARS = 64
_TEXT = (str, bytes, bytearray, memoryview, UserString)
#: The built-in containers whose own storage is read beside a subclass's ``__iter__``.
_STORED = (list, tuple, set, frozenset)


class _CandidateWalk:
    """The URL-shaped values in tool args (1.3.8), every container read whole.

    Mappings by every view (iteration and item lookup, ``values()``, ``items()``, and a
    dict's own storage), so a subclass that hides an item from one view is still read;
    keys are read too, a tuple key's items included. Sequences, sets and mapping views item
    by item, and a ``list``, ``tuple``, ``set`` or ``frozenset`` subclass by its built-in
    storage too, so one whose ``__iter__`` hides an item is still read; a named tuple's
    items under their field names. Pydantic models and dataclasses by field (an agent
    framework's own object is not walked); a URL object as its text; a ``str`` subclass
    through ``str.__str__``; bytes as UTF-8 (an undecodable byte kept as a lone surrogate,
    which the host check refuses); a ``memoryview`` as its bytes. A sequence's items keep
    the name of the key it sits under (``urls=[...]``), and an argument bound under another
    name (``f(url, /, **kw)`` called ``f(x, url=...)``) keeps the name it was passed under.

    Beside URL-shaped text, two readings go by shape alone (:func:`_host_shaped`): a string
    under a URL-named key (``url``, ``endpoints``...) that starts with a host
    (``169.254.169.254/latest/``, ``localhost:8080``), and a scheme-relative ``//host`` or
    ``\\\\host`` under any key, which ``urljoin`` and ``new URL(value, base)`` make a URL.
    A value led by ``#``, ``/``, ``?`` or a scheme (``mailto:``, ``tel:``), or a plain word,
    is not a host. A ``range`` holds only numbers. Deeper than ``MAX_DEPTH``, holding itself
    or past :data:`_MAX_VALUES` values raises :class:`ArgumentNestingError`;
    :attr:`argument` names the top-level argument the walk was in. Until 1.3.8 only dicts
    (by ``values()``), lists and tuples were walked.
    """

    def __init__(self) -> None:
        self.argument = "args"
        self._budget = _MAX_VALUES
        self.out: list[tuple[str, bool]] = []

    def candidates(self, value: object) -> list[str]:
        """Every URL candidate in ``value`` (a mapping of arguments, or one value)."""
        return [text for text, _ in self.read(value)]

    def read(self, value: object) -> list[tuple[str, bool]]:
        """Every URL candidate in ``value``, each with whether it was read by shape alone."""
        if isinstance(value, Mapping):
            for name, item in self._items(value):
                self.argument = name if isinstance(name, str) else type(name).__name__
                self._add(name, None)
                if not isinstance(name, _TEXT):
                    self._walk(name, None, 0, ())  # a tuple or frozenset key holds values
                self._walk(item, _key_text(name), 0, ())
        else:
            self._walk(value, None, 0, ())
        return self.out

    def _add(self, item: object, key: str | None) -> None:
        url = url_text(item)
        if url is not None:
            self.out.append((str.__str__(url).strip(), False))
            return
        if isinstance(item, memoryview):
            item = item.tobytes()
        if isinstance(item, bytes | bytearray):
            item = bytes(item).decode("utf-8", "surrogateescape")
        if isinstance(item, UserString):
            item = str(item)
        if not isinstance(item, str):
            return
        text = str.__str__(item)  # a subclass's own strip() or lower() is never called
        if _url_shaped(text):
            self.out.append((text.strip(), False))
        elif key is not None and _is_url_name(key) and _bare_target(text):
            self.out.append((text.strip(), True))
        else:
            relative = _scheme_relative(text)
            if relative is not None:
                self.out.append((relative, True))

    def _walk(self, value: object, key: str | None, depth: int, ancestors: tuple[int, ...]) -> None:
        self._budget -= 1
        if self._budget < 0:
            raise ArgumentNestingError(self.argument, f"more than {_MAX_VALUES} values")
        if isinstance(value, (*_TEXT, range)) or url_text(value) is not None:
            self._add(value, key)
            return
        children = self._children(value, key)
        if children is None:
            return
        if depth >= MAX_DEPTH:
            raise ArgumentNestingError(self.argument, f"nested deeper than {MAX_DEPTH} levels")
        if id(value) in ancestors:
            raise ArgumentNestingError(self.argument, "the container contains itself")
        inner = (*ancestors, id(value))
        for child_key, child in children:
            self._walk(child, child_key, depth + 1, inner)

    def _children(self, value: object, key: str | None) -> list[tuple[str | None, object]] | None:
        if isinstance(value, Mapping):
            children: list[tuple[str | None, object]] = []
            for name, item in self._items(value):
                self._add(name, None)
                if not isinstance(name, _TEXT):
                    children.append((None, name))  # a tuple or frozenset key holds values
                children.append((_key_text(name), item))
            return children
        if isinstance(value, (Sequence, Set, KeysView, ValuesView, ItemsView)):
            items = self._members(value)
            names = _field_names(value)
            # an item keeps the name of the key its sequence is under (`urls=[...]`), a
            # named tuple's the name of its field
            return [
                (names[index] if index < len(names) else key, item)
                for index, item in enumerate(items)
            ]
        if isinstance(value, BaseModel):
            return [(str(name), item) for name, item in BaseModel.__iter__(value)]
        if is_framework_object(value):
            return None
        if dataclasses.is_dataclass(value) and not isinstance(value, type):
            return [(f.name, getattr(value, f.name)) for f in dataclasses.fields(value)]
        return _namespace_attributes(value)

    def _members(self, value: Iterable[object]) -> list[object]:
        """The items of a sequence, set or view, one past the budget at most (so one that
        never ends is refused, not read): a built-in container's subclass by its storage
        first, then whatever its own ``__iter__`` adds."""
        bound = self._budget + 1
        base: Any = next((kind for kind in _STORED if isinstance(value, kind)), None)
        if base is None or type(value) is base:
            return list(itertools.islice(value, bound))
        stored: list[object] = list(itertools.islice(base.__iter__(value), bound))
        seen = {id(item) for item in stored}
        own = itertools.islice(value, bound)
        return stored + [item for item in own if id(item) not in seen]

    def _items(self, mapping: Mapping[Any, Any]) -> list[tuple[Any, Any]]:
        """Every ``(key, value)`` of ``mapping`` by each of its views; views that disagree
        on how many items it holds make it uninspectable."""
        bound = self._budget + 1  # one past the budget at most, as for a sequence
        keys = list(itertools.islice(mapping, bound))
        items = list(itertools.islice(mapping.items(), bound))
        values = list(itertools.islice(mapping.values(), bound))
        storage = list(dict.items(mapping)) if isinstance(mapping, dict) else items
        self._budget -= len(keys)
        if self._budget < 0:
            raise ArgumentNestingError(self.argument, f"more than {_MAX_VALUES} values")
        if len({len(keys), len(items), len(values), len(storage)}) > 1:
            raise ArgumentNestingError(self.argument, "its views disagree on what it holds")
        # each (key, value) once, however many views give it: a plain dict's views agree
        pairs: dict[tuple[int, int], tuple[Any, Any]] = {}
        for name, item in (*((name, mapping[name]) for name in keys), *items, *storage):
            pairs.setdefault((id(name), id(item)), (name, item))
        read = {id(item) for _, item in pairs.values()}
        for item in values:
            if id(item) not in read:
                read.add(id(item))
                pairs[(id(None), id(item))] = (None, item)
        return list(pairs.values())


def _namespace_attributes(value: object) -> list[tuple[str | None, object]] | None:
    """A ``SimpleNamespace``'s attributes (1.3.10): its instance ``__dict__``, each value
    under its attribute's name. None for any other object, a subclass of
    ``SimpleNamespace`` included: an instance of another class is a host's (a logger, a
    client, a tree with parent links), read by no other value gate either, so it stays
    unread here, as in 1.3.9.

    A ``__dict__`` that is not a ``dict`` raises ``TypeError``, which the walk refuses.
    """
    if type(value) is not types.SimpleNamespace:
        return None
    own = object.__getattribute__(value, "__dict__")
    if type(own) is not dict:
        raise TypeError("an instance __dict__ that is not a dict")
    found = [(name if isinstance(name, str) else None, item) for name, item in own.items()]
    return found or None


def _field_names(value: object) -> tuple[str, ...]:
    """A named tuple's field names (its class's ``_fields``), or none."""
    if not isinstance(value, tuple):
        return ()
    fields = getattr(type(value), "_fields", None)
    if isinstance(fields, tuple) and all(type(name) is str for name in fields):
        return fields
    return ()


def _key_text(name: object) -> str | None:
    """A mapping key as the name of the value under it, or None when it is not text. An
    argument bound under another name (``kw['url']``) is named by the name it was passed
    under (``ArgumentName.key``)."""
    if isinstance(name, ArgumentName):
        return str.__str__(name.key)
    return str.__str__(name) if isinstance(name, str) else None


def _is_url_name(key: str) -> bool:
    """Whether ``key`` names a URL as the core endpoint check reads names (``url``,
    ``endpoint``, ``webhook_url``...)."""
    from .core import URL_PARAM_NAMES

    return key.lower() in URL_PARAM_NAMES


#: Where a bare target's authority ends.
_AUTHORITY_END = re.compile(r"[/\\?#]")
#: A run of two or more slashes or backslashes, as a scheme-relative URL starts.
_SLASH_RUN = re.compile(r"[/\\]{2,}")
#: A URI scheme name followed by its colon, at the start of a value.
_SCHEME_LEAD = re.compile(r"[A-Za-z][A-Za-z0-9+.-]*:")
#: The web schemes; a value led by one is read as a URL or not at all, never as a bare host.
_WEB_SCHEMES = frozenset({"http", "https", "ws", "wss", "ftp", "file"})
#: URI schemes that name no host before their colon (``mailto:``, ``tel:911``, ``sip:``):
#: a value led by one is never ``host:port`` nor a bare target.
_NON_HOST_SCHEMES = frozenset(
    {
        "about",
        "blob",
        "callto",
        "data",
        "fax",
        "geo",
        "im",
        "isbn",
        "javascript",
        "mailto",
        "mms",
        "modem",
        "news",
        "pres",
        "sip",
        "sips",
        "sms",
        "tel",
        "urn",
        "xmpp",
    }
)
#: The characters of an IPv6 address written without brackets.
_IPV6_CHARS = frozenset("0123456789abcdefABCDEF:.")
#: The first whole address a run of digits stands for (``2130706433`` is 127.0.0.1); below
#: it, a number is a count or a page, not a host.
_WHOLE_ADDRESS = 1 << 24


def _bare_target(text: str) -> bool:
    """Whether ``text`` is a bare target (``169.254.169.254/latest/``): it starts with a
    host by its shape (:func:`_host_shaped`), not with ``#``, ``/``, ``\\``, ``?`` or a
    scheme (1.3.8). A name before a colon is a scheme unless a port follows it
    (``localhost:8080``) or user information does (``user:pass@10.0.0.5``); an IPv6
    address written without brackets (``fd00:ec2::254``) is a target, which ``check_url``
    refuses as unreadable."""
    stripped = text.strip()
    if not stripped or stripped[0] in "#/\\?":
        return False
    authority = _AUTHORITY_END.split(stripped, maxsplit=1)[0]
    if authority.count(":") > 1 and set(authority) <= _IPV6_CHARS:
        return True
    lead = _SCHEME_LEAD.match(stripped)
    if lead is not None:
        scheme = lead.group()[:-1].casefold()
        if scheme in _WEB_SCHEMES or scheme in _NON_HOST_SCHEMES:
            return False  # a web scheme is read as a URL (`_url_shaped`) or not at all
        port = _AUTHORITY_END.split(stripped[lead.end() :], maxsplit=1)[0]
        if "@" not in authority and not (port.isascii() and port.isdigit()):
            return False  # `javascript:void(0)`, `urn:isbn:...`, `note:later`
    return _host_shaped(stripped)


def _scheme_relative(text: str) -> str | None:
    """``//host...`` for a scheme-relative ``text`` (two or more of ``/`` and ``\\``, then
    a host by its shape: ``//169.254.169.254/x``, ``\\\\169.254.169.254\\x``), as a
    WHATWG parser resolves it against a web base; else None (1.3.8)."""
    trimmed = whatwg_trimmed(text)
    run = _SLASH_RUN.match(trimmed)
    if run is None:
        return None
    rest = trimmed[run.end() :]
    return "//" + rest if _host_shaped(rest) else None


def _host_shaped(text: str) -> bool:
    """Whether the authority ``text`` starts with (up to ``/``, ``\\``, ``?`` or ``#``)
    names a host by its shape (1.3.8): no whitespace in it, and after its last ``@`` an
    IPv6 address (bracketed, or written without brackets, which ``check_url`` refuses), or
    ``host:port`` with a numeric port (``tel:911`` and the like excepted), or a host that
    is ``localhost``, a cloud metadata name, a dotted name, a run of digits that is a whole
    address (``2130706433``) or zero, or ``0x`` hex, in any spelling a client reads
    (:func:`~._url_host.host_spellings`). Linear in the authority's length."""
    authority = _AUTHORITY_END.split(text, maxsplit=1)[0]
    if not authority or any(char.isspace() for char in authority):
        return False
    host_port = authority.rpartition("@")[2]
    if host_port.startswith("["):
        return ":" in host_port
    if host_port.count(":") > 1:
        return set(host_port) <= _IPV6_CHARS
    host, colon, port = host_port.partition(":")
    if port:
        if not (port.isascii() and port.isdigit()):
            return False  # `mailto:x`, `javascript:void(0)`, `urn:isbn:...`
        return host.casefold() not in _NON_HOST_SCHEMES
    if not host:
        return bool(colon)
    return any(_names_a_host(spelling) for spelling in host_spellings(host))


def _names_a_host(spelling: str) -> bool:
    """Whether one spelling of a host is a host by its shape (see :func:`_host_shaped`)."""
    if spelling == "localhost" or spelling.endswith(".localhost"):
        return True
    if spelling in _METADATA_HOSTNAMES:
        return True
    labels = spelling[:-1].split(".") if spelling.endswith(".") else spelling.split(".")
    if len(labels) > 1:
        return all(label and all(c.isalnum() or c in "-_" for c in label) for label in labels)
    if spelling.isascii() and spelling.isdigit():
        digits = spelling.lstrip("0")  # past 4,300 digits int() raises: none is needed
        return not digits or len(digits) > 8 or int(digits) >= _WHOLE_ADDRESS
    return (
        spelling[:2] == "0x"
        and len(spelling) > 2
        and spelling.isascii()
        and all(c in "0123456789abcdef" for c in spelling[2:])
    )


__all__ = [
    "Resolver",
    "SSRFEgressBlocked",
    "SSRFEgressDecision",
    "SSRFEgressGuard",
    "SSRFEgressVerdict",
]
