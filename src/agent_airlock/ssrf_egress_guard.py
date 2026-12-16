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

import enum
import ipaddress
import re
import socket
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field
from urllib.parse import urlparse

from ._log import structlog
from ._url_host import decimal_ipv4, host_spellings, whatwg_ipv4
from .exceptions import AirlockError
from .network import (
    _normalized_schemes,
    authority_has_differential,
    is_blocked_ipv6_range,
)
from .safe_types import _CANONICAL_METADATA_IPS

logger = structlog.get_logger("agent-airlock.ssrf_egress_guard")


def _logged(value: object) -> str:
    """``value`` for a log line, masked as an audit preview is (0.20.0: the default
    detectors and the call's known secrets; until then it was logged as given)."""
    from .audit import masked_for_log

    return masked_for_log(value)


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
    """

    allowed: bool
    verdict: SSRFEgressVerdict
    host: str | None = None
    resolved_ip: str | None = None
    encoding: str | None = None
    explain: list[str] = field(default_factory=list)
    fix_hints: list[str] = field(default_factory=list)
    checked_ips: tuple[str, ...] = ()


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
#: canonically (``fd00:ec2:0:0:0:0:0:254`` == ``fd00:ec2::254``): AWS, GCP and Azure
#: IMDS, Alibaba Cloud's ``100.100.100.200`` and AWS's IPv6 ``fd00:ec2::254``.
_METADATA_IP_OBJS = _CANONICAL_METADATA_IPS


def _is_metadata_ip(ip: _IPv4 | _IPv6) -> bool:
    """True iff ``ip`` is a cloud metadata (IMDS) address, compared canonically."""
    return ip in _METADATA_IP_OBJS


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
            of the egress, with a 3-line ``explain`` trace.
        """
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
        scheme, host = self._split_target(url)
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

        if "\x00" in host or any("\ud800" <= char <= "\udfff" for char in host):
            # (1.2.1) a NUL or lone surrogate made the readings below raise
            return SSRFEgressDecision(
                allowed=False,
                verdict=SSRFEgressVerdict.DENY_MALFORMED_AUTHORITY,
                host=None,
                explain=[
                    "rule=deny_malformed_authority: a NUL or lone surrogate in the host",
                    "target=<unreadable>",
                    "encoding=n/a",
                ],
                fix_hints=self._hints("Use a well-formed host."),
            )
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
        checked: list[str] = []
        for addr in addrs:
            # A resolved address is canonical, but a rebind could hand back an
            # alternate encoding too — decode defensively.
            decoded = _decode_literal_ip(addr)
            if decoded is None:
                continue
            ip, _enc = decoded
            if str(ip) not in self._allow_hosts:
                blocked = _blocked_reason(ip)
                if blocked is not None:
                    verdict, reason = blocked
                    return self._deny(host, ip, "dns", verdict, reason)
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
        return SSRFEgressDecision(
            allowed=False,
            verdict=SSRFEgressVerdict.DENY_UNRESOLVABLE,
            host=host,
            encoding="dns",
            explain=[
                "rule=unresolvable: host did not resolve; failing closed",
                f"resolved_ip=<none> (host {host!r}, {why})",
                "encoding=dns",
            ],
            fix_hints=self._hints(
                f"{host!r} could not be resolved; an SSRF guard refuses "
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
            checked when it starts with a scheme and ``//`` (any scheme since 0.10.41).
            The allow carries no ``checked_ips``: to pin the addresses for a fetch, call
            :meth:`check_url` on the URL you fetch.
        """
        if args is None:
            return SSRFEgressDecision(allowed=True, verdict=SSRFEgressVerdict.ALLOW)
        for candidate in _iter_url_candidates(args):
            decision = self.check_url(candidate)
            if not decision.allowed:
                return decision
        return SSRFEgressDecision(allowed=True, verdict=SSRFEgressVerdict.ALLOW)

    def enforce(self, url: str) -> None:
        """Raise :class:`SSRFEgressBlocked` if ``url`` is a denied target."""
        decision = self.check_url(url)
        if not decision.allowed:
            raise SSRFEgressBlocked(decision)

    # -- internals --------------------------------------------------------

    def _split_target(self, url: str) -> tuple[str | None, str | None]:
        """``(scheme, host)`` of ``url``: the scheme lower-cased, ``None`` when there is none.

        A target with no ``://`` is a bare ``host[:port][/path]`` (``//`` is prepended, so
        ``localhost:8080`` is not read as the scheme ``localhost``) and has no scheme, nor
        has a scheme-relative ``//host``. Scheme and host come from one parse.
        """
        url = url.strip()
        if "://" not in url and not url.startswith("//"):
            url = "//" + url
        try:
            parsed = urlparse(url)
            host = parsed.hostname
        except ValueError:
            return None, None
        return (parsed.scheme or None), host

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
                f"{scheme}:// is not a web scheme. A fetch tool that follows it reaches a "
                "service an address check knows nothing about (gopher:// and dict:// "
                "write raw bytes to Redis or memcached); anymd's read_pdf checked neither "
                "address nor scheme (CVE-2026-75519). Use an http(s) URL.",
                f"If this tool must speak {scheme}, pass allow_schemes with every scheme "
                "it needs; the address checks still apply.",
            ),
        )

    def _allowlisted_name(self, host: str) -> SSRFEgressDecision:
        """The decision for a host *name* on the allowlist (the written host is trusted).

        Refused (``DENY_METADATA``) when any resolved address is the cloud metadata
        address (IPv4 IMDS or the IPv6 ``fd00:ec2::254``): the escape hatch is for private
        ranges. Otherwise ``ALLOW_HOST_ALLOWLISTED`` with the resolved addresses in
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
        checked: list[str] = []
        for addr in addrs:
            decoded = _decode_literal_ip(addr)
            if decoded is None:
                continue
            ip, _enc = decoded
            checked.append(str(ip))
            if _is_metadata_ip(ip):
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
                        "the cloud metadata (IMDS) address — the allowlist is for private "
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
                f"Target host {host!r} resolves to {ip} ({reason}). Outbound "
                "requests to internal addresses are refused; add the host to "
                "allow_internal_hosts only if it is a legitimate internal tool.",
            ),
        )

    def _hints(self, *extra: str) -> list[str]:
        prefix = f"({self._advisory}) " if self._advisory else ""
        hints = [f"{prefix}{extra[0]}", *extra[1:]] if extra else []
        return hints


def _iter_url_candidates(value: object) -> list[str]:
    """Recursively collect URL-shaped string values from tool args."""
    out: list[str] = []

    def _walk(v: object) -> None:
        if isinstance(v, str):
            low = v.strip().lower()
            if _URL_SHAPED.match(low):
                out.append(v.strip())
        elif isinstance(v, Mapping):
            for sub in v.values():
                _walk(sub)
        elif isinstance(v, (list, tuple)):
            for item in v:
                _walk(item)

    _walk(value)
    return out


__all__ = [
    "Resolver",
    "SSRFEgressBlocked",
    "SSRFEgressDecision",
    "SSRFEgressGuard",
    "SSRFEgressVerdict",
]
