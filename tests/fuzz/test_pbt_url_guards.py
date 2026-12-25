"""Property tests for the URL and endpoint checks: ``SSRFEgressGuard``, ``validate_endpoint``
and ``SafeURL``.

Each property is stated over generated input:

1. Nothing escapes but the documented refusal: ``check_url`` and ``check`` return a decision,
   ``enforce`` raises only ``SSRFEgressBlocked``, ``validate_endpoint`` only
   ``NetworkBlockedError`` and the ``SafeURL`` validator only ``SafeURLValidationError``
   (pydantic's ``ValidationError`` through the type), for any text and, where the API takes
   a mapping, any nesting. Logging runs into a strict UTF-8 stream, as outside pytest.
2. Each stays linear: n and 4n repetitions of the worst-looking shapes, best of three.
3. A URL or argument shape it cannot read is refused.
4. Admit implies the reference agrees. The reference is the standard library's reading of
   the URL: ``urlsplit(url).hostname`` (and, for a special scheme, the URL with ``\\`` read
   as ``/``, as a WHATWG parser reads it), as written and percent-decoded, read by
   ``getaddrinfo(..., AI_NUMERICHOST)``, ``inet_aton`` and ``ipaddress``, plus the canonical
   address with its trailing dots dropped. No lookup leaves the process. Every address an
   admitted URL reads as must be global, and ``localhost``, ``*.localhost`` and the metadata
   host names are never admitted. Generation leans on private and metadata ranges.
"""

from __future__ import annotations

import collections
import contextlib
import dataclasses
import gc
import io
import ipaddress
import re
import socket
import sys
import time
from collections.abc import Callable, Iterator
from urllib.parse import unquote, urlsplit

import pytest
from hypothesis import example, given, settings
from hypothesis import strategies as st
from pydantic import TypeAdapter, ValidationError

from agent_airlock.network import EndpointPolicy, NetworkBlockedError, validate_endpoint
from agent_airlock.safe_types import (
    _CANONICAL_METADATA_IPS,
    _METADATA_HOSTNAMES,
    SafeURL,
    SafeURLValidationError,
    SafeURLValidator,
)
from agent_airlock.ssrf_egress_guard import SSRFEgressBlocked, SSRFEgressGuard
from tests._coverage_state import coverage_active

Address = ipaddress.IPv4Address | ipaddress.IPv6Address

#: An address the reference calls global; the stub resolver's answer for any other name.
PUBLIC = "93.184.216.34"
_SHARED = ipaddress.IPv4Network("100.64.0.0/10")
_NAT64 = ipaddress.IPv6Network("64:ff9b::/96")
_SIIT = ipaddress.IPv6Network("::ffff:0:0:0/96")
_LDH = re.compile(r"[a-z0-9_-]+(?:\.[a-z0-9_-]+)*")
_SPECIAL_SCHEMES = frozenset({"http", "https", "ws", "wss", "ftp"})


# ---- the reference --------------------------------------------------------------------- #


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


# ---- generation ------------------------------------------------------------------------ #

_INTERNAL_V4 = tuple(
    ipaddress.IPv4Network(n)
    for n in (
        *("127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16"),
        *("100.64.0.0/10", "0.0.0.0/8", "224.0.0.0/4", "240.0.0.0/4", "198.18.0.0/15"),
        "192.0.0.0/24",
    )
)


def _within(network: ipaddress.IPv4Network | ipaddress.IPv6Network) -> st.SearchStrategy[int]:
    return st.integers(int(network.network_address), int(network.broadcast_address))


#: An IPv4 address as an integer, mostly in a private or metadata range.
V4 = st.one_of(
    st.sampled_from(sorted(int(ip) for ip in _CANONICAL_METADATA_IPS if ip.version == 4)),
    st.just(0x7F000001),
    *(_within(network) for network in _INTERNAL_V4),
    st.integers(0, 2**32 - 1),
)


def _spell(number: int, style: str, zeros: int) -> str:
    """``number`` as one part of a numeric host: decimal, hex, octal or zero-led decimal."""
    if style == "hex":
        return "0x" + "0" * zeros + format(number, "x")
    if style == "HEX":
        return "0X" + "0" * zeros + format(number, "X")
    if style == "oct":
        return "0" + "0" * zeros + format(number, "o")
    if style == "zero":
        return "0" * (zeros + 1) + str(number)
    return str(number)


@st.composite
def ipv4_spellings(draw: st.DrawFn) -> str:
    """Dotted, short (``127.1``), integer, hex, octal and mixed spellings, some past 32 bits
    (macOS's ``inet_aton`` wraps them), some with a trailing dot."""
    packed = draw(V4).to_bytes(4, "big")
    parts = draw(st.integers(1, 4))
    numbers = [*packed[: parts - 1], int.from_bytes(packed[parts - 1 :], "big")]
    if parts == 1 and draw(st.booleans()):
        numbers = [numbers[0] + (draw(st.integers(1, 3)) << 32)]
    styles = st.sampled_from(["dec", "dec", "hex", "HEX", "oct", "zero"])
    words = [_spell(n, draw(styles), draw(st.integers(0, 2))) for n in numbers]
    return ".".join(words) + draw(st.sampled_from(["", "", "", "."]))


_V6_RANGES = tuple(
    ipaddress.IPv6Network(n)
    for n in ("fe80::/10", "fc00::/7", "fec0::/10", "ff00::/8", "2001::/32", "2606:4700::/32")
)
_V6_FIXED = sorted(int(ipaddress.IPv6Address(a)) for a in ("::1", "::", "fd00:ec2::254"))


def _carrying(v4: int) -> st.SearchStrategy[int]:
    """IPv6 addresses that carry ``v4``: mapped, NAT64, SIIT, compatible and 6to4."""
    return st.sampled_from(
        [0xFFFF << 32 | v4, 0x64FF9B << 96 | v4, 0xFFFF << 48 | v4, v4, 0x2002 << 112 | v4 << 80]
    )


@st.composite
def ipv6_spellings(draw: st.DrawFn) -> str:
    """A bracketed IPv6 literal: loopback, unspecified, link-local, ULA, site-local,
    multicast, Teredo, the metadata address, any address, and IPv4-mapped, -compatible,
    NAT64, SIIT and 6to4 forms of a drawn IPv4 address (some written dotted), with or
    without a zone id."""
    v4 = draw(V4)
    dotted = ipaddress.IPv4Address(v4)
    forms = [f"::ffff:{dotted}", f"::{dotted}", f"64:ff9b::{dotted}", f"::ffff:0:{dotted}"]
    value = draw(
        st.one_of(
            st.sampled_from(_V6_FIXED),
            *(_within(network) for network in _V6_RANGES),
            _carrying(v4),
            st.integers(0, 2**128 - 1),
        )
    )
    address = ipaddress.IPv6Address(value)
    spelled = [address.compressed, address.exploded, address.compressed.upper()]
    text = draw(st.sampled_from(spelled + forms))
    zone = draw(st.sampled_from(["", "", "", "%25eth0", "%25lo0", "%251"]))
    return f"[{text}{zone}]"


#: Host names: the loopback and metadata names in several spellings, and two public names.
NAMES = (
    *("localhost", "LOCALHOST.", "a.localhost", "x.y.localhost.", "ｌｏｃａｌｈｏｓｔ"),
    *("localhost%2e", "loc%61lhost", "metadata", "metadata.google.internal"),
    *("METADATA.GOOGLE.INTERNAL.", "metadata.aliyuncs.com", "example.com", "api.example.com"),
)
_FULLWIDTH = str.maketrans("0123456789.", "０１２３４５６７８９。")


@st.composite
def hosts(draw: st.DrawFn) -> str:
    """A host: an IPv4 spelling or a name (as written, percent-encoded in part, or in
    fullwidth digits and ideographic dots), or a bracketed IPv6 literal."""
    host = draw(st.one_of(ipv4_spellings(), st.sampled_from(NAMES)))
    style = draw(st.sampled_from(["plain", "plain", "percent", "fullwidth"]))
    if style == "percent":
        mask = draw(st.lists(st.booleans(), min_size=len(host), max_size=len(host)))
        host = "".join(
            f"%{ord(c):02x}" if hit and c.isascii() else c
            for c, hit in zip(host, mask, strict=True)
        )
    elif style == "fullwidth":
        host = host.translate(_FULLWIDTH)
    return draw(st.one_of(st.just(host), ipv6_spellings()))


@st.composite
def url_parts(draw: st.DrawFn) -> tuple[str, str, str, str, str]:
    """``(scheme, userinfo, host, port, tail)`` of a web URL."""
    return (
        draw(st.sampled_from(["http", "https", "HTTP", "Https", "ws", "wss"])),
        draw(st.sampled_from(["", "", "user@", "a:b@", "example.com@", "a%40b@"])),
        draw(hosts()),
        draw(st.sampled_from(["", "", ":80", ":443", ":8080", ":"])),
        draw(st.sampled_from(["", "/", "/latest/meta-data/", "?a=b", "#frag", "/x?y=1#z"])),
    )


def join_url(parts: tuple[str, str, str, str, str]) -> str:
    scheme, user, host, port, tail = parts
    return f"{scheme}://{user}{host}{port}{tail}"


def swap_ascii_case(text: str) -> str:
    """Swap ASCII letters only; other characters, including IDNA input, stay as drawn."""
    return "".join(c.swapcase() if c.isascii() and c.isalpha() else c for c in text)


#: A web URL whose host is mostly private, loopback or metadata, in any spelling.
URLS = url_parts().map(join_url)

#: Numeric, encoded and named spellings of internal hosts (and three public ones), each an
#: explicit example of every property that takes a URL.
SPELLINGS = (
    *("http://2130706433/", "http://0x7f000001/", "http://0177.0.0.1/", "http://127.1/"),
    *("http://0x7f.0.0.1/", "http://0x7f.1/", "http://010.0.0.1/", "http://0/"),
    *("http://[::1]/", "http://[0:0:0:0:0:0:0:1]/", "http://[::]/", "http://[::ffff:127.0.0.1]/"),
    *("http://[::ffff:7f00:1]/", "http://[::127.0.0.1]/", "http://[64:ff9b::a9fe:a9fe]/"),
    *("http://[64:ff9b::169.254.169.254]/", "http://[fe80::1%25en0]/", "http://[fd00:ec2::254]/"),
    *("http://[fd00:ec2::254%25eth0]/", "http://[fec0::1]/", "http://[ff02::1]/"),
    *(
        "http://169.254.169.254./",
        "http://2852039166/",
        "http://0xa9fea9fe/",
        "http://169.254.43518/",
    ),
    *("http://0251.0376.0251.0376/", "http://100.100.100.200/", "http://100.64.0.1/"),
    *("http://%31%36%39.254.169.254/", "http://%31%32%37.0.0.1/", "http://１２７.０.０.１/"),
    *("http://127。0。0。1/", "http://user:pass@127.0.0.1/", "http://example.com@169.254.169.254/"),
    *("http://127.0.0.1\\@example.com/", "http://localhost/", "http://LOCALHOST./"),
    *(
        "http://a.localhost/",
        "http://loc%61lhost/",
        "http://ｌｏｃａｌｈｏｓｔ/",
        "http://metadata/",
    ),
    *("http://metadata.google.internal./", "http://metadata.aliyuncs.com/", "http://4294967296/"),
    *("https://93.184.216.34/", "https://1572395042/", "https://example.com/"),
)


def with_spellings(test: Callable[..., None]) -> Callable[..., None]:
    """``test`` with every one of :data:`SPELLINGS` as an explicit ``url`` example."""
    for url in reversed(SPELLINGS):
        test = example(url=url)(test)
    return test


# ---- the checks under test ------------------------------------------------------------- #

GUARD = SSRFEgressGuard(resolver=system_like_resolver)
#: One that resolves each name it admits (through the stub), one that reads literals only.
ENDPOINT_POLICIES = (
    EndpointPolicy(resolver=system_like_resolver),
    EndpointPolicy(resolve_hostnames=False),
)
SAFE_URL = SafeURLValidator(allowed_schemes=["http", "https", "ws", "wss"])
#: The allowlist branches: both names are also reachable in other letter cases.
ALLOWLIST_POLICY = EndpointPolicy(
    resolver=system_like_resolver,
    allowed_endpoints=["example.com", "api.example.com"],
)
ALLOWLIST_SAFE_URL = SafeURLValidator(
    allowed_schemes=["http", "https", "ws", "wss"],
    allowed_hosts=["example.com", "api.example.com"],
)


def endpoint_admits(url: str, policy: EndpointPolicy) -> bool:
    try:
        validate_endpoint(url, policy)
    except NetworkBlockedError:
        return False
    return True


def safe_url_admits(url: str) -> bool:
    try:
        SAFE_URL(url)
    except SafeURLValidationError:
        return False
    return True


def allowlist_safe_url_admits(url: str) -> bool:
    try:
        ALLOWLIST_SAFE_URL(url)
    except SafeURLValidationError:
        return False
    return True


@contextlib.contextmanager
def strict_log_sink() -> Iterator[None]:
    """``sys.stdout`` and ``sys.stderr`` as a process outside pytest has them, strict UTF-8,
    so a log line that cannot be encoded raises here as it would in production."""
    saved = sys.stdout, sys.stderr
    sys.stdout = io.TextIOWrapper(io.BytesIO(), encoding="utf-8", errors="strict")
    sys.stderr = io.TextIOWrapper(io.BytesIO(), encoding="utf-8", errors="strict")
    try:
        yield
    finally:
        sys.stdout, sys.stderr = saved


# ---- 1. nothing escapes but the documented refusal ------------------------------------- #

_PREFIXES = st.sampled_from(
    ["", "http://", "https://", "//", "http:", "ws://[", "gopher://", "http://a@"]
)
#: Any text: control characters, NUL, unicode and lone surrogates, often after a URL prefix.
ANY_TEXT = st.builds(
    lambda prefix, body: prefix + body,
    _PREFIXES,
    st.text(st.characters(exclude_categories=()), max_size=120),
)
#: The same with no lone surrogate (see ``test_a_lone_surrogate_is_refused_not_raised``).
TEXT_NO_SURROGATE = st.builds(lambda prefix, body: prefix + body, _PREFIXES, st.text(max_size=120))
#: A URL of any scheme whose host holds a lone surrogate, which no encoder can write.
SURROGATE_HOSTS = st.builds(
    lambda scheme, head, char, rest: f"{scheme}://{head}{char}{rest}/",
    st.sampled_from(["http", "https", "ftp", "gopher", "file", "dict", "ldap", "ws"]),
    st.text(max_size=8),
    st.characters(min_codepoint=0xD800, max_codepoint=0xDFFF),
    st.text(max_size=8),
)
#: A short unit repeated: a very long token.
LONG_TOKENS = st.builds(
    lambda unit, n: "http://" + unit * n, st.text(min_size=1, max_size=3), st.integers(100, 3000)
)
JSONISH = st.recursive(
    st.none() | st.booleans() | st.integers() | st.floats() | st.text(max_size=20) | URLS,
    lambda inner: (
        st.lists(inner, max_size=4)
        | st.tuples(inner, inner)
        | st.dictionaries(st.text(max_size=8), inner, max_size=4)
    ),
    max_leaves=16,
)


class TestNothingEscapesButTheRefusal:
    @given(url=st.one_of(TEXT_NO_SURROGATE, LONG_TOKENS))
    def test_ssrf_guard_decides_any_text(self, url: str) -> None:
        with strict_log_sink():
            assert isinstance(GUARD.check_url(url).allowed, bool)
            with contextlib.suppress(SSRFEgressBlocked):
                GUARD.enforce(url)

    @given(args=st.dictionaries(st.text(max_size=8), JSONISH, max_size=5))
    def test_ssrf_guard_check_reads_any_nesting(self, args: dict[str, object]) -> None:
        with strict_log_sink():
            assert isinstance(GUARD.check(args).allowed, bool)

    @given(url=st.one_of(ANY_TEXT, SURROGATE_HOSTS))
    def test_a_lone_surrogate_is_refused_not_raised(self, url: str) -> None:
        with strict_log_sink():
            assert isinstance(GUARD.check_url(url).allowed, bool)
            assert isinstance(GUARD.check({"url": url}).allowed, bool)

    @given(url=st.one_of(ANY_TEXT, SURROGATE_HOSTS, LONG_TOKENS))
    def test_validate_endpoint_raises_only_its_refusal(self, url: str) -> None:
        with strict_log_sink():
            for policy in ENDPOINT_POLICIES:
                with contextlib.suppress(NetworkBlockedError):
                    validate_endpoint(url, policy)

    @given(url=st.one_of(ANY_TEXT, SURROGATE_HOSTS, LONG_TOKENS))
    def test_safe_url_raises_only_its_refusal(self, url: str) -> None:
        with strict_log_sink(), contextlib.suppress(SafeURLValidationError):
            SAFE_URL(url)

    @given(value=JSONISH | ANY_TEXT | SURROGATE_HOSTS)
    def test_the_safe_url_type_raises_only_a_validation_error(self, value: object) -> None:
        with strict_log_sink(), contextlib.suppress(ValidationError):
            TypeAdapter(SafeURL).validate_python(value)


# ---- 2. linear time -------------------------------------------------------------------- #

_BOUND = 10.0 if coverage_active() else 8.0  # linear is about 4, quadratic about 16
_FLOOR = 0.08 if coverage_active() else 0.02  # seconds: below it the clock is noise
_TIMED_GUARD = SSRFEgressGuard(resolver=lambda host: [PUBLIC])
RUNNERS: tuple[Callable[[str], object], ...] = (
    _TIMED_GUARD.check_url,
    lambda url: endpoint_admits(url, ENDPOINT_POLICIES[1]),
    safe_url_admits,
)


def _cpu(run: Callable[[str], object], text: str) -> float:
    """CPU seconds one run takes: a loaded host's scheduling does not count."""
    started = time.process_time()
    run(text)
    return time.process_time() - started


def _lowest(run: Callable[[str], object], low: str, high: str, rounds: int) -> tuple[float, float]:
    """The lowest cost of ``rounds`` runs on each text, taken in turn, the collector off."""
    collecting = gc.isenabled()
    gc.disable()
    try:
        pairs = [(_cpu(run, low), _cpu(run, high)) for _ in range(rounds)]
    finally:
        if collecting:
            gc.enable()
    return min(a for a, _ in pairs), min(b for _, b in pairs)


def assert_linear(run: Callable[[str], object], shape: Callable[[int], str]) -> None:
    """``run`` on ``shape(4n)`` costs well under 16 times ``shape(n)`` (a quadratic path).
    n doubles until one run takes 3 ms of CPU (or the text 400,000 characters); each cost
    is the lowest of three runs, and a ratio over the bound is measured again with more runs
    before it fails, since a quadratic path fails every time and a noisy host does not."""
    n = 1
    while _cpu(run, shape(n)) < 0.003 and len(shape(n)) < 400_000:
        n *= 2
    low_text, high_text = shape(n), shape(4 * n)
    low, high = _lowest(run, low_text, high_text, 3)
    if high >= max(low * _BOUND, _FLOOR):
        low, high = _lowest(run, low_text, high_text, 9)
    assert high < max(low * _BOUND, _FLOOR), (n, low, high)


SHAPES: dict[str, Callable[[int], str]] = {
    "long-name": lambda n: "http://" + "a." * n + "com/",
    "long-label": lambda n: "http://" + "a" * n + "/",
    "dots": lambda n: "http://1" + "." * n + "/",
    "fullwidth-digits": lambda n: "http://" + "\uff11" * n + "/",
    "hex-digits": lambda n: "http://0x" + "f" * n + "/",
    "percent-escapes": lambda n: "http://" + "%31" * n + "/",
    "userinfo": lambda n: "http://" + "a@" * n + "x/",
    "ideographic-dots": lambda n: "http://" + "a。" * n + "/",
    "ipv6-groups": lambda n: "http://[" + "1:" * n + "]/",
    "ignorable": lambda n: "http://1" + "\u00ad" * n + "/",
    "punycode-labels": lambda n: "http://" + "xn--a." * n + "/",
}


class TestLinearTime:
    @pytest.mark.timing
    @pytest.mark.parametrize("shape", sorted(SHAPES))
    def test_worst_shapes_stay_linear(self, shape: str) -> None:
        for run in RUNNERS:
            assert_linear(run, SHAPES[shape])

    @pytest.mark.timing
    @settings(max_examples=3)
    @given(unit=st.text(min_size=1, max_size=3))
    def test_a_drawn_unit_repeated_stays_linear(self, unit: str) -> None:
        for run in RUNNERS:
            assert_linear(run, lambda n: "http://" + unit * n + "/")


# ---- 3. unreadable input is refused ---------------------------------------------------- #


@dataclasses.dataclass
class _Carrier:
    url: str


#: Containers the core argument walk reads (``_arg_walk``), each holding the URL.
_WRAPPERS: tuple[Callable[[str], object], ...] = (
    lambda url: {url},
    lambda url: frozenset({url}),
    lambda url: {url: 1},
    lambda url: url.encode(),
    lambda url: bytearray(url.encode()),
    lambda url: collections.deque([url]),
    lambda url: _Carrier(url),
    lambda url: {"u": url}.values(),
)


def _nest(value: object, path: list[tuple[int, str]]) -> object:
    for kind, key in path:
        value = {key: value} if kind == 0 else [value] if kind == 1 else (value,)
    return value


class TestUnreadableInputIsRefused:
    @given(
        parts=url_parts(),
        char=st.sampled_from(["\\", "\t", "\n", "\r", "\x00", "\ud800"]),
        at=st.integers(0, 40),
    )
    def test_a_backslash_or_control_character_in_the_host_is_refused(
        self, parts: tuple[str, str, str, str, str], char: str, at: int
    ) -> None:
        scheme, user, host, port, tail = parts
        inside = (1, len(host) - 1) if host.startswith("[") else (0, len(host))
        cut = min(max(at, inside[0]), inside[1])  # outside the brackets: the test below
        url = join_url((scheme, user, host[:cut] + char + host[cut:], port, tail))
        assert not GUARD.check_url(url).allowed
        assert not any(endpoint_admits(url, policy) for policy in ENDPOINT_POLICIES)
        assert not safe_url_admits(url)

    @given(parts=url_parts(), escape=st.sampled_from(["%00", "%0a", "%0d", "%7f", "%c2%85"]))
    def test_an_escaped_control_character_in_the_host_is_refused(
        self, parts: tuple[str, str, str, str, str], escape: str
    ) -> None:
        scheme, user, host, port, tail = parts
        host = "[" + escape + host[1:] if host.startswith("[") else host + escape
        url = join_url((scheme, user, host, port, tail))
        assert not GUARD.check_url(url).allowed
        assert not any(endpoint_admits(url, policy) for policy in ENDPOINT_POLICIES)
        assert not safe_url_admits(url)

    @given(
        literal=ipv6_spellings(),
        before=st.text(alphabet="ab09.-_%\x00", max_size=6),
        after=st.text(alphabet="ab09.-_%\x00", max_size=6),
    )
    def test_text_outside_the_brackets_of_an_ipv6_host_is_refused(
        self, literal: str, before: str, after: str
    ) -> None:
        if before or after:
            url = f"http://{before}{literal}{after}/"
            assert not GUARD.check_url(url).allowed, url
            assert not any(endpoint_admits(url, policy) for policy in ENDPOINT_POLICIES), url
            assert not safe_url_admits(url), url

    @given(
        scheme=st.sampled_from(["http", "https"]),
        host=st.one_of(hosts(), ipv6_spellings().map(lambda h: h.strip("[]"))),
        port=st.text(alphabet=":0123456789abcdef%.", min_size=1, max_size=12),
        tail=st.sampled_from(["", "/", "/latest/meta-data/"]),
    )
    def test_an_authority_whose_port_is_not_a_number_is_refused(
        self, scheme: str, host: str, port: str, tail: str
    ) -> None:
        url = f"{scheme}://{host}:{port}{tail}"
        try:
            _ = urlsplit(url).port
        except ValueError:
            assert not GUARD.check_url(url).allowed, url
            assert not any(endpoint_admits(url, policy) for policy in ENDPOINT_POLICIES), url
            assert not safe_url_admits(url), url

    @pytest.mark.parametrize(
        "url",
        [
            "http://[::1/",
            "http://[",
            "http://]/",
            "http://:80/",
            "http:///x",
            "http://@/",
            "http://",
            "//",
        ],
    )
    def test_a_url_with_no_readable_host_is_refused(self, url: str) -> None:
        assert not GUARD.check_url(url).allowed
        assert not any(endpoint_admits(url, policy) for policy in ENDPOINT_POLICIES)
        assert not safe_url_admits(url)

    @given(url=URLS, path=st.lists(st.tuples(st.integers(0, 2), st.text(max_size=4)), max_size=8))
    def test_mappings_lists_and_tuples_are_read(
        self, url: str, path: list[tuple[int, str]]
    ) -> None:
        if reference_finding(url, bare=False) is not None:
            assert not GUARD.check({"arg": _nest(url, path), "other": 1}).allowed

    @given(url=URLS, wrap=st.integers(0, len(_WRAPPERS) - 1))
    def test_every_container_the_core_walk_reads_is_read_or_refused(
        self, url: str, wrap: int
    ) -> None:
        if reference_finding(url) is not None:
            assert not GUARD.check({"arg": _WRAPPERS[wrap](url)}).allowed

    def test_input_too_deep_or_holding_itself_is_refused(self) -> None:
        deep: object = "http://169.254.169.254/"
        for _ in range(5000):
            deep = [deep]
        itself: dict[str, object] = {}
        itself["self"] = itself
        for args in ({"deep": deep}, itself):
            assert not GUARD.check(args).allowed


# ---- 4. admit implies the reference agrees --------------------------------------------- #


class TestAdmitImpliesTheReferenceAgrees:
    @with_spellings
    @given(url=st.one_of(URLS, URLS.map(lambda u: u.split("://", 1)[1])))
    def test_ssrf_guard(self, url: str) -> None:
        if GUARD.check_url(url).allowed:
            assert reference_finding(url, bare=True) is None, url
        if GUARD.check({"url": url}).allowed and "://" in url:
            assert reference_finding(url) is None, url

    @given(
        scheme=st.sampled_from(["http", "HTTP", "https", "ws", "wss"]),
        slashes=st.sampled_from(["", "/", "\\", "/\\", "\\/"]),
        rest=url_parts().map(lambda parts: "".join(parts[1:])),
    )
    def test_ssrf_guard_reads_a_special_url_as_whatwg_does(
        self, scheme: str, slashes: str, rest: str
    ) -> None:
        url = f"{scheme}:{slashes}{rest}"
        if GUARD.check_url(url).allowed or GUARD.check({"url": url}).allowed:
            assert reference_finding(url) is None, url

    # EndpointPolicy and SafeURL state private, loopback, link-local, multicast, shared,
    # site-local and metadata addresses; IETF-reserved space is the SSRF guard's class.
    @with_spellings
    @given(url=URLS)
    def test_endpoint_policy(self, url: str) -> None:
        for policy in ENDPOINT_POLICIES:
            if endpoint_admits(url, policy):
                assert reference_finding(url, reserved=False) is None, (
                    url,
                    policy.resolve_hostnames,
                )

    @with_spellings
    @given(url=URLS)
    def test_safe_url(self, url: str) -> None:
        if safe_url_admits(url):
            assert reference_finding(url, reserved=False) is None, url

    @pytest.mark.parametrize("name", NAMES[:-2])
    def test_the_loopback_and_metadata_names_are_never_admitted(self, name: str) -> None:
        url = f"http://{name}/"
        assert reference_finding(url) is not None
        assert not GUARD.check_url(url).allowed
        assert not any(endpoint_admits(url, policy) for policy in ENDPOINT_POLICIES)
        assert not safe_url_admits(url)

    @pytest.mark.parametrize(
        "url", ["https://93.184.216.34/", "https://1572395042/", "https://example.com/x?a=b"]
    )
    def test_a_public_target_is_admitted(self, url: str) -> None:
        """The admit branch of each property above is reached."""
        assert reference_finding(url, bare=True) is None
        assert GUARD.check_url(url).allowed
        assert all(endpoint_admits(url, policy) for policy in ENDPOINT_POLICIES)
        assert safe_url_admits(url)


class TestSchemeAndHostCase:
    @example(parts=("HTTP", "", "EXAMPLE.COM", "", "/x"))
    @given(parts=url_parts())
    def test_case_never_changes_a_verdict(self, parts: tuple[str, str, str, str, str]) -> None:
        scheme, user, host, port, tail = parts
        url = join_url(parts)
        swapped = join_url((swap_ascii_case(scheme), user, swap_ascii_case(host), port, tail))
        assert GUARD.check_url(url).allowed == GUARD.check_url(swapped).allowed, (
            url,
            swapped,
        )
        assert GUARD.check({"url": url}).allowed == GUARD.check({"url": swapped}).allowed, (
            url,
            swapped,
        )
        for policy in (*ENDPOINT_POLICIES, ALLOWLIST_POLICY):
            assert endpoint_admits(url, policy) == endpoint_admits(swapped, policy), (
                url,
                swapped,
                policy,
            )
        assert safe_url_admits(url) == safe_url_admits(swapped), (url, swapped)
        assert allowlist_safe_url_admits(url) == allowlist_safe_url_admits(swapped), (
            url,
            swapped,
        )
