"""The host of an http(s) URL, read only where every common parser agrees (0.17.0).

Python's ``urlsplit`` and a WHATWG parser (browsers, Node, ``undici``) disagree on some
URLs: ``https://evil.test\\@api.example.com/`` is ``api.example.com`` to Python and
``evil.test`` to WHATWG, which reads ``\\`` as ``/`` in an http(s) URL. A host check that
reads one way and a client that connects the other way is an allowlist bypass, so
:func:`http_host` refuses (``UnreadableURL``) a URL whose authority holds a backslash, a
``%5c``, user information (``@``), whitespace or a control character, and one whose host
it cannot read. Imports nothing from the package; shared by ``doors/contract.py``
(``x-airlock`` ``allow_hosts``), ``policy_engines.py`` and ``egress_volume_guard.py``.

:func:`host_spellings` (1.2.0) is the other direction: every name a client could connect to
for a host as written, for deny lists to match against (``SafeURL``, ``EndpointPolicy``).
"""

from __future__ import annotations

import contextlib
import functools
import re
import stringprep
import unicodedata
from collections.abc import Collection
from urllib.parse import unquote, urlsplit

__all__ = [
    "DOTS",
    "SPECIAL_SCHEMES",
    "UnreadableURL",
    "authority_characters_problem",
    "authority_problem",
    "folded",
    "host_spellings",
    "http_host",
    "scheme_of",
    "decimal_ipv4",
    "file_url_with_host",
    "unreadable_spellings",
    "web_url_host",
    "whatwg_ipv4",
    "whatwg_trimmed",
]

_SCHEME = re.compile(r"^([A-Za-z][A-Za-z0-9+.\-]*):")

#: The schemes the WHATWG URL Standard calls special (1.3.8). After one of them a WHATWG
#: parser (browsers, Node's ``URL`` and ``fetch``, ``undici``) reads a host after any run
#: of ``/`` and ``\\``, none included: ``http:127.0.0.1/`` and ``http:/\\127.0.0.1/`` are
#: ``http://127.0.0.1/`` to it, and no host at all to ``urlsplit``.
SPECIAL_SCHEMES = frozenset({"ftp", "file", "http", "https", "ws", "wss"})
#: (1.3.8) The schemes curl reads a host after an empty authority in (``gopher:///127.0.0.1/``
#: connects to 127.0.0.1), from its protocol list, the ones a build may leave out included.
#: ``urlsplit`` and a WHATWG parser read no host there; another scheme (``netdoc:``) is
#: read as they read it.
_HOST_AFTER_EMPTY_AUTHORITY = frozenset(
    {
        "dict",
        "ftp",
        "ftps",
        "gopher",
        "gophers",
        "http",
        "https",
        "imap",
        "imaps",
        "ipfs",
        "ipns",
        "ldap",
        "ldaps",
        "mqtt",
        "mqtts",
        "pop3",
        "pop3s",
        "rtmp",
        "rtmps",
        "rtsp",
        "scp",
        "sftp",
        "smb",
        "smbs",
        "smtp",
        "smtps",
        "telnet",
        "tftp",
        "ws",
        "wss",
    }
)

#: What a WHATWG parser removes before it reads a URL: every ASCII tab and newline, and
#: C0 controls and spaces at either end.
_TABS_AND_NEWLINES = str.maketrans("", "", "\t\n\r")
_C0_OR_SPACE = "".join(chr(code) for code in range(0x21))
#: Where an authority ends: a WHATWG parser ends a special URL's at ``\\`` too.
_AUTHORITY_ENDS = re.compile(r"[/\\?#]")
#: Where ``urlsplit`` ends one (1.3.8).
_NETLOC_ENDS = re.compile(r"[/?#]")
#: The largest port a client connects to.
_MAX_PORT = 65535


def whatwg_trimmed(text: str) -> str:
    """``text`` as a WHATWG parser reads it before parsing (1.3.8): every ASCII tab and
    newline removed, and C0 controls and spaces stripped at either end."""
    return text.translate(_TABS_AND_NEWLINES).strip(_C0_OR_SPACE)


def _port_problem(port: str) -> str | None:
    """Why ``port`` is no port a client reads (not ASCII digits, or past 65535), or None.
    An empty port is the scheme's default to every parser."""
    if not port:
        return None
    if not (port.isascii() and port.isdigit()):
        return "a port that is not a number"
    digits = port.lstrip("0")
    if len(digits) > 5 or (digits and int(digits) > _MAX_PORT):
        return "a port past 65535"
    return None


def _host_port_problem(authority: str) -> str | None:
    """Why the host and port of ``authority`` (userinfo dropped at its last ``@``, as
    ``urlsplit`` and WHATWG drop it) cannot be read one way, or None."""
    userinfo, at, host_port = authority.rpartition("@")
    if at and ("[" in userinfo or "]" in userinfo):
        # (1.3.8) `http://[::1]@example.com/`: Python 3.13's urlsplit refuses a bracket in
        # the userinfo, 3.12's reads past it and WHATWG percent-encodes it
        return "a bracket in the user information"
    if host_port.startswith("["):
        close = host_port.find("]")
        if close < 0:
            return "an unclosed '['"
        inner, after = host_port[1:close], host_port[close + 1 :]
        if not inner or "[" in inner:
            return "an empty or nested IPv6 literal"
        if after and (after[0] != ":" or "]" in after):
            # `http://[2606:4700::]0/` is that address to urlsplit; WHATWG and curl refuse it
            return "text outside the IPv6 brackets"
        return _port_problem(after[1:])
    if "[" in host_port or "]" in host_port:
        # `http://169.254.169.254[2606:4700::]/`: urlsplit reads the bracketed address and
        # drops the text before it; WHATWG and curl refuse it
        return "text outside the IPv6 brackets"
    if host_port.count(":") > 1:
        # `http://fd00:ec2::254:80/` is host `fd00` to urlsplit, the IPv6 address to urllib
        return "an IPv6 address without brackets"
    return _port_problem(host_port.partition(":")[2])


def authority_problem(url: str, *, bare: bool = False) -> str | None:
    """Why parsers may read the host of ``url`` differently, or not at all (1.3.8): a kind
    of problem in words that never quote the value, or None.

    A special scheme (:data:`SPECIAL_SCHEMES` but ``file``) not followed by exactly ``//``
    and a host (``http:127.0.0.1/``, ``http:/\\127.0.0.1``, ``http:///127.0.0.1``), a port
    that is not ASCII digits or is past 65535, an IPv6 address without brackets
    (``http://fd00:ec2::254:80/``) and text beside the brackets of one
    (``http://169.254.169.254[2606:4700::]/``, ``http://[2606:4700::]0/``) are problems.
    With ``bare``, ``url`` is a target written without ``://`` (``host:port/path``, as
    ``SSRFEgressGuard`` reads one): one that starts like a scheme (``gopher:127.0.0.1/``,
    ``fd00:ec2::254``) is a problem unless what follows its ``:`` is a port. Read after a
    WHATWG parser's trimming (:func:`whatwg_trimmed`); linear in the URL's length. Deny
    checks only: an allowlist never reads this.
    """
    text = whatwg_trimmed(url)
    scheme = _SCHEME.match(text)
    if scheme is not None:
        name = scheme.group(1).lower()
        rest = text[scheme.end() :]
        if name in SPECIAL_SCHEMES - {"file"}:
            if not rest.startswith("//") or rest[2:3] in ("/", "\\"):
                return "a web scheme without exactly '//' before the host"
        elif (
            name.rpartition("+")[2] in _HOST_AFTER_EMPTY_AUTHORITY
            and rest.startswith("//")
            and rest[2:3] in ("/", "\\")
            and rest[3:].strip("/\\")
        ):
            # (1.3.8) `gopher:///127.0.0.1/` and `dict:///127.0.0.1:11211/`: an empty
            # authority to urlsplit and WHATWG, host 127.0.0.1 to curl
            return "an empty authority before text a client reads as the host"
    if bare:
        if text.startswith("//"):
            text = text[2:]
        elif scheme is not None:
            port = _AUTHORITY_ENDS.split(text[scheme.end() :], maxsplit=1)[0]
            if not (port and port.isascii() and port.isdigit()):
                return "a scheme without '//', or a port that is not a number"
        authority = _AUTHORITY_ENDS.split(text, maxsplit=1)[0]
        return _host_port_problem(authority)
    # (1.3.8) each authority as WHATWG reads it, and as urlsplit does: it strips only the
    # leading C0 controls and spaces and ends the authority at `/`, `?` or `#` alone, so in
    # `http://[::ffff:169.254.169.254]\x00` it reads text after the brackets, which Python
    # 3.13 refuses and 3.12 drops
    python_view = url.translate(_TABS_AND_NEWLINES).lstrip(_C0_OR_SPACE)
    for view, ends in ((text, _AUTHORITY_ENDS), (python_view, _NETLOC_ENDS)):
        for authority in _authorities(view, ends):
            problem = _host_port_problem(authority)
            if problem is not None:
                return problem
    return None


def _authorities(text: str, ends: re.Pattern[str]) -> list[str]:
    """The authority after a scheme-relative URL's leading ``//`` and the one after the
    first ``://`` in ``text``, each up to the first match of ``ends``."""
    authorities: list[str] = []
    if text.startswith("//"):
        # a scheme-relative URL's authority follows its `//`: `//fd00:ec2::254:80/` is host
        # `fd00` to urlsplit, as `http://fd00:ec2::254:80/` is
        authorities.append(ends.split(text[2:], maxsplit=1)[0])
    start = text.find("://")
    if start >= 0:
        authorities.append(ends.split(text[start + 3 :], maxsplit=1)[0])
    return authorities


#: What a URL's authority never holds raw: a backslash (WHATWG ends a special URL's
#: authority there, ``urlsplit`` does not), whitespace or a C0 or C1 control character.
_AUTHORITY_CHARACTERS = re.compile(r"[\\\s\x00-\x1f\x7f-\x9f]")


def authority_characters_problem(url: str) -> str | None:
    """Why the authority of ``url`` (after its first ``://``, up to ``/``, ``?`` or ``#``,
    as ``urlsplit`` reads it) is read differently by parsers, or None (1.3.8): it holds a
    backslash, whitespace or a control character. ``http://169.254.169.254\\@x/`` is
    host ``x`` to ``urlsplit`` and 169.254.169.254 to a WHATWG client; a tab or newline
    there is dropped by one and kept by the other. Deny checks only; linear."""
    start = url.find("://")
    if start < 0:
        return None
    authority = re.split(r"[/?#]", url[start + 3 :], maxsplit=1)[0]
    if _AUTHORITY_CHARACTERS.search(authority) is not None:
        return "a backslash, whitespace or a control character in the authority"
    return None


#: A ``file:`` URL with two of ``/`` and ``\\`` before its host (1.3.8).
_FILE_HOST = re.compile(r"file:[/\\]{2}", re.IGNORECASE)


def file_url_with_host(text: str) -> bool:
    """Whether ``text``, trimmed as :func:`whatwg_trimmed` trims it, is a ``file:`` URL
    with two of ``/`` and ``\\`` before its host (1.3.8): ``file:\\\\10.0.0.5\\c$`` and
    ``file:/\\host/share`` are ``file://host/...`` to a WHATWG client (Node reads the
    host), and a check that looks for ``://`` misses them."""
    return _FILE_HOST.match(whatwg_trimmed(text)) is not None


#: A special web scheme and the run of ``/`` and ``\\`` after it, none included (1.3.8).
_WEB_SCHEME_RUN = re.compile(r"(?:https?|wss?|ftp):[/\\]*", re.IGNORECASE)


def web_url_host(text: str) -> str | None:
    """The host a WHATWG client (Node's ``fetch``, a browser) reads in ``text`` when
    ``text``, trimmed as :func:`whatwg_trimmed` trims it, starts with a web scheme
    (``http``, ``https``, ``ws``, ``wss``, ``ftp``) and any run of ``/`` and ``\\``, none
    included (``http:169.254.169.254/``, ``https:/\\host``), or None (1.3.8).

    The host is what follows the last ``@`` of the authority (up to ``/``, ``\\``, ``?``
    or ``#``), less its port. A host the client refuses (empty, or holding whitespace or a
    control character) is None: ``https:payroll note for ...`` or ``http:200 OK`` is text,
    not a URL anything fetches.
    """
    trimmed = whatwg_trimmed(text)
    match = _WEB_SCHEME_RUN.match(trimmed)
    if match is None:
        return None
    end = _AUTHORITY_ENDS.search(trimmed, match.end())
    host_port = trimmed[match.end() : end.start() if end else len(trimmed)].rpartition("@")[2]
    if any(char.isspace() or char < " " or char == "\x7f" for char in host_port):
        return None
    if host_port.startswith("["):
        host = host_port[: host_port.find("]") + 1] if "]" in host_port else host_port
    else:
        host = host_port.rpartition(":")[0] if ":" in host_port else host_port
    return host or None


#: The full stops IDNA reads as ``.``: ideographic, fullwidth and halfwidth ideographic.
#: One table, also read by ``shell_command_policy`` for the hosts a command line names.
DOTS = str.maketrans({"。": ".", "．": ".", "｡": "."})

#: Unicode's Default_Ignorable_Code_Point ranges (DerivedCoreProperties.txt), which UTS #46
#: maps to nothing or newer tables will: Hangul fillers, Khmer inherent vowels, Mongolian
#: variation selectors, the variation selectors and the tag block among them.
_DEFAULT_IGNORABLE = (
    (0x00AD, 0x00AD),
    (0x034F, 0x034F),
    (0x061C, 0x061C),
    (0x115F, 0x1160),
    (0x17B4, 0x17B5),
    (0x180B, 0x180F),
    (0x200B, 0x200F),
    (0x202A, 0x202E),
    (0x2060, 0x206F),
    (0x3164, 0x3164),
    (0xFE00, 0xFE0F),
    (0xFEFF, 0xFEFF),
    (0xFFA0, 0xFFA0),
    (0xFFF0, 0xFFF8),
    (0x1BCA0, 0x1BCA3),
    (0x1D173, 0x1D17A),
    (0xE0000, 0xE0FFF),
)
#: What an IDNA lookup maps to nothing: RFC 3454 table B.1, as Python's ``idna`` codec reads
#: it (``stringprep.b1_set``, the Mongolian todo soft hyphen U+1806 among them), and every
#: default-ignorable code point. Format and control characters go by category in
#: :func:`_dropped`.
_IGNORED = frozenset(chr(code) for code in stringprep.b1_set) | frozenset(
    chr(code) for low, high in _DEFAULT_IGNORABLE for code in range(low, high + 1)
)

#: A character no host a client connects to holds: a C0 or C1 control (``%00`` decodes to
#: one), or a lone surrogate. ``inet_aton`` raises on a NUL or a surrogate.
_UNREADABLE = re.compile("[\x00-\x1f\x7f-\x9f\ud800-\udfff]")


#: The ASCII characters :func:`_dropped` drops: the C0 controls and DEL (category Cc).
_ASCII_CONTROLS = str.maketrans("", "", "".join(map(chr, (*range(0x20), 0x7F))))


def _dropped(text: str) -> str:
    """``text`` without the characters an IDNA lookup maps to nothing."""
    if text.isascii():  # (1.3.8) only a control character to drop, read in one pass
        return text.translate(_ASCII_CONTROLS)
    return "".join(
        char
        for char in text
        if char not in _IGNORED and unicodedata.category(char) not in ("Cf", "Cc")
    )


def unreadable_spellings(spellings: frozenset[str]) -> bool:
    """Whether :func:`host_spellings` gave no spelling or an empty one (a host that folds to
    nothing: ``.``, ``%2e``, a soft hyphen) or one holding a control character, a lone
    surrogate, or a code point this interpreter's Unicode data does not assign: a client
    with newer IDNA tables can map that one to a letter (U+A7F1 is ``s`` to idna 3.20 and
    unassigned in Unicode 16), so the deny checks cannot read the host (1.2.0)."""
    return (
        not spellings
        or "" in spellings
        or any(
            _UNREADABLE.search(spelling)
            or (
                not spelling.isascii()
                and any(unicodedata.category(char) == "Cn" for char in spelling)
            )
            for spelling in spellings
        )
    )


#: Past this a name resolves nowhere (RFC 1035's 253 characters), so the ``idna`` codec's
#: reading of a longer spelling adds nothing a client connects to.
_MAX_DNS_NAME = 253


def _idna_forms(spelling: str) -> set[str]:
    """``spelling`` the other way, so a deny entry written either way meets a URL written
    the other: an IDN's ASCII forms, IDNA2003's from Python's ``idna`` codec (``faß.de`` is
    ``fass.de``) and the nontransitional one browsers and UTS #46 clients use (``faß.de`` is
    ``xn--fa-hia.de``, each label punycoded as written); or a punycode name's Unicode form,
    each ``xn--`` label decoded as written (IDNA2003's round trip refuses ``xn--fa-hia``). A
    Unicode form holding a character the host check would refuse is left out: a client
    connects to the ASCII name as written, so no newer table can remap it."""
    if len(spelling) > _MAX_DNS_NAME:
        return set()
    forms: set[str] = set()
    if not spelling.isascii():
        with contextlib.suppress(UnicodeError, ValueError):
            forms.add(spelling.encode("idna").decode("ascii").lower())
        with contextlib.suppress(UnicodeError, ValueError):
            forms.add(
                ".".join(
                    label if label.isascii() else "xn--" + label.encode("punycode").decode("ascii")
                    for label in spelling.split(".")
                )
            )
    elif "xn--" in spelling:
        try:
            decoded = ".".join(
                label[4:].encode("ascii").decode("punycode") if label.startswith("xn--") else label
                for label in spelling.split(".")
            ).lower()
        except (UnicodeError, ValueError):
            decoded = ""
        if decoded and not unreadable_spellings(frozenset({decoded})):
            forms.add(decoded)
    return forms


_IPV4_PART = {
    10: re.compile(r"[0-9]+", re.ASCII),
    8: re.compile(r"[0-7]+", re.ASCII),
    16: re.compile(r"[0-9A-Fa-f]+", re.ASCII),
}


def _whatwg_ipv4_number(part: str) -> int | None:
    """One part of a host as the WHATWG URL Standard's IPv4 number parser reads it."""
    if not part:
        return None
    radix = 10
    if part[:2] in ("0x", "0X"):
        part, radix = part[2:], 16
    elif len(part) > 1 and part[0] == "0":
        part, radix = part[1:], 8
    if not part:
        return 0  # ``0x`` alone is zero
    if radix == 10 and len(part) > 10:
        # Ten digits already pass 2**32, so WHATWG refuses it; int() would raise past
        # 4,300 digits (sys.get_int_max_str_digits). Octal and hex have no such limit.
        return None
    if not _IPV4_PART[radix].fullmatch(part):
        return None
    return int(part, radix)


def whatwg_ipv4(host: str) -> int | None:
    """The IPv4 address (as an integer) a WHATWG parser (browsers, Node's ``fetch``,
    ``undici``) reads ``host`` as, or None. It differs from ``inet_aton`` at the edges:
    ``0x`` is 0.0.0.0 to WHATWG and nothing to ``inet_aton`` (1.2.0)."""
    parts = host.split(".")
    if len(parts) > 1 and parts[-1] == "":
        parts.pop()
    if not parts or len(parts) > 4:
        return None
    numbers = [_whatwg_ipv4_number(part) for part in parts]
    if any(number is None for number in numbers):
        return None
    values = [number for number in numbers if number is not None]
    if any(value > 255 for value in values[:-1]) or values[-1] >= 256 ** (5 - len(values)):
        return None
    address = values[-1]
    for position, value in enumerate(values[:-1]):
        address += value * 256 ** (3 - position)
    return address


def decimal_ipv4(host: str) -> int | None:
    """The IPv4 address (as an integer) a client that reads every part as decimal reads a
    numeric host as, when a part has a leading zero, or None (1.2.1). Java's
    ``InetAddress`` does, JDK 21 included: ``010.0.0.1`` is 10.0.0.1 and ``02130706433``
    127.0.0.1 to it, and 8.0.0.1 and an octal number to ``inet_aton`` and WHATWG, so a check
    that read only the octal form admitted a private address. One to four parts, laid out as
    ``inet_aton`` lays them out; leading zeros are not counted against a part's length."""
    parts = host.split(".")
    if len(parts) > 1 and parts[-1] == "":
        parts.pop()
    if not parts or len(parts) > 4:
        return None
    if not all(part and part.isascii() and part.isdigit() for part in parts):
        return None
    if not any(len(part) > 1 and part[0] == "0" for part in parts):
        return None  # no leading zero: every reader agrees, and the others already read it
    digits = [part.lstrip("0") or "0" for part in parts]
    if any(len(part) > 10 for part in digits):
        return None  # past 32 bits whatever the zeros (and int() never sees 4,300 digits)
    values = [int(part) for part in digits]
    if any(value > 255 for value in values[:-1]) or values[-1] >= 256 ** (5 - len(values)):
        return None
    address = values[-1]
    for position, value in enumerate(values[:-1]):
        address += value * 256 ** (3 - position)
    return address


def host_spellings(host: str) -> frozenset[str]:
    """Spellings of ``host`` a client could connect to, for deny lists (1.2.0).

    The host lower-cased, and, when it is not ASCII, the same after NFKC and case folding
    with the characters IDNA maps to nothing dropped (RFC 3454 table B.1 and the
    default-ignorable code points) and ``。``, ``．`` and ``｡`` read as dots, which is close
    to what Python's ``idna`` codec, UTS #46 and a WHATWG parser look up; each of those
    through the ``idna`` codec the other way (an IDN's ``xn--`` form, a punycode name's
    Unicode one); and all of it for the percent-decoded host, which a WHATWG parser
    decodes. Trailing dots are dropped; a form that folds to nothing stays as ``""``, which
    :func:`unreadable_spellings` refuses, as it does a code point the interpreter's Unicode
    data does not assign. Only deny lists read these: an allowlist must match the host as
    written.
    """
    if len(host) <= _MAX_DNS_NAME:
        # (1.3.8) a host is judged by several checks, each reading its spellings: a name
        # resolves at no more than 253 characters, so only those are kept
        return _cached_spellings(host)
    return _spellings(host)


@functools.lru_cache(maxsize=4096)
def _cached_spellings(host: str) -> frozenset[str]:
    return _spellings(host)


def _spellings(host: str) -> frozenset[str]:
    """:func:`host_spellings`, computed."""
    spellings: set[str] = set()
    written = (host, unquote(host)) if "%" in host else (host,)
    for form in written:
        spellings.add(form.lower().rstrip("."))
        if not form.isascii():
            spellings |= _folds(form)
    for spelling in list(spellings):
        if spelling:
            for other in _idna_forms(spelling):
                spellings.add(other.rstrip("."))
                if not other.isascii():  # a decoded A-label meets the same folds
                    spellings |= _folds(other)
    return frozenset(spellings)


#: What nontransitional IDNA (UTS #46, browsers) keeps where case folding would map it.
_DEVIATIONS = frozenset("ßς\u200c\u200d")


def _folds(form: str) -> set[str]:
    """``form`` folded three ways, each with IDNA's ignored characters dropped and its dots
    read as dots: NFKC and case-folded (IDNA2003, ``faß`` is ``fass``); NFKC and
    lower-cased; and NFKC and case-folded with the deviation characters kept, close to
    UTS #46's nontransitional mapping (``ᾳς`` is ``αις``, which lower-casing alone misses)."""
    normal = unicodedata.normalize("NFKC", form)
    kept = (
        normal.casefold()
        if _DEVIATIONS.isdisjoint(normal)
        else "".join(char if char in _DEVIATIONS else char.casefold() for char in normal)
    )
    return {
        _dropped(text).translate(DOTS).rstrip(".")
        for text in (
            unicodedata.normalize("NFKC", normal.casefold()),
            normal.lower(),
            unicodedata.normalize("NFKC", kept),
        )
    }


def folded(text: str) -> str:
    """``text`` NFKC-normalized and case-folded, with the characters IDNA maps to nothing
    dropped and its full stops read as dots (1.3.8): the first of the folds
    :func:`host_spellings` reads a non-ASCII host in, one pass over the text. A colon list
    folded whole splits as its parts folded one by one unless a character folds to ``:``."""
    if text.isascii():
        return _dropped(text.lower())
    normal = unicodedata.normalize("NFKC", text)
    return _dropped(unicodedata.normalize("NFKC", normal.casefold())).translate(DOTS)


class UnreadableURL(ValueError):  # noqa: N818 - reads as the condition it names
    """A URL whose host parsers could read differently, or not at all."""


def scheme_of(text: str) -> str | None:
    """The lower-cased scheme of ``text`` when it starts with one, else None."""
    match = _SCHEME.match(text.strip())
    return match.group(1).lower() if match else None


def http_host(text: str, *, schemes: Collection[str] = ("http", "https")) -> str | None:
    """The lower-cased host of an http(s) URL, trailing dot dropped; None when ``text`` is
    not an http(s) URL. ``schemes`` (1.3.8) names the schemes read, lower-cased:
    ``policy_engines.checked_facts`` reads ``ws`` and ``wss`` too.

    Raises:
        UnreadableURL: The URL is http(s) but its authority holds ``\\``, ``%5c``, ``@``,
            whitespace or a control character, or it has no host or a bad port, or (1.3.8)
            an :func:`authority_problem` (an IPv6 address without brackets, text beside
            the brackets).
    """
    stripped = text.strip()
    if scheme_of(stripped) not in schemes:
        return None
    if any(ord(char) < 0x21 or ord(char) == 0x7F for char in stripped):
        raise UnreadableURL("whitespace or a control character in the URL")
    rest = stripped.split(":", 1)[1]
    authority = re.split(r"[/?#]", rest.lstrip("/\\"), maxsplit=1)[0] if rest else ""
    if not rest.startswith("//") or "\\" in rest[:2]:
        raise UnreadableURL("a web URL needs '//' before its host")
    if "\\" in authority or "%5c" in authority.lower() or "@" in authority:
        raise UnreadableURL("a backslash or user information in the URL's authority")
    problem = authority_problem(stripped)
    if problem is not None:
        # (1.3.8) text beside IPv6 brackets: `urlsplit` reads the bracketed address alone
        raise UnreadableURL(problem)
    try:
        parts = urlsplit(stripped)
        parts.port  # noqa: B018 - raises ValueError on a bad port
        hostname = parts.hostname
    except ValueError as exc:
        # (1.3.8) `http://[3]/` raised a plain ValueError from urlsplit
        raise UnreadableURL("a bad port or IPv6 literal") from exc
    host = (hostname or "").rstrip(".").lower()
    if not host:
        raise UnreadableURL("no host")
    return host
