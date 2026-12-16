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
import re
import stringprep
import unicodedata
from urllib.parse import unquote, urlsplit

__all__ = [
    "DOTS",
    "UnreadableURL",
    "host_spellings",
    "http_host",
    "scheme_of",
    "decimal_ipv4",
    "unreadable_spellings",
    "whatwg_ipv4",
]

_SCHEME = re.compile(r"^([A-Za-z][A-Za-z0-9+.\-]*):")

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


def _dropped(text: str) -> str:
    """``text`` without the characters an IDNA lookup maps to nothing."""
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
    kept = "".join(char if char in _DEVIATIONS else char.casefold() for char in normal)
    return {
        _dropped(text).translate(DOTS).rstrip(".")
        for text in (
            unicodedata.normalize("NFKC", normal.casefold()),
            normal.lower(),
            unicodedata.normalize("NFKC", kept),
        )
    }


class UnreadableURL(ValueError):  # noqa: N818 - reads as the condition it names
    """A URL whose host parsers could read differently, or not at all."""


def scheme_of(text: str) -> str | None:
    """The lower-cased scheme of ``text`` when it starts with one, else None."""
    match = _SCHEME.match(text.strip())
    return match.group(1).lower() if match else None


def http_host(text: str) -> str | None:
    """The lower-cased host of an http(s) URL, trailing dot dropped; None when ``text`` is
    not an http(s) URL.

    Raises:
        UnreadableURL: The URL is http(s) but its authority holds ``\\``, ``%5c``, ``@``,
            whitespace or a control character, or it has no host or a bad port.
    """
    stripped = text.strip()
    if scheme_of(stripped) not in ("http", "https"):
        return None
    if any(ord(char) < 0x21 or ord(char) == 0x7F for char in stripped):
        raise UnreadableURL("whitespace or a control character in the URL")
    rest = stripped.split(":", 1)[1]
    authority = re.split(r"[/?#]", rest.lstrip("/\\"), maxsplit=1)[0] if rest else ""
    if not rest.startswith("//") or "\\" in rest[:2]:
        raise UnreadableURL("an http(s) URL needs '//' before its host")
    if "\\" in authority or "%5c" in authority.lower() or "@" in authority:
        raise UnreadableURL("a backslash or user information in the URL's authority")
    parts = urlsplit(stripped)
    try:
        parts.port  # noqa: B018 - raises ValueError on a bad port
    except ValueError as exc:
        raise UnreadableURL("a bad port") from exc
    host = (parts.hostname or "").rstrip(".").lower()
    if not host:
        raise UnreadableURL("no host")
    return host
