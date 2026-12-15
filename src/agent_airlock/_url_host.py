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

import re
import unicodedata
from urllib.parse import unquote, urlsplit

__all__ = ["DOTS", "UnreadableURL", "host_spellings", "http_host", "scheme_of"]

_SCHEME = re.compile(r"^([A-Za-z][A-Za-z0-9+.\-]*):")

#: The full stops IDNA reads as ``.``: ideographic, fullwidth and halfwidth ideographic.
#: One table, also read by ``shell_command_policy`` for the hosts a command line names.
DOTS = str.maketrans({"。": ".", "．": ".", "｡": "."})

#: Combining marks IDNA maps to nothing (RFC 3454 table B.1 and UTS #46 "ignored"): the
#: combining grapheme joiner, Mongolian free variation selectors and the variation
#: selectors. Format and control characters (soft hyphen, zero-width space and joiners,
#: U+FEFF, bidi controls) are dropped by category in :func:`_dropped`.
_IGNORED_MARKS = frozenset(
    {"\u034f", "\u180b", "\u180c", "\u180d", "\u180f"}
    | {chr(code) for code in range(0xFE00, 0xFE10)}
    | {chr(code) for code in range(0xE0100, 0xE01F0)}
)


def _dropped(text: str) -> str:
    """``text`` without the characters an IDNA lookup maps to nothing."""
    return "".join(
        char
        for char in text
        if char not in _IGNORED_MARKS and unicodedata.category(char) not in ("Cf", "Cc")
    )


def host_spellings(host: str) -> frozenset[str]:
    """Every spelling of ``host`` a client could connect to, for deny lists (1.2.0).

    The host lower-cased, and, when it is not ASCII, the same after NFKC and case folding
    with the characters IDNA maps to nothing dropped (soft hyphens, zero-width characters,
    variation selectors) and ``。``, ``．`` and ``｡`` read as dots, which is what Python's
    ``idna`` codec looks up and a WHATWG parser connects to; and each of those for the
    percent-decoded host, which a WHATWG parser decodes. Trailing dots are dropped from
    each (``localhost.`` is ``localhost``) and an empty spelling is left out. Only deny
    lists read these: an allowlist must match the host as written.
    """
    spellings: set[str] = set()
    written = (host, unquote(host)) if "%" in host else (host,)
    for form in written:
        spellings.add(form.lower().rstrip("."))
        if form.isascii():
            continue
        folded = unicodedata.normalize("NFKC", form)
        folded = unicodedata.normalize("NFKC", folded.casefold())
        spellings.add(_dropped(folded).translate(DOTS).rstrip("."))
    spellings.discard("")
    return frozenset(spellings)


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
