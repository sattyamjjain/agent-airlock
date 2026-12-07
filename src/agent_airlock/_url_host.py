"""The host of an http(s) URL, read only where every common parser agrees (0.17.0).

Python's ``urlsplit`` and a WHATWG parser (browsers, Node, ``undici``) disagree on some
URLs: ``https://evil.test\\@api.example.com/`` is ``api.example.com`` to Python and
``evil.test`` to WHATWG, which reads ``\\`` as ``/`` in an http(s) URL. A host check that
reads one way and a client that connects the other way is an allowlist bypass, so
:func:`http_host` refuses (``UnreadableURL``) a URL whose authority holds a backslash, a
``%5c``, user information (``@``), whitespace or a control character, and one whose host
it cannot read. Imports nothing from the package; shared by ``doors/contract.py``
(``x-airlock`` ``allow_hosts``), ``policy_engines.py`` and ``egress_volume_guard.py``.
"""

from __future__ import annotations

import re
from urllib.parse import urlsplit

__all__ = ["UnreadableURL", "http_host", "scheme_of"]

_SCHEME = re.compile(r"^([A-Za-z][A-Za-z0-9+.\-]*):")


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
