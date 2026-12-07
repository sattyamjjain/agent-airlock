"""Connect to the addresses the SSRF guard checked, not to a second DNS answer (0.17.0).

``SSRFEgressGuard`` resolves a URL's host and refuses it unless every address is safe; an
allowed decision lists them in ``checked_ips``. An HTTP client then resolves the name again
before it connects, and a rebinding DNS server can answer with ``127.0.0.1`` the second
time. :func:`pinned_resolution` closes that gap for the code it wraps::

    decision = guard.check_url(url)
    if not decision.allowed:
        raise SSRFEgressBlocked(decision)
    with pinned_resolution(decision):
        response = httpx.get(url)   # resolves the host to decision.checked_ips only

Inside the block, ``socket.getaddrinfo`` answers a lookup of the checked host with the
checked addresses only (in the order checked, the port and socket type the caller asked
for), and any other host as usual. The pin is per context (``contextvars``), so other
threads and tasks are untouched. A decision that was not allowed, or has no addresses,
cannot be pinned: the call raises instead of falling back to a fresh lookup.

It covers clients that resolve through ``socket.getaddrinfo`` (the standard library,
``httpx``, ``requests``/``urllib3``, ``aiohttp``'s default resolver). A client with its own
DNS stack (``aiohttp`` with ``aiodns``, a proxy) is not covered: pass ``checked_ips`` to it.
"""

from __future__ import annotations

import contextlib
import socket
import threading
from collections.abc import Iterator, Mapping
from contextvars import ContextVar
from typing import Any

__all__ = ["PinningError", "pinned_resolution"]

_PINS: ContextVar[Mapping[str, tuple[str, ...]] | None] = ContextVar(
    "airlock_dns_pins", default=None
)
_INSTALL = threading.Lock()
_original: Any = None


class PinningError(ValueError):
    """The decision cannot be pinned: it was refused, or it checked no address."""


def _pinned_getaddrinfo(
    host: Any, port: Any, family: int = 0, type: int = 0, proto: int = 0, flags: int = 0
) -> list[Any]:
    name = host.decode("idna") if isinstance(host, bytes) else host
    pins = _PINS.get() or {}
    ips = pins.get(str(name).rstrip(".").lower()) if name is not None else None
    if not ips:
        return list(_original(host, port, family, type, proto, flags))
    answers: list[Any] = []
    for ip in ips:
        answers.extend(_original(ip, port, family, type, proto, flags | socket.AI_NUMERICHOST))
    if not answers:
        raise socket.gaierror(socket.EAI_NONAME, f"no pinned address for {name} in this family")
    return answers


def _install() -> None:
    global _original
    with _INSTALL:
        if _original is None:
            _original = socket.getaddrinfo
            socket.getaddrinfo = _pinned_getaddrinfo


@contextlib.contextmanager
def pinned_resolution(decision: Any) -> Iterator[tuple[str, ...]]:
    """Resolve ``decision.host`` to ``decision.checked_ips`` only, inside the block.

    Yields the pinned addresses. Nests: an inner pin for another host adds to the outer.

    Raises:
        PinningError: The decision was not allowed, or names no host or no address.
    """
    host = getattr(decision, "host", None)
    ips = tuple(getattr(decision, "checked_ips", ()) or ())
    if not getattr(decision, "allowed", False):
        raise PinningError("a refused decision cannot be pinned")
    if not isinstance(host, str) or not host or not ips:
        raise PinningError("the decision checked no address to pin")
    _install()
    key = host.strip("[]").rstrip(".").lower()
    token = _PINS.set({**(_PINS.get() or {}), key: ips})
    try:
        yield ips
    finally:
        _PINS.reset(token)
