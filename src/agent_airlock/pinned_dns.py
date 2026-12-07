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
``httpx``, ``requests``/``urllib3``) and asyncio's ``loop.getaddrinfo`` (``asyncio``
streams, ``aiohttp``'s default threaded resolver, ``httpx.AsyncClient`` on asyncio): the
loop runs its lookup in a thread the pin's context does not reach, so the loop's own
method is wrapped too and reads the pin in the task that asked. A client with its own DNS
stack (``aiohttp`` with ``aiodns``, a proxy) is not covered: pass ``checked_ips`` to it.

Inside an Airlock network airgap the pin is installed beneath the airgap's interceptors
(``network._originals``), so the airgap checks the pinned answer and closing the airgap
leaves the pin in place. The wrappers are installed once per process and stay; outside a
pin they pass every lookup through.
"""

from __future__ import annotations

import asyncio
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
#: The function each wrapper calls through, by the name ``network.py`` uses for it.
_saved: dict[str, Any] = {}


class PinningError(ValueError):
    """The decision cannot be pinned: it was refused, or it checked no address."""


def _pinned_ips(host: Any) -> tuple[str, ...] | None:
    if host is None:
        return None
    name = host.decode("idna") if isinstance(host, bytes) else str(host)
    pins = _PINS.get() or {}
    return pins.get(name.strip("[]").rstrip(".").lower())


def _pinned_getaddrinfo(
    host: Any, port: Any, family: int = 0, type: int = 0, proto: int = 0, flags: int = 0
) -> list[Any]:
    original = _saved["getaddrinfo"]
    ips = _pinned_ips(host)
    if not ips:
        return list(original(host, port, family, type, proto, flags))
    answers: list[Any] = []
    for ip in ips:
        answers.extend(original(ip, port, family, type, proto, flags | socket.AI_NUMERICHOST))
    if not answers:
        raise socket.gaierror(socket.EAI_NONAME, f"no pinned address for {host} in this family")
    return answers


async def _pinned_loop_getaddrinfo(
    self: Any,
    host: Any,
    port: Any,
    *,
    family: int = 0,
    type: int = 0,
    proto: int = 0,
    flags: int = 0,
) -> Any:
    """asyncio's ``loop.getaddrinfo``, the pin read in the calling task's context."""
    original = _saved["loop.getaddrinfo"]
    ips = _pinned_ips(host)
    if not ips:
        return await original(self, host, port, family=family, type=type, proto=proto, flags=flags)
    answers: list[Any] = []
    for ip in ips:
        answers.extend(
            await original(
                self,
                ip,
                port,
                family=family,
                type=type,
                proto=proto,
                flags=flags | socket.AI_NUMERICHOST,
            )
        )
    if not answers:
        raise socket.gaierror(socket.EAI_NONAME, f"no pinned address for {host} in this family")
    return answers


def _install() -> None:
    """Put each wrapper in place: over the function in use, or, while an airgap has
    replaced it, beneath the airgap's interceptor (where the airgap's close puts it back).
    Checked on every pin, so a wrapper something took out is put back."""
    from . import network

    targets = (
        ("getaddrinfo", socket, "getaddrinfo", _pinned_getaddrinfo),
        (
            "loop.getaddrinfo",
            asyncio.base_events.BaseEventLoop,
            "getaddrinfo",
            _pinned_loop_getaddrinfo,
        ),
    )
    interceptors = {name: fn for name, _owner, _attr, fn in network._patch_targets()}
    with network._patch_lock, _INSTALL:
        for name, owner, attribute, wrapper in targets:
            current = getattr(owner, attribute)
            if current is wrapper:
                continue
            if current is interceptors.get(name) and network._originals.get(name) is not None:
                if network._originals[name] is wrapper:
                    continue
                _saved[name] = network._originals[name]
                network._originals[name] = wrapper
            else:
                _saved[name] = current
                setattr(owner, attribute, wrapper)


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
