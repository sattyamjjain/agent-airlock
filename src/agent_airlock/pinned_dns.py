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
method is wrapped too and reads the pin in the task that asked. Since 1.4.0
``gethostbyname`` and ``gethostbyname_ex`` answer from the pin too, and a socket's
``connect``, ``connect_ex``, ``sendto`` or ``sendmsg`` given a pinned name is given a pinned
address of its family instead (the C library would look the name up itself). A lookup is
matched by every spelling it folds to (:func:`_keys`), so the ``xn--`` name a UTS #46 client
asks for (pydantic's ``HttpUrl``, ``yarl``) meets the pin of the name the guard read.

Not covered: a client with its own DNS stack (``aiohttp`` with ``aiodns``, a proxy), a lookup
in a thread the code starts itself or in ``loop.run_in_executor`` with a plain function
(neither carries the pin's context), and a connection a pool opened before the pin: pass
``checked_ips`` to such a client.

Inside an Airlock network airgap the pin is installed beneath the airgap's interceptors
(``network._originals``), so the airgap checks the pinned answer and closing the airgap
leaves the pin in place. The wrappers are installed once per process and stay; outside a
pin they pass every lookup through.
"""

from __future__ import annotations

import asyncio
import contextlib
import functools
import ipaddress
import socket
import threading
from collections.abc import Iterable, Iterator, Mapping
from contextvars import ContextVar
from typing import Any

__all__ = ["PinningError", "pin_problem", "pinned_hosts", "pinned_resolution"]

_PINS: ContextVar[Mapping[str, tuple[str, ...]] | None] = ContextVar(
    "airlock_dns_pins", default=None
)
#: Re-entrant (1.4.0): a signal handler or a garbage-collected stream may pin while this
#: thread installs.
_INSTALL = threading.RLock()
#: The function each wrapper calls through, by the name ``network.py`` uses for it.
_saved: dict[str, Any] = {}


class PinningError(ValueError):
    """The decision cannot be pinned: it was refused, or it checked no address."""


def _key(host: str) -> str:
    return host.strip("[]").rstrip(".").lower()


@functools.lru_cache(maxsize=1024)
def _keys(host: str) -> frozenset[str]:
    """Every name a lookup of ``host`` may arrive as: the host and each spelling a client
    could connect to (``_url_host.host_spellings``: lower case, percent-decoded, NFKC and
    case folded, an IDN's ``xn--`` form and back), so a client that normalises the name is
    still pinned (1.4.0). A pinned host and a lookup meet when their keys meet."""
    from ._url_host import host_spellings

    return frozenset({_key(form) for form in (host, *host_spellings(host))} - {""})


def _pinned_ips(host: Any) -> tuple[str, ...] | None:
    """The pinned addresses for ``host``: None when it is not pinned, and an empty tuple
    when it is pinned to nothing (its lookup then fails, 1.4.0). A lookup whose spellings
    meet several pins gets only the addresses all of them hold."""
    if host is None:
        return None
    pins = _PINS.get()
    if not pins:
        return None
    # A bytes name the idna codec cannot read raises here, as before 1.4.0: the lookup
    # fails rather than reaching DNS unpinned.
    name = host.decode("idna") if isinstance(host, bytes) else str(host)
    held: tuple[str, ...] | None = None
    for key in _keys(name.strip("[]")):
        ips = pins.get(key)
        if ips is not None:
            held = ips if held is None else tuple(ip for ip in held if ip in ips)
    return held


def pin_problem(host: object, addresses: object) -> str | None:
    """Why ``(host, addresses)`` cannot be pinned, or None (1.4.0).

    A host is a bare name or IP literal (an IPv6 one with or without brackets): no scheme,
    port, path, userinfo or whitespace, and a spelling a lookup can arrive as. Addresses
    are a list or tuple of IP literals (an IPv6 zone allowed); an empty one pins the host
    to nothing.
    """
    if not isinstance(host, str) or not host:
        return "a pinned host must be a non-empty str"
    bare = host[1:-1] if host.startswith("[") and host.endswith("]") else host
    if not _is_ip(bare) and (
        any(ch.isspace() or ch in _NOT_IN_A_NAME for ch in bare) or not _keys(bare)
    ):
        return "a pinned host must be a bare host name or IP address"
    if not isinstance(addresses, list | tuple):
        return "pinned addresses must be a list or tuple of IP addresses"
    if not all(isinstance(ip, str) and _is_ip(ip) for ip in addresses):
        return "pinned addresses must be IP addresses"
    return None


#: Characters a URL's authority or path holds around a host, never inside one.
_NOT_IN_A_NAME = frozenset("/\\@:?#[]")


def _is_ip(text: str) -> bool:
    try:
        ipaddress.ip_address(text)
    except ValueError:
        return False
    return True


def _pinned_getaddrinfo(
    host: Any, port: Any, family: int = 0, type: int = 0, proto: int = 0, flags: int = 0
) -> list[Any]:
    original = _saved["getaddrinfo"]
    ips = _pinned_ips(host)
    if ips is None:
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
    if ips is None:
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


def _family_ips(ips: tuple[str, ...], family: int) -> list[str]:
    """The pinned addresses a socket of ``family`` can reach, IPv6 zone and all."""
    wanted = 4 if family == socket.AF_INET else 6
    return [ip for ip in ips if ipaddress.ip_address(ip).version == wanted]


def _pinned_gethostbyname(host: Any) -> Any:
    """``socket.gethostbyname``: a pinned name's first IPv4 address (1.4.0)."""
    ips = _pinned_ips(host)
    if ips is None:
        return _saved["gethostbyname"](host)
    found = _family_ips(ips, socket.AF_INET)
    if not found:
        raise socket.gaierror(socket.EAI_NONAME, f"no pinned IPv4 address for {host}")
    return found[0]


def _pinned_gethostbyname_ex(host: Any) -> Any:
    """``socket.gethostbyname_ex``: a pinned name's IPv4 addresses, no aliases (1.4.0)."""
    ips = _pinned_ips(host)
    if ips is None:
        return _saved["gethostbyname_ex"](host)
    found = _family_ips(ips, socket.AF_INET)
    if not found:
        raise socket.gaierror(socket.EAI_NONAME, f"no pinned IPv4 address for {host}")
    return (str(host), [], found)


def _pinned_address(sock: socket.socket, address: Any) -> Any:
    """``address`` with a pinned name replaced by a pinned address of the socket's family
    (1.4.0); any other address as given. A pinned name with no such address raises."""
    if sock.family not in (socket.AF_INET, socket.AF_INET6):
        return address
    if not isinstance(address, tuple) or not address or not isinstance(address[0], str | bytes):
        return address
    ips = _pinned_ips(address[0])
    if ips is None:
        return address
    found = _family_ips(ips, sock.family)
    if not found:
        raise socket.gaierror(socket.EAI_NONAME, f"no pinned address for {address[0]!r}")
    return (found[0], *address[1:])


def _pinned_connect(self: socket.socket, address: Any) -> None:
    _saved["socket.connect"](self, _pinned_address(self, address))


def _pinned_connect_ex(self: socket.socket, address: Any) -> int:
    return int(_saved["socket.connect_ex"](self, _pinned_address(self, address)))


def _pinned_sendto(self: socket.socket, data: Any, *args: Any) -> int:
    if args:
        args = (*args[:-1], _pinned_address(self, args[-1]))
    return int(_saved["socket.sendto"](self, data, *args))


def _pinned_sendmsg(self: socket.socket, buffers: Any, *args: Any) -> int:
    if len(args) >= 3 and args[2] is not None:
        args = (*args[:2], _pinned_address(self, args[2]), *args[3:])
    return int(_saved["socket.sendmsg"](self, buffers, *args))


def _install() -> None:
    """Put each wrapper in place: over the function in use, or, while an airgap has
    replaced it, beneath the airgap's interceptor (where the airgap's close puts it back).
    Checked on every pin, so a wrapper something took out is put back."""
    from . import network

    targets: list[tuple[str, Any, str, Any]] = [
        ("getaddrinfo", socket, "getaddrinfo", _pinned_getaddrinfo),
        (
            "loop.getaddrinfo",
            asyncio.base_events.BaseEventLoop,
            "getaddrinfo",
            _pinned_loop_getaddrinfo,
        ),
        ("gethostbyname", socket, "gethostbyname", _pinned_gethostbyname),
        ("gethostbyname_ex", socket, "gethostbyname_ex", _pinned_gethostbyname_ex),
        ("socket.connect", socket.socket, "connect", _pinned_connect),
        ("socket.connect_ex", socket.socket, "connect_ex", _pinned_connect_ex),
        ("socket.sendto", socket.socket, "sendto", _pinned_sendto),
    ]
    if hasattr(socket.socket, "sendmsg"):  # not on Windows
        targets.append(("socket.sendmsg", socket.socket, "sendmsg", _pinned_sendmsg))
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
def pinned_hosts(pins: Mapping[str, Any]) -> Iterator[None]:
    """Resolve each host in ``pins`` to its addresses only, inside the block (1.4.0).

    The host is pinned in every spelling a client may look it up by. An empty address list
    pins a host to nothing: its lookup fails rather than asking DNS. Nests: an inner pin
    adds to the outer, and for a host both name keeps only the addresses both hold (1.4.0;
    until then the inner one replaced the outer).

    Raises:
        PinningError: ``pins`` is not a mapping, a host is not a bare host name or IP
            address, or its addresses are not a list or tuple of IP addresses.
    """
    if not isinstance(pins, Mapping):
        raise PinningError("pins must map each host to its addresses")
    for host, addresses in pins.items():
        problem = pin_problem(host, addresses)
        if problem is not None:
            raise PinningError(problem)
    with _pinned_keys(_merge_pins(None, list(pins.items()))):
        yield


def _merge_pins(
    pins: Mapping[str, tuple[str, ...]] | None,
    pairs: Iterable[tuple[str, Iterable[str]]],
) -> dict[str, tuple[str, ...]]:
    """``pins`` (keyed by spelling) with one check's ``(host, addresses)`` pairs added
    (1.4.0). Within the pairs a spelling keeps every address listed for it (one guard that
    read a round-robin name twice checked both answers); against ``pins`` it keeps only
    the addresses both hold, so two checks of one name keep only what each checked, and
    none left pins it to nothing."""
    own: dict[str, tuple[str, ...]] = {}
    for host, ips in pairs:
        for key in _keys(host):
            own[key] = tuple(dict.fromkeys((*own.get(key, ()), *ips)))
    merged = dict(pins or {})
    for key, ips in own.items():
        held = merged.get(key)
        merged[key] = ips if held is None else tuple(ip for ip in held if ip in ips)
    return merged


@contextlib.contextmanager
def _pinned_keys(pins: Mapping[str, tuple[str, ...]]) -> Iterator[None]:
    """Pin names already spelled as lookups arrive (``_keys``), inside the block. A name
    the outer block pinned keeps only the addresses both pins hold (1.4.0)."""
    if not pins:
        yield
        return
    _install()
    outer = _PINS.get() or {}
    merged = dict(outer)
    for key, ips in pins.items():
        held = outer.get(key)
        merged[key] = ips if held is None else tuple(ip for ip in held if ip in ips)
    token = _PINS.set(merged)
    try:
        yield
    finally:
        _PINS.reset(token)


@contextlib.contextmanager
def pinned_resolution(decision: Any) -> Iterator[tuple[str, ...]]:
    """Resolve ``decision.host`` to ``decision.checked_ips`` only, inside the block.

    Yields the pinned addresses. Nests: an inner pin for another host adds to the outer.
    Since 1.4.0 the host is pinned in every spelling a client may look it up by.

    Raises:
        PinningError: The decision was not allowed, or names no host or no address.
    """
    host = getattr(decision, "host", None)
    ips = tuple(getattr(decision, "checked_ips", ()) or ())
    if not getattr(decision, "allowed", False):
        raise PinningError("a refused decision cannot be pinned")
    if not isinstance(host, str) or not host or not ips:
        raise PinningError("the decision checked no address to pin")
    with pinned_hosts({host: ips}):
        yield ips
