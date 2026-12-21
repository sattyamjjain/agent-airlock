"""A call guard that limits how much an agent sends to each destination (0.17.0).

Exfiltration through an allowed host is the one an allowlist cannot stop: the host is
allowed, so every call passes, and the data leaves a call at a time. :class:`EgressVolumeGuard`
meters what a run sends per destination host and refuses past a budget (step 2.78):

- ``max_bytes_per_call``: the payload one call may carry to a destination (every argument,
  the URL included, as UTF-8 JSON).
- ``max_bytes_per_window`` and ``max_calls_per_window``: per run and host, over
  ``window_seconds``.
- ``max_hosts_per_run``: how many distinct destinations one run may reach (spraying data
  across many hosts stays under any per-host budget).

A destination is the host of an http(s) URL anywhere in an argument the tool declares a
URL (``x-airlock-role: url``) or named like one (``url``, ``endpoint``, ``webhook``, ...),
nested values and URL objects included, or any string that starts with ``http://`` or
``https://``. A URL whose host parsers could read differently (``_url_host``: a backslash
or user information in the authority) is refused, as is input nested too deep to read. A
call's size counts every argument, the URL too: data in a query string is data sent.
Since 1.3.10 a buffer (anything that exports the buffer protocol: a ``memoryview``, an
``mmap``, an ``array.array``, a ``PickleBuffer``, a ctypes array) is read as its bytes
wherever it sits, for a URL and for the size, which counts its bytes on top of its text:
until then the size counted a ``memoryview`` or an ``mmap`` as the few bytes of its
``str()``. One that cannot be read (a released view, a closed map) is refused.
Hosts on ``exempt_hosts`` are not metered. A run is the call's session id, else its agent
id. The meter is in memory: it counts per process, like the policy's rate limits. A
policy-file reload keeps it when the binding is unchanged (``SecurityPolicy._with_guards_of``);
a one-shot door (``airlock check``, ``airlock hook``) starts each call with an empty one, so
meter behind a long-running ``airlock serve``. A call another gate then refuses still
counts, so the budget errs low.
"""

from __future__ import annotations

import json
import re
import threading
import time
from collections import deque
from collections.abc import Callable, Iterator, Mapping
from dataclasses import dataclass, field
from fnmatch import fnmatchcase
from typing import Any

from ._arg_walk import MAX_DEPTH, ArgumentNestingError, _children, iter_argument_values, url_text
from ._url_host import UnreadableURL, http_host, web_url_host, whatwg_trimmed
from .guards import GuardCall, GuardResult

__all__ = ["EgressVolumeGuard"]

_URL_NAME = re.compile(r"(url|uri|endpoint|href|link|webhook|callback|destination)", re.I)
_WEB = re.compile(r"^\s*https?://", re.I)
_HTTP_SCHEME = re.compile(r"https?:", re.I)


def _text(value: Any) -> str | None:
    if isinstance(value, str):
        return value
    if isinstance(value, bytes | bytearray):
        return bytes(value).decode("utf-8", "replace")
    return url_text(value)


#: Plain JSON scalars, which export no buffer (exact types: a subclass may define one).
_NOT_BUFFERS = (str, int, float, bool, type(None))


class _UnreadableBuffer(Exception):
    """A buffer whose bytes cannot be read (a released view, a closed map)."""


def _buffer_size(value: Any) -> int | None:
    """The bytes ``value`` exports through the buffer protocol, or None when it exports none.

    Raises:
        _UnreadableBuffer: It is a buffer, but its bytes cannot be read.
    """
    if type(value) in _NOT_BUFFERS:
        return None
    try:
        view = memoryview(value)
    except TypeError:
        return None
    except Exception as exc:  # released, closed, or an export that raised
        raise _UnreadableBuffer(type(exc).__name__) from None
    with view:
        return view.nbytes


def _buffer_bytes(value: Any) -> bytes:
    """A buffer's bytes.

    Raises:
        _UnreadableBuffer: They cannot be read.
    """
    try:
        with memoryview(value) as view:
            return view.tobytes()
    except Exception as exc:
        raise _UnreadableBuffer(type(exc).__name__) from None


def _buffers(arguments: Mapping[Any, Any]) -> Iterator[tuple[str, str, Any, int]]:
    """``(argument, key, buffer, size)`` for every buffer in ``arguments`` other than a
    plain ``bytes`` or ``bytearray`` (whose text shows every byte), read where the argument
    walk reads (mapping keys too), a buffer being read whole, never walked into (an
    ``array.array`` is its bytes, not its items).

    Raises:
        ArgumentNestingError: Input too deep, or holding itself.
        _UnreadableBuffer: A buffer whose bytes cannot be read.
    """
    stack: list[tuple[str, str, Any, int, tuple[int, ...]]] = []
    for name, value in arguments.items():
        argument = str(getattr(name, "key", name))
        stack.append((argument, argument, value, 0, ()))
    while stack:
        argument, key, value, depth, ancestors = stack.pop()
        size = _buffer_size(value)
        if size is not None:
            if type(value) not in (bytes, bytearray):
                yield argument, key, value, size
            continue
        children = _children(value, key, key)
        if children is None:
            continue
        if depth >= MAX_DEPTH:
            raise ArgumentNestingError(argument, f"nested deeper than {MAX_DEPTH} levels")
        if id(value) in ancestors:
            raise ArgumentNestingError(argument, "the container contains itself")
        inner = (*ancestors, id(value))
        stack += [(argument, k, child, depth + 1, inner) for k, _, child, _ in children]


@dataclass
class EgressVolumeGuard:
    """Meters bytes and calls per run and destination host (see the module docstring)."""

    max_bytes_per_call: int | None = 65_536
    max_bytes_per_window: int | None = 1_048_576
    max_calls_per_window: int | None = None
    max_hosts_per_run: int | None = 20
    window_seconds: float = 3600.0
    exempt_hosts: tuple[str, ...] = ()
    clock: Callable[[], float] = time.monotonic
    _lock: threading.Lock = field(default_factory=threading.Lock, init=False, repr=False)
    _sent: dict[tuple[str, str], deque[tuple[float, int]]] = field(
        default_factory=dict, init=False, repr=False
    )
    _hosts: dict[str, set[str]] = field(default_factory=dict, init=False, repr=False)

    def __post_init__(self) -> None:
        self.exempt_hosts = tuple(h.lower() for h in self.exempt_hosts)
        for name in (
            "max_bytes_per_call",
            "max_bytes_per_window",
            "max_calls_per_window",
            "max_hosts_per_run",
        ):
            value = getattr(self, name)
            if value is not None and (type(value) is not int or value < 1):
                raise ValueError(f"{name} must be a positive integer or None")
        if self.window_seconds <= 0:
            raise ValueError("window_seconds must be positive")

    def _destinations(self, call: GuardCall) -> tuple[set[str], int]:
        """Every metered host the call sends to, and the bytes its buffers hold (other
        than plain ``bytes`` and ``bytearray``, whose text shows them).

        Raises:
            UnreadableURL: A URL whose host cannot be read the way a client would.
            ArgumentNestingError: Input too deep, or holding itself.
            _UnreadableBuffer: A buffer whose bytes cannot be read.
        """
        hosts: set[str] = set()
        roles = {str(k): v for k, v in call.roles.items()}
        for leaf in iter_argument_values(call.arguments):
            text = _text(leaf.value)
            if text is None:
                continue
            url_named = roles.get(leaf.argument) == "url" or bool(_URL_NAME.search(leaf.key))
            self._add_hosts(hosts, text, url_named or url_text(leaf.value) is not None)
        # (1.3.10) every other buffer, read as its bytes: the walk reads a memoryview as
        # bytes, but an mmap or a PickleBuffer is a leaf it cannot read, and an array.array
        # a list of numbers.
        held = 0
        for argument, key, buffer, size in _buffers(call.arguments):
            held += size
            text = _buffer_bytes(buffer).decode("utf-8", "replace")
            url_named = roles.get(argument) == "url" or bool(_URL_NAME.search(key))
            self._add_hosts(hosts, text, url_named)
        return hosts, held

    def _add_hosts(self, hosts: set[str], text: str, url_like: bool) -> None:
        """Add the metered host of ``text``, when it is a URL (``url_like``: read as one
        whatever it looks like).

        Raises:
            UnreadableURL: A URL whose host cannot be read the way a client would.
        """
        trimmed = whatwg_trimmed(text)
        # (1.3.8) a URL a WHATWG client reads is one here too: after a leading control
        # character or space (`\x01http://...`), or a web scheme with no `//`
        # (`http:169.254.169.254/`, which http_host refuses as unreadable). Neither was
        # metered.
        whatwg = _WEB.match(trimmed) is not None or (
            _HTTP_SCHEME.match(trimmed) is not None and web_url_host(text) is not None
        )
        if not (url_like or whatwg or _WEB.match(text)):
            return
        for form in (text, trimmed) if trimmed != text.strip() else (text,):
            host = http_host(form)
            if host and not any(fnmatchcase(host, p) for p in self.exempt_hosts):
                hosts.add(host)

    def check_call(self, call: GuardCall) -> GuardResult:
        try:
            hosts, held = self._destinations(call)
        except (UnreadableURL, ArgumentNestingError) as exc:
            return GuardResult.deny(
                "egress_unreadable",
                "Airlock could not read where this call sends data, so it is refused.",
                detail=str(exc),
                fix_hints=("Send a plain http(s) URL with no user information or backslash.",),
            )
        except _UnreadableBuffer as exc:
            return GuardResult.deny(
                "egress_unreadable",
                "Airlock could not read a buffer this call sends, so it is refused.",
                detail=f"buffer: {exc}",
                fix_hints=("Send the data as text or bytes.",),
            )
        if not hosts:
            return GuardResult.allow()
        payload = {str(getattr(k, "key", k)): v for k, v in call.arguments.items()}
        try:
            # (1.3.10) a buffer's text is not its bytes (a memoryview's is ``<memory at
            # 0x...>``): each one counts its bytes on top (``held``).
            size = len(json.dumps(payload, default=str, ensure_ascii=False).encode("utf-8"))
            size += held
        except Exception as exc:  # any failure leaves the size unknown
            # (1.3.9) text UTF-8 cannot carry (a lone surrogate), a value that refers to
            # itself or one too deep to encode, an object whose ``str()`` raises: the size
            # is unknown, so it is refused here, not raised. (Arguments whose own
            # ``items()`` raises fail before this, and are refused as policy_indeterminate.)
            return GuardResult.deny(
                "egress_unreadable",
                "Airlock could not measure what this call sends, so it is refused.",
                detail=type(exc).__name__,
                fix_hints=("Send text that UTF-8 can encode.",),
            )
        if self.max_bytes_per_call is not None and size > self.max_bytes_per_call:
            return _deny(
                "egress_call_bytes",
                f"One call may send at most {self.max_bytes_per_call} bytes to a destination.",
                size,
            )
        run = call.session_id or call.agent_id or "-"
        with self._lock:
            return self._meter(run, hosts, size)

    def _meter(self, run: str, hosts: set[str], size: int) -> GuardResult:
        now = self.clock()
        seen = self._hosts.setdefault(run, set())
        new = hosts - seen
        if self.max_hosts_per_run is not None and len(seen) + len(new) > self.max_hosts_per_run:
            return _deny(
                "egress_spread",
                f"A run may send to at most {self.max_hosts_per_run} destinations.",
                size,
            )
        windows = {host: self._window(run, host, now) for host in hosts}
        for host, window in windows.items():
            if (
                self.max_calls_per_window is not None
                and len(window) + 1 > self.max_calls_per_window
            ):
                return _deny(
                    "egress_calls",
                    "This run has called that destination too often; wait and retry.",
                    size,
                    host,
                )
            sent = sum(b for _, b in window)
            if self.max_bytes_per_window is not None and sent + size > self.max_bytes_per_window:
                return _deny(
                    "egress_bytes",
                    "This run has sent that destination too much data; wait and retry.",
                    size,
                    host,
                )
        for window in windows.values():
            window.append((now, size))
        seen |= new
        return GuardResult.allow()

    def _window(self, run: str, host: str, now: float) -> deque[tuple[float, int]]:
        window = self._sent.setdefault((run, host), deque())
        while window and now - window[0][0] > self.window_seconds:
            window.popleft()
        return window

    def reset(self, run: str | None = None) -> None:
        """Forget what a run (or every run) has sent."""
        with self._lock:
            if run is None:
                self._sent.clear()
                self._hosts.clear()
                return
            self._hosts.pop(run, None)
            for key in [k for k in self._sent if k[0] == run]:
                del self._sent[key]


def _deny(rule: str, message: str, size: int, host: str | None = None) -> GuardResult:
    return GuardResult.deny(
        rule,
        message,
        detail=f"bytes={size}" + (f" host={host}" if host else ""),
        retryable=rule in ("egress_calls", "egress_bytes"),
    )


def egress_volume_guard(**kwargs: Any) -> EgressVolumeGuard:
    """An :class:`EgressVolumeGuard`; ``exempt_hosts`` accepts any iterable."""
    if "exempt_hosts" in kwargs:
        kwargs["exempt_hosts"] = tuple(kwargs["exempt_hosts"])
    return EgressVolumeGuard(**kwargs)
