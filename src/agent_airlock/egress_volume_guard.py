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
``mmap``, an ``array.array``, a ``PickleBuffer``, a ctypes array) in an argument, or in the
mappings, sequences, sets, named tuples, dataclasses and pydantic models it holds (as the
argument walk reads them), counts its bytes toward the size, on top of its text: until then
the size counted a ``memoryview`` or an ``mmap`` as the few bytes of its ``str()``. The
bytes are the ones its built-in type holds, whatever a subclass's ``__buffer__`` says, and a
container that also exports a buffer is walked into as well. A buffer is read for a URL as
a string is: as UTF-8, or by item size for a ``u`` or ``w`` array and a ctypes wide-character
buffer. One longer than :data:`_URL_READ_BYTES` is not copied: its text is read only as far
as its first characters after the spaces and controls a client skips, and when those start
``http:`` or ``https:`` it is refused. A buffer that cannot be read (a released view, a
closed map), and input the buffer reading cannot walk again, are refused.
Hosts on ``exempt_hosts`` are not metered. A run is the call's session id, else its agent
id. The meter is in memory: it counts per process, like the policy's rate limits. A
policy-file reload keeps it when the binding is unchanged (``SecurityPolicy._with_guards_of``);
a one-shot door (``airlock check``, ``airlock hook``) starts each call with an empty one, so
meter behind a long-running ``airlock serve``. A call another gate then refuses still
counts, so the budget errs low.
"""

from __future__ import annotations

import array
import codecs
import contextlib
import itertools
import json
import re
import sys
import threading
import time
import types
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

#: What ``memoryview()`` asks a buffer for (``PyBUF_FULL_RO``): its format and shape too.
_FULL_RO = 0x11C

#: The most bytes of a buffer read whole for a URL, as a string is read (1.3.10). A longer
#: one is read in pieces this size, as far as the start of its text.
_URL_READ_BYTES = 65_536

#: What a client skips before a URL's scheme: C0 controls, the space and Unicode white space.
_BLANK = "".join(chr(point) for point in range(0x21)) + "".join(
    char for char in map(chr, range(0x80, 0x3001)) if char.isspace()
)
#: What a WHATWG client drops anywhere in a URL.
_DROPPED = str.maketrans("", "", "\t\n\r")
#: The blanks that are one byte in UTF-8, skipped without decoding them.
_ASCII_BLANKS = re.compile(rb"[\x00-\x20]*")


class _UnreadableBuffer(Exception):
    """A buffer whose bytes cannot be read (a released view, a closed map), or input the
    buffer reading cannot walk."""


def _own_view(value: Any) -> memoryview | None:
    """A view of the bytes ``value`` exports, or None when it exports none.

    The export of the nearest built-in buffer type in its class's MRO (``bytes``,
    ``bytearray``, ``mmap``, ``array.array``, ctypes), through that type's own slot: a
    subclass's ``__buffer__`` (Python 3.12+), or a slot it borrows from another type, cannot
    report other bytes than the ones it holds. A class with no built-in buffer type is read
    through its own ``__buffer__``; when it defines one (Python 3.12+), any failure to
    export, a ``TypeError`` or an export that is not a ``memoryview`` included, is a buffer
    that cannot be read, not "no buffer": the same object may export its bytes to a tool
    that asks for less (``PyBUF_SIMPLE``, as ``file.write`` does). Such a class is asked for
    that plain export too, and one whose two exports differ in size cannot be read: what it
    hands a tool is not what the guard counted.

    Raises:
        _UnreadableBuffer: It is a buffer, but its bytes cannot be read.
    """
    if type(value) in _NOT_BUFFERS:
        return None
    for kind in type(value).__mro__:
        slot = kind.__dict__.get("__buffer__")
        if isinstance(slot, types.WrapperDescriptorType) and slot.__objclass__ is kind:
            try:
                view = slot(value, _FULL_RO)
            except Exception as exc:  # released, closed: a buffer type that cannot export
                raise _UnreadableBuffer(type(exc).__name__) from None
            break
    else:
        exports = sys.version_info >= (3, 12) and hasattr(type(value), "__buffer__")
        try:
            view = memoryview(value)
        except TypeError:
            if exports:  # its __buffer__ refused memoryview's request, or returned no view
                raise _UnreadableBuffer("an export that raised TypeError") from None
            return None
        except Exception as exc:  # an export that raised
            raise _UnreadableBuffer(type(exc).__name__) from None
        if exports and isinstance(view, memoryview):
            _same_plain_export(value, view)
    if not isinstance(view, memoryview):
        raise _UnreadableBuffer(f"an export that is a {type(view).__name__}")
    return view


def _same_plain_export(value: Any, view: memoryview) -> None:
    """Hold a class's own ``__buffer__`` to one size whatever it is asked: its export to a
    plain request (``PyBUF_SIMPLE``, what ``file.write`` and ``socket.send`` ask) must hold
    as many bytes as its export to ``memoryview()``'s ``PyBUF_FULL_RO``.

    Raises:
        _UnreadableBuffer: The plain export fails, is no view, or differs in size (``view``
            is released first).
    """
    kind = type(value)
    try:
        plain = kind.__buffer__(value, 0)
    except Exception as exc:  # noqa: BLE001 - an export that raised cannot be read
        view.release()
        raise _UnreadableBuffer(f"a plain export that raised {type(exc).__name__}") from None
    try:
        if not isinstance(plain, memoryview) or plain.nbytes != view.nbytes:
            view.release()
            raise _UnreadableBuffer("an export whose size depends on what is asked")
    finally:
        release = getattr(kind, "__release_buffer__", None)
        if callable(release):
            with contextlib.suppress(Exception):
                release(value, plain)
        if isinstance(plain, memoryview):
            plain.release()


def _encoding(view: memoryview) -> str:
    """How a buffer's bytes are read as text: by item size for wide characters (a ``u`` or
    ``w`` array, a ctypes wide-character buffer), else as UTF-8."""
    code = view.format.lstrip("@=<>!")
    if code in ("u", "w") and view.itemsize in (2, 4):
        order = view.format[:1]
        little = order == "<" or (order not in (">", "!") and sys.byteorder == "little")
        return f"utf-{view.itemsize * 8}-{'le' if little else 'be'}"
    return "utf-8"


def _flat(view: memoryview) -> memoryview:
    """``view`` as one dimension (a multi-dimensional view no byte view can be cast from is
    copied whole)."""
    if view.ndim == 1:
        return view
    try:
        return view.cast("B") if view.ndim else memoryview(view.tobytes())
    except (TypeError, ValueError):
        return memoryview(view.tobytes())


def _pieces(flat: memoryview, start: int = 0) -> Iterator[bytes]:
    """A one-dimensional view's bytes from item ``start`` on, a piece of at most about
    :data:`_URL_READ_BYTES` at a time."""
    step = max(1, _URL_READ_BYTES // max(flat.itemsize, 1))
    for at in range(start, len(flat), step):
        yield flat[at : at + step].tobytes()


def _row_pieces(view: memoryview) -> Iterator[bytes]:
    """A multi-dimensional view no byte view can be cast from (not contiguous), in C
    order: a few of its first-axis rows at a time, about :data:`_URL_READ_BYTES` each, so
    only the rows read are copied (one row may be more, when a row alone is larger)."""
    rows = view.shape[0] if view.shape else 0
    row = view.nbytes // rows if rows else 0
    step = max(1, _URL_READ_BYTES // max(row, 1))
    for at in range(0, rows, step):
        part = view[at : at + step]
        try:
            flat = part.cast("B")
        except (TypeError, ValueError):
            yield part.tobytes()
        else:
            yield from _pieces(flat)


def _may_start_a_web_url(view: memoryview, encoding: str) -> bool:
    """Whether a buffer's text, read as far as its start, may begin with an http(s) URL as
    a client reads one: after the spaces and controls it skips, ``http:`` or ``https:`` in
    any case, tabs and newlines dropped. Linear in the leading blanks, reading a piece at
    a time and copying no more than it reads (a view that is not contiguous in more than
    one dimension a few rows at a time, :func:`_row_pieces`); a text that starts otherwise
    is no URL to any reading of the guard."""
    pieces: Iterator[bytes]
    flat: memoryview | None = view
    if view.ndim != 1:
        try:
            flat = view.cast("B") if view.ndim else memoryview(view.tobytes())
        except (TypeError, ValueError):
            flat = None
    if flat is None:
        pieces = _row_pieces(view)
    else:
        start = 0
        if encoding == "utf-8" and flat.itemsize == 1:
            with contextlib.suppress(TypeError, ValueError, BufferError):
                blanks = _ASCII_BLANKS.match(flat)
                start = blanks.end() if blanks else 0
        pieces = _pieces(flat, start)
    decoder = codecs.getincrementaldecoder(encoding)("replace")
    kept, leading = "", True
    for piece in itertools.chain(pieces, [None]):
        text = decoder.decode(b"", final=True) if piece is None else decoder.decode(piece)
        if leading:
            text = text.lstrip(_BLANK)
            leading = not text
        kept += text.translate(_DROPPED)[: 6 - len(kept)]
        if len(kept) >= 6:
            break
    return kept.lower().startswith(("http:", "https:"))


def _buffers(
    arguments: Mapping[Any, Any], visit: Callable[[str, str, Any, memoryview], None]
) -> None:
    """Call ``visit(argument, key, value, view)`` for every buffer in ``arguments`` other
    than a plain ``bytes`` or ``bytearray`` (whose text shows every byte), read where the
    argument walk reads (mapping keys too), its view held for the call. A ``memoryview`` or
    an ``array.array`` is its bytes, never walked into; a container that also exports a
    buffer (a list subclass with ``__buffer__``) is walked into as well.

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
        view = _own_view(value)
        if view is not None:
            with view:
                if type(value) not in (bytes, bytearray):
                    visit(argument, key, value, view)
            if isinstance(value, memoryview | array.array):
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

        def visit(argument: str, key: str, value: Any, view: memoryview) -> None:
            nonlocal held
            held += view.nbytes
            encoding = _encoding(view)
            if type(value) is memoryview and encoding == "utf-8":
                return  # the walk above read its bytes as this text
            url_named = roles.get(argument) == "url" or bool(_URL_NAME.search(key))
            if view.nbytes <= _URL_READ_BYTES:
                text = b"".join(_pieces(_flat(view))).decode(encoding, "replace")
                self._add_hosts(hosts, text, url_named)
            elif _may_start_a_web_url(view, encoding):
                raise _UnreadableBuffer(f"a URL in a buffer past {_URL_READ_BYTES} bytes")

        try:
            _buffers(call.arguments, visit)
        except (UnreadableURL, ArgumentNestingError, _UnreadableBuffer):
            raise
        except Exception as exc:  # input read once above that fails now, or a buffer read
            raise _UnreadableBuffer(f"{type(exc).__name__} reading the arguments") from None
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
                "Airlock could not read the data this call sends, so it is refused.",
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
