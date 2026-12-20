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
from collections.abc import Callable
from dataclasses import dataclass, field
from fnmatch import fnmatchcase
from typing import Any

from ._arg_walk import ArgumentNestingError, iter_argument_values, url_text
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

    def _destinations(self, call: GuardCall) -> set[str]:
        """Every metered host the call sends to.

        Raises:
            UnreadableURL: A URL whose host cannot be read the way a client would.
            ArgumentNestingError: Input too deep, or holding itself.
        """
        hosts: set[str] = set()
        roles = {str(k): v for k, v in call.roles.items()}
        for leaf in iter_argument_values(call.arguments):
            text = _text(leaf.value)
            if text is None:
                continue
            url_named = roles.get(leaf.argument) == "url" or bool(_URL_NAME.search(leaf.key))
            trimmed = whatwg_trimmed(text)
            # (1.3.8) a URL a WHATWG client reads is one here too: after a leading control
            # character or space (`\x01http://...`), or a web scheme with no `//`
            # (`http:169.254.169.254/`, which http_host refuses as unreadable). Neither was
            # metered.
            whatwg = _WEB.match(trimmed) is not None or (
                _HTTP_SCHEME.match(trimmed) is not None and web_url_host(text) is not None
            )
            if not (url_named or whatwg or _WEB.match(text) or url_text(leaf.value) is not None):
                continue
            for form in (text, trimmed) if trimmed != text.strip() else (text,):
                host = http_host(form)
                if host and not any(fnmatchcase(host, p) for p in self.exempt_hosts):
                    hosts.add(host)
        return hosts

    def check_call(self, call: GuardCall) -> GuardResult:
        try:
            hosts = self._destinations(call)
        except (UnreadableURL, ArgumentNestingError) as exc:
            return GuardResult.deny(
                "egress_unreadable",
                "Airlock could not read where this call sends data, so it is refused.",
                detail=str(exc),
                fix_hints=("Send a plain http(s) URL with no user information or backslash.",),
            )
        if not hosts:
            return GuardResult.allow()
        payload = {str(getattr(k, "key", k)): v for k, v in call.arguments.items()}
        try:
            size = len(json.dumps(payload, default=str, ensure_ascii=False).encode("utf-8"))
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
