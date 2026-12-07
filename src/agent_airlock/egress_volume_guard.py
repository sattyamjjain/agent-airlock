"""A call guard that limits how much an agent sends to each destination (0.17.0).

Exfiltration through an allowed host is the one an allowlist cannot stop: the host is
allowed, so every call passes, and the data leaves a call at a time. :class:`EgressVolumeGuard`
meters what a run sends per destination host and refuses past a budget (step 2.78):

- ``max_bytes_per_call``: the payload one call may carry to a destination (every argument
  but the URL, as UTF-8 JSON).
- ``max_bytes_per_window`` and ``max_calls_per_window``: per run and host, over
  ``window_seconds``.
- ``max_hosts_per_run``: how many distinct destinations one run may reach (spraying data
  across many hosts stays under any per-host budget).

A destination is the host of an http(s) URL in an argument the tool declares a URL
(``x-airlock-role: url``) or names like one (``url``, ``endpoint``, ``webhook``, ...). Hosts
on ``exempt_hosts`` are not metered. A run is the call's session id, else its agent id. The
meter is in memory: it counts per process, like the policy's rate limits. A call another
gate then refuses still counts, so the budget errs low.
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
from urllib.parse import urlsplit

from .guards import GuardCall, GuardResult

__all__ = ["EgressVolumeGuard"]

_URL_NAME = re.compile(r"(url|uri|endpoint|href|link|webhook|callback|destination)", re.I)


def _host(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    parts = urlsplit(value.strip())
    if parts.scheme.lower() not in ("http", "https"):
        return None
    host = (parts.hostname or "").rstrip(".").lower()
    return host or None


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

    def _destinations(self, call: GuardCall) -> tuple[set[str], set[str]]:
        hosts: set[str] = set()
        names: set[str] = set()
        for name, value in call.arguments.items():
            key = str(getattr(name, "key", name))
            if call.roles.get(key) == "url" or _URL_NAME.search(key):
                host = _host(value)
                if host and not any(fnmatchcase(host, p) for p in self.exempt_hosts):
                    hosts.add(host)
                    names.add(key)
        return hosts, names

    def check_call(self, call: GuardCall) -> GuardResult:
        hosts, url_names = self._destinations(call)
        if not hosts:
            return GuardResult.allow()
        payload = {
            str(getattr(k, "key", k)): v
            for k, v in call.arguments.items()
            if str(getattr(k, "key", k)) not in url_names
        }
        size = len(json.dumps(payload, default=str, ensure_ascii=False).encode("utf-8"))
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
