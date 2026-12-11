"""Alert rules on refusals, for the ``on_blocked`` hook (0.17.0, AIUC-1 B002.1 and B006.2).

``on_blocked`` hands every refusal to a callable, and until 0.17.0 Airlock shipped no rules
to put there. :class:`AlertRouter` is that callable: each :class:`AlertRule` counts the
refusals it matches (by block reason, tool and key) in a sliding window and, at its
threshold, sends one alert to a sink, then starts counting again. A rule can also
quarantine the agent it fired on.

::

    router = AlertRouter(
        [AlertRule("refusal-burst", threshold=10, window_seconds=300, per="agent")],
        sink=webhook_sink("https://alerts.example.com/airlock"),
        quarantine=QuarantineStore("/var/lib/airlock/q.sqlite"),
    )
    config = AirlockConfig(on_blocked=router)

Each refusal's info carries the caller's ``agent_id`` and ``session_id`` (``@Airlock`` adds
them), so ``per="agent"`` counts per agent; a refusal with no agent id counts under ``-`` and
never quarantines. A refusal shadow mode let through (``info["shadow"]``) is counted and
alerted on, marked ``"shadow": true``, but never quarantines: shadow mode observes. A sink
that raises is logged and never stops the call path. The counters are per process, and a
key whose window has emptied is dropped, so their memory stays bounded by the keys active
within one window.
"""

from __future__ import annotations

import json
import queue
import threading
import time
import urllib.request
from collections import deque
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from fnmatch import fnmatchcase
from typing import Any, Literal

from ._log import structlog

__all__ = ["AlertRouter", "AlertRule", "log_sink", "webhook_sink"]

logger = structlog.get_logger("agent-airlock.alerts")
Alert = dict[str, Any]


@dataclass(frozen=True)
class AlertRule:
    """Alert when ``threshold`` matching refusals land within ``window_seconds``.

    Attributes:
        name: Names the rule in the alert.
        block_reasons: What it counts, each matched against the refusal's block reason (the
            value the caller reads, ``guard_denied``, ``policy_violation``) and its violation
            type (``tool_denied``, ``guard``); empty counts all.
        tools: Tool-name globs it counts.
        threshold: Refusals within the window that fire it (1: every refusal).
        window_seconds: The sliding window.
        per: Count per ``tool``, per ``agent`` or across everything (``global``).
        quarantine: Quarantine the agent the rule fired on (needs a router store).
    """

    name: str
    block_reasons: frozenset[str] = frozenset()
    tools: tuple[str, ...] = ("*",)
    threshold: int = 1
    window_seconds: float = 300.0
    per: Literal["tool", "agent", "global"] = "tool"
    quarantine: bool = False

    def __post_init__(self) -> None:
        if not self.name or self.threshold < 1 or self.window_seconds <= 0:
            raise ValueError("an alert rule needs a name, a threshold >= 1 and a positive window")
        object.__setattr__(self, "block_reasons", frozenset(self.block_reasons))
        object.__setattr__(self, "tools", tuple(self.tools))

    def matches(self, tool: str, reasons: str | None | set[str]) -> bool:
        """``reasons``: the refusal's block reason and violation type (either may match)."""
        names = reasons if isinstance(reasons, set) else ({reasons} if reasons else set())
        if self.block_reasons and not (names & self.block_reasons):
            return False
        return any(fnmatchcase(tool, pattern) for pattern in self.tools)


@dataclass
class AlertRouter:
    """An ``on_blocked`` callable that runs :class:`AlertRule`\\ s (see the module docstring)."""

    rules: Sequence[AlertRule]
    sink: Callable[[Alert], None]
    quarantine: Any = None
    clock: Callable[[], float] = time.time
    _lock: threading.Lock = field(default_factory=threading.Lock, init=False, repr=False)
    _seen: dict[tuple[str, str], deque[float]] = field(default_factory=dict, init=False, repr=False)

    def __post_init__(self) -> None:
        if any(rule.quarantine for rule in self.rules) and self.quarantine is None:
            raise ValueError(
                "a rule that quarantines needs AlertRouter(quarantine=QuarantineStore)"
            )

    def __call__(self, tool: str, reason_text: str, info: Mapping[str, Any]) -> None:
        if not isinstance(info, Mapping):
            info = {}
        reason = info.get("block_reason") or info.get("violation_type")
        reasons = {
            str(value)
            for value in (info.get("block_reason"), info.get("violation_type"))
            if value is not None
        }
        agent = str(info.get("agent_id") or "-")
        shadow = info.get("shadow") is True
        fired: list[tuple[AlertRule, int]] = []
        now = self.clock()
        with self._lock:
            self._prune(now)
            for rule in self.rules:
                if not rule.matches(tool, reasons):
                    continue
                key = {"tool": tool, "agent": agent, "global": "*"}[rule.per]
                window = self._seen.setdefault((rule.name, key), deque())
                window.append(now)
                while window and now - window[0] > rule.window_seconds:
                    window.popleft()
                if len(window) >= rule.threshold:
                    fired.append((rule, len(window)))
                    del self._seen[(rule.name, key)]
        for rule, count in fired:
            self._fire(rule, count, tool, agent, reason, reason_text, shadow)

    def _prune(self, now: float) -> None:
        """Drop keys whose newest refusal has left their rule's window."""
        windows = {rule.name: rule.window_seconds for rule in self.rules}
        stale = [
            key
            for key, window in self._seen.items()
            if not window or now - window[-1] > windows.get(key[0], 0.0)
        ]
        for key in stale:
            del self._seen[key]

    def _fire(
        self,
        rule: AlertRule,
        count: int,
        tool: str,
        agent: str,
        reason: Any,
        text: str,
        shadow: bool = False,
    ) -> None:
        alert: Alert = {
            "rule": rule.name,
            "tool": tool,
            "agent_id": None if agent == "-" else agent,
            "block_reason": reason,
            "count": count,
            "window_seconds": rule.window_seconds,
            "reason": text[:500],
            "at": self.clock(),
        }
        if shadow:
            alert["shadow"] = True
        if rule.quarantine and agent == "-":
            logger.warning("alert_quarantine_skipped", rule=rule.name, why="no agent id")
        elif rule.quarantine and shadow:
            logger.info("alert_quarantine_skipped", rule=rule.name, why="shadow refusal")
        elif rule.quarantine:
            try:
                from .quarantine import QuarantineStore

                reason = f"alert {rule.name}: {count} refusals"
                if isinstance(self.quarantine, QuarantineStore):
                    # The store's history names the rule that set it (0.18.3).
                    self.quarantine.quarantine(
                        "agent", agent, reason=reason, by=f"alert rule {rule.name}"
                    )
                else:  # a store of the caller's own, which may take no ``by``
                    self.quarantine.quarantine("agent", agent, reason=reason)
                alert["quarantined"] = True
            except Exception as exc:  # noqa: BLE001 - never break the call path
                logger.error("alert_quarantine_failed", rule=rule.name, error=type(exc).__name__)
        try:
            self.sink(alert)
        except Exception as exc:  # noqa: BLE001 - a failing sink is logged, never raised
            logger.error(
                "alert_sink_failed",
                rule=rule.name,
                error=type(exc).__name__,
                detail=str(exc)[:200],
                alert=alert,
            )


def log_sink(alert: Alert) -> None:
    """Write the alert as a structured warning (``agent-airlock.alerts``)."""
    logger.warning("airlock_alert", **alert)


def webhook_sink(
    url: str,
    *,
    timeout: float = 5.0,
    headers: Mapping[str, str] | None = None,
    background: bool = True,
    max_pending: int = 1000,
) -> Callable[[Alert], None]:
    """A sink that POSTs each alert as JSON to ``url`` (http or https only).

    By default a worker thread sends them, so a slow endpoint never holds the refused call
    for up to ``timeout``; at most ``max_pending`` wait, and an alert past that is dropped
    and logged (``alert_dropped``), as is one the endpoint refuses (``alert_send_failed``).
    Alerts still queued when the process exits are lost. ``background=False`` sends
    in the call and lets an error reach the router, which logs it.

    Raises:
        ValueError: ``url`` is not http(s), or ``max_pending`` is below 1.
    """
    if not url.lower().startswith(("https://", "http://")):
        raise ValueError("webhook_sink needs an http or https URL")
    if max_pending < 1:
        raise ValueError("max_pending must be at least 1")

    def post(alert: Alert) -> None:
        body = json.dumps(alert, default=str).encode("utf-8")
        request = urllib.request.Request(  # noqa: S310 - scheme checked above
            url,
            data=body,
            method="POST",
            headers={"Content-Type": "application/json", **(headers or {})},
        )
        with urllib.request.urlopen(request, timeout=timeout) as response:  # nosec B310 - http(s) only
            response.read()

    if not background:
        return post
    pending: queue.Queue[Alert] = queue.Queue(maxsize=max_pending)

    def work() -> None:
        while True:
            alert = pending.get()
            try:
                post(alert)
            except Exception as exc:  # noqa: BLE001 - logged; the worker keeps going
                logger.error("alert_send_failed", rule=alert.get("rule"), error=type(exc).__name__)
            finally:
                pending.task_done()

    threading.Thread(target=work, name="airlock-alert-webhook", daemon=True).start()

    def send(alert: Alert) -> None:
        try:
            pending.put_nowait(alert)
        except queue.Full:
            logger.error("alert_dropped", rule=alert.get("rule"), pending=max_pending)

    send.pending = pending  # type: ignore[attr-defined]
    return send
