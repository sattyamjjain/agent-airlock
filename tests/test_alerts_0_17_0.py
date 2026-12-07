"""Alert rules on refusals through on_blocked (AIUC-1 B002.1, B006.2)."""

from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from typing import Any

import pytest

from agent_airlock import Airlock
from agent_airlock.alerts import AlertRouter, AlertRule, webhook_sink
from agent_airlock.config import AirlockConfig
from agent_airlock.policy import SecurityPolicy
from agent_airlock.quarantine import QuarantineStore


class TestRules:
    def test_a_threshold_in_a_window_fires_once_then_counts_again(self) -> None:
        now = [0.0]
        alerts: list[dict[str, Any]] = []
        router = AlertRouter(
            [AlertRule("burst", threshold=3, window_seconds=60)],
            sink=alerts.append,
            clock=lambda: now[0],
        )
        for _ in range(3):
            router("refund", "denied", {"block_reason": "policy_violation"})
        assert [a["count"] for a in alerts] == [3]
        router("refund", "denied", {})
        now[0] = 100
        router("refund", "denied", {})
        assert len(alerts) == 1  # the earlier one fell out of the window

    def test_reasons_tools_and_keys_filter(self) -> None:
        alerts: list[dict[str, Any]] = []
        rule = AlertRule(
            "secrets", block_reasons=frozenset({"argument_secret"}), tools=("send_*",), per="agent"
        )
        router = AlertRouter([rule], sink=alerts.append)
        router("send_mail", "x", {"block_reason": "rate_limit", "agent_id": "a"})
        router("read", "x", {"block_reason": "argument_secret", "agent_id": "a"})
        router("send_mail", "x", {"block_reason": "argument_secret", "agent_id": "a"})
        assert [(a["tool"], a["agent_id"]) for a in alerts] == [("send_mail", "a")]

    def test_a_rule_can_quarantine_the_agent(self) -> None:
        store = QuarantineStore()
        router = AlertRouter(
            [AlertRule("contain", quarantine=True, per="agent")],
            sink=lambda a: None,
            quarantine=store,
        )
        router("refund", "x", {"agent_id": "bot"})
        assert store.match(agent="bot", session=None, tool="other") is not None

    def test_a_failing_sink_never_breaks_the_call(self) -> None:
        def broken(alert: dict[str, Any]) -> None:
            raise RuntimeError("down")

        AlertRouter([AlertRule("r")], sink=broken)("t", "x", {})

    def test_bad_rules_are_refused(self) -> None:
        with pytest.raises(ValueError):
            AlertRule("r", threshold=0)
        with pytest.raises(ValueError):
            AlertRouter([AlertRule("r", quarantine=True)], sink=lambda a: None)
        with pytest.raises(ValueError):
            webhook_sink("file:///tmp/x")


class TestOnTheCallPath:
    def test_on_blocked_reaches_the_router(self) -> None:
        alerts: list[dict[str, Any]] = []
        router = AlertRouter([AlertRule("any")], sink=alerts.append)

        @Airlock(
            policy=SecurityPolicy(denied_tools=["drop_table"]),
            config=AirlockConfig(on_blocked=router),
        )
        def drop_table(name: str) -> str:
            return name

        drop_table(name="users")
        assert alerts and alerts[0]["tool"] == "drop_table"

    def test_the_webhook_sink_posts_json(self) -> None:
        received: list[dict[str, Any]] = []

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self) -> None:  # noqa: N802 - the name http.server calls
                received.append(json.loads(self.rfile.read(int(self.headers["Content-Length"]))))
                self.send_response(204)
                self.end_headers()

            def log_message(self, *_args: Any) -> None:
                return

        server = HTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            sink = webhook_sink(f"http://127.0.0.1:{server.server_address[1]}/hook")
            AlertRouter([AlertRule("any")], sink=sink)("t", "denied", {"block_reason": "x"})
        finally:
            server.shutdown()
        assert received and received[0]["rule"] == "any"
