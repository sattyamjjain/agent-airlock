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
            sink.pending.join()  # type: ignore[attr-defined]
        finally:
            server.shutdown()
        assert received and received[0]["rule"] == "any"

    def test_a_refusal_names_its_agent_so_per_agent_rules_and_quarantine_work(self) -> None:
        """Review finding: the gates' info dicts carried no agent id, so ``per="agent"``
        counted every caller under one key and a quarantining rule never fired."""
        from agent_airlock import AirlockContext

        alerts: list[dict[str, Any]] = []
        store = QuarantineStore()
        router = AlertRouter(
            [AlertRule("contain", threshold=2, per="agent", quarantine=True)],
            sink=alerts.append,
            quarantine=store,
        )

        @Airlock(
            policy=SecurityPolicy(denied_tools=["drop_table"]),
            config=AirlockConfig(on_blocked=router),
        )
        def drop_table(name: str) -> str:
            return name

        with AirlockContext(agent_id="bot-a", session_id="s1"):
            drop_table(name="users")
        with AirlockContext(agent_id="bot-b", session_id="s2"):
            drop_table(name="users")
        assert alerts == []  # one refusal each: two agents, two keys
        with AirlockContext(agent_id="bot-a", session_id="s1"):
            drop_table(name="users")
        assert [(a["agent_id"], a.get("quarantined")) for a in alerts] == [("bot-a", True)]
        assert store.match(agent="bot-a", session=None, tool="x") is not None
        assert store.match(agent="bot-b", session=None, tool="x") is None

    def test_an_async_refusal_names_its_agent(self) -> None:
        import asyncio

        from agent_airlock import AirlockContext

        infos: list[dict[str, Any]] = []

        @Airlock(
            policy=SecurityPolicy(denied_tools=["wipe"]),
            config=AirlockConfig(on_blocked=lambda _t, _r, info: infos.append(info)),
        )
        async def wipe(name: str) -> str:
            return name

        async def run() -> None:
            with AirlockContext(agent_id="bot-c", session_id="s3"):
                await wipe(name="x")

        asyncio.run(run())
        assert infos and infos[0]["agent_id"] == "bot-c" and infos[0]["session_id"] == "s3"


class TestBlockReasons:
    """Review finding: rules written with the reason the caller reads never fired, since
    the info carried only the violation type."""

    def _infos(self, policy: SecurityPolicy, **config: Any) -> list[dict[str, Any]]:
        infos: list[dict[str, Any]] = []

        @Airlock(
            policy=policy,
            config=AirlockConfig(on_blocked=lambda _t, _r, info: infos.append(info), **config),
        )
        def send(to: str) -> str:
            return to

        send(to="x")
        return infos

    def test_a_policy_refusal_carries_its_block_reason(self) -> None:
        (info,) = self._infos(SecurityPolicy(denied_tools=["send"]))
        assert info["block_reason"] == "policy_violation"
        assert info["violation_type"] == "tool_denied"

    def test_a_guard_refusal_and_a_shadowed_one_carry_guard_denied(self) -> None:
        from agent_airlock.guards import GuardBinding, GuardResult

        class No:
            def check_call(self, call: Any) -> GuardResult:
                return GuardResult.deny("no", "refused")

        enforced = SecurityPolicy(allowed_tools=["*"], guards=(GuardBinding(No(), id="no"),))
        (info,) = self._infos(enforced)
        assert info["block_reason"] == "guard_denied"
        shadow = SecurityPolicy(
            allowed_tools=["*"], guards=(GuardBinding(No(), id="no"),), enforcement="shadow"
        )
        (info,) = self._infos(shadow)
        assert info["block_reason"] == "guard_denied" and info["shadow"] is True

    def test_a_rule_matches_either_name(self) -> None:
        alerts: list[dict[str, Any]] = []
        router = AlertRouter(
            [AlertRule("p", block_reasons=frozenset({"policy_violation"}))], sink=alerts.append
        )
        router("t", "x", {"violation_type": "tool_denied", "block_reason": "policy_violation"})
        router2 = AlertRouter(
            [AlertRule("d", block_reasons=frozenset({"tool_denied"}))], sink=alerts.append
        )
        router2("t", "x", {"violation_type": "tool_denied", "block_reason": "policy_violation"})
        assert [a["rule"] for a in alerts] == ["p", "d"]

    def test_a_result_refused_after_the_tool_ran_reaches_on_blocked(self) -> None:
        from agent_airlock.output_policy import OutputPolicy

        infos: list[dict[str, Any]] = []

        @Airlock(
            config=AirlockConfig(
                on_blocked=lambda _t, _r, info: infos.append(info),
                output_policy=OutputPolicy(max_structured_chars=5),
            )
        )
        def read() -> dict[str, str]:
            return {"body": "x" * 50}

        read()
        assert infos and infos[-1]["block_reason"] == "output_refused"
        assert infos[-1]["after_run"] is True


class TestBoundsAndShadow:
    def test_a_shadow_refusal_alerts_but_never_quarantines(self) -> None:
        alerts: list[dict[str, Any]] = []
        store = QuarantineStore()
        router = AlertRouter(
            [AlertRule("contain", per="agent", quarantine=True)],
            sink=alerts.append,
            quarantine=store,
        )
        router("t", "x", {"agent_id": "bot", "shadow": True})
        assert alerts[0]["shadow"] is True and "quarantined" not in alerts[0]
        assert store.match(agent="bot", session=None, tool="t") is None

    def test_counters_for_quiet_keys_are_dropped(self) -> None:
        now = [0.0]
        router = AlertRouter(
            [AlertRule("r", threshold=5, window_seconds=10, per="agent")],
            sink=lambda a: None,
            clock=lambda: now[0],
        )
        for index in range(100):
            router("t", "x", {"agent_id": f"agent-{index}"})
        assert len(router._seen) == 100
        now[0] = 50
        router("t", "x", {"agent_id": "late"})
        assert list(router._seen) == [("r", "late")]

    @pytest.mark.timing
    def test_a_slow_webhook_never_holds_the_call(self) -> None:
        sink = webhook_sink("http://192.0.2.1:9/hook", timeout=30, max_pending=1)
        import time

        started = time.monotonic()
        for _ in range(3):  # the second and third are dropped, never waited on
            sink({"rule": "r"})
        assert time.monotonic() - started < 1.0
