"""``DecisionEngine.warm``: a long-running door does the startup-hook walk before its first call.

On a CI runner with a cold disk the first decision of a freshly started ``airlock serve``
took longer than a client's 5 s deadline (the Java client's live test, PR #609), and the
walk (step 0.5, every ``RECORD`` in the site directories) is the largest part of that first
call. ``airlock serve`` now runs it before it says it is listening.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from agent_airlock.config import AirlockConfig
from agent_airlock.doors import engine as engine_module
from agent_airlock.doors.engine import DecisionEngine
from agent_airlock.policy import SecurityPolicy
from agent_airlock.runtime import startup_hooks


def _engine(tmp_path: Path, **config: Any) -> DecisionEngine:
    return DecisionEngine(
        SecurityPolicy(allowed_tools=["lookup"]),
        config=AirlockConfig(audit_log_path=tmp_path / "audit.jsonl", **config),
        agent_id="t",
        state_dir=tmp_path / "state",
    )


class TestWarm:
    def test_warm_runs_the_walk_once_for_the_process(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(startup_hooks, "_process_walk", None)
        _engine(tmp_path).warm()
        assert startup_hooks._process_walk is not None

    def test_the_first_call_after_warm_does_not_walk_again(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(startup_hooks, "_process_walk", None)
        walks: list[int] = []
        real = startup_hooks._walk

        def counting() -> Any:
            walks.append(1)
            return real()

        monkeypatch.setattr(startup_hooks, "_walk", counting)
        engine = _engine(tmp_path)
        engine.warm()
        verdict = engine.check(
            {
                "schema": "airlock.check/v1",
                "tool": {
                    "name": "lookup",
                    "input_schema": {
                        "type": "object",
                        "properties": {"city": {"type": "string"}},
                        "required": ["city"],
                        "additionalProperties": False,
                    },
                },
                "arguments": {"city": "Pune"},
            }
        )
        assert verdict.decision == "allow", verdict.reason
        assert len(walks) == 1

    def test_warm_does_nothing_when_the_check_is_off(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(startup_hooks, "_process_walk", None)
        _engine(tmp_path, startup_hook_check="off").warm()
        assert startup_hooks._process_walk is None

    def test_a_walk_that_fails_is_logged_and_left_to_the_first_call(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        def broken(allowlist: Any = None, import_owners: Any = None) -> Any:
            raise OSError("site directory unreadable")

        logged: list[tuple[str, dict[str, Any]]] = []
        monkeypatch.setattr(startup_hooks, "process_startup_hook_report", broken)
        monkeypatch.setattr(
            engine_module.logger, "warning", lambda event, **kw: logged.append((event, kw))
        )
        _engine(tmp_path).warm()  # does not raise
        assert logged == [("door_warm_failed", {"error": "OSError"})]


class TestServeWarmsBeforeListening:
    def test_serve_calls_warm_before_it_builds_the_server(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from agent_airlock.cli import serve
        from agent_airlock.doors import server

        order: list[str] = []
        monkeypatch.setattr(DecisionEngine, "warm", lambda self: order.append("warm"))

        def refuse(*args: Any, **kwargs: Any) -> Any:
            order.append("server")
            raise OSError("stop here")

        monkeypatch.setattr(server, "DoorServer", refuse)
        policy = tmp_path / "policy.json"
        policy.write_text('{"schema_version": 1, "allowed_tools": ["lookup"]}')
        sock = tmp_path / "sock"
        sock.mkdir(mode=0o700)
        monkeypatch.setenv("AIRLOCK_STATE_DIR", str(tmp_path / "state"))
        code = serve.main(["--policy", str(policy), "--socket", str(sock / "s.sock")])
        assert code == 2
        assert order == ["warm", "server"]
