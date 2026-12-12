"""Quarantine (OWASP ASI10): a quarantined agent, run or tool is refused until released."""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from agent_airlock.cli import quarantine as cli
from agent_airlock.doors.engine import DecisionEngine
from agent_airlock.guards import GuardCall
from agent_airlock.policy_file import load_policy_file
from agent_airlock.quarantine import QuarantineGuard, QuarantineStore


def _call(
    tool: str = "refund", agent: str | None = "bot", session: str | None = "run-1"
) -> GuardCall:
    return GuardCall(tool=tool, arguments={}, agent_id=agent, session_id=session)


@pytest.fixture(params=["memory", "file"])
def store(request: pytest.FixtureRequest, tmp_path: Path) -> QuarantineStore:
    return QuarantineStore(None if request.param == "memory" else tmp_path / "q.sqlite")


class TestTheGuard:
    @pytest.mark.parametrize(
        ("kind", "value"), [("agent", "bot"), ("session", "run-1"), ("tool", "refund")]
    )
    def test_each_kind_refuses_its_calls(
        self, store: QuarantineStore, kind: str, value: str
    ) -> None:
        guard = QuarantineGuard(store)
        assert guard.check_call(_call()).allowed
        store.quarantine(kind, value, reason="anomaly")  # type: ignore[arg-type]
        result = guard.check_call(_call())
        assert not result.allowed and result.rule == "quarantined" and result.retryable is False
        assert guard.check_call(_call(tool="other", agent="b2", session="run-2")).allowed
        assert store.release(kind, value)  # type: ignore[arg-type]
        assert guard.check_call(_call()).allowed

    def test_a_ttl_lifts_it(self) -> None:
        now = [100.0]
        store = QuarantineStore(clock=lambda: now[0])
        store.quarantine("agent", "bot", reason="cool off", ttl_seconds=60)
        assert not QuarantineGuard(store).check_call(_call()).allowed
        now[0] = 161
        assert QuarantineGuard(store).check_call(_call()).allowed

    @pytest.mark.parametrize("kwargs", [{"reason": ""}, {"reason": "x", "ttl_seconds": 0}])
    def test_bad_input_is_refused(self, kwargs: dict[str, object]) -> None:
        with pytest.raises(ValueError):
            QuarantineStore().quarantine("agent", "bot", **kwargs)  # type: ignore[arg-type]


class TestAcrossProcesses:
    def test_the_cli_writes_what_a_policy_file_guard_reads(self, tmp_path: Path) -> None:
        path = tmp_path / "q.sqlite"
        policy_path = tmp_path / "policy.toml"
        fd = os.open(policy_path, os.O_WRONLY | os.O_CREAT, 0o600)
        os.write(
            fd,
            (
                'schema_version = 1\nallowed_tools = ["*"]\n[[guards]]\n'
                f'preset = "quarantine_defaults"\nargs = {{ store_path = "{path}" }}\n'
            ).encode(),
        )
        os.close(fd)
        loaded = load_policy_file(policy_path)
        engine = DecisionEngine(loaded.policy, state_dir=tmp_path / "state", agent_id="bot")
        request = {
            "schema": "airlock.check/v1",
            "tool": {"name": "refund", "input_schema": {"type": "object", "properties": {}}},
            "arguments": {},
        }
        assert engine.check(request).decision == "allow"
        assert (
            cli.main(["add", "--store", str(path), "--agent", "bot", "--reason", "40 refunds"]) == 0
        )
        refused = engine.check(request)
        assert refused.decision == "deny" and refused.rule_id == "quarantine:quarantined"
        assert cli.main(["list", "--store", str(path)]) == 0
        assert cli.main(["release", "--store", str(path), "--agent", "bot"]) == 0
        assert cli.main(["release", "--store", str(path), "--agent", "bot"]) == 1
        assert engine.check(request).decision == "allow"
