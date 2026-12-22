"""1.3.11: a LiteLLM call made with no virtual key is decided in a run of its own.

The guardrail keeps each virtual key's runs apart (``litellm-key:<hash>``), and a keyed
request that names a session (``x-litellm-session-id``, else ``mcp-session-id``) belongs to
that session's run under its key. A request with no key has no tenant, so its session header
named a run that every keyless caller naming the same session shared: one caller's refusal
halted another's calls, and their calls counted toward one loop. A keyless call now ignores
its session header, as the 1.3.10 notes say: it is decided in a run of its own, its
refusals are recorded and halt nothing, whatever session it names.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from agent_airlock import SecurityPolicy
from agent_airlock.doors.engine import DecisionEngine
from agent_airlock.run_guard import RunGuard

from .test_door_refusals_halt_the_run import _litellm, _through_litellm

READ = {"type": "object", "properties": {"x": {"type": "string"}}, "required": ["x"]}
KEY = "9f2c" + "0" * 36
NO_KEY = ""


def _engine(tmp_path: Path, policy: SecurityPolicy) -> DecisionEngine:
    return DecisionEngine(policy, agent_id="litellm", state_dir=tmp_path / "s")


class TestAKeylessCall:
    @pytest.mark.parametrize("header", ["x-litellm-session-id", "mcp-session-id"])
    def test_halts_no_other_keyless_call_naming_its_session(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, header: str
    ) -> None:
        policy = SecurityPolicy(
            allowed_tools=["*"],
            denied_tools=["delete_repo"],
            run_guard=RunGuard(irreversible_tools=["delete_repo"]),
        )
        engine = _engine(tmp_path, policy)
        guardrail = _litellm(engine, monkeypatch)
        one = {header: "conv-1"}
        refused = _through_litellm(guardrail, "delete_repo", READ, {"x": "v"}, NO_KEY, one)
        assert "AIRLOCK_BLOCK" in refused
        assert _through_litellm(guardrail, "read", READ, {"x": "v"}, NO_KEY, one) == "allow"
        assert len(engine._runs) == 0

    def test_its_calls_count_toward_no_shared_loop(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        policy = SecurityPolicy(
            allowed_tools=["*"], run_guard=RunGuard(loop_repeats=3, max_loop_period=1)
        )
        engine = _engine(tmp_path, policy)
        guardrail = _litellm(engine, monkeypatch)
        same = {"mcp-session-id": "s"}
        polls = [
            _through_litellm(guardrail, "read", READ, {"x": "v"}, NO_KEY, same) for _ in range(4)
        ]
        assert polls == ["allow"] * 4
        assert len(engine._runs) == 0

    @pytest.mark.parametrize(
        ("schema", "arguments"),
        [(READ, ["x"]), ({"type": "object", "properties": {}}, {"x": "v"})],
        ids=["litellm_check_failed", "litellm_all_arguments_stripped"],
    )
    def test_the_guardrails_own_refusal_halts_nothing(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, schema: object, arguments: object
    ) -> None:
        policy = SecurityPolicy(
            allowed_tools=["transfer", "read"], run_guard=RunGuard(irreversible_tools=["transfer"])
        )
        engine = _engine(tmp_path, policy)
        guardrail = _litellm(engine, monkeypatch)
        one = {"mcp-session-id": "S1"}
        assert "AIRLOCK_BLOCK" in _through_litellm(
            guardrail, "transfer", schema, arguments, NO_KEY, one
        )
        assert _through_litellm(guardrail, "read", READ, {"x": "v"}, NO_KEY, one) == "allow"
        assert len(engine._runs) == 0

    def test_names_no_session(self) -> None:
        from agent_airlock.integrations.litellm_guardrail import _key_session

        headers = {"mcp-session-id": "mcp", "x-litellm-session-id": "own"}
        assert _key_session({"metadata": {"headers": headers}}) == (None, None)
        keyless = {"user_api_key_hash": "", "metadata": {"headers": headers}}
        assert _key_session(keyless) == (None, None)


class TestAKeyedCallIsUnchanged:
    def test_a_session_it_names_is_halted_under_its_key(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        policy = SecurityPolicy(
            allowed_tools=["*"],
            denied_tools=["delete_repo"],
            run_guard=RunGuard(irreversible_tools=["delete_repo"]),
        )
        engine = _engine(tmp_path, policy)
        guardrail = _litellm(engine, monkeypatch)
        one = {"mcp-session-id": "conv-1"}
        assert "AIRLOCK_BLOCK" in _through_litellm(
            guardrail, "delete_repo", READ, {"x": "v"}, KEY, one
        )
        assert "halted" in _through_litellm(guardrail, "read", READ, {"x": "v"}, KEY, one)
        # a keyless call naming the same session is not in that key's run
        assert _through_litellm(guardrail, "read", READ, {"x": "v"}, NO_KEY, one) == "allow"
        assert engine._runs.run(f"litellm-key:{KEY[:32]}", "conv-1").halted

    def test_its_calls_count_toward_its_sessions_loop(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        policy = SecurityPolicy(
            allowed_tools=["*"], run_guard=RunGuard(loop_repeats=3, max_loop_period=1)
        )
        engine = _engine(tmp_path, policy)
        guardrail = _litellm(engine, monkeypatch)
        same = {"mcp-session-id": "s"}
        polls = [_through_litellm(guardrail, "read", READ, {"x": "v"}, KEY, same) for _ in range(3)]
        assert "AIRLOCK_BLOCK" in polls[-1]

    def test_it_reads_its_session_header(self) -> None:
        from agent_airlock.integrations.litellm_guardrail import _key_session

        headers = {"mcp-session-id": "mcp", "x-litellm-session-id": "own"}
        data = {"user_api_key_hash": KEY, "metadata": {"headers": headers}}
        assert _key_session(data) == (f"litellm-key:{KEY[:32]}", "own")
