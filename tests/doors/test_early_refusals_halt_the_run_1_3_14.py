"""A refusal made before the policy step halts a door's run as it halts ``@Airlock``'s (1.3.14).

The engine hands its proxy a resolver, so for a ghost argument, a token audience or a startup
hook ``@Airlock`` had no policy whose ``RunGuard`` to ask, and the run went on. A door halts
nothing for the kill switch or for a policy no door can apply: the operator lifts those.
"""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from agent_airlock import (
    Airlock,
    AirlockConfig,
    AirlockContext,
    DataFlowPolicy,
    SecurityPolicy,
    UnknownArgsMode,
)
from agent_airlock.doors.engine import DecisionEngine
from agent_airlock.honeypot import BlockStrategy, HoneypotConfig
from agent_airlock.integrations._engine_hooks import ToolCallGate
from agent_airlock.run_guard import RunGuard
from agent_airlock.runtime.startup_hooks import (
    StartupHookFinding,
    StartupHookKind,
    StartupHookReport,
)

SCHEMA = {"type": "object", "properties": {"x": {"type": "string"}}, "additionalProperties": False}
AUD = "https://api.example.com"
GOOD = {"access_token_claims": {"aud": AUD}}
BAD = {"access_token_claims": {"aud": "https://other.example.com"}}
GUARDED = SecurityPolicy(allowed_tools=["*"], run_guard=RunGuard(irreversible_tools=["wipe"]))

#: (config settings, the refused call's arguments and claims, its block reason)
CASES: dict[str, tuple[dict[str, Any], dict[str, Any], dict[str, Any], str]] = {
    "ghost": (
        {"unknown_args": UnknownArgsMode.BLOCK},
        {"x": "v", "junk": 1},
        {},
        "ghost_arguments",
    ),
    "audience": (
        {"expected_token_audience": AUD, "token_audience_mode": "deny"},
        {"x": "v"},
        BAD,
        "token_audience",
    ),
}
early = pytest.mark.parametrize("case", list(CASES))

Say = Callable[[str, dict[str, Any], dict[str, Any], str], str]


def _through_a_door(policy: Any, config: AirlockConfig, tmp_path: Path, **kwargs: Any) -> Say:
    engine = DecisionEngine(
        policy, config=config, agent_id="svc", state_dir=tmp_path / "s", **kwargs
    )

    def say(tool: str, arguments: dict[str, Any], metadata: dict[str, Any], session: str) -> str:
        request = {
            "schema": "airlock.check/v1",
            "tool": {"name": tool, "input_schema": SCHEMA},
            "arguments": arguments,
            "context": {"session_id": session, "metadata": metadata},
        }
        verdict = engine.check(request)
        return "allow" if verdict.decision == "allow" else str(verdict.block_reason)

    return say


def _through_a_gate(policy: Any, config: AirlockConfig, _tmp_path: Path) -> Say:
    gate = ToolCallGate(policy, host="t", config=config)
    runs: dict[str, AirlockContext[Any]] = {}

    def say(tool: str, arguments: dict[str, Any], metadata: dict[str, Any], session: str) -> str:
        run = runs.setdefault(session, AirlockContext(agent_id="svc", session_id=session))
        run.metadata = dict(metadata)
        with run:
            verdict = gate.check(tool, SCHEMA, arguments)
        assert run._run_state.halted == (verdict.block_reason in ("run_halted", *reasons))
        return "allow" if verdict.decision == "allow" else str(verdict.block_reason)

    reasons = {reason for _, _, _, reason in CASES.values()}
    return say


def _under_airlock(policy: SecurityPolicy, config: AirlockConfig, _tmp_path: Path) -> Say:
    def say(tool: str, arguments: dict[str, Any], metadata: dict[str, Any], session: str) -> str:
        def body(x: str = "") -> str:
            return "ran"

        body.__name__ = tool
        run = runs.setdefault(session, AirlockContext(agent_id="svc", session_id=session))
        run.metadata = dict(metadata)
        with run:
            result = Airlock(policy=policy, config=config)(body)(**arguments)
        return "allow" if result == "ran" else str(result["block_reason"])

    runs: dict[str, AirlockContext[Any]] = {}
    return say


class TestARefusalBeforeThePolicyStep:
    @early
    @pytest.mark.parametrize("through", [_under_airlock, _through_a_door, _through_a_gate])
    def test_of_an_irreversible_tool_halts_the_run(
        self, tmp_path: Path, case: str, through: Callable[..., Say]
    ) -> None:
        settings, arguments, metadata, reason = CASES[case]
        say = through(GUARDED, AirlockConfig(**settings), tmp_path)
        assert say("wipe", arguments, metadata, "s1") == reason
        assert say("read", {"x": "v"}, GOOD, "s1") == "run_halted"
        assert say("read", {"x": "v"}, GOOD, "s2") == "allow"

    @early
    def test_named_in_halt_on_halts_the_run(self, tmp_path: Path, case: str) -> None:
        settings, arguments, metadata, reason = CASES[case]
        policy = SecurityPolicy(allowed_tools=["*"], run_guard=RunGuard(halt_on={reason}))
        say = _through_a_door(lambda _context: policy, AirlockConfig(**settings), tmp_path)
        assert say("read", arguments, metadata, "s1") == reason
        assert say("read", {"x": "v"}, GOOD, "s1") == "run_halted"

    @early
    @pytest.mark.parametrize("guard", [RunGuard(irreversible_tools=["wipe"]), None])
    def test_the_guard_does_not_name_halts_nothing(
        self, tmp_path: Path, case: str, guard: RunGuard | None
    ) -> None:
        settings, arguments, metadata, reason = CASES[case]
        policy = SecurityPolicy(allowed_tools=["*"], run_guard=guard)
        say = _through_a_door(policy, AirlockConfig(**settings), tmp_path)
        assert say("read", arguments, metadata, "s1") == reason
        assert say("read", {"x": "v"}, GOOD, "s1") == "allow"

    def test_answered_by_a_honeypot_halts_the_run_too(self, tmp_path: Path) -> None:
        config = AirlockConfig(
            unknown_args=UnknownArgsMode.BLOCK,
            honeypot_config=HoneypotConfig(strategy=BlockStrategy.HONEYPOT),
        )
        say = _through_a_door(GUARDED, config, tmp_path)
        assert say("wipe", {"x": "v", "junk": 1}, {}, "s1") == "policy_indeterminate"
        assert say("read", {"x": "v"}, {}, "s1") == "policy_indeterminate"  # halted, answered
        assert say("read", {"x": "v"}, {}, "s2") == "allow"

    def test_a_tool_the_host_guards_itself_is_judged_by_its_own_policy(self) -> None:
        """The policy a gate resolved is that one check's, not the host tool's after it."""
        gate = ToolCallGate(GUARDED, host="t")

        @Airlock(
            policy=lambda _context: SecurityPolicy(allowed_tools=["*"]),
            config=AirlockConfig(unknown_args=UnknownArgsMode.BLOCK),
        )
        def wipe(x: str = "") -> str:
            return "ran"

        with AirlockContext(agent_id="svc", session_id="s1") as run:
            assert gate.check("wipe", SCHEMA, {"x": "v"}).decision == "allow"
            assert wipe(x="v", junk=1)["block_reason"] == "ghost_arguments"
            assert not run._run_state.halted


def _hooks(clean: bool) -> StartupHookReport:
    finding = StartupHookFinding(path="/site/x.pth", kind=StartupHookKind.PTH, sha256="0")
    return StartupHookReport(findings=() if clean else (finding,))


class TestAStartupHook:
    @pytest.mark.parametrize("through", [_under_airlock, _through_a_door])
    def test_the_process_does_not_allow_halts_the_run(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, through: Callable[..., Say]
    ) -> None:
        clean = [False]
        module = "agent_airlock.runtime.startup_hooks"
        monkeypatch.setattr(f"{module}.process_startup_hook_report", lambda *_: _hooks(clean[0]))
        monkeypatch.setattr(f"{module}.announce_startup_hook_findings", lambda *_, **__: None)
        say = through(GUARDED, AirlockConfig(startup_hook_check="deny"), tmp_path)
        assert say("wipe", {"x": "v"}, {}, "s1") == "startup_hook"
        assert say("read", {"x": "v"}, {}, "s2") == "startup_hook"  # not irreversible
        clean[0] = True
        assert say("read", {"x": "v"}, {}, "s1") == "run_halted"
        assert say("read", {"x": "v"}, {}, "s2") == "allow"


#: What names both the reason and the tool, so only the ruling keeps the run going.
STRICTEST = RunGuard(halt_on={"kill_switch", "policy_indeterminate"}, irreversible_tools=["wipe"])


class TestWhatTheOperatorLifts:
    """A kill switch and a policy no door applies refuse each call while they last, and the
    session goes on after them."""

    @staticmethod
    def _freeze(monkeypatch: pytest.MonkeyPatch, frozen: bool) -> None:
        monkeypatch.setattr("agent_airlock.core._kill_switch_frozen", lambda: frozen)

    @pytest.mark.parametrize(
        ("through", "after"),
        [(_through_a_door, "allow"), (_through_a_gate, "allow"), (_under_airlock, "run_halted")],
        ids=["door", "gate", "airlock"],
    )
    def test_a_freeze(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        through: Callable[..., Say],
        after: str,
    ) -> None:
        policy = SecurityPolicy(allowed_tools=["*"], run_guard=STRICTEST)
        say = through(policy, AirlockConfig(), tmp_path)
        assert say("read", {"x": "v"}, {}, "s1") == "allow"
        self._freeze(monkeypatch, True)
        assert say("wipe", {"x": "v"}, {}, "s1") == "kill_switch"
        assert say("read", {"x": "v"}, {}, "s1") == "kill_switch"
        self._freeze(monkeypatch, False)
        assert say("read", {"x": "v"}, {}, "s1") == after
        assert say("wipe", {"x": "v"}, {}, "s1") == after

    @pytest.mark.parametrize("tool", ["wipe", "read"])
    def test_a_policy_no_door_applies(self, tmp_path: Path, tool: str) -> None:
        bad = SecurityPolicy(
            allowed_tools=["*"], data_flow_policy=DataFlowPolicy(), run_guard=STRICTEST
        )
        current = [bad]
        say = _through_a_door(lambda _context: current[0], AirlockConfig(), tmp_path)
        assert say(tool, {"x": "v"}, {}, "s1") == "policy_indeterminate"
        assert say(tool, {"x": "v"}, {}, "s1") == "policy_indeterminate"
        current[0] = SecurityPolicy(allowed_tools=["*"], run_guard=STRICTEST)
        assert say(tool, {"x": "v"}, {}, "s1") == "allow"
