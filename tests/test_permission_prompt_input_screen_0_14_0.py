"""The permission-prompt server screens each request's input (0.14.0).

Until 0.14.0 ``decide`` read only the tool name, so ``Write`` to ``/etc/passwd`` was
allowed whenever ``Write`` was. With a door engine it decides names and values together,
charges one rate token per admitted request and gives it back on a refusal.
"""

from __future__ import annotations

import asyncio
from pathlib import Path
from typing import Any

import pytest

from agent_airlock import AirlockConfig
from agent_airlock.argument_secret_guard import ArgumentSecretGuard
from agent_airlock.doors.engine import DecisionEngine
from agent_airlock.filesystem import FilesystemPolicy
from agent_airlock.mcp.permission_prompt import decide
from agent_airlock.oversight import OversightRequest, OversightResponse, OversightVerdict
from agent_airlock.policy import AgentIdentity, SecurityPolicy


def _ask(
    policy: SecurityPolicy, engine: DecisionEngine | None, tool: str, args: dict[str, Any]
) -> Any:
    return asyncio.run(decide(policy, tool, args, "toolu_1", engine=engine))


@pytest.fixture
def roots(tmp_path: Path) -> AirlockConfig:
    return AirlockConfig(filesystem_policy=FilesystemPolicy(allowed_roots=[tmp_path]))


class TestScreening:
    def test_name_only_allowed_what_the_input_refuses(
        self, tmp_path: Path, roots: AirlockConfig
    ) -> None:
        policy = SecurityPolicy(allowed_tools=["Write"], default_deny=True)
        request = {"file_path": "/etc/passwd", "content": "x"}
        assert _ask(policy, None, "Write", request)["behavior"] == "allow"
        engine = DecisionEngine(policy, config=roots, state_dir=tmp_path / "s")
        answer = _ask(policy, engine, "Write", request)
        assert answer["behavior"] == "deny" and answer["message"].startswith("AIRLOCK_BLOCK")

    def test_an_allowed_input_comes_back_unchanged(
        self, tmp_path: Path, roots: AirlockConfig
    ) -> None:
        policy = SecurityPolicy(allowed_tools=["Write"], default_deny=True)
        engine = DecisionEngine(policy, config=roots, state_dir=tmp_path / "s")
        request = {"file_path": str(tmp_path / "a.txt"), "content": "/etc/passwd is a path"}
        assert _ask(policy, engine, "Write", request) == {
            "behavior": "allow",
            "updatedInput": request,
        }

    def test_a_masked_secret_comes_back_as_updated_input(self, tmp_path: Path) -> None:
        policy = SecurityPolicy(
            allowed_tools=["*"], argument_secret_guard=ArgumentSecretGuard(mode="mask")
        )
        engine = DecisionEngine(policy, state_dir=tmp_path / "s")
        answer = _ask(policy, engine, "Bash", {"command": "echo AKIAIOSFODNN7EXAMPLE"})
        assert answer["behavior"] == "allow"
        assert "AKIAIOSFODNN7EXAMPLE" not in answer["updatedInput"]["command"]

    def test_an_escalation_without_an_approver_is_denied(self, tmp_path: Path) -> None:
        policy = SecurityPolicy(allowed_tools=["*"], escalate_tools={"Bash": "shell"})
        engine = DecisionEngine(policy, state_dir=tmp_path / "s")
        assert _ask(policy, engine, "Bash", {"command": "ls"})["behavior"] == "deny"

    def test_the_policys_approver_still_decides(self, tmp_path: Path) -> None:
        def grant(request: OversightRequest) -> OversightResponse:
            return OversightResponse(request_id=request.request_id, verdict=OversightVerdict.GRANT)

        policy = SecurityPolicy(
            allowed_tools=["*"], escalate_tools={"Bash": "shell"}, approver=grant
        )
        engine = DecisionEngine(policy, state_dir=tmp_path / "s")
        assert _ask(policy, engine, "Bash", {"command": "ls"})["behavior"] == "allow"

    def test_an_engine_that_fails_denies(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        engine = DecisionEngine(SecurityPolicy(), state_dir=tmp_path / "s")

        def broken(*_: Any, **__: Any) -> Any:
            raise RuntimeError("boom")

        monkeypatch.setattr(engine, "check", broken)
        assert _ask(SecurityPolicy(), engine, "Bash", {"command": "ls"})["behavior"] == "deny"

    def test_roles_reach_the_engine(self, tmp_path: Path) -> None:
        policy = SecurityPolicy(allowed_tools=["*"], allowed_roles=["operator"])
        agent = AgentIdentity(agent_id="cc", roles=["operator"])
        engine = DecisionEngine(
            policy, agent_id="cc", agent_roles=("operator",), state_dir=tmp_path / "s"
        )
        answer = asyncio.run(
            decide(policy, "Bash", {"command": "ls"}, None, agent=agent, engine=engine)
        )
        assert answer["behavior"] == "allow"


class TestRateTokens:
    def test_one_admitted_request_spends_one_token(self, tmp_path: Path) -> None:
        policy = SecurityPolicy(allowed_tools=["*"], rate_limits={"Bash": "2/hour"})
        engine = DecisionEngine(policy, state_dir=tmp_path / "s")
        answers = [_ask(policy, engine, "Bash", {"command": "ls"})["behavior"] for _ in range(3)]
        assert answers == ["allow", "allow", "deny"]

    def test_a_refused_request_gives_its_token_back(
        self, tmp_path: Path, roots: AirlockConfig
    ) -> None:
        policy = SecurityPolicy(allowed_tools=["*"], rate_limits={"Read": "1/hour"})
        engine = DecisionEngine(policy, config=roots, state_dir=tmp_path / "s")
        assert _ask(policy, engine, "Read", {"file_path": "/etc/passwd"})["behavior"] == "deny"
        inside = {"file_path": str(tmp_path / "a")}
        assert _ask(policy, engine, "Read", inside)["behavior"] == "allow"

    def test_a_badly_typed_extra_gives_its_token_back(self, tmp_path: Path) -> None:
        policy = SecurityPolicy(allowed_tools=["*"], rate_limits={"grep": "1/hour"})
        engine = DecisionEngine(policy, state_dir=tmp_path / "s")
        schema = {"type": "object", "properties": {"-A": {"type": "integer"}}}

        def check(value: Any) -> str:
            request = {
                "schema": "airlock.check/v1",
                "tool": {"name": "grep", "input_schema": schema},
                "arguments": {"-A": value},
            }
            return engine.check(request).decision

        assert check("three") == "deny"
        assert check(3) == "allow"
        assert check(4) == "deny"
