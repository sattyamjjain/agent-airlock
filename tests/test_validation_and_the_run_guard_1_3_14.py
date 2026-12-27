"""Arguments that fail strict validation halt the run when ``halt_on`` names it (1.3.14).

They are refused at step 7, after the gates, where nothing asked the ``RunGuard``: a run went
on even with ``validation_error`` in ``halt_on``. An irreversible tool is no different: the
model may correct its arguments and call again unless the reason is named.
"""

from __future__ import annotations

import asyncio
import functools
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from pydantic import BaseModel

from agent_airlock import Airlock, AirlockContext, SecurityPolicy
from agent_airlock.doors.engine import DecisionEngine
from agent_airlock.integrations._engine_hooks import ToolCallGate
from agent_airlock.run_guard import RunGuard

SCHEMA = {"type": "object", "properties": {"x": {"type": "string"}}, "additionalProperties": False}
ENUM = {**SCHEMA, "enum": [{"x": "v"}]}


def _policy(*halt_on: str) -> SecurityPolicy:
    guard = RunGuard(halt_on=halt_on, irreversible_tools=["wipe"])
    return SecurityPolicy(allowed_tools=["*"], run_guard=guard)


def _under_airlock(policy: SecurityPolicy, _path: Path, asynchronous: bool = False) -> Any:
    def body(x: str) -> str:
        return "ran"

    async def abody(x: str) -> str:
        return "ran"

    def say(tool: str, value: Any) -> str:
        func = abody if asynchronous else body
        func.__name__ = tool
        with run:
            result: Any = Airlock(policy=policy)(func)(x=value)
            if asynchronous:
                result = asyncio.run(result)
        return "allow" if result == "ran" else str(result["block_reason"])

    run = AirlockContext(agent_id="a", session_id="s")
    return say


def _through_a_door(policy: SecurityPolicy, path: Path) -> Any:
    engine = DecisionEngine(policy, agent_id="a", state_dir=path)

    def say(tool: str, value: Any, schema: dict[str, Any] = SCHEMA) -> str:
        verdict = engine.check(
            {
                "schema": "airlock.check/v1",
                "tool": {"name": tool, "input_schema": schema},
                "arguments": {"x": value},
                "context": {"session_id": "s"},
            }
        )
        return "allow" if verdict.decision == "allow" else str(verdict.block_reason)

    return say


def _through_a_gate(policy: SecurityPolicy, _path: Path) -> Any:
    gate = ToolCallGate(policy, host="t")

    def say(tool: str, value: Any) -> str:
        with run:
            verdict = gate.check(tool, SCHEMA, {"x": value})
        return "allow" if verdict.decision == "allow" else str(verdict.block_reason)

    run = AirlockContext(agent_id="a", session_id="s")
    return say


every_way = pytest.mark.parametrize(
    "through",
    [
        _under_airlock,
        functools.partial(_under_airlock, asynchronous=True),
        _through_a_door,
        _through_a_gate,
    ],
    ids=["airlock", "airlock-async", "door", "gate"],
)


@every_way
@pytest.mark.parametrize("tool", ["read", "wipe"])
class TestArgumentsThatFailValidation:
    def test_halt_the_run_when_named(
        self, tmp_path: Path, through: Callable[..., Any], tool: str
    ) -> None:
        say = through(_policy("validation_error"), tmp_path)
        assert say(tool, 5) == "validation_error"
        assert say("read", "v") == "run_halted"

    def test_can_be_corrected_when_not_named(
        self, tmp_path: Path, through: Callable[..., Any], tool: str
    ) -> None:
        say = through(_policy("kill_switch"), tmp_path)
        assert say(tool, 5) == "validation_error"
        assert say(tool, "v") == "allow"


def test_a_list_of_whole_argument_objects_halts_when_named(tmp_path: Path) -> None:
    say = _through_a_door(_policy("validation_error"), tmp_path)
    assert say("read", "other", ENUM) == "validation_error"
    assert say("read", "v") == "run_halted"


def test_an_error_the_tool_itself_raises_halts_nothing() -> None:
    """The arguments were good and the tool ran: its own model refused something."""

    class Reply(BaseModel):
        size: int

    @Airlock(policy=_policy("validation_error"))
    def fetch(x: str) -> str:
        return str(Reply.model_validate({"size": x}))

    with AirlockContext(agent_id="a") as run:
        assert fetch(x="v")["block_reason"] == "validation_error"  # type: ignore[index]
        assert not run._run_state.halted
