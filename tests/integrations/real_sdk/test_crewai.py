"""CrewAIAdapter on a real CrewAI ``Crew`` (0.15.0).

A real ``Agent``, ``Task`` and ``Crew`` are built (no model is called) and each tool is
run as CrewAI runs one, through ``Tool.run``. CI's ``integrations`` job installs the
``[crewai]`` extra and fails on a skip.
"""

from __future__ import annotations

import warnings
from typing import Any

import pytest

pytest.importorskip("crewai")

from crewai import Agent, Crew, Task  # noqa: E402
from crewai.tools import tool  # noqa: E402

from agent_airlock import SecurityPolicy  # noqa: E402
from agent_airlock.capabilities import Capability, CapabilityPolicy, requires  # noqa: E402
from agent_airlock.integrations.crewai import CrewAIAdapter  # noqa: E402

RAN: list[Any] = []


def _lookup() -> Any:
    """A fresh tool per test: ``wrap_crew`` guards a tool in place."""

    @tool("lookup")
    def lookup(city: str, limit: int = 3) -> str:
        """Look up a city."""
        RAN.append((city, limit))
        return f"{city}: bob@example.com"

    return lookup


@pytest.fixture(autouse=True)
def _reset(monkeypatch: pytest.MonkeyPatch) -> None:
    RAN.clear()
    monkeypatch.setenv("OPENAI_API_KEY", "sk-test-never-called")


def _crew(policy: SecurityPolicy) -> Agent:
    agent = Agent(role="r", goal="g", backstory="b", tools=[_lookup()], llm="gpt-4o-mini")
    crew = Crew(agents=[agent], tasks=[Task(description="d", expected_output="e", agent=agent)])
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", UserWarning)  # a version outside the tested list
        CrewAIAdapter().wrap_crew(crew, policy=policy)
    return agent


class TestRealCrew:
    def test_a_denied_tool_never_runs(self) -> None:
        agent = _crew(SecurityPolicy(allowed_tools=["other"], default_deny=True))
        result = agent.tools[0].run(city="Pune")
        assert "AIRLOCK_BLOCK" in str(result) and RAN == []

    def test_an_allowed_call_runs_with_its_output_masked(self) -> None:
        agent = _crew(SecurityPolicy(allowed_tools=["lookup"], default_deny=True))
        result = agent.tools[0].run(city="Pune")
        assert RAN == [("Pune", 3)] and "bob@example.com" not in str(result)

    def test_a_wrong_type_never_reaches_the_tool(self) -> None:
        """CrewAI's own schema check refuses ``"many"`` before Airlock's (it raises);
        a value it coerces reaches Airlock as the coerced value."""
        agent = _crew(SecurityPolicy(allowed_tools=["*"]))
        with pytest.raises(Exception, match="limit"):
            agent.tools[0].run(city="Pune", limit="many")
        assert RAN == []


class TestDeclarations:
    """A declaration on the tool's function reaches ``@Airlock`` through the walker's proxy."""

    def test_a_capability_the_policy_denies_is_refused(self) -> None:
        @tool("shell")
        @requires(Capability.PROCESS_SHELL)
        def shell(command: str) -> str:
            """Run a command."""
            RAN.append(command)
            return "ran"

        agent = Agent(role="r", goal="g", backstory="b", tools=[shell], llm="gpt-4o-mini")
        policy = SecurityPolicy(
            allowed_tools=["*"], capability_policy=CapabilityPolicy(denied=Capability.PROCESS_SHELL)
        )
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", UserWarning)
            CrewAIAdapter().wrap_agent(agent, policy=policy)
        result = agent.tools[0].run(command="ls")
        assert "AIRLOCK_BLOCK" in str(result) and "PROCESS_SHELL" in str(result)
        assert RAN == []
