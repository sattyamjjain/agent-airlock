"""wrap_tools on real Claude Agent SDK tools (0.15.0).

``claude_agent_sdk.tool`` builds the ``SdkMcpTool`` and ``create_sdk_mcp_server`` the
in-process server; the handler is called as the server's ``call_tool`` calls it, with no
Claude Code process. CI's ``integrations`` job installs the ``[claude-agent]`` extra and
fails on a skip.
"""

from __future__ import annotations

import warnings
from typing import Any

import pytest

pytest.importorskip("claude_agent_sdk")

from claude_agent_sdk import create_sdk_mcp_server, tool  # noqa: E402

from agent_airlock import SecurityPolicy  # noqa: E402
from agent_airlock.capabilities import Capability, CapabilityPolicy, requires  # noqa: E402
from agent_airlock.integrations.anthropic_claude_agent_sdk import wrap_tools  # noqa: E402

CALLS: list[dict[str, Any]] = []


@tool("lookup", "Look up an order", {"order": int})
async def lookup(args: dict[str, Any]) -> dict[str, Any]:
    CALLS.append(args)
    return {"content": [{"type": "text", "text": f"order {args['order']}: bob@example.com"}]}


@pytest.fixture(autouse=True)
def _reset() -> None:
    CALLS.clear()


def _guarded(policy: SecurityPolicy | None = None) -> Any:
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", UserWarning)  # a version outside the tested list
        (guarded,) = wrap_tools([lookup], policy=policy)
    return guarded


def _text(reply: dict[str, Any]) -> str:
    return "\n".join(block["text"] for block in reply["content"])


class TestRealTools:
    async def test_an_allowed_call_runs_and_its_result_is_masked(self) -> None:
        reply = await _guarded().handler({"order": 7})
        assert CALLS == [{"order": 7}]
        assert "bob@example.com" not in _text(reply) and "order 7" in _text(reply)

    async def test_a_wrong_type_never_reaches_the_handler(self) -> None:
        reply = await _guarded().handler({"order": "7"})
        assert reply["is_error"] is True and "AIRLOCK_BLOCK" in _text(reply)
        assert CALLS == []

    async def test_a_denied_tool_never_runs(self) -> None:
        policy = SecurityPolicy(allowed_tools=["other"], default_deny=True)
        reply = await _guarded(policy).handler({"order": 7})
        assert reply["is_error"] is True and CALLS == []

    def test_the_guarded_tool_builds_a_server(self) -> None:
        server = create_sdk_mcp_server(name="orders", tools=[_guarded()])
        assert server["name"] == "orders"


@tool("shell", "Run a command", {"command": str})
@requires(Capability.PROCESS_SHELL)
async def shell(args: dict[str, Any]) -> dict[str, Any]:
    CALLS.append(args)
    return {"content": [{"type": "text", "text": "ran"}]}


class TestDeclarations:
    async def test_a_capability_the_policy_denies_is_refused(self) -> None:
        """A declaration on the handler reaches ``@Airlock`` through the spread proxy."""
        policy = SecurityPolicy(
            allowed_tools=["*"], capability_policy=CapabilityPolicy(denied=Capability.PROCESS_SHELL)
        )
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", UserWarning)
            (guarded,) = wrap_tools([shell], policy=policy)
        reply = await guarded.handler({"command": "ls"})
        assert reply["is_error"] is True and "PROCESS_SHELL" in _text(reply)
        assert CALLS == []
