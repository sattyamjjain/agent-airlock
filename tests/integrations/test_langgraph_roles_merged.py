"""LangGraph's ToolNode gate gives its proxy the argument roles ``tool_tags`` merges across
the tool, its functions and their ``__wrapped__`` chains, with the schema's: a
``path_segment`` role on any of them stands (``roles.merge_roles``). No LangGraph needed:
an admitted call reaches the proxy body, which raises outside a ToolNode call."""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel

from agent_airlock import SecurityPolicy, argument_roles
from agent_airlock.integrations.langgraph import _Gate
from agent_airlock.roles import ROLES_ATTRIBUTE


class Args(BaseModel):
    path: str
    note: str


@argument_roles(path="path_segment")
def fetch(path: str, note: str) -> str:
    return path


def _only_wrapped(function: Any) -> Any:
    """A decorator that sets ``__wrapped__`` and copies no attribute."""

    def inner(path: str, note: str) -> str:
        return str(function(path, note))

    inner.__wrapped__ = function  # type: ignore[attr-defined]
    return inner


def _says(tool: Any) -> str:
    gate = _Gate(SecurityPolicy(allowed_tools=["*"]), None, None)
    guarded, _ = gate._guarded(tool, "fetch", is_async=False)
    try:
        out = guarded(path="../../admin", note="hi")
    except RuntimeError:
        return "admitted"
    if not isinstance(out, dict) or "Unexpected error" in str(out.get("error")):
        return "admitted"  # the proxy body ran
    return str(out.get("block_reason"))


class TestTheProxysRoles:
    def test_a_function_role_with_none_on_the_tool(self) -> None:
        class Tool:
            tool_call_schema = Args
            func = staticmethod(fetch)
            coroutine = None

        assert _says(Tool()) == "path_segment_escape"

    def test_a_function_role_beside_another_on_the_tool(self) -> None:
        class Tool:
            tool_call_schema = Args
            func = staticmethod(fetch)
            coroutine = None

        tool = Tool()
        setattr(tool, ROLES_ATTRIBUTE, {"note": "free_text"})
        assert _says(tool) == "path_segment_escape"

    def test_a_role_beneath_a_wrapped_only_decorator(self) -> None:
        class Tool:
            tool_call_schema = Args
            func = staticmethod(_only_wrapped(fetch))
            coroutine = None

        assert _says(Tool()) == "path_segment_escape"
