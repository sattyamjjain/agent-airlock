"""Gemini CLI's ``BeforeTool`` hook (0.14.0).

Input: ``tool_name``, ``tool_input`` (an object), ``session_id``, ``cwd``, and for an MCP
tool ``mcp_context`` (its name is already ``mcp_<server>_<tool>``)
(https://geminicli.com/docs/hooks/reference/). A refusal exits 2, which blocks with stderr
as the reason the agent reads; any other non-zero exit is only a warning, so Airlock never
uses one. Gemini has no ``ask``, so an escalation or a changed call is refused. An allowed
call prints ``{}`` (stdout is parsed as JSON on exit 0).
"""

from __future__ import annotations

from typing import Any, ClassVar

from ..schema import Verdict
from ._base import HookAnswer, HookCall, HookInputError, HostAdapter, object_argument, text_field

__all__ = ["Gemini"]


class Gemini(HostAdapter):
    """Gemini CLI."""

    name: ClassVar[str] = "gemini"
    snapshot: ClassVar[str | None] = "gemini"

    def parse(self, payload: Any) -> HookCall:
        if not isinstance(payload, dict):
            raise HookInputError("the payload is not an object")
        event = text_field(payload, "hook_event_name")
        if event not in (None, "BeforeTool"):
            raise HookInputError(f"the event is {event!r}, not BeforeTool")
        tool = text_field(payload, "tool_name")
        if not tool:
            raise HookInputError("tool_name is missing")
        return HookCall(
            tool=tool,
            arguments=object_argument(payload.get("tool_input"), "tool_input"),
            session_id=text_field(payload, "session_id"),
            cwd=text_field(payload, "cwd"),
        )

    def allow(self, verdict: Verdict, call: HookCall) -> HookAnswer:  # noqa: ARG002 - the host interface; this host's answer is fixed
        return HookAnswer(0, "{}", "")

    def deny(self, text: str) -> HookAnswer:
        return HookAnswer(2, "", text)
