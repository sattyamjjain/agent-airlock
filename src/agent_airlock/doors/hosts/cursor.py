"""Cursor's hooks (``preToolUse``, ``beforeShellExecution``, ``beforeMCPExecution``) (0.14.0).

Cursor's docs are served as Grok Build's (https://docs.grok.com/build/agents-window/hooks).
``preToolUse`` sends ``tool_name`` and ``tool_input`` (an object); ``beforeShellExecution``
a bare ``command``; ``beforeMCPExecution`` ``tool_name``, ``tool_input`` (a JSON string)
and ``mcp_server_name``, read as the tool ``mcp__<server>__<tool>``. A permission hook
must print valid JSON (invalid JSON blocks), so an allowed call prints
``{"permission": "allow"}``; a refusal exits 2 and prints ``permission: "deny"`` with the
reason. ``ask`` is not enforced for ``preToolUse``, so an escalation or a changed call is
refused. Hooks that crash or time out run the call unless ``failClosed: true``.
"""

from __future__ import annotations

import json
from typing import Any, ClassVar

from ..schema import Verdict
from ._base import HookAnswer, HookCall, HookInputError, HostAdapter, object_argument, text_field

__all__ = ["Cursor"]


class Cursor(HostAdapter):
    """Cursor (Grok Build agents window)."""

    name: ClassVar[str] = "cursor"
    snapshot: ClassVar[str | None] = "cursor"

    def parse(self, payload: Any) -> HookCall:
        if not isinstance(payload, dict):
            raise HookInputError("the payload is not an object")
        event = text_field(payload, "hook_event_name") or "preToolUse"
        session = text_field(payload, "conversation_id", "session_id")
        # Not generation_id: every tool call of one generation shares it, and an effect
        # guard would read the second call as a reused id.
        call_id = text_field(payload, "tool_use_id")
        cwd = text_field(payload, "cwd")
        roots = payload.get("workspace_roots")
        if cwd is None and isinstance(roots, list) and roots and isinstance(roots[0], str):
            cwd = roots[0]  # where Cursor resolves a relative path when it names no cwd
        if event == "beforeShellExecution":
            command = text_field(payload, "command")
            if command is None:
                raise HookInputError("command is missing")
            return HookCall("Shell", {"command": command}, session, call_id, cwd)
        tool = text_field(payload, "tool_name")
        if not tool:
            raise HookInputError("tool_name is missing")
        arguments = object_argument(payload.get("tool_input"), "tool_input")
        if event == "beforeMCPExecution":
            server = text_field(payload, "mcp_server_name")
            if not server:
                raise HookInputError("mcp_server_name is missing")
            return HookCall(f"mcp__{server}__{tool}", arguments, session, call_id, cwd)
        if event != "preToolUse":
            raise HookInputError(f"the event is {event!r}, not a pre-execution hook")
        return HookCall(tool, arguments, session, call_id, cwd)

    def allow(self, verdict: Verdict, call: HookCall) -> HookAnswer:  # noqa: ARG002 - the host interface; this host's answer is fixed
        return HookAnswer(0, json.dumps({"permission": "allow"}), "")

    def deny(self, text: str) -> HookAnswer:
        body = {"permission": "deny", "user_message": text, "agent_message": text}
        return HookAnswer(2, json.dumps(body), text)
