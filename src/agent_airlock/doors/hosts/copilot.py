"""GitHub Copilot's ``preToolUse`` hook (CLI, cloud agent, VS Code) (0.14.0).

Input: ``toolName`` and ``toolArgs`` (an object or a JSON string) in the camelCase form,
or ``tool_name`` and ``tool_input`` in the PascalCase, Claude-compatible one, whose tool
names are Claude Code's (https://docs.github.com/en/copilot/reference/hooks-reference). A
refusal exits 2, which denies, and prints one ``permissionDecision: "deny"`` object whose
reason Copilot merges. ``ask`` is a denial under the cloud agent and autopilot, so an
escalation or a changed call is refused everywhere.
"""

from __future__ import annotations

import json
from typing import Any, ClassVar

from ._base import HookAnswer, HookCall, HookInputError, HostAdapter, object_argument, text_field

__all__ = ["Copilot"]


class Copilot(HostAdapter):
    """GitHub Copilot."""

    name: ClassVar[str] = "copilot"
    snapshot: ClassVar[str | None] = "claude-code"

    def parse(self, payload: Any) -> HookCall:
        if not isinstance(payload, dict):
            raise HookInputError("the payload is not an object")
        event = text_field(payload, "hookEventName", "hook_event_name")
        if event not in (None, "preToolUse", "PreToolUse"):
            raise HookInputError(f"the event is {event!r}, not preToolUse")
        tool = text_field(payload, "toolName", "tool_name")
        if not tool:
            raise HookInputError("toolName is missing")
        raw = payload["toolArgs"] if "toolArgs" in payload else payload.get("tool_input")
        return HookCall(
            tool=tool,
            arguments=object_argument(raw, "toolArgs"),
            session_id=text_field(payload, "sessionId", "session_id"),
            tool_call_id=text_field(payload, "toolCallId", "tool_use_id"),
            cwd=text_field(payload, "cwd"),
        )

    def deny(self, text: str) -> HookAnswer:
        body = {"permissionDecision": "deny", "permissionDecisionReason": text}
        return HookAnswer(2, json.dumps(body), text)
