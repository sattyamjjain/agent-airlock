"""Claude Code's ``PreToolUse`` hook (0.14.0).

Input: ``tool_name``, ``tool_input``, ``tool_use_id``, ``session_id``, ``cwd``,
``hook_event_name`` (https://code.claude.com/docs/en/hooks). A refusal exits 2 with the
reason on stderr, which Claude Code shows the model and which blocks whatever stdout says.
An escalation, or a call Airlock would change, answers ``permissionDecision: "ask"`` with
``updatedInput``, so the person sees the call as it would run. An allowed call prints
nothing, which leaves it to Claude Code's own permission rules: Airlock never answers
``allow``, which would skip them.
"""

from __future__ import annotations

import json
from typing import Any, ClassVar

from ..schema import Verdict
from ._base import HookAnswer, HookCall, HookInputError, HostAdapter, object_argument, text_field

__all__ = ["ClaudeCode"]


class ClaudeCode(HostAdapter):
    """Claude Code (and the Claude Agent SDK's command hooks)."""

    name: ClassVar[str] = "claude-code"
    snapshot: ClassVar[str | None] = "claude-code"
    supports_ask: ClassVar[bool] = True

    def parse(self, payload: Any) -> HookCall:
        if not isinstance(payload, dict):
            raise HookInputError("the payload is not an object")
        event = text_field(payload, "hook_event_name")
        if event not in (None, "PreToolUse"):
            raise HookInputError(f"the event is {event!r}, not PreToolUse")
        tool = text_field(payload, "tool_name")
        if not tool:
            raise HookInputError("tool_name is missing")
        return HookCall(
            tool=tool,
            arguments=object_argument(payload.get("tool_input"), "tool_input"),
            session_id=text_field(payload, "session_id"),
            tool_call_id=text_field(payload, "tool_use_id"),
            cwd=text_field(payload, "cwd"),
        )

    def deny(self, text: str) -> HookAnswer:
        return HookAnswer(2, "", text)

    def ask(self, verdict: Verdict, call: HookCall) -> HookAnswer:
        if verdict.decision == "ask":
            reason = verdict.reason or f"Airlock asks before '{call.tool}' runs."
        else:
            reason = "Airlock changed this call's arguments before it may run; check them."
        output: dict[str, Any] = {
            "hookEventName": "PreToolUse",
            "permissionDecision": "ask",
            "permissionDecisionReason": reason,
        }
        if verdict.updated_arguments is not None:
            output["updatedInput"] = verdict.updated_arguments
        return HookAnswer(0, json.dumps({"hookSpecificOutput": output}), "")
