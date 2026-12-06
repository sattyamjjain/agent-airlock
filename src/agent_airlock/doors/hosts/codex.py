"""OpenAI Codex's ``PreToolUse`` hook (0.14.0).

Input: the Claude Code field names plus ``model`` and ``turn_id``
(https://learn.chatgpt.com/docs/hooks). A refusal exits 2 with the reason on stderr. Codex
parses ``ask`` but does not support it, so an escalation or a changed call is refused.
``apply_patch`` carries the patch as ``tool_input.command``: the files its headers name
(``*** Add File:``, ``Update File:``, ``Delete File:``, ``Move to:``) are checked as
paths, as the derived argument ``files``.
"""

from __future__ import annotations

import re
from typing import Any, ClassVar

from ._base import HookAnswer, HookCall, HookInputError, HostAdapter, object_argument, text_field

__all__ = ["Codex", "patch_files"]

_PATCH_FILE = re.compile(r"^\*\*\* (?:(?:Add|Update|Delete) File|Move to): (.+?)\s*$", re.MULTILINE)


def patch_files(patch: str) -> list[str]:
    """The paths an ``apply_patch`` body adds, updates, deletes or moves to."""
    return _PATCH_FILE.findall(patch)


class Codex(HostAdapter):
    """Codex CLI, IDE extension and app."""

    name: ClassVar[str] = "codex"
    snapshot: ClassVar[str | None] = "codex"

    def parse(self, payload: Any) -> HookCall:
        if not isinstance(payload, dict):
            raise HookInputError("the payload is not an object")
        event = text_field(payload, "hook_event_name")
        if event not in (None, "PreToolUse"):
            raise HookInputError(f"the event is {event!r}, not PreToolUse")
        tool = text_field(payload, "tool_name")
        if not tool:
            raise HookInputError("tool_name is missing")
        arguments = object_argument(payload.get("tool_input"), "tool_input")
        derived: dict[str, Any] = {}
        if tool == "apply_patch":
            patch = arguments.get("command")
            if not isinstance(patch, str):
                raise HookInputError("apply_patch's command is not the patch text")
            derived["files"] = patch_files(patch)
        return HookCall(
            tool=tool,
            arguments=arguments,
            session_id=text_field(payload, "session_id"),
            tool_call_id=text_field(payload, "tool_use_id"),
            cwd=text_field(payload, "cwd"),
            derived=derived,
        )

    def deny(self, text: str) -> HookAnswer:
        return HookAnswer(2, "", text)
