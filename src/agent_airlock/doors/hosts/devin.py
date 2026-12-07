"""Devin's ``PreToolUse`` hook (Devin CLI and Devin Desktop) (0.18.0).

Windsurf's Cascade hooks page now redirects to Devin Desktop's documentation, whose hooks
are the Devin CLI's (https://docs.devin.ai/cli/extensibility/hooks/overview): the same
events fire in the CLI, Devin Desktop and cloud sessions
(https://docs.devin.ai/cli/extensibility/hooks/lifecycle-hooks). Input:
``hook_event_name``, ``tool_name``, ``tool_input``, ``session_id`` and ``prompt_id``; no
working directory is documented. Built-in tools are Devin's own (``exec``, ``read``,
``edit``, ``write``, ``apply_patch``, ...) and an MCP tool is ``mcp__<server>__<tool>``.
``prompt_id`` is not a call id: every call of one prompt shares it.

Exit 2 denies the call; any other exit, a timeout or unreadable output is logged and does
not block, so the hook command must end in ``|| exit 2``. The documentation does not say
whether the agent reads stderr on exit 2, so a refusal also prints ``{"decision":
"block", "reason": ...}``, whose ``reason`` is shown to the agent. Devin's hooks have no
ask, so an escalation or a changed call is refused.
"""

from __future__ import annotations

import json
from typing import ClassVar

from ._base import HookAnswer
from ._claude_shape import ClaudeShapedHost

__all__ = ["Devin"]


class Devin(ClaudeShapedHost):
    """Devin CLI and Devin Desktop (where Windsurf's Cascade hooks page now points)."""

    name: ClassVar[str] = "devin"
    snapshot: ClassVar[str | None] = None
    call_fields: ClassVar[tuple[str, ...]] = ()

    def deny(self, text: str) -> HookAnswer:
        return HookAnswer(2, json.dumps({"decision": "block", "reason": text}), text)
