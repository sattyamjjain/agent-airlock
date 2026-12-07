"""Augment's ``PreToolUse`` hook (the Auggie CLI) (0.18.0).

Input (https://docs.augmentcode.com/cli/hooks): ``hook_event_name``, ``hook_type``,
``cwd``, ``conversation_id`` and ``workspace_roots``, then ``tool_name``, ``tool_input``
and ``is_mcp_tool``; an MCP tool is named ``{toolName}_{serverName}``. Exit 2 blocks the
call and the agent reads stderr, so a refusal exits 2 with the reason there. Any other
exit, a timeout or a crash lets the call run, so the hook command must end in
``|| exit 2``. Only ``deny`` is supported as a JSON decision, so an escalation or a
changed call is refused. Hooks also run for tool calls a sub-agent makes.
"""

from __future__ import annotations

from typing import ClassVar

from ._claude_shape import ClaudeShapedHost

__all__ = ["Augment"]


class Augment(ClaudeShapedHost):
    """Augment Code (Auggie CLI)."""

    name: ClassVar[str] = "augment"
    snapshot: ClassVar[str | None] = None
    session_fields: ClassVar[tuple[str, ...]] = ("conversation_id", "session_id")
