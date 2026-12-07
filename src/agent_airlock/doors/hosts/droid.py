"""Factory Droid's ``PreToolUse`` hook (0.18.0).

Input (https://docs.factory.com/reference/hooks-reference): the common fields
``session_id``, ``transcript_path``, ``cwd``, ``permission_mode`` and ``hook_event_name``,
then ``tool_name`` and ``tool_input``. Built-in tools are Droid's own (``Execute``,
``Read``, ``Edit``, ``Create``, ``ApplyPatch``, ...) and an MCP tool is
``mcp__<server>__<tool>``. A refusal exits 2 with the reason on stderr, which blocks the
call. Droid's ``ask`` leaves its normal permissions in place rather than asking the
person, so an escalation or a changed call is refused. A hook that fails or times out lets
the call run unless its entry sets ``onFailure: "block"``.
"""

from __future__ import annotations

from typing import ClassVar

from ._claude_shape import ClaudeShapedHost

__all__ = ["Droid"]


class Droid(ClaudeShapedHost):
    """Factory Droid."""

    name: ClassVar[str] = "droid"
    snapshot: ClassVar[str | None] = None
