"""Kiro's ``PreToolUse`` hook (IDE, CLI and Web) (0.18.0).

A command action receives the session context as JSON on stdin
(https://kiro.dev/docs/hooks/): ``hook_event_name``, ``cwd``, ``session_id``,
``tool_name`` and ``tool_input``, an MCP tool named by its internal id
``mcp_<server>_<tool>`` (https://kiro.dev/docs/hooks/types/). A Pre Tool Use command that
exits non-zero blocks the call and its stderr is sent to the agent
(https://kiro.dev/docs/hooks/actions/), so a refusal exits 2 with the reason on stderr.
Kiro's Pre Tool Use hook has no ask, so an escalation or a changed call is refused. Its
documentation does not say what a hook that times out does to the call.
"""

from __future__ import annotations

from typing import ClassVar

from ._claude_shape import ClaudeShapedHost

__all__ = ["Kiro"]


class Kiro(ClaudeShapedHost):
    """Kiro (V3 hook files under ``.kiro/hooks/``)."""

    name: ClassVar[str] = "kiro"
    snapshot: ClassVar[str | None] = None
