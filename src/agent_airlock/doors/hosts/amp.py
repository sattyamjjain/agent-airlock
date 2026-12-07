"""Amp's ``tool.call`` plugin event (0.18.0).

Amp has no command hook: "Use a custom plugin to control tool use"
(https://ampcode.com/manual). A plugin in ``.amp/plugins/`` or ``~/.config/amp/plugins/``
(https://ampcode.com/docs/customize/plugins) handles ``amp.on('tool.call', ...)``, whose
event carries ``tool``, ``input``, ``toolUseID`` and ``thread`` and must return
``{action: 'allow'}`` or ``{action: 'reject-and-continue', message}``
(https://ampcode.com/docs/plugin-api). Airlock's plugin (``docs/doors/amp-plugin.ts``)
writes ``{"hook_event_name": "tool.call", "tool", "input", "toolUseID", "thread": {"id"}}``
to ``airlock-hook --host amp`` (or ``airlock hook --host amp``) and rejects the call unless
the hook exits 0; exit 2 is a refusal whose stderr becomes the message.

``tool.call`` fires for tools that run in the Amp CLI, an orb or a runner, including a
``Task`` subagent's calls, but not for tools Amp runs on its servers (``Task`` itself,
``code_exec``, ``skill``) or for tools of MCP servers connected in Amp's settings. The
plugin sends no working directory. An escalation or a changed call is refused.

The plugin API types the event's ``input`` as ``Record<string, unknown>``, not optional
(``ToolCall`` in https://ampcode.com/docs/plugin-api), and the plugin refuses a call whose
``input`` is not a plain object, so a payload without ``input``, or with it null, is
refused here too rather than checked as a call with no arguments.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any, ClassVar

from ._base import (
    HookAnswer,
    HookCall,
    HookInputError,
    HostAdapter,
    required_object_argument,
    text_field,
)

__all__ = ["Amp"]


class Amp(HostAdapter):
    """Amp (through Airlock's ``tool.call`` plugin)."""

    name: ClassVar[str] = "amp"
    snapshot: ClassVar[str | None] = None

    def parse(self, payload: Any) -> HookCall:
        if not isinstance(payload, dict):
            raise HookInputError("the payload is not an object")
        event = text_field(payload, "hook_event_name")
        if event not in (None, "tool.call"):
            raise HookInputError(f"the event is {event!r}, not tool.call")
        tool = text_field(payload, "tool")
        if not tool:
            raise HookInputError("tool is missing")
        thread = payload.get("thread")
        if thread is not None and not isinstance(thread, Mapping):
            raise HookInputError("thread is not an object")
        return HookCall(
            tool=tool,
            arguments=required_object_argument(payload, "input"),
            session_id=text_field(thread, "id") if thread is not None else None,
            tool_call_id=text_field(payload, "toolUseID"),
            cwd=text_field(payload, "cwd"),
        )

    def deny(self, text: str) -> HookAnswer:
        return HookAnswer(2, "", text)
