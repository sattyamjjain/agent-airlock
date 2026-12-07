"""OpenCode's and Kilo Code's ``tool.execute.before`` plugin hook (0.18.0).

Neither runs a command hook; both load JavaScript plugins in-process. OpenCode 2 registers
``ctx.tool.hook("execute.before", event => ...)``, whose event carries ``tool``,
``input``, ``sessionID``, ``agent`` and the call's ``id``, and an error thrown there
rejects that call with the error's message (``packages/plugin/src/promise/adapter.ts`` at
v2.4.5; https://opencode.ai/docs/build/plugins/server). OpenCode 1 (from 1.18.29, the
object form's ``server()``) and Kilo Code (CLI and VS Code extension,
https://kilo.ai/docs/automate/extending/plugins) return a ``"tool.execute.before":
(input, output)`` hook whose ``output.args`` are the arguments; throwing blocks the call.
An MCP tool is named ``<server>_<tool>`` (https://opencode.ai/docs/mcp-servers).

Airlock's plugin (``plugins/agent-airlock-opencode/index.js``) writes ``{"hook_event_name":
"tool.execute.before", "tool", "args", "sessionID", "callID", "agent", "cwd"}`` to
``airlock-hook --host opencode|kilo`` (or ``airlock hook``) and throws unless the hook
exits 0; exit 2 is a refusal whose stderr becomes the error. ``cwd`` is sent only where
the host documents the session's directory (OpenCode 1 and Kilo's ``directory``), not
from OpenCode 2's ``ctx.location``, which its documentation says is the plugin's location
rather than every session's. An escalation or a changed call is refused.

The plugin refuses a call whose arguments are not a plain object, so a payload without
``args``, or with it null, is refused here too rather than checked as a call with no
arguments: neither host documents a call without them.
"""

from __future__ import annotations

from typing import Any, ClassVar

from ._base import (
    HookAnswer,
    HookCall,
    HookInputError,
    HostAdapter,
    required_object_argument,
    text_field,
)

__all__ = ["Kilo", "OpenCode"]


class OpenCode(HostAdapter):
    """OpenCode (through Airlock's plugin)."""

    name: ClassVar[str] = "opencode"
    snapshot: ClassVar[str | None] = None

    def parse(self, payload: Any) -> HookCall:
        if not isinstance(payload, dict):
            raise HookInputError("the payload is not an object")
        event = text_field(payload, "hook_event_name")
        if event not in (None, "tool.execute.before"):
            raise HookInputError(f"the event is {event!r}, not tool.execute.before")
        tool = text_field(payload, "tool")
        if not tool:
            raise HookInputError("tool is missing")
        return HookCall(
            tool=tool,
            arguments=required_object_argument(payload, "args"),
            session_id=text_field(payload, "sessionID"),
            tool_call_id=text_field(payload, "callID"),
            cwd=text_field(payload, "cwd"),
        )

    def deny(self, text: str) -> HookAnswer:
        return HookAnswer(2, "", text)


class Kilo(OpenCode):
    """Kilo Code (CLI and VS Code extension), whose plugins take OpenCode 1's shape."""

    name: ClassVar[str] = "kilo"
