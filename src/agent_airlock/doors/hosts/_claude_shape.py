"""Hosts whose pre-tool-use hook copies Claude Code's payload (0.18.0).

Kiro, Factory Droid, Augment (Auggie) and Devin each send a ``PreToolUse`` payload with
``tool_name`` and ``tool_input`` and block a call on exit 2. They differ in the session
field's name, in whether they send ``cwd``, and in what they read besides the exit status;
each subclass's module docstring cites the host documentation it follows.

A payload without ``tool_input``, or with it null, is refused rather than read as a call
with no arguments: each host documents ``tool_input`` as the tool's arguments, Augment's
reference marks it "Always" an ``object`` (https://docs.augmentcode.com/cli/hooks), and none
of the four says it sends null or leaves it out.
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

__all__ = ["ClaudeShapedHost"]


class ClaudeShapedHost(HostAdapter):
    """A ``PreToolUse`` payload with Claude Code's field names; exit 2 refuses.

    Subclasses set :attr:`session_fields` (the first one present is the session) and
    :attr:`call_fields` (the host's id for one tool call, where it sends one).
    """

    session_fields: ClassVar[tuple[str, ...]] = ("session_id",)
    call_fields: ClassVar[tuple[str, ...]] = ("tool_use_id",)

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
            arguments=required_object_argument(payload, "tool_input"),
            session_id=text_field(payload, *self.session_fields),
            tool_call_id=text_field(payload, *self.call_fields) if self.call_fields else None,
            cwd=text_field(payload, "cwd"),
        )

    def deny(self, text: str) -> HookAnswer:
        return HookAnswer(2, "", text)
