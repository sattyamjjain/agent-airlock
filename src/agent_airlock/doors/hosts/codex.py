"""OpenAI Codex's ``PreToolUse`` hook (0.14.0).

Input: the Claude Code field names plus ``model`` and ``turn_id``
(https://learn.chatgpt.com/docs/hooks). A refusal exits 2 with the reason on stderr. Codex
parses ``ask`` but does not support it, so an escalation or a changed call is refused.
``apply_patch`` carries the patch as ``tool_input.command``: the files its headers name
(``*** Add File:``, ``Update File:``, ``Delete File:``, ``Move to:``) are checked as
paths, as the derived argument ``files``, and so are those of a patch a shell call hands
to ``apply_patch`` (argv or heredoc). A header is read after trimming its line, as a
lenient parser would, and a patch with a ``***`` line that is no known marker, or that
names no file, is refused rather than allowed unread.
"""

from __future__ import annotations

import re
from typing import Any, ClassVar

from ._base import HookAnswer, HookCall, HookInputError, HostAdapter, object_argument, text_field

__all__ = ["Codex", "patch_files"]

_FILE_HEADER = re.compile(r"\*\*\*\s*(?:(?:Add|Update|Delete)\s+File|Move\s+to)\s*:\s*(.+)")
_MARKER = re.compile(r"\*\*\*\s*(?:Begin\s+Patch|End\s+Patch|End\s+of\s+File)\s*")


def patch_files(patch: str) -> list[str]:
    """The paths an ``apply_patch`` body adds, updates, deletes or moves to.

    Raises:
        ValueError: A ``***`` line that is no marker this reader knows, or no file at all.
    """
    files: list[str] = []
    for line in patch.splitlines():
        stripped = line.strip()
        if not stripped.startswith("***"):
            continue
        header = _FILE_HEADER.fullmatch(stripped)
        if header is not None:
            files.append(header.group(1).strip())
        elif _MARKER.fullmatch(stripped) is None:
            raise ValueError(f"the patch has a header this check cannot read: {stripped[:60]!r}")
    if not files:
        raise ValueError("the patch names no file")
    return files


def _shell_patch(command: Any) -> str | None:
    """The patch a shell call hands to ``apply_patch`` (an argv ``["apply_patch", PATCH]``
    or a heredoc ``apply_patch <<'EOF' ... EOF``), or None when it runs no patch."""
    if isinstance(command, list) and all(isinstance(part, str) for part in command):
        text = "\n".join(command)
    elif isinstance(command, str):
        text = command
    else:
        return None
    if re.search(r"\bapply_patch\b", text) and "*** Begin Patch" in text:
        return text
    return None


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
        shell_patch = _shell_patch(arguments.get("command")) if tool != "apply_patch" else None
        if shell_patch is not None:
            try:
                derived["files"] = patch_files(shell_patch)
            except ValueError as exc:
                raise HookInputError(str(exc)) from exc
        if tool == "apply_patch":
            patch = arguments.get("command")
            if not isinstance(patch, str):
                raise HookInputError("apply_patch's command is not the patch text")
            try:
                derived["files"] = patch_files(patch)
            except ValueError as exc:
                raise HookInputError(str(exc)) from exc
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
