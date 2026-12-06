"""Coding agents' pre-tool-use hooks, one adapter per host (0.14.0).

``airlock hook --host <name>`` and ``POST /v1/hooks/<name>`` read a host's own hook payload
and answer in its shape. Each module cites the host documentation it follows; what a host
cannot do (ask the person, apply changed arguments) is a refusal, never an allow.
"""

from __future__ import annotations

from typing import Any

from ..engine import DecisionEngine
from ._base import (
    HookAnswer,
    HookCall,
    HookInputError,
    HostAdapter,
    decide_hook,
    hook_verdict,
    host_schemas,
    model_text,
)
from .claude_code import ClaudeCode
from .codex import Codex
from .copilot import Copilot
from .cursor import Cursor
from .docker_mcp import DockerMcp
from .gemini import Gemini

__all__ = [
    "HOOK_HANDLERS",
    "HOSTS",
    "HookAnswer",
    "HookCall",
    "HookInputError",
    "HostAdapter",
    "decide_hook",
    "hook_verdict",
    "host_schemas",
    "model_text",
]

HOSTS: dict[str, HostAdapter] = {
    adapter.name: adapter
    for adapter in (ClaudeCode(), Codex(), Copilot(), Cursor(), Gemini(), DockerMcp())
}


def _handler(adapter: HostAdapter) -> Any:
    def handle(
        engine: DecisionEngine, document: Any, principal: str | None, cwd: str | None = None
    ) -> tuple[int, dict[str, Any]]:
        return 200, decide_hook(engine, adapter, document, principal, cwd=cwd).as_dict()

    return handle


#: ``POST /v1/hooks/<host>`` handlers for ``airlock serve``.
HOOK_HANDLERS = {name: _handler(adapter) for name, adapter in HOSTS.items()}
