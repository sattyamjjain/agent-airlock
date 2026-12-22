"""Doors: Airlock's decision as a service a coding agent or gateway can call (0.14.0).

A door decides a tool call described in JSON (``airlock.check/v1``) without running the
tool: ``airlock check`` (stdin to stdout), ``airlock serve`` (HTTP or a Unix socket) and
``airlock hook`` (each coding agent's pre-tool-use hook). They share one engine
(:class:`DecisionEngine`) and one wire format (``schema.py``).
"""

from .contract import ABSENT, ContractError, ToolContract
from .engine import DecisionEngine, DoorPolicyError, default_state_dir
from .schema import CheckContext, CheckRequest, CheckTool, Verdict
from .wire import DoorInputError, read_json

__all__ = [
    "ABSENT",
    "CheckContext",
    "CheckRequest",
    "CheckTool",
    "ContractError",
    "DecisionEngine",
    "DoorInputError",
    "DoorPolicyError",
    "ToolContract",
    "Verdict",
    "default_state_dir",
    "read_json",
]
