"""Docker MCP Gateway's ``before`` interceptor (0.16.0).

``docker mcp gateway run --interceptor 'before:exec:airlock-hook --host docker-mcp'`` runs
the hook on every ``tools/call`` (every other MCP method passes the gateway untouched). The
gateway writes the request to stdin as Go marshals it: ``{"Session": {}, "Params": {"name":
..., "arguments": {...}}, "Extra": null}``; a lowercase ``params`` (docker/mcp-gateway PR
#577) is read too. It sends no tool schema, so a tool is pinned to the shape of its first
call, as the other hosts' MCP tools are.

The reply is the gateway's whole contract (``pkg/interceptors/interceptors.go``,
``runExec``): no output lets the call run; any output is read as the ``CallToolResult`` the
client gets instead of calling the tool, so a refusal is
``{"content": [{"type": "text", "text": ...}], "isError": true}``; a non-zero exit fails the
call with a JSON-RPC error. The interceptor cannot change the call's arguments, so a call
the checks would change is refused. The gateway's ``http`` interceptor is not used: it sends
no ``Content-Type``, carries no token, and lets an error status with an empty body through.
"""

from __future__ import annotations

import json
from collections.abc import Mapping
from typing import Any, ClassVar

from ..schema import Verdict
from ._base import HookAnswer, HookCall, HookInputError, HostAdapter, object_argument

__all__ = ["DockerMcp", "tool_result"]


def tool_result(text: str) -> str:
    """The ``CallToolResult`` that refuses a call: the gateway returns it instead."""
    return json.dumps({"content": [{"type": "text", "text": text}], "isError": True})


class DockerMcp(HostAdapter):
    """Docker MCP Gateway."""

    name: ClassVar[str] = "docker-mcp"
    snapshot: ClassVar[str | None] = None

    def parse(self, payload: Any) -> HookCall:
        if not isinstance(payload, dict):
            raise HookInputError("the payload is not an object")
        params = payload.get("Params", payload.get("params"))
        if not isinstance(params, Mapping):
            raise HookInputError("the payload has no Params")
        tool = params.get("name")
        if not isinstance(tool, str) or not tool:
            raise HookInputError("Params.name is missing")
        arguments = params.get("arguments")
        return HookCall(
            tool=tool,
            arguments={} if arguments is None else object_argument(arguments, "Params.arguments"),
        )

    def allow(self, verdict: Verdict, call: HookCall) -> HookAnswer:  # noqa: ARG002 - the host interface; this host's answer is fixed
        return HookAnswer(0, "", "")

    def deny(self, text: str) -> HookAnswer:
        return HookAnswer(0, tool_result(text), text)
