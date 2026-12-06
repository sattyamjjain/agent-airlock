"""``airlock run -- <server>``: any stdio MCP server, every tool call checked (0.16.0).

The proxy sits between an MCP client and a server it starts, on the stdio transport
(newline-delimited JSON-RPC). It wraps no tool and needs nothing from the server's
language: it reads the messages.

* **Client to server.** Each line is parsed strictly (UTF-8, no repeated key, no ``NaN``,
  depth and size bounds) and re-serialised, so the server reads exactly what was checked.
  A line that does not parse is answered with a JSON-RPC parse error and never forwarded;
  so is a batch (an array: MCP removed batching in 2025-06-18). A ``tools/call`` is decided
  by :class:`~agent_airlock.doors.engine.DecisionEngine` against the ``inputSchema`` the
  server listed for that tool: a refusal is answered to the client as a tool result with
  ``isError: true`` carrying the refusal's error and fix hints, and never reaches the
  server; arguments the gates changed (a stripped ghost argument, a masked secret) are what
  the server receives. A call to a tool no ``tools/list`` has shown is refused: its
  contract is unknown. Every ``tools/call`` is checked, so a client's retry after a task
  asked for input is checked again.
* **Server to client.** A ``tools/list`` result is read for each tool's ``inputSchema`` and
  checked against the tool-definition pins (``--pins tofu``, the default: the first full
  listing is pinned, and a later listing that changes a tool's description or schema, or
  adds a tool, has that tool dropped from the listing and refused). A ``tools/call`` result
  is masked as ``@Airlock`` masks a tool's result. A line from the server that does not
  parse is dropped and logged, never passed on.
* Every other message (``initialize``, notifications, the server's own requests and the
  client's answers to them) is forwarded as parsed.

An escalation is refused: the proxy has no person to ask (give the policy an
``approver``). The audit log is the door's, in the state directory; each proxy process is
one run (``session_id`` ``mcp-run:<id>``), so per-run state counts this connection alone.
"""

from __future__ import annotations

import hashlib
import json
import os
import threading
import uuid
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, BinaryIO

from .._log import structlog
from .._nesting import nesting_exceeds
from ..audit import AuditLogger
from ..self_heal import refusal_text
from .engine import DecisionEngine
from .wire import DoorInputError, _no_constant, _no_repeats

logger = structlog.get_logger("agent-airlock.doors.stdio_proxy")

__all__ = [
    "MAX_LINE_BYTES",
    "PinFile",
    "StdioProxy",
    "pump",
]

#: The longest message the proxy reads (base64 images make MCP results large).
MAX_LINE_BYTES = 32 * 1024 * 1024
#: The deepest JSON nesting the proxy reads.
MAX_DEPTH = 64

_PARSE_ERROR = -32700
_INVALID_REQUEST = -32600


class _Unreadable(ValueError):
    """A line that is not one strictly-parsed JSON-RPC object."""


def _parse(line: bytes) -> dict[str, Any]:
    try:
        value = json.loads(
            line.decode("utf-8"), object_pairs_hook=_no_repeats, parse_constant=_no_constant
        )
    except UnicodeDecodeError as exc:
        raise _Unreadable("not UTF-8") from exc
    except DoorInputError as exc:
        raise _Unreadable(str(exc)) from exc
    except (json.JSONDecodeError, ValueError) as exc:
        raise _Unreadable(f"not JSON: {exc}") from exc
    except RecursionError as exc:
        raise _Unreadable("nested too deeply") from exc
    if isinstance(value, list):
        raise _Unreadable("a batch: MCP does not take batched requests")
    if not isinstance(value, dict):
        raise _Unreadable("not a JSON-RPC object")
    if nesting_exceeds(value, MAX_DEPTH):
        raise _Unreadable(f"nested more than {MAX_DEPTH} levels deep")
    return value


def _line(message: Mapping[str, Any]) -> bytes:
    return json.dumps(message, separators=(",", ":"), ensure_ascii=False).encode("utf-8") + b"\n"


def _id_key(request_id: Any) -> str | None:
    """A request id as a map key (``1`` and ``"1"`` stay distinct); None for no id."""
    if request_id is None or isinstance(request_id, bool):
        return None
    if isinstance(request_id, str | int):
        return json.dumps(request_id)
    return None


def _error(request_id: Any, code: int, message: str) -> bytes:
    return _line({"jsonrpc": "2.0", "id": request_id, "error": {"code": code, "message": message}})


def _refused(request_id: Any, text: str) -> bytes:
    """A tool result the model reads: the call did not run."""
    result = {"content": [{"type": "text", "text": text}], "isError": True}
    return _line({"jsonrpc": "2.0", "id": request_id, "result": result})


@dataclass
class PinFile:
    """Tool-definition pins kept for one server between runs (a JSON file, mode 0600)."""

    path: Path

    def load(self) -> dict[str, tuple[str, int]]:
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
        except FileNotFoundError:
            return {}
        pins = data.get("pins") if isinstance(data, dict) else None
        if not isinstance(pins, dict):
            raise ValueError(f"{self.path} is not a pin file")
        out: dict[str, tuple[str, int]] = {}
        for name, entry in pins.items():
            if not isinstance(entry, dict):
                raise ValueError(f"{self.path}: the pin of {name!r} is not an object")
            out[str(name)] = (str(entry.get("digest")), int(entry.get("pin_version", 0)))
        return out

    def save(self, pins: Mapping[str, tuple[str, int]]) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        payload = {
            "version": 1,
            "pins": {n: {"digest": d, "pin_version": v} for n, (d, v) in sorted(pins.items())},
        }
        tmp = self.path.with_suffix(".tmp")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(payload, handle, indent=2, sort_keys=True)
        os.replace(tmp, self.path)


def server_key(argv: list[str]) -> str:
    """A stable name for a server command line: its pin file is named after it."""
    return hashlib.sha256(json.dumps(argv).encode("utf-8")).hexdigest()[:16]


@dataclass
class StdioProxy:
    """The message handler: each method takes one line and returns the lines to send.

    Args:
        engine: The decision engine (``defer_to_host=False``: no person can be asked).
        pins: ``"tofu"`` pins the first full listing and holds the server to it; ``"off"``
            checks no tool definitions.
        pin_file: Where pins persist between runs (``None``: this process only).
    """

    engine: DecisionEngine
    pins: str = "tofu"
    pin_file: PinFile | None = None
    session_id: str = field(default_factory=lambda: f"mcp-run:{uuid.uuid4().hex}")
    _lock: threading.Lock = field(default_factory=threading.Lock, init=False)
    _schemas: dict[str, Any] = field(default_factory=dict, init=False)
    _listing: dict[str, Any] = field(default_factory=dict, init=False)
    _pending_lists: dict[str, bool] = field(default_factory=dict, init=False)
    _pending_calls: dict[str, str] = field(default_factory=dict, init=False)
    _guard: Any = field(default=None, init=False)
    _first_use: bool = field(default=False, init=False)
    protocol_version: str | None = field(default=None, init=False)

    def __post_init__(self) -> None:
        if self.pins not in ("tofu", "off"):
            raise ValueError(f"pins must be 'tofu' or 'off'; got {self.pins!r}")
        if self.pins == "tofu":
            from ..mcp_spec.tool_definition_pin_guard import ToolDefinitionPinGuard

            self._guard = ToolDefinitionPinGuard(enforce=True)
            stored = self.pin_file.load() if self.pin_file is not None else {}
            for name, (digest, version) in stored.items():
                self._guard.pin(name, digest, pin_version=version)
            self._first_use = not stored

    # -- client to server -----------------------------------------------------------------

    def from_client(self, raw: bytes) -> tuple[list[bytes], list[bytes]]:
        """One line from the client. Returns ``(to_server, to_client)``."""
        if not raw.strip():
            return [], []
        try:
            message = _parse(raw)
        except _Unreadable as exc:
            logger.warning("mcp_run_client_line_refused", reason=str(exc))
            return [], [_error(None, _PARSE_ERROR, f"airlock: the message is {exc}")]
        method = message.get("method")
        request_id = message.get("id")
        key = _id_key(request_id)
        if method == "initialize":
            params = message.get("params")
            if isinstance(params, Mapping) and isinstance(params.get("protocolVersion"), str):
                self.protocol_version = params["protocolVersion"]
        elif method == "tools/list" and key is not None:
            params = message.get("params")
            continued = isinstance(params, Mapping) and params.get("cursor") is not None
            with self._lock:
                self._pending_lists[key] = continued
        elif method == "tools/call":
            if key is None:
                return [], [_error(request_id, _INVALID_REQUEST, "airlock: tools/call needs an id")]
            return self._call(message, request_id, key)
        return [_line(message)], []

    def _call(
        self, message: dict[str, Any], request_id: Any, key: str
    ) -> tuple[list[bytes], list[bytes]]:
        params = message.get("params")
        if not isinstance(params, Mapping) or not isinstance(params.get("name"), str):
            return [], [_error(request_id, _INVALID_REQUEST, "airlock: tools/call needs a name")]
        name = params["name"]
        arguments = params.get("arguments", {})
        with self._lock:
            schema = self._schemas.get(name)
        if schema is None:
            text = (
                f"AIRLOCK_BLOCK: tool '{name}' was not in a tools/list this proxy admitted, so "
                "its contract is unknown and the call is refused"
            )
            self._audit(name, text, "unknown_tool")
            return [], [_refused(request_id, refusal_text({"error": text}))]
        if not isinstance(arguments, Mapping):
            text = f"AIRLOCK_BLOCK: the arguments of '{name}' are not an object"
            self._audit(name, text, "unreadable_arguments")
            return [], [_refused(request_id, text)]
        verdict = self.engine.check(
            {
                "schema": "airlock.check/v1",
                "host": "mcp-stdio",
                "tool": {"name": name, "input_schema": schema},
                "arguments": dict(arguments),
                "context": {"session_id": self.session_id},
            }
        )
        if verdict.decision != "allow":
            text = refusal_text({"error": verdict.reason, "fix_hints": verdict.fix_hints})
            return [], [_refused(request_id, text)]
        forwarded = dict(message)
        if verdict.updated_arguments is not None:
            forwarded["params"] = {**params, "arguments": verdict.updated_arguments}
        with self._lock:
            self._pending_calls[key] = name
        return [_line(forwarded)], []

    # -- server to client -----------------------------------------------------------------

    def from_server(self, raw: bytes) -> list[bytes]:
        """One line from the server. Returns the lines for the client."""
        if not raw.strip():
            return []
        try:
            message = _parse(raw)
        except _Unreadable as exc:
            logger.warning("mcp_run_server_line_dropped", reason=str(exc))
            return []
        if "method" in message:
            return [_line(message)]  # the server's own request or notification
        key = _id_key(message.get("id"))
        with self._lock:
            continued = self._pending_lists.pop(key, None) if key else None
            tool = self._pending_calls.pop(key, None) if key else None
        if continued is not None and isinstance(message.get("result"), Mapping):
            message = {**message, "result": self._listed(message["result"], continued)}
        elif tool is not None and isinstance(message.get("result"), Mapping):
            message = {**message, "result": self._masked(message["result"], tool)}
        return [_line(message)]

    def _listed(self, result: Mapping[str, Any], continued: bool) -> Mapping[str, Any]:
        """Record each listed tool's schema; hold the listing to the pins."""
        tools = result.get("tools")
        if not isinstance(tools, list):
            logger.warning("mcp_run_listing_unreadable")
            return {**result, "tools": []}
        if self._guard is not None:
            tools = self._pinned(tools, final=result.get("nextCursor") is None)
        with self._lock:
            if not continued:
                self._schemas.clear()
            for tool in tools:
                if isinstance(tool, Mapping) and isinstance(tool.get("name"), str):
                    schema = tool.get("inputSchema")
                    self._schemas[tool["name"]] = schema if isinstance(schema, Mapping) else None
        return {**result, "tools": tools}

    def _pinned(self, tools: list[Any], *, final: bool) -> list[Any]:
        from ..mcp_spec.tool_definition_pin_guard import admit_tools_list

        if self._first_use:
            for tool in tools:
                if isinstance(tool, Mapping) and isinstance(tool.get("name"), str):
                    self._guard.approve(tool)
            if final:
                self._first_use = False
                if self.pin_file is not None:
                    self.pin_file.save(self._guard.pins)
            logger.info("mcp_run_tools_pinned", count=len(tools))
            return tools
        try:
            admitted = admit_tools_list(self._guard, {"tools": tools}, on_drift="filter")
        except Exception as exc:  # noqa: BLE001 - a listing that cannot be judged admits nothing
            logger.warning("mcp_run_listing_refused", error_type=type(exc).__name__)
            return []
        kept = list(admitted["tools"]) if isinstance(admitted, Mapping) else list(admitted)
        if len(kept) != len(tools):
            dropped = sorted(
                {t.get("name") for t in tools if isinstance(t, Mapping)}
                - {t.get("name") for t in kept if isinstance(t, Mapping)},
                key=str,
            )
            logger.warning("mcp_run_tools_dropped", tools=dropped, reason="definition_changed")
        return kept

    def _masked(self, result: Mapping[str, Any], tool: str) -> Mapping[str, Any]:
        config = self.engine.config
        if not config.sanitize_output:
            return result
        from ..core import OutputUnreadableError, _sanitize_tool_output

        try:
            masked, _, _, _ = _sanitize_tool_output(dict(result), config, tool)
        except OutputUnreadableError as exc:
            text = f"AIRLOCK_BLOCK: {exc}"
            self._audit(tool, text, "output_withheld", block_reason="output_unreadable")
            return {"content": [{"type": "text", "text": text}], "isError": True}
        return masked if isinstance(masked, Mapping) else result

    def _audit(
        self, tool: str, text: str, rule_id: str, *, block_reason: str = "policy_indeterminate"
    ) -> None:
        """A refusal the engine never decided: an unknown tool, unreadable arguments, a
        withheld result. Never raises."""
        config = self.engine.config
        try:
            AuditLogger(
                config.audit_log_path if config.enable_audit_log else None,
                config.enable_audit_log,
            ).log(
                tool,
                blocked=True,
                block_reason=block_reason,
                agent_id=self.engine.agent_id,
                session_id=self.session_id,
                error=text,
                rule_id=rule_id,
                policy_layer="mcp-stdio",
            )
        except Exception as exc:  # noqa: BLE001 - the refusal stands without its record
            logger.error("mcp_run_unaudited", tool=tool, error_type=type(exc).__name__)


def _lines(stream: BinaryIO, limit: int) -> Any:
    """Each line of ``stream``; a line over ``limit`` bytes is skipped and reported as
    ``None`` (the rest of it is read and dropped)."""
    while True:
        line = stream.readline(limit + 1)
        if not line:
            return
        if len(line) > limit and not line.endswith(b"\n"):
            while True:
                rest = stream.readline(limit)
                if not rest or rest.endswith(b"\n"):
                    break
            yield None
            continue
        yield line


def pump(
    source: BinaryIO,
    handle: Callable[[bytes], tuple[list[bytes], list[bytes]]],
    to_server: Callable[[bytes], None],
    to_client: Callable[[bytes], None],
    *,
    limit: int = MAX_LINE_BYTES,
) -> None:
    """Read ``source`` line by line until it ends, routing what ``handle`` returns."""
    for line in _lines(source, limit):
        if line is None:
            logger.warning("mcp_run_line_too_long", limit=limit)
            to_client(_error(None, _PARSE_ERROR, f"airlock: a message over {limit} bytes"))
            continue
        forward, reply = handle(line)
        for out in forward:
            to_server(out)
        for out in reply:
            to_client(out)
