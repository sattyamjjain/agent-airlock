"""Airlock as an agentgateway ``mcpGuardrails`` remote processor (ExtMcp, 0.16.0).

agentgateway (``agentgateway.dev``) calls a remote MCP guardrail over gRPC, the ``ExtMcp``
service of its ``crates/protos/proto/ext_mcp.proto`` (``agentgateway.dev.ext_mcp``):
``CheckRequest`` before it forwards a call, ``CheckResponse`` on a result. ``airlock
ext-mcp`` serves it (``[grpc]`` extra, grpcio only: the few messages are encoded here, so
no generated code and no protobuf runtime). In agentgateway's config::

    mcpGuardrails:
      processors:
      - kind: remote
        host: "localhost:9001"
        failureMode: failClosed
        methods:
          tools/call: request     # decide every call
          tools/list: response    # let Airlock read each tool's inputSchema

* ``CheckRequest`` for ``tools/call``: ``mcp_request`` is the call's JSON-RPC ``params``
  (``{"name", "arguments"}``) and ``service_names[0]`` its backend. The schema is the one
  the backend's ``tools/list`` showed (read by ``CheckResponse``, under the tool's own name
  and, when exactly one listed backend's prefix names it, its ``<backend>_<tool>`` merged
  name), else the shape of the tool's first call, pinned. The first schema recorded for a
  tool holds: a listing that changes it is not adopted, and the tool's calls are refused
  until ``airlock ext-mcp`` restarts. An allow is ``pass``; changed arguments are ``mutated``, the whole ``params``
  replaced; a refusal is ``error`` ``PERMISSION_DENIED`` with the refusal and fix hints as
  ``reason``, which agentgateway returns to the client as an ``isError`` result. Params
  holding a member MCP defines spelled in another case (``"Name"`` beside ``"name"``) are
  refused (:func:`.wire.misspelled_member`). Any other method passes: the processor's
  ``methods`` choose what it is sent.
* ``CheckResponse`` for ``tools/list`` records the schemas and passes; a listing whose
  result or a tool in it holds a member MCP defines spelled in another case (``"Tools"``,
  a tool's ``"Description"``) is refused instead, as ``error``, and records nothing. Any
  other result passes unchanged.
* Anything Airlock cannot read or check is refused (``PERMISSION_DENIED``, so the model
  reads why) and audited. An escalation is refused: no person can be asked.

The server listens on loopback or a Unix socket only, without TLS (agentgateway's h2c):
ExtMcp carries no credential of its own, so on loopback TCP any local user can reach it;
prefer a Unix socket, which is made mode 0600. Checked against ``ext_mcp.proto`` at agentgateway
``1511b6f9`` (the same at v1.8.1) and its client, ``mcp/guardrails/client.rs``, and run
end to end with agentgateway built from that commit.
"""

from __future__ import annotations

import json
import threading
from collections.abc import Iterator, Mapping
from typing import Any

from .._base_dir import reading_under
from .._log import structlog
from .engine import DecisionEngine
from .pins import PinStore
from .schema import Verdict
from .wire import (
    MCP_PARAMS_MEMBERS,
    MCP_RESULT_MEMBERS,
    MCP_TOOL_MEMBERS,
    DoorInputError,
    misspelled_member,
    read_json,
)

logger = structlog.get_logger("agent-airlock.doors.ext_mcp")

__all__ = [
    "PERMISSION_DENIED",
    "SERVICE",
    "ExtMcpPolicy",
    "decode_request",
    "decode_result",
    "serve_ext_mcp",
]

#: The gRPC service agentgateway calls.
SERVICE = "agentgateway.dev.ext_mcp.ExtMcp"
#: ``AuthorizationError.Code``: anything but UNKNOWN becomes an isError tool result.
PERMISSION_DENIED = 1
_MAX_MESSAGE = 32 * 1024 * 1024
_MAX_NAME = 256
#: The most tool schemas kept; a listing past it records nothing more (those tools pin).
MAX_SCHEMAS = 10_000
#: A tool whose listed schema changed after it was first recorded: its calls are refused.
_CHANGED: Mapping[str, Any] = {"x-airlock": "schema-changed"}


class ProtobufError(ValueError):
    """Bytes that are not the message they should be."""


# -- protobuf, the four wire types these messages use -------------------------------------


def _varint(data: bytes, at: int) -> tuple[int, int]:
    value = shift = 0
    while True:
        if at >= len(data) or shift > 63:
            raise ProtobufError("a truncated varint")
        byte = data[at]
        at += 1
        if shift == 63 and byte > 1:
            raise ProtobufError("a varint over 64 bits")
        value |= (byte & 0x7F) << shift
        if not byte & 0x80:
            return value, at
        shift += 7


def _fields(data: bytes) -> Iterator[tuple[int, int, Any]]:
    """Each (field number, wire type, value) of a message; a length-delimited value is bytes."""
    at = 0
    while at < len(data):
        key, at = _varint(data, at)
        number, wire = key >> 3, key & 7
        value: Any
        if number == 0:
            raise ProtobufError("field number 0")
        if wire == 0:
            value, at = _varint(data, at)
        elif wire == 2:
            size, at = _varint(data, at)
            if at + size > len(data):
                raise ProtobufError("a length past the end of the message")
            value, at = data[at : at + size], at + size
        elif wire == 1:
            value, at = data[at : at + 8], at + 8
        elif wire == 5:
            value, at = data[at : at + 4], at + 4
        else:
            raise ProtobufError(f"wire type {wire}")
        if at > len(data):
            raise ProtobufError("a value past the end of the message")
        yield number, wire, value


def _encode_varint(value: int) -> bytes:
    out = bytearray()
    while True:
        byte = value & 0x7F
        value >>= 7
        if value:
            out.append(byte | 0x80)
        else:
            out.append(byte)
            return bytes(out)


def _length_delimited(number: int, payload: bytes) -> bytes:
    return _encode_varint(number << 3 | 2) + _encode_varint(len(payload)) + payload


def _text(value: Any, what: str) -> str:
    if not isinstance(value, bytes):
        raise ProtobufError(f"{what} is not length-delimited")
    try:
        return value.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ProtobufError(f"{what} is not UTF-8") from exc


def decode_request(data: bytes) -> tuple[list[str], str, bytes | None]:
    """``McpRequest`` (or ``McpResponse``): service names, method, and field 4's JSON bytes.

    Raises:
        ProtobufError: ``data`` is not such a message.
    """
    services: list[str] = []
    method = ""
    body: bytes | None = None
    for number, wire, value in _fields(data):
        if number == 1:
            services.append(_text(value, "service_names"))
        elif number == 2:
            method = _text(value, "method")
        elif number == 4:
            if wire != 2:
                raise ProtobufError("the JSON body is not length-delimited")
            body = value
    return services, method, body


def _encode_pass() -> bytes:
    return _length_delimited(1, b"")


def _encode_mutated(body: bytes) -> bytes:
    return _length_delimited(2, body)


def _encode_error(reason: str, code: int = PERMISSION_DENIED) -> bytes:
    error = (
        _encode_varint(1 << 3 | 0)
        + _encode_varint(code)
        + _length_delimited(2, reason.encode("utf-8"))
    )
    return _length_delimited(3, error)


def _canonical(schema: Mapping[str, Any]) -> str:
    return json.dumps(schema, sort_keys=True, separators=(",", ":"), default=str)


def _misspelled_listing(result: Any) -> str | None:
    """Where a ``tools/list`` result, or a tool it lists, holds a member MCP defines spelled
    in another case (:func:`.wire.misspelled_member`), or None. A tool's ``inputSchema``
    and ``_meta`` are not read: what they hold is not MCP's to name."""
    found = misspelled_member(result, MCP_RESULT_MEMBERS)
    where = "the listing"
    tools = result.get("tools") if isinstance(result, Mapping) else None
    if found is None and isinstance(tools, list):
        where = "a listed tool"
        for tool in tools:
            found = misspelled_member(tool, MCP_TOOL_MEMBERS)
            if found is not None:
                break
    if found is None:
        return None
    key, member = found
    return f"{where} holds {key!r}, MCP's {member!r} spelled in another case"


def decode_result(data: bytes) -> dict[str, Any]:
    """An ``McpRequestResult`` as a dict (``pass``, ``mutated`` or ``error``), for tests and
    clients.

    Raises:
        ProtobufError: ``data`` is not such a message.
    """
    results: list[dict[str, Any]] = []
    for number, wire, value in _fields(data):
        if number not in (1, 2, 3):
            continue  # an unknown field is skipped, as protobuf does
        if wire != 2:
            raise ProtobufError(f"result field {number} is not length-delimited")
        results.append(_result(number, value))
    if not results:
        raise ProtobufError("no result")
    if len(results) > 1:
        # The result is a oneof: protobuf keeps the last field, so a decoder that read the
        # first would disagree with agentgateway about what the guardrail answered.
        raise ProtobufError("more than one result field")
    return results[0]


def _result(number: int, value: bytes) -> dict[str, Any]:
    if number == 1:
        return {"pass": True}  # nosec B105 - ExtMcp's ``pass`` result field, not a password
    if number == 2:
        try:
            return {"mutated": read_json(_text(value, "mutated"))}
        except DoorInputError as exc:
            raise ProtobufError(f"mutated: {exc}") from exc
    error: dict[str, Any] = {"code": 0, "reason": ""}
    for inner, inner_wire, item in _fields(value):
        if inner == 1:
            if inner_wire != 0:
                raise ProtobufError("error code is not a varint")
            error["code"] = item
        elif inner == 2:
            if inner_wire != 2:
                raise ProtobufError("reason is not length-delimited")
            error["reason"] = _text(item, "reason")
    return {"error": error}


# -- the decision -------------------------------------------------------------------------


class ExtMcpPolicy:
    """Answers ``CheckRequest`` and ``CheckResponse`` from a decision engine.

    Args:
        engine: The engine (``defer_to_host=False``: no person can be asked).
    """

    def __init__(self, engine: DecisionEngine) -> None:
        self.engine = engine
        self._lock = threading.Lock()
        self._schemas: dict[tuple[str, str], Mapping[str, Any]] = {}
        self._warned: set[tuple[str, str]] = set()

    def check_request(self, data: bytes) -> bytes:
        """``CheckRequest``. Never raises: a failure is a refusal."""
        tool = "<tool>"
        try:
            services, method, body = decode_request(data)
            if not method:
                raise ProtobufError("the request names no method")
            if method != "tools/call":
                return _encode_pass()
            params = read_json(body or b"")
            if not isinstance(params, dict):
                raise ProtobufError("the call's params are not an object")
            misspelled = misspelled_member(params, MCP_PARAMS_MEMBERS)
            if misspelled is not None:
                key, member = misspelled
                named = params.get("name")
                if isinstance(named, str) and named and len(named) <= _MAX_NAME:
                    tool = named
                raise ProtobufError(
                    f"the call's params hold {key!r}, MCP's {member!r} spelled in another case"
                )
            tool, outcome = self._decide(services, params)
            if not isinstance(outcome, str):
                return self._answer(outcome, params)
        except (ProtobufError, DoorInputError) as exc:
            outcome = f"Airlock could not read this call ({exc})"
        except Exception as exc:  # noqa: BLE001 - a check that cannot finish refuses
            logger.error("ext_mcp_check_failed", error_type=type(exc).__name__, error=str(exc))
            outcome = "Airlock could not check this call"
        reason = f"AIRLOCK_BLOCK: {outcome}, so the call is refused"
        self._audit(tool, reason)
        return _encode_error(reason)

    def _decide(self, services: list[str], params: dict[str, Any]) -> tuple[str, Verdict | str]:
        name = params.get("name")
        if not isinstance(name, str) or not name or len(name) > _MAX_NAME:
            return "<tool>", "the call names no usable tool"
        arguments = params.get("arguments", {})
        if not isinstance(arguments, Mapping):
            return name, f"the arguments of '{name}' are not an object"
        service = services[0] if services else ""
        with self._lock:
            schema = self._schemas.get((service, name))
        if schema is _CHANGED:
            return name, (f"the listed schema of '{name}' changed after it was first recorded")
        if schema is None:
            self._warn_pinning(service, name)
            pinned, _ = PinStore(self.engine.state_dir).admit(
                f"agentgateway:{service}:{name}", arguments
            )
            if pinned is None:
                return name, f"'{name}' was called with arguments its pinned shape does not cover"
            schema = pinned
        # (1.3.10) the gateway names no directory its backends open relative paths in, so
        # a relative path is refused, never read from the directory this server runs in
        with reading_under(""):
            verdict = self.engine.check(
                {
                    "schema": "airlock.check/v1",
                    "host": "agentgateway",
                    "tool": {"name": name, "input_schema": dict(schema)},
                    "arguments": dict(arguments),
                    "context": {"metadata": {"agentgateway_backend": service} if service else {}},
                }
            )
        return name, verdict

    def _warn_pinning(self, service: str, name: str) -> None:
        """Once per tool: its calls are checked against a first-use pin, since no listing
        gave Airlock its schema (no ``tools/list: response`` method, a listing that did not
        parse, a merged name no one backend owns, or a full cache)."""
        key = (service, name)
        with self._lock:
            if key in self._warned:
                return
            self._warned.add(key)
        logger.warning(
            "ext_mcp_schema_unknown",
            backend=service,
            tool=name,
            note="checked against the shape of its first call; add tools/list: response to "
            "the processor's methods so Airlock reads the tool's inputSchema",
        )

    def _answer(self, verdict: Verdict, params: dict[str, Any]) -> bytes:
        if verdict.decision != "allow":
            from ..self_heal import refusal_text

            reason = verdict.reason or "AIRLOCK_BLOCK: the call was refused"
            return _encode_error(refusal_text({"error": reason, "fix_hints": verdict.fix_hints}))
        if verdict.updated_arguments is None:
            return _encode_pass()
        mutated = {**params, "arguments": verdict.updated_arguments}
        return _encode_mutated(json.dumps(mutated, separators=(",", ":")).encode("utf-8"))

    def check_response(self, data: bytes) -> bytes:
        """``CheckResponse``: a ``tools/list`` result's schemas are recorded; every result
        passes unchanged except a listing that holds a member MCP defines spelled in another
        case, which is refused. Never raises."""
        try:
            services, method, body = decode_request(data)
            if method == "tools/list" and body:
                result = read_json(body, numbers="as_sent")
                misspelled = _misspelled_listing(result)
                if misspelled is not None:
                    reason = f"AIRLOCK_BLOCK: {misspelled}, so the tools/list result is refused"
                    self._audit("<tools/list>", reason)
                    return _encode_error(reason)
                self._record(services, result)
        except Exception as exc:  # noqa: BLE001 - a listing it cannot read records nothing
            logger.warning("ext_mcp_listing_unread", error_type=type(exc).__name__, error=str(exc))
        return _encode_pass()

    def _record(self, services: list[str], result: Any) -> None:
        tools = result.get("tools") if isinstance(result, Mapping) else None
        if not isinstance(tools, list):
            return
        listed: dict[tuple[str, str], Mapping[str, Any]] = {}
        for tool in tools:
            if not isinstance(tool, Mapping) or not isinstance(tool.get("name"), str):
                continue
            schema = tool.get("inputSchema")
            if not isinstance(schema, Mapping):
                continue
            key = self._owner(services, tool["name"])
            if key is not None and key not in listed:
                listed[key] = schema
        changed: list[str] = []
        with self._lock:
            for key, schema in listed.items():
                known = self._schemas.get(key)
                if known is None:
                    if len(self._schemas) < MAX_SCHEMAS:
                        self._schemas[key] = schema
                elif known is not _CHANGED and _canonical(known) != _canonical(schema):
                    self._schemas[key] = _CHANGED
                    changed.append(key[1])
        for name in changed:
            self._audit(name, f"AIRLOCK_BLOCK: the listed schema of '{name}' changed; its "
                        "calls are refused until airlock ext-mcp restarts")  # fmt: skip
        logger.info("ext_mcp_schemas_recorded", count=len(listed), changed=len(changed))

    @staticmethod
    def _owner(services: list[str], name: str) -> tuple[str, str] | None:
        """The (backend, tool) a listed name belongs to, or None when it cannot be told:
        the one backend of a single-backend listing, else the one listed backend whose
        ``<backend>_`` prefix (agentgateway's merged name) it carries."""
        if len(services) == 1:
            return services[0], name
        owners = [s for s in services if s and name.startswith(f"{s}_")]
        if len(owners) != 1:
            return None
        return owners[0], name[len(owners[0]) + 1 :]

    def _audit(self, tool: str, text: str) -> None:
        """A refusal the engine did not decide. Never raises."""
        from ..audit import AuditLogger

        config = self.engine.config
        try:
            AuditLogger(
                config.audit_log_path if config.enable_audit_log else None,
                config.enable_audit_log,
            ).log(
                tool,
                blocked=True,
                block_reason="policy_indeterminate",
                agent_id=self.engine.agent_id,
                error=text,
                rule_id="ext_mcp_unreadable",
                policy_layer="contract",
            )
        except Exception as exc:  # noqa: BLE001 - the refusal stands without its record
            logger.error("ext_mcp_unaudited", tool=tool, error_type=type(exc).__name__)


def serve_ext_mcp(policy: ExtMcpPolicy, address: str, *, workers: int = 8) -> tuple[Any, int]:
    """Start the ExtMcp gRPC server on ``address`` (``host:port`` or ``unix:/path``).
    Returns the started ``grpc.Server`` (call ``wait_for_termination()`` or ``stop()``) and
    the port it bound (0 for a Unix socket).

    Raises:
        ImportError: grpcio is not installed (``pip install "agent-airlock[grpc]"``).
        RuntimeError: The address could not be bound.
    """
    try:
        import grpc
    except ImportError as exc:
        raise ImportError('grpcio is required: pip install "agent-airlock[grpc]"') from exc
    from concurrent.futures import ThreadPoolExecutor

    def request(data: bytes, _context: Any) -> bytes:
        return policy.check_request(data)

    def response(data: bytes, _context: Any) -> bytes:
        return policy.check_response(data)

    handler = grpc.method_handlers_generic_handler(
        SERVICE,
        {
            "CheckRequest": grpc.unary_unary_rpc_method_handler(request),
            "CheckResponse": grpc.unary_unary_rpc_method_handler(response),
        },
    )
    server = grpc.server(
        ThreadPoolExecutor(max_workers=workers),
        handlers=(handler,),
        # No SO_REUSEPORT (grpcio sets it by default): a second server on the same port,
        # perhaps under another policy, must fail to start, not share the connections.
        options=[("grpc.max_receive_message_length", _MAX_MESSAGE), ("grpc.so_reuseport", 0)],
    )
    try:
        port = server.add_insecure_port(address)
    except RuntimeError as exc:
        raise RuntimeError(f"cannot listen on {address}") from exc
    if port == 0:
        raise RuntimeError(f"cannot listen on {address}")
    if address.startswith("unix:"):
        import os

        os.chmod(address[len("unix:") :], 0o600)  # only this user's processes connect
        port = 0
    server.start()
    return server, port
