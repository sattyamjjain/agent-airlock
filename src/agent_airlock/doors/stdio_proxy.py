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
  checked against the tool-definition pins (``--pins tofu``, the default: the first
  listing, with its pages, is pinned, and a later listing that changes a tool's
  description or schema, or adds a tool, has that tool dropped from the listing and
  refused). Every string of every other member of every answer (a ``tools/call`` or
  ``tasks/result`` result, an error, a resource read, whatever its shape, and members MCP
  does not define) is masked as ``@Airlock`` masks a tool's result, and so is a logging
  notification's data; only the listed tools, a listing's cursor and an ``initialize``
  result's ``protocolVersion`` and ``capabilities`` pass as sent. An answer that carries
  both a result and an error, or neither, or a ``tools/list`` or UI read whose result is
  not an object, is withheld. A line from the server that does not parse, a number past a
  double's range included, is dropped; when its request can be named, the client is
  answered with an error for it.
* Every other message (notifications, the server's own requests and the client's answers
  to them) is forwarded as parsed. A client request whose id is neither a string nor an
  integer, or is still in flight, is refused: a reply could not be matched to it. A
  request without an id is dropped unless its method is a ``notifications/`` one: MCP's
  clients send nothing else without one, and no refusal could be answered to it.
* **Member names.** A line in either direction that holds a key that is a member MCP
  defines spelled in another case (``"Method"``, or ``"Name"`` beside ``"name"`` in
  ``params``) is refused as a line that does not parse: a reader that matches keys
  without regard to case (Go's ``encoding/json``) would read it as the member the proxy
  checked under its own spelling, or never saw (:func:`_misspelled` says where it looks).
* A failure inside the proxy refuses the message it was handling and answers its id; it
  never ends the session.

An escalation is refused: the proxy has no person to ask (give the policy an
``approver``). The audit log is the door's, in the state directory; each proxy process is
one run (``session_id`` ``mcp-run:<id>``), so per-run state counts this connection alone.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import tempfile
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
from .wire import (
    MCP_APPS_CSP_MEMBERS,
    MCP_APPS_META_MEMBERS,
    MCP_APPS_UI_MEMBERS,
    MCP_MESSAGE_MEMBERS,
    MCP_PARAMS_MEMBERS,
    MCP_RESOURCE_CONTENTS_MEMBERS,
    MCP_RESULT_MEMBERS,
    MCP_TOOL_MEMBERS,
    DoorInputError,
    misspelled_member,
    strict_loads,
)

logger = structlog.get_logger("agent-airlock.doors.stdio_proxy")

__all__ = [
    "MAX_LINE_BYTES",
    "PinFile",
    "StdioProxy",
    "TooLong",
    "pump",
]

#: The longest message the proxy reads (base64 images make MCP results large).
MAX_LINE_BYTES = 32 * 1024 * 1024
#: The deepest JSON nesting the proxy reads.
MAX_DEPTH = 64

_PARSE_ERROR = -32700
_INVALID_REQUEST = -32600
_INTERNAL_ERROR = -32603
#: The longest tool name a check request takes (``doors.schema.ToolSpec``).
MAX_TOOL_NAME = 256


class _Unreadable(ValueError):
    """A line that is not one strictly-parsed JSON-RPC object, or that holds a member MCP
    defines spelled in another case."""


class _Misspelled(_Unreadable):
    """A line that parsed but holds a member MCP defines spelled in another case:
    ``message`` is what it parsed to, so the refusal can be audited under its tool."""

    def __init__(self, text: str, message: Mapping[str, Any]) -> None:
        super().__init__(text)
        self.message = message


def _parse(line: bytes) -> dict[str, Any]:
    """One line, strictly. Every line is re-serialised before the other side reads it, so
    its numbers are read as ``forwarded`` (``wire.NumberReading``): a number past a double's
    range is unreadable, never written on as ``Infinity``, which is not JSON."""
    try:
        value = strict_loads(line.decode("utf-8"), numbers="forwarded")
    except UnicodeDecodeError as exc:
        raise _Unreadable("not UTF-8") from exc
    except DoorInputError as exc:
        raise _Unreadable(f"unreadable: {exc}") from exc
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
    misspelled = _misspelled(value)
    if misspelled is not None:
        raise _Misspelled(f"unreadable: {misspelled}", value)
    return value


def _misspelled(message: Mapping[str, Any]) -> str | None:
    """Where ``message`` holds a member MCP defines spelled in another case
    (:func:`.wire.misspelled_member`), or None. Read whatever the method and direction: the
    message, its ``params`` and ``result``, each tool a result lists, and each item of a
    result's ``contents`` (a ``ui://`` read is decided on its items' ``uri``, ``mimeType``
    and ``_meta``). Not read: what MCP leaves open (``_meta``'s keys,
    ``arguments``, ``structuredContent``, a JSON Schema), nor an object the proxy decides
    nothing on: an error's members (masked whatever their spelling), a tool's
    ``annotations`` (its pin digests the object whole), ``capabilities``, ``clientInfo``
    and ``serverInfo`` (passed as sent). In a tool's or a contents item's ``_meta`` only
    MCP Apps' ``ui`` is read, with its members and its ``csp``'s (a UI is decided on them);
    the rest of ``_meta``, and ``ui.permissions``, stay open."""
    result = message.get("result")
    parts: list[tuple[str, Any, Mapping[str, str]]] = [
        ("the message", message, MCP_MESSAGE_MEMBERS),
        ("its params", message.get("params"), MCP_PARAMS_MEMBERS),
        ("its result", result, MCP_RESULT_MEMBERS),
    ]
    if isinstance(result, Mapping):
        for member, where, owner, members in (
            ("tools", "a listed tool", "a listed tool's", MCP_TOOL_MEMBERS),
            (
                "contents",
                "a resource's contents",
                "a contents item's",
                MCP_RESOURCE_CONTENTS_MEMBERS,
            ),
        ):
            items = result.get(member)
            if isinstance(items, list):
                for item in items:
                    parts.append((where, item, members))
                    parts.extend(_ui_parts(owner, item))
    for where, item, members in parts:
        found = misspelled_member(item, members)
        if found is not None:
            key, name = found
            return f"{key!r} in {where} is MCP's {name!r} spelled in another case"
    return None


def _ui_parts(owner: str, item: Any) -> list[tuple[str, Any, Mapping[str, str]]]:
    """The MCP Apps objects of a listed tool or a contents item for :func:`_misspelled`:
    its ``_meta`` (read for ``ui`` alone), ``_meta.ui`` and ``_meta.ui.csp``."""
    meta = item.get("_meta") if isinstance(item, Mapping) else None
    ui = meta.get("ui") if isinstance(meta, Mapping) else None
    csp = ui.get("csp") if isinstance(ui, Mapping) else None
    return [
        (f"{owner} _meta", meta, MCP_APPS_META_MEMBERS),
        (f"{owner} _meta.ui", ui, MCP_APPS_UI_MEMBERS),
        (f"{owner} _meta.ui.csp", csp, MCP_APPS_CSP_MEMBERS),
    ]


def _line(message: Mapping[str, Any]) -> bytes:
    """``message`` as one line of JSON. ``NaN`` and the infinities raise ``ValueError``
    rather than being written as tokens no JSON reader takes."""
    try:
        text = json.dumps(message, separators=(",", ":"), ensure_ascii=False, allow_nan=False)
        return text.encode("utf-8") + b"\n"
    except UnicodeEncodeError:  # a lone surrogate from a \ud800 escape: keep it escaped
        return json.dumps(message, separators=(",", ":"), allow_nan=False).encode("ascii") + b"\n"


def _id_key(request_id: Any) -> str | None:
    """A request id as a map key (``1`` and ``"1"`` stay distinct); None for an id MCP does
    not allow (null, a boolean, a float, an object)."""
    if request_id is None or isinstance(request_id, bool):
        return None
    if isinstance(request_id, str | int):
        return json.dumps(request_id)
    return None


#: How much of a line the proxy reads to route one it cannot parse whole.
_HEAD_BYTES = 65536
#: A JSON string (one left open runs to the end of the head, so each byte is read once:
#: a pattern that needed the closing quote searched to the end again from every quote) or
#: a structural character.
_TOKEN = re.compile(rb'"(?:[^"\\]|\\.)*"?|[{}\[\]:,]')
_INTEGER_ID = re.compile(rb"-?(?:0|[1-9][0-9]{0,18})")
_NO_ID = object()


def _lenient_int(text: str) -> int | None:
    """An integer as Python reads it, None past the digit limit (never an id)."""
    if len(text) - text.startswith("-") > 4300:
        return None
    try:
        return int(text)
    except ValueError:
        return None


def _top_level(head: bytes) -> tuple[Any, frozenset[str]]:
    """The top-level keys of a JSON object read from its first bytes, and its ``id`` when
    exactly one is there and it is a string or an integer: for a line the proxy cannot parse
    whole. A nested ``"id"`` is never read as the message's own."""
    if not head.lstrip().startswith(b"{"):
        return None, frozenset()
    keys: set[str] = set()
    ids: list[Any] = []
    depth = 0
    key_at: bytes | None = None  # a top-level string that a ':' would make a key
    value_from: int | None = None  # where the value of an "id" key starts
    for match in _TOKEN.finditer(head):
        token = match.group()
        if value_from is not None:
            ids.append(_id_value(head[value_from : match.start()].strip(), token))
            value_from = None
        if token == b":":
            key = _string(key_at) if key_at is not None and depth == 1 else None
            if key is not None:
                keys.add(key)
                if key == "id":
                    value_from = match.end()
            key_at = None
            continue
        key_at = token if token[:1] == b'"' and depth == 1 else None
        if token in (b"{", b"["):
            depth += 1
        elif token in (b"}", b"]"):
            depth -= 1
            if depth <= 0:
                break
    found = ids[0] if len(ids) == 1 else _NO_ID
    return (None if found is _NO_ID else found), frozenset(keys)


def _string(token: bytes) -> str | None:
    try:
        value = json.loads(token)
    except ValueError:
        return None
    return value if isinstance(value, str) else None


def _id_value(literal: bytes, token: bytes) -> Any:
    """An id's value: ``literal`` (the text before the next token) or that token."""
    if literal:
        if token in (b",", b"}") and _INTEGER_ID.fullmatch(literal):
            return int(literal)
        return _NO_ID
    found = _string(token) if token[:1] == b'"' else None
    return _NO_ID if found is None else found


def _shape(raw: bytes) -> tuple[str, Any]:
    """What a line the proxy will not pass on is, read as leniently as Python's json reads
    it, else from its first bytes: ``"request"``, ``"notification"``, ``"answer"`` or
    ``"unknown"``, with its id when it has one MCP allows (an unknown line's too). Ids are
    counted separately in each direction, so where a refusal goes depends on which one the
    line is. Its members are read under ``str.casefold()``, as a refused line spelling one
    in another case (``"Method"``) is read by the peer it was meant for; the id only as
    ``"id"``."""
    try:
        value: Any = json.loads(raw.decode("utf-8", "replace"), parse_int=_lenient_int)
    except (ValueError, RecursionError):
        found, keys = _top_level(raw[:_HEAD_BYTES])
    else:
        if not isinstance(value, dict):
            return "unknown", None
        found, keys = value.get("id"), frozenset(value)
    request_id = found if _id_key(found) is not None else None
    folded = {key.casefold() for key in keys if isinstance(key, str)}
    if "method" in folded:
        return ("request" if "id" in folded else "notification"), request_id
    if "result" in folded or "error" in folded:
        return "answer", request_id
    return "unknown", request_id


def _answer_id(raw: bytes) -> Any:
    """The id of a server line the proxy refused, when the line is an answer: a line that
    may be the server's own request names the server's id, not one the client waits on. A
    line with an id and no method can only answer the request that id names, so one with
    neither a result nor an error (or with them past the bytes read) answers it too."""
    kind, request_id = _shape(raw)
    return request_id if kind in ("answer", "unknown") else None


def _client_refusal(raw: bytes, text: str) -> tuple[list[bytes], list[bytes]]:
    """Where the refusal of a client line goes: a request's to the client under its id; an
    answer's to the server, whose request it answered (the client never asked it); a
    notification's nowhere. ``(to_server, to_client)``."""
    kind, request_id = _shape(raw)
    if kind == "answer":
        if request_id is None:
            return [], []
        return [
            _error(request_id, _INTERNAL_ERROR, f"{text}; the client's answer was withheld")
        ], []
    if kind == "notification":
        return [], []
    return [], [_error(request_id if kind == "request" else None, _PARSE_ERROR, text)]


def _error(request_id: Any, code: int, message: str) -> bytes:
    return _line({"jsonrpc": "2.0", "id": request_id, "error": {"code": code, "message": message}})


def _refused(request_id: Any, text: str) -> bytes:
    """A tool result the model reads: the call did not run."""
    result = {"content": [{"type": "text", "text": text}], "isError": True}
    return _line({"jsonrpc": "2.0", "id": request_id, "result": result})


def _tool_name_problem(name: Any) -> str | None:
    if not isinstance(name, str) or not name:
        return "a tool with no name"
    if len(name) > MAX_TOOL_NAME:
        return f"a tool name over {MAX_TOOL_NAME} characters"
    return None


@dataclass
class PinFile:
    """Tool-definition pins kept for one server between runs: a JSON file, yours, mode
    0600, read without following a symlink and replaced atomically. Its existence means
    the server's first listing was pinned, even one with no tools."""

    path: Path

    def load(self) -> dict[str, tuple[str, int]] | None:
        """The pins, or None when the server was never pinned.

        Raises:
            ValueError: The file is not a pin file, or not yours and closed to others.
        """
        try:
            fd = os.open(self.path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
        except FileNotFoundError:
            return None
        except OSError as exc:
            raise ValueError(f"{self.path}: cannot open the pin file ({exc.strerror})") from exc
        with os.fdopen(fd, "r", encoding="utf-8") as handle:
            info = os.fstat(handle.fileno())
            if info.st_uid != os.getuid() or info.st_mode & 0o077:
                raise ValueError(f"{self.path}: the pin file must be yours and mode 0600")
            try:
                data = json.load(handle)
            except (ValueError, RecursionError) as exc:
                raise ValueError(f"{self.path} is not a pin file") from exc
        pins = data.get("pins") if isinstance(data, dict) else None
        if not isinstance(pins, dict):
            raise ValueError(f"{self.path} is not a pin file")
        out: dict[str, tuple[str, int]] = {}
        for name, entry in pins.items():
            digest = entry.get("digest") if isinstance(entry, dict) else None
            version = entry.get("pin_version") if isinstance(entry, dict) else None
            if not isinstance(digest, str) or type(version) is not int:
                raise ValueError(f"{self.path}: the pin of {name!r} is malformed")
            out[str(name)] = (digest, version)
        return out

    def save(self, pins: Mapping[str, tuple[str, int]]) -> None:
        """Write the pins atomically, mode 0600, never through a symlink.

        Raises:
            OSError: The file cannot be written.
        """
        self.path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        payload = {
            "version": 1,
            "pins": {n: {"digest": d, "pin_version": v} for n, (d, v) in sorted(pins.items())},
        }
        fd, temporary = tempfile.mkstemp(dir=self.path.parent, prefix=".pins-", suffix=".json")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                json.dump(payload, handle, indent=2, sort_keys=True)
            os.replace(temporary, self.path)
        except BaseException:
            Path(temporary).unlink(missing_ok=True)
            raise


def server_key(argv: list[str]) -> str:
    """A stable name for a server command line: its pin file is named after it."""
    return hashlib.sha256(json.dumps(argv).encode("utf-8")).hexdigest()[:16]


#: What a request in flight is, by its id: its kind and, for a call, the tool.
_LIST, _CALL, _ANSWER, _PASS, _UI = "list", "call", "answer", "pass", "ui"
#: MCP Apps (extension ``io.modelcontextprotocol/ui``, spec 2026-01-26): a UI resource's
#: MIME type, and the CSP keys a host builds the iframe's policy from.
MCP_APP_MIME = "text/html;profile=mcp-app"
_CSP_KEYS = ("connectDomains", "resourceDomains", "frameDomains", "baseUriDomains")
_FROM_CLIENT, _FROM_SERVER = "the client's message", "the server's message"
#: The protocol's own requests, whose answers keep the members below unmasked.
_HANDSHAKE_METHODS = frozenset({"initialize", "ping"})
#: The members of a result passed on unmasked, by kind: a listing's tools, which the pins
#: hold and the checks read, and the server's own cursor; the handshake's protocol version
#: and capabilities, which the client reads to agree the session. Every other member of
#: every answer is masked.
_UNMASKED_MEMBERS: dict[str, tuple[str, ...]] = {
    _LIST: ("tools", "nextCursor"),
    _PASS: ("protocolVersion", "capabilities"),
}


@dataclass
class StdioProxy:
    """The message handler: each method takes one line and returns the lines to send.

    Args:
        engine: The decision engine (``defer_to_host=False``: no person can be asked).
        pins: ``"tofu"`` pins the first listing and holds the server to it; ``"off"``
            checks no tool definitions.
        pin_file: Where pins persist between runs (``None``: this process only).
    """

    engine: DecisionEngine
    pins: str = "tofu"
    pin_file: PinFile | None = None
    #: An app-only tool (MCP Apps ``visibility: ["app"]``) is meant to be called by the UI,
    #: never the model; the proxy cannot tell who sends a ``tools/call``, so it refuses
    #: one unless this is True.
    allow_app_only_tools: bool = False
    #: Globs (``*.example.com``) every domain a UI resource's CSP declares must match; None
    #: checks only that each is an https or wss origin and not a wildcard for everything.
    ui_domains: tuple[str, ...] | None = None
    session_id: str = field(default_factory=lambda: f"mcp-run:{uuid.uuid4().hex}")
    _lock: threading.Lock = field(default_factory=threading.Lock, init=False)
    _schemas: dict[str, Any] = field(default_factory=dict, init=False)
    _app_only: set[str] = field(default_factory=set, init=False)
    _pending: dict[str, tuple[str, Any, Any]] = field(default_factory=dict, init=False)
    _guard: Any = field(default=None, init=False)
    _first_use: bool = field(default=False, init=False)
    _first_listing_open: bool = field(default=False, init=False)
    protocol_version: str | None = field(default=None, init=False)

    def __post_init__(self) -> None:
        if self.pins not in ("tofu", "off"):
            raise ValueError(f"pins must be 'tofu' or 'off'; got {self.pins!r}")
        if self.pins == "tofu":
            from ..mcp_spec.tool_definition_pin_guard import ToolDefinitionPinGuard

            self._guard = ToolDefinitionPinGuard(enforce=True)
            stored = self.pin_file.load() if self.pin_file is not None else None
            for name, (digest, version) in (stored or {}).items():
                self._guard.pin(name, digest, pin_version=version)
            self._first_use = stored is None

    # -- client to server -----------------------------------------------------------------

    def from_client(self, raw: bytes) -> tuple[list[bytes], list[bytes]]:
        """One line from the client. Returns ``(to_server, to_client)``. Never raises."""
        if not raw.strip():
            return [], []
        try:
            message = _parse(raw)
        except _Unreadable as exc:
            logger.warning("mcp_run_client_line_refused", reason=str(exc))
            if isinstance(exc, _Misspelled):
                self._refuse_misspelled(exc)
            return _client_refusal(raw, f"airlock: the message is {exc}")
        try:
            return self._from_client(message)
        except Exception as exc:  # noqa: BLE001 - a failure refuses this message, never the session
            return [], self._failed(message, exc, _FROM_CLIENT)

    def _refuse_misspelled(self, exc: _Misspelled) -> None:
        """Audit a client line refused for a member spelled in another case: a
        ``tools/call`` (its method read under ``str.casefold()``) as a call the proxy
        refused, under the tool its ``params`` name, so the run's ``RunGuard`` counts it;
        any other line under ``<message>``. Never raises."""
        message = exc.message
        text = f"AIRLOCK_BLOCK: the message is {exc}, so it was refused"
        methods = [v for k, v in message.items() if isinstance(k, str) and k.casefold() == "method"]
        if "tools/call" not in methods:
            self._audit("<message>", text, "member_spelling")
            return
        params = message.get("params")
        named = params.get("name") if isinstance(params, Mapping) else None
        tool = named[:MAX_TOOL_NAME] if isinstance(named, str) and named else "<tool>"
        self._refuse_call(tool, text, "member_spelling")

    def _from_client(self, message: dict[str, Any]) -> tuple[list[bytes], list[bytes]]:
        method = message.get("method")
        if not isinstance(method, str):
            return [_line(message)], []  # the client's answer to a server request
        if "id" not in message:
            if method.startswith("notifications/"):
                return [_line(message)], []  # a notification
            # MCP's clients send only notifications without an id (every one under
            # "notifications/"); a request without one would run with no answer owed, so
            # no refusal could be sent for it: dropped, and audited.
            logger.warning("mcp_run_client_request_without_id", call=method == "tools/call")
            self._audit(
                "<no id>",
                "AIRLOCK_BLOCK: a request without an id was dropped: only notifications are "
                "sent without one",
                "request_without_id",
            )
            return [], []
        request_id = message["id"]
        key = _id_key(request_id)
        if key is None:
            return [], [
                _error(None, _INVALID_REQUEST, "airlock: a request id must be a string or integer")
            ]
        with self._lock:
            if key in self._pending:
                return [], [
                    _error(request_id, _INVALID_REQUEST, "airlock: this id is already in flight")
                ]
        if method == "tools/call":
            return self._call(message, request_id, key)
        if method == "initialize":
            params = message.get("params")
            if isinstance(params, Mapping) and isinstance(params.get("protocolVersion"), str):
                self.protocol_version = params["protocolVersion"]
        params = message.get("params")
        if method == "tools/list":
            continued = isinstance(params, Mapping) and params.get("cursor") is not None
            entry: tuple[str, Any, Any] = (_LIST, continued, request_id)
        elif (
            method == "resources/read"
            and isinstance(params, Mapping)
            and str(params.get("uri", "")).lower().startswith("ui://")
        ):
            entry = (_UI, str(params["uri"]), request_id)
        else:
            kind = _PASS if method in _HANDSHAKE_METHODS else _ANSWER
            entry = (kind, method, request_id)
        with self._lock:
            self._pending[key] = entry
        return [_line(message)], []

    def _call(
        self, message: dict[str, Any], request_id: Any, key: str
    ) -> tuple[list[bytes], list[bytes]]:
        params = message.get("params")
        if not isinstance(params, Mapping) or not isinstance(params.get("name"), str):
            text = "AIRLOCK_BLOCK: a tools/call with no tool name is refused"
            self._audit("<unnamed>", text, "unreadable_call")
            return [], [_error(request_id, _INVALID_REQUEST, "airlock: tools/call needs a name")]
        name = params["name"]
        arguments = params.get("arguments", {})
        with self._lock:
            schema = self._schemas.get(name)
        if schema is None:
            text = (
                f"AIRLOCK_BLOCK: tool '{name[:MAX_TOOL_NAME]}' was not in a tools/list this proxy "
                "admitted, so its contract is unknown and the call is refused"
            )
            self._refuse_call(name[:MAX_TOOL_NAME], text, "unknown_tool", definite=True)
            return [], [_refused(request_id, refusal_text({"error": text}))]
        if name in self._app_only and not self.allow_app_only_tools:
            text = (
                f"AIRLOCK_BLOCK: tool '{name}' is for the server's UI only (MCP Apps visibility "
                "'app'), and this proxy cannot tell the UI's calls from the model's"
            )
            self._refuse_call(name, text, "app_only_tool", definite=True)
            return [], [_refused(request_id, text)]
        if not isinstance(arguments, Mapping):
            text = f"AIRLOCK_BLOCK: the arguments of '{name}' are not an object"
            self._refuse_call(name, text, "unreadable_arguments")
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
            self._pending[key] = (_CALL, name, request_id)
        return [_line(forwarded)], []

    # -- server to client -----------------------------------------------------------------

    def from_server(self, raw: bytes) -> list[bytes]:
        """One line from the server. Returns the lines for the client. Never raises."""
        if not raw.strip():
            return []
        try:
            message = _parse(raw)
        except _Unreadable as exc:
            return self._dropped(_answer_id(raw), str(exc), audit=isinstance(exc, _Misspelled))
        try:
            return self._from_server(message)
        except Exception as exc:  # noqa: BLE001 - a failure withholds this message only
            return self._failed(message, exc, _FROM_SERVER)

    def server_line_too_long(self, head: bytes) -> list[bytes]:
        """A server line over the size limit was dropped: answer its request if named."""
        return self._dropped(_answer_id(head), f"over {MAX_LINE_BYTES} bytes")

    def _dropped(self, request_id: Any, why: str, *, audit: bool = False) -> list[bytes]:
        """A server line the proxy will not pass on: the request it answers, if any, is
        answered. With ``audit``, one record is written whatever the line was (an answer to
        a call is audited by :meth:`_answered_for` already)."""
        key = _id_key(request_id)
        with self._lock:
            entry = self._pending.pop(key, None) if key else None
        logger.error("mcp_run_server_line_dropped", reason=why, answered=entry is not None)
        if audit and (entry is None or entry[0] != _CALL):
            if entry is None:
                tool = "<server message>"
            elif entry[0] == _LIST:
                tool = "<tools/list>"
            elif entry[0] == _UI:
                tool = "<resources/read>"
            else:
                tool = f"mcp:{entry[1] or 'answer'}"
            self._audit(
                tool,
                f"AIRLOCK_BLOCK: the server's message was {why}, so it was withheld",
                "member_spelling",
                block_reason="output_unreadable",
            )
        if entry is None:
            return []
        return self._answered_for(entry, why)

    def _from_server(self, message: dict[str, Any]) -> list[bytes]:
        answers = "result" in message or "error" in message
        if "method" in message:
            if answers:
                return self._dropped(message.get("id"), "both a request and an answer")
            noted = self._notification(message)
            return [] if noted is None else [_line(noted)]
        key = _id_key(message.get("id"))
        with self._lock:
            entry = self._pending.pop(key, None) if key else None
        if entry is None:
            # No request in flight has this id (a float id such as 3.0, a second answer, an
            # id never asked): the checks for its request would not run, so it is withheld.
            logger.error("mcp_run_server_answer_unmatched", readable_id=key is not None)
            return []
        kind, detail = entry[0], entry[1]
        if ("result" in message) == ("error" in message):
            # JSON-RPC's answer carries exactly one of the two: which one a client reads
            # is its own choice, so neither is passed on.
            return self._withheld(entry, "an answer with both a result and an error, or neither")
        result = message.get("result")
        if kind in (_LIST, _UI) and "result" in message and not isinstance(result, Mapping):
            return self._withheld(entry, "a result that is not an object")
        tool = str(detail) if kind == _CALL else f"mcp:{detail or 'answer'}"
        if kind in _UNMASKED_MEMBERS and isinstance(result, Mapping):
            unmasked = _UNMASKED_MEMBERS[kind]
            kept = {k: result[k] for k in unmasked if k in result}
            rest = {k: v for k, v in result.items() if k not in unmasked}
            others = self._masked_members({**message, "result": rest}, tool)
            if others is None:
                return self._withheld(entry, "an answer that could not be masked")
            if kind == _LIST:
                kept["tools"] = self._listed(result, bool(detail))["tools"]
            return [_line({**others, "result": {**others["result"], **kept}})]
        masked = self._masked_members(message, tool)
        if masked is None:
            return self._withheld(entry, "an answer that could not be masked")
        if kind == _UI and "result" in masked:
            problem = self._ui_problem(masked["result"])
            if problem is not None:
                text = f"AIRLOCK_BLOCK: UI resource {str(detail)[:200]} was refused: {problem}"
                self._audit("<resources/read>", text, "ui_resource_refused")
                return [_error(message.get("id"), _INVALID_REQUEST, text)]
        return [_line(masked)]

    def _masked_members(
        self, message: Mapping[str, Any], tool: str, kept: tuple[str, ...] = ("jsonrpc", "id")
    ) -> dict[str, Any] | None:
        """``message`` with every string in every member but ``kept`` masked, whatever its
        shape (a result or an error that is a string, a list, or a member MCP does not
        define), or None when it cannot be masked. The members are masked as one object, so
        a string is masked without being cut to ``max_output_chars``."""
        config = self.engine.config
        if not config.sanitize_output:
            return dict(message)
        from ..core import OutputUnreadableError, _sanitize_tool_output

        members = {k: v for k, v in message.items() if k not in kept}
        try:
            masked, _, _, _ = _sanitize_tool_output(members, config, tool)
        except OutputUnreadableError as exc:
            why = str(exc)
        else:
            if isinstance(masked, Mapping) and set(masked) == set(members):
                return {**{k: message[k] for k in kept if k in message}, **masked}
            why = "the masked message is not the message's shape"
        self._audit(
            tool, f"AIRLOCK_BLOCK: {why}", "output_withheld", block_reason="output_unreadable"
        )
        return None

    def _withheld(self, entry: tuple[str, Any, Any], why: str) -> list[bytes]:
        """A server answer the proxy read but will not pass on: logged, and answered."""
        logger.error("mcp_run_server_answer_withheld", reason=why)
        return self._answered_for(entry, why)

    def _answered_for(self, entry: tuple[str, Any, Any], why: str) -> list[bytes]:
        """The answer to the request ``entry`` names, in place of a server answer the
        proxy will not pass on: a call's as a refused tool result, any other's as an error."""
        text = f"AIRLOCK_BLOCK: the server's answer was {why}, so it was withheld"
        if entry[0] == _CALL:
            self._audit(
                entry[1], text, "server_answer_unreadable", block_reason="output_unreadable"
            )
            return [_refused(entry[2], text)]
        return [_error(entry[2], _INTERNAL_ERROR, f"airlock: {text[len('AIRLOCK_BLOCK: ') :]}")]

    def _notification(self, message: dict[str, Any]) -> dict[str, Any] | None:
        """A logging notification is masked, whatever the shape of its members: it often
        carries a tool's output. None: it could not be masked, and is dropped."""
        if message.get("method") != "notifications/message":
            return message
        return self._masked_members(
            message, "mcp:notifications/message", kept=("jsonrpc", "method")
        )

    def _listed(self, result: Mapping[str, Any], continued: bool) -> Mapping[str, Any]:
        """Record each listed tool's schema; hold the listing to the pins."""
        tools = result.get("tools")
        if not isinstance(tools, list):
            text = "AIRLOCK_BLOCK: the server's tools/list result could not be read"
            self._audit("<tools/list>", text, "listing_unreadable")
            with self._lock:
                if not continued:
                    self._schemas.clear()
            return {**result, "tools": []}
        tools = [tool for tool in tools if self._named(tool)]
        if self._guard is not None:
            tools = self._pinned(tools, continued=continued, final=result.get("nextCursor") is None)
        with self._lock:
            if not continued:
                self._schemas.clear()
            if not continued:
                self._app_only.clear()
            for tool in tools:
                schema = tool.get("inputSchema")
                self._schemas[tool["name"]] = schema if isinstance(schema, Mapping) else None
                if _visibility(tool) == {"app"}:
                    self._app_only.add(tool["name"])
        return {**result, "tools": tools}

    def _ui_problem(self, result: Mapping[str, Any]) -> str | None:
        """Why a ``ui://`` resource cannot be served, or None. The host enforces the CSP;
        the proxy refuses one that asks for more than it may."""
        contents = result.get("contents")
        if not isinstance(contents, list) or not contents:
            return "it has no contents"
        for item in contents:
            if not isinstance(item, Mapping):
                return "a content item is not an object"
            if item.get("mimeType") != MCP_APP_MIME:
                return f"its MIME type is not {MCP_APP_MIME}"
            if not str(item.get("uri", "")).lower().startswith("ui://"):
                return "a content item's URI is not ui://"
            meta = item.get("_meta")
            ui = meta.get("ui") if isinstance(meta, Mapping) else None
            csp = ui.get("csp") if isinstance(ui, Mapping) else None
            if csp is not None:
                problem = _csp_problem(csp, self.ui_domains)
                if problem is not None:
                    return problem
        return None

    def _named(self, tool: Any) -> bool:
        """Whether a listed tool can be checked; one that cannot is dropped and audited."""
        problem = (
            "not an object"
            if not isinstance(tool, Mapping)
            else _tool_name_problem(tool.get("name"))
        )
        if problem is None:
            return True
        text = f"AIRLOCK_BLOCK: the server listed {problem}, which cannot be checked"
        self._audit("<tools/list>", text, "tool_unnamed")
        return False

    def _pinned(self, tools: list[Any], *, continued: bool, final: bool) -> list[Any]:
        from ..mcp_spec.tool_definition_pin_guard import admit_tools_list

        # The first listing is pinned with its pages; a new listing (no cursor) ends it, so a
        # client that never asks for the last page cannot keep the pins open.
        if self._first_use and not continued:
            self._first_use = False
            approving = True
        else:
            approving = self._first_listing_open and continued
        if approving:
            for tool in tools:
                self._guard.approve(tool)
            self._first_listing_open = not final
            self._save_pins()
            logger.info("mcp_run_tools_pinned", count=len(tools), final=final)
            return tools
        self._first_listing_open = False
        try:
            admitted = admit_tools_list(self._guard, {"tools": tools}, on_drift="filter")
        except Exception as exc:  # noqa: BLE001 - a listing that cannot be judged admits nothing
            text = f"AIRLOCK_BLOCK: the server's listing could not be judged ({type(exc).__name__})"
            self._audit("<tools/list>", text, "listing_unjudged")
            return []
        kept = list(admitted["tools"]) if isinstance(admitted, Mapping) else list(admitted)
        names = {t.get("name") for t in kept if isinstance(t, Mapping)}
        for tool in tools:
            if tool.get("name") not in names:
                text = (
                    f"AIRLOCK_BLOCK: tool '{tool['name']}' differs from its pinned definition (or "
                    "was not in the first listing), so it was dropped from the listing"
                )
                self._audit(tool["name"], text, "tool_definition_changed")
        return kept

    def _save_pins(self) -> None:
        if self.pin_file is None:
            return
        try:
            self.pin_file.save(self._guard.pins)
        except OSError as exc:  # the pins hold for this run; the next one pins afresh
            logger.error("mcp_run_pins_unsaved", path=str(self.pin_file.path), error=str(exc))

    def _failed(self, message: Mapping[str, Any], exc: Exception, what: str) -> list[bytes]:
        """A failure inside the proxy: the message's request is answered, never left open."""
        logger.error(
            "mcp_run_internal_error", handling=what, error_type=type(exc).__name__, error=str(exc)
        )
        request_id = message.get("id")
        key = _id_key(request_id)
        if key is None or (what == _FROM_SERVER and "method" in message):
            return []  # nothing the client asked is owed an answer: dropped, and logged
        with self._lock:
            entry = self._pending.pop(key, None)
        text = "AIRLOCK_BLOCK: Airlock could not check this message, so it was refused"
        params = message.get("params")
        if message.get("method") == "tools/call" or (entry is not None and entry[0] == _CALL):
            named = params.get("name") if isinstance(params, Mapping) else None
            tool = named if isinstance(named, str) else entry[1] if entry else "<tool>"
            self._audit(tool[:MAX_TOOL_NAME], text, "proxy_error")
            return [_refused(request_id, text)]
        if what == _FROM_SERVER and entry is None:
            return []
        return [_error(request_id, _INTERNAL_ERROR, "airlock: could not check this message")]

    def _refuse_call(self, tool: str, text: str, rule_id: str, *, definite: bool = False) -> None:
        """A ``tools/call`` the proxy refused before the engine saw it: audited, and the
        connection's run halted when the policy's ``RunGuard`` says so, as the engine halts
        it for its own refusals. Never raises.

        The record says ``policy_indeterminate``, as 1.3.9 wrote it. A ``definite`` refusal
        (a tool the server never listed, or one for its UI only) decides the call, so the
        run is halted as a tool the policy does not allow would halt it
        (``policy_violation``): not under the default ``halt_on``, which names answers
        nobody could read, but still for one of ``irreversible_tools``. Arguments that
        cannot be read are undecided, and halt as such."""
        self._audit(tool, text, rule_id)
        self.engine.halt_on_refusal(
            tool,
            "policy_violation" if definite else "policy_indeterminate",
            session_id=self.session_id,
        )

    def _audit(
        self, tool: str, text: str, rule_id: str, *, block_reason: str = "policy_indeterminate"
    ) -> None:
        """A refusal the engine never decided: an unknown tool, unreadable arguments, a
        withheld result, a dropped tool. Never raises."""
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


@dataclass(frozen=True)
class TooLong:
    """A line over the size limit, read and dropped; ``head`` is its first bytes."""

    head: bytes


def _lines(stream: BinaryIO, limit: int) -> Any:
    """Each line of ``stream``; a line over ``limit`` bytes is read through, dropped and
    reported as a :class:`TooLong` holding its first bytes."""
    while True:
        line = stream.readline(limit + 1)
        if not line:
            return
        if len(line) > limit and not line.endswith(b"\n"):
            while True:
                rest = stream.readline(limit)
                if not rest or rest.endswith(b"\n"):
                    break
            yield TooLong(line[:65536])
            continue
        yield line


def pump(
    source: BinaryIO,
    handle: Callable[[bytes], tuple[list[bytes], list[bytes]]],
    to_server: Callable[[bytes], None],
    to_client: Callable[[bytes], None],
    *,
    limit: int = MAX_LINE_BYTES,
    too_long: Callable[[bytes], list[bytes]] | None = None,
) -> None:
    """Read ``source`` line by line until it ends, routing what ``handle`` returns.

    A line over ``limit`` goes to ``too_long`` (its first bytes in, the lines for the
    client out); without one, the client is told its own message was too long.
    """
    for line in _lines(source, limit):
        if isinstance(line, TooLong):
            logger.warning("mcp_run_line_too_long", limit=limit)
            forward: list[bytes] = []
            if too_long is not None:
                replies = too_long(line.head)
            else:
                forward, replies = _client_refusal(
                    line.head, f"airlock: a message over {limit} bytes"
                )
            for out in forward:
                to_server(out)
            for out in replies:
                to_client(out)
            continue
        forward, reply = handle(line)
        for out in forward:
            to_server(out)
        for out in reply:
            to_client(out)


def _visibility(tool: Mapping[str, Any]) -> set[str]:
    """A listed tool's MCP Apps visibility (default ``{"model", "app"}``). A visibility the
    proxy cannot read (not a list of ``"model"`` / ``"app"``) is read as ``{"app"}``: the
    model's calls to it are refused rather than let through on a guess."""
    meta = tool.get("_meta")
    ui = meta.get("ui") if isinstance(meta, Mapping) else None
    if not isinstance(ui, Mapping) or "visibility" not in ui:
        return {"model", "app"}
    value = ui["visibility"]
    if (
        isinstance(value, list)
        and value
        and all(isinstance(v, str) and v in ("model", "app") for v in value)
    ):
        return set(value)
    return {"app"}


#: One CSP source the proxy can read whole: an https or wss origin or a bare host, an
#: optional leading ``*.`` and port, nothing else (no path, no ``;``, no space).
_CSP_SOURCE = re.compile(
    r"^(?:(?P<scheme>https|wss)://)?(?P<host>(?:\*\.)?[a-z0-9](?:[a-z0-9-]*[a-z0-9])?"
    r"(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)+)(?::\d{1,5})?$",
    re.I,
)


def _csp_problem(csp: Any, allowed: tuple[str, ...] | None) -> str | None:
    """Why a UI resource's declared CSP is refused, or None: a key the spec does not
    define, a source that is not one https or wss origin (a ``;`` or a space would add
    directives), or a wildcard over a whole top-level domain (``*.com``)."""
    from fnmatch import fnmatchcase

    if not isinstance(csp, Mapping):
        return "its _meta.ui.csp is not an object"
    unknown = sorted(str(k) for k in csp if k not in _CSP_KEYS)
    if unknown:
        return f"its CSP has keys this proxy does not check: {unknown}"
    for key in _CSP_KEYS:
        domains = csp.get(key, [])
        if not isinstance(domains, list) or not all(isinstance(d, str) for d in domains):
            return f"its CSP {key} is not a list of domains"
        for domain in domains:
            match = _CSP_SOURCE.match(domain)
            host = match.group("host").lower() if match else ""
            if not match or (host.startswith("*.") and host.count(".") < 2):
                return f"its CSP {key} allows {domain!r}, which is not one https or wss origin"
            if allowed is not None and not any(fnmatchcase(host, pattern) for pattern in allowed):
                return f"its CSP {key} allows {domain!r}, which is not on this proxy's UI domains"
    return None
