"""Local HTTP server for ``airlock graph serve``.

Stdlib-only (``http.server``) so the feature ships with no new runtime dependency. Routes:

* ``GET /``             the vanilla HTML/JS/CSS bundle
* ``GET /api/snapshot`` the graph snapshot as JSON
* ``GET /api/stream``   a WebSocket that pushes the snapshot again each time the audit log
  changes (0.18.0); the page falls back to polling ``/api/snapshot`` without it
* ``GET /api/healthz``  liveness probe

Every request is checked before it is answered (0.18.0; until then there was no check):

- ``Host`` must name this server (its bind address, ``127.0.0.1``, ``localhost`` or
  ``[::1]`` with its port, or an ``allowed_hosts`` entry), so a page whose name was rebound
  to the loopback address (DNS rebinding) is refused, as ``McpOriginHostGuard`` decides it;
- ``Origin``, when sent, must be this server's own origin or an ``allowed_origins`` entry,
  and the WebSocket upgrade must carry one (a browser always sends it): a page on another
  site cannot read the graph (``WebSocketOriginGuard``, the CVE-2026-44211 check). A header
  sent twice is refused;
- the bind is loopback unless ``allow_remote`` is set, and never every interface: the
  server has no authentication (``bind_address_guard``, the CVE-2026-23744 shape).

The audit event source is a JSON-Lines file or an in-memory list. The static bundle is
served from the ``web/`` directory under this package.
"""

from __future__ import annotations

import contextlib
import ipaddress
import json
import os
import select
import socket
import threading
import time
from collections.abc import Iterable, Mapping
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from .._log import structlog
from ..exceptions import AirlockError
from ..mcp_spec.bind_address_guard import BindAddressGuardConfig, validate_bind_address
from ..mcp_spec.mcp_origin_host_guard import McpOriginHostGuard
from ..mcp_spec.ws_origin_guard import WebSocketOriginGuard
from . import websocket as ws
from .builder import GraphSnapshot, build_snapshot

logger = structlog.get_logger("agent-airlock.graph.server")

WEB_ROOT: Path = Path(__file__).resolve().parent / "web"

#: Seconds a client may take to send a request or a frame before it is dropped.
SOCKET_TIMEOUT = 10.0

_STATIC: dict[str, tuple[str, str]] = {
    "/": ("index.html", "text/html; charset=utf-8"),
    "/index.html": ("index.html", "text/html; charset=utf-8"),
    "/graph.js": ("graph.js", "application/javascript"),
    "/style.css": ("style.css", "text/css"),
}


class GraphServeError(AirlockError):
    """``airlock graph serve`` refused its settings (a bind it will not make)."""


class _SnapshotSource:
    """Read-only view onto the audit event stream, with the last snapshot cached."""

    def __init__(
        self,
        *,
        jsonl_path: Path | None = None,
        in_memory: list[dict[str, Any]] | None = None,
    ) -> None:
        if (jsonl_path is None) == (in_memory is None):
            raise ValueError("exactly one of jsonl_path / in_memory must be provided")
        self._jsonl_path = jsonl_path
        self._in_memory = in_memory
        self._lock = threading.Lock()
        self._cached: tuple[object, dict[str, Any]] | None = None

    def events(self) -> Iterable[dict[str, Any]]:
        if self._in_memory is not None:
            yield from list(self._in_memory)
            return
        path = self._jsonl_path
        if path is None or not path.exists():
            return
        skipped = 0
        with path.open("r", encoding="utf-8", errors="replace") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    event = json.loads(line)
                except json.JSONDecodeError:
                    skipped += 1
                    continue
                if isinstance(event, dict):
                    yield event
                else:
                    skipped += 1
        if skipped:
            # 0.18.0 review: unreadable lines were dropped with no trace; the graph is a
            # view, so they are still left out, but the count is logged.
            logger.warning("graph_audit_lines_skipped", path=str(path), skipped=skipped)

    def signature(self) -> object:
        """What changes when the events may have: the list's length, or the file's identity,
        size and modification time (None while the file is missing)."""
        if self._in_memory is not None:
            return ("memory", len(self._in_memory))
        assert self._jsonl_path is not None  # nosec B101 - set whenever in_memory is None
        try:
            info = os.stat(self._jsonl_path)
        except OSError:
            return None
        return (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns)

    def snapshot(self) -> tuple[object, dict[str, Any]]:
        """The current snapshot and the signature it was built at, rebuilt only on a change."""
        signature = self.signature()
        with self._lock:
            if self._cached is not None and self._cached[0] == signature:
                return self._cached
            built = (signature, build_snapshot(self.events()).to_dict())
            self._cached = built
            return built


def _is_loopback(host: str) -> bool:
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host.strip("[]")).is_loopback
    except ValueError:
        return False


def _authority(host: str, port: int) -> str:
    bare = host.strip("[]")
    return f"[{bare}]:{port}" if ":" in bare else f"{bare}:{port}"


class GraphServer(ThreadingHTTPServer):
    """The graph's HTTP server: the request checks, the source and the open streams."""

    daemon_threads = True

    def __init__(
        self,
        address: tuple[str, int],
        source: _SnapshotSource,
        *,
        allowed_hosts: Iterable[str] = (),
        allowed_origins: Iterable[str] = (),
        stream_poll_seconds: float = 0.5,
        ping_seconds: float = 25.0,
        max_streams: int = 8,
    ) -> None:
        self.source = source
        self.stream_poll_seconds = stream_poll_seconds
        self.ping_seconds = ping_seconds
        self.stopping = threading.Event()
        self.streams = threading.BoundedSemaphore(max_streams)
        if ":" in address[0].strip("[]"):
            self.address_family = socket.AF_INET6
        super().__init__((address[0].strip("[]"), address[1]), _Handler)
        port = int(self.server_address[1])
        names = {"127.0.0.1", "localhost", "[::1]", address[0]}
        hosts = {_authority(name, port) for name in names} | set(allowed_hosts)
        origins = {f"http://{host}" for host in hosts} | set(allowed_origins)
        # Host is judged here; Origin by the two checks below. The host guard is given one
        # reserved origin (RFC 2606) only to keep its "no allowed origins" startup warning,
        # which describes another posture, out of the log (as doors/server.py does).
        self.host_guard = McpOriginHostGuard(
            allowed_hosts=sorted(hosts), allowed_origins=["https://origin.invalid"]
        )
        self.origin_guard = WebSocketOriginGuard(allowed_origins=sorted(origins))
        self.allowed_origins = frozenset(origin.rstrip("/").lower() for origin in origins)

    def shutdown(self) -> None:
        """Stop serving; open streams send a "going away" close and end."""
        self.stopping.set()
        super().shutdown()

    def server_close(self) -> None:
        self.stopping.set()
        super().server_close()

    def request_problem(self, hosts: list[str], origins: list[str], *, upgrade: bool) -> str | None:
        """Why a request's ``Host`` and ``Origin`` headers (every value sent) are refused."""
        if len(hosts) != 1 or len(origins) > 1:
            return "the request must carry one Host header and at most one Origin header"
        if not self.host_guard.check_headers({"Host": hosts[0]}).allowed:
            return "the request's Host is not this server"
        if upgrade:
            if not self.origin_guard.check_upgrade(origins[0] if origins else None).allowed:
                return "the upgrade's Origin is not this server"
        elif origins and origins[0].strip().rstrip("/").lower() not in self.allowed_origins:
            return "the request's Origin is not this server"
        return None


class _Handler(BaseHTTPRequestHandler):
    server: GraphServer
    server_version = "airlock-graph"
    sys_version = ""
    protocol_version = "HTTP/1.1"
    timeout = SOCKET_TIMEOUT
    # Unbuffered, so nothing a client sends after its handshake waits in a read buffer
    # where select() on the socket cannot see it.
    rbufsize = 0

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002 - base signature
        logger.debug("graph_request", line=format % args)

    def do_GET(self) -> None:  # noqa: N802 - http.server's naming
        path = self.path.split("?", 1)[0]
        upgrade = path == "/api/stream"
        problem = self.server.request_problem(
            self.headers.get_all("Host") or [],
            self.headers.get_all("Origin") or [],
            upgrade=upgrade,
        )
        if problem is not None:
            logger.warning("graph_request_refused", path=path, reason=problem)
            self._json(403, {"error": problem})
            return
        if path == "/api/healthz":
            self._json(200, {"status": "ok"})
        elif path == "/api/snapshot":
            self._json(200, self.server.source.snapshot()[1])
        elif upgrade:
            self._upgrade()
        elif path in _STATIC:
            name, content_type = _STATIC[path]
            self._file(WEB_ROOT / name, content_type)
        else:
            self._json(404, {"error": "not found"})

    def _refuse_method(self) -> None:
        self._json(405, {"error": "method not allowed"})

    do_POST = do_PUT = do_DELETE = do_PATCH = do_OPTIONS = do_HEAD = _refuse_method  # noqa: N815 - http.server dispatches on these method names

    # -- plain responses -----------------------------------------------------------------

    def _send(self, status: int, body: bytes, content_type: str, **headers: str) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Connection", "close")
        for name, value in headers.items():
            self.send_header(name.replace("_", "-"), value)
        self.end_headers()
        self.wfile.write(body)
        self.close_connection = True

    def _json(self, status: int, payload: Mapping[str, Any], **headers: str) -> None:
        body = json.dumps(payload).encode("utf-8")
        self._send(status, body, "application/json", **headers)

    def _file(self, path: Path, content_type: str) -> None:
        try:
            body = path.read_bytes()
        except OSError:
            self._json(404, {"error": "not found"})
            return
        self._send(200, body, content_type)

    # -- the stream ----------------------------------------------------------------------

    def _upgrade(self) -> None:
        """Answer the WebSocket handshake (RFC 6455 4.2.1, 4.2.2), then stream."""
        upgrade = (self.headers.get("Upgrade") or "").strip().lower()
        connection = {t.strip().lower() for t in (self.headers.get("Connection") or "").split(",")}
        key = self.headers.get("Sec-WebSocket-Key")
        if upgrade != "websocket" or "upgrade" not in connection:
            self._json(400, {"error": "a WebSocket upgrade is required"})
            return
        if self.headers.get_all("Sec-WebSocket-Version") != [ws.WEBSOCKET_VERSION]:
            self._json(
                426, {"error": "WebSocket version 13 is required"}, Sec_WebSocket_Version="13"
            )
            return
        if len(self.headers.get_all("Sec-WebSocket-Key") or []) != 1 or not ws.key_is_valid(key):
            self._json(400, {"error": "Sec-WebSocket-Key must be 16 bytes of base64"})
            return
        if not self.server.streams.acquire(blocking=False):
            self._json(503, {"error": "too many open streams"})
            return
        try:
            self.send_response(101)
            self.send_header("Upgrade", "websocket")
            self.send_header("Connection", "Upgrade")
            self.send_header("Sec-WebSocket-Accept", ws.accept_key(str(key).strip()))
            self.end_headers()
            self.wfile.flush()
            self.close_connection = True
            logger.info("graph_stream_opened", client=self.client_address[0])
            self._stream()
        finally:
            self.server.streams.release()

    def _frame(self, opcode: int, payload: bytes) -> None:
        self.connection.sendall(ws.encode_frame(opcode, payload))

    def _close(self, code: int, reason: str = "") -> None:
        with contextlib.suppress(OSError):  # the client may already be gone
            self._frame(ws.OP_CLOSE, ws.close_payload(code, reason))

    def _stream(self) -> None:
        """Push the snapshot now and after every change of the source, until either side
        closes, the client breaks the protocol or the server stops."""
        server = self.server
        sock = self.connection
        last_sent: Any = None
        next_ping = time.monotonic() + server.ping_seconds
        try:
            while not server.stopping.is_set():
                _, snapshot = server.source.snapshot()
                content = {key: snapshot[key] for key in ("nodes", "edges")}
                if content != last_sent:
                    self._frame(ws.OP_TEXT, json.dumps(snapshot).encode("utf-8"))
                    last_sent = content
                if time.monotonic() >= next_ping:
                    self._frame(ws.OP_PING, b"")
                    next_ping = time.monotonic() + server.ping_seconds
                readable, _, _ = select.select([sock], [], [], server.stream_poll_seconds)
                if readable and not self._answer(ws.read_frame(sock)):
                    return
            self._close(ws.CLOSE_GOING_AWAY, "server stopping")
        except ws.FrameError as refused:
            logger.warning("graph_stream_refused_frame", reason=refused.reason, code=refused.code)
            self._close(refused.code, refused.reason)
        except (OSError, ValueError) as exc:  # the client went away, stalled or broke a frame
            logger.debug("graph_stream_ended", error_type=type(exc).__name__)

    def _answer(self, frame: ws.Frame) -> bool:
        """Answer one control frame; False when the stream is over."""
        if frame.opcode == ws.OP_CLOSE:
            self._close(ws.CLOSE_NORMAL)
            return False
        if frame.opcode == ws.OP_PING:
            self._frame(ws.OP_PONG, frame.payload)
        return True


def build_snapshot_for_path(jsonl_path: Path) -> GraphSnapshot:
    """Helper used by ``airlock graph dump``."""
    src = _SnapshotSource(jsonl_path=jsonl_path)
    return build_snapshot(src.events())


def _check_bind(host: str, allow_remote: bool) -> None:
    """Refuse every-interface binds always, and other non-loopback ones without
    ``allow_remote``: the graph has no authentication."""
    try:
        validate_bind_address(
            host, BindAddressGuardConfig(allow_public_bind=allow_remote, auth_required=False)
        )
    except AirlockError as exc:
        raise GraphServeError(
            f"{host}: binds every interface, and the graph has no authentication; bind a "
            "loopback address, or one interface's address with --allow-remote"
        ) from exc
    if not host.strip().strip("[]").strip():
        raise GraphServeError("an empty bind address binds every interface; name one")
    if not allow_remote and not _is_loopback(host):
        raise GraphServeError(f"{host} is not a loopback address; pass --allow-remote to bind it")


def serve(
    *,
    jsonl_path: Path | None = None,
    in_memory: list[dict[str, Any]] | None = None,
    host: str = "127.0.0.1",
    port: int = 8765,
    allow_remote: bool = False,
    allowed_hosts: Iterable[str] = (),
    allowed_origins: Iterable[str] = (),
    stream_poll_seconds: float = 0.5,
    ping_seconds: float = 25.0,
    max_streams: int = 8,
) -> GraphServer:
    """Bind the graph server to ``host:port`` and return it, not yet serving.

    The caller runs ``server.serve_forever()`` (on a thread, or until Ctrl-C) and calls
    ``server.shutdown()`` from another thread to stop it.

    Args:
        jsonl_path: The JSON-Lines audit log to draw (or ``in_memory``).
        in_memory: A list of audit records to draw; appending to it updates the streams.
        host: Bind address; loopback unless ``allow_remote``.
        port: Bind port; ``0`` picks a free one.
        allow_remote: Bind one non-loopback interface's address. Every-interface addresses
            (``0.0.0.0``, ``::``) are refused whatever this says.
        allowed_hosts: ``Host`` values to accept besides this server's own
            (``name:port``), for a proxy in front of it.
        allowed_origins: ``Origin`` values to accept besides this server's own.
        stream_poll_seconds: How often an open stream checks the source for a change.
        ping_seconds: How often an idle stream pings its client, to notice one gone.
        max_streams: Streams open at once; one more is answered 503.

    Raises:
        GraphServeError: The bind address is refused.
    """
    _check_bind(host, allow_remote)
    source = _SnapshotSource(jsonl_path=jsonl_path, in_memory=in_memory)
    httpd = GraphServer(
        (host, port),
        source,
        allowed_hosts=allowed_hosts,
        allowed_origins=allowed_origins,
        stream_poll_seconds=stream_poll_seconds,
        ping_seconds=ping_seconds,
        max_streams=max_streams,
    )
    logger.info("graph_server_started", host=host, port=int(httpd.server_address[1]))
    return httpd


def serve_in_thread(
    *,
    jsonl_path: Path | None = None,
    in_memory: list[dict[str, Any]] | None = None,
    host: str = "127.0.0.1",
    port: int = 0,
    **options: Any,
) -> tuple[GraphServer, threading.Thread]:
    """Test helper: start the server on a daemon thread, return both."""
    httpd = serve(jsonl_path=jsonl_path, in_memory=in_memory, host=host, port=port, **options)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    return httpd, thread


__all__ = [
    "SOCKET_TIMEOUT",
    "WEB_ROOT",
    "GraphServeError",
    "GraphServer",
    "build_snapshot_for_path",
    "serve",
    "serve_in_thread",
]
