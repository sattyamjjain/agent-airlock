"""``airlock serve``: the decision engine over HTTP, on loopback or a Unix socket (0.14.0).

Routes: ``POST /v1/check`` (an ``airlock.check/v1`` body, an ``airlock.verdict/v1``
answer), ``POST /v1/hooks/<host>`` (a coding agent's own hook payload, answered in that
host's shape; ``hosts/``), ``GET /v1/healthz`` and ``GET /v1/contract`` (the wire schemas,
the version and the current policy digest).

Serve never reads a relative path from the directory it runs in (1.3.10): it reads one
under ``X-Airlock-Cwd``, the directory the client's tool opens it in, and refuses it when
the request names none. The header is sent once, as an absolute path with no surrounding
whitespace, control character or ``..`` segment, else 400. A hook payload's own ``cwd``
comes first.

Every request a client cannot trust the answer to gets a non-200 status, and a client
treats any non-200 as deny. In order:

- the peer: a Unix socket's peer must run as this user (``SO_PEERCRED`` on Linux,
  ``LOCAL_PEERCRED`` on macOS), and its directory must be the user's own and closed to
  others; a TCP bind is loopback unless ``allow_remote`` is set, never all interfaces
  without a token (``bind_address_guard``);
- the token: ``Authorization: Bearer`` on every TCP request but ``healthz`` (and on a
  socket when tokens are configured), compared in constant time; each token names the
  principal the verdict is decided for, so the identity is never read from the body;
- ``Host`` (DNS rebinding, ``McpOriginHostGuard``) and ``Origin``: a request with an
  Origin no one configured is refused, since only a browser sends one;
- the body: ``Content-Length`` required (411; a chunked body is refused), at most
  :data:`~agent_airlock.doors.wire.MAX_INPUT_BYTES` (413), ``application/json`` (415), read
  strictly (400); a socket that stalls for ``socket_timeout`` seconds is dropped;
- capacity: at most ``max_in_flight`` decisions at once, each given ``decision_seconds``
  (503 on either).
"""

from __future__ import annotations

import hmac
import ipaddress
import json
import os
import re
import secrets
import socket
import socketserver
import stat
import struct
import threading
from collections.abc import Callable, Mapping
from concurrent.futures import Future, ThreadPoolExecutor
from concurrent.futures import TimeoutError as FutureTimeout
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from .._base_dir import reading_under, trimmed, usable_directory
from .._log import structlog
from ..exceptions import AirlockError
from ..mcp_spec.bind_address_guard import BindAddressGuardConfig, validate_bind_address
from ..mcp_spec.mcp_origin_host_guard import McpOriginHostGuard
from .engine import DecisionEngine, DoorPolicyError
from .schema import schema_texts
from .wire import MAX_INPUT_BYTES, DoorInputError, read_json

__all__ = [
    "MIN_TOKEN_LENGTH",
    "DoorServer",
    "HookHandler",
    "ServeError",
    "ServeOptions",
    "load_tokens",
]

logger = structlog.get_logger("agent-airlock.doors.server")

MIN_TOKEN_LENGTH = 32

#: What ``_body`` returns when it has already answered the request with an error.
_ANSWERED = object()

#: A host adapter's handler: (engine, parsed payload, principal, X-Airlock-Cwd) to (status,
#: body).
HookHandler = Callable[
    [DecisionEngine, Any, "str | None", "str | None"], "tuple[int, dict[str, Any]]"
]


#: What an echoed X-Request-ID may hold: a header value can carry no CR or LF.
_REQUEST_ID = re.compile(r"[A-Za-z0-9._:@/+=\-]{1,256}")


def _echoable_request_id(value: str | None) -> str | None:
    """The request id to echo, rebuilt from a character set a header line cannot be split
    with; None when the value holds anything else."""
    if value is None or _REQUEST_ID.fullmatch(value) is None:
        return None
    # Each character is looked up in a table of constants, so the header holds only them.
    return "".join(_REQUEST_ID_CHARS[ch] for ch in value)


_REQUEST_ID_CHARS: dict[str, str] = {
    ch: ch for ch in "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._:@/+=-"
}


class ServeError(AirlockError):
    """``airlock serve`` will not start as configured; the message says why."""


@dataclass(frozen=True)
class ServeOptions:
    """How a :class:`DoorServer` listens and what it admits.

    Attributes:
        host: TCP address (ignored with ``socket_path``).
        port: TCP port; 0 picks a free one.
        socket_path: Listen on this Unix socket instead of TCP.
        tokens: Token to principal (None: the engine's ``agent_id``). Required for TCP.
        allow_remote: Bind a non-loopback address (tokens are still required).
        allowed_hosts: Extra ``Host`` values to accept besides the bind address.
        allowed_origins: ``Origin`` values to accept; none by default.
        max_in_flight: Decisions running at once before 503.
        decision_seconds: Time a decision gets before 503.
        socket_timeout: Seconds a connection may stall while sending its request.
    """

    host: str = "127.0.0.1"
    port: int = 8765
    socket_path: Path | None = None
    tokens: Mapping[str, str | None] = field(default_factory=dict)
    allow_remote: bool = False
    allowed_hosts: tuple[str, ...] = ()
    allowed_origins: tuple[str, ...] = ()
    max_in_flight: int = 32
    decision_seconds: float = 5.0
    socket_timeout: float = 5.0


def _owned_closed(info: os.stat_result) -> bool:
    return info.st_uid == os.getuid() and not info.st_mode & 0o077


def _secret_file_ok(info: os.stat_result) -> bool:
    """A token file is yours and closed to everyone else, or root's (a container or
    orchestrator secret, often mode 0444 or 0644) and writable by no one else."""
    if info.st_uid == os.getuid():
        return not info.st_mode & 0o077
    return info.st_uid == 0 and not info.st_mode & 0o022


def load_tokens(path: Path, *, create: bool = False) -> dict[str, str | None]:
    """Read a token file: one ``TOKEN [PRINCIPAL]`` per line (``#`` starts a comment).

    With ``create`` a missing file is created owner-only with one new token. The file must
    not be a symlink, and must be this user's and closed to group and others, or root's and
    writable by no one else (a container secret); a token shorter than
    :data:`MIN_TOKEN_LENGTH` is refused.

    Raises:
        ServeError: The file is missing (without ``create``), unsafe or unreadable.
    """
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    if create and not path.exists():
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        try:
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | flags, 0o600)
        except FileExistsError:
            pass
        else:
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                handle.write(secrets.token_urlsafe(32) + "\n")
            logger.info("serve_token_created", path=str(path))
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        raise ServeError(f"{path}: cannot open the token file ({exc.strerror})") from exc
    with os.fdopen(fd, "r", encoding="utf-8") as handle:
        if not _secret_file_ok(os.fstat(handle.fileno())):
            raise ServeError(
                f"{path}: the token file must be yours with mode 0600, or root's and "
                "writable by no one else"
            )
        lines = handle.read().splitlines()
    tokens: dict[str, str | None] = {}
    for number, line in enumerate(lines, 1):
        words = line.split("#", 1)[0].split()
        if not words:
            continue
        if len(words) > 2 or len(words[0]) < MIN_TOKEN_LENGTH:
            raise ServeError(
                f"{path}:{number}: expected TOKEN [PRINCIPAL] with a token of at least "
                f"{MIN_TOKEN_LENGTH} characters"
            )
        tokens[words[0]] = words[1] if len(words) == 2 else None
    if not tokens:
        raise ServeError(f"{path}: the token file holds no token")
    return tokens


def _is_loopback(host: str) -> bool:
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host.strip("[]")).is_loopback
    except ValueError:
        return False


def _prepare_socket_path(path: Path) -> None:
    """Make ``path``'s directory owner-only and clear a stale socket, refusing anything
    another user could have placed."""
    parent = path.parent
    if not parent.exists():
        parent.mkdir(parents=True, mode=0o700)
    info = parent.lstat()
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
        raise ServeError(f"{parent}: the socket's directory must be a real directory")
    if not _owned_closed(info):
        raise ServeError(f"{parent}: the socket's directory must be yours and mode 0700")
    try:
        existing = path.lstat()
    except FileNotFoundError:
        return
    if not stat.S_ISSOCK(existing.st_mode) or existing.st_uid != os.getuid():
        raise ServeError(f"{path}: exists and is not a socket of yours")
    path.unlink()


def _peer_uid(connection: socket.socket) -> int | None:
    """The uid of a Unix socket's peer, or None where the platform cannot say."""
    if hasattr(socket, "SO_PEERCRED"):
        raw = connection.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
        return int(struct.unpack("3i", raw)[1])
    if hasattr(socket, "LOCAL_PEERCRED"):
        # struct xucred: u_int cr_version; uid_t cr_uid; short cr_ngroups; gid_t[16]
        raw = connection.getsockopt(0, socket.LOCAL_PEERCRED, 76)
        return int(struct.unpack_from("=II", raw)[1])
    return None


class _TCPServer(ThreadingHTTPServer):
    daemon_threads = True
    block_on_close = False


class _UnixServer(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    daemon_threads = True
    block_on_close = False

    def server_bind(self) -> None:
        previous = os.umask(0o177)
        try:
            super().server_bind()
        finally:
            os.umask(previous)

    def verify_request(self, request: Any, client_address: Any) -> bool:  # noqa: ARG002 - socketserver's signature; only the peer's uid counts
        try:
            uid = _peer_uid(request)
        except OSError:
            logger.warning("serve_peer_unreadable")
            return False  # a peer whose identity cannot be read is not served
        if uid is not None and uid != os.getuid():
            logger.warning("serve_peer_refused", peer_uid=uid)
            return False
        return True


class DoorServer:
    """Serves a :class:`DecisionEngine` (``airlock serve``).

    Args:
        engine: The engine every route decides with.
        options: Where it listens and what it admits.
        hooks: Host name to the handler of ``POST /v1/hooks/<host>``.
        reload: Called on SIGHUP (``airlock serve`` passes ``PolicyFile.reload``).

    Raises:
        ServeError: TCP with no token, a public or remote bind not allowed, or an unsafe
            socket path.
    """

    def __init__(
        self,
        engine: DecisionEngine,
        options: ServeOptions,
        *,
        hooks: Mapping[str, HookHandler] | None = None,
        reload: Callable[[], bool] | None = None,
    ) -> None:
        self.engine = engine
        self.options = options
        self.hooks = dict(hooks or {})
        self.reload = reload
        self._slots = threading.BoundedSemaphore(options.max_in_flight)
        self._standards: DecisionEngine | None = None
        self._standards_lock = threading.Lock()
        self._pool = ThreadPoolExecutor(
            max_workers=options.max_in_flight, thread_name_prefix="airlock-door"
        )
        self._origins = frozenset(origin.rstrip("/").lower() for origin in options.allowed_origins)
        self.server: socketserver.BaseServer = self._bind()

    # -- binding ------------------------------------------------------------------------

    def _bind(self) -> socketserver.BaseServer:
        handler = _handler_for(self)
        if self.options.socket_path is not None:
            path = Path(self.options.socket_path)
            _prepare_socket_path(path)
            server: socketserver.BaseServer = _UnixServer(str(path), handler)
            os.chmod(path, 0o600)
            self._host_guard = None
            return server
        host = self.options.host
        if not self.options.tokens:
            raise ServeError("a TCP listener needs a token file (--token-file)")
        try:
            validate_bind_address(
                host,
                BindAddressGuardConfig(allow_public_bind=self.options.allow_remote),
            )
        except AirlockError as exc:
            raise ServeError(f"{host}: {exc}; pass --allow-remote to bind it") from exc
        if not _is_loopback(host) and not self.options.allow_remote:
            raise ServeError(f"{host} is not a loopback address; pass --allow-remote to bind it")
        server = _TCPServer((host, self.options.port), handler)
        port = server.server_address[1]
        hosts = {f"{name}:{port}" for name in ("127.0.0.1", "localhost", "[::1]")}
        hosts.add(f"{host}:{port}")
        hosts.update(self.options.allowed_hosts)
        # Origin is checked by the server itself (any unconfigured Origin is refused), so
        # the guard is given one reserved origin (RFC 2606) only to keep its "no allowed
        # origins" startup warning, which describes a different posture, out of the log.
        self._host_guard = McpOriginHostGuard(
            allowed_hosts=sorted(hosts), allowed_origins=["https://origin.invalid"]
        )
        return server

    @property
    def address(self) -> str:
        """Where the server listens: ``host:port`` or the socket path."""
        if self.options.socket_path is not None:
            return str(self.options.socket_path)
        address = self.server.server_address
        if isinstance(address, tuple):
            return f"{address[0]}:{address[1]}"
        return str(address)

    # -- running ------------------------------------------------------------------------

    def serve_forever(self) -> None:
        """Serve until :meth:`shutdown`."""
        logger.info("serve_listening", address=self.address)
        self.server.serve_forever()

    def shutdown(self) -> None:
        """Stop serving and release the listener."""
        self.server.shutdown()
        self.server.server_close()
        self._pool.shutdown(wait=False, cancel_futures=True)
        if self.options.socket_path is not None:
            Path(self.options.socket_path).unlink(missing_ok=True)

    # -- request checks -----------------------------------------------------------------

    def principal_for(self, header: str | None) -> tuple[bool, str | None]:
        """Whether an ``Authorization`` header carries a known token, and its principal."""
        if not self.options.tokens:
            return self.options.socket_path is not None, None
        if not header or not header.startswith("Bearer "):
            return False, None
        offered = header[len("Bearer ") :].strip().encode("utf-8")
        found: tuple[bool, str | None] = (False, None)
        for token, principal in self.options.tokens.items():
            # Every token is compared, so the time taken does not say which one matched.
            if hmac.compare_digest(offered, token.encode("utf-8")):
                found = (True, principal)
        return found

    def origin_problem(self, origins: list[str], hosts: list[str]) -> str | None:
        """Why the request's ``Host`` or ``Origin`` headers (every value sent) are refused,
        or None. A header sent twice is refused: which copy would a proxy act on?"""
        if len(origins) > 1 or len(hosts) > 1:
            return "the request repeats its Host or Origin header"
        if origins and origins[0].rstrip("/").lower() not in self._origins:
            return "the request's Origin is not allowed"
        if self._host_guard is not None:
            decision = self._host_guard.check_headers({"Host": hosts[0] if hosts else None})
            if not decision.allowed:
                return "the request's Host is not allowed"
        return None

    def decide(self, work: Callable[[], tuple[int, dict[str, Any]]]) -> tuple[int, dict[str, Any]]:
        """Run ``work`` inside the capacity and deadline limits."""
        if not self._slots.acquire(blocking=False):
            return 503, {"error": "too many decisions in flight"}
        try:
            future: Future[tuple[int, dict[str, Any]]] = self._pool.submit(work)
        except RuntimeError:
            self._slots.release()
            return 503, {"error": "the server is shutting down"}
        future.add_done_callback(lambda _: self._slots.release())
        try:
            return future.result(timeout=self.options.decision_seconds)
        except FutureTimeout:
            logger.error("serve_decision_deadline", seconds=self.options.decision_seconds)
            return 503, {"error": "the decision took too long"}
        except Exception as exc:  # noqa: BLE001 - any failure is a refusal, never a 200
            logger.error("serve_decision_failed", error_type=type(exc).__name__)
            return 500, {"error": "the decision failed"}

    @property
    def standards_engine(self) -> DecisionEngine:
        """The engine the AuthZEN and ACS routes use: it refuses an escalation with no
        approver, since neither protocol can ask a person (``doors/standards.py``)."""
        with self._standards_lock:
            if self._standards is None:
                self._standards = self.engine.without_deferral()
            return self._standards

    def check_body(
        self, document: Any, principal: str | None, cwd: str | None = None
    ) -> tuple[int, dict[str, Any]]:
        """The answer to ``POST /v1/check``. A relative path in it is read under ``cwd``
        (``X-Airlock-Cwd``) and refused with none (1.3.10): the client opens it there,
        never in the directory serve runs in."""
        from pydantic import ValidationError

        try:
            with reading_under(cwd or ""):
                verdict = self.engine.check(document, principal=principal)
        except ValidationError as exc:
            return 400, {"error": f"not an airlock.check/v1 request: {exc.errors()[0]['msg']}"}
        return 200, json.loads(verdict.to_json())

    def contract(self) -> dict[str, Any]:
        """The answer to ``GET /v1/contract``. ``not_applied`` names the settings the policy
        sets that this door starts under but does not apply (``capability_policy``), so an
        operator can see them.

        Raises:
            DoorPolicyError: Every call is refused (the policy sets what every door refuses);
                the route answers 503 with the reason, so a self-test fails.
        """
        from .. import __version__

        return {
            "version": __version__,
            "policy_digest": self.engine.policy_digest(),
            "not_applied": list(self.engine.not_applied()),
            "schemas": {name: json.loads(text) for name, text in schema_texts().items()},
            "hosts": sorted(self.hooks),
        }


#: A route's work: (parsed body, principal, X-Airlock-Cwd) to (status, body).
_Route = Callable[[Any, str | None, str | None], tuple[int, dict[str, Any]]]


_NOT_UTF8 = "X-Airlock-Cwd must be UTF-8"


def _cwd_header_values(values: list[str]) -> list[str] | None:
    """The ``X-Airlock-Cwd`` values as their bytes say, read as UTF-8 (1.3.10), or None for
    one that is not UTF-8. ``http.server`` decodes a header's bytes as Latin-1, which names
    no directory a client with a non-ASCII path meant (``/home/jörg`` sent as UTF-8)."""
    try:
        return [value.encode("latin-1").decode("utf-8") for value in values]
    except UnicodeError:
        return None


def _cwd_header_problem(values: list[str]) -> str | None:
    """Why the ``X-Airlock-Cwd`` values a request carries name no directory, else None
    (1.3.10): a repeated header, or one that is not an absolute path, or holds surrounding
    whitespace, a control character or a ``..`` segment, any of which would leave the
    call's relative paths with no directory to be read under."""
    if len(values) > 1:
        return "X-Airlock-Cwd must be sent once"
    if values and (trimmed(values[0]) != values[0] or usable_directory(values[0]) != values[0]):
        return (
            "X-Airlock-Cwd must be an absolute path with no surrounding whitespace, "
            "control character or '..' segment"
        )
    return None


def _read_under(
    cwd: str | None, work: Callable[[], tuple[int, dict[str, Any]]]
) -> tuple[int, dict[str, Any]]:
    """``work``, its calls' relative paths read under ``cwd`` (1.3.10), or refused with
    none; it runs on a decision thread, which the base directory must be set on."""
    with reading_under(cwd or ""):
        return work()


def _handler_for(door: DoorServer) -> type[BaseHTTPRequestHandler]:
    class Handler(BaseHTTPRequestHandler):
        server_version = "airlock-serve"
        sys_version = ""
        protocol_version = "HTTP/1.1"
        timeout = door.options.socket_timeout

        def address_string(self) -> str:
            address = self.client_address
            return str(address[0]) if isinstance(address, tuple) and address else "unix"

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002 - base signature
            logger.debug("serve_request", line=format % args)

        def _send(self, status: int, body: Mapping[str, Any]) -> None:
            data = (json.dumps(body, sort_keys=True) + "\n").encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            echoed = _echoable_request_id(
                self.headers.get("X-Request-ID") if self.headers else None
            )
            if echoed is not None:
                self.send_header("X-Request-ID", echoed)  # AuthZEN echoes it
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("Connection", "close")
            if status == 401:
                self.send_header("WWW-Authenticate", 'Bearer realm="airlock"')
            self.end_headers()
            self.wfile.write(data)
            self.close_connection = True

        def _origin_problem(self) -> str | None:
            return door.origin_problem(
                self.headers.get_all("Origin") or [], self.headers.get_all("Host") or []
            )

        def _admitted(self) -> tuple[bool, str | None]:
            problem = self._origin_problem()
            if problem is not None:
                self._send(403, {"error": problem})
                return False, None
            known, principal = door.principal_for(self.headers.get("Authorization"))
            if not known:
                self._send(401, {"error": "a valid bearer token is required"})
                return False, None
            return True, principal

        def _body(self) -> Any:
            if self.headers.get("Transfer-Encoding") is not None:
                self._send(411, {"error": "send the body with Content-Length, not chunked"})
                return _ANSWERED
            length = self.headers.get("Content-Length")
            if length is None or not (length.isascii() and length.isdigit()):
                self._send(411, {"error": "Content-Length is required"})
                return _ANSWERED
            if int(length) > MAX_INPUT_BYTES:
                self._send(413, {"error": f"the body is over {MAX_INPUT_BYTES} bytes"})
                return _ANSWERED
            kind = (self.headers.get("Content-Type") or "").split(";", 1)[0].strip().lower()
            if kind != "application/json":
                self._send(415, {"error": "the body must be application/json"})
                return _ANSWERED
            try:
                return read_json(self.rfile.read(int(length)))
            except DoorInputError as exc:
                self._send(400, {"error": str(exc)})
                return _ANSWERED

        def do_GET(self) -> None:  # noqa: N802 - http.server's naming
            if self.path == "/v1/healthz":
                problem = self._origin_problem()
                if problem is not None:
                    self._send(403, {"error": problem})
                else:
                    self._send(200, {"status": "ok"})
                return
            if self.path not in ("/v1/contract", "/.well-known/authzen-configuration"):
                self._send(404, {"error": "not found"})
                return
            admitted, _ = self._admitted()
            if not admitted:
                return
            if self.path == "/v1/contract":
                try:
                    contract = door.contract()
                except DoorPolicyError as exc:
                    # Not ready while every call is refused: a self-test fails with why.
                    self._send(503, {"error": f"every call is refused: {exc}"})
                    return
                except Exception as exc:  # noqa: BLE001 - a policy that cannot be read
                    logger.error("serve_contract_failed", error_type=type(exc).__name__)
                    self._send(503, {"error": "the policy cannot be read"})
                    return
                self._send(200, contract)
                return
            from .standards import authzen_metadata

            host = self.headers.get("Host") or "localhost"
            self._send(200, authzen_metadata(f"http://{host}"))

        def do_POST(self) -> None:  # noqa: N802 - http.server's naming
            route = self._route()
            if route is None:
                self._send(404, {"error": "not found"})
                return
            admitted, principal = self._admitted()
            if not admitted:
                return
            document = self._body()
            if document is _ANSWERED:
                return
            status, body = door.decide(lambda: route(document, principal))
            self._send(status, body)

        def _route(self) -> Callable[[Any, str | None], tuple[int, dict[str, Any]]] | None:
            route = self._known_route()
            if route is None:
                return None
            # The directory the client opens the call's relative paths in: a hook route
            # reads it when the payload names none (airlock-hook --cwd; an MCP gateway
            # sends no working directory), and since 1.3.10 /v1/check and the standards
            # routes read it too. Serve never reads a relative path from its own directory:
            # with no header one is refused.
            sent = (self.headers.get_all("X-Airlock-Cwd") if self.headers else None) or []
            values = _cwd_header_values([str(value) for value in sent])
            problem = _cwd_header_problem(values) if values is not None else _NOT_UTF8
            if problem is not None or values is None:
                return lambda _document, _principal: (400, {"error": problem})
            cwd = values[0] if values else None
            return lambda document, principal: route(document, principal, cwd)

        def _known_route(self) -> _Route | None:
            if self.path == "/v1/check":
                return door.check_body
            standard = self._standard_route()
            if standard is not None:
                return lambda document, principal, cwd: _read_under(
                    cwd, lambda: standard(document, principal)
                )
            hook = door.hooks.get(self.path[10:]) if self.path.startswith("/v1/hooks/") else None
            if hook is None:
                return None
            return lambda document, principal, cwd: hook(door.engine, document, principal, cwd)

        def _standard_route(self) -> Callable[[Any, str | None], tuple[int, dict[str, Any]]] | None:
            from .standards import acs_guardian, authzen_evaluation, authzen_evaluations

            if self.path == "/access/v1/evaluation":
                return lambda doc, who: authzen_evaluation(door.standards_engine, doc, who)
            if self.path == "/access/v1/evaluations":
                return lambda doc, who: authzen_evaluations(door.standards_engine, doc, who)
            if self.path == "/v1/acs":
                seconds = door.options.decision_seconds
                return lambda doc, who: acs_guardian(
                    door.standards_engine, doc, who, decision_seconds=seconds
                )
            return None

        def _refuse_method(self) -> None:
            self._send(405, {"error": "method not allowed"})

        do_PUT = do_DELETE = do_PATCH = do_OPTIONS = do_HEAD = _refuse_method  # noqa: N815 - http.server dispatches on these method names

    return Handler


def install_signals(door: DoorServer) -> None:
    """SIGHUP reloads the policy (in a thread: the handler must not take the policy's lock
    on the thread it interrupted); SIGTERM stops serving as Ctrl-C does, so a container
    stop closes the listener and removes the socket."""
    import signal

    def on_term(_signum: int, _frame: Any) -> None:
        raise KeyboardInterrupt

    if hasattr(signal, "SIGTERM"):
        signal.signal(signal.SIGTERM, on_term)
    if door.reload is None or not hasattr(signal, "SIGHUP"):
        return
    reload = door.reload

    def on_hup(_signum: int, _frame: Any) -> None:
        threading.Thread(target=reload, name="airlock-reload", daemon=True).start()

    signal.signal(signal.SIGHUP, on_hup)
