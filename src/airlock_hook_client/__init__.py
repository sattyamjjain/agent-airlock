"""``airlock-hook``: send a coding agent's hook payload to ``airlock serve`` (0.14.0).

Standard library only, so a host pays for a socket round trip on each tool call, not for
importing ``agent_airlock``. It reads the hook payload on stdin, posts it to
``/v1/hooks/<host>`` and replays the server's answer (exit status, stdout, stderr). On any
failure (no server, no token, a non-200 answer, a malformed one, a timeout) it prints the
host's own refusal and exits 2, which every supported host reads as a block.

The timeout bounds the whole exchange with the server (0.18.0): connecting, sending,
waiting and reading together, not each socket operation, so a server that answers a byte
at a time cannot keep the hook past it and past its host's own hook timeout.

Configuration: ``--serve`` or ``$AIRLOCK_SERVE_URL`` (``http://127.0.0.1:8765`` by default,
or ``unix:/path/to/socket``), ``--token-file`` or ``$AIRLOCK_SERVE_TOKEN_FILE`` (by default
the ``serve.token`` that ``airlock serve`` created in the state directory; optional on a
socket), ``--timeout`` or ``$AIRLOCK_HOOK_TIMEOUT`` (seconds, default 10).

``--self-test`` (0.18.0) decides no call: it asks the server for ``GET /v1/contract`` with
the token, within the timeout, and exits 0 with a line on stdout when the server answers
and serves ``/v1/hooks/<host>``, else exits 2 with the reason on stderr. A plugin runs it
once when it loads. It reads stdin first (unless stdin is a terminal) and answers with the
host's refusal when stdin holds a payload, so a hook command that runs it by mistake blocks
every call instead of allowing it.
"""

from __future__ import annotations

import argparse
import contextlib
import http.client
import json
import os
import socket
import sys
import threading
from collections.abc import Callable
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

__all__ = [
    "HOSTS",
    "MAX_BYTES",
    "MAX_TIMEOUT",
    "SelfTestMisuse",
    "forward",
    "main",
    "read_self_test_stdin",
    "read_token",
    "refusal",
    "resolve_timeout",
    "resolve_token",
    "self_test",
    "state_dir",
]

HOSTS = (
    "claude-code",
    "codex",
    "copilot",
    "cursor",
    "gemini",
    "docker-mcp",
    "amp",
    "augment",
    "devin",
    "droid",
    "kilo",
    "kiro",
    "opencode",
)
DEFAULT_URL = "http://127.0.0.1:8765"
MAX_BYTES = 1_048_576
MAX_TIMEOUT = 25.0


class HookClientError(Exception):
    """The decision could not be fetched; the message says why."""


class SelfTestMisuse(HookClientError):
    """``--self-test`` was run with a hook payload on stdin, as a hook command would be."""


def refusal(host: str, text: str) -> tuple[int, str, str]:
    """``host``'s answer refusing a call: exit status, stdout, stderr."""
    if host == "copilot":
        body = {"permissionDecision": "deny", "permissionDecisionReason": text}
        return 2, json.dumps(body), text
    if host == "cursor":
        return (
            2,
            json.dumps({"permission": "deny", "user_message": text, "agent_message": text}),
            text,
        )
    if host == "devin":
        # Devin denies on exit 2; its documentation names a JSON decision's reason, not
        # stderr, as what the agent is shown (agent_airlock.doors.hosts.devin).
        return 2, json.dumps({"decision": "block", "reason": text}), text
    if host == "docker-mcp":
        # The gateway returns any output as the call's result: an error result the model
        # reads, instead of running the tool (docker/mcp-gateway interceptors runExec).
        result = {"content": [{"type": "text", "text": text}], "isError": True}
        return 0, json.dumps(result), text
    return 2, "", text


def state_dir() -> Path:
    """The state directory ``airlock serve`` uses (``agent_airlock.doors.default_state_dir``)."""
    configured = os.environ.get("AIRLOCK_STATE_DIR")
    if configured:
        return Path(configured)
    xdg = os.environ.get("XDG_STATE_HOME")
    return (Path(xdg) if xdg else Path.home() / ".local" / "state") / "agent-airlock"


def read_token(path: Path) -> str:
    """The first token in a token file that is this user's and closed to others, or
    root's and writable by no one else (as ``airlock serve`` reads it)."""
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    except OSError as exc:
        raise HookClientError(f"cannot open the token file {path}") from exc
    with os.fdopen(fd, "r", encoding="utf-8") as handle:
        info = os.fstat(handle.fileno())
        mine = info.st_uid == os.getuid() and not info.st_mode & 0o077
        roots = info.st_uid == 0 and not info.st_mode & 0o022
        if not (mine or roots):
            raise HookClientError(f"the token file {path} must be yours and mode 0600")
        for line in handle.read().splitlines():
            words = line.split("#", 1)[0].split()
            if words:
                return words[0]
    raise HookClientError(f"the token file {path} holds no token")


class _UnixConnection(http.client.HTTPConnection):
    def __init__(self, path: str, timeout: float) -> None:
        super().__init__("localhost", timeout=timeout)
        self._path = path

    def connect(self) -> None:
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(self.timeout)
        sock.connect(self._path)
        self.sock = sock


def _connection(url: str, timeout: float) -> http.client.HTTPConnection:
    parts = urlsplit(url)
    if parts.scheme == "unix":
        return _UnixConnection(parts.path, timeout)
    if parts.scheme == "http" and parts.hostname:
        return http.client.HTTPConnection(parts.hostname, parts.port or 8765, timeout=timeout)
    if parts.scheme == "https" and parts.hostname:
        return http.client.HTTPSConnection(parts.hostname, parts.port or 443, timeout=timeout)
    raise HookClientError(f"the serve URL {url!r} is not http://, https:// or unix:")


def _abort(connection: http.client.HTTPConnection) -> None:
    """Shut the exchange's socket so a thread blocked on it returns."""
    sock = connection.sock
    if sock is None:
        return
    with contextlib.suppress(OSError):
        sock.shutdown(socket.SHUT_RDWR)
    with contextlib.suppress(OSError):
        sock.close()


def _exchange(
    url: str,
    timeout: float,
    send: Callable[[http.client.HTTPConnection], None],
) -> tuple[int, bytes]:
    """One request to ``url`` within ``timeout`` seconds in all: the status and the body.

    ``timeout`` is also each socket operation's timeout, but that alone lets a server that
    sends a byte every few seconds hold the exchange open for as long as it likes. So the
    exchange runs in a daemon thread that the caller waits on for ``timeout`` seconds, and
    when that passes the socket is shut and the exchange is refused.

    Raises:
        HookClientError: No answer within ``timeout`` seconds, or the exchange failed.
    """
    connection = _connection(url, timeout)
    outcome: list[Any] = []
    cancelled = threading.Event()

    def run() -> None:
        try:
            connection.connect()
            if cancelled.is_set():  # the deadline passed while it connected
                _abort(connection)
                return
            send(connection)
            response = connection.getresponse()
            outcome.append((response.status, response.read(MAX_BYTES + 1)))
        except BaseException as exc:  # noqa: BLE001 - reported to the waiting thread
            outcome.append(exc)

    worker = threading.Thread(target=run, name="airlock-hook-exchange", daemon=True)
    worker.start()
    worker.join(timeout)
    if worker.is_alive() or not outcome:
        cancelled.set()
        _abort(connection)
        raise HookClientError(f"airlock serve did not answer within {timeout:g} seconds")
    connection.close()
    result = outcome[0]
    if isinstance(result, BaseException):
        raise HookClientError(f"airlock serve did not answer ({type(result).__name__})")
    status, data = result
    return int(status), bytes(data)


def forward(
    host: str,
    body: bytes,
    url: str,
    token: str | None,
    timeout: float,
    cwd: str | None = None,
) -> tuple[int, str, str]:
    """Post ``body`` to ``url``'s ``/v1/hooks/<host>`` and return the answer it gives.
    ``cwd`` (sent as ``X-Airlock-Cwd``) is where relative paths are read from when the
    payload names no working directory. ``timeout`` bounds the whole exchange.

    Raises:
        HookClientError: Anything but a well-formed 200 answer within ``timeout`` seconds.
    """
    headers: dict[str, str | bytes] = {
        "Content-Type": "application/json",
        "Content-Length": str(len(body)),
    }
    if token:
        headers["Authorization"] = f"Bearer {token}"
    if cwd:
        if not os.path.isabs(cwd) or any(ord(c) < 32 or 0x7F <= ord(c) <= 0x9F for c in cwd):
            raise HookClientError("--cwd must be an absolute path")
        try:
            # (1.3.10) as UTF-8 bytes, which serve reads; http.client sends a str as Latin-1
            headers["X-Airlock-Cwd"] = cwd.encode("utf-8")
        except UnicodeEncodeError:
            raise HookClientError("--cwd must be text UTF-8 can carry") from None

    def send(connection: http.client.HTTPConnection) -> None:
        connection.request("POST", f"/v1/hooks/{host}", body=body, headers=headers)

    status, data = _exchange(url, timeout, send)
    if status != 200:
        raise HookClientError(f"airlock serve answered HTTP {status}")
    try:
        answer = json.loads(data)
    except (ValueError, RecursionError) as exc:  # nested past the reader's depth
        raise HookClientError("airlock serve's answer is not JSON") from exc
    if not isinstance(answer, dict):
        raise HookClientError("airlock serve's answer is not an object")
    code, out, err = answer.get("exit_code"), answer.get("stdout"), answer.get("stderr")
    if (
        code not in (0, 2)
        or type(code) is not int
        or not isinstance(out, str)
        or not isinstance(err, str)
    ):
        raise HookClientError("airlock serve's answer is malformed")
    return code, out, err


def self_test(host: str, url: str, token: str | None, timeout: float) -> str:
    """Check that ``airlock serve`` at ``url`` answers this client and serves ``host``'s
    hook route: ``GET /v1/contract`` with the token, within ``timeout`` seconds in all. It
    decides no call, so it pins no tool and writes no audit record.

    Returns:
        A line saying which server answered.

    Raises:
        HookClientError: No server, a refused token, a non-200 or malformed answer, a
            server without ``host``'s route, or no answer within ``timeout`` seconds.
    """
    headers = {"Authorization": f"Bearer {token}"} if token else {}

    def send(connection: http.client.HTTPConnection) -> None:
        connection.request("GET", "/v1/contract", headers=headers)

    status, data = _exchange(url, timeout, send)
    if status != 200:
        raise HookClientError(f"airlock serve answered HTTP {status}{_why(data)}")
    try:
        contract = json.loads(data)
    except (ValueError, RecursionError) as exc:  # nested past the reader's depth
        raise HookClientError("airlock serve's contract is not JSON") from exc
    hosts = contract.get("hosts") if isinstance(contract, dict) else None
    if not isinstance(hosts, list):
        raise HookClientError("airlock serve's contract names no hook hosts")
    if host not in hosts:
        raise HookClientError(f"airlock serve has no hook route for {host}")
    version = contract.get("version")
    shown = version if isinstance(version, str) else "unknown"
    return f"airlock serve {shown} at {url} answers {host}'s hook"


def _why(data: bytes) -> str:
    """``": <error>"`` from a refusal's JSON body (printable, at most 300 characters), or ""."""
    try:
        body = json.loads(data)
    except (ValueError, RecursionError):  # a body nested past the reader's depth: status only
        return ""
    error = body.get("error") if isinstance(body, dict) else None
    if not isinstance(error, str):
        return ""
    shown = "".join(c if c.isprintable() else " " for c in error)[:300]
    return f": {shown}" if shown.strip() else ""


def resolve_token(url: str, configured: str | None) -> str | None:
    if configured:
        return read_token(Path(configured))
    default = state_dir() / "serve.token"
    if urlsplit(url).scheme == "unix" and not default.exists():
        return None
    return read_token(default)


def resolve_timeout(configured: str | None) -> float:
    try:
        value = float(configured if configured is not None else "10")
    except ValueError as exc:
        raise HookClientError(f"the timeout {configured!r} is not a number of seconds") from exc
    if not 0 < value <= MAX_TIMEOUT:
        # Every bundle gives the hook 30 seconds, and a host that times a hook out lets
        # the call run (Copilot; Cursor without failClosed): answer before it does.
        raise HookClientError(f"the timeout must be above 0 and at most {MAX_TIMEOUT} seconds")
    return value


def read_self_test_stdin() -> None:
    """Read stdin before a self-test (not a terminal's) and refuse a payload on it: a hook
    command that ran ``--self-test`` by mistake would otherwise allow every call.

    Raises:
        SelfTestMisuse: stdin holds anything but white space.
    """
    stream = sys.stdin
    if stream is None or stream.isatty():
        return
    if stream.buffer.read(MAX_BYTES + 1).strip():
        raise SelfTestMisuse(
            "AIRLOCK_BLOCK: --self-test was given a hook payload; it checks the setup and "
            "decides no call, so it is not a hook command and the call is refused."
        )


def _self_test(args: argparse.Namespace) -> tuple[int, str, str]:
    """``--self-test``: exit 0 and a line on stdout when the server answers, exit 2 and the
    reason on stderr when it does not, and the host's refusal when stdin holds a payload."""
    try:
        read_self_test_stdin()
    except SelfTestMisuse as exc:
        return refusal(args.host, str(exc))
    try:
        token = resolve_token(args.serve, args.token_file)
        line = self_test(args.host, args.serve, token, resolve_timeout(args.timeout))
    except Exception as exc:  # noqa: BLE001 - any failure fails the self-test
        return 2, "", f"AIRLOCK: the self-test failed: {exc}\n"
    return 0, line + "\n", ""


def _decide(args: argparse.Namespace) -> tuple[int, str, str]:
    if args.self_test:
        return _self_test(args)
    try:
        body = sys.stdin.buffer.read(MAX_BYTES + 1)
        if len(body) > MAX_BYTES:
            raise HookClientError(f"the hook payload is over {MAX_BYTES} bytes")
        token = resolve_token(args.serve, args.token_file)
        return forward(args.host, body, args.serve, token, resolve_timeout(args.timeout), args.cwd)
    except Exception as exc:  # noqa: BLE001 - any failure refuses the call
        text = f"AIRLOCK_BLOCK: Airlock could not check this call ({exc}), so it is refused."
        return refusal(args.host, text)


def main(argv: list[str] | None = None) -> int:
    """Run ``airlock-hook``: forward stdin, replay the answer, refuse on any failure.

    Never raises: a hook that crashes exits 1, which Claude Code, Codex and Gemini read as
    "carry on". A bad command line exits 2 through argparse, which they read as a block.
    """
    parser = argparse.ArgumentParser(
        prog="airlock-hook",
        description="Ask airlock serve whether a coding agent's tool call may run.",
    )
    parser.add_argument("--host", required=True, choices=HOSTS, help="the coding agent")
    parser.add_argument("--serve", default=os.environ.get("AIRLOCK_SERVE_URL", DEFAULT_URL))
    parser.add_argument("--token-file", default=os.environ.get("AIRLOCK_SERVE_TOKEN_FILE"))
    parser.add_argument("--timeout", default=os.environ.get("AIRLOCK_HOOK_TIMEOUT"))
    parser.add_argument(
        "--cwd",
        default=os.environ.get("AIRLOCK_HOOK_CWD"),
        help="where relative paths are read from when the payload names no working "
        "directory (an MCP gateway's server); default $AIRLOCK_HOOK_CWD",
    )
    parser.add_argument(
        "--self-test",
        action="store_true",
        help="decide no call: check that airlock serve answers with this token and serves "
        "the host's hook, exit 0 if so (a plugin runs it once when it loads)",
    )
    args = parser.parse_args(argv)
    try:
        code, out, err = _decide(args)
    except BaseException:  # noqa: BLE001 - even an interrupt refuses, never exits 1
        code, out, err = refusal(args.host, "AIRLOCK_BLOCK: Airlock's hook was interrupted.")
    try:
        if out:
            sys.stdout.write(out)
            sys.stdout.flush()
        if err:
            sys.stderr.write(err)
            sys.stderr.flush()
    except OSError:
        return 2
    return code


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
